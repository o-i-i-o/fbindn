use actix_files::Files;
use actix_session::storage::{
    CookieSessionStore, LoadError, RedisSessionStore, SaveError, SessionKey, UpdateError,
};
use actix_session::{config::PersistentSession, Session, SessionExt, SessionMiddleware};
use actix_web::body::MessageBody;
use actix_web::cookie::{time::Duration as CookieDuration, Key, SameSite};
use actix_web::error::InternalError;
use actix_web::web::Bytes;
use actix_web::{
    dev::{ServiceRequest, ServiceResponse},
    get, middleware, post, web, Error as ActixError, HttpRequest, HttpResponse, Responder,
};
use bcrypt::{hash, DEFAULT_COST};
use log::{error, info, warn};
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::sync::Arc;
use tera::{Context, Tera};
use tokio::sync::mpsc;
use tokio::task;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use uuid::Uuid;
// 导入本地模块
use super::{
    auth,
    bind9::Bind9Manager,
    config::Config,
    db::{self, Acl, Db, Record as DnsRecord, User, View as DnsView, Zone},
    i18n::Language,
};

// 应用会话存储：优先Redis，失败时回退到Cookie存储
#[derive(Clone)]
pub enum AppSessionStore {
    Redis(Arc<RedisSessionStore>),
    Cookie(Arc<CookieSessionStore>),
}

impl actix_session::storage::SessionStore for AppSessionStore {
    async fn load(
        &self,
        session_key: &SessionKey,
    ) -> Result<Option<Map<String, Value>>, LoadError> {
        match self {
            Self::Redis(store) => store.load(session_key).await,
            Self::Cookie(store) => store.load(session_key).await,
        }
    }

    async fn save(
        &self,
        session_state: Map<String, Value>,
        ttl: &CookieDuration,
    ) -> Result<SessionKey, SaveError> {
        match self {
            Self::Redis(store) => store.save(session_state, ttl).await,
            Self::Cookie(store) => store.save(session_state, ttl).await,
        }
    }

    async fn update(
        &self,
        session_key: SessionKey,
        session_state: Map<String, Value>,
        ttl: &CookieDuration,
    ) -> Result<SessionKey, UpdateError> {
        match self {
            Self::Redis(store) => store.update(session_key, session_state, ttl).await,
            Self::Cookie(store) => store.update(session_key, session_state, ttl).await,
        }
    }

    async fn update_ttl(
        &self,
        session_key: &SessionKey,
        ttl: &CookieDuration,
    ) -> Result<(), anyhow::Error> {
        match self {
            Self::Redis(store) => store.update_ttl(session_key, ttl).await,
            Self::Cookie(store) => store.update_ttl(session_key, ttl).await,
        }
    }

    async fn delete(&self, session_key: &SessionKey) -> Result<(), anyhow::Error> {
        match self {
            Self::Redis(store) => store.delete(session_key).await,
            Self::Cookie(store) => store.delete(session_key).await,
        }
    }
}


// 应用数据结构
#[derive(Clone)]
pub struct AppData {
    pub config: Config,
    pub tera: Tera,
    pub bind9_manager: Arc<RwLock<Bind9Manager>>,
    pub db: Arc<Db>,
    pub session_store: AppSessionStore,
}

// 创建应用数据（异步版本）
pub async fn create_app_data(config: Config) -> web::Data<AppData> {
    // 初始化模板引擎
    let mut tera = Tera::new();
    if let Err(e) = tera.load_from_glob("templates/**/*.html") {
        error!("Failed to load templates: {}", e);
        std::process::exit(1);
    }

    // 创建BIND9管理器
    let bind9_manager = Arc::new(RwLock::new(Bind9Manager::new(config.clone())));

    // 初始化SQLite存储
    let storage_path = config.get_storage_path();
    let db = match Db::open(&storage_path) {
        Ok(db) => Arc::new(db),
        Err(e) => {
            error!("Failed to open SQLite database {}: {}", storage_path, e);
            std::process::exit(1);
        }
    };

    // 首次运行时初始化默认管理员
    if db.user_count() == 0 {
        if let Err(e) = db.insert_user(
            &Uuid::new_v4().to_string(),
            &config.auth.username,
            &config.auth.password_hash,
            true,
        ) {
            error!("Failed to create default admin: {}", e);
        } else {
            info!("Created default admin user '{}'", config.auth.username);
        }
    }

    // 会话存储：优先使用Redis，连接失败时回退到Cookie存储
    let session_store = if !config.redis.url.is_empty() {
        match RedisSessionStore::new(&config.redis.url).await {
            Ok(store) => {
                info!("Using Redis session store: {}", config.redis.url);
                AppSessionStore::Redis(Arc::new(store))
            }
            Err(e) => {
                warn!(
                    "Failed to connect to Redis ({}), falling back to cookie session store",
                    e
                );
                AppSessionStore::Cookie(Arc::new(CookieSessionStore::default()))
            }
        }
    } else {
        info!("Using cookie session store (for development only)");
        AppSessionStore::Cookie(Arc::new(CookieSessionStore::default()))
    };

    web::Data::new(AppData {
        config: config.clone(),
        tera,
        bind9_manager,
        db,
        session_store,
    })
}

// 获取当前登录用户
async fn get_current_user(data: &web::Data<AppData>, session: &Session) -> Result<User, ActixError> {
    let username = session.get::<String>("username")?.ok_or_else(|| {
        ActixError::from(actix_web::error::ErrorUnauthorized("Not authenticated"))
    })?;

    data.db
        .get_user_by_username(&username)
        .ok_or_else(|| ActixError::from(actix_web::error::ErrorUnauthorized("User not found")))
}

// 获取当前登录用户并要求管理员权限
async fn require_admin(data: &web::Data<AppData>, session: &Session) -> Result<User, ActixError> {
    let user = get_current_user(data, session).await?;
    if !user.is_admin {
        return Err(actix_web::error::ErrorForbidden(
            "Admin privileges required",
        ));
    }
    Ok(user)
}

// 认证中间件
pub async fn auth_middleware<B: MessageBody + 'static>(
    req: ServiceRequest,
    next: middleware::Next<B>,
) -> Result<ServiceResponse<B>, ActixError> {
    let session = req.get_session();
    if !auth::is_authenticated(&session) {
        // 记录尝试访问的URL，登录后重定向回来
        let return_url = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        session.insert("return_url", return_url)?;

        let redirect = HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish();
        return Err(InternalError::from_response(
            actix_web::error::ErrorUnauthorized("Not authenticated"),
            redirect,
        )
        .into());
    }
    next.call(req).await
}

// 路由配置
pub fn config_routes(cfg: &mut web::ServiceConfig, app_data: &web::Data<AppData>) {
    // 根据配置选择会话存储（Redis或Cookie）
    let session_middleware = SessionMiddleware::builder(
        app_data.session_store.clone(),
        Key::from(&app_data.config.get_session_secret().into_bytes()),
    )
    .cookie_secure(cfg!(not(debug_assertions))) // 生产环境启用HTTPS
    .cookie_http_only(true)
    .cookie_same_site(SameSite::Lax)
    .session_lifecycle(
        PersistentSession::default().session_ttl(CookieDuration::seconds(
            (app_data.config.get_session_ttl() * 3600) as i64,
        )),
    )
    .build();

    cfg.service(
        web::scope("")
            .wrap(session_middleware)
            .service(index)
            .service(status)
            .service(login)
            .service(logout)
            .service(authenticate)
            .service(Files::new("/static", "static").show_files_listing())
            // 需要认证的路由
            .service(
                web::scope("")
                    .wrap(middleware::from_fn(auth_middleware))
                    .service(options_view)
                    .service(options_save)
                    .service(logging_view)
                    .service(logging_save)
                    .service(dig_view)
                    .service(config_view)
                    .service(check_config)
                    .service(zone_list)
                    .service(zone_view)
                    .service(zone_save)
                    .service(create_zone_form)
                    .service(create_zone)
                    .service(delete_zone)
                    .service(check_zone)
                    .service(view_logs)
                    .service(logs_stream)
                    .service(service_control)
                    // 需要管理员权限的路由（在处理函数中校验）
                    .service(users_list)
                    .service(user_create_form)
                    .service(user_create)
                    .service(user_edit_form)
                    .service(user_update)
                    .service(user_delete),
            ),
    );
}

// 由数据库中的结构化配置生成并写入 named.conf，随后尝试 reload
async fn apply_named_conf(
    data: &web::Data<AppData>,
    t: &std::collections::HashMap<&'static str, &'static str>,
) -> String {
    let bind9 = data.bind9_manager.read();
    let content = data.db.generate_named_conf(&bind9.zones_path());
    if let Err(e) = bind9.write_config(&content).await {
        return format!("{}: {}", t.get("msg_conf_write_fail").unwrap(), e);
    }
    match bind9.reload().await {
        Ok(_) => t.get("msg_conf_reload").unwrap().to_string(),
        Err(_) => t.get("msg_conf_noreload").unwrap().to_string(),
    }
}

// ---------- 基础页面 ----------

// 首页
#[get("/")]
async fn index(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let mut context = Context::new();
    context.insert("title", t.get("home_title").unwrap());
    context.insert("t", &t);

    // 读取服务状态
    let bind9 = data.bind9_manager.read();
    let bind9_status = bind9.get_status().await.unwrap_or_default();
    context.insert("status", &bind9_status);
    drop(bind9);

    let rendered = data.tera.render("index.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 登录页面
#[get("/login")]
async fn login(
    data: web::Data<AppData>,
    session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    if auth::is_authenticated(&session) {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/"))
            .finish());
    }

    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let mut context = Context::new();
    context.insert("title", t.get("login").unwrap());
    context.insert("t", &t);

    let rendered = data.tera.render("login.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 登录表单提交
#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

#[post("/authenticate")]
async fn authenticate(
    data: web::Data<AppData>,
    session: Session,
    form: web::Form<LoginForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    if auth::verify_credentials(&data.db, &form.username, &form.password).await {
        auth::set_authenticated(&session, &form.username)?;

        let return_url = session
            .get::<String>("return_url")?
            .unwrap_or_else(|| "/".to_string());

        session.remove("return_url");

        Ok(HttpResponse::Found()
            .append_header(("Location", return_url))
            .finish())
    } else {
        let mut context = Context::new();
        context.insert("title", t.get("login").unwrap());
        context.insert("error", t.get("invalid_credentials").unwrap());
        context.insert("t", &t);

        let rendered = data.tera.render("login.html", &context).map_err(|e| {
            error!("Template error: {}", e);
            ActixError::from(actix_web::error::ErrorInternalServerError(
                "Template rendering error",
            ))
        })?;

        Ok(HttpResponse::Ok().body(rendered))
    }
}

// 登出
#[get("/logout")]
async fn logout(session: Session) -> impl Responder {
    session.clear();
    HttpResponse::Found()
        .append_header(("Location", "/login"))
        .finish()
}

// BIND9状态API
#[get("/status")]
async fn status(data: web::Data<AppData>, session: Session) -> Result<impl Responder, ActixError> {
    if !auth::is_authenticated(&session) {
        return Ok(HttpResponse::Unauthorized().body("Not authenticated"));
    }

    let bind9 = data.bind9_manager.read();
    let bind9_status = bind9.get_status().await.unwrap_or_default();
    Ok(HttpResponse::Ok().body(bind9_status))
}

// ---------- 全局选项 ----------

fn opt_map(db: &Db, keys: &[&str]) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    for k in keys {
        m.insert(
            k.to_string(),
            serde_json::Value::String(db.get_option(k).unwrap_or_default()),
        );
    }
    m
}

#[get("/options")]
async fn options_view(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let keys = [
        "listen_port",
        "listen_on",
        "listen_on_v6",
        "recursion",
        "allow_query",
        "allow_recursion",
        "allow_transfer",
        "allow_update",
        "forwarders",
        "forward_only",
        "directory",
        "dnssec_validation",
        "empty_zones_enable",
        "minimal_responses",
        "max_cache_size",
        "extra_options",
    ];
    let mut context = Context::new();
    context.insert("title", t.get("options_title").unwrap());
    context.insert("t", &t);
    context.insert("o", &opt_map(&data.db, &keys));
    context.insert("acls", &data.db.get_acls());
    context.insert("views", &data.db.get_views());

    let rendered = data.tera.render("options.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

#[derive(Deserialize)]
struct OptionsForm {
    directory: Option<String>,
    listen_port: Option<String>,
    listen_on: Option<String>,
    listen_on_v6: Option<String>,
    recursion: Option<String>,
    allow_query: Option<String>,
    allow_recursion: Option<String>,
    allow_transfer: Option<String>,
    allow_update: Option<String>,
    forwarders: Option<String>,
    forward_only: Option<String>,
    dnssec_validation: Option<String>,
    empty_zones_enable: Option<String>,
    minimal_responses: Option<String>,
    max_cache_size: Option<String>,
    extra_options: Option<String>,
    acl_data: Option<String>, // ACL 列表 JSON：[{name, match_list}]
    view_data: Option<String>, // 视图列表 JSON：[{name, match_clients}]
}

// 表单提交的 ACL 输入
#[derive(Deserialize)]
struct AclInput {
    name: String,
    match_list: String,
}

// 表单提交的视图输入
#[derive(Deserialize)]
struct ViewInput {
    name: String,
    match_clients: String,
}

#[post("/options/save")]
async fn options_save(
    data: web::Data<AppData>,
    _session: Session,
    form: web::Form<OptionsForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let kv: Vec<(String, String)> = vec![
        (
            "directory".to_string(),
            form.directory.clone().unwrap_or_default(),
        ),
        (
            "listen_port".to_string(),
            form.listen_port.clone().unwrap_or_default(),
        ),
        ("listen_on".to_string(), form.listen_on.clone().unwrap_or_default()),
        (
            "listen_on_v6".to_string(),
            form.listen_on_v6.clone().unwrap_or_default(),
        ),
        ("recursion".to_string(), form.recursion.clone().unwrap_or_default()),
        (
            "allow_query".to_string(),
            form.allow_query.clone().unwrap_or_default(),
        ),
        (
            "allow_recursion".to_string(),
            form.allow_recursion.clone().unwrap_or_default(),
        ),
        (
            "allow_transfer".to_string(),
            form.allow_transfer.clone().unwrap_or_default(),
        ),
        (
            "allow_update".to_string(),
            form.allow_update.clone().unwrap_or_default(),
        ),
        (
            "forwarders".to_string(),
            form.forwarders.clone().unwrap_or_default(),
        ),
        (
            "forward_only".to_string(),
            form.forward_only.clone().unwrap_or_default(),
        ),
        (
            "dnssec_validation".to_string(),
            form.dnssec_validation.clone().unwrap_or_default(),
        ),
        (
            "empty_zones_enable".to_string(),
            form.empty_zones_enable.clone().unwrap_or_default(),
        ),
        (
            "minimal_responses".to_string(),
            form.minimal_responses.clone().unwrap_or_default(),
        ),
        (
            "max_cache_size".to_string(),
            form.max_cache_size.clone().unwrap_or_default(),
        ),
        (
            "extra_options".to_string(),
            form.extra_options.clone().unwrap_or_default(),
        ),
    ];

    let mut message = if let Err(e) = data.db.set_options(&kv) {
        error!("Failed to save options: {}", e);
        format!("{}: {}", t.get("error").unwrap(), e)
    } else {
        // 保存 ACL 定义（如果提供）
        match form.acl_data.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(json) => match serde_json::from_str::<Vec<AclInput>>(json) {
                Ok(items) => {
                    let acls: Vec<Acl> = items
                        .into_iter()
                        .map(|a| Acl {
                            name: a.name,
                            match_list: a.match_list,
                        })
                        .collect();
                    if let Err(e) = data.db.set_acls(&acls) {
                        format!("{}: {}", t.get("error").unwrap(), e)
                    } else {
                        String::new()
                    }
                }
                Err(e) => format!("{}: {} {}", t.get("error").unwrap(), t.get("msg_acl_parse_fail").unwrap(), e),
            },
            None => String::new(),
        }
    };

    // 保存视图定义（如果提供）
    if message.is_empty() {
        match form.view_data.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(json) => match serde_json::from_str::<Vec<ViewInput>>(json) {
                Ok(items) => {
                    let views: Vec<DnsView> = items
                        .into_iter()
                        .map(|v| DnsView {
                            name: v.name,
                            match_clients: v.match_clients,
                        })
                        .collect();
                    if let Err(e) = data.db.set_views(&views) {
                        message = format!("{}: {}", t.get("error").unwrap(), e);
                    }
                }
                Err(e) => {
                    message = format!("{}: {} {}", t.get("error").unwrap(), t.get("msg_view_parse_fail").unwrap(), e);
                }
            },
            None => {}
        }
    }

    // 全部保存成功后统一生成 named.conf 并尝试 reload
    if message.is_empty() {
        message = apply_named_conf(&data, t).await;
    }

    // 保存后检查配置语法
    let bind9 = data.bind9_manager.read();
    if let Err(e) = bind9.check_config().await {
        message = format!("{}（注意：{}）", message, e);
    }
    drop(bind9);

    let keys = [
        "listen_port",
        "listen_on",
        "listen_on_v6",
        "recursion",
        "allow_query",
        "allow_recursion",
        "allow_transfer",
        "allow_update",
        "forwarders",
        "forward_only",
        "directory",
        "dnssec_validation",
        "empty_zones_enable",
        "minimal_responses",
        "max_cache_size",
        "extra_options",
    ];

    let mut context = Context::new();
    context.insert("title", t.get("options_title").unwrap());
    context.insert("t", &t);
    context.insert("o", &opt_map(&data.db, &keys));
    context.insert("acls", &data.db.get_acls());
    context.insert("views", &data.db.get_views());
    context.insert("message", &message);

    let rendered = data.tera.render("options.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// ---------- 日志配置 ----------

#[get("/logging")]
async fn logging_view(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let keys = [
        "enable",
        "queries_file",
        "queries_severity",
        "default_severity",
        "extra",
    ];

    let mut context = Context::new();
    context.insert("title", t.get("logging_title").unwrap());
    context.insert("t", &t);
    context.insert("o", &opt_map(&data.db, &keys));

    let rendered = data.tera.render("logging.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

#[derive(Deserialize)]
struct LoggingForm {
    enable: Option<String>,
    queries_file: Option<String>,
    queries_severity: Option<String>,
    default_severity: Option<String>,
    extra: Option<String>,
}

#[post("/logging/save")]
async fn logging_save(
    data: web::Data<AppData>,
    _session: Session,
    form: web::Form<LoggingForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let kv: Vec<(String, String)> = vec![
        (
            "enable".to_string(),
            if form.enable.is_some() { "yes" } else { "no" }.to_string(),
        ),
        (
            "queries_file".to_string(),
            form.queries_file.clone().unwrap_or_default(),
        ),
        (
            "queries_severity".to_string(),
            form.queries_severity.clone().unwrap_or_default(),
        ),
        (
            "default_severity".to_string(),
            form.default_severity.clone().unwrap_or_default(),
        ),
        ("extra".to_string(), form.extra.clone().unwrap_or_default()),
    ];

    let mut message = if let Err(e) = data.db.set_logging(&kv) {
        error!("Failed to save logging: {}", e);
        format!("{}: {}", t.get("error").unwrap(), e)
    } else if kv[0].1 == "yes" {
        apply_named_conf(&data, t).await
    } else {
        t.get("msg_logging_saved").unwrap().to_string()
    };

    let bind9 = data.bind9_manager.read();
    if let Err(e) = bind9.check_config().await {
        message = format!("{}（注意：{}）", message, e);
    }
    drop(bind9);

    let keys = [
        "enable",
        "queries_file",
        "queries_severity",
        "default_severity",
        "extra",
    ];

    let mut context = Context::new();
    context.insert("title", t.get("logging_title").unwrap());
    context.insert("t", &t);
    context.insert("o", &opt_map(&data.db, &keys));
    context.insert("message", &message);

    let rendered = data.tera.render("logging.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// ---------- dig 诊断 ----------

#[derive(Deserialize)]
struct DigQuery {
    server: Option<String>,
    name: Option<String>,
    rtype: Option<String>,
    short: Option<String>,
}

#[get("/tools/dig")]
async fn dig_view(
    data: web::Data<AppData>,
    _session: Session,
    query: web::Query<DigQuery>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let mut context = Context::new();
    context.insert("title", t.get("diagnostics_title").unwrap());
    context.insert("t", &t);
    context.insert("server", &query.server.clone().unwrap_or_default());
    context.insert("name", &query.name.clone().unwrap_or_default());
    context.insert("rtype", &query.rtype.clone().unwrap_or_default());

    if let Some(name) = query.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let bind9 = data.bind9_manager.read();
        let result = bind9
            .dig(
                query.server.as_deref().unwrap_or(""),
                name,
                query.rtype.as_deref().unwrap_or("A"),
                query.short.as_deref() == Some("on"),
            )
            .await;
        drop(bind9);

        match result {
            Ok(output) => context.insert("result", &output),
            Err(e) => context.insert("error", &e.to_string()),
        };
    }

    let rendered = data.tera.render("tools/dig.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// ---------- named.conf 查看/检查 ----------

// 查看生成的配置文件（只读）
#[get("/config")]
async fn config_view(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let bind9 = data.bind9_manager.read();
    let content = data.db.generate_named_conf(&bind9.zones_path());
    drop(bind9);

    let mut context = Context::new();
    context.insert("title", t.get("config_title").unwrap());
    context.insert("content", &content);
    context.insert("t", &t);
    context.insert("config_hint", t.get("config_hint").unwrap());

    let rendered = data.tera.render("config.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 检查配置
#[get("/config/check")]
async fn check_config(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let bind9 = data.bind9_manager.read();
    let result = bind9.check_config().await;
    let content = data.db.generate_named_conf(&bind9.zones_path());
    drop(bind9);

    let mut context = Context::new();
    context.insert("title", t.get("config_title").unwrap());
    context.insert("content", &content);
    context.insert("t", &t);
    context.insert("config_hint", t.get("config_hint").unwrap());

    match result {
        Ok(msg) => {
            context.insert("message", &msg);
        }
        Err(e) => {
            context.insert("error", &format!("{}: {}", t.get("error").unwrap(), e));
        }
    }

    let rendered = data.tera.render("config.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 查看日志
#[get("/logs")]
async fn view_logs(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    // 日志路径与日志配置匹配：优先取 logging 表单中配置的文件
    let log_file = configured_log_path(&data.db);

    let bind9 = data.bind9_manager.read();
    let logs = match bind9.get_logs(&log_file).await {
        Ok(logs) => logs,
        Err(e) => {
            error!("Failed to get logs: {}", e);
            format!("{}: {}", t.get("error").unwrap(), e)
        }
    };
    drop(bind9);

    let mut context = Context::new();
    context.insert("title", t.get("logs_title").unwrap());
    context.insert("logs", &logs);
    context.insert("t", &t);
    context.insert("log_file", &log_file);

    let rendered = data.tera.render("logs.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 获取日志文件路径：日志配置中的 queries_file，留空则回退 /var/log/syslog
fn configured_log_path(db: &Db) -> String {
    let path = db
        .get_logging_value("queries_file")
        .unwrap_or_default();
    if path.trim().is_empty() {
        "/var/log/syslog".to_string()
    } else {
        path
    }
}

// 日志 SSE 实时推送
#[get("/logs/stream")]
async fn logs_stream(data: web::Data<AppData>) -> Result<impl Responder, ActixError> {
    let log_file = configured_log_path(&data.db);

    let (tx, rx) = mpsc::channel::<Bytes>(32);

    tokio::spawn(async move {
        // 初始 offset 设为文件末尾，只推送连接之后的新内容
        let mut offset = tokio::fs::metadata(&log_file)
            .await
            .map(|m| m.len())
            .unwrap_or(0);

        let mut ping_count = 0u32;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;

            let result = Bind9Manager::read_logs_since(&log_file, offset).await;
            match result {
                Ok((content, new_offset)) => {
                    offset = new_offset;
                    if !content.is_empty() {
                        if tx.send(sse_event(&content)).await.is_err() {
                            break; // 客户端断开
                        }
                        ping_count = 0;
                    }
                }
                Err(_) => {}
            }

            // 每15秒发送心跳保持连接
            ping_count += 1;
            if ping_count >= 15 {
                if tx
                    .send(Bytes::from_static(b": ping\n\n"))
                    .await
                    .is_err()
                {
                    break;
                }
                ping_count = 0;
            }
        }
    });

    let stream = ReceiverStream::new(rx).map(|b| Ok::<_, ActixError>(b));
    Ok(HttpResponse::Ok()
        .content_type("text/event-stream")
        .streaming(stream))
}

// 将文本包装为 SSE data 事件
fn sse_event(text: &str) -> Bytes {
    let mut s = String::new();
    for line in text.lines() {
        s.push_str("data: ");
        s.push_str(line);
        s.push('\n');
    }
    if s.is_empty() {
        s.push_str("data: \n");
    }
    s.push('\n');
    Bytes::from(s)
}

// ---------- 区域管理 ----------

// 构造区域编辑上下文：优先取数据库中的结构化数据，否则解析磁盘上的 zone 文件导入
async fn build_zone_context(
    data: &web::Data<AppData>,
    zone_name: &str,
) -> (Zone, Vec<DnsRecord>) {
    if let Some(zone) = data.db.get_zone(zone_name) {
        let records = data.db.get_records(zone.id);
        return (zone, records);
    }

    // 尝试解析已有的 zone 文件（导入）
    let bind9 = data.bind9_manager.read();
    let file_name = format!("{}.db", zone_name);
    let parsed = match bind9.read_zone(&file_name).await {
        Ok(content) => db::parse_zone_file(&content),
        Err(_) => db::ParsedZone::default(),
    };
    drop(bind9);

    let zone = Zone {
        id: 0,
        name: zone_name.to_string(),
        zone_type: "master".to_string(),
        default_ttl: if parsed.default_ttl > 0 {
            parsed.default_ttl
        } else {
            86400
        },
        primary_ns: parsed.primary_ns.clone(),
        admin_email: parsed.admin_email.clone(),
        serial: parsed.serial,
        refresh: if parsed.refresh > 0 { parsed.refresh } else { 3600 },
        retry: if parsed.retry > 0 { parsed.retry } else { 1800 },
        expire: if parsed.expire > 0 { parsed.expire } else { 1209600 },
        minimum: if parsed.minimum > 0 { parsed.minimum } else { 86400 },
        masters: String::new(),
        forward: String::new(),
        forwarders: String::new(),
        allow_transfer: String::new(),
        allow_update: String::new(),
        allow_query: String::new(),
        notify: String::new(),
        also_notify: String::new(),
        view: String::new(),
        extra_options: String::new(),
        file_extras: parsed.extras.join("\n"),
    };

    (zone, parsed.records)
}

// 渲染区域编辑页错误
async fn render_zone_error(
    data: &web::Data<AppData>,
    t: &std::collections::HashMap<&'static str, &'static str>,
    zone_name: &str,
    error: &str,
) -> Result<HttpResponse, ActixError> {
    let (zone, records) = build_zone_context(data, zone_name).await;

    let mut context = Context::new();
    context.insert(
        "title",
        &format!("{}: {}", t.get("zones_title").unwrap(), zone_name),
    );
    context.insert("zone", &zone);
    context.insert("records", &records);
    context.insert("t", t);
    context.insert("error", &format!("{}: {}", t.get("error").unwrap(), error));
    context.insert("views", &data.db.get_views());

    let rendered = data.tera.render("zones/edit.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 区域列表
#[get("/zones")]
async fn zone_list(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    // 数据库中的区域
    let zones = data.db.get_zones();
    let mut items: Vec<serde_json::Value> = zones
        .iter()
        .map(|z| {
            serde_json::json!({
                "name": z.name,
                "zone_type": z.zone_type,
                "view": z.view,
            })
        })
        .collect();

    // 磁盘上存在但尚未入库的区域文件（legacy）
    let bind9 = data.bind9_manager.read();
    let files = bind9.list_zone_files().await.unwrap_or_default();
    drop(bind9);

    for file in files {
        let name = file.strip_suffix(".db").unwrap_or(&file);
        if data.db.get_zone(name).is_none() && !file.ends_with(".backup") && !file.starts_with('.') {
            items.push(serde_json::json!({
                "name": name,
                "zone_type": "legacy",
            }));
        }
    }

    let mut context = Context::new();
    context.insert("title", t.get("zones_title").unwrap());
    context.insert("zones", &items);
    context.insert("t", &t);

    let rendered = data.tera.render("zones/list.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 创建区域表单
#[get("/zones/create")]
async fn create_zone_form(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let mut context = Context::new();
    context.insert("title", t.get("create_zone").unwrap());
    context.insert("action", "/zones/create");
    context.insert("t", &t);
    context.insert("views", &data.db.get_views());

    let rendered = data.tera.render("zones/create.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 创建区域
#[derive(Deserialize)]
struct CreateZoneForm {
    zone_name: String,
    zone_type: String,
    default_ttl: Option<String>,
    primary_ns: Option<String>,
    admin_email: Option<String>,
    ns_ip: Option<String>,
    masters: Option<String>,
    forward: Option<String>,
    forwarders: Option<String>,
    view: Option<String>,
}

#[post("/zones/create")]
async fn create_zone(
    data: web::Data<AppData>,
    _session: Session,
    form: web::Form<CreateZoneForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let zone_name = form.zone_name.trim().trim_end_matches('.').to_string();

    if let Err(e) = db::validate_zone_name(&zone_name) {
        return render_create_error(data, t, &form, &e.to_string()).await;
    }

    if data.db.get_zone(&zone_name).is_some() {
        return render_create_error(data, t, &form, t.get("err_zone_exists").unwrap()).await;
    }

    let zone_type = match form.zone_type.as_str() {
        "slave" => "slave",
        "forward" => "forward",
        _ => "master",
    };

    let default_ttl = form
        .default_ttl
        .as_deref()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(86400);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut zone = Zone {
        id: 0,
        name: zone_name.clone(),
        zone_type: zone_type.to_string(),
        default_ttl,
        primary_ns: form
            .primary_ns
            .clone()
            .unwrap_or_default(),
        admin_email: form.admin_email.clone().unwrap_or_default(),
        serial: db::next_serial(now),
        refresh: 3600,
        retry: 1800,
        expire: 1209600,
        minimum: default_ttl,
        masters: form.masters.clone().unwrap_or_default(),
        forward: form.forward.clone().unwrap_or_default(),
        forwarders: form.forwarders.clone().unwrap_or_default(),
        allow_transfer: String::new(),
        allow_update: String::new(),
        allow_query: String::new(),
        notify: String::new(),
        also_notify: String::new(),
        view: form.view.clone().unwrap_or_default(),
        extra_options: String::new(),
        file_extras: String::new(),
    };

    let mut records: Vec<DnsRecord> = Vec::new();

    if zone_type == "master" {
        if zone.primary_ns.is_empty() {
            zone.primary_ns = format!("ns1.{}", zone_name);
        }
        if zone.admin_email.is_empty() {
            zone.admin_email = format!("admin.{}", zone_name);
        }

        // 初始记录：NS 指向主名称服务器
        records.push(DnsRecord {
            name: "@".to_string(),
            ttl: 0,
            rtype: "NS".to_string(),
            value: format!("{}.", zone.primary_ns.trim_end_matches('.')),
        });

        // 若提供了主 NS 的 IP，则添加 A 记录
        if let Some(ip) = form.ns_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let ns = zone.primary_ns.trim_end_matches('.');
            let zone_root = zone_name.trim_end_matches('.');
            let label = if let Some(stripped) = ns.strip_suffix(&format!(".{}", zone_root)) {
                stripped.to_string()
            } else {
                "@".to_string()
            };
            records.push(DnsRecord {
                name: label,
                ttl: 0,
                rtype: "A".to_string(),
                value: ip.to_string(),
            });
        }
    }

    // 先入库（获取 zone id 和记录），再生成 zone 文件
    let mut save_error: Option<String> = None;
    match data.db.upsert_zone(&zone) {
        Ok(id) => {
            if let Err(e) = data.db.set_records(id, &records) {
                return render_create_error(data, &t, &form, &e).await;
            }
            zone.id = id;

            // master 区域生成并写入 zone 文件
            if zone.zone_type == "master" {
                let bind9 = data.bind9_manager.read();
                let file_name = format!("{}.db", zone.name);
                let content = data.db.generate_zone_file(&zone);
                let write_result = if bind9.zone_file_exists(&file_name) {
                    bind9.write_zone(&file_name, &content).await
                } else {
                    bind9.create_zone(&file_name, &content).await
                };
                drop(bind9);
                if let Err(e) = write_result {
                    save_error = Some(e.to_string());
                }
            }
        }
        Err(e) => {
            return render_create_error(data, &t, &form, &e).await;
        }
    }

    let message = match save_error {
        Some(e) => format!("{}: {}", t.get("msg_zone_db_but_file_fail").unwrap(), e),
        None => apply_named_conf(&data, t).await,
    };

    let mut context = Context::new();
    context.insert("title", t.get("create_zone").unwrap());
    context.insert("action", "/zones/create");
    context.insert("t", &t);
    context.insert("views", &data.db.get_views());
    context.insert("message", &message);

    let rendered = data.tera.render("zones/create.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 渲染创建区域表单错误
async fn render_create_error(
    data: web::Data<AppData>,
    t: &std::collections::HashMap<&'static str, &'static str>,
    form: &CreateZoneForm,
    error: &str,
) -> Result<HttpResponse, ActixError> {
    let mut context = Context::new();
    context.insert("title", t.get("create_zone").unwrap());
    context.insert("action", "/zones/create");
    context.insert("error", &format!("{}: {}", t.get("error").unwrap(), error));
    context.insert("zone_name", &form.zone_name);
    context.insert("zone_type", &form.zone_type);
    context.insert("t", t);

    let rendered = data.tera.render("zones/create.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 删除区域
#[get("/zones/{zone}/delete")]
async fn delete_zone(
    data: web::Data<AppData>,
    _session: Session,
    path: web::Path<String>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let zone_name = path.into_inner();
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    // 从数据库删除
    let db_result = data.db.delete_zone(&zone_name);

    // 删除磁盘上的 zone 文件（best-effort）
    let bind9 = data.bind9_manager.read();
    let _ = bind9
        .delete_zone(&format!("{}.db", zone_name))
        .await;
    drop(bind9);

    match db_result {
        Ok(_) => {
            apply_named_conf(&data, t).await;
            Ok(HttpResponse::Found()
                .append_header(("Location", "/zones"))
                .finish())
        }
        Err(e) => {
            error!("Failed to delete zone {}: {}", zone_name, e);

            let zones = data.db.get_zones();
            let items: Vec<serde_json::Value> = zones
                .iter()
                .map(|z| {
                    serde_json::json!({
                        "name": z.name,
                        "zone_type": z.zone_type,
                    })
                })
                .collect();

            let mut context = Context::new();
            context.insert("title", t.get("zones_title").unwrap());
            context.insert("zones", &items);
            context.insert("error", &format!("{}: {}", t.get("error").unwrap(), e));
            context.insert("t", &t);

            let rendered = data.tera.render("zones/list.html", &context).map_err(|e| {
                error!("Template error: {}", e);
                ActixError::from(actix_web::error::ErrorInternalServerError(
                    "Template rendering error",
                ))
            })?;

            Ok(HttpResponse::Ok().body(rendered))
        }
    }
}

// 检查区域文件
#[get("/zones/{zone}/check")]
async fn check_zone(
    data: web::Data<AppData>,
    _session: Session,
    path: web::Path<String>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let zone_name = path.into_inner();
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let (zone, records) = build_zone_context(&data, &zone_name).await;

    let bind9 = data.bind9_manager.read();
    let result = bind9.check_zone(&format!("{}.db", zone_name)).await;
    drop(bind9);

    let mut context = Context::new();
    context.insert(
        "title",
        &format!("{}: {}", t.get("zones_title").unwrap(), zone_name),
    );
    context.insert("zone", &zone);
    context.insert("records", &records);
    context.insert("t", &t);
    context.insert("views", &data.db.get_views());

    match result {
        Ok(msg) => {
            context.insert("message", &msg);
        }
        Err(e) => {
            context.insert("error", &format!("{}: {}", t.get("error").unwrap(), e));
        }
    }

    let rendered = data.tera.render("zones/edit.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 查看/编辑区域（表单）
#[get("/zones/{zone}")]
async fn zone_view(
    data: web::Data<AppData>,
    _session: Session,
    path: web::Path<String>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let zone_name = path.into_inner();
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let (zone, records) = build_zone_context(&data, &zone_name).await;

    let mut context = Context::new();
    context.insert(
        "title",
        &format!("{}: {}", t.get("zones_title").unwrap(), zone_name),
    );
    context.insert("zone", &zone);
    context.insert("records", &records);
    context.insert("t", &t);
    context.insert("views", &data.db.get_views());

    let rendered = data.tera.render("zones/edit.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 保存区域（表单）
#[derive(Deserialize)]
struct ZoneSaveForm {
    zone_type: String,
    default_ttl: Option<String>,
    primary_ns: Option<String>,
    admin_email: Option<String>,
    serial: Option<String>,
    refresh: Option<String>,
    retry: Option<String>,
    expire: Option<String>,
    minimum: Option<String>,
    auto_serial: Option<String>,
    masters: Option<String>,
    forward: Option<String>,
    forwarders: Option<String>,
    allow_transfer: Option<String>,
    allow_update: Option<String>,
    allow_query: Option<String>,
    notify: Option<String>,
    also_notify: Option<String>,
    view: Option<String>,
    extra_options: Option<String>,
    file_extras: Option<String>,
    record_data: Option<String>, // 记录列表 JSON：[{name, ttl, rtype, value}]
}

// 表单提交的记录输入
#[derive(Deserialize)]
struct RecordInput {
    name: String,
    ttl: Option<u32>,
    rtype: String,
    value: String,
}

#[post("/zones/{zone}/save")]
async fn zone_save(
    data: web::Data<AppData>,
    _session: Session,
    path: web::Path<String>,
    form: web::Form<ZoneSaveForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let zone_name = path.into_inner();
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let (mut zone, old_records) = build_zone_context(&data, &zone_name).await;

    let parse_u32 = |s: &Option<String>, fallback: u32| -> u32 {
        s.as_deref()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(fallback)
    };

    zone.zone_type = match form.zone_type.as_str() {
        "slave" => "slave".to_string(),
        "forward" => "forward".to_string(),
        _ => "master".to_string(),
    };
    zone.default_ttl = parse_u32(&form.default_ttl, zone.default_ttl);
    zone.primary_ns = form.primary_ns.clone().unwrap_or(zone.primary_ns);
    zone.admin_email = form.admin_email.clone().unwrap_or(zone.admin_email);
    zone.refresh = parse_u32(&form.refresh, zone.refresh);
    zone.retry = parse_u32(&form.retry, zone.retry);
    zone.expire = parse_u32(&form.expire, zone.expire);
    zone.minimum = parse_u32(&form.minimum, zone.minimum);
    zone.masters = form.masters.clone().unwrap_or(zone.masters);
    zone.forward = form.forward.clone().unwrap_or(zone.forward);
    zone.forwarders = form.forwarders.clone().unwrap_or(zone.forwarders);
    zone.allow_transfer = form.allow_transfer.clone().unwrap_or_default();
    zone.allow_update = form.allow_update.clone().unwrap_or_default();
    zone.allow_query = form.allow_query.clone().unwrap_or_default();
    zone.notify = form.notify.clone().unwrap_or_default();
    zone.also_notify = form.also_notify.clone().unwrap_or_default();
    zone.view = form.view.clone().unwrap_or_default();
    zone.extra_options = form.extra_options.clone().unwrap_or_default();
    zone.file_extras = form.file_extras.clone().unwrap_or_default();

    // serial：勾选自动生成时按日期重置，否则使用表单值（默认保持原值）
    if form.auto_serial.is_some() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        zone.serial = db::next_serial(now);
    } else if let Some(s) = form.serial.as_deref().and_then(|v| v.trim().parse::<u32>().ok()) {
        zone.serial = s;
    }

    // 从 JSON 字段解析记录列表
    let records: Vec<DnsRecord> = match form.record_data.as_deref().map(str::trim) {
        Some(data_json) if !data_json.is_empty() => {
            match serde_json::from_str::<Vec<RecordInput>>(data_json) {
                Ok(items) => items
                    .into_iter()
                    .filter(|r| !r.rtype.trim().is_empty() || !r.value.trim().is_empty())
                    .map(|r| DnsRecord {
                        name: r.name,
                        ttl: r.ttl.unwrap_or(0),
                        rtype: r.rtype,
                        value: r.value,
                    })
                    .collect(),
                Err(e) => {
                    return render_zone_error(&data, t, &zone_name, &format!("{}: {}", t.get("msg_record_parse_fail").unwrap(), e)).await;
                }
            }
        }
        _ => Vec::new(),
    };
    let records_changed = records != old_records;

    // 先入库（更新记录），再生成 zone 文件（内容包含最新记录）
    let mut save_error: Option<String> = None;
    match data.db.upsert_zone(&zone) {
        Ok(id) => {
            if let Err(e) = data.db.set_records(id, &records) {
                save_error = Some(e);
            } else {
                zone.id = id;

                // master 区域生成并写入 zone 文件
                if zone.zone_type == "master" {
                    let bind9 = data.bind9_manager.read();
                    let file_name = format!("{}.db", zone.name);
                    let content = data.db.generate_zone_file(&zone);
                    let write_result = if bind9.zone_file_exists(&file_name) {
                        bind9.write_zone(&file_name, &content).await
                    } else {
                        bind9.create_zone(&file_name, &content).await
                    };
                    drop(bind9);
                    if let Err(e) = write_result {
                        save_error = Some(e.to_string());
                    }
                }
            }
        }
        Err(e) => {
            save_error = Some(e);
        }
    }

    let mut context = Context::new();
    context.insert(
        "title",
        &format!("{}: {}", t.get("zones_title").unwrap(), zone_name),
    );
    context.insert("t", &t);

    match save_error {
        None => {
            let mut message = apply_named_conf(&data, t).await;
            if records_changed {
                message = format!("{}{}", message, t.get("msg_records_updated").unwrap());
            }
            context.insert("message", &message);
        }
        Some(e) => {
            error!("Failed to save zone {}: {}", zone_name, e);
            context.insert("error", &format!("{}: {}", t.get("error").unwrap(), e));
        }
    }

    let (zone, records) = build_zone_context(&data, &zone_name).await;
    context.insert("zone", &zone);
    context.insert("records", &records);
    context.insert("views", &data.db.get_views());

    let rendered = data.tera.render("zones/edit.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 服务控制
#[derive(Deserialize)]
struct ServiceControlForm {
    action: String,
}

#[post("/service/control")]
async fn service_control(
    data: web::Data<AppData>,
    _session: Session,
    form: web::Form<ServiceControlForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let bind9 = data.bind9_manager.read();
    let result = match form.action.as_str() {
        "start" => bind9.start().await,
        "stop" => bind9.stop().await,
        "restart" => bind9.restart().await,
        "reload" => bind9.reload().await,
        _ => Err(anyhow::anyhow!("Unknown action: {}", form.action)),
    };

    let bind9_status = bind9.get_status().await.unwrap_or_default();
    drop(bind9);

    let mut context = Context::new();
    context.insert("title", t.get("home_title").unwrap());
    context.insert("status", &bind9_status);
    context.insert("t", &t);

    match result {
        Ok(_) => {
            context.insert(
                "message",
                &format!("{}: {}", t.get("success").unwrap(), form.action),
            );
        }
        Err(e) => {
            error!("Service control error: {}", e);
            context.insert("error", &format!("{}: {}", t.get("error").unwrap(), e));
        }
    }

    let rendered = data.tera.render("index.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// ---------- 用户管理 ----------

#[get("/users")]
async fn users_list(
    data: web::Data<AppData>,
    session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    require_admin(&data, &session).await?;
    let users = data.db.list_users();

    let mut context = Context::new();
    context.insert("title", t.get("users_title").unwrap());
    context.insert("users", &users);
    context.insert("t", &t);

    let rendered = data.tera.render("users/list.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

#[get("/users/create")]
async fn user_create_form(
    data: web::Data<AppData>,
    session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    require_admin(&data, &session).await?;

    let mut context = Context::new();
    context.insert("title", t.get("create_user_title").unwrap());
    context.insert("action", "/users/create");
    context.insert("t", &t);

    let rendered = data.tera.render("users/form.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

#[derive(Deserialize)]
struct CreateUserForm {
    username: String,
    password: String,
    is_admin: Option<String>,
}

#[post("/users/create")]
async fn user_create(
    data: web::Data<AppData>,
    session: Session,
    form: web::Form<CreateUserForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    require_admin(&data, &session).await?;

    if form.password.len() < 8 {
        return render_user_form_error(
            &data,
            t,
            "create_user_title",
            "/users/create".to_string(),
            "Password must be at least 8 characters long".to_string(),
            Some(form.username.clone()),
            None,
        )
        .await;
    }

    // bcrypt 哈希在单独线程中执行
    let password = form.password.clone();
    let password_hash = match task::spawn_blocking(move || hash(&password, DEFAULT_COST)).await {
        Ok(Ok(h)) => h,
        _ => {
            return render_user_form_error(
                &data,
                t,
                "create_user_title",
                "/users/create".to_string(),
                "Failed to hash password".to_string(),
                Some(form.username.clone()),
                None,
            )
            .await;
        }
    };

    let result = data.db.insert_user(
        &Uuid::new_v4().to_string(),
        &form.username,
        &password_hash,
        form.is_admin.is_some(),
    );

    match result {
        Ok(_) => Ok(HttpResponse::Found()
            .append_header(("Location", "/users"))
            .finish()),
        Err(e) => {
            render_user_form_error(
                &data,
                t,
                "create_user_title",
                "/users/create".to_string(),
                e,
                Some(form.username.clone()),
                None,
            )
            .await
        }
    }
}

// 渲染用户表单错误（创建/编辑共用）
async fn render_user_form_error(
    data: &web::Data<AppData>,
    t: &std::collections::HashMap<&'static str, &'static str>,
    title_key: &str,
    action: String,
    error: String,
    username: Option<String>,
    user: Option<User>,
) -> Result<HttpResponse, ActixError> {
    let mut context = Context::new();
    context.insert("title", t.get(title_key).unwrap());
    context.insert("action", &action);
    context.insert("error", &error);
    if let Some(name) = username {
        context.insert("username", &name);
    }
    if let Some(user) = user {
        context.insert("user", &user);
    }
    context.insert("t", t);

    let rendered = data.tera.render("users/form.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

#[get("/users/{id}/edit")]
async fn user_edit_form(
    data: web::Data<AppData>,
    session: Session,
    path: web::Path<String>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    require_admin(&data, &session).await?;

    let user_id = path.into_inner();
    let user = data.db.get_user_by_id(&user_id).ok_or_else(|| {
        ActixError::from(actix_web::error::ErrorNotFound(
            t.get("user_not_found").unwrap(),
        ))
    })?;

    let mut context = Context::new();
    context.insert("title", t.get("edit_user_title").unwrap());
    context.insert("action", &format!("/users/{}/update", user_id));
    context.insert("user", &user);
    context.insert("t", &t);

    let rendered = data.tera.render("users/form.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        ActixError::from(actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        ))
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

#[derive(Deserialize)]
struct UpdateUserForm {
    password: Option<String>,
    is_admin: Option<String>,
}

#[post("/users/{id}/update")]
async fn user_update(
    data: web::Data<AppData>,
    session: Session,
    path: web::Path<String>,
    form: web::Form<UpdateUserForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let user_id = path.into_inner();
    let current_user = require_admin(&data, &session).await?;

    // 不允许修改自己的管理员权限
    if current_user.id == user_id && form.is_admin.is_none() {
        return Ok(HttpResponse::BadRequest().body("Cannot remove admin status from yourself"));
    }

    // 密码哈希（如果提供）
    let new_hash = match form.password.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(password) => {
            if password.len() < 8 {
                return render_user_form_error(
                    &data,
                    t,
                    "edit_user_title",
                    format!("/users/{}/update", user_id),
                    "Password must be at least 8 characters long".to_string(),
                    None,
                    data.db.get_user_by_id(&user_id),
                )
                .await;
            }
            let password = password.to_string();
            match task::spawn_blocking(move || hash(&password, DEFAULT_COST)).await {
                Ok(Ok(h)) => Some(h),
                _ => {
                    return render_user_form_error(
                        &data,
                        t,
                        "edit_user_title",
                        format!("/users/{}/update", user_id),
                        "Failed to hash password".to_string(),
                        None,
                        data.db.get_user_by_id(&user_id),
                    )
                    .await;
                }
            }
        }
        None => None,
    };

    let is_admin = form.is_admin.clone().map(|_| true).or_else(|| Some(false));

    match data.db.update_user(&user_id, new_hash.as_deref(), is_admin) {
        Ok(_) => Ok(HttpResponse::Found()
            .append_header(("Location", "/users"))
            .finish()),
        Err(e) => {
            render_user_form_error(
                &data,
                t,
                "edit_user_title",
                format!("/users/{}/update", user_id),
                e,
                None,
                data.db.get_user_by_id(&user_id),
            )
            .await
        }
    }
}

#[get("/users/{id}/delete")]
async fn user_delete(
    data: web::Data<AppData>,
    session: Session,
    path: web::Path<String>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let current_user = require_admin(&data, &session).await?;

    let user_id = path.into_inner();
    if current_user.id == user_id {
        let users = data.db.list_users();

        let mut context = Context::new();
        context.insert("title", t.get("users_title").unwrap());
        context.insert("users", &users);
        context.insert("error", t.get("cannot_delete_self").unwrap());
        context.insert("t", &t);

        let rendered = data.tera.render("users/list.html", &context).map_err(|e| {
            error!("Template error: {}", e);
            ActixError::from(actix_web::error::ErrorInternalServerError(
                "Template rendering error",
            ))
        })?;

        return Ok(HttpResponse::Ok().body(rendered));
    }

    match data.db.delete_user(&user_id) {
        Ok(_) => Ok(HttpResponse::Found()
            .append_header(("Location", "/users"))
            .finish()),
        Err(e) => {
            let users = data.db.list_users();

            let mut context = Context::new();
            context.insert("title", t.get("users_title").unwrap());
            context.insert("users", &users);
            context.insert("error", &e);
            context.insert("t", &t);

            let rendered = data.tera.render("users/list.html", &context).map_err(|e| {
                error!("Template error: {}", e);
                ActixError::from(actix_web::error::ErrorInternalServerError(
                    "Template rendering error",
                ))
            })?;

            Ok(HttpResponse::Ok().body(rendered))
        }
    }
}

