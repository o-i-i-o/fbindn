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
    features,
    i18n::Language,
    logs,
};

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &target)?;
        } else if ty.is_file() {
            std::fs::copy(entry.path(), &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn now_stamp() -> String {
    format!("{}", now_secs())
}

// 按 i18n 模板格式化用户提示（支持多个 {} 占位符）
fn fmt_msg(
    t: &std::collections::HashMap<&'static str, &'static str>,
    key: &str,
    args: &[&str],
) -> String {
    let mut s = (*t.get(key).unwrap_or(&key)).to_string();
    for a in args {
        s = s.replacen("{}", a, 1);
    }
    s
}

fn data_dir_from_config(config: &Config) -> std::path::PathBuf {
    let p = config.get_storage_path();
    std::path::Path::new(&p)
        .parent()
        .unwrap_or_else(|| std::path::Path::new("data"))
        .to_path_buf()
}

fn keys_dir_from_config(config: &Config) -> std::path::PathBuf {
    data_dir_from_config(config).join("keys")
}

fn dnssec_dir_from_config(config: &Config) -> std::path::PathBuf {
    keys_dir_from_config(config).join("dnssec")
}

/// 探测 named.stats 路径（优先 options 中 statistics-file，其次 BIND 默认位置）
fn stats_file_path(db: &Db) -> std::path::PathBuf {
    if let Some(cfg) = db.get_option("statistics_file").map(|s| s.trim().to_string()) {
        if !cfg.is_empty() {
            let p = std::path::PathBuf::from(&cfg);
            if p.is_absolute() {
                return p;
            }
            return std::path::PathBuf::from("/var/cache/bind").join(p);
        }
    }
    for candidate in &[
        "/var/cache/bind/named.stats",
        "/var/log/named/named.stats",
        "/var/lib/bind/named.stats",
    ] {
        if std::path::Path::new(candidate).exists() {
            return std::path::PathBuf::from(candidate);
        }
    }
    std::path::PathBuf::from("/var/cache/bind/named.stats")
}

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
        actix_web::error::ErrorUnauthorized("Not authenticated")
    })?;

    data.db
        .get_user_by_username(&username)
        .ok_or_else(|| actix_web::error::ErrorUnauthorized("User not found"))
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

// 判断是否为需要审计的管理操作请求，并返回 (action_code, detail)
fn audit_action_for(method: &str, path: &str) -> Option<(String, String)> {
    if path.starts_with("/static") || path.starts_with("/logs/stream") || path.starts_with("/api/logs") {
        return None;
    }
    let is_write = method != "GET" && method != "HEAD" && method != "OPTIONS";
    let mutating_get = matches!(path, "/logout" | "/config/check" | "/backup/export")
        || (path.starts_with("/zones/")
            && (path.ends_with("/delete") || path.ends_with("/check")));
    if !is_write && !mutating_get {
        return None;
    }

    let seg_after_zones = || {
        path.strip_prefix("/zones/")
            .and_then(|rest| rest.split('/').next())
            .filter(|s| !s.is_empty() && *s != "create")
            .unwrap_or("")
    };

    if path == "/authenticate" || path.starts_with("/login") {
        return Some(("login".to_string(), String::new()));
    }
    if path == "/logout" {
        return Some(("logout".to_string(), String::new()));
    }
    if path.starts_with("/options/save") {
        return Some(("options_save".to_string(), String::new()));
    }
    if path.starts_with("/logging/save") {
        return Some(("logging_save".to_string(), String::new()));
    }
    if path == "/zones/create" {
        return Some(("zone_create".to_string(), String::new()));
    }
    if path.starts_with("/zones/") && path.ends_with("/delete") {
        return Some(("zone_delete".to_string(), seg_after_zones().to_string()));
    }
    if path.starts_with("/zones/") && path.ends_with("/save") {
        return Some(("zone_save".to_string(), seg_after_zones().to_string()));
    }
    if path.starts_with("/zones/") && path.ends_with("/check") {
        return Some(("zone_check".to_string(), seg_after_zones().to_string()));
    }
    if path == "/config/check" {
        return Some(("config_check".to_string(), String::new()));
    }
    if path.starts_with("/tools/rndc") {
        return Some(("rndc".to_string(), path.to_string()));
    }
    if path.starts_with("/service/control") {
        return Some(("service".to_string(), String::new()));
    }
    if path.starts_with("/stats/refresh") {
        return Some(("stats_refresh".to_string(), String::new()));
    }
    if path.starts_with("/keys/tsig/create") {
        return Some(("tsig_create".to_string(), String::new()));
    }
    if path.starts_with("/keys/tsig/delete") {
        return Some(("tsig_delete".to_string(), String::new()));
    }
    if path.starts_with("/keys/dnssec/create") {
        return Some(("dnssec_create".to_string(), String::new()));
    }
    if path.starts_with("/keys/dnssec/delete") {
        return Some(("dnssec_delete".to_string(), String::new()));
    }
    if path.starts_with("/backup/import") {
        return Some(("backup_import".to_string(), String::new()));
    }
    if path.starts_with("/backup/export") {
        return Some(("backup_export".to_string(), String::new()));
    }
    if path.starts_with("/logs/querylog") {
        return Some(("querylog".to_string(), String::new()));
    }
    if path.starts_with("/users") {
        return Some(("users".to_string(), path.to_string()));
    }
    Some(("other".to_string(), path.to_string()))
}

// 管理操作审计中间件：记录写操作与关键变更型 GET 请求
pub async fn audit_middleware<B: MessageBody + 'static>(
    req: ServiceRequest,
    next: middleware::Next<B>,
) -> Result<ServiceResponse<B>, ActixError> {
    let method = req.method().as_str().to_string();
    let path = req.path().to_string();
    let audit_info = audit_action_for(&method, &path);
    let ip = req
        .connection_info()
        .realip_remote_addr()
        .unwrap_or("-")
        .to_string();
    let session = req.get_session();
    let user_before = session.get::<String>("username").ok().flatten();
    let db = req.app_data::<web::Data<AppData>>().map(|d| d.db.clone());

    let res = next.call(req).await;

    if let (Some((action, detail)), Some(db)) = (audit_info, db) {
        if let Ok(resp) = &res {
            let http_status = resp.status().as_u16() as i32;
            let user_after = resp
                .request()
                .get_session()
                .get::<String>("username")
                .ok()
                .flatten();
            let username = user_after
                .clone()
                .or(user_before)
                .unwrap_or_else(|| "-".to_string());
            let login_ok = !(path == "/authenticate" && user_after.is_none());
            let success = http_status < 400 && login_ok;
            if let Err(e) = db.insert_audit_log(&db::AuditLogInput {
                username: &username,
                action: &action,
                detail: &detail,
                method: &method,
                path: &path,
                status: http_status,
                ip: &ip,
                success,
            }) {
                error!("Failed to write audit log: {}", e);
            }
        }
    }

    res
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
            .wrap(middleware::from_fn(audit_middleware))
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
                    .service(rndc_view)
                    .service(rndc_exec)
                    .service(axfr_view)
                    .service(stats_view)
                    .service(stats_refresh)
                    .service(keys_view)
                    .service(tsig_create)
                    .service(tsig_delete)
                    .service(tsig_conf_download)
                    .service(dnssec_create)
                    .service(dnssec_delete)
                    .service(backup_view)
                    .service(backup_export)
                    .service(backup_import)
                    .service(backup_download)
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
                    .service(logs_api)
                    .service(logs_stream)
                    .service(querylog_toggle)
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
    let bind9 = data.bind9_manager.read().clone();
    let set = data.db.generate_config_set(bind9.zones_path());
    if let Err(e) = bind9.write_config_set(&set).await {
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
    let bind9 = data.bind9_manager.read().clone();
    let bind9_status = bind9.get_status().await.unwrap_or_default();
    context.insert("status", &bind9_status);

    let rendered = data.tera.render("index.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
            actix_web::error::ErrorInternalServerError(
                "Template rendering error",
            )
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

    let bind9 = data.bind9_manager.read().clone();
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

fn options_context(
    data: &web::Data<AppData>,
    lang: Language,
    message: Option<&str>,
) -> Context {
    let t = lang.get_translations();
    let zh = lang == Language::Chinese;
    use super::options_spec::Kind;
    let mut categories: Vec<serde_json::Value> = Vec::new();
    for cat in super::options_spec::CATEGORIES {
        let mut fields = Vec::new();
        for spec in super::options_spec::SPECS.iter().filter(|s| s.cat == cat.id) {
            let choices: Vec<String> = if spec.kind == Kind::Bool {
                vec!["yes".to_string(), "no".to_string()]
            } else {
                super::options_spec::choices_for(spec.key)
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            };
            let label = match spec.key {
                "listen_port" => "listen-on port",
                "forward_only" => "forward",
                _ => spec.directive,
            };
            let kind = match spec.kind {
                Kind::Acl | Kind::AclPort => "acl",
                Kind::Port => "port",
                Kind::ForwardMode => "forward",
                Kind::Bool => "bool",
                Kind::Choice => "choice",
                Kind::Text => "text",
                Kind::Quoted => "text",
                Kind::Block => "block",
            };
            fields.push(serde_json::json!({
                "key": spec.key,
                "label": label,
                "desc": if zh { spec.desc_zh } else { spec.desc_en },
                "placeholder": spec.placeholder,
                "kind": kind,
                "value": data.db.get_option(spec.key).unwrap_or_default(),
                "choices": choices,
            }));
        }
        categories.push(serde_json::json!({
            "id": cat.id,
            "title": if zh { cat.zh } else { cat.en },
            "open": cat.open,
            "fields": fields,
        }));
    }
    let mut context = Context::new();
    context.insert("title", t.get("options_title").unwrap());
    context.insert("t", t);
    context.insert("categories", &categories);
    context.insert("acls", &data.db.get_acls());
    context.insert("views", &data.db.get_views());
    if let Some(m) = message {
        context.insert("message", m);
    }
    context
}

#[get("/options")]
async fn options_view(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let context = options_context(&data, lang, None);
    let rendered = data.tera.render("options.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })?;
    Ok(HttpResponse::Ok().body(rendered))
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
    #[serde(default)]
    match_destinations: String,
    #[serde(default)]
    match_recursive_only: String,
    #[serde(default)]
    options: String,
}

#[post("/options/save")]
async fn options_save(
    data: web::Data<AppData>,
    _session: Session,
    form: web::Form<std::collections::HashMap<String, String>>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let mut input = form.into_inner();
    let acl_data = input.remove("acl_data");
    let view_data = input.remove("view_data");
    let kv: Vec<(String, String)> = input.into_iter().collect();

    let mut message = if let Err(e) = data.db.set_options(&kv) {
        error!("Failed to save options: {}", e);
        format!("{}: {}", t.get("error").unwrap(), e)
    } else {
        // 保存 ACL 定义（如果提供）
        match acl_data.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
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
        if let Some(json) = view_data.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            match serde_json::from_str::<Vec<ViewInput>>(json) {
                Ok(items) => {
                    let views: Vec<DnsView> = items
                        .into_iter()
                        .map(|v| DnsView {
                            name: v.name,
                            match_clients: v.match_clients,
                            match_destinations: v.match_destinations,
                            match_recursive_only: v.match_recursive_only,
                            options: v.options,
                        })
                        .collect();
                    if let Err(e) = data.db.set_views(&views) {
                        message = format!("{}: {}", t.get("error").unwrap(), e);
                    }
                }
                Err(e) => {
                    message = format!("{}: {} {}", t.get("error").unwrap(), t.get("msg_view_parse_fail").unwrap(), e);
                }
            }
        }
    }

    // 全部保存成功后统一生成 named.conf 并尝试 reload
    if message.is_empty() {
        message = apply_named_conf(&data, t).await;
    }

    // 保存后检查配置语法
    let bind9 = data.bind9_manager.read().clone();
    if let Err(e) = bind9.check_config().await {
        message = format!("{}{}", message, fmt_msg(t, "msg_check_warning", &[&e.to_string()]));
    }

    let context = options_context(&data, lang, Some(&message));

    let rendered = data.tera.render("options.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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

    let bind9 = data.bind9_manager.read().clone();
    if let Err(e) = bind9.check_config().await {
        message = format!("{}{}", message, fmt_msg(t, "msg_check_warning", &[&e.to_string()]));
    }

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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        let bind9 = data.bind9_manager.read().clone();
        let result = bind9
            .dig(
                query.server.as_deref().unwrap_or(""),
                name,
                query.rtype.as_deref().unwrap_or("A"),
                query.short.as_deref() == Some("on"),
            )
            .await;

        match result {
            Ok(output) => context.insert("result", &output),
            Err(e) => context.insert("error", &e.to_string()),
        };
    }

    let rendered = data.tera.render("tools/dig.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// ---------- rndc 运维控制台 ----------

#[get("/tools/rndc")]
async fn rndc_view(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let mut context = Context::new();
    context.insert("title", t.get("rndc_title").unwrap());
    context.insert("t", &t);
    // 默认展示 rndc status
    let bind9 = data.bind9_manager.read().clone();
    let result = bind9.rndc(&["status".to_string()]).await;
    match result {
        Ok(out) => context.insert("result", &out),
        Err(e) => context.insert("error", &e.to_string()),
    };

    let rendered = data.tera.render("tools/rndc.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })?;
    Ok(HttpResponse::Ok().body(rendered))
}

#[derive(Deserialize)]
struct RndcForm {
    command: String,
    arg: Option<String>,
}

#[post("/tools/rndc/exec")]
async fn rndc_exec(
    data: web::Data<AppData>,
    _session: Session,
    form: web::Form<RndcForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let mut args = vec![form.command.trim().to_string()];
    if let Some(arg) = form.arg.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        // 允许空格分隔的多个 token（如 flushname example.com view）
        for token in arg.split_whitespace() {
            args.push(token.to_string());
        }
    }

    let bind9 = data.bind9_manager.read().clone();
    let result = bind9.rndc(&args).await;

    let mut context = Context::new();
    context.insert("title", t.get("rndc_title").unwrap());
    context.insert("t", &t);
    context.insert("command", &form.command);
    context.insert("arg", &form.arg);
    match result {
        Ok(out) => context.insert("result", &out),
        Err(e) => context.insert("error", &e.to_string()),
    };

    let rendered = data.tera.render("tools/rndc.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })?;
    Ok(HttpResponse::Ok().body(rendered))
}

// ---------- statistics-file 统计可视化 ----------

fn render_stats_page(
    data: &web::Data<AppData>,
    t: &std::collections::HashMap<&'static str, &'static str>,
    message: Option<&str>,
    error: Option<&str>,
) -> Result<String, ActixError> {
    let path = stats_file_path(&data.db);
    let content = std::fs::read_to_string(&path).unwrap_or_default();
    let parsed = features::parse_named_stats(&content);
    let incoming_requests = features::stat_values(&parsed, "Incoming Requests");
    let incoming_queries = features::stat_values(&parsed, "Incoming Queries");
    let outgoing_rcodes = features::stat_values(&parsed, "Outgoing Rcodes");
    let name_server = features::stat_values(&parsed, "Name Server Statistics");
    let resolver = features::stat_values(&parsed, "Resolver Statistics");

    let sum = |items: &[features::StatItem], label: &str| -> u64 {
        items
            .iter()
            .find(|i| i.label.eq_ignore_ascii_case(label))
            .map(|i| i.value)
            .unwrap_or(0)
    };
    let total_queries = sum(&incoming_requests, "QUERY");
    let servfail = sum(&outgoing_rcodes, "SERVFAIL");
    let responses = sum(&name_server, "responses sent");
    let recursion = sum(&name_server, "queries caused recursion");

    let mut context = Context::new();
    context.insert("title", t.get("stats_title").unwrap());
    context.insert("t", t);
    context.insert("stats_path", &path.to_string_lossy());
    context.insert("dump_time", &parsed.timestamp.unwrap_or(0));
    context.insert("has_data", &!content.is_empty());
    context.insert("total_queries", &total_queries);
    context.insert("servfail", &servfail);
    context.insert("responses", &responses);
    context.insert("recursion", &recursion);
    context.insert("incoming_queries_json", &serde_json::to_string(&incoming_queries).unwrap_or_default());
    context.insert("outgoing_rcodes_json", &serde_json::to_string(&outgoing_rcodes).unwrap_or_default());
    context.insert("name_server_json", &serde_json::to_string(&name_server).unwrap_or_default());
    context.insert("resolver_json", &serde_json::to_string(&resolver).unwrap_or_default());
    context.insert("sections", &parsed.sections);
    context.insert("raw", &parsed.raw);
    if let Some(m) = message {
        context.insert("message", m);
    }
    if let Some(e) = error {
        context.insert("error", e);
    }

    data.tera.render("stats.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })
}

#[get("/stats")]
async fn stats_view(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let html = render_stats_page(&data, t, None, None)?;
    Ok(HttpResponse::Ok().body(html))
}

#[post("/stats/refresh")]
async fn stats_refresh(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let bind9 = data.bind9_manager.read().clone();
    let result = bind9.rndc(&["stats".to_string()]).await;
    let (msg, err) = match result {
        Ok(_) => (Some(fmt_msg(t, "msg_stats_refreshed", &[])), None),
        Err(e) => (None, Some(fmt_msg(t, "msg_stats_refresh_fail", &[&e.to_string()]))),
    };
    let html = render_stats_page(&data, t, msg.as_deref(), err.as_deref())?;
    Ok(HttpResponse::Ok().body(html))
}

// ---------- TSIG / DNSSEC 密钥管理 ----------

fn render_keys_page(
    data: &web::Data<AppData>,
    t: &std::collections::HashMap<&'static str, &'static str>,
    message: Option<&str>,
    error: Option<&str>,
) -> Result<String, ActixError> {
    let tsig_keys = data.db.list_tsig_keys();
    let dnssec_keys = features::list_dnssec_keys(&dnssec_dir_from_config(&data.config));
    let tsig_conf = features::render_tsig_conf(&tsig_keys);
    // 同步落盘 TSIG 密钥文件（权限 0600），供生成的 named.conf include
    let keys_dir = keys_dir_from_config(&data.config);
    if let Err(e) = std::fs::create_dir_all(&keys_dir) {
        warn!("Failed to create keys directory {}: {}", keys_dir.display(), e);
    }
    let conf_path = keys_dir.join("tsig-keys.conf");
    if tsig_keys.is_empty() {
        if conf_path.exists() {
            if let Err(e) = std::fs::remove_file(&conf_path) {
                warn!("Failed to remove stale TSIG config {}: {}", conf_path.display(), e);
            }
        }
    } else {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::write(&conf_path, &tsig_conf) {
            warn!("Failed to write TSIG config {}: {}", conf_path.display(), e);
        } else if let Err(e) = std::fs::set_permissions(&conf_path, std::fs::Permissions::from_mode(0o600)) {
            warn!("Failed to set TSIG config permissions {}: {}", conf_path.display(), e);
        }
    }
    let mut context = Context::new();
    context.insert("title", t.get("keys_title").unwrap());
    context.insert("t", t);
    context.insert("tsig_keys", &tsig_keys);
    context.insert("dnssec_keys", &dnssec_keys);
    context.insert("tsig_conf", &tsig_conf);
    if let Some(m) = message {
        context.insert("message", m);
    }
    if let Some(e) = error {
        context.insert("error", e);
    }
    data.tera.render("keys.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })
}

#[get("/keys")]
async fn keys_view(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    Ok(HttpResponse::Ok().body(render_keys_page(&data, t, None, None)?))
}

#[derive(Deserialize)]
struct TsigCreateForm {
    name: String,
    algorithm: String,
}

#[post("/keys/tsig/create")]
async fn tsig_create(
    data: web::Data<AppData>,
    session: Session,
    form: web::Form<TsigCreateForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    require_admin(&data, &session).await?;
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let (msg, err) = match features::generate_tsig_key(&form.name, &form.algorithm).await {
        Ok((name, algo, secret)) => {
            let ts = now_stamp();
            match data.db.add_tsig_key(&name, &algo, &secret, &ts) {
                Ok(_) => (Some(fmt_msg(t, "msg_tsig_created", &[&name])), None),
                Err(e) => (None, Some(e)),
            }
        }
        Err(e) => (None, Some(e.to_string())),
    };
    let html = render_keys_page(&data, t, msg.as_deref(), err.as_deref())?;
    if err.is_none() {
        apply_named_conf(&data, t).await;
    }
    Ok(HttpResponse::Ok().body(html))
}

#[derive(Deserialize)]
struct KeyDeleteForm {
    name: String,
}

#[post("/keys/tsig/delete")]
async fn tsig_delete(
    data: web::Data<AppData>,
    session: Session,
    form: web::Form<KeyDeleteForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    require_admin(&data, &session).await?;
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let (msg, err) = match data.db.delete_tsig_key(form.name.trim()) {
        Ok(_) => (Some(fmt_msg(t, "msg_tsig_deleted", &[form.name.trim()])), None),
        Err(e) => (None, Some(e)),
    };
    let html = render_keys_page(&data, t, msg.as_deref(), err.as_deref())?;
    if err.is_none() {
        apply_named_conf(&data, t).await;
    }
    Ok(HttpResponse::Ok().body(html))
}

#[get("/keys/tsig/conf")]
async fn tsig_conf_download(
    data: web::Data<AppData>,
    _session: Session,
) -> Result<impl Responder, ActixError> {
    let conf = features::render_tsig_conf(&data.db.list_tsig_keys());
    Ok(HttpResponse::Ok()
        .content_type("text/plain; charset=utf-8")
        .append_header((
            "Content-Disposition",
            "attachment; filename=\"tsig-keys.conf\"",
        ))
        .body(conf))
}

#[derive(Deserialize)]
struct DnssecCreateForm {
    zone: String,
    algorithm: String,
    ksk: Option<String>,
}

#[post("/keys/dnssec/create")]
async fn dnssec_create(
    data: web::Data<AppData>,
    session: Session,
    form: web::Form<DnssecCreateForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    require_admin(&data, &session).await?;
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let dir = dnssec_dir_from_config(&data.config);
    let result = features::generate_dnssec_key(
        &dir,
        &form.zone,
        &form.algorithm,
        form.ksk.as_deref() == Some("on"),
    )
    .await;
    let (msg, err) = match result {
        Ok(base) => (Some(fmt_msg(t, "msg_dnssec_created", &[&base])), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let html = render_keys_page(&data, t, msg.as_deref(), err.as_deref())?;
    if err.is_none() {
        apply_named_conf(&data, t).await;
    }
    Ok(HttpResponse::Ok().body(html))
}

#[derive(Deserialize)]
struct DnssecDeleteForm {
    filename: String,
}

#[post("/keys/dnssec/delete")]
async fn dnssec_delete(
    data: web::Data<AppData>,
    session: Session,
    form: web::Form<DnssecDeleteForm>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    require_admin(&data, &session).await?;
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let dir = dnssec_dir_from_config(&data.config);
    let (msg, err) = match features::delete_dnssec_key(&dir, &form.filename) {
        Ok(_) => (Some(fmt_msg(t, "msg_dnssec_deleted", &[&form.filename])), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let html = render_keys_page(&data, t, msg.as_deref(), err.as_deref())?;
    if err.is_none() {
        apply_named_conf(&data, t).await;
    }
    Ok(HttpResponse::Ok().body(html))
}

// ---------- 配置导入导出 ----------

fn render_backup_page(
    data: &web::Data<AppData>,
    t: &std::collections::HashMap<&'static str, &'static str>,
    message: Option<&str>,
    error: Option<&str>,
) -> Result<String, ActixError> {
    let mut context = Context::new();
    context.insert("title", t.get("backup_title").unwrap());
    context.insert("t", t);
    let backups_dir = data_dir_from_config(&data.config).join("backups");
    let mut backups: Vec<serde_json::Value> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&backups_dir) {
        for e in entries.flatten() {
            if let Some(name) = e.file_name().to_str() {
                if name.ends_with(".tar.gz") {
                    let meta = e.metadata().ok();
                    backups.push(serde_json::json!({
                        "name": name,
                        "size": meta.as_ref().map(|m| m.len()).unwrap_or(0),
                        "mtime": meta
                            .and_then(|m| m.modified().ok())
                            .and_then(|s| s.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0),
                    }));
                }
            }
        }
    }
    backups.sort_by(|a, b| b["mtime"].as_u64().cmp(&a["mtime"].as_u64()));
    context.insert("backups", &backups);
    if let Some(m) = message {
        context.insert("message", m);
    }
    if let Some(e) = error {
        context.insert("error", e);
    }
    data.tera.render("backup.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })
}

#[get("/backup")]
async fn backup_view(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    Ok(HttpResponse::Ok().body(render_backup_page(&data, t, None, None)?))
}

#[get("/backup/export")]
async fn backup_export(
    data: web::Data<AppData>,
    _session: Session,
) -> Result<impl Responder, ActixError> {
    if let Err(e) = data.db.checkpoint_wal() {
        warn!("Failed to checkpoint WAL before export: {}", e);
    }
    let data_dir = data_dir_from_config(&data.config);
    let stamp = chrono_stamp();
    let filename = format!("fbindn-config-{}.tar.gz", stamp);
    let out_path = std::env::temp_dir().join(format!("fbindn-export-{}-{}.tar.gz", now_secs(), Uuid::new_v4()));
    if let Err(e) = features::export_archive(&data_dir, &out_path) {
        error!("Export failed: {}", e);
        return Err(actix_web::error::ErrorInternalServerError(
            format!("Export failed: {}", e),
        ));
    }
    let bytes = match std::fs::read(&out_path) {
        Ok(b) => b,
        Err(e) => {
            return Err(actix_web::error::ErrorInternalServerError(
                format!("Read archive failed: {}", e),
            ))
        }
    };
    if let Err(e) = std::fs::remove_file(&out_path) {
        warn!("Failed to remove temporary export archive: {}", e);
    }
    Ok(HttpResponse::Ok()
        .content_type("application/gzip")
        .append_header((
            "Content-Disposition",
            format!("attachment; filename=\"{}\"", features::safe_download_name(&filename)),
        ))
        .body(bytes))
}

fn chrono_stamp() -> String {
    // 使用 UTC epoch 计算 YYYYMMDD-HHMMSS，避免额外时间库依赖
    let secs = now_secs();
    let days = secs / 86400;
    let rem = secs % 86400;
    let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // 从 1970-01-01 起算年月日
    let mut year = 1970i64;
    let mut d = days as i64;
    loop {
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let ydays = if leap { 366 } else { 365 };
        if d < ydays {
            break;
        }
        d -= ydays;
        year += 1;
    }
    let month_lens = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let mut month = 1;
    for (i, &len) in month_lens.iter().enumerate() {
        let ml = if i == 1 && leap { len + 1 } else { len };
        if d < ml as i64 {
            break;
        }
        d -= ml as i64;
        month += 1;
    }
    format!("{:04}{:02}{:02}-{:02}{:02}{:02}", year, month, d + 1, hour, min, sec)
}

const MAX_IMPORT_SIZE: usize = 50 * 1024 * 1024;

#[post("/backup/import")]
async fn backup_import(
    data: web::Data<AppData>,
    session: Session,
    mut payload: web::Payload,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    require_admin(&data, &session).await?;
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let mut body = Vec::new();
    while let Some(chunk) = payload.next().await {
        let chunk = chunk.map_err(|e| {
            actix_web::error::ErrorBadRequest(format!("Upload error: {}", e))
        })?;
        if body.len() + chunk.len() > MAX_IMPORT_SIZE {
            return Err(actix_web::error::ErrorPayloadTooLarge(
                "Import archive exceeds 50MB",
            ));
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        let empty_msg = fmt_msg(t, "msg_import_empty", &[]);
        return Ok(HttpResponse::Ok().body(render_backup_page(
            &data,
            t,
            None,
            Some(&empty_msg),
        )?));
    }

    let tmp = std::env::temp_dir().join(format!("fbindn-import-{}.tar.gz", Uuid::new_v4()));
    if let Err(e) = std::fs::write(&tmp, &body) {
        return Err(actix_web::error::ErrorInternalServerError(
            format!("Write temp file failed: {}", e),
        ));
    }
    let files = match features::validate_archive(&tmp) {
        Ok(f) => f,
        Err(e) => {
            if let Err(e) = std::fs::remove_file(&tmp) {
                warn!("Failed to remove temporary upload file: {}", e);
            }
            return Ok(HttpResponse::Ok().body(render_backup_page(
                &data,
                t,
                None,
                Some(&fmt_msg(t, "msg_import_validate_fail", &[&e.to_string()])),
            )?));
        }
    };

    let data_dir = data_dir_from_config(&data.config);
    let backups_dir = data_dir.join("backups");
    std::fs::create_dir_all(&backups_dir)
        .map_err(|e| actix_web::error::ErrorInternalServerError(format!("Create backups dir failed: {}", e)))?;
    let backup_path = backups_dir.join(format!("pre-import-{}.tar.gz", chrono_stamp()));
    let (msg, err) = match features::export_archive(&data_dir, &backup_path) {
        Ok(_) => {
            let stage = std::env::temp_dir().join(format!("fbindn-stage-{}", Uuid::new_v4()));
            let res = match features::extract_archive(&tmp, &stage) {
                Ok(_) => {
                    let db_res = if stage.join("webadmin.db").exists() {
                        data.db.restore_from(&stage.join("webadmin.db"))
                    } else {
                        Ok(())
                    };
                    match db_res {
                        Ok(_) => {
                            // 覆盖区域文件与密钥目录
                            for sub in &["conf", "zones", "keys"] {
                                let src = stage.join(sub);
                                if src.exists() {
                                    let dst = data_dir.join(sub);
                                    let remove_res = if dst.exists() {
                                        std::fs::remove_dir_all(&dst)
                                    } else {
                                        Ok(())
                                    };
                                    if let Err(e) = remove_res.and_then(|_| std::fs::create_dir_all(&dst)) {
                                        let msg_e = e.to_string();
                                        if let Err(re) = std::fs::remove_dir_all(&stage) {
                                            warn!("Failed to remove staging dir: {}", re);
                                        }
                                        return Ok(HttpResponse::Ok().body(render_backup_page(
                                            &data, t, None,
                                            Some(&fmt_msg(t, "msg_import_copy_fail", &[sub, &msg_e])),
                                        )?));
                                    }
                                    if let Err(e) = copy_dir_all(&src, &dst) {
                                        if let Err(re) = std::fs::remove_dir_all(&stage) {
                                            warn!("Failed to remove staging dir: {}", re);
                                        }
                                        return Ok(HttpResponse::Ok().body(render_backup_page(
                                            &data, t, None,
                                            Some(&fmt_msg(t, "msg_import_copy_fail", &[sub, &e.to_string()])),
                                        )?));
                                    }
                                }
                            }
                            if stage.join("named.conf").exists() {
                                if let Err(e) = std::fs::copy(
                                    stage.join("named.conf"),
                                    data_dir.join("named.conf"),
                                ) {
                                    warn!("Failed to restore named.conf: {}", e);
                                }
                            }
                            let bind9 = data.bind9_manager.read().clone();
                            if let Err(e) = bind9.reload().await {
                                warn!("Failed to reload BIND9 after import: {}", e);
                            }
                            (Some(fmt_msg(t, "msg_import_ok", &[&files.len().to_string(), &backup_path.display().to_string()])), None)
                        }
                        Err(e) => (None, Some(fmt_msg(t, "msg_import_db_fail", &[&e.to_string()]))),
                    }
                }
                Err(e) => (None, Some(fmt_msg(t, "msg_import_extract_fail", &[&e.to_string()]))),
            };
            if let Err(e) = std::fs::remove_dir_all(&stage) {
                warn!("Failed to remove staging dir: {}", e);
            }
            res
        }
        Err(e) => (None, Some(fmt_msg(t, "msg_import_backup_fail", &[&e.to_string()]))),
    };
    if let Err(e) = std::fs::remove_file(&tmp) {
        warn!("Failed to remove temporary upload file: {}", e);
    }
    Ok(HttpResponse::Ok().body(render_backup_page(&data, t, msg.as_deref(), err.as_deref())?))
}

#[get("/backup/download/{name}")]
async fn backup_download(
    data: web::Data<AppData>,
    _session: Session,
    name: web::Path<String>,
) -> Result<impl Responder, ActixError> {
    let safe = features::safe_download_name(&name);
    if safe != name.as_str() || !safe.ends_with(".tar.gz") {
        return Err(actix_web::error::ErrorNotFound("Not found"));
    }
    let path = data_dir_from_config(&data.config)
        .join("backups")
        .join(&safe);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => return Err(actix_web::error::ErrorNotFound("Not found")),
    };
    Ok(HttpResponse::Ok()
        .content_type("application/gzip")
        .append_header((
            "Content-Disposition",
            format!("attachment; filename=\"{}\"", safe),
        ))
        .body(bytes))
}

// ---------- AXFR 区域传送测试 ----------

#[derive(Deserialize)]
struct AxfrQuery {
    server: Option<String>,
    zone: Option<String>,
}

#[get("/tools/axfr")]
async fn axfr_view(
    data: web::Data<AppData>,
    _session: Session,
    query: web::Query<AxfrQuery>,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let server = query.server.clone().unwrap_or_else(|| "127.0.0.1".to_string());
    let zone = query.zone.clone().unwrap_or_default();

    let mut context = Context::new();
    context.insert("title", t.get("axfr_title").unwrap());
    context.insert("t", t);
    context.insert("server", &server);
    context.insert("zone", &zone);

    let z = zone.trim();
    if !z.is_empty() {
        let script = std::path::Path::new("static/axfr_query.py");
        let result = features::axfr_query(script, &server, z).await;
        match result {
            Ok(output) => context.insert("result", &output),
            Err(e) => context.insert("error", &e.to_string()),
        };
    }

    let rendered = data.tera.render("tools/axfr.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })?;
    Ok(HttpResponse::Ok().body(rendered))
}

// ---------- named.conf 查看/检查 ----------

fn config_context(
    data: &web::Data<AppData>,
    t: &std::collections::HashMap<&'static str, &'static str>,
    message: Option<&str>,
    error: Option<&str>,
) -> Context {
    let bind9 = data.bind9_manager.read().clone();
    let set = data.db.generate_config_set(bind9.zones_path());
    let fragments: Vec<serde_json::Value> = set
        .files
        .iter()
        .map(|(n, c)| serde_json::json!({ "name": n, "content": c }))
        .collect();
    let mut context = Context::new();
    context.insert("title", t.get("config_title").unwrap());
    context.insert("content", &set.main);
    context.insert("fragments", &fragments);
    context.insert("t", t);
    context.insert("config_hint", t.get("config_hint").unwrap());
    if let Some(m) = message {
        context.insert("message", m);
    }
    if let Some(e) = error {
        context.insert("error", e);
    }
    context
}

// 查看生成的配置文件（只读）
#[get("/config")]
async fn config_view(
    data: web::Data<AppData>,
    _session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let context = config_context(&data, t, None, None);
    let rendered = data.tera.render("config.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
    let bind9 = data.bind9_manager.read().clone();
    let result = bind9.check_config().await;
    let (msg, err) = match result {
        Ok(m) => (Some(m), None),
        Err(e) => (None, Some(format!("{}: {}", t.get("error").unwrap(), e))),
    };
    let context = config_context(&data, t, msg.as_deref(), err.as_deref());
    let rendered = data.tera.render("config.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })?;
    Ok(HttpResponse::Ok().body(rendered))
}

#[derive(Deserialize)]
struct LogsQuery {
    tab: Option<String>,
    src: Option<String>,
    lines: Option<usize>,
}

fn normalize_log_src(tab: &str, src: Option<&str>) -> String {
    match tab {
        "queries" => match src.unwrap_or("auto") {
            "file" => "file",
            "journal" => "journal",
            _ => "auto",
        }
        .to_string(),
        "runtime" => match src.unwrap_or("journal") {
            "file" => "file",
            _ => "journal",
        }
        .to_string(),
        "app" => "file".to_string(),
        _ => "db".to_string(),
    }
}

// 查看日志中心：分为程序日志（BIND9：解析记录 / 运行日志）和管理日志（fbindn：操作审计 / 运行日志）
#[get("/logs")]
async fn view_logs(
    data: web::Data<AppData>,
    session: Session,
    req: HttpRequest,
    query: web::Query<LogsQuery>,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();

    let tab = logs::valid_tab(query.tab.as_deref().unwrap_or("queries"));
    let group = if tab == "queries" || tab == "runtime" {
        "program"
    } else {
        "admin"
    };
    let src = normalize_log_src(tab, query.src.as_deref());
    let lines = query.lines.unwrap_or(200).clamp(50, 2000);

    let bind9 = data.bind9_manager.read().clone();
    let snapshot = logs::read_snapshot(
        &data.db,
        &bind9,
        &data.config.bind9.config_path,
        tab,
        &src,
        lines,
        t,
    )
    .await;

    let flash_msg = session.get::<String>("flash_msg").ok().flatten();
    if flash_msg.is_some() {
        session.remove("flash_msg");
    }

    let mut context = Context::new();
    context.insert("title", t.get("logs_title").unwrap());
    context.insert("t", &t);
    context.insert("tab", tab);
    context.insert("group", group);
    context.insert("src", &src);
    context.insert("lines", &lines);
    context.insert("snap", &snapshot);
    context.insert("flash_msg", &flash_msg);
    let queries_file = logs::resolve_queries_file(&data.db, &data.config.bind9.config_path);
    context.insert("queries_file", &queries_file);

    let rendered = data.tera.render("logs.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
    })?;

    Ok(HttpResponse::Ok().body(rendered))
}

// 日志 JSON 快照接口：用于手动刷新、自动刷新与来源切换
#[get("/api/logs")]
async fn logs_api(
    data: web::Data<AppData>,
    req: HttpRequest,
    query: web::Query<LogsQuery>,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let tab = logs::valid_tab(query.tab.as_deref().unwrap_or("queries"));
    let src = normalize_log_src(tab, query.src.as_deref());
    let lines = query.lines.unwrap_or(200).clamp(50, 2000);

    let bind9 = data.bind9_manager.read().clone();
    let snapshot = logs::read_snapshot(
        &data.db,
        &bind9,
        &data.config.bind9.config_path,
        tab,
        &src,
        lines,
        t,
    )
    .await;

    Ok(HttpResponse::Ok().json(snapshot))
}

// 切换 BIND9 查询日志开关（rndc querylog）
#[post("/logs/querylog/toggle")]
async fn querylog_toggle(
    data: web::Data<AppData>,
    session: Session,
    req: HttpRequest,
) -> Result<impl Responder, ActixError> {
    let lang = Language::from_request(&req);
    let t = lang.get_translations();
    let bind9 = data.bind9_manager.read().clone();
    let msg = match bind9.rndc(&["querylog".to_string()]).await {
        Ok(out) => {
            let on = out.to_lowercase().contains("now on");
            info!("rndc querylog toggled by admin: {}", out.trim());
            let state = if on {
                t.get("query_log_on").unwrap()
            } else {
                t.get("query_log_off").unwrap()
            };
            fmt_msg(t, "msg_querylog_toggled", &[state])
        }
        Err(e) => fmt_msg(t, "msg_querylog_failed", &[&e.to_string()]),
    };
    if let Err(e) = session.insert("flash_msg", msg) {
        warn!("Failed to store flash message in session: {}", e);
    }
    Ok(HttpResponse::Found()
        .append_header(("Location", "/logs?tab=queries"))
        .finish())
}

// 日志 SSE 实时推送（支持 ?tab=queries|runtime|app|audit & src=...）
#[get("/logs/stream")]
async fn logs_stream(
    data: web::Data<AppData>,
    req: HttpRequest,
    query: web::Query<LogsQuery>,
) -> Result<impl Responder, ActixError> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, BufReader};

    let tab = logs::valid_tab(query.tab.as_deref().unwrap_or("queries"));
    let src = normalize_log_src(tab, query.src.as_deref());
    let lang = Language::from_request(&req);
    let t: &'static std::collections::HashMap<&'static str, &'static str> = lang.get_translations();

    let source =
        logs::resolve_stream_source(&data.db, &data.config.bind9.config_path, tab, &src).await;

    let (tx, rx) = mpsc::channel::<Bytes>(64);

    match source {
        logs::StreamSource::File(log_file) => {
            tokio::spawn(async move {
                let mut offset = tokio::fs::metadata(&log_file)
                    .await
                    .map(|m| m.len())
                    .unwrap_or(0);
                let mut pending = String::new();
                let mut ping_count = 0u32;

                loop {
                    tokio::select! {
                        _ = tx.closed() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(900)) => {}
                    }

                    if let Ok(meta) = tokio::fs::metadata(&log_file).await {
                        let len = meta.len();
                        if len < offset {
                            offset = 0;
                        }
                        if len > offset {
                            let mut opened = tokio::fs::File::open(&log_file).await.ok();
                            if let Some(mut f) = opened.take() {
                                if f.seek(std::io::SeekFrom::Start(offset)).await.is_ok() {
                                    let mut buf = Vec::new();
                                    if f.read_to_end(&mut buf).await.is_ok() {
                                        offset = len;
                                        pending.push_str(&String::from_utf8_lossy(&buf));
                                    }
                                }
                            }
                        }
                    }

                    let mut out_lines: Vec<String> = Vec::new();
                    while let Some(nl) = pending.find('\n') {
                        let line: String = pending.drain(..=nl).collect();
                        let trimmed = line.trim_end_matches(['\n', '\r']);
                        if !trimmed.is_empty() {
                            out_lines.push(trimmed.to_string());
                        }
                    }
                    if pending.len() > 65536 {
                        out_lines.push(std::mem::take(&mut pending));
                    }
                    if !out_lines.is_empty() {
                        let payload = out_lines.join("\n");
                        if tx.send(logs::sse_frame(&payload)).await.is_err() {
                            break;
                        }
                        ping_count = 0;
                    }

                    ping_count += 1;
                    if ping_count >= 16 {
                        if tx.send(Bytes::from_static(b": ping\n\n")).await.is_err() {
                            break;
                        }
                        ping_count = 0;
                    }
                }
            });
        }
        logs::StreamSource::JournalQuery | logs::StreamSource::JournalRuntime => {
            let filter_query = matches!(source, logs::StreamSource::JournalQuery);
            tokio::spawn(async move {
                let mut heartbeat =
                    tokio::time::interval(std::time::Duration::from_secs(15));
                heartbeat.tick().await; // 跳过立即触发的第一次 tick

                if let Some(mut child) = logs::spawn_journal_follow() {
                    if let Some(stdout) = child.stdout.take() {
                        let mut lines = BufReader::new(stdout).lines();
                        loop {
                            tokio::select! {
                                _ = tx.closed() => break,
                                _ = heartbeat.tick() => {
                                    if tx.send(Bytes::from_static(b": ping\n\n")).await.is_err() {
                                        break;
                                    }
                                }
                                next = lines.next_line() => {
                                    match next {
                                        Ok(Some(line)) => {
                                            if line.is_empty() {
                                                continue;
                                            }
                                            if filter_query && !logs::is_query_line(&line) {
                                                continue;
                                            }
                                            if tx.send(logs::sse_frame(&line)).await.is_err() {
                                                break;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                            }
                        }
                    }
                    if let Err(e) = child.start_kill() {
                        warn!("Failed to kill journalctl follow process: {}", e);
                    }
                }
            });
        }
        logs::StreamSource::Audit => {
            let db = data.db.clone();
            tokio::spawn(async move {
                let mut last_id = db.max_audit_id();
                let mut ping_count = 0u32;
                loop {
                    tokio::select! {
                        _ = tx.closed() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(1500)) => {}
                    }
                    let rows = db.get_audit_logs_since(last_id, 200);
                    if !rows.is_empty() {
                        let mut lines = Vec::new();
                        for r in rows {
                            last_id = last_id.max(r.id);
                            let label = logs::audit_action_label(t, &r.action);
                            let detail = if r.detail.is_empty() { r.path } else { r.detail };
                            lines.push(format!(
                                "{}  {}  {}  {}  {}  HTTP {}",
                                r.created_at, r.username, label, detail, r.ip, r.status
                            ));
                        }
                        if tx.send(logs::sse_frame(&lines.join("\n"))).await.is_err() {
                            break;
                        }
                        ping_count = 0;
                    }
                    ping_count += 1;
                    if ping_count >= 10 {
                        if tx.send(Bytes::from_static(b": ping\n\n")).await.is_err() {
                            break;
                        }
                        ping_count = 0;
                    }
                }
            });
        }
    }

    let stream = ReceiverStream::new(rx).map(Ok::<_, ActixError>);
    Ok(HttpResponse::Ok()
        .content_type("text/event-stream")
        .append_header(("Cache-Control", "no-cache"))
        .append_header(("X-Accel-Buffering", "no"))
        .streaming(stream))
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
    let bind9 = data.bind9_manager.read().clone();
    let file_name = format!("{}.db", zone_name);
    let parsed = match bind9.read_zone(&file_name).await {
        Ok(content) => db::parse_zone_file(&content),
        Err(_) => db::ParsedZone::default(),
    };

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
        advanced: String::new(),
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
    let bind9 = data.bind9_manager.read().clone();
    let files = bind9.list_zone_files().await.unwrap_or_default();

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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        advanced: String::new(),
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
                return render_create_error(data, t, &form, &e).await;
            }
            zone.id = id;

            // master 区域生成并写入 zone 文件
            if zone.zone_type == "master" {
                let bind9 = data.bind9_manager.read().clone();
                let file_name = format!("{}.db", zone.name);
                let content = data.db.generate_zone_file(&zone);
                let write_result = if bind9.zone_file_exists(&file_name) {
                    bind9.write_zone(&file_name, &content).await
                } else {
                    bind9.create_zone(&file_name, &content).await
                };
                if let Err(e) = write_result {
                    save_error = Some(e.to_string());
                }
            }
        }
        Err(e) => {
            return render_create_error(data, t, &form, &e).await;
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
    context.insert("views", &data.db.get_views());

    let rendered = data.tera.render("zones/create.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
    let bind9 = data.bind9_manager.read().clone();
    if let Err(e) = bind9
        .delete_zone(&format!("{}.db", zone_name))
        .await
    {
        warn!("Failed to remove zone file for {}: {}", zone_name, e);
    }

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
                actix_web::error::ErrorInternalServerError(
                    "Template rendering error",
                )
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

    let bind9 = data.bind9_manager.read().clone();
    let result = bind9.check_zone(&zone_name).await;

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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
    advanced: Option<String>,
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

    if let Err(e) = db::validate_zone_name(&zone_name) {
        return Ok(HttpResponse::BadRequest().body(e.to_string()));
    }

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
    zone.advanced = form.advanced.clone().unwrap_or_default();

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
                    let bind9 = data.bind9_manager.read().clone();
                    let file_name = format!("{}.db", zone.name);
                    let content = data.db.generate_zone_file(&zone);
                    let write_result = if bind9.zone_file_exists(&file_name) {
                        bind9.write_zone(&file_name, &content).await
                    } else {
                        bind9.create_zone(&file_name, &content).await
                    };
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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

    let bind9 = data.bind9_manager.read().clone();
    let result = match form.action.as_str() {
        "start" => bind9.start().await,
        "stop" => bind9.stop().await,
        "restart" => bind9.restart().await,
        "reload" => bind9.reload().await,
        _ => Err(anyhow::anyhow!("Unknown action: {}", form.action)),
    };

    let bind9_status = bind9.get_status().await.unwrap_or_default();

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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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
        actix_web::error::ErrorNotFound(
            t.get("user_not_found").unwrap(),
        )
    })?;

    let mut context = Context::new();
    context.insert("title", t.get("edit_user_title").unwrap());
    context.insert("action", &format!("/users/{}/update", user_id));
    context.insert("user", &user);
    context.insert("t", &t);

    let rendered = data.tera.render("users/form.html", &context).map_err(|e| {
        error!("Template error: {}", e);
        actix_web::error::ErrorInternalServerError(
            "Template rendering error",
        )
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

    let is_admin = Some(form.is_admin.is_some());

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
            actix_web::error::ErrorInternalServerError(
                "Template rendering error",
            )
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
                actix_web::error::ErrorInternalServerError(
                    "Template rendering error",
                )
            })?;

            Ok(HttpResponse::Ok().body(rendered))
        }
    }
}

