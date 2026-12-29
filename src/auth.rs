use actix_session::Session;
use bcrypt::verify;
use tokio::task;

use super::db::Db;

// 异步验证凭据（bcrypt 验证在单独线程中执行）
pub async fn verify_credentials(db: &Db, username: &str, password: &str) -> bool {
    let user = match db.get_user_by_username(username) {
        Some(u) => u,
        None => return false,
    };

    let password = password.to_string();
    let password_hash = user.password_hash;

    task::spawn_blocking(move || verify(&password, &password_hash).unwrap_or(false))
        .await
        .unwrap_or(false)
}

// 检查会话是否已认证
pub fn is_authenticated(session: &Session) -> bool {
    session.get::<String>("username").unwrap_or(None).is_some()
}

// 设置认证状态
pub fn set_authenticated(session: &Session, username: &str) -> Result<(), actix_web::error::Error> {
    if username.is_empty() {
        session.remove("username");
    } else {
        session.insert("username", username.to_string())?;
    }
    Ok(())
}
