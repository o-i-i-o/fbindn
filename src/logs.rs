// 日志模块：统一读取 BIND9 解析记录、BIND9 自身日志、fbindn 运行日志与操作审计日志
use crate::bind9::Bind9Manager;
use crate::db::Db;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use tokio::process::Command;

pub type Translations = HashMap<&'static str, &'static str>;

#[derive(Debug, Clone, Serialize)]
pub struct AuditView {
    pub id: i64,
    pub time: String,
    pub username: String,
    pub action: String,
    pub detail: String,
    pub ip: String,
    pub status: i32,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogSnapshot {
    pub tab: String,
    pub src: String,
    pub effective_src: String,
    pub source_path: String,
    pub source_desc: String,
    pub file_exists: bool,
    pub query_logging: Option<bool>,
    pub notice: String,
    pub notice_level: String,
    pub lines: Vec<String>,
    pub audit_rows: Vec<AuditView>,
    pub count: usize,
    pub updated_at: String,
}

// SSE 日志流的数据源类型
#[derive(Debug, Clone)]
pub enum StreamSource {
    File(String),
    JournalQuery,
    JournalRuntime,
    Audit,
}

pub fn valid_tab(tab: &str) -> &'static str {
    match tab {
        "queries" | "runtime" | "app" | "audit" => match tab {
            "queries" => "queries",
            "runtime" => "runtime",
            "app" => "app",
            _ => "audit",
        },
        _ => "queries",
    }
}

fn tr(t: &Translations, key: &str) -> String {
    t.get(key).map(|s| s.to_string()).unwrap_or_else(|| key.to_string())
}

fn fmt_t(t: &Translations, key: &str, args: &[&str]) -> String {
    let mut s = tr(t, key);
    for a in args {
        s = s.replacen("{}", a, 1);
    }
    s
}

fn to_lines(text: &str, limit: usize) -> Vec<String> {
    let all: Vec<String> = text.lines().map(|l| l.to_string()).filter(|l| !l.is_empty()).collect();
    let skip = all.len().saturating_sub(limit);
    all.into_iter().skip(skip).collect()
}

pub async fn tail_file(path: &str, lines: usize) -> Option<String> {
    if path.trim().is_empty() || !Path::new(path).exists() {
        return None;
    }
    let n = lines.to_string();
    let direct = Command::new("tail").arg("-n").arg(&n).arg(path).output().await;
    if let Ok(out) = direct {
        if out.status.success() {
            return Some(String::from_utf8_lossy(&out.stdout).to_string());
        }
    }
    // 文件存在但权限受限时尝试 sudo -n 读取
    if let Ok(out) = Command::new("sudo")
        .arg("-n")
        .arg("tail")
        .arg("-n")
        .arg(&n)
        .arg(path)
        .output()
        .await
    {
        if out.status.success() {
            return Some(String::from_utf8_lossy(&out.stdout).to_string());
        }
    }
    None
}

async fn journalctl_logs(lines: usize) -> Option<String> {
    let n = lines.to_string();
    let build_args = |sudo: bool| {
        let mut v: Vec<String> = Vec::new();
        if sudo {
            v.push("-n".to_string());
        }
        for s in ["journalctl", "-u", "named", "-u", "bind9", "--no-pager", "-o", "short-iso", "-n", &n] {
            v.push(s.to_string());
        }
        v
    };
    let direct_args = build_args(false);
    if let Ok(out) = Command::new("journalctl").args(&direct_args).output().await {
        if out.status.success() {
            return Some(String::from_utf8_lossy(&out.stdout).to_string());
        }
    }
    let sudo_args = build_args(true);
    if let Ok(out) = Command::new("sudo").args(&sudo_args).output().await {
        if out.status.success() {
            return Some(String::from_utf8_lossy(&out.stdout).to_string());
        }
    }
    None
}

pub fn is_query_line(line: &str) -> bool {
    line.contains("): query:") || line.contains(" query failed (") || line.contains(" query (cache)")
}

// 从生成的 30-logging.conf 中解析 queries 类别绑定的日志文件路径
fn query_file_from_conf(config_path: &str) -> Option<String> {
    let conf_path = Path::new(config_path)
        .parent()
        .unwrap_or_else(|| Path::new("data"))
        .join("conf")
        .join("30-logging.conf");
    let text = std::fs::read_to_string(conf_path).ok()?;
    if !text.contains("logging") {
        return None;
    }
    // 找 category queries { <channel>; };
    let mut channel_name = "queries_log".to_string();
    if let Some(pos) = text.find("category queries") {
        let tail = &text[pos..];
        if let Some(open) = tail.find('{') {
            let after = &tail[open + 1..];
            if let Some(semi) = after.find(';') {
                let cand = after[..semi].trim();
                if !cand.is_empty() {
                    channel_name = cand.to_string();
                }
            }
        }
    }
    // 在对应 channel 块内查找 file "..."
    let marker = format!("channel {}", channel_name);
    let cpos = text.find(&marker)?;
    let block = &text[cpos..];
    let fpos = block.find("file \"")?;
    let rest = &block[fpos + 6..];
    let end = rest.find('"')?;
    let path = rest[..end].trim();
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

// 解析当前查询日志文件路径：优先 logging 表单 queries_file，其次 30-logging.conf 中 queries 通道文件
pub fn resolve_queries_file(db: &Db, config_path: &str) -> String {
    let from_db = db
        .get_logging_value("queries_file")
        .unwrap_or_default()
        .trim()
        .to_string();
    if let Some(p) = query_file_from_conf(config_path) {
        return p;
    }
    if from_db.is_empty() {
        "/var/log/named/queries.log".to_string()
    } else {
        from_db
    }
}

fn app_log_candidates() -> Vec<String> {
    let mut list = Vec::new();
    if let Ok(custom) = std::env::var("FBINDN_LOG_FILE") {
        if !custom.trim().is_empty() {
            list.push(custom);
        }
    }
    list.push("logs/fbindn.log".to_string());
    list.push("/tmp/fbindn-webadmin.log".to_string());
    list
}

pub fn resolve_app_log_file() -> String {
    for p in app_log_candidates() {
        if let Ok(meta) = std::fs::metadata(&p) {
            if meta.len() > 0 {
                return std::fs::canonicalize(&p)
                    .map(|c| c.to_string_lossy().to_string())
                    .unwrap_or(p);
            }
        }
    }
    app_log_candidates().pop().unwrap_or_else(|| "logs/fbindn.log".to_string())
}

fn resolve_runtime_file(db: &Db, config_path: &str) -> String {
    // 系统默认 syslog 文件存在时优先使用；否则尝试 logging 配置中的 default 文件或系统默认路径
    if Path::new("/var/log/syslog").exists() {
        return "/var/log/syslog".to_string();
    }
    if Path::new("/var/log/messages").exists() {
        return "/var/log/messages".to_string();
    }
    let _ = (db, config_path);
    "/var/log/syslog".to_string()
}

async fn query_logging_enabled(bind9: &Bind9Manager) -> Option<bool> {
    let out = bind9.rndc(&["status".to_string()]).await.ok()?;
    for line in out.lines() {
        let lower = line.to_lowercase();
        if lower.trim_start().starts_with("query logging is ") {
            return Some(lower.contains("is on"));
        }
    }
    None
}

fn map_audit_rows(db: &Db, rows_count: i64, t: &Translations) -> Vec<AuditView> {
    db.get_audit_logs(rows_count)
        .into_iter()
        .map(|r| AuditView {
            id: r.id,
            time: r.created_at,
            username: r.username,
            action: audit_action_label(t, &r.action),
            detail: if r.detail.is_empty() { r.path.clone() } else { r.detail.clone() },
            ip: r.ip,
            status: r.status,
            success: r.success,
        })
        .collect()
}

pub fn audit_action_label(t: &Translations, code: &str) -> String {
    let key = match code {
        "login" => "audit_act_login",
        "logout" => "audit_act_logout",
        "options_save" => "audit_act_options_save",
        "logging_save" => "audit_act_logging_save",
        "zone_save" => "audit_act_zone_save",
        "zone_create" => "audit_act_zone_create",
        "zone_delete" => "audit_act_zone_delete",
        "zone_check" => "audit_act_zone_check",
        "config_check" => "audit_act_config_check",
        "dig" => "audit_act_dig",
        "axfr" => "audit_act_axfr",
        "rndc" => "audit_act_rndc",
        "service" => "audit_act_service",
        "stats_refresh" => "audit_act_stats_refresh",
        "tsig_create" => "audit_act_tsig_create",
        "tsig_delete" => "audit_act_tsig_delete",
        "dnssec_create" => "audit_act_dnssec_create",
        "dnssec_delete" => "audit_act_dnssec_delete",
        "backup_import" => "audit_act_backup_import",
        "backup_export" => "audit_act_backup_export",
        "users" => "audit_act_users",
        "querylog" => "audit_act_querylog",
        _ => "audit_act_other",
    };
    tr(t, key)
}

pub async fn read_snapshot(
    db: &Db,
    bind9: &Bind9Manager,
    config_path: &str,
    tab: &str,
    src: &str,
    lines: usize,
    t: &Translations,
) -> LogSnapshot {
    let tab = valid_tab(tab);
    let lines = lines.clamp(50, 2000);
    let updated_at = db.now_local_string();

    match tab {
        "audit" => {
            let audit_rows = map_audit_rows(db, lines as i64, t);
            let count = audit_rows.len();
            LogSnapshot {
                tab: tab.to_string(),
                src: "db".to_string(),
                effective_src: "db".to_string(),
                source_path: "SQLite audit_logs".to_string(),
                source_desc: tr(t, "log_src_audit_db"),
                file_exists: true,
                query_logging: None,
                notice: String::new(),
                notice_level: "info".to_string(),
                lines: Vec::new(),
                audit_rows,
                count,
                updated_at,
            }
        }
        "app" => {
            let path = resolve_app_log_file();
            let exists = Path::new(&path).exists();
            let content = tail_file(&path, lines).await.unwrap_or_default();
            let out_lines = to_lines(&content, lines);
            let count = out_lines.len();
            let notice = if out_lines.is_empty() {
                fmt_t(t, "log_notice_app_empty", &[&path])
            } else {
                String::new()
            };
            LogSnapshot {
                tab: tab.to_string(),
                src: "file".to_string(),
                effective_src: "file".to_string(),
                source_path: path.clone(),
                source_desc: fmt_t(t, "log_src_file_fmt", &[&path]),
                file_exists: exists,
                query_logging: None,
                notice,
                notice_level: "info".to_string(),
                lines: out_lines,
                audit_rows: Vec::new(),
                count,
                updated_at,
            }
        }
        "runtime" => {
            let want_journal = src != "file";
            if want_journal {
                let content = journalctl_logs(lines).await.unwrap_or_default();
                let out_lines = to_lines(&content, lines);
                if !out_lines.is_empty() {
                    let count = out_lines.len();
                    return LogSnapshot {
                        tab: tab.to_string(),
                        src: "journal".to_string(),
                        effective_src: "journal".to_string(),
                        source_path: "systemd journal (named.service)".to_string(),
                        source_desc: tr(t, "log_src_journal_named"),
                        file_exists: true,
                        query_logging: None,
                        notice: tr(t, "log_notice_journal_runtime"),
                        notice_level: "info".to_string(),
                        lines: out_lines,
                        audit_rows: Vec::new(),
                        count,
                        updated_at,
                    };
                }
            }
            let fpath = resolve_runtime_file(db, config_path);
            let exists = Path::new(&fpath).exists();
            let content = tail_file(&fpath, lines * 3).await.unwrap_or_default();
            let mut all: Vec<String> = content
                .lines()
                .filter(|l| l.contains("named") || l.contains("bind9") || l.contains("bind["))
                .map(|l| l.to_string())
                .collect();
            if all.len() > lines {
                all = all.split_off(all.len() - lines);
            }
            let count = all.len();
            LogSnapshot {
                tab: tab.to_string(),
                src: "file".to_string(),
                effective_src: "file".to_string(),
                source_path: fpath.clone(),
                source_desc: fmt_t(t, "log_src_file_fmt", &[&fpath]),
                file_exists: exists,
                query_logging: None,
                notice: fmt_t(t, "log_notice_runtime_file", &[&fpath]),
                notice_level: "info".to_string(),
                lines: all,
                audit_rows: Vec::new(),
                count,
                updated_at,
            }
        }
        _ => {
            // queries：解析记录
            let qfile = resolve_queries_file(db, config_path);
            let q_exists = Path::new(&qfile).exists();
            let qlog_on = query_logging_enabled(bind9).await;

            if src != "journal" {
                let content = tail_file(&qfile, lines).await.unwrap_or_default();
                let out_lines = to_lines(&content, lines);
                if !out_lines.is_empty() || src == "file" {
                    let mut notice = String::new();
                    let mut level = "info".to_string();
                    if out_lines.is_empty() {
                        notice = fmt_t(t, "log_notice_qfile_missing", &[&qfile]);
                        level = "warning".to_string();
                    }
                    if qlog_on == Some(false) {
                        if !notice.is_empty() {
                            notice.push(' ');
                        }
                        notice.push_str(&tr(t, "log_notice_qlog_off"));
                        level = "warning".to_string();
                    }
                    let count = out_lines.len();
                    return LogSnapshot {
                        tab: tab.to_string(),
                        src: "file".to_string(),
                        effective_src: "file".to_string(),
                        source_path: qfile,
                        source_desc: fmt_t(t, "log_src_file_fmt", &[&resolve_queries_file(db, config_path)]),
                        file_exists: q_exists,
                        query_logging: qlog_on,
                        notice,
                        notice_level: level,
                        lines: out_lines,
                        audit_rows: Vec::new(),
                        count,
                        updated_at,
                    };
                }
            }

            // 回退或显式选择 journal：从 journald 中筛选 query 日志
            let fetch_n = (lines * 15).clamp(1500, 12000);
            let jcontent = journalctl_logs(fetch_n).await.unwrap_or_default();
            let mut qlines: Vec<String> = jcontent
                .lines()
                .filter(|l| is_query_line(l))
                .map(|l| l.to_string())
                .collect();
            if qlines.len() > lines {
                qlines = qlines.split_off(qlines.len() - lines);
            }
            let count = qlines.len();
            let mut notice = if count > 0 {
                fmt_t(t, "log_notice_qfile_missing_journal", &[&qfile])
            } else {
                fmt_t(t, "log_notice_qfile_missing", &[&qfile])
            };
            let mut level = if count > 0 { "info" } else { "warning" }.to_string();
            if qlog_on == Some(false) {
                if !notice.is_empty() {
                    notice.push(' ');
                }
                notice.push_str(&tr(t, "log_notice_qlog_off"));
                level = "warning".to_string();
            }
            LogSnapshot {
                tab: tab.to_string(),
                src: if src == "journal" { "journal".to_string() } else { "auto".to_string() },
                effective_src: "journal".to_string(),
                source_path: "systemd journal (named.service, query)".to_string(),
                source_desc: format!("{} · query", tr(t, "log_src_journal")),
                file_exists: q_exists,
                query_logging: qlog_on,
                notice,
                notice_level: level,
                lines: qlines,
                audit_rows: Vec::new(),
                count,
                updated_at,
            }
        }
    }
}

// 决定 SSE 实时推送所使用的数据源
pub async fn resolve_stream_source(
    db: &Db,
    config_path: &str,
    tab: &str,
    src: &str,
) -> StreamSource {
    match valid_tab(tab) {
        "audit" => StreamSource::Audit,
        "app" => StreamSource::File(resolve_app_log_file()),
        "runtime" => {
            if src == "file" {
                StreamSource::File(resolve_runtime_file(db, config_path))
            } else {
                StreamSource::JournalRuntime
            }
        }
        _ => {
            let qfile = resolve_queries_file(db, config_path);
            if src == "journal" {
                StreamSource::JournalQuery
            } else if src == "file" {
                StreamSource::File(qfile)
            } else {
                // auto：文件存在且能读到内容时跟随文件，否则跟随 journald
                let sample = tail_file(&qfile, 5).await.unwrap_or_default();
                if !sample.trim().is_empty() {
                    StreamSource::File(qfile)
                } else {
                    StreamSource::JournalQuery
                }
            }
        }
    }
}

// 构造 journalctl -f 子进程（失败时回退 sudo -n）
pub fn spawn_journal_follow() -> Option<tokio::process::Child> {
    let base_args = [
        "-u", "named", "-u", "bind9", "-f", "-n", "0", "--no-pager", "-o", "short-iso",
    ];
    if let Ok(child) = Command::new("journalctl")
        .args(base_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    {
        return Some(child);
    }
    Command::new("sudo")
        .arg("-n")
        .arg("journalctl")
        .args(base_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()
}

// 将 SSE data 文本编码为合法的 text/event-stream 帧
pub fn sse_frame(text: &str) -> actix_web::web::Bytes {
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
    actix_web::web::Bytes::from(s)
}
