use anyhow::{anyhow, Result};
use parking_lot::Mutex;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::Path;

// 用户行
#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub is_admin: bool,
}

// ACL
#[derive(Debug, Clone, Serialize)]
pub struct Acl {
    pub name: String,
    pub match_list: String, // 空格分隔的IP/网段/内置ACL
}

// 区域行
#[derive(Debug, Clone, Serialize, Default)]
pub struct Zone {
    pub id: i64,
    pub name: String,
    pub zone_type: String, // master | slave | forward
    pub default_ttl: u32,
    // SOA（master）
    pub primary_ns: String,
    pub admin_email: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
    // slave
    pub masters: String, // 空格分隔
    // forward
    pub forward: String,     // only | first
    pub forwarders: String,  // 空格分隔
    // 访问控制（空字符串表示未设置）
    pub allow_transfer: String,
    pub allow_update: String,
    pub allow_query: String,
    pub notify: String,     // 空|yes|no|explicit
    pub also_notify: String, // 空格分隔
    // 视图
    pub view: String, // 空 = 不属于任何视图
    // 附加内容
    pub extra_options: String, // named.conf 中 zone 块内的附加指令（每行一条）
    pub file_extras: String,   // zone 文件末尾附加的原始记录行
}

// 资源记录行
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Record {
    pub name: String, // "@" 表示区域本身，空字符串视为 "@"
    pub ttl: u32,     // 0 表示使用区域默认 TTL
    pub rtype: String,
    pub value: String,
}

// 解析现有 zone 文件的结果
#[derive(Debug, Clone, Default)]
pub struct ParsedZone {
    pub default_ttl: u32,
    pub primary_ns: String,
    pub admin_email: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
    pub has_soa: bool,
    pub records: Vec<Record>,
    pub extras: Vec<String>,
}

// 视图（BIND9 view）
#[derive(Debug, Clone, Serialize)]
pub struct View {
    pub name: String,
    pub match_clients: String, // 空格分隔的匹配条件
}

// SQLite 存储
pub struct Db {
    conn: Mutex<Connection>,
}

const RECORD_TYPES: &[&str] = &[
    "A", "AAAA", "CNAME", "MX", "NS", "TXT", "PTR", "SRV", "CAA", "SOA", "SPF", "DNAME", "DS",
    "DNSKEY", "NAPTR", "SSHFP", "TLSA", "SVCB", "HTTPS", "HINFO", "LOC", "RP", "NSEC", "NSEC3",
    "NSEC3PARAM", "RRSIG",
];

impl Db {
    // 打开（或创建）数据库并初始化表结构
    pub fn open(path: &str) -> Result<Self> {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let db = Db {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS options (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS acls (
                name TEXT PRIMARY KEY,
                match_list TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS logging (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS views (
                name TEXT PRIMARY KEY,
                match_clients TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS zones (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                zone_type TEXT NOT NULL DEFAULT 'master',
                default_ttl INTEGER NOT NULL DEFAULT 86400,
                primary_ns TEXT NOT NULL DEFAULT '',
                admin_email TEXT NOT NULL DEFAULT '',
                serial INTEGER NOT NULL DEFAULT 1,
                refresh INTEGER NOT NULL DEFAULT 3600,
                retry INTEGER NOT NULL DEFAULT 1800,
                expire INTEGER NOT NULL DEFAULT 1209600,
                minimum INTEGER NOT NULL DEFAULT 86400,
                masters TEXT NOT NULL DEFAULT '',
                forward TEXT NOT NULL DEFAULT '',
                forwarders TEXT NOT NULL DEFAULT '',
                allow_transfer TEXT NOT NULL DEFAULT '',
                allow_update TEXT NOT NULL DEFAULT '',
                allow_query TEXT NOT NULL DEFAULT '',
                notify TEXT NOT NULL DEFAULT '',
                also_notify TEXT NOT NULL DEFAULT '',
                extra_options TEXT NOT NULL DEFAULT '',
                file_extras TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
                name TEXT NOT NULL DEFAULT '@',
                ttl INTEGER NOT NULL DEFAULT 0,
                rtype TEXT NOT NULL,
                value TEXT NOT NULL DEFAULT ''
            );
            "#,
        )?;

        // 兼容旧库：zones 表补充 view 列
        let has_view: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('zones') WHERE name = 'view'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if has_view == 0 {
            conn.execute_batch("ALTER TABLE zones ADD COLUMN view TEXT NOT NULL DEFAULT '';")?;
        }

        Ok(())
    }

    // ---------- 用户 ----------

    pub fn user_count(&self) -> i64 {
        let conn = self.conn.lock();
        conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .unwrap_or(0)
    }

    pub fn admin_count(&self) -> i64 {
        let conn = self.conn.lock();
        conn.query_row("SELECT COUNT(*) FROM users WHERE is_admin = 1", [], |r| {
            r.get(0)
        })
        .unwrap_or(0)
    }

    pub fn insert_user(
        &self,
        id: &str,
        username: &str,
        password_hash: &str,
        is_admin: bool,
    ) -> Result<(), String> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO users (id, username, password_hash, is_admin) VALUES (?1, ?2, ?3, ?4)",
            params![id, username, password_hash, is_admin as i64],
        )
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                "Username already exists".to_string()
            } else {
                format!("Failed to create user: {}", e)
            }
        })?;
        Ok(())
    }

    fn row_to_user(r: &rusqlite::Row) -> rusqlite::Result<User> {
        Ok(User {
            id: r.get(0)?,
            username: r.get(1)?,
            password_hash: r.get(2)?,
            is_admin: r.get::<_, i64>(3)? != 0,
        })
    }

    pub fn get_user_by_username(&self, username: &str) -> Option<User> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT id, username, password_hash, is_admin FROM users WHERE username = ?1",
            [username],
            |r| Self::row_to_user(r),
        )
        .ok()
    }

    pub fn get_user_by_id(&self, id: &str) -> Option<User> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT id, username, password_hash, is_admin FROM users WHERE id = ?1",
            [id],
            |r| Self::row_to_user(r),
        )
        .ok()
    }

    pub fn list_users(&self) -> Vec<User> {
        let conn = self.conn.lock();
        let mut stmt = match conn
            .prepare("SELECT id, username, password_hash, is_admin FROM users ORDER BY username")
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([], |r| Self::row_to_user(r))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn update_user(
        &self,
        id: &str,
        password_hash: Option<&str>,
        is_admin: Option<bool>,
    ) -> Result<(), String> {
        let conn = self.conn.lock();

        // 确保用户存在
        let current_is_admin: i64 = conn
            .query_row("SELECT is_admin FROM users WHERE id = ?1", [id], |r| r.get(0))
            .map_err(|_| "User not found".to_string())?;

        // 确保至少保留一个管理员
        if let Some(admin) = is_admin {
            if !admin && current_is_admin == 1 {
                let admins: i64 = conn
                    .query_row("SELECT COUNT(*) FROM users WHERE is_admin = 1", [], |r| {
                        r.get(0)
                    })
                    .unwrap_or(0);
                if admins <= 1 {
                    return Err("Cannot remove the last admin user".to_string());
                }
            }
        }

        if let Some(hash) = password_hash {
            let new_admin = is_admin.map(|a| a as i64).unwrap_or(current_is_admin);
            conn.execute(
                "UPDATE users SET password_hash = ?1, is_admin = ?2 WHERE id = ?3",
                params![hash, new_admin, id],
            )
            .map_err(|e| format!("Failed to update user: {}", e))?;
        } else if let Some(admin) = is_admin {
            conn.execute(
                "UPDATE users SET is_admin = ?1 WHERE id = ?2",
                params![admin as i64, id],
            )
            .map_err(|e| format!("Failed to update user: {}", e))?;
        }

        Ok(())
    }

    pub fn delete_user(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock();

        let is_admin: i64 = conn
            .query_row("SELECT is_admin FROM users WHERE id = ?1", [id], |r| r.get(0))
            .map_err(|_| "User not found".to_string())?;

        if is_admin == 1 {
            let admins: i64 = conn
                .query_row("SELECT COUNT(*) FROM users WHERE is_admin = 1", [], |r| r.get(0))
                .unwrap_or(0);
            if admins <= 1 {
                return Err("Cannot delete the last admin user".to_string());
            }
        }

        conn.execute("DELETE FROM users WHERE id = ?1", [id])
            .map_err(|e| format!("Failed to delete user: {}", e))?;
        Ok(())
    }

    // ---------- options ----------

    #[allow(dead_code)]
    pub fn get_options(&self) -> Vec<(String, String)> {
        let conn = self.conn.lock();
        let mut stmt = match conn.prepare("SELECT key, value FROM options ORDER BY rowid") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn get_option(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock();
        conn.query_row("SELECT value FROM options WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .ok()
    }

    // 整体替换 options（覆盖保存）
    pub fn set_options(&self, kv: &[(String, String)]) -> Result<(), String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed to begin transaction: {}", e))?;
        tx.execute("DELETE FROM options", [])
            .map_err(|e| format!("Failed to clear options: {}", e))?;
        for (k, v) in kv {
            tx.execute(
                "INSERT INTO options (key, value) VALUES (?1, ?2)",
                params![k, v],
            )
            .map_err(|e| format!("Failed to save option: {}", e))?;
        }
        tx.commit()
            .map_err(|e| format!("Failed to commit options: {}", e))?;
        Ok(())
    }

    // ---------- ACLs ----------

    pub fn get_acls(&self) -> Vec<Acl> {
        let conn = self.conn.lock();
        let mut stmt = match conn.prepare("SELECT name, match_list FROM acls ORDER BY rowid") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([], |r| {
            Ok(Acl {
                name: r.get(0)?,
                match_list: r.get(1)?,
            })
        })
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    pub fn set_acls(&self, acls: &[Acl]) -> Result<(), String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed to begin transaction: {}", e))?;
        tx.execute("DELETE FROM acls", [])
            .map_err(|e| format!("Failed to clear acls: {}", e))?;
        for acl in acls {
            if acl.name.trim().is_empty() {
                continue;
            }
            tx.execute(
                "INSERT INTO acls (name, match_list) VALUES (?1, ?2)",
                params![acl.name.trim(), acl.match_list.trim()],
            )
            .map_err(|e| format!("Failed to save acl: {}", e))?;
        }
        tx.commit()
            .map_err(|e| format!("Failed to commit acls: {}", e))?;
        Ok(())
    }

    // ---------- logging ----------

    pub fn get_logging_value(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock();
        conn.query_row("SELECT value FROM logging WHERE key = ?1", [key], |r| {
            r.get(0)
        })
        .ok()
    }

    pub fn set_logging(&self, kv: &[(String, String)]) -> Result<(), String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed to begin transaction: {}", e))?;
        tx.execute("DELETE FROM logging", [])
            .map_err(|e| format!("Failed to clear logging: {}", e))?;
        for (k, v) in kv {
            tx.execute(
                "INSERT INTO logging (key, value) VALUES (?1, ?2)",
                params![k, v],
            )
            .map_err(|e| format!("Failed to save logging: {}", e))?;
        }
        tx.commit()
            .map_err(|e| format!("Failed to commit logging: {}", e))?;
        Ok(())
    }

    // ---------- zones ----------

    fn row_to_zone(r: &rusqlite::Row) -> rusqlite::Result<Zone> {
        Ok(Zone {
            id: r.get(0)?,
            name: r.get(1)?,
            zone_type: r.get(2)?,
            default_ttl: r.get::<_, i64>(3)? as u32,
            primary_ns: r.get(4)?,
            admin_email: r.get(5)?,
            serial: r.get::<_, i64>(6)? as u32,
            refresh: r.get::<_, i64>(7)? as u32,
            retry: r.get::<_, i64>(8)? as u32,
            expire: r.get::<_, i64>(9)? as u32,
            minimum: r.get::<_, i64>(10)? as u32,
            masters: r.get(11)?,
            forward: r.get(12)?,
            forwarders: r.get(13)?,
            allow_transfer: r.get(14)?,
            allow_update: r.get(15)?,
            allow_query: r.get(16)?,
            notify: r.get(17)?,
            also_notify: r.get(18)?,
            view: r.get(19)?,
            extra_options: r.get(20)?,
            file_extras: r.get(21)?,
        })
    }

    const ZONE_COLS: &str = "id, name, zone_type, default_ttl, primary_ns, admin_email, serial, refresh, retry, expire, minimum, masters, forward, forwarders, allow_transfer, allow_update, allow_query, notify, also_notify, view, extra_options, file_extras";

    pub fn get_zones(&self) -> Vec<Zone> {
        let conn = self.conn.lock();
        let sql = format!("SELECT {} FROM zones ORDER BY name", Self::ZONE_COLS);
        let mut stmt = match conn.prepare(&sql) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([], |r| Self::row_to_zone(r))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn get_zone(&self, name: &str) -> Option<Zone> {
        let conn = self.conn.lock();
        let sql = format!("SELECT {} FROM zones WHERE name = ?1", Self::ZONE_COLS);
        conn.query_row(&sql, [name], |r| Self::row_to_zone(r))
            .ok()
    }

    // 插入或更新区域，返回区域 id
    pub fn upsert_zone(&self, z: &Zone) -> Result<i64, String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed to begin transaction: {}", e))?;

        let existing: Option<i64> = tx
            .query_row("SELECT id FROM zones WHERE name = ?1", [&z.name], |r| r.get(0))
            .ok();

        let id = if let Some(id) = existing {
            tx.execute(
                "UPDATE zones SET zone_type=?1, default_ttl=?2, primary_ns=?3, admin_email=?4,
                 serial=?5, refresh=?6, retry=?7, expire=?8, minimum=?9, masters=?10, forward=?11,
                 forwarders=?12, allow_transfer=?13, allow_update=?14, allow_query=?15, notify=?16,
                 also_notify=?17, view=?18, extra_options=?19, file_extras=?20 WHERE id=?21",
                params![
                    z.zone_type, z.default_ttl as i64, z.primary_ns, z.admin_email,
                    z.serial as i64, z.refresh as i64, z.retry as i64, z.expire as i64,
                    z.minimum as i64, z.masters, z.forward, z.forwarders, z.allow_transfer,
                    z.allow_update, z.allow_query, z.notify, z.also_notify, z.view,
                    z.extra_options, z.file_extras, id
                ],
            )
            .map_err(|e| format!("Failed to update zone: {}", e))?;
            id
        } else {
            tx.execute(
                "INSERT INTO zones (name, zone_type, default_ttl, primary_ns, admin_email, serial,
                 refresh, retry, expire, minimum, masters, forward, forwarders, allow_transfer,
                 allow_update, allow_query, notify, also_notify, view, extra_options, file_extras)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
                params![
                    z.name, z.zone_type, z.default_ttl as i64, z.primary_ns, z.admin_email,
                    z.serial as i64, z.refresh as i64, z.retry as i64, z.expire as i64,
                    z.minimum as i64, z.masters, z.forward, z.forwarders, z.allow_transfer,
                    z.allow_update, z.allow_query, z.notify, z.also_notify, z.view,
                    z.extra_options, z.file_extras
                ],
            )
            .map_err(|e| format!("Failed to create zone: {}", e))?;
            tx.last_insert_rowid()
        };

        tx.commit()
            .map_err(|e| format!("Failed to commit zone: {}", e))?;
        Ok(id)
    }

    pub fn delete_zone(&self, name: &str) -> Result<(), String> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM zones WHERE name = ?1", [name])
            .map_err(|e| format!("Failed to delete zone: {}", e))?;
        Ok(())
    }

    // ---------- records ----------

    pub fn get_records(&self, zone_id: i64) -> Vec<Record> {
        let conn = self.conn.lock();
        let mut stmt = match conn.prepare(
            "SELECT name, ttl, rtype, value FROM records WHERE zone_id = ?1 ORDER BY rowid",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([zone_id], |r| {
            Ok(Record {
                name: r.get(0)?,
                ttl: r.get::<_, i64>(1)? as u32,
                rtype: r.get(2)?,
                value: r.get(3)?,
            })
        })
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    // 整体替换某区域的记录
    pub fn set_records(&self, zone_id: i64, records: &[Record]) -> Result<(), String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed to begin transaction: {}", e))?;
        tx.execute("DELETE FROM records WHERE zone_id = ?1", [zone_id])
            .map_err(|e| format!("Failed to clear records: {}", e))?;
        for rec in records {
            if rec.rtype.trim().is_empty() {
                continue;
            }
            tx.execute(
                "INSERT INTO records (zone_id, name, ttl, rtype, value) VALUES (?1,?2,?3,?4,?5)",
                params![
                    zone_id,
                    if rec.name.trim().is_empty() {
                        "@"
                    } else {
                        rec.name.trim()
                    },
                    rec.ttl as i64,
                    rec.rtype.trim().to_uppercase(),
                    rec.value.trim()
                ],
            )
            .map_err(|e| format!("Failed to save record: {}", e))?;
        }
        tx.commit()
            .map_err(|e| format!("Failed to commit records: {}", e))?;
        Ok(())
    }

    // ---------- views ----------

    pub fn get_views(&self) -> Vec<View> {
        let conn = self.conn.lock();
        let mut stmt = match conn.prepare("SELECT name, match_clients FROM views ORDER BY rowid") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([], |r| {
            Ok(View {
                name: r.get(0)?,
                match_clients: r.get(1)?,
            })
        })
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    // 整体替换视图定义
    pub fn set_views(&self, views: &[View]) -> Result<(), String> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed to begin transaction: {}", e))?;
        tx.execute("DELETE FROM views", [])
            .map_err(|e| format!("Failed to clear views: {}", e))?;
        for v in views {
            if v.name.trim().is_empty() {
                continue;
            }
            tx.execute(
                "INSERT INTO views (name, match_clients) VALUES (?1, ?2)",
                params![v.name.trim(), v.match_clients.trim()],
            )
            .map_err(|e| format!("Failed to save view: {}", e))?;
        }
        tx.commit()
            .map_err(|e| format!("Failed to commit views: {}", e))?;
        Ok(())
    }

    // ---------- named.conf 生成 ----------

    // 由数据库内容生成 named.conf
    pub fn generate_named_conf(&self, zones_path: &str) -> String {
        let mut out = String::from("// 本文件由 bind9-webadmin 自动生成，请通过 Web 表单修改\n\n");

        // ACL 定义
        for acl in self.get_acls() {
            let list = acl_expr(&acl.match_list);
            out.push_str(&format!("acl \"{}\" {{\n    {}\n}};\n\n", acl.name, list));
        }

        // options 块
        out.push_str("options {\n");
        let opt = |k: &str| self.get_option(k).unwrap_or_default();
        let listen_on = opt("listen_on");
        let listen_port = opt("listen_port");
        let listen_on_v6 = opt("listen_on_v6");

        let directory = opt("directory");
        if !directory.trim().is_empty() {
            out.push_str(&format!("    directory \"{}\";\n", directory.trim()));
        }

        if !listen_on.trim().is_empty() {
            out.push_str(&format!(
                "    listen-on port {} {{ {} }};\n",
                if listen_port.trim().is_empty() {
                    "53".to_string()
                } else {
                    listen_port.trim().to_string()
                },
                acl_expr(&listen_on)
            ));
        }
        if !listen_on_v6.trim().is_empty() {
            out.push_str(&format!(
                "    listen-on-v6 {{ {} }};\n",
                acl_expr(&listen_on_v6)
            ));
        }

        match opt("recursion").as_str() {
            "yes" => out.push_str("    recursion yes;\n"),
            "no" => out.push_str("    recursion no;\n"),
            _ => {}
        }

        for (key, directive) in [
            ("allow_query", "allow-query"),
            ("allow_recursion", "allow-recursion"),
            ("allow_transfer", "allow-transfer"),
            ("allow_update", "allow-update"),
        ] {
            let v = opt(key);
            if !v.trim().is_empty() {
                out.push_str(&format!(
                    "    {} {{ {} }};\n",
                    directive,
                    acl_expr(&v)
                ));
            }
        }

        let forwarders = opt("forwarders");
        if !forwarders.trim().is_empty() {
            out.push_str(&format!(
                "    forwarders {{ {} }};\n",
                acl_expr(&forwarders)
            ));
            match opt("forward_only").as_str() {
                "yes" => out.push_str("    forward only;\n"),
                "no" => out.push_str("    forward first;\n"),
                _ => {}
            }
        }

        for (key, directive) in [
            ("dnssec_validation", "dnssec-validation"),
            ("empty_zones_enable", "empty-zones-enable"),
            ("minimal_responses", "minimal-responses"),
        ] {
            let v = opt(key);
            if !v.trim().is_empty() {
                out.push_str(&format!("    {} {};\n", directive, v.trim()));
            }
        }

        let max_cache = opt("max_cache_size");
        if !max_cache.trim().is_empty() {
            out.push_str(&format!("    max-cache-size {};\n", max_cache.trim()));
        }

        // 其他未覆盖的 options 指令（每行一条，原样输出）
        let extra = opt("extra_options");
        for line in extra.lines() {
            let line = line.trim();
            if !line.is_empty() {
                out.push_str(&format!("    {}\n", line));
            }
        }
        out.push_str("};\n\n");

        // logging 块
        if self.get_logging_value("enable").as_deref() == Some("yes") {
            out.push_str("logging {\n");
            match self.get_logging_value("extra") {
                Some(extra) if !extra.trim().is_empty() => {
                    for line in extra.lines() {
                        if !line.trim().is_empty() {
                            out.push_str(&format!("    {}\n", line.trim()));
                        }
                    }
                }
                _ => {
                    let file = self
                        .get_logging_value("queries_file")
                        .unwrap_or_else(|| "/var/log/named/queries.log".to_string());
                    let severity = self
                        .get_logging_value("queries_severity")
                        .unwrap_or_else(|| "info".to_string());
                    out.push_str(&format!(
                        "    channel queries_log {{\n        file \"{}\" versions 3 size 20m;\n        severity {};\n        print-time yes;\n        print-severity yes;\n        print-category yes;\n    }};\n",
                        file.trim(),
                        severity.trim()
                    ));
                    out.push_str("    category queries { queries_log; };\n");
                    if let Some(def) = self.get_logging_value("default_severity") {
                        if !def.trim().is_empty() {
                            out.push_str(&format!(
                                "    channel default_log {{ syslog daemon; severity {}; }};\n",
                                def.trim()
                            ));
                            out.push_str("    category default { default_log; };\n");
                        }
                    }
                }
            }
            out.push_str("};\n\n");
        }

        // zone 块：定义了视图时按视图分组（BIND9 要求使用视图时所有区域必须在视图内）
        let zones = self.get_zones();
        let views = self.get_views();

        if views.is_empty() {
            for zone in &zones {
                emit_zone_block(&mut out, zone, zones_path);
            }
        } else {
            let default_zones: Vec<&Zone> = zones
                .iter()
                .filter(|z| !views.iter().any(|v| v.name == z.view))
                .collect();

            for view in &views {
                out.push_str(&format!("view \"{}\" {{\n", view.name));
                if !view.match_clients.trim().is_empty() {
                    out.push_str(&format!(
                        "    match-clients {{ {} }};\n",
                        acl_expr(&view.match_clients)
                    ));
                }
                for zone in zones.iter().filter(|z| z.view == view.name) {
                    emit_zone_block(&mut out, zone, zones_path);
                }
                out.push_str("};\n\n");
            }

            if !default_zones.is_empty() {
                out.push_str("view \"default\" {\n    match-clients { any; };\n");
                for zone in default_zones {
                    emit_zone_block(&mut out, zone, zones_path);
                }
                out.push_str("};\n\n");
            }
        }

        out
    }

    // 生成标准 zone 文件（master 区域）
    pub fn generate_zone_file(&self, zone: &Zone) -> String {
        let mut out = String::new();
        out.push_str(&format!("$ORIGIN {}.\n", zone.name));
        out.push_str(&format!("$TTL {}\n", zone.default_ttl));
        out.push_str(&format!(
            "@\tIN\tSOA\t{} {} (\n\t\t\t\t{}\t; serial\n\t\t\t\t{}\t; refresh\n\t\t\t\t{}\t; retry\n\t\t\t\t{}\t; expire\n\t\t\t\t{}\t; minimum\n\t\t\t)\n",
            ensure_dot(&zone.primary_ns),
            ensure_dot(&zone.admin_email),
            zone.serial, zone.refresh, zone.retry, zone.expire, zone.minimum
        ));

        for rec in self.get_records(zone.id) {
            out.push_str(&format_record_line(&rec));
        }

        for line in zone.file_extras.lines() {
            if !line.trim().is_empty() {
                out.push_str(line.trim_end());
                out.push('\n');
            }
        }

        out
    }
}

// ---------- 生成辅助 ----------

// 将空格分隔的表达式转换为 BIND 括号内格式（"any 10.0.0.0/8" -> "any; 10.0.0.0/8;"）
fn acl_expr(s: &str) -> String {
    let items: Vec<&str> = s.split_whitespace().collect();
    if items.is_empty() {
        return "any;".to_string();
    }
    items
        .iter()
        .map(|i| format!("{};", i.trim_end_matches(';')))
        .collect::<Vec<_>>()
        .join(" ")
}

// 确保域名以点结尾（SOA 的 MNAME/RNAME 必须为 FQDN）
fn ensure_dot(name: &str) -> String {
    let name = name.trim();
    if name.is_empty() {
        return name.to_string();
    }
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{}.", name)
    }
}

// 生成一条资源记录行
fn format_record_line(rec: &Record) -> String {
    let name = if rec.name.trim().is_empty() {
        "@".to_string()
    } else {
        rec.name.trim().to_string()
    };
    let mut line = name;
    if rec.ttl > 0 {
        line.push_str(&format!("\t{}", rec.ttl));
    }
    line.push_str("\tIN\t");

    let rtype = rec.rtype.trim().to_uppercase();
    let mut value = rec.value.trim().to_string();

    // TXT 记录值包含空格且未加引号时自动加引号
    if rtype == "TXT" && !value.is_empty() && value.contains(' ') && !value.starts_with('"') {
        value = format!("\"{}\"", value.trim_matches('"'));
    }

    line.push_str(&format!("{}\t{}\n", rtype, value));
    line
}

// 计算 zone 文件路径
fn zone_file_path(zones_path: &str, zone_name: &str) -> String {
    Path::new(zones_path)
        .join(format!("{}.db", zone_name))
        .to_string_lossy()
        .to_string()
}

// 生成单个 zone 块
fn emit_zone_block(out: &mut String, zone: &Zone, zones_path: &str) {
    out.push_str(&format!("zone \"{}\" {{\n", zone.name));
    match zone.zone_type.as_str() {
        "slave" => {
            out.push_str("    type slave;\n");
            if !zone.masters.trim().is_empty() {
                out.push_str(&format!("    masters {{ {} }};\n", acl_expr(&zone.masters)));
            }
            out.push_str(&format!(
                "    file \"{}\";\n",
                zone_file_path(zones_path, &zone.name)
            ));
        }
        "forward" => {
            out.push_str("    type forward;\n");
            match zone.forward.as_str() {
                "only" => out.push_str("    forward only;\n"),
                _ => out.push_str("    forward first;\n"),
            }
            if !zone.forwarders.trim().is_empty() {
                out.push_str(&format!(
                    "    forwarders {{ {} }};\n",
                    acl_expr(&zone.forwarders)
                ));
            }
        }
        _ => {
            out.push_str("    type master;\n");
            out.push_str(&format!(
                "    file \"{}\";\n",
                zone_file_path(zones_path, &zone.name)
            ));
        }
    }

    for (value, directive) in [
        (&zone.allow_transfer, "allow-transfer"),
        (&zone.allow_update, "allow-update"),
        (&zone.allow_query, "allow-query"),
    ] {
        if !value.trim().is_empty() {
            out.push_str(&format!("    {} {{ {} }};\n", directive, acl_expr(value)));
        }
    }

    match zone.notify.as_str() {
        "yes" => out.push_str("    notify yes;\n"),
        "no" => out.push_str("    notify no;\n"),
        "explicit" => out.push_str("    notify explicit;\n"),
        _ => {}
    }
    if !zone.also_notify.trim().is_empty() {
        out.push_str(&format!(
            "    also-notify {{ {} }};\n",
            acl_expr(&zone.also_notify)
        ));
    }

    for line in zone.extra_options.lines() {
        let line = line.trim();
        if !line.is_empty() {
            out.push_str(&format!("    {}\n", line));
        }
    }
    out.push_str("};\n\n");
}

// ---------- zone 文件解析（导入已有文件） ----------

// 去掉行内注释（ naive：不处理 TXT 值中的分号）
fn strip_comment(line: &str) -> &str {
    match line.find(';') {
        Some(idx) => &line[..idx],
        None => line,
    }
}

// 解析标准 zone 文件为结构化数据
pub fn parse_zone_file(content: &str) -> ParsedZone {
    let mut result = ParsedZone {
        default_ttl: 86400,
        ..Default::default()
    };

    // 全文 token 化，提取 SOA
    let mut tokens: Vec<String> = Vec::new();
    for line in content.lines() {
        let line = strip_comment(line);
        for tok in line.split_whitespace() {
            tokens.push(tok.to_string());
        }
    }

    if let Some(soa_pos) = tokens.iter().position(|t| t.eq_ignore_ascii_case("SOA")) {
        // 布局：name [ttl] [IN] SOA <mname> <rname> ( serial refresh retry expire minimum )
        if soa_pos + 2 < tokens.len() {
            result.primary_ns = tokens[soa_pos + 1].trim_end_matches('.').to_string();
            result.admin_email = tokens[soa_pos + 2].trim_end_matches('.').to_string();

            // 在 SOA 之后寻找 '(' 后的 5 个数字
            let paren = tokens[soa_pos..]
                .iter()
                .position(|t| t.starts_with('('))
                .map(|p| soa_pos + p);
            if let Some(p) = paren {
                let mut nums: Vec<u32> = Vec::new();
                for tok in tokens.iter().skip(p + 1) {
                    let tok = tok.trim_start_matches('(').trim_end_matches(')').trim();
                    if tok == ")" {
                        break;
                    }
                    if let Ok(n) = tok.parse::<u32>() {
                        nums.push(n);
                    } else if !tok.is_empty() {
                        break;
                    }
                    if nums.len() == 5 {
                        break;
                    }
                }
                if nums.len() == 5 {
                    result.has_soa = true;
                    result.serial = nums[0];
                    result.refresh = nums[1];
                    result.retry = nums[2];
                    result.expire = nums[3];
                    result.minimum = nums[4];
                }
            }
        }
    }

    // 逐行解析记录
    let mut in_soa = false;
    for line in content.lines() {
        let line = strip_comment(line).trim();
        if line.is_empty() || line.starts_with('$') {
            if let Some(ttl) = line
                .strip_prefix("$TTL")
                .map(|s| s.trim().parse::<u32>().ok())
                .flatten()
            {
                result.default_ttl = ttl;
            }
            continue;
        }

        if line.split_whitespace().any(|t| t.eq_ignore_ascii_case("SOA")) {
            // 单行 SOA（包含右括号）不会吞掉后续行
            in_soa = !line.contains(')');
            continue;
        }
        if in_soa {
            if line.contains(')') {
                in_soa = false;
            }
            continue;
        }

        if line.contains('(') || line.contains(')') {
            // 带括号的多行记录无法简单解析，保留原始行
            result.extras.push(line.to_string());
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            result.extras.push(line.to_string());
            continue;
        }

        let is_type =
            |t: &str| RECORD_TYPES.iter().any(|rt| t.eq_ignore_ascii_case(rt));

        // 布局检测：name [ttl] [IN] TYPE rdata...（name 缺省时为 @）
        let mut name = "@".to_string();
        let mut idx = 0usize;
        let first_is_name = tokens[0].eq_ignore_ascii_case("IN")
            || !(is_type(tokens[0])
                && !tokens[1].eq_ignore_ascii_case("IN")
                && tokens[1].parse::<u32>().is_err()
                && !is_type(tokens[1]));
        if first_is_name {
            name = if tokens[0].eq_ignore_ascii_case("IN") {
                "@".to_string()
            } else {
                tokens[0].to_string()
            };
            idx = 1;
        }

        // 可选 TTL
        let mut ttl = 0u32;
        if let Ok(n) = tokens[idx].parse::<u32>() {
            ttl = n;
            idx += 1;
        }
        // 可选 IN
        if tokens
            .get(idx)
            .map(|t| t.eq_ignore_ascii_case("IN"))
            .unwrap_or(false)
        {
            idx += 1;
        }

        match tokens.get(idx).filter(|t| is_type(t)) {
            Some(rtype) => {
                result.records.push(Record {
                    name,
                    ttl,
                    rtype: rtype.to_uppercase(),
                    value: tokens[idx + 1..].join(" "),
                });
            }
            None => {
                result.extras.push(line.to_string());
            }
        }
    }

    result
}

// 生成基于当前日期的 SOA serial（YYYYMMDDnn）
pub fn next_serial(now_secs: u64) -> u32 {
    let days = now_secs / 86400;
    // 以 1970-01-01 起算，粗略转换为 YYYYMMDD 格式
    let mut year = 1970i64;
    let mut remaining = days as i64;
    loop {
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let ylen = if leap { 366 } else { 365 };
        if remaining < ylen {
            break;
        }
        remaining -= ylen;
        year += 1;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_lens = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1;
    for len in month_lens {
        if remaining < len {
            break;
        }
        remaining -= len;
        month += 1;
    }
    let day = remaining + 1;
    format!("{}{:02}{:02}01", year, month, day)
        .parse::<u32>()
        .unwrap_or(1)
}

// 校验区域名（防止路径穿越等非法输入）
pub fn validate_zone_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(anyhow!("Zone name is empty"));
    }
    let n = name.trim();
    if n.contains('/') || n.contains('\\') || n.contains("..") || n.starts_with('.') {
        return Err(anyhow!("Invalid zone name: {}", n));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_zone_file() {
        let content = "$TTL 3600\n@ IN SOA ns1.example.com. admin.example.com. ( 2024010101 3600 1800 1209600 86400 )\nwww IN A 1.2.3.4\n@ IN MX 10 mail.example.com.\ntxt IN TXT \"hello world\"\n";
        let parsed = parse_zone_file(content);
        assert_eq!(parsed.default_ttl, 3600);
        assert!(parsed.has_soa);
        assert_eq!(parsed.serial, 2024010101);
        assert_eq!(parsed.records.len(), 3);
        assert_eq!(parsed.records[0].rtype, "A");
        assert_eq!(parsed.records[2].value, "\"hello world\"");
    }

    #[test]
    fn test_acl_expr() {
        assert_eq!(acl_expr("any 10.0.0.0/8"), "any; 10.0.0.0/8;");
        assert_eq!(acl_expr(""), "any;");
    }

    #[test]
    fn test_next_serial() {
        assert_eq!(next_serial(0), 1970010101);
    }
}
