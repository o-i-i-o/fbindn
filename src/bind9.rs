use super::config::Config;
use anyhow::{anyhow, Result};
use std::path::Path;
use tokio::fs;
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct Bind9Manager {
    config_path: String,
    zones_path: String,
    service_name: String,
}

impl Bind9Manager {
    pub fn new(config: Config) -> Self {
        Bind9Manager {
            config_path: config.bind9.config_path,
            zones_path: config.bind9.zones_path,
            service_name: config.bind9.service_name,
        }
    }

    // 获取区域文件目录路径
    pub fn zones_path(&self) -> &str {
        &self.zones_path
    }

    // 检查区域文件是否存在
    pub fn zone_file_exists(&self, zone_file: &str) -> bool {
        Path::new(&self.zones_path).join(zone_file).exists()
    }

    // 检查区域目录是否存在，不存在则创建
    pub async fn ensure_zones_directory(&self) -> Result<()> {
        let zones_dir = Path::new(&self.zones_path);

        if !zones_dir.exists() {
            fs::create_dir_all(zones_dir)
                .await
                .map_err(|e| anyhow!("Failed to create zones directory: {}", e))?;
        }

        Ok(())
    }

    // 检查主配置文件是否存在，不存在则写入默认配置
    pub async fn ensure_config_file(&self) -> Result<()> {
        let config_file = Path::new(&self.config_path);

        if !config_file.exists() {
            if let Some(parent) = config_file.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    fs::create_dir_all(parent)
                        .await
                        .map_err(|e| anyhow!("Failed to create config directory: {}", e))?;
                }
            }

            fs::write(config_file, DEFAULT_NAMED_CONF)
                .await
                .map_err(|e| anyhow!("Failed to create default config file: {}", e))?;
        }

        Ok(())
    }

    // 异步写入BIND9主配置（已存在时先创建备份）
    pub async fn write_config(&self, content: &str) -> Result<()> {
        // 创建配置备份（文件不存在时跳过，例如首次运行）
        if Path::new(&self.config_path).exists() {
            let backup_path = format!("{}.backup", self.config_path);
            fs::copy(&self.config_path, &backup_path)
                .await
                .map_err(|e| anyhow!("Failed to create config backup: {}", e))?;
        }

        // 写入新配置
        fs::write(&self.config_path, content)
            .await
            .map_err(|e| anyhow!("Failed to write config file: {}", e))
    }

    // 写入模块化配置集合：先写 conf/ 子文件，再写主配置（含备份）
    pub async fn write_config_set(&self, set: &super::db::ConfigSet) -> Result<()> {
        let config_path = Path::new(&self.config_path);
        let conf_dir = config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("conf");
        fs::create_dir_all(&conf_dir).await?;

        // 清理旧子配置文件，避免切换视图/区域模式时残留
        if let Ok(mut entries) = fs::read_dir(&conf_dir).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("conf") {
                    let _ = fs::remove_file(p).await;
                }
            }
        }

        for (name, content) in &set.files {
            if name.contains('/') || name.contains("..") || !name.ends_with(".conf") {
                continue;
            }
            fs::write(conf_dir.join(name), content)
                .await
                .map_err(|e| anyhow!("Failed to write config fragment {}: {}", name, e))?;
        }
        self.write_config(&set.main).await
    }

    // 异步列出所有区域文件
    pub async fn list_zone_files(&self) -> Result<Vec<String>> {
        // 先尝试创建目录
        let _ = self.ensure_zones_directory().await;

        let zones_dir = Path::new(&self.zones_path);

        if !zones_dir.exists() {
            return Err(anyhow!(
                "Zones directory does not exist: {}",
                self.zones_path
            ));
        }

        let mut entries = fs::read_dir(zones_dir).await?;
        let mut zones = Vec::new();

        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();

            if path.is_file() {
                if let Some(filename) = path.file_name().and_then(|n| n.to_str()) {
                    zones.push(filename.to_string());
                }
            }
        }

        zones.sort();
        Ok(zones)
    }

    // 异步读取区域文件内容
    pub async fn read_zone(&self, zone_name: &str) -> Result<String> {
        let zone_path = Path::new(&self.zones_path).join(zone_name);

        if !zone_path.exists() {
            return Err(anyhow!("Zone file not found: {}", zone_name));
        }

        fs::read_to_string(zone_path)
            .await
            .map_err(|e| anyhow!("Failed to read zone file: {}", e))
    }

    // 异步写入区域文件
    pub async fn write_zone(&self, zone_name: &str, content: &str) -> Result<()> {
        self.ensure_zones_directory().await?;

        let zone_path = Path::new(&self.zones_path).join(zone_name);

        // 创建区域文件备份
        if zone_path.exists() {
            let backup_path = format!("{}.backup", zone_path.to_string_lossy());
            fs::copy(&zone_path, &backup_path)
                .await
                .map_err(|e| anyhow!("Failed to create zone backup: {}", e))?;
        }

        // 写入文件
        fs::write(zone_path, content)
            .await
            .map_err(|e| anyhow!("Failed to write zone file: {}", e))?;

        Ok(())
    }

    // 创建新区域文件
    pub async fn create_zone(&self, zone_name: &str, content: &str) -> Result<()> {
        // 确保目录存在
        self.ensure_zones_directory().await?;

        let zone_path = Path::new(&self.zones_path).join(zone_name);

        if zone_path.exists() {
            return Err(anyhow!("Zone file already exists: {}", zone_name));
        }

        fs::write(zone_path, content)
            .await
            .map_err(|e| anyhow!("Failed to create zone file: {}", e))?;

        Ok(())
    }

    // 删除区域文件
    pub async fn delete_zone(&self, zone_name: &str) -> Result<()> {
        let zone_path = Path::new(&self.zones_path).join(zone_name);

        if !zone_path.exists() {
            return Err(anyhow!("Zone file not found: {}", zone_name));
        }

        fs::remove_file(zone_path)
            .await
            .map_err(|e| anyhow!("Failed to delete zone file: {}", e))?;

        Ok(())
    }

    // 异步检查BIND9配置语法
    pub async fn check_config(&self) -> Result<String> {
        let output = Command::new("named-checkconf")
            .arg(&self.config_path)
            .output()
            .await?;

        if output.status.success() {
            Ok("Configuration is valid".to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(anyhow!("Configuration error: {}", stderr))
        }
    }

    // 异步检查区域文件语法
    pub async fn check_zone(&self, zone_name: &str) -> Result<String> {
        let zone_path = Path::new(&self.zones_path).join(format!("{}.db", zone_name));

        if !zone_path.exists() {
            return Ok(format!("Zone '{}' has no local zone file (forward/slave zone) - skipped", zone_name));
        }

        let output = Command::new("named-checkzone")
            .arg(zone_name)
            .arg(&zone_path)
            .output()
            .await?;

        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() {
            Ok(combined)
        } else {
            Err(anyhow!("Zone file error: {}", combined))
        }
    }

    // dig 诊断查询（优先使用系统 dig，缺失时回退到内置 Python 查询器）
    pub async fn dig(
        &self,
        server: &str,
        name: &str,
        rtype: &str,
        short: bool,
    ) -> Result<String> {
        let server = server.trim();
        let mut args: Vec<String> = Vec::new();
        if !server.is_empty() {
            args.push(format!("@{}", server));
        }
        args.push(name.to_string());
        if !rtype.trim().is_empty() {
            args.push(rtype.trim().to_string());
        }
        if short {
            args.push("+short".to_string());
        }

        // 优先系统 dig
        if let Ok(output) = Command::new("dig").args(&args).output().await {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if output.status.success() {
                return Ok(stdout.to_string());
            }
            if !stderr.trim().is_empty() {
                return Err(anyhow!("dig error: {}", stderr));
            }
        }

        // 回退：内置纯 Python DNS 查询器
        let script = Path::new("static").join("dig_query.py");
        let output = Command::new("python3")
            .arg(&script)
            .args(&args)
            .output()
            .await?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.success() || !stdout.trim().is_empty() {
            Ok(format!("{}{}", stdout, stderr))
        } else {
            Err(anyhow!("DNS query error: {}", stderr))
        }
    }

    // 异步获取BIND9日志（最后100行），路径与日志配置匹配
    pub async fn get_logs(&self, log_path: &str) -> Result<String> {
        let path = if log_path.trim().is_empty() {
            "/var/log/syslog"
        } else {
            log_path.trim()
        };

        // 配置的日志文件不存在时，回退到系统日志
        if !Path::new(path).exists() && path != "/var/log/syslog" {
            let fallback = Command::new("tail")
                .arg("-n")
                .arg("100")
                .arg("/var/log/syslog")
                .output()
                .await;
            if let Ok(output) = fallback {
                if output.status.success() {
                    let logs = String::from_utf8_lossy(&output.stdout);
                    return Ok(format!(
                        "(log file {} not found, showing /var/log/syslog)\n{}",
                        path, logs
                    ));
                }
            }
            return Err(anyhow!("Log file not found: {}", path));
        }

        let output = Command::new("tail")
            .arg("-n")
            .arg("100")
            .arg(path)
            .output()
            .await?;

        if output.status.success() {
            let logs = String::from_utf8(output.stdout)
                .map_err(|e| anyhow!("Failed to parse logs: {}", e))?;

            // 系统日志按关键字过滤，专用日志文件直接返回全部内容
            if path == "/var/log/syslog" {
                let bind9_logs: String = logs
                    .lines()
                    .filter(|line| line.contains("named") || line.contains("bind9"))
                    .map(|line| format!("{}\n", line))
                    .collect();
                Ok(bind9_logs)
            } else {
                Ok(logs)
            }
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(anyhow!("Failed to read logs: {}", stderr))
        }
    }

    // 读取日志文件自 offset 起的新增内容，用于 SSE 推送；返回 (新增内容, 新 offset)
    pub async fn read_logs_since(log_path: &str, offset: u64) -> Result<(String, u64)> {
        let path = if log_path.trim().is_empty() {
            "/var/log/syslog"
        } else {
            log_path.trim()
        };

        let file = Path::new(path);
        if !file.exists() {
            return Ok((String::new(), 0));
        }

        let meta = tokio::fs::metadata(file).await?;
        let len = meta.len();
        // 文件被轮转/截断时从头读取
        let start = if len < offset { 0 } else { offset };

        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let mut f = tokio::fs::File::open(file).await?;
        f.seek(std::io::SeekFrom::Start(start)).await?;
        let mut buf = Vec::new();
        let to_read = (len - start) as usize;
        buf.resize(to_read, 0);
        f.read_exact(&mut buf).await?;

        let content = String::from_utf8_lossy(&buf).to_string();
        Ok((content, len))
    }

    // 异步获取BIND9服务状态
    pub async fn get_status(&self) -> Result<String> {
        let output = Command::new("sudo")
            .arg("-n")
            .arg("systemctl")
            .arg("status")
            .arg(&self.service_name)
            .output()
            .await?;

        if output.status.success() {
            String::from_utf8(output.stdout).map_err(|e| anyhow!("Failed to parse status: {}", e))
        } else {
            // 服务未运行时也返回状态信息
            String::from_utf8(output.stderr).map_err(|e| anyhow!("Failed to parse status: {}", e))
        }
    }

    // 异步启动BIND9服务
    pub async fn start(&self) -> Result<()> {
        let output = Command::new("sudo")
            .arg("-n")
            .arg("systemctl")
            .arg("start")
            .arg(&self.service_name)
            .output()
            .await?;

        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(anyhow!("Failed to start service: {}", stderr))
        }
    }

    // 异步停止BIND9服务
    pub async fn stop(&self) -> Result<()> {
        let output = Command::new("sudo")
            .arg("-n")
            .arg("systemctl")
            .arg("stop")
            .arg(&self.service_name)
            .output()
            .await?;

        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(anyhow!("Failed to stop service: {}", stderr))
        }
    }

    // 异步重启BIND9服务
    pub async fn restart(&self) -> Result<()> {
        let output = Command::new("sudo")
            .arg("-n")
            .arg("systemctl")
            .arg("restart")
            .arg(&self.service_name)
            .output()
            .await?;

        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(anyhow!("Failed to restart service: {}", stderr))
        }
    }

    // 异步重新加载BIND9配置
    pub async fn reload(&self) -> Result<()> {
        let output = Command::new("sudo")
            .arg("-n")
            .arg("systemctl")
            .arg("reload")
            .arg(&self.service_name)
            .output()
            .await?;

        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(anyhow!("Failed to reload service: {}", stderr))
        }
    }

    // 执行 rndc 命令（仅允许白名单命令，参数是经过校验的单个 token）
    pub async fn rndc(&self, args: &[String]) -> Result<String> {
        if args.is_empty() {
            return Err(anyhow!("Empty rndc command"));
        }
        let allowed = [
            "status", "stats", "reconfig", "reload", "flush", "flushname", "flushtree",
            "querylog", "dumpdb", "freeze", "thaw", "notify", "retransfer", "validation",
            "tracing", "secroots", "managed-keys", "zonestatus", "showzone", "fetchlimit",
            "dnssec", "dnstap", "addzone", "delzone", "modzone", "nta", "vtka",
        ];
        if !allowed.contains(&args[0].as_str()) {
            return Err(anyhow!("rndc command not allowed: {}", args[0]));
        }
        for a in args {
            if a.contains('\n') || a.contains('\r') || a.contains(';') || a.contains('&')
                || a.contains('|') || a.contains('`') || a.contains('$') {
                return Err(anyhow!("Invalid character in rndc argument"));
            }
        }

        let output = Command::new("sudo")
            .arg("-n")
            .arg("rndc")
            .args(args)
            .output()
            .await?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() {
            Ok(combined)
        } else {
            Err(anyhow!("{}", combined.trim()))
        }
    }
}

// 首次运行时写入的默认配置文件
const DEFAULT_NAMED_CONF: &str = r#"// BIND9 main configuration
options {
    directory "/var/cache/bind";
    recursion yes;
    listen-on { any; };
};
"#;
