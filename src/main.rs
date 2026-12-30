use actix_web::{App, HttpServer};
use log::{error, info};
use std::env;
use std::io::Write;
use std::sync::Mutex;
use tokio::runtime::Runtime;

// 声明内部模块
mod auth;
mod bind9;
mod config;
mod db;
mod features;
mod i18n;
mod logs;
mod options_spec;
mod server;

// 同时将 env_logger 日志写入 stderr 与文件，便于在「管理日志 - fbindn 运行日志」中查看
struct TeeWriter {
    file: Mutex<Option<std::fs::File>>,
}

impl Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::io::stderr().write_all(buf)?;
        if let Ok(mut guard) = self.file.lock() {
            if let Some(f) = guard.as_mut() {
                if let Err(e) = f.write_all(buf) {
                    eprintln!("Failed to write log file: {}", e);
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()?;
        if let Ok(mut guard) = self.file.lock() {
            if let Some(f) = guard.as_mut() {
                if let Err(e) = f.flush() {
                    eprintln!("Failed to flush log file: {}", e);
                }
            }
        }
        Ok(())
    }
}

fn init_logger() {
    let log_path = env::var("FBINDN_LOG_FILE").unwrap_or_else(|_| "logs/fbindn.log".to_string());
    if let Some(parent) = std::path::Path::new(&log_path).parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                eprintln!("Failed to create log directory {}: {}", parent.display(), e);
            }
        }
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| eprintln!("Warning: cannot open log file {}: {}", log_path, e))
        .ok();

    let mut builder = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    builder.target(env_logger::Target::Pipe(Box::new(TeeWriter {
        file: Mutex::new(file),
    })));
    builder.format_timestamp_secs();
    builder.init();
}

fn main() -> std::io::Result<()> {
    init_logger();

    // 创建Tokio运行时
    let rt = Runtime::new()?;
    rt.block_on(async {
        // 读取配置文件
        let config_path =
            env::var("BIND9_WEBADMIN_CONFIG").unwrap_or_else(|_| "config.toml".to_string());
        let config = match config::Config::from_file(&config_path).await {
            Ok(cfg) => cfg,
            Err(e) => {
                error!("Failed to load configuration file: {}", e);
                std::process::exit(1);
            }
        };

        // 提前计算监听地址，随后将 config 所有权移入 AppData，避免整体克隆 Config
        let server_address = format!("{}:{}", config.server.host, config.server.port);
        // 创建应用数据
        let app_data = server::create_app_data(config).await;

        // 确保BIND9区域目录存在
        let bind9_manager = app_data.bind9_manager.read().clone();
        if let Err(e) = bind9_manager.ensure_zones_directory().await {
            error!("Failed to ensure zones directory exists: {}", e);
        }
        if let Err(e) = bind9_manager.ensure_config_file().await {
            error!("Failed to ensure config file exists: {}", e);
        }

        // 启动服务器
        info!("Starting BIND9 Web Admin on {}", server_address);

        HttpServer::new(move || {
            App::new()
                .app_data(app_data.clone())
                .configure(|cfg| server::config_routes(cfg, &app_data))
        })
        .bind(&server_address)?
        .run()
        .await
    })
}
