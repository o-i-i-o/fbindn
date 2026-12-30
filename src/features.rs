// 进阶功能后端：统计解析、TSIG/DNSSEC 密钥管理、配置导入导出、AXFR 区域传送
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;

// ==================== 统计解析 ====================

#[derive(Debug, Clone, Serialize)]
pub struct StatItem {
    pub label: String,
    pub value: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatSection {
    pub name: String,
    pub view: Option<String>,
    pub items: Vec<StatItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsData {
    pub timestamp: Option<u64>,
    pub sections: Vec<StatSection>,
    pub raw: String,
}

/// 解析 BIND9 `named.stats`（文本统计转储）为结构化数据
pub fn parse_named_stats(content: &str) -> StatsData {
    let mut timestamp = None;
    let mut sections: Vec<StatSection> = Vec::new();
    let mut current: Option<StatSection> = None;
    let mut current_section_name = String::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("+++ Statistics Dump +++") {
            let ts = rest.trim().trim_matches(|c| c == '(' || c == ')');
            timestamp = ts.parse::<u64>().ok();
            continue;
        }
        if trimmed.starts_with("++ ") && trimmed.ends_with(" ++") {
            if let Some(sec) = current.take() {
                if !sec.items.is_empty() {
                    sections.push(sec);
                }
            }
            let name = trimmed[3..trimmed.len() - 3].trim().to_string();
            current_section_name.clone_from(&name);
            current = Some(StatSection {
                name,
                view: None,
                items: Vec::new(),
            });
            continue;
        }
        if trimmed.starts_with("[View: ") && trimmed.ends_with(']') {
            if let Some(sec) = current.take() {
                if !sec.items.is_empty() {
                    sections.push(sec);
                }
            }
            let view = trimmed[7..trimmed.len() - 1].trim().to_string();
            current = Some(StatSection {
                name: current_section_name.clone(),
                view: Some(view),
                items: Vec::new(),
            });
            continue;
        }
        let mut parts = trimmed.splitn(2, ' ');
        if let (Some(num), Some(label)) = (parts.next(), parts.next()) {
            if let Ok(value) = num.parse::<u64>() {
                let label = label.trim().to_string();
                if label.is_empty() {
                    continue;
                }
                if let Some(sec) = current.as_mut() {
                    sec.items.push(StatItem { label, value });
                }
            }
        }
    }
    if let Some(sec) = current {
        if !sec.items.is_empty() {
            sections.push(sec);
        }
    }

    StatsData {
        timestamp,
        sections,
        raw: content.to_string(),
    }
}

/// 从 named.stats 中取指定段落的键值映射（汇总所有 view）
pub fn stat_values(data: &StatsData, section_name: &str) -> Vec<StatItem> {
    let mut map: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for sec in &data.sections {
        if sec.name == section_name {
            for item in &sec.items {
                *map.entry(item.label.clone()).or_insert(0) += item.value;
            }
        }
    }
    map.into_iter()
        .map(|(label, value)| StatItem { label, value })
        .collect()
}

// ==================== TSIG 密钥 ====================

#[derive(Debug, Clone, Serialize)]
pub struct TsigKey {
    pub name: String,
    pub algorithm: String,
    pub secret: String,
    pub created_at: String,
}

pub fn valid_identifier(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

pub fn valid_tsig_algorithm(alg: &str) -> bool {
    matches!(
        alg,
        "hmac-sha256" | "hmac-sha384" | "hmac-sha512" | "hmac-sha1"
    )
}

/// 调用 tsig-keygen 生成密钥，返回 (name, algorithm, secret)
pub async fn generate_tsig_key(name: &str, algorithm: &str) -> Result<(String, String, String)> {
    if !valid_identifier(name) {
        return Err(anyhow!("Invalid key name"));
    }
    if !valid_tsig_algorithm(algorithm) {
        return Err(anyhow!("Unsupported algorithm"));
    }
    let output = Command::new("tsig-keygen")
        .arg("-a")
        .arg(algorithm)
        .arg(name)
        .output()
        .await?;
    if !output.status.success() {
        return Err(anyhow!(
            "tsig-keygen failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut key_name = String::new();
    let mut algo = String::new();
    let mut secret = String::new();
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("key \"") {
            if let Some(end) = rest.find('"') {
                key_name = rest[..end].to_string();
            }
        } else if let Some(rest) = l.strip_prefix("algorithm ") {
            algo = rest.trim().trim_end_matches(';').trim_matches('"').to_string();
        } else if let Some(rest) = l.strip_prefix("secret ") {
            secret = rest.trim().trim_end_matches(';').trim_matches('"').to_string();
        }
    }
    if key_name.is_empty() || algo.is_empty() || secret.is_empty() {
        return Err(anyhow!("Failed to parse tsig-keygen output"));
    }
    Ok((key_name, algo, secret))
}

/// 生成可直接 include 到 named.conf 的 key 定义块
pub fn render_tsig_conf(keys: &[TsigKey]) -> String {
    let mut out = String::from("// TSIG keys managed by bind9-webadmin\n");
    for k in keys {
        out.push_str(&format!(
            "key \"{}\" {{\n    algorithm {};\n    secret \"{}\";\n}};\n",
            k.name, k.algorithm, k.secret
        ));
    }
    out
}

// ==================== DNSSEC 密钥 ====================

#[derive(Debug, Clone, Serialize)]
pub struct DnssecKey {
    pub filename: String,
    pub zone: String,
    pub algorithm: String,
    pub key_id: String,
    pub role: String,
    pub flags: String,
}

pub fn valid_dnssec_algorithm(alg: &str) -> bool {
    matches!(
        alg,
        "ECDSAP256SHA256"
            | "ECDSAP384SHA384"
            | "ED25519"
            | "ED448"
            | "RSASHA256"
            | "RSASHA512"
    )
}

const ALGORITHM_NAMES: &[(&str, &str)] = &[
    ("1", "RSAMD5"),
    ("5", "RSASHA1"),
    ("7", "NSEC3RSASHA1"),
    ("8", "RSASHA256"),
    ("10", "RSASHA512"),
    ("13", "ECDSAP256SHA256"),
    ("14", "ECDSAP384SHA384"),
    ("15", "ED25519"),
    ("16", "ED448"),
];

fn algorithm_name(num: &str) -> String {
    ALGORITHM_NAMES
        .iter()
        .find(|(n, _)| *n == num)
        .map(|(_, name)| name.to_string())
        .unwrap_or_else(|| format!("alg#{}", num))
}

/// 调用 dnssec-keygen 生成 ZSK/KSK，返回生成的文件基名
pub async fn generate_dnssec_key(
    dir: &Path,
    zone: &str,
    algorithm: &str,
    ksk: bool,
) -> Result<String> {
    if !valid_identifier(zone) {
        return Err(anyhow!("Invalid zone name"));
    }
    if !valid_dnssec_algorithm(algorithm) {
        return Err(anyhow!("Unsupported DNSSEC algorithm"));
    }
    std::fs::create_dir_all(dir)?;
    let mut cmd = Command::new("dnssec-keygen");
    cmd.arg("-K").arg(dir).arg("-a").arg(algorithm);
    if algorithm.starts_with("RSA") {
        cmd.arg("-b").arg("2048");
    }
    if ksk {
        cmd.arg("-f").arg("KSK");
    }
    cmd.arg("-n").arg("ZONE").arg(zone);
    let output = cmd.output().await?;
    if !output.status.success() {
        return Err(anyhow!(
            "dnssec-keygen failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// 扫描目录中的 K*.key 文件，解析 DNSSEC 密钥信息
pub fn list_dnssec_keys(dir: &Path) -> Vec<DnssecKey> {
    let mut result = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return result,
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().and_then(|s| s.to_str()) == Some("key")
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| n.starts_with('K'))
                    .unwrap_or(false)
        })
        .collect();
    files.sort();
    for path in files {
        let filename = path.file_name().unwrap_or_default().to_string_lossy().to_string();
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        // 文件名格式：K<zone>.+<alg>+<id>.key
        let stem = filename.trim_end_matches(".key");
        let mut zone = String::new();
        let mut alg_num = String::new();
        let mut key_id = String::new();
        if let Some(pos) = stem.rfind(".+") {
            zone = stem[..pos].to_string();
            let tail = &stem[pos + 2..];
            let mut parts = tail.split('+');
            alg_num = parts.next().unwrap_or("").to_string();
            key_id = parts.next().unwrap_or("").to_string();
        }
        let mut flags = String::new();
        let mut alg_line = String::new();
        for line in content.lines() {
            if line.starts_with(';') {
                continue;
            }
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 7 && cols[3] == "DNSKEY" {
                flags = cols[4].to_string();
                alg_line = cols[5].to_string();
                break;
            }
        }
        let role = match flags.as_str() {
            "257" => "KSK".to_string(),
            "256" => "ZSK".to_string(),
            _ => "-".to_string(),
        };
        let algorithm = if alg_line.is_empty() {
            algorithm_name(&alg_num)
        } else {
            algorithm_name(&alg_line)
        };
        result.push(DnssecKey {
            filename,
            zone,
            algorithm,
            key_id,
            role,
            flags,
        });
    }
    result
}

/// 删除 DNSSEC 密钥（同时删除 .key 与 .private/.state 文件）
pub fn delete_dnssec_key(dir: &Path, filename: &str) -> Result<()> {
    if !filename.starts_with('K') || !filename.ends_with(".key") || filename.contains('/') || filename.contains("..") {
        return Err(anyhow!("Invalid key filename"));
    }
    let stem = filename.trim_end_matches(".key");
    for ext in &["key", "private", "state"] {
        let p = dir.join(format!("{}.{}", stem, ext));
        if p.exists() {
            std::fs::remove_file(p)?;
        }
    }
    Ok(())
}

// ==================== 配置导入导出 ====================

/// 用 tar 打包数据目录中的核心配置到 gzip 归档
pub fn export_archive(data_dir: &Path, out_path: &Path) -> Result<()> {
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut entries = vec!["named.conf".to_string()];
    for name in &["conf", "zones", "keys", "webadmin.db", "named.conf.backup"] {
        if data_dir.join(name).exists() {
            entries.push(name.to_string());
        }
    }
    let output = std::process::Command::new("tar")
        .arg("-czf")
        .arg(out_path)
        .arg("-C")
        .arg(data_dir)
        .args(&entries)
        .output()?;
    if !output.status.success() {
        return Err(anyhow!(
            "tar failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

/// 校验归档安全性并返回文件列表（拒绝路径穿越与符号链接）
pub fn validate_archive(archive: &Path) -> Result<Vec<String>> {
    let output = std::process::Command::new("tar")
        .arg("-tvzf")
        .arg(archive)
        .output()?;
    if !output.status.success() {
        return Err(anyhow!(
            "Invalid gzip/tar archive: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut files = Vec::new();
    for line in text.lines() {
        let mode = line.chars().next().unwrap_or('-');
        if mode == 'l' {
            return Err(anyhow!("Archive contains symlinks, refused"));
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let name = *parts.last().ok_or_else(|| anyhow!("Malformed tar listing"))?;
        if name.starts_with('/') || name.contains("..") || name.contains('\0') {
            return Err(anyhow!("Archive contains unsafe path: {}", name));
        }
        files.push(name.to_string());
    }
    if files.is_empty() {
        return Err(anyhow!("Archive is empty"));
    }
    if !files.iter().any(|f| f == "named.conf" || f.starts_with("named.conf/")) {
        return Err(anyhow!("Archive does not contain named.conf"));
    }
    Ok(files)
}

/// 解压归档到数据目录（覆盖前由调用方做备份与清理）
pub fn extract_archive(archive: &Path, data_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let output = std::process::Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(data_dir)
        .output()?;
    if !output.status.success() {
        return Err(anyhow!(
            "Extract failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

/// 安全过滤单个文件名（用于下载）
pub fn safe_download_name(filename: &str) -> String {
    let base = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download");
    let filtered: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect();
    if filtered.is_empty() {
        "download".to_string()
    } else {
        filtered
    }
}

// ==================== AXFR / DNS 原始报文工具 ====================

/// 调用内置 Python AXFR 查询脚本
pub async fn axfr_query(script: &Path, server: &str, zone: &str) -> Result<String> {
    if zone.trim().is_empty() {
        return Err(anyhow!("Zone name is required"));
    }
    let srv = if server.trim().is_empty() {
        "127.0.0.1".to_string()
    } else {
        server.trim().to_string()
    };
    let output = Command::new("python3")
        .arg(script)
        .arg("--server")
        .arg(&srv)
        .arg("--zone")
        .arg(zone.trim())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success() {
        Ok(stdout.to_string())
    } else {
        Err(anyhow!("{}", if !stderr.trim().is_empty() { stderr.trim() } else { stdout.trim() }))
    }
}
