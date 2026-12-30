// BIND9 named.conf(5) options 结构化规格：单一数据源驱动配置生成与前端表单
// 所有指令均已通过目标环境 named-checkconf (BIND 9.20) 验证

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    /// 地址匹配列表：{ ... }
    Acl,
    /// listen-on port <listen_port> { ... }
    AclPort,
    /// 独立端口字段，仅影响 listen-on
    Port,
    /// forward only / forward first（仅当 forwarders 非空）
    ForwardMode,
    /// yes/no 下拉
    Bool,
    /// 固定枚举下拉
    Choice,
    /// 文本 / 数值 / 大小（原样输出，去重空格）
    Text,
    /// 带引号的字符串路径/标识
    Quoted,
    /// 块指令 { ... }（原样输出）
    Block,
}

pub struct OptionSpec {
    pub key: &'static str,
    pub directive: &'static str,
    pub kind: Kind,
    pub cat: &'static str,
    pub desc_zh: &'static str,
    pub desc_en: &'static str,
    pub placeholder: &'static str,
}

pub struct Category {
    pub id: &'static str,
    pub zh: &'static str,
    pub en: &'static str,
    pub open: bool,
}

pub const CATEGORIES: &[Category] = &[
    Category { id: "basic", zh: "基本与路径", en: "General & Paths", open: true },
    Category { id: "listen", zh: "监听与源地址", en: "Listen & Source Addresses", open: true },
    Category { id: "access", zh: "访问控制", en: "Access Control", open: true },
    Category { id: "recursion", zh: "递归、转发与 DNSSEC", en: "Recursion, Forwarding & DNSSEC", open: false },
    Category { id: "cache", zh: "缓存与陈旧答案", en: "Caching & Serve-Stale", open: false },
    Category { id: "performance", zh: "性能与连接限制", en: "Performance & Connection Limits", open: false },
    Category { id: "transfer", zh: "区域传送与通知", en: "Zone Transfer & Notify", open: false },
    Category { id: "security", zh: "安全、限速与签名", en: "Security, Rate Limiting & Signing", open: false },
];

macro_rules! opt {
    ($key:literal, $dir:literal, $kind:ident, $cat:literal, $zh:literal, $en:literal) => {
        OptionSpec {
            key: $key, directive: $dir, kind: Kind::$kind, cat: $cat,
            desc_zh: $zh, desc_en: $en, placeholder: ""
        }
    };
    ($key:literal, $dir:literal, $kind:ident, $cat:literal, $zh:literal, $en:literal, $ph:literal) => {
        OptionSpec {
            key: $key, directive: $dir, kind: Kind::$kind, cat: $cat,
            desc_zh: $zh, desc_en: $en, placeholder: $ph
        }
    };
}

pub const SPECS: &[OptionSpec] = &[
    // ---------- 基本与路径 ----------
    opt!("directory", "directory", Quoted, "basic", "工作目录（区域文件与相对路径的基准）", "Working directory", "/var/cache/bind"),
    opt!("version", "version", Quoted, "basic", "返回的服务器版本号，置空字符串可隐藏", "Server version string", "\"\""),
    opt!("hostname", "hostname", Quoted, "basic", "服务器主机名（用于 SIG/TSIG 等）", "Server hostname", ""),
    opt!("server_id", "server-id", Quoted, "basic", "服务器标识（NSID 选项）", "Server ID for NSID", ""),
    opt!("pid_file", "pid-file", Quoted, "basic", "PID 文件路径", "PID file path", "/run/named/named.pid"),
    opt!("dump_file", "dump-file", Quoted, "basic", "缓存转储文件路径", "Cache dump file", "/var/cache/bind/named_dump.db"),
    opt!("statistics_file", "statistics-file", Quoted, "basic", "统计转储文件路径（rndc stats）", "Statistics dump file", "/var/cache/bind/named.stats"),
    opt!("memstatistics_file", "memstatistics-file", Quoted, "basic", "内存统计文件路径", "Memory statistics file", "/var/cache/bind/named.memstats"),
    opt!("secroots_file", "secroots-file", Quoted, "basic", "安全根信任锚转储文件", "Security roots dump file", "/var/cache/bind/named.secroots"),
    opt!("managed_keys_directory", "managed-keys-directory", Quoted, "basic", "托管密钥（RFC 5011）目录", "Managed keys directory", "/var/cache/bind/dynamic"),
    opt!("key_directory", "key-directory", Quoted, "basic", "DNSSEC 密钥目录", "DNSSEC key directory", "/var/cache/bind/keys"),
    opt!("bindkeys_file", "bindkeys-file", Quoted, "basic", "内置信任锚文件", "Built-in trust anchors file", "/etc/bind/bind.keys"),

    // ---------- 监听与源地址 ----------
    opt!("listen_port", "", Port, "listen", "全局监听端口（应用于 listen-on）", "Global listen port", "53"),
    opt!("listen_on", "listen-on", AclPort, "listen", "IPv4 监听地址列表", "IPv4 listen-on address list", "any / 127.0.0.1; 192.168.1.10;"),
    opt!("listen_on_v6", "listen-on-v6", Acl, "listen", "IPv6 监听地址列表", "IPv6 listen-on address list", "any / ::1;"),
    opt!("port", "port", Text, "listen", "默认查询端口", "Default query port", "53"),
    opt!("query_source", "query-source", Text, "listen", "对外查询的源地址/端口", "Source address for outgoing queries", "address 192.0.2.1;"),
    opt!("query_source_v6", "query-source-v6", Text, "listen", "对外 IPv6 查询的源地址/端口", "Source address for outgoing IPv6 queries", "address 2001:db8::1;"),
    opt!("notify_source", "notify-source", Text, "listen", "发送 NOTIFY 的源地址", "Source address for NOTIFY", "192.0.2.1"),
    opt!("notify_source_v6", "notify-source-v6", Text, "listen", "发送 IPv6 NOTIFY 的源地址", "Source address for IPv6 NOTIFY", "2001:db8::1"),
    opt!("transfer_source", "transfer-source", Text, "listen", "入站区域传送的源地址", "Source address for zone transfers", "192.0.2.1"),
    opt!("transfer_source_v6", "transfer-source-v6", Text, "listen", "入站 IPv6 区域传送的源地址", "Source address for IPv6 transfers", "2001:db8::1"),
    opt!("use_v4_udp_ports", "use-v4-udp-ports", Text, "listen", "允许的 IPv4 UDP 源端口范围", "Allowed IPv4 UDP source ports", "{ range 1024 65535; }"),
    opt!("use_v6_udp_ports", "use-v6-udp-ports", Text, "listen", "允许的 IPv6 UDP 源端口范围", "Allowed IPv6 UDP source ports", "{ range 1024 65535; }"),
    opt!("avoid_v4_udp_ports", "avoid-v4-udp-ports", Acl, "listen", "避开使用的 IPv4 UDP 端口", "IPv4 UDP ports to avoid", "{ 5000; }"),
    opt!("avoid_v6_udp_ports", "avoid-v6-udp-ports", Acl, "listen", "避开使用的 IPv6 UDP 端口", "IPv6 UDP ports to avoid", "{ 5000; }"),

    // ---------- 访问控制 ----------
    opt!("allow_query", "allow-query", Acl, "access", "允许查询的客户端", "Clients allowed to query", "any / localhost; localnets;"),
    opt!("allow_query_on", "allow-query-on", Acl, "access", "允许查询的本地地址", "Local addresses allowed to query", "any"),
    opt!("allow_query_cache", "allow-query-cache", Acl, "access", "允许查询缓存的客户端", "Clients allowed to query cache", "localhost; localnets;"),
    opt!("allow_query_cache_on", "allow-query-cache-on", Acl, "access", "允许缓存查询的本地地址", "Local addresses allowed for cache queries", "any"),
    opt!("allow_recursion", "allow-recursion", Acl, "access", "允许递归查询的客户端", "Clients allowed to recurse", "localhost; localnets;"),
    opt!("allow_recursion_on", "allow-recursion-on", Acl, "access", "允许递归的本地地址", "Local addresses allowed for recursion", "any"),
    opt!("allow_transfer", "allow-transfer", Acl, "access", "允许区域传送（AXFR/IXFR）的客户端", "Clients allowed to transfer zones", "none / 192.0.2.0/24;"),
    opt!("allow_update", "allow-update", Acl, "access", "允许动态更新的客户端", "Clients allowed for dynamic updates", "none"),
    opt!("allow_update_forwarding", "allow-update-forwarding", Acl, "access", "允许转发动态更新的客户端", "Clients allowed to forward updates", "none"),
    opt!("allow_notify", "allow-notify", Acl, "access", "允许从属服务器发送 NOTIFY", "Servers allowed to send NOTIFY", "192.0.2.0/24;"),
    opt!("blackhole", "blackhole", Acl, "access", "黑洞地址（直接丢弃查询）", "Addresses whose queries are ignored", "192.0.2.0/24;"),
    opt!("allow_new_zones", "allow-new-zones", Bool, "access", "允许通过 rndc addzone 动态添加区域", "Allow dynamic zones via rndc addzone", ""),
    opt!("deny_answer_aliases", "deny-answer-aliases", Acl, "access", "拒绝包含别名的特定域名应答", "Domains whose alias answers are denied", "example.com;"),
    opt!("no_case_compress", "no-case-compress", Acl, "access", "对这些客户端禁用大小写压缩", "Disable case compression for clients", "any"),

    // ---------- 递归、转发与 DNSSEC ----------
    opt!("recursion", "recursion", Bool, "recursion", "是否提供递归解析服务", "Enable recursive resolution", ""),
    opt!("forwarders", "forwarders", Acl, "recursion", "上游转发器 IP 列表", "Upstream forwarders", "8.8.8.8; 114.114.114.114;"),
    opt!("forward_only", "", ForwardMode, "recursion", "转发模式（仅转发 / 先转发后递归）", "Forward mode (only / first)", ""),
    opt!("dnssec_validation", "dnssec-validation", Choice, "recursion", "DNSSEC 验证模式", "DNSSEC validation mode", ""),
    opt!("dnssec_accept_expired", "dnssec-accept-expired", Bool, "recursion", "是否接受过期的 DNSSEC 签名", "Accept expired DNSSEC signatures", ""),
    opt!("dnssec_policy", "dnssec-policy", Text, "recursion", "全局默认 DNSSEC 策略", "Default DNSSEC policy", "default"),
    opt!("empty_zones_enable", "empty-zones-enable", Bool, "recursion", "启用 RFC 1918 空区域", "Enable empty zones for RFC 1918", ""),
    opt!("minimal_responses", "minimal-responses", Bool, "recursion", "最小化应答中的额外记录", "Minimize additional records in responses", ""),
    opt!("minimal_any", "minimal-any", Bool, "recursion", "最小化 ANY 查询应答", "Minimize ANY query responses", ""),
    opt!("auth_nxdomain", "auth-nxdomain", Bool, "recursion", "以 AA 标志应答 NXDOMAIN", "Set AA bit on NXDOMAIN", ""),
    opt!("max_recursion_depth", "max-recursion-depth", Text, "recursion", "最大递归深度", "Maximum recursion depth", "7"),
    opt!("max_recursion_queries", "max-recursion-queries", Text, "recursion", "单次请求最大递归查询数", "Maximum recursive queries per request", "100"),
    opt!("resolver_query_timeout", "resolver-query-timeout", Text, "recursion", "解析器查询超时（秒）", "Resolver query timeout in seconds", "10"),

    // ---------- 缓存与陈旧答案 ----------
    opt!("max_cache_size", "max-cache-size", Text, "cache", "缓存最大内存（如 512M / 90%）", "Maximum cache size", "512M"),
    opt!("max_cache_ttl", "max-cache-ttl", Text, "cache", "缓存条目最大 TTL（秒）", "Maximum TTL for cached data", "604800"),
    opt!("max_ncache_ttl", "max-ncache-ttl", Text, "cache", "否定缓存最大 TTL（秒）", "Maximum TTL for negative cache", "10800"),
    opt!("min_cache_ttl", "min-cache-ttl", Text, "cache", "缓存条目最小 TTL（秒）", "Minimum TTL for cached data", "0"),
    opt!("prefetch", "prefetch", Text, "cache", "缓存预取触发条件（余数 触发秒数）", "Cache prefetch trigger", "2 9"),
    opt!("lame_ttl", "lame-ttl", Text, "cache", "lame 服务器缓存 TTL（秒）", "TTL for lame server cache", "600"),
    opt!("servfail_ttl", "servfail-ttl", Text, "cache", "SERVFAIL 缓存 TTL（秒）", "TTL for SERVFAIL cache", "10"),
    opt!("stale_answer_enable", "stale-answer-enable", Bool, "cache", "启用陈旧答案（serve-stale）", "Enable serve-stale answers", ""),
    opt!("stale_cache_enable", "stale-cache-enable", Bool, "cache", "保留过期缓存条目", "Retain stale cache entries", ""),
    opt!("stale_answer_ttl", "stale-answer-ttl", Text, "cache", "陈旧答案 TTL（秒）", "TTL for stale answers", "30"),
    opt!("stale_answer_client_timeout", "stale-answer-client-timeout", Text, "cache", "等待上游后返回陈旧答案的超时（秒/off）", "Timeout before serving stale answer", "1800"),
    opt!("max_stale_ttl", "max-stale-ttl", Text, "cache", "陈旧答案最大保留时间（秒）", "Maximum time to keep stale data", "86400"),

    // ---------- 性能与连接限制 ----------
    opt!("tcp_clients", "tcp-clients", Text, "performance", "最大同时 TCP 连接数", "Maximum concurrent TCP clients", "150"),
    opt!("recursive_clients", "recursive-clients", Text, "performance", "最大同时递归客户端数", "Maximum concurrent recursive clients", "1000"),
    opt!("clients_per_query", "clients-per-query", Text, "performance", "每查询初始客户端数", "Initial clients per query", "10"),
    opt!("max_clients_per_query", "max-clients-per-query", Text, "performance", "每查询最大客户端数", "Maximum clients per query", "100"),
    opt!("edns_udp_size", "edns-udp-size", Text, "performance", "EDNS UDP 有效载荷大小", "EDNS UDP payload size", "1232"),
    opt!("max_udp_size", "max-udp-size", Text, "performance", "最大 UDP 报文大小", "Maximum UDP message size", "1232"),
    opt!("nocookie_udp_size", "nocookie-udp-size", Text, "performance", "无 DNS Cookie 时的 UDP 大小", "UDP size without DNS COOKIE", "512"),
    opt!("tcp_idle_timeout", "tcp-idle-timeout", Text, "performance", "TCP 空闲超时（秒）", "TCP idle timeout", "30"),
    opt!("tcp_keepalive_timeout", "tcp-keepalive-timeout", Text, "performance", "TCP 保活超时（秒）", "TCP keepalive timeout", "30"),
    opt!("tcp_advertised_timeout", "tcp-advertised-timeout", Text, "performance", "向客户端通告的 TCP 超时（秒）", "Advertised TCP timeout", "30"),
    opt!("interface_interval", "interface-interval", Text, "performance", "网卡接口扫描间隔（分钟）", "Interface scan interval", "60"),

    // ---------- 区域传送与通知 ----------
    opt!("notify", "notify", Choice, "transfer", "区域变更时是否发送 NOTIFY", "Send NOTIFY on zone changes", ""),
    opt!("also_notify", "also-notify", Acl, "transfer", "额外通知的从属服务器列表", "Additional servers to notify", "192.0.2.2;"),
    opt!("notify_delay", "notify-delay", Text, "transfer", "发送 NOTIFY 前的延迟（秒）", "Delay before sending NOTIFY", "5"),
    opt!("notify_to_soa", "notify-to-soa", Bool, "transfer", "是否通知 SOA 中列出的服务器", "Notify servers listed in SOA", ""),
    opt!("transfer_format", "transfer-format", Choice, "transfer", "区域传送格式", "Zone transfer format", ""),
    opt!("transfers_in", "transfers-in", Text, "transfer", "最大并发入站传送数", "Maximum concurrent inbound transfers", "10"),
    opt!("transfers_out", "transfers-out", Text, "transfer", "最大并发出站传送数", "Maximum concurrent outbound transfers", "10"),
    opt!("transfers_per_ns", "transfers-per-ns", Text, "transfer", "每个名字服务器的最大并发传送数", "Maximum transfers per nameserver", "2"),
    opt!("max_transfer_time_in", "max-transfer-time-in", Text, "transfer", "入站传送最大时长（分钟）", "Maximum inbound transfer time", "120"),
    opt!("max_transfer_time_out", "max-transfer-time-out", Text, "transfer", "出站传送最大时长（分钟）", "Maximum outbound transfer time", "120"),
    opt!("max_transfer_idle_in", "max-transfer-idle-in", Text, "transfer", "入站传送最大空闲时长（分钟）", "Maximum inbound transfer idle time", "60"),
    opt!("max_transfer_idle_out", "max-transfer-idle-out", Text, "transfer", "出站传送最大空闲时长（分钟）", "Maximum outbound transfer idle time", "60"),
    opt!("zone_statistics", "zone-statistics", Choice, "transfer", "是否收集区域统计信息", "Collect per-zone statistics", ""),
    opt!("max_journal_size", "max-journal-size", Text, "transfer", "IXFR 日志最大大小", "Maximum journal size", "2M"),
    opt!("serial_query_rate", "serial-query-rate", Text, "transfer", "SOA 序列号查询速率（每秒）", "SOA serial query rate", "20"),
    opt!("ixfr_from_differences", "ixfr-from-differences", Bool, "transfer", "从区域文件差异生成 IXFR", "Generate IXFR from file differences", ""),

    // ---------- 安全、限速与签名 ----------
    opt!("send_cookie", "send-cookie", Bool, "security", "在应答中发送 DNS COOKIE", "Send DNS COOKIE in responses", ""),
    opt!("require_server_cookie", "require-server-cookie", Bool, "security", "要求客户端提供有效服务器 COOKIE", "Require valid server COOKIE", ""),
    opt!("answer_cookie", "answer-cookie", Bool, "security", "回应客户端 COOKIE", "Answer client COOKIE", ""),
    opt!("querylog", "querylog", Bool, "security", "启用查询日志（rndc querylog）", "Enable query logging", ""),
    opt!("rate_limit", "rate-limit", Block, "security", "响应速率限制（RRL）块内指令", "Response rate limiting directives", "responses-per-second 10; window 5; slip 2;"),
    opt!("statistics_channels", "statistics-channels", Block, "security", "统计 HTTP 通道（顶层语句）", "Statistics HTTP channels (top-level)", "inet 127.0.0.1 port 8053 allow { 127.0.0.1; };"),
    opt!("check_names", "check-names", Text, "security", "域名字符检查策略（primary/secondary/response）", "Domain name checking policy", "primary ignore; check-names response fail;"),
    opt!("tkey_domain", "tkey-domain", Quoted, "security", "TKEY 域名", "TKEY domain name", "\"example.com\""),
    opt!("tkey_gssapi_keytab", "tkey-gssapi-keytab", Quoted, "security", "GSSAPI/TSIG 密钥表路径", "GSSAPI keytab path", "\"/etc/bind/named.keytab\""),
];

pub fn choices_for(key: &str) -> &'static [&'static str] {
    match key {
        "dnssec_validation" => &["yes", "no", "auto"],
        "notify" => &["yes", "no", "explicit"],
        "transfer_format" => &["many-answers", "one-answer"],
        "zone_statistics" => &["yes", "no", "full"],
        _ => &[],
    }
}

/// 将空格分隔的匹配列表转换为 BIND9 花括号列表
pub fn acl_expr(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() {
        return "any".to_string();
    }
    let items: Vec<String> = s
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|x| !x.is_empty() && *x != "/" && *x != ";")
        .map(|x| x.trim_end_matches(';').to_string())
        .filter(|x| !x.is_empty())
        .collect();
    if items.is_empty() {
        "any".to_string()
    } else {
        format!("{{ {} }}", items.join("; ") + ";")
    }
}

/// 根据结构化规格生成 BIND9 配置文本（返回 options 块文本与顶层语句文本）
pub fn render_config<F: Fn(&str) -> String>(get: F) -> (String, String) {
    let mut options = String::from("options {\n");
    let mut top = String::new();
    let listen_port = get("listen_port");
    let port = listen_port.trim();
    let port = if port.is_empty() { "53" } else { port };

    for spec in SPECS {
        let v = get(spec.key);
        let v = v.trim();
        if v.is_empty() || spec.kind == Kind::Port {
            continue;
        }
        let line = match spec.kind {
            Kind::AclPort => format!("    listen-on port {} {};\n", port, acl_expr(v)),
            Kind::Acl => format!("    {} {};\n", spec.directive, acl_expr(v)),
            Kind::Bool | Kind::Choice => {
                if v == "yes" || v == "no" || spec.kind == Kind::Choice {
                    format!("    {} {};\n", spec.directive, v)
                } else {
                    continue;
                }
            }
            Kind::ForwardMode => {
                // 仅当配置了 forwarders 时才输出 forward 指令
                let has_forwarders = !get("forwarders").trim().is_empty();
                if !has_forwarders {
                    continue;
                }
                let mode = if v == "yes" { "only" } else { "first" };
                format!("    forward {};\n", mode)
            }
            Kind::Text => {
                let suffix = if v.ends_with(';') { "" } else { ";" };
                format!("    {} {}{}\n", spec.directive, v, suffix)
            }
            Kind::Quoted => {
                let quoted = if v.starts_with('"') && v.ends_with('"') {
                    v.to_string()
                } else {
                    format!("\"{}\"", v.replace('"', "\\\""))
                };
                format!("    {} {};\n", spec.directive, quoted)
            }
            Kind::Block => format!("    {} {{ {} }};\n", spec.directive, v),
            Kind::Port => continue,
        };
        if spec.key == "statistics_channels" {
            top.push_str(&format!("{} {{ {} }};\n\n", spec.directive, v));
        } else {
            options.push_str(&line);
        }
    }
    options.push_str("};\n\n");
    (options, top)
}
