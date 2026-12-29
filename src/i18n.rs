use actix_web::HttpRequest;
use lazy_static::lazy_static;
use std::collections::HashMap;

// 定义支持的语言
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    Chinese,
    English,
}

impl Language {
    // 从请求解析语言：URL 参数 lang > Cookie lang > Accept-Language > 默认中文
    pub fn from_request(req: &HttpRequest) -> Language {
        // 1. URL 查询参数（用于切换语言）
        let query = req.query_string();
        for pair in query.split('&') {
            if let Some(value) = pair.strip_prefix("lang=") {
                return Language::from_code(value);
            }
        }

        // 2. Cookie（语言切换后持久保存）
        if let Some(cookie) = req.cookie("lang") {
            return Language::from_code(cookie.value());
        }

        // 3. Accept-Language 请求头
        if let Some(header) = req.headers().get("accept-language") {
            if let Ok(value) = header.to_str() {
                if value.to_lowercase().contains("en") {
                    return Language::English;
                }
            }
        }

        Language::Chinese
    }

    // 语言代码解析
    fn from_code(code: &str) -> Language {
        let code = code.trim().to_lowercase();
        if code.starts_with("en") {
            Language::English
        } else {
            Language::Chinese
        }
    }

    // 语言显示名称
    pub fn display_name(&self) -> &'static str {
        match self {
            Language::Chinese => "中文",
            Language::English => "English",
        }
    }

    // 获取该语言的翻译表
    pub fn get_translations(&self) -> &'static HashMap<&'static str, &'static str> {
        match self {
            Language::Chinese => &*ZH_TRANSLATIONS,
            Language::English => &*EN_TRANSLATIONS,
        }
    }
}

lazy_static! {
    // 中文翻译表
    static ref ZH_TRANSLATIONS: HashMap<&'static str, &'static str> = {
        let mut map = HashMap::new();
        map.insert("title", "BIND9 Web 管理控制台");
        map.insert("home_title", "首页");
        map.insert("login", "登录");
        map.insert("logout", "退出登录");
        map.insert("username", "用户名");
        map.insert("password", "密码");
        map.insert("password_placeholder", "请输入密码");
        map.insert("new_password_placeholder", "输入新密码（留空则不修改）");
        map.insert("invalid_credentials", "用户名或密码错误");
        map.insert("save", "保存");
        map.insert("cancel", "返回");
        map.insert("edit", "编辑");
        map.insert("delete", "删除");
        map.insert("create", "创建");
        map.insert("actions", "操作");
        map.insert("close", "关闭");
        map.insert("error", "错误");
        map.insert("success", "成功");
        map.insert("message", "消息");

        // 首页/服务
        map.insert("service_status", "BIND9 服务状态");
        map.insert("service_control", "服务控制");
        map.insert("start", "启动");
        map.insert("stop", "停止");
        map.insert("restart", "重启");
        map.insert("reload", "重新加载");

        // 区域
        map.insert("zones_title", "区域管理");
        map.insert("zone_name", "区域名称");
        map.insert("zone_content", "区域内容");
        map.insert("zone_dir_not_exists", "区域目录不存在");
        map.insert("create_zone", "创建新区域");
        map.insert("zone_type", "区域类型");
        map.insert("default_ttl", "默认 TTL（秒）");
        map.insert("primary_ns", "主名称服务器");
        map.insert("admin_email", "管理员邮箱");
        map.insert("ns_ip", "主 NS 的 IP（可选，自动生成 A 记录）");
        map.insert("reverse_zone", "PTR 反向区域");
        map.insert("generate", "生成");
        map.insert("zone_view_label", "所属视图");
        map.insert("no_view", "不使用视图");
        map.insert("forward_mode", "forward 模式");
        map.insert("forward_first", "first（先转发，失败则递归）");
        map.insert("forward_only", "only（仅转发）");
        map.insert("masters_label", "masters（主服务器 IP，逗号/空格分隔）");
        map.insert("soa_title", "SOA 记录");
        map.insert("auto_serial", "自动重置 serial（按日期）");
        map.insert("records", "资源记录");
        map.insert("add_record", "添加记录");
        map.insert("record_label", "名称（@ = 区域本身）");
        map.insert("record_ttl_label", "TTL（0 = 默认）");
        map.insert("record_type", "记录类型");
        map.insert("record_value", "值");
        map.insert("file_extras", "zone 文件附加内容（无法结构化解析的原始行，原样保留在文件末尾）");
        map.insert("zone_extra", "zone 块附加指令（named.conf，每行一条）");
        map.insert("zone_settings", "区域设置");
        map.insert("slave_forward_params", "slave / forward 参数");
        map.insert("zone_list_empty", "尚无区域，点击右上角创建。");
        map.insert("type_label", "类型");
        map.insert("view_col", "视图");
        map.insert("confirm_delete_zone", "确认删除该区域？此操作将删除数据库记录和区域文件。");
        map.insert("confirm_delete_user", "确认删除该用户？");
        map.insert("legacy_badge", "未入库");

        // 全局选项
        map.insert("options_title", "全局选项");
        map.insert("unset", "未设置");
        map.insert("listen", "监听");
        map.insert("listen_port", "监听端口");
        map.insert("listen_on_label", "listen-on（IPv4，逗号/空格分隔，留空=any）");
        map.insert("listen_on_v6_label", "listen-on-v6（IPv6，留空=不配置）");
        map.insert("recursion_access", "递归与访问控制");
        map.insert("forwarding", "转发");
        map.insert("forwarders_label", "forwarders（上游 DNS，逗号/空格分隔）");
        map.insert("others", "其他");
        map.insert("directory_label", "directory（工作目录）");
        map.insert("extra_options_label", "其他 options 指令（每行一条，原样输出，可覆盖所有 BIND9 功能）");

        // ACL / 视图
        map.insert("acls_title", "ACL 定义（命名访问控制列表，可在 allow-* 中引用）");
        map.insert("acl_name", "名称");
        map.insert("acl_match", "匹配列表（IP/网段/any/localhost，空格分隔）");
        map.insert("add_acl", "添加 ACL");
        map.insert("views_title", "视图（view，定义后所有区域将按视图分组，可按客户端来源区分解析）");
        map.insert("view_name_label", "视图名称");
        map.insert("view_match_label", "match-clients（IP/网段/any/localhost，空格分隔，留空=any）");
        map.insert("add_view", "添加视图");
        map.insert("views_hint", "使用视图时，未指定视图的区域将归入 \"default\" 视图（match-clients any）。");

        // 日志配置
        map.insert("logging_title", "日志配置");
        map.insert("logging_enable", "启用 logging 配置块");
        map.insert("queries_file_label", "查询日志文件路径（category queries）");
        map.insert("queries_severity_label", "查询日志级别");
        map.insert("default_severity_label", "default 类别级别（可选）");
        map.insert("logging_extra", "自定义 logging 块内容（非空时替代上方简单配置，每行一条指令）");

        // 日志查看
        map.insert("logs_title", "BIND9 日志");
        map.insert("log_file_label", "日志文件");
        map.insert("recent_logs", "最近 100 行");
        map.insert("live_logs", "实时日志（SSE 推送）");
        map.insert("sse_connected", "已连接");
        map.insert("sse_disconnected", "已断开（自动重连）");

        // 配置查看
        map.insert("config_title", "配置文件");
        map.insert("config_valid", "配置有效");
        map.insert("config_hint", "本文件由 Web 表单配置自动生成，请通过「全局选项」「区域管理」「日志配置」修改");

        // 诊断
        map.insert("diagnostics_title", "诊断工具");
        map.insert("dig_server_label", "DNS 服务器");
        map.insert("dig_default_hint", "留空 = 系统默认");
        map.insert("dig_domain", "域名");
        map.insert("query_result", "查询结果");

        // 用户管理
        map.insert("users_title", "用户管理");
        map.insert("create_user_title", "创建用户");
        map.insert("edit_user_title", "编辑用户");
        map.insert("user_not_found", "用户不存在");
        map.insert("cannot_delete_self", "不能删除自己的账户");
        map.insert("admin", "管理员");
        map.insert("admin_desc", "管理员可以管理用户和所有配置");
        map.insert("password_min_hint", "密码至少 8 个字符");

        // 消息
        map.insert("msg_conf_reload", "named.conf 已生成，BIND9 已重新加载");
        map.insert("msg_conf_noreload", "named.conf 已生成（BIND9 未运行，跳过重新加载）");
        map.insert("msg_conf_write_fail", "配置文件写入失败");
        map.insert("msg_zone_db_but_file_fail", "区域已入库，但 zone 文件写入失败");
        map.insert("msg_records_updated", "（记录已更新）");
        map.insert("msg_logging_saved", "日志配置已保存");
        map.insert("msg_record_parse_fail", "记录数据解析失败");
        map.insert("msg_acl_parse_fail", "ACL 数据解析失败");
        map.insert("msg_view_parse_fail", "视图数据解析失败");
        map.insert("err_zone_exists", "区域已存在");
        map.insert("err_invalid_zone", "无效的区域名");
        map.insert("err_zone_file_exists", "区域文件已存在，请先删除或更换区域名");

        map
    };

    // 英文翻译表
    static ref EN_TRANSLATIONS: HashMap<&'static str, &'static str> = {
        let mut map = HashMap::new();
        map.insert("title", "BIND9 Web Admin");
        map.insert("home_title", "Home");
        map.insert("login", "Sign in");
        map.insert("logout", "Sign out");
        map.insert("username", "Username");
        map.insert("password", "Password");
        map.insert("password_placeholder", "Enter password");
        map.insert("new_password_placeholder", "New password (leave empty to keep)");
        map.insert("invalid_credentials", "Invalid username or password");
        map.insert("save", "Save");
        map.insert("cancel", "Back");
        map.insert("edit", "Edit");
        map.insert("delete", "Delete");
        map.insert("create", "Create");
        map.insert("actions", "Actions");
        map.insert("close", "Close");
        map.insert("error", "Error");
        map.insert("success", "Success");
        map.insert("message", "Message");

        map.insert("service_status", "BIND9 Service Status");
        map.insert("service_control", "Service Control");
        map.insert("start", "Start");
        map.insert("stop", "Stop");
        map.insert("restart", "Restart");
        map.insert("reload", "Reload");

        map.insert("zones_title", "Zones");
        map.insert("zone_name", "Zone Name");
        map.insert("zone_content", "Zone Content");
        map.insert("zone_dir_not_exists", "Zones directory does not exist");
        map.insert("create_zone", "Create Zone");
        map.insert("zone_type", "Zone Type");
        map.insert("default_ttl", "Default TTL (seconds)");
        map.insert("primary_ns", "Primary Name Server");
        map.insert("admin_email", "Administrator Email");
        map.insert("ns_ip", "Primary NS IP (optional, auto A record)");
        map.insert("reverse_zone", "PTR Reverse Zone");
        map.insert("generate", "Generate");
        map.insert("zone_view_label", "View");
        map.insert("no_view", "No view");
        map.insert("forward_mode", "Forward mode");
        map.insert("forward_first", "first (recursive on failure)");
        map.insert("forward_only", "only (forward only)");
        map.insert("masters_label", "masters (primary server IPs, comma/space separated)");
        map.insert("soa_title", "SOA Record");
        map.insert("auto_serial", "Auto-reset serial (by date)");
        map.insert("records", "Resource Records");
        map.insert("add_record", "Add Record");
        map.insert("record_label", "Name (@ = zone origin)");
        map.insert("record_ttl_label", "TTL (0 = default)");
        map.insert("record_type", "Record Type");
        map.insert("record_value", "Value");
        map.insert("file_extras", "Extra zone file lines (unparsed raw lines, kept at file end)");
        map.insert("zone_extra", "Extra zone directives (named.conf, one per line)");
        map.insert("zone_settings", "Zone Settings");
        map.insert("slave_forward_params", "slave / forward Parameters");
        map.insert("zone_list_empty", "No zones yet. Click the button to create one.");
        map.insert("type_label", "Type");
        map.insert("view_col", "View");
        map.insert("confirm_delete_zone", "Delete this zone? This removes the database record and the zone file.");
        map.insert("confirm_delete_user", "Delete this user?");
        map.insert("legacy_badge", "not imported");

        map.insert("options_title", "Global Options");
        map.insert("unset", "Unset");
        map.insert("listen", "Listening");
        map.insert("listen_port", "Listen Port");
        map.insert("listen_on_label", "listen-on (IPv4, comma/space separated, empty = any)");
        map.insert("listen_on_v6_label", "listen-on-v6 (IPv6, empty = not configured)");
        map.insert("recursion_access", "Recursion & Access Control");
        map.insert("forwarding", "Forwarding");
        map.insert("forwarders_label", "forwarders (upstream DNS, comma/space separated)");
        map.insert("others", "Others");
        map.insert("directory_label", "directory (working directory)");
        map.insert("extra_options_label", "Additional options directives (one per line, verbatim, covers all BIND9 features)");

        map.insert("acls_title", "ACL Definitions (named ACLs, referenced by allow-*)");
        map.insert("acl_name", "Name");
        map.insert("acl_match", "Match list (IP/network/any/localhost, space separated)");
        map.insert("add_acl", "Add ACL");
        map.insert("views_title", "Views (all zones will be grouped by view when defined)");
        map.insert("view_name_label", "View Name");
        map.insert("view_match_label", "match-clients (IP/network/any/localhost, space separated, empty = any)");
        map.insert("add_view", "Add View");
        map.insert("views_hint", "When views are used, zones without a view go into the \"default\" view (match-clients any).");

        map.insert("logging_title", "Logging");
        map.insert("logging_enable", "Enable logging block");
        map.insert("queries_file_label", "Queries log file path (category queries)");
        map.insert("queries_severity_label", "Queries log severity");
        map.insert("default_severity_label", "default category severity (optional)");
        map.insert("logging_extra", "Custom logging block (overrides the simple config above when non-empty, one directive per line)");

        map.insert("logs_title", "BIND9 Logs");
        map.insert("log_file_label", "Log file");
        map.insert("recent_logs", "Last 100 lines");
        map.insert("live_logs", "Live Logs (SSE streaming)");
        map.insert("sse_connected", "Connected");
        map.insert("sse_disconnected", "Disconnected (reconnecting)");

        map.insert("config_title", "Configuration");
        map.insert("config_valid", "Configuration is valid");
        map.insert("config_hint", "This file is generated from web forms. Edit it via Global Options, Zones and Logging pages.");

        map.insert("diagnostics_title", "Diagnostics");
        map.insert("dig_server_label", "DNS Server");
        map.insert("dig_default_hint", "empty = system default");
        map.insert("dig_domain", "Domain");
        map.insert("query_result", "Query Result");

        map.insert("users_title", "Users");
        map.insert("create_user_title", "Create User");
        map.insert("edit_user_title", "Edit User");
        map.insert("user_not_found", "User not found");
        map.insert("cannot_delete_self", "Cannot delete your own account");
        map.insert("admin", "Administrator");
        map.insert("admin_desc", "Administrators can manage users and all configuration");
        map.insert("password_min_hint", "Password must be at least 8 characters");

        map.insert("msg_conf_reload", "named.conf generated, BIND9 reloaded");
        map.insert("msg_conf_noreload", "named.conf generated (BIND9 not running, reload skipped)");
        map.insert("msg_conf_write_fail", "Failed to write config file");
        map.insert("msg_zone_db_but_file_fail", "Zone saved to database, but zone file write failed");
        map.insert("msg_records_updated", " (records updated)");
        map.insert("msg_logging_saved", "Logging configuration saved");
        map.insert("msg_record_parse_fail", "Failed to parse record data");
        map.insert("msg_acl_parse_fail", "Failed to parse ACL data");
        map.insert("msg_view_parse_fail", "Failed to parse view data");
        map.insert("err_zone_exists", "Zone already exists");
        map.insert("err_invalid_zone", "Invalid zone name");
        map.insert("err_zone_file_exists", "Zone file already exists, delete it first or choose another name");

        map
    };
}
