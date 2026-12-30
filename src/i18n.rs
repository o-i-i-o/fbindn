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
        map.insert("logs_title", "日志中心");
        map.insert("log_file_label", "日志文件");
        map.insert("recent_logs", "最近 100 行");
        map.insert("live_logs", "实时日志（SSE 推送）");
        map.insert("sse_connected", "已连接");
        map.insert("sse_disconnected", "已断开（自动重连）");

        // 配置查看
        map.insert("config_title", "配置文件");
        map.insert("config_valid", "配置有效");
        map.insert("delete", "删除");
        map.insert("stats_empty", "No statistics yet. Click \"Refresh Stats\" or run rndc stats. Stats file: ");
        map.insert("delete", "Delete");
        map.insert("view_match_dest", "match-destinations");
        map.insert("view_extra_options", "视图级指令（每行一条）");
        map.insert("rndc_title", "RNDC 运维");
        map.insert("rndc_exec_title", "执行 RNDC 命令");
        map.insert("rndc_command_label", "命令");
        map.insert("rndc_arg_label", "参数");
        map.insert("rndc_run", "执行");
        map.insert("rndc_hint", "常用：flush 清空缓存；flushname example.com 清除单个域名；retransfer zone 强制传送；querylog 开关查询日志；freeze/thaw 暂停/恢复动态更新。");
        map.insert("rndc_output", "命令输出");
        map.insert("adv_acl_title", "访问控制与黑洞");
        map.insert("adv_cache_title", "缓存与陈旧答案");
        map.insert("adv_perf_title", "性能与连接限制");
        map.insert("adv_security_title", "安全与响应限速");
        map.insert("adv_paths_title", "路径、源地址与统计");
        map.insert("check_config", "检查配置");
        map.insert("view_logs", "查看日志");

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

        map.insert("stats_title", "运行统计");
        map.insert("tools_menu", "运维工具");
        map.insert("keys_title", "密钥管理");
        map.insert("backup_title", "配置导入导出");
        map.insert("axfr_title", "区域传送（AXFR）");
        map.insert("stats_refresh", "刷新统计");
        map.insert("stats_empty", "尚无统计数据，请先点击「刷新统计」或执行 rndc stats。统计文件路径：");
        map.insert("stats_source", "统计文件");
        map.insert("stats_dump_time", "转储时间");
        map.insert("stats_total_queries", "总查询数");
        map.insert("stats_responses", "响应数");
        map.insert("stats_recursion", "递归查询");
        map.insert("stats_query_types", "查询类型分布");
        map.insert("stats_rcodes", "响应码分布");
        map.insert("stats_ns_stats", "名称服务器统计");
        map.insert("stats_resolver_stats", "解析器统计");
        map.insert("stats_sections", "完整统计分区");
        map.insert("stats_raw", "原始统计文本");
        map.insert("stats_no_data", "暂无数据");
        map.insert("tsig_title", "TSIG 密钥");
        map.insert("dnssec_title", "DNSSEC 密钥");
        map.insert("key_name_label", "密钥名称");
        map.insert("algorithm_label", "算法");
        map.insert("secret_label", "密钥值");
        map.insert("created_at_label", "创建时间");
        map.insert("show", "显示");
        map.insert("hide", "隐藏");
        map.insert("tsig_generate", "生成 TSIG 密钥");
        map.insert("tsig_empty", "暂无 TSIG 密钥");
        map.insert("tsig_hint", "生成的密钥可下载为 tsig-keys.conf，用于 named.conf 的 include 或 allow-transfer / rndc 配置。");
        map.insert("tsig_download", "下载密钥配置");
        map.insert("dnssec_generate", "生成 DNSSEC 密钥");
        map.insert("dnssec_filename", "文件名");
        map.insert("dnssec_role", "角色");
        map.insert("dnssec_keyid", "Key ID");
        map.insert("dnssec_ksk", "作为 KSK（密钥签名密钥）");
        map.insert("dnssec_empty", "暂无 DNSSEC 密钥");
        map.insert("dnssec_hint", "密钥保存在 data/keys/dnssec/。启用 DNSSEC 时请在区域高级选项中配置 dnssec-policy、inline-signing、key-directory。");
        map.insert("backup_export_title", "导出配置");
        map.insert("backup_export_hint", "将当前全部配置打包为 tar.gz 归档，可用于迁移或灾难恢复。");
        map.insert("backup_download", "下载备份");
        map.insert("backup_import_title", "导入配置");
        map.insert("backup_import_hint", "上传之前导出的 tar.gz 归档覆盖当前配置。导入前会自动备份现有数据，并校验归档安全性。");
        map.insert("backup_import_run", "开始导入");
        map.insert("backup_history", "导入前自动备份");
        map.insert("backup_filename", "文件名");
        map.insert("backup_size", "大小（字节）");
        map.insert("backup_time", "时间");
        map.insert("backup_empty", "暂无历史备份");
        map.insert("backup_select_file", "请先选择归档文件");
        map.insert("backup_confirm_import", "导入将覆盖当前区域、密钥与配置，确定继续吗？");
        map.insert("backup_uploading", "正在上传并导入…");
        map.insert("backup_import_failed", "导入失败");
        map.insert("axfr_exec_title", "执行 AXFR 区域传送");
        map.insert("dns_server_label", "DNS 服务器");
        map.insert("zone_name_label", "区域名称");
        map.insert("axfr_run", "开始传送");
        map.insert("axfr_hint", "通过 TCP 53 端口请求完整区域传送（AXFR）。若返回 REFUSED / NOTAUTH，请检查该 zone 的 allow-transfer 或配置 TSIG 密钥。");
        map.insert("axfr_output", "传送结果");
        map.insert("confirm_delete", "确定删除吗？");
        map.insert("zone_advanced_options", "区域高级选项（BIND9 手册）");
        map.insert("zone_advanced_hint", "每行一条 BIND9 zone 块指令，如 allow-notify、zone-statistics、request-ixfr、provide-ixfr、notify-delay、max-journal-size、transfer-source、dnssec-policy、inline-signing、key-directory、update-policy、check-names 等。");
        map.insert("msg_stats_refreshed", "rndc stats 已执行，统计已刷新");
        map.insert("msg_stats_refresh_fail", "rndc stats 失败：{}");
        map.insert("msg_tsig_created", "TSIG 密钥 {} 已生成");
        map.insert("msg_tsig_deleted", "TSIG 密钥 {} 已删除");
        map.insert("msg_dnssec_created", "DNSSEC 密钥 {} 已生成");
        map.insert("msg_dnssec_deleted", "DNSSEC 密钥 {} 已删除");
        map.insert("msg_import_empty", "未收到上传文件");
        map.insert("msg_import_validate_fail", "归档校验失败：{}");
        map.insert("msg_import_copy_fail", "复制 {} 失败：{}");
        map.insert("msg_import_ok", "导入成功，共 {} 个文件；导入前配置已备份为 {}");
        map.insert("msg_import_db_fail", "数据库恢复失败：{}");
        map.insert("msg_import_extract_fail", "解压失败：{}");
        map.insert("msg_import_backup_fail", "导入前备份失败：{}");
        map.insert("msg_check_warning", "（注意：{}）");
        map.insert("lang_label", "语言");
        map.insert("lang_zh", "中文");
        map.insert("lang_en", "English");
        map.insert("rndc_arg_placeholder", "zone / name / view（可选，空格分隔）");
        map.insert("backup_list_main", "named.conf（主配置，仅含 include）");
        map.insert("backup_list_conf", "data/conf/（模块化配置片段）");
        map.insert("backup_list_zones", "data/zones/*.db（区域文件）");
        map.insert("backup_list_keys", "data/keys/（TSIG / DNSSEC 密钥）");
        map.insert("backup_list_db", "data/webadmin.db（SQLite 配置与用户）");
        map.insert("config_main_badge", "主配置");
        map.insert("config_hint", "本文件通过 include 引入 conf/ 下的模块化配置（acl / options / logging / views / zones）；请通过「全局选项」「区域管理」「日志配置」修改。");
        map.insert("advanced_options", "高级选项（BIND9 手册）");
        map.insert("adv_block_hint", "（块内指令，每行一条）");
        map.insert("log_goto_logging", "日志配置");
        map.insert("logs_program_group", "程序日志（BIND9）");
        map.insert("logs_program_group_desc", "BIND9 解析记录与程序自身运行日志");
        map.insert("logs_admin_group", "管理日志（fbindn）");
        map.insert("logs_admin_group_desc", "fbindn 管理操作审计与自身运行日志");
        map.insert("logs_sub_queries", "解析记录");
        map.insert("logs_sub_queries_hint", "DNS 查询请求日志");
        map.insert("logs_sub_runtime", "运行日志");
        map.insert("logs_sub_runtime_hint", "BIND9 程序自身日志（named）");
        map.insert("logs_sub_audit", "操作审计");
        map.insert("logs_sub_app", "fbindn 运行日志");
        map.insert("log_source_label", "日志来源");
        map.insert("log_src_auto", "自动选择");
        map.insert("log_src_file", "日志文件");
        map.insert("log_src_journal", "系统日志（journald）");
        map.insert("log_src_audit_db", "管理审计数据库（fbindn SQLite）");
        map.insert("log_src_file_fmt", "日志文件：{}");
        map.insert("log_src_journal_named", "系统日志 journald（named.service）");
        map.insert("log_tail_lines", "显示行数");
        map.insert("log_filter_placeholder", "按关键字过滤当前日志…");
        map.insert("log_refresh", "刷新");
        map.insert("log_live_push", "实时推送");
        map.insert("log_auto_refresh", "自动刷新");
        map.insert("log_clear_view", "清空视图");
        map.insert("log_download", "下载");
        map.insert("log_paused", "已暂停");
        map.insert("log_loading", "加载中…");
        map.insert("log_empty", "暂无日志内容");
        map.insert("log_last_update", "最后更新");
        map.insert("query_log_state", "查询日志状态");
        map.insert("query_log_on", "已开启");
        map.insert("query_log_off", "已关闭");
        map.insert("query_log_unknown", "未知");
        map.insert("query_log_enable", "开启查询日志");
        map.insert("query_log_disable", "关闭查询日志");
        map.insert("query_log_file_status", "查询日志文件");
        map.insert("audit_col_time", "时间");
        map.insert("audit_col_user", "用户");
        map.insert("audit_col_action", "操作");
        map.insert("audit_col_detail", "详情");
        map.insert("audit_col_ip", "来源 IP");
        map.insert("audit_col_status", "结果");
        map.insert("audit_success", "成功");
        map.insert("audit_fail", "失败");
        map.insert("audit_empty", "暂无管理操作记录，执行配置修改、区域编辑等操作后将在此显示");
        map.insert("log_notice_journal_runtime", "数据来源：systemd journal（named.service），由系统日志服务统一收集。");
        map.insert("log_notice_runtime_file", "数据来源：日志文件 {}（已过滤 named/bind 相关条目）。");
        map.insert("log_notice_qfile_missing_journal", "查询日志文件 {} 不存在或暂无内容，当前自动显示系统 journald 中捕获的 BIND9 解析记录。");
        map.insert("log_notice_qfile_missing", "查询日志文件 {} 不存在或暂无内容。可开启查询日志（journald 捕获），或在「日志配置」中检查路径并确保 BIND9 加载了生成配置。");
        map.insert("log_notice_qlog_off", "提示：BIND9 当前查询日志（query logging）处于关闭状态，新解析请求不会被记录。");
        map.insert("log_notice_app_empty", "暂未在 {} 读取到 fbindn 运行日志内容。");
        map.insert("msg_querylog_toggled", "已切换查询日志，当前状态：{}");
        map.insert("msg_querylog_failed", "切换查询日志失败：{}");
        map.insert("audit_act_login", "用户登录");
        map.insert("audit_act_logout", "退出登录");
        map.insert("audit_act_options_save", "保存全局选项");
        map.insert("audit_act_logging_save", "保存日志配置");
        map.insert("audit_act_zone_save", "保存区域");
        map.insert("audit_act_zone_create", "新建区域");
        map.insert("audit_act_zone_delete", "删除区域");
        map.insert("audit_act_zone_check", "检查区域配置");
        map.insert("audit_act_config_check", "检查主配置文件");
        map.insert("audit_act_dig", "DNS 查询诊断");
        map.insert("audit_act_axfr", "AXFR 传送测试");
        map.insert("audit_act_rndc", "执行 rndc 命令");
        map.insert("audit_act_service", "服务控制");
        map.insert("audit_act_stats_refresh", "刷新统计数据");
        map.insert("audit_act_tsig_create", "新建 TSIG 密钥");
        map.insert("audit_act_tsig_delete", "删除 TSIG 密钥");
        map.insert("audit_act_dnssec_create", "生成 DNSSEC 密钥");
        map.insert("audit_act_dnssec_delete", "删除 DNSSEC 密钥");
        map.insert("audit_act_backup_import", "导入配置备份");
        map.insert("audit_act_backup_export", "导出配置备份");
        map.insert("audit_act_users", "用户管理");
        map.insert("audit_act_querylog", "切换查询日志");
        map.insert("audit_act_other", "其他管理请求");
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

        map.insert("logs_title", "Logs");
        map.insert("log_file_label", "Log file");
        map.insert("recent_logs", "Last 100 lines");
        map.insert("live_logs", "Live Logs (SSE streaming)");
        map.insert("sse_connected", "Connected");
        map.insert("sse_disconnected", "Disconnected (reconnecting)");

        map.insert("config_title", "Configuration");
        map.insert("config_valid", "Configuration is valid");
        map.insert("view_match_dest", "match-destinations");
        map.insert("view_extra_options", "View directives (one per line)");
        map.insert("rndc_title", "RNDC Control");
        map.insert("rndc_exec_title", "Execute RNDC Command");
        map.insert("rndc_command_label", "Command");
        map.insert("rndc_arg_label", "Arguments");
        map.insert("rndc_run", "Run");
        map.insert("rndc_hint", "Common: flush clears cache; flushname example.com clears one name; retransfer zone forces AXFR; querylog toggles query logging; freeze/thaw suspends dynamic updates.");
        map.insert("rndc_output", "Command Output");
        map.insert("adv_acl_title", "Access Control & Blackhole");
        map.insert("adv_cache_title", "Caching & Serve-Stale");
        map.insert("adv_perf_title", "Performance & Connection Limits");
        map.insert("adv_security_title", "Security & Rate Limiting");
        map.insert("adv_paths_title", "Paths, Source Addresses & Statistics");
        map.insert("check_config", "Check Config");
        map.insert("view_logs", "View Logs");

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

        map.insert("stats_title", "Statistics");
        map.insert("tools_menu", "Tools");
        map.insert("keys_title", "Key Management");
        map.insert("backup_title", "Config Import / Export");
        map.insert("axfr_title", "Zone Transfer (AXFR)");
        map.insert("stats_refresh", "Refresh Stats");
        map.insert("stats_empty", "尚无统计数据，请先点击「刷新统计」或执行 rndc stats。统计文件路径：");
        map.insert("stats_source", "Stats file");
        map.insert("stats_dump_time", "Dump time");
        map.insert("stats_total_queries", "Total Queries");
        map.insert("stats_responses", "Responses Sent");
        map.insert("stats_recursion", "Recursive Queries");
        map.insert("stats_query_types", "Query Types");
        map.insert("stats_rcodes", "Response Codes");
        map.insert("stats_ns_stats", "Name Server Statistics");
        map.insert("stats_resolver_stats", "Resolver Statistics");
        map.insert("stats_sections", "All Stat Sections");
        map.insert("stats_raw", "Raw Stats Text");
        map.insert("stats_no_data", "No data");
        map.insert("tsig_title", "TSIG Keys");
        map.insert("dnssec_title", "DNSSEC Keys");
        map.insert("key_name_label", "Key Name");
        map.insert("algorithm_label", "Algorithm");
        map.insert("secret_label", "Secret");
        map.insert("created_at_label", "Created");
        map.insert("show", "Show");
        map.insert("hide", "Hide");
        map.insert("tsig_generate", "Generate TSIG Key");
        map.insert("tsig_empty", "No TSIG keys");
        map.insert("tsig_hint", "Download generated keys as tsig-keys.conf for named.conf include, allow-transfer or rndc.");
        map.insert("tsig_download", "Download Key Config");
        map.insert("dnssec_generate", "Generate DNSSEC Key");
        map.insert("dnssec_filename", "Filename");
        map.insert("dnssec_role", "Role");
        map.insert("dnssec_keyid", "Key ID");
        map.insert("dnssec_ksk", "as KSK (Key Signing Key)");
        map.insert("dnssec_empty", "No DNSSEC keys");
        map.insert("dnssec_hint", "Keys are stored in data/keys/dnssec/. To enable DNSSEC, configure dnssec-policy, inline-signing and key-directory in zone advanced options.");
        map.insert("backup_export_title", "Export Config");
        map.insert("backup_export_hint", "Package all current configuration as a tar.gz archive for migration or disaster recovery.");
        map.insert("backup_download", "Download Backup");
        map.insert("backup_import_title", "Import Config");
        map.insert("backup_import_hint", "Upload a previously exported tar.gz archive to replace current config. Existing data is backed up automatically and the archive is validated.");
        map.insert("backup_import_run", "Start Import");
        map.insert("backup_history", "Pre-import Backups");
        map.insert("backup_filename", "Filename");
        map.insert("backup_size", "Size (bytes)");
        map.insert("backup_time", "Time");
        map.insert("backup_empty", "No backups yet");
        map.insert("backup_select_file", "Please select an archive file");
        map.insert("backup_confirm_import", "Import will overwrite current zones, keys and config. Continue?");
        map.insert("backup_uploading", "Uploading and importing...");
        map.insert("backup_import_failed", "Import failed");
        map.insert("axfr_exec_title", "Execute AXFR Transfer");
        map.insert("dns_server_label", "DNS Server");
        map.insert("zone_name_label", "Zone Name");
        map.insert("axfr_run", "Transfer");
        map.insert("axfr_hint", "Request a full zone transfer (AXFR) over TCP port 53. If REFUSED / NOTAUTH is returned, check allow-transfer or configure a TSIG key.");
        map.insert("axfr_output", "Transfer Result");
        map.insert("confirm_delete", "Are you sure you want to delete?");
        map.insert("zone_advanced_options", "Advanced Zone Options (BIND9 Reference)");
        map.insert("zone_advanced_hint", "One BIND9 zone directive per line, e.g. allow-notify, zone-statistics, request-ixfr, provide-ixfr, notify-delay, max-journal-size, transfer-source, dnssec-policy, inline-signing, key-directory, update-policy, check-names.");
        map.insert("msg_stats_refreshed", "rndc stats completed, statistics refreshed");
        map.insert("msg_stats_refresh_fail", "rndc stats failed: {}");
        map.insert("msg_tsig_created", "TSIG key {} created");
        map.insert("msg_tsig_deleted", "TSIG key {} deleted");
        map.insert("msg_dnssec_created", "DNSSEC key {} created");
        map.insert("msg_dnssec_deleted", "DNSSEC key {} deleted");
        map.insert("msg_import_empty", "No uploaded file received");
        map.insert("msg_import_validate_fail", "Archive validation failed: {}");
        map.insert("msg_import_copy_fail", "Failed to copy {}: {}");
        map.insert("msg_import_ok", "Import succeeded ({} files); previous config backed up to {}");
        map.insert("msg_import_db_fail", "Database restore failed: {}");
        map.insert("msg_import_extract_fail", "Extraction failed: {}");
        map.insert("msg_import_backup_fail", "Pre-import backup failed: {}");
        map.insert("msg_check_warning", " (Note: {})");
        map.insert("lang_label", "Language");
        map.insert("lang_zh", "Chinese");
        map.insert("lang_en", "English");
        map.insert("rndc_arg_placeholder", "zone / name / view (optional, space-separated)");
        map.insert("backup_list_main", "named.conf (main file, include directives only)");
        map.insert("backup_list_conf", "data/conf/ (modular config fragments)");
        map.insert("backup_list_zones", "data/zones/*.db (zone files)");
        map.insert("backup_list_keys", "data/keys/ (TSIG / DNSSEC keys)");
        map.insert("backup_list_db", "data/webadmin.db (SQLite config & users)");
        map.insert("config_main_badge", "Main");
        map.insert("config_hint", "This main file includes modular fragments under conf/ (acl / options / logging / views / zones). Edit via Global Options, Zones and Logging pages.");
        map.insert("advanced_options", "Advanced Options (BIND9 Reference)");
        map.insert("adv_block_hint", "(block directives, one per line)");
        map.insert("log_goto_logging", "Logging Settings");
        map.insert("logs_program_group", "Program Logs (BIND9)");
        map.insert("logs_program_group_desc", "BIND9 query records and daemon runtime logs");
        map.insert("logs_admin_group", "Management Logs (fbindn)");
        map.insert("logs_admin_group_desc", "fbindn operation audit and application runtime logs");
        map.insert("logs_sub_queries", "Query Records");
        map.insert("logs_sub_queries_hint", "DNS resolution queries");
        map.insert("logs_sub_runtime", "Runtime Logs");
        map.insert("logs_sub_runtime_hint", "BIND9 daemon logs (named)");
        map.insert("logs_sub_audit", "Operation Audit");
        map.insert("logs_sub_app", "fbindn App Log");
        map.insert("log_source_label", "Source");
        map.insert("log_src_auto", "Auto");
        map.insert("log_src_file", "Log file");
        map.insert("log_src_journal", "System journal (journald)");
        map.insert("log_src_audit_db", "Audit database (fbindn SQLite)");
        map.insert("log_src_file_fmt", "Log file: {}");
        map.insert("log_src_journal_named", "systemd journal (named.service)");
        map.insert("log_tail_lines", "Lines");
        map.insert("log_filter_placeholder", "Filter loaded logs by keyword...");
        map.insert("log_refresh", "Refresh");
        map.insert("log_live_push", "Live tail");
        map.insert("log_auto_refresh", "Auto refresh");
        map.insert("log_clear_view", "Clear view");
        map.insert("log_download", "Download");
        map.insert("log_paused", "Paused");
        map.insert("log_loading", "Loading...");
        map.insert("log_empty", "No log entries");
        map.insert("log_last_update", "Updated");
        map.insert("query_log_state", "Query logging");
        map.insert("query_log_on", "ON");
        map.insert("query_log_off", "OFF");
        map.insert("query_log_unknown", "Unknown");
        map.insert("query_log_enable", "Enable query log");
        map.insert("query_log_disable", "Disable query log");
        map.insert("query_log_file_status", "Query log file");
        map.insert("audit_col_time", "Time");
        map.insert("audit_col_user", "User");
        map.insert("audit_col_action", "Action");
        map.insert("audit_col_detail", "Details");
        map.insert("audit_col_ip", "Client IP");
        map.insert("audit_col_status", "Result");
        map.insert("audit_success", "OK");
        map.insert("audit_fail", "Failed");
        map.insert("audit_empty", "No management actions recorded yet. Changes to settings, zones and keys will appear here.");
        map.insert("log_notice_journal_runtime", "Source: systemd journal (named.service), collected by the system journal.");
        map.insert("log_notice_runtime_file", "Source: log file {} (filtered for named/bind entries).");
        map.insert("log_notice_qfile_missing_journal", "Query log file {} does not exist or is empty; showing BIND9 query records captured from system journald.");
        map.insert("log_notice_qfile_missing", "Query log file {} does not exist or is empty. Enable query logging to capture queries via journald, or check Logging Settings and make sure BIND9 loads the generated configuration.");
        map.insert("log_notice_qlog_off", "Note: BIND9 query logging is currently OFF; new DNS queries will not be logged.");
        map.insert("log_notice_app_empty", "No fbindn runtime log entries found in {} yet.");
        map.insert("msg_querylog_toggled", "Query logging toggled. Current state: {}");
        map.insert("msg_querylog_failed", "Failed to toggle query logging: {}");
        map.insert("audit_act_login", "User login");
        map.insert("audit_act_logout", "User logout");
        map.insert("audit_act_options_save", "Save global options");
        map.insert("audit_act_logging_save", "Save logging settings");
        map.insert("audit_act_zone_save", "Save zone");
        map.insert("audit_act_zone_create", "Create zone");
        map.insert("audit_act_zone_delete", "Delete zone");
        map.insert("audit_act_zone_check", "Check zone config");
        map.insert("audit_act_config_check", "Check BIND9 config");
        map.insert("audit_act_dig", "DNS query diagnostic");
        map.insert("audit_act_axfr", "AXFR transfer test");
        map.insert("audit_act_rndc", "Execute rndc command");
        map.insert("audit_act_service", "Service control");
        map.insert("audit_act_stats_refresh", "Refresh BIND9 stats");
        map.insert("audit_act_tsig_create", "Create TSIG key");
        map.insert("audit_act_tsig_delete", "Delete TSIG key");
        map.insert("audit_act_dnssec_create", "Generate DNSSEC key");
        map.insert("audit_act_dnssec_delete", "Delete DNSSEC key");
        map.insert("audit_act_backup_import", "Import config backup");
        map.insert("audit_act_backup_export", "Export config backup");
        map.insert("audit_act_users", "User management");
        map.insert("audit_act_querylog", "Toggle query logging");
        map.insert("audit_act_other", "Other admin request");
        map
    };
}
