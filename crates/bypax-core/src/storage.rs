use crate::model::{
    AppProxyRule, AppSettings, ConnectionHistoryRecord, DomainOverride, InboundPort,
    NetworkSnapshot, NodeIR, PlatformTrafficStat, ProxyChain, RulePresetSpec, SimpleRoutingRule,
    SubscriptionGroup,
};
use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const MAX_CONNECTION_HISTORY_ROWS: i64 = 20_000;

#[derive(Debug, Clone)]
pub struct DataPaths {
    pub portable_mode: bool,
    pub root_dir: PathBuf,
    pub db_path: PathBuf,
    pub core_dir: PathBuf,
    pub rule_sets_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub logs_dir: PathBuf,
}

impl DataPaths {
    pub fn resolve() -> Result<Self> {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        Self::resolve_from_exe_dir(&exe_dir)
    }

    pub fn resolve_from_exe_dir(exe_dir: &Path) -> Result<Self> {
        let portable_marker = exe_dir.join("portable.json");
        let portable_mode = portable_marker.exists()
            && std::fs::read_to_string(&portable_marker)
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v.get("portable").and_then(|b| b.as_bool()))
                .unwrap_or(false);

        let root_dir = if portable_mode {
            exe_dir.join("bypax-data")
        } else {
            default_os_data_dir()
        };

        Self::from_root(root_dir, portable_mode)
    }

    pub fn from_root(root_dir: PathBuf, portable_mode: bool) -> Result<Self> {
        let core_dir = root_dir.join("core");
        let rule_sets_dir = root_dir.join("rule-sets");
        let runtime_dir = root_dir.join("runtime");
        let logs_dir = root_dir.join("logs");
        std::fs::create_dir_all(&root_dir)?;
        std::fs::create_dir_all(&core_dir)?;
        std::fs::create_dir_all(&rule_sets_dir)?;
        std::fs::create_dir_all(&runtime_dir)?;
        std::fs::create_dir_all(&logs_dir)?;
        let db_path = root_dir.join("bypax.db");
        Ok(Self {
            portable_mode,
            root_dir,
            db_path,
            core_dir,
            rule_sets_dir,
            runtime_dir,
            logs_dir,
        })
    }
}

fn default_os_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("Bypax");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() && trimmed != "/var/empty" {
                return PathBuf::from(trimmed)
                    .join("Library")
                    .join("Application Support")
                    .join("Bypax");
            }
        }
        return PathBuf::from("/Library/Application Support/Bypax");
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("bypax");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".local").join("share").join("bypax");
            }
        }
        return PathBuf::from("/var/lib/bypax");
    }
    #[allow(unreachable_code)]
    PathBuf::from("bypax-data")
}

/// Extracts hostname or IP from `host:port` or `[ipv6]:port`.
pub fn extract_host(destination: &str) -> String {
    let trimmed = destination.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return trimmed[1..end].to_ascii_lowercase();
        }
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return trimmed.to_ascii_lowercase();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return host.trim_end_matches('.').to_ascii_lowercase();
        }
    }
    trimmed.trim_end_matches('.').to_ascii_lowercase()
}

fn host_matches(host: &str, suffixes: &[&str]) -> bool {
    suffixes
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{}", s)))
}

fn extract_root_domain(host: &str) -> String {
    if host.parse::<IpAddr>().is_ok() {
        return host.to_string();
    }
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return host.to_string();
    }
    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let multi_tld = matches!(
        last_two.as_str(),
        "co.uk"
            | "org.uk"
            | "co.jp"
            | "ne.jp"
            | "or.jp"
            | "com.cn"
            | "net.cn"
            | "org.cn"
            | "gov.cn"
            | "edu.cn"
            | "com.tw"
            | "com.hk"
            | "com.sg"
            | "com.au"
            | "co.kr"
            | "com.br"
    );
    if multi_tld && parts.len() >= 3 {
        format!(
            "{}.{}.{}",
            parts[parts.len() - 3],
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        )
    } else {
        last_two
    }
}

/// Classifies a connection's destination host and local process into a readable platform name
/// for cumulative per-platform traffic analytics.
pub fn classify_platform(host: &str, process: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    let p = process.trim().to_ascii_lowercase();

    if host_matches(
        &h,
        &[
            "youtube.com",
            "googlevideo.com",
            "ytimg.com",
            "youtu.be",
            "ggpht.com",
        ],
    ) {
        return "YouTube".to_string();
    }
    if host_matches(
        &h,
        &[
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "sora.com",
        ],
    ) {
        return "OpenAI / ChatGPT".to_string();
    }
    if host_matches(&h, &["claude.ai", "anthropic.com", "claudeusercontent.com"]) {
        return "Claude".to_string();
    }
    if host_matches(
        &h,
        &[
            "gemini.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
            "deepmind.google",
            "google.com",
            "googleapis.com",
            "gstatic.com",
            "googleusercontent.com",
            "gmail.com",
            "gvt1.com",
            "gvt2.com",
            "android.com",
            "chromium.org",
            "withgoogle.com",
        ],
    ) {
        return "Google".to_string();
    }
    if host_matches(
        &h,
        &[
            "github.com",
            "githubusercontent.com",
            "githubassets.com",
            "github.io",
            "ghcr.io",
            "githubcopilot.com",
        ],
    ) {
        return "GitHub".to_string();
    }
    if host_matches(
        &h,
        &[
            "bilibili.com",
            "hdslb.com",
            "bilivideo.com",
            "bilivideo.cn",
            "biliapi.net",
            "biliapi.com",
            "b23.tv",
        ],
    ) {
        return "Bilibili".to_string();
    }
    if host_matches(
        &h,
        &[
            "telegram.org",
            "t.me",
            "telegram.me",
            "telegra.ph",
            "tdesktop.com",
            "telesco.pe",
        ],
    ) || p.contains("telegram")
    {
        return "Telegram".to_string();
    }
    if host_matches(&h, &["x.com", "twitter.com", "twimg.com", "t.co", "x.ai", "grok.com"]) {
        return "X / Twitter".to_string();
    }
    if host_matches(
        &h,
        &[
            "netflix.com",
            "nflxvideo.net",
            "nflximg.net",
            "nflximg.com",
            "nflxext.com",
            "nflxso.net",
        ],
    ) {
        return "Netflix".to_string();
    }
    if host_matches(
        &h,
        &["disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com"],
    ) {
        return "Disney+".to_string();
    }
    if host_matches(&h, &["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"]) {
        return "Twitch".to_string();
    }
    if host_matches(&h, &["spotify.com", "scdn.co", "spotifycdn.com"]) {
        return "Spotify".to_string();
    }
    if host_matches(
        &h,
        &["discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media"],
    ) || p.contains("discord")
    {
        return "Discord".to_string();
    }
    if host_matches(
        &h,
        &[
            "steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "steamcontent.com",
            "steamserver.net",
        ],
    ) || p.contains("steam")
    {
        return "Steam".to_string();
    }
    if host_matches(
        &h,
        &[
            "tiktok.com",
            "tiktokv.com",
            "tiktokcdn.com",
            "douyin.com",
            "douyinpic.com",
            "douyinvod.com",
            "byteimg.com",
            "bytedance.com",
            "snssdk.com",
        ],
    ) {
        return "TikTok / Douyin".to_string();
    }
    if host_matches(
        &h,
        &[
            "apple.com",
            "icloud.com",
            "icloud-content.com",
            "mzstatic.com",
            "cdn-apple.com",
            "aaplimg.com",
        ],
    ) {
        return "Apple".to_string();
    }
    if host_matches(
        &h,
        &[
            "microsoft.com",
            "live.com",
            "office.com",
            "office365.com",
            "onedrive.com",
            "sharepoint.com",
            "windowsupdate.com",
            "windows.com",
            "bing.com",
            "msn.com",
            "azure.com",
            "msedge.net",
            "visualstudio.com",
        ],
    ) {
        return "Microsoft".to_string();
    }
    if host_matches(&h, &["reddit.com", "redd.it", "redditstatic.com", "redditmedia.com"]) {
        return "Reddit".to_string();
    }
    if host_matches(
        &h,
        &[
            "instagram.com",
            "cdninstagram.com",
            "facebook.com",
            "fbcdn.net",
            "meta.com",
            "whatsapp.com",
            "whatsapp.net",
            "threads.net",
        ],
    ) {
        return "Meta / Instagram".to_string();
    }
    if host_matches(
        &h,
        &[
            "qq.com",
            "weixin.qq.com",
            "tencent.com",
            "qpic.cn",
            "gtimg.com",
            "myqcloud.com",
            "wechat.com",
        ],
    ) || p.contains("wechat")
        || p == "qq.exe"
    {
        return "Tencent / WeChat".to_string();
    }
    if host_matches(
        &h,
        &[
            "taobao.com",
            "tmall.com",
            "alicdn.com",
            "alipay.com",
            "aliyun.com",
            "aliyuncs.com",
            "alibaba.com",
        ],
    ) {
        return "Alibaba / Taobao".to_string();
    }
    if host_matches(&h, &["baidu.com", "bdstatic.com", "baidupcs.com", "bcebos.com"]) {
        return "Baidu".to_string();
    }
    if host_matches(&h, &["zhihu.com", "zhimg.com"]) {
        return "Zhihu".to_string();
    }
    if host_matches(&h, &["jd.com", "360buyimg.com", "jdcloud.com"]) {
        return "JD".to_string();
    }
    if host_matches(&h, &["xiaohongshu.com", "xhscdn.com"]) {
        return "Xiaohongshu".to_string();
    }
    if host_matches(&h, &["163.com", "126.net", "netease.com"]) {
        return "NetEase".to_string();
    }
    if host_matches(&h, &["cloudflare.com", "cloudflareinsights.com", "workers.dev", "pages.dev"]) {
        return "Cloudflare".to_string();
    }
    if host_matches(
        &h,
        &[
            "cursor.sh",
            "cursor.com",
            "npmjs.org",
            "npmjs.com",
            "pypi.org",
            "pythonhosted.org",
            "crates.io",
            "docker.io",
            "docker.com",
            "gitlab.com",
            "vercel.com",
            "stackoverflow.com",
            "huggingface.co",
        ],
    ) {
        return "Dev & Packages".to_string();
    }
    if host_matches(&h, &["wikipedia.org", "wikimedia.org"]) {
        return "Wikipedia".to_string();
    }

    if !h.is_empty() && h != "unknown" {
        if h.parse::<IpAddr>().is_ok() {
            if !p.is_empty() && p != "local app" {
                return process.to_string();
            }
            return h;
        }
        return extract_root_domain(&h);
    }

    if !process.trim().is_empty() {
        process.trim().to_string()
    } else {
        "Other".to_string()
    }
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("Failed to open SQLite DB at {}", db_path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = NORMAL;",
        )?;
        let store = Self { conn };
        store.migrate()?;
        store.seed_defaults_if_empty()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                group_name TEXT NOT NULL,
                subscription_id TEXT,
                sort_order INTEGER NOT NULL DEFAULT 0,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS proxy_chains (
                id TEXT PRIMARY KEY,
                sort_order INTEGER NOT NULL DEFAULT 0,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS subscriptions (
                id TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS routing_rules (
                id TEXT PRIMARY KEY,
                priority INTEGER NOT NULL DEFAULT 0,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS app_proxy_rules (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 0,
                preset_id TEXT,
                process_names_json TEXT NOT NULL DEFAULT '[]',
                path_prefixes_json TEXT NOT NULL DEFAULT '[]',
                path_contains_json TEXT NOT NULL DEFAULT '[]',
                mac_bundle_paths_json TEXT NOT NULL DEFAULT '[]',
                ignored_external_children_json TEXT NOT NULL DEFAULT '[]',
                include_children INTEGER NOT NULL DEFAULT 1,
                domains_json TEXT NOT NULL DEFAULT '[]',
                dst_cidrs_json TEXT NOT NULL DEFAULT '[]',
                dst_ports_json TEXT NOT NULL DEFAULT '[]',
                protocols_json TEXT NOT NULL DEFAULT '[]',
                target TEXT NOT NULL DEFAULT 'follow'
            );
            CREATE INDEX IF NOT EXISTS idx_app_proxy_rules_priority
                ON app_proxy_rules(priority ASC, id ASC);
            CREATE TABLE IF NOT EXISTS inbound_ports (
                id TEXT PRIMARY KEY,
                port INTEGER NOT NULL UNIQUE,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS kv_store (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS connection_history (
                id TEXT PRIMARY KEY,
                process TEXT NOT NULL,
                destination TEXT NOT NULL,
                host TEXT NOT NULL,
                platform TEXT NOT NULL,
                inbound TEXT NOT NULL,
                rule TEXT NOT NULL,
                chain_json TEXT NOT NULL,
                upload_bytes INTEGER NOT NULL,
                download_bytes INTEGER NOT NULL,
                started_at TEXT NOT NULL,
                closed_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_conn_history_closed ON connection_history(closed_at DESC);
            CREATE INDEX IF NOT EXISTS idx_conn_history_platform ON connection_history(platform);
            ",
        )?;
        self.migrate_nodes_subscription_id()?;
        Ok(())
    }

    fn migrate_nodes_subscription_id(&self) -> Result<()> {
        let mut has_sub_col = false;
        {
            let mut stmt = self.conn.prepare("PRAGMA table_info(nodes)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            for col in cols {
                if col? == "subscription_id" {
                    has_sub_col = true;
                    break;
                }
            }
        }
        if !has_sub_col {
            self.conn
                .execute("ALTER TABLE nodes ADD COLUMN subscription_id TEXT", [])?;
        }
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_nodes_subscription_id ON nodes(subscription_id)",
            [],
        )?;

        // Backfill legacy rows keyed only by group_name when the subscription name is unique.
        let subs = self.list_subscriptions()?;
        let mut name_counts: HashMap<String, usize> = HashMap::new();
        for s in &subs {
            *name_counts.entry(s.name.clone()).or_insert(0) += 1;
        }
        for sub in subs {
            if name_counts.get(&sub.name).copied() != Some(1) {
                continue;
            }
            let legacy_rows: Vec<(String, String)> = {
                let mut stmt = self.conn.prepare(
                    "SELECT id, payload FROM nodes WHERE subscription_id IS NULL AND group_name = ?1",
                )?;
                let mapped = stmt.query_map(params![sub.name], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                let mut list = Vec::new();
                for row in mapped {
                    list.push(row?);
                }
                list
            };
            for (id, raw) in legacy_rows {
                if let Ok(mut node) = serde_json::from_str::<NodeIR>(&raw) {
                    node.subscription_id = Some(sub.id.clone());
                    let payload = serde_json::to_string(&node)?;
                    self.conn.execute(
                        "UPDATE nodes SET subscription_id = ?2, payload = ?3 WHERE id = ?1",
                        params![id, sub.id, payload],
                    )?;
                }
            }
        }
        Ok(())
    }

    fn seed_defaults_if_empty(&self) -> Result<()> {
        let schema_ver = self.get_kv("rules_schema_version")?;
        let rule_count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM routing_rules", [], |r| r.get(0))?;

        if rule_count == 0 {
            for rule in default_simple_rules() {
                self.upsert_rule(&rule)?;
            }
            self.set_kv("rules_schema_version", "2")?;
        } else if schema_ver.as_deref() != Some("2") {
            // One-time migration: remove legacy custom hand-coded rules while preserving
            // any user-created `r-custom-*` rules, then install the classic site/ip strategy.
            let legacy_ids = [
                "r-ai",
                "r-youtube",
                "r-media",
                "r-telegram",
                "r-dev",
                "r-cn",
                "r-ads",
            ];
            for id in legacy_ids {
                let _ = self.delete_rule(id);
            }
            for rule in default_simple_rules() {
                self.upsert_rule(&rule)?;
            }
            self.set_kv("rules_schema_version", "2")?;
        }
        if self.get_kv("settings")?.is_none() {
            self.save_settings(&AppSettings::default())?;
        }
        Ok(())
    }

    fn get_kv(&self, key: &str) -> Result<Option<String>> {
        let val = self
            .conn
            .query_row(
                "SELECT value FROM kv_store WHERE key = ?1",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(val)
    }

    fn set_kv(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO kv_store (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn load_settings(&self) -> Result<AppSettings> {
        match self.get_kv("settings")? {
            Some(raw) => Ok(serde_json::from_str(&raw).unwrap_or_default()),
            None => Ok(AppSettings::default()),
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        self.set_kv("settings", &serde_json::to_string(settings)?)
    }

    pub fn load_netguard_snapshot(&self) -> Result<Option<NetworkSnapshot>> {
        match self.get_kv("netguard_snapshot")? {
            Some(raw) => Ok(serde_json::from_str(&raw).ok()),
            None => Ok(None),
        }
    }

    pub fn save_netguard_snapshot(&self, snapshot: Option<&NetworkSnapshot>) -> Result<()> {
        match snapshot {
            Some(s) => self.set_kv("netguard_snapshot", &serde_json::to_string(s)?),
            None => {
                self.conn
                    .execute("DELETE FROM kv_store WHERE key = 'netguard_snapshot'", [])?;
                Ok(())
            }
        }
    }

    pub fn list_nodes(&self) -> Result<Vec<NodeIR>> {
        let mut stmt = self.conn.prepare(
            "SELECT subscription_id, payload FROM nodes ORDER BY sort_order ASC, rowid ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (col_sub_id, raw) = row?;
            if let Ok(mut node) = serde_json::from_str::<NodeIR>(&raw) {
                if node.subscription_id.is_none() && col_sub_id.is_some() {
                    node.subscription_id = col_sub_id;
                }
                if node.region == "OTHER" || node.region.is_empty() {
                    node.region = crate::model::infer_region(&node.remark, &node.server);
                }
                out.push(node);
            }
        }
        Ok(out)
    }

    pub fn upsert_nodes(&mut self, nodes: &[NodeIR]) -> Result<()> {
        let tx = self.conn.transaction()?;
        let max_order: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sort_order), 0) FROM nodes",
            [],
            |r| r.get(0),
        )?;
        for (i, node) in nodes.iter().enumerate() {
            let payload = serde_json::to_string(node)?;
            tx.execute(
                "INSERT INTO nodes (id, group_name, subscription_id, sort_order, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                     group_name = excluded.group_name,
                     subscription_id = excluded.subscription_id,
                     payload = excluded.payload",
                params![
                    node.id,
                    node.group,
                    node.subscription_id,
                    max_order + (i as i64) + 1,
                    payload
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn preserve_node_identities(existing_nodes: &[NodeIR], incoming_nodes: &[NodeIR]) -> Vec<NodeIR> {
        type NodeIdentityKey = (String, String, u16, String);
        type PreservedNodeMeta = (String, Option<i32>);
        let mut exact_map: HashMap<NodeIdentityKey, Vec<PreservedNodeMeta>> = HashMap::new();
        let mut remark_counts: HashMap<String, usize> = HashMap::new();
        let mut remark_map: HashMap<String, PreservedNodeMeta> = HashMap::new();
        for old in &existing_nodes {
            let key = (
                old.protocol.as_singbox_type().to_string(),
                old.server.to_ascii_lowercase(),
                old.port,
                old.remark.clone(),
            );
            exact_map
                .entry(key)
                .or_default()
                .push((old.id.clone(), old.real_delay_ms));
            *remark_counts.entry(old.remark.clone()).or_insert(0) += 1;
            remark_map.insert(old.remark.clone(), (old.id.clone(), old.real_delay_ms));
        }

        let mut used_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut preserved_nodes: Vec<NodeIR> = Vec::with_capacity(incoming_nodes.len());
        for incoming in incoming_nodes {
            let mut node = incoming.clone();
            let exact_key = (
                node.protocol.as_singbox_type().to_string(),
                node.server.to_ascii_lowercase(),
                node.port,
                node.remark.clone(),
            );
            let matched = exact_map
                .get_mut(&exact_key)
                .and_then(|bucket| {
                    bucket
                        .iter()
                        .position(|(id, _)| !used_ids.contains(id))
                        .map(|idx| bucket.remove(idx))
                })
                .or_else(|| {
                    if remark_counts.get(&node.remark).copied() == Some(1) {
                        remark_map
                            .get(&node.remark)
                            .filter(|(id, _)| !used_ids.contains(id))
                            .cloned()
                    } else {
                        None
                    }
                });
            if let Some((old_id, old_delay)) = matched {
                used_ids.insert(old_id.clone());
                node.id = old_id;
                if node.real_delay_ms.is_none() {
                    node.real_delay_ms = old_delay;
                }
            }
            preserved_nodes.push(node);
        }
        preserved_nodes
    }

    /// Replaces all nodes belonging to `subscription_id` without ever touching nodes from
    /// sibling subscriptions (even when two subscriptions share the exact same display name).
    pub fn replace_subscription_nodes(
        &mut self,
        subscription_id: &str,
        group_name: &str,
        nodes: &[NodeIR],
    ) -> Result<Vec<NodeIR>> {
        let sub_id = subscription_id.trim();
        if sub_id.is_empty() {
            return Err(anyhow!("subscription_id cannot be empty"));
        }
        let clean_group = if group_name.trim().is_empty() {
            "Subscription"
        } else {
            group_name.trim()
        };

        let tx = self.conn.transaction()?;
        let existing_nodes: Vec<NodeIR> = {
            let mut stmt = tx.prepare(
                "SELECT payload FROM nodes WHERE subscription_id = ?1 ORDER BY sort_order ASC, rowid ASC",
            )?;
            let rows = stmt.query_map(params![sub_id], |r| r.get::<_, String>(0))?;
            let mut list = Vec::new();
            for row in rows {
                if let Ok(n) = serde_json::from_str::<NodeIR>(&row?) {
                    list.push(n);
                }
            }
            list
        };

        let mut preserved_nodes = Self::preserve_node_identities(&existing_nodes, nodes);
        for node in &mut preserved_nodes {
            node.subscription_id = Some(sub_id.to_string());
            node.group = clean_group.to_string();
        }

        tx.execute(
            "DELETE FROM nodes WHERE subscription_id = ?1",
            params![sub_id],
        )?;
        let max_order: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sort_order), 0) FROM nodes",
            [],
            |r| r.get(0),
        )?;
        for (i, node) in preserved_nodes.iter().enumerate() {
            let payload = serde_json::to_string(node)?;
            tx.execute(
                "INSERT INTO nodes (id, group_name, subscription_id, sort_order, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    node.id,
                    node.group,
                    node.subscription_id,
                    max_order + (i as i64) + 1,
                    payload
                ],
            )?;
        }
        tx.commit()?;
        Ok(preserved_nodes)
    }

    /// Renames the display `group_name` ONLY for nodes belonging to `subscription_id`.
    pub fn rename_subscription_group(
        &mut self,
        subscription_id: &str,
        new_group: &str,
    ) -> Result<usize> {
        let sub_id = subscription_id.trim();
        let new_clean = new_group.trim();
        if sub_id.is_empty() || new_clean.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, payload FROM nodes WHERE subscription_id = ?1 ORDER BY sort_order ASC, rowid ASC",
            )?;
            let mapped = stmt.query_map(params![sub_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut list = Vec::new();
            for row in mapped {
                list.push(row?);
            }
            list
        };
        let mut updated = 0usize;
        for (id, raw) in rows {
            if let Ok(mut node) = serde_json::from_str::<NodeIR>(&raw) {
                node.group = new_clean.to_string();
                node.subscription_id = Some(sub_id.to_string());
                let payload = serde_json::to_string(&node)?;
                tx.execute(
                    "UPDATE nodes SET group_name = ?2, payload = ?3 WHERE id = ?1",
                    params![id, new_clean, payload],
                )?;
                updated += 1;
            }
        }
        tx.commit()?;
        Ok(updated)
    }

    /// Deletes ONLY nodes belonging to `subscription_id`, preserving sibling subscriptions
    /// that may share the same display group name.
    pub fn delete_subscription_nodes(&self, subscription_id: &str) -> Result<usize> {
        let sub_id = subscription_id.trim();
        if sub_id.is_empty() {
            return Ok(0);
        }
        let changed = self.conn.execute(
            "DELETE FROM nodes WHERE subscription_id = ?1",
            params![sub_id],
        )?;
        Ok(changed)
    }

    /// Validates a fetched subscription response with the shared non-empty/valid-node
    /// rules and atomically replaces only the target subscription's nodes. On empty,
    /// maintenance HTML, or expiry-notice responses, returns an explicit error while
    /// preserving all previous nodes and subscription metadata untouched.
    pub fn apply_subscription_payload(
        &mut self,
        sub: &SubscriptionGroup,
        raw_body: &str,
    ) -> Result<(SubscriptionGroup, Vec<NodeIR>)> {
        let summary = crate::parser::parse_subscription_payload(raw_body, &sub.name)?;
        let clean_group = if sub.name.trim().is_empty() {
            "Subscription"
        } else {
            sub.name.trim()
        };

        let tx = self.conn.transaction()?;
        let existing_nodes: Vec<NodeIR> = {
            let mut stmt = tx.prepare(
                "SELECT payload FROM nodes WHERE subscription_id = ?1 ORDER BY sort_order ASC, rowid ASC",
            )?;
            let rows = stmt.query_map(params![sub.id], |r| r.get::<_, String>(0))?;
            let mut list = Vec::new();
            for row in rows {
                if let Ok(n) = serde_json::from_str::<NodeIR>(&row?) {
                    list.push(n);
                }
            }
            list
        };

        let mut preserved_nodes = Self::preserve_node_identities(&existing_nodes, &summary.nodes);
        for node in &mut preserved_nodes {
            node.subscription_id = Some(sub.id.clone());
            node.group = clean_group.to_string();
        }

        tx.execute(
            "DELETE FROM nodes WHERE subscription_id = ?1",
            params![sub.id],
        )?;
        let max_order: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sort_order), 0) FROM nodes",
            [],
            |r| r.get(0),
        )?;
        for (i, node) in preserved_nodes.iter().enumerate() {
            let payload = serde_json::to_string(node)?;
            tx.execute(
                "INSERT INTO nodes (id, group_name, subscription_id, sort_order, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    node.id,
                    node.group,
                    node.subscription_id,
                    max_order + (i as i64) + 1,
                    payload
                ],
            )?;
        }

        let mut updated = sub.clone();
        updated.last_updated = Some(chrono::Utc::now().to_rfc3339());
        updated.node_count = preserved_nodes.len();
        let sub_json = serde_json::to_string(&updated)?;
        tx.execute(
            "INSERT INTO subscriptions (id, payload) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
            params![updated.id, sub_json],
        )?;
        tx.commit()?;
        Ok((updated, preserved_nodes))
    }

    pub fn count_subscription_nodes(&self, subscription_id: &str) -> Result<usize> {
        let sub_id = subscription_id.trim();
        if sub_id.is_empty() {
            return Ok(0);
        }
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM nodes WHERE subscription_id = ?1",
            params![sub_id],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    pub fn replace_group_nodes(&mut self, group_name: &str, nodes: &[NodeIR]) -> Result<()> {
        let tx = self.conn.transaction()?;
        let existing_nodes: Vec<NodeIR> = {
            let mut stmt = tx.prepare(
                "SELECT payload FROM nodes WHERE group_name = ?1 ORDER BY sort_order ASC, rowid ASC",
            )?;
            let rows = stmt.query_map(params![group_name], |r| r.get::<_, String>(0))?;
            let mut list = Vec::new();
            for row in rows {
                if let Ok(n) = serde_json::from_str::<NodeIR>(&row?) {
                    list.push(n);
                }
            }
            list
        };

        let preserved_nodes = Self::preserve_node_identities(&existing_nodes, nodes);

        tx.execute("DELETE FROM nodes WHERE group_name = ?1", params![group_name])?;
        let max_order: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sort_order), 0) FROM nodes",
            [],
            |r| r.get(0),
        )?;
        for (i, node) in preserved_nodes.iter().enumerate() {
            let payload = serde_json::to_string(node)?;
            tx.execute(
                "INSERT INTO nodes (id, group_name, subscription_id, sort_order, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    node.id,
                    node.group,
                    node.subscription_id,
                    max_order + (i as i64) + 1,
                    payload
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_node(&self, id: &str) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM nodes WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn rename_node_group(&mut self, old_group: &str, new_group: &str) -> Result<usize> {
        let old_clean = old_group.trim();
        let new_clean = new_group.trim();
        if old_clean.is_empty() || new_clean.is_empty() || old_clean == new_clean {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, payload FROM nodes WHERE group_name = ?1 ORDER BY sort_order ASC, rowid ASC",
            )?;
            let mapped = stmt.query_map(params![old_clean], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut list = Vec::new();
            for row in mapped {
                list.push(row?);
            }
            list
        };
        let mut updated = 0usize;
        for (id, raw) in rows {
            if let Ok(mut node) = serde_json::from_str::<NodeIR>(&raw) {
                node.group = new_clean.to_string();
                let payload = serde_json::to_string(&node)?;
                tx.execute(
                    "UPDATE nodes SET group_name = ?2, payload = ?3 WHERE id = ?1",
                    params![id, new_clean, payload],
                )?;
                updated += 1;
            }
        }
        tx.commit()?;
        Ok(updated)
    }

    pub fn delete_group_nodes(&self, group_name: &str) -> Result<usize> {
        let changed = self
            .conn
            .execute("DELETE FROM nodes WHERE group_name = ?1", params![group_name])?;
        Ok(changed)
    }

    pub fn update_node_latency(&self, id: &str, real_delay_ms: Option<i32>) -> Result<()> {
        let existing: Option<String> = self
            .conn
            .query_row("SELECT payload FROM nodes WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(raw) = existing {
            let mut node: NodeIR = serde_json::from_str(&raw)?;
            if real_delay_ms.is_some() {
                node.real_delay_ms = real_delay_ms;
            }
            let updated = serde_json::to_string(&node)?;
            self.conn.execute(
                "UPDATE nodes SET payload = ?2 WHERE id = ?1",
                params![id, updated],
            )?;
        }
        Ok(())
    }

    pub fn record_latency_result(&self, res: &crate::model::LatencyResult) -> Result<()> {
        let effective_ms = res.delay_ms.unwrap_or(-1);
        if let Some(chain_id) = res.node_id.strip_prefix("chain:") {
            return self.record_chain_latency(chain_id, effective_ms);
        }
        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT payload FROM nodes WHERE id = ?1",
                params![res.node_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(raw) = existing {
            let mut node: NodeIR = serde_json::from_str(&raw)?;
            node.real_delay_ms = Some(effective_ms);
            let updated = serde_json::to_string(&node)?;
            self.conn.execute(
                "UPDATE nodes SET payload = ?2 WHERE id = ?1",
                params![res.node_id, updated],
            )?;
        }
        Ok(())
    }

    pub fn list_proxy_chains(&self) -> Result<Vec<ProxyChain>> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM proxy_chains ORDER BY sort_order ASC, rowid ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(chain) = serde_json::from_str::<ProxyChain>(&row?) {
                out.push(chain);
            }
        }
        Ok(out)
    }

    pub fn upsert_proxy_chain(&self, chain: &ProxyChain) -> Result<()> {
        let payload = serde_json::to_string(chain)?;
        let max_order: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(sort_order), 0) FROM proxy_chains",
            [],
            |r| r.get(0),
        )?;
        self.conn.execute(
            "INSERT INTO proxy_chains (id, sort_order, payload) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
            params![chain.id, max_order + 1, payload],
        )?;
        Ok(())
    }

    pub fn delete_proxy_chain(&self, id: &str) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM proxy_chains WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn record_chain_latency(&self, id: &str, delay_ms: i32) -> Result<()> {
        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT payload FROM proxy_chains WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(raw) = existing {
            let mut chain: ProxyChain = serde_json::from_str(&raw)?;
            chain.real_delay_ms = Some(delay_ms);
            let updated = serde_json::to_string(&chain)?;
            self.conn.execute(
                "UPDATE proxy_chains SET payload = ?2 WHERE id = ?1",
                params![id, updated],
            )?;
        }
        Ok(())
    }

    pub fn list_subscriptions(&self) -> Result<Vec<SubscriptionGroup>> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM subscriptions ORDER BY rowid ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(sub) = serde_json::from_str::<SubscriptionGroup>(&row?) {
                out.push(sub);
            }
        }
        Ok(out)
    }

    pub fn upsert_subscription(&self, sub: &SubscriptionGroup) -> Result<()> {
        let payload = serde_json::to_string(sub)?;
        self.conn.execute(
            "INSERT INTO subscriptions (id, payload) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
            params![sub.id, payload],
        )?;
        Ok(())
    }

    pub fn delete_subscription(&self, id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM subscriptions WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn list_rules(&self) -> Result<Vec<SimpleRoutingRule>> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM routing_rules ORDER BY priority ASC, rowid ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(rule) = serde_json::from_str::<SimpleRoutingRule>(&row?) {
                out.push(rule);
            }
        }
        Ok(out)
    }

    pub fn upsert_rule(&self, rule: &SimpleRoutingRule) -> Result<()> {
        let payload = serde_json::to_string(rule)?;
        self.conn.execute(
            "INSERT INTO routing_rules (id, priority, payload) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET priority = excluded.priority, payload = excluded.payload",
            params![rule.id, rule.priority, payload],
        )?;
        Ok(())
    }

    pub fn delete_rule(&self, id: &str) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM routing_rules WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    /// Replaces built-in rules with a classic community site/ip strategy while preserving
    /// any user-created custom rules (`r-custom-*`).
    pub fn apply_routing_strategy(&mut self, strategy_id: &str) -> Result<Vec<SimpleRoutingRule>> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM routing_rules WHERE id NOT LIKE 'r-custom-%'",
            [],
        )?;
        for rule in classic_strategy_rules(strategy_id) {
            let payload = serde_json::to_string(&rule)?;
            tx.execute(
                "INSERT INTO routing_rules (id, priority, payload) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET priority = excluded.priority, payload = excluded.payload",
                params![rule.id, rule.priority, payload],
            )?;
        }
        tx.commit()?;
        self.set_kv("rules_schema_version", "2")?;
        self.list_rules()
    }

    pub fn list_inbound_ports(&self) -> Result<Vec<InboundPort>> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM inbound_ports ORDER BY port ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(port) = serde_json::from_str::<InboundPort>(&row?) {
                out.push(port);
            }
        }
        Ok(out)
    }

    pub fn upsert_inbound_port(&self, port: &InboundPort) -> Result<()> {
        let payload = serde_json::to_string(port)?;
        self.conn.execute(
            "INSERT INTO inbound_ports (id, port, payload) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET port = excluded.port, payload = excluded.payload",
            params![port.id, port.port, payload],
        )?;
        Ok(())
    }

    pub fn delete_inbound_port(&self, id: &str) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM inbound_ports WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn list_app_proxy_rules(&self) -> Result<Vec<AppProxyRule>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, enabled, priority, preset_id,
                    process_names_json, path_prefixes_json, path_contains_json,
                    mac_bundle_paths_json, ignored_external_children_json,
                    include_children, domains_json, dst_cidrs_json,
                    dst_ports_json, protocols_json, target
             FROM app_proxy_rules
             ORDER BY priority ASC, rowid ASC",
        )?;
        let rows = stmt.query_map([], map_app_proxy_rule_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_app_proxy_rule(&self, rule: &AppProxyRule) -> Result<()> {
        let process_names_json = serde_json::to_string(&rule.process_names)?;
        let path_prefixes_json = serde_json::to_string(&rule.path_prefixes)?;
        let path_contains_json = serde_json::to_string(&rule.path_contains)?;
        let mac_bundle_paths_json = serde_json::to_string(&rule.mac_bundle_paths)?;
        let ignored_external_children_json =
            serde_json::to_string(&rule.ignored_external_children)?;
        let domains_json = serde_json::to_string(&rule.domains)?;
        let dst_cidrs_json = serde_json::to_string(&rule.dst_cidrs)?;
        let dst_ports_json = serde_json::to_string(&rule.dst_ports)?;
        let protocols_json = serde_json::to_string(&rule.protocols)?;
        let target = if rule.target.trim().is_empty() {
            "follow"
        } else {
            rule.target.trim()
        };

        self.conn.execute(
            "INSERT INTO app_proxy_rules (
                id, name, enabled, priority, preset_id,
                process_names_json, path_prefixes_json, path_contains_json,
                mac_bundle_paths_json, ignored_external_children_json,
                include_children, domains_json, dst_cidrs_json,
                dst_ports_json, protocols_json, target
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                priority = excluded.priority,
                preset_id = excluded.preset_id,
                process_names_json = excluded.process_names_json,
                path_prefixes_json = excluded.path_prefixes_json,
                path_contains_json = excluded.path_contains_json,
                mac_bundle_paths_json = excluded.mac_bundle_paths_json,
                ignored_external_children_json = excluded.ignored_external_children_json,
                include_children = excluded.include_children,
                domains_json = excluded.domains_json,
                dst_cidrs_json = excluded.dst_cidrs_json,
                dst_ports_json = excluded.dst_ports_json,
                protocols_json = excluded.protocols_json,
                target = excluded.target",
            params![
                rule.id,
                rule.name,
                if rule.enabled { 1i64 } else { 0i64 },
                rule.priority,
                rule.preset_id,
                process_names_json,
                path_prefixes_json,
                path_contains_json,
                mac_bundle_paths_json,
                ignored_external_children_json,
                if rule.include_children { 1i64 } else { 0i64 },
                domains_json,
                dst_cidrs_json,
                dst_ports_json,
                protocols_json,
                target,
            ],
        )?;
        Ok(())
    }

    pub fn delete_app_proxy_rule(&self, id: &str) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM app_proxy_rules WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    pub fn reorder_app_proxy_rules(&mut self, ordered_ids: &[String]) -> Result<Vec<AppProxyRule>> {
        let tx = self.conn.transaction()?;
        for (idx, id) in ordered_ids.iter().enumerate() {
            let prio = ((idx as i32) + 1) * 10;
            tx.execute(
                "UPDATE app_proxy_rules SET priority = ?2 WHERE id = ?1",
                params![id, prio],
            )?;
        }
        tx.commit()?;
        self.list_app_proxy_rules()
    }

    pub fn insert_connection_history(&mut self, records: &[ConnectionHistoryRecord]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        for rec in records {
            let chain_json = serde_json::to_string(&rec.chain)?;
            tx.execute(
                "INSERT INTO connection_history (
                    id, process, destination, host, platform, inbound, rule, chain_json,
                    upload_bytes, download_bytes, started_at, closed_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                    upload_bytes = MAX(connection_history.upload_bytes, excluded.upload_bytes),
                    download_bytes = MAX(connection_history.download_bytes, excluded.download_bytes),
                    closed_at = excluded.closed_at",
                params![
                    rec.id,
                    rec.process,
                    rec.destination,
                    rec.host,
                    rec.platform,
                    rec.inbound,
                    rec.rule,
                    chain_json,
                    rec.upload_bytes as i64,
                    rec.download_bytes as i64,
                    rec.started_at,
                    rec.closed_at
                ],
            )?;
        }
        // Keep history table bounded cleanly so disk footprint stays flat.
        let count: i64 =
            tx.query_row("SELECT COUNT(*) FROM connection_history", [], |r| r.get(0))?;
        if count > MAX_CONNECTION_HISTORY_ROWS {
            let excess = count - MAX_CONNECTION_HISTORY_ROWS;
            tx.execute(
                "DELETE FROM connection_history WHERE id IN (
                    SELECT id FROM connection_history ORDER BY closed_at ASC LIMIT ?1
                 )",
                params![excess],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn query_connection_history(
        &self,
        query: &str,
        page: usize,
        page_size: usize,
    ) -> Result<(Vec<ConnectionHistoryRecord>, usize)> {
        self.query_connection_history_sorted(query, page, page_size, None)
    }

    pub fn query_connection_history_sorted(
        &self,
        query: &str,
        page: usize,
        page_size: usize,
        sort_by: Option<&str>,
    ) -> Result<(Vec<ConnectionHistoryRecord>, usize)> {
        let safe_size = page_size.clamp(10, 200) as i64;
        let safe_page = page.max(1) as i64;
        let offset = (safe_page - 1) * safe_size;
        let q = query.trim().to_ascii_lowercase();
        let order_clause = match sort_by.unwrap_or("time_desc") {
            "traffic_desc" => "(upload_bytes + download_bytes) DESC, closed_at DESC, id DESC",
            "traffic_asc" => "(upload_bytes + download_bytes) ASC, closed_at DESC, id DESC",
            "time_asc" => "closed_at ASC, id ASC",
            _ => "closed_at DESC, id DESC",
        };

        let (total, rows_vec) = if q.is_empty() {
            let total: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM connection_history",
                [],
                |r| r.get(0),
            )?;
            let sql = format!(
                "SELECT id, process, destination, host, platform, inbound, rule, chain_json,
                        upload_bytes, download_bytes, started_at, closed_at
                 FROM connection_history
                 ORDER BY {}
                 LIMIT ?1 OFFSET ?2",
                order_clause
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let mapped = stmt.query_map(params![safe_size, offset], map_history_row)?;
            let mut items = Vec::new();
            for r in mapped {
                items.push(r?);
            }
            (total as usize, items)
        } else {
            let like = format!("%{}%", q);
            let total: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM connection_history
                 WHERE LOWER(process) LIKE ?1
                    OR LOWER(destination) LIKE ?1
                    OR LOWER(platform) LIKE ?1
                    OR LOWER(rule) LIKE ?1
                    OR LOWER(chain_json) LIKE ?1",
                params![&like],
                |r| r.get(0),
            )?;
            let sql = format!(
                "SELECT id, process, destination, host, platform, inbound, rule, chain_json,
                        upload_bytes, download_bytes, started_at, closed_at
                 FROM connection_history
                 WHERE LOWER(process) LIKE ?1
                    OR LOWER(destination) LIKE ?1
                    OR LOWER(platform) LIKE ?1
                    OR LOWER(rule) LIKE ?1
                    OR LOWER(chain_json) LIKE ?1
                 ORDER BY {}
                 LIMIT ?2 OFFSET ?3",
                order_clause
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let mapped = stmt.query_map(params![&like, safe_size, offset], map_history_row)?;
            let mut items = Vec::new();
            for r in mapped {
                items.push(r?);
            }
            (total as usize, items)
        };

        Ok((rows_vec, total))
    }

    pub fn query_platform_traffic(&self, since_iso: Option<&str>) -> Result<Vec<PlatformTrafficStat>> {
        let mut by_platform: HashMap<String, (u64, u64, u64, HashMap<String, u64>)> = HashMap::new();

        let sql = if since_iso.is_some() {
            "SELECT platform, host, upload_bytes, download_bytes
             FROM connection_history
             WHERE closed_at >= ?1"
        } else {
            "SELECT platform, host, upload_bytes, download_bytes
             FROM connection_history"
        };

        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = if let Some(since) = since_iso {
            stmt.query(params![since])?
        } else {
            stmt.query([])?
        };

        while let Some(row) = rows.next()? {
            let platform: String = row.get(0)?;
            let host: String = row.get(1)?;
            let up = row.get::<_, i64>(2)?.max(0) as u64;
            let down = row.get::<_, i64>(3)?.max(0) as u64;
            let entry = by_platform
                .entry(platform)
                .or_insert_with(|| (0, 0, 0, HashMap::new()));
            entry.0 += up;
            entry.1 += down;
            entry.2 += 1;
            if !host.is_empty() {
                *entry.3.entry(host).or_insert(0) += up + down;
            }
        }

        let mut out: Vec<PlatformTrafficStat> = by_platform
            .into_iter()
            .map(|(platform, (up, down, count, hosts))| {
                let mut domain_list: Vec<(String, u64)> = hosts.into_iter().collect();
                domain_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let top_domains: Vec<String> = domain_list
                    .into_iter()
                    .take(3)
                    .map(|(d, _)| d)
                    .collect();
                PlatformTrafficStat {
                    platform,
                    upload_bytes: up,
                    download_bytes: down,
                    total_bytes: up + down,
                    connection_count: count,
                    active_count: 0,
                    top_domains,
                }
            })
            .collect();

        out.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| b.connection_count.cmp(&a.connection_count))
                .then_with(|| a.platform.cmp(&b.platform))
        });
        Ok(out)
    }

    pub fn clear_connection_history(&self) -> Result<()> {
        self.conn.execute("DELETE FROM connection_history", [])?;
        Ok(())
    }
}

fn map_app_proxy_rule_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AppProxyRule> {
    let process_names: Vec<String> =
        serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default();
    let path_prefixes: Vec<String> =
        serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default();
    let path_contains: Vec<String> =
        serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_default();
    let mac_bundle_paths: Vec<String> =
        serde_json::from_str(&r.get::<_, String>(8)?).unwrap_or_default();
    let ignored_external_children: Vec<String> =
        serde_json::from_str(&r.get::<_, String>(9)?).unwrap_or_default();
    let domains: Vec<DomainOverride> =
        serde_json::from_str(&r.get::<_, String>(11)?).unwrap_or_default();
    let dst_cidrs: Vec<String> =
        serde_json::from_str(&r.get::<_, String>(12)?).unwrap_or_default();
    let dst_ports: Vec<u16> = serde_json::from_str(&r.get::<_, String>(13)?).unwrap_or_default();
    let protocols: Vec<String> =
        serde_json::from_str(&r.get::<_, String>(14)?).unwrap_or_default();
    Ok(AppProxyRule {
        id: r.get(0)?,
        name: r.get(1)?,
        enabled: r.get::<_, i64>(2)? != 0,
        priority: r.get(3)?,
        preset_id: r.get(4)?,
        process_names,
        path_prefixes,
        path_contains,
        mac_bundle_paths,
        ignored_external_children,
        include_children: r.get::<_, i64>(10)? != 0,
        domains,
        dst_cidrs,
        dst_ports,
        protocols,
        target: r.get(15)?,
    })
}

fn map_history_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ConnectionHistoryRecord> {
    let chain_json: String = r.get(7)?;
    let chain: Vec<String> = serde_json::from_str(&chain_json).unwrap_or_default();
    Ok(ConnectionHistoryRecord {
        id: r.get(0)?,
        process: r.get(1)?,
        destination: r.get(2)?,
        host: r.get(3)?,
        platform: r.get(4)?,
        inbound: r.get(5)?,
        rule: r.get(6)?,
        chain,
        upload_bytes: r.get::<_, i64>(8)?.max(0) as u64,
        download_bytes: r.get::<_, i64>(9)?.max(0) as u64,
        started_at: r.get(10)?,
        closed_at: r.get(11)?,
    })
}

fn make_srs_rule(
    id: &str,
    title: &str,
    description: &str,
    rule_set: &str,
    target: &str,
    priority: i32,
) -> SimpleRoutingRule {
    SimpleRoutingRule {
        id: id.to_string(),
        title: title.to_string(),
        title_en: title.to_string(),
        description: description.to_string(),
        patterns: Vec::new(),
        domain_keywords: Vec::new(),
        ip_cidrs: Vec::new(),
        process_names: Vec::new(),
        rule_set: Some(rule_set.to_string()),
        target: target.to_string(),
        enabled: true,
        priority,
    }
}

/// Community classic geosite / geoip routing strategies:
/// - `bypass-cn` (default): Bypass Mainland China whitelist (ads reject, private direct, geosite-cn direct, geoip-cn direct, final -> main)
/// - `gfw-list`: GFW + non-CN proxy list + CN site/ip direct
/// - `bypass-cn-split`: Bypass Mainland China + dedicated AI / Streaming / Telegram site & IP splits
pub fn classic_strategy_rules(strategy_id: &str) -> Vec<SimpleRoutingRule> {
    match strategy_id {
        "gfw-list" => vec![
            make_srs_rule(
                "classic-ads",
                "Ads & Trackers (Geosite)",
                "geosite-category-ads-all",
                "geosite-category-ads-all",
                "reject",
                10,
            ),
            make_srs_rule(
                "classic-private",
                "Private & LAN (Geosite)",
                "geosite-private",
                "geosite-private",
                "direct",
                20,
            ),
            make_srs_rule(
                "classic-gfw",
                "GFW Proxy List (Geosite)",
                "geosite-gfw",
                "geosite-gfw",
                "main",
                30,
            ),
            make_srs_rule(
                "classic-geolocation-nocn",
                "Non-CN Domains (Geosite)",
                "geosite-geolocation-!cn",
                "geosite-geolocation-!cn",
                "main",
                40,
            ),
            make_srs_rule(
                "classic-geosite-cn",
                "China Mainland Domains (Geosite)",
                "geosite-cn",
                "geosite-cn",
                "direct",
                50,
            ),
            make_srs_rule(
                "classic-geoip-cn",
                "China Mainland IPs (GeoIP)",
                "geoip-cn",
                "geoip-cn",
                "direct",
                60,
            ),
        ],
        "bypass-cn-split" => vec![
            make_srs_rule(
                "classic-ads",
                "Ads & Trackers (Geosite)",
                "geosite-category-ads-all",
                "geosite-category-ads-all",
                "reject",
                10,
            ),
            make_srs_rule(
                "classic-private",
                "Private & LAN (Geosite)",
                "geosite-private",
                "geosite-private",
                "direct",
                20,
            ),
            make_srs_rule(
                "classic-ai",
                "AI Platforms (Geosite)",
                "geosite-category-ai-!cn",
                "geosite-category-ai-!cn",
                "auto:ALL",
                25,
            ),
            make_srs_rule(
                "classic-netflix",
                "Netflix (Geosite)",
                "geosite-netflix",
                "geosite-netflix",
                "auto:ALL",
                28,
            ),
            make_srs_rule(
                "classic-youtube",
                "YouTube (Geosite)",
                "geosite-youtube",
                "geosite-youtube",
                "main",
                30,
            ),
            make_srs_rule(
                "classic-telegram-site",
                "Telegram Domains (Geosite)",
                "geosite-telegram",
                "geosite-telegram",
                "main",
                32,
            ),
            make_srs_rule(
                "classic-telegram-ip",
                "Telegram IPs (GeoIP)",
                "geoip-telegram",
                "geoip-telegram",
                "main",
                34,
            ),
            make_srs_rule(
                "classic-geosite-cn",
                "China Mainland Domains (Geosite)",
                "geosite-cn",
                "geosite-cn",
                "direct",
                40,
            ),
            make_srs_rule(
                "classic-geoip-cn",
                "China Mainland IPs (GeoIP)",
                "geoip-cn",
                "geoip-cn",
                "direct",
                50,
            ),
        ],
        _ => vec![
            make_srs_rule(
                "classic-ads",
                "Ads & Trackers (Geosite)",
                "geosite-category-ads-all",
                "geosite-category-ads-all",
                "reject",
                10,
            ),
            make_srs_rule(
                "classic-private",
                "Private & LAN (Geosite)",
                "geosite-private",
                "geosite-private",
                "direct",
                20,
            ),
            make_srs_rule(
                "classic-geosite-cn",
                "China Mainland Domains (Geosite)",
                "geosite-cn",
                "geosite-cn",
                "direct",
                30,
            ),
            make_srs_rule(
                "classic-geoip-cn",
                "China Mainland IPs (GeoIP)",
                "geoip-cn",
                "geoip-cn",
                "direct",
                40,
            ),
        ],
    }
}

pub fn default_simple_rules() -> Vec<SimpleRoutingRule> {
    classic_strategy_rules("bypass-cn")
}

/// Curated catalog of official SagerNet sing-geosite / sing-geoip binary rule-sets.
pub fn rule_preset_catalog() -> Vec<RulePresetSpec> {
    let mk = |id: &str, cat: &str, title: &str, desc: &str, rs: &str, target: &str, prio: i32| {
        RulePresetSpec {
            id: id.to_string(),
            category: cat.to_string(),
            title: title.to_string(),
            title_en: title.to_string(),
            description: desc.to_string(),
            patterns: Vec::new(),
            process_names: Vec::new(),
            rule_set: Some(rs.to_string()),
            default_target: target.to_string(),
            default_priority: prio,
        }
    };
    vec![
        mk("classic-ads", "block", "Ads & Trackers (Geosite)", "geosite-category-ads-all", "geosite-category-ads-all", "reject", 10),
        mk("classic-private", "direct", "Private & LAN (Geosite)", "geosite-private", "geosite-private", "direct", 20),
        mk("classic-geosite-cn", "direct", "China Mainland Domains (Geosite)", "geosite-cn", "geosite-cn", "direct", 30),
        mk("classic-geoip-cn", "direct", "China Mainland IPs (GeoIP)", "geoip-cn", "geoip-cn", "direct", 40),
        mk("classic-gfw", "proxy", "GFW Proxy List (Geosite)", "geosite-gfw", "geosite-gfw", "main", 30),
        mk("classic-geolocation-nocn", "proxy", "Non-CN Domains (Geosite)", "geosite-geolocation-!cn", "geosite-geolocation-!cn", "main", 35),
        mk("classic-ai", "ai", "AI Platforms (Geosite)", "geosite-category-ai-!cn", "geosite-category-ai-!cn", "auto:ALL", 25),
        mk("r-openai", "ai", "OpenAI / ChatGPT", "geosite-openai", "geosite-openai", "auto:ALL", 26),
        mk("r-anthropic", "ai", "Claude / Anthropic", "geosite-anthropic", "geosite-anthropic", "auto:ALL", 27),
        mk("classic-youtube", "media", "YouTube (Geosite)", "geosite-youtube", "geosite-youtube", "main", 28),
        mk("classic-netflix", "media", "Netflix (Geosite)", "geosite-netflix", "geosite-netflix", "auto:ALL", 28),
        mk("r-netflix-ip", "media", "Netflix IPs (GeoIP)", "geoip-netflix", "geoip-netflix", "auto:ALL", 29),
        mk("r-disney", "media", "Disney+", "geosite-disney", "geosite-disney", "auto:ALL", 29),
        mk("r-spotify", "media", "Spotify", "geosite-spotify", "geosite-spotify", "main", 30),
        mk("r-twitch", "media", "Twitch", "geosite-twitch", "geosite-twitch", "main", 30),
        mk("r-tiktok", "media", "TikTok", "geosite-tiktok", "geosite-tiktok", "auto:ALL", 30),
        mk("r-bahamut", "media", "Bahamut", "geosite-bahamut", "geosite-bahamut", "auto:TW", 30),
        mk("r-bilibili", "media", "Bilibili", "geosite-bilibili", "geosite-bilibili", "direct", 31),
        mk("classic-telegram-site", "social", "Telegram Domains (Geosite)", "geosite-telegram", "geosite-telegram", "main", 32),
        mk("classic-telegram-ip", "social", "Telegram IPs (GeoIP)", "geoip-telegram", "geoip-telegram", "main", 33),
        mk("r-twitter", "social", "X / Twitter", "geosite-twitter", "geosite-twitter", "main", 33),
        mk("r-discord", "social", "Discord", "geosite-discord", "geosite-discord", "main", 34),
        mk("r-reddit", "social", "Reddit", "geosite-reddit", "geosite-reddit", "main", 34),
        mk("r-dev", "dev", "GitHub (Geosite)", "geosite-github", "geosite-github", "main", 35),
        mk("r-scholar", "dev", "Academic & Scholar", "geosite-category-scholar-!cn", "geosite-category-scholar-!cn", "main", 36),
        mk("r-google", "tech", "Google Domains (Geosite)", "geosite-google", "geosite-google", "main", 36),
        mk("r-google-ip", "tech", "Google IPs (GeoIP)", "geoip-google", "geoip-google", "main", 37),
        mk("r-apple", "tech", "Apple & iCloud", "geosite-apple", "geosite-apple", "direct", 37),
        mk("r-microsoft", "tech", "Microsoft Services", "geosite-microsoft", "geosite-microsoft", "direct", 38),
        mk("r-cloudflare-ip", "tech", "Cloudflare IPs (GeoIP)", "geoip-cloudflare", "geoip-cloudflare", "main", 38),
        mk("r-steam-cn", "gaming", "Steam CN CDN (Direct)", "geosite-steam@cn", "geosite-steam@cn", "direct", 38),
        mk("r-steam", "gaming", "Steam", "geosite-steam", "geosite-steam", "main", 39),
        mk("r-paypal", "tech", "PayPal", "geosite-paypal", "geosite-paypal", "main", 39),
    ]
}

#[cfg(test)]
mod connection_history_sort_tests {
    use super::*;

    fn mk_rec(id: &str, host: &str, up: u64, down: u64, closed_at: &str) -> ConnectionHistoryRecord {
        let platform = if host.contains("openai") {
            "OpenAI"
        } else {
            "GitHub"
        };
        ConnectionHistoryRecord {
            id: id.to_string(),
            process: "pwsh.exe".to_string(),
            destination: format!("{host}:443"),
            host: host.to_string(),
            platform: platform.to_string(),
            inbound: "app-proxy-in".to_string(),
            rule: "Terminal".to_string(),
            chain: vec!["main-exit".to_string()],
            upload_bytes: up,
            download_bytes: down,
            started_at: closed_at.to_string(),
            closed_at: closed_at.to_string(),
        }
    }

    #[test]
    fn query_connection_history_supports_traffic_and_time_sorting_with_filter() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(&dir.path().join("test-sort.db")).expect("open store");
        store
            .insert_connection_history(&[
                mk_rec("h1", "github.com", 100, 400, "2026-11-29T01:00:00Z"),
                mk_rec("h2", "api.openai.com", 50_000, 950_000, "2026-11-29T00:50:00Z"),
                mk_rec("h3", "github.com", 10_000, 90_000, "2026-11-29T01:10:00Z"),
            ])
            .expect("insert history");

        let (by_traffic_desc, total) = store
            .query_connection_history_sorted("", 1, 25, Some("traffic_desc"))
            .expect("traffic_desc");
        assert_eq!(total, 3);
        let ids_desc: Vec<&str> = by_traffic_desc.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids_desc, vec!["h2", "h3", "h1"]);

        let (by_traffic_asc, _) = store
            .query_connection_history_sorted("", 1, 25, Some("traffic_asc"))
            .expect("traffic_asc");
        let ids_asc: Vec<&str> = by_traffic_asc.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids_asc, vec!["h1", "h3", "h2"]);

        let (by_time_desc, _) = store
            .query_connection_history_sorted("", 1, 25, Some("time_desc"))
            .expect("time_desc");
        let ids_tdesc: Vec<&str> = by_time_desc.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids_tdesc, vec!["h3", "h1", "h2"]);

        let (by_time_asc, _) = store
            .query_connection_history_sorted("", 1, 25, Some("time_asc"))
            .expect("time_asc");
        let ids_tasc: Vec<&str> = by_time_asc.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids_tasc, vec!["h2", "h1", "h3"]);

        let (filtered_desc, ftotal) = store
            .query_connection_history_sorted("github", 1, 25, Some("traffic_desc"))
            .expect("filtered traffic_desc");
        assert_eq!(ftotal, 2);
        let ids_f: Vec<&str> = filtered_desc.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids_f, vec!["h3", "h1"]);
    }
}
