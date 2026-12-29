use crate::model::{
    AppProxyRule, AppSettings, ConnectionHistoryRecord, DomainOverride, ExitIpInfo, InboundPort,
    LegacySubscriptionAmbiguity, LegacySubscriptionCandidate, NetworkSnapshot, NodeIR,
    OutboundGroup, PlatformTrafficStat, ProxyChain, RouteRegressionCase, RouteRegressionCaseResult,
    RulePresetSpec, SimpleRoutingRule, SubscriptionAffectedReference, SubscriptionCommitResult,
    SubscriptionFieldDiff, SubscriptionGroup, SubscriptionNodeChange, SubscriptionNodeSummary,
    SubscriptionRefreshPreview, SubscriptionUndoInfo, SubscriptionUndoResult,
};
use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const MAX_CONNECTION_HISTORY_ROWS: i64 = 20_000;

/// Environment variable selecting an isolated profile directory for CLI, MCP, and GUI runs.
pub const PROFILE_ENV_VAR: &str = "BYPAX_PROFILE";

/// Parses `--profile <DIR>` or `--profile=<DIR>` from CLI arguments, falling back to `BYPAX_PROFILE`.
pub fn parse_profile_from_args_or_env(args: &[String]) -> Option<PathBuf> {
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if let Some(val) = arg.strip_prefix("--profile=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        } else if arg == "--profile" {
            if let Some(next) = args.get(idx + 1) {
                let trimmed = next.trim();
                if !trimmed.is_empty() {
                    return Some(PathBuf::from(trimmed));
                }
            }
        }
        idx += 1;
    }
    std::env::var_os(PROFILE_ENV_VAR)
        .map(PathBuf::from)
        .filter(|p| !p.to_string_lossy().trim().is_empty())
}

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

    /// Resolves `DataPaths` honoring an explicit `--profile <DIR>` override or `BYPAX_PROFILE`.
    /// Returns `(paths, is_isolated_profile)`.
    pub fn resolve_with_profile(profile_override: Option<PathBuf>) -> Result<(Self, bool)> {
        let override_dir = profile_override
            .filter(|p| !p.to_string_lossy().trim().is_empty())
            .or_else(|| {
                std::env::var_os(PROFILE_ENV_VAR)
                    .map(PathBuf::from)
                    .filter(|p| !p.to_string_lossy().trim().is_empty())
            });
        if let Some(dir) = override_dir {
            return Ok((Self::from_root(dir, true)?, true));
        }
        Ok((Self::resolve()?, false))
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StagedSubscriptionPreview {
    subscription_id: String,
    group_name: String,
    base_revision: String,
    resolved_nodes: Vec<NodeIR>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSubscriptionUndoSnapshot {
    subscription: SubscriptionGroup,
    nodes: Vec<(i64, NodeIR)>,
    previous_main_node_id: Option<String>,
    main_node_was_in_subscription: bool,
    saved_at: String,
}

struct SubscriptionDiffMatch {
    resolved_nodes: Vec<NodeIR>,
    added: Vec<SubscriptionNodeSummary>,
    removed: Vec<SubscriptionNodeSummary>,
    changed: Vec<SubscriptionNodeChange>,
    unchanged_count: usize,
}

fn mask_secret_presence(val: &Option<String>) -> String {
    match val.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(_) => "(set)".to_string(),
        None => "(none)".to_string(),
    }
}

fn opt_str_display(val: &Option<String>) -> String {
    val.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("(none)")
        .to_string()
}

fn push_diff(
    out: &mut Vec<SubscriptionFieldDiff>,
    field: &str,
    before: String,
    after: String,
) {
    if before != after {
        out.push(SubscriptionFieldDiff {
            field: field.to_string(),
            before,
            after,
        });
    }
}

fn push_secret_diff(
    out: &mut Vec<SubscriptionFieldDiff>,
    field: &str,
    before: &Option<String>,
    after: &Option<String>,
) {
    if before != after {
        let b = mask_secret_presence(before);
        let a = if before.is_some() && after.is_some() {
            "(updated)".to_string()
        } else {
            mask_secret_presence(after)
        };
        out.push(SubscriptionFieldDiff {
            field: field.to_string(),
            before: b,
            after: a,
        });
    }
}

fn diff_node_parameters(old: &NodeIR, new: &NodeIR) -> Vec<SubscriptionFieldDiff> {
    let mut diffs = Vec::new();
    push_diff(&mut diffs, "remark", old.remark.clone(), new.remark.clone());
    push_diff(
        &mut diffs,
        "protocol",
        old.protocol.as_singbox_type().to_string(),
        new.protocol.as_singbox_type().to_string(),
    );
    push_diff(&mut diffs, "server", old.server.clone(), new.server.clone());
    push_diff(&mut diffs, "port", old.port.to_string(), new.port.to_string());
    if old.server_ports != new.server_ports {
        push_diff(
            &mut diffs,
            "serverPorts",
            if old.server_ports.is_empty() {
                "(none)".to_string()
            } else {
                old.server_ports.join(",")
            },
            if new.server_ports.is_empty() {
                "(none)".to_string()
            } else {
                new.server_ports.join(",")
            },
        );
    }
    push_diff(
        &mut diffs,
        "hopInterval",
        opt_str_display(&old.hop_interval),
        opt_str_display(&new.hop_interval),
    );
    push_secret_diff(&mut diffs, "uuid", &old.uuid, &new.uuid);
    push_diff(
        &mut diffs,
        "username",
        opt_str_display(&old.username),
        opt_str_display(&new.username),
    );
    push_secret_diff(&mut diffs, "password", &old.password, &new.password);
    push_diff(
        &mut diffs,
        "method",
        opt_str_display(&old.method),
        opt_str_display(&new.method),
    );
    push_diff(
        &mut diffs,
        "flow",
        opt_str_display(&old.flow),
        opt_str_display(&new.flow),
    );
    push_diff(
        &mut diffs,
        "vlessEncryption",
        opt_str_display(&old.vless_encryption),
        opt_str_display(&new.vless_encryption),
    );
    push_diff(
        &mut diffs,
        "security",
        opt_str_display(&old.security),
        opt_str_display(&new.security),
    );
    if old.alter_id != new.alter_id {
        push_diff(
            &mut diffs,
            "alterId",
            old.alter_id.map(|v| v.to_string()).unwrap_or_else(|| "(none)".to_string()),
            new.alter_id.map(|v| v.to_string()).unwrap_or_else(|| "(none)".to_string()),
        );
    }
    push_diff(
        &mut diffs,
        "congestionControl",
        opt_str_display(&old.congestion_control),
        opt_str_display(&new.congestion_control),
    );
    if old.up_mbps != new.up_mbps {
        push_diff(
            &mut diffs,
            "upMbps",
            old.up_mbps.map(|v| v.to_string()).unwrap_or_else(|| "(none)".to_string()),
            new.up_mbps.map(|v| v.to_string()).unwrap_or_else(|| "(none)".to_string()),
        );
    }
    if old.down_mbps != new.down_mbps {
        push_diff(
            &mut diffs,
            "downMbps",
            old.down_mbps.map(|v| v.to_string()).unwrap_or_else(|| "(none)".to_string()),
            new.down_mbps.map(|v| v.to_string()).unwrap_or_else(|| "(none)".to_string()),
        );
    }
    push_diff(
        &mut diffs,
        "obfsType",
        opt_str_display(&old.obfs_type),
        opt_str_display(&new.obfs_type),
    );
    push_secret_diff(&mut diffs, "obfsPassword", &old.obfs_password, &new.obfs_password);
    push_diff(
        &mut diffs,
        "httpPath",
        opt_str_display(&old.http_path),
        opt_str_display(&new.http_path),
    );
    push_diff(
        &mut diffs,
        "socksVersion",
        opt_str_display(&old.socks_version),
        opt_str_display(&new.socks_version),
    );
    push_secret_diff(&mut diffs, "wgPrivateKey", &old.wg_private_key, &new.wg_private_key);
    push_diff(
        &mut diffs,
        "wgPeerPublicKey",
        opt_str_display(&old.wg_peer_public_key),
        opt_str_display(&new.wg_peer_public_key),
    );
    push_secret_diff(
        &mut diffs,
        "wgPresharedKey",
        &old.wg_preshared_key,
        &new.wg_preshared_key,
    );
    if old.wg_local_address != new.wg_local_address {
        push_diff(
            &mut diffs,
            "wgLocalAddress",
            old.wg_local_address.join(","),
            new.wg_local_address.join(","),
        );
    }
    if old.wg_mtu != new.wg_mtu {
        push_diff(
            &mut diffs,
            "wgMtu",
            old.wg_mtu.map(|v| v.to_string()).unwrap_or_else(|| "(none)".to_string()),
            new.wg_mtu.map(|v| v.to_string()).unwrap_or_else(|| "(none)".to_string()),
        );
    }

    let old_tls_en = old.tls.as_ref().map(|t| t.enabled).unwrap_or(false);
    let new_tls_en = new.tls.as_ref().map(|t| t.enabled).unwrap_or(false);
    if old_tls_en != new_tls_en {
        push_diff(
            &mut diffs,
            "tls.enabled",
            old_tls_en.to_string(),
            new_tls_en.to_string(),
        );
    }
    let old_sni = old.tls.as_ref().and_then(|t| t.server_name.clone());
    let new_sni = new.tls.as_ref().and_then(|t| t.server_name.clone());
    push_diff(&mut diffs, "tls.sni", opt_str_display(&old_sni), opt_str_display(&new_sni));
    let old_ins = old.tls.as_ref().map(|t| t.insecure).unwrap_or(false);
    let new_ins = new.tls.as_ref().map(|t| t.insecure).unwrap_or(false);
    if old_ins != new_ins {
        push_diff(
            &mut diffs,
            "tls.insecure",
            old_ins.to_string(),
            new_ins.to_string(),
        );
    }
    let old_fp = old.tls.as_ref().and_then(|t| t.fingerprint.clone());
    let new_fp = new.tls.as_ref().and_then(|t| t.fingerprint.clone());
    push_diff(
        &mut diffs,
        "tls.fingerprint",
        opt_str_display(&old_fp),
        opt_str_display(&new_fp),
    );
    let old_alpn = old
        .tls
        .as_ref()
        .map(|t| t.alpn.join(","))
        .unwrap_or_default();
    let new_alpn = new
        .tls
        .as_ref()
        .map(|t| t.alpn.join(","))
        .unwrap_or_default();
    if old_alpn != new_alpn {
        push_diff(
            &mut diffs,
            "tls.alpn",
            if old_alpn.is_empty() { "(none)".to_string() } else { old_alpn },
            if new_alpn.is_empty() { "(none)".to_string() } else { new_alpn },
        );
    }
    let old_pbk = old.tls.as_ref().and_then(|t| t.reality_public_key.clone());
    let new_pbk = new.tls.as_ref().and_then(|t| t.reality_public_key.clone());
    push_diff(
        &mut diffs,
        "tls.realityPublicKey",
        opt_str_display(&old_pbk),
        opt_str_display(&new_pbk),
    );
    let old_sid = old.tls.as_ref().and_then(|t| t.reality_short_id.clone());
    let new_sid = new.tls.as_ref().and_then(|t| t.reality_short_id.clone());
    push_diff(
        &mut diffs,
        "tls.realityShortId",
        opt_str_display(&old_sid),
        opt_str_display(&new_sid),
    );
    let old_spx = old.tls.as_ref().and_then(|t| t.reality_spider_x.clone());
    let new_spx = new.tls.as_ref().and_then(|t| t.reality_spider_x.clone());
    push_diff(
        &mut diffs,
        "tls.realitySpiderX",
        opt_str_display(&old_spx),
        opt_str_display(&new_spx),
    );
    let old_ech = old.tls.as_ref().and_then(|t| t.ech_config_list.clone());
    let new_ech = new.tls.as_ref().and_then(|t| t.ech_config_list.clone());
    push_diff(
        &mut diffs,
        "tls.echConfigList",
        opt_str_display(&old_ech),
        opt_str_display(&new_ech),
    );
    let old_pcs = old
        .tls
        .as_ref()
        .and_then(|t| t.pinned_peer_cert_sha256.clone());
    let new_pcs = new
        .tls
        .as_ref()
        .and_then(|t| t.pinned_peer_cert_sha256.clone());
    push_diff(
        &mut diffs,
        "tls.pinnedPeerCertSha256",
        opt_str_display(&old_pcs),
        opt_str_display(&new_pcs),
    );
    let old_vcn = old
        .tls
        .as_ref()
        .and_then(|t| t.verify_peer_cert_by_name.clone());
    let new_vcn = new
        .tls
        .as_ref()
        .and_then(|t| t.verify_peer_cert_by_name.clone());
    push_diff(
        &mut diffs,
        "tls.verifyPeerCertByName",
        opt_str_display(&old_vcn),
        opt_str_display(&new_vcn),
    );

    let old_tr_type = old.transport.as_ref().map(|t| t.transport_type.clone());
    let new_tr_type = new.transport.as_ref().map(|t| t.transport_type.clone());
    push_diff(
        &mut diffs,
        "transport.type",
        opt_str_display(&old_tr_type),
        opt_str_display(&new_tr_type),
    );
    let old_tr_path = old.transport.as_ref().and_then(|t| t.path.clone());
    let new_tr_path = new.transport.as_ref().and_then(|t| t.path.clone());
    push_diff(
        &mut diffs,
        "transport.path",
        opt_str_display(&old_tr_path),
        opt_str_display(&new_tr_path),
    );
    let old_tr_host = old.transport.as_ref().and_then(|t| t.host.clone());
    let new_tr_host = new.transport.as_ref().and_then(|t| t.host.clone());
    push_diff(
        &mut diffs,
        "transport.host",
        opt_str_display(&old_tr_host),
        opt_str_display(&new_tr_host),
    );
    let old_tr_svc = old.transport.as_ref().and_then(|t| t.service_name.clone());
    let new_tr_svc = new.transport.as_ref().and_then(|t| t.service_name.clone());
    push_diff(
        &mut diffs,
        "transport.serviceName",
        opt_str_display(&old_tr_svc),
        opt_str_display(&new_tr_svc),
    );
    let old_tr_mode = old.transport.as_ref().and_then(|t| t.mode.clone());
    let new_tr_mode = new.transport.as_ref().and_then(|t| t.mode.clone());
    push_diff(
        &mut diffs,
        "transport.mode",
        opt_str_display(&old_tr_mode),
        opt_str_display(&new_tr_mode),
    );
    let old_tr_extra = old.transport.as_ref().and_then(|t| t.extra.clone());
    let new_tr_extra = new.transport.as_ref().and_then(|t| t.extra.clone());
    push_diff(
        &mut diffs,
        "transport.extra",
        opt_str_display(&old_tr_extra),
        opt_str_display(&new_tr_extra),
    );
    push_diff(
        &mut diffs,
        "detour",
        opt_str_display(&old.detour),
        opt_str_display(&new.detour),
    );

    diffs
}

fn match_subscription_nodes(
    existing_nodes: &[NodeIR],
    incoming_nodes: &[NodeIR],
) -> SubscriptionDiffMatch {
    let mut matched_old_for_incoming: Vec<Option<usize>> = vec![None; incoming_nodes.len()];
    let mut old_used: Vec<bool> = vec![false; existing_nodes.len()];

    // Pass 1: exact (protocol, server_lower, port, remark) match.
    type ExactKey = (String, String, u16, String);
    let mut exact_buckets: HashMap<ExactKey, Vec<usize>> = HashMap::new();
    for (j, old) in existing_nodes.iter().enumerate() {
        let key = (
            old.protocol.as_singbox_type().to_string(),
            old.server.to_ascii_lowercase(),
            old.port,
            old.remark.clone(),
        );
        exact_buckets.entry(key).or_default().push(j);
    }
    for (i, incoming) in incoming_nodes.iter().enumerate() {
        let key = (
            incoming.protocol.as_singbox_type().to_string(),
            incoming.server.to_ascii_lowercase(),
            incoming.port,
            incoming.remark.clone(),
        );
        if let Some(bucket) = exact_buckets.get_mut(&key) {
            if let Some(pos) = bucket.iter().position(|&j| !old_used[j]) {
                let j = bucket.remove(pos);
                matched_old_for_incoming[i] = Some(j);
                old_used[j] = true;
            }
        }
    }

    // Pass 2: unique remark match among remaining unmatched nodes (same remark, updated endpoint/params).
    let mut old_remark_counts: HashMap<&str, usize> = HashMap::new();
    let mut old_remark_idx: HashMap<&str, usize> = HashMap::new();
    for (j, old) in existing_nodes.iter().enumerate() {
        if !old_used[j] {
            *old_remark_counts.entry(old.remark.as_str()).or_insert(0) += 1;
            old_remark_idx.insert(old.remark.as_str(), j);
        }
    }
    let mut new_remark_counts: HashMap<&str, usize> = HashMap::new();
    for (i, inc) in incoming_nodes.iter().enumerate() {
        if matched_old_for_incoming[i].is_none() {
            *new_remark_counts.entry(inc.remark.as_str()).or_insert(0) += 1;
        }
    }
    for (i, inc) in incoming_nodes.iter().enumerate() {
        if matched_old_for_incoming[i].is_some() {
            continue;
        }
        if old_remark_counts.get(inc.remark.as_str()).copied() == Some(1)
            && new_remark_counts.get(inc.remark.as_str()).copied() == Some(1)
        {
            if let Some(&j) = old_remark_idx.get(inc.remark.as_str()) {
                if !old_used[j] {
                    matched_old_for_incoming[i] = Some(j);
                    old_used[j] = true;
                }
            }
        }
    }

    // Pass 3: unique (protocol, server_lower, port) match among remaining unmatched nodes
    // so renamed nodes preserve their stable ID and surface a clear remark change.
    type EndpointKey = (String, String, u16);
    let mut old_ep_counts: HashMap<EndpointKey, usize> = HashMap::new();
    let mut old_ep_idx: HashMap<EndpointKey, usize> = HashMap::new();
    for (j, old) in existing_nodes.iter().enumerate() {
        if !old_used[j] {
            let key = (
                old.protocol.as_singbox_type().to_string(),
                old.server.to_ascii_lowercase(),
                old.port,
            );
            *old_ep_counts.entry(key.clone()).or_insert(0) += 1;
            old_ep_idx.insert(key, j);
        }
    }
    let mut new_ep_counts: HashMap<EndpointKey, usize> = HashMap::new();
    for (i, inc) in incoming_nodes.iter().enumerate() {
        if matched_old_for_incoming[i].is_none() {
            let key = (
                inc.protocol.as_singbox_type().to_string(),
                inc.server.to_ascii_lowercase(),
                inc.port,
            );
            *new_ep_counts.entry(key).or_insert(0) += 1;
        }
    }
    for (i, inc) in incoming_nodes.iter().enumerate() {
        if matched_old_for_incoming[i].is_some() {
            continue;
        }
        let key = (
            inc.protocol.as_singbox_type().to_string(),
            inc.server.to_ascii_lowercase(),
            inc.port,
        );
        if old_ep_counts.get(&key).copied() == Some(1)
            && new_ep_counts.get(&key).copied() == Some(1)
        {
            if let Some(&j) = old_ep_idx.get(&key) {
                if !old_used[j] {
                    matched_old_for_incoming[i] = Some(j);
                    old_used[j] = true;
                }
            }
        }
    }

    let mut resolved_nodes = Vec::with_capacity(incoming_nodes.len());
    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged_count = 0usize;

    for (i, incoming) in incoming_nodes.iter().enumerate() {
        let mut node = incoming.clone();
        if let Some(j) = matched_old_for_incoming[i] {
            let old = &existing_nodes[j];
            node.id = old.id.clone();
            if node.real_delay_ms.is_none() {
                node.real_delay_ms = old.real_delay_ms;
            }
            if node.exit_ip.is_none() {
                node.exit_ip = old.exit_ip.clone();
            }
            if node.speed_test.is_none() {
                node.speed_test = old.speed_test.clone();
            }
            let diffs = diff_node_parameters(old, &node);
            if diffs.is_empty() {
                unchanged_count += 1;
            } else {
                changed.push(SubscriptionNodeChange {
                    node_id: old.id.clone(),
                    before: SubscriptionNodeSummary::from(old),
                    after: SubscriptionNodeSummary::from(&node),
                    changes: diffs,
                });
            }
        } else {
            added.push(SubscriptionNodeSummary::from(&node));
        }
        resolved_nodes.push(node);
    }

    let mut removed = Vec::new();
    for (j, old) in existing_nodes.iter().enumerate() {
        if !old_used[j] {
            removed.push(SubscriptionNodeSummary::from(old));
        }
    }

    SubscriptionDiffMatch {
        resolved_nodes,
        added,
        removed,
        changed,
        unchanged_count,
    }
}

fn bump_subscription_revision_conn(conn: &Connection, subscription_id: &str) -> Result<()> {
    let sub_id = subscription_id.trim();
    if sub_id.is_empty() {
        return Ok(());
    }
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO subscription_revisions (subscription_id, revision, updated_at)
         VALUES (?1, 1, ?2)
         ON CONFLICT(subscription_id) DO UPDATE SET
             revision = revision + 1,
             updated_at = excluded.updated_at",
        params![sub_id, now],
    )?;
    Ok(())
}

fn compute_subscription_revision_token_conn(
    conn: &Connection,
    subscription_id: &str,
) -> Result<String> {
    let sub_id = subscription_id.trim();
    let rev: i64 = conn
        .query_row(
            "SELECT revision FROM subscription_revisions WHERE subscription_id = ?1",
            params![sub_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let sub_payload: String = conn
        .query_row(
            "SELECT payload FROM subscriptions WHERE id = ?1",
            params![sub_id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| anyhow!("Subscription '{}' not found", sub_id))?;
    let sub: SubscriptionGroup = serde_json::from_str(&sub_payload)?;

    let mut hasher = Sha256::new();
    hasher.update(sub_id.as_bytes());
    hasher.update(b"|");
    hasher.update(sub.name.as_bytes());
    hasher.update(b"|");
    hasher.update(sub.url.as_bytes());
    hasher.update(b"|");
    if let Some(ref ts) = sub.last_updated {
        hasher.update(ts.as_bytes());
    }
    hasher.update(b"|");

    let mut stmt = conn.prepare(
        "SELECT id, group_name, payload FROM nodes WHERE subscription_id = ?1 ORDER BY sort_order ASC, rowid ASC",
    )?;
    let rows = stmt.query_map(params![sub_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (id, group_name, payload) = row?;
        hasher.update(id.as_bytes());
        hasher.update(b":");
        hasher.update(group_name.as_bytes());
        hasher.update(b":");
        hasher.update(payload.as_bytes());
        hasher.update(b"\n");
    }

    let unowned_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM nodes WHERE subscription_id IS NULL AND group_name = ?1",
        params![sub.name],
        |r| r.get(0),
    )?;
    hasher.update(format!("unowned:{}", unowned_count).as_bytes());

    let digest = hex::encode(hasher.finalize());
    Ok(format!("r{}:{}", rev, &digest[..16]))
}

fn detect_legacy_subscription_ambiguity_conn(
    conn: &Connection,
    sub: &SubscriptionGroup,
) -> Result<Option<LegacySubscriptionAmbiguity>> {
    let mut stmt = conn.prepare("SELECT payload FROM subscriptions ORDER BY rowid ASC")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut same_name_subs: Vec<SubscriptionGroup> = Vec::new();
    for row in rows {
        if let Ok(s) = serde_json::from_str::<SubscriptionGroup>(&row?) {
            if s.name == sub.name {
                same_name_subs.push(s);
            }
        }
    }
    if same_name_subs.len() <= 1 {
        return Ok(None);
    }

    let unowned_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM nodes WHERE subscription_id IS NULL AND group_name = ?1",
        params![sub.name],
        |r| r.get(0),
    )?;
    if unowned_count <= 0 {
        return Ok(None);
    }

    let mut candidates = Vec::with_capacity(same_name_subs.len());
    for cand in same_name_subs {
        let owned: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodes WHERE subscription_id = ?1",
            params![cand.id],
            |r| r.get(0),
        )?;
        candidates.push(LegacySubscriptionCandidate {
            id: cand.id,
            name: cand.name,
            url: cand.url,
            node_count: owned.max(0) as usize,
        });
    }

    Ok(Some(LegacySubscriptionAmbiguity {
        group_name: sub.name.clone(),
        unowned_node_count: unowned_count as usize,
        candidates,
    }))
}

/// Returns a copy of `AppSettings` safe to expose via CLI / MCP / diagnostic exports,
/// stripping sensitive credentials such as `exit_ip_custom_auth`.
pub fn redact_settings_for_cli(settings: &AppSettings) -> AppSettings {
    let mut clean = settings.clone();
    clean.exit_ip_custom_auth = None;
    clean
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
            CREATE TABLE IF NOT EXISTS outbound_groups (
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
            CREATE TABLE IF NOT EXISTS subscription_revisions (
                subscription_id TEXT PRIMARY KEY,
                revision INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS subscription_previews (
                preview_token TEXT PRIMARY KEY,
                subscription_id TEXT NOT NULL,
                base_revision TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sub_previews_sub_id
                ON subscription_previews(subscription_id);
            CREATE TABLE IF NOT EXISTS subscription_undo_snapshots (
                subscription_id TEXT PRIMARY KEY,
                snapshot_json TEXT NOT NULL,
                saved_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS route_regression_cases (
                id TEXT PRIMARY KEY,
                sort_order INTEGER NOT NULL DEFAULT 0,
                payload TEXT NOT NULL
            );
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

    /// Resolves the display label of the active main target (`group:*`, `chain:*`, or node ID)
    /// using targeted primary-key lookups instead of deserializing the full nodes/chains/groups tables.
    pub fn get_main_target_label(&self, settings: &AppSettings) -> String {
        if let Some(id) = settings.main_node_id.as_deref() {
            if let Some(gid) = id.strip_prefix("group:") {
                if let Ok(Some(raw)) = self
                    .conn
                    .query_row(
                        "SELECT payload FROM outbound_groups WHERE id = ?1",
                        params![gid],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                {
                    if let Ok(group) = serde_json::from_str::<OutboundGroup>(&raw) {
                        return group.name;
                    }
                }
            } else if let Some(cid) = id.strip_prefix("chain:") {
                if let Ok(Some(raw)) = self
                    .conn
                    .query_row(
                        "SELECT payload FROM proxy_chains WHERE id = ?1",
                        params![cid],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                {
                    if let Ok(chain) = serde_json::from_str::<ProxyChain>(&raw) {
                        return chain.name;
                    }
                }
            } else if let Ok(Some(raw)) = self
                .conn
                .query_row("SELECT payload FROM nodes WHERE id = ?1", params![id], |r| {
                    r.get::<_, String>(0)
                })
                .optional()
            {
                if let Ok(node) = serde_json::from_str::<NodeIR>(&raw) {
                    return node.remark;
                }
            }
        }

        self.conn
            .query_row(
                "SELECT payload FROM nodes ORDER BY sort_order ASC, rowid ASC LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<NodeIR>(&raw).ok())
            .map(|n| n.remark)
            .unwrap_or_default()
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
        let mut touched_subs: HashSet<String> = HashSet::new();
        for (i, node) in nodes.iter().enumerate() {
            if let Some(ref sid) = node.subscription_id {
                if !sid.trim().is_empty() {
                    touched_subs.insert(sid.trim().to_string());
                }
            }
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
        for sid in touched_subs {
            bump_subscription_revision_conn(&tx, &sid)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn preserve_node_identities(existing_nodes: &[NodeIR], incoming_nodes: &[NodeIR]) -> Vec<NodeIR> {
        match_subscription_nodes(existing_nodes, incoming_nodes).resolved_nodes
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
        bump_subscription_revision_conn(&tx, sub_id)?;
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
        if updated > 0 {
            bump_subscription_revision_conn(&tx, sub_id)?;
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
        if changed > 0 {
            let _ = bump_subscription_revision_conn(&self.conn, sub_id);
        }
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
        let existing_rows: Vec<(i64, NodeIR)> = {
            let mut stmt = tx.prepare(
                "SELECT sort_order, payload FROM nodes WHERE subscription_id = ?1 ORDER BY sort_order ASC, rowid ASC",
            )?;
            let rows = stmt.query_map(params![sub.id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut list = Vec::new();
            for row in rows {
                let (ord, raw) = row?;
                if let Ok(n) = serde_json::from_str::<NodeIR>(&raw) {
                    list.push((ord, n));
                }
            }
            list
        };
        let existing_nodes: Vec<NodeIR> = existing_rows.iter().map(|(_, n)| n.clone()).collect();
        let now = chrono::Utc::now().to_rfc3339();

        // Persist one-step undo snapshot when refreshing a subscription that already has nodes.
        if !existing_rows.is_empty() {
            let settings: AppSettings = tx
                .query_row(
                    "SELECT value FROM kv_store WHERE key = 'settings'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            let main_in_sub = settings
                .main_node_id
                .as_deref()
                .is_some_and(|mid| existing_nodes.iter().any(|n| n.id == mid));
            let undo_snap = StoredSubscriptionUndoSnapshot {
                subscription: sub.clone(),
                nodes: existing_rows,
                previous_main_node_id: settings.main_node_id.clone(),
                main_node_was_in_subscription: main_in_sub,
                saved_at: now.clone(),
            };
            let snap_json = serde_json::to_string(&undo_snap)?;
            tx.execute(
                "INSERT INTO subscription_undo_snapshots (subscription_id, snapshot_json, saved_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(subscription_id) DO UPDATE SET
                     snapshot_json = excluded.snapshot_json,
                     saved_at = excluded.saved_at",
                params![sub.id, snap_json, now],
            )?;
        }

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
        updated.last_updated = Some(now);
        updated.node_count = preserved_nodes.len();
        let sub_json = serde_json::to_string(&updated)?;
        tx.execute(
            "INSERT INTO subscriptions (id, payload) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
            params![updated.id, sub_json],
        )?;
        tx.execute(
            "DELETE FROM subscription_previews WHERE subscription_id = ?1",
            params![updated.id],
        )?;
        bump_subscription_revision_conn(&tx, &updated.id)?;
        tx.commit()?;
        Ok((updated, preserved_nodes))
    }

    /// Explicitly disambiguates legacy unowned (`subscription_id IS NULL`) nodes when
    /// multiple legacy subscriptions share the same display group name.
    /// - `claim_unowned == true`: assigns those legacy rows to `subscription_id`.
    /// - `claim_unowned == false`: moves those legacy rows into an independent manual group
    ///   `"<name> (Manual)"` so neither subscription accidentally clobbers them.
    pub fn resolve_legacy_subscription_ownership(
        &mut self,
        subscription_id: &str,
        claim_unowned: bool,
    ) -> Result<usize> {
        let sub_id = subscription_id.trim();
        let tx = self.conn.transaction()?;
        let sub_payload: String = tx
            .query_row(
                "SELECT payload FROM subscriptions WHERE id = ?1",
                params![sub_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| anyhow!("Subscription '{}' not found", sub_id))?;
        let mut sub: SubscriptionGroup = serde_json::from_str(&sub_payload)?;

        let legacy_rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, payload FROM nodes WHERE subscription_id IS NULL AND group_name = ?1 ORDER BY sort_order ASC, rowid ASC",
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

        let manual_group_name = format!("{} (Manual)", sub.name);
        let mut updated = 0usize;
        for (id, raw) in legacy_rows {
            if let Ok(mut node) = serde_json::from_str::<NodeIR>(&raw) {
                if claim_unowned {
                    node.subscription_id = Some(sub.id.clone());
                    node.group = sub.name.clone();
                    let payload = serde_json::to_string(&node)?;
                    tx.execute(
                        "UPDATE nodes SET subscription_id = ?2, group_name = ?3, payload = ?4 WHERE id = ?1",
                        params![id, sub.id, sub.name, payload],
                    )?;
                } else {
                    node.subscription_id = None;
                    node.group = manual_group_name.clone();
                    let payload = serde_json::to_string(&node)?;
                    tx.execute(
                        "UPDATE nodes SET group_name = ?2, payload = ?3 WHERE id = ?1",
                        params![id, manual_group_name, payload],
                    )?;
                }
                updated += 1;
            }
        }

        if claim_unowned {
            let owned: i64 = tx.query_row(
                "SELECT COUNT(*) FROM nodes WHERE subscription_id = ?1",
                params![sub.id],
                |r| r.get(0),
            )?;
            sub.node_count = owned.max(0) as usize;
            tx.execute(
                "UPDATE subscriptions SET payload = ?2 WHERE id = ?1",
                params![sub.id, serde_json::to_string(&sub)?],
            )?;
        }

        // Invalidate pending previews and bump revisions for all subscriptions sharing this name.
        let sibling_ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT payload FROM subscriptions")?;
            let mapped = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut ids = Vec::new();
            for row in mapped {
                if let Ok(s) = serde_json::from_str::<SubscriptionGroup>(&row?) {
                    if s.name == sub.name {
                        ids.push(s.id);
                    }
                }
            }
            ids
        };
        for sid in sibling_ids {
            tx.execute(
                "DELETE FROM subscription_previews WHERE subscription_id = ?1",
                params![sid],
            )?;
            bump_subscription_revision_conn(&tx, &sid)?;
        }
        tx.commit()?;
        Ok(updated)
    }

    /// Computes a read-only diff preview for a fetched subscription payload and binds it to
    /// the subscription's exact current revision token. Does NOT mutate nodes, rules, chains,
    /// settings, or sibling subscriptions.
    pub fn preview_subscription_payload(
        &mut self,
        subscription_id: &str,
        raw_body: &str,
        fetched_via: Option<&str>,
    ) -> Result<SubscriptionRefreshPreview> {
        let sub_id = subscription_id.trim();
        let sub = self
            .list_subscriptions()?
            .into_iter()
            .find(|s| s.id == sub_id)
            .ok_or_else(|| anyhow!("Subscription '{}' not found", sub_id))?;

        // Enforce Phase 1 non-empty / maintenance HTML / expiry notice / bare URL protection.
        let summary = crate::parser::parse_subscription_payload(raw_body, &sub.name)?;

        let legacy_ambiguity = detect_legacy_subscription_ambiguity_conn(&self.conn, &sub)?;
        let requires_legacy_disambiguation = legacy_ambiguity.is_some();

        let existing_nodes: Vec<NodeIR> = {
            let mut stmt = self.conn.prepare(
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

        let mut diff = match_subscription_nodes(&existing_nodes, &summary.nodes);
        let clean_group = if sub.name.trim().is_empty() {
            "Subscription"
        } else {
            sub.name.trim()
        };
        for node in &mut diff.resolved_nodes {
            node.subscription_id = Some(sub.id.clone());
            node.group = clean_group.to_string();
        }

        // Collect all affected references (main exit, routing rules, app rules, chains, ports, DNS).
        let mut affected_map: HashMap<String, (&'static str, String)> = HashMap::new();
        for rem in &diff.removed {
            affected_map.insert(rem.id.clone(), ("removed", rem.remark.clone()));
        }
        for ch in &diff.changed {
            affected_map.insert(ch.node_id.clone(), ("changed", ch.before.remark.clone()));
        }

        let mut affected_references = Vec::new();
        if !affected_map.is_empty() {
            let settings = self.load_settings()?;
            if let Some(ref mid) = settings.main_node_id {
                if let Some((impact, remark)) = affected_map.get(mid) {
                    affected_references.push(SubscriptionAffectedReference {
                        kind: "main_exit".to_string(),
                        target_id: "main".to_string(),
                        target_name: "Main Exit".to_string(),
                        node_id: mid.clone(),
                        node_remark: remark.clone(),
                        impact: (*impact).to_string(),
                    });
                }
            }
            if let Some((impact, remark)) = affected_map.get(&settings.dns_remote_detour) {
                affected_references.push(SubscriptionAffectedReference {
                    kind: "dns_detour".to_string(),
                    target_id: "dns-remote".to_string(),
                    target_name: "Remote DNS Detour".to_string(),
                    node_id: settings.dns_remote_detour.clone(),
                    node_remark: remark.clone(),
                    impact: (*impact).to_string(),
                });
            }
            for rule in self.list_rules()? {
                if let Some((impact, remark)) = affected_map.get(&rule.target) {
                    let name = if rule.title_en.trim().is_empty() {
                        rule.title.clone()
                    } else {
                        rule.title_en.clone()
                    };
                    affected_references.push(SubscriptionAffectedReference {
                        kind: "routing_rule".to_string(),
                        target_id: rule.id,
                        target_name: name,
                        node_id: rule.target,
                        node_remark: remark.clone(),
                        impact: (*impact).to_string(),
                    });
                }
            }
            for app_rule in self.list_app_proxy_rules()? {
                let raw_id = app_rule
                    .target
                    .strip_prefix("node:")
                    .unwrap_or(&app_rule.target);
                if let Some((impact, remark)) = affected_map.get(raw_id) {
                    affected_references.push(SubscriptionAffectedReference {
                        kind: "app_rule".to_string(),
                        target_id: app_rule.id,
                        target_name: app_rule.name,
                        node_id: raw_id.to_string(),
                        node_remark: remark.clone(),
                        impact: (*impact).to_string(),
                    });
                }
            }
            for chain in self.list_proxy_chains()? {
                let mut seen_hops: HashSet<&str> = HashSet::new();
                for hop in &chain.hops {
                    if !seen_hops.insert(hop.as_str()) {
                        continue;
                    }
                    if let Some((impact, remark)) = affected_map.get(hop) {
                        affected_references.push(SubscriptionAffectedReference {
                            kind: "proxy_chain".to_string(),
                            target_id: chain.id.clone(),
                            target_name: chain.name.clone(),
                            node_id: hop.clone(),
                            node_remark: remark.clone(),
                            impact: (*impact).to_string(),
                        });
                    }
                }
            }
            for port in self.list_inbound_ports()? {
                if let Some((impact, remark)) = affected_map.get(&port.target) {
                    let label = if port.note.trim().is_empty() {
                        format!(":{}", port.port)
                    } else {
                        format!(":{} {}", port.port, port.note.trim())
                    };
                    affected_references.push(SubscriptionAffectedReference {
                        kind: "inbound_port".to_string(),
                        target_id: port.id,
                        target_name: label,
                        node_id: port.target,
                        node_remark: remark.clone(),
                        impact: (*impact).to_string(),
                    });
                }
            }
        }

        let base_revision = compute_subscription_revision_token_conn(&self.conn, &sub.id)?;
        let preview_token = format!("prev-{}", uuid::Uuid::new_v4().simple());
        let staged = StagedSubscriptionPreview {
            subscription_id: sub.id.clone(),
            group_name: clean_group.to_string(),
            base_revision: base_revision.clone(),
            resolved_nodes: diff.resolved_nodes,
        };
        let now = chrono::Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO subscription_previews (preview_token, subscription_id, base_revision, payload_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                preview_token,
                sub.id,
                base_revision,
                serde_json::to_string(&staged)?,
                now
            ],
        )?;

        Ok(SubscriptionRefreshPreview {
            preview_token,
            subscription_id: sub.id,
            subscription_name: sub.name,
            base_revision,
            fetched_via: fetched_via.map(|s| s.to_string()),
            total_incoming: summary.nodes.len(),
            unchanged_count: diff.unchanged_count,
            added: diff.added,
            removed: diff.removed,
            changed: diff.changed,
            affected_references,
            requires_legacy_disambiguation,
            legacy_ambiguity,
            warnings: summary.warnings,
        })
    }

    pub fn cancel_subscription_preview(&self, preview_token: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM subscription_previews WHERE preview_token = ?1",
            params![preview_token.trim()],
        )?;
        Ok(changed > 0)
    }

    /// Commits a previously staged preview ONLY if its bound revision matches the
    /// subscription's exact current state and no unresolved legacy same-name ambiguity exists.
    /// Captures a one-step undo snapshot before mutating only this subscription's nodes.
    pub fn commit_subscription_preview(
        &mut self,
        subscription_id: &str,
        preview_token: &str,
    ) -> Result<SubscriptionCommitResult> {
        let sub_id = subscription_id.trim();
        let token = preview_token.trim();
        let tx = self.conn.transaction()?;

        let staged_raw: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM subscription_previews WHERE preview_token = ?1 AND subscription_id = ?2",
                params![token, sub_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(staged_json) = staged_raw else {
            return Err(anyhow!(
                "STALE_PREVIEW: Preview expired or already consumed; please recalculate preview"
            ));
        };
        let staged: StagedSubscriptionPreview = serde_json::from_str(&staged_json)?;

        let sub_payload: String = tx
            .query_row(
                "SELECT payload FROM subscriptions WHERE id = ?1",
                params![sub_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| anyhow!("Subscription '{}' not found", sub_id))?;
        let mut sub: SubscriptionGroup = serde_json::from_str(&sub_payload)?;

        if let Some(amb) = detect_legacy_subscription_ambiguity_conn(&tx, &sub)? {
            return Err(anyhow!(
                "LEGACY_SUBSCRIPTION_AMBIGUITY: {} legacy unowned node(s) in group '{}' must be disambiguated before applying refresh",
                amb.unowned_node_count,
                amb.group_name
            ));
        }

        let current_rev = compute_subscription_revision_token_conn(&tx, sub_id)?;
        if current_rev != staged.base_revision {
            return Err(anyhow!(
                "STALE_PREVIEW: Subscription changed since preview was generated (expected {}, current {}); please recalculate preview",
                staged.base_revision,
                current_rev
            ));
        }

        let existing_rows: Vec<(i64, NodeIR)> = {
            let mut stmt = tx.prepare(
                "SELECT sort_order, payload FROM nodes WHERE subscription_id = ?1 ORDER BY sort_order ASC, rowid ASC",
            )?;
            let rows = stmt.query_map(params![sub_id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut list = Vec::new();
            for row in rows {
                let (ord, raw) = row?;
                if let Ok(n) = serde_json::from_str::<NodeIR>(&raw) {
                    list.push((ord, n));
                }
            }
            list
        };

        let mut settings: AppSettings = tx
            .query_row(
                "SELECT value FROM kv_store WHERE key = 'settings'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let main_in_sub = settings
            .main_node_id
            .as_deref()
            .is_some_and(|mid| existing_rows.iter().any(|(_, n)| n.id == mid));

        let now = chrono::Utc::now().to_rfc3339();
        let prev_count = existing_rows.len();
        let undo_snap = StoredSubscriptionUndoSnapshot {
            subscription: sub.clone(),
            nodes: existing_rows,
            previous_main_node_id: settings.main_node_id.clone(),
            main_node_was_in_subscription: main_in_sub,
            saved_at: now.clone(),
        };
        tx.execute(
            "INSERT INTO subscription_undo_snapshots (subscription_id, snapshot_json, saved_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(subscription_id) DO UPDATE SET
                 snapshot_json = excluded.snapshot_json,
                 saved_at = excluded.saved_at",
            params![sub_id, serde_json::to_string(&undo_snap)?, now],
        )?;

        tx.execute(
            "DELETE FROM nodes WHERE subscription_id = ?1",
            params![sub_id],
        )?;
        let max_order: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sort_order), 0) FROM nodes",
            [],
            |r| r.get(0),
        )?;
        let clean_group = if sub.name.trim().is_empty() {
            staged.group_name.as_str()
        } else {
            sub.name.trim()
        };
        for (i, mut node) in staged.resolved_nodes.iter().cloned().enumerate() {
            node.subscription_id = Some(sub.id.clone());
            node.group = clean_group.to_string();
            let payload = serde_json::to_string(&node)?;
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

        // If main_node_id belonged to this subscription and was removed, fall back safely
        // while preserving previous_main_node_id in the undo snapshot.
        if main_in_sub {
            let still_present = settings
                .main_node_id
                .as_deref()
                .is_some_and(|mid| staged.resolved_nodes.iter().any(|n| n.id == mid));
            if !still_present {
                let fallback_id = staged
                    .resolved_nodes
                    .first()
                    .map(|n| n.id.clone())
                    .or_else(|| {
                        tx.query_row(
                            "SELECT id FROM nodes ORDER BY sort_order ASC, rowid ASC LIMIT 1",
                            [],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()
                        .ok()
                        .flatten()
                    });
                settings.main_node_id = fallback_id;
                tx.execute(
                    "INSERT INTO kv_store (key, value) VALUES ('settings', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![serde_json::to_string(&settings)?],
                )?;
            }
        }

        sub.last_updated = Some(now.clone());
        sub.node_count = staged.resolved_nodes.len();
        tx.execute(
            "UPDATE subscriptions SET payload = ?2 WHERE id = ?1",
            params![sub.id, serde_json::to_string(&sub)?],
        )?;
        tx.execute(
            "DELETE FROM subscription_previews WHERE subscription_id = ?1",
            params![sub.id],
        )?;
        bump_subscription_revision_conn(&tx, &sub.id)?;
        tx.commit()?;

        Ok(SubscriptionCommitResult {
            applied_nodes: sub.node_count,
            undo_info: SubscriptionUndoInfo {
                subscription_id: sub.id.clone(),
                saved_at: now,
                previous_node_count: prev_count,
            },
            subscription: sub,
        })
    }

    /// Restores the immediately preceding version of `subscription_id` (original node IDs,
    /// metadata, sort order, and main exit reference if applicable) without affecting any
    /// sibling subscription. Consumes the single-step undo snapshot.
    pub fn undo_subscription_refresh(
        &mut self,
        subscription_id: &str,
    ) -> Result<SubscriptionUndoResult> {
        let sub_id = subscription_id.trim();
        let tx = self.conn.transaction()?;

        let snap_raw: Option<String> = tx
            .query_row(
                "SELECT snapshot_json FROM subscription_undo_snapshots WHERE subscription_id = ?1",
                params![sub_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(snap_json) = snap_raw else {
            return Err(anyhow!(
                "No previous subscription snapshot available to undo"
            ));
        };
        let snapshot: StoredSubscriptionUndoSnapshot = serde_json::from_str(&snap_json)?;

        let sub_payload: String = tx
            .query_row(
                "SELECT payload FROM subscriptions WHERE id = ?1",
                params![sub_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| anyhow!("Subscription '{}' not found", sub_id))?;
        let mut current_sub: SubscriptionGroup = serde_json::from_str(&sub_payload)?;

        tx.execute(
            "DELETE FROM nodes WHERE subscription_id = ?1",
            params![sub_id],
        )?;
        let active_group_name = if current_sub.name.trim().is_empty() {
            snapshot.subscription.name.clone()
        } else {
            current_sub.name.clone()
        };
        for (orig_order, mut node) in snapshot.nodes.iter().cloned() {
            node.subscription_id = Some(sub_id.to_string());
            node.group = active_group_name.clone();
            let payload = serde_json::to_string(&node)?;
            tx.execute(
                "INSERT INTO nodes (id, group_name, subscription_id, sort_order, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    node.id,
                    node.group,
                    node.subscription_id,
                    orig_order,
                    payload
                ],
            )?;
        }

        current_sub.node_count = snapshot.nodes.len();
        current_sub.last_updated = snapshot.subscription.last_updated.clone();
        tx.execute(
            "UPDATE subscriptions SET payload = ?2 WHERE id = ?1",
            params![current_sub.id, serde_json::to_string(&current_sub)?],
        )?;

        let mut restored_main_node_id = None;
        if snapshot.main_node_was_in_subscription {
            if let Some(ref prev_mid) = snapshot.previous_main_node_id {
                if snapshot.nodes.iter().any(|(_, n)| n.id == *prev_mid) {
                    let mut settings: AppSettings = tx
                        .query_row(
                            "SELECT value FROM kv_store WHERE key = 'settings'",
                            [],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()?
                        .and_then(|raw| serde_json::from_str(&raw).ok())
                        .unwrap_or_default();
                    settings.main_node_id = Some(prev_mid.clone());
                    tx.execute(
                        "INSERT INTO kv_store (key, value) VALUES ('settings', ?1)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![serde_json::to_string(&settings)?],
                    )?;
                    restored_main_node_id = Some(prev_mid.clone());
                }
            }
        }

        tx.execute(
            "DELETE FROM subscription_undo_snapshots WHERE subscription_id = ?1",
            params![sub_id],
        )?;
        tx.execute(
            "DELETE FROM subscription_previews WHERE subscription_id = ?1",
            params![sub_id],
        )?;
        bump_subscription_revision_conn(&tx, sub_id)?;
        tx.commit()?;

        Ok(SubscriptionUndoResult {
            restored_nodes: current_sub.node_count,
            subscription: current_sub,
            restored_main_node_id,
        })
    }

    pub fn list_subscription_undos(&self) -> Result<Vec<SubscriptionUndoInfo>> {
        let mut stmt = self.conn.prepare(
            "SELECT subscription_id, snapshot_json, saved_at FROM subscription_undo_snapshots ORDER BY saved_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (sub_id, snap_json, saved_at) = row?;
            if let Ok(snap) = serde_json::from_str::<StoredSubscriptionUndoSnapshot>(&snap_json) {
                out.push(SubscriptionUndoInfo {
                    subscription_id: sub_id,
                    saved_at,
                    previous_node_count: snap.nodes.len(),
                });
            }
        }
        Ok(out)
    }

    pub fn list_route_regression_cases(&self) -> Result<Vec<RouteRegressionCase>> {
        let mut stmt = self.conn.prepare(
            "SELECT payload FROM route_regression_cases ORDER BY sort_order ASC, rowid ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(case) = serde_json::from_str::<RouteRegressionCase>(&row?) {
                out.push(case);
            }
        }
        Ok(out)
    }

    pub fn upsert_route_regression_case(
        &mut self,
        case: &RouteRegressionCase,
    ) -> Result<RouteRegressionCase> {
        let mut clean = case.clone();
        clean.name = clean.name.trim().to_string();
        if clean.name.is_empty() {
            return Err(anyhow!("Test case name cannot be empty"));
        }
        clean.target_host = clean.target_host.trim().to_string();
        if clean.target_host.is_empty() {
            return Err(anyhow!("Target host or IP cannot be empty"));
        }
        if clean.target_port == 0 {
            clean.target_port = 443;
        }
        clean.protocol = match clean.protocol.trim().to_ascii_lowercase().as_str() {
            "udp" => "udp".to_string(),
            "quic" => "quic".to_string(),
            _ => "tcp".to_string(),
        };
        clean.process_name = clean
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        clean.exe_path = clean
            .exe_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        clean.ancestor_name = clean
            .ancestor_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        clean.expected_target = clean.expected_target.trim().to_string();
        if clean.expected_target.is_empty() {
            return Err(anyhow!("Expected exit cannot be empty"));
        }
        clean.notes = clean
            .notes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let now = chrono::Utc::now().to_rfc3339();
        if clean.id.trim().is_empty() {
            clean.id = format!("rc-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        }
        if clean.created_at.trim().is_empty() {
            clean.created_at = now.clone();
        }
        clean.updated_at = now;

        // Preserve prior run history if editing an existing case without resetting explicitly.
        let existing_raw: Option<String> = self
            .conn
            .query_row(
                "SELECT payload FROM route_regression_cases WHERE id = ?1",
                params![clean.id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(raw) = existing_raw {
            if let Ok(prev) = serde_json::from_str::<RouteRegressionCase>(&raw) {
                clean.created_at = prev.created_at;
                if clean.last_status.is_none() {
                    clean.last_status = prev.last_status;
                    clean.last_actual_target = prev.last_actual_target;
                    clean.last_matched_rule_id = prev.last_matched_rule_id;
                    clean.last_matched_rule_name = prev.last_matched_rule_name;
                    clean.last_run_at = prev.last_run_at;
                }
            }
        }

        let max_order: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(sort_order), 0) FROM route_regression_cases",
            [],
            |r| r.get(0),
        )?;
        let payload = serde_json::to_string(&clean)?;
        self.conn.execute(
            "INSERT INTO route_regression_cases (id, sort_order, payload)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
            params![clean.id, max_order + 1, payload],
        )?;
        Ok(clean)
    }

    pub fn delete_route_regression_case(&self, id: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "DELETE FROM route_regression_cases WHERE id = ?1",
            params![id.trim()],
        )?;
        Ok(changed > 0)
    }

    pub fn record_route_regression_results(
        &mut self,
        ran_at: &str,
        results: &[RouteRegressionCaseResult],
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        for res in results {
            let raw_opt: Option<String> = tx
                .query_row(
                    "SELECT payload FROM route_regression_cases WHERE id = ?1",
                    params![res.case_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(raw) = raw_opt {
                if let Ok(mut case) = serde_json::from_str::<RouteRegressionCase>(&raw) {
                    case.last_status = Some(res.status);
                    case.last_actual_target = res.actual_target.clone();
                    case.last_matched_rule_id = res.matched_rule_id.clone();
                    case.last_matched_rule_name = res.matched_rule_name.clone();
                    case.last_run_at = Some(ran_at.to_string());
                    let updated = serde_json::to_string(&case)?;
                    tx.execute(
                        "UPDATE route_regression_cases SET payload = ?2 WHERE id = ?1",
                        params![case.id, updated],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(())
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
        let sub_id: Option<String> = self
            .conn
            .query_row(
                "SELECT subscription_id FROM nodes WHERE id = ?1",
                params![id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        let changed = self
            .conn
            .execute("DELETE FROM nodes WHERE id = ?1", params![id])?;
        if changed > 0 {
            if let Some(sid) = sub_id {
                let _ = bump_subscription_revision_conn(&self.conn, &sid);
            }
        }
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
        self.update_node_latency_and_exit_ip(id, real_delay_ms, None)
    }

    pub fn update_node_latency_and_exit_ip(
        &self,
        id: &str,
        real_delay_ms: Option<i32>,
        exit_ip: Option<&ExitIpInfo>,
    ) -> Result<()> {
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
            if let Some(info) = exit_ip {
                node.exit_ip = Some(info.clone());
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
            return self.update_chain_latency_and_exit_ip(
                chain_id,
                Some(effective_ms),
                res.exit_ip.as_ref(),
            );
        }
        self.update_node_latency_and_exit_ip(
            &res.node_id,
            Some(effective_ms),
            res.exit_ip.as_ref(),
        )
    }

    pub fn update_node_speed_test(
        &self,
        id: &str,
        info: &crate::model::SpeedTestInfo,
    ) -> Result<()> {
        let existing: Option<String> = self
            .conn
            .query_row("SELECT payload FROM nodes WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(raw) = existing {
            let mut node: NodeIR = serde_json::from_str(&raw)?;
            node.speed_test = Some(info.clone());
            let updated = serde_json::to_string(&node)?;
            self.conn.execute(
                "UPDATE nodes SET payload = ?2 WHERE id = ?1",
                params![id, updated],
            )?;
        }
        Ok(())
    }

    pub fn update_chain_speed_test(
        &self,
        id: &str,
        info: &crate::model::SpeedTestInfo,
    ) -> Result<()> {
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
            chain.speed_test = Some(info.clone());
            let updated = serde_json::to_string(&chain)?;
            self.conn.execute(
                "UPDATE proxy_chains SET payload = ?2 WHERE id = ?1",
                params![id, updated],
            )?;
        }
        Ok(())
    }

    pub fn record_speed_test(
        &self,
        target_id: &str,
        info: &crate::model::SpeedTestInfo,
    ) -> Result<()> {
        if let Some(chain_id) = target_id.strip_prefix("chain:") {
            return self.update_chain_speed_test(chain_id, info);
        }
        if let Some(group_id) = target_id.strip_prefix("group:") {
            let resolved = self
                .list_groups()?
                .into_iter()
                .find(|g| g.id == group_id)
                .and_then(|g| g.default_member.or_else(|| g.members.into_iter().next()));
            if let Some(member) = resolved {
                if let Some(cid) = member.strip_prefix("chain:") {
                    return self.update_chain_speed_test(cid, info);
                }
                let clean = member.strip_prefix("node:").unwrap_or(&member);
                return self.update_node_speed_test(clean, info);
            }
            return Ok(());
        }
        if target_id == "direct" || target_id == "active" {
            return Ok(());
        }
        let clean = target_id.strip_prefix("node:").unwrap_or(target_id);
        self.update_node_speed_test(clean, info)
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

    pub fn list_groups(&self) -> Result<Vec<OutboundGroup>> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM outbound_groups ORDER BY sort_order ASC, rowid ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(group) = serde_json::from_str::<OutboundGroup>(&row?) {
                out.push(group);
            }
        }
        Ok(out)
    }

    pub fn upsert_group(&self, group: &OutboundGroup) -> Result<()> {
        let payload = serde_json::to_string(group)?;
        let max_order: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(sort_order), 0) FROM outbound_groups",
            [],
            |r| r.get(0),
        )?;
        self.conn.execute(
            "INSERT INTO outbound_groups (id, sort_order, payload) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
            params![group.id, max_order + 1, payload],
        )?;
        Ok(())
    }

    pub fn delete_group(&self, id: &str) -> Result<bool> {
        let clean_id = id.trim();
        let changed = self
            .conn
            .execute("DELETE FROM outbound_groups WHERE id = ?1", params![clean_id])?;
        if changed > 0 {
            let target_ref = format!("group:{}", clean_id);
            if let Ok(mut settings) = self.load_settings() {
                let mut dirty = false;
                if settings.dns_remote_detour.trim() == target_ref {
                    settings.dns_remote_detour = "main".to_string();
                    dirty = true;
                }
                if settings.main_node_id.as_deref() == Some(target_ref.as_str()) {
                    settings.main_node_id = self
                        .list_nodes()
                        .ok()
                        .and_then(|list| list.into_iter().next().map(|n| n.id));
                    dirty = true;
                }
                if dirty {
                    let _ = self.save_settings(&settings);
                }
            }
        }
        Ok(changed > 0)
    }

    pub fn record_chain_latency(&self, id: &str, delay_ms: i32) -> Result<()> {
        self.update_chain_latency_and_exit_ip(id, Some(delay_ms), None)
    }

    pub fn update_chain_latency_and_exit_ip(
        &self,
        id: &str,
        real_delay_ms: Option<i32>,
        exit_ip: Option<&ExitIpInfo>,
    ) -> Result<()> {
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
            if real_delay_ms.is_some() {
                chain.real_delay_ms = real_delay_ms;
            }
            if let Some(info) = exit_ip {
                chain.exit_ip = Some(info.clone());
            }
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
        let _ = self.conn.execute(
            "DELETE FROM subscription_previews WHERE subscription_id = ?1",
            params![id],
        );
        let _ = self.conn.execute(
            "DELETE FROM subscription_undo_snapshots WHERE subscription_id = ?1",
            params![id],
        );
        let _ = self.conn.execute(
            "DELETE FROM subscription_revisions WHERE subscription_id = ?1",
            params![id],
        );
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
            let compact_rule = crate::control::compact_rule_label(&rec.rule);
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
                    compact_rule,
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
        protocols: Vec::new(),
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

    #[test]
    fn get_main_target_label_resolves_node_chain_group_and_compacts_history_rules() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(&tmp.path().join("bypax.db")).expect("open store");
        let n1 = NodeIR::new(
            "n-1",
            crate::model::Protocol::Socks,
            "Tokyo Primary",
            "127.0.0.1",
            1080,
            "Default",
        );
        let n2 = NodeIR::new(
            "n-2",
            crate::model::Protocol::Socks,
            "Singapore Backup",
            "127.0.0.1",
            1081,
            "Default",
        );
        store.upsert_nodes(&[n1, n2]).expect("upsert nodes");

        let mut settings = AppSettings::default();
        assert_eq!(store.get_main_target_label(&settings), "Tokyo Primary");

        settings.main_node_id = Some("n-2".to_string());
        assert_eq!(store.get_main_target_label(&settings), "Singapore Backup");

        let chain = ProxyChain {
            id: "c-1".to_string(),
            name: "Relay Chain".to_string(),
            hops: vec!["n-1".to_string(), "n-2".to_string()],
            enabled: true,
            real_delay_ms: None,
            exit_ip: None,
            speed_test: None,
            description: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
        };
        store.upsert_proxy_chain(&chain).expect("upsert chain");
        settings.main_node_id = Some("chain:c-1".to_string());
        assert_eq!(store.get_main_target_label(&settings), "Relay Chain");

        let group = OutboundGroup {
            id: "g-1".to_string(),
            name: "Auto HK".to_string(),
            kind: crate::model::OutboundGroupKind::AutoSelector,
            members: vec!["n-1".to_string()],
            default_member: None,
            machine_id: None,
            lane: None,
            region: Some("HK".to_string()),
            urltest_url: None,
            interval: Some("3m".to_string()),
            tolerance: Some(50),
            auto_failback: true,
            managed_by: None,
        };
        store.upsert_group(&group).expect("upsert group");
        settings.main_node_id = Some("group:g-1".to_string());
        assert_eq!(store.get_main_target_label(&settings), "Auto HK");

        let verbose_rule = "inbound=tun-in && !(process_path_regex=[^/Applications/Test\\.app/.*]) => route(direct)";
        store
            .insert_connection_history(&[ConnectionHistoryRecord {
                id: "c-verbose".to_string(),
                process: "curl".to_string(),
                destination: "example.com:443".to_string(),
                host: "example.com".to_string(),
                platform: "example.com".to_string(),
                inbound: "TUN".to_string(),
                rule: verbose_rule.to_string(),
                chain: vec!["direct".to_string()],
                upload_bytes: 10,
                download_bytes: 20,
                started_at: "2026-01-01T00:00:00Z".to_string(),
                closed_at: "2026-01-01T00:00:05Z".to_string(),
            }])
            .expect("insert history");
        let (rows, _) = store
            .query_connection_history("", 1, 10)
            .expect("query history");
        assert_eq!(rows[0].rule, "inbound=tun-in (unmatched direct)");
    }

    #[test]
    fn parse_profile_and_resolve_with_profile_isolate_data_paths() {
        let args = vec![
            "--foo".to_string(),
            "--profile".to_string(),
            "/tmp/bypax-p1".to_string(),
        ];
        assert_eq!(
            parse_profile_from_args_or_env(&args),
            Some(PathBuf::from("/tmp/bypax-p1"))
        );
        let eq_args = vec!["--profile=/tmp/bypax-p2".to_string()];
        assert_eq!(
            parse_profile_from_args_or_env(&eq_args),
            Some(PathBuf::from("/tmp/bypax-p2"))
        );

        let tmp = tempfile::tempdir().expect("tempdir");
        let (paths, isolated) =
            DataPaths::resolve_with_profile(Some(tmp.path().to_path_buf())).expect("resolve");
        assert!(isolated);
        assert_eq!(paths.root_dir, tmp.path());
        assert!(paths.logs_dir.is_dir());
        assert!(paths.runtime_dir.is_dir());
    }

    #[test]
    fn delete_group_cleans_dangling_dns_detour_and_main_node_id() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(&tmp.path().join("bypax.db")).expect("open store");
        let node = NodeIR::new(
            "n-1",
            crate::model::Protocol::Vless,
            "US Node",
            "1.2.3.4",
            443,
            "Default",
        );
        store.upsert_nodes(&[node]).expect("upsert node");
        let group = OutboundGroup {
            id: "grp-test".to_string(),
            name: "Test Failover".to_string(),
            kind: crate::model::OutboundGroupKind::Fallback,
            members: vec!["n-1".to_string()],
            default_member: Some("n-1".to_string()),
            machine_id: None,
            lane: None,
            region: Some("US".to_string()),
            urltest_url: None,
            interval: Some("30s".to_string()),
            tolerance: None,
            auto_failback: true,
            managed_by: None,
        };
        store.upsert_group(&group).expect("upsert group");

        let mut settings = store.load_settings().expect("load settings");
        settings.main_node_id = Some("group:grp-test".to_string());
        settings.dns_remote_detour = "group:grp-test".to_string();
        store.save_settings(&settings).expect("save settings");

        assert!(store.delete_group("grp-test").expect("delete group"));
        let reloaded = store.load_settings().expect("reload settings");
        assert_eq!(reloaded.dns_remote_detour, "main");
        assert_eq!(reloaded.main_node_id.as_deref(), Some("n-1"));
    }

    #[test]
    fn record_speed_test_for_group_persists_to_default_member() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(&tmp.path().join("bypax.db")).expect("open store");
        let node = NodeIR::new(
            "n-speed",
            crate::model::Protocol::Vless,
            "AU Node",
            "2.3.4.5",
            443,
            "Default",
        );
        store.upsert_nodes(&[node]).expect("upsert node");
        let group = OutboundGroup {
            id: "grp-au".to_string(),
            name: "AU Pool".to_string(),
            kind: crate::model::OutboundGroupKind::Fallback,
            members: vec!["n-speed".to_string()],
            default_member: Some("n-speed".to_string()),
            machine_id: None,
            lane: None,
            region: Some("AU".to_string()),
            urltest_url: None,
            interval: Some("30s".to_string()),
            tolerance: None,
            auto_failback: true,
            managed_by: None,
        };
        store.upsert_group(&group).expect("upsert group");

        let info = crate::model::SpeedTestInfo {
            down_mbps: Some(128.5),
            up_mbps: Some(42.0),
            peak_down_mbps: Some(150.0),
            peak_up_mbps: Some(50.0),
            ping_ms: Some(180),
            jitter_ms: Some(3.2),
            down_bytes: 10_000_000,
            up_bytes: 2_000_000,
            provider: "cloudflare".to_string(),
            colo: Some("SYD".to_string()),
            upload_skipped: false,
            tested_at: 1_700_000_000,
        };
        store
            .record_speed_test("group:grp-au", &info)
            .expect("record group speed test");
        let nodes = store.list_nodes().expect("list nodes");
        assert_eq!(nodes[0].speed_test.as_ref().and_then(|s| s.down_mbps), Some(128.5));
    }
}
