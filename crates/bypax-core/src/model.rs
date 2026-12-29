use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    Anytls,
    Wireguard,
    Http,
    Socks,
}

impl Protocol {
    pub fn as_singbox_type(self) -> &'static str {
        match self {
            Protocol::Vless => "vless",
            Protocol::Vmess => "vmess",
            Protocol::Trojan => "trojan",
            Protocol::Shadowsocks => "shadowsocks",
            Protocol::Hysteria2 => "hysteria2",
            Protocol::Tuic => "tuic",
            Protocol::Anytls => "anytls",
            Protocol::Wireguard => "wireguard",
            Protocol::Http => "http",
            Protocol::Socks => "socks",
        }
    }

    pub fn display_badge(self) -> &'static str {
        match self {
            Protocol::Vless => "VLESS",
            Protocol::Vmess => "VMESS",
            Protocol::Trojan => "TROJAN",
            Protocol::Shadowsocks => "SS",
            Protocol::Hysteria2 => "HY2",
            Protocol::Tuic => "TUIC",
            Protocol::Anytls => "ANYTLS",
            Protocol::Wireguard => "WG",
            Protocol::Http => "HTTP",
            Protocol::Socks => "SOCKS",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportConfig {
    pub transport_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_spider_x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_config_list: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_peer_cert_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_peer_cert_by_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExitIpInfo {
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_type: Option<String>,
    pub provider: String,
    pub checked_at: i64,
}

fn opt_f64_key(v: Option<f64>) -> Option<i64> {
    v.map(|x| {
        if x.is_finite() {
            (x * 100.0).round() as i64
        } else {
            0
        }
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_down_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_up_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub down_bytes: u64,
    #[serde(default)]
    pub up_bytes: u64,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colo: Option<String>,
    #[serde(default)]
    pub upload_skipped: bool,
    pub tested_at: i64,
}

impl PartialEq for SpeedTestInfo {
    fn eq(&self, other: &Self) -> bool {
        opt_f64_key(self.down_mbps) == opt_f64_key(other.down_mbps)
            && opt_f64_key(self.up_mbps) == opt_f64_key(other.up_mbps)
            && opt_f64_key(self.peak_down_mbps) == opt_f64_key(other.peak_down_mbps)
            && opt_f64_key(self.peak_up_mbps) == opt_f64_key(other.peak_up_mbps)
            && self.ping_ms == other.ping_ms
            && opt_f64_key(self.jitter_ms) == opt_f64_key(other.jitter_ms)
            && self.down_bytes == other.down_bytes
            && self.up_bytes == other.up_bytes
            && self.provider == other.provider
            && self.colo == other.colo
            && self.upload_skipped == other.upload_skipped
            && self.tested_at == other.tested_at
    }
}

impl Eq for SpeedTestInfo {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeIR {
    pub id: String,
    pub protocol: Protocol,
    pub remark: String,
    pub server: String,
    pub port: u16,
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_path: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub http_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alter_id: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_password: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_ports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop_interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_peer_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_preshared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wg_local_address: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_reserved: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vless_encryption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detour: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_delay_ms: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<ExitIpInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_test: Option<SpeedTestInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<String>,
    pub created_at: String,
}

impl NodeIR {
    pub fn new(
        id: impl Into<String>,
        protocol: Protocol,
        remark: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        group: impl Into<String>,
    ) -> Self {
        let remark_str = remark.into();
        let server_str = server.into();
        let region = infer_region(&remark_str, &server_str);
        Self {
            id: id.into(),
            protocol,
            remark: remark_str,
            server: server_str,
            port,
            group: group.into(),
            subscription_id: None,
            region,
            uuid: None,
            username: None,
            password: None,
            socks_version: None,
            http_path: None,
            http_headers: BTreeMap::new(),
            method: None,
            flow: None,
            alter_id: None,
            security: None,
            congestion_control: None,
            up_mbps: None,
            down_mbps: None,
            obfs_type: None,
            obfs_password: None,
            server_ports: Vec::new(),
            hop_interval: None,
            wg_private_key: None,
            wg_peer_public_key: None,
            wg_preshared_key: None,
            wg_local_address: Vec::new(),
            wg_mtu: None,
            wg_reserved: None,
            tls: None,
            transport: None,
            vless_encryption: None,
            detour: None,
            real_delay_ms: None,
            exit_ip: None,
            speed_test: None,
            raw_uri: None,
            managed_by: None,
            created_at: chrono::Utc::now().to_rfc3339(),
        }
    }

    /// Returns `true` if this node uses an Xray-native capability that `sing-box` cannot
    /// natively dial (`xhttp`/`splithttp` transport, dynamic `echConfigList`, or non-`none`
    /// VLESS `encryption`).
    pub fn requires_xray_sidecar(&self) -> bool {
        if let Some(ref tr) = self.transport {
            let tt = tr.transport_type.trim().to_ascii_lowercase();
            if tt == "xhttp" || tt == "splithttp" {
                return true;
            }
        }
        if let Some(ref tls) = self.tls {
            if tls
                .ech_config_list
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
            {
                return true;
            }
        }
        if self.protocol == Protocol::Vless {
            if let Some(enc) = self.vless_encryption.as_deref().map(str::trim) {
                if !enc.is_empty() && !enc.eq_ignore_ascii_case("none") {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundGroupKind {
    Selector,
    UrlTest,
    /// Synthesizes both an internal urltest (`auto-<tag>`) and a wrapping selector (`<tag>`).
    AutoSelector,
    /// Ordered priority failover (`selector` in sing-box + Bypax live Clash API watchdog).
    Fallback,
}

fn default_group_kind() -> OutboundGroupKind {
    OutboundGroupKind::AutoSelector
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundGroup {
    pub id: String,
    pub name: String,
    #[serde(default = "default_group_kind")]
    pub kind: OutboundGroupKind,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urltest_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance: Option<u16>,
    #[serde(default = "default_true")]
    pub auto_failback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveGroupStatus {
    pub group_id: String,
    pub outbound_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_winner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<i32>,
    #[serde(default)]
    pub failed_over: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unhealthy_members: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_delays: BTreeMap<String, i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyChain {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub hops: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_delay_ms: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<ExitIpInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_test: Option<SpeedTestInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissingChainWarning {
    pub chain_id: String,
    pub chain_name: String,
    pub missing_hop_ids: Vec<String>,
}

fn has_code_token(text: &str, code: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok.eq_ignore_ascii_case(code))
}

fn extract_flag_region_code(text: &str) -> Option<String> {
    let mut prev_ri: Option<u32> = None;
    for ch in text.chars() {
        let cp = ch as u32;
        if (0x1F1E6..=0x1F1FF).contains(&cp) {
            if let Some(first) = prev_ri {
                let c1 = (b'A' + (first - 0x1F1E6) as u8) as char;
                let c2 = (b'A' + (cp - 0x1F1E6) as u8) as char;
                let code = format!("{}{}", c1, c2);
                return Some(if code == "GB" { "UK".to_string() } else { code });
            } else {
                prev_ri = Some(cp);
            }
        } else {
            prev_ri = None;
        }
    }
    None
}

pub fn infer_region(remark: &str, server: &str) -> String {
    // 1. Any Unicode Regional Indicator flag pair (e.g. US, JP, HK, SG, AU, GB->UK, CH, SE, ...).
    if let Some(code) = extract_flag_region_code(remark) {
        return code;
    }

    let upper = format!("{} {}", remark.to_ascii_uppercase(), server.to_ascii_uppercase());

    // 2. Explicit country/city tokens and localized names.
    if has_code_token(&upper, "AU")
        || upper.contains("AUSTRALIA")
        || upper.contains("SYDNEY")
        || upper.contains("MELBOURNE")
        || remark.contains("\u{6fb3}\u{5927}\u{5229}\u{4e9a}")
        || remark.contains("\u{6fb3}\u{6d32}")
        || remark.contains("\u{6089}\u{5c3c}")
        || remark.contains("\u{58a8}\u{5c14}\u{672c}")
    {
        return "AU".to_string();
    }
    if has_code_token(&upper, "US")
        || has_code_token(&upper, "USA")
        || upper.contains("UNITED STATES")
        || upper.contains("LOS ANGELES")
        || upper.contains("SAN JOSE")
        || upper.contains("SEATTLE")
        || upper.contains("NEW YORK")
        || upper.contains("SILICON VALLEY")
        || upper.contains("DALLAS")
        || upper.contains("CHICAGO")
        || remark.contains("\u{7f8e}\u{56fd}")
        || remark.contains("\u{6d1b}\u{6749}\u{77f6}")
        || remark.contains("\u{5723}\u{4f55}\u{585e}")
        || remark.contains("\u{897f}\u{96c5}\u{56fe}")
        || remark.contains("\u{7ebd}\u{7ea6}")
    {
        return "US".to_string();
    }
    if has_code_token(&upper, "JP")
        || upper.contains("JAPAN")
        || upper.contains("TOKYO")
        || upper.contains("OSAKA")
        || remark.contains("\u{65e5}\u{672c}")
        || remark.contains("\u{4e1c}\u{4eac}")
        || remark.contains("\u{5927}\u{962a}")
    {
        return "JP".to_string();
    }
    if has_code_token(&upper, "HK")
        || upper.contains("HONG KONG")
        || upper.contains("HONGKONG")
        || remark.contains("\u{9999}\u{6e2f}")
    {
        return "HK".to_string();
    }
    if has_code_token(&upper, "SG")
        || upper.contains("SINGAPORE")
        || remark.contains("\u{65b0}\u{52a0}\u{5761}")
        || remark.contains("\u{72ee}\u{57ce}")
    {
        return "SG".to_string();
    }
    if has_code_token(&upper, "TW")
        || upper.contains("TAIWAN")
        || upper.contains("TAIPEI")
        || remark.contains("\u{53f0}\u{6e7e}")
        || remark.contains("\u{53f0}\u{5317}")
    {
        return "TW".to_string();
    }
    if has_code_token(&upper, "DE")
        || upper.contains("GERMANY")
        || upper.contains("FRANKFURT")
        || remark.contains("\u{5fb7}\u{56fd}")
        || remark.contains("\u{6cd5}\u{5170}\u{514b}\u{798f}")
    {
        return "DE".to_string();
    }
    if has_code_token(&upper, "UK")
        || has_code_token(&upper, "GB")
        || upper.contains("LONDON")
        || upper.contains("BRITAIN")
        || remark.contains("\u{82f1}\u{56fd}")
        || remark.contains("\u{4f26}\u{6566}")
    {
        return "UK".to_string();
    }
    if has_code_token(&upper, "KR")
        || upper.contains("KOREA")
        || upper.contains("SEOUL")
        || remark.contains("\u{97e9}\u{56fd}")
        || remark.contains("\u{9996}\u{5c14}")
    {
        return "KR".to_string();
    }
    if has_code_token(&upper, "CA")
        || upper.contains("CANADA")
        || upper.contains("TORONTO")
        || upper.contains("VANCOUVER")
        || remark.contains("\u{52a0}\u{62ff}\u{5927}")
    {
        return "CA".to_string();
    }
    if has_code_token(&upper, "NL")
        || upper.contains("NETHERLANDS")
        || upper.contains("AMSTERDAM")
        || remark.contains("\u{8377}\u{5170}")
    {
        return "NL".to_string();
    }
    if has_code_token(&upper, "FR")
        || upper.contains("FRANCE")
        || upper.contains("PARIS")
        || remark.contains("\u{6cd5}\u{56fd}")
    {
        return "FR".to_string();
    }
    if has_code_token(&upper, "IN")
        || upper.contains("INDIA")
        || upper.contains("MUMBAI")
        || remark.contains("\u{5370}\u{5ea6}")
    {
        return "IN".to_string();
    }
    if has_code_token(&upper, "RU")
        || upper.contains("RUSSIA")
        || upper.contains("MOSCOW")
        || remark.contains("\u{4fc4}\u{7f57}\u{65af}")
    {
        return "RU".to_string();
    }
    if has_code_token(&upper, "TR")
        || upper.contains("TURKEY")
        || upper.contains("ISTANBUL")
        || remark.contains("\u{571f}\u{8033}\u{5176}")
    {
        return "TR".to_string();
    }
    if has_code_token(&upper, "CH")
        || upper.contains("SWITZERLAND")
        || upper.contains("ZURICH")
        || remark.contains("\u{745e}\u{58eb}")
    {
        return "CH".to_string();
    }
    if has_code_token(&upper, "SE")
        || upper.contains("SWEDEN")
        || upper.contains("STOCKHOLM")
        || remark.contains("\u{745e}\u{5178}")
    {
        return "SE".to_string();
    }
    if has_code_token(&upper, "IT")
        || upper.contains("ITALY")
        || upper.contains("MILAN")
        || remark.contains("\u{610f}\u{5927}\u{5229}")
    {
        return "IT".to_string();
    }
    if has_code_token(&upper, "ES")
        || upper.contains("SPAIN")
        || upper.contains("MADRID")
        || remark.contains("\u{897f}\u{73ed}\u{7259}")
    {
        return "ES".to_string();
    }
    if has_code_token(&upper, "PL")
        || upper.contains("POLAND")
        || upper.contains("WARSAW")
        || remark.contains("\u{6ce2}\u{5170}")
    {
        return "PL".to_string();
    }
    if has_code_token(&upper, "MY")
        || upper.contains("MALAYSIA")
        || remark.contains("\u{9a6c}\u{6765}\u{897f}\u{4e9a}")
    {
        return "MY".to_string();
    }
    if has_code_token(&upper, "TH")
        || upper.contains("THAILAND")
        || remark.contains("\u{6cf0}\u{56fd}")
    {
        return "TH".to_string();
    }
    if has_code_token(&upper, "VN")
        || upper.contains("VIETNAM")
        || remark.contains("\u{8d8a}\u{5357}")
    {
        return "VN".to_string();
    }
    if has_code_token(&upper, "PH")
        || upper.contains("PHILIPPINES")
        || remark.contains("\u{83f2}\u{5f8b}\u{5bbe}")
    {
        return "PH".to_string();
    }
    if has_code_token(&upper, "BR")
        || upper.contains("BRAZIL")
        || remark.contains("\u{5df4}\u{897f}")
    {
        return "BR".to_string();
    }
    if has_code_token(&upper, "AE")
        || upper.contains("DUBAI")
        || remark.contains("\u{963f}\u{8054}\u{914b}")
        || remark.contains("\u{8fea}\u{62dc}")
    {
        return "AE".to_string();
    }
    if has_code_token(&upper, "AR")
        || upper.contains("ARGENTINA")
        || remark.contains("\u{963f}\u{6839}\u{5ef7}")
    {
        return "AR".to_string();
    }
    if has_code_token(&upper, "NZ")
        || upper.contains("NEW ZEALAND")
        || remark.contains("\u{65b0}\u{897f}\u{5170}")
    {
        return "NZ".to_string();
    }
    if has_code_token(&upper, "MO")
        || upper.contains("MACAU")
        || remark.contains("\u{6fb3}\u{95e8}")
    {
        return "MO".to_string();
    }
    "OTHER".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionGroup {
    pub id: String,
    pub name: String,
    pub url: String,
    pub auto_update_hours: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<String>,
    pub node_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

fn default_inbound_protocol() -> String {
    "mixed".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundPort {
    pub id: String,
    pub port: u16,
    pub note: String,
    pub note_en: String,
    pub target: String,
    pub enabled: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,
    #[serde(default = "default_inbound_protocol")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default = "default_true")]
    pub bypass_route_mode: bool,
    #[serde(default = "default_true")]
    pub export_to_clients: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<String>,
}

impl Default for InboundPort {
    fn default() -> Self {
        Self {
            id: String::new(),
            port: 0,
            note: String::new(),
            note_en: String::new(),
            target: "main".to_string(),
            enabled: true,
            allow_lan: false,
            listen_addr: None,
            protocol: default_inbound_protocol(),
            username: None,
            password: None,
            bypass_route_mode: true,
            export_to_clients: true,
            machine_id: None,
            lane: None,
            managed_by: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimpleRoutingRule {
    pub id: String,
    pub title: String,
    pub title_en: String,
    pub description: String,
    pub patterns: Vec<String>,
    #[serde(default)]
    pub domain_keywords: Vec<String>,
    #[serde(default)]
    pub ip_cidrs: Vec<String>,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_set: Option<String>,
    pub target: String,
    pub enabled: bool,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsRuleItem {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_set: Option<String>,
    pub server: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsHostEntry {
    pub domain: String,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteMode {
    Rule,
    Global,
    Direct,
}

impl RouteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RouteMode::Rule => "rule",
            RouteMode::Global => "global",
            RouteMode::Direct => "direct",
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_dns_local() -> String {
    "223.5.5.5".to_string()
}

fn default_dns_remote() -> String {
    "https://1.1.1.1/dns-query".to_string()
}

fn default_dns_bootstrap() -> String {
    "223.5.5.5".to_string()
}

fn default_dns_remote_detour() -> String {
    "main".to_string()
}

fn default_dns_strategy() -> String {
    "prefer_ipv4".to_string()
}

fn default_fake_ip_inet4() -> String {
    "198.18.0.0/15".to_string()
}

fn default_fake_ip_inet6() -> String {
    "fc00::/18".to_string()
}

fn default_dns_cache_capacity() -> u32 {
    4096
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_sniff_timeout() -> String {
    "300ms".to_string()
}

fn default_tun_iface() -> String {
    "bypax-tun0".to_string()
}

fn default_app_proxy_port() -> u16 {
    10818
}

fn default_service_mode() -> String {
    "auto".to_string()
}

fn default_app_target() -> String {
    "follow".to_string()
}

fn default_source_kind() -> String {
    "sys_proxy".to_string()
}

pub fn default_tun_route_exclude_cidrs() -> Vec<String> {
    vec![
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
        "169.254.0.0/16".to_string(),
        "100.64.0.0/10".to_string(),
        "fc00::/7".to_string(),
        "fe80::/10".to_string(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureMode {
    Off,
    Apps,
    Tun,
}

impl CaptureMode {
    pub fn as_str(self) -> &'static str {
        match self {
            CaptureMode::Off => "off",
            CaptureMode::Apps => "apps",
            CaptureMode::Tun => "tun",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Some(CaptureMode::Off),
            "apps" | "app" | "app_proxy" => Some(CaptureMode::Apps),
            "tun" | "global_tun" => Some(CaptureMode::Tun),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DomainOverrideAction {
    Proxy,
    Direct,
    Reject,
}

impl DomainOverrideAction {
    pub fn as_str(self) -> &'static str {
        match self {
            DomainOverrideAction::Proxy => "proxy",
            DomainOverrideAction::Direct => "direct",
            DomainOverrideAction::Reject => "reject",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "direct" => DomainOverrideAction::Direct,
            "reject" | "block" => DomainOverrideAction::Reject,
            _ => DomainOverrideAction::Proxy,
        }
    }
}

fn default_domain_override_action() -> DomainOverrideAction {
    DomainOverrideAction::Proxy
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainOverride {
    pub pattern: String,
    #[serde(default = "default_domain_override_action")]
    pub action: DomainOverrideAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppProxyRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub path_contains: Vec<String>,
    #[serde(default)]
    pub mac_bundle_paths: Vec<String>,
    #[serde(default)]
    pub ignored_external_children: Vec<String>,
    #[serde(default = "default_true")]
    pub include_children: bool,
    #[serde(default)]
    pub domains: Vec<DomainOverride>,
    #[serde(default)]
    pub dst_cidrs: Vec<String>,
    #[serde(default)]
    pub dst_ports: Vec<u16>,
    #[serde(default)]
    pub protocols: Vec<String>,
    #[serde(default = "default_app_target")]
    pub target: String,
}

impl From<&AppProxyRule> for bypax_ipc::AppProxyRuleWire {
    fn from(r: &AppProxyRule) -> Self {
        Self {
            id: r.id.clone(),
            name: r.name.clone(),
            enabled: r.enabled,
            priority: r.priority,
            preset_id: r.preset_id.clone(),
            process_names: r.process_names.clone(),
            path_prefixes: r.path_prefixes.clone(),
            path_contains: r.path_contains.clone(),
            mac_bundle_paths: r.mac_bundle_paths.clone(),
            ignored_external_children: r.ignored_external_children.clone(),
            include_children: r.include_children,
            domains: r
                .domains
                .iter()
                .map(|d| bypax_ipc::DomainOverrideWire {
                    pattern: d.pattern.clone(),
                    action: d.action.as_str().to_string(),
                })
                .collect(),
            dst_cidrs: r.dst_cidrs.clone(),
            dst_ports: r.dst_ports.clone(),
            protocols: r.protocols.clone(),
            target: r.target.clone(),
        }
    }
}

impl From<bypax_ipc::AppProxyRuleWire> for AppProxyRule {
    fn from(w: bypax_ipc::AppProxyRuleWire) -> Self {
        Self {
            id: w.id,
            name: w.name,
            enabled: w.enabled,
            priority: w.priority,
            preset_id: w.preset_id,
            process_names: w.process_names,
            path_prefixes: w.path_prefixes,
            path_contains: w.path_contains,
            mac_bundle_paths: w.mac_bundle_paths,
            ignored_external_children: w.ignored_external_children,
            include_children: w.include_children,
            domains: w
                .domains
                .into_iter()
                .map(|d| DomainOverride {
                    pattern: d.pattern,
                    action: DomainOverrideAction::parse(&d.action),
                })
                .collect(),
            dst_cidrs: w.dst_cidrs,
            dst_ports: w.dst_ports,
            protocols: w.protocols,
            target: w.target,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissingAppTargetWarning {
    pub rule_id: String,
    pub rule_name: String,
    pub original_target: String,
    pub fallback_target: String,
}

fn default_tun_stack() -> String {
    "mixed".to_string()
}

fn default_tun_mtu() -> u16 {
    9000
}

fn default_tun_inet4() -> String {
    "172.19.0.1/30".to_string()
}

fn default_urltest_interval() -> String {
    "3m".to_string()
}

fn default_urltest_tolerance() -> u16 {
    50
}

fn default_router_transparent_mode() -> String {
    "redirect_tproxy".to_string()
}

fn default_router_redirect_port() -> u16 {
    5331
}

fn default_router_tproxy_port() -> u16 {
    5332
}

fn default_router_dns_in_port() -> u16 {
    5333
}

fn default_router_listen_interfaces() -> Vec<String> {
    vec!["br-lan".to_string(), "wt0".to_string()]
}

fn default_router_routing_mark() -> u32 {
    100
}

fn default_router_tproxy_mark() -> u32 {
    101
}

fn default_router_route_table() -> u32 {
    100
}

fn default_router_export_host() -> String {
    String::new()
}

fn default_router_web_port() -> u16 {
    8880
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouterSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_router_transparent_mode")]
    pub transparent_mode: String,
    #[serde(default = "default_router_redirect_port")]
    pub redirect_port: u16,
    #[serde(default = "default_router_tproxy_port")]
    pub tproxy_port: u16,
    #[serde(default = "default_router_dns_in_port")]
    pub dns_in_port: u16,
    #[serde(default = "default_true")]
    pub ipv6_enabled: bool,
    #[serde(default = "default_true")]
    pub proxy_router_self: bool,
    #[serde(default = "default_router_listen_interfaces")]
    pub listen_interfaces: Vec<String>,
    #[serde(default = "default_router_routing_mark")]
    pub routing_mark: u32,
    #[serde(default = "default_router_tproxy_mark")]
    pub tproxy_mark: u32,
    #[serde(default = "default_router_route_table")]
    pub route_table: u32,
    #[serde(default)]
    pub wan_direct_cidrs: Vec<String>,
    #[serde(default)]
    pub direct_domain_suffixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_src_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub adblock_enabled: bool,
    #[serde(default)]
    pub persist_connection_history: bool,
    #[serde(default = "default_router_export_host")]
    pub export_host: String,
    #[serde(default = "default_true")]
    pub port_auth_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_auth_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_auth_password: Option<String>,
    #[serde(default = "default_router_web_port")]
    pub web_port: u16,
}

impl Default for RouterSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            transparent_mode: default_router_transparent_mode(),
            redirect_port: default_router_redirect_port(),
            tproxy_port: default_router_tproxy_port(),
            dns_in_port: default_router_dns_in_port(),
            ipv6_enabled: true,
            proxy_router_self: true,
            listen_interfaces: default_router_listen_interfaces(),
            routing_mark: default_router_routing_mark(),
            tproxy_mark: default_router_tproxy_mark(),
            route_table: default_router_route_table(),
            wan_direct_cidrs: Vec::new(),
            direct_domain_suffixes: Vec::new(),
            direct_src_ports: Vec::new(),
            adblock_enabled: true,
            persist_connection_history: false,
            export_host: default_router_export_host(),
            port_auth_enabled: true,
            port_auth_username: None,
            port_auth_password: None,
            web_port: default_router_web_port(),
        }
    }
}

fn default_exit_ip_provider() -> String {
    "ipwho_is".to_string()
}

fn default_speed_test_provider() -> String {
    "auto".to_string()
}

fn default_speed_test_preset() -> String {
    "standard".to_string()
}

fn default_speed_test_threads() -> u8 {
    4
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdleMemoryReclaimMode {
    /// Reclaim hidden windows in 15s, unfocused background main window in 1m, tray popup in 30s.
    Aggressive,
    /// Reclaim hidden/minimized main window in 30s, unfocused background main window in 5m, tray popup in 60s.
    #[default]
    Balanced,
    /// Only reclaim after explicit close/minimize/hide (never auto-hide an open unfocused window).
    CloseOnly,
    /// Disable automatic WebView destruction (keep WebViews warm permanently).
    Off,
}

impl IdleMemoryReclaimMode {
    pub fn hidden_main_delay(self) -> Option<std::time::Duration> {
        match self {
            Self::Aggressive => Some(std::time::Duration::from_secs(15)),
            Self::Balanced | Self::CloseOnly => Some(std::time::Duration::from_secs(30)),
            Self::Off => None,
        }
    }

    pub fn unfocused_main_delay(self) -> Option<std::time::Duration> {
        match self {
            Self::Aggressive => Some(std::time::Duration::from_secs(60)),
            Self::Balanced => Some(std::time::Duration::from_secs(5 * 60)),
            Self::CloseOnly | Self::Off => None,
        }
    }

    pub fn hidden_tray_delay(self) -> Option<std::time::Duration> {
        match self {
            Self::Aggressive => Some(std::time::Duration::from_secs(30)),
            Self::Balanced | Self::CloseOnly => Some(std::time::Duration::from_secs(60)),
            Self::Off => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub locale: String,
    pub theme: String,
    pub route_mode: RouteMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_node_id: Option<String>,
    pub mixed_port: u16,
    pub control_port: u16,
    pub allow_lan: bool,
    pub system_proxy_enabled: bool,
    pub tun_enabled: bool,
    pub auto_start_core: bool,
    #[serde(default)]
    pub launch_at_login: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub idle_memory_reclaim: IdleMemoryReclaimMode,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default = "default_dns_local")]
    pub dns_local_server: String,
    #[serde(default = "default_dns_remote")]
    pub dns_remote_server: String,
    #[serde(default = "default_dns_bootstrap")]
    pub dns_bootstrap_server: String,
    #[serde(default = "default_dns_remote_detour")]
    pub dns_remote_detour: String,
    #[serde(default = "default_dns_strategy")]
    pub dns_strategy: String,
    #[serde(default)]
    pub dns_fake_ip: bool,
    #[serde(default = "default_fake_ip_inet4")]
    pub dns_fake_ip_inet4: String,
    #[serde(default = "default_fake_ip_inet6")]
    pub dns_fake_ip_inet6: String,
    #[serde(default)]
    pub dns_disable_cache: bool,
    #[serde(default)]
    pub dns_disable_expire: bool,
    #[serde(default)]
    pub dns_reverse_mapping: bool,
    #[serde(default = "default_dns_cache_capacity")]
    pub dns_cache_capacity: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_client_subnet: Option<String>,
    #[serde(default)]
    pub dns_custom_rules: Vec<DnsRuleItem>,
    #[serde(default)]
    pub dns_hosts: Vec<DnsHostEntry>,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_true")]
    pub sniff_enabled: bool,
    #[serde(default = "default_sniff_timeout")]
    pub sniff_timeout: String,
    #[serde(default = "default_true")]
    pub find_process: bool,
    #[serde(default = "default_true")]
    pub auto_detect_interface: bool,
    #[serde(default = "default_tun_iface")]
    pub tun_interface_name: String,
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: u16,
    #[serde(default = "default_tun_inet4")]
    pub tun_inet4_address: String,
    #[serde(default = "default_true")]
    pub tun_auto_route: bool,
    #[serde(default = "default_true")]
    pub tun_strict_route: bool,
    #[serde(default = "default_urltest_interval")]
    pub urltest_interval: String,
    #[serde(default = "default_urltest_tolerance")]
    pub urltest_tolerance: u16,
    #[serde(default = "default_true")]
    pub cache_file_enabled: bool,
    #[serde(default = "default_true")]
    pub cache_store_fakeip: bool,
    #[serde(default = "default_true")]
    pub latency_strip_handshake: bool,
    pub latency_test_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_json_override: Option<String>,
    #[serde(default)]
    pub app_proxy_enabled: bool,
    #[serde(default = "default_app_proxy_port")]
    pub app_proxy_port: u16,
    #[serde(default = "default_true")]
    pub app_proxy_bypass_lan: bool,
    #[serde(default = "default_true")]
    pub app_proxy_block_quic_when_needed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_proxy_windivert_dir: Option<String>,
    #[serde(default = "default_service_mode")]
    pub service_mode: String,
    #[serde(default = "default_tun_route_exclude_cidrs")]
    pub tun_route_exclude_cidrs: Vec<String>,
    #[serde(default)]
    pub router: RouterSettings,
    #[serde(default = "default_true")]
    pub exit_ip_check_enabled: bool,
    #[serde(default = "default_exit_ip_provider")]
    pub exit_ip_provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip_custom_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip_custom_auth: Option<String>,
    #[serde(default = "default_speed_test_provider")]
    pub speed_test_provider: String,
    #[serde(default = "default_speed_test_preset")]
    pub speed_test_preset: String,
    #[serde(default = "default_speed_test_threads")]
    pub speed_test_threads: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_test_download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_test_upload_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_takeover_sys_proxy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_takeover_capture_mode: Option<String>,
}

impl AppSettings {
    /// Returns a structured JSON view of all user-configurable DNS settings.
    pub fn dns_config_json(&self) -> serde_json::Value {
        serde_json::json!({
            "dnsLocalServer": self.dns_local_server,
            "dnsRemoteServer": self.dns_remote_server,
            "dnsBootstrapServer": self.dns_bootstrap_server,
            "dnsRemoteDetour": self.dns_remote_detour,
            "dnsStrategy": self.dns_strategy,
            "dnsFakeIp": self.dns_fake_ip,
            "dnsFakeIpInet4": self.dns_fake_ip_inet4,
            "dnsFakeIpInet6": self.dns_fake_ip_inet6,
            "dnsDisableCache": self.dns_disable_cache,
            "dnsDisableExpire": self.dns_disable_expire,
            "dnsReverseMapping": self.dns_reverse_mapping,
            "dnsCacheCapacity": self.dns_cache_capacity,
            "dnsClientSubnet": self.dns_client_subnet,
            "dnsCustomRules": self.dns_custom_rules,
            "dnsHosts": self.dns_hosts,
        })
    }

    /// Validates and applies partial DNS updates in place.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_dns_updates(
        &mut self,
        dns_local_server: Option<&str>,
        dns_remote_server: Option<&str>,
        dns_bootstrap_server: Option<&str>,
        dns_remote_detour: Option<&str>,
        dns_strategy: Option<&str>,
        dns_fake_ip: Option<bool>,
        dns_fake_ip_inet4: Option<&str>,
        dns_fake_ip_inet6: Option<&str>,
        dns_disable_cache: Option<bool>,
        dns_disable_expire: Option<bool>,
        dns_reverse_mapping: Option<bool>,
        dns_cache_capacity: Option<u32>,
        dns_client_subnet: Option<&str>,
    ) -> Result<(), String> {
        if let Some(v) = dns_local_server {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Err("dnsLocalServer cannot be empty".to_string());
            }
            self.dns_local_server = trimmed.to_string();
        }
        if let Some(v) = dns_remote_server {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Err("dnsRemoteServer cannot be empty".to_string());
            }
            self.dns_remote_server = trimmed.to_string();
        }
        if let Some(v) = dns_bootstrap_server {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Err("dnsBootstrapServer cannot be empty".to_string());
            }
            self.dns_bootstrap_server = trimmed.to_string();
        }
        if let Some(v) = dns_remote_detour {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Err("dnsRemoteDetour cannot be empty".to_string());
            }
            self.dns_remote_detour = trimmed.to_string();
        }
        if let Some(v) = dns_strategy {
            let trimmed = v.trim();
            match trimmed {
                "prefer_ipv4" | "ipv4_only" | "prefer_ipv6" | "ipv6_only" => {
                    self.dns_strategy = trimmed.to_string();
                }
                _ => {
                    return Err(format!(
                        "Invalid dnsStrategy '{}': expected prefer_ipv4, ipv4_only, prefer_ipv6, or ipv6_only",
                        trimmed
                    ));
                }
            }
        }
        if let Some(v) = dns_fake_ip {
            self.dns_fake_ip = v;
        }
        if let Some(v) = dns_fake_ip_inet4 {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Err("dnsFakeIpInet4 cannot be empty".to_string());
            }
            self.dns_fake_ip_inet4 = trimmed.to_string();
        }
        if let Some(v) = dns_fake_ip_inet6 {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Err("dnsFakeIpInet6 cannot be empty".to_string());
            }
            self.dns_fake_ip_inet6 = trimmed.to_string();
        }
        if let Some(v) = dns_disable_cache {
            self.dns_disable_cache = v;
        }
        if let Some(v) = dns_disable_expire {
            self.dns_disable_expire = v;
        }
        if let Some(v) = dns_reverse_mapping {
            self.dns_reverse_mapping = v;
        }
        if let Some(cap) = dns_cache_capacity {
            if !(64..=65536).contains(&cap) {
                return Err(format!(
                    "Invalid dnsCacheCapacity {}: expected 64..=65536",
                    cap
                ));
            }
            self.dns_cache_capacity = cap;
        }
        if let Some(v) = dns_client_subnet {
            let trimmed = v.trim();
            self.dns_client_subnet = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        Ok(())
    }

    /// Returns `true` if changing from `self` to `other` alters any field consumed by
    /// `SingBox114Compiler::compile`. Pure UI/host/WinDivert preferences (theme, locale,
    /// tray, autostart, update check, handshake strip, system proxy, etc.) return `false`
    /// so toggling them never needlessly restarts `sing-box` or interrupts active sockets.
    pub fn affects_core_config(&self, other: &Self) -> bool {
        fn strip_non_core(mut s: AppSettings) -> AppSettings {
            s.locale.clear();
            s.theme.clear();
            s.system_proxy_enabled = false;
            s.auto_start_core = false;
            s.launch_at_login = false;
            s.minimize_to_tray = false;
            s.idle_memory_reclaim = IdleMemoryReclaimMode::Balanced;
            s.auto_check_updates = false;
            s.latency_strip_handshake = false;
            s.app_proxy_bypass_lan = false;
            s.app_proxy_block_quic_when_needed = false;
            s.app_proxy_windivert_dir = None;
            s.service_mode.clear();
            s.router.persist_connection_history = false;
            s.router.export_host.clear();
            s.router.web_port = 0;
            s.router.listen_interfaces.clear();
            s.router.wan_direct_cidrs.clear();
            s.router.direct_src_ports.clear();
            s.router.proxy_router_self = false;
            s.router.tproxy_mark = 0;
            s.router.route_table = 0;
            s.exit_ip_check_enabled = false;
            s.exit_ip_provider.clear();
            s.exit_ip_custom_url = None;
            s.exit_ip_custom_auth = None;
            s.speed_test_provider.clear();
            s.speed_test_preset.clear();
            s.speed_test_threads = 0;
            s.speed_test_download_url = None;
            s.speed_test_upload_url = None;
            s.last_takeover_sys_proxy = None;
            s.last_takeover_capture_mode = None;
            s
        }
        strip_non_core(self.clone()) != strip_non_core(other.clone())
    }

    /// Returns `true` if changing from `self` to `other` alters WinDivert / `bypax-appproxy`
    /// engine settings that require `ReloadAppProxy` even when `sing-box` itself did not change.
    pub fn affects_app_proxy_engine(&self, other: &Self) -> bool {
        self.app_proxy_port != other.app_proxy_port
            || self.app_proxy_bypass_lan != other.app_proxy_bypass_lan
            || self.app_proxy_block_quic_when_needed != other.app_proxy_block_quic_when_needed
            || self.app_proxy_windivert_dir != other.app_proxy_windivert_dir
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            locale: "zh-CN".to_string(),
            theme: "system".to_string(),
            route_mode: RouteMode::Rule,
            main_node_id: None,
            mixed_port: 10808,
            control_port: 9090,
            allow_lan: false,
            system_proxy_enabled: false,
            tun_enabled: false,
            auto_start_core: true,
            launch_at_login: false,
            minimize_to_tray: true,
            idle_memory_reclaim: IdleMemoryReclaimMode::Balanced,
            auto_check_updates: true,
            dns_local_server: default_dns_local(),
            dns_remote_server: default_dns_remote(),
            dns_bootstrap_server: default_dns_bootstrap(),
            dns_remote_detour: default_dns_remote_detour(),
            dns_strategy: default_dns_strategy(),
            dns_fake_ip: false,
            dns_fake_ip_inet4: default_fake_ip_inet4(),
            dns_fake_ip_inet6: default_fake_ip_inet6(),
            dns_disable_cache: false,
            dns_disable_expire: false,
            dns_reverse_mapping: false,
            dns_cache_capacity: default_dns_cache_capacity(),
            dns_client_subnet: None,
            dns_custom_rules: Vec::new(),
            dns_hosts: Vec::new(),
            log_level: default_log_level(),
            sniff_enabled: true,
            sniff_timeout: default_sniff_timeout(),
            find_process: true,
            auto_detect_interface: true,
            tun_interface_name: default_tun_iface(),
            tun_stack: default_tun_stack(),
            tun_mtu: default_tun_mtu(),
            tun_inet4_address: default_tun_inet4(),
            tun_auto_route: true,
            tun_strict_route: true,
            urltest_interval: default_urltest_interval(),
            urltest_tolerance: default_urltest_tolerance(),
            cache_file_enabled: true,
            cache_store_fakeip: true,
            latency_strip_handshake: true,
            latency_test_url: "https://www.gstatic.com/generate_204".to_string(),
            custom_json_override: None,
            app_proxy_enabled: false,
            app_proxy_port: default_app_proxy_port(),
            app_proxy_bypass_lan: true,
            app_proxy_block_quic_when_needed: true,
            app_proxy_windivert_dir: None,
            service_mode: default_service_mode(),
            tun_route_exclude_cidrs: default_tun_route_exclude_cidrs(),
            router: RouterSettings::default(),
            exit_ip_check_enabled: true,
            exit_ip_provider: default_exit_ip_provider(),
            exit_ip_custom_url: None,
            exit_ip_custom_auth: None,
            speed_test_provider: default_speed_test_provider(),
            speed_test_preset: default_speed_test_preset(),
            speed_test_threads: default_speed_test_threads(),
            speed_test_download_url: None,
            speed_test_upload_url: None,
            last_takeover_sys_proxy: None,
            last_takeover_capture_mode: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MacOsServiceSnapshot {
    pub service_name: String,
    pub web_enabled: bool,
    pub web_server: String,
    pub web_port: u16,
    pub secure_web_enabled: bool,
    pub secure_web_server: String,
    pub secure_web_port: u16,
    pub socks_enabled: bool,
    pub socks_server: String,
    pub socks_port: u16,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSnapshot {
    pub platform: String,
    pub proxy_enable: bool,
    pub proxy_server: String,
    pub proxy_override: String,
    pub dns_servers: Vec<String>,
    pub captured_at: String,
    pub active_sentinel: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macos_services: Vec<MacOsServiceSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencyResult {
    pub node_id: String,
    pub kind: String,
    pub delay_ms: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<ExitIpInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionItem {
    pub id: String,
    pub process: String,
    pub destination: String,
    pub inbound: String,
    pub rule: String,
    pub chain: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub start: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    #[serde(default = "default_source_kind")]
    pub source_kind: String, // "sys_proxy" | "app_proxy" | "tun" | "dedicated_port"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestor_app: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestor_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_rule_name: Option<String>,
    #[serde(default)]
    pub origin_expired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_action: Option<String>, // "local_direct" | "local_reject"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSample {
    pub up_bytes_per_sec: u64,
    pub down_bytes_per_sec: u64,
    pub memory_bytes: u64,
    pub active_connections: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreInfo {
    pub installed: bool,
    pub running: bool,
    pub version: Option<String>,
    pub binary_path: String,
    pub sha256: Option<String>,
    pub portable_mode: bool,
    pub data_dir: String,
    pub netguard_armed: bool,
    pub netguard_recovered_from_crash: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XraySidecarInfo {
    pub installed: bool,
    pub running: bool,
    pub version: Option<String>,
    pub binary_path: String,
    pub sha256: Option<String>,
    pub active_bridges: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightReport {
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub deprecated_warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupProbeInbound {
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub tag_users: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompileOutput {
    pub config: serde_json::Value,
    pub total_nodes: usize,
    pub reachable_nodes: usize,
    pub reachable_node_ids: Vec<String>,
    pub synthesized_groups: Vec<String>,
    pub control_secret: String,
    #[serde(default)]
    pub missing_app_rule_targets: Vec<MissingAppTargetWarning>,
    #[serde(default)]
    pub missing_chain_warnings: Vec<MissingChainWarning>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xray_config: Option<serde_json::Value>,
    #[serde(default)]
    pub xray_required: bool,
    #[serde(default)]
    pub xray_missing: bool,
    #[serde(default)]
    pub xray_bridged_node_ids: Vec<String>,
    #[serde(default)]
    pub xray_probe_ports: Vec<u16>,
    #[serde(default)]
    pub skipped_xray_auto_nodes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_probe: Option<GroupProbeInbound>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencyProgressEvent {
    pub kind: String,
    pub phase: String,
    pub completed: usize,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    #[serde(default)]
    pub strip_handshake: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<LatencyResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionHistoryRecord {
    pub id: String,
    pub process: String,
    pub destination: String,
    pub host: String,
    pub platform: String,
    pub inbound: String,
    pub rule: String,
    pub chain: Vec<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub started_at: String,
    pub closed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformTrafficStat {
    pub platform: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub connection_count: u64,
    pub active_count: u64,
    pub top_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteTestResult {
    pub input: String,
    pub normalized_host: String,
    pub is_ip: bool,
    pub is_private_ip: bool,
    pub route_mode: RouteMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_title: Option<String>,
    pub matched_by: String,
    pub target: String,
    pub resolved_exit_kind: String,
    pub resolved_exit_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_node_region: Option<String>,
    pub dns_server: String,
    pub dns_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePresetSpec {
    pub id: String,
    pub category: String,
    pub title: String,
    pub title_en: String,
    pub description: String,
    pub patterns: Vec<String>,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_set: Option<String>,
    pub default_target: String,
    pub default_priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionNodeSummary {
    pub id: String,
    pub remark: String,
    pub protocol: Protocol,
    pub server: String,
    pub port: u16,
    pub region: String,
}

impl From<&NodeIR> for SubscriptionNodeSummary {
    fn from(n: &NodeIR) -> Self {
        Self {
            id: n.id.clone(),
            remark: n.remark.clone(),
            protocol: n.protocol,
            server: n.server.clone(),
            port: n.port,
            region: n.region.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionFieldDiff {
    pub field: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionNodeChange {
    pub node_id: String,
    pub before: SubscriptionNodeSummary,
    pub after: SubscriptionNodeSummary,
    pub changes: Vec<SubscriptionFieldDiff>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionAffectedReference {
    pub kind: String, // "main_exit" | "routing_rule" | "app_rule" | "proxy_chain" | "inbound_port" | "dns_detour"
    pub target_id: String,
    pub target_name: String,
    pub node_id: String,
    pub node_remark: String,
    pub impact: String, // "removed" | "changed"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacySubscriptionCandidate {
    pub id: String,
    pub name: String,
    pub url: String,
    pub node_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacySubscriptionAmbiguity {
    pub group_name: String,
    pub unowned_node_count: usize,
    pub candidates: Vec<LegacySubscriptionCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionRefreshPreview {
    pub preview_token: String,
    pub subscription_id: String,
    pub subscription_name: String,
    pub base_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_via: Option<String>,
    pub total_incoming: usize,
    pub unchanged_count: usize,
    pub added: Vec<SubscriptionNodeSummary>,
    pub removed: Vec<SubscriptionNodeSummary>,
    pub changed: Vec<SubscriptionNodeChange>,
    pub affected_references: Vec<SubscriptionAffectedReference>,
    pub requires_legacy_disambiguation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_ambiguity: Option<LegacySubscriptionAmbiguity>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionUndoInfo {
    pub subscription_id: String,
    pub saved_at: String,
    pub previous_node_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionCommitResult {
    pub subscription: SubscriptionGroup,
    pub undo_info: SubscriptionUndoInfo,
    pub applied_nodes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionUndoResult {
    pub subscription: SubscriptionGroup,
    pub restored_nodes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_main_node_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteCaseStatus {
    Pass,
    Fail,
    Unknown,
    NotRun,
}

fn default_case_port() -> u16 {
    443
}

fn default_case_protocol() -> String {
    "tcp".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRegressionCase {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestor_name: Option<String>,
    pub target_host: String,
    #[serde(default = "default_case_port")]
    pub target_port: u16,
    #[serde(default = "default_case_protocol")]
    pub protocol: String,
    pub expected_target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<RouteCaseStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_actual_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_matched_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_matched_rule_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRegressionCaseResult {
    pub case_id: String,
    pub case_name: String,
    pub status: RouteCaseStatus,
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_status: Option<RouteCaseStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_actual_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_matched_rule_name: Option<String>,
    pub expected_target: String,
    pub expected_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_target: Option<String>,
    pub actual_label: String,
    pub matched_layer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_name: Option<String>,
    pub matched_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_reason: Option<String>,
    #[serde(default)]
    pub trace_steps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRegressionRunReport {
    pub ran_at: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub unknown: usize,
    pub changed: usize,
    pub results: Vec<RouteRegressionCaseResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExitIpReport {
    pub target: String,
    pub target_label: String,
    pub ip: String,
    pub ip_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    pub provider: String,
    pub provider_url: String,
    pub latency_ms: u32,
    pub checked_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_diff_separates_ui_preferences_from_core_config() {
        let base = AppSettings::default();

        // UI / host-only preferences MUST NOT trigger a sing-box restart.
        let mut ui_only = base.clone();
        ui_only.theme = "dark".to_string();
        ui_only.locale = "en".to_string();
        ui_only.minimize_to_tray = !base.minimize_to_tray;
        ui_only.idle_memory_reclaim = IdleMemoryReclaimMode::Aggressive;
        ui_only.launch_at_login = !base.launch_at_login;
        ui_only.auto_check_updates = !base.auto_check_updates;
        ui_only.latency_strip_handshake = !base.latency_strip_handshake;
        ui_only.service_mode = "elevated_worker".to_string();
        ui_only.system_proxy_enabled = !base.system_proxy_enabled;
        assert!(!base.affects_core_config(&ui_only));
        assert!(!base.affects_app_proxy_engine(&ui_only));

        // App-proxy engine toggles affect WinDivert helper only, not sing-box config.
        let mut ap_only = base.clone();
        ap_only.app_proxy_bypass_lan = !base.app_proxy_bypass_lan;
        assert!(!base.affects_core_config(&ap_only));
        assert!(base.affects_app_proxy_engine(&ap_only));

        // Core port / DNS / log changes MUST trigger core reload.
        let mut core_change = base.clone();
        core_change.mixed_port = 20808;
        assert!(base.affects_core_config(&core_change));
    }
}
