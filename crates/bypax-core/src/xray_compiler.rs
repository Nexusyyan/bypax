use crate::model::{NodeIR, PreflightReport, Protocol};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct XrayBridgeInbound {
    pub inbound_tag: String,
    pub listen_port: u16,
    pub auth_user: String,
    pub auth_pass: String,
    pub target_outbound_tag: String,
}

#[derive(Debug, Clone)]
pub struct XrayReverseRelayOutbound {
    pub tag: String,
    pub singbox_relay_port: u16,
    pub auth_user: String,
    pub auth_pass: String,
}

/// Allocates unique ephemeral loopback ports during a single compile pass while keeping
/// bound `TcpListener`s alive so the OS never re-allocates the same port twice in the pass.
pub struct XrayBridgeAllocator {
    listeners: Vec<TcpListener>,
    session_secret: String,
    next_id: usize,
    deterministic_next_port: Option<u16>,
    group_probe_port: Option<u16>,
}

impl Default for XrayBridgeAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl XrayBridgeAllocator {
    pub fn new() -> Self {
        Self {
            listeners: Vec::new(),
            session_secret: uuid::Uuid::new_v4().simple().to_string(),
            next_id: 0,
            deterministic_next_port: None,
            group_probe_port: None,
        }
    }

    /// Deterministic allocator for unit tests that inspect compiled JSON without spawning processes.
    pub fn with_seed(secret: impl Into<String>, start_port: u16) -> Self {
        Self {
            listeners: Vec::new(),
            session_secret: secret.into(),
            next_id: 0,
            deterministic_next_port: Some(start_port.max(1024)),
            group_probe_port: None,
        }
    }

    /// Pin the loopback port used by the internal `group-probe-in` inbound so repeated compiles
    /// in the same process keep identical canonical JSON hashes.
    pub fn with_group_probe_port(mut self, port: u16) -> Self {
        if port >= 1024 {
            self.group_probe_port = Some(port);
        }
        self
    }

    pub fn group_probe_port(&self) -> Option<u16> {
        self.group_probe_port
    }

    pub fn secret(&self) -> &str {
        &self.session_secret
    }

    pub fn next_bridge_id(&mut self) -> usize {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn allocate_port(&mut self) -> Result<u16> {
        if let Some(ref mut port) = self.deterministic_next_port {
            let p = *port;
            *port = port.checked_add(1).ok_or_else(|| anyhow!("Port pool exhausted"))?;
            return Ok(p);
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .context("Failed to bind ephemeral loopback port for Xray bridge")?;
        let port = listener.local_addr()?.port();
        self.listeners.push(listener);
        Ok(port)
    }
}

/// Compiles a single `NodeIR` into an Xray v26-compliant outbound JSON object.
/// NEVER emits `tlsSettings.allowInsecure` (removed in Xray v26 -> fatal startup error).
pub fn compile_xray_outbound(
    node: &NodeIR,
    tag: &str,
    dialer_proxy: Option<&str>,
) -> Result<Value> {
    let mut obj = Map::new();
    obj.insert("tag".to_string(), json!(tag));

    match node.protocol {
        Protocol::Vless => {
            obj.insert("protocol".to_string(), json!("vless"));
            let mut user = Map::new();
            user.insert(
                "id".to_string(),
                json!(node
                    .uuid
                    .as_deref()
                    .unwrap_or("00000000-0000-0000-0000-000000000000")),
            );
            let enc = node
                .vless_encryption
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            user.insert("encryption".to_string(), json!(enc));
            if let Some(ref flow) = node.flow {
                let clean = flow.trim();
                if !clean.is_empty() {
                    user.insert("flow".to_string(), json!(clean));
                }
            }
            obj.insert(
                "settings".to_string(),
                json!({
                    "vnext": [{
                        "address": node.server,
                        "port": node.port,
                        "users": [Value::Object(user)]
                    }]
                }),
            );
        }
        Protocol::Vmess => {
            obj.insert("protocol".to_string(), json!("vmess"));
            let mut user = Map::new();
            user.insert(
                "id".to_string(),
                json!(node
                    .uuid
                    .as_deref()
                    .unwrap_or("00000000-0000-0000-0000-000000000000")),
            );
            user.insert(
                "security".to_string(),
                json!(node.security.as_deref().unwrap_or("auto")),
            );
            if let Some(aid) = node.alter_id {
                if aid > 0 {
                    user.insert("alterId".to_string(), json!(aid));
                }
            }
            obj.insert(
                "settings".to_string(),
                json!({
                    "vnext": [{
                        "address": node.server,
                        "port": node.port,
                        "users": [Value::Object(user)]
                    }]
                }),
            );
        }
        Protocol::Trojan => {
            obj.insert("protocol".to_string(), json!("trojan"));
            obj.insert(
                "settings".to_string(),
                json!({
                    "servers": [{
                        "address": node.server,
                        "port": node.port,
                        "password": node.password.as_deref().unwrap_or("")
                    }]
                }),
            );
        }
        Protocol::Shadowsocks => {
            obj.insert("protocol".to_string(), json!("shadowsocks"));
            obj.insert(
                "settings".to_string(),
                json!({
                    "servers": [{
                        "address": node.server,
                        "port": node.port,
                        "method": node.method.as_deref().unwrap_or("aes-256-gcm"),
                        "password": node.password.as_deref().unwrap_or("")
                    }]
                }),
            );
        }
        Protocol::Socks => {
            obj.insert("protocol".to_string(), json!("socks"));
            let mut srv = Map::new();
            srv.insert("address".to_string(), json!(node.server));
            srv.insert("port".to_string(), json!(node.port));
            if let Some(ref u) = node.username {
                if !u.is_empty() {
                    srv.insert(
                        "users".to_string(),
                        json!([{
                            "user": u,
                            "pass": node.password.as_deref().unwrap_or("")
                        }]),
                    );
                }
            }
            obj.insert(
                "settings".to_string(),
                json!({ "servers": [Value::Object(srv)] }),
            );
        }
        Protocol::Http => {
            obj.insert("protocol".to_string(), json!("http"));
            let mut srv = Map::new();
            srv.insert("address".to_string(), json!(node.server));
            srv.insert("port".to_string(), json!(node.port));
            if let Some(ref u) = node.username {
                if !u.is_empty() {
                    srv.insert(
                        "users".to_string(),
                        json!([{
                            "user": u,
                            "pass": node.password.as_deref().unwrap_or("")
                        }]),
                    );
                }
            }
            obj.insert(
                "settings".to_string(),
                json!({ "servers": [Value::Object(srv)] }),
            );
        }
        other => {
            bail!(
                "Protocol '{}' is not supported by the Xray sidecar outbound compiler",
                other.as_singbox_type()
            );
        }
    }

    let stream = compile_xray_stream_settings(node, dialer_proxy);
    obj.insert("streamSettings".to_string(), Value::Object(stream));
    Ok(Value::Object(obj))
}

fn compile_xray_stream_settings(node: &NodeIR, dialer_proxy: Option<&str>) -> Map<String, Value> {
    let mut ss = Map::new();

    if let Some(ref tr) = node.transport {
        let net_lower = tr.transport_type.trim().to_ascii_lowercase();
        match net_lower.as_str() {
            "xhttp" | "splithttp" => {
                ss.insert("network".to_string(), json!("xhttp"));
                let mut x_obj = Map::new();
                let path = tr
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/");
                x_obj.insert("path".to_string(), json!(path));
                let mode = tr
                    .mode
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("auto");
                x_obj.insert("mode".to_string(), json!(mode));
                if let Some(host) = tr.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    x_obj.insert("host".to_string(), json!(host));
                }
                if let Some(extra_raw) = tr.extra.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    if let Ok(parsed) = serde_json::from_str::<Value>(extra_raw) {
                        if parsed.is_object() {
                            x_obj.insert("extra".to_string(), parsed);
                        }
                    }
                }
                ss.insert("xhttpSettings".to_string(), Value::Object(x_obj));
            }
            "ws" | "websocket" => {
                ss.insert("network".to_string(), json!("ws"));
                let mut w_obj = Map::new();
                if let Some(ref path) = tr.path {
                    if !path.is_empty() {
                        w_obj.insert("path".to_string(), json!(path));
                    }
                }
                if let Some(ref host) = tr.host {
                    if !host.is_empty() {
                        w_obj.insert("host".to_string(), json!(host));
                    }
                }
                if !tr.headers.is_empty() {
                    w_obj.insert("headers".to_string(), json!(tr.headers));
                }
                ss.insert("wsSettings".to_string(), Value::Object(w_obj));
            }
            "grpc" => {
                ss.insert("network".to_string(), json!("grpc"));
                let mut g_obj = Map::new();
                if let Some(ref svc) = tr.service_name {
                    if !svc.is_empty() {
                        g_obj.insert("serviceName".to_string(), json!(svc));
                    }
                }
                ss.insert("grpcSettings".to_string(), Value::Object(g_obj));
            }
            "httpupgrade" => {
                ss.insert("network".to_string(), json!("httpupgrade"));
                let mut h_obj = Map::new();
                if let Some(ref path) = tr.path {
                    if !path.is_empty() {
                        h_obj.insert("path".to_string(), json!(path));
                    }
                }
                if let Some(ref host) = tr.host {
                    if !host.is_empty() {
                        h_obj.insert("host".to_string(), json!(host));
                    }
                }
                ss.insert("httpupgradeSettings".to_string(), Value::Object(h_obj));
            }
            _ => {
                ss.insert("network".to_string(), json!("raw"));
            }
        }
    } else {
        ss.insert("network".to_string(), json!("raw"));
    }

    if let Some(ref tls) = node.tls {
        if tls.enabled {
            let pbk = tls
                .reality_public_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(public_key) = pbk {
                ss.insert("security".to_string(), json!("reality"));
                let mut r_obj = Map::new();
                let sni = tls
                    .server_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&node.server);
                r_obj.insert("serverName".to_string(), json!(sni));
                let fp = tls
                    .fingerprint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("chrome");
                r_obj.insert("fingerprint".to_string(), json!(fp));
                r_obj.insert("publicKey".to_string(), json!(public_key));
                r_obj.insert(
                    "shortId".to_string(),
                    json!(tls.reality_short_id.as_deref().unwrap_or("")),
                );
                let spx = tls
                    .reality_spider_x
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/");
                r_obj.insert("spiderX".to_string(), json!(spx));
                ss.insert("realitySettings".to_string(), Value::Object(r_obj));
            } else {
                ss.insert("security".to_string(), json!("tls"));
                let mut t_obj = Map::new();
                let sni = tls
                    .server_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&node.server);
                t_obj.insert("serverName".to_string(), json!(sni));
                // IMPORTANT: Xray v26 removed `allowInsecure` (fatal startup error).
                // Use `pinnedPeerCertSha256` and `verifyPeerCertByName` instead.
                if !tls.alpn.is_empty() {
                    t_obj.insert("alpn".to_string(), json!(tls.alpn));
                }
                if let Some(fp) = tls
                    .fingerprint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    t_obj.insert("fingerprint".to_string(), json!(fp));
                }
                if let Some(ech) = tls
                    .ech_config_list
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    t_obj.insert("echConfigList".to_string(), json!(ech));
                }
                if let Some(pcs) = tls
                    .pinned_peer_cert_sha256
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    t_obj.insert("pinnedPeerCertSha256".to_string(), json!(pcs));
                }
                if let Some(vcn) = tls
                    .verify_peer_cert_by_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    t_obj.insert("verifyPeerCertByName".to_string(), json!(vcn));
                }
                ss.insert("tlsSettings".to_string(), Value::Object(t_obj));
            }
        } else {
            ss.insert("security".to_string(), json!("none"));
        }
    } else if node.protocol == Protocol::Trojan {
        ss.insert("security".to_string(), json!("tls"));
        ss.insert("tlsSettings".to_string(), json!({ "serverName": node.server }));
    } else {
        ss.insert("security".to_string(), json!("none"));
    }

    if let Some(dp) = dialer_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        ss.insert("sockopt".to_string(), json!({ "dialerProxy": dp }));
    }

    ss
}

/// Compiles an internal Xray reverse-relay SOCKS5 outbound targeting `sing-box`'s
/// `xray-front-relay` loopback inbound (`servers[0].users` format required by Xray v26).
pub fn compile_xray_reverse_relay_outbound(relay: &XrayReverseRelayOutbound) -> Value {
    json!({
        "tag": relay.tag,
        "protocol": "socks",
        "settings": {
            "servers": [{
                "address": "127.0.0.1",
                "port": relay.singbox_relay_port,
                "users": [{
                    "user": relay.auth_user,
                    "pass": relay.auth_pass
                }]
            }]
        }
    })
}

/// Builds a complete stateless loopback-only Xray v26 sidecar JSON config.
pub fn build_xray_sidecar_config(
    inbounds: &[XrayBridgeInbound],
    mut outbounds: Vec<Value>,
    dns_local_server: &str,
    dns_strategy: &str,
    log_level: &str,
) -> Value {
    let xray_log_level = match log_level.trim().to_ascii_lowercase().as_str() {
        "trace" | "debug" => "debug",
        "info" => "info",
        "warn" | "warning" => "warning",
        "error" | "fatal" => "error",
        "none" => "none",
        _ => "warning",
    };

    let xray_inbounds: Vec<Value> = inbounds
        .iter()
        .map(|ib| {
            json!({
                "tag": ib.inbound_tag,
                "listen": "127.0.0.1",
                "port": ib.listen_port,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": [{
                        "user": ib.auth_user,
                        "pass": ib.auth_pass
                    }],
                    "udp": true,
                    "ip": "127.0.0.1"
                }
            })
        })
        .collect();

    let routing_rules: Vec<Value> = inbounds
        .iter()
        .map(|ib| {
            json!({
                "type": "field",
                "inboundTag": [ib.inbound_tag],
                "outboundTag": ib.target_outbound_tag
            })
        })
        .collect();

    outbounds.push(json!({
        "tag": "direct",
        "protocol": "freedom"
    }));

    let dns_obj = build_xray_dns_config(dns_local_server, dns_strategy);

    json!({
        "log": {
            "loglevel": xray_log_level
        },
        "dns": dns_obj,
        "inbounds": xray_inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": routing_rules
        }
    })
}

fn build_xray_dns_config(dns_local_server: &str, dns_strategy: &str) -> Value {
    let query_strategy = match dns_strategy.trim().to_ascii_lowercase().as_str() {
        "ipv4_only" => "UseIPv4",
        "ipv6_only" => "UseIPv6",
        "prefer_ipv6" => "UseIPv6v4",
        "prefer_ipv4" => "UseIPv4v6",
        _ => "UseIP",
    };

    let spec = dns_local_server.trim();
    let mut servers: Vec<Value> = Vec::new();
    if !spec.is_empty() {
        if let Ok(parsed) = url::Url::parse(spec) {
            let scheme = parsed.scheme().to_ascii_lowercase();
            match scheme.as_str() {
                "https" => {
                    let host = parsed.host_str().unwrap_or("223.5.5.5");
                    let port_part = parsed.port().map(|p| format!(":{}", p)).unwrap_or_default();
                    let path = if parsed.path().is_empty() || parsed.path() == "/" {
                        "/dns-query"
                    } else {
                        parsed.path()
                    };
                    servers.push(json!(format!("https+local://{}{}{}", host, port_part, path)));
                }
                "tcp" => {
                    if let Some(host) = parsed.host_str() {
                        let port = parsed.port().unwrap_or(53);
                        servers.push(json!(format!("tcp+local://{}:{}", host, port)));
                    }
                }
                "udp" => {
                    if let Some(host) = parsed.host_str() {
                        if let Some(port) = parsed.port() {
                            servers.push(json!({ "address": host, "port": port }));
                        } else {
                            servers.push(json!(host));
                        }
                    }
                }
                _ => {
                    if let Some(host) = parsed.host_str() {
                        servers.push(json!(host));
                    }
                }
            }
        } else if spec.parse::<std::net::IpAddr>().is_ok() {
            servers.push(json!(spec));
        }
    }
    if servers.is_empty() {
        servers.push(json!("223.5.5.5"));
    }
    servers.push(json!("localhost"));

    json!({
        "servers": servers,
        "queryStrategy": query_strategy
    })
}

/// Runs `xray run -test -c <tmp.json>` to validate a candidate Xray sidecar config before activation.
pub fn preflight_check_xray(xray_path: &Path, config: &Value) -> Result<PreflightReport> {
    if !xray_path.is_file() {
        return Err(anyhow!(
            "xray binary not found at {}",
            xray_path.display()
        ));
    }
    if crate::core_manager::is_os_shutting_down() {
        anyhow::bail!("OS session is shutting down; skipping xray preflight check");
    }
    let tmp_dir =
        std::env::temp_dir().join(format!("bypax-xray-preflight-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)?;
    let cfg_path = tmp_dir.join("xray-candidate.json");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(config)?)?;

    let mut cmd = Command::new(xray_path);
    cmd.arg("run").arg("-test").arg("-c").arg(&cfg_path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let output = cmd.output().context("Failed to execute xray run -test")?;
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let combined = format!("{}\n{}", stdout, stderr);
    let deprecated_warnings: Vec<String> = combined
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("deprecated") || lower.contains("legacy")
        })
        .map(|l| l.trim().to_string())
        .collect();

    Ok(PreflightReport {
        ok: output.status.success(),
        exit_code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
        deprecated_warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{TlsConfig, TransportConfig};

    #[test]
    fn compile_xray_outbound_emits_xhttp_ech_and_never_allow_insecure() {
        let mut node = NodeIR::new(
            "n-xhttp",
            Protocol::Vless,
            "US XHTTP ECH",
            "edge.example.com",
            443,
            "Sub",
        );
        node.uuid = Some("11111111-1111-1111-1111-111111111111".to_string());
        node.vless_encryption = Some("mlkem768x25519plus.native.0rtt.test".to_string());
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some("cdn.example.com".to_string()),
            insecure: true, // MUST NEVER emit allowInsecure in Xray v26!
            alpn: vec!["h2".to_string()],
            fingerprint: Some("chrome".to_string()),
            ech_config_list: Some("cloudflare-ech.com+https://1.1.1.1/dns-query".to_string()),
            pinned_peer_cert_sha256: Some("abcd1234".to_string()),
            verify_peer_cert_by_name: Some("cdn.example.com".to_string()),
            ..Default::default()
        });
        node.transport = Some(TransportConfig {
            transport_type: "xhttp".to_string(),
            path: Some("/xhttp-path".to_string()),
            host: Some("cdn.example.com".to_string()),
            mode: Some("packet-up".to_string()),
            extra: Some(r#"{"scMaxEachPostBytes":1000000}"#.to_string()),
            ..Default::default()
        });

        let out = compile_xray_outbound(&node, "xr-out-0", Some("xr-front-0")).unwrap();
        assert_eq!(out["protocol"], "vless");
        assert_eq!(
            out["settings"]["vnext"][0]["users"][0]["encryption"],
            "mlkem768x25519plus.native.0rtt.test"
        );
        assert_eq!(out["streamSettings"]["network"], "xhttp");
        assert_eq!(out["streamSettings"]["xhttpSettings"]["path"], "/xhttp-path");
        assert_eq!(out["streamSettings"]["xhttpSettings"]["mode"], "packet-up");
        assert_eq!(
            out["streamSettings"]["xhttpSettings"]["extra"]["scMaxEachPostBytes"],
            1000000
        );
        let tls = out["streamSettings"]["tlsSettings"].as_object().unwrap();
        assert!(
            !tls.contains_key("allowInsecure"),
            "allowInsecure MUST NEVER be emitted for Xray v26"
        );
        assert_eq!(
            tls.get("echConfigList").and_then(Value::as_str),
            Some("cloudflare-ech.com+https://1.1.1.1/dns-query")
        );
        assert_eq!(
            tls.get("pinnedPeerCertSha256").and_then(Value::as_str),
            Some("abcd1234")
        );
        assert_eq!(
            tls.get("verifyPeerCertByName").and_then(Value::as_str),
            Some("cdn.example.com")
        );
        assert_eq!(out["streamSettings"]["sockopt"]["dialerProxy"], "xr-front-0");
    }

    #[test]
    fn build_xray_sidecar_config_uses_accounts_and_udp_true() {
        let ib = XrayBridgeInbound {
            inbound_tag: "xr-in-0".to_string(),
            listen_port: 41001,
            auth_user: "xb_0".to_string(),
            auth_pass: "secret".to_string(),
            target_outbound_tag: "xr-out-0".to_string(),
        };
        let relay = compile_xray_reverse_relay_outbound(&XrayReverseRelayOutbound {
            tag: "xr-front-0".to_string(),
            singbox_relay_port: 41002,
            auth_user: "xf_0".to_string(),
            auth_pass: "secret".to_string(),
        });
        assert_eq!(relay["settings"]["servers"][0]["users"][0]["user"], "xf_0");

        let cfg = build_xray_sidecar_config(&[ib], vec![relay], "223.5.5.5", "prefer_ipv4", "info");
        let inb = &cfg["inbounds"][0];
        assert_eq!(inb["listen"], "127.0.0.1");
        assert_eq!(inb["settings"]["auth"], "password");
        assert_eq!(inb["settings"]["accounts"][0]["user"], "xb_0");
        assert!(inb["settings"].get("users").is_none());
        assert_eq!(inb["settings"]["udp"], true);
        assert_eq!(inb["settings"]["ip"], "127.0.0.1");
        assert_eq!(cfg["routing"]["domainStrategy"], "AsIs");
        assert_eq!(cfg["routing"]["rules"][0]["inboundTag"][0], "xr-in-0");
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "xr-out-0");
    }
}
