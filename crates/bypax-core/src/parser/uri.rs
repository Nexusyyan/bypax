use crate::model::{NodeIR, Protocol, TlsConfig, TransportConfig};
use crate::parser::{
    first_port_from_ranges, normalize_extra_json, normalize_hop_interval, normalize_port_ranges,
    normalize_vless_encryption, parse_bandwidth_mbps, ImportSummary,
};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use url::Url;
use uuid::Uuid;

pub fn try_decode_base64_text(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 4 {
        return None;
    }
    let engines = [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD];
    for engine in engines {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect()
}

fn parse_query_str(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        let trimmed = pair.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (k, v) = match trimmed.split_once('=') {
            Some((k, v)) => (k, v),
            None => (trimmed, ""),
        };
        let key = percent_decode(k).to_ascii_lowercase();
        if !key.is_empty() {
            map.insert(key, percent_decode(v));
        }
    }
    map
}

fn clean_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn next_node_id(prefix: &str) -> String {
    let raw = Uuid::new_v4().simple().to_string();
    format!("n-{}-{}", prefix, &raw[..8])
}

fn build_transport(params: &HashMap<String, String>) -> Option<TransportConfig> {
    let net_type = params
        .get("type")
        .or_else(|| params.get("net"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match net_type.as_str() {
        "xhttp" | "splithttp" => Some(TransportConfig {
            transport_type: "xhttp".to_string(),
            path: params
                .get("path")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| Some("/".to_string())),
            host: params
                .get("host")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            service_name: None,
            headers: BTreeMap::new(),
            mode: params
                .get("mode")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            extra: params.get("extra").and_then(|s| normalize_extra_json(s)),
        }),
        "ws" | "websocket" => {
            let mut headers = BTreeMap::new();
            if let Some(host) = params.get("host").filter(|s| !s.is_empty()) {
                headers.insert("Host".to_string(), host.clone());
            }
            Some(TransportConfig {
                transport_type: "ws".to_string(),
                path: params.get("path").cloned().or_else(|| Some("/".to_string())),
                host: params.get("host").cloned(),
                service_name: None,
                headers,
                mode: None,
                extra: None,
            })
        }
        "grpc" => Some(TransportConfig {
            transport_type: "grpc".to_string(),
            path: None,
            host: None,
            service_name: params
                .get("servicename")
                .or_else(|| params.get("service_name"))
                .or_else(|| params.get("path"))
                .cloned(),
            headers: BTreeMap::new(),
            mode: None,
            extra: None,
        }),
        "httpupgrade" => Some(TransportConfig {
            transport_type: "httpupgrade".to_string(),
            path: params.get("path").cloned().or_else(|| Some("/".to_string())),
            host: params.get("host").cloned(),
            service_name: None,
            headers: BTreeMap::new(),
            mode: None,
            extra: None,
        }),
        _ => None,
    }
}

fn build_tls(params: &HashMap<String, String>, server: &str, force_tls: bool) -> Option<TlsConfig> {
    let sec = params
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let tls_flag = params
        .get("tls")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let ech_config_list = params
        .get("ech")
        .or_else(|| params.get("echconfiglist"))
        .or_else(|| params.get("ech_config_list"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let is_reality = sec == "reality" || params.contains_key("pbk");
    let is_tls = force_tls || sec == "tls" || tls_flag || is_reality || ech_config_list.is_some();
    if !is_tls {
        return None;
    }

    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| server.to_string());

    let insecure = params
        .get("insecure")
        .or_else(|| params.get("allowinsecure"))
        .or_else(|| params.get("skip-cert-verify"))
        .or_else(|| params.get("skip_cert_verify"))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let alpn = params
        .get("alpn")
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let fp = params
        .get("fp")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| if is_reality { Some("chrome".to_string()) } else { None });

    let reality_spider_x = params
        .get("spx")
        .or_else(|| params.get("spiderx"))
        .or_else(|| params.get("spider_x"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let pinned_peer_cert_sha256 = params
        .get("pcs")
        .or_else(|| params.get("pinnedpeercertsha256"))
        .or_else(|| params.get("pinned_peer_cert_sha256"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let verify_peer_cert_by_name = params
        .get("vcn")
        .or_else(|| params.get("verifypeercertbyname"))
        .or_else(|| params.get("verify_peer_cert_by_name"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Some(TlsConfig {
        enabled: true,
        server_name: Some(sni),
        insecure,
        alpn,
        fingerprint: fp,
        reality_public_key: params.get("pbk").filter(|s| !s.is_empty()).cloned(),
        reality_short_id: params.get("sid").cloned(),
        reality_spider_x,
        ech_config_list,
        pinned_peer_cert_sha256,
        verify_peer_cert_by_name,
    })
}

pub fn parse_uri_batch(raw: &str, default_group: &str) -> ImportSummary {
    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    let mut warnings = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_single_uri(trimmed, default_group) {
            Ok(node) => nodes.push(node),
            Err(err) => {
                skipped += 1;
                warnings.push(format!("Skipped line: {}", err));
            }
        }
    }

    ImportSummary {
        nodes,
        skipped,
        warnings,
    }
}

pub fn parse_single_uri(uri: &str, default_group: &str) -> Result<NodeIR> {
    let lower = uri.to_ascii_lowercase();
    if lower.starts_with("vless://") {
        parse_vless(uri, default_group)
    } else if lower.starts_with("vmess://") {
        parse_vmess(uri, default_group)
    } else if lower.starts_with("trojan://") {
        parse_trojan(uri, default_group)
    } else if lower.starts_with("ss://") {
        parse_shadowsocks(uri, default_group)
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        parse_hysteria2(uri, default_group)
    } else if lower.starts_with("tuic://") {
        parse_tuic(uri, default_group)
    } else if lower.starts_with("anytls://") {
        parse_anytls(uri, default_group)
    } else if lower.starts_with("wg://") || lower.starts_with("wireguard://") {
        parse_wireguard(uri, default_group)
    } else if lower.starts_with("http://") || lower.starts_with("https://") {
        parse_http_proxy(uri, default_group)
    } else if lower.starts_with("socks://")
        || lower.starts_with("socks5://")
        || lower.starts_with("socks5h://")
        || lower.starts_with("socks4://")
        || lower.starts_with("socks4a://")
    {
        parse_socks_proxy(uri, default_group)
    } else if !uri.contains("://") {
        parse_bare_http_proxy(uri, default_group)
    } else {
        Err(anyhow!("Unsupported URI scheme"))
    }
}

fn parse_vless(uri: &str, group: &str) -> Result<NodeIR> {
    let url = Url::parse(uri).context("Invalid VLESS URI")?;
    let server = clean_host(url.host_str().ok_or_else(|| anyhow!("VLESS missing host"))?);
    let port = url.port().unwrap_or(443);
    let uuid = percent_decode(url.username());
    if uuid.is_empty() {
        return Err(anyhow!("VLESS missing UUID"));
    }
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", server, port));
    let params = query_map(&url);

    let mut node = NodeIR::new(next_node_id("vless"), Protocol::Vless, remark, &server, port, group);
    node.uuid = Some(uuid);
    node.flow = params.get("flow").filter(|s| !s.is_empty()).cloned();
    node.vless_encryption = params
        .get("encryption")
        .and_then(|s| normalize_vless_encryption(s));
    node.tls = build_tls(&params, &server, false);
    node.transport = build_transport(&params);
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}

fn parse_vmess(uri: &str, group: &str) -> Result<NodeIR> {
    let b64 = uri
        .strip_prefix("vmess://")
        .or_else(|| uri.strip_prefix("VMESS://"))
        .ok_or_else(|| anyhow!("Invalid VMess prefix"))?;
    let json_text = try_decode_base64_text(b64).ok_or_else(|| anyhow!("Invalid VMess base64"))?;
    let v: Value = serde_json::from_str(&json_text).context("Invalid VMess JSON")?;

    let server = v["add"]
        .as_str()
        .ok_or_else(|| anyhow!("VMess missing add"))?
        .to_string();
    let port = match &v["port"] {
        Value::Number(n) => n.as_u64().unwrap_or(443) as u16,
        Value::String(s) => s.parse::<u16>().unwrap_or(443),
        _ => 443,
    };
    let uuid = v["id"]
        .as_str()
        .ok_or_else(|| anyhow!("VMess missing id"))?
        .to_string();
    let remark = v["ps"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}:{}", server, port));

    let mut node = NodeIR::new(next_node_id("vmess"), Protocol::Vmess, remark, &server, port, group);
    node.uuid = Some(uuid);
    node.alter_id = Some(match &v["aid"] {
        Value::Number(n) => n.as_u64().unwrap_or(0) as u16,
        Value::String(s) => s.parse::<u16>().unwrap_or(0),
        _ => 0,
    });
    node.security = v["scy"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or_else(|| Some("auto".to_string()));

    let mut params = HashMap::new();
    if let Some(net) = v["net"].as_str() {
        params.insert("type".to_string(), net.to_string());
    }
    if let Some(host) = v["host"].as_str() {
        params.insert("host".to_string(), host.to_string());
    }
    if let Some(path) = v["path"].as_str() {
        params.insert("path".to_string(), path.to_string());
    }
    if let Some(sni) = v["sni"].as_str().filter(|s| !s.is_empty()) {
        params.insert("sni".to_string(), sni.to_string());
    }
    if let Some(mode) = v["mode"].as_str().filter(|s| !s.is_empty()) {
        params.insert("mode".to_string(), mode.to_string());
    }
    if let Some(extra) = v.get("extra") {
        if let Some(s) = extra.as_str() {
            params.insert("extra".to_string(), s.to_string());
        } else if extra.is_object() {
            if let Ok(compact) = serde_json::to_string(extra) {
                params.insert("extra".to_string(), compact);
            }
        }
    }
    if let Some(fp) = v["fp"].as_str().filter(|s| !s.is_empty()) {
        params.insert("fp".to_string(), fp.to_string());
    }
    if let Some(alpn) = v["alpn"].as_str().filter(|s| !s.is_empty()) {
        params.insert("alpn".to_string(), alpn.to_string());
    }
    if let Some(ech) = v["ech"].as_str().filter(|s| !s.is_empty()) {
        params.insert("ech".to_string(), ech.to_string());
    }
    if let Some(pcs) = v["pcs"].as_str().filter(|s| !s.is_empty()) {
        params.insert("pcs".to_string(), pcs.to_string());
    }
    if let Some(vcn) = v["vcn"].as_str().filter(|s| !s.is_empty()) {
        params.insert("vcn".to_string(), vcn.to_string());
    }
    if v["tls"].as_str().map(|s| s.eq_ignore_ascii_case("tls")).unwrap_or(false) {
        params.insert("security".to_string(), "tls".to_string());
    }

    node.tls = build_tls(&params, &server, false);
    node.transport = build_transport(&params);
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}

fn parse_trojan(uri: &str, group: &str) -> Result<NodeIR> {
    let url = Url::parse(uri).context("Invalid Trojan URI")?;
    let server = clean_host(url.host_str().ok_or_else(|| anyhow!("Trojan missing host"))?);
    let port = url.port().unwrap_or(443);
    let password = percent_decode(url.username());
    if password.is_empty() {
        return Err(anyhow!("Trojan missing password"));
    }
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", server, port));
    let params = query_map(&url);

    let mut node = NodeIR::new(next_node_id("trojan"), Protocol::Trojan, remark, &server, port, group);
    node.password = Some(password);
    node.tls = build_tls(&params, &server, true);
    node.transport = build_transport(&params);
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}

fn parse_shadowsocks(uri: &str, group: &str) -> Result<NodeIR> {
    let rest = uri
        .strip_prefix("ss://")
        .or_else(|| uri.strip_prefix("SS://"))
        .ok_or_else(|| anyhow!("Invalid SS prefix"))?;

    let (body, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(percent_decode(f))),
        None => (rest, None),
    };
    let (main_part, _query) = match body.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (body, None),
    };

    let (method, password, server, port) = if let Some((userinfo, hostport)) = main_part.split_once('@') {
        let decoded_user = if userinfo.contains(':') {
            percent_decode(userinfo)
        } else {
            try_decode_base64_text(userinfo).ok_or_else(|| anyhow!("Invalid SS SIP002 userinfo"))?
        };
        let (m, p) = decoded_user
            .split_once(':')
            .ok_or_else(|| anyhow!("Invalid SS method:password"))?;
        let (h, pt) = split_host_port(hostport)?;
        (m.to_string(), p.to_string(), h, pt)
    } else {
        let decoded = try_decode_base64_text(main_part).ok_or_else(|| anyhow!("Invalid legacy SS base64"))?;
        let (mp, hp) = decoded
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("Invalid legacy SS format"))?;
        let (m, p) = mp
            .split_once(':')
            .ok_or_else(|| anyhow!("Invalid legacy SS method:password"))?;
        let (h, pt) = split_host_port(hp)?;
        (m.to_string(), p.to_string(), h, pt)
    };

    let remark = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", server, port));
    let mut node = NodeIR::new(next_node_id("ss"), Protocol::Shadowsocks, remark, server, port, group);
    node.method = Some(method);
    node.password = Some(password);
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}

fn split_host_port(hp: &str) -> Result<(String, u16)> {
    let cleaned = hp.trim_end_matches('/');
    if let Some(rest) = cleaned.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| anyhow!("Invalid IPv6 host:port"))?;
        let port = port_part.parse::<u16>().context("Invalid port")?;
        return Ok((host.to_string(), port));
    }
    let (host, port_part) = cleaned
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("Missing port in host:port"))?;
    let port = port_part.parse::<u16>().context("Invalid port")?;
    Ok((host.to_string(), port))
}

fn extract_inline_hy2_port_range(normalized: &str) -> (String, Vec<String>) {
    let Some(rest) = normalized.strip_prefix("hysteria2://") else {
        return (normalized.to_string(), Vec::new());
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let suffix = &rest[auth_end..];
    let (userinfo_prefix, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (format!("{}@", u), hp),
        None => (String::new(), authority),
    };
    let (host_part, port_part) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let Some((ipv6, port_str)) = after_bracket.split_once("]:") else {
            return (normalized.to_string(), Vec::new());
        };
        (format!("[{}]", ipv6), port_str)
    } else {
        let Some((h, port_str)) = hostport.rsplit_once(':') else {
            return (normalized.to_string(), Vec::new());
        };
        (h.to_string(), port_str)
    };
    if !port_part.contains('-') && !port_part.contains(',') {
        return (normalized.to_string(), Vec::new());
    }
    let ranges = normalize_port_ranges(port_part);
    let Some(first_port) = first_port_from_ranges(&ranges) else {
        return (normalized.to_string(), Vec::new());
    };
    let rewritten = format!(
        "hysteria2://{}{}:{}{}",
        userinfo_prefix, host_part, first_port, suffix
    );
    (rewritten, ranges)
}

fn parse_hysteria2(uri: &str, group: &str) -> Result<NodeIR> {
    let normalized = if uri.to_ascii_lowercase().starts_with("hy2://") {
        format!("hysteria2://{}", &uri[6..])
    } else {
        uri.to_string()
    };
    let (parseable, inline_ports) = extract_inline_hy2_port_range(&normalized);
    let url = Url::parse(&parseable).context("Invalid Hysteria2 URI")?;
    let server = clean_host(url.host_str().ok_or_else(|| anyhow!("Hysteria2 missing host"))?);
    let user = percent_decode(url.username());
    let password = match url.password() {
        Some(pass) => format!("{}:{}", user, percent_decode(pass)),
        None => user,
    };
    let params = query_map(&url);

    let mut server_ports = inline_ports;
    if let Some(mport) = params.get("mport").or_else(|| params.get("ports")) {
        for norm in normalize_port_ranges(mport) {
            if !server_ports.contains(&norm) {
                server_ports.push(norm);
            }
        }
    }
    let port = url
        .port()
        .or_else(|| first_port_from_ranges(&server_ports))
        .unwrap_or(443);
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", server, port));

    let mut node = NodeIR::new(next_node_id("hy2"), Protocol::Hysteria2, remark, &server, port, group);
    node.password = Some(password);
    node.obfs_type = params
        .get("obfs")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
    node.obfs_password = params
        .get("obfs-password")
        .or_else(|| params.get("obfs_password"))
        .filter(|s| !s.is_empty())
        .cloned();
    node.up_mbps = params
        .get("upmbps")
        .or_else(|| params.get("up"))
        .and_then(|s| parse_bandwidth_mbps(s));
    node.down_mbps = params
        .get("downmbps")
        .or_else(|| params.get("down"))
        .and_then(|s| parse_bandwidth_mbps(s));
    node.server_ports = server_ports;
    node.hop_interval = params
        .get("hop-interval")
        .or_else(|| params.get("hop_interval"))
        .and_then(|s| normalize_hop_interval(s));
    node.tls = build_tls(&params, &server, true);
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}

fn parse_tuic(uri: &str, group: &str) -> Result<NodeIR> {
    let url = Url::parse(uri).context("Invalid TUIC URI")?;
    let server = clean_host(url.host_str().ok_or_else(|| anyhow!("TUIC missing host"))?);
    let port = url.port().unwrap_or(443);
    let uuid = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", server, port));
    let params = query_map(&url);

    let mut node = NodeIR::new(next_node_id("tuic"), Protocol::Tuic, remark, &server, port, group);
    node.uuid = Some(uuid);
    node.password = Some(password);
    node.congestion_control = params
        .get("congestion_control")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| Some("bbr".to_string()));
    let mut tls = build_tls(&params, &server, true).unwrap_or_default();
    if tls.alpn.is_empty() {
        tls.alpn.push("h3".to_string());
    }
    node.tls = Some(tls);
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}

fn parse_anytls(uri: &str, group: &str) -> Result<NodeIR> {
    let url = Url::parse(uri).context("Invalid AnyTLS URI")?;
    let server = clean_host(url.host_str().ok_or_else(|| anyhow!("AnyTLS missing host"))?);
    let port = url.port().unwrap_or(443);
    let password = percent_decode(url.username());
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", server, port));
    let params = query_map(&url);

    let mut node = NodeIR::new(next_node_id("anytls"), Protocol::Anytls, remark, &server, port, group);
    node.password = Some(password);
    node.tls = build_tls(&params, &server, true);
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}

fn parse_wireguard(uri: &str, group: &str) -> Result<NodeIR> {
    let normalized = if uri.to_ascii_lowercase().starts_with("wg://") {
        format!("wireguard://{}", &uri[5..])
    } else {
        uri.to_string()
    };
    let url = Url::parse(&normalized).context("Invalid WireGuard URI")?;
    let server = clean_host(url.host_str().ok_or_else(|| anyhow!("WireGuard missing host"))?);
    let port = url.port().unwrap_or(51820);
    let private_key = percent_decode(url.username());
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", server, port));
    let params = query_map(&url);

    let mut node = NodeIR::new(next_node_id("wg"), Protocol::Wireguard, remark, &server, port, group);
    node.wg_private_key = if private_key.is_empty() {
        params.get("privatekey").or_else(|| params.get("private_key")).cloned()
    } else {
        Some(private_key)
    };
    node.wg_peer_public_key = params
        .get("publickey")
        .or_else(|| params.get("public_key"))
        .or_else(|| params.get("peer_public_key"))
        .cloned();
    node.wg_preshared_key = params
        .get("presharedkey")
        .or_else(|| params.get("pre_shared_key"))
        .cloned();
    node.wg_local_address = params
        .get("address")
        .map(|a| {
            a.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["10.0.0.2/32".to_string()]);
    node.wg_mtu = params.get("mtu").and_then(|s| s.parse::<u16>().ok());
    node.wg_reserved = params.get("reserved").map(|r| {
        r.split(',')
            .filter_map(|n| n.trim().parse::<u8>().ok())
            .collect()
    });
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}

struct ParsedProxyAuthority {
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    path: Option<String>,
}

fn is_valid_host_token(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || h.chars().any(|c| c.is_whitespace() || c == '/' || c == '@') {
        return false;
    }
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    h.contains('.')
        && !h.starts_with('.')
        && !h.ends_with('.')
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

fn is_strict_bare_proxy_host(host: &str) -> bool {
    let h = host.trim();
    if h.eq_ignore_ascii_case("localhost") || h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if !is_valid_host_token(h) {
        return false;
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    let tld = parts.last().copied().unwrap_or_default();
    tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
}

fn looks_like_hostport_segment(seg: &str) -> bool {
    if let Some(rest) = seg.strip_prefix('[') {
        return rest
            .split_once("]:")
            .and_then(|(h, p)| {
                if h.parse::<std::net::Ipv6Addr>().is_ok() {
                    p.parse::<u16>().ok().filter(|&n| n > 0)
                } else {
                    None
                }
            })
            .is_some();
    }
    if let Some((h, p)) = seg.rsplit_once(':') {
        return is_valid_host_token(h) && p.parse::<u16>().ok().filter(|&n| n > 0).is_some();
    }
    false
}

fn split_userinfo_and_target(body: &str) -> (Option<&str>, &str) {
    if let Some((left, right)) = body.rsplit_once('@') {
        if right.is_empty() {
            return (None, body);
        }
        if let Some((before_slash, _)) = left.split_once('/') {
            if looks_like_hostport_segment(before_slash) {
                return (None, body);
            }
        }
        return (Some(left), right);
    }
    (None, body)
}

fn parse_userinfo_pair(raw_ui: &str) -> (Option<String>, Option<String>) {
    if let Some((raw_u, raw_p)) = raw_ui.split_once(':') {
        let user = percent_decode(raw_u);
        let pass = percent_decode(raw_p);
        return (
            if user.is_empty() { None } else { Some(user) },
            if pass.is_empty() { None } else { Some(pass) },
        );
    }
    let decoded_ui = percent_decode(raw_ui);
    if let Some(b64_decoded) = try_decode_base64_text(&decoded_ui) {
        if let Some((u, p)) = b64_decoded.split_once(':') {
            return (
                if u.is_empty() {
                    None
                } else {
                    Some(u.to_string())
                },
                if p.is_empty() {
                    None
                } else {
                    Some(p.to_string())
                },
            );
        }
    }
    if decoded_ui.is_empty() {
        (None, None)
    } else {
        (Some(decoded_ui), None)
    }
}

fn parse_proxy_authority(body: &str, default_port: u16, allow_base64: bool) -> Result<ParsedProxyAuthority> {
    let clean_body = body.trim();
    if clean_body.is_empty() {
        return Err(anyhow!("Proxy URI missing host"));
    }

    if allow_base64 && !clean_body.contains('@') && !clean_body.contains(':') {
        if let Some(decoded) = try_decode_base64_text(clean_body) {
            let d = decoded.trim();
            if (d.contains(':') || d.contains('@')) && !d.chars().any(|c| c.is_control()) {
                return parse_proxy_authority(d, default_port, false);
            }
        }
    }

    let (raw_userinfo, target_and_path) = split_userinfo_and_target(clean_body);
    let (hostport_raw, path_opt) = match target_and_path.split_once('/') {
        Some((hp, rest)) => {
            let trimmed_rest = rest.trim();
            let p = if trimmed_rest.is_empty() {
                None
            } else {
                Some(format!("/{}", trimmed_rest))
            };
            (hp.trim(), p)
        }
        None => (target_and_path.trim(), None),
    };

    if hostport_raw.is_empty() {
        return Err(anyhow!("Proxy URI missing host"));
    }

    let (mut username, mut password) = match raw_userinfo {
        Some(ui) => parse_userinfo_pair(ui),
        None => (None, None),
    };

    let (server, port) = if let Some(after_open) = hostport_raw.strip_prefix('[') {
        if let Some((ipv6, port_str)) = after_open.split_once("]:") {
            let p = if port_str.is_empty() {
                default_port
            } else {
                port_str
                    .parse::<u16>()
                    .context("Invalid IPv6 proxy port")?
            };
            (clean_host(ipv6), p)
        } else if let Some(ipv6) = after_open.strip_suffix(']') {
            (clean_host(ipv6), default_port)
        } else {
            return Err(anyhow!("Invalid IPv6 proxy host"));
        }
    } else if raw_userinfo.is_none() && hostport_raw.matches(':').count() >= 3 {
        let mut parts = hostport_raw.splitn(4, ':');
        let h = parts.next().unwrap_or_default().trim();
        let p_str = parts.next().unwrap_or_default().trim();
        let u = parts.next().unwrap_or_default();
        let pw = parts.next().unwrap_or_default();
        if is_valid_host_token(h) {
            if let Ok(p) = p_str.parse::<u16>() {
                if p > 0 {
                    let dec_u = percent_decode(u);
                    let dec_pw = percent_decode(pw);
                    if !dec_u.is_empty() {
                        username = Some(dec_u);
                    }
                    if !dec_pw.is_empty() {
                        password = Some(dec_pw);
                    }
                    (clean_host(h), p)
                } else {
                    return Err(anyhow!("Invalid proxy port 0"));
                }
            } else if hostport_raw.parse::<std::net::Ipv6Addr>().is_ok() {
                (clean_host(hostport_raw), default_port)
            } else {
                return Err(anyhow!("Invalid proxy host:port:user:pass"));
            }
        } else if hostport_raw.parse::<std::net::Ipv6Addr>().is_ok() {
            (clean_host(hostport_raw), default_port)
        } else {
            return Err(anyhow!("Invalid proxy host"));
        }
    } else if let Some((h, p_str)) = hostport_raw.rsplit_once(':') {
        if h.contains(':') {
            if hostport_raw.parse::<std::net::Ipv6Addr>().is_ok() {
                (clean_host(hostport_raw), default_port)
            } else {
                return Err(anyhow!("Invalid IPv6 proxy address"));
            }
        } else {
            let p = if p_str.is_empty() {
                default_port
            } else {
                p_str.parse::<u16>().context("Invalid proxy port")?
            };
            (clean_host(h), p)
        }
    } else {
        (clean_host(hostport_raw), default_port)
    };

    if server.is_empty() || server.chars().any(|c| c.is_whitespace()) {
        return Err(anyhow!("Proxy URI missing valid host"));
    }
    if port == 0 {
        return Err(anyhow!("Proxy URI missing valid port"));
    }

    Ok(ParsedProxyAuthority {
        server,
        port,
        username,
        password,
        path: path_opt,
    })
}

fn parse_http_proxy(uri: &str, group: &str) -> Result<NodeIR> {
    let lower = uri.to_ascii_lowercase();
    let (scheme_len, is_https) = if lower.starts_with("https://") {
        (8, true)
    } else if lower.starts_with("http://") {
        (7, false)
    } else {
        return Err(anyhow!("Invalid HTTP(S) proxy scheme"));
    };

    let rest = &uri[scheme_len..];
    let (before_frag, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(percent_decode(f))),
        None => (rest, None),
    };
    let (body, params) = match before_frag.split_once('?') {
        Some((b, q)) => (b, parse_query_str(q)),
        None => (before_frag, HashMap::new()),
    };

    let default_port = if is_https { 443 } else { 8080 };
    let parsed = parse_proxy_authority(body, default_port, true)
        .context("Invalid HTTP(S) proxy URI")?;

    let remark = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", parsed.server, parsed.port));

    let mut node = NodeIR::new(
        next_node_id("http"),
        Protocol::Http,
        remark,
        &parsed.server,
        parsed.port,
        group,
    );
    node.username = parsed.username;
    node.password = parsed.password;
    let query_path = params
        .get("path")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "/");
    node.http_path = query_path.or(parsed.path);
    node.tls = build_tls(&params, &parsed.server, is_https);
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}

fn parse_bare_http_proxy(raw: &str, group: &str) -> Result<NodeIR> {
    let (body, frag) = match raw.split_once('#') {
        Some((b, f)) => (b.trim(), Some(percent_decode(f.trim()))),
        None => (raw.trim(), None),
    };
    if body.is_empty()
        || body.contains(char::is_whitespace)
        || !body.contains(':')
        || body.contains('?')
    {
        return Err(anyhow!("Unsupported URI scheme"));
    }
    let parsed = parse_proxy_authority(body, 0, false)
        .map_err(|_| anyhow!("Unsupported URI scheme"))?;
    if parsed.path.is_some() || !is_strict_bare_proxy_host(&parsed.server) {
        return Err(anyhow!("Unsupported URI scheme"));
    }
    let remark = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", parsed.server, parsed.port));
    let mut node = NodeIR::new(
        next_node_id("http"),
        Protocol::Http,
        remark,
        &parsed.server,
        parsed.port,
        group,
    );
    node.username = parsed.username;
    node.password = parsed.password;
    node.raw_uri = Some(raw.to_string());
    Ok(node)
}

fn parse_socks_proxy(uri: &str, group: &str) -> Result<NodeIR> {
    let lower = uri.to_ascii_lowercase();
    let (scheme_len, default_ver) = if lower.starts_with("socks5h://") {
        (10, "5")
    } else if lower.starts_with("socks5://") {
        (9, "5")
    } else if lower.starts_with("socks4a://") {
        (10, "4a")
    } else if lower.starts_with("socks4://") {
        (9, "4")
    } else {
        (8, "5")
    };

    let rest = &uri[scheme_len..];
    let (before_frag, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(percent_decode(f))),
        None => (rest, None),
    };
    let (body, _params) = match before_frag.split_once('?') {
        Some((b, q)) => (b, parse_query_str(q)),
        None => (before_frag, HashMap::new()),
    };

    let parsed = parse_proxy_authority(body, 1080, true)
        .context("Invalid SOCKS proxy URI")?;

    let remark = frag
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{}:{}", parsed.server, parsed.port));

    let mut node = NodeIR::new(
        next_node_id("socks"),
        Protocol::Socks,
        remark,
        &parsed.server,
        parsed.port,
        group,
    );
    node.socks_version = Some(default_ver.to_string());
    node.username = parsed.username;
    node.password = parsed.password;
    node.raw_uri = Some(uri.to_string());
    Ok(node)
}
