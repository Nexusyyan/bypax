use base64::Engine;
use bypax_core::model::{AppSettings, InboundPort, NodeIR, OutboundGroup};
use serde_json::{json, Value};
use std::collections::HashMap;

fn region_code_to_flag(code: &str) -> String {
    let upper = code.trim().to_ascii_uppercase();
    let iso = match upper.as_str() {
        "UK" => "GB",
        s if s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()) => s,
        _ => return String::new(),
    };
    let mut out = String::new();
    for b in iso.bytes() {
        let cp = 0x1F1E6u32 + (b - b'A') as u32;
        if let Some(ch) = char::from_u32(cp) {
            out.push(ch);
        }
    }
    out
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn resolve_port_region(
    port: &InboundPort,
    group_map: &HashMap<&str, &OutboundGroup>,
    node_map: &HashMap<&str, &NodeIR>,
) -> String {
    if port.target.trim() == "direct" {
        return "CN".to_string();
    }
    if let Some(gid) = port.target.trim().strip_prefix("group:") {
        if let Some(g) = group_map.get(gid) {
            if let Some(ref reg) = g.region {
                if !reg.trim().is_empty() {
                    return reg.trim().to_ascii_uppercase();
                }
            }
            for m in &g.members {
                let clean = m.trim().strip_prefix("node:").unwrap_or(m.trim());
                if let Some(n) = node_map.get(clean) {
                    if !n.region.is_empty() && n.region != "OTHER" {
                        return n.region.clone();
                    }
                }
            }
        }
    }
    let clean = port.target.trim().strip_prefix("node:").unwrap_or(port.target.trim());
    if let Some(n) = node_map.get(clean) {
        if !n.region.is_empty() && n.region != "OTHER" {
            return n.region.clone();
        }
    }
    bypax_core::model::infer_region(&port.note, "")
}

fn resolve_port_creds<'a>(
    port: &'a InboundPort,
    settings: &'a AppSettings,
) -> Option<(&'a str, &'a str)> {
    match (
        port.username.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        port.password.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(pw)) => Some((u, pw)),
        _ if settings.router.port_auth_enabled => match (
            settings
                .router
                .port_auth_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            settings
                .router
                .port_auth_password
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            (Some(u), Some(pw)) => Some((u, pw)),
            _ => None,
        },
        _ => None,
    }
}

fn build_port_remark(
    port: &InboundPort,
    region: &str,
) -> String {
    let flag = region_code_to_flag(region);
    let base_label = if !port.note.trim().is_empty() {
        port.note.trim().to_string()
    } else if let Some(ref m) = port.machine_id {
        match port.lane.as_deref() {
            Some("cdn") => format!("Router {} CDN", m),
            Some("direct") => format!("Router {} Direct", m),
            _ => format!("Router {}", m),
        }
    } else {
        format!("Router Port {}", port.port)
    };
    if !flag.is_empty() && !base_label.starts_with(&flag) {
        format!("{} {}", flag, base_label)
    } else {
        base_label
    }
}

/// Renders an exportable client subscription for all enabled `export_to_clients` ports on the router.
/// Formats supported: `"uri"` (plain newline URIs), `"base64"` (standard Bypax/V2Ray subscription),
/// or `"singbox"` (JSON outbounds array).
pub fn render_client_subscription(
    ports: &[InboundPort],
    groups: &[OutboundGroup],
    nodes: &[NodeIR],
    settings: &AppSettings,
    host_override: Option<&str>,
    format: &str,
) -> String {
    let host = host_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let h = settings.router.export_host.trim();
            if h.is_empty() {
                "router.local"
            } else {
                h
            }
        });

    let group_map: HashMap<&str, &OutboundGroup> =
        groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let node_map: HashMap<&str, &NodeIR> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let mut exportable: Vec<&InboundPort> = ports
        .iter()
        .filter(|p| p.enabled && p.export_to_clients && p.port > 0)
        .collect();
    exportable.sort_by_key(|p| p.port);

    if format.eq_ignore_ascii_case("singbox") {
        let mut obs: Vec<Value> = Vec::with_capacity(exportable.len());
        for p in exportable {
            let region = resolve_port_region(p, &group_map, &node_map);
            let remark = build_port_remark(p, &region);
            let is_http = p.protocol.eq_ignore_ascii_case("http");
            let mut obj = serde_json::Map::new();
            obj.insert(
                "type".to_string(),
                json!(if is_http { "http" } else { "socks" }),
            );
            obj.insert("tag".to_string(), json!(remark));
            obj.insert("server".to_string(), json!(host));
            obj.insert("server_port".to_string(), json!(p.port));
            if !is_http {
                obj.insert("version".to_string(), json!("5"));
            }
            if let Some((u, pw)) = resolve_port_creds(p, settings) {
                obj.insert("username".to_string(), json!(u));
                obj.insert("password".to_string(), json!(pw));
            }
            obs.push(Value::Object(obj));
        }
        return serde_json::to_string_pretty(&json!({ "outbounds": obs }))
            .unwrap_or_else(|_| "{\"outbounds\":[]}".to_string());
    }

    let mut lines: Vec<String> = Vec::with_capacity(exportable.len());
    for p in exportable {
        let region = resolve_port_region(p, &group_map, &node_map);
        let remark = build_port_remark(p, &region);
        let scheme = if p.protocol.eq_ignore_ascii_case("http") {
            "http"
        } else {
            "socks5"
        };
        let host_fmt = if host.contains(':') && !host.starts_with('[') {
            format!("[{}]", host)
        } else {
            host.to_string()
        };
        let auth_part = match resolve_port_creds(p, settings) {
            Some((u, pw)) => format!(
                "{}:{}@",
                percent_encode_component(u),
                percent_encode_component(pw)
            ),
            None => String::new(),
        };
        let fragment = percent_encode_component(&remark);
        lines.push(format!(
            "{}://{}{}:{}#{}",
            scheme, auth_part, host_fmt, p.port, fragment
        ));
    }

    let plain = lines.join("\n");
    if format.eq_ignore_ascii_case("uri") || format.eq_ignore_ascii_case("plain") {
        plain
    } else {
        base64::engine::general_purpose::STANDARD.encode(plain.as_bytes())
    }
}

pub fn build_subscription_url(host: &str, web_port: u16, sub_token: &str, format: &str) -> String {
    let clean_host = if host.trim().is_empty() {
        "router.local"
    } else {
        host.trim()
    };
    let host_fmt = if clean_host.contains(':') && !clean_host.starts_with('[') {
        format!("[{}]", clean_host)
    } else {
        clean_host.to_string()
    };
    format!(
        "http://{}:{}/api/v1/export/subscription?token={}&format={}",
        host_fmt,
        web_port,
        percent_encode_component(sub_token),
        percent_encode_component(format)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use bypax_core::model::{OutboundGroupKind, RouterSettings};

    #[test]
    fn exports_uri_base64_and_singbox_with_unified_auth_and_flags() {
        let groups = vec![OutboundGroup {
            id: "edge-au-direct".to_string(),
            name: "edge-au Direct".to_string(),
            kind: OutboundGroupKind::AutoSelector,
            members: Vec::new(),
            default_member: None,
            machine_id: Some("edge-au".to_string()),
            lane: Some("direct".to_string()),
            region: Some("AU".to_string()),
            urltest_url: None,
            interval: None,
            tolerance: None,
            auto_failback: true,
            managed_by: None,
        }];
        let ports = vec![
            InboundPort {
                id: "p-10801".to_string(),
                port: 10801,
                note: "Router edge-au Direct".to_string(),
                note_en: "Router edge-au Direct".to_string(),
                target: "group:edge-au-direct".to_string(),
                enabled: true,
                allow_lan: true,
                export_to_clients: true,
                ..Default::default()
            },
            InboundPort {
                id: "p-10808".to_string(),
                port: 10808,
                note: "Router Home Direct".to_string(),
                note_en: "Router Home Direct".to_string(),
                target: "direct".to_string(),
                enabled: true,
                allow_lan: true,
                export_to_clients: true,
                ..Default::default()
            },
            InboundPort {
                id: "p-hidden".to_string(),
                port: 10999,
                note: "Hidden".to_string(),
                note_en: "Hidden".to_string(),
                target: "direct".to_string(),
                enabled: true,
                allow_lan: false,
                export_to_clients: false,
                ..Default::default()
            },
        ];
        let settings = AppSettings {
            router: RouterSettings {
                enabled: true,
                export_host: "198.51.100.1".to_string(),
                port_auth_enabled: true,
                port_auth_username: Some("mac".to_string()),
                port_auth_password: Some("sec+ret".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let uri_out = render_client_subscription(&ports, &groups, &[], &settings, None, "uri");
        let lines: Vec<&str> = uri_out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("socks5://mac:sec%2Bret@198.51.100.1:10801#"));
        assert!(lines[1].starts_with("socks5://mac:sec%2Bret@198.51.100.1:10808#"));

        let b64_out = render_client_subscription(&ports, &groups, &[], &settings, None, "base64");
        let decoded = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(b64_out.as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, uri_out);

        let sb_out = render_client_subscription(&ports, &groups, &[], &settings, None, "singbox");
        let v: Value = serde_json::from_str(&sb_out).unwrap();
        assert_eq!(v["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(v["outbounds"][0]["username"], "mac");
        assert_eq!(v["outbounds"][0]["password"], "sec+ret");

        // Verify empty export_host falls back cleanly to neutral "router.local".
        let mut empty_host_settings = settings.clone();
        empty_host_settings.router.export_host = String::new();
        let fallback_out =
            render_client_subscription(&ports, &groups, &[], &empty_host_settings, None, "uri");
        assert!(fallback_out.contains("@router.local:10801#"));
        let fallback_url = build_subscription_url("", 8880, "tok", "base64");
        assert!(fallback_url.starts_with("http://router.local:8880/"));
    }
}
