use crate::model::{NodeIR, Protocol, TlsConfig, TransportConfig};
use crate::parser::{
    first_port_from_ranges, normalize_extra_json, normalize_hop_interval, normalize_port_ranges,
    normalize_vless_encryption, parse_bandwidth_mbps, ImportSummary,
};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;
use uuid::Uuid;

pub fn parse_singbox_json(raw: &str, default_group: &str) -> Result<ImportSummary> {
    let root: Value = serde_json::from_str(raw)?;
    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    let mut warnings = Vec::new();

    if let Some(arr) = root.as_array() {
        for item in arr {
            match parse_outbound_obj(item, default_group) {
                Some(n) => nodes.push(n),
                None => skipped += 1,
            }
        }
    } else if let Some(obj) = root.as_object() {
        if let Some(outbounds) = obj.get("outbounds").and_then(|v| v.as_array()) {
            for item in outbounds {
                match parse_outbound_obj(item, default_group) {
                    Some(n) => nodes.push(n),
                    None => skipped += 1,
                }
            }
        }
        if let Some(endpoints) = obj.get("endpoints").and_then(|v| v.as_array()) {
            for item in endpoints {
                match parse_endpoint_obj(item, default_group) {
                    Some(n) => nodes.push(n),
                    None => skipped += 1,
                }
            }
        }
        if nodes.is_empty() && (obj.get("type").is_some() || obj.get("protocol").is_some()) {
            if let Some(n) = parse_outbound_obj(&root, default_group)
                .or_else(|| parse_endpoint_obj(&root, default_group))
            {
                nodes.push(n);
            } else {
                warnings.push("Single JSON object is not a supported proxy outbound".to_string());
            }
        }
    }

    Ok(ImportSummary {
        nodes,
        skipped,
        warnings,
    })
}

fn next_id(prefix: &str) -> String {
    let raw = Uuid::new_v4().simple().to_string();
    format!("n-{}-{}", prefix, &raw[..8])
}

fn extract_json_extra(v: Option<&Value>) -> Option<String> {
    let val = v?;
    match val {
        Value::String(s) => normalize_extra_json(s),
        Value::Object(_) => serde_json::to_string(val).ok(),
        _ => None,
    }
}

fn parse_tls_obj(v: &Value) -> Option<TlsConfig> {
    let tls = v.get("tls")?.as_object()?;
    let enabled = tls.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false);
    if !enabled {
        return None;
    }
    let alpn = tls
        .get("alpn")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.as_str().map(|t| t.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let fp = tls
        .get("utls")
        .and_then(|u| u.get("fingerprint"))
        .and_then(|s| s.as_str())
        .or_else(|| tls.get("fingerprint").and_then(|s| s.as_str()))
        .map(|s| s.to_string());
    let reality = tls.get("reality");
    let reality_spider_x = reality
        .and_then(|r| r.get("spider_x").or_else(|| r.get("spiderX")).or_else(|| r.get("spx")))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let ech_config_list = tls
        .get("ech_config_list")
        .or_else(|| tls.get("echConfigList"))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let ech = tls.get("ech")?;
            if let Some(s) = ech.as_str() {
                let t = s.trim();
                return (!t.is_empty()).then(|| t.to_string());
            }
            let obj = ech.as_object()?;
            if let Some(s) = obj
                .get("config_list")
                .or_else(|| obj.get("ech_config_list"))
                .or_else(|| obj.get("echConfigList"))
                .and_then(|v| v.as_str())
            {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
            if let Some(cfg) = obj.get("config") {
                if let Some(s) = cfg.as_str() {
                    let t = s.trim();
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                } else if let Some(arr) = cfg.as_array() {
                    let joined: Vec<&str> = arr
                        .iter()
                        .filter_map(|x| x.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !joined.is_empty() {
                        return Some(joined.join("\n"));
                    }
                }
            }
            None
        });
    let pinned_peer_cert_sha256 = tls
        .get("pinned_peer_cert_sha256")
        .or_else(|| tls.get("pinnedPeerCertSha256"))
        .or_else(|| tls.get("pcs"))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let verify_peer_cert_by_name = tls
        .get("verify_peer_cert_by_name")
        .or_else(|| tls.get("verifyPeerCertByName"))
        .or_else(|| tls.get("vcn"))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some(TlsConfig {
        enabled: true,
        server_name: tls.get("server_name").and_then(|s| s.as_str()).map(|s| s.to_string()),
        insecure: tls.get("insecure").and_then(|b| b.as_bool()).unwrap_or(false),
        alpn,
        fingerprint: fp,
        reality_public_key: reality
            .and_then(|r| r.get("public_key"))
            .and_then(|s| s.as_str())
            .map(|s| s.to_string()),
        reality_short_id: reality
            .and_then(|r| r.get("short_id"))
            .and_then(|s| s.as_str())
            .map(|s| s.to_string()),
        reality_spider_x,
        ech_config_list,
        pinned_peer_cert_sha256,
        verify_peer_cert_by_name,
    })
}

fn parse_transport_obj(v: &Value) -> Option<TransportConfig> {
    let tr = v.get("transport")?.as_object()?;
    let raw_t = tr.get("type")?.as_str()?;
    let t_lower = raw_t.trim().to_ascii_lowercase();
    let t = if t_lower == "splithttp" || t_lower == "xhttp" {
        "xhttp".to_string()
    } else {
        raw_t.to_string()
    };
    let mut headers = BTreeMap::new();
    if let Some(hm) = tr.get("headers").and_then(|h| h.as_object()) {
        for (k, val) in hm {
            if let Some(s) = val.as_str() {
                headers.insert(k.clone(), s.to_string());
            }
        }
    }
    let path = tr
        .get("path")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| if t == "xhttp" { Some("/".to_string()) } else { None });
    Some(TransportConfig {
        transport_type: t,
        path,
        host: tr
            .get("host")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        service_name: tr
            .get("service_name")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string()),
        headers,
        mode: tr
            .get("mode")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        extra: extract_json_extra(tr.get("extra")),
    })
}

fn parse_xray_outbound_obj(item: &Value, group: &str) -> Option<NodeIR> {
    let proto_raw = item.get("protocol")?.as_str()?.trim().to_ascii_lowercase();
    let protocol = match proto_raw.as_str() {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "shadowsocks" => Protocol::Shadowsocks,
        "socks" => Protocol::Socks,
        "http" => Protocol::Http,
        _ => return None,
    };
    let settings = item.get("settings")?.as_object()?;
    let (server, port, uuid, password, flow, vless_enc, security, alter_id, method) =
        match protocol {
            Protocol::Vless | Protocol::Vmess => {
                let vnext = settings.get("vnext")?.as_array()?.first()?.as_object()?;
                let srv = vnext.get("address")?.as_str()?.to_string();
                let pt = u16::try_from(vnext.get("port")?.as_u64()?).ok()?;
                let user = vnext.get("users")?.as_array()?.first()?.as_object()?;
                let id = user.get("id").and_then(|v| v.as_str()).map(str::to_string);
                let fl = user
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let enc = if protocol == Protocol::Vless {
                    user.get("encryption")
                        .and_then(|v| v.as_str())
                        .and_then(normalize_vless_encryption)
                } else {
                    None
                };
                let scy = if protocol == Protocol::Vmess {
                    user.get("security")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                } else {
                    None
                };
                let aid = user
                    .get("alterId")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u16::try_from(n).ok());
                (srv, pt, id, None, fl, enc, scy, aid, None)
            }
            Protocol::Trojan | Protocol::Shadowsocks => {
                let srv_obj = settings.get("servers")?.as_array()?.first()?.as_object()?;
                let srv = srv_obj.get("address")?.as_str()?.to_string();
                let pt = u16::try_from(srv_obj.get("port")?.as_u64()?).ok()?;
                let pw = srv_obj
                    .get("password")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let meth = srv_obj
                    .get("method")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                (srv, pt, None, pw, None, None, None, None, meth)
            }
            Protocol::Socks | Protocol::Http => {
                let srv_obj = settings.get("servers")?.as_array()?.first()?.as_object()?;
                let srv = srv_obj.get("address")?.as_str()?.to_string();
                let pt = u16::try_from(srv_obj.get("port")?.as_u64()?).ok()?;
                (srv, pt, None, None, None, None, None, None, None)
            }
            _ => return None,
        };
    if port == 0 {
        return None;
    }
    let remark = item
        .get("tag")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}:{}", server, port));
    let mut node = NodeIR::new(next_id(&proto_raw), protocol, remark, &server, port, group);
    node.uuid = uuid;
    node.password = password;
    node.flow = flow;
    node.vless_encryption = vless_enc;
    node.security = security;
    node.alter_id = alter_id;
    node.method = method;

    if let Some(ss) = item.get("streamSettings").and_then(|v| v.as_object()) {
        let net = ss
            .get("network")
            .and_then(|v| v.as_str())
            .unwrap_or("raw")
            .to_ascii_lowercase();
        match net.as_str() {
            "xhttp" | "splithttp" => {
                let x = ss
                    .get("xhttpSettings")
                    .or_else(|| ss.get("splithttpSettings"))
                    .and_then(|v| v.as_object());
                node.transport = Some(TransportConfig {
                    transport_type: "xhttp".to_string(),
                    path: x
                        .and_then(|o| o.get("path"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| Some("/".to_string())),
                    host: x
                        .and_then(|o| o.get("host"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    service_name: None,
                    headers: BTreeMap::new(),
                    mode: x
                        .and_then(|o| o.get("mode"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    extra: extract_json_extra(x.and_then(|o| o.get("extra"))),
                });
            }
            "ws" => {
                let w = ss.get("wsSettings").and_then(|v| v.as_object());
                let mut headers = BTreeMap::new();
                if let Some(hm) = w.and_then(|o| o.get("headers")).and_then(|v| v.as_object()) {
                    for (k, v) in hm {
                        if let Some(s) = v.as_str() {
                            headers.insert(k.clone(), s.to_string());
                        }
                    }
                }
                let host = w
                    .and_then(|o| o.get("host"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| headers.get("Host").cloned());
                node.transport = Some(TransportConfig {
                    transport_type: "ws".to_string(),
                    path: w
                        .and_then(|o| o.get("path"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .or_else(|| Some("/".to_string())),
                    host,
                    service_name: None,
                    headers,
                    mode: None,
                    extra: None,
                });
            }
            "grpc" => {
                let g = ss.get("grpcSettings").and_then(|v| v.as_object());
                node.transport = Some(TransportConfig {
                    transport_type: "grpc".to_string(),
                    path: None,
                    host: None,
                    service_name: g
                        .and_then(|o| o.get("serviceName"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    headers: BTreeMap::new(),
                    mode: None,
                    extra: None,
                });
            }
            "httpupgrade" => {
                let h = ss.get("httpupgradeSettings").and_then(|v| v.as_object());
                node.transport = Some(TransportConfig {
                    transport_type: "httpupgrade".to_string(),
                    path: h
                        .and_then(|o| o.get("path"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .or_else(|| Some("/".to_string())),
                    host: h
                        .and_then(|o| o.get("host"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    service_name: None,
                    headers: BTreeMap::new(),
                    mode: None,
                    extra: None,
                });
            }
            _ => {}
        }

        let sec = ss
            .get("security")
            .and_then(|v| v.as_str())
            .unwrap_or("none")
            .to_ascii_lowercase();
        if sec == "tls" {
            let t = ss.get("tlsSettings").and_then(|v| v.as_object());
            let alpn = t
                .and_then(|o| o.get("alpn"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            node.tls = Some(TlsConfig {
                enabled: true,
                server_name: t
                    .and_then(|o| o.get("serverName"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| Some(server.clone())),
                insecure: t
                    .and_then(|o| o.get("allowInsecure"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                alpn,
                fingerprint: t
                    .and_then(|o| o.get("fingerprint"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                reality_public_key: None,
                reality_short_id: None,
                reality_spider_x: None,
                ech_config_list: t
                    .and_then(|o| o.get("echConfigList"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                pinned_peer_cert_sha256: t
                    .and_then(|o| o.get("pinnedPeerCertSha256"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                verify_peer_cert_by_name: t
                    .and_then(|o| o.get("verifyPeerCertByName"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            });
        } else if sec == "reality" {
            let r = ss.get("realitySettings").and_then(|v| v.as_object());
            node.tls = Some(TlsConfig {
                enabled: true,
                server_name: r
                    .and_then(|o| o.get("serverName"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| Some(server.clone())),
                insecure: false,
                alpn: Vec::new(),
                fingerprint: r
                    .and_then(|o| o.get("fingerprint"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| Some("chrome".to_string())),
                reality_public_key: r
                    .and_then(|o| o.get("publicKey"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                reality_short_id: r
                    .and_then(|o| o.get("shortId"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                reality_spider_x: r
                    .and_then(|o| o.get("spiderX"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                ech_config_list: None,
                pinned_peer_cert_sha256: None,
                verify_peer_cert_by_name: None,
            });
        }
    }
    Some(node)
}

fn parse_outbound_obj(item: &Value, group: &str) -> Option<NodeIR> {
    let Some(p_type) = item.get("type").and_then(|v| v.as_str()) else {
        return parse_xray_outbound_obj(item, group);
    };
    let p_type_lower = p_type.to_ascii_lowercase();
    let protocol = match p_type_lower.as_str() {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "shadowsocks" => Protocol::Shadowsocks,
        "hysteria2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        "anytls" => Protocol::Anytls,
        "wireguard" => Protocol::Wireguard,
        "http" | "https" => Protocol::Http,
        "socks" => Protocol::Socks,
        _ => return None,
    };

    let server = item.get("server")?.as_str()?.to_string();
    let mut server_ports: Vec<String> = Vec::new();
    if let Some(raw_ports) = item.get("server_ports") {
        match raw_ports {
            Value::Array(arr) => {
                for entry in arr {
                    if let Some(s) = entry.as_str() {
                        for norm in normalize_port_ranges(s) {
                            if !server_ports.contains(&norm) {
                                server_ports.push(norm);
                            }
                        }
                    } else if let Some(n) = entry.as_u64().and_then(|v| u16::try_from(v).ok()) {
                        if n > 0 {
                            let norm = format!("{}:{}", n, n);
                            if !server_ports.contains(&norm) {
                                server_ports.push(norm);
                            }
                        }
                    }
                }
            }
            Value::String(s) => {
                server_ports = normalize_port_ranges(s);
            }
            _ => {}
        }
    }
    let port = item
        .get("server_port")
        .and_then(|v| {
            v.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u16>().ok()))
        })
        .filter(|&p| p > 0)
        .or_else(|| first_port_from_ranges(&server_ports))?;
    let remark = item
        .get("tag")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}:{}", server, port));

    let mut node = NodeIR::new(next_id(p_type), protocol, remark, server, port, group);
    node.uuid = item.get("uuid").and_then(|s| s.as_str()).map(|s| s.to_string());
    node.username = item
        .get("username")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    node.password = item
        .get("password")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    node.socks_version = item
        .get("version")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    node.method = item.get("method").and_then(|s| s.as_str()).map(|s| s.to_string());
    node.flow = item.get("flow").and_then(|s| s.as_str()).map(|s| s.to_string());
    if protocol == Protocol::Vless {
        node.vless_encryption = item
            .get("encryption")
            .or_else(|| item.get("vless_encryption"))
            .or_else(|| item.get("vlessEncryption"))
            .and_then(|s| s.as_str())
            .and_then(normalize_vless_encryption);
    }
    node.security = item
        .get("security")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    node.alter_id = item.get("alter_id").and_then(|n| n.as_u64()).map(|n| n as u16);
    node.congestion_control = item
        .get("congestion_control")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    node.up_mbps = item.get("up_mbps").and_then(parse_json_mbps);
    node.down_mbps = item.get("down_mbps").and_then(parse_json_mbps);
    if let Some(obfs) = item.get("obfs").and_then(|v| v.as_object()) {
        node.obfs_type = obfs
            .get("type")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            .map(|s| s.to_string());
        node.obfs_password = obfs
            .get("password")
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
    }
    node.server_ports = server_ports;
    node.hop_interval = item.get("hop_interval").and_then(|v| match v {
        Value::String(s) => normalize_hop_interval(s),
        Value::Number(n) => n.as_u64().and_then(|s| normalize_hop_interval(&s.to_string())),
        _ => None,
    });
    node.tls = parse_tls_obj(item);
    if p_type_lower == "https" && node.tls.is_none() {
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some(node.server.clone()),
            ..Default::default()
        });
    }
    if protocol == Protocol::Http {
        node.http_path = item
            .get("path")
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty() && *s != "/")
            .map(|s| s.to_string());
        if let Some(hm) = item.get("headers").and_then(|h| h.as_object()) {
            for (k, val) in hm {
                if let Some(s) = val.as_str() {
                    if !k.trim().is_empty() {
                        node.http_headers.insert(k.clone(), s.to_string());
                    }
                }
            }
        }
    }
    node.transport = parse_transport_obj(item);
    Some(node)
}

fn parse_json_mbps(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()).filter(|&x| x > 0),
        Value::String(s) => parse_bandwidth_mbps(s),
        _ => None,
    }
}

fn parse_endpoint_obj(item: &Value, group: &str) -> Option<NodeIR> {
    if item.get("type")?.as_str()? != "wireguard" {
        return None;
    }
    let peer = item.get("peers")?.as_array()?.first()?;
    let server = peer.get("address")?.as_str()?.to_string();
    let port = peer.get("port")?.as_u64().unwrap_or(51820) as u16;
    let remark = item
        .get("tag")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("wg-{}:{}", server, port));
    let mut node = NodeIR::new(next_id("wg"), Protocol::Wireguard, remark, server, port, group);
    node.wg_private_key = item
        .get("private_key")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    node.wg_peer_public_key = peer
        .get("public_key")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    node.wg_local_address = item
        .get("address")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_else(|| vec!["10.0.0.2/32".to_string()]);
    Some(node)
}
