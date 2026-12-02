use crate::model::{NodeIR, Protocol, TlsConfig, TransportConfig};
use crate::parser::{
    first_port_from_ranges, normalize_extra_json, normalize_hop_interval, normalize_port_ranges,
    normalize_vless_encryption, parse_bandwidth_mbps, ImportSummary,
};
use anyhow::{anyhow, Result};
use saphyr::{LoadableYamlNode, Yaml};
use std::collections::BTreeMap;
use uuid::Uuid;

pub fn parse_clash_yaml(raw: &str, default_group: &str) -> Result<ImportSummary> {
    let docs = Yaml::load_from_str(raw).map_err(|e| anyhow!("YAML parse error: {:?}", e))?;
    let mut nodes = Vec::new();
    let mut skipped = 0usize;
    let mut warnings = Vec::new();

    for doc in docs {
        let Some(proxies) = doc.as_mapping_get("proxies").and_then(|v| v.as_vec()) else {
            continue;
        };
        for p in proxies {
            match parse_clash_proxy(p, default_group) {
                Some(n) => nodes.push(n),
                None => {
                    skipped += 1;
                    warnings.push("Skipped unsupported Clash proxy entry".to_string());
                }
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

fn yaml_get<'a>(node: &'a Yaml<'a>, key: &str) -> Option<&'a Yaml<'a>> {
    node.as_mapping_get(key)
}

fn yaml_str<'a>(node: &'a Yaml<'a>, key: &str) -> Option<String> {
    match yaml_get(node, key)? {
        Yaml::Value(saphyr::Scalar::String(s)) => Some(s.to_string()),
        Yaml::Value(saphyr::Scalar::Integer(i)) => Some(i.to_string()),
        _ => None,
    }
}

fn yaml_u16(node: &Yaml<'_>, key: &str) -> Option<u16> {
    match yaml_get(node, key)? {
        Yaml::Value(saphyr::Scalar::Integer(i)) => u16::try_from(*i).ok(),
        Yaml::Value(saphyr::Scalar::String(s)) => s.parse::<u16>().ok(),
        _ => None,
    }
}

fn yaml_bool(node: &Yaml<'_>, key: &str) -> bool {
    match yaml_get(node, key) {
        Some(Yaml::Value(saphyr::Scalar::Boolean(b))) => *b,
        Some(Yaml::Value(saphyr::Scalar::Integer(i))) => *i != 0,
        Some(Yaml::Value(saphyr::Scalar::String(s))) => {
            s.eq_ignore_ascii_case("true") || s.trim() == "1"
        }
        _ => false,
    }
}

fn yaml_str_list(node: &Yaml<'_>, key: &str) -> Vec<String> {
    match yaml_get(node, key) {
        Some(Yaml::Sequence(seq)) => seq
            .iter()
            .filter_map(|item| match item {
                Yaml::Value(saphyr::Scalar::String(s)) => {
                    let t = s.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    }
                }
                Yaml::Value(saphyr::Scalar::Integer(i)) => Some(i.to_string()),
                _ => None,
            })
            .collect(),
        Some(Yaml::Value(saphyr::Scalar::String(s))) => s
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn yaml_to_json(node: &Yaml<'_>) -> Option<serde_json::Value> {
    match node {
        Yaml::Value(saphyr::Scalar::Null) => Some(serde_json::Value::Null),
        Yaml::Value(saphyr::Scalar::Boolean(b)) => Some(serde_json::Value::Bool(*b)),
        Yaml::Value(saphyr::Scalar::Integer(i)) => Some(serde_json::Value::Number((*i).into())),
        Yaml::Value(saphyr::Scalar::FloatingPoint(f)) => {
            serde_json::Number::from_f64(f.into_inner()).map(serde_json::Value::Number)
        }
        Yaml::Value(saphyr::Scalar::String(s)) => Some(serde_json::Value::String(s.to_string())),
        Yaml::Sequence(seq) => {
            let mut out = Vec::with_capacity(seq.len());
            for item in seq {
                if let Some(v) = yaml_to_json(item) {
                    out.push(v);
                }
            }
            Some(serde_json::Value::Array(out))
        }
        Yaml::Mapping(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let key = match k {
                    Yaml::Value(saphyr::Scalar::String(s)) => s.to_string(),
                    Yaml::Value(saphyr::Scalar::Integer(i)) => i.to_string(),
                    _ => continue,
                };
                if let Some(jv) = yaml_to_json(v) {
                    out.insert(key, jv);
                }
            }
            Some(serde_json::Value::Object(out))
        }
        _ => None,
    }
}

fn yaml_extra_json(node: &Yaml<'_>) -> Option<String> {
    match node {
        Yaml::Value(saphyr::Scalar::String(s)) => normalize_extra_json(s),
        Yaml::Mapping(_) => {
            let val = yaml_to_json(node)?;
            serde_json::to_string(&val).ok()
        }
        _ => None,
    }
}

fn parse_clash_proxy(p: &Yaml<'_>, group: &str) -> Option<NodeIR> {
    let ptype = yaml_str(p, "type")?.to_ascii_lowercase();
    let server = yaml_str(p, "server")?;

    let protocol = match ptype.as_str() {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "ss" | "shadowsocks" => Protocol::Shadowsocks,
        "hysteria2" | "hy2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        "anytls" => Protocol::Anytls,
        "wireguard" => Protocol::Wireguard,
        "http" | "https" => Protocol::Http,
        "socks5" | "socks" => Protocol::Socks,
        _ => return None,
    };

    let mut server_ports: Vec<String> = Vec::new();
    for entry in yaml_str_list(p, "ports") {
        for norm in normalize_port_ranges(&entry) {
            if !server_ports.contains(&norm) {
                server_ports.push(norm);
            }
        }
    }
    let port = yaml_u16(p, "port")
        .filter(|&pt| pt > 0)
        .or_else(|| first_port_from_ranges(&server_ports))?;
    let name = yaml_str(p, "name").unwrap_or_else(|| format!("{}:{}", server, port));

    let mut node = NodeIR::new(next_id(&ptype), protocol, name, &server, port, group);
    node.uuid = yaml_str(p, "uuid");
    node.username = yaml_str(p, "username");
    node.password = yaml_str(p, "password").or_else(|| {
        if protocol == Protocol::Hysteria2 {
            yaml_str(p, "auth")
        } else {
            None
        }
    });
    if protocol == Protocol::Socks {
        node.socks_version = Some("5".to_string());
    }
    if protocol == Protocol::Http {
        node.http_path = yaml_str(p, "path").filter(|s| !s.is_empty() && s != "/");
        if let Some(Yaml::Mapping(hm)) = yaml_get(p, "headers") {
            for (k, v) in hm {
                if let (
                    Yaml::Value(saphyr::Scalar::String(ks)),
                    Yaml::Value(saphyr::Scalar::String(vs)),
                ) = (k, v)
                {
                    if !ks.trim().is_empty() {
                        node.http_headers.insert(ks.to_string(), vs.to_string());
                    }
                }
            }
        }
    }
    node.method = yaml_str(p, "cipher").or_else(|| yaml_str(p, "method"));
    node.flow = yaml_str(p, "flow");
    if protocol == Protocol::Vless {
        node.vless_encryption = yaml_str(p, "encryption")
            .or_else(|| yaml_str(p, "vless-encryption"))
            .and_then(|s| normalize_vless_encryption(&s));
    }
    node.alter_id = yaml_u16(p, "alterId");
    node.congestion_control = yaml_str(p, "congestion-controller");
    if protocol == Protocol::Hysteria2 {
        node.obfs_type = yaml_str(p, "obfs")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
        node.obfs_password = yaml_str(p, "obfs-password").filter(|s| !s.is_empty());
        node.up_mbps = yaml_str(p, "up")
            .or_else(|| yaml_str(p, "up-mbps"))
            .and_then(|s| parse_bandwidth_mbps(&s));
        node.down_mbps = yaml_str(p, "down")
            .or_else(|| yaml_str(p, "down-mbps"))
            .and_then(|s| parse_bandwidth_mbps(&s));
        node.server_ports = server_ports;
        node.hop_interval = yaml_str(p, "hop-interval")
            .or_else(|| yaml_str(p, "hop_interval"))
            .and_then(|s| normalize_hop_interval(&s));
    }

    let ech_config_list = yaml_get(p, "ech-opts")
        .and_then(|o| {
            yaml_str(o, "config")
                .or_else(|| yaml_str(o, "config-list"))
                .or_else(|| yaml_str(o, "ech-config-list"))
        })
        .or_else(|| yaml_str(p, "ech"))
        .or_else(|| yaml_str(p, "ech-config-list"))
        .or_else(|| yaml_str(p, "echConfigList"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let reality_opts = yaml_get(p, "reality-opts");
    let reality_pub = reality_opts.and_then(|o| yaml_str(o, "public-key"));
    let reality_sid = reality_opts.and_then(|o| yaml_str(o, "short-id"));
    let reality_spx = reality_opts
        .and_then(|o| {
            yaml_str(o, "spider-x")
                .or_else(|| yaml_str(o, "spiderX"))
                .or_else(|| yaml_str(o, "spx"))
        })
        .or_else(|| yaml_str(p, "spx"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let pinned_peer_cert_sha256 = yaml_str(p, "pinned-peer-cert-sha256")
        .or_else(|| yaml_str(p, "pinned_peer_cert_sha256"))
        .or_else(|| yaml_str(p, "pcs"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let verify_peer_cert_by_name = yaml_str(p, "verify-peer-cert-by-name")
        .or_else(|| yaml_str(p, "verify_peer_cert_by_name"))
        .or_else(|| yaml_str(p, "vcn"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let tls_flag = yaml_bool(p, "tls")
        || ptype == "https"
        || reality_pub.is_some()
        || ech_config_list.is_some()
        || matches!(
            protocol,
            Protocol::Trojan | Protocol::Hysteria2 | Protocol::Tuic | Protocol::Anytls
        );
    if tls_flag {
        let sni = yaml_str(p, "sni")
            .or_else(|| yaml_str(p, "servername"))
            .unwrap_or_else(|| server.clone());
        node.tls = Some(TlsConfig {
            enabled: true,
            server_name: Some(sni),
            insecure: yaml_bool(p, "skip-cert-verify"),
            alpn: yaml_str_list(p, "alpn"),
            fingerprint: yaml_str(p, "client-fingerprint"),
            reality_public_key: reality_pub,
            reality_short_id: reality_sid,
            reality_spider_x: reality_spx,
            ech_config_list,
            pinned_peer_cert_sha256,
            verify_peer_cert_by_name,
        });
    }

    if let Some(net) = yaml_str(p, "network") {
        if net.eq_ignore_ascii_case("xhttp") || net.eq_ignore_ascii_case("splithttp") {
            let x_opts = yaml_get(p, "xhttp-opts").or_else(|| yaml_get(p, "splithttp-opts"));
            let path = x_opts
                .and_then(|o| yaml_str(o, "path"))
                .or_else(|| yaml_str(p, "path"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| Some("/".to_string()));
            let host = x_opts
                .and_then(|o| yaml_str(o, "host"))
                .or_else(|| yaml_str(p, "host"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let mode = x_opts
                .and_then(|o| yaml_str(o, "mode"))
                .or_else(|| yaml_str(p, "mode"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let extra = x_opts
                .and_then(|o| yaml_get(o, "extra"))
                .or_else(|| yaml_get(p, "extra"))
                .and_then(yaml_extra_json);
            node.transport = Some(TransportConfig {
                transport_type: "xhttp".to_string(),
                path,
                host,
                service_name: None,
                headers: BTreeMap::new(),
                mode,
                extra,
            });
        } else if net.eq_ignore_ascii_case("ws") {
            let mut headers = BTreeMap::new();
            let ws_opts = yaml_get(p, "ws-opts");
            let path = ws_opts
                .and_then(|o| yaml_str(o, "path"))
                .or_else(|| Some("/".to_string()));
            if let Some(host) = ws_opts
                .and_then(|o| yaml_get(o, "headers"))
                .and_then(|h| yaml_str(h, "Host"))
            {
                headers.insert("Host".to_string(), host);
            }
            node.transport = Some(TransportConfig {
                transport_type: "ws".to_string(),
                path,
                host: headers.get("Host").cloned(),
                service_name: None,
                headers,
                mode: None,
                extra: None,
            });
        } else if net.eq_ignore_ascii_case("grpc") {
            node.transport = Some(TransportConfig {
                transport_type: "grpc".to_string(),
                path: None,
                host: None,
                service_name: yaml_get(p, "grpc-opts")
                    .and_then(|o| yaml_str(o, "grpc-service-name")),
                headers: BTreeMap::new(),
                mode: None,
                extra: None,
            });
        } else if net.eq_ignore_ascii_case("httpupgrade") {
            let hu_opts = yaml_get(p, "httpupgrade-opts");
            node.transport = Some(TransportConfig {
                transport_type: "httpupgrade".to_string(),
                path: hu_opts
                    .and_then(|o| yaml_str(o, "path"))
                    .or_else(|| Some("/".to_string())),
                host: hu_opts.and_then(|o| yaml_str(o, "host")),
                service_name: None,
                headers: BTreeMap::new(),
                mode: None,
                extra: None,
            });
        }
    }

    if protocol == Protocol::Wireguard {
        node.wg_private_key = yaml_str(p, "private-key");
        node.wg_peer_public_key = yaml_str(p, "public-key");
        if let Some(ip) = yaml_str(p, "ip") {
            node.wg_local_address = vec![if ip.contains('/') { ip } else { format!("{}/32", ip) }];
        } else {
            node.wg_local_address = vec!["10.0.0.2/32".to_string()];
        }
    }

    Some(node)
}
