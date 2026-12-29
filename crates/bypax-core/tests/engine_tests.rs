use anyhow::Result;
use bypax_core::compiler::{CompileInput, CompilePlatform, SingBox114Compiler};
use bypax_core::control::ControlClient;
use bypax_core::model::{
    AppProxyRule, AppSettings, DomainOverride, DomainOverrideAction, InboundPort, LatencyResult,
    NetworkSnapshot, NodeIR, Protocol, ProxyChain, RouteMode, SimpleRoutingRule, TlsConfig,
    TransportConfig,
};
use bypax_core::netguard::{NetGuard, SystemNetworkAdapter};
use bypax_core::parser::parse_payload;
use bypax_core::rule_cache::RuleCache;
use bypax_core::storage::{default_simple_rules, DataPaths, Store};
use bypax_core::supervisor::{CoreSupervisor, LogRing};
use bypax_core::tester::batch_real_delay;
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn find_test_singbox() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("BYPAX_TEST_SINGBOX") {
        let p = PathBuf::from(env_path);
        if p.exists() {
            return Some(p);
        }
    }
    let bin = if cfg!(windows) { "sing-box.exe" } else { "sing-box" };
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(bin);
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    None
}

fn build_all_8_protocol_nodes() -> Vec<NodeIR> {
    let mut vless = NodeIR::new(
        "n-vless",
        Protocol::Vless,
        "JP-Tokyo-01 Reality",
        "jp1.example.com",
        443,
        "VPS",
    );
    vless.uuid = Some("11111111-1111-1111-1111-111111111111".to_string());
    vless.flow = Some("xtls-rprx-vision".to_string());
    vless.tls = Some(TlsConfig {
        enabled: true,
        server_name: Some("www.microsoft.com".to_string()),
        insecure: false,
        alpn: Vec::new(),
        fingerprint: Some("chrome".to_string()),
        reality_public_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
        reality_short_id: Some("abcd".to_string()),
        ..Default::default()
    });

    let mut vmess = NodeIR::new(
        "n-vmess",
        Protocol::Vmess,
        "TW-Taipei-01",
        "tw1.example.com",
        8080,
        "Sub",
    );
    vmess.uuid = Some("22222222-2222-2222-2222-222222222222".to_string());
    vmess.security = Some("auto".to_string());
    vmess.alter_id = Some(0);
    vmess.transport = Some(TransportConfig {
        transport_type: "ws".to_string(),
        path: Some("/ws".to_string()),
        host: Some("tw1.example.com".to_string()),
        service_name: None,
        headers: BTreeMap::from([("Host".to_string(), "tw1.example.com".to_string())]),
        ..Default::default()
    });

    let mut trojan = NodeIR::new(
        "n-trojan",
        Protocol::Trojan,
        "UK-London-01",
        "uk1.example.com",
        443,
        "VPS",
    );
    trojan.password = Some("secret-trojan".to_string());
    trojan.tls = Some(TlsConfig {
        enabled: true,
        server_name: Some("uk1.example.com".to_string()),
        ..Default::default()
    });

    let mut ss = NodeIR::new(
        "n-ss",
        Protocol::Shadowsocks,
        "HK-IPLC-01",
        "hk1.example.com",
        10443,
        "Sub",
    );
    ss.method = Some("2022-blake3-aes-128-gcm".to_string());
    ss.password = Some("AAAAAAAAAAAAAAAAAAAAAA==".to_string());

    let mut hy2 = NodeIR::new(
        "n-hy2",
        Protocol::Hysteria2,
        "US-LA-Residential-01",
        "us1.example.com",
        8443,
        "US",
    );
    hy2.password = Some("secret-hy2".to_string());
    hy2.tls = Some(TlsConfig {
        enabled: true,
        server_name: Some("us1.example.com".to_string()),
        ..Default::default()
    });

    let mut tuic = NodeIR::new(
        "n-tuic",
        Protocol::Tuic,
        "SG-Unlock-01",
        "sg1.example.com",
        20443,
        "Sub",
    );
    tuic.uuid = Some("33333333-3333-3333-3333-333333333333".to_string());
    tuic.password = Some("secret-tuic".to_string());
    tuic.congestion_control = Some("bbr".to_string());
    tuic.tls = Some(TlsConfig {
        enabled: true,
        server_name: Some("sg1.example.com".to_string()),
        alpn: vec!["h3".to_string()],
        ..Default::default()
    });

    let mut anytls = NodeIR::new(
        "n-anytls",
        Protocol::Anytls,
        "US-Seattle-02",
        "us2.example.com",
        443,
        "US",
    );
    anytls.password = Some("secret-anytls".to_string());
    anytls.tls = Some(TlsConfig {
        enabled: true,
        server_name: Some("us2.example.com".to_string()),
        ..Default::default()
    });

    let mut wg = NodeIR::new(
        "n-wg",
        Protocol::Wireguard,
        "DE-Frankfurt-WG",
        "1.2.3.4",
        51820,
        "VPS",
    );
    wg.wg_private_key = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string());
    wg.wg_peer_public_key = Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string());
    wg.wg_local_address = vec!["10.0.0.2/32".to_string()];

    let mut http_n = NodeIR::new(
        "n-http",
        Protocol::Http,
        "AU-Sydney-HTTP",
        "au1.example.com",
        8080,
        "Proxy",
    );
    http_n.username = Some("user".to_string());
    http_n.password = Some("pass".to_string());

    let mut socks_n = NodeIR::new(
        "n-socks",
        Protocol::Socks,
        "AU-Melbourne-SOCKS5",
        "au2.example.com",
        1080,
        "Proxy",
    );
    socks_n.socks_version = Some("5".to_string());
    socks_n.username = Some("suser".to_string());
    socks_n.password = Some("spass".to_string());

    vec![
        vless, vmess, trojan, ss, hy2, tuic, anytls, wg, http_n, socks_n,
    ]
}

fn sample_app_proxy_rules() -> Vec<AppProxyRule> {
    vec![
        AppProxyRule {
            id: "preset-cursor".to_string(),
            name: "Cursor".to_string(),
            enabled: true,
            priority: 10,
            preset_id: Some("cursor".to_string()),
            process_names: vec!["Cursor.exe".to_string(), "Cursor".to_string()],
            path_prefixes: Vec::new(),
            path_contains: vec!["cursor".to_string()],
            mac_bundle_paths: vec!["/Applications/Cursor.app".to_string()],
            ignored_external_children: Vec::new(),
            include_children: true,
            domains: vec![DomainOverride {
                pattern: "*.local.internal".to_string(),
                action: DomainOverrideAction::Direct,
            }],
            dst_cidrs: Vec::new(),
            dst_ports: Vec::new(),
            protocols: Vec::new(),
            target: "auto:US".to_string(),
        },
        AppProxyRule {
            id: "r-pinned-node".to_string(),
            name: "Antigravity".to_string(),
            enabled: true,
            priority: 20,
            preset_id: Some("antigravity".to_string()),
            process_names: vec!["Antigravity.exe".to_string()],
            path_prefixes: Vec::new(),
            path_contains: vec!["Antigravity".to_string()],
            mac_bundle_paths: vec!["/Applications/Antigravity.app".to_string()],
            ignored_external_children: Vec::new(),
            include_children: true,
            domains: vec![],
            dst_cidrs: Vec::new(),
            dst_ports: Vec::new(),
            protocols: Vec::new(),
            target: "n-vless".to_string(),
        },
        AppProxyRule {
            id: "r-missing-node".to_string(),
            name: "Orphan Target".to_string(),
            enabled: true,
            priority: 30,
            preset_id: None,
            process_names: vec!["demo.exe".to_string()],
            path_prefixes: Vec::new(),
            path_contains: Vec::new(),
            mac_bundle_paths: Vec::new(),
            ignored_external_children: Vec::new(),
            include_children: false,
            domains: Vec::new(),
            dst_cidrs: Vec::new(),
            dst_ports: Vec::new(),
            protocols: Vec::new(),
            target: "node:deleted-node-999".to_string(),
        },
    ]
}

#[test]
fn test_tree_shaking_2000_nodes_and_dynamic_matcher() {
    let mut nodes = Vec::with_capacity(2000);
    for i in 0..2000 {
        let remark = if i < 3 {
            format!("US-Residential-{:02}", i + 1)
        } else {
            format!("JP-Bulk-{:04}", i)
        };
        let mut n = NodeIR::new(
            format!("n-bulk-{:04}", i),
            Protocol::Vless,
            remark,
            format!("node{}.example.com", i),
            443,
            "MassivePool",
        );
        n.uuid = Some("11111111-1111-1111-1111-111111111111".to_string());
        nodes.push(n);
    }

    let settings = AppSettings {
        main_node_id: Some("n-bulk-0500".to_string()),
        ..Default::default()
    };
    let rules = vec![
        SimpleRoutingRule {
            id: "r-ai".to_string(),
            title: "AI".to_string(),
            title_en: "AI".to_string(),
            description: "OpenAI".to_string(),
            patterns: vec!["openai.com".to_string()],
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            process_names: Vec::new(),
            protocols: Vec::new(),
            rule_set: None,
            target: "auto:US".to_string(),
            enabled: true,
            priority: 1,
        },
        SimpleRoutingRule {
            id: "r-pinned".to_string(),
            title: "Pinned".to_string(),
            title_en: "Pinned".to_string(),
            description: "GitHub".to_string(),
            patterns: vec!["github.com".to_string()],
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            process_names: Vec::new(),
            protocols: Vec::new(),
            rule_set: None,
            target: "n-bulk-0999".to_string(),
            enabled: true,
            priority: 2,
        },
    ];

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &rules,
        app_rules: &[],
        extra_ports: &[],
        settings: &settings,
        control_secret: "secret",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Windows,
    })
    .expect("compile");

    // Only main (1) + 3 US nodes + 1 pinned = 5 nodes out of 2,000.
    assert_eq!(compiled.total_nodes, 2000);
    assert_eq!(compiled.reachable_nodes, 5);

    nodes[0].remark = "US-NewName-LA".to_string();
    nodes[1].remark = "US-NewName-SJ".to_string();
    let recompiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &[SimpleRoutingRule {
            target: "auto:regex:NewName".to_string(),
            ..rules[0].clone()
        }],
        app_rules: &[],
        extra_ports: &[],
        settings: &settings,
        control_secret: "secret",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Windows,
    })
    .expect("recompile");
    assert_eq!(recompiled.reachable_nodes, 3);
}

#[test]
fn test_windows_app_proxy_single_port_auth_user_and_missing_node_fallback() {
    let nodes = build_all_8_protocol_nodes();
    let rules = default_simple_rules();
    let app_rules = sample_app_proxy_rules();
    let settings = AppSettings {
        main_node_id: Some("n-vmess".to_string()),
        app_proxy_enabled: true,
        app_proxy_port: 10818,
        tun_enabled: false,
        ..Default::default()
    };

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &rules,
        app_rules: &app_rules,
        extra_ports: &[],
        settings: &settings,
        control_secret: "win-app-proxy",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Windows,
    })
    .expect("compile windows app proxy");

    // Missing node target must safely fall back to bx_follow and record a warning.
    assert_eq!(compiled.missing_app_rule_targets.len(), 1);
    assert_eq!(compiled.missing_app_rule_targets[0].rule_id, "r-missing-node");
    assert_eq!(compiled.missing_app_rule_targets[0].fallback_target, "follow");

    let inbounds = compiled.config["inbounds"].as_array().unwrap();
    let app_in = inbounds
        .iter()
        .find(|i| i["tag"] == "app-proxy-in")
        .expect("Windows app-proxy-in inbound must exist");
    assert_eq!(app_in["type"], "socks");
    assert_eq!(app_in["listen"], "127.0.0.1");
    assert_eq!(app_in["listen_port"], 10818);

    let users = app_in["users"].as_array().unwrap();
    let usernames: Vec<&str> = users
        .iter()
        .filter_map(|u| u["username"].as_str())
        .collect();
    assert!(usernames.contains(&"bx_follow"));
    assert!(usernames.contains(&"bx_main"));
    assert!(usernames.contains(&"bx_auto_us"));
    assert!(usernames.contains(&"bx_node_n_vless"));

    // Verify route rules dispatch auth_user accurately.
    let route_rules = compiled.config["route"]["rules"].as_array().unwrap();
    assert!(route_rules.iter().any(|r| {
        r["inbound"] == serde_json::json!(["app-proxy-in"])
            && r["auth_user"] == serde_json::json!(["bx_auto_us"])
            && r["outbound"] == "auto-us"
    }));
    assert!(route_rules.iter().any(|r| {
        r["inbound"] == serde_json::json!(["app-proxy-in"])
            && r["auth_user"] == serde_json::json!(["bx_node_n_vless"])
            && r["outbound"] == "n-vless"
    }));

    // Real sing-box v1.14 preflight check when binary is available.
    if let Some(sb) = find_test_singbox() {
        let report = SingBox114Compiler::preflight_check(&sb, &compiled.config).expect("preflight");
        assert!(
            report.ok,
            "Windows app-proxy-in sing-box check failed: {}",
            report.stderr
        );
        assert!(
            report.deprecated_warnings.is_empty(),
            "Unexpected deprecation warnings: {:?}",
            report.deprecated_warnings
        );
    }
}

#[test]
fn test_macos_utun_app_proxy_nested_invert_gate_and_preflight() {
    let nodes = build_all_8_protocol_nodes();
    let rules = default_simple_rules();
    let app_rules = sample_app_proxy_rules();
    let settings = AppSettings {
        main_node_id: Some("n-vmess".to_string()),
        app_proxy_enabled: true,
        tun_enabled: false,
        tun_route_exclude_cidrs: vec!["192.168.0.0/16".to_string(), "10.0.0.0/8".to_string()],
        ..Default::default()
    };

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &rules,
        app_rules: &app_rules,
        extra_ports: &[],
        settings: &settings,
        control_secret: "mac-utun-secret",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::MacOs,
    })
    .expect("compile macos utun app proxy");

    // macOS App Proxy uses tun-in (utun) with strict_route: false and find_process: true.
    assert_eq!(compiled.config["route"]["find_process"], true);
    let inbounds = compiled.config["inbounds"].as_array().unwrap();
    let tun_in = inbounds
        .iter()
        .find(|i| i["tag"] == "tun-in")
        .expect("macOS tun-in inbound must exist for app_proxy_enabled");
    assert_eq!(tun_in["strict_route"], false);
    assert!(tun_in["route_exclude_address"].is_array());
    // macOS utun must NOT set non-utun interface_name like "bypax-tun0".
    assert!(tun_in.get("interface_name").is_none());

    // Must contain nested logical invert: true direct gate scoped strictly to tun-in
    // so mixed-in system proxy traffic is unaffected.
    let route_rules = compiled.config["route"]["rules"].as_array().unwrap();
    let has_scoped_invert_gate = route_rules.iter().any(|r| {
        r["type"] == "logical"
            && r["mode"] == "and"
            && r["outbound"] == "direct"
            && r["rules"].as_array().is_some_and(|sub| {
                sub.iter().any(|s| s["inbound"] == serde_json::json!(["tun-in"]))
                    && sub.iter().any(|s| s["invert"] == true)
            })
    });
    assert!(
        has_scoped_invert_gate,
        "macOS App Proxy config must include tun-in scoped nested invert: true direct gate"
    );

    if let Some(sb) = find_test_singbox() {
        let report = SingBox114Compiler::preflight_check(&sb, &compiled.config).expect("preflight");
        assert!(
            report.ok,
            "macOS utun App Proxy sing-box check failed: {}",
            report.stderr
        );
        assert!(
            report.deprecated_warnings.is_empty(),
            "Unexpected macOS deprecation warnings: {:?}",
            report.deprecated_warnings
        );
    }
}

#[test]
fn test_sqlite_wal_concurrency_and_app_proxy_rules_crud() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("bypax.db");

    let mut writer = Store::open(&db_path)?;
    let reader = Store::open(&db_path)?;

    // Upsert 3 rules from writer, verify reader sees them immediately under WAL mode.
    let rules = sample_app_proxy_rules();
    for r in &rules {
        writer.upsert_app_proxy_rule(r)?;
    }

    let read_back = reader.list_app_proxy_rules()?;
    assert_eq!(read_back.len(), 3);
    assert_eq!(read_back[0].id, "preset-cursor");
    assert_eq!(read_back[0].domains.len(), 1);
    assert_eq!(read_back[0].domains[0].action, DomainOverrideAction::Direct);

    // Reorder rules and verify new priority sequence.
    writer.reorder_app_proxy_rules(&[
        "r-missing-node".to_string(),
        "r-pinned-node".to_string(),
        "preset-cursor".to_string(),
    ])?;
    let reordered = reader.list_app_proxy_rules()?;
    assert_eq!(reordered[0].id, "r-missing-node");
    assert_eq!(reordered[1].id, "r-pinned-node");
    assert_eq!(reordered[2].id, "preset-cursor");

    // Delete one rule and verify.
    writer.delete_app_proxy_rule("r-missing-node")?;
    assert_eq!(reader.list_app_proxy_rules()?.len(), 2);

    // Concurrent multi-threaded WAL reads/writes must succeed without SQLITE_BUSY failure.
    let db_path_a = db_path.clone();
    let db_path_b = db_path.clone();
    let t1 = std::thread::spawn(move || -> Result<()> {
        let s = Store::open(&db_path_a)?;
        for i in 0..25 {
            let mut r = sample_app_proxy_rules()[0].clone();
            r.id = format!("concurrent-{i}");
            r.priority = 100 + i;
            s.upsert_app_proxy_rule(&r)?;
        }
        Ok(())
    });
    let t2 = std::thread::spawn(move || -> Result<usize> {
        let s = Store::open(&db_path_b)?;
        let mut max_seen = 0usize;
        for _ in 0..25 {
            max_seen = max_seen.max(s.list_app_proxy_rules()?.len());
        }
        Ok(max_seen)
    });
    t1.join().unwrap()?;
    assert!(t2.join().unwrap()? >= 2);
    assert_eq!(reader.list_app_proxy_rules()?.len(), 27);
    Ok(())
}

#[test]
fn test_multi_format_parsers_uri_base64_json_yaml() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let raw_uris = [
        "vless://11111111-1111-1111-1111-111111111111@jp1.example.com:443?security=reality&pbk=PUBKEY&sid=abcd&sni=www.microsoft.com&fp=chrome#JP-Reality",
        "trojan://pass123@uk1.example.com:443?sni=uk1.example.com#UK-Trojan",
        "hysteria2://hy2pass@us1.example.com:8443?sni=us1.example.com#US-Hy2",
        "tuic://22222222-2222-2222-2222-222222222222:tuicpass@sg1.example.com:20443?congestion_control=bbr#SG-TUIC",
        "anytls://anypass@us2.example.com:443?sni=us2.example.com#US-AnyTLS",
        "wireguard://PRIVKEY@1.2.3.4:51820?publickey=PUBKEY&address=10.0.0.2/32#DE-WG",
        "http://alice:secret@au1.example.com:8080#\u{1f1e6}\u{1f1fa}%20edge-au-http",
        "https://bob:pw@au2.example.com:443#AU-HTTPS-Proxy",
        "socks5://suser:spass@au3.example.com:1080#AU-SOCKS5",
        "socks://c3VzZXI6c3Bhc3M=@au4.example.com:1080#AU-Base64-SOCKS",
    ]
    .join("\n");

    let direct = parse_payload(&raw_uris, "Imported").expect("parse direct");
    assert_eq!(direct.nodes.len(), 10);
    assert_eq!(direct.nodes[0].region, "JP");
    assert_eq!(direct.nodes[2].region, "US");
    assert_eq!(direct.nodes[6].protocol, Protocol::Http);
    assert_eq!(direct.nodes[6].region, "AU");
    assert_eq!(direct.nodes[6].username.as_deref(), Some("alice"));
    assert_eq!(direct.nodes[7].tls.as_ref().map(|t| t.enabled), Some(true));
    assert_eq!(direct.nodes[8].protocol, Protocol::Socks);
    assert_eq!(direct.nodes[9].username.as_deref(), Some("suser"));
    assert_eq!(direct.nodes[9].password.as_deref(), Some("spass"));

    let b64 = STANDARD.encode(raw_uris.as_bytes());
    let from_b64 = parse_payload(&b64, "Sub").expect("parse base64");
    assert_eq!(from_b64.nodes.len(), 10);

    let yaml = r#"
proxies:
  - name: "US-Clash-Trojan"
    type: trojan
    server: us-clash.example.com
    port: 443
    password: secret
    sni: us-clash.example.com
  - name: "HK-Clash-SS"
    type: ss
    server: hk-clash.example.com
    port: 8388
    cipher: aes-256-gcm
    password: sspw
"#;
    let from_yaml = parse_payload(yaml, "ClashSub").expect("parse yaml");
    assert_eq!(from_yaml.nodes.len(), 2);
    assert_eq!(from_yaml.nodes[0].region, "US");
    assert_eq!(from_yaml.nodes[1].region, "HK");
}

#[test]
fn test_portable_mode_and_sqlite_store() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("portable.json"), r#"{"portable":true}"#).expect("write");
    let paths = DataPaths::resolve_from_exe_dir(tmp.path()).expect("resolve");
    assert!(paths.portable_mode);
    assert!(paths.root_dir.ends_with("bypax-data"));

    let mut store = Store::open(&paths.db_path).expect("open store");
    assert_eq!(store.list_rules().expect("rules").len(), 4);

    let custom_rule = SimpleRoutingRule {
        id: "r-custom-work".to_string(),
        title: "Work".to_string(),
        title_en: "Work".to_string(),
        description: "corp.internal".to_string(),
        patterns: vec!["corp.internal".to_string()],
        domain_keywords: Vec::new(),
        ip_cidrs: Vec::new(),
        process_names: Vec::new(),
        protocols: Vec::new(),
        rule_set: None,
        target: "direct".to_string(),
        enabled: true,
        priority: 5,
    };
    store.upsert_rule(&custom_rule).expect("upsert custom");
    let gfw_rules = store
        .apply_routing_strategy("gfw-list")
        .expect("apply gfw-list");
    assert!(gfw_rules.iter().any(|r| r.id == "r-custom-work"));
    assert!(gfw_rules
        .iter()
        .any(|r| r.rule_set.as_deref() == Some("geosite-gfw")));
    assert!(gfw_rules
        .iter()
        .any(|r| r.rule_set.as_deref() == Some("geoip-cn")));

    let nodes = build_all_8_protocol_nodes();
    store.upsert_nodes(&nodes).expect("upsert");
    assert_eq!(store.list_nodes().expect("list").len(), 10);
}

#[derive(Default)]
struct MockOsState {
    proxy_enable: bool,
    proxy_server: String,
    proxy_override: String,
    dns_servers: Vec<String>,
}

struct MockNetAdapter {
    state: Arc<Mutex<MockOsState>>,
}

impl SystemNetworkAdapter for MockNetAdapter {
    fn capture_snapshot(&self) -> Result<NetworkSnapshot> {
        let g = self.state.lock().unwrap();
        Ok(NetworkSnapshot {
            platform: "mock".to_string(),
            proxy_enable: g.proxy_enable,
            proxy_server: g.proxy_server.clone(),
            proxy_override: g.proxy_override.clone(),
            dns_servers: g.dns_servers.clone(),
            macos_services: Vec::new(),
            captured_at: "2026-11-26T00:00:00Z".to_string(),
            active_sentinel: false,
        })
    }

    fn apply_system_proxy(&self, host: &str, port: u16, bypass: &str) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        g.proxy_enable = true;
        g.proxy_server = format!("{}:{}", host, port);
        g.proxy_override = bypass.to_string();
        Ok(())
    }

    fn restore_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        g.proxy_enable = snapshot.proxy_enable;
        g.proxy_server = snapshot.proxy_server.clone();
        g.proxy_override = snapshot.proxy_override.clone();
        g.dns_servers = snapshot.dns_servers.clone();
        Ok(())
    }
}

#[test]
fn test_netguard_crash_recovery_snapshot_rollback() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let os = Arc::new(Mutex::new(MockOsState {
        proxy_enable: false,
        proxy_server: String::new(),
        proxy_override: "corp.local".to_string(),
        dns_servers: vec!["8.8.8.8".to_string()],
    }));

    {
        let guard = NetGuard::with_adapter(
            tmp.path(),
            MockNetAdapter {
                state: Arc::clone(&os),
            },
        );
        guard.enable_system_proxy("127.0.0.1", 10808).expect("enable");
        assert!(guard.is_armed());
        assert_eq!(os.lock().unwrap().proxy_server, "127.0.0.1:10808");
    }

    let guard2 = NetGuard::with_adapter(
        tmp.path(),
        MockNetAdapter {
            state: Arc::clone(&os),
        },
    );
    let recovered = guard2.recover_if_dirty().expect("recover");
    assert!(recovered);
    assert!(!guard2.is_armed());
    assert!(!os.lock().unwrap().proxy_enable);
    assert_eq!(os.lock().unwrap().proxy_override, "corp.local");
    assert_eq!(os.lock().unwrap().dns_servers, vec!["8.8.8.8".to_string()]);
}

#[tokio::test]
async fn test_srs_offline_graceful_degradation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache = RuleCache::new(tmp.path().to_path_buf());
    let status = cache
        .refresh_rule_set(
            "geosite-openai",
            "http://127.0.0.1:1/nonexistent.srs",
            None,
        )
        .await;
    assert!(status.fallback_mode);
    assert!(!status.cached_locally);
}

#[test]
fn test_singbox_v114_all_8_protocols_strict_check() {
    let Some(sb) = find_test_singbox() else {
        eprintln!("Skipping real sing-box check test (set BYPAX_TEST_SINGBOX to enable)");
        return;
    };

    let nodes = build_all_8_protocol_nodes();
    let mut rules = default_simple_rules();
    rules[0].target = "auto:ALL".to_string();

    let extra_ports = vec![InboundPort {
        id: "in-10809".to_string(),
        port: 10809,
        note: "AI CLI".to_string(),
        note_en: "AI CLI".to_string(),
        target: "auto:US".to_string(),
        enabled: true,
        allow_lan: false,
            ..Default::default()
        }];

    for (mode, fake_ip, local_dns) in [
        (RouteMode::Rule, false, "223.5.5.5"),
        (RouteMode::Rule, true, "https://dns.alidns.com/dns-query"),
        (RouteMode::Global, false, "119.29.29.29"),
        (RouteMode::Direct, false, "223.5.5.5"),
    ] {
        let settings = AppSettings {
            route_mode: mode,
            main_node_id: Some("n-vless".to_string()),
            dns_local_server: local_dns.to_string(),
            dns_remote_server: "https://1.1.1.1/dns-query".to_string(),
            dns_strategy: "prefer_ipv4".to_string(),
            dns_fake_ip: fake_ip,
            ..Default::default()
        };
        let compiled = SingBox114Compiler::compile(&CompileInput {
            nodes: &nodes,
            chains: &[],
        groups: &[],
            rules: &rules,
            app_rules: &[],
            extra_ports: &extra_ports,
            settings: &settings,
            control_secret: "strict-check",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        })
        .expect("compile");

        let report = SingBox114Compiler::preflight_check(&sb, &compiled.config).expect("preflight");
        assert!(
            report.ok,
            "sing-box v1.14 check failed for mode {:?}: stderr={} stdout={}",
            mode, report.stderr, report.stdout
        );
        assert!(
            report.deprecated_warnings.is_empty(),
            "Found deprecation warnings in mode {:?}: {:?}",
            mode,
            report.deprecated_warnings
        );
    }
}

#[tokio::test]
async fn test_real_singbox_multiport_hotswitch_and_bad_config_rollback() {
    let Some(sb) = find_test_singbox() else {
        eprintln!("Skipping live sing-box multiport/hotswitch test (set BYPAX_TEST_SINGBOX)");
        return;
    };

    let p1 = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let p2 = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let ctrl_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let nodes = build_all_8_protocol_nodes();
    let mut rules = default_simple_rules();
    rules[0].target = "auto:US".to_string();

    let settings = AppSettings {
        route_mode: RouteMode::Rule,
        main_node_id: Some("n-vless".to_string()),
        mixed_port: p1,
        control_port: ctrl_port,
        ..Default::default()
    };
    let extra_ports = vec![InboundPort {
        id: format!("in-{}", p2),
        port: p2,
        note: "Dedicated CLI".to_string(),
        note_en: "Dedicated CLI".to_string(),
        target: "n-hy2".to_string(),
        enabled: true,
        allow_lan: false,
        ..Default::default()
    }];

    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_db = tmp.path().join("cache.db");
    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &rules,
        app_rules: &[],
        extra_ports: &extra_ports,
        settings: &settings,
        control_secret: "e2e-secret",
        cache_db_path: Some(&cache_db),
        rule_cache: None,
        platform: CompilePlatform::Windows,
    })
    .expect("compile");

    let logs = Arc::new(Mutex::new(LogRing::new(500)));
    let mut supervisor = CoreSupervisor::new(tmp.path().to_path_buf(), logs);

    let report = supervisor
        .apply_config(&sb, compiled.config.clone())
        .expect("start core");
    assert!(report.ok);
    let initial_pid = supervisor.require_running_pid().expect("running pid");

    let client = ControlClient::new(ctrl_port, "e2e-secret").expect("client");
    let mut online = false;
    for _ in 0..40 {
        if client.get_version().await.is_ok() {
            online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(online, "sing-box Clash API did not come online");

    assert!(tokio::net::TcpStream::connect(("127.0.0.1", p1))
        .await
        .is_ok());
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", p2))
        .await
        .is_ok());

    assert_eq!(client.get_proxy_now("main-exit").await.unwrap(), "n-vless");
    client
        .select_proxy("main-exit", "n-hy2")
        .await
        .expect("hot switch");
    assert_eq!(client.get_proxy_now("main-exit").await.unwrap(), "n-hy2");
    assert_eq!(supervisor.require_running_pid().unwrap(), initial_pid);

    assert_eq!(client.get_mode().await.unwrap(), "rule");
    client.set_mode("direct").await.expect("set direct mode");
    assert_eq!(client.get_mode().await.unwrap(), "direct");
    client.set_mode("global").await.expect("set global mode");
    assert_eq!(client.get_mode().await.unwrap(), "global");
    client.set_mode("rule").await.expect("set rule mode");
    assert_eq!(client.get_mode().await.unwrap(), "rule");
    assert_eq!(supervisor.require_running_pid().unwrap(), initial_pid);

    let mut bad_cfg = compiled.config.clone();
    bad_cfg["outbounds"] =
        serde_json::json!([{ "type": "nonexistent_proto_xyz", "tag": "broken" }]);
    let bad_report = supervisor.apply_config(&sb, bad_cfg).expect("apply bad");
    assert!(!bad_report.ok);
    assert_eq!(
        supervisor.require_running_pid().unwrap(),
        initial_pid,
        "Bad config must NOT interrupt active sing-box process"
    );

    let test_nodes = vec![nodes[0].clone()];
    let _res = batch_real_delay(&sb, &test_nodes, "http://127.0.0.1:1/204", 600, 2)
        .await
        .expect("batch real delay");
    assert_eq!(supervisor.require_running_pid().unwrap(), initial_pid);

    supervisor.stop();
    assert!(!supervisor.is_running());
}

#[test]
fn test_singbox_log_level_and_inbound_label_parsing() {
    use bypax_core::control::normalize_inbound_label;
    use bypax_core::supervisor::parse_singbox_log_line;

    let (lvl, msg) = parse_singbox_log_line(
        "+0800 2026-11-26 00:46:45 INFO inbound/mixed[in-20808]: tcp server started",
    );
    assert_eq!(lvl, "INFO");
    assert_eq!(msg, "inbound/mixed[in-20808]: tcp server started");

    let (lvl2, msg2) = parse_singbox_log_line(
        "\x1b[31m+0800 2026-11-26 00:46:45 ERROR outbound/vless: dial tcp timeout\x1b[0m",
    );
    assert_eq!(lvl2, "ERROR");
    assert_eq!(msg2, "outbound/vless: dial tcp timeout");

    assert_eq!(normalize_inbound_label("mixed/in-20808"), ":20808");
    assert_eq!(normalize_inbound_label("in-10809"), ":10809");
    assert_eq!(normalize_inbound_label("tun/tun-in"), "TUN");
    assert_eq!(normalize_inbound_label("socks/app-proxy-in"), "App Proxy");
}

#[test]
fn test_route_eval_history_platform_and_extended_dns_v114_check() {
    use bypax_core::model::{ConnectionHistoryRecord, DnsHostEntry, DnsRuleItem};
    use bypax_core::route_eval::{evaluate_route_target, normalize_test_target};
    use bypax_core::storage::{classify_platform, extract_host, rule_preset_catalog};

    assert_eq!(
        normalize_test_target("https://api.openai.com:443/v1/chat"),
        "api.openai.com"
    );
    assert_eq!(normalize_test_target("192.168.1.10:8080"), "192.168.1.10");
    assert_eq!(normalize_test_target("[2001:db8::1]:443"), "2001:db8::1");
    assert_eq!(
        extract_host("rr1---sn.googlevideo.com:443"),
        "rr1---sn.googlevideo.com"
    );
    assert_eq!(
        classify_platform("rr1---sn.googlevideo.com", "chrome.exe"),
        "YouTube"
    );
    assert_eq!(
        classify_platform("api.openai.com", "node.exe"),
        "OpenAI / ChatGPT"
    );
    assert_eq!(
        classify_platform("sub.custom-site.co.uk", "chrome.exe"),
        "custom-site.co.uk"
    );
    assert!(rule_preset_catalog().len() >= 25);

    let nodes = build_all_8_protocol_nodes();
    let rules = default_simple_rules();
    let settings = AppSettings {
        main_node_id: Some("n-vless".to_string()),
        dns_local_server: "https://dns.alidns.com/dns-query".to_string(),
        dns_remote_server: "https://1.1.1.1/dns-query".to_string(),
        dns_bootstrap_server: "223.5.5.5".to_string(),
        dns_remote_detour: "main".to_string(),
        dns_fake_ip: true,
        dns_reverse_mapping: true,
        dns_hosts: vec![DnsHostEntry {
            domain: "nas.internal".to_string(),
            ips: vec!["192.168.1.50".to_string()],
        }],
        dns_custom_rules: vec![DnsRuleItem {
            id: "dr-1".to_string(),
            title: "Block tracker".to_string(),
            domains: vec!["tracker.example".to_string()],
            rule_set: None,
            server: "reject".to_string(),
            enabled: true,
        }],
        tun_enabled: true,
        tun_stack: "mixed".to_string(),
        tun_mtu: 9000,
        log_level: "debug".to_string(),
        ..Default::default()
    };

    let res_cn = evaluate_route_target(
        "https://www.baidu.com/s?wd=1",
        None,
        &settings,
        &rules,
        &nodes,
        &[],
        None,
        None,
    );
    assert_eq!(res_cn.matched_rule_id.as_deref(), Some("classic-geosite-cn"));
    assert_eq!(res_cn.target, "direct");

    let res_overseas = evaluate_route_target(
        "https://chatgpt.com/c/123",
        None,
        &settings,
        &rules,
        &nodes,
        &[],
        None,
        None,
    );
    assert_eq!(res_overseas.matched_rule_id, None);
    assert_eq!(res_overseas.target, "main");
    assert_eq!(res_overseas.dns_server, "dns-fakeip");

    let res_lan = evaluate_route_target(
        "192.168.1.5:80",
        None,
        &settings,
        &rules,
        &nodes,
        &[],
        None,
        None,
    );
    assert!(res_lan.is_private_ip);
    assert_eq!(res_lan.target, "direct");

    let res_host =
        evaluate_route_target("nas.internal", None, &settings, &rules, &nodes, &[], None, None);
    assert_eq!(res_host.dns_server, "dns-hosts");

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut store = Store::open(&tmp.path().join("hist.db")).expect("open");
    let recs = vec![
        ConnectionHistoryRecord {
            id: "c1".to_string(),
            process: "chrome.exe".to_string(),
            destination: "rr1.googlevideo.com:443".to_string(),
            host: "rr1.googlevideo.com".to_string(),
            platform: "YouTube".to_string(),
            inbound: ":10808".to_string(),
            rule: "final".to_string(),
            chain: vec!["n-vless".to_string(), "main-exit".to_string()],
            upload_bytes: 1000,
            download_bytes: 500_000,
            started_at: "2026-11-25T10:00:00Z".to_string(),
            closed_at: "2026-11-25T10:01:00Z".to_string(),
        },
        ConnectionHistoryRecord {
            id: "c2".to_string(),
            process: "code.exe".to_string(),
            destination: "api.github.com:443".to_string(),
            host: "api.github.com".to_string(),
            platform: "GitHub".to_string(),
            inbound: ":10808".to_string(),
            rule: "r-dev".to_string(),
            chain: vec!["n-vless".to_string(), "main-exit".to_string()],
            upload_bytes: 5000,
            download_bytes: 20_000,
            started_at: "2026-11-25T10:02:00Z".to_string(),
            closed_at: "2026-11-25T10:03:00Z".to_string(),
        },
    ];
    store
        .insert_connection_history(&recs)
        .expect("insert history");
    let (page_items, total) = store.query_connection_history("", 1, 10).expect("query");
    assert_eq!(total, 2);
    assert_eq!(page_items[0].id, "c2");

    let stats = store.query_platform_traffic(None).expect("stats");
    assert_eq!(stats.len(), 2);
    assert_eq!(stats[0].platform, "YouTube");
    assert_eq!(stats[0].total_bytes, 501_000);

    if let Some(sb) = find_test_singbox() {
        let compiled = SingBox114Compiler::compile(&CompileInput {
            nodes: &nodes,
            chains: &[],
        groups: &[],
            rules: &rules,
            app_rules: &[],
            extra_ports: &[],
            settings: &settings,
            control_secret: "strict-ext",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        })
        .expect("compile extended");
        let report = SingBox114Compiler::preflight_check(&sb, &compiled.config).expect("preflight");
        assert!(report.ok, "extended v1.14 check failed: {}", report.stderr);
        assert!(
            report.deprecated_warnings.is_empty(),
            "unexpected deprecation warnings: {:?}",
            report.deprecated_warnings
        );
    }
}

#[tokio::test]
async fn test_unified_rtt_strips_first_handshake_overhead() {
    use bypax_core::tester::batch_real_delay_with_progress;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as AsyncTcpListener;

    let Some(sb) = find_test_singbox() else {
        eprintln!("Skipping unified RTT test (set BYPAX_TEST_SINGBOX)");
        return;
    };

    let listener = AsyncTcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mock_port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("CONNECT ") {
                    let header_end = req.find("\r\n\r\n").map(|i| i + 4).unwrap_or(n);
                    let has_pipelined_inner = header_end < n;
                    tokio::time::sleep(Duration::from_millis(240)).await;
                    if socket
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if has_pipelined_inner
                        && socket
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
                            )
                            .await
                            .is_err()
                    {
                        return;
                    }
                    while let Ok(rn) = socket.read(&mut buf).await {
                        if rn == 0 {
                            break;
                        }
                        if socket
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
                            )
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                } else if req.starts_with("GET ") || req.starts_with("HEAD ") {
                    tokio::time::sleep(Duration::from_millis(240)).await;
                    let _ = socket
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });

    let node = NodeIR::new(
        "n-mock-http",
        Protocol::Http,
        "Mock-HTTP-Node",
        "127.0.0.1",
        mock_port,
        "Test",
    );
    let test_url = "http://probe.test/generate_204";

    let cold = batch_real_delay_with_progress(
        &sb,
        std::slice::from_ref(&node),
        std::slice::from_ref(&node),
        test_url,
        3000,
        2,
        None,
        false,
        |_| {},
    )
    .await
    .expect("cold test");
    let cold_ms = cold[0]
        .delay_ms
        .unwrap_or_else(|| panic!("cold delay should succeed, got: {:?}", cold[0]));

    let unified = batch_real_delay_with_progress(
        &sb,
        std::slice::from_ref(&node),
        std::slice::from_ref(&node),
        test_url,
        3000,
        2,
        None,
        true,
        |_| {},
    )
    .await
    .expect("unified test");
    let unified_ms = unified[0]
        .delay_ms
        .unwrap_or_else(|| panic!("unified delay should succeed, got: {:?}", unified[0]));

    server_task.abort();

    assert!(
        cold_ms >= 200,
        "Expected cold delay >= 200ms, got {}ms",
        cold_ms
    );
    assert!(
        unified_ms < 120,
        "Expected unified strip-handshake RTT < 120ms, got {}ms (cold={}ms)",
        unified_ms,
        cold_ms
    );
}

#[test]
fn test_autostart_defaults_off_and_command_format() {
    use bypax_core::autostart::{launch_command_for_exe, AUTOSTART_ARG};

    let defaults = AppSettings::default();
    assert!(
        !defaults.launch_at_login,
        "launch_at_login must default to false"
    );

    let cmd = launch_command_for_exe(std::path::Path::new(r"C:\Program Files\Bypax\bypax.exe"));
    assert_eq!(
        cmd,
        format!("\"C:\\Program Files\\Bypax\\bypax.exe\" {}", AUTOSTART_ARG)
    );
}

#[test]
fn test_updater_staging_swap_preserves_portable_data_and_results() -> Result<()> {
    use bypax_core::updater::{
        ensure_target_dir_writable, extract_zip_safely, parse_app_release_json, parse_sha256sums,
        replace_binary_atomically, take_last_update_result, validate_pe_header, UpdateApplyResult,
    };
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let tmp = tempfile::tempdir()?;
    let install_dir = tmp.path().join("bypax-portable");
    let data_dir = install_dir.join("bypax-data");
    std::fs::create_dir_all(&data_dir)?;
    ensure_target_dir_writable(&install_dir)?;

    let db_file = data_dir.join("bypax.db");
    let portable_marker = install_dir.join("portable.json");
    let target_exe = install_dir.join("bypax.exe");
    std::fs::write(&db_file, b"precious-user-sqlite-data")?;
    std::fs::write(&portable_marker, b"{\"portable\":true}\n")?;
    std::fs::write(&target_exe, b"old-bypax-v0.1.0")?;

    let mut fake_pe = vec![0u8; 72 * 1024];
    fake_pe[0..2].copy_from_slice(b"MZ");
    let pe_off: u32 = 128;
    fake_pe[60..64].copy_from_slice(&pe_off.to_le_bytes());
    fake_pe[128..132].copy_from_slice(b"PE\0\0");
    fake_pe[512..523].copy_from_slice(b"BYPAX-0.2.0");

    let zip_path = tmp.path().join("bypax-v0.2.0-x86_64-windows-portable.zip");
    {
        let f = std::fs::File::create(&zip_path)?;
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("bypax.exe", opts)?;
        zw.write_all(&fake_pe)?;
        zw.start_file("portable.json", opts)?;
        zw.write_all(b"{\"portable\":false}")?;
        zw.start_file("bypax-data/bypax.db", opts)?;
        zw.write_all(b"corrupted-overwrite")?;
        zw.finish()?;
    }

    let zip_bytes = std::fs::read(&zip_path)?;
    let zip_hash = hex::encode(Sha256::digest(&zip_bytes));
    let sums = format!("{}  bypax-v0.2.0-x86_64-windows-portable.zip\n", zip_hash);
    assert_eq!(
        parse_sha256sums(&sums, "bypax-v0.2.0-x86_64-windows-portable.zip").as_deref(),
        Some(zip_hash.as_str())
    );

    let staged_dir = tmp.path().join("staged");
    extract_zip_safely(&zip_path, &staged_dir)?;
    let staged_exe = staged_dir.join("bypax.exe");
    validate_pe_header(&staged_exe)?;
    assert!(!staged_dir.join("portable.json").exists());
    assert!(!staged_dir.join("bypax-data").exists());

    replace_binary_atomically(&staged_exe, &target_exe)?;
    assert_eq!(std::fs::read(&target_exe)?, fake_pe);
    assert_eq!(
        std::fs::read(install_dir.join("bypax.prev.exe"))?,
        b"old-bypax-v0.1.0"
    );
    assert_eq!(std::fs::read(&db_file)?, b"precious-user-sqlite-data");
    assert_eq!(std::fs::read(&portable_marker)?, b"{\"portable\":true}\n");

    let res_path = tmp.path().join("last-update-result.json");
    let expected = UpdateApplyResult {
        success: true,
        from_version: "0.1.0".to_string(),
        to_version: "0.2.0".to_string(),
        to_tag: "v0.2.0".to_string(),
        error: None,
        applied_at: "2026-11-26T08:00:00Z".to_string(),
    };
    std::fs::write(&res_path, serde_json::to_string(&expected)?)?;
    assert_eq!(take_last_update_result(&res_path), Some(expected));
    assert_eq!(take_last_update_result(&res_path), None);

    let api_json = r#"{
        "tag_name": "v0.2.0",
        "html_url": "https://github.com/Nexusyyan/bypax/releases/tag/v0.2.0",
        "assets": [
            {
                "name": "bypax-v0.2.0-x86_64-windows.exe",
                "browser_download_url": "https://github.com/Nexusyyan/bypax/releases/download/v0.2.0/bypax-v0.2.0-x86_64-windows.exe",
                "size": 7000000
            },
            {
                "name": "bypax-v0.2.0-aarch64-macos.dmg",
                "browser_download_url": "https://github.com/Nexusyyan/bypax/releases/download/v0.2.0/bypax-v0.2.0-aarch64-macos.dmg",
                "size": 19000000
            },
            {
                "name": "bypax-v0.2.0-x86_64-macos.dmg",
                "browser_download_url": "https://github.com/Nexusyyan/bypax/releases/download/v0.2.0/bypax-v0.2.0-x86_64-macos.dmg",
                "size": 19500000
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": "https://github.com/Nexusyyan/bypax/releases/download/v0.2.0/SHA256SUMS.txt",
                "size": 256
            }
        ]
    }"#;
    let rep = parse_app_release_json("0.1.0", api_json, "proxy:bypax", true, true)?;
    assert!(rep.update_available);
    if cfg!(target_os = "windows") {
        assert_eq!(rep.selected_asset_kind.as_deref(), Some("standalone_exe"));
        assert!(rep.in_app_update_supported);
    } else if cfg!(target_os = "macos") {
        assert_eq!(rep.selected_asset_kind.as_deref(), Some("macos_dmg"));
        assert!(rep.in_app_update_supported);
    }

    let mac_arm_rep = bypax_core::updater::parse_app_release_json_for_platform(
        "0.1.0",
        api_json,
        "proxy:bypax",
        false,
        false,
        bypax_core::updater::UpdatePlatform::MacosArm64,
        true,
    )?;
    assert_eq!(
        mac_arm_rep.selected_asset_name.as_deref(),
        Some("bypax-v0.2.0-aarch64-macos.dmg")
    );
    assert_eq!(mac_arm_rep.selected_asset_kind.as_deref(), Some("macos_dmg"));
    assert!(mac_arm_rep.in_app_update_supported);

    let mac_x64_rep = bypax_core::updater::parse_app_release_json_for_platform(
        "0.1.0",
        api_json,
        "proxy:bypax",
        false,
        false,
        bypax_core::updater::UpdatePlatform::MacosX64,
        true,
    )?;
    assert_eq!(
        mac_x64_rep.selected_asset_name.as_deref(),
        Some("bypax-v0.2.0-x86_64-macos.dmg")
    );
    assert!(mac_x64_rep.in_app_update_supported);

    Ok(())
}

#[test]
fn test_hysteria2_parsers_obfs_mport_and_singbox_compile() {
    use bypax_core::compiler::compile_proxy_outbound;

    // 1. sing-box JSON with salamander obfs + single port AND port-hopping-only entry
    let sb_json = r#"{
        "outbounds": [
            {
                "type": "hysteria2",
                "tag": "JP-HY2-Obfs",
                "server": "jp-hy2.example.com",
                "server_port": 8443,
                "password": "secret-hy2-password",
                "up_mbps": 50,
                "down_mbps": 200,
                "obfs": {
                    "type": "salamander",
                    "password": "salamander-obfs-key"
                },
                "tls": {
                    "enabled": true,
                    "server_name": "jp-hy2.example.com",
                    "alpn": ["h3"]
                }
            },
            {
                "type": "hysteria2",
                "tag": "US-HY2-Hop",
                "server": "us-hy2.example.com",
                "server_ports": ["20000:30000", "40000"],
                "hop_interval": "30s",
                "password": "hop-password",
                "tls": {
                    "enabled": true,
                    "server_name": "us-hy2.example.com",
                    "insecure": true
                }
            }
        ]
    }"#;
    let parsed_json = parse_payload(sb_json, "JsonSub").expect("parse sing-box json");
    assert_eq!(parsed_json.nodes.len(), 2);

    let j0 = &parsed_json.nodes[0];
    assert_eq!(j0.protocol, Protocol::Hysteria2);
    assert_eq!(j0.port, 8443);
    assert_eq!(j0.password.as_deref(), Some("secret-hy2-password"));
    assert_eq!(j0.obfs_type.as_deref(), Some("salamander"));
    assert_eq!(j0.obfs_password.as_deref(), Some("salamander-obfs-key"));
    assert_eq!(j0.up_mbps, Some(50));
    assert_eq!(j0.down_mbps, Some(200));
    assert_eq!(
        j0.tls.as_ref().map(|t| t.alpn.as_slice()),
        Some(&["h3".to_string()][..])
    );

    let j1 = &parsed_json.nodes[1];
    assert_eq!(j1.port, 20000);
    assert_eq!(
        j1.server_ports,
        vec!["20000:30000".to_string(), "40000:40000".to_string()]
    );
    assert_eq!(j1.hop_interval.as_deref(), Some("30s"));

    // 2. Clash YAML with obfs, obfs-password, ports, hop-interval, bandwidth units, alpn, and auth fallback
    let clash_yaml = r#"
proxies:
  - name: "SG-Clash-HY2"
    type: hysteria2
    server: sg-hy2.example.com
    port: 443
    ports: "20000-30000,40000"
    hop-interval: 30
    auth: "clash-auth-pw"
    up: "80 Mbps"
    down: "1 Gbps"
    obfs: salamander
    obfs-password: "clash-obfs-password"
    sni: sg-hy2.example.com
    skip-cert-verify: true
    client-fingerprint: chrome
    alpn:
      - h3
"#;
    let parsed_yaml = parse_payload(clash_yaml, "ClashSub").expect("parse clash yaml");
    assert_eq!(parsed_yaml.nodes.len(), 1);
    let y0 = &parsed_yaml.nodes[0];
    assert_eq!(y0.protocol, Protocol::Hysteria2);
    assert_eq!(y0.password.as_deref(), Some("clash-auth-pw"));
    assert_eq!(y0.obfs_type.as_deref(), Some("salamander"));
    assert_eq!(y0.obfs_password.as_deref(), Some("clash-obfs-password"));
    assert_eq!(y0.up_mbps, Some(80));
    assert_eq!(y0.down_mbps, Some(1000));
    assert_eq!(
        y0.server_ports,
        vec!["20000:30000".to_string(), "40000:40000".to_string()]
    );
    assert_eq!(y0.hop_interval.as_deref(), Some("30s"));
    assert_eq!(y0.tls.as_ref().map(|t| t.insecure), Some(true));
    assert_eq!(
        y0.tls.as_ref().map(|t| t.alpn.as_slice()),
        Some(&["h3".to_string()][..])
    );

    // 3. hy2:// and hysteria2:// URIs with user:pass auth, obfs, mport, and inline port range
    let uri_batch = [
        "hy2://user1:pass%3A2@hk-hy2.example.com:8443/?obfs=salamander&obfs-password=uri-obfs-pw&mport=25000-26000,27000&hop-interval=45&upmbps=100&downmbps=500&sni=hk.example.com&alpn=h3&insecure=1#HK-HY2-URI",
        "hysteria2://plainpw@uk-hy2.example.com:30000-31000/?sni=uk.example.com&obfs=salamander&obfs_password=inline-obfs#UK-HY2-Range",
    ]
    .join("\n");
    let parsed_uri = parse_payload(&uri_batch, "UriSub").expect("parse hy2 uris");
    assert_eq!(parsed_uri.nodes.len(), 2);

    let u0 = &parsed_uri.nodes[0];
    assert_eq!(u0.password.as_deref(), Some("user1:pass:2"));
    assert_eq!(u0.obfs_type.as_deref(), Some("salamander"));
    assert_eq!(u0.obfs_password.as_deref(), Some("uri-obfs-pw"));
    assert_eq!(
        u0.server_ports,
        vec!["25000:26000".to_string(), "27000:27000".to_string()]
    );
    assert_eq!(u0.hop_interval.as_deref(), Some("45s"));
    assert_eq!(u0.up_mbps, Some(100));
    assert_eq!(u0.down_mbps, Some(500));
    assert_eq!(u0.tls.as_ref().map(|t| t.insecure), Some(true));

    let u1 = &parsed_uri.nodes[1];
    assert_eq!(u1.port, 30000);
    assert_eq!(u1.server_ports, vec!["30000:31000".to_string()]);
    assert_eq!(u1.obfs_type.as_deref(), Some("salamander"));
    assert_eq!(u1.obfs_password.as_deref(), Some("inline-obfs"));

    // 4. Verify compiled sing-box v1.14 outbounds preserve obfs/server_ports and omit utls on QUIC
    let c_obfs = compile_proxy_outbound(j0);
    assert_eq!(c_obfs["obfs"]["type"], "salamander");
    assert_eq!(c_obfs["obfs"]["password"], "salamander-obfs-key");
    assert_eq!(c_obfs["server_port"], 8443);
    assert!(c_obfs.get("server_ports").is_none());

    let c_yaml = compile_proxy_outbound(y0);
    assert!(c_yaml.get("server_port").is_none());
    assert_eq!(
        c_yaml["server_ports"],
        serde_json::json!(["20000:30000", "40000:40000"])
    );
    assert_eq!(c_yaml["hop_interval"], "30s");
    assert_eq!(c_yaml["obfs"]["type"], "salamander");
    assert_eq!(c_yaml["obfs"]["password"], "clash-obfs-password");
    assert!(
        c_yaml["tls"].get("utls").is_none(),
        "QUIC hysteria2 outbound must not emit tls.utls"
    );

    // 5. Real sing-box v1.14 check -c validation across all parsed HY2 variants
    if let Some(sb) = find_test_singbox() {
        let mut all_hy2 = Vec::new();
        all_hy2.extend(parsed_json.nodes);
        all_hy2.extend(parsed_yaml.nodes);
        all_hy2.extend(parsed_uri.nodes);
        let settings = AppSettings {
            main_node_id: Some(all_hy2[0].id.clone()),
            ..Default::default()
        };
        let mut rules = default_simple_rules();
        rules[0].target = "auto:ALL".to_string();
        let compiled = SingBox114Compiler::compile(&CompileInput {
            nodes: &all_hy2,
            chains: &[],
        groups: &[],
            rules: &rules,
            app_rules: &[],
            extra_ports: &[],
            settings: &settings,
            control_secret: "hy2-check",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        })
        .expect("compile hy2 variants");

        let report = SingBox114Compiler::preflight_check(&sb, &compiled.config).expect("preflight");
        assert!(
            report.ok,
            "sing-box check failed on compiled HY2 outbounds: stderr={} stdout={}",
            report.stderr, report.stdout
        );
        assert!(
            report.deprecated_warnings.is_empty(),
            "Unexpected HY2 deprecation warnings: {:?}",
            report.deprecated_warnings
        );
    }
}

#[test]
fn test_cgnat_mesh_vpn_bypass_compiler_dns_and_rule_set_mirrors() {
    use bypax_core::netguard::DEFAULT_BYPASS_LIST;
    use bypax_core::route_eval::evaluate_route_target;
    use bypax_core::rule_cache::default_rule_set_urls;

    // 1. Windows ProxyOverride must cover RFC 6598 100.64.0.0/10 exactly, link-local,
    // and LAN/mesh internal domains while remaining well below WinINet's 2048-char limit.
    assert!(DEFAULT_BYPASS_LIST.len() < 1500);
    for octet in 64..=127 {
        assert!(
            DEFAULT_BYPASS_LIST.contains(&format!("100.{}.*", octet)),
            "Missing CGNAT octet 100.{}.* in DEFAULT_BYPASS_LIST",
            octet
        );
    }
    assert!(!DEFAULT_BYPASS_LIST.contains("100.63.*"));
    assert!(!DEFAULT_BYPASS_LIST.contains("100.128.*"));
    for suffix in [
        "169.254.*",
        "*.local",
        "*.lan",
        "*.home.arpa",
        "*.internal",
        "*.ts.net",
        "*.netbird.selfhosted",
        "*.netbird.cloud",
    ] {
        assert!(
            DEFAULT_BYPASS_LIST.contains(suffix),
            "Missing {} in DEFAULT_BYPASS_LIST",
            suffix
        );
    }

    // 2. Service GeoIP tags must include MetaCubeX meta-rules-dat@sing mirror fallback.
    let tg_urls = default_rule_set_urls("geoip-telegram");
    assert!(
        tg_urls
            .iter()
            .any(|u| u.contains("MetaCubeX/meta-rules-dat@sing/geo/geoip/telegram.srs")),
        "geoip-telegram URLs missing MetaCubeX mirror: {:?}",
        tg_urls
    );
    let google_urls = default_rule_set_urls("geoip-google");
    assert!(
        google_urls
            .iter()
            .any(|u| u.contains("MetaCubeX/meta-rules-dat@sing/geo/geoip/google.srs")),
        "geoip-google URLs missing MetaCubeX mirror: {:?}",
        google_urls
    );

    // 3. Compiler emits explicit 100.64.0.0/10 & mesh-domain direct rules plus dns-system
    // and routes geosite-private/geosite-cn cleanly even when FakeIP is enabled.
    let nodes = build_all_8_protocol_nodes();
    let rules = default_simple_rules();
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("geosite-private.srs"), b"stub").expect("write private stub");
    std::fs::write(tmp.path().join("geosite-cn.srs"), b"stub").expect("write cn stub");
    let cache = RuleCache::new(tmp.path().to_path_buf());
    let settings = AppSettings {
        main_node_id: Some("n-vless".to_string()),
        dns_fake_ip: true,
        ..Default::default()
    };

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &rules,
        app_rules: &[],
        extra_ports: &[],
        settings: &settings,
        control_secret: "cgnat-test",
        cache_db_path: None,
        rule_cache: Some(&cache),
        platform: CompilePlatform::Windows,
    })
    .expect("compile cgnat/mesh");

    let route_rules = compiled.config["route"]["rules"].as_array().unwrap();
    let cgnat_pos = route_rules
        .iter()
        .position(|r| {
            r["ip_cidr"] == serde_json::json!(["100.64.0.0/10"]) && r["outbound"] == "direct"
        })
        .expect("route.rules must contain explicit 100.64.0.0/10 -> direct");
    let mesh_pos = route_rules
        .iter()
        .position(|r| {
            r["outbound"] == "direct"
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|v| v == "netbird.selfhosted"))
        })
        .expect("route.rules must contain mesh/local domain_suffix -> direct");
    let global_pos = route_rules
        .iter()
        .position(|r| r["clash_mode"] == "global")
        .expect("clash_mode global must exist");
    assert!(cgnat_pos < global_pos);
    assert!(mesh_pos < global_pos);

    let dns_servers = compiled.config["dns"]["servers"].as_array().unwrap();
    assert!(dns_servers
        .iter()
        .any(|s| s["tag"] == "dns-system" && s["type"] == "local"));

    let dns_rules = compiled.config["dns"]["rules"].as_array().unwrap();
    let fakeip_pos = dns_rules
        .iter()
        .position(|r| r["server"] == "dns-fakeip")
        .expect("dns-fakeip rule must exist");
    let dns_mesh_pos = dns_rules
        .iter()
        .position(|r| {
            r["server"] == "dns-system"
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|v| v == "netbird.selfhosted"))
        })
        .expect("dns.rules must route mesh/local suffixes to dns-system");
    let dns_priv_pos = dns_rules
        .iter()
        .position(|r| {
            r["server"] == "dns-system" && r["rule_set"] == serde_json::json!(["geosite-private"])
        })
        .expect("dns.rules must route geosite-private to dns-system");
    let dns_cn_pos = dns_rules
        .iter()
        .position(|r| {
            r["server"] == "dns-local" && r["rule_set"] == serde_json::json!(["geosite-cn"])
        })
        .expect("dns.rules must route geosite-cn to dns-local even with FakeIP enabled");
    assert!(dns_mesh_pos < fakeip_pos);
    assert!(dns_priv_pos < fakeip_pos);
    assert!(dns_cn_pos < fakeip_pos);

    // 4. Route evaluator matches CGNAT IPs and NetBird/Tailscale domains consistently.
    let res_cgnat = evaluate_route_target(
        "100.100.0.1:8443",
        None,
        &settings,
        &rules,
        &nodes,
        &[],
        None,
        None,
    );
    assert!(res_cgnat.is_private_ip);
    assert_eq!(res_cgnat.target, "direct");
    assert_eq!(res_cgnat.matched_by, "ip_cidr:100.64.0.0/10");

    let mut global_settings = settings.clone();
    global_settings.route_mode = RouteMode::Global;
    let res_mesh = evaluate_route_target(
        "peer.netbird.selfhosted",
        None,
        &global_settings,
        &rules,
        &nodes,
        &[],
        None,
        None,
    );
    assert_eq!(res_mesh.target, "direct");
    assert_eq!(res_mesh.dns_server, "dns-system");
    assert_eq!(res_mesh.matched_by, "private_domain_suffix:netbird.selfhosted");

    // 5. Real sing-box v1.14 check -c validation (without stub files).
    if let Some(sb) = find_test_singbox() {
        let compiled_real = SingBox114Compiler::compile(&CompileInput {
            nodes: &nodes,
            chains: &[],
        groups: &[],
            rules: &rules,
            app_rules: &[],
            extra_ports: &[],
            settings: &settings,
            control_secret: "cgnat-real-check",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        })
        .expect("compile for sing-box check");
        let report =
            SingBox114Compiler::preflight_check(&sb, &compiled_real.config).expect("preflight");
        assert!(
            report.ok,
            "sing-box check failed: stderr={} stdout={}",
            report.stderr, report.stdout
        );
        assert!(
            report.deprecated_warnings.is_empty(),
            "Unexpected deprecation warnings: {:?}",
            report.deprecated_warnings
        );
    }
}

#[test]
fn test_tun_route_exclude_subtracts_tun_subnet_and_fakeip_pool() {
    let node = NodeIR::new(
        "n-tuic-1",
        Protocol::Tuic,
        "AU-Test",
        "example.com",
        443,
        "Test",
    );
    let settings = AppSettings {
        main_node_id: Some(node.id.clone()),
        app_proxy_enabled: true,
        tun_enabled: false,
        tun_inet4_address: "172.19.0.1/30".to_string(),
        dns_fake_ip: true,
        dns_fake_ip_inet4: "198.18.0.0/15".to_string(),
        dns_fake_ip_inet6: "fc00::/18".to_string(),
        tun_route_exclude_cidrs: vec![
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
            "198.19.0.0/16".to_string(),
            "fc00::/7".to_string(),
        ],
        ..Default::default()
    };

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: std::slice::from_ref(&node),
        chains: &[],
        groups: &[],
        rules: &[],
        app_rules: &[],
        extra_ports: &[],
        settings: &settings,
        control_secret: "tun-cidr-test",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::MacOs,
    })
    .expect("compile macOS utun config");

    let tun = compiled.config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "tun-in")
        .expect("tun-in present");
    let excludes: Vec<String> = tun["route_exclude_address"]
        .as_array()
        .expect("route_exclude_address array")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    let v4_contains = |cidr: &str, ip: &str| -> bool {
        let Some((net_s, pfx_s)) = cidr.split_once('/') else {
            return false;
        };
        let (Ok(net_ip), Ok(pfx), Ok(target)) = (
            net_s.parse::<std::net::Ipv4Addr>(),
            pfx_s.parse::<u8>(),
            ip.parse::<std::net::Ipv4Addr>(),
        ) else {
            return false;
        };
        let mask = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx) };
        (u32::from(target) & mask) == (u32::from(net_ip) & mask)
    };

    // TUN host (172.19.0.1) and NAT peer (172.19.0.2) MUST NOT be excluded!
    assert!(
        !excludes.iter().any(|c| v4_contains(c, "172.19.0.1")),
        "172.19.0.1 must not be in route_exclude_address: {:?}",
        excludes
    );
    assert!(
        !excludes.iter().any(|c| v4_contains(c, "172.19.0.2")),
        "172.19.0.2 must not be in route_exclude_address: {:?}",
        excludes
    );
    // Neighboring RFC1918 172.16.0.0/12 addresses MUST STILL be excluded!
    assert!(excludes.iter().any(|c| v4_contains(c, "172.16.0.1")));
    assert!(excludes.iter().any(|c| v4_contains(c, "172.19.0.4")));
    assert!(excludes.iter().any(|c| v4_contains(c, "172.31.255.254")));
    // FakeIP pool (198.18.0.0/15, including 198.19.x.x) MUST NOT be excluded!
    assert!(
        !excludes.iter().any(|c| v4_contains(c, "198.19.0.1")),
        "FakeIP 198.19.0.1 must not be excluded: {:?}",
        excludes
    );

    if let Some(sb) = find_test_singbox() {
        let report = SingBox114Compiler::preflight_check(&sb, &compiled.config).expect("preflight");
        assert!(
            report.ok,
            "sing-box check failed on CIDR-subtracted tun-in: {}",
            report.stderr
        );
    }
}

#[test]
fn test_proxy_chains_compilation_wireguard_tree_shaking_and_fallback() {
    use bypax_core::route_eval::{evaluate_route_target, latency_sort_key};

    let nodes = build_all_8_protocol_nodes();
    let chains = vec![
        // 3-hop chain ending with WireGuard endpoint -> emitted into `endpoints[]` with detour!
        ProxyChain {
            id: "c-hk-jp-wg".to_string(),
            name: "HK -> JP -> DE WG".to_string(),
            hops: vec![
                "n-ss".to_string(),
                "n-vless".to_string(),
                "n-wg".to_string(),
            ],
            enabled: true,
            real_delay_ms: Some(142),
            exit_ip: None,
            speed_test: None,
            description: None,
            created_at: "2026-11-27T00:00:00Z".to_string(),
        },
        // Unused 2-hop chain must be tree-shaken out of compiled outbounds.
        ProxyChain {
            id: "c-unused".to_string(),
            name: "Unused Chain".to_string(),
            hops: vec!["n-vmess".to_string(), "n-trojan".to_string()],
            enabled: true,
            real_delay_ms: None,
            exit_ip: None,
            speed_test: None,
            description: None,
            created_at: "2026-11-27T00:00:00Z".to_string(),
        },
        // Broken chain referencing a deleted hop node must emit a warning and fall back cleanly.
        ProxyChain {
            id: "c-broken".to_string(),
            name: "Broken Chain".to_string(),
            hops: vec!["n-ss".to_string(), "n-deleted-hop".to_string()],
            enabled: true,
            real_delay_ms: Some(-1),
            exit_ip: None,
            speed_test: None,
            description: None,
            created_at: "2026-11-27T00:00:00Z".to_string(),
        },
    ];

    let rules = vec![
        SimpleRoutingRule {
            id: "r-ai".to_string(),
            title: "AI".to_string(),
            title_en: "AI".to_string(),
            description: "OpenAI".to_string(),
            patterns: vec!["openai.com".to_string()],
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            process_names: Vec::new(),
            protocols: Vec::new(),
            rule_set: None,
            target: "chain:c-hk-jp-wg".to_string(),
            enabled: true,
            priority: 1,
        },
        SimpleRoutingRule {
            id: "r-broken".to_string(),
            title: "Broken".to_string(),
            title_en: "Broken".to_string(),
            description: "Fallback check".to_string(),
            patterns: vec!["broken.example".to_string()],
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            process_names: Vec::new(),
            protocols: Vec::new(),
            rule_set: None,
            target: "chain:c-broken".to_string(),
            enabled: true,
            priority: 2,
        },
    ];

    let settings = AppSettings {
        main_node_id: Some("n-hy2".to_string()),
        ..Default::default()
    };

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &chains,
        groups: &[],
        rules: &rules,
        app_rules: &[],
        extra_ports: &[],
        settings: &settings,
        control_secret: "chain-secret",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Windows,
    })
    .expect("compile chains");

    // 1. Outbounds contain hop-0 (ss, no detour) and hop-1 (vless, detour -> hop-0).
    let outbounds = compiled.config["outbounds"].as_array().unwrap();
    let hop0 = outbounds
        .iter()
        .find(|o| o["tag"] == "chain-c-hk-jp-wg-hop-0")
        .expect("hop-0 outbound must exist");
    assert_eq!(hop0["type"], "shadowsocks");
    assert!(hop0.get("detour").is_none());

    let hop1 = outbounds
        .iter()
        .find(|o| o["tag"] == "chain-c-hk-jp-wg-hop-1")
        .expect("hop-1 outbound must exist");
    assert_eq!(hop1["type"], "vless");
    assert_eq!(hop1["detour"], "chain-c-hk-jp-wg-hop-0");

    // 2. Final WireGuard hop is emitted into `endpoints[]` with detour -> hop-1.
    let endpoints = compiled.config["endpoints"]
        .as_array()
        .expect("endpoints array must exist for WireGuard chain exit");
    let wg_exit = endpoints
        .iter()
        .find(|e| e["tag"] == "chain-c-hk-jp-wg")
        .expect("WireGuard chain exit endpoint must exist");
    assert_eq!(wg_exit["type"], "wireguard");
    assert_eq!(wg_exit["detour"], "chain-c-hk-jp-wg-hop-1");

    // 3. Unused chain must be tree-shaken out completely.
    assert!(!outbounds
        .iter()
        .any(|o| o["tag"].as_str().unwrap_or("").contains("c-unused")));

    // 4. Broken chain triggers a structured warning and its rule falls back to main-exit.
    assert_eq!(compiled.missing_chain_warnings.len(), 1);
    assert_eq!(compiled.missing_chain_warnings[0].chain_id, "c-broken");
    assert_eq!(
        compiled.missing_chain_warnings[0].missing_hop_ids,
        vec!["n-deleted-hop".to_string()]
    );
    let route_rules = compiled.config["route"]["rules"].as_array().unwrap();
    assert!(route_rules.iter().any(|r| {
        r["domain_suffix"] == serde_json::json!(["openai.com"])
            && r["outbound"] == "chain-c-hk-jp-wg"
    }));
    assert!(route_rules.iter().any(|r| {
        r["domain_suffix"] == serde_json::json!(["broken.example"])
            && r["outbound"] == "main-exit"
    }));

    // 5. Route evaluator resolves `chain:<id>` and `latency_sort_key` keeps `-1ms` strictly last.
    let eval = evaluate_route_target(
        "https://api.openai.com/v1/models",
        None,
        &settings,
        &rules,
        &nodes,
        &chains,
        None,
        None,
    );
    assert_eq!(eval.target, "chain:c-hk-jp-wg");
    assert_eq!(eval.resolved_exit_kind, "chain");
    assert_eq!(eval.resolved_node_id.as_deref(), Some("chain:c-hk-jp-wg"));
    assert!(eval.resolved_exit_label.contains("HK -> JP -> DE WG"));

    assert!(latency_sort_key(Some(45)) < latency_sort_key(Some(180)));
    assert!(latency_sort_key(Some(180)) < latency_sort_key(None));
    assert!(latency_sort_key(None) < latency_sort_key(Some(-1)));

    // 6. Validate compiled multi-hop detour + WireGuard endpoint chain config with real sing-box 1.14+.
    if let Some(sb) = find_test_singbox() {
        let report = SingBox114Compiler::preflight_check(&sb, &compiled.config)
            .expect("preflight check on proxy chain config");
        assert!(
            report.ok,
            "sing-box check failed on multi-hop proxy chain config: {}",
            report.stderr
        );
    }
}

#[test]
fn test_subscription_refresh_preserves_node_ids_and_signed_latency_persistence() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut store = Store::open(&tmp.path().join("chains.db"))?;

    let mut hk = NodeIR::new(
        "stable-hk-id",
        Protocol::Vless,
        "HK-IPLC-01",
        "hk1.example.com",
        443,
        "MainSub",
    );
    hk.real_delay_ms = Some(48);
    let mut us = NodeIR::new(
        "stable-us-id",
        Protocol::Trojan,
        "US-LA-01",
        "us1.example.com",
        443,
        "MainSub",
    );
    us.real_delay_ms = Some(-1);
    store.upsert_nodes(&[hk, us])?;

    // Save a ProxyChain referencing the stable node IDs.
    let chain = ProxyChain {
        id: "c-hk-us".to_string(),
        name: "HK -> US".to_string(),
        hops: vec!["stable-hk-id".to_string(), "stable-us-id".to_string()],
        enabled: true,
        real_delay_ms: None,
        exit_ip: None,
        speed_test: None,
        description: None,
        created_at: "2026-11-27T00:00:00Z".to_string(),
    };
    store.upsert_proxy_chain(&chain)?;

    // Record a failed latency result (delay_ms: None -> persisted as Some(-1)) on the chain.
    store.record_latency_result(&LatencyResult {
        node_id: "chain:c-hk-us".to_string(),
        kind: "real".to_string(),
        delay_ms: None,
        error: Some("timeout".to_string()),
        exit_ip: None,
    })?;
    let loaded_chains = store.list_proxy_chains()?;
    assert_eq!(loaded_chains.len(), 1);
    assert_eq!(loaded_chains[0].real_delay_ms, Some(-1));

    // Simulate subscription refresh generating brand-new UUIDs for the exact same servers.
    let refreshed_hk = NodeIR::new(
        "brand-new-uuid-1",
        Protocol::Vless,
        "HK-IPLC-01",
        "HK1.EXAMPLE.COM",
        443,
        "MainSub",
    );
    let refreshed_us = NodeIR::new(
        "brand-new-uuid-2",
        Protocol::Trojan,
        "US-LA-01",
        "us1.example.com",
        443,
        "MainSub",
    );
    let refreshed_jp = NodeIR::new(
        "brand-new-uuid-3",
        Protocol::Hysteria2,
        "JP-Tokyo-01",
        "jp1.example.com",
        8443,
        "MainSub",
    );
    store.replace_group_nodes("MainSub", &[refreshed_hk, refreshed_us, refreshed_jp])?;

    let after = store.list_nodes()?;
    assert_eq!(after.len(), 3);
    let after_hk = after.iter().find(|n| n.remark == "HK-IPLC-01").unwrap();
    let after_us = after.iter().find(|n| n.remark == "US-LA-01").unwrap();
    let after_jp = after.iter().find(|n| n.remark == "JP-Tokyo-01").unwrap();
    assert_eq!(after_hk.id, "stable-hk-id");
    assert_eq!(after_hk.real_delay_ms, Some(48));
    assert_eq!(after_us.id, "stable-us-id");
    assert_eq!(after_us.real_delay_ms, Some(-1));
    assert_eq!(after_jp.id, "brand-new-uuid-3");
    assert_eq!(after_jp.real_delay_ms, None);

    Ok(())
}

#[test]
fn test_http_proxy_all_formats_compile_and_singbox_check() {
    use bypax_core::compiler::compile_proxy_outbound;

    // 1. Standard, explicit :80, omitted port, https, special-char password, Shadowrocket Base64 (with / and =),
    //    Base64 userinfo, IPv6 brackets, host:port:user:pass, bare host:port, and TLS query flags.
    // "alice:s/e=cr@et@198.51.100.11:8888" in base64:
    // "alice:p@ss/w:rd" -> base64
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let b64_full = STANDARD.encode("alice:s/e=cr@et@198.51.100.11:8888");
    let b64_userinfo = STANDARD.encode("bob:pa/ss=123");

    let lines = [
        "http://198.51.100.1:80#HTTP-Port80",
        "http://198.51.100.2#HTTP-Default8080",
        "https://proxy.example.com#HTTPS-Default443",
        "http://user1:p@ss/w:rd@198.51.100.3:3128/connect?tls=1&sni=edge.example.com&skip-cert-verify=1#HTTP-SpecialAuth",
        &format!("http://{}#HTTP-FullBase64", b64_full),
        &format!("http://{}@198.51.100.12:8081#HTTP-UserinfoBase64", b64_userinfo),
        "http://user:pass@[2001:db8::1]:8080#HTTP-IPv6",
        "http://198.51.100.4:9000:u4:p4:extra#HTTP-HostPortUserPass",
        "198.51.100.5:8088:bareuser:barepass#Bare-HostPortUserPass",
        "198.51.100.6:3128#Bare-HostPort",
        "socks5://198.51.100.7:1080:suser:spass#SOCKS-HostPortUserPass",
    ]
    .join("\n");

    let summary = parse_payload(&lines, "HttpTests").expect("parse http batch");
    assert_eq!(
        summary.nodes.len(),
        11,
        "All 11 HTTP/SOCKS formats must parse, skipped={}, warnings={:?}",
        summary.skipped,
        summary.warnings
    );

    assert_eq!(summary.nodes[0].protocol, Protocol::Http);
    assert_eq!(summary.nodes[0].port, 80, "explicit :80 must NOT become 8080");

    assert_eq!(summary.nodes[1].port, 8080);

    assert_eq!(summary.nodes[2].port, 443);
    assert_eq!(summary.nodes[2].tls.as_ref().map(|t| t.enabled), Some(true));

    assert_eq!(summary.nodes[3].username.as_deref(), Some("user1"));
    assert_eq!(summary.nodes[3].password.as_deref(), Some("p@ss/w:rd"));
    assert_eq!(summary.nodes[3].http_path.as_deref(), Some("/connect"));
    assert_eq!(summary.nodes[3].tls.as_ref().map(|t| t.enabled), Some(true));
    assert_eq!(
        summary.nodes[3].tls.as_ref().and_then(|t| t.server_name.as_deref()),
        Some("edge.example.com")
    );
    assert_eq!(summary.nodes[3].tls.as_ref().map(|t| t.insecure), Some(true));

    assert_eq!(summary.nodes[4].server, "198.51.100.11");
    assert_eq!(summary.nodes[4].port, 8888);
    assert_eq!(summary.nodes[4].username.as_deref(), Some("alice"));
    assert_eq!(summary.nodes[4].password.as_deref(), Some("s/e=cr@et"));

    assert_eq!(summary.nodes[5].server, "198.51.100.12");
    assert_eq!(summary.nodes[5].port, 8081);
    assert_eq!(summary.nodes[5].username.as_deref(), Some("bob"));
    assert_eq!(summary.nodes[5].password.as_deref(), Some("pa/ss=123"));

    assert_eq!(
        summary.nodes[6].server, "2001:db8::1",
        "IPv6 brackets must be stripped"
    );
    assert_eq!(summary.nodes[6].port, 8080);

    assert_eq!(summary.nodes[7].server, "198.51.100.4");
    assert_eq!(summary.nodes[7].port, 9000);
    assert_eq!(summary.nodes[7].username.as_deref(), Some("u4"));
    assert_eq!(summary.nodes[7].password.as_deref(), Some("p4:extra"));

    assert_eq!(summary.nodes[8].protocol, Protocol::Http);
    assert_eq!(summary.nodes[8].server, "198.51.100.5");
    assert_eq!(summary.nodes[8].port, 8088);
    assert_eq!(summary.nodes[8].username.as_deref(), Some("bareuser"));
    assert_eq!(summary.nodes[8].password.as_deref(), Some("barepass"));

    assert_eq!(summary.nodes[9].protocol, Protocol::Http);
    assert_eq!(summary.nodes[9].port, 3128);

    assert_eq!(summary.nodes[10].protocol, Protocol::Socks);
    assert_eq!(summary.nodes[10].username.as_deref(), Some("suser"));
    assert_eq!(summary.nodes[10].password.as_deref(), Some("spass"));

    // 2. Clash YAML type: https and sing-box JSON type: https with path & headers
    let clash_https = r#"
proxies:
  - name: "Corp-HTTPS"
    type: https
    server: corp.example.com
    port: 443
    username: u1
    password: p1
    path: /proxy
    headers:
      X-Proxy-Tag: alpha
    skip-cert-verify: true
"#;
    let parsed_clash = parse_payload(clash_https, "ClashHttp").expect("clash https");
    assert_eq!(parsed_clash.nodes.len(), 1);
    assert_eq!(parsed_clash.nodes[0].protocol, Protocol::Http);
    assert_eq!(parsed_clash.nodes[0].tls.as_ref().map(|t| t.enabled), Some(true));
    assert_eq!(parsed_clash.nodes[0].http_path.as_deref(), Some("/proxy"));
    assert_eq!(
        parsed_clash.nodes[0].http_headers.get("X-Proxy-Tag").map(|s| s.as_str()),
        Some("alpha")
    );

    let json_http = r#"{
        "type": "https",
        "tag": "JSON-HTTPS",
        "server": "edge-http.example.com",
        "server_port": 8443,
        "username": "ju",
        "password": "jp",
        "path": "/tunnel",
        "headers": { "X-Client": "bypax" }
    }"#;
    let parsed_json = parse_payload(json_http, "JsonHttp").expect("json https");
    assert_eq!(parsed_json.nodes.len(), 1);
    assert_eq!(parsed_json.nodes[0].tls.as_ref().map(|t| t.enabled), Some(true));
    assert_eq!(parsed_json.nodes[0].http_path.as_deref(), Some("/tunnel"));

    let compiled_http = compile_proxy_outbound(&parsed_json.nodes[0]);
    assert_eq!(compiled_http["type"], "http");
    assert_eq!(compiled_http["path"], "/tunnel");
    assert_eq!(compiled_http["headers"]["X-Client"], "bypax");
    assert!(compiled_http.get("transport").is_none());

    // 3. Real sing-box check -c across all parsed HTTP/HTTPS/SOCKS nodes
    if let Some(sb) = find_test_singbox() {
        let mut all_nodes = summary.nodes;
        all_nodes.extend(parsed_clash.nodes);
        all_nodes.extend(parsed_json.nodes);
        let settings = AppSettings {
            main_node_id: Some(all_nodes[0].id.clone()),
            ..Default::default()
        };
        let mut rules = default_simple_rules();
        rules[0].target = "auto:ALL".to_string();
        let compiled = SingBox114Compiler::compile(&CompileInput {
            nodes: &all_nodes,
            chains: &[],
        groups: &[],
            rules: &rules,
            app_rules: &[],
            extra_ports: &[],
            settings: &settings,
            control_secret: "http-check",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        })
        .expect("compile http nodes");
        let report = SingBox114Compiler::preflight_check(&sb, &compiled.config)
            .expect("preflight check on http nodes");
        assert!(
            report.ok,
            "sing-box check failed on HTTP/HTTPS/SOCKS outbounds: {}",
            report.stderr
        );
    }
}

#[test]
fn test_subscription_rename_preserves_ids_and_metadata_compat() -> Result<()> {
    use bypax_core::model::SubscriptionGroup;

    // Backwards compatibility: deserialize legacy SubscriptionGroup JSON missing new optional fields
    let legacy_json = r#"{
        "id": "sub-legacy",
        "name": "OldName",
        "url": "https://sub.example.com/feed",
        "autoUpdateHours": 24,
        "lastUpdated": null,
        "nodeCount": 2
    }"#;
    let legacy: SubscriptionGroup = serde_json::from_str(legacy_json)?;
    assert_eq!(legacy.group_by, None);
    assert_eq!(legacy.group_rule, None);
    assert_eq!(legacy.user_agent, None);

    let tmp = tempfile::tempdir()?;
    let mut store = Store::open(&tmp.path().join("rename.db"))?;
    let mut n1 = NodeIR::new("stable-1", Protocol::Http, "Node-A", "1.1.1.1", 8080, "OldName");
    n1.real_delay_ms = Some(62);
    let mut n2 = NodeIR::new("stable-2", Protocol::Vless, "Node-B", "2.2.2.2", 443, "OldName");
    n2.real_delay_ms = Some(120);
    let n3 = NodeIR::new("other-1", Protocol::Trojan, "Node-C", "3.3.3.3", 443, "KeepGroup");
    store.upsert_nodes(&[n1, n2, n3])?;

    let renamed = store.rename_node_group("OldName", "RenamedSub")?;
    assert_eq!(renamed, 2);

    let loaded = store.list_nodes()?;
    let l1 = loaded.iter().find(|n| n.id == "stable-1").unwrap();
    let l2 = loaded.iter().find(|n| n.id == "stable-2").unwrap();
    let l3 = loaded.iter().find(|n| n.id == "other-1").unwrap();
    assert_eq!(l1.group, "RenamedSub");
    assert_eq!(l1.real_delay_ms, Some(62));
    assert_eq!(l2.group, "RenamedSub");
    assert_eq!(l2.real_delay_ms, Some(120));
    assert_eq!(l3.group, "KeepGroup");

    let deleted = store.delete_group_nodes("RenamedSub")?;
    assert_eq!(deleted, 2);
    assert_eq!(store.list_nodes()?.len(), 1);
    Ok(())
}

#[test]
fn test_netguard_disable_preserves_external_proxy_idempotent_and_rejects_corrupted_snapshot() {
    #[derive(Default)]
    struct CountingOsState {
        proxy_enable: bool,
        proxy_server: String,
        proxy_override: String,
        dns_servers: Vec<String>,
        restore_calls: usize,
    }

    struct CountingAdapter {
        state: Arc<Mutex<CountingOsState>>,
    }

    impl SystemNetworkAdapter for CountingAdapter {
        fn capture_snapshot(&self) -> Result<NetworkSnapshot> {
            let g = self.state.lock().unwrap();
            Ok(NetworkSnapshot {
                platform: "windows".to_string(),
                proxy_enable: g.proxy_enable,
                proxy_server: g.proxy_server.clone(),
                proxy_override: g.proxy_override.clone(),
                dns_servers: g.dns_servers.clone(),
                captured_at: "2026-12-01T00:00:00Z".to_string(),
                active_sentinel: false,
                macos_services: Vec::new(),
            })
        }

        fn apply_system_proxy(&self, host: &str, port: u16, bypass: &str) -> Result<()> {
            let mut g = self.state.lock().unwrap();
            g.proxy_enable = true;
            g.proxy_server = format!("{}:{}", host, port);
            g.proxy_override = bypass.to_string();
            Ok(())
        }

        fn restore_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<()> {
            let mut g = self.state.lock().unwrap();
            g.restore_calls += 1;
            g.proxy_enable = snapshot.proxy_enable;
            g.proxy_server = snapshot.proxy_server.clone();
            g.proxy_override = snapshot.proxy_override.clone();
            g.dns_servers = snapshot.dns_servers.clone();
            Ok(())
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let os = Arc::new(Mutex::new(CountingOsState {
        proxy_enable: true,
        proxy_server: "corp.proxy.local:3128".to_string(),
        proxy_override: "localhost;*.corp.local".to_string(),
        dns_servers: vec!["10.0.0.53".to_string()],
        restore_calls: 0,
    }));
    let guard = NetGuard::with_adapter(
        tmp.path(),
        CountingAdapter {
            state: Arc::clone(&os),
        },
    );

    // 1. Never taken over: disabling must be a no-op and MUST NOT wipe pre-existing external proxy.
    let restored_none = guard.disable_system_proxy().expect("idempotent disable");
    assert!(!restored_none);
    {
        let g = os.lock().unwrap();
        assert_eq!(g.restore_calls, 0);
        assert!(g.proxy_enable);
        assert_eq!(g.proxy_server, "corp.proxy.local:3128");
        assert_eq!(g.proxy_override, "localhost;*.corp.local");
        assert_eq!(g.dns_servers, vec!["10.0.0.53".to_string()]);
    }

    // 2. Take over, disable once (restores exact external proxy), then disable again (idempotent).
    guard
        .enable_system_proxy("127.0.0.1", 20808)
        .expect("enable");
    assert_eq!(os.lock().unwrap().proxy_server, "127.0.0.1:20808");
    assert!(guard.is_armed());

    let restored_first = guard.disable_system_proxy().expect("first disable");
    assert!(restored_first);
    assert!(!guard.is_armed());
    assert!(!guard.snapshot_path().exists());
    {
        let g = os.lock().unwrap();
        assert_eq!(g.restore_calls, 1);
        assert!(g.proxy_enable);
        assert_eq!(g.proxy_server, "corp.proxy.local:3128");
        assert_eq!(g.proxy_override, "localhost;*.corp.local");
        assert_eq!(g.dns_servers, vec!["10.0.0.53".to_string()]);
    }

    // External tool changes OS proxy afterwards; repeated disable must leave it untouched.
    os.lock().unwrap().proxy_server = "other.tool:9099".to_string();
    let restored_second = guard.disable_system_proxy().expect("second disable");
    assert!(!restored_second);
    {
        let g = os.lock().unwrap();
        assert_eq!(g.restore_calls, 1);
        assert_eq!(g.proxy_server, "other.tool:9099");
    }

    // 3. Corrupted JSON snapshot: must report an explicit error and NEVER write an empty snapshot.
    std::fs::write(guard.snapshot_path(), "{corrupted-json").expect("write corrupted snapshot");
    let err = guard
        .disable_system_proxy()
        .expect_err("corrupted snapshot must fail explicitly");
    assert!(
        err.to_string().to_ascii_lowercase().contains("corrupted"),
        "unexpected error: {}",
        err
    );
    assert!(guard.recover_if_dirty().is_err());
    assert!(guard.snapshot_path().exists());
    {
        let g = os.lock().unwrap();
        assert_eq!(g.restore_calls, 1);
        assert_eq!(g.proxy_server, "other.tool:9099");
        assert_eq!(g.dns_servers, vec!["10.0.0.53".to_string()]);
    }

    // 4. Corrupted macOS snapshot lacking per-service entries must also fail without resetting DNS.
    let bad_macos = NetworkSnapshot {
        platform: "macos:Wi-Fi".to_string(),
        proxy_enable: false,
        proxy_server: String::new(),
        proxy_override: String::new(),
        dns_servers: Vec::new(),
        captured_at: "2026-12-01T00:00:00Z".to_string(),
        active_sentinel: true,
        macos_services: Vec::new(),
    };
    std::fs::write(
        guard.snapshot_path(),
        serde_json::to_string_pretty(&bad_macos).unwrap(),
    )
    .expect("write bad macos snapshot");
    assert!(guard.disable_system_proxy().is_err());
    assert_eq!(os.lock().unwrap().restore_calls, 1);
}

#[test]
fn test_netguard_macos_partial_restore_retains_failed_service_then_clears_on_retry() {
    use bypax_core::model::MacOsServiceSnapshot;
    use bypax_core::netguard::{
        restore_macos_snapshot_with_runner, NetworkSetupRunner, RestoreOutcome,
    };

    struct MockMacOsRunner {
        fail_service: Arc<Mutex<Option<String>>>,
        invocations: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl NetworkSetupRunner for MockMacOsRunner {
        fn run(&self, args: &[String]) -> Result<()> {
            self.invocations.lock().unwrap().push(args.to_vec());
            let svc = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
            if self.fail_service.lock().unwrap().as_deref() == Some(svc)
                && cmd == "-setwebproxystate"
            {
                return Err(anyhow::anyhow!(
                    "networksetup {:?} exited with status 1: permission denied",
                    args
                ));
            }
            Ok(())
        }
    }

    struct MockMacOsAdapter {
        initial_services: Vec<MacOsServiceSnapshot>,
        runner: Arc<MockMacOsRunner>,
    }

    impl SystemNetworkAdapter for MockMacOsAdapter {
        fn capture_snapshot(&self) -> Result<NetworkSnapshot> {
            Ok(NetworkSnapshot {
                platform: "macos:Wi-Fi".to_string(),
                proxy_enable: false,
                proxy_server: String::new(),
                proxy_override: String::new(),
                dns_servers: vec!["1.1.1.1".to_string()],
                captured_at: "2026-12-01T00:00:00Z".to_string(),
                active_sentinel: false,
                macos_services: self.initial_services.clone(),
            })
        }

        fn apply_system_proxy(&self, _host: &str, _port: u16, _bypass: &str) -> Result<()> {
            Ok(())
        }

        fn restore_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<()> {
            match self.restore_snapshot_tracked(snapshot)? {
                RestoreOutcome::Complete => Ok(()),
                RestoreOutcome::Partial { errors, .. } => Err(anyhow::anyhow!(errors.join("; "))),
            }
        }

        fn restore_snapshot_tracked(&self, snapshot: &NetworkSnapshot) -> Result<RestoreOutcome> {
            restore_macos_snapshot_with_runner(self.runner.as_ref(), snapshot)
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let fail_service = Arc::new(Mutex::new(Some("USB 10/100/1000 LAN".to_string())));
    let invocations = Arc::new(Mutex::new(Vec::new()));
    let runner = Arc::new(MockMacOsRunner {
        fail_service: Arc::clone(&fail_service),
        invocations: Arc::clone(&invocations),
    });

    let services = vec![
        MacOsServiceSnapshot {
            service_name: "Wi-Fi".to_string(),
            web_enabled: false,
            dns_servers: vec!["1.1.1.1".to_string()],
            ..Default::default()
        },
        MacOsServiceSnapshot {
            service_name: "USB 10/100/1000 LAN".to_string(),
            web_enabled: true,
            web_server: "corp.local".to_string(),
            web_port: 8080,
            dns_servers: vec!["10.0.0.2".to_string()],
            ..Default::default()
        },
    ];

    let guard = NetGuard::with_adapter(
        tmp.path(),
        MockMacOsAdapter {
            initial_services: services.clone(),
            runner: Arc::clone(&runner),
        },
    );
    guard
        .enable_system_proxy("127.0.0.1", 20808)
        .expect("enable macos proxy");
    assert!(guard.is_armed());

    // First attempt: 1st service (Wi-Fi) succeeds, 2nd service (USB LAN) fails.
    let partial_err = guard
        .disable_system_proxy()
        .expect_err("2nd service failure must fail restore and retain snapshot");
    assert!(partial_err.to_string().contains("USB 10/100/1000 LAN"));
    assert!(guard.snapshot_path().exists(), "snapshot MUST NOT be deleted on partial failure");
    assert!(guard.is_armed());

    let remaining = guard
        .load_persisted_snapshot()
        .expect("remaining snapshot must stay readable");
    assert_eq!(remaining.macos_services.len(), 1);
    assert_eq!(remaining.macos_services[0].service_name, "USB 10/100/1000 LAN");
    assert_eq!(
        remaining.macos_services[0].dns_servers,
        vec!["10.0.0.2".to_string()]
    );

    // Clear recorded invocations and simulate next startup retry after condition clears.
    invocations.lock().unwrap().clear();
    *fail_service.lock().unwrap() = None;

    let guard_next_boot = NetGuard::with_adapter(
        tmp.path(),
        MockMacOsAdapter {
            initial_services: services,
            runner: Arc::clone(&runner),
        },
    );
    let recovered = guard_next_boot
        .recover_if_dirty()
        .expect("retry restore must succeed");
    assert!(recovered);
    assert!(!guard_next_boot.is_armed());
    assert!(
        !guard_next_boot.snapshot_path().exists(),
        "snapshot must be deleted only after all remaining services succeed"
    );

    // Retry must only touch the previously failed service, not re-run Wi-Fi.
    let retry_calls = invocations.lock().unwrap();
    assert!(!retry_calls.is_empty());
    assert!(retry_calls
        .iter()
        .all(|args| args.get(1).map(|s| s.as_str()) == Some("USB 10/100/1000 LAN")));
}

#[test]
fn test_subscription_refresh_rejects_maintenance_html_and_expiry_notice_preserving_nodes() -> Result<()>
{
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use bypax_core::model::SubscriptionGroup;
    use bypax_core::parser::parse_subscription_payload;

    let tmp = tempfile::tempdir()?;
    let mut store = Store::open(&tmp.path().join("sub-validate.db"))?;

    let initial_payload = [
        "vless://11111111-1111-1111-1111-111111111111@jp1.example.com:443?security=tls#JP-Node-1",
        "trojan://pass123@us1.example.com:443?sni=us1.example.com#US-Node-2",
    ]
    .join("\n");

    let sub = SubscriptionGroup {
        id: "sub-alpha".to_string(),
        name: "AlphaSub".to_string(),
        url: "https://sub.example.com/alpha".to_string(),
        auto_update_hours: 24,
        last_updated: None,
        node_count: 0,
        group_by: None,
        group_rule: None,
        user_agent: None,
    };

    let (synced_sub, initial_nodes) = store.apply_subscription_payload(&sub, &initial_payload)?;
    assert_eq!(synced_sub.node_count, 2);
    assert_eq!(initial_nodes.len(), 2);
    let original_ids: Vec<String> = initial_nodes.iter().map(|n| n.id.clone()).collect();
    let original_updated = synced_sub.last_updated.clone();

    // 1. Maintenance HTML page (even containing an https:// status link) MUST be rejected.
    let maintenance_html = r#"<!DOCTYPE html>
<html>
<head><title>503 Service Under Maintenance</title></head>
<body>
<h1>Scheduled Maintenance</h1>
<p>Please check back later.</p>
https://status.example.com/maintenance
</body>
</html>"#;
    assert!(parse_subscription_payload(maintenance_html, &synced_sub.name).is_err());
    assert!(store
        .apply_subscription_payload(&synced_sub, maintenance_html)
        .is_err());

    // Base64-encoded maintenance HTML MUST also be rejected.
    let b64_html = STANDARD.encode(maintenance_html.as_bytes());
    assert!(store
        .apply_subscription_payload(&synced_sub, &b64_html)
        .is_err());

    // 2. Expiry notices (plain text with bare root/path/query renewal URLs, JSON error,
    // and empty body) MUST be rejected without wiping existing nodes.
    for bad_payload in [
        "Your subscription has expired on 2026-11-30.\nPlease renew at:\nhttps://billing.example.com/renew",
        "Your subscription has expired.\nhttps://billing.example.com",
        "https://billing.example.com",
        "https://billing.example.com/",
        "https://billing.example.com/?renew=1",
        "http://status.example.com",
        "https://billing.example.com/#",
        r#"{"error":"subscription expired","code":403}"#,
        "   \n\t  ",
    ] {
        assert!(
            parse_subscription_payload(bad_payload, &synced_sub.name).is_err(),
            "payload must be rejected as non-node response: {bad_payload}"
        );
        assert!(
            store
                .apply_subscription_payload(&synced_sub, bad_payload)
                .is_err(),
            "store refresh must reject payload: {bad_payload}"
        );
    }
    let b64_bare_url = STANDARD.encode(b"https://billing.example.com/?renew=1");
    assert!(store
        .apply_subscription_payload(&synced_sub, &b64_bare_url)
        .is_err());

    // Valid HTTP(S) proxy URIs with explicit markers (credentials, port, or `#remark`)
    // MUST still be accepted by `parse_subscription_payload`.
    for valid_http_uri in [
        "https://proxy.example.com#HTTPS-Default443",
        "https://user:pass@proxy.example.com",
        "https://proxy.example.com:8443",
    ] {
        let parsed = parse_subscription_payload(valid_http_uri, "HttpProxyTest")
            .unwrap_or_else(|e| panic!("valid HTTP(S) proxy URI rejected ({valid_http_uri}): {e}"));
        assert_eq!(parsed.nodes.len(), 1);
    }

    // Existing nodes and subscription metadata MUST remain completely intact.
    let preserved_nodes = store.list_nodes()?;
    assert_eq!(preserved_nodes.len(), 2);
    assert_eq!(
        preserved_nodes.iter().map(|n| n.id.clone()).collect::<Vec<_>>(),
        original_ids
    );
    let preserved_sub = store
        .list_subscriptions()?
        .into_iter()
        .find(|s| s.id == "sub-alpha")
        .expect("sub exists");
    assert_eq!(preserved_sub.node_count, 2);
    assert_eq!(preserved_sub.last_updated, original_updated);

    // 3. Valid Base64 subscription payload succeeds and preserves stable IDs for matching nodes.
    let valid_raw = [
        "vless://11111111-1111-1111-1111-111111111111@jp1.example.com:443?security=tls#JP-Node-1",
        "trojan://pass123@us1.example.com:443?sni=us1.example.com#US-Node-2",
        "hysteria2://hy2pass@sg1.example.com:8443?sni=sg1.example.com#SG-Node-3",
    ]
    .join("\n");
    let valid_b64 = STANDARD.encode(valid_raw.as_bytes());
    let (refreshed_sub, refreshed_nodes) =
        store.apply_subscription_payload(&synced_sub, &valid_b64)?;
    assert_eq!(refreshed_sub.node_count, 3);
    assert_eq!(refreshed_nodes.len(), 3);
    assert_eq!(refreshed_nodes[0].id, original_ids[0]);
    assert_eq!(refreshed_nodes[1].id, original_ids[1]);
    assert_eq!(store.list_nodes()?.len(), 3);

    Ok(())
}

#[test]
fn test_same_name_subscriptions_isolated_across_import_refresh_rename_and_delete() -> Result<()> {
    use bypax_core::model::SubscriptionGroup;

    let tmp = tempfile::tempdir()?;
    let mut store = Store::open(&tmp.path().join("same-name-subs.db"))?;

    let sub_a = SubscriptionGroup {
        id: "sub-a".to_string(),
        name: "SameName".to_string(),
        url: "https://provider-a.example.com/sub".to_string(),
        auto_update_hours: 24,
        last_updated: None,
        node_count: 0,
        group_by: None,
        group_rule: None,
        user_agent: None,
    };
    let sub_b = SubscriptionGroup {
        id: "sub-b".to_string(),
        name: "SameName".to_string(),
        url: "https://provider-b.example.com/sub".to_string(),
        auto_update_hours: 24,
        last_updated: None,
        node_count: 0,
        group_by: None,
        group_rule: None,
        user_agent: None,
    };

    // 1. Same-name import: both subscriptions coexist without clobbering each other's nodes.
    let payload_a1 = "vless://11111111-1111-1111-1111-111111111111@a1.example.com:443?security=tls#ProviderA-JP";
    let payload_b1 = "trojan://passb@b1.example.com:443?sni=b1.example.com#ProviderB-US";

    let (sub_a, mut nodes_a) = store.apply_subscription_payload(&sub_a, payload_a1)?;
    let (sub_b, nodes_b) = store.apply_subscription_payload(&sub_b, payload_b1)?;
    assert_eq!(sub_a.node_count, 1);
    assert_eq!(sub_b.node_count, 1);
    assert_eq!(nodes_a[0].subscription_id.as_deref(), Some("sub-a"));
    assert_eq!(nodes_b[0].subscription_id.as_deref(), Some("sub-b"));
    assert_eq!(store.list_nodes()?.len(), 2);

    // Record cached latency on sub-a's node to confirm refresh preserves ID + latency strictly within sub-a.
    nodes_a[0].real_delay_ms = Some(55);
    store.upsert_nodes(&nodes_a)?;

    // 2. Refresh sub-a: updates ONLY sub-a; sub-b remains untouched.
    let payload_a2 = [
        "vless://11111111-1111-1111-1111-111111111111@a1.example.com:443?security=tls#ProviderA-JP",
        "hysteria2://hy2a@a2.example.com:8443?sni=a2.example.com#ProviderA-SG",
    ]
    .join("\n");
    let (sub_a, refreshed_a) = store.apply_subscription_payload(&sub_a, &payload_a2)?;
    assert_eq!(sub_a.node_count, 2);
    assert_eq!(refreshed_a[0].id, nodes_a[0].id);
    assert_eq!(refreshed_a[0].real_delay_ms, Some(55));
    assert_eq!(store.count_subscription_nodes("sub-a")?, 2);
    assert_eq!(store.count_subscription_nodes("sub-b")?, 1);
    let all_after_refresh = store.list_nodes()?;
    assert_eq!(all_after_refresh.len(), 3);
    assert!(all_after_refresh
        .iter()
        .any(|n| n.id == nodes_b[0].id && n.remark == "ProviderB-US"));

    // 3. Rename sub-a: updates group name ONLY on sub-a's nodes; sub-b keeps "SameName".
    let renamed_count = store.rename_subscription_group("sub-a", "ProviderA-Renamed")?;
    assert_eq!(renamed_count, 2);
    let after_rename = store.list_nodes()?;
    assert_eq!(
        after_rename
            .iter()
            .filter(|n| n.subscription_id.as_deref() == Some("sub-a"))
            .filter(|n| n.group == "ProviderA-Renamed")
            .count(),
        2
    );
    assert_eq!(
        after_rename
            .iter()
            .filter(|n| n.subscription_id.as_deref() == Some("sub-b"))
            .filter(|n| n.group == "SameName")
            .count(),
        1
    );

    // 4. Delete-with-nodes on two same-name subscriptions: deleting sub-c never deletes sub-b's nodes.
    let sub_c = SubscriptionGroup {
        id: "sub-c".to_string(),
        name: "SameName".to_string(),
        url: "https://provider-c.example.com/sub".to_string(),
        auto_update_hours: 24,
        last_updated: None,
        node_count: 0,
        group_by: None,
        group_rule: None,
        user_agent: None,
    };
    let payload_c = "trojan://passc@c1.example.com:443?sni=c1.example.com#ProviderC-UK";
    let (_sub_c, nodes_c) = store.apply_subscription_payload(&sub_c, payload_c)?;
    assert_eq!(store.count_subscription_nodes("sub-c")?, 1);
    assert_eq!(store.count_subscription_nodes("sub-b")?, 1);

    store.delete_subscription("sub-c")?;
    let deleted_c = store.delete_subscription_nodes("sub-c")?;
    assert_eq!(deleted_c, 1);

    let remaining = store.list_nodes()?;
    assert!(!remaining.iter().any(|n| n.id == nodes_c[0].id));
    assert!(remaining
        .iter()
        .any(|n| n.id == nodes_b[0].id && n.group == "SameName"));
    assert_eq!(store.count_subscription_nodes("sub-b")?, 1);
    assert_eq!(store.count_subscription_nodes("sub-a")?, 2);

    Ok(())
}

#[test]
fn test_legacy_sqlite_schema_migrates_subscription_id_smoothly() -> Result<()> {
    use bypax_core::model::SubscriptionGroup;

    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("legacy-v1.db");

    // Seed a legacy DB using the old 4-column `nodes` table (without `subscription_id`).
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute_batch(
            "
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY,
                group_name TEXT NOT NULL,
                sort_order INTEGER NOT NULL DEFAULT 0,
                payload TEXT NOT NULL
            );
            CREATE TABLE subscriptions (
                id TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            );
            ",
        )?;
        let legacy_sub = SubscriptionGroup {
            id: "sub-legacy-1".to_string(),
            name: "LegacyAirport".to_string(),
            url: "https://legacy.example.com/sub".to_string(),
            auto_update_hours: 12,
            last_updated: None,
            node_count: 1,
            group_by: None,
            group_rule: None,
            user_agent: None,
        };
        conn.execute(
            "INSERT INTO subscriptions (id, payload) VALUES (?1, ?2)",
            rusqlite::params![legacy_sub.id, serde_json::to_string(&legacy_sub)?],
        )?;
        let legacy_node = NodeIR::new(
            "n-legacy-1",
            Protocol::Trojan,
            "Legacy-HK-01",
            "hk.legacy.example",
            443,
            "LegacyAirport",
        );
        let manual_node = NodeIR::new(
            "n-manual-1",
            Protocol::Http,
            "Manual-Office",
            "198.51.100.5",
            8080,
            "Manual",
        );
        conn.execute(
            "INSERT INTO nodes (id, group_name, sort_order, payload) VALUES (?1, ?2, 1, ?3)",
            rusqlite::params![
                legacy_node.id,
                legacy_node.group,
                serde_json::to_string(&legacy_node)?
            ],
        )?;
        conn.execute(
            "INSERT INTO nodes (id, group_name, sort_order, payload) VALUES (?1, ?2, 2, ?3)",
            rusqlite::params![
                manual_node.id,
                manual_node.group,
                serde_json::to_string(&manual_node)?
            ],
        )?;
    }

    // Opening with Store::open must migrate schema and backfill `subscription_id` seamlessly.
    let store = Store::open(&db_path)?;
    let nodes = store.list_nodes()?;
    let migrated = nodes.iter().find(|n| n.id == "n-legacy-1").unwrap();
    let manual = nodes.iter().find(|n| n.id == "n-manual-1").unwrap();
    assert_eq!(migrated.subscription_id.as_deref(), Some("sub-legacy-1"));
    assert_eq!(manual.subscription_id, None);

    // Subsequent delete-with-nodes on the migrated subscription removes ONLY its node.
    let deleted = store.delete_subscription_nodes("sub-legacy-1")?;
    assert_eq!(deleted, 1);
    let remaining = store.list_nodes()?;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, "n-manual-1");

    Ok(())
}

#[test]
fn test_subscription_preview_cancel_commit_undo_and_sibling_isolation() -> Result<()> {
    use bypax_core::model::{AppProxyRule, ProxyChain, SimpleRoutingRule, SubscriptionGroup};

    let tmp = tempfile::tempdir()?;
    let mut store = Store::open(&tmp.path().join("sub-preview-undo.db"))?;

    let sub_a = SubscriptionGroup {
        id: "sub-alpha".to_string(),
        name: "AlphaAirport".to_string(),
        url: "https://alpha.example.com/sub".to_string(),
        auto_update_hours: 24,
        last_updated: None,
        node_count: 0,
        group_by: None,
        group_rule: None,
        user_agent: None,
    };
    let sub_b = SubscriptionGroup {
        id: "sub-beta".to_string(),
        name: "BetaAirport".to_string(),
        url: "https://beta.example.com/sub".to_string(),
        auto_update_hours: 24,
        last_updated: None,
        node_count: 0,
        group_by: None,
        group_rule: None,
        user_agent: None,
    };

    let initial_a = [
        "vless://11111111-1111-1111-1111-111111111111@jp-rem.example.com:443?security=tls&sni=jp-rem.example.com#JP-Remove-Me",
        "trojan://pass-old@us-chg.example.com:443?sni=old.sni.example#US-Change-Param",
        "hysteria2://hy2pass@sg-ren.example.com:8443?sni=sg-ren.example.com#SG-Old-Name",
    ]
    .join("\n");
    let initial_b =
        "vless://22222222-2222-2222-2222-222222222222@de-beta.example.com:443?security=tls#DE-Beta-Stay";

    let (_sub_a, mut nodes_a) = store.apply_subscription_payload(&sub_a, &initial_a)?;
    let (sub_b_saved, nodes_b) = store.apply_subscription_payload(&sub_b, initial_b)?;
    assert_eq!(nodes_a.len(), 3);
    assert_eq!(nodes_b.len(), 1);

    let id_removed = nodes_a[0].id.clone();
    let id_changed = nodes_a[1].id.clone();
    let id_renamed = nodes_a[2].id.clone();
    let id_beta = nodes_b[0].id.clone();

    // Persist cached latency on a node to verify Undo restores it faithfully.
    nodes_a[0].real_delay_ms = Some(48);
    store.upsert_nodes(&nodes_a)?;

    // Wire Main Exit, Routing Rule, App Proxy Rule, and Proxy Chain to sub-alpha's nodes.
    let mut settings = store.load_settings()?;
    settings.main_node_id = Some(id_removed.clone());
    store.save_settings(&settings)?;

    store.upsert_rule(&SimpleRoutingRule {
        id: "r-pinned-us".to_string(),
        title: "Pinned US".to_string(),
        title_en: "Pinned US".to_string(),
        description: "openai.com".to_string(),
        patterns: vec!["openai.com".to_string()],
        domain_keywords: Vec::new(),
        ip_cidrs: Vec::new(),
        process_names: Vec::new(),
        protocols: Vec::new(),
        rule_set: None,
        target: id_changed.clone(),
        enabled: true,
        priority: 5,
    })?;

    store.upsert_app_proxy_rule(&AppProxyRule {
        id: "app-pinned-sg".to_string(),
        name: "Cursor SG".to_string(),
        enabled: true,
        priority: 1,
        preset_id: None,
        process_names: vec!["Cursor.exe".to_string()],
        path_prefixes: Vec::new(),
        path_contains: Vec::new(),
        mac_bundle_paths: Vec::new(),
        ignored_external_children: Vec::new(),
        include_children: true,
        domains: Vec::new(),
        dst_cidrs: Vec::new(),
        dst_ports: Vec::new(),
        protocols: vec!["tcp".to_string()],
        target: format!("node:{id_renamed}"),
    })?;

    store.upsert_proxy_chain(&ProxyChain {
        id: "c-alpha-beta".to_string(),
        name: "JP -> DE Chain".to_string(),
        hops: vec![id_removed.clone(), id_beta.clone()],
        enabled: true,
        real_delay_ms: None,
        exit_ip: None,
        speed_test: None,
        description: None,
        created_at: "2026-12-01T00:00:00Z".to_string(),
    })?;

    // 1. Maintenance HTML payload is rejected during preview without changing DB or undo state.
    let html_maint = "<!doctype html><html><body>503 Under Maintenance</body></html>";
    assert!(store
        .preview_subscription_payload("sub-alpha", html_maint, Some("direct"))
        .is_err());
    assert_eq!(store.count_subscription_nodes("sub-alpha")?, 3);
    assert_eq!(store.count_subscription_nodes("sub-beta")?, 1);

    // 2. Valid update payload: removes JP-Remove-Me, changes US-Change-Param (port + SNI),
    // renames SG-Old-Name -> SG-New-Name (same endpoint), and adds TW-Added.
    let updated_a = [
        "trojan://pass-new@us-chg.example.com:8443?sni=new.sni.example#US-Change-Param",
        "hysteria2://hy2pass@sg-ren.example.com:8443?sni=sg-ren.example.com#SG-New-Name",
        "vless://33333333-3333-3333-3333-333333333333@tw-new.example.com:443?security=tls#TW-Added",
    ]
    .join("\n");

    let preview_cancel = store.preview_subscription_payload("sub-alpha", &updated_a, Some("direct"))?;
    assert!(!preview_cancel.requires_legacy_disambiguation);
    assert_eq!(preview_cancel.added.len(), 1);
    assert_eq!(preview_cancel.added[0].remark, "TW-Added");
    assert_eq!(preview_cancel.removed.len(), 1);
    assert_eq!(preview_cancel.removed[0].id, id_removed);
    assert_eq!(preview_cancel.changed.len(), 2);

    let us_chg = preview_cancel
        .changed
        .iter()
        .find(|c| c.node_id == id_changed)
        .expect("US node matched by stable ID");
    assert!(us_chg.changes.iter().any(|d| d.field == "port" && d.before == "443" && d.after == "8443"));
    assert!(us_chg.changes.iter().any(|d| d.field == "tls.sni" && d.before == "old.sni.example" && d.after == "new.sni.example"));

    let sg_ren = preview_cancel
        .changed
        .iter()
        .find(|c| c.node_id == id_renamed)
        .expect("renamed SG node preserves stable ID");
    assert!(sg_ren.changes.iter().any(|d| d.field == "remark" && d.before == "SG-Old-Name" && d.after == "SG-New-Name"));

    // Affected references MUST include Main Exit, Routing Rule, App Rule, and Proxy Chain.
    assert!(preview_cancel
        .affected_references
        .iter()
        .any(|r| r.kind == "main_exit" && r.node_id == id_removed && r.impact == "removed"));
    assert!(preview_cancel
        .affected_references
        .iter()
        .any(|r| r.kind == "routing_rule" && r.target_id == "r-pinned-us" && r.impact == "changed"));
    assert!(preview_cancel
        .affected_references
        .iter()
        .any(|r| r.kind == "app_rule" && r.target_id == "app-pinned-sg" && r.impact == "changed"));
    assert!(preview_cancel
        .affected_references
        .iter()
        .any(|r| r.kind == "proxy_chain" && r.target_id == "c-alpha-beta" && r.impact == "removed"));

    // 3. Cancel preview leaves BOTH subscriptions completely unchanged; canceled token cannot commit.
    assert!(store.cancel_subscription_preview(&preview_cancel.preview_token)?);
    assert_eq!(store.count_subscription_nodes("sub-alpha")?, 3);
    assert_eq!(store.count_subscription_nodes("sub-beta")?, 1);
    assert_eq!(store.load_settings()?.main_node_id.as_deref(), Some(id_removed.as_str()));
    let err_canceled = store
        .commit_subscription_preview("sub-alpha", &preview_cancel.preview_token)
        .expect_err("canceled token must be rejected");
    assert!(err_canceled.to_string().contains("STALE_PREVIEW"));

    // 4. Generate two concurrent previews on same base revision; commit first -> second MUST fail STALE_PREVIEW.
    let p1 = store.preview_subscription_payload("sub-alpha", &updated_a, Some("direct"))?;
    let p2 = store.preview_subscription_payload("sub-alpha", &updated_a, Some("direct"))?;
    assert_eq!(p1.base_revision, p2.base_revision);

    let commit_res = store.commit_subscription_preview("sub-alpha", &p1.preview_token)?;
    assert_eq!(commit_res.applied_nodes, 3);
    assert_eq!(commit_res.undo_info.previous_node_count, 3);
    assert_eq!(store.list_subscription_undos()?.len(), 1);

    let stale_err = store
        .commit_subscription_preview("sub-alpha", &p2.preview_token)
        .expect_err("concurrent stale preview token must be rejected");
    assert!(stale_err.to_string().contains("STALE_PREVIEW"));

    // Verify sub-alpha updated (removed JP, preserved US/SG IDs, added TW) and sub-beta untouched.
    let nodes_after_commit = store.list_nodes()?;
    assert!(!nodes_after_commit.iter().any(|n| n.id == id_removed));
    assert!(nodes_after_commit.iter().any(|n| n.id == id_changed && n.port == 8443));
    assert!(nodes_after_commit.iter().any(|n| n.id == id_renamed && n.remark == "SG-New-Name"));
    assert!(nodes_after_commit.iter().any(|n| n.id == id_beta && n.remark == "DE-Beta-Stay"));
    // Main exit safely fell back since removed node was main exit.
    assert_ne!(
        store.load_settings()?.main_node_id.as_deref(),
        Some(id_removed.as_str())
    );

    // 5. One-step Undo restores exact original node IDs, parameters, latency, and Main Exit,
    // while leaving sub-beta and all rule/chain references intact.
    let undo_res = store.undo_subscription_refresh("sub-alpha")?;
    assert_eq!(undo_res.restored_nodes, 3);
    assert_eq!(undo_res.restored_main_node_id.as_deref(), Some(id_removed.as_str()));
    assert_eq!(
        store.load_settings()?.main_node_id.as_deref(),
        Some(id_removed.as_str())
    );

    let nodes_after_undo = store.list_nodes()?;
    let restored_jp = nodes_after_undo
        .iter()
        .find(|n| n.id == id_removed)
        .expect("removed node ID restored");
    assert_eq!(restored_jp.real_delay_ms, Some(48));
    let restored_us = nodes_after_undo
        .iter()
        .find(|n| n.id == id_changed)
        .expect("changed node restored");
    assert_eq!(restored_us.port, 443);
    let restored_sg = nodes_after_undo
        .iter()
        .find(|n| n.id == id_renamed)
        .expect("renamed node restored");
    assert_eq!(restored_sg.remark, "SG-Old-Name");
    assert!(!nodes_after_undo.iter().any(|n| n.remark == "TW-Added"));

    // Sibling subscription sub-beta stayed completely untouched throughout.
    let beta_nodes: Vec<_> = nodes_after_undo
        .iter()
        .filter(|n| n.subscription_id.as_deref() == Some("sub-beta"))
        .collect();
    assert_eq!(beta_nodes.len(), 1);
    assert_eq!(beta_nodes[0].id, id_beta);
    let beta_sub = store
        .list_subscriptions()?
        .into_iter()
        .find(|s| s.id == "sub-beta")
        .unwrap();
    assert_eq!(beta_sub.last_updated, sub_b_saved.last_updated);

    // Rules and proxy chain still point to the exact restored node IDs.
    let chain_after = store
        .list_proxy_chains()?
        .into_iter()
        .find(|c| c.id == "c-alpha-beta")
        .unwrap();
    assert_eq!(chain_after.hops, vec![id_removed, id_beta]);

    // Strictly one-step undo: calling Undo a second time returns an error.
    assert!(store.list_subscription_undos()?.is_empty());
    assert!(store.undo_subscription_refresh("sub-alpha").is_err());

    Ok(())
}

#[test]
fn test_legacy_same_name_subscriptions_require_explicit_disambiguation_before_commit() -> Result<()> {
    use bypax_core::model::SubscriptionGroup;

    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("legacy-dup-subs.db");

    // Seed a legacy 4-column DB with TWO subscriptions sharing the exact same display name
    // and two unowned legacy nodes (`subscription_id IS NULL`).
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute_batch(
            "
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY,
                group_name TEXT NOT NULL,
                sort_order INTEGER NOT NULL DEFAULT 0,
                payload TEXT NOT NULL
            );
            CREATE TABLE subscriptions (
                id TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            );
            ",
        )?;
        for (id, url) in [
            ("sub-dup-1", "https://dup1.example.com/sub"),
            ("sub-dup-2", "https://dup2.example.com/sub"),
        ] {
            let sub = SubscriptionGroup {
                id: id.to_string(),
                name: "SharedLegacy".to_string(),
                url: url.to_string(),
                auto_update_hours: 24,
                last_updated: None,
                node_count: 1,
                group_by: None,
                group_rule: None,
                user_agent: None,
            };
            conn.execute(
                "INSERT INTO subscriptions (id, payload) VALUES (?1, ?2)",
                rusqlite::params![sub.id, serde_json::to_string(&sub)?],
            )?;
        }
        for (idx, nid) in ["n-leg-1", "n-leg-2"].iter().enumerate() {
            let n = NodeIR::new(
                *nid,
                Protocol::Trojan,
                format!("Legacy-Node-{}", idx + 1),
                format!("leg{}.example.com", idx + 1),
                443,
                "SharedLegacy",
            );
            conn.execute(
                "INSERT INTO nodes (id, group_name, sort_order, payload) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![n.id, n.group, (idx + 1) as i64, serde_json::to_string(&n)?],
            )?;
        }
    }

    let mut store = Store::open(&db_path)?;
    let incoming = "vless://44444444-4444-4444-4444-444444444444@fresh.example.com:443?security=tls#Fresh-Node";

    // Preview detects legacy same-name ambiguity and blocks commit until disambiguated.
    let preview = store.preview_subscription_payload("sub-dup-1", incoming, None)?;
    assert!(preview.requires_legacy_disambiguation);
    let amb = preview.legacy_ambiguity.as_ref().expect("ambiguity info");
    assert_eq!(amb.group_name, "SharedLegacy");
    assert_eq!(amb.unowned_node_count, 2);
    assert_eq!(amb.candidates.len(), 2);

    let err_commit = store
        .commit_subscription_preview("sub-dup-1", &preview.preview_token)
        .expect_err("commit must block until legacy ambiguity is resolved");
    assert!(err_commit.to_string().contains("LEGACY_SUBSCRIPTION_AMBIGUITY"));

    // Resolve by keeping legacy unowned nodes as a separate manual group.
    let moved = store.resolve_legacy_subscription_ownership("sub-dup-1", false)?;
    assert_eq!(moved, 2);

    // Pre-resolution preview token is now invalidated.
    let stale_after_resolve = store
        .commit_subscription_preview("sub-dup-1", &preview.preview_token)
        .expect_err("old preview must be stale after ownership resolution");
    assert!(stale_after_resolve.to_string().contains("STALE_PREVIEW"));

    // Recalculated preview has no ambiguity and commits cleanly without touching moved manual nodes.
    let clean_preview = store.preview_subscription_payload("sub-dup-1", incoming, None)?;
    assert!(!clean_preview.requires_legacy_disambiguation);
    assert!(clean_preview.legacy_ambiguity.is_none());
    let committed = store.commit_subscription_preview("sub-dup-1", &clean_preview.preview_token)?;
    assert_eq!(committed.applied_nodes, 1);

    let all_nodes = store.list_nodes()?;
    assert_eq!(all_nodes.len(), 3);
    assert_eq!(
        all_nodes
            .iter()
            .filter(|n| n.subscription_id.is_none() && n.group == "SharedLegacy (Manual)")
            .count(),
        2
    );
    assert_eq!(store.count_subscription_nodes("sub-dup-1")?, 1);
    assert_eq!(store.count_subscription_nodes("sub-dup-2")?, 0);

    Ok(())
}

#[test]
fn test_router_mode_groups_paired_ports_heterogeneous_and_auth() -> anyhow::Result<()> {
    use bypax_core::model::{OutboundGroup, OutboundGroupKind, RouterSettings};

    let mut nodes = vec![
        NodeIR::new("n-au-hy2", Protocol::Hysteria2, "AU edge-au HY2", "198.51.100.10", 8443, "edge-au"),
        NodeIR::new("n-au-vless", Protocol::Vless, "AU edge-au VLESS", "198.51.100.10", 9443, "edge-au"),
        NodeIR::new("n-au-wss", Protocol::Vless, "AU edge-au CDN", "127.0.0.1", 20443, "edge-au"),
        NodeIR::new("n-us-hy2", Protocol::Hysteria2, "US edge-us HY2", "198.51.100.20", 443, "edge-us"),
        NodeIR::new("n-us-anytls", Protocol::Anytls, "US edge-us AnyTLS", "198.51.100.20", 8443, "edge-us"),
        NodeIR::new("n-unused-dead", Protocol::Vless, "Dead Unused Node", "198.51.100.99", 443, "junk"),
    ];
    for n in &mut nodes {
        n.password = Some("test-pass".to_string());
        n.uuid = Some("11111111-2222-3333-4444-555555555555".to_string());
    }

    let groups = vec![
        OutboundGroup {
            id: "edge-au-direct".to_string(),
            name: "edge-au Direct".to_string(),
            kind: OutboundGroupKind::AutoSelector,
            members: vec!["n-au-hy2".to_string(), "n-au-vless".to_string()],
            default_member: None,
            machine_id: Some("edge-au".to_string()),
            lane: Some("direct".to_string()),
            region: Some("AU".to_string()),
            urltest_url: None,
            interval: None,
            tolerance: None,
            auto_failback: true,
            managed_by: None,
        },
        OutboundGroup {
            id: "edge-au-cdn".to_string(),
            name: "edge-au CDN".to_string(),
            kind: OutboundGroupKind::Selector,
            members: vec!["n-au-wss".to_string()],
            default_member: None,
            machine_id: Some("edge-au".to_string()),
            lane: Some("cdn".to_string()),
            region: Some("AU".to_string()),
            urltest_url: None,
            interval: None,
            tolerance: None,
            auto_failback: true,
            managed_by: None,
        },
        // Heterogeneous machine: edge-us direct-only (no CDN group).
        OutboundGroup {
            id: "edge-us-direct".to_string(),
            name: "edge-us Direct".to_string(),
            kind: OutboundGroupKind::AutoSelector,
            members: vec!["n-us-hy2".to_string(), "n-us-anytls".to_string()],
            default_member: None,
            machine_id: Some("edge-us".to_string()),
            lane: Some("direct".to_string()),
            region: Some("US".to_string()),
            urltest_url: None,
            interval: None,
            tolerance: None,
            auto_failback: true,
            managed_by: None,
        },
    ];

    let ports = vec![
        InboundPort {
            id: "port-10801".to_string(),
            port: 10801,
            note: "edge-au Direct".to_string(),
            note_en: "edge-au Direct".to_string(),
            target: "group:edge-au-direct".to_string(),
            enabled: true,
            allow_lan: true,
            machine_id: Some("edge-au".to_string()),
            lane: Some("direct".to_string()),
            ..Default::default()
        },
        InboundPort {
            id: "port-10802".to_string(),
            port: 10802,
            note: "edge-au CDN".to_string(),
            note_en: "edge-au CDN".to_string(),
            target: "group:edge-au-cdn".to_string(),
            enabled: true,
            allow_lan: true,
            machine_id: Some("edge-au".to_string()),
            lane: Some("cdn".to_string()),
            ..Default::default()
        },
        InboundPort {
            id: "port-10803".to_string(),
            port: 10803,
            note: "edge-us Direct".to_string(),
            note_en: "edge-us Direct".to_string(),
            target: "group:edge-us-direct".to_string(),
            enabled: true,
            allow_lan: true,
            machine_id: Some("edge-us".to_string()),
            lane: Some("direct".to_string()),
            ..Default::default()
        },
        // Folded 10808 Home Direct port (overrides default mixed_port 10808 cleanly).
        InboundPort {
            id: "port-home-direct".to_string(),
            port: 10808,
            note: "Router Home Direct".to_string(),
            note_en: "Router Home Direct".to_string(),
            target: "direct".to_string(),
            enabled: true,
            allow_lan: false,
            listen_addr: Some("198.51.100.1".to_string()),
            ..Default::default()
        },
    ];

    let settings = AppSettings {
        mixed_port: 10808,
        main_node_id: Some("group:edge-us-direct".to_string()),
        router: RouterSettings {
            enabled: true,
            transparent_mode: "redirect_tproxy".to_string(),
            port_auth_enabled: true,
            port_auth_username: Some("macuser".to_string()),
            port_auth_password: Some("macpass".to_string()),
            direct_domain_suffixes: vec!["example.internal".to_string()],
            ..Default::default()
        },
        ..Default::default()
    };

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &groups,
        rules: &default_simple_rules(),
        app_rules: &[],
        extra_ports: &ports,
        settings: &settings,
        control_secret: "router-secret",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Linux,
    })?;

    // Tree-shaking: dead node must NOT be emitted.
    assert!(!compiled.reachable_node_ids.contains(&"n-unused-dead".to_string()));
    assert_eq!(compiled.reachable_nodes, 5);

    // Check Linux router route settings (`default_mark: 100`, `find_process: false`).
    let route = &compiled.config["route"];
    assert_eq!(route["default_mark"], 100);
    assert_eq!(route["find_process"], false);

    // Check transparent inbounds + 4 extra ports (including 10808 without collision) and unified auth.
    let inbounds = compiled.config["inbounds"].as_array().unwrap();
    let tags: Vec<&str> = inbounds.iter().filter_map(|i| i["tag"].as_str()).collect();
    assert!(tags.contains(&"dns-in"));
    assert!(tags.contains(&"redirect-in"));
    assert!(tags.contains(&"tproxy-in"));
    assert!(tags.contains(&"port-10801"));
    assert!(tags.contains(&"port-10802"));
    assert!(tags.contains(&"port-10803"));
    assert!(tags.contains(&"port-home-direct"));
    assert!(!tags.contains(&"in-10808"), "extra port 10808 should cleanly override default mixed port");

    let p10803 = inbounds.iter().find(|i| i["tag"] == "port-10803").unwrap();
    assert_eq!(p10803["users"][0]["username"], "macuser");
    assert_eq!(p10803["users"][0]["password"], "macpass");
    let phome = inbounds.iter().find(|i| i["tag"] == "port-home-direct").unwrap();
    assert_eq!(phome["listen"], "198.51.100.1");

    // Check synthesized AutoSelector + Selector outbounds.
    let outbounds = compiled.config["outbounds"].as_array().unwrap();
    let ob_tags: Vec<&str> = outbounds.iter().filter_map(|o| o["tag"].as_str()).collect();
    assert!(ob_tags.contains(&"grp-edge-au-direct"));
    assert!(ob_tags.contains(&"auto-grp-edge-au-direct"));
    assert!(ob_tags.contains(&"grp-edge-au-cdn"));
    assert!(ob_tags.contains(&"grp-edge-us-direct"));
    assert!(ob_tags.contains(&"auto-grp-edge-us-direct"));
    assert!(!ob_tags.contains(&"n-unused-dead"));

    let main_exit = outbounds.iter().find(|o| o["tag"] == "main-exit").unwrap();
    assert_eq!(main_exit["default"], "grp-edge-us-direct");

    // Dedicated ports with bypass_route_mode must sit BEFORE clash_mode:direct and clash_mode:global!
    let r_rules = route["rules"].as_array().unwrap();
    let idx_p10803 = r_rules
        .iter()
        .position(|r| r["inbound"] == serde_json::json!(["port-10803"]))
        .expect("port-10803 rule");
    let idx_clash_direct = r_rules
        .iter()
        .position(|r| r["clash_mode"] == "direct")
        .expect("clash_mode direct rule");
    assert!(
        idx_p10803 < idx_clash_direct,
        "dedicated port rules must precede clash_mode rules"
    );
    assert_eq!(r_rules[idx_p10803]["outbound"], "grp-edge-us-direct");

    // Store persistence round-trip for outbound_groups.
    let tmp = tempfile::tempdir()?;
    let store = Store::open(&tmp.path().join("router.db"))?;
    for g in &groups {
        store.upsert_group(g)?;
    }
    let loaded_groups = store.list_groups()?;
    assert_eq!(loaded_groups.len(), 3);
    assert_eq!(loaded_groups[2].id, "edge-us-direct");
    assert!(store.delete_group("edge-au-cdn")?);
    assert_eq!(store.list_groups()?.len(), 2);

    // If real sing-box binary is available, run preflight check (strip default_mark on non-Linux hosts).
    if let Some(sb) = find_test_singbox() {
        let mut check_cfg = compiled.config.clone();
        if !cfg!(target_os = "linux") {
            if let Some(obj) = check_cfg["route"].as_object_mut() {
                obj.remove("default_mark");
            }
        }
        let report = SingBox114Compiler::preflight_check(&sb, &check_cfg)?;
        assert!(
            report.ok,
            "sing-box v1.14 router config check failed: stderr={} stdout={}",
            report.stderr, report.stdout
        );
        assert!(
            report.deprecated_warnings.is_empty(),
            "unexpected deprecation warnings: {:?}",
            report.deprecated_warnings
        );
    }

    Ok(())
}

#[test]
fn test_validate_elf_binary_aarch64_and_mismatch() -> anyhow::Result<()> {
    use bypax_core::updater::{validate_elf_binary, ELF_MACHINE_AARCH64, ELF_MACHINE_X86_64};

    let tmp = tempfile::tempdir()?;
    let elf_path = tmp.path().join("bypax-routerd");
    let mut bytes = vec![0u8; 4096];
    bytes[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    bytes[4] = 2; // 64-bit
    bytes[5] = 1; // little-endian
    bytes[18..20].copy_from_slice(&ELF_MACHINE_AARCH64.to_le_bytes());
    std::fs::write(&elf_path, &bytes)?;

    validate_elf_binary(&elf_path, 1024, Some(ELF_MACHINE_AARCH64))?;
    assert!(validate_elf_binary(&elf_path, 1024, Some(ELF_MACHINE_X86_64)).is_err());
    assert!(validate_elf_binary(&elf_path, 8192, Some(ELF_MACHINE_AARCH64)).is_err());
    Ok(())
}

#[test]
fn test_router_adblock_dns_rule_uses_predefined_nxdomain() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let rule_cache = bypax_core::rule_cache::RuleCache::new(tmp.path().to_path_buf());
    std::fs::write(tmp.path().join("geosite-category-ads-all.srs"), b"SRS\x01")?;

    let mut settings = AppSettings::default();
    settings.router.enabled = true;
    settings.router.adblock_enabled = true;
    settings.main_node_id = Some("n1".to_string());

    let node = NodeIR::new(
        "n1",
        Protocol::Hysteria2,
        "Demo",
        "198.51.100.10",
        443,
        "g",
    );
    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &[node],
        chains: &[],
        groups: &[],
        rules: &[],
        app_rules: &[],
        extra_ports: &[],
        settings: &settings,
        control_secret: "secret",
        cache_db_path: None,
        rule_cache: Some(&rule_cache),
        platform: CompilePlatform::Linux,
    })?;

    let dns_rules = compiled.config["dns"]["rules"]
        .as_array()
        .expect("dns.rules array");
    let ad_rule = dns_rules
        .iter()
        .find(|r| r["rule_set"] == serde_json::json!(["geosite-category-ads-all"]))
        .expect("adblock dns rule must exist");
    assert_eq!(ad_rule["action"], "predefined");
    assert_eq!(ad_rule["rcode"], "NXDOMAIN");
    Ok(())
}

#[test]
fn test_fallback_group_compilation_app_proxy_binding_and_route_eval() -> anyhow::Result<()> {
    use bypax_core::compiler::build_app_proxy_target_bindings_with_groups;
    use bypax_core::model::{AppProxyRule, OutboundGroup, OutboundGroupKind, SimpleRoutingRule};
    use bypax_core::route_eval::evaluate_route_target_with_groups;

    let mut hy2 = NodeIR::new(
        "n-edge-hy2",
        Protocol::Hysteria2,
        "edge-au HY2",
        "edge-au.example.com",
        8443,
        "Self",
    );
    hy2.region = "AU".to_string();
    hy2.password = Some("pw".to_string());

    let mut tuic = NodeIR::new(
        "n-edge-tuic",
        Protocol::Tuic,
        "edge-au TUIC",
        "edge-au.example.com",
        9443,
        "Self",
    );
    tuic.region = "AU".to_string();
    tuic.uuid = Some("11111111-2222-3333-4444-555555555555".to_string());
    tuic.password = Some("pw".to_string());

    let mut anytls = NodeIR::new(
        "n-edge-anytls",
        Protocol::Anytls,
        "edge-au AnyTLS",
        "edge-au.example.com",
        10443,
        "Self",
    );
    anytls.region = "AU".to_string();
    anytls.password = Some("pw".to_string());

    let nodes = vec![hy2, tuic, anytls];
    let groups = vec![OutboundGroup {
        id: "edge-au-safe".to_string(),
        name: "Edge-AU Failover".to_string(),
        kind: OutboundGroupKind::Fallback,
        members: vec![
            "n-edge-hy2".to_string(),
            "n-edge-tuic".to_string(),
            "n-edge-anytls".to_string(),
        ],
        default_member: None,
        machine_id: Some("edge-au".to_string()),
        lane: None,
        region: Some("AU".to_string()),
        urltest_url: None,
        interval: Some("30s".to_string()),
        tolerance: None,
        auto_failback: true,
        managed_by: None,
    }];

    let rules = vec![SimpleRoutingRule {
        id: "r-ai".to_string(),
        title: "AI".to_string(),
        title_en: "AI".to_string(),
        description: "chatgpt.com".to_string(),
        patterns: vec!["chatgpt.com".to_string()],
        domain_keywords: vec![],
        ip_cidrs: vec![],
        process_names: vec![],
        protocols: vec![],
        rule_set: None,
        target: "group:edge-au-safe".to_string(),
        enabled: true,
        priority: 10,
    }];
    let app_rules = vec![AppProxyRule {
        id: "a-cursor".to_string(),
        name: "Cursor".to_string(),
        enabled: true,
        priority: 10,
        preset_id: None,
        process_names: vec!["Cursor.exe".to_string()],
        path_prefixes: vec![],
        path_contains: vec![],
        mac_bundle_paths: vec![],
        ignored_external_children: vec![],
        include_children: true,
        domains: vec![],
        dst_cidrs: vec![],
        dst_ports: vec![],
        protocols: vec![],
        target: "group:edge-au-safe".to_string(),
    }];

    let settings = AppSettings {
        main_node_id: Some("group:edge-au-safe".to_string()),
        app_proxy_enabled: true,
        ..Default::default()
    };

    let bindings = build_app_proxy_target_bindings_with_groups(&app_rules, &nodes, &[], &groups);
    assert!(
        bindings
            .iter()
            .any(|b| b.target == "group:edge-au-safe" && b.auth_user == "bx_group_edge_au_safe")
    );

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &groups,
        rules: &rules,
        app_rules: &app_rules,
        extra_ports: &[],
        settings: &settings,
        control_secret: "secret",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Windows,
    })?;

    let outbounds = compiled.config["outbounds"].as_array().expect("outbounds");
    let grp_out = outbounds
        .iter()
        .find(|o| o["tag"] == "grp-edge-au-safe")
        .expect("compiled fallback group outbound");
    assert_eq!(grp_out["type"], "selector");
    assert_eq!(grp_out["default"], "n-edge-hy2");
    assert_eq!(
        grp_out["outbounds"],
        serde_json::json!(["n-edge-hy2", "n-edge-tuic", "n-edge-anytls"])
    );

    let route_rules = compiled.config["route"]["rules"]
        .as_array()
        .expect("route.rules");
    assert!(route_rules.iter().any(|r| {
        r["inbound"] == serde_json::json!(["app-proxy-in"])
            && r["auth_user"] == serde_json::json!(["bx_group_edge_au_safe"])
            && r["outbound"] == "grp-edge-au-safe"
    }));

    let eval = evaluate_route_target_with_groups(
        "chatgpt.com",
        None,
        &settings,
        &rules,
        &nodes,
        &[],
        &groups,
        None,
        None,
    );
    assert_eq!(eval.resolved_exit_kind, "group");
    assert_eq!(eval.resolved_exit_label, "Edge-AU Failover");
    assert_eq!(eval.resolved_node_id.as_deref(), Some("group:edge-au-safe"));
    assert_eq!(eval.resolved_node_region.as_deref(), Some("AU"));
    Ok(())
}

#[test]
fn test_group_probe_inbound_compiled_deterministically_and_isolated() -> Result<()> {
    use bypax_core::model::{OutboundGroup, OutboundGroupKind};
    let n1 = NodeIR::new("n-node-tuic", Protocol::Vless, "node-tw-tuic", "203.0.113.10", 443, "Self");
    let n2 = NodeIR::new("n-node-hy2", Protocol::Vless, "node-tw-hy2", "203.0.113.10", 444, "Self");
    let nodes = vec![n1, n2];
    let group = OutboundGroup {
        id: "node-tw-safe".to_string(),
        name: "node-tw Failover".to_string(),
        kind: OutboundGroupKind::Fallback,
        members: vec!["n-node-tuic".to_string(), "n-node-hy2".to_string()],
        default_member: Some("n-node-tuic".to_string()),
        machine_id: None,
        lane: None,
        region: Some("TW".to_string()),
        urltest_url: None,
        interval: Some("30s".to_string()),
        tolerance: None,
        auto_failback: true,
        managed_by: None,
    };
    let groups = vec![group];
    let settings = AppSettings {
        main_node_id: Some("group:node-tw-safe".to_string()),
        ..AppSettings::default()
    };

    let input = CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &groups,
        rules: &[],
        app_rules: &[],
        extra_ports: &[],
        settings: &settings,
        control_secret: "stable-secret",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Windows,
    };

    let c1 = SingBox114Compiler::compile_with_xray_and_probe_port(&input, None, Some(18421))?;
    let c2 = SingBox114Compiler::compile_with_xray_and_probe_port(&input, None, Some(18421))?;
    assert_eq!(
        serde_json::to_string(&c1.config)?,
        serde_json::to_string(&c2.config)?,
        "Pinned group_probe_port must keep canonical compiled config deterministic"
    );

    let probe = c1
        .group_probe
        .as_ref()
        .expect("reachable group must emit group_probe metadata");
    assert_eq!(probe.port, 18421);
    assert_eq!(probe.password, "stable-secret");
    assert!(probe.tag_users.contains_key("n-node-tuic"));
    assert!(probe.tag_users.contains_key("n-node-hy2"));

    let inbounds = c1.config["inbounds"].as_array().expect("inbounds");
    let probe_in = inbounds
        .iter()
        .find(|i| i["tag"] == "group-probe-in")
        .expect("group-probe-in inbound must exist");
    assert_eq!(probe_in["type"], "socks");
    assert_eq!(probe_in["listen"], "127.0.0.1");
    assert_eq!(probe_in["listen_port"], 18421);

    let rules = c1.config["route"]["rules"].as_array().expect("route.rules");
    let first_probe_idx = rules
        .iter()
        .position(|r| r["inbound"] == serde_json::json!(["group-probe-in"]))
        .expect("group-probe-in route rule must exist");
    let sniff_idx = rules
        .iter()
        .position(|r| r["action"] == "sniff")
        .expect("sniff rule must exist");
    let clash_direct_idx = rules
        .iter()
        .position(|r| r["clash_mode"] == "direct")
        .expect("clash_mode direct rule must exist");
    assert!(
        first_probe_idx < sniff_idx && first_probe_idx < clash_direct_idx,
        "group-probe-in rules must sit before sniff and clash_mode rules"
    );

    // Without reachable outbound groups, group-probe-in must NOT be emitted.
    let no_group_settings = AppSettings {
        main_node_id: Some("n-node-tuic".to_string()),
        ..AppSettings::default()
    };
    let c_no_group = SingBox114Compiler::compile_with_xray_and_probe_port(
        &CompileInput {
            nodes: &nodes,
            chains: &[],
            groups: &[],
            rules: &[],
            app_rules: &[],
            extra_ports: &[],
            settings: &no_group_settings,
            control_secret: "stable-secret",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        },
        None,
        Some(18421),
    )?;
    assert!(c_no_group.group_probe.is_none());
    assert!(
        !c_no_group.config["inbounds"]
            .as_array()
            .expect("inbounds")
            .iter()
            .any(|i| i["tag"] == "group-probe-in")
    );

    if let Some(sb) = find_test_singbox() {
        let report = SingBox114Compiler::preflight_check(&sb, &c1.config)?;
        assert!(
            report.ok,
            "sing-box check failed with group-probe-in: {}",
            report.stderr
        );
        assert!(
            report.deprecated_warnings.is_empty(),
            "unexpected deprecation warnings: {:?}",
            report.deprecated_warnings
        );
    }

    Ok(())
}

#[tokio::test]
async fn test_fallback_watchdog_group_probe_matches_warm_rtt_and_hides_from_connections() {
    use bypax_core::control::ControlClient;
    use bypax_core::failover::FallbackWatchdog;
    use bypax_core::model::{OutboundGroup, OutboundGroupKind};
    use bypax_core::supervisor::spawn_managed_process;
    use std::net::TcpListener;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as AsyncTcpListener;

    let Some(sb) = find_test_singbox() else {
        eprintln!("Skipping live group-probe warm RTT test (set BYPAX_TEST_SINGBOX)");
        return;
    };

    // Mock HTTP CONNECT proxy adding 240ms handshake overhead on new tunnels, 0ms on keep-alive.
    let mock_listener = AsyncTcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let mock_port = mock_listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = mock_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("CONNECT ") {
                    let header_end = req.find("\r\n\r\n").map(|i| i + 4).unwrap_or(n);
                    let has_pipelined_inner = header_end < n;
                    tokio::time::sleep(Duration::from_millis(240)).await;
                    if socket
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if has_pipelined_inner
                        && socket
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
                            )
                            .await
                            .is_err()
                    {
                        return;
                    }
                    while let Ok(rn) = socket.read(&mut buf).await {
                        if rn == 0 {
                            break;
                        }
                        if socket
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
                            )
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                } else if req.starts_with("GET ") || req.starts_with("HEAD ") {
                    tokio::time::sleep(Duration::from_millis(240)).await;
                    let _ = socket
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });

    let alloc_port = || {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        l.local_addr().unwrap().port()
    };
    let mixed_port = alloc_port();
    let control_port = alloc_port();
    let probe_port = alloc_port();

    let primary = NodeIR::new(
        "n-primary",
        Protocol::Http,
        "Mock-Primary",
        "127.0.0.1",
        mock_port,
        "Test",
    );
    let backup = NodeIR::new(
        "n-backup",
        Protocol::Http,
        "Mock-Backup",
        "127.0.0.1",
        mock_port,
        "Test",
    );
    let nodes = vec![primary, backup];
    let group = OutboundGroup {
        id: "mock-failover".to_string(),
        name: "Mock Failover".to_string(),
        kind: OutboundGroupKind::Fallback,
        members: vec!["n-primary".to_string(), "n-backup".to_string()],
        default_member: Some("n-primary".to_string()),
        machine_id: None,
        lane: None,
        region: Some("TW".to_string()),
        urltest_url: None,
        interval: Some("30s".to_string()),
        tolerance: None,
        auto_failback: true,
        managed_by: None,
    };
    let groups = vec![group.clone()];

    let settings = AppSettings {
        mixed_port,
        control_port,
        main_node_id: Some("group:mock-failover".to_string()),
        cache_file_enabled: false,
        dns_fake_ip: false,
        log_level: "error".to_string(),
        ..AppSettings::default()
    };

    let secret = "probe-test-secret";
    let compiled = SingBox114Compiler::compile_with_xray_and_probe_port(
        &CompileInput {
            nodes: &nodes,
            chains: &[],
            groups: &groups,
            rules: &[],
            app_rules: &[],
            extra_ports: &[],
            settings: &settings,
            control_secret: secret,
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        },
        None,
        Some(probe_port),
    )
    .expect("compile");

    let tmp_dir = std::env::temp_dir().join(format!("bypax-grp-probe-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let cfg_path = tmp_dir.join("config.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&compiled.config).unwrap(),
    )
    .expect("write cfg");

    let _guard = spawn_managed_process(&sb, &cfg_path).expect("spawn sing-box");
    let client = ControlClient::new(control_port, secret).expect("client");
    assert!(
        client.wait_ready(8000).await,
        "isolated sing-box Clash API did not become ready"
    );

    let test_url = "http://probe.test/generate_204";
    let watchdog = FallbackWatchdog::new();
    watchdog.set_probe_endpoint(compiled.group_probe.clone());

    // 1. Cold mode (`strip_handshake = false`) includes first-handshake overhead (>= 200ms).
    let _ = watchdog
        .probe_group_now(&client, &group, test_url, false)
        .await;
    let cold_states = watchdog
        .query_live_group_states(Some(&client), &groups, true)
        .await;
    let cold_delay = cold_states[0].delay_ms.expect("cold group delay");
    assert!(
        cold_delay >= 200,
        "Expected group cold delay >= 200ms, got {}ms",
        cold_delay
    );

    // 2. Warm mode (`strip_handshake = true`) strips handshake overhead (< 120ms), matching
    //    Nodes real-delay (`tester.rs`) 1-to-1 over the running sing-box `group-probe-in` inbound.
    let _ = watchdog
        .probe_group_now(&client, &group, test_url, true)
        .await;
    let warm_states = watchdog
        .query_live_group_states(Some(&client), &groups, true)
        .await;
    let warm_delay = warm_states[0].delay_ms.expect("warm group delay");
    assert!(
        warm_delay < 120,
        "Expected group warm RTT < 120ms (matching Nodes real-delay), got {}ms (group_cold={}ms)",
        warm_delay,
        cold_delay
    );

    // 3. Also verify profile change automatically invalidates stale cached delays when toggling
    //    strip_handshake via `tick_due_groups`, and that direct Clash API history does not override
    //    the watchdog's warm RTT.
    let _ = watchdog
        .tick_due_groups(&client, &groups, test_url, false)
        .await;
    let toggled_cold_states = watchdog
        .query_live_group_states(Some(&client), &groups, true)
        .await;
    let toggled_cold_delay = toggled_cold_states[0]
        .delay_ms
        .expect("toggled cold group delay");
    assert!(
        toggled_cold_delay >= 200,
        "Expected toggled strip_handshake=false tick to re-probe cold delay >= 200ms, got {}ms",
        toggled_cold_delay
    );

    // 4. Internal group-probe-in connections must be hidden from ControlClient::get_connections().
    let (conns, _, _, _) = client.get_connections().await.expect("get_connections");
    assert!(
        !conns
            .iter()
            .any(|c| c.inbound.to_ascii_lowercase().contains("group-probe-in")),
        "group-probe-in connections must not leak into MonitorView: {:?}",
        conns
    );

    drop(_guard);
    server_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_app_proxy_explicit_rules_cover_primary_mixed_port_on_macos_and_windows() {
    let nodes = build_all_8_protocol_nodes();
    let rules = default_simple_rules();
    let mut app_rules = sample_app_proxy_rules();
    app_rules.push(AppProxyRule {
        id: "r-follow-app".to_string(),
        name: "Follow App".to_string(),
        enabled: true,
        priority: 40,
        preset_id: None,
        process_names: vec!["curl".to_string(), "curl.exe".to_string()],
        path_prefixes: vec![],
        path_contains: vec![],
        mac_bundle_paths: vec![],
        ignored_external_children: vec![],
        include_children: false,
        domains: vec![],
        dst_cidrs: vec![],
        dst_ports: vec![],
        protocols: vec![],
        target: "follow".to_string(),
    });
    app_rules.push(AppProxyRule {
        id: "r-direct-win-path".to_string(),
        name: "Local Tool Direct".to_string(),
        enabled: true,
        priority: 50,
        preset_id: None,
        process_names: vec!["LocalTool.exe".to_string()],
        path_prefixes: vec![r"C:\Program Files\LocalTool\".to_string()],
        path_contains: vec![r"\Vendor\LocalTool".to_string()],
        mac_bundle_paths: vec!["/Applications/LocalTool.app".to_string()],
        ignored_external_children: vec![],
        include_children: false,
        domains: vec![DomainOverride {
            pattern: "*.override.example".to_string(),
            action: DomainOverrideAction::Proxy,
        }],
        dst_cidrs: vec![],
        dst_ports: vec![],
        protocols: vec![],
        target: "direct".to_string(),
    });

    let extra_ports = vec![InboundPort {
        id: "port-pinned-jp".to_string(),
        note: "Pinned JP".to_string(),
        note_en: "Pinned JP".to_string(),
        enabled: true,
        protocol: "mixed".to_string(),
        port: 10899,
        allow_lan: false,
        bypass_route_mode: true,
        target: "n-vless".to_string(),
        ..Default::default()
    }];

    // 1. macOS App Proxy with custom mixed port (7890) + extra port:
    //    - Explicit L7 overrides & non-follow rules MUST match ["tun-in", "in-7890"] (never extra port)
    //    - Trailing invert:true direct gate MUST remain strictly ["tun-in"]
    //    - Rule order: clash_mode:direct < App Proxy explicit < tun-in invert gate < clash_mode:global
    let mac_settings = AppSettings {
        main_node_id: Some("n-vmess".to_string()),
        mixed_port: 7890,
        app_proxy_enabled: true,
        tun_enabled: false,
        find_process: false,
        ..Default::default()
    };
    let mac_compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &rules,
        app_rules: &app_rules,
        extra_ports: &extra_ports,
        settings: &mac_settings,
        control_secret: "mac-mixed-app",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::MacOs,
    })
    .expect("compile macos mixed-port app proxy");

    assert_eq!(mac_compiled.config["route"]["find_process"], true);
    let mac_rules = mac_compiled.config["route"]["rules"].as_array().unwrap();

    let idx_direct = mac_rules
        .iter()
        .position(|r| r["clash_mode"] == "direct")
        .expect("clash_mode: direct");
    let idx_global = mac_rules
        .iter()
        .position(|r| r["clash_mode"] == "global")
        .expect("clash_mode: global");

    let idx_pinned_node = mac_rules
        .iter()
        .position(|r| {
            r["type"] == "logical"
                && r["outbound"] == "n-vless"
                && r["rules"].as_array().is_some_and(|sub| {
                    sub.iter()
                        .any(|s| s["inbound"] == serde_json::json!(["tun-in", "in-7890"]))
                })
        })
        .expect("macOS explicit app rule must cover both tun-in and primary mixed port in-7890");

    let idx_l7_override = mac_rules
        .iter()
        .position(|r| {
            r["type"] == "logical"
                && r["outbound"] == "direct"
                && r["rules"].as_array().is_some_and(|sub| {
                    sub.iter()
                        .any(|s| s["inbound"] == serde_json::json!(["tun-in", "in-7890"]))
                        && sub
                            .iter()
                            .any(|s| s["domain_suffix"] == serde_json::json!(["local.internal"]))
                })
        })
        .expect("macOS L7 domain override must cover both tun-in and in-7890");

    let idx_invert_gate = mac_rules
        .iter()
        .position(|r| {
            r["type"] == "logical"
                && r["outbound"] == "direct"
                && r["rules"].as_array().is_some_and(|sub| {
                    sub.iter()
                        .any(|s| s["inbound"] == serde_json::json!(["tun-in"]))
                        && sub.iter().any(|s| s["invert"] == true)
                })
        })
        .expect("macOS invert:true direct gate must remain strictly scoped to tun-in");

    assert!(idx_direct < idx_l7_override);
    assert!(idx_l7_override < idx_pinned_node);
    assert!(idx_pinned_node < idx_invert_gate);
    assert!(idx_invert_gate < idx_global);

    // Extra port must never be included in App Proxy rules, and `follow` must emit no explicit rule.
    assert!(!mac_rules.iter().any(|r| {
        r["type"] == "logical"
            && r["rules"].as_array().is_some_and(|sub| {
                sub.iter().any(|s| {
                    s["inbound"]
                        .as_array()
                        .is_some_and(|arr| arr.iter().any(|v| v == "port-pinned-jp"))
                })
            })
    }));

    // 2. Windows App Proxy with find_process=false in settings:
    //    - Compiler MUST force route.find_process = true
    //    - Keeps app-proxy-in auth_user rules AND emits primary mixed port process rules
    //    - Uses Windows case-insensitive backslash-aware process_path_regex (no /Applications/ bundle)
    //    - Emits NO invert:true direct gate
    let win_settings = AppSettings {
        main_node_id: Some("n-vmess".to_string()),
        mixed_port: 10808,
        app_proxy_enabled: true,
        app_proxy_port: 10818,
        tun_enabled: false,
        find_process: false,
        ..Default::default()
    };
    let win_compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &rules,
        app_rules: &app_rules,
        extra_ports: &extra_ports,
        settings: &win_settings,
        control_secret: "win-mixed-app",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Windows,
    })
    .expect("compile windows mixed-port app proxy");

    assert_eq!(win_compiled.config["route"]["find_process"], true);
    let win_rules = win_compiled.config["route"]["rules"].as_array().unwrap();
    let win_idx_direct = win_rules
        .iter()
        .position(|r| r["clash_mode"] == "direct")
        .expect("win direct");
    let win_idx_global = win_rules
        .iter()
        .position(|r| r["clash_mode"] == "global")
        .expect("win global");

    let win_idx_mixed_vless = win_rules
        .iter()
        .position(|r| {
            r["type"] == "logical"
                && r["outbound"] == "n-vless"
                && r["rules"].as_array().is_some_and(|sub| {
                    sub.iter()
                        .any(|s| s["inbound"] == serde_json::json!(["in-10808"]))
                        && sub.iter().any(|s| {
                            s["process_path_regex"].as_array().is_some_and(|arr| {
                                arr.iter().any(|v| {
                                    v.as_str()
                                        .is_some_and(|re| re.contains("(?i)") && re.contains(r"Antigravity\.exe$"))
                                })
                            })
                        })
                })
        })
        .expect("Windows explicit app rule must cover primary mixed port in-10808");

    let win_direct_tool_rule = win_rules
        .iter()
        .find(|r| {
            r["type"] == "logical"
                && r["outbound"] == "direct"
                && r["rules"].as_array().is_some_and(|sub| {
                    sub.iter()
                        .any(|s| s["inbound"] == serde_json::json!(["in-10808"]))
                        && sub.iter().any(|s| {
                            s["process_path_regex"].as_array().is_some_and(|arr| {
                                arr.iter().any(|v| {
                                    v.as_str().is_some_and(|re| {
                                        re.contains(r"(?i)^C:[\\/]Program Files[\\/]LocalTool")
                                    })
                                })
                            })
                        })
                })
        })
        .expect("Windows path_prefixes rule must emit case-insensitive Win32 separator regex");

    let win_regexes_json = win_direct_tool_rule.to_string();
    assert!(
        !win_regexes_json.contains("/Applications/LocalTool.app"),
        "Windows process matcher must ignore macOS bundle paths: {}",
        win_regexes_json
    );
    assert!(win_idx_direct < win_idx_mixed_vless);
    assert!(win_idx_mixed_vless < win_idx_global);
    assert!(
        !win_rules.iter().any(|r| {
            r["rules"]
                .as_array()
                .is_some_and(|sub| sub.iter().any(|s| s["invert"] == true))
        }),
        "Windows config must not emit an invert:true direct gate"
    );

    // 3. When App Proxy is OFF or Global TUN is ON, zero App Proxy rules are emitted on in-10808.
    for (app_en, tun_en) in [(false, false), (false, true)] {
        let s = AppSettings {
            main_node_id: Some("n-vmess".to_string()),
            mixed_port: 10808,
            app_proxy_enabled: app_en,
            tun_enabled: tun_en,
            ..Default::default()
        };
        for platform in [CompilePlatform::MacOs, CompilePlatform::Windows] {
            let compiled = SingBox114Compiler::compile(&CompileInput {
                nodes: &nodes,
                chains: &[],
                groups: &[],
                rules: &rules,
                app_rules: &app_rules,
                extra_ports: &[],
                settings: &s,
                control_secret: "inactive-app",
                cache_db_path: None,
                rule_cache: None,
                platform,
            })
            .expect("compile inactive app proxy");
            let rlist = compiled.config["route"]["rules"].as_array().unwrap();
            assert!(
                !rlist.iter().any(|r| {
                    r["type"] == "logical"
                        && r["rules"].as_array().is_some_and(|sub| {
                            sub.iter().any(|x| x.get("process_path_regex").is_some())
                        })
                }),
                "No process_path_regex app rules may be emitted when app_proxy_enabled={app_en}, tun_enabled={tun_en}"
            );
        }
    }

    if let Some(sb) = find_test_singbox() {
        for (label, cfg) in [
            ("macOS mixed+tun App Proxy", &mac_compiled.config),
            ("Windows mixed+app-proxy-in App Proxy", &win_compiled.config),
        ] {
            let report = SingBox114Compiler::preflight_check(&sb, cfg).expect("preflight");
            assert!(
                report.ok,
                "{label} sing-box check failed: {}",
                report.stderr
            );
            assert!(
                report.deprecated_warnings.is_empty(),
                "{label} deprecation warnings: {:?}",
                report.deprecated_warnings
            );
        }
    }
}

#[test]
fn test_route_eval_full_honors_app_proxy_precedence_over_system_proxy_and_global() {
    use bypax_core::route_eval::evaluate_route_target_full;

    let nodes = build_all_8_protocol_nodes();
    let rules = default_simple_rules();
    let app_rules = vec![
        AppProxyRule {
            id: "preset-antigravity".to_string(),
            name: "Antigravity".to_string(),
            enabled: true,
            priority: 10,
            preset_id: Some("antigravity".to_string()),
            process_names: vec![
                "Antigravity".to_string(),
                "agy".to_string(),
                "agy.exe".to_string(),
                "language_server".to_string(),
            ],
            path_prefixes: vec![],
            path_contains: vec!["Antigravity".to_string()],
            mac_bundle_paths: vec!["/Applications/Antigravity.app".to_string()],
            ignored_external_children: vec![],
            include_children: true,
            domains: vec![DomainOverride {
                pattern: "*.corp.localtest".to_string(),
                action: DomainOverrideAction::Direct,
            }],
            dst_cidrs: vec![],
            dst_ports: vec![],
            protocols: vec![],
            target: "n-vless".to_string(),
        },
        AppProxyRule {
            id: "r-follow".to_string(),
            name: "Follow App".to_string(),
            enabled: true,
            priority: 20,
            preset_id: None,
            process_names: vec!["curl".to_string()],
            path_prefixes: vec![],
            path_contains: vec![],
            mac_bundle_paths: vec![],
            ignored_external_children: vec![],
            include_children: false,
            domains: vec![],
            dst_cidrs: vec![],
            dst_ports: vec![],
            protocols: vec![],
            target: "follow".to_string(),
        },
    ];

    let mut settings = AppSettings {
        main_node_id: Some("n-vmess".to_string()),
        route_mode: RouteMode::Rule,
        app_proxy_enabled: true,
        tun_enabled: false,
        ..Default::default()
    };

    // Rule mode: `agy` hitting google.com hits App Proxy (`n-vless`), NOT `r-google` / `main`.
    let agy_rule = evaluate_route_target_full(
        "https://colab.research.google.com/notebook",
        Some("agy"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(agy_rule.resolved_node_id.as_deref(), Some("n-vless"));
    assert_eq!(agy_rule.matched_rule_id.as_deref(), Some("preset-antigravity"));
    assert_eq!(agy_rule.matched_by, "app_proxy:preset-antigravity");

    // Full path match works for both macOS bundle path and Windows backslash path.
    let mac_bundle_hit = evaluate_route_target_full(
        "googleapis.com",
        Some("/Applications/Antigravity.app/Contents/MacOS/Antigravity Helper"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(mac_bundle_hit.resolved_node_id.as_deref(), Some("n-vless"));

    let win_path_hit = evaluate_route_target_full(
        "googleapis.com",
        Some(r"C:\Users\dev\.local\bin\agy.exe"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(win_path_hit.resolved_node_id.as_deref(), Some("n-vless"));

    // Per-rule L7 domain override takes precedence over the rule's process-level target.
    let l7_direct = evaluate_route_target_full(
        "git.corp.localtest",
        Some("agy"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(l7_direct.target, "direct");
    assert_eq!(l7_direct.matched_by, "app_proxy_domain:*.corp.localtest:direct");

    // Unconfigured app (Chrome) and `follow` app still follow System Proxy routing.
    let chrome_rule = evaluate_route_target_full(
        "colab.research.google.com",
        Some("Google Chrome"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(chrome_rule.resolved_node_id.as_deref(), Some("n-vmess"));
    assert_ne!(chrome_rule.matched_rule_id.as_deref(), Some("preset-antigravity"));

    let follow_rule = evaluate_route_target_full(
        "colab.research.google.com",
        Some("curl"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(follow_rule.resolved_node_id.as_deref(), Some("n-vmess"));

    // Global mode: `agy` stays pinned to `n-vless`, while Chrome switches to `main` (`n-vmess`).
    settings.route_mode = RouteMode::Global;
    let agy_global = evaluate_route_target_full(
        "colab.research.google.com",
        Some("agy"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(agy_global.resolved_node_id.as_deref(), Some("n-vless"));
    assert_eq!(agy_global.matched_by, "app_proxy:preset-antigravity");

    let chrome_global = evaluate_route_target_full(
        "colab.research.google.com",
        Some("Google Chrome"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(chrome_global.matched_by, "clash_mode:global");
    assert_eq!(chrome_global.resolved_node_id.as_deref(), Some("n-vmess"));

    // Direct mode: emergency all-direct overrides App Proxy.
    settings.route_mode = RouteMode::Direct;
    let agy_direct = evaluate_route_target_full(
        "colab.research.google.com",
        Some("agy"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(agy_direct.target, "direct");
    assert_eq!(agy_direct.matched_by, "clash_mode:direct");

    // App Proxy OFF (or TUN ON): `agy` falls through to Global/Routing rules.
    settings.route_mode = RouteMode::Global;
    settings.app_proxy_enabled = false;
    let agy_off = evaluate_route_target_full(
        "colab.research.google.com",
        Some("agy"),
        &settings,
        &rules,
        &app_rules,
        &nodes,
        &[],
        &[],
        None,
        None,
    );
    assert_eq!(agy_off.matched_by, "clash_mode:global");
    assert_eq!(agy_off.resolved_node_id.as_deref(), Some("n-vmess"));
}

#[tokio::test]
async fn test_live_singbox_mixed_port_app_proxy_find_process_overrides_global_mode() {
    let Some(sb) = find_test_singbox() else {
        eprintln!("SKIP live mixed-port find_process test: sing-box binary not found");
        return;
    };

    use bypax_core::supervisor::spawn_managed_process;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;

    // Spin up two local HTTP-proxy-compatible backends via raw SOCKS5-no-auth stubs:
    //   - `n-main` returns "EXIT:MAIN"
    //   - `n-app`  returns "EXIT:APP"
    async fn spawn_stub_socks5(tag_reply: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if sock.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                        return;
                    }
                    let mut methods = vec![0u8; hdr[1] as usize];
                    if sock.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    let _ = sock.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 4];
                    if sock.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    match req[3] {
                        0x01 => {
                            let mut b = [0u8; 6];
                            if sock.read_exact(&mut b).await.is_err() {
                                return;
                            }
                        }
                        0x03 => {
                            let mut l = [0u8; 1];
                            if sock.read_exact(&mut l).await.is_err() {
                                return;
                            }
                            let mut b = vec![0u8; l[0] as usize + 2];
                            if sock.read_exact(&mut b).await.is_err() {
                                return;
                            }
                        }
                        0x04 => {
                            let mut b = [0u8; 18];
                            if sock.read_exact(&mut b).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    }
                    let _ = sock
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                        .await;
                    let mut http_buf = [0u8; 2048];
                    let _ = sock.read(&mut http_buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        tag_reply.len(),
                        tag_reply
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (port, handle)
    }

    let (main_port, main_task) = spawn_stub_socks5("EXIT:MAIN").await;
    let (app_port, app_task) = spawn_stub_socks5("EXIT:APP").await;

    let sb_exe_name = sb
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "sing-box".to_string());

    let alloc_port = || {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        l.local_addr().unwrap().port()
    };
    let entry_port = alloc_port();
    let mixed_port = alloc_port();
    let app_in_port = alloc_port();
    let control_port = alloc_port();
    let secret = "live-mixed-app-proxy-secret";

    let nodes = vec![
        NodeIR::new("n-main", Protocol::Socks, "Main-Stub", "127.0.0.1", main_port, "Local"),
        NodeIR::new("n-app", Protocol::Socks, "App-Stub", "127.0.0.1", app_port, "Local"),
        NodeIR::new(
            "n-loop-to-mixed",
            Protocol::Socks,
            "Loop-To-Mixed",
            "127.0.0.1",
            mixed_port,
            "Local",
        ),
    ];
    // Routing rule explicitly sends `probe.example.com` to `n-main`, proving App Proxy
    // on `in-<mixed_port>` outranks both Rule-mode routing rules and `clash_mode: global`.
    let routing_rules = vec![SimpleRoutingRule {
        id: "r-probe-main".to_string(),
        title: "Probe Main".to_string(),
        title_en: "Probe Main".to_string(),
        description: "Test routing rule".to_string(),
        enabled: true,
        priority: 10,
        rule_set: None,
        patterns: vec!["probe.example.com".to_string()],
        domain_keywords: vec![],
        ip_cidrs: vec![],
        process_names: vec![],
        protocols: vec![],
        target: "n-main".to_string(),
    }];
    // Extra port forwards through `n-loop-to-mixed` so the non-root `sing-box` process itself
    // dials `in-<mixed_port>` (Darwin non-root `pcblist_n` exposes the calling process's own sockets,
    // while in production macOS App Proxy `sing-box` runs as root via `com.bypax.service`).
    let extra_ports = vec![InboundPort {
        id: "port-loop-entry".to_string(),
        note: "Loop Entry".to_string(),
        note_en: "Loop Entry".to_string(),
        enabled: true,
        protocol: "mixed".to_string(),
        port: entry_port,
        allow_lan: false,
        bypass_route_mode: true,
        target: "n-loop-to-mixed".to_string(),
        ..Default::default()
    }];
    let app_rules = vec![AppProxyRule {
        id: "r-self-singbox".to_string(),
        name: "Sing-Box Self Process".to_string(),
        enabled: true,
        priority: 10,
        preset_id: None,
        process_names: vec![sb_exe_name],
        path_prefixes: vec![],
        path_contains: vec![],
        mac_bundle_paths: vec![],
        ignored_external_children: vec![],
        include_children: false,
        domains: vec![DomainOverride {
            pattern: "*.override-direct.example".to_string(),
            action: DomainOverrideAction::Reject,
        }],
        dst_cidrs: vec![],
        dst_ports: vec![],
        protocols: vec![],
        target: "n-app".to_string(),
    }];
    let settings = AppSettings {
        main_node_id: Some("n-main".to_string()),
        mixed_port,
        app_proxy_port: app_in_port,
        control_port,
        app_proxy_enabled: true,
        tun_enabled: false,
        find_process: false,
        route_mode: RouteMode::Rule,
        cache_file_enabled: false,
        ..Default::default()
    };

    // Compile with CompilePlatform::Windows so no privileged tun-in is created while testing the
    // exact compiled `in-<mixed_port>` + `find_process` + `process_path_regex` route rules live.
    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &routing_rules,
        app_rules: &app_rules,
        extra_ports: &extra_ports,
        settings: &settings,
        control_secret: secret,
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Windows,
    })
    .expect("compile live mixed-port app proxy");

    let tmp_dir = std::env::temp_dir().join(format!(
        "bypax-live-app-mixed-{}-{}",
        std::process::id(),
        mixed_port
    ));
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let cfg_path = tmp_dir.join("config.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&compiled.config).unwrap(),
    )
    .expect("write cfg");

    let _guard = spawn_managed_process(&sb, &cfg_path).expect("spawn sing-box");
    let client = ControlClient::new(control_port, secret).expect("client");
    assert!(
        client.wait_ready(8000).await,
        "isolated sing-box Clash API did not become ready"
    );

    let app_matched_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{}", entry_port)).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let unmatched_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{}", mixed_port)).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. In Rule mode, matched process via primary mixed port MUST outrank `r-probe-main` -> EXIT:APP.
    let body_rule = app_matched_client
        .get("http://probe.example.com/")
        .send()
        .await
        .expect("rule-mode matched mixed proxy request")
        .text()
        .await
        .unwrap();
    assert_eq!(
        body_rule, "EXIT:APP",
        "App Proxy rule on primary mixed port must override routing rule r-probe-main"
    );

    // 2. Unmatched process hitting primary mixed port MUST still follow System Proxy routing -> EXIT:MAIN.
    let body_unmatched = unmatched_client
        .get("http://probe.example.com/")
        .send()
        .await
        .expect("rule-mode unmatched mixed proxy request")
        .text()
        .await
        .unwrap();
    assert_eq!(
        body_unmatched, "EXIT:MAIN",
        "Unmatched process on primary mixed port must remain on System Proxy routing"
    );

    // 3. Switch to Global mode at runtime: explicit App Proxy pin MUST STILL route to EXIT:APP.
    client.set_mode("global").await.expect("switch to global");
    let body_global = app_matched_client
        .get("http://probe.example.com/")
        .send()
        .await
        .expect("global-mode matched mixed proxy request")
        .text()
        .await
        .unwrap();
    assert_eq!(
        body_global, "EXIT:APP",
        "Explicit App Proxy rule on primary mixed port must outrank clash_mode:global"
    );

    // 4. Per-rule L7 domain override (reject) MUST also trigger on primary mixed port.
    let rejected = app_matched_client
        .get("http://sub.override-direct.example/")
        .send()
        .await;
    assert!(
        rejected.is_err() || rejected.as_ref().is_ok_and(|r| !r.status().is_success()),
        "L7 domain reject override on primary mixed port must block request, got {:?}",
        rejected
    );

    drop(_guard);
    main_task.abort();
    app_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_srs_binary_validation_and_mirror_labels() {
    use bypax_core::rule_cache::{mirror_label_for_url, validate_srs_binary};

    assert_eq!(validate_srs_binary(b"SRS\x01payload").unwrap(), 1);
    assert_eq!(validate_srs_binary(b"SRS\x03payload").unwrap(), 3);
    assert!(validate_srs_binary(b"").is_err());
    assert!(validate_srs_binary(b"SRS").is_err());
    assert!(validate_srs_binary(b"<html>403 Forbidden</html>").is_err());
    assert!(validate_srs_binary(b"SRS\x00bad").is_err());

    assert_eq!(
        mirror_label_for_url("https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs"),
        "jsDelivr (SagerNet)"
    );
    assert_eq!(
        mirror_label_for_url("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geoip/telegram.srs"),
        "jsDelivr (MetaCubeX)"
    );
    assert_eq!(
        mirror_label_for_url("https://ghfast.top/https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"),
        "ghfast.top"
    );
}

#[tokio::test]
async fn test_rule_set_sync_progress_fallback_and_cancel() {
    use bypax_core::rule_cache::RuleSetSyncProgressEvent;
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local mock mirror");
    let addr = listener.local_addr().expect("local addr");

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp: Vec<u8> = if path.contains("/bad/") {
                    let body = b"<html><body>Mirror Rate Limited</body></html>";
                    let mut out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(body);
                    out
                } else if path.contains("/good/") {
                    let body = b"SRS\x03\x78\x9c\x01\x02\x03\x04\x05\x06";
                    let mut out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(body);
                    out
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                };
                let _ = sock.write_all(&resp).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    // Pre-seed cached file for fallback verification.
    std::fs::write(tmp.path().join("geoip-fallback.srs"), b"SRS\x02existing").expect("seed");
    let cache = RuleCache::new(tmp.path().to_path_buf());

    let base = format!("http://{}", addr);
    let mut events: Vec<RuleSetSyncProgressEvent> = Vec::new();
    let cancel = AtomicBool::new(false);
    let tags = vec![
        "geosite-ok".to_string(),
        "geoip-fallback".to_string(),
        "geosite-missing".to_string(),
    ];

    let (mut tracker, statuses) = cache
        .sync_tags_with_url_builder(
            "rs-test-1".to_string(),
            &tags,
            None,
            false,
            Some(&cancel),
            |tag| match tag {
                "geosite-ok" => vec![
                    format!("{}/bad/{}.srs", base, tag),
                    format!("{}/good/{}.srs", base, tag),
                ],
                _ => vec![format!("{}/404/{}.srs", base, tag)],
            },
            &mut |ev| events.push(ev),
        )
        .await;

    tracker.begin_reload(&mut |ev| events.push(ev));
    tracker.finish_reload(&mut |ev| events.push(ev), false, 0, None);

    assert!(!tracker.is_cancelled());
    assert_eq!(tracker.succeeded(), 1);
    assert_eq!(tracker.fallback_count(), 1);
    assert_eq!(tracker.failed_count(), 1);
    assert_eq!(statuses.len(), 3);
    assert!(statuses[0].cached_locally && !statuses[0].fallback_mode);
    assert!(statuses[1].cached_locally && statuses[1].fallback_mode);
    assert!(!statuses[2].cached_locally && statuses[2].fallback_mode);

    let phases: Vec<&str> = events.iter().map(|e| e.phase.as_str()).collect();
    assert!(phases.contains(&"collect"));
    assert!(phases.contains(&"channel"));
    assert!(phases.contains(&"download"));
    assert!(phases.contains(&"verify"));
    assert!(phases.contains(&"reload"));
    assert_eq!(phases.last().copied(), Some("done"));

    let last = events.last().expect("final event");
    let ok_item = last.items.iter().find(|i| i.tag == "geosite-ok").expect("ok item");
    assert_eq!(ok_item.state, "updated");
    assert_eq!(ok_item.srs_version, Some(3));
    assert_eq!(ok_item.attempts, 2); // mirror 1 HTML rejected, mirror 2 valid SRS v3

    // Verify cooperative cancellation halts cleanly before downloading.
    let pre_cancelled = AtomicBool::new(true);
    let mut cancel_events: Vec<RuleSetSyncProgressEvent> = Vec::new();
    let (cancel_tracker, _) = cache
        .sync_tags_with_url_builder(
            "rs-test-cancel".to_string(),
            &tags,
            None,
            false,
            Some(&pre_cancelled),
            |tag| vec![format!("{}/good/{}.srs", base, tag)],
            &mut |ev| cancel_events.push(ev),
        )
        .await;
    assert!(cancel_tracker.is_cancelled());
    assert_eq!(
        cancel_events.last().map(|e| e.phase.as_str()),
        Some("cancelled")
    );

    server_task.abort();
}

#[test]
fn compiles_bittorrent_protocol_rule_to_direct_and_preserves_legacy_json() {
    let legacy_json = r#"{"id":"classic-cn","title":"CN","titleEn":"CN","description":"cn","patterns":[],"domainKeywords":[],"ipCidrs":[],"processNames":[],"ruleSet":"geosite-cn","target":"direct","enabled":true,"priority":40}"#;
    let legacy: SimpleRoutingRule =
        serde_json::from_str(legacy_json).expect("legacy routing rule JSON must deserialize");
    assert!(legacy.protocols.is_empty());

    let bt_rule = SimpleRoutingRule {
        id: "r-bittorrent".to_string(),
        title: "BitTorrent Direct".to_string(),
        title_en: "BitTorrent Direct".to_string(),
        description: "protocol:bittorrent".to_string(),
        patterns: Vec::new(),
        domain_keywords: Vec::new(),
        ip_cidrs: Vec::new(),
        process_names: Vec::new(),
        protocols: vec![" BitTorrent ".to_string()],
        rule_set: None,
        target: "direct".to_string(),
        enabled: true,
        priority: 15,
    };

    let nodes = vec![NodeIR::new(
        "n-hk-1",
        Protocol::Vless,
        "HK",
        "198.51.100.10",
        443,
        "sub",
    )];
    let settings = AppSettings {
        main_node_id: Some("n-hk-1".to_string()),
        ..Default::default()
    };

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &[bt_rule, legacy],
        app_rules: &[],
        extra_ports: &[],
        settings: &settings,
        control_secret: "secret",
        cache_db_path: None,
        rule_cache: None,
        platform: CompilePlatform::Linux,
    })
    .expect("compile bittorrent rule");

    let route_rules = compiled.config["route"]["rules"]
        .as_array()
        .expect("route rules array");
    assert!(
        route_rules.iter().any(|r| {
            r.get("protocol") == Some(&serde_json::json!(["bittorrent"]))
                && r.get("outbound") == Some(&serde_json::json!("direct"))
        }),
        "compiled sing-box route must contain protocol:[\"bittorrent\"] -> direct: {:?}",
        route_rules
    );
}

#[test]
fn custom_dns_rules_support_dns_system_and_preserve_domains_alongside_rule_set() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let rule_cache = RuleCache::new(tmp.path().to_path_buf());
    std::fs::write(tmp.path().join("geosite-private.srs"), b"dummy").expect("write dummy srs");

    let nodes = vec![NodeIR::new(
        "n-1",
        Protocol::Vless,
        "AU Node",
        "198.51.100.20",
        443,
        "sub",
    )];
    let mut settings = AppSettings {
        main_node_id: Some("n-1".to_string()),
        ..Default::default()
    };
    settings.dns_custom_rules = vec![bypax_core::model::DnsRuleItem {
        id: "dr-corp".to_string(),
        title: "Corp Intranet".to_string(),
        domains: vec!["corp.internal".to_string()],
        rule_set: Some("geosite-private".to_string()),
        server: "dns-system".to_string(),
        enabled: true,
    }];

    let compiled = SingBox114Compiler::compile(&CompileInput {
        nodes: &nodes,
        chains: &[],
        groups: &[],
        rules: &[],
        app_rules: &[],
        extra_ports: &[],
        settings: &settings,
        control_secret: "secret",
        cache_db_path: None,
        rule_cache: Some(&rule_cache),
        platform: CompilePlatform::MacOs,
    })
    .expect("compile dns-system custom rule");

    let dns_rules = compiled.config["dns"]["rules"]
        .as_array()
        .expect("dns rules array");
    assert!(
        dns_rules.iter().any(|r| {
            r.get("domain_suffix") == Some(&serde_json::json!(["corp.internal"]))
                && r.get("server") == Some(&serde_json::json!("dns-system"))
        }),
        "expected domain_suffix -> dns-system rule in {:?}",
        dns_rules
    );
    assert!(
        dns_rules.iter().any(|r| {
            r.get("rule_set") == Some(&serde_json::json!(["geosite-private"]))
                && r.get("server") == Some(&serde_json::json!("dns-system"))
        }),
        "expected rule_set -> dns-system rule in {:?}",
        dns_rules
    );
}
