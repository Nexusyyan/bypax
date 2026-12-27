use anyhow::Result;
use bypax_core::compiler::{CompileInput, CompilePlatform, SingBox114Compiler};
use bypax_core::exit_ip::{
    parse_exit_ip_response, probe_exit_ip_with_client, ExitIpProbeConfig, EXIT_IP_MAX_BODY_BYTES,
};
use bypax_core::model::{
    AppProxyRule, AppSettings, CompileOutput, ExitIpInfo, LatencyResult, NodeIR, Protocol,
    ProxyChain, SimpleRoutingRule, SubscriptionGroup, TlsConfig, TransportConfig, XraySidecarInfo,
};
use bypax_core::parser::parse_payload;
use bypax_core::storage::{redact_settings_for_cli, Store};
use bypax_core::supervisor::{LogRing, XraySidecarSupervisor};
use bypax_core::tester::{
    batch_real_delay_ext, test_proxy_chain_real_delay_ext, BatchTestOptions,
};
use bypax_core::xray_compiler::{preflight_check_xray, XrayBridgeAllocator};
use bypax_core::xray_manager::{detect_xray_version_at, XrayManager};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn find_local_xray_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("BYPAX_TEST_XRAY") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let bin = if cfg!(windows) { "xray.exe" } else { "xray" };
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(bin);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn find_local_singbox_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("BYPAX_TEST_SINGBOX") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let bin = if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    };
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(bin);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn make_native_vless(id: &str, remark: &str, server: &str) -> NodeIR {
    let mut n = NodeIR::new(id, Protocol::Vless, remark, server, 443, "Sub");
    n.uuid = Some("11111111-1111-1111-1111-111111111111".to_string());
    n.tls = Some(TlsConfig {
        enabled: true,
        server_name: Some(server.to_string()),
        fingerprint: Some("chrome".to_string()),
        ..Default::default()
    });
    n
}

fn make_xray_xhttp_node(id: &str, remark: &str, server: &str) -> NodeIR {
    let mut n = NodeIR::new(id, Protocol::Vless, remark, server, 443, "Sub");
    n.uuid = Some("22222222-2222-2222-2222-222222222222".to_string());
    n.tls = Some(TlsConfig {
        enabled: true,
        server_name: Some("cdn.example.com".to_string()),
        insecure: true, // Intentionally true to assert Xray compiler NEVER emits allowInsecure!
        alpn: vec!["h2".to_string()],
        fingerprint: Some("chrome".to_string()),
        ech_config_list: Some("cloudflare-ech.com+https://1.1.1.1/dns-query".to_string()),
        pinned_peer_cert_sha256: Some(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        ),
        verify_peer_cert_by_name: Some("cdn.example.com".to_string()),
        ..Default::default()
    });
    n.transport = Some(TransportConfig {
        transport_type: "xhttp".to_string(),
        path: Some("/xhttp-edge".to_string()),
        host: Some("cdn.example.com".to_string()),
        mode: Some("auto".to_string()),
        extra: Some(r#"{"scMaxEachPostBytes":1000000}"#.to_string()),
        ..Default::default()
    });
    n
}

fn make_xray_reality_xhttp_node(id: &str, remark: &str, server: &str) -> NodeIR {
    let mut n = NodeIR::new(id, Protocol::Vless, remark, server, 443, "Sub");
    n.uuid = Some("33333333-3333-3333-3333-333333333333".to_string());
    n.tls = Some(TlsConfig {
        enabled: true,
        server_name: Some("www.microsoft.com".to_string()),
        fingerprint: Some("chrome".to_string()),
        reality_public_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()),
        reality_short_id: Some("abcd".to_string()),
        reality_spider_x: Some("/spider-test".to_string()),
        ..Default::default()
    });
    n.transport = Some(TransportConfig {
        transport_type: "xhttp".to_string(),
        path: Some("/reality-xhttp".to_string()),
        mode: Some("stream-up".to_string()),
        ..Default::default()
    });
    n
}

#[test]
fn parses_xray_fields_across_uri_clash_yaml_and_json() -> Result<()> {
    // 1. VLESS URI with xhttp, mode, extra, ech, spx, pcs, vcn, encryption
    let uri = "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?encryption=mlkem768x25519plus.native.0rtt.test&security=tls&sni=cdn.example.com&fp=chrome&type=splithttp&host=cdn.example.com&path=%2Fapi&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D&ech=cloudflare-ech.com%2Bhttps%3A%2F%2F1.1.1.1%2Fdns-query&spx=%2Fhello&pcs=deadbeef&vcn=cdn.example.com#US%20XHTTP";
    let sum = parse_payload(uri, "Sub")?;
    assert_eq!(sum.nodes.len(), 1);
    let n = &sum.nodes[0];
    assert!(n.requires_xray_sidecar());
    assert_eq!(
        n.vless_encryption.as_deref(),
        Some("mlkem768x25519plus.native.0rtt.test")
    );
    let tr = n.transport.as_ref().unwrap();
    assert_eq!(tr.transport_type, "xhttp");
    assert_eq!(tr.path.as_deref(), Some("/api"));
    assert_eq!(tr.host.as_deref(), Some("cdn.example.com"));
    assert_eq!(tr.mode.as_deref(), Some("packet-up"));
    assert_eq!(tr.extra.as_deref(), Some(r#"{"xPaddingBytes":"100-1000"}"#));
    let tls = n.tls.as_ref().unwrap();
    assert_eq!(
        tls.ech_config_list.as_deref(),
        Some("cloudflare-ech.com+https://1.1.1.1/dns-query")
    );
    assert_eq!(tls.reality_spider_x.as_deref(), Some("/hello"));
    assert_eq!(tls.pinned_peer_cert_sha256.as_deref(), Some("deadbeef"));
    assert_eq!(tls.verify_peer_cert_by_name.as_deref(), Some("cdn.example.com"));

    // 2. VLESS with encryption=none and standard ws does NOT require Xray
    let native_uri = "vless://11111111-1111-1111-1111-111111111111@ws.example.com:443?encryption=none&security=tls&type=ws&path=%2Fws#JP%20WS";
    let native_sum = parse_payload(native_uri, "Sub")?;
    assert!(!native_sum.nodes[0].requires_xray_sidecar());
    assert_eq!(native_sum.nodes[0].vless_encryption, None);

    // 3. Clash YAML with xhttp-opts, ech-opts, reality spider-x, pcs, vcn
    let yaml = r#"
proxies:
  - name: "SG XHTTP YAML"
    type: vless
    server: sg.example.com
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    tls: true
    sni: sg.example.com
    ech-opts:
      config: "cloudflare-ech.com+https://1.1.1.1/dns-query"
    pinned-peer-cert-sha256: "cafebabe"
    verify-peer-cert-by-name: "sg.example.com"
    network: splithttp
    xhttp-opts:
      path: "/x"
      host: "sg.example.com"
      mode: "stream-one"
      extra:
        scMaxEachPostBytes: 500000
"#;
    let y_sum = parse_payload(yaml, "Sub")?;
    assert_eq!(y_sum.nodes.len(), 1);
    let yn = &y_sum.nodes[0];
    assert!(yn.requires_xray_sidecar());
    assert_eq!(yn.transport.as_ref().unwrap().transport_type, "xhttp");
    assert_eq!(yn.transport.as_ref().unwrap().mode.as_deref(), Some("stream-one"));
    assert_eq!(
        yn.transport.as_ref().unwrap().extra.as_deref(),
        Some(r#"{"scMaxEachPostBytes":500000}"#)
    );
    assert_eq!(
        yn.tls.as_ref().unwrap().ech_config_list.as_deref(),
        Some("cloudflare-ech.com+https://1.1.1.1/dns-query")
    );
    assert_eq!(
        yn.tls.as_ref().unwrap().pinned_peer_cert_sha256.as_deref(),
        Some("cafebabe")
    );

    // 4. sing-box JSON & Xray outbound JSON
    let json_payload = r#"{
        "outbounds": [
            {
                "type": "vless",
                "tag": "JP JSON XHTTP",
                "server": "jp.example.com",
                "server_port": 443,
                "uuid": "33333333-3333-3333-3333-333333333333",
                "encryption": "mlkem768.custom",
                "tls": {
                    "enabled": true,
                    "server_name": "jp.example.com",
                    "ech_config_list": "dns.example.com+https://1.1.1.1/dns-query",
                    "pinned_peer_cert_sha256": "1234",
                    "verify_peer_cert_by_name": "jp.example.com"
                },
                "transport": {
                    "type": "xhttp",
                    "mode": "auto",
                    "extra": { "noGRPCHeader": true }
                }
            },
            {
                "tag": "US Native Xray JSON",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "us-xr.example.com",
                        "port": 443,
                        "users": [{ "id": "44444444-4444-4444-4444-444444444444", "encryption": "none" }]
                    }]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "xhttpSettings": { "path": "/xr", "mode": "packet-up" },
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "www.apple.com",
                        "fingerprint": "chrome",
                        "publicKey": "PUBKEY",
                        "shortId": "12",
                        "spiderX": "/spx"
                    }
                }
            }
        ]
    }"#;
    let j_sum = parse_payload(json_payload, "Sub")?;
    assert_eq!(j_sum.nodes.len(), 2);
    assert!(j_sum.nodes[0].requires_xray_sidecar());
    assert_eq!(j_sum.nodes[0].transport.as_ref().unwrap().path.as_deref(), Some("/"));
    assert_eq!(j_sum.nodes[0].vless_encryption.as_deref(), Some("mlkem768.custom"));
    assert!(j_sum.nodes[1].requires_xray_sidecar());
    assert_eq!(
        j_sum.nodes[1].tls.as_ref().unwrap().reality_spider_x.as_deref(),
        Some("/spx")
    );
    Ok(())
}

#[test]
fn locked_camel_case_json_contract_and_backward_compat_defaults() -> Result<()> {
    let info = ExitIpInfo {
        ip: "203.0.113.5".to_string(),
        country_code: Some("JP".to_string()),
        country: Some("Japan".to_string()),
        region: Some("Tokyo".to_string()),
        city: Some("Tokyo".to_string()),
        isp: Some("IIJ".to_string()),
        asn: Some("AS2497".to_string()),
        org: Some("IIJ".to_string()),
        ip_type: Some("IPv4".to_string()),
        provider: "ipwho_is".to_string(),
        checked_at: 1_700_000_000,
    };
    let val = serde_json::to_value(&info)?;
    assert_eq!(val["countryCode"], "JP");
    assert_eq!(val["ipType"], "IPv4");
    assert_eq!(val["checkedAt"], 1_700_000_000);

    let sidecar = XraySidecarInfo {
        installed: true,
        running: false,
        version: Some("v26.11.9".to_string()),
        binary_path: "C:/core/xray.exe".to_string(),
        sha256: Some("abc".to_string()),
        active_bridges: 2,
    };
    let sval = serde_json::to_value(&sidecar)?;
    assert_eq!(sval["binaryPath"], "C:/core/xray.exe");
    assert_eq!(sval["activeBridges"], 2);

    // Old AppSettings JSON without the 6 new fields MUST deserialize with defaults!
    let mut old_settings_val = serde_json::to_value(AppSettings::default())?;
    let obj = old_settings_val.as_object_mut().unwrap();
    obj.remove("exitIpCheckEnabled");
    obj.remove("exitIpProvider");
    obj.remove("exitIpCustomUrl");
    obj.remove("exitIpCustomAuth");
    obj.remove("lastTakeoverSysProxy");
    obj.remove("lastTakeoverCaptureMode");
    let decoded: AppSettings = serde_json::from_value(old_settings_val)?;
    assert!(decoded.exit_ip_check_enabled);
    assert_eq!(decoded.exit_ip_provider, "ipwho_is");
    assert_eq!(decoded.exit_ip_custom_url, None);
    assert_eq!(decoded.exit_ip_custom_auth, None);

    // Changing exit IP or takeover memory settings MUST NOT affect core config!
    let modified = AppSettings {
        exit_ip_check_enabled: false,
        exit_ip_provider: "cloudflare".to_string(),
        exit_ip_custom_url: Some("https://ip.example.com".to_string()),
        exit_ip_custom_auth: Some("secret-token".to_string()),
        last_takeover_sys_proxy: Some(true),
        last_takeover_capture_mode: Some("apps".to_string()),
        ..Default::default()
    };
    assert!(!AppSettings::default().affects_core_config(&modified));

    let redacted = redact_settings_for_cli(&modified);
    assert_eq!(redacted.exit_ip_custom_auth, None);
    assert_eq!(redacted.exit_ip_provider, "cloudflare");

    // Old CompileOutput JSON without new Xray fields MUST deserialize with defaults!
    let old_compiled: CompileOutput = serde_json::from_value(serde_json::json!({
        "config": {},
        "totalNodes": 1,
        "reachableNodes": 1,
        "reachableNodeIds": ["n1"],
        "synthesizedGroups": ["main-exit"],
        "controlSecret": "sec"
    }))?;
    assert!(!old_compiled.xray_required);
    assert!(!old_compiled.xray_missing);
    assert!(old_compiled.xray_config.is_none());
    assert_eq!(old_compiled.skipped_xray_auto_nodes, 0);
    Ok(())
}

#[test]
fn storage_persists_exit_ip_and_diffs_xray_parameters() -> Result<()> {
    let dir = tempdir()?;
    let mut store = Store::open(&dir.path().join("bypax.db"))?;

    let mut n = make_xray_xhttp_node("n-1", "US XHTTP", "edge.example.com");
    n.subscription_id = Some("sub-1".to_string());
    n.group = "MySub".to_string();
    store.upsert_subscription(&SubscriptionGroup {
        id: "sub-1".to_string(),
        name: "MySub".to_string(),
        url: "https://example.com/sub".to_string(),
        auto_update_hours: 24,
        last_updated: None,
        node_count: 1,
        group_by: None,
        group_rule: None,
        user_agent: None,
    })?;
    store.upsert_nodes(&[n])?;

    let chain = ProxyChain {
        id: "c-1".to_string(),
        name: "Front -> XHTTP".to_string(),
        hops: vec!["n-1".to_string()],
        enabled: true,
        real_delay_ms: None,
        exit_ip: None,
        speed_test: None,
        description: None,
        created_at: "2026-12-03T00:00:00Z".to_string(),
    };
    store.upsert_proxy_chain(&chain)?;

    let exit_info = ExitIpInfo {
        ip: "198.51.100.42".to_string(),
        country_code: Some("US".to_string()),
        country: Some("United States".to_string()),
        region: Some("California".to_string()),
        city: Some("San Jose".to_string()),
        isp: Some("Cloudflare".to_string()),
        asn: Some("AS13335".to_string()),
        org: Some("Cloudflare, Inc.".to_string()),
        ip_type: Some("IPv4".to_string()),
        provider: "ipwho_is".to_string(),
        checked_at: 1_700_000_123,
    };

    store.record_latency_result(&LatencyResult {
        node_id: "n-1".to_string(),
        kind: "real".to_string(),
        delay_ms: Some(88),
        error: None,
        exit_ip: Some(exit_info.clone()),
    })?;
    store.record_latency_result(&LatencyResult {
        node_id: "chain:c-1".to_string(),
        kind: "real".to_string(),
        delay_ms: Some(135),
        error: None,
        exit_ip: Some(exit_info.clone()),
    })?;

    // Subsequent latency update with exit_ip=None MUST preserve existing exit_ip!
    store.update_node_latency_and_exit_ip("n-1", Some(91), None)?;
    store.update_chain_latency_and_exit_ip("c-1", Some(140), None)?;

    let loaded_nodes = store.list_nodes()?;
    assert_eq!(loaded_nodes[0].real_delay_ms, Some(91));
    assert_eq!(loaded_nodes[0].exit_ip.as_ref(), Some(&exit_info));

    let loaded_chains = store.list_proxy_chains()?;
    assert_eq!(loaded_chains[0].real_delay_ms, Some(140));
    assert_eq!(loaded_chains[0].exit_ip.as_ref(), Some(&exit_info));

    // Subscription preview MUST detect changes in Xray transport/TLS/encryption fields!
    let updated_uri = "vless://22222222-2222-2222-2222-222222222222@edge.example.com:443?encryption=mlkem768.v2&security=tls&sni=cdn.example.com&fp=chrome&type=xhttp&host=cdn.example.com&path=%2Fxhttp-edge&mode=packet-up&extra=%7B%22scMaxEachPostBytes%22%3A2000000%7D&ech=new-ech.example.com&spx=%2Fnew&pcs=newpcs&vcn=newvcn#US%20XHTTP";
    let preview = store.preview_subscription_payload("sub-1", updated_uri, Some("direct"))?;
    assert_eq!(preview.changed.len(), 1);
    let fields: Vec<&str> = preview.changed[0]
        .changes
        .iter()
        .map(|d| d.field.as_str())
        .collect();
    for expected in [
        "vlessEncryption",
        "tls.realitySpiderX",
        "tls.echConfigList",
        "tls.pinnedPeerCertSha256",
        "tls.verifyPeerCertByName",
        "transport.mode",
        "transport.extra",
    ] {
        assert!(
            fields.contains(&expected),
            "Expected diff field '{}' in {:?}",
            expected,
            fields
        );
    }
    Ok(())
}

#[test]
fn compiler_zero_xray_parity_and_auto_exclusion_when_xray_missing() -> Result<()> {
    let native_us = make_native_vless("n-us-native", "US Native", "us1.example.com");
    let xray_us = make_xray_xhttp_node("n-us-xray", "US XHTTP", "us2.example.com");

    let rules = vec![SimpleRoutingRule {
        id: "r-auto-us".to_string(),
        title: "Auto US".to_string(),
        title_en: "Auto US".to_string(),
        description: "test".to_string(),
        patterns: vec!["example.org".to_string()],
        domain_keywords: Vec::new(),
        ip_cidrs: Vec::new(),
        process_names: Vec::new(),
        protocols: Vec::new(),
        rule_set: None,
        target: "auto:US".to_string(),
        enabled: true,
        priority: 10,
    }];
    let settings = AppSettings {
        main_node_id: Some("n-us-native".to_string()),
        ..Default::default()
    };

    // Without Xray installed: auto:US MUST exclude `n-us-xray` and keep zero-Xray parity!
    let compiled_no_xray = SingBox114Compiler::compile_with_xray(
        &CompileInput {
            nodes: &[native_us.clone(), xray_us.clone()],
            chains: &[],
            groups: &[],
            rules: &rules,
            app_rules: &[],
            extra_ports: &[],
            settings: &settings,
            control_secret: "sec",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        },
        None,
    )?;
    assert!(!compiled_no_xray.xray_required);
    assert!(!compiled_no_xray.xray_missing);
    assert!(compiled_no_xray.xray_config.is_none());
    assert_eq!(compiled_no_xray.skipped_xray_auto_nodes, 1);
    assert!(!compiled_no_xray
        .reachable_node_ids
        .contains(&"n-us-xray".to_string()));

    // With Xray installed: auto:US includes `n-us-xray` and synthesizes Xray sidecar!
    let fake_xray = Path::new(r"C:\Bypax\core\xray.exe");
    let mut alloc = XrayBridgeAllocator::with_seed("testsecret", 42000);
    let compiled_with_xray = SingBox114Compiler::compile_with_xray_allocator(
        &CompileInput {
            nodes: &[native_us, xray_us],
            chains: &[],
            groups: &[],
            rules: &rules,
            app_rules: &[],
            extra_ports: &[],
            settings: &settings,
            control_secret: "sec",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        },
        Some(fake_xray),
        &mut alloc,
    )?;
    assert!(compiled_with_xray.xray_required);
    assert!(!compiled_with_xray.xray_missing);
    assert_eq!(compiled_with_xray.skipped_xray_auto_nodes, 0);
    assert_eq!(compiled_with_xray.xray_bridged_node_ids, vec!["n-us-xray"]);
    assert_eq!(compiled_with_xray.xray_probe_ports, vec![42000]);

    let xcfg = compiled_with_xray.xray_config.as_ref().unwrap();
    let xcfg_str = serde_json::to_string(xcfg)?;
    assert!(
        !xcfg_str.contains("allowInsecure"),
        "allowInsecure MUST NEVER appear in Xray v26 config"
    );
    Ok(())
}

#[test]
fn compiler_supports_all_four_mixed_chain_transitions_and_tun_antiloop() -> Result<()> {
    let nat1 = make_native_vless("n-nat-1", "CF Front", "front.example.com");
    let nat2 = make_native_vless("n-nat-2", "Native Exit", "nat-exit.example.com");
    let xr1 = make_xray_xhttp_node("n-xr-1", "Xray Mid", "xr1.example.com");
    let xr2 = make_xray_reality_xhttp_node("n-xr-2", "Xray Exit", "xr2.example.com");

    let chains = vec![
        // Native -> Xray (Path 2 reverse relay)
        ProxyChain {
            id: "c-nx".to_string(),
            name: "Nat -> Xray".to_string(),
            hops: vec!["n-nat-1".to_string(), "n-xr-1".to_string()],
            enabled: true,
            real_delay_ms: None,
            exit_ip: None,
            speed_test: None,
            description: None,
            created_at: "2026-12-03T00:00:00Z".to_string(),
        },
        // Xray -> Native (Path 3 forward loopback bridge)
        ProxyChain {
            id: "c-xn".to_string(),
            name: "Xray -> Nat".to_string(),
            hops: vec!["n-xr-1".to_string(), "n-nat-2".to_string()],
            enabled: true,
            real_delay_ms: None,
            exit_ip: None,
            speed_test: None,
            description: None,
            created_at: "2026-12-03T00:00:00Z".to_string(),
        },
        // Xray -> Xray (in-process dialerProxy)
        ProxyChain {
            id: "c-xx".to_string(),
            name: "Xray -> Xray".to_string(),
            hops: vec!["n-xr-1".to_string(), "n-xr-2".to_string()],
            enabled: true,
            real_delay_ms: None,
            exit_ip: None,
            speed_test: None,
            description: None,
            created_at: "2026-12-03T00:00:00Z".to_string(),
        },
        // 3-hop Native -> Xray -> Native
        ProxyChain {
            id: "c-nxn".to_string(),
            name: "Nat -> Xray -> Nat".to_string(),
            hops: vec![
                "n-nat-1".to_string(),
                "n-xr-2".to_string(),
                "n-nat-2".to_string(),
            ],
            enabled: true,
            real_delay_ms: None,
            exit_ip: None,
            speed_test: None,
            description: None,
            created_at: "2026-12-03T00:00:00Z".to_string(),
        },
    ];

    let rules = vec![
        SimpleRoutingRule {
            id: "r1".to_string(),
            title: "R1".to_string(),
            title_en: "R1".to_string(),
            description: "".to_string(),
            patterns: vec!["a.example.com".to_string()],
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            process_names: Vec::new(),
            protocols: Vec::new(),
            rule_set: None,
            target: "chain:c-xn".to_string(),
            enabled: true,
            priority: 10,
        },
        SimpleRoutingRule {
            id: "r2".to_string(),
            title: "R2".to_string(),
            title_en: "R2".to_string(),
            description: "".to_string(),
            patterns: vec!["b.example.com".to_string()],
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            process_names: Vec::new(),
            protocols: Vec::new(),
            rule_set: None,
            target: "chain:c-xx".to_string(),
            enabled: true,
            priority: 20,
        },
        SimpleRoutingRule {
            id: "r3".to_string(),
            title: "R3".to_string(),
            title_en: "R3".to_string(),
            description: "".to_string(),
            patterns: vec!["c.example.com".to_string()],
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            process_names: Vec::new(),
            protocols: Vec::new(),
            rule_set: None,
            target: "chain:c-nxn".to_string(),
            enabled: true,
            priority: 30,
        },
    ];

    // Test with TUN enabled AND settings.find_process = false -> compiler MUST force find_process = true
    // and inject `process_path: [xray_path] -> direct` right after `hijack-dns`!
    let settings = AppSettings {
        main_node_id: Some("chain:c-nx".to_string()),
        tun_enabled: true,
        find_process: false,
        ..Default::default()
    };
    let fake_xray = Path::new(r"C:\Bypax\core\xray.exe");
    let mut alloc = XrayBridgeAllocator::with_seed("chainsec", 43000);
    let compiled = SingBox114Compiler::compile_with_xray_allocator(
        &CompileInput {
            nodes: &[nat1, nat2, xr1, xr2],
            chains: &chains,
            groups: &[],
            rules: &rules,
            app_rules: &[],
            extra_ports: &[],
            settings: &settings,
            control_secret: "sbsec",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::Windows,
        },
        Some(fake_xray),
        &mut alloc,
    )?;

    assert!(compiled.xray_required);
    assert!(!compiled.xray_missing);
    assert_eq!(compiled.config["route"]["find_process"], true);

    // 1. Verify `xray-front-relay` inbound exists in sing-box
    let sb_inbounds = compiled.config["inbounds"].as_array().unwrap();
    let relay_in = sb_inbounds
        .iter()
        .find(|i| i["tag"] == "xray-front-relay")
        .expect("xray-front-relay inbound must exist");
    assert_eq!(relay_in["type"], "socks");
    assert_eq!(relay_in["listen"], "127.0.0.1");

    // 2. Verify reverse-relay rules come FIRST, BEFORE `sniff`, `hijack-dns`, `ip_is_private`, `clash_mode`!
    let sb_rules = compiled.config["route"]["rules"].as_array().unwrap();
    let sniff_idx = sb_rules
        .iter()
        .position(|r| r["action"] == "sniff")
        .expect("sniff rule missing");
    let hijack_idx = sb_rules
        .iter()
        .position(|r| r["action"] == "hijack-dns")
        .expect("hijack-dns rule missing");
    let proc_exempt_idx = sb_rules
        .iter()
        .position(|r| r["process_path"][0] == r"C:\Bypax\core\xray.exe" && r["outbound"] == "direct")
        .expect("TUN xray process_path direct exemption rule missing");
    let clash_direct_idx = sb_rules
        .iter()
        .position(|r| r["clash_mode"] == "direct")
        .expect("clash_mode direct missing");

    assert!(
        sniff_idx >= 2,
        "At least 2 reverse-relay rules (c-nx and c-nxn) must precede sniff"
    );
    assert_eq!(sb_rules[0]["inbound"][0], "xray-front-relay");
    assert_eq!(sb_rules[0]["auth_user"][0], "xf_0");
    assert_eq!(sb_rules[0]["outbound"], "chain-c-nx-hop-0");
    assert_eq!(
        proc_exempt_idx,
        hijack_idx + 1,
        "process_path direct rule must sit immediately after hijack-dns"
    );
    assert!(proc_exempt_idx < clash_direct_idx);

    // 3. Verify macOS `utun` App Proxy ALSO injects `process_path -> direct` BEFORE `invert: true` gate!
    let mac_settings = AppSettings {
        main_node_id: Some("chain:c-nx".to_string()),
        tun_enabled: false,
        app_proxy_enabled: true,
        find_process: false,
        ..Default::default()
    };
    let mac_app_rules = vec![AppProxyRule {
        id: "ar-1".to_string(),
        name: "Safari".to_string(),
        enabled: true,
        priority: 10,
        preset_id: None,
        process_names: vec!["Safari".to_string()],
        path_prefixes: Vec::new(),
        path_contains: Vec::new(),
        mac_bundle_paths: vec!["/Applications/Safari.app".to_string()],
        ignored_external_children: Vec::new(),
        include_children: true,
        domains: Vec::new(),
        dst_cidrs: Vec::new(),
        dst_ports: Vec::new(),
        protocols: Vec::new(),
        target: "main".to_string(),
    }];
    let mac_xray = Path::new("/Users/test/Library/Application Support/Bypax/core/xray");
    let mut mac_alloc = XrayBridgeAllocator::with_seed("macsec", 44000);
    let mac_compiled = SingBox114Compiler::compile_with_xray_allocator(
        &CompileInput {
            nodes: &[
                make_native_vless("n-nat-1", "CF Front", "front.example.com"),
                make_xray_xhttp_node("n-xr-1", "Xray Exit", "xr1.example.com"),
            ],
            chains: &chains[..1],
            groups: &[],
            rules: &[],
            app_rules: &mac_app_rules,
            extra_ports: &[],
            settings: &mac_settings,
            control_secret: "sbsec",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::MacOs,
        },
        Some(mac_xray),
        &mut mac_alloc,
    )?;
    assert_eq!(mac_compiled.config["route"]["find_process"], true);
    let mac_rules = mac_compiled.config["route"]["rules"].as_array().unwrap();
    let mac_hijack_idx = mac_rules
        .iter()
        .position(|r| r["action"] == "hijack-dns")
        .unwrap();
    let mac_exempt_idx = mac_rules
        .iter()
        .position(|r| {
            r["process_path"][0] == "/Users/test/Library/Application Support/Bypax/core/xray"
                && r["outbound"] == "direct"
        })
        .expect("macOS utun xray process_path direct rule missing");
    assert_eq!(mac_exempt_idx, mac_hijack_idx + 1);

    // 4. Verify Xray sidecar JSON structure across all transitions
    let xcfg = compiled.xray_config.as_ref().unwrap();
    let x_outs = xcfg["outbounds"].as_array().unwrap();
    let has_reverse_socks = x_outs
        .iter()
        .any(|o| o["tag"] == "xr-front-0" && o["protocol"] == "socks" && o["settings"]["servers"][0]["users"][0]["user"] == "xf_0");
    assert!(has_reverse_socks, "Missing xr-front-0 reverse relay socks outbound");

    let has_in_process_dialer = x_outs.iter().any(|o| {
        o["protocol"] == "vless"
            && o["streamSettings"]["sockopt"]["dialerProxy"]
                .as_str()
                .is_some_and(|dp| dp.starts_with("xr-out-"))
    });
    assert!(
        has_in_process_dialer,
        "Xray -> Xray chain must use in-process sockopt.dialerProxy"
    );

    // 5. Verify Xray -> Native sing-box exit has detour pointing to hop-0 bridge
    let sb_outs = compiled.config["outbounds"].as_array().unwrap();
    let xn_exit = sb_outs
        .iter()
        .find(|o| o["tag"] == "chain-c-xn")
        .expect("chain-c-xn exit missing");
    assert_eq!(xn_exit["detour"], "chain-c-xn-hop-0");
    let xn_hop0 = sb_outs
        .iter()
        .find(|o| o["tag"] == "chain-c-xn-hop-0")
        .expect("chain-c-xn-hop-0 bridge missing");
    assert_eq!(xn_hop0["type"], "socks");
    assert_eq!(xn_hop0["server"], "127.0.0.1");

    Ok(())
}

#[tokio::test]
async fn tester_returns_xray_not_installed_when_xray_missing() -> Result<()> {
    let xray_node = make_xray_xhttp_node("n-xr-only", "US XHTTP", "edge.example.com");
    let opts = BatchTestOptions {
        xray_path: None,
        exit_ip_cfg: None,
        local_dns_server: None,
        dns_strategy: None,
        strip_handshake: true,
        timeout_ms: 2000,
        concurrency: 2,
    };
    let dummy_sb = Path::new("nonexistent-sing-box.exe");
    let results = batch_real_delay_ext(
        dummy_sb,
        std::slice::from_ref(&xray_node),
        std::slice::from_ref(&xray_node),
        "https://www.gstatic.com/generate_204",
        &opts,
        |_| {},
    )
    .await?;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].delay_ms, Some(-1));
    assert_eq!(results[0].error.as_deref(), Some("XRAY_NOT_INSTALLED"));

    // Mixed chain with missing Xray also returns XRAY_NOT_INSTALLED when sing-box path exists
    let dir = tempdir()?;
    let fake_sb = dir.path().join("sing-box.exe");
    std::fs::write(&fake_sb, b"stub")?;
    let nat = make_native_vless("n-nat", "Front", "front.example.com");
    let chain = ProxyChain {
        id: "c-mix".to_string(),
        name: "Mix".to_string(),
        hops: vec!["n-nat".to_string(), "n-xr-only".to_string()],
        enabled: true,
        real_delay_ms: None,
        exit_ip: None,
        speed_test: None,
        description: None,
        created_at: "2026-12-03T00:00:00Z".to_string(),
    };
    let cres = test_proxy_chain_real_delay_ext(
        &fake_sb,
        &chain,
        &[nat, xray_node],
        "https://www.gstatic.com/generate_204",
        &opts,
    )
    .await?;
    assert_eq!(cres.delay_ms, Some(-1));
    assert_eq!(cres.error.as_deref(), Some("XRAY_NOT_INSTALLED"));
    Ok(())
}

#[tokio::test]
async fn exit_ip_probe_with_local_mock_verifies_auth_and_size_limit() -> Result<()> {
    // 1. Mock server checking Authorization header and returning custom GeoIP JSON
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let seen_header = Arc::new(Mutex::new(String::new()));
    let seen_clone = Arc::clone(&seen_header);

    let srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            *seen_clone.lock().unwrap() = req_text;
            let body = r#"{"ip":"203.0.113.77","countryCode":"UK","city":"London","asn":"AS13335","org":"Cloudflare"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let client = reqwest::Client::builder().no_proxy().build()?;
    let cfg = ExitIpProbeConfig {
        provider: "custom".to_string(),
        custom_url: Some(format!("http://127.0.0.1:{}/geo", port)),
        custom_auth: Some("my-secret-token-xyz".to_string()),
    };
    let info = probe_exit_ip_with_client(&client, &cfg).await?;
    srv.await?;
    assert_eq!(info.ip, "203.0.113.77");
    assert_eq!(info.country_code.as_deref(), Some("GB"));
    assert_eq!(info.city.as_deref(), Some("London"));
    assert_eq!(info.asn.as_deref(), Some("AS13335"));
    assert!(
        seen_header
            .lock()
            .unwrap()
            .to_ascii_lowercase()
            .contains("authorization: bearer my-secret-token-xyz"),
        "Custom token must be sent as Authorization: Bearer"
    );

    // 2. Oversized > 64 KB response MUST be rejected cleanly
    let big_listener = TcpListener::bind("127.0.0.1:0").await?;
    let big_port = big_listener.local_addr()?.port();
    let big_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = big_listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            let body = "a".repeat(EXIT_IP_MAX_BODY_BYTES + 2048);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let big_cfg = ExitIpProbeConfig {
        provider: "custom".to_string(),
        custom_url: Some(format!("http://127.0.0.1:{}/big", big_port)),
        custom_auth: None,
    };
    let err = probe_exit_ip_with_client(&client, &big_cfg)
        .await
        .unwrap_err();
    big_srv.await?;
    assert!(err.to_string().contains("limit"));

    // Sanity check Cloudflare trace parser
    let cf = parse_exit_ip_response("cloudflare", "ip=198.51.100.9\nloc=JP\n", 100)?;
    assert_eq!(cf.country_code.as_deref(), Some("JP"));
    Ok(())
}

#[test]
fn real_xray_v26_binary_preflight_and_supervisor_smoke() -> Result<()> {
    let Some(xray_path) = find_local_xray_binary() else {
        eprintln!("Skipping real Xray v26 preflight test (no local xray binary)");
        return Ok(());
    };

    // 1. Verify `detect_xray_version_at` and managed `XrayManager` discovery
    let ver = detect_xray_version_at(&xray_path).expect("real xray version must parse");
    assert!(ver.starts_with('v'));

    let tmp = tempdir()?;
    let mgr = XrayManager::new(tmp.path().join("core"));
    assert!(!mgr.is_installed(), "Empty core dir must not blindly pick PATH");

    // 2. Compile single-hop XHTTP+ECH + REALITY+XHTTP + Native->Xray + Xray->Xray mixed chains
    let nat1 = make_native_vless("n-nat-1", "CF Front", "front.example.com");
    let xr1 = make_xray_xhttp_node("n-xr-1", "XHTTP ECH", "edge.example.com");
    let xr2 = make_xray_reality_xhttp_node("n-xr-2", "REALITY XHTTP", "reality.example.com");
    let chain_nx = ProxyChain {
        id: "c-real-nx".to_string(),
        name: "CF -> XHTTP".to_string(),
        hops: vec!["n-nat-1".to_string(), "n-xr-1".to_string()],
        enabled: true,
        real_delay_ms: None,
        exit_ip: None,
        speed_test: None,
        description: None,
        created_at: "2026-12-03T00:00:00Z".to_string(),
    };
    let chain_xx = ProxyChain {
        id: "c-real-xx".to_string(),
        name: "XHTTP -> REALITY".to_string(),
        hops: vec!["n-xr-1".to_string(), "n-xr-2".to_string()],
        enabled: true,
        real_delay_ms: None,
        exit_ip: None,
        speed_test: None,
        description: None,
        created_at: "2026-12-03T00:00:00Z".to_string(),
    };

    let rules = vec![SimpleRoutingRule {
        id: "r-xx".to_string(),
        title: "XX".to_string(),
        title_en: "XX".to_string(),
        description: "".to_string(),
        patterns: vec!["openai.com".to_string()],
        domain_keywords: Vec::new(),
        ip_cidrs: Vec::new(),
        process_names: Vec::new(),
        protocols: Vec::new(),
        rule_set: None,
        target: "chain:c-real-xx".to_string(),
        enabled: true,
        priority: 10,
    }];
    let settings = AppSettings {
        main_node_id: Some("chain:c-real-nx".to_string()),
        ..Default::default()
    };

    let compiled = SingBox114Compiler::compile_with_xray(
        &CompileInput {
            nodes: &[nat1, xr1, xr2],
            chains: &[chain_nx, chain_xx],
            groups: &[],
            rules: &rules,
            app_rules: &[],
            extra_ports: &[],
            settings: &settings,
            control_secret: "realsec",
            cache_db_path: None,
            rule_cache: None,
            platform: CompilePlatform::current(),
        },
        Some(&xray_path),
    )?;
    assert!(compiled.xray_required);
    let xcfg = compiled.xray_config.as_ref().expect("xray_config expected");

    // 3. Real `xray run -test -c` preflight!
    let x_report = preflight_check_xray(&xray_path, xcfg)?;
    assert!(
        x_report.ok,
        "Real Xray v26 preflight FAILED (exit {}):\nstdout: {}\nstderr: {}",
        x_report.exit_code, x_report.stdout, x_report.stderr
    );

    // 4. Optional dual preflight if sing-box binary is present on this machine
    if let Some(sb_path) = find_local_singbox_binary() {
        let sb_report = SingBox114Compiler::preflight_check(&sb_path, &compiled.config)?;
        assert!(
            sb_report.ok,
            "Real sing-box preflight FAILED (exit {}):\nstdout: {}\nstderr: {}",
            sb_report.exit_code, sb_report.stdout, sb_report.stderr
        );
    }

    // 5. Real `XraySidecarSupervisor` live startup, loopback port readiness, and clean stop
    let logs = Arc::new(Mutex::new(LogRing::new(100)));
    let mut sup = XraySidecarSupervisor::new(tmp.path().join("runtime"), Arc::clone(&logs));
    let apply_report = sup.apply_config(&xray_path, xcfg.clone(), &compiled.xray_probe_ports)?;
    assert!(apply_report.ok);
    assert!(sup.is_running());
    assert!(sup.pid().is_some());
    assert_eq!(sup.active_bridge_count(), compiled.xray_probe_ports.len());

    // Confirm loopback bridge ports are accepting TCP connections
    for &port in &compiled.xray_probe_ports {
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", port)).is_ok(),
            "Expected xray loopback port {} to be listening",
            port
        );
    }

    sup.stop();
    assert!(!sup.is_running());
    assert_eq!(sup.active_bridge_count(), 0);
    let log_entries = logs.lock().unwrap().snapshot();
    assert!(log_entries.iter().any(|e| e.message.starts_with("xray: ")));

    Ok(())
}
