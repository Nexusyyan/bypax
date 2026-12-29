use bypax_router::runtime::RouterRuntime;
use bypax_router::server::build_http_router;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::test]
async fn router_http_rpc_auth_groups_ports_and_subscription_export_e2e() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let data_dir = tmp.path().join("etc-bypax");
    let runtime_dir = tmp.path().join("tmp-bypax");
    let rt = RouterRuntime::initialize(data_dir, runtime_dir, false)?;

    let app = build_http_router(Arc::clone(&rt), None);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base = format!("http://{}", addr);

    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = reqwest::Client::builder().no_proxy().build()?;

    // 1. Health endpoint is unauthenticated and reports router runtimeKind.
    let health: Value = http.get(format!("{}/api/health", base)).send().await?.json().await?;
    assert_eq!(health["ok"], true);
    assert_eq!(health["runtimeKind"], "router");

    // 2. RPC rejects missing/invalid token with 401.
    let unauth = http
        .post(format!("{}/api/rpc/get_bootstrap_state", base))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let auth_header = format!("Bearer {}", rt.api_token);

    // 3. Import nodes for edge-au (direct + cdn) and edge-us (direct-only).
    let import_resp: Value = http
        .post(format!("{}/api/rpc/import_nodes", base))
        .header("Authorization", &auth_header)
        .json(&json!({
            "groupName": "Router-Machines",
            "payload": serde_json::to_string(&json!({
                "outbounds": [
                    {
                        "type": "hysteria2",
                        "tag": "AU edge-au HY2",
                        "server": "198.51.100.10",
                        "server_port": 8443,
                        "password": "p1",
                        "tls": { "enabled": true, "server_name": "au.example.com" }
                    },
                    {
                        "type": "vless",
                        "tag": "AU edge-au CDN",
                        "server": "127.0.0.1",
                        "server_port": 20443,
                        "uuid": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "server_name": "ws-au.example.com" },
                        "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "ws-au.example.com" } }
                    },
                    {
                        "type": "hysteria2",
                        "tag": "US edge-us HY2",
                        "server": "198.51.100.20",
                        "server_port": 443,
                        "password": "p2",
                        "tls": { "enabled": true, "server_name": "us.example.com" }
                    }
                ]
            }))?
        }))
        .send()
        .await?
        .json()
        .await?;
    let imported = import_resp["nodes"].as_array().expect("imported nodes");
    assert_eq!(imported.len(), 3);
    let au_hy2_id = imported[0]["id"].as_str().unwrap().to_string();
    let au_wss_id = imported[1]["id"].as_str().unwrap().to_string();
    let us_hy2_id = imported[2]["id"].as_str().unwrap().to_string();

    // 4. Create OutboundGroups (paired Direct + CDN for edge-au; Direct-only for edge-us).
    for grp in [
        json!({
            "id": "edge-au-direct",
            "name": "edge-au Direct",
            "kind": "auto_selector",
            "members": [au_hy2_id],
            "machineId": "edge-au",
            "lane": "direct",
            "region": "AU"
        }),
        json!({
            "id": "edge-au-cdn",
            "name": "edge-au CDN",
            "kind": "selector",
            "members": [au_wss_id],
            "machineId": "edge-au",
            "lane": "cdn",
            "region": "AU"
        }),
        json!({
            "id": "edge-us-direct",
            "name": "edge-us Direct",
            "kind": "auto_selector",
            "members": [us_hy2_id],
            "machineId": "edge-us",
            "lane": "direct",
            "region": "US"
        }),
    ] {
        let resp = http
            .post(format!("{}/api/rpc/save_group", base))
            .header("Authorization", &auth_header)
            .json(&json!({ "group": grp }))
            .send()
            .await?;
        assert!(resp.status().is_success());
    }

    // 5. Bind paired ports (10801/10803 for edge-au, 10802 for edge-us, 10808 Home Direct).
    for port in [
        json!({
            "id": "port-10801",
            "port": 10801,
            "note": "Router edge-au Direct",
            "noteEn": "Router edge-au Direct",
            "target": "group:edge-au-direct",
            "enabled": true,
            "allowLan": true,
            "machineId": "edge-au",
            "lane": "direct"
        }),
        json!({
            "id": "port-10803",
            "port": 10803,
            "note": "Router edge-au CDN",
            "noteEn": "Router edge-au CDN",
            "target": "group:edge-au-cdn",
            "enabled": true,
            "allowLan": true,
            "machineId": "edge-au",
            "lane": "cdn"
        }),
        json!({
            "id": "port-10802",
            "port": 10802,
            "note": "Router edge-us Direct",
            "noteEn": "Router edge-us Direct",
            "target": "group:edge-us-direct",
            "enabled": true,
            "allowLan": true,
            "machineId": "edge-us",
            "lane": "direct"
        }),
        json!({
            "id": "port-10808",
            "port": 10808,
            "note": "Router Home Direct",
            "noteEn": "Router Home Direct",
            "target": "direct",
            "enabled": true,
            "allowLan": false,
            "listenAddr": "198.51.100.1"
        }),
    ] {
        let resp = http
            .post(format!("{}/api/rpc/save_inbound_port", base))
            .header("Authorization", &auth_header)
            .json(&json!({ "port": port }))
            .send()
            .await?;
        assert!(resp.status().is_success());
    }

    // 6. Verify subscription export rejects wrong token and exports 4 authenticated ports with valid sub_token.
    let bad_sub = http
        .get(format!("{}/api/v1/export/subscription?token=wrong", base))
        .send()
        .await?;
    assert_eq!(bad_sub.status(), reqwest::StatusCode::UNAUTHORIZED);

    let sub_uri = http
        .get(format!(
            "{}/api/v1/export/subscription?token={}&format=uri&host=198.51.100.1",
            base, rt.sub_token
        ))
        .send()
        .await?
        .text()
        .await?;
    let lines: Vec<&str> = sub_uri.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[0].contains("@198.51.100.1:10801#"));
    assert!(lines[1].contains("@198.51.100.1:10802#"));
    assert!(lines[2].contains("@198.51.100.1:10803#"));
    assert!(lines[3].contains("@198.51.100.1:10808#"));

    // 7. Verify bootstrap payload shape for React Web UI.
    let boot: Value = http
        .post(format!("{}/api/rpc/get_bootstrap_state", base))
        .header("Authorization", &auth_header)
        .json(&json!({}))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(boot["runtimeKind"], "router");
    assert_eq!(boot["groups"].as_array().unwrap().len(), 3);
    assert_eq!(boot["extraPorts"].as_array().unwrap().len(), 4);
    assert_eq!(boot["gatewayStatus"]["exportedPortCount"], 4);

    // 8. Verify batch_assign_routing updates mainNodeId + routing rules without error.
    let batch_resp: Value = http
        .post(format!("{}/api/rpc/batch_assign_routing", base))
        .header("Authorization", &auth_header)
        .json(&json!({
            "payload": {
                "mainNodeId": "group:edge-au-cdn",
                "routingRules": [
                    {
                        "id": "r-ai-test",
                        "title": "AI Test",
                        "titleEn": "AI Test",
                        "description": "gemini.google.com",
                        "patterns": ["gemini.google.com"],
                        "domainKeywords": [],
                        "ipCidrs": [],
                        "processNames": [],
                        "ruleSet": null,
                        "target": "group:edge-au-cdn",
                        "enabled": true,
                        "priority": 15
                    }
                ]
            }
        }))
        .send()
        .await?
        .json()
        .await?;
    let r_rules = batch_resp["config"]["route"]["rules"].as_array().expect("route.rules");
    assert!(
        r_rules.iter().any(|r| {
            r.get("domain_suffix") == Some(&json!(["gemini.google.com"]))
                && r.get("outbound") == Some(&json!("grp-edge-au-cdn"))
        }),
        "batch_assign_routing must compile updated routing rule"
    );

    // 9. Verify route regression case CRUD + run and list_subscription_undos work over Router HTTP RPC.
    let saved_case: Value = http
        .post(format!("{}/api/rpc/save_route_regression_case", base))
        .header("Authorization", &auth_header)
        .json(&json!({
            "case": {
                "id": "",
                "name": "Gemini via AU CDN",
                "targetHost": "gemini.google.com",
                "expectedTarget": "group:edge-au-cdn"
            }
        }))
        .send()
        .await?
        .json()
        .await?;
    assert!(saved_case["id"].as_str().unwrap_or("").starts_with("rc-"));
    let reg_report: Value = http
        .post(format!("{}/api/rpc/run_route_regression_cases", base))
        .header("Authorization", &auth_header)
        .json(&json!({}))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(reg_report["total"], 1);
    assert_eq!(reg_report["passed"], 1);

    let undos: Value = http
        .post(format!("{}/api/rpc/list_subscription_undos", base))
        .header("Authorization", &auth_header)
        .json(&json!({}))
        .send()
        .await?
        .json()
        .await?;
    assert!(undos.is_array());

    // 10. Verify preferred Bearer auth on subscription export and single-use SSE tickets.
    let bearer_sub = http
        .get(format!(
            "{}/api/v1/export/subscription?format=uri&host=198.51.100.1",
            base
        ))
        .header("Authorization", format!("Bearer {}", rt.sub_token))
        .send()
        .await?;
    assert_eq!(bearer_sub.status(), reqwest::StatusCode::OK);
    assert_eq!(
        bearer_sub
            .headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );

    let unauth_ticket = http
        .post(format!("{}/api/events/ticket", base))
        .send()
        .await?;
    assert_eq!(unauth_ticket.status(), reqwest::StatusCode::UNAUTHORIZED);

    let ticket_resp: Value = http
        .post(format!("{}/api/events/ticket", base))
        .header("Authorization", &auth_header)
        .send()
        .await?
        .json()
        .await?;
    let ticket = ticket_resp["ticket"].as_str().expect("sse ticket");
    assert!(!ticket.is_empty());

    let sse_first = http
        .get(format!("{}/api/events?ticket={}", base, ticket))
        .send()
        .await?;
    assert_eq!(sse_first.status(), reqwest::StatusCode::OK);
    drop(sse_first);

    // Replaying the consumed single-use SSE ticket must return 401.
    let sse_replay = http
        .get(format!("{}/api/events?ticket={}", base, ticket))
        .send()
        .await?;
    assert_eq!(sse_replay.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 11. Verify DNS config RPC and refresh_subscriptions RPC work over Router HTTP API.
    let dns_get: Value = http
        .post(format!("{}/api/rpc/get_dns_config", base))
        .header("Authorization", &auth_header)
        .json(&json!({}))
        .send()
        .await?
        .json()
        .await?;
    assert!(dns_get["dnsRemoteServer"].is_string());

    let dns_update: Value = http
        .post(format!("{}/api/rpc/update_dns_config", base))
        .header("Authorization", &auth_header)
        .json(&json!({ "dnsRemoteDetour": "direct" }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(dns_update["dnsRemoteDetour"], "direct");

    let sub_refresh: Value = http
        .post(format!("{}/api/rpc/refresh_subscriptions", base))
        .header("Authorization", &auth_header)
        .json(&json!({}))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sub_refresh["controlMode"], "router");
    assert!(sub_refresh["refreshed"].is_array());

    srv.abort();
    Ok(())
}
