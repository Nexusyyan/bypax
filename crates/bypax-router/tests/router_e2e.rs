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

    // 3. Import nodes for edge-au-01 (direct + cdn) and gcp (direct-only).
    let import_resp: Value = http
        .post(format!("{}/api/rpc/import_nodes", base))
        .header("Authorization", &auth_header)
        .json(&json!({
            "groupName": "Router-Machines",
            "payload": serde_json::to_string(&json!({
                "outbounds": [
                    {
                        "type": "hysteria2",
                        "tag": "AU edge-au-01 HY2",
                        "server": "198.51.100.10",
                        "server_port": 18441,
                        "password": "p1",
                        "tls": { "enabled": true, "server_name": "arm.example.com" }
                    },
                    {
                        "type": "vless",
                        "tag": "AU edge-au-01 CDN Edge",
                        "server": "127.0.0.1",
                        "server_port": 18081,
                        "uuid": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "server_name": "ws-arm.example.com" },
                        "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "ws-arm.example.com" } }
                    },
                    {
                        "type": "hysteria2",
                        "tag": "US edge HY2",
                        "server": "198.51.100.20",
                        "server_port": 443,
                        "password": "p2",
                        "tls": { "enabled": true, "server_name": "edge-us.example.com" }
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
    let arm_hy2_id = imported[0]["id"].as_str().unwrap().to_string();
    let arm_wss_id = imported[1]["id"].as_str().unwrap().to_string();
    let edge_us_hy2_id = imported[2]["id"].as_str().unwrap().to_string();

    // 4. Create OutboundGroups (paired Direct + CDN Edge for edge-au-01; Direct-only for Edge-US).
    for grp in [
        json!({
            "id": "edge-au-01-direct",
            "name": "edge-au-01 Direct",
            "kind": "auto_selector",
            "members": [arm_hy2_id],
            "machineId": "edge-au-01",
            "lane": "direct",
            "region": "AU"
        }),
        json!({
            "id": "edge-au-01-cdn",
            "name": "edge-au-01 CDN Edge",
            "kind": "selector",
            "members": [arm_wss_id],
            "machineId": "edge-au-01",
            "lane": "cdn",
            "region": "AU"
        }),
        json!({
            "id": "edge-us-direct",
            "name": "Edge-US Direct",
            "kind": "auto_selector",
            "members": [edge_us_hy2_id],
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

    // 5. Bind paired ports (7891/10811 for edge-au-01, 7894 for Edge-US, 10808 Home Direct).
    for port in [
        json!({
            "id": "port-7891",
            "port": 7891,
            "note": "Router edge-au-01 Direct",
            "noteEn": "Router edge-au-01 Direct",
            "target": "group:edge-au-01-direct",
            "enabled": true,
            "allowLan": true,
            "machineId": "edge-au-01",
            "lane": "direct"
        }),
        json!({
            "id": "port-10811",
            "port": 10811,
            "note": "Router edge-au-01 CDN Edge",
            "noteEn": "Router edge-au-01 CDN Edge",
            "target": "group:edge-au-01-cdn",
            "enabled": true,
            "allowLan": true,
            "machineId": "edge-au-01",
            "lane": "cdn"
        }),
        json!({
            "id": "port-7894",
            "port": 7894,
            "note": "Router Edge-US Direct",
            "noteEn": "Router Edge-US Direct",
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
            "listenAddr": "198.51.100.4"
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
            "{}/api/v1/export/subscription?token={}&format=uri&host=198.51.100.4",
            base, rt.sub_token
        ))
        .send()
        .await?
        .text()
        .await?;
    let lines: Vec<&str> = sub_uri.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[0].contains("@198.51.100.4:7891#"));
    assert!(lines[1].contains("@198.51.100.4:7894#"));
    assert!(lines[2].contains("@198.51.100.4:10811#"));
    assert!(lines[3].contains("@198.51.100.4:10808#"));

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
                "mainNodeId": "group:edge-au-01-cdn",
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
                        "target": "group:edge-au-01-cdn",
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
                && r.get("outbound") == Some(&json!("grp-edge-au-01-cdn"))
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
                "name": "Gemini via AU CDN Edge",
                "targetHost": "gemini.google.com",
                "expectedTarget": "group:edge-au-01-cdn"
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

    srv.abort();
    Ok(())
}
