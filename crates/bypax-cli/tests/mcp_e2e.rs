//! End-to-end real-binary MCP contract tests for the official `rmcp` 3.x stdio server
//! (`bypax-cli mcp`), covering all 23 tools, annotations, `instructions`, `dry_run`,
//! `confirm: true` destructive gating, audit logging, live Plane 2 IPC routing, and
//! strict stdout purity in isolated `--profile` temp directories.

use bypax_ipc::{CtlEnvelope, CtlHandler, CtlIpcServer, CtlRequest, CtlResponse};
use serde_json::{json, Value};
use std::future::Future;
use std::io::{BufRead, BufReader, Write};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::oneshot;

struct MockLiveGuiCtl {
    seen_methods: Arc<Mutex<Vec<String>>>,
}

impl CtlHandler for MockLiveGuiCtl {
    fn handle(
        &self,
        env: CtlEnvelope,
    ) -> Pin<Box<dyn Future<Output = CtlResponse> + Send + '_>> {
        Box::pin(async move {
            let tag = match &env.request {
                CtlRequest::Status => "status",
                CtlRequest::SelectNode { .. } => "select_node",
                CtlRequest::AppToggle { .. } => "app_toggle",
                CtlRequest::ListConnections { .. } => "list_connections",
                _ => "other",
            };
            self.seen_methods.lock().unwrap().push(tag.to_string());

            match env.request {
                CtlRequest::Status => CtlResponse::success(
                    env.id,
                    "ok",
                    Some(json!({
                        "controlMode": "live",
                        "coreRunning": true,
                        "xraySidecarInstalled": true,
                        "xraySidecarVersion": "26.11.9",
                        "xraySidecarRunning": false,
                        "routeMode": "rule",
                        "captureMode": "apps"
                    })),
                ),
                CtlRequest::SelectNode { node_id } => CtlResponse::success(
                    env.id,
                    "hot-switched",
                    Some(json!({
                        "controlMode": "live",
                        "hotSwitched": true,
                        "mainNodeId": node_id
                    })),
                ),
                CtlRequest::AppToggle { enabled } => CtlResponse::success(
                    env.id,
                    "ok",
                    Some(json!({
                        "controlMode": "live",
                        "appProxyEnabled": enabled,
                        "stateSynced": true
                    })),
                ),
                CtlRequest::ListConnections { .. } => CtlResponse::success(
                    env.id,
                    "ok",
                    Some(json!({
                        "controlMode": "live",
                        "connections": [{
                            "id": "c-live-1",
                            "process": "node.exe",
                            "ancestorApp": "Antigravity",
                            "sourceKind": "app_proxy"
                        }]
                    })),
                ),
                _ => CtlResponse::success(env.id, "ok", Some(json!({ "controlMode": "live" }))),
            }
        })
    }
}

struct McpSession {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

impl McpSession {
    fn spawn(profile_dir: &std::path::Path, ctl_endpoint: &str, svc_endpoint: &str) -> Self {
        let bin = env!("CARGO_BIN_EXE_bypax-cli");
        let mut child = Command::new(bin)
            .args([
                "--log-level",
                "info",
                "--profile",
                &profile_dir.to_string_lossy(),
                "--ctl-endpoint",
                ctl_endpoint,
                "--svc-endpoint",
                svc_endpoint,
                "mcp",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn bypax-cli mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send(&mut self, msg: &Value) {
        writeln!(self.stdin, "{msg}").expect("write jsonrpc frame");
        self.stdin.flush().expect("flush stdin");
    }

    fn recv(&mut self) -> Value {
        loop {
            let mut line = String::new();
            let n = self.stdout.read_line(&mut line).expect("read stdout line");
            assert!(n > 0, "unexpected EOF waiting for JSON-RPC response");
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: Value = serde_json::from_str(trimmed).unwrap_or_else(|e| {
                panic!("STDOUT POLLUTION DETECTED ({e}): non-JSON line on stdout: {trimmed:?}")
            });
            assert_eq!(
                parsed["jsonrpc"], "2.0",
                "non-JSON-RPC 2.0 frame on stdout: {parsed}"
            );
            return parsed;
        }
    }

    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }));
        self.recv()
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        self.request(
            id,
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments
            }),
        )
    }

    fn finish(mut self) -> String {
        drop(self.stdin);
        let mut stderr = String::new();
        if let Some(mut se) = self.child.stderr.take() {
            use std::io::Read;
            let _ = se.read_to_string(&mut stderr);
        }
        let status = self.child.wait().expect("wait bypax-cli mcp");
        assert!(
            status.success(),
            "bypax-cli mcp exited with {:?}, stderr={stderr}",
            status.code()
        );
        stderr
    }
}

fn tool_envelope(resp: &Value) -> Value {
    if let Some(sc) = resp["result"].get("structuredContent") {
        if sc.is_object() {
            return sc.clone();
        }
    }
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing tool content text in response: {resp}"));
    serde_json::from_str(text).unwrap_or_else(|e| panic!("invalid JSON tool text ({e}): {text}"))
}

#[test]
fn stdio_mcp_e2e_offline_all_23_tools_and_zero_stdout_pollution() {
    let dir = tempdir().unwrap();
    let secret_token = "super-secret-exit-ip-token-98765";
    {
        let paths = bypax_core::storage::DataPaths::from_root(dir.path().to_path_buf(), true)
            .expect("data paths");
        let store = bypax_core::storage::Store::open(&paths.db_path).expect("open store");
        let mut settings = store.load_settings().expect("load settings");
        settings.exit_ip_provider = "custom".to_string();
        settings.exit_ip_custom_url = Some("https://ip.example.internal/geo".to_string());
        settings.exit_ip_custom_auth = Some(format!("Bearer {secret_token}"));
        store.save_settings(&settings).expect("save settings");
    }
    let dead_ep = if cfg!(windows) {
        format!(r"\\.\pipe\bypax-e2e-dead-{}", std::process::id())
    } else {
        dir.path().join("d.sock").to_string_lossy().to_string()
    };

    let mut sess = McpSession::spawn(dir.path(), &dead_ep, &dead_ep);
    let mut frames = Vec::new();

    // 1. initialize + notifications/initialized
    let init = sess.request(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "bypax-contract-test", "version": "1.0" }
        }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "bypax-mcp");
    assert!(
        init["result"]["instructions"]
            .as_str()
            .is_some_and(|s| s.contains("doctor") && s.contains("dry_run")),
        "missing server instructions: {init}"
    );
    frames.push(init);

    sess.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));

    // 2. ping
    let ping = sess.request(2, "ping", json!({}));
    assert!(ping["result"].is_object());
    frames.push(ping);

    // 3. tools/list -> all 25 tools with annotations
    let list = sess.request(3, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 25, "expected 25 MCP tools");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in [
        "doctor",
        "status",
        "tail_logs",
        "bypax_status",
        "bypax_toggle_core",
        "bypax_set_mode",
        "bypax_toggle_system_proxy",
        "bypax_toggle_tun",
        "bypax_list_nodes",
        "bypax_select_node",
        "bypax_test_latency",
        "bypax_refresh_subscriptions",
        "bypax_list_route_rules",
        "bypax_test_route",
        "bypax_list_connections",
        "bypax_get_logs",
        "bypax_doctor",
        "bypax_app_toggle",
        "bypax_app_list_rules",
        "bypax_app_upsert_rule",
        "bypax_app_delete_rule",
        "bypax_app_test_rule",
        "bypax_list_processes",
        "bypax_get_dns_config",
        "bypax_update_dns_config",
    ] {
        assert!(names.contains(&expected), "missing tool {expected}");
    }
    let del_tool = tools
        .iter()
        .find(|t| t["name"] == "bypax_app_delete_rule")
        .unwrap();
    assert_eq!(del_tool["annotations"]["destructiveHint"], true);
    assert!(del_tool["inputSchema"]["properties"]["confirm"].is_object());
    assert!(del_tool["inputSchema"]["properties"]["dry_run"].is_object());
    let mode_tool = tools.iter().find(|t| t["name"] == "bypax_set_mode").unwrap();
    assert_eq!(mode_tool["annotations"]["readOnlyHint"], false);
    assert!(mode_tool["inputSchema"]["properties"]["dry_run"].is_object());
    frames.push(list);

    // 4. Call all 23 tools systematically!
    let mut id = 10u64;
    let mut next_id = || {
        id += 1;
        id
    };

    // Standard tools: doctor, status
    let r_doctor = sess.call_tool(next_id(), "doctor", json!({}));
    assert_ne!(r_doctor["result"]["isError"], true);
    let env_doctor = tool_envelope(&r_doctor);
    assert_eq!(env_doctor["ok"], true);
    assert!(env_doctor["data"]["checks"].is_array());
    frames.push(r_doctor);

    let r_status = sess.call_tool(next_id(), "status", json!({}));
    let env_status = tool_envelope(&r_status);
    assert_eq!(env_status["ok"], true);
    assert_eq!(env_status["data"]["controlMode"], "offline");
    assert!(env_status["data"]["configSummary"].is_object());
    assert!(!r_status.to_string().contains("exitIpCustomAuth"));
    frames.push(r_status);

    // bypax_status & bypax_doctor
    let r_bstatus = sess.call_tool(next_id(), "bypax_status", json!({}));
    let env_bstatus = tool_envelope(&r_bstatus);
    assert_eq!(env_bstatus["ok"], true);
    assert!(env_bstatus["data"]["xraySidecarInstalled"].is_boolean());
    assert_eq!(env_bstatus["data"]["xraySidecarRunning"], false);
    frames.push(r_bstatus);

    let r_bdoctor = sess.call_tool(next_id(), "bypax_doctor", json!({}));
    let env_bdoctor = tool_envelope(&r_bdoctor);
    assert_eq!(env_bdoctor["ok"], true);
    assert!(env_bdoctor["data"]["checks"].is_array());
    frames.push(r_bdoctor);

    // bypax_set_mode dry_run + real write
    let r_mode_dry = sess.call_tool(
        next_id(),
        "bypax_set_mode",
        json!({ "mode": "global", "dry_run": true }),
    );
    assert_eq!(tool_envelope(&r_mode_dry)["data"]["dry_run"], true);
    frames.push(r_mode_dry);

    let r_mode = sess.call_tool(next_id(), "bypax_set_mode", json!({ "mode": "global" }));
    assert_eq!(tool_envelope(&r_mode)["data"]["routeMode"], "global");
    frames.push(r_mode);

    // bypax_app_upsert_rule dry_run + real write
    let r_upsert_dry = sess.call_tool(
        next_id(),
        "bypax_app_upsert_rule",
        json!({
            "name": "Antigravity IDE",
            "process_names": ["Antigravity.exe"],
            "target": "main",
            "dry_run": true
        }),
    );
    assert_eq!(tool_envelope(&r_upsert_dry)["data"]["dry_run"], true);
    frames.push(r_upsert_dry);

    let r_upsert = sess.call_tool(
        next_id(),
        "bypax_app_upsert_rule",
        json!({
            "name": "Antigravity IDE",
            "process_names": ["Antigravity.exe"],
            "include_children": true,
            "domains": [{"pattern": "*.corp.local", "action": "direct"}],
            "target": "main"
        }),
    );
    assert_eq!(tool_envelope(&r_upsert)["ok"], true);
    frames.push(r_upsert);

    // bypax_app_list_rules
    let r_rules = sess.call_tool(next_id(), "bypax_app_list_rules", json!({}));
    assert_eq!(tool_envelope(&r_rules)["data"]["total"], 1);
    frames.push(r_rules);

    // bypax_app_test_rule
    let r_app_test = sess.call_tool(
        next_id(),
        "bypax_app_test_rule",
        json!({ "process_name": "Antigravity.exe", "host": "aicode.googleapis.com", "dst_port": 443 }),
    );
    let env_app_test = tool_envelope(&r_app_test);
    assert_eq!(env_app_test["data"]["matchedRuleName"], "Antigravity IDE");
    assert_eq!(env_app_test["data"]["finalTarget"], "main");
    frames.push(r_app_test);

    // bypax_test_route in global mode -> main; switch back to rule -> CN domain direct
    let r_route_global = sess.call_tool(
        next_id(),
        "bypax_test_route",
        json!({ "target": "https://www.baidu.com" }),
    );
    assert_eq!(tool_envelope(&r_route_global)["data"]["target"], "main");
    frames.push(r_route_global);

    let r_mode_rule = sess.call_tool(next_id(), "bypax_set_mode", json!({ "mode": "rule" }));
    assert_eq!(tool_envelope(&r_mode_rule)["data"]["routeMode"], "rule");
    frames.push(r_mode_rule);

    let r_route_rule = sess.call_tool(
        next_id(),
        "bypax_test_route",
        json!({ "target": "https://www.baidu.com" }),
    );
    assert_eq!(tool_envelope(&r_route_rule)["data"]["target"], "direct");
    frames.push(r_route_rule);

    // Read-only listing tools: nodes, route rules, connections, processes, logs
    for (tool, args) in [
        ("bypax_list_nodes", json!({})),
        ("bypax_list_route_rules", json!({})),
        ("bypax_list_connections", json!({})),
        ("bypax_list_processes", json!({ "filter": "bypax" })),
        ("bypax_get_logs", json!({ "limit": 20 })),
        ("bypax_get_dns_config", json!({})),
    ] {
        let r = sess.call_tool(next_id(), tool, args);
        assert_ne!(r["result"]["isError"], true, "{tool} failed: {r}");
        assert_eq!(tool_envelope(&r)["ok"], true);
        frames.push(r);
    }

    // DNS update dry_run and apply
    let r_dns_dry = sess.call_tool(
        next_id(),
        "bypax_update_dns_config",
        json!({ "dns_remote_detour": "direct", "dry_run": true }),
    );
    assert_eq!(tool_envelope(&r_dns_dry)["data"]["dry_run"], true);
    frames.push(r_dns_dry);

    let r_dns_apply = sess.call_tool(
        next_id(),
        "bypax_update_dns_config",
        json!({ "dns_remote_detour": "direct" }),
    );
    assert_ne!(r_dns_apply["result"]["isError"], true, "dns update failed: {r_dns_apply}");
    assert_eq!(tool_envelope(&r_dns_apply)["data"]["dnsRemoteDetour"], "direct");
    frames.push(r_dns_apply);

    // dry_run on latency test and subscription refresh
    let r_lat_dry = sess.call_tool(
        next_id(),
        "bypax_test_latency",
        json!({ "kind": "real", "dry_run": true }),
    );
    assert_eq!(tool_envelope(&r_lat_dry)["data"]["dry_run"], true);
    frames.push(r_lat_dry);

    let r_sub_dry = sess.call_tool(
        next_id(),
        "bypax_refresh_subscriptions",
        json!({ "dry_run": true }),
    );
    assert_eq!(tool_envelope(&r_sub_dry)["data"]["dry_run"], true);
    frames.push(r_sub_dry);

    // bypax_select_node on missing node -> structured NOT_FOUND error with hint
    let r_sel_missing = sess.call_tool(
        next_id(),
        "bypax_select_node",
        json!({ "node_id": "nonexistent-node" }),
    );
    assert_eq!(r_sel_missing["result"]["isError"], true);
    let env_sel = tool_envelope(&r_sel_missing);
    assert_eq!(env_sel["ok"], false);
    assert_eq!(env_sel["error"]["code"], "NOT_FOUND");
    assert!(env_sel["error"]["hint"].is_string());
    frames.push(r_sel_missing);

    // Destructive bypax_app_delete_rule: refused without confirm, dry_run previews, confirm=true deletes
    let r_del_no_confirm = sess.call_tool(
        next_id(),
        "bypax_app_delete_rule",
        json!({ "id": "Antigravity IDE" }),
    );
    assert_eq!(r_del_no_confirm["result"]["isError"], true);
    assert_eq!(
        tool_envelope(&r_del_no_confirm)["error"]["code"],
        "CONFIRMATION_REQUIRED"
    );
    frames.push(r_del_no_confirm);

    let r_del_dry = sess.call_tool(
        next_id(),
        "bypax_app_delete_rule",
        json!({ "id": "Antigravity IDE", "dry_run": true }),
    );
    assert_eq!(tool_envelope(&r_del_dry)["data"]["dry_run"], true);
    frames.push(r_del_dry);

    let r_del_ok = sess.call_tool(
        next_id(),
        "bypax_app_delete_rule",
        json!({ "id": "Antigravity IDE", "confirm": true }),
    );
    assert_ne!(r_del_ok["result"]["isError"], true);
    assert_eq!(tool_envelope(&r_del_ok)["data"]["remainingRules"], 0);
    frames.push(r_del_ok);

    // Offline GUI-only boundary: core, sys-proxy, tun, app-toggle on MUST fail with GUI_NOT_RUNNING
    for (tool, args) in [
        ("bypax_toggle_core", json!({ "action": "start" })),
        ("bypax_toggle_system_proxy", json!({ "enabled": true })),
        ("bypax_toggle_tun", json!({ "enabled": true })),
        ("bypax_app_toggle", json!({ "enabled": true })),
    ] {
        let r = sess.call_tool(next_id(), tool, args);
        assert_eq!(r["result"]["isError"], true, "expected error for {tool}");
        let env = tool_envelope(&r);
        assert_eq!(env["ok"], false);
        assert_eq!(env["error"]["code"], "GUI_NOT_RUNNING");
        assert!(env["error"]["hint"].is_string());
        frames.push(r);
    }

    // Disabling capture offline MUST remain allowed for safe recovery
    let r_app_off = sess.call_tool(next_id(), "bypax_app_toggle", json!({ "enabled": false }));
    assert_ne!(r_app_off["result"]["isError"], true);
    assert_eq!(tool_envelope(&r_app_off)["ok"], true);
    frames.push(r_app_off);

    // tail_logs -> returns JSONL entries (including MCP audit events once flushed)
    let r_tail = sess.call_tool(next_id(), "tail_logs", json!({ "lines": 50 }));
    assert_ne!(r_tail["result"]["isError"], true);
    let env_tail = tool_envelope(&r_tail);
    assert_eq!(env_tail["ok"], true);
    assert!(env_tail["data"]["lines"].is_array());
    frames.push(r_tail);

    let stderr = sess.finish();
    assert!(
        !stderr.contains(secret_token),
        "stderr must never leak exit_ip_custom_auth"
    );
    for f in &frames {
        assert!(
            !f.to_string().contains(secret_token),
            "MCP stdout frames must never leak exit_ip_custom_auth"
        );
    }

    // Verify daily JSONL file recorded MCP audit events on disk after clean shutdown flush.
    let disk_logs = bypax_core::logging::read_jsonl_log_lines(&dir.path().join("logs"), 100, None);
    let has_mcp_audit = disk_logs.iter().any(|l| {
        l["target"] == "audit"
            && l["fields"]["source"] == "mcp"
            && l["fields"]["action"] == "app_delete_rule"
    });
    assert!(has_mcp_audit, "expected mcp audit event in disk JSONL logs: {disk_logs:?}");
}

#[tokio::test]
async fn stdio_mcp_e2e_live_plane2_mode_routes_through_gui_server() {
    let dir = tempdir().unwrap();
    let live_ep = if cfg!(windows) {
        format!(
            r"\\.\pipe\bypax-ctl-e2e-live-{}-{}",
            std::process::id(),
            &uuid::Uuid::new_v4().simple().to_string()[..6]
        )
    } else {
        dir.path().join("c.sock").to_string_lossy().to_string()
    };
    let dead_svc = if cfg!(windows) {
        format!(r"\\.\pipe\bypax-svc-dead-{}", std::process::id())
    } else {
        dir.path().join("s.sock").to_string_lossy().to_string()
    };

    let seen = Arc::new(Mutex::new(Vec::new()));
    let server = CtlIpcServer::new(
        live_ep.clone(),
        Arc::new(MockLiveGuiCtl {
            seen_methods: Arc::clone(&seen),
        }),
    );
    let (tx, rx) = oneshot::channel();
    let srv_task = tokio::spawn(server.run(rx));
    if cfg!(windows) {
        tokio::time::sleep(Duration::from_millis(60)).await;
    } else {
        for _ in 0..40 {
            if std::path::Path::new(&live_ep).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    let data_dir = dir.path().to_path_buf();
    let live_ep_for_child = live_ep.clone();
    let results = tokio::task::spawn_blocking(move || {
        let mut sess = McpSession::spawn(&data_dir, &live_ep_for_child, &dead_svc);
        let _init = sess.request(
            1,
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "live-test", "version": "1.0" }
            }),
        );
        sess.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        let r_status = sess.call_tool(2, "bypax_status", json!({}));
        let r_select = sess.call_tool(3, "bypax_select_node", json!({ "node_id": "node-jp-1" }));
        let r_toggle = sess.call_tool(4, "bypax_app_toggle", json!({ "enabled": true }));
        let r_conns = sess.call_tool(5, "bypax_list_connections", json!({}));
        let _stderr = sess.finish();
        (r_status, r_select, r_toggle, r_conns)
    })
    .await
    .unwrap();

    let _ = tx.send(());
    let _ = srv_task.await;

    let status_val = tool_envelope(&results.0)["data"].clone();
    assert_eq!(status_val["controlMode"], "live");
    assert_eq!(status_val["coreRunning"], true);
    assert_eq!(status_val["xraySidecarInstalled"], true);
    assert_eq!(status_val["xraySidecarVersion"], "26.11.9");
    assert_eq!(status_val["xraySidecarRunning"], false);

    let sel_val = tool_envelope(&results.1)["data"].clone();
    assert_eq!(sel_val["hotSwitched"], true);
    assert_eq!(sel_val["mainNodeId"], "node-jp-1");

    let app_val = tool_envelope(&results.2)["data"].clone();
    assert_eq!(app_val["appProxyEnabled"], true);

    let conn_val = tool_envelope(&results.3)["data"].clone();
    assert_eq!(conn_val["connections"][0]["ancestorApp"], "Antigravity");

    let recorded = seen.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec!["status", "select_node", "app_toggle", "list_connections"]
    );
}

#[test]
fn cli_ctl_json_schema_and_offline_commands_emit_standard_envelope() {
    let dir = tempdir().unwrap();
    let dead_ep = if cfg!(windows) {
        format!(r"\\.\pipe\bypax-cli-dead-{}", std::process::id())
    } else {
        dir.path().join("d.sock").to_string_lossy().to_string()
    };
    let bin = env!("CARGO_BIN_EXE_bypax-cli");

    let out_schema = Command::new(bin)
        .args(["ctl", "schema"])
        .output()
        .expect("run ctl schema");
    assert!(out_schema.status.success());
    let schema: Value = serde_json::from_slice(&out_schema.stdout).expect("valid schema json");
    assert_eq!(schema["mcpServerName"], "bypax-mcp");
    assert_eq!(schema["mcpTools"].as_array().unwrap().len(), 25);

    let out_rules = Command::new(bin)
        .args([
            "--profile",
            &dir.path().to_string_lossy(),
            "--ctl-endpoint",
            &dead_ep,
            "--svc-endpoint",
            &dead_ep,
            "--json",
            "ctl",
            "app",
            "list-rules",
        ])
        .output()
        .expect("run ctl app list-rules");
    assert!(out_rules.status.success());
    let rules_json: Value = serde_json::from_slice(&out_rules.stdout).expect("valid rules json");
    assert_eq!(rules_json["ok"], true);
    assert_eq!(rules_json["data"]["controlMode"], "offline");
    assert_eq!(rules_json["data"]["total"], 0);
}
