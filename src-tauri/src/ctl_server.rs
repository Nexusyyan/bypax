use crate::state::AppState;
use crate::tray;
use bypax_appproxy::{AppRuleTestQuery, ProcessTracker, RuleEngine};
use bypax_core::compiler::chain_outbound_tag;
use bypax_core::exit_ip::ExitIpProbeConfig;
use bypax_core::logging::{emit_audit_event, read_jsonl_log_lines};
use bypax_core::model::{AppProxyRule, CaptureMode, NodeIR, RouteMode};
use bypax_core::route_eval::evaluate_route_target_full;
use bypax_core::storage::redact_settings_for_cli;
use bypax_core::tester::{batch_real_delay_ext, BatchTestOptions};
use bypax_core::updater::{
    fetch_text_via_channels, is_safe_release_url, CURRENT_APP_VERSION, RELEASES_PAGE_URL,
};
use bypax_ipc::{
    profile_ctl_endpoint, CtlEnvelope, CtlHandler, CtlIpcServer, CtlRequest, CtlResponse,
    ProcessInfoDto,
};
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::oneshot;

struct GuiCtlHandler {
    app: AppHandle,
}

fn emit_state_sync(app: &AppHandle) {
    tray::emit_state_sync(app);
}

fn refresh_tray_status(app: &AppHandle, state: &AppState) {
    let sys_proxy = state
        .netguard
        .lock()
        .map(|g| g.is_armed())
        .unwrap_or(false);
    let capture = state.current_capture_mode();
    let active = sys_proxy || capture != CaptureMode::Off;
    let warn = state
        .last_service_error
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|_| true))
        .unwrap_or(false);
    tray::update_tray_icon_state(app, active, warn);
}

fn parse_route_mode(raw: &str) -> Result<RouteMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rule" => Ok(RouteMode::Rule),
        "global" => Ok(RouteMode::Global),
        "direct" => Ok(RouteMode::Direct),
        other => Err(format!(
            "Invalid route mode '{}': expected rule, global, or direct",
            other
        )),
    }
}

fn log_level_rank(level: &str) -> u8 {
    match level.trim().to_ascii_uppercase().as_str() {
        "ERROR" => 3,
        "WARN" | "WARNING" => 2,
        "INFO" => 1,
        _ => 0,
    }
}

impl CtlHandler for GuiCtlHandler {
    fn handle(
        &self,
        envelope: CtlEnvelope,
    ) -> Pin<Box<dyn Future<Output = CtlResponse> + Send + '_>> {
        Box::pin(async move {
            let id = envelope.id;
            let Some(state) = self.app.try_state::<AppState>() else {
                return CtlResponse::error(id, "Bypax GUI state is not initialized");
            };

            let req_tag = ctl_request_audit_name(&envelope.request);
            match dispatch_ctl_request(&self.app, &state, envelope.request).await {
                Ok((data, mutated)) => {
                    if mutated {
                        emit_audit_event("gui", req_tag, &id, "plane2_ctl_mutation");
                        refresh_tray_status(&self.app, &state);
                        emit_state_sync(&self.app);
                    }
                    CtlResponse::success(id, "ok", Some(data))
                }
                Err(err) => {
                    state.record_last_error(&err);
                    CtlResponse::error(id, err)
                }
            }
        })
    }
}

fn ctl_request_audit_name(req: &CtlRequest) -> &'static str {
    match req {
        CtlRequest::Status => "status",
        CtlRequest::ToggleCore { .. } => "toggle_core",
        CtlRequest::SetMode { .. } => "set_mode",
        CtlRequest::ToggleSystemProxy { .. } => "toggle_system_proxy",
        CtlRequest::ToggleTun { .. } => "toggle_tun",
        CtlRequest::SetCaptureMode { .. } => "set_capture_mode",
        CtlRequest::SelectNode { .. } => "select_node",
        CtlRequest::RefreshSubscriptions { .. } => "refresh_subscriptions",
        CtlRequest::AppToggle { .. } => "app_toggle",
        CtlRequest::AppUpsertRule { .. } => "app_upsert_rule",
        CtlRequest::AppDeleteRule { .. } => "app_delete_rule",
        CtlRequest::ImportNodes { .. } => "import_nodes",
        CtlRequest::DeleteNode { .. } => "delete_node",
        CtlRequest::UpsertGroup { .. } => "upsert_group",
        CtlRequest::DeleteGroup { .. } => "delete_group",
        CtlRequest::SelectGroupMember { .. } => "select_group_member",
        CtlRequest::ProbeGroupNow { .. } => "probe_group_now",
        CtlRequest::GetDnsConfig => "get_dns_config",
        CtlRequest::UpdateDnsConfig { .. } => "update_dns_config",
        CtlRequest::UpsertPort { .. } => "upsert_port",
        CtlRequest::DeletePort { .. } => "delete_port",
        _ => "ctl_request",
    }
}

async fn dispatch_ctl_request(
    app: &AppHandle,
    state: &AppState,
    req: CtlRequest,
) -> Result<(Value, bool), String> {
    match req {
        CtlRequest::Status => {
            let (raw_settings, node_count, rule_count, app_rules) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                (
                    store.load_settings().map_err(|e| e.to_string())?,
                    store.list_nodes().map_err(|e| e.to_string())?.len(),
                    store.list_rules().map_err(|e| e.to_string())?.len(),
                    store.list_app_proxy_rules().map_err(|e| e.to_string())?,
                )
            };
            let settings = redact_settings_for_cli(&raw_settings);
            let core_info = state.build_core_info();
            let xray_info = state.build_xray_info();
            let service_status = state.query_service_status().await;
            let app_proxy_status = state.query_app_proxy_status().await;
            let capture_mode = state.current_capture_mode();
            let main_win = app.get_webview_window(tray::MAIN_WINDOW_LABEL);
            let main_visible = main_win
                .as_ref()
                .and_then(|w| w.is_visible().ok())
                .unwrap_or(false);
            let tray_popup_visible = app
                .get_webview_window(tray::TRAY_POPUP_LABEL)
                .and_then(|w| w.is_visible().ok())
                .unwrap_or(false);
            let tray_available = app.tray_by_id(tray::TRAY_ID).is_some();
            let takeover_active = core_info.netguard_armed || capture_mode != CaptureMode::Off;
            let last_error = state.get_last_error();

            let config_summary = json!({
                "routeMode": settings.route_mode.as_str(),
                "mixedPort": settings.mixed_port,
                "controlPort": settings.control_port,
                "dnsLocalServer": settings.dns_local_server,
                "dnsRemoteServer": settings.dns_remote_server,
                "autoStartCore": settings.auto_start_core,
                "minimizeToTray": settings.minimize_to_tray,
                "theme": settings.theme,
                "exitIpProvider": settings.exit_ip_provider,
                "customExitIpAuthConfigured": raw_settings
                    .exit_ip_custom_auth
                    .as_deref()
                    .is_some_and(|v| !v.trim().is_empty()),
            });
            let window_state = json!({
                "mainWindowCreated": main_win.is_some(),
                "mainWindowVisible": main_visible,
                "trayPopupVisible": tray_popup_visible,
            });
            let tray_state = json!({
                "available": tray_available,
                "takeoverActive": takeover_active,
            });

            let mut payload = json!({
                "version": CURRENT_APP_VERSION,
                "profile": state.paths.root_dir.to_string_lossy(),
                "isolatedProfile": state.isolated_profile,
                "logDir": state.paths.logs_dir.to_string_lossy(),
                "controlMode": "live",
                "appVersion": CURRENT_APP_VERSION,
                "platform": state.platform_name(),
                "portableMode": state.paths.portable_mode,
                "dataDir": state.paths.root_dir.to_string_lossy(),
                "routeMode": settings.route_mode.as_str(),
                "captureMode": capture_mode.as_str(),
                "mainNodeId": settings.main_node_id,
                "mixedPort": settings.mixed_port,
                "controlPort": settings.control_port,
                "systemProxyEnabled": settings.system_proxy_enabled,
                "netguardArmed": core_info.netguard_armed,
                "appProxyEnabled": settings.app_proxy_enabled,
                "tunEnabled": settings.tun_enabled,
                "coreInstalled": core_info.installed,
                "coreVersion": core_info.version,
                "coreRunning": core_info.running,
                "xraySidecarInstalled": xray_info.installed,
                "xraySidecarVersion": xray_info.version,
                "xraySidecarRunning": xray_info.running,
                "appProxyRunning": app_proxy_status.as_ref().map(|s| s.running).unwrap_or(false),
                "serviceStatus": service_status,
                "nodeCount": node_count,
                "routeRuleCount": rule_count,
                "appRuleCount": app_rules.len(),
                "enabledAppRuleCount": app_rules.iter().filter(|r| r.enabled).count(),
            });
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("configSummary".to_string(), config_summary);
                obj.insert("windowState".to_string(), window_state);
                obj.insert("trayState".to_string(), tray_state);
                obj.insert("lastError".to_string(), json!(last_error));
            }
            Ok((payload, false))
        }

        CtlRequest::ToggleCore { enabled } => {
            if enabled {
                let (core_info, report) = state.start_core_flow().await?;
                Ok((
                    json!({
                        "controlMode": "live",
                        "ok": report.ok,
                        "coreInfo": core_info,
                        "preflight": report
                    }),
                    true,
                ))
            } else {
                let core_info = state.stop_core_flow().await?;
                Ok((
                    json!({
                        "controlMode": "live",
                        "ok": true,
                        "coreInfo": core_info
                    }),
                    true,
                ))
            }
        }

        CtlRequest::SetMode { mode } => {
            let parsed = parse_route_mode(&mode)?;
            let control_port = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let mut settings = store.load_settings().map_err(|e| e.to_string())?;
                settings.route_mode = parsed;
                store.save_settings(&settings).map_err(|e| e.to_string())?;
                settings.control_port
            };

            let mut hot_switched = false;
            if state.is_core_running() {
                if let Ok(client) = state.control_client(control_port) {
                    if client.set_mode(parsed.as_str()).await.is_ok() {
                        hot_switched = true;
                        let _ = client.close_all_connections().await;
                    }
                }
                if !hot_switched {
                    let _ = state.reload_core_if_running_async().await?;
                }
            }
            state.push_log(
                "INFO",
                format!(
                    "ctl: route mode switched -> {} (hot={})",
                    parsed.as_str(),
                    hot_switched
                ),
            );
            Ok((
                json!({
                    "controlMode": "live",
                    "ok": true,
                    "routeMode": parsed.as_str(),
                    "hotSwitched": hot_switched
                }),
                true,
            ))
        }

        CtlRequest::ToggleSystemProxy { enabled } => {
            let core_info = state.toggle_system_proxy_safe(enabled, "ctl").await?;
            Ok((
                json!({
                    "controlMode": "live",
                    "ok": true,
                    "systemProxyEnabled": enabled,
                    "coreInfo": core_info
                }),
                true,
            ))
        }

        CtlRequest::ToggleTun { enabled } => {
            let target = if enabled {
                CaptureMode::Tun
            } else {
                CaptureMode::Off
            };
            let res = state.apply_capture_mode(target).await?;
            Ok((
                json!({
                    "controlMode": "live",
                    "ok": true,
                    "captureMode": res.capture_mode,
                    "coreInfo": res.core_info,
                    "serviceStatus": res.service_status
                }),
                true,
            ))
        }

        CtlRequest::SetCaptureMode { mode } => {
            let parsed = CaptureMode::parse(&mode).ok_or_else(|| {
                format!("Invalid capture mode '{}': expected off, apps, or tun", mode)
            })?;
            let res = state.apply_capture_mode(parsed).await?;
            Ok((
                json!({
                    "controlMode": "live",
                    "ok": true,
                    "captureMode": res.capture_mode,
                    "coreInfo": res.core_info,
                    "serviceStatus": res.service_status,
                    "appProxyStatus": res.app_proxy_status
                }),
                true,
            ))
        }

        CtlRequest::ListNodes {
            group,
            region,
            query,
        } => {
            let (main_id, all_nodes) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let s = store.load_settings().map_err(|e| e.to_string())?;
                let n = store.list_nodes().map_err(|e| e.to_string())?;
                (s.main_node_id, n)
            };
            let group_f = group.map(|s| s.trim().to_ascii_lowercase());
            let region_f = region.map(|s| s.trim().to_ascii_uppercase());
            let query_f = query.map(|s| s.trim().to_ascii_lowercase());

            let nodes: Vec<NodeIR> = all_nodes
                .into_iter()
                .filter(|n| {
                    if let Some(ref g) = group_f {
                        if !g.is_empty() && !n.group.to_ascii_lowercase().contains(g) {
                            return false;
                        }
                    }
                    if let Some(ref r) = region_f {
                        if !r.is_empty() && !n.region.eq_ignore_ascii_case(r) {
                            return false;
                        }
                    }
                    if let Some(ref q) = query_f {
                        if !q.is_empty()
                            && !n.remark.to_ascii_lowercase().contains(q)
                            && !n.server.to_ascii_lowercase().contains(q)
                            && !n.id.to_ascii_lowercase().contains(q)
                        {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            Ok((
                json!({
                    "controlMode": "live",
                    "mainNodeId": main_id,
                    "total": nodes.len(),
                    "nodes": nodes
                }),
                false,
            ))
        }

        CtlRequest::SelectNode { node_id } => {
            let running = state.is_core_running();
            if running
                && state.target_requires_xray(&node_id)?
                && !state.xray_manager.is_installed()
            {
                return Err("XRAY_NOT_INSTALLED".to_string());
            }

            let (control_port, prev_main_node_id, remark, selector_tag) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let (remark, selector_tag) = if let Some(cid) = node_id.strip_prefix("chain:") {
                    let chains = store.list_proxy_chains().map_err(|e| e.to_string())?;
                    let found = chains
                        .iter()
                        .find(|c| c.id == cid)
                        .ok_or_else(|| format!("Proxy chain '{}' not found", cid))?;
                    (found.name.clone(), chain_outbound_tag(cid))
                } else {
                    let nodes = store.list_nodes().map_err(|e| e.to_string())?;
                    let found = nodes
                        .iter()
                        .find(|n| n.id == node_id)
                        .ok_or_else(|| format!("Node '{}' not found", node_id))?;
                    (found.remark.clone(), node_id.clone())
                };
                let mut settings = store.load_settings().map_err(|e| e.to_string())?;
                let prev = settings.main_node_id.clone();
                settings.main_node_id = Some(node_id.clone());
                store.save_settings(&settings).map_err(|e| e.to_string())?;
                (settings.control_port, prev, remark, selector_tag)
            };

            let mut hot_switched = false;
            if running {
                if let Ok(client) = state.control_client(control_port) {
                    if client.select_proxy("main-exit", &selector_tag).await.is_ok() {
                        hot_switched = true;
                    }
                }
                if !hot_switched {
                    if let Err(err) = state.reload_core_if_running_async().await {
                        if let Ok(store) = state.store.lock() {
                            if let Ok(mut settings) = store.load_settings() {
                                settings.main_node_id = prev_main_node_id;
                                let _ = store.save_settings(&settings);
                            }
                        }
                        return Err(err);
                    }
                }
            }
            state.push_log(
                "INFO",
                format!(
                    "ctl: selected main-exit -> {} ({}, hot={})",
                    node_id, remark, hot_switched
                ),
            );
            Ok((
                json!({
                    "controlMode": "live",
                    "ok": true,
                    "hotSwitched": hot_switched,
                    "mainNodeId": node_id,
                    "remark": remark
                }),
                true,
            ))
        }

        CtlRequest::TestLatency { node_ids, kind: _ } => {
            let xray_path = state.xray_manager.resolve_binary_path();
            let (targets, all_nodes, settings) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let settings = store.load_settings().map_err(|e| e.to_string())?;
                let all = store.list_nodes().map_err(|e| e.to_string())?;
                let list = if node_ids.is_empty() {
                    all.clone()
                } else {
                    all.iter()
                        .filter(|n| node_ids.contains(&n.id))
                        .cloned()
                        .collect()
                };
                (list, all, settings)
            };

            let needs_singbox = targets
                .iter()
                .any(|n| !n.requires_xray_sidecar() || n.detour.is_some());
            let bin = if needs_singbox {
                state.require_core_binary()?
            } else {
                state
                    .core_manager
                    .resolve_binary_path()
                    .unwrap_or_else(|| state.core_manager.binary_path())
            };

            let exit_ip_cfg = ExitIpProbeConfig::from_settings(&settings);
            let opts = BatchTestOptions {
                xray_path: xray_path.as_deref(),
                exit_ip_cfg: exit_ip_cfg.as_ref(),
                local_dns_server: Some(&settings.dns_local_server),
                dns_strategy: Some(&settings.dns_strategy),
                strip_handshake: settings.latency_strip_handshake,
                timeout_ms: 4500,
                concurrency: 12,
            };

            let emit_handle = app.clone();
            let results = batch_real_delay_ext(
                &bin,
                &targets,
                &all_nodes,
                &settings.latency_test_url,
                &opts,
                move |ev| {
                    let _ = emit_handle.emit("bypax-latency-progress", ev);
                },
            )
            .await
            .map_err(|e| e.to_string())?;

            if let Ok(store) = state.store.lock() {
                for r in &results {
                    let _ = store.record_latency_result(r);
                }
            }

            Ok((
                json!({
                    "controlMode": "live",
                    "kind": "real_delay",
                    "total": results.len(),
                    "results": results
                }),
                true,
            ))
        }

        CtlRequest::RefreshSubscriptions { subscription_id } => {
            let subs = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                store.list_subscriptions().map_err(|e| e.to_string())?
            };
            let targets: Vec<_> = match subscription_id {
                Some(ref id) if !id.trim().is_empty() => {
                    let needle = id.trim();
                    let by_id: Vec<_> = subs.iter().filter(|s| s.id == needle).cloned().collect();
                    if !by_id.is_empty() {
                        by_id
                    } else {
                        subs.into_iter()
                            .filter(|s| s.name.eq_ignore_ascii_case(needle))
                            .collect()
                    }
                }
                _ => subs,
            };

            let proxy_port = state.active_local_proxy_port();
            let mut refreshed = Vec::new();
            let mut errors = Vec::new();
            for sub in targets {
                let effective_ua = sub
                    .user_agent
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("Bypax/{} sing-box", CURRENT_APP_VERSION));
                match fetch_text_via_channels(
                    &sub.url,
                    proxy_port,
                    Some(&effective_ua),
                    None,
                    20,
                )
                .await
                {
                    Ok((body, via)) => {
                        let apply_res = state
                            .store
                            .lock()
                            .map_err(|_| anyhow::anyhow!("store lock poisoned"))
                            .and_then(|mut store| store.apply_subscription_payload(&sub, &body));
                        match apply_res {
                            Ok((next, _)) => {
                                refreshed.push(json!({
                                    "id": next.id,
                                    "name": next.name,
                                    "nodeCount": next.node_count,
                                    "via": via
                                }));
                            }
                            Err(e) => errors.push(format!("{}: {}", sub.name, e)),
                        }
                    }
                    Err(e) => errors.push(format!("{}: {}", sub.name, e)),
                }
            }
            let mutated = !refreshed.is_empty();
            if mutated {
                let _ = state.reload_core_if_running_async().await;
            }
            Ok((
                json!({
                    "controlMode": "live",
                    "refreshed": refreshed,
                    "errors": errors
                }),
                mutated,
            ))
        }

        CtlRequest::ListRouteRules => {
            let store = state
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            let rules = store.list_rules().map_err(|e| e.to_string())?;
            Ok((
                json!({
                    "controlMode": "live",
                    "total": rules.len(),
                    "rules": rules
                }),
                false,
            ))
        }

        CtlRequest::TestRoute {
            input,
            process_name,
        } => {
            let (settings, rules, app_rules, nodes, chains, groups) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                (
                    store.load_settings().map_err(|e| e.to_string())?,
                    store.list_rules().map_err(|e| e.to_string())?,
                    store.list_app_proxy_rules().map_err(|e| e.to_string())?,
                    store.list_nodes().map_err(|e| e.to_string())?,
                    store.list_proxy_chains().map_err(|e| e.to_string())?,
                    store.list_groups().map_err(|e| e.to_string())?,
                )
            };
            let sb = state.core_manager.resolve_binary_path();
            let res = evaluate_route_target_full(
                &input,
                process_name.as_deref(),
                &settings,
                &rules,
                &app_rules,
                &nodes,
                &chains,
                &groups,
                Some(&state.rule_cache),
                sb.as_deref(),
            );
            Ok((
                serde_json::to_value(res).map_err(|e| e.to_string())?,
                false,
            ))
        }

        CtlRequest::ListConnections { source, query } => {
            let running = state.is_core_running();
            let control_port = state
                .store
                .lock()
                .ok()
                .and_then(|s| s.load_settings().ok())
                .map(|s| s.control_port)
                .unwrap_or(9090);

            let mut conns = Vec::new();
            if running {
                if let Ok(client) = state.control_client(control_port) {
                    if let Ok((live, _, _, _)) = client.get_connections().await {
                        conns = live;
                    }
                }
            }
            let (_app_st, local_direct_bytes, local_reject_count) =
                state.enrich_connections_with_origins(&mut conns).await;

            let src_f = source.as_deref().map(|s| s.trim().to_ascii_lowercase());
            let q_f = query.as_deref().map(|s| s.trim().to_ascii_lowercase());
            conns.retain(|c| {
                if let Some(ref sf) = src_f {
                    if !sf.is_empty() && sf != "all" && !c.source_kind.eq_ignore_ascii_case(sf) {
                        return false;
                    }
                }
                if let Some(ref qf) = q_f {
                    if !qf.is_empty() {
                        let hit = c.process.to_ascii_lowercase().contains(qf)
                            || c.destination.to_ascii_lowercase().contains(qf)
                            || c.rule.to_ascii_lowercase().contains(qf)
                            || c.ancestor_app
                                .as_deref()
                                .map(|a| a.to_ascii_lowercase().contains(qf))
                                .unwrap_or(false);
                        if !hit {
                            return false;
                        }
                    }
                }
                true
            });

            Ok((
                json!({
                    "controlMode": "live",
                    "coreRunning": running,
                    "total": conns.len(),
                    "localDirectBytes": local_direct_bytes,
                    "localRejectCount": local_reject_count,
                    "connections": conns
                }),
                false,
            ))
        }

        CtlRequest::GetLogs { level, limit } => {
            state.sync_service_logs().await;
            let min_rank = level.as_deref().map(log_level_rank).unwrap_or(0);
            let max_items = limit.unwrap_or(100).min(5000);
            let mut entries = state
                .logs
                .lock()
                .map(|l| l.snapshot())
                .unwrap_or_default();
            if min_rank > 0 {
                entries.retain(|e| log_level_rank(&e.level) >= min_rank);
            }
            if entries.len() > max_items {
                let start = entries.len() - max_items;
                entries = entries.split_off(start);
            }
            let jsonl_lines = read_jsonl_log_lines(
                &state.paths.logs_dir,
                max_items.min(500),
                level.as_deref(),
            );
            Ok((
                json!({
                    "controlMode": "live",
                    "logDir": state.paths.logs_dir.to_string_lossy(),
                    "total": entries.len(),
                    "logs": entries,
                    "lines": jsonl_lines
                }),
                false,
            ))
        }

        CtlRequest::Doctor => {
            let (settings_res, nodes, subs, route_rules, app_rules) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                (
                    store.load_settings(),
                    store.list_nodes().map_err(|e| e.to_string())?.len(),
                    store.list_subscriptions().map_err(|e| e.to_string())?.len(),
                    store.list_rules().map_err(|e| e.to_string())?.len(),
                    store
                        .list_app_proxy_rules()
                        .map_err(|e| e.to_string())?
                        .len(),
                )
            };
            let core_info = state.build_core_info();
            let xray_info = state.build_xray_info();
            let service_status = state.query_service_status().await;
            let driver = state
                .probe_windivert_with_service(None, service_status.connected)
                .await;
            let ctl_ep = profile_ctl_endpoint(&state.paths.runtime_dir, state.isolated_profile);

            let write_probe = state.paths.root_dir.join(".bypax-doctor-probe");
            let profile_writable = std::fs::write(&write_probe, b"ok")
                .and_then(|_| std::fs::remove_file(&write_probe))
                .is_ok();
            let logs_writable = state.paths.logs_dir.is_dir();
            let config_valid = settings_res
                .as_ref()
                .is_ok_and(|s| s.mixed_port > 0 && s.control_port > 0 && s.mixed_port != s.control_port);
            let updater_ok = is_safe_release_url(RELEASES_PAGE_URL);
            let checks = vec![
                json!({
                    "id": "profile_writable",
                    "ok": profile_writable,
                    "detail": state.paths.root_dir.to_string_lossy(),
                    "hint": "Ensure the profile directory is writable or pass --profile <DIR>."
                }),
                json!({
                    "id": "storage_sqlite",
                    "ok": settings_res.is_ok(),
                    "detail": state.paths.db_path.to_string_lossy(),
                    "hint": "Check SQLite WAL permissions or restore bypax.db from backup."
                }),
                json!({
                    "id": "config_valid",
                    "ok": config_valid,
                    "detail": settings_res.as_ref().map(|s| format!("mixed_port={}, control_port={}", s.mixed_port, s.control_port)).unwrap_or_else(|e| e.to_string()),
                    "hint": "Use distinct non-zero ports for mixed_port and control_port in Settings."
                }),
                json!({
                    "id": "logs_dir",
                    "ok": logs_writable,
                    "detail": state.paths.logs_dir.to_string_lossy(),
                    "hint": "Ensure the logs directory exists and is writable for daily app.jsonl rotation."
                }),
                json!({
                    "id": "core_binary",
                    "ok": core_info.installed,
                    "detail": core_info.version.clone().unwrap_or_else(|| "not installed".to_string()),
                    "hint": "Install official sing-box via Bypax GUI (Core view) or scripts/fetch-core.ps1."
                }),
                json!({
                    "id": "updater_channel",
                    "ok": updater_ok,
                    "detail": RELEASES_PAGE_URL,
                    "hint": "Verify GitHub Releases reachability in Settings -> Check for Updates."
                }),
            ];
            let healthy = checks
                .iter()
                .all(|c| c.get("ok").and_then(Value::as_bool).unwrap_or(false));

            Ok((
                json!({
                    "healthy": healthy,
                    "version": CURRENT_APP_VERSION,
                    "checks": checks,
                    "controlMode": "live",
                    "platform": state.platform_name(),
                    "appVersion": CURRENT_APP_VERSION,
                    "guiConnected": true,
                    "ctlEndpoint": ctl_ep,
                    "svcEndpoint": state.service_endpoint,
                    "storage": {
                        "portableMode": state.paths.portable_mode,
                        "dataDir": state.paths.root_dir.to_string_lossy(),
                        "dbPath": state.paths.db_path.to_string_lossy(),
                        "logsDir": state.paths.logs_dir.to_string_lossy(),
                        "walEnabled": true
                    },
                    "core": core_info,
                    "xraySidecarInstalled": xray_info.installed,
                    "xraySidecarVersion": xray_info.version,
                    "xraySidecarRunning": xray_info.running,
                    "xray": xray_info,
                    "service": service_status,
                    "driver": driver,
                    "netguard": {
                        "armed": core_info.netguard_armed
                    },
                    "counts": {
                        "nodes": nodes,
                        "subscriptions": subs,
                        "routeRules": route_rules,
                        "appRules": app_rules
                    }
                }),
                false,
            ))
        }

        CtlRequest::AppToggle { enabled } => {
            let target = if enabled {
                CaptureMode::Apps
            } else {
                CaptureMode::Off
            };
            let res = state.apply_capture_mode(target).await?;
            Ok((
                json!({
                    "controlMode": "live",
                    "ok": true,
                    "captureMode": res.capture_mode,
                    "appProxyEnabled": enabled,
                    "serviceStatus": res.service_status,
                    "appProxyStatus": res.app_proxy_status
                }),
                true,
            ))
        }

        CtlRequest::AppListRules => {
            let store = state
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            let rules = store.list_app_proxy_rules().map_err(|e| e.to_string())?;
            Ok((
                json!({
                    "controlMode": "live",
                    "total": rules.len(),
                    "rules": rules
                }),
                false,
            ))
        }

        CtlRequest::AppUpsertRule { rule: wire } => {
            let mut rule: AppProxyRule = wire.into();
            if rule.name.trim().is_empty() {
                return Err("App proxy rule name cannot be empty".to_string());
            }
            let total = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let existing = store.list_app_proxy_rules().map_err(|e| e.to_string())?;
                if rule.id.trim().is_empty() {
                    if let Some(found) = existing
                        .iter()
                        .find(|r| r.name.eq_ignore_ascii_case(rule.name.trim()))
                    {
                        rule.id = found.id.clone();
                    } else {
                        rule.id = format!(
                            "app-{}",
                            &uuid::Uuid::new_v4().simple().to_string()[..8]
                        );
                    }
                }
                if rule.priority == 0 {
                    let max_prio = existing.iter().map(|r| r.priority).max().unwrap_or(0);
                    rule.priority = max_prio + 10;
                }
                if rule.target.trim().is_empty() {
                    rule.target = "follow".to_string();
                }
                store
                    .upsert_app_proxy_rule(&rule)
                    .map_err(|e| e.to_string())?;
                store.list_app_proxy_rules().map_err(|e| e.to_string())?.len()
            };
            let reloaded = state.sync_app_proxy_if_running().await;
            state.push_log(
                "INFO",
                format!("ctl: upserted app rule [{}] (reloaded={})", rule.name, reloaded),
            );
            Ok((
                json!({
                    "controlMode": "live",
                    "ok": true,
                    "rule": rule,
                    "totalRules": total,
                    "reloaded": reloaded
                }),
                true,
            ))
        }

        CtlRequest::AppDeleteRule { id } => {
            let trimmed = id.trim();
            let (deleted_id, remaining) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let rules = store.list_app_proxy_rules().map_err(|e| e.to_string())?;
                let target_id = if rules.iter().any(|r| r.id == trimmed) {
                    trimmed.to_string()
                } else if let Some(found) = rules
                    .iter()
                    .find(|r| r.name.eq_ignore_ascii_case(trimmed))
                {
                    found.id.clone()
                } else {
                    return Err(format!("App proxy rule '{}' not found", trimmed));
                };
                store
                    .delete_app_proxy_rule(&target_id)
                    .map_err(|e| e.to_string())?;
                let left = store.list_app_proxy_rules().map_err(|e| e.to_string())?.len();
                (target_id, left)
            };
            let reloaded = state.sync_app_proxy_if_running().await;
            state.push_log(
                "INFO",
                format!("ctl: deleted app rule [{}] (reloaded={})", deleted_id, reloaded),
            );
            Ok((
                json!({
                    "controlMode": "live",
                    "ok": true,
                    "deletedId": deleted_id,
                    "remainingRules": remaining,
                    "reloaded": reloaded
                }),
                true,
            ))
        }

        CtlRequest::AppTestRule {
            process_name,
            exe_path,
            host,
            dst_ip,
            dst_port,
            protocol,
        } => {
            let (app_rules, nodes, chains, settings) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                (
                    store.list_app_proxy_rules().map_err(|e| e.to_string())?,
                    store.list_nodes().map_err(|e| e.to_string())?,
                    store.list_proxy_chains().map_err(|e| e.to_string())?,
                    store.load_settings().map_err(|e| e.to_string())?,
                )
            };
            let query = AppRuleTestQuery {
                process_name,
                exe_path,
                ancestor_name: None,
                ancestor_path: None,
                host,
                dst_ip,
                dst_port,
                protocol,
            };
            let trace = RuleEngine::dry_run_trace(
                &app_rules,
                &query,
                &nodes,
                &chains,
                settings.main_node_id.as_deref(),
                settings.app_proxy_bypass_lan,
            );
            Ok((
                serde_json::to_value(trace).map_err(|e| e.to_string())?,
                false,
            ))
        }

        CtlRequest::ListProcesses { filter } => {
            let (app_rules, nodes, chains, groups, bypass_lan) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let s = store.load_settings().map_err(|e| e.to_string())?;
                (
                    store.list_app_proxy_rules().map_err(|e| e.to_string())?,
                    store.list_nodes().map_err(|e| e.to_string())?,
                    store.list_proxy_chains().map_err(|e| e.to_string())?,
                    store.list_groups().map_err(|e| e.to_string())?,
                    s.app_proxy_bypass_lan,
                )
            };
            let bindings = bypax_core::compiler::build_app_proxy_target_bindings_with_groups(
                &app_rules, &nodes, &chains, &groups,
            );
            let engine = RuleEngine::from_rules(&app_rules, &bindings, bypass_lan, &[]).ok();

            let needle = filter
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());

            let procs = state.process_tracker.list_processes();
            let mut out = Vec::with_capacity(procs.len());
            for p in procs {
                if let Some(ref q) = needle {
                    let name_hit = p.name.to_ascii_lowercase().contains(q);
                    let path_hit = p
                        .exe_path
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(q))
                        .unwrap_or(false);
                    if !name_hit && !path_hit {
                        continue;
                    }
                }
                let chain_names: Vec<String> = state
                    .process_tracker
                    .ancestor_chain(p.pid)
                    .into_iter()
                    .skip(1)
                    .map(|a| a.name)
                    .collect();
                let matched = engine
                    .as_ref()
                    .and_then(|e| e.match_process_rule(p.pid, state.process_tracker.as_ref()));
                out.push(ProcessInfoDto {
                    pid: p.pid,
                    parent_pid: p.parent_pid,
                    name: p.name,
                    exe_path: p.exe_path,
                    ancestor_chain: chain_names,
                    matched_rule_id: matched.as_ref().map(|(id, _)| id.clone()),
                    matched_rule_name: matched.map(|(_, name)| name),
                });
            }

            Ok((
                json!({
                    "controlMode": "live",
                    "source": "gui",
                    "total": out.len(),
                    "processes": out
                }),
                false,
            ))
        }

        CtlRequest::ImportNodes {
            payload,
            group_name,
        } => {
            let summary = bypax_core::parser::parse_payload(
                &payload,
                group_name.as_deref().unwrap_or("Manual"),
            )
            .map_err(|e| e.to_string())?;
            if !summary.nodes.is_empty() {
                let mut store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                store
                    .upsert_nodes(&summary.nodes)
                    .map_err(|e| e.to_string())?;
            }
            let _ = state.reload_core_if_running_async().await?;
            Ok((serde_json::to_value(summary).map_err(|e| e.to_string())?, true))
        }

        CtlRequest::DeleteNode { id } => {
            let removed = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                store.delete_node(&id).map_err(|e| e.to_string())?
            };
            let _ = state.reload_core_if_running_async().await?;
            Ok((json!({ "deleted": removed, "id": id }), true))
        }

        CtlRequest::ListGroups => {
            let groups = state
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?
                .list_groups()
                .map_err(|e| e.to_string())?;
            Ok((json!({ "groups": groups }), false))
        }

        CtlRequest::UpsertGroup { group } => {
            let parsed: bypax_core::model::OutboundGroup =
                serde_json::from_value(group).map_err(|e| e.to_string())?;
            {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                store.upsert_group(&parsed).map_err(|e| e.to_string())?;
            }
            let _ = state.reload_core_if_running_async().await?;
            Ok((serde_json::to_value(parsed).map_err(|e| e.to_string())?, true))
        }

        CtlRequest::DeleteGroup { id } => {
            let clean_id = id.trim().to_string();
            let target_ref = format!("group:{}", clean_id);
            let removed = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let was_main = store
                    .load_settings()
                    .ok()
                    .and_then(|s| s.main_node_id)
                    .as_deref()
                    == Some(target_ref.as_str());
                let deleted = store.delete_group(&clean_id).map_err(|e| e.to_string())?;
                if deleted && was_main {
                    if let Ok(mut settings) = store.load_settings() {
                        let nodes = store.list_nodes().unwrap_or_default();
                        let xray_ok = state.xray_manager.is_installed();
                        settings.main_node_id = nodes
                            .iter()
                            .find(|n| xray_ok || !n.requires_xray_sidecar())
                            .or_else(|| nodes.first())
                            .map(|n| n.id.clone());
                        let _ = store.save_settings(&settings);
                    }
                }
                deleted
            };
            state.fallback_watchdog.clear_group(&clean_id);
            let _ = state.reload_core_if_running_async().await?;
            Ok((json!({ "deleted": removed, "id": clean_id }), true))
        }

        CtlRequest::SelectGroupMember { group_id, member } => {
            let (control_port, group_opt) = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let s = store.load_settings().map_err(|e| e.to_string())?;
                let g = store
                    .list_groups()
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .find(|x| x.id == group_id);
                (s.control_port, g)
            };
            let tag = bypax_core::compiler::group_outbound_tag(&group_id);
            let client = state
                .control_client(control_port)
                .map_err(|e| e.to_string())?;
            client
                .select_proxy(&tag, &member)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(ref g) = group_opt {
                state.fallback_watchdog.record_manual_select(g, &member);
            }
            Ok((
                json!({ "groupId": group_id, "outboundTag": tag, "selected": member }),
                true,
            ))
        }

        CtlRequest::ProbeGroupNow { group_id } => {
            if state.is_core_running() {
                let (control_port, test_url, strip_handshake, group_opt) = {
                    let store = state
                        .store
                        .lock()
                        .map_err(|_| "store lock poisoned".to_string())?;
                    let s = store.load_settings().map_err(|e| e.to_string())?;
                    let g = store
                        .list_groups()
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .find(|x| x.id == group_id);
                    (
                        s.control_port,
                        s.latency_test_url,
                        s.latency_strip_handshake,
                        g,
                    )
                };
                if let (Some(group), Ok(client)) = (group_opt, state.control_client(control_port)) {
                    let _ = state
                        .fallback_watchdog
                        .probe_group_now(&client, &group, &test_url, strip_handshake)
                        .await;
                }
            }
            let states = state.query_live_group_states().await;
            Ok((
                json!({ "controlMode": "live", "groupId": group_id, "groupStates": states }),
                false,
            ))
        }

        CtlRequest::GetDnsConfig => {
            let settings = state
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?
                .load_settings()
                .map_err(|e| e.to_string())?;
            let mut val = settings.dns_config_json();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("controlMode".to_string(), json!("live"));
            }
            Ok((val, false))
        }

        CtlRequest::UpdateDnsConfig { patch } => {
            if patch.is_empty() {
                return Err("No DNS fields specified to update".to_string());
            }
            let updated_json = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let mut settings = store.load_settings().map_err(|e| e.to_string())?;
                settings.apply_dns_updates(
                    patch.dns_local_server.as_deref(),
                    patch.dns_remote_server.as_deref(),
                    patch.dns_bootstrap_server.as_deref(),
                    patch.dns_remote_detour.as_deref(),
                    patch.dns_strategy.as_deref(),
                    patch.dns_fake_ip,
                    patch.dns_fake_ip_inet4.as_deref(),
                    patch.dns_fake_ip_inet6.as_deref(),
                    patch.dns_disable_cache,
                    patch.dns_disable_expire,
                    patch.dns_reverse_mapping,
                    patch.dns_cache_capacity,
                    patch.dns_client_subnet.as_deref(),
                )?;
                store.save_settings(&settings).map_err(|e| e.to_string())?;
                let mut val = settings.dns_config_json();
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("controlMode".to_string(), json!("live"));
                }
                val
            };
            let _ = state.reload_core_if_running_async().await?;
            Ok((updated_json, true))
        }

        CtlRequest::ListPorts => {
            let ports = state
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?
                .list_inbound_ports()
                .map_err(|e| e.to_string())?;
            Ok((json!({ "ports": ports }), false))
        }

        CtlRequest::UpsertPort { port } => {
            let parsed: bypax_core::model::InboundPort =
                serde_json::from_value(port).map_err(|e| e.to_string())?;
            {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                store
                    .upsert_inbound_port(&parsed)
                    .map_err(|e| e.to_string())?;
            }
            let _ = state.reload_core_if_running_async().await?;
            Ok((serde_json::to_value(parsed).map_err(|e| e.to_string())?, true))
        }

        CtlRequest::DeletePort { id } => {
            let removed = {
                let store = state
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                store
                    .delete_inbound_port(&id)
                    .map_err(|e| e.to_string())?
            };
            let _ = state.reload_core_if_running_async().await?;
            Ok((json!({ "deleted": removed, "id": id }), true))
        }

        CtlRequest::GatewayStatus
        | CtlRequest::ReloadGateway
        | CtlRequest::SyncGeo
        | CtlRequest::ExportSubscriptionUrl { .. } => {
            Err("Router gateway commands require connecting to bypax-routerd (--remote or router socket)".to_string())
        }
    }
}

/// Spawns the Plane 2 Control IPC server (`bypax-ctl-v1` / `bypax-ctl.sock` `0600`)
/// and returns a oneshot shutdown trigger for clean exit teardown.
pub fn spawn_ctl_server(app: AppHandle) -> oneshot::Sender<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (runtime_dir, isolated_profile) = app
        .try_state::<AppState>()
        .map(|s| (s.paths.runtime_dir.clone(), s.isolated_profile))
        .unwrap_or_else(|| (std::env::temp_dir(), false));
    let endpoint = profile_ctl_endpoint(&runtime_dir, isolated_profile);

    tauri::async_runtime::spawn(async move {
        let handler = Arc::new(GuiCtlHandler { app: app.clone() });
        let server = CtlIpcServer::new(endpoint.clone(), handler);
        if let Err(err) = server.run(shutdown_rx).await {
            if let Some(st) = app.try_state::<AppState>() {
                st.push_log(
                    "WARN",
                    format!("ctl-server: Plane 2 IPC listener stopped ({}): {}", endpoint, err),
                );
            }
        }
    });

    shutdown_tx
}
