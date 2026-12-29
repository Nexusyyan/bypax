use crate::state::{
    pick_fallback_main_node_id, AppState, CaptureModeResult, CliIntegrationInfo,
    ConnectProxyResult, PrivilegedServiceStatus,
};
use crate::tray;
use bypax_appproxy::{
    detect_external_children as detect_ext_children_impl, detect_preset_statuses,
    evaluate_route_regression_suite, list_installed_apps as list_installed_apps_impl,
    preset_to_rule, AppPresetStatus, AppRuleTestQuery, AppRuleTestTrace, ExternalChildAlert,
    InstalledAppItem, ProcessTracker, RouteRegressionEvalContext, RuleEngine,
};
use bypax_core::compiler::{chain_outbound_tag, group_outbound_tag, SingBox114Compiler};
use bypax_core::core_manager::{CoreDownloadProgressEvent, CoreUpdateCheckReport};
use bypax_core::exit_ip::{test_exit_ip_provider_direct, ExitIpProbeConfig};
use bypax_core::model::{
    AppProxyRule, AppSettings, CaptureMode, CompileOutput, ConnectionHistoryRecord, ConnectionItem,
    CoreInfo, ExitIpInfo, ExitIpReport, InboundPort, LatencyResult, LiveGroupStatus, LogEntry,
    NodeIR, OutboundGroup, PlatformTrafficStat, PreflightReport, ProxyChain, RouteMode,
    RouteRegressionCase, RouteRegressionRunReport, RouteTestResult, RulePresetSpec,
    SimpleRoutingRule, SubscriptionCommitResult, SubscriptionGroup, SubscriptionRefreshPreview,
    SubscriptionUndoInfo, SubscriptionUndoResult, TrafficSample, XraySidecarInfo,
};
use bypax_core::parser::{parse_payload, ImportSummary};
use bypax_core::route_eval::evaluate_route_target_full;
use bypax_core::rule_cache::RuleSetStatus;
use bypax_core::speedtest::{
    run_speed_test_batch, SpeedTestContext, SpeedTestOptions, SpeedTestProgressEvent,
    SpeedTestRunResult,
};
use bypax_core::storage::{classify_platform, extract_host, rule_preset_catalog};
use bypax_core::tester::{
    batch_real_delay_ext, probe_exit_ip_for_target, probe_single_target_exit_ip,
    test_proxy_chain_real_delay_ext, BatchTestOptions,
};
use bypax_core::updater::{
    check_for_app_update, download_and_stage_update, fetch_text_via_channels,
    find_macos_app_bundle_root, is_macos_translocated_path, is_safe_release_url,
    spawn_detached_update_helper, AppUpdateCheckReport, AppUpdateStage, AppUpdateState,
    UpdateApplyResult, UpdatePlan, CURRENT_APP_VERSION,
};
use bypax_ipc::{AppProxyStatusDto, DriverProbeDto, ProcessInfoDto};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapPayload {
    pub app_version: String,
    pub platform: String,
    pub capture_mode: CaptureMode,
    pub core_info: CoreInfo,
    pub xray_info: XraySidecarInfo,
    pub settings: AppSettings,
    pub nodes: Vec<NodeIR>,
    pub chains: Vec<ProxyChain>,
    pub groups: Vec<OutboundGroup>,
    pub group_states: Vec<LiveGroupStatus>,
    pub subscriptions: Vec<SubscriptionGroup>,
    pub subscription_undos: Vec<SubscriptionUndoInfo>,
    pub rules: Vec<SimpleRoutingRule>,
    pub route_regression_cases: Vec<RouteRegressionCase>,
    pub app_rules: Vec<AppProxyRule>,
    pub app_presets: Vec<AppPresetStatus>,
    pub extra_ports: Vec<InboundPort>,
    pub rule_sets: Vec<RuleSetStatus>,
    pub compiled: CompileOutput,
    pub logs: Vec<LogEntry>,
    pub app_update_state: AppUpdateState,
    pub last_update_result: Option<UpdateApplyResult>,
    pub service_status: PrivilegedServiceStatus,
    pub driver_status: DriverProbeDto,
    pub app_proxy_status: Option<AppProxyStatusDto>,
    pub external_children: Vec<ExternalChildAlert>,
    pub cli_info: CliIntegrationInfo,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveMonitorPayload {
    pub core_running: bool,
    pub connections: Vec<ConnectionItem>,
    pub traffic: TrafficSample,
    pub logs: Vec<LogEntry>,
    pub app_proxy_status: Option<AppProxyStatusDto>,
    pub local_direct_bytes: u64,
    pub local_reject_count: u64,
    pub group_states: Vec<LiveGroupStatus>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveTrafficPayload {
    pub core_running: bool,
    pub traffic: TrafficSample,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayMainTargetDto {
    pub kind: String,
    pub label: String,
    pub region: Option<String>,
    pub protocol: Option<bypax_core::model::Protocol>,
    pub hops: Option<usize>,
    pub delay_ms: Option<i32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraySnapshotPayload {
    pub locale: String,
    pub theme: String,
    pub core_installed: bool,
    pub core_running: bool,
    pub route_mode: RouteMode,
    pub system_proxy_enabled: bool,
    pub mixed_port: u16,
    pub capture_mode: CaptureMode,
    pub enabled_app_count: usize,
    pub main_target: Option<TrayMainTargetDto>,
    pub service_status: PrivilegedServiceStatus,
    pub driver_status: DriverProbeDto,
    pub app_proxy_status: Option<AppProxyStatusDto>,
    pub traffic: TrafficSample,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRulesMutationResult {
    pub rules: Vec<AppProxyRule>,
    pub compiled: CompileOutput,
    pub reloaded: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectNodeResult {
    pub hot_switched: bool,
    pub main_node_id: String,
    pub compiled: CompileOutput,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainMutationResult {
    pub chains: Vec<ProxyChain>,
    pub compiled: CompileOutput,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMutationResult {
    pub groups: Vec<OutboundGroup>,
    pub compiled: CompileOutput,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectGroupMemberResult {
    pub group_id: String,
    pub outbound_tag: String,
    pub selected: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRuleSetsResult {
    pub statuses: Vec<RuleSetStatus>,
    pub compiled: CompileOutput,
    pub run_id: String,
    pub cancelled: bool,
    pub total: usize,
    pub succeeded: usize,
    pub fallback_count: usize,
    pub failed_count: usize,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    pub reloaded: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyStrategyResult {
    pub rules: Vec<SimpleRoutingRule>,
    pub rule_sets: Vec<RuleSetStatus>,
    pub compiled: CompileOutput,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionHistoryPage {
    pub items: Vec<ConnectionHistoryRecord>,
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformTrafficPayload {
    pub items: Vec<PlatformTrafficStat>,
    pub total_upload: u64,
    pub total_download: u64,
    pub total_connections: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchAssignRoutingPayload {
    #[serde(default)]
    pub main_node_id: Option<String>,
    #[serde(default)]
    pub dns_remote_detour: Option<String>,
    #[serde(default)]
    pub routing_rules: Vec<SimpleRoutingRule>,
    #[serde(default)]
    pub app_rules: Vec<AppProxyRule>,
    #[serde(default)]
    pub inbound_ports: Vec<InboundPort>,
}

fn default_sub_user_agent(custom: Option<&str>) -> String {
    custom
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("Bypax/{} sing-box", CURRENT_APP_VERSION))
}

fn notify_sync(app: &AppHandle) {
    tray::emit_state_sync(app);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PostImportCoreAction {
    AutoStart,
    Reload,
    None,
}

pub(crate) fn decide_post_import_core_action(
    had_nodes_before: bool,
    imported_count: usize,
    auto_start_core: bool,
    core_running: bool,
    core_installed: bool,
) -> PostImportCoreAction {
    if imported_count == 0 {
        return PostImportCoreAction::None;
    }
    if !had_nodes_before && auto_start_core && !core_running && core_installed {
        PostImportCoreAction::AutoStart
    } else if core_running {
        PostImportCoreAction::Reload
    } else {
        PostImportCoreAction::None
    }
}

async fn post_import_sync_core(
    app: &AppHandle,
    state: &AppState,
    had_nodes_before: bool,
    imported_count: usize,
    auto_start_core: bool,
) {
    match decide_post_import_core_action(
        had_nodes_before,
        imported_count,
        auto_start_core,
        state.is_core_running(),
        state.core_manager.is_installed(),
    ) {
        PostImportCoreAction::AutoStart => match state.start_local_core_only().await {
            Ok((info, report)) if report.ok => {
                state.push_log(
                    "INFO",
                    "import: auto-started local proxy core after first node import",
                );
                tray::update_tray_icon_state(app, info.running, false);
            }
            Ok((info, report)) => {
                state.push_log(
                    "WARN",
                    format!(
                        "import: auto-start core blocked by preflight (exit {}): {}",
                        report.exit_code, report.stderr
                    ),
                );
                tray::update_tray_icon_state(app, info.running, true);
            }
            Err(err) => {
                state.push_log(
                    "WARN",
                    format!("import: auto-start core failed after first import: {}", err),
                );
                tray::update_tray_icon_state(app, state.is_core_running(), true);
            }
        },
        PostImportCoreAction::Reload => {
            let _ = state.reload_core_if_running_async().await;
        }
        PostImportCoreAction::None => {}
    }
}

#[tauri::command]
pub async fn get_bootstrap_state(state: State<'_, AppState>) -> Result<BootstrapPayload, String> {
    let (
        mut settings,
        nodes,
        chains,
        groups,
        subscriptions,
        subscription_undos,
        rules,
        route_regression_cases,
        app_rules,
        extra_ports,
    ) = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        (
            store.load_settings().map_err(|e| e.to_string())?,
            store.list_nodes().map_err(|e| e.to_string())?,
            store.list_proxy_chains().map_err(|e| e.to_string())?,
            store.list_groups().map_err(|e| e.to_string())?,
            store.list_subscriptions().map_err(|e| e.to_string())?,
            store.list_subscription_undos().map_err(|e| e.to_string())?,
            store.list_rules().map_err(|e| e.to_string())?,
            store
                .list_route_regression_cases()
                .map_err(|e| e.to_string())?,
            store.list_app_proxy_rules().map_err(|e| e.to_string())?,
            store.list_inbound_ports().map_err(|e| e.to_string())?,
        )
    };
    // Reconcile stored launch_at_login flag with actual OS startup registration.
    let os_autostart = bypax_core::autostart::is_autostart_enabled();
    if settings.launch_at_login != os_autostart {
        settings.launch_at_login = os_autostart;
        if let Ok(store) = state.store.lock() {
            let _ = store.save_settings(&settings);
        }
    }
    let rule_sets = state.rule_cache.list_cached();
    let compiled = state.compile_current()?;

    let app_update_state = state
        .app_update_state
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default();
    let last_update_result = state
        .last_update_result
        .lock()
        .ok()
        .and_then(|r| r.clone());

    let app_presets = detect_preset_statuses(&app_rules, state.process_tracker.as_ref());
    let external_children = detect_ext_children_impl(&app_rules, state.process_tracker.as_ref());
    let service_status = state.query_service_status().await;
    let driver_status = state
        .probe_windivert_with_service(None, service_status.connected)
        .await;
    let app_proxy_status = state.query_app_proxy_status().await;
    state.sync_service_logs().await;
    let logs = state
        .logs
        .lock()
        .map(|l| l.snapshot())
        .unwrap_or_default();
    let group_states = state.query_live_group_states().await;
    let cli_info = state.get_cli_integration_info();

    Ok(BootstrapPayload {
        app_version: CURRENT_APP_VERSION.to_string(),
        platform: state.platform_name().to_string(),
        capture_mode: state.current_capture_mode(),
        core_info: state.build_core_info(),
        xray_info: state.build_xray_info(),
        settings,
        nodes,
        chains,
        groups,
        group_states,
        subscriptions,
        subscription_undos,
        rules,
        route_regression_cases,
        app_rules,
        app_presets,
        extra_ports,
        rule_sets,
        compiled,
        logs,
        app_update_state,
        last_update_result,
        service_status,
        driver_status,
        app_proxy_status,
        external_children,
        cli_info,
    })
}

#[tauri::command]
pub async fn import_nodes(
    app: AppHandle,
    state: State<'_, AppState>,
    payload: String,
    group_name: Option<String>,
) -> Result<ImportSummary, String> {
    let group = group_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Imported".to_string());
    let summary = parse_payload(&payload, &group).map_err(|e| e.to_string())?;
    let mut had_nodes_before = true;
    let mut auto_start_core = false;
    if !summary.nodes.is_empty() {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        had_nodes_before = !store.list_nodes().map_err(|e| e.to_string())?.is_empty();
        store
            .upsert_nodes(&summary.nodes)
            .map_err(|e| e.to_string())?;
        let mut settings = store.load_settings().map_err(|e| e.to_string())?;
        auto_start_core = settings.auto_start_core;
        if settings.main_node_id.is_none() {
            settings.main_node_id =
                pick_fallback_main_node_id(&summary.nodes, state.xray_manager.is_installed());
            store.save_settings(&settings).map_err(|e| e.to_string())?;
        }
    }
    state.push_log(
        "INFO",
        format!(
            "import: added {} node(s) into group [{}], skipped {}",
            summary.nodes.len(),
            group,
            summary.skipped
        ),
    );
    if !summary.nodes.is_empty() {
        post_import_sync_core(
            &app,
            &state,
            had_nodes_before,
            summary.nodes.len(),
            auto_start_core,
        )
        .await;
    }
    notify_sync(&app);
    Ok(summary)
}

#[tauri::command]
pub async fn import_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    url: String,
    auto_update_hours: Option<u32>,
    user_agent: Option<String>,
) -> Result<SubscriptionGroup, String> {
    let clean_url = url.trim().to_string();
    if !clean_url.starts_with("http://") && !clean_url.starts_with("https://") {
        return Err("Subscription URL must start with http:// or https://".to_string());
    }
    let clean_name = if name.trim().is_empty() {
        "Subscription".to_string()
    } else {
        name.trim().to_string()
    };
    let clean_ua = user_agent
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let effective_ua = default_sub_user_agent(clean_ua.as_deref());

    let proxy_port = state.active_local_proxy_port();
    let (body, via) =
        fetch_text_via_channels(&clean_url, proxy_port, Some(&effective_ua), None, 20)
            .await
            .map_err(|e| e.to_string())?;

    let draft_sub = SubscriptionGroup {
        id: format!("sub-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
        name: clean_name.clone(),
        url: clean_url,
        auto_update_hours: auto_update_hours.unwrap_or(24),
        last_updated: None,
        node_count: 0,
        group_by: None,
        group_rule: None,
        user_agent: clean_ua,
    };

    let (sub, saved_nodes, had_nodes_before, auto_start_core) = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let had_before = !store.list_nodes().map_err(|e| e.to_string())?.is_empty();
        let (saved_sub, saved_nodes) = store
            .apply_subscription_payload(&draft_sub, &body)
            .map_err(|e| e.to_string())?;
        let mut settings = store.load_settings().map_err(|e| e.to_string())?;
        let auto_start = settings.auto_start_core;
        if settings.main_node_id.is_none() {
            if let Some(first_id) =
                pick_fallback_main_node_id(&saved_nodes, state.xray_manager.is_installed())
            {
                settings.main_node_id = Some(first_id);
                store.save_settings(&settings).map_err(|e| e.to_string())?;
            }
        }
        (saved_sub, saved_nodes, had_before, auto_start)
    };

    state.push_log(
        "INFO",
        format!(
            "subscription: synced [{}] ({} nodes via {})",
            clean_name,
            saved_nodes.len(),
            via
        ),
    );
    if !saved_nodes.is_empty() {
        post_import_sync_core(
            &app,
            &state,
            had_nodes_before,
            saved_nodes.len(),
            auto_start_core,
        )
        .await;
    }
    notify_sync(&app);
    Ok(sub)
}

#[tauri::command]
pub async fn refresh_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionGroup, String> {
    let existing = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .list_subscriptions()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| "Subscription not found".to_string())?
    };

    let proxy_port = state.active_local_proxy_port();
    let effective_ua = default_sub_user_agent(existing.user_agent.as_deref());
    let (body, via) =
        fetch_text_via_channels(&existing.url, proxy_port, Some(&effective_ua), None, 20)
            .await
            .map_err(|e| e.to_string())?;

    let updated = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        match store.apply_subscription_payload(&existing, &body) {
            Ok((next, _)) => next,
            Err(err) => {
                let msg = err.to_string();
                state.push_log(
                    "WARN",
                    format!(
                        "subscription: refresh rejected for [{}] ({})",
                        existing.name, msg
                    ),
                );
                return Err(msg);
            }
        }
    };

    state.push_log(
        "INFO",
        format!(
            "subscription: refreshed [{}] ({} nodes via {})",
            updated.name, updated.node_count, via,
        ),
    );
    let _ = state.reload_core_if_running_async().await;
    notify_sync(&app);
    Ok(updated)
}

#[tauri::command]
pub async fn preview_subscription_refresh(
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionRefreshPreview, String> {
    let existing = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .list_subscriptions()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| "Subscription not found".to_string())?
    };

    let proxy_port = state.active_local_proxy_port();
    let effective_ua = default_sub_user_agent(existing.user_agent.as_deref());
    let (body, via) =
        fetch_text_via_channels(&existing.url, proxy_port, Some(&effective_ua), None, 20)
            .await
            .map_err(|e| e.to_string())?;

    let preview = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        match store.preview_subscription_payload(&existing.id, &body, Some(&via)) {
            Ok(p) => p,
            Err(err) => {
                let msg = err.to_string();
                state.push_log(
                    "WARN",
                    format!(
                        "subscription: preview rejected for [{}] ({})",
                        existing.name, msg
                    ),
                );
                return Err(msg);
            }
        }
    };

    state.push_log(
        "INFO",
        format!(
            "subscription: previewed [{}] (+{} -{} ~{} via {})",
            preview.subscription_name,
            preview.added.len(),
            preview.removed.len(),
            preview.changed.len(),
            via,
        ),
    );
    Ok(preview)
}

#[tauri::command]
pub async fn commit_subscription_refresh(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    preview_token: String,
) -> Result<SubscriptionCommitResult, String> {
    let result = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .commit_subscription_preview(&id, &preview_token)
            .map_err(|e| e.to_string())?
    };

    state.push_log(
        "INFO",
        format!(
            "subscription: committed preview for [{}] ({} nodes; previous {} retained for undo)",
            result.subscription.name,
            result.applied_nodes,
            result.undo_info.previous_node_count
        ),
    );
    let _ = state.reload_core_if_running_async().await;
    notify_sync(&app);
    Ok(result)
}

#[tauri::command]
pub fn cancel_subscription_preview(
    state: State<'_, AppState>,
    preview_token: String,
) -> Result<bool, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_string())?;
    store
        .cancel_subscription_preview(&preview_token)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn undo_subscription_refresh(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<SubscriptionUndoResult, String> {
    let result = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .undo_subscription_refresh(&id)
            .map_err(|e| e.to_string())?
    };

    state.push_log(
        "INFO",
        format!(
            "subscription: undid refresh for [{}] (restored {} nodes)",
            result.subscription.name, result.restored_nodes
        ),
    );
    let _ = state.reload_core_if_running_async().await;
    notify_sync(&app);
    Ok(result)
}

#[tauri::command]
pub fn resolve_legacy_subscription_ownership(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    claim_unowned: bool,
) -> Result<usize, String> {
    let updated = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .resolve_legacy_subscription_ownership(&id, claim_unowned)
            .map_err(|e| e.to_string())?
    };
    state.push_log(
        "INFO",
        format!(
            "subscription: resolved {} legacy unowned nodes for [{}] (claim={})",
            updated, id, claim_unowned
        ),
    );
    notify_sync(&app);
    Ok(updated)
}

#[tauri::command]
pub fn list_subscription_undos(
    state: State<'_, AppState>,
) -> Result<Vec<SubscriptionUndoInfo>, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_string())?;
    store.list_subscription_undos().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn update_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    sub: SubscriptionGroup,
    refresh_now: Option<bool>,
) -> Result<SubscriptionGroup, String> {
    let clean_name = sub.name.trim().to_string();
    let clean_url = sub.url.trim().to_string();
    if clean_name.is_empty() {
        return Err("Subscription name cannot be empty".to_string());
    }
    if !clean_url.starts_with("http://") && !clean_url.starts_with("https://") {
        return Err("Subscription URL must start with http:// or https://".to_string());
    }
    let clean_group_by = sub
        .group_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        .map(|s| s.to_string());
    let clean_group_rule = sub
        .group_rule
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let clean_ua = sub
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let mut updated = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let all_subs = store.list_subscriptions().map_err(|e| e.to_string())?;
        let existing = all_subs
            .iter()
            .find(|s| s.id == sub.id)
            .cloned()
            .ok_or_else(|| "Subscription not found".to_string())?;
        if existing.name != clean_name {
            store
                .rename_subscription_group(&existing.id, &clean_name)
                .map_err(|e| e.to_string())?;
        }
        let actual_count = store
            .count_subscription_nodes(&existing.id)
            .map_err(|e| e.to_string())?;
        let next = SubscriptionGroup {
            id: existing.id,
            name: clean_name.clone(),
            url: clean_url.clone(),
            auto_update_hours: sub.auto_update_hours,
            last_updated: existing.last_updated,
            node_count: actual_count,
            group_by: clean_group_by,
            group_rule: clean_group_rule,
            user_agent: clean_ua,
        };
        store
            .upsert_subscription(&next)
            .map_err(|e| e.to_string())?;
        next
    };

    if refresh_now.unwrap_or(false) {
        let proxy_port = state.active_local_proxy_port();
        let effective_ua = default_sub_user_agent(updated.user_agent.as_deref());
        let (body, via) =
            fetch_text_via_channels(&updated.url, proxy_port, Some(&effective_ua), None, 20)
                .await
                .map_err(|e| e.to_string())?;
        updated = {
            let mut store = state
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            match store.apply_subscription_payload(&updated, &body) {
                Ok((next, _)) => next,
                Err(err) => {
                    let msg = err.to_string();
                    state.push_log(
                        "WARN",
                        format!(
                            "subscription: save-and-refresh rejected for [{}] ({})",
                            updated.name, msg
                        ),
                    );
                    notify_sync(&app);
                    return Err(msg);
                }
            }
        };
        state.push_log(
            "INFO",
            format!(
                "subscription: updated & refreshed [{}] ({} nodes via {})",
                updated.name, updated.node_count, via,
            ),
        );
        let _ = state.reload_core_if_running_async().await;
    } else {
        state.push_log(
            "INFO",
            format!("subscription: updated settings for [{}]", updated.name),
        );
    }

    notify_sync(&app);
    Ok(updated)
}

#[tauri::command]
pub async fn delete_subscription(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    delete_nodes: Option<bool>,
) -> Result<(), String> {
    let mut removed_nodes = 0usize;
    {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store.delete_subscription(&id).map_err(|e| e.to_string())?;
        if delete_nodes.unwrap_or(false) {
            removed_nodes = store
                .delete_subscription_nodes(&id)
                .map_err(|e| e.to_string())?;
            let remaining = store.list_nodes().map_err(|e| e.to_string())?;
            let mut settings = store.load_settings().map_err(|e| e.to_string())?;
            if let Some(ref mid) = settings.main_node_id {
                if !mid.starts_with("chain:") && !remaining.iter().any(|n| n.id == *mid) {
                    settings.main_node_id =
                        pick_fallback_main_node_id(&remaining, state.xray_manager.is_installed());
                    store.save_settings(&settings).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    if removed_nodes > 0 {
        let _ = state.reload_core_if_running_async().await;
    }
    notify_sync(&app);
    Ok(())
}

#[tauri::command]
pub async fn save_node(
    app: AppHandle,
    state: State<'_, AppState>,
    mut node: NodeIR,
) -> Result<NodeIR, String> {
    node.server = node.server.trim().trim_start_matches('[').trim_end_matches(']').trim().to_string();
    if node.server.is_empty() {
        return Err("Server host cannot be empty".to_string());
    }
    if node.port == 0 && node.server_ports.is_empty() {
        return Err("Server port must be between 1 and 65535".to_string());
    }
    node.remark = node.remark.trim().to_string();
    if node.remark.is_empty() {
        node.remark = format!("{}:{}", node.server, node.port);
    }
    node.group = node.group.trim().to_string();
    if node.group.is_empty() {
        node.group = "Manual".to_string();
    }
    if node.id.trim().is_empty() {
        let raw = uuid::Uuid::new_v4().simple().to_string();
        node.id = format!("n-{}-{}", node.protocol.as_singbox_type(), &raw[..8]);
    }
    if node.region.trim().is_empty() || node.region.eq_ignore_ascii_case("OTHER") {
        node.region = bypax_core::model::infer_region(&node.remark, &node.server);
    }
    if node.created_at.trim().is_empty() {
        node.created_at = chrono::Utc::now().to_rfc3339();
    }

    let (had_nodes_before, auto_start_core) = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let had_before = !store.list_nodes().map_err(|e| e.to_string())?.is_empty();
        store
            .upsert_nodes(std::slice::from_ref(&node))
            .map_err(|e| e.to_string())?;
        let mut settings = store.load_settings().map_err(|e| e.to_string())?;
        let auto_start = settings.auto_start_core;
        if settings.main_node_id.is_none() {
            settings.main_node_id = Some(node.id.clone());
            store.save_settings(&settings).map_err(|e| e.to_string())?;
        }
        (had_before, auto_start)
    };

    state.push_log(
        "INFO",
        format!(
            "nodes: saved [{}] ({} {}:{})",
            node.remark,
            node.protocol.display_badge(),
            node.server,
            node.port
        ),
    );
    post_import_sync_core(&app, &state, had_nodes_before, 1, auto_start_core).await;
    notify_sync(&app);
    Ok(node)
}

#[tauri::command]
pub async fn batch_assign_routing(
    app: AppHandle,
    state: State<'_, AppState>,
    payload: BatchAssignRoutingPayload,
) -> Result<CompileOutput, String> {
    let app_rules_changed = !payload.app_rules.is_empty();
    let rule_count = payload.routing_rules.len();
    let app_count = payload.app_rules.len();
    let port_count = payload.inbound_ports.len();
    let main_updated = payload.main_node_id.is_some();
    let dns_updated = payload.dns_remote_detour.is_some();

    {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        if main_updated || dns_updated {
            let mut settings = store.load_settings().map_err(|e| e.to_string())?;
            if let Some(ref main_id) = payload.main_node_id {
                let clean = main_id.trim();
                if !clean.is_empty() {
                    settings.main_node_id = Some(clean.to_string());
                }
            }
            if let Some(ref dns_detour) = payload.dns_remote_detour {
                let clean = dns_detour.trim();
                if !clean.is_empty() {
                    settings.dns_remote_detour = clean.to_string();
                }
            }
            store.save_settings(&settings).map_err(|e| e.to_string())?;
        }
        for rule in &payload.routing_rules {
            store.upsert_rule(rule).map_err(|e| e.to_string())?;
        }
        for app_rule in &payload.app_rules {
            store
                .upsert_app_proxy_rule(app_rule)
                .map_err(|e| e.to_string())?;
        }
        for port in &payload.inbound_ports {
            store.upsert_inbound_port(port).map_err(|e| e.to_string())?;
        }
    }

    state.push_log(
        "INFO",
        format!(
            "routing: batch-assigned (main={}, dns={}, rules={}, app_rules={}, ports={})",
            main_updated, dns_updated, rule_count, app_count, port_count
        ),
    );
    if app_rules_changed {
        let _ = state.sync_app_proxy_if_running().await;
    }
    let _ = state.reload_core_if_running_async().await;
    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(compiled)
}

#[tauri::command]
pub async fn delete_node(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<bool, String> {
    let deleted = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let ok = store.delete_node(&id).map_err(|e| e.to_string())?;
        let mut settings = store.load_settings().map_err(|e| e.to_string())?;
        if settings.main_node_id.as_deref() == Some(id.as_str()) {
            settings.main_node_id = store.list_nodes().ok().and_then(|list| {
                pick_fallback_main_node_id(&list, state.xray_manager.is_installed())
            });
            store.save_settings(&settings).map_err(|e| e.to_string())?;
        }
        ok
    };
    let _ = state.reload_core_if_running_async().await;
    notify_sync(&app);
    Ok(deleted)
}

#[tauri::command]
pub async fn select_main_node(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<SelectNodeResult, String> {
    let running = state.is_core_running();
    if running && state.target_requires_xray(&id)? && !state.xray_manager.is_installed() {
        return Err("XRAY_NOT_INSTALLED".to_string());
    }

    let (control_port, prev_main_node_id) = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let mut settings = store.load_settings().map_err(|e| e.to_string())?;
        let prev = settings.main_node_id.clone();
        settings.main_node_id = Some(id.clone());
        store.save_settings(&settings).map_err(|e| e.to_string())?;
        (settings.control_port, prev)
    };

    let mut hot_switched = false;
    let selector_tag = if let Some(gid) = id.strip_prefix("group:") {
        group_outbound_tag(gid)
    } else if let Some(cid) = id.strip_prefix("chain:") {
        chain_outbound_tag(cid)
    } else {
        id.clone()
    };
    if running {
        if let Ok(client) = state.control_client(control_port) {
            if client.select_proxy("main-exit", &selector_tag).await.is_ok() {
                hot_switched = true;
                state.push_log(
                    "INFO",
                    format!("hot-switch: main-exit -> {} (0ms, no core restart)", id),
                );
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
            state.push_log(
                "INFO",
                format!("reload: switched main-exit -> {} via preflight reload", id),
            );
        }
    } else {
        state.push_log("INFO", format!("main-exit selected -> {}", id));
    }

    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(SelectNodeResult {
        hot_switched,
        main_node_id: id,
        compiled,
    })
}

#[tauri::command]
pub async fn set_route_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: RouteMode,
) -> Result<CompileOutput, String> {
    let control_port = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let mut settings = store.load_settings().map_err(|e| e.to_string())?;
        settings.route_mode = mode;
        store.save_settings(&settings).map_err(|e| e.to_string())?;
        settings.control_port
    };

    let running = state.is_core_running();
    if running {
        let mut live_switched = false;
        if let Ok(client) = state.control_client(control_port) {
            if client.set_mode(mode.as_str()).await.is_ok() {
                live_switched = true;
                let _ = client.close_all_connections().await;
                state.push_log(
                    "INFO",
                    format!("route mode switched -> {} (clash_mode)", mode.as_str()),
                );
            }
        }
        if !live_switched {
            state.reload_core_if_running_async().await?;
            state.push_log(
                "INFO",
                format!("route mode switched -> {} (core reload)", mode.as_str()),
            );
        }
    } else {
        state.push_log("INFO", format!("route mode changed -> {}", mode.as_str()));
    }

    notify_sync(&app);
    state.compile_current()
}

#[tauri::command]
pub async fn toggle_system_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<CoreInfo, String> {
    let info = state.toggle_system_proxy_safe(enabled, "netguard").await?;
    let active = info.netguard_armed || state.current_capture_mode() != CaptureMode::Off;
    let warn = state
        .last_service_error
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|_| true))
        .unwrap_or(false);
    tray::update_tray_icon_state(&app, active, warn);
    notify_sync(&app);
    Ok(info)
}

#[tauri::command]
pub async fn toggle_tun(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<CompileOutput, String> {
    let target_mode = if enabled {
        CaptureMode::Tun
    } else {
        CaptureMode::Off
    };
    let result = state.apply_capture_mode(target_mode).await?;
    let active = result.core_info.netguard_armed || result.capture_mode != CaptureMode::Off;
    tray::update_tray_icon_state(&app, active, false);
    notify_sync(&app);
    Ok(result.compiled)
}

#[tauri::command]
pub async fn set_capture_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: CaptureMode,
) -> Result<CaptureModeResult, String> {
    let result = state.apply_capture_mode(mode).await?;
    let active = result.core_info.netguard_armed || result.capture_mode != CaptureMode::Off;
    tray::update_tray_icon_state(&app, active, false);
    notify_sync(&app);
    Ok(result)
}

#[tauri::command]
pub fn list_app_proxy_rules(state: State<'_, AppState>) -> Result<Vec<AppProxyRule>, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_string())?;
    store.list_app_proxy_rules().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn save_app_proxy_rule(
    app: AppHandle,
    state: State<'_, AppState>,
    rule: AppProxyRule,
) -> Result<AppRulesMutationResult, String> {
    let rules = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .upsert_app_proxy_rule(&rule)
            .map_err(|e| e.to_string())?;
        store.list_app_proxy_rules().map_err(|e| e.to_string())?
    };
    state.push_log(
        "INFO",
        format!(
            "app-proxy: saved rule [{}] (target={})",
            rule.name, rule.target
        ),
    );
    let reloaded = state.sync_app_proxy_if_running().await;
    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(AppRulesMutationResult {
        rules,
        compiled,
        reloaded,
    })
}

#[tauri::command]
pub async fn delete_app_proxy_rule(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<AppRulesMutationResult, String> {
    let rules = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .delete_app_proxy_rule(&id)
            .map_err(|e| e.to_string())?;
        store.list_app_proxy_rules().map_err(|e| e.to_string())?
    };
    state.push_log("INFO", format!("app-proxy: deleted rule [{}]", id));
    let reloaded = state.sync_app_proxy_if_running().await;
    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(AppRulesMutationResult {
        rules,
        compiled,
        reloaded,
    })
}

#[tauri::command]
pub async fn reorder_app_proxy_rules(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<AppRulesMutationResult, String> {
    let rules = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .reorder_app_proxy_rules(&ids)
            .map_err(|e| e.to_string())?;
        store.list_app_proxy_rules().map_err(|e| e.to_string())?
    };
    state.push_log(
        "INFO",
        format!("app-proxy: reordered {} rule(s)", ids.len()),
    );
    let reloaded = state.sync_app_proxy_if_running().await;
    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(AppRulesMutationResult {
        rules,
        compiled,
        reloaded,
    })
}

#[tauri::command]
pub fn list_app_presets(state: State<'_, AppState>) -> Result<Vec<AppPresetStatus>, String> {
    let rules = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store.list_app_proxy_rules().map_err(|e| e.to_string())?
    };
    Ok(detect_preset_statuses(
        &rules,
        state.process_tracker.as_ref(),
    ))
}

#[tauri::command]
pub async fn toggle_app_preset(
    app: AppHandle,
    state: State<'_, AppState>,
    preset_id: String,
    enabled: bool,
    target: Option<String>,
) -> Result<AppRulesMutationResult, String> {
    let rules = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let existing = store.list_app_proxy_rules().map_err(|e| e.to_string())?;
        if let Some(mut found) = existing
            .iter()
            .find(|r| r.preset_id.as_deref() == Some(preset_id.as_str()))
            .cloned()
        {
            found.enabled = enabled;
            if let Some(t) = target.filter(|s| !s.trim().is_empty()) {
                found.target = t;
            }
            store
                .upsert_app_proxy_rule(&found)
                .map_err(|e| e.to_string())?;
        } else if enabled {
            let next_prio = existing
                .iter()
                .map(|r| r.priority)
                .max()
                .unwrap_or(0)
                + 10;
            let chosen_target = target
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "follow".to_string());
            let rule = preset_to_rule(&preset_id, &chosen_target, next_prio)
                .map_err(|e| e.to_string())?;
            store
                .upsert_app_proxy_rule(&rule)
                .map_err(|e| e.to_string())?;
        }
        store.list_app_proxy_rules().map_err(|e| e.to_string())?
    };

    state.push_log(
        "INFO",
        format!("app-proxy: preset [{}] enabled={}", preset_id, enabled),
    );
    let reloaded = state.sync_app_proxy_if_running().await;
    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(AppRulesMutationResult {
        rules,
        compiled,
        reloaded,
    })
}

#[tauri::command]
pub fn test_app_proxy_rule(
    state: State<'_, AppState>,
    query: AppRuleTestQuery,
) -> Result<AppRuleTestTrace, String> {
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
    Ok(RuleEngine::dry_run_trace(
        &app_rules,
        &query,
        &nodes,
        &chains,
        settings.main_node_id.as_deref(),
        settings.app_proxy_bypass_lan,
    ))
}

#[tauri::command]
pub fn list_running_processes(
    state: State<'_, AppState>,
    filter: Option<String>,
) -> Result<Vec<ProcessInfoDto>, String> {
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
        let matched = engine
            .as_ref()
            .and_then(|e| e.match_process_rule(p.pid, state.process_tracker.as_ref()));
        let chain: Vec<String> = state
            .process_tracker
            .ancestor_chain(p.pid)
            .into_iter()
            .map(|a| a.name)
            .collect();
        out.push(ProcessInfoDto {
            pid: p.pid,
            parent_pid: p.parent_pid,
            name: p.name,
            exe_path: p.exe_path,
            ancestor_chain: chain,
            matched_rule_id: matched.as_ref().map(|(id, _)| id.clone()),
            matched_rule_name: matched.map(|(_, name)| name),
        });
    }
    Ok(out)
}

#[tauri::command]
pub fn list_installed_apps() -> Vec<InstalledAppItem> {
    list_installed_apps_impl()
}

#[tauri::command]
pub fn detect_external_children(
    state: State<'_, AppState>,
) -> Result<Vec<ExternalChildAlert>, String> {
    let app_rules = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store.list_app_proxy_rules().map_err(|e| e.to_string())?
    };
    Ok(detect_ext_children_impl(
        &app_rules,
        state.process_tracker.as_ref(),
    ))
}

#[tauri::command]
pub async fn include_external_child(
    app: AppHandle,
    state: State<'_, AppState>,
    rule_id: String,
    child_path: String,
) -> Result<AppRulesMutationResult, String> {
    let clean_path = child_path.trim().to_string();
    if clean_path.is_empty() {
        return Err("Child executable path cannot be empty".to_string());
    }
    let rules = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let mut rule = store
            .list_app_proxy_rules()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|r| r.id == rule_id)
            .ok_or_else(|| format!("App Proxy rule '{}' not found", rule_id))?;
        if !rule
            .path_prefixes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&clean_path))
        {
            rule.path_prefixes.push(clean_path.clone());
        }
        rule.ignored_external_children
            .retain(|p| !p.eq_ignore_ascii_case(&clean_path));
        store
            .upsert_app_proxy_rule(&rule)
            .map_err(|e| e.to_string())?;
        store.list_app_proxy_rules().map_err(|e| e.to_string())?
    };

    state.push_log(
        "INFO",
        format!(
            "app-proxy: included external child [{}] into rule [{}]",
            clean_path, rule_id
        ),
    );
    let reloaded = state.sync_app_proxy_if_running().await;
    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(AppRulesMutationResult {
        rules,
        compiled,
        reloaded,
    })
}

#[tauri::command]
pub async fn ignore_external_child(
    app: AppHandle,
    state: State<'_, AppState>,
    rule_id: String,
    child_path: String,
) -> Result<AppRulesMutationResult, String> {
    let clean_path = child_path.trim().to_string();
    if clean_path.is_empty() {
        return Err("Child executable path cannot be empty".to_string());
    }
    let rules = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let mut rule = store
            .list_app_proxy_rules()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|r| r.id == rule_id)
            .ok_or_else(|| format!("App Proxy rule '{}' not found", rule_id))?;
        if !rule
            .ignored_external_children
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&clean_path))
        {
            rule.ignored_external_children.push(clean_path.clone());
        }
        store
            .upsert_app_proxy_rule(&rule)
            .map_err(|e| e.to_string())?;
        store.list_app_proxy_rules().map_err(|e| e.to_string())?
    };

    state.push_log(
        "INFO",
        format!(
            "app-proxy: ignored external child [{}] for rule [{}]",
            clean_path, rule_id
        ),
    );
    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(AppRulesMutationResult {
        rules,
        compiled,
        reloaded: false,
    })
}

#[tauri::command]
pub async fn get_service_status(
    state: State<'_, AppState>,
) -> Result<PrivilegedServiceStatus, String> {
    Ok(state.query_service_status().await)
}

#[tauri::command]
pub async fn probe_windivert_driver(
    state: State<'_, AppState>,
    custom_dir: Option<String>,
) -> Result<DriverProbeDto, String> {
    let svc = state.query_service_status().await;
    Ok(state
        .probe_windivert_with_service(custom_dir.as_deref(), svc.connected)
        .await)
}

#[tauri::command]
pub async fn set_windivert_dir(
    app: AppHandle,
    state: State<'_, AppState>,
    dir: String,
) -> Result<DriverProbeDto, String> {
    let trimmed = dir.trim().to_string();
    {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let mut settings = store.load_settings().map_err(|e| e.to_string())?;
        settings.app_proxy_windivert_dir = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.clone())
        };
        store.save_settings(&settings).map_err(|e| e.to_string())?;
    }
    let svc = state.query_service_status().await;
    let probe = state
        .probe_windivert_with_service(
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.as_str())
            },
            svc.connected,
        )
        .await;
    state.push_log(
        "INFO",
        format!(
            "windivert: configured custom directory [{}] (dll_loaded={}, driver_opened={})",
            trimmed, probe.dll_loaded, probe.driver_opened
        ),
    );
    notify_sync(&app);
    Ok(probe)
}

#[tauri::command]
pub async fn service_action(
    app: AppHandle,
    state: State<'_, AppState>,
    action: String,
) -> Result<PrivilegedServiceStatus, String> {
    let status = state.perform_service_action(&action).await?;
    state.push_log(
        "INFO",
        format!(
            "service: action '{}' completed (state={}, connected={})",
            action, status.state, status.connected
        ),
    );
    notify_sync(&app);
    Ok(status)
}

#[tauri::command]
pub fn open_windows_security() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        std::process::Command::new("cmd")
            .args(["/C", "start", "", "windowsdefender://threatsettings"])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Windows Security is only available on Windows".to_string())
    }
}

#[tauri::command]
pub fn get_cli_integration_info(state: State<'_, AppState>) -> Result<CliIntegrationInfo, String> {
    Ok(state.get_cli_integration_info())
}

#[tauri::command]
pub async fn save_rule(
    state: State<'_, AppState>,
    rule: SimpleRoutingRule,
) -> Result<CompileOutput, String> {
    {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store.upsert_rule(&rule).map_err(|e| e.to_string())?;
    }
    state.push_log("INFO", format!("routing: updated rule [{}]", rule.title_en));
    let _ = state.reload_core_if_running_async().await;
    state.compile_current()
}

#[tauri::command]
pub async fn delete_rule(state: State<'_, AppState>, id: String) -> Result<CompileOutput, String> {
    {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store.delete_rule(&id).map_err(|e| e.to_string())?;
    }
    state.push_log("INFO", format!("routing: deleted rule [{}]", id));
    let _ = state.reload_core_if_running_async().await;
    state.compile_current()
}

#[tauri::command]
pub fn list_rule_presets() -> Vec<RulePresetSpec> {
    rule_preset_catalog()
}

#[tauri::command]
pub fn list_rule_sets(state: State<'_, AppState>) -> Vec<RuleSetStatus> {
    state.rule_cache.list_cached()
}

#[tauri::command]
pub async fn apply_routing_strategy(
    app: AppHandle,
    state: State<'_, AppState>,
    strategy_id: String,
) -> Result<ApplyStrategyResult, String> {
    let (rules, tags_to_sync, proxy_port) = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let rules = store
            .apply_routing_strategy(&strategy_id)
            .map_err(|e| e.to_string())?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let running = state.is_core_running();
        let mut missing: Vec<String> = Vec::new();
        for r in rules.iter().filter(|r| r.enabled) {
            if let Some(ref tag) = r.rule_set {
                let clean = tag.trim();
                if !clean.is_empty()
                    && state.rule_cache.local_srs_path(clean).is_none()
                    && !missing.iter().any(|x| x == clean)
                {
                    missing.push(clean.to_string());
                }
            }
        }
        (
            rules,
            missing,
            if running {
                Some(settings.mixed_port)
            } else {
                None
            },
        )
    };

    for tag in &tags_to_sync {
        let _ = state
            .rule_cache
            .refresh_rule_set_auto(tag, proxy_port)
            .await;
    }

    state.push_log(
        "INFO",
        format!(
            "routing: applied classic strategy [{}] ({} rules)",
            strategy_id,
            rules.len()
        ),
    );
    let _ = state.reload_core_if_running_async().await;
    let compiled = state.compile_current()?;
    notify_sync(&app);

    Ok(ApplyStrategyResult {
        rules,
        rule_sets: state.rule_cache.list_cached(),
        compiled,
    })
}

#[tauri::command]
pub async fn sync_rule_sets(
    app: AppHandle,
    state: State<'_, AppState>,
    tags: Vec<String>,
) -> Result<SyncRuleSetsResult, String> {
    let _job_guard = state.enter_ui_job();
    let (target_tags, proxy_port, core_running) = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let rules = store.list_rules().map_err(|e| e.to_string())?;
        let running = state.is_core_running();

        let mut set: HashSet<String> = HashSet::new();
        if tags.is_empty() {
            for r in rules.iter().filter(|r| r.enabled) {
                if let Some(ref tag) = r.rule_set {
                    let clean = tag.trim();
                    if !clean.is_empty() {
                        set.insert(clean.to_string());
                    }
                }
            }
            for cr in settings.dns_custom_rules.iter().filter(|r| r.enabled) {
                if let Some(ref tag) = cr.rule_set {
                    let clean = tag.trim();
                    if !clean.is_empty() {
                        set.insert(clean.to_string());
                    }
                }
            }
            if set.contains("geosite-cn") {
                set.insert("geoip-cn".to_string());
            }
        } else {
            for t in tags {
                let clean = t.trim();
                if !clean.is_empty() {
                    set.insert(clean.to_string());
                }
            }
        }
        let mut sorted: Vec<String> = set.into_iter().collect();
        sorted.sort();
        (
            sorted,
            if running {
                Some(settings.mixed_port)
            } else {
                None
            },
            running,
        )
    };

    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.rule_set_sync_cancel.lock() {
        if let Some(prev) = guard.replace(Arc::clone(&cancel_flag)) {
            prev.store(true, Ordering::Relaxed);
        }
    }

    let run_id = format!("rs-{}", chrono::Utc::now().timestamp_millis());
    let emit_handle = app.clone();
    let mut emit_progress = |ev: bypax_core::rule_cache::RuleSetSyncProgressEvent| {
        let _ = emit_handle.emit("bypax-ruleset-sync-progress", ev);
    };

    let (mut tracker, _sync_statuses) = state
        .rule_cache
        .sync_tags_with_progress(
            run_id.clone(),
            &target_tags,
            proxy_port,
            core_running,
            Some(&cancel_flag),
            &mut emit_progress,
        )
        .await;

    if let Ok(mut guard) = state.rule_set_sync_cancel.lock() {
        if guard
            .as_ref()
            .is_some_and(|existing| Arc::ptr_eq(existing, &cancel_flag))
        {
            *guard = None;
        }
    }

    let mut reloaded = false;
    if !tracker.is_cancelled() {
        tracker.begin_reload(&mut emit_progress);
        let reload_start = Instant::now();
        let mut reload_note: Option<String> = None;
        if core_running && !target_tags.is_empty() {
            match state.reload_core_if_running_async().await {
                Ok(Some(report)) if report.ok => {
                    reloaded = true;
                }
                Ok(Some(report)) => {
                    reload_note = Some(format!(
                        "Rule-sets cached, but preflight check failed (exit {}): {}",
                        report.exit_code,
                        report.stderr.lines().next().unwrap_or("unknown error")
                    ));
                }
                Ok(None) => {
                    reloaded = false;
                }
                Err(err) => {
                    reload_note = Some(format!(
                        "Rule-sets cached, but core reload failed: {}",
                        err
                    ));
                }
            }
        }
        let reload_ms = reload_start.elapsed().as_millis() as u64;
        tracker.finish_reload(&mut emit_progress, reloaded, reload_ms, reload_note.as_deref());
    }

    state.push_log(
        if tracker.is_cancelled() {
            "WARN"
        } else {
            "INFO"
        },
        format!(
            "rule-sets: {} ({}/{} ok, {} fallback, {} failed)",
            if tracker.is_cancelled() {
                "cancelled"
            } else {
                "synced"
            },
            tracker.succeeded(),
            target_tags.len(),
            tracker.fallback_count(),
            tracker.failed_count(),
        ),
    );

    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(SyncRuleSetsResult {
        statuses: state.rule_cache.list_cached(),
        compiled,
        run_id,
        cancelled: tracker.is_cancelled(),
        total: target_tags.len(),
        succeeded: tracker.succeeded(),
        fallback_count: tracker.fallback_count(),
        failed_count: tracker.failed_count(),
        total_bytes: tracker.total_bytes(),
        elapsed_ms: tracker.elapsed_ms(),
        reloaded,
    })
}

#[tauri::command]
pub fn cancel_rule_set_sync(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(guard) = state.rule_set_sync_cancel.lock() {
        if let Some(flag) = guard.as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn run_speed_test(
    app: AppHandle,
    state: State<'_, AppState>,
    target_ids: Vec<String>,
    provider: Option<String>,
    preset: Option<String>,
    threads: Option<u8>,
    download_only: Option<bool>,
) -> Result<SpeedTestRunResult, String> {
    let _job_guard = state.enter_ui_job();
    if target_ids.is_empty() {
        return Err("No speed test targets provided".to_string());
    }

    let (settings, nodes, chains, groups, core_running) = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        (
            store.load_settings().map_err(|e| e.to_string())?,
            store.list_nodes().map_err(|e| e.to_string())?,
            store.list_proxy_chains().map_err(|e| e.to_string())?,
            store.list_groups().map_err(|e| e.to_string())?,
            state.is_core_running(),
        )
    };

    let sing_box_path = state
        .core_manager
        .resolve_binary_path()
        .unwrap_or_else(|| state.core_manager.binary_path());
    let xray_path = state.xray_manager.resolve_binary_path();

    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.speed_test_cancel.lock() {
        if let Some(prev) = guard.replace(Arc::clone(&cancel_flag)) {
            prev.store(true, Ordering::Relaxed);
        }
    }

    let opts = SpeedTestOptions {
        provider: provider
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| settings.speed_test_provider.clone()),
        preset: preset
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| settings.speed_test_preset.clone()),
        threads: threads.unwrap_or(settings.speed_test_threads).clamp(1, 8),
        download_only: download_only.unwrap_or(false),
        custom_download_url: settings.speed_test_download_url.clone(),
        custom_upload_url: settings.speed_test_upload_url.clone(),
        local_dns_server: Some(settings.dns_local_server.clone()),
        dns_strategy: Some(settings.dns_strategy.clone()),
    };

    let ctx = SpeedTestContext {
        sing_box_path: &sing_box_path,
        xray_path: xray_path.as_deref(),
        active_mixed_port: if core_running && settings.mixed_port > 0 {
            Some(settings.mixed_port)
        } else {
            None
        },
        main_node_id: settings.main_node_id.as_deref(),
        nodes: &nodes,
        chains: &chains,
        groups: &groups,
    };

    let run_id = format!("st-{}", chrono::Utc::now().timestamp_millis());
    let emit_handle = app.clone();
    let result = run_speed_test_batch(
        run_id,
        &target_ids,
        &ctx,
        &opts,
        Some(&cancel_flag),
        move |ev: SpeedTestProgressEvent| {
            let _ = emit_handle.emit("bypax-speedtest-progress", ev);
        },
        |tid, info| {
            if let Ok(store) = state.store.lock() {
                let _ = store.record_speed_test(tid, info);
            }
        },
    )
    .await;

    if let Ok(mut guard) = state.speed_test_cancel.lock() {
        if guard
            .as_ref()
            .is_some_and(|existing| Arc::ptr_eq(existing, &cancel_flag))
        {
            *guard = None;
        }
    }

    let ok_count = result.results.iter().filter(|r| r.state == "done").count();
    state.push_log(
        if result.cancelled { "WARN" } else { "INFO" },
        format!(
            "speedtest: {} ({}/{} targets completed in {:.1}s)",
            if result.cancelled {
                "cancelled"
            } else {
                "finished"
            },
            ok_count,
            result.results.len(),
            result.elapsed_ms as f64 / 1000.0
        ),
    );
    notify_sync(&app);
    Ok(result)
}

#[tauri::command]
pub fn cancel_speed_test(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(guard) = state.speed_test_cancel.lock() {
        if let Some(flag) = guard.as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[tauri::command]
pub fn test_route_target(
    state: State<'_, AppState>,
    input: String,
    process_name: Option<String>,
) -> Result<RouteTestResult, String> {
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
    Ok(evaluate_route_target_full(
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
    ))
}

#[tauri::command]
pub fn list_route_regression_cases(
    state: State<'_, AppState>,
) -> Result<Vec<RouteRegressionCase>, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_string())?;
    store
        .list_route_regression_cases()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn save_route_regression_case(
    app: AppHandle,
    state: State<'_, AppState>,
    case: RouteRegressionCase,
) -> Result<RouteRegressionCase, String> {
    let saved = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .upsert_route_regression_case(&case)
            .map_err(|e| e.to_string())?
    };
    state.push_log(
        "INFO",
        format!(
            "route-regression: saved case [{}] -> {}",
            saved.name, saved.expected_target
        ),
    );
    notify_sync(&app);
    Ok(saved)
}

#[tauri::command]
pub fn delete_route_regression_case(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<bool, String> {
    let removed = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .delete_route_regression_case(&id)
            .map_err(|e| e.to_string())?
    };
    if removed {
        notify_sync(&app);
    }
    Ok(removed)
}

#[tauri::command]
pub fn run_route_regression_cases(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<RouteRegressionRunReport, String> {
    let (cases, app_rules, routing_rules, settings, nodes, chains) = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        (
            store
                .list_route_regression_cases()
                .map_err(|e| e.to_string())?,
            store.list_app_proxy_rules().map_err(|e| e.to_string())?,
            store.list_rules().map_err(|e| e.to_string())?,
            store.load_settings().map_err(|e| e.to_string())?,
            store.list_nodes().map_err(|e| e.to_string())?,
            store.list_proxy_chains().map_err(|e| e.to_string())?,
        )
    };
    let sb = state.core_manager.resolve_binary_path();
    let ctx = RouteRegressionEvalContext {
        app_rules: &app_rules,
        routing_rules: &routing_rules,
        settings: &settings,
        nodes: &nodes,
        chains: &chains,
        rule_cache: Some(&state.rule_cache),
        sing_box_path: sb.as_deref(),
    };
    let report = evaluate_route_regression_suite(&cases, &ctx);
    {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .record_route_regression_results(&report.ran_at, &report.results)
            .map_err(|e| e.to_string())?;
    }
    state.push_log(
        "INFO",
        format!(
            "route-regression: ran {} cases (pass={}, fail={}, unknown={}, changed={})",
            report.total, report.passed, report.failed, report.unknown, report.changed
        ),
    );
    notify_sync(&app);
    Ok(report)
}

#[tauri::command]
pub async fn save_inbound_port(
    state: State<'_, AppState>,
    port: InboundPort,
) -> Result<CompileOutput, String> {
    {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .upsert_inbound_port(&port)
            .map_err(|e| e.to_string())?;
    }
    state.push_log(
        "INFO",
        format!(
            "inbound: configured dedicated port :{} -> {}",
            port.port, port.target
        ),
    );
    let _ = state.reload_core_if_running_async().await;
    state.compile_current()
}

#[tauri::command]
pub async fn delete_inbound_port(
    state: State<'_, AppState>,
    id: String,
) -> Result<CompileOutput, String> {
    {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .delete_inbound_port(&id)
            .map_err(|e| e.to_string())?;
    }
    state.push_log("INFO", format!("inbound: removed port [{}]", id));
    let _ = state.reload_core_if_running_async().await;
    state.compile_current()
}

#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<CompileOutput, String> {
    let prev_ui = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.load_settings().ok())
        .map(|s| (s.theme, s.idle_memory_reclaim));
    let next_theme = settings.theme.clone();
    let next_reclaim = settings.idle_memory_reclaim;

    let compiled = match state.apply_settings_update(settings).await {
        Ok(compiled) => compiled,
        Err(err) => {
            if !state.is_core_running() {
                let info = state.build_core_info();
                let active =
                    info.netguard_armed || state.current_capture_mode() != CaptureMode::Off;
                tray::update_tray_icon_state(&app, active, true);
                notify_sync(&app);
            }
            return Err(err);
        }
    };

    if prev_ui.as_ref().map(|(t, _)| t.as_str()) != Some(next_theme.as_str()) {
        tray::sync_window_background_colors(&app, &next_theme);
    }
    if prev_ui.as_ref().map(|(_, r)| *r) != Some(next_reclaim) {
        tray::reschedule_idle_reclaim(&app, next_reclaim);
    }

    notify_sync(&app);
    Ok(compiled)
}

#[tauri::command]
pub fn compile_preview(state: State<'_, AppState>) -> Result<CompileOutput, String> {
    state.compile_current()
}

#[tauri::command]
pub fn run_preflight_check(
    state: State<'_, AppState>,
    simulate_bad: bool,
) -> Result<PreflightReport, String> {
    let mut compiled = state.compile_current()?;
    if simulate_bad {
        compiled.config["outbounds"] =
            serde_json::json!([{ "type": "invalid_protocol_test", "tag": "broken-test" }]);
    }
    let bin = match state.core_manager.resolve_binary_path() {
        Some(p) => p,
        None if simulate_bad => {
            return Ok(PreflightReport {
                ok: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "Simulated bad config rejected before core swap".to_string(),
                deprecated_warnings: Vec::new(),
            });
        }
        None => return Err("CORE_NOT_INSTALLED".to_string()),
    };
    let report = if simulate_bad {
        SingBox114Compiler::preflight_check(&bin, &compiled.config).map_err(|e| e.to_string())?
    } else {
        state.run_dual_preflight(&bin, &compiled)?
    };
    state.push_log(
        if report.ok { "INFO" } else { "ERROR" },
        format!(
            "preflight check -> exit {} (xray={}, warnings={})",
            report.exit_code,
            compiled.xray_config.is_some(),
            report.deprecated_warnings.len()
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn start_core(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(CoreInfo, PreflightReport), String> {
    let (info, report) = state.start_core_flow().await?;
    let active = info.netguard_armed || state.current_capture_mode() != CaptureMode::Off;
    tray::update_tray_icon_state(&app, active, !report.ok);
    notify_sync(&app);
    Ok((info, report))
}

#[tauri::command]
pub async fn stop_core(app: AppHandle, state: State<'_, AppState>) -> Result<CoreInfo, String> {
    let info = state.stop_core_flow().await?;
    let active = info.netguard_armed || state.current_capture_mode() != CaptureMode::Off;
    tray::update_tray_icon_state(&app, active, false);
    notify_sync(&app);
    Ok(info)
}

#[tauri::command]
pub async fn connect_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ConnectProxyResult, String> {
    let result = state.connect_proxy_flow().await?;
    let active = result.core_info.netguard_armed || result.capture_mode != CaptureMode::Off;
    tray::update_tray_icon_state(&app, active, !result.preflight.ok);
    notify_sync(&app);
    Ok(result)
}

#[tauri::command]
pub async fn disconnect_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreInfo, String> {
    let info = state.disconnect_proxy_flow().await?;
    tray::update_tray_icon_state(&app, false, false);
    notify_sync(&app);
    Ok(info)
}

async fn commit_core_and_resume_if_running(
    app: &AppHandle,
    state: &AppState,
    staged_candidate: &PathBuf,
    emit_progress: bool,
) -> Result<(String, String, bool), String> {
    let was_running = state.is_core_running();

    if was_running {
        if emit_progress {
            let _ = app.emit(
                "bypax-core-download-progress",
                CoreDownloadProgressEvent {
                    phase: "restarting".to_string(),
                    downloaded_bytes: 0,
                    total_bytes: None,
                    percent: Some(100),
                    via: None,
                    target_version: None,
                },
            );
        }
        let _ = state.stop_core_for_restart().await;
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    let (ver, sha) = match state.core_manager.commit_staged_binary(staged_candidate) {
        Ok(pair) => pair,
        Err(e) => {
            let _ = std::fs::remove_file(staged_candidate);
            if was_running {
                let resumed = state
                    .start_core_flow()
                    .await
                    .map(|(_, r)| r.ok && state.is_core_running())
                    .unwrap_or(false);
                if !resumed {
                    state.restore_system_proxy_after_core_failure("commit staged binary failed");
                    tray::update_tray_icon_state(app, false, true);
                    notify_sync(app);
                }
            }
            return Err(e.to_string());
        }
    };

    if was_running {
        let restart_ok = state
            .start_core_flow()
            .await
            .map(|(_, r)| r.ok && state.is_core_running())
            .unwrap_or(false);

        if !restart_ok {
            let rolled_back = state.core_manager.rollback_binary().unwrap_or(false);
            let recovered = if rolled_back {
                state
                    .start_core_flow()
                    .await
                    .map(|(_, r)| r.ok && state.is_core_running())
                    .unwrap_or(false)
            } else {
                false
            };
            if !recovered {
                state.restore_system_proxy_after_core_failure("new core startup and rollback failed");
                tray::update_tray_icon_state(app, false, true);
                notify_sync(app);
            }
            return Err(format!(
                "New sing-box {} failed preflight/startup and was rolled back to the previous working binary",
                ver
            ));
        }
    }

    if emit_progress {
        let _ = app.emit(
            "bypax-core-download-progress",
            CoreDownloadProgressEvent {
                phase: "done".to_string(),
                downloaded_bytes: 0,
                total_bytes: None,
                percent: Some(100),
                via: None,
                target_version: Some(ver.clone()),
            },
        );
    }

    Ok((ver, sha, was_running))
}

#[tauri::command]
pub async fn check_core_update(
    state: State<'_, AppState>,
) -> Result<CoreUpdateCheckReport, String> {
    let proxy_port = state.active_local_proxy_port();
    let report = state
        .core_manager
        .check_for_core_update(proxy_port)
        .await
        .map_err(|e| e.to_string())?;
    state.push_log(
        "INFO",
        format!(
            "core-manager: checked latest sing-box -> {} (installed={}, via {})",
            report.latest_tag,
            report.installed_version.as_deref().unwrap_or("none"),
            report.checked_via
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn download_official_core(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreInfo, String> {
    let _ui_job = state.enter_ui_job();
    state.push_log(
        "INFO",
        "core-manager: downloading official sing-box release...",
    );
    let proxy_port = state.active_local_proxy_port();
    let emit_handle = app.clone();
    let (candidate, _staged_ver, via) = state
        .core_manager
        .stage_official_core(proxy_port, None, move |ev| {
            let _ = emit_handle.emit("bypax-core-download-progress", ev);
        })
        .await
        .map_err(|e| e.to_string())?;

    let (ver, sha, restarted) =
        commit_core_and_resume_if_running(&app, &state, &candidate, true).await?;
    state.push_log(
        "INFO",
        format!(
            "core-manager: installed {} via {} (sha256: {}..., restarted={})",
            ver,
            via,
            &sha[..12.min(sha.len())],
            restarted
        ),
    );
    notify_sync(&app);
    Ok(state.build_core_info())
}

#[tauri::command]
pub async fn import_core_binary(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<CoreInfo, String> {
    let (candidate, _staged_ver) = state
        .core_manager
        .stage_local_binary(&PathBuf::from(&path), None)
        .map_err(|e| e.to_string())?;
    let (ver, _sha, restarted) =
        commit_core_and_resume_if_running(&app, &state, &candidate, false).await?;
    state.push_log(
        "INFO",
        format!(
            "core-manager: imported local binary {} (restarted={})",
            ver, restarted
        ),
    );
    notify_sync(&app);
    Ok(state.build_core_info())
}

async fn commit_xray_and_resume_if_active(
    app: &AppHandle,
    state: &AppState,
    staged_candidate: &PathBuf,
    emit_progress: bool,
) -> Result<(String, String, bool), String> {
    let was_xray_running = state.is_xray_running();
    let was_core_running = state.is_core_running();

    if was_xray_running {
        if emit_progress {
            let _ = app.emit(
                "bypax-xray-download-progress",
                CoreDownloadProgressEvent {
                    phase: "restarting".to_string(),
                    downloaded_bytes: 0,
                    total_bytes: None,
                    percent: Some(100),
                    via: None,
                    target_version: None,
                },
            );
        }
        if let Ok(mut xr) = state.xray_supervisor.lock() {
            xr.stop();
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let (ver, sha) = match state.xray_manager.commit_staged_binary(staged_candidate) {
        Ok(pair) => pair,
        Err(e) => {
            let _ = std::fs::remove_file(staged_candidate);
            if was_xray_running && was_core_running {
                let _ = state.reload_core_if_running_async().await;
            }
            return Err(e.to_string());
        }
    };

    if was_xray_running && was_core_running {
        let restart_ok = state
            .reload_core_if_running_async()
            .await
            .ok()
            .flatten()
            .is_some_and(|r| r.ok);
        if !restart_ok {
            let rolled_back = state.xray_manager.rollback_binary().unwrap_or(false);
            if rolled_back {
                let _ = state.reload_core_if_running_async().await;
            }
            return Err(format!(
                "New xray {} failed preflight/startup and was rolled back to the previous working binary",
                ver
            ));
        }
    }

    if emit_progress {
        let _ = app.emit(
            "bypax-xray-download-progress",
            CoreDownloadProgressEvent {
                phase: "done".to_string(),
                downloaded_bytes: 0,
                total_bytes: None,
                percent: Some(100),
                via: None,
                target_version: Some(ver.clone()),
            },
        );
    }

    Ok((ver, sha, was_xray_running && was_core_running))
}

#[tauri::command]
pub async fn check_xray_update(
    state: State<'_, AppState>,
) -> Result<CoreUpdateCheckReport, String> {
    let proxy_port = state.active_local_proxy_port();
    let report = state
        .xray_manager
        .check_for_xray_update(proxy_port)
        .await
        .map_err(|e| e.to_string())?;
    state.push_log(
        "INFO",
        format!(
            "xray-manager: checked latest Xray-core -> {} (installed={}, via {})",
            report.latest_tag,
            report.installed_version.as_deref().unwrap_or("none"),
            report.checked_via
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn download_official_xray(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<XraySidecarInfo, String> {
    let _ui_job = state.enter_ui_job();
    state.push_log(
        "INFO",
        "xray-manager: downloading official XTLS/Xray-core release...",
    );
    let proxy_port = state.active_local_proxy_port();
    let emit_handle = app.clone();
    let (candidate, _staged_ver, via) = state
        .xray_manager
        .stage_official_xray(proxy_port, None, move |ev| {
            let _ = emit_handle.emit("bypax-xray-download-progress", ev);
        })
        .await
        .map_err(|e| e.to_string())?;

    let (ver, sha, restarted) =
        commit_xray_and_resume_if_active(&app, &state, &candidate, true).await?;
    state.push_log(
        "INFO",
        format!(
            "xray-manager: installed {} via {} (sha256: {}..., restarted={})",
            ver,
            via,
            &sha[..12.min(sha.len())],
            restarted
        ),
    );
    notify_sync(&app);
    Ok(state.build_xray_info())
}

#[tauri::command]
pub async fn import_xray_binary(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<XraySidecarInfo, String> {
    let (candidate, _staged_ver) = state
        .xray_manager
        .stage_local_binary(&PathBuf::from(&path), None)
        .map_err(|e| e.to_string())?;
    let (ver, _sha, restarted) =
        commit_xray_and_resume_if_active(&app, &state, &candidate, false).await?;
    state.push_log(
        "INFO",
        format!(
            "xray-manager: imported local xray binary {} (restarted={})",
            ver, restarted
        ),
    );
    notify_sync(&app);
    Ok(state.build_xray_info())
}

#[tauri::command]
pub async fn uninstall_xray_binary(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<XraySidecarInfo, String> {
    if state.is_core_running() {
        let active_needs_xray = state.is_xray_running()
            || state
                .compile_current()
                .map(|c| c.xray_required)
                .unwrap_or(false);
        if active_needs_xray {
            return Err(
                "XRAY_IN_USE: Cannot uninstall the Xray plugin while the active running configuration requires Xray. Switch to a native node or stop the proxy first."
                    .to_string(),
            );
        }
    }

    if let Ok(mut xr) = state.xray_supervisor.lock() {
        xr.stop();
    }
    let removed = state
        .xray_manager
        .uninstall_binary()
        .map_err(|e| e.to_string())?;
    state.push_log(
        "INFO",
        format!("xray-manager: uninstalled xray binary (removed={})", removed),
    );
    notify_sync(&app);
    Ok(state.build_xray_info())
}

#[tauri::command]
pub async fn check_app_update(
    state: State<'_, AppState>,
) -> Result<AppUpdateCheckReport, String> {
    let proxy_port = state.active_local_proxy_port();
    let portable_mode = state.paths.portable_mode;
    let core_installed = state.core_manager.is_installed();
    let report = check_for_app_update(proxy_port, portable_mode, core_installed)
        .await
        .map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.app_update_report.lock() {
        *guard = Some(report.clone());
    }
    state.push_log(
        "INFO",
        format!(
            "updater: checked Bypax release -> latest={} available={} via {}",
            report.latest_tag, report.update_available, report.checked_via
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn download_app_update(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AppUpdateState, String> {
    let report = {
        let cached = state
            .app_update_report
            .lock()
            .ok()
            .and_then(|g| g.clone());
        match cached {
            Some(r) => r,
            None => {
                let proxy_port = state.active_local_proxy_port();
                let fresh = check_for_app_update(
                    proxy_port,
                    state.paths.portable_mode,
                    state.core_manager.is_installed(),
                )
                .await
                .map_err(|e| e.to_string())?;
                if let Ok(mut guard) = state.app_update_report.lock() {
                    *guard = Some(fresh.clone());
                }
                fresh
            }
        }
    };

    if !report.update_available {
        return Err("Bypax is already up to date".to_string());
    }
    if !report.in_app_update_supported {
        return Err(
            "In-app auto-update is not supported for this installation; please download from GitHub Releases"
                .to_string(),
        );
    }

    if let Ok(cur) = state.app_update_state.lock() {
        if matches!(
            cur.stage,
            AppUpdateStage::Downloading | AppUpdateStage::Verifying | AppUpdateStage::Extracting
        ) {
            return Ok(cur.clone());
        }
        if cur.stage == AppUpdateStage::ReadyToRestart
            && cur.target_tag.as_deref() == Some(report.latest_tag.as_str())
            && cur
                .staged_exe_path
                .as_deref()
                .map(|p| PathBuf::from(p).is_file())
                .unwrap_or(false)
            && cur
                .staged_app_bundle_path
                .as_deref()
                .map(|p| PathBuf::from(p).is_dir())
                .unwrap_or(true)
        {
            return Ok(cur.clone());
        }
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut c) = state.app_update_cancel.lock() {
        *c = Some(Arc::clone(&cancel_flag));
    }

    let proxy_port = state.active_local_proxy_port();
    let updates_dir = state.updates_dir.clone();
    let emit_handle = app.clone();

    let result = download_and_stage_update(
        &report,
        &updates_dir,
        proxy_port,
        cancel_flag,
        move |next_state| {
            if let Some(st) = emit_handle.try_state::<AppState>() {
                if let Ok(mut guard) = st.app_update_state.lock() {
                    *guard = next_state.clone();
                }
            }
            let _ = emit_handle.emit("bypax-update-progress", &next_state);
        },
    )
    .await;

    if let Ok(mut c) = state.app_update_cancel.lock() {
        *c = None;
    }

    match result {
        Ok(ready_state) => {
            if let Ok(mut guard) = state.app_update_state.lock() {
                *guard = ready_state.clone();
            }
            state.push_log(
                "INFO",
                format!(
                    "updater: staged Bypax {} (sha256 verified, ready to restart)",
                    report.latest_tag
                ),
            );
            let _ = app.emit("bypax-update-progress", &ready_state);
            Ok(ready_state)
        }
        Err(e) => {
            let msg = e.to_string();
            let final_state = if msg.contains("UPDATE_CANCELLED") {
                state.push_log("INFO", "updater: update download cancelled by user");
                AppUpdateState::default()
            } else {
                state.push_log("ERROR", format!("updater: download failed: {}", msg));
                AppUpdateState {
                    stage: AppUpdateStage::Failed,
                    target_version: Some(report.latest_version.clone()),
                    target_tag: Some(report.latest_tag.clone()),
                    error: Some(msg.clone()),
                    ..AppUpdateState::default()
                }
            };
            if let Ok(mut guard) = state.app_update_state.lock() {
                *guard = final_state.clone();
            }
            let _ = app.emit("bypax-update-progress", &final_state);
            if msg.contains("UPDATE_CANCELLED") {
                Ok(final_state)
            } else {
                Err(msg)
            }
        }
    }
}

#[tauri::command]
pub fn cancel_app_update(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(guard) = state.app_update_cancel.lock() {
        if let Some(ref flag) = *guard {
            flag.store(true, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[tauri::command]
pub fn get_app_update_state(state: State<'_, AppState>) -> Result<AppUpdateState, String> {
    let guard = state
        .app_update_state
        .lock()
        .map_err(|_| "update state lock poisoned".to_string())?;
    Ok(guard.clone())
}

#[tauri::command]
pub fn consume_update_result(
    state: State<'_, AppState>,
) -> Result<Option<UpdateApplyResult>, String> {
    let mut guard = state
        .last_update_result
        .lock()
        .map_err(|_| "update result lock poisoned".to_string())?;
    Ok(guard.take())
}

#[tauri::command]
pub fn restart_to_update(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let staged = state
        .app_update_state
        .lock()
        .map_err(|_| "update state lock poisoned".to_string())?
        .clone();

    if staged.stage != AppUpdateStage::ReadyToRestart {
        return Err("No verified update is ready to install".to_string());
    }
    let staged_exe = staged
        .staged_exe_path
        .as_deref()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .ok_or_else(|| "Staged update binary is missing; please download again".to_string())?;
    let staged_app_bundle = staged
        .staged_app_bundle_path
        .as_deref()
        .map(PathBuf::from);
    if let Some(ref bundle_path) = staged_app_bundle {
        if !bundle_path.is_dir() {
            return Err("Staged macOS app bundle is missing; please download again".to_string());
        }
    }
    let staged_dir = staged
        .staged_dir
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            staged_exe
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| state.updates_dir.clone())
        });

    let target_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let target_dir = if staged_app_bundle.is_some() {
        let bundle = find_macos_app_bundle_root(&target_exe).ok_or_else(|| {
            "Current executable is not inside a Bypax.app bundle; install Bypax.app in /Applications first"
                .to_string()
        })?;
        if is_macos_translocated_path(&bundle) {
            return Err(
                "Bypax.app is running from macOS App Translocation; move Bypax.app to /Applications before updating"
                    .to_string(),
            );
        }
        bundle
            .parent()
            .ok_or_else(|| "Unable to determine Bypax.app parent directory".to_string())?
            .to_path_buf()
    } else {
        target_exe
            .parent()
            .ok_or_else(|| "Unable to determine Bypax install directory".to_string())?
            .to_path_buf()
    };

    let resume_core = state.is_core_running();
    let resume_sys_proxy = state
        .netguard
        .lock()
        .map(|g| g.is_armed())
        .unwrap_or(false);
    let resume_app_proxy = state.app_proxy_active.load(Ordering::Relaxed);
    let resume_tun = state.tun_active.load(Ordering::Relaxed);

    let plan = UpdatePlan::from_staged(
        &staged,
        std::process::id(),
        target_exe,
        target_dir,
        state.paths.portable_mode,
        staged_dir,
        staged_exe,
        resume_core,
        resume_sys_proxy,
        resume_app_proxy,
        resume_tun,
        state.update_result_file.clone(),
    )
    .with_helper_pid(state.current_service_pid());

    spawn_detached_update_helper(&plan).map_err(|e| e.to_string())?;

    let mut restarting = staged;
    restarting.stage = AppUpdateStage::Restarting;
    if let Ok(mut guard) = state.app_update_state.lock() {
        *guard = restarting.clone();
    }
    let _ = app.emit("bypax-update-progress", &restarting);
    state.push_log(
        "INFO",
        format!(
            "updater: launching detached updater helper for {} (resume_core={}, resume_proxy={}, resume_app_proxy={}, resume_tun={})",
            plan.to_tag, plan.resume_core, plan.resume_sys_proxy, plan.resume_app_proxy, plan.resume_tun
        ),
    );

    let exit_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        if let Some(st) = exit_handle.try_state::<AppState>() {
            st.shutdown_cleanly();
        }
        exit_handle.exit(0);
    });

    Ok(())
}

fn validate_external_url(url: &str) -> Result<&str, String> {
    let trimmed = url.trim();
    if !is_safe_release_url(trimmed) {
        return Err("Refusing to open untrusted external URL".to_string());
    }
    Ok(trimmed)
}

#[tauri::command]
pub fn open_external_url(url: String) -> Result<(), String> {
    let trimmed = validate_external_url(&url)?;
    #[cfg(target_os = "windows")]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::GetLastError;
        use windows::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = format!("{trimmed}\0").encode_utf16().collect();
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(target.as_ptr()),
            lpParameters: PCWSTR::null(),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        unsafe {
            if ShellExecuteExW(&mut info).is_err() {
                let err = GetLastError();
                return Err(format!("Failed to open URL via ShellExecuteExW (error {})", err.0));
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg("--")
            .arg(trimmed)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg("--")
            .arg(trimmed)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn save_proxy_chain(
    app: AppHandle,
    state: State<'_, AppState>,
    mut chain: ProxyChain,
) -> Result<ChainMutationResult, String> {
    chain.name = chain.name.trim().to_string();
    if chain.name.is_empty() {
        return Err("Proxy chain name cannot be empty".to_string());
    }
    if chain.hops.len() < 2 {
        return Err("Proxy chain requires at least 2 hops".to_string());
    }
    let mut seen_hops = HashSet::new();
    for hop in &chain.hops {
        if !seen_hops.insert(hop.as_str()) {
            return Err("Proxy chain contains duplicate hop nodes (cycle detected)".to_string());
        }
    }
    if chain.id.trim().is_empty() {
        chain.id = format!("chain-{}", uuid::Uuid::new_v4().simple());
    }
    if chain.created_at.trim().is_empty() {
        chain.created_at = chrono::Utc::now().to_rfc3339();
    }

    let chains = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .upsert_proxy_chain(&chain)
            .map_err(|e| e.to_string())?;
        store.list_proxy_chains().map_err(|e| e.to_string())?
    };

    state.push_log(
        "INFO",
        format!(
            "chains: saved proxy chain '{}' ({} hops)",
            chain.name,
            chain.hops.len()
        ),
    );
    let _ = state.reload_core_if_running_async().await;
    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(ChainMutationResult { chains, compiled })
}

#[tauri::command]
pub async fn delete_proxy_chain(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<ChainMutationResult, String> {
    let target_ref = format!("chain:{}", id);
    let chains = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store.delete_proxy_chain(&id).map_err(|e| e.to_string())?;
        let mut settings = store.load_settings().map_err(|e| e.to_string())?;
        if settings.main_node_id.as_deref() == Some(target_ref.as_str()) {
            settings.main_node_id = store.list_nodes().ok().and_then(|list| {
                pick_fallback_main_node_id(&list, state.xray_manager.is_installed())
            });
            store.save_settings(&settings).map_err(|e| e.to_string())?;
        }
        store.list_proxy_chains().map_err(|e| e.to_string())?
    };

    state.push_log("INFO", format!("chains: deleted proxy chain {}", id));
    let _ = state.reload_core_if_running_async().await;
    let compiled = state.compile_current()?;
    notify_sync(&app);
    Ok(ChainMutationResult { chains, compiled })
}

fn scrub_secret(msg: String, secret: Option<&str>) -> String {
    if let Some(s) = secret.map(str::trim).filter(|s| s.len() >= 4) {
        if msg.contains(s) {
            return msg.replace(s, "<redacted>");
        }
    }
    msg
}

#[tauri::command]
pub async fn test_proxy_chain_delay(
    app: AppHandle,
    state: State<'_, AppState>,
    chain_id: String,
) -> Result<LatencyResult, String> {
    let bin = state.require_core_binary()?;
    let xray_path = state.xray_manager.resolve_binary_path();
    let (chain, all_nodes, settings) = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let chains = store.list_proxy_chains().map_err(|e| e.to_string())?;
        let found = chains
            .into_iter()
            .find(|c| c.id == chain_id)
            .ok_or_else(|| format!("Proxy chain '{}' not found", chain_id))?;
        let all = store.list_nodes().map_err(|e| e.to_string())?;
        (found, all, settings)
    };

    let exit_ip_cfg = ExitIpProbeConfig::from_settings(&settings);
    let opts = BatchTestOptions {
        xray_path: xray_path.as_deref(),
        exit_ip_cfg: exit_ip_cfg.as_ref(),
        local_dns_server: Some(&settings.dns_local_server),
        dns_strategy: Some(&settings.dns_strategy),
        strip_handshake: settings.latency_strip_handshake,
        timeout_ms: 5500,
        concurrency: 1,
    };

    let result = test_proxy_chain_real_delay_ext(
        &bin,
        &chain,
        &all_nodes,
        &settings.latency_test_url,
        &opts,
    )
    .await
    .map_err(|e| scrub_secret(e.to_string(), settings.exit_ip_custom_auth.as_deref()))?;

    if let Ok(store) = state.store.lock() {
        let _ = store.record_latency_result(&result);
    }
    state.push_log(
        "INFO",
        format!(
            "tester: chain '{}' real-delay -> {}ms (exit_ip={})",
            chain.name,
            result.delay_ms.unwrap_or(-1),
            result
                .exit_ip
                .as_ref()
                .and_then(|e| e.country_code.as_deref())
                .unwrap_or("-")
        ),
    );
    notify_sync(&app);
    Ok(result)
}

#[tauri::command]
pub async fn probe_exit_ip(
    state: State<'_, AppState>,
    target: Option<String>,
    provider: Option<String>,
) -> Result<ExitIpReport, String> {
    let _ui_job = state.enter_ui_job();
    let core_running = state.build_core_info().running;
    let bin = state.core_manager.resolve_binary_path();
    let (settings, nodes, chains, groups, extra_ports) = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        (
            store.load_settings().map_err(|e| e.to_string())?,
            store.list_nodes().map_err(|e| e.to_string())?,
            store.list_proxy_chains().map_err(|e| e.to_string())?,
            store.list_groups().map_err(|e| e.to_string())?,
            store.list_inbound_ports().map_err(|e| e.to_string())?,
        )
    };

    let default_port_auth = if settings.router.port_auth_enabled {
        settings
            .router
            .port_auth_username
            .as_deref()
            .zip(settings.router.port_auth_password.as_deref())
    } else {
        None
    };

    let report = probe_exit_ip_for_target(
        bin.as_deref(),
        core_running,
        settings.mixed_port,
        settings.main_node_id.as_deref(),
        &nodes,
        &chains,
        &groups,
        &extra_ports,
        default_port_auth,
        Some(&settings.dns_local_server),
        target.as_deref(),
        provider.as_deref(),
        6500,
    )
    .await
    .map_err(|e| e.to_string())?;

    state.push_log(
        "INFO",
        format!(
            "tester: exit-ip [{}] -> {} ({}) via {}",
            report.target_label,
            report.ip,
            report.country_code.as_deref().unwrap_or("--"),
            report.provider
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn run_batch_real_delay(
    app: AppHandle,
    state: State<'_, AppState>,
    node_ids: Vec<String>,
) -> Result<Vec<LatencyResult>, String> {
    let _ui_job = state.enter_ui_job();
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
    .map_err(|e| scrub_secret(e.to_string(), settings.exit_ip_custom_auth.as_deref()))?;

    if let Ok(store) = state.store.lock() {
        for r in &results {
            let _ = store.record_latency_result(r);
        }
    }
    state.push_log(
        "INFO",
        format!(
            "tester: real-delay finished ({} nodes, strip_handshake={}, exit_ip={})",
            results.len(),
            settings.latency_strip_handshake,
            settings.exit_ip_check_enabled
        ),
    );
    Ok(results)
}

#[tauri::command]
pub async fn probe_single_exit_ip(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
) -> Result<ExitIpInfo, String> {
    let xray_path = state.xray_manager.resolve_binary_path();
    let sing_box_path = state
        .core_manager
        .resolve_binary_path()
        .unwrap_or_else(|| state.core_manager.binary_path());
    let (settings, all_nodes, all_chains, all_groups) = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        (
            store.load_settings().map_err(|e| e.to_string())?,
            store.list_nodes().map_err(|e| e.to_string())?,
            store.list_proxy_chains().map_err(|e| e.to_string())?,
            store.list_groups().map_err(|e| e.to_string())?,
        )
    };

    let effective_target = if let Some(group_id) = target_id.strip_prefix("group:") {
        let group = all_groups
            .iter()
            .find(|g| g.id == group_id)
            .ok_or_else(|| format!("Outbound group '{}' not found", group_id))?;
        let live_member = if state.is_core_running() {
            state
                .query_live_group_states()
                .await
                .into_iter()
                .find(|st| st.group_id == group_id)
                .and_then(|st| {
                    let active = st.active_member?;
                    if active.starts_with("auto-") {
                        st.auto_winner
                    } else {
                        Some(active)
                    }
                })
        } else {
            None
        };
        let member = live_member
            .and_then(|tag| {
                if let Some(cid) = tag.strip_prefix("chain-") {
                    all_chains
                        .iter()
                        .find(|c| {
                            bypax_core::compiler::chain_outbound_tag(&c.id) == tag
                                || c.id == cid
                        })
                        .map(|c| format!("chain:{}", c.id))
                } else if all_nodes.iter().any(|n| n.id == tag) {
                    Some(tag)
                } else {
                    None
                }
            })
            .or_else(|| group.default_member.clone())
            .or_else(|| group.members.first().cloned())
            .ok_or_else(|| format!("Outbound group '{}' has no members", group.name))?;
        member
    } else {
        target_id.clone()
    };

    let exit_ip_cfg = ExitIpProbeConfig::from_settings(&settings).unwrap_or_else(|| {
        ExitIpProbeConfig {
            provider: settings.exit_ip_provider.clone(),
            custom_url: settings.exit_ip_custom_url.clone(),
            custom_auth: settings.exit_ip_custom_auth.clone(),
        }
    });

    let info = probe_single_target_exit_ip(
        &sing_box_path,
        xray_path.as_deref(),
        &effective_target,
        &all_nodes,
        &all_chains,
        &exit_ip_cfg,
        Some(&settings.dns_local_server),
        Some(&settings.dns_strategy),
    )
    .await
    .map_err(|e| {
        let msg = scrub_secret(e.to_string(), settings.exit_ip_custom_auth.as_deref());
        if !sing_box_path.is_file() && msg.contains("sing-box binary not found") {
            "CORE_NOT_INSTALLED".to_string()
        } else {
            msg
        }
    })?;

    {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        if let Some(chain_id) = effective_target.strip_prefix("chain:") {
            store
                .update_chain_latency_and_exit_ip(chain_id, None, Some(&info))
                .map_err(|e| e.to_string())?;
        } else {
            let clean_id = effective_target
                .strip_prefix("node:")
                .unwrap_or(&effective_target);
            store
                .update_node_latency_and_exit_ip(clean_id, None, Some(&info))
                .map_err(|e| e.to_string())?;
        }
    }

    state.push_log(
        "INFO",
        format!(
            "exit-ip: probed [{}] -> {} ({}, via {})",
            target_id,
            info.ip,
            info.country_code.as_deref().unwrap_or("-"),
            info.provider
        ),
    );
    notify_sync(&app);
    Ok(info)
}

#[tauri::command]
pub async fn test_exit_ip_provider(
    state: State<'_, AppState>,
    provider: String,
    custom_url: Option<String>,
    custom_auth: Option<String>,
) -> Result<ExitIpInfo, String> {
    let cfg = ExitIpProbeConfig {
        provider: provider.clone(),
        custom_url,
        custom_auth: custom_auth.clone(),
    };
    let proxy_port = state.active_local_proxy_port();
    let res = test_exit_ip_provider_direct(&cfg, proxy_port).await;
    match res {
        Ok(info) => {
            state.push_log(
                "INFO",
                format!(
                    "exit-ip: provider '{}' test succeeded -> {} ({})",
                    info.provider,
                    info.ip,
                    info.country_code.as_deref().unwrap_or("-")
                ),
            );
            Ok(info)
        }
        Err(err) => {
            let safe_err = scrub_secret(err.to_string(), custom_auth.as_deref());
            state.push_log(
                "WARN",
                format!("exit-ip: provider '{}' test failed ({})", provider, safe_err),
            );
            Err(safe_err)
        }
    }
}

#[tauri::command]
pub async fn get_tray_snapshot(state: State<'_, AppState>) -> Result<TraySnapshotPayload, String> {
    let (settings, enabled_app_count, main_target) = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let settings = store.load_settings().map_err(|e| e.to_string())?;
        let enabled_app_count = store
            .list_app_proxy_rules()
            .unwrap_or_default()
            .into_iter()
            .filter(|r| r.enabled)
            .count();

        let target = if let Some(id) = settings.main_node_id.as_deref() {
            if let Some(gid) = id.strip_prefix("group:") {
                store
                    .list_groups()
                    .unwrap_or_default()
                    .into_iter()
                    .find(|g| g.id == gid)
                    .map(|g| TrayMainTargetDto {
                        kind: "group".to_string(),
                        label: g.name,
                        region: g.region,
                        protocol: None,
                        hops: None,
                        delay_ms: None,
                    })
            } else if let Some(cid) = id.strip_prefix("chain:") {
                store
                    .list_proxy_chains()
                    .unwrap_or_default()
                    .into_iter()
                    .find(|c| c.id == cid)
                    .map(|c| TrayMainTargetDto {
                        kind: "chain".to_string(),
                        label: c.name,
                        region: None,
                        protocol: None,
                        hops: Some(c.hops.len()),
                        delay_ms: c.real_delay_ms,
                    })
            } else {
                let nodes = store.list_nodes().unwrap_or_default();
                nodes
                    .iter()
                    .find(|n| n.id == id)
                    .or_else(|| nodes.first())
                    .map(|n| TrayMainTargetDto {
                        kind: "node".to_string(),
                        label: n.remark.clone(),
                        region: Some(n.region.clone()),
                        protocol: Some(n.protocol),
                        hops: None,
                        delay_ms: n.real_delay_ms,
                    })
            }
        } else {
            store
                .list_nodes()
                .unwrap_or_default()
                .into_iter()
                .next()
                .map(|n| TrayMainTargetDto {
                    kind: "node".to_string(),
                    label: n.remark,
                    region: Some(n.region),
                    protocol: Some(n.protocol),
                    hops: None,
                    delay_ms: n.real_delay_ms,
                })
        };
        (settings, enabled_app_count, target)
    };

    let core_running = state.is_core_running();
    let core_installed = state.core_manager.is_installed();
    let service_status = state.query_service_status().await;
    let driver_status = state
        .probe_windivert_with_service(None, service_status.connected)
        .await;
    let app_proxy_status = state.query_app_proxy_status().await;
    let traffic = state
        .fresh_cached_traffic(core_running, Duration::from_secs(5))
        .unwrap_or(TrafficSample {
            up_bytes_per_sec: 0,
            down_bytes_per_sec: 0,
            memory_bytes: 0,
            active_connections: 0,
        });

    Ok(TraySnapshotPayload {
        locale: settings.locale,
        theme: settings.theme,
        core_installed,
        core_running,
        route_mode: settings.route_mode,
        system_proxy_enabled: settings.system_proxy_enabled,
        mixed_port: settings.mixed_port,
        capture_mode: state.current_capture_mode(),
        enabled_app_count,
        main_target,
        service_status,
        driver_status,
        app_proxy_status,
        traffic,
    })
}

#[tauri::command]
pub async fn get_live_traffic(state: State<'_, AppState>) -> Result<LiveTrafficPayload, String> {
    let running = state.is_core_running();
    if !running {
        let traffic = state.update_traffic_sample(false, 0, 0, 0, 0);
        return Ok(LiveTrafficPayload {
            core_running: false,
            traffic,
        });
    }

    if let Some(cached) = state.fresh_cached_traffic(true, Duration::from_millis(1200)) {
        return Ok(LiveTrafficPayload {
            core_running: true,
            traffic: cached,
        });
    }

    let control_port = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.load_settings().ok())
        .map(|s| s.control_port)
        .unwrap_or(9090);

    if let Ok(client) = state.control_client(control_port) {
        if let Ok((up_total, down_total, mem, active_count)) = client.get_traffic_summary().await {
            let traffic =
                state.update_traffic_sample(true, up_total, down_total, mem, active_count);
            return Ok(LiveTrafficPayload {
                core_running: true,
                traffic,
            });
        }
    }

    let fallback = state
        .fresh_cached_traffic(true, Duration::from_secs(10))
        .unwrap_or(TrafficSample {
            up_bytes_per_sec: 0,
            down_bytes_per_sec: 0,
            memory_bytes: 0,
            active_connections: 0,
        });
    Ok(LiveTrafficPayload {
        core_running: running,
        traffic: fallback,
    })
}

#[tauri::command]
pub async fn get_live_monitor(state: State<'_, AppState>) -> Result<LiveMonitorPayload, String> {
    let snap = state
        .collect_live_monitor_snapshot(Some(Duration::from_millis(450)))
        .await;
    let logs = state
        .logs
        .lock()
        .map(|l| l.snapshot())
        .unwrap_or_default();
    let group_states = state.query_live_group_states().await;

    Ok(LiveMonitorPayload {
        core_running: snap.core_running,
        traffic: snap.traffic,
        connections: snap.connections,
        logs,
        app_proxy_status: snap.app_proxy_status,
        local_direct_bytes: snap.local_direct_bytes,
        local_reject_count: snap.local_reject_count,
        group_states,
    })
}

#[tauri::command]
pub fn list_groups(state: State<'_, AppState>) -> Result<Vec<OutboundGroup>, String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_string())?;
    store.list_groups().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn save_group(
    app: AppHandle,
    state: State<'_, AppState>,
    mut group: OutboundGroup,
) -> Result<GroupMutationResult, String> {
    group.name = group.name.trim().to_string();
    if group.name.is_empty() {
        return Err("Group name cannot be empty".to_string());
    }
    if group.id.trim().is_empty() {
        group.id = format!("grp-{}", uuid::Uuid::new_v4().simple());
    }
    group.members = group
        .members
        .into_iter()
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty())
        .collect();
    if group.members.is_empty() {
        return Err("Group must contain at least one member node".to_string());
    }

    let groups = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store.upsert_group(&group).map_err(|e| e.to_string())?;
        store.list_groups().map_err(|e| e.to_string())?
    };
    state.fallback_watchdog.clear_group(&group.id);
    if state.is_core_running() {
        state.reload_core_if_running_async().await?;
    }
    let compiled = state.compile_current()?;
    state.push_log(
        "INFO",
        format!(
            "group: saved [{}] ({:?}, {} member(s))",
            group.name,
            group.kind,
            group.members.len()
        ),
    );
    notify_sync(&app);
    Ok(GroupMutationResult { groups, compiled })
}

#[tauri::command]
pub async fn delete_group(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<GroupMutationResult, String> {
    let clean_id = id.trim().to_string();
    let target_ref = format!("group:{}", clean_id);
    let groups = {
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
        store.delete_group(&clean_id).map_err(|e| e.to_string())?;
        if was_main {
            if let Ok(mut settings) = store.load_settings() {
                let nodes = store.list_nodes().unwrap_or_default();
                settings.main_node_id =
                    pick_fallback_main_node_id(&nodes, state.xray_manager.is_installed());
                let _ = store.save_settings(&settings);
            }
        }
        store.list_groups().map_err(|e| e.to_string())?
    };
    state.fallback_watchdog.clear_group(&clean_id);
    if state.is_core_running() {
        state.reload_core_if_running_async().await?;
    }
    let compiled = state.compile_current()?;
    state.push_log("INFO", format!("group: deleted [{}]", clean_id));
    notify_sync(&app);
    Ok(GroupMutationResult { groups, compiled })
}

#[tauri::command]
pub async fn select_group_member(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: String,
    member: String,
) -> Result<SelectGroupMemberResult, String> {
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
    if !state.is_core_running() {
        return Err("Proxy core is not running".to_string());
    }
    let tag = group_outbound_tag(&group_id);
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
    state.push_log(
        "INFO",
        format!("group: selected [{}] -> {} (0ms hot-switch)", tag, member),
    );
    notify_sync(&app);
    Ok(SelectGroupMemberResult {
        group_id,
        outbound_tag: tag,
        selected: member,
    })
}

#[tauri::command]
pub async fn probe_group_now(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: String,
) -> Result<Vec<LiveGroupStatus>, String> {
    if !state.is_core_running() {
        return Ok(state.query_live_group_states().await);
    }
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
    if let Some(group) = group_opt {
        if let Ok(client) = state.control_client(control_port) {
            if let Some(ev) = state
                .fallback_watchdog
                .probe_group_now(&client, &group, &test_url, strip_handshake)
                .await
            {
                let verb = if ev.is_failback { "failback" } else { "failover" };
                let delay_str = ev
                    .delay_ms
                    .map(|ms| format!(" ({}ms)", ms))
                    .unwrap_or_default();
                state.push_log(
                    "INFO",
                    format!(
                        "{}: manual probe switched group [{}] {} -> {}{}",
                        verb, ev.group_name, ev.from_member, ev.to_member, delay_str
                    ),
                );
            }
        }
    }
    notify_sync(&app);
    Ok(state.query_live_group_states().await)
}

#[tauri::command]
pub async fn get_connection_history(
    state: State<'_, AppState>,
    query: String,
    page: usize,
    page_size: usize,
    sort_by: Option<String>,
) -> Result<ConnectionHistoryPage, String> {
    state.sync_closed_app_proxy_connections().await;
    state.flush_pending_history();
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_string())?;
    let safe_page = page.max(1);
    let safe_size = page_size.clamp(10, 200);
    let (items, total) = store
        .query_connection_history_sorted(&query, safe_page, safe_size, sort_by.as_deref())
        .map_err(|e| e.to_string())?;
    Ok(ConnectionHistoryPage {
        items,
        total,
        page: safe_page,
        page_size: safe_size,
    })
}

#[tauri::command]
pub async fn get_platform_traffic(
    state: State<'_, AppState>,
    range: String,
) -> Result<PlatformTrafficPayload, String> {
    let since_iso: Option<String> = match range.as_str() {
        "today" => {
            let now_local = chrono::Local::now();
            now_local
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .and_then(|dt| dt.and_local_timezone(chrono::Local).single())
                .map(|dt| dt.with_timezone(&chrono::Utc).to_rfc3339())
        }
        "7d" => Some((chrono::Utc::now() - chrono::Duration::days(7)).to_rfc3339()),
        "30d" => Some((chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339()),
        _ => None,
    };

    state.sync_closed_app_proxy_connections().await;
    state.flush_pending_history();
    let stored = {
        let store = state
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        store
            .query_platform_traffic(since_iso.as_deref())
            .map_err(|e| e.to_string())?
    };

    let active_conns = state
        .conn_tracker
        .lock()
        .map(|t| t.snapshot_active())
        .unwrap_or_default();

    let mut merged: HashMap<String, PlatformTrafficStat> = stored
        .into_iter()
        .map(|s| (s.platform.clone(), s))
        .collect();

    for conn in active_conns {
        let host = extract_host(&conn.destination);
        let platform = classify_platform(&host, &conn.process);
        let entry = merged
            .entry(platform.clone())
            .or_insert_with(|| PlatformTrafficStat {
                platform,
                upload_bytes: 0,
                download_bytes: 0,
                total_bytes: 0,
                connection_count: 0,
                active_count: 0,
                top_domains: Vec::new(),
            });
        entry.upload_bytes += conn.upload_bytes;
        entry.download_bytes += conn.download_bytes;
        entry.total_bytes += conn.upload_bytes + conn.download_bytes;
        entry.connection_count += 1;
        entry.active_count += 1;
        if !host.is_empty() && entry.top_domains.len() < 3 && !entry.top_domains.contains(&host) {
            entry.top_domains.push(host);
        }
    }

    let mut items: Vec<PlatformTrafficStat> = merged.into_values().collect();
    items.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.connection_count.cmp(&a.connection_count))
            .then_with(|| a.platform.cmp(&b.platform))
    });

    let total_upload = items.iter().map(|i| i.upload_bytes).sum();
    let total_download = items.iter().map(|i| i.download_bytes).sum();
    let total_connections = items.iter().map(|i| i.connection_count).sum();

    Ok(PlatformTrafficPayload {
        items,
        total_upload,
        total_download,
        total_connections,
    })
}

#[tauri::command]
pub fn clear_connection_history(state: State<'_, AppState>) -> Result<(), String> {
    let store = state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_string())?;
    store
        .clear_connection_history()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn close_connection(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let control_port = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.load_settings().ok())
        .map(|s| s.control_port)
        .unwrap_or(9090);
    let client = state
        .control_client(control_port)
        .map_err(|e| e.to_string())?;
    client.close_connection(&id).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn close_all_connections(state: State<'_, AppState>) -> Result<(), String> {
    let control_port = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.load_settings().ok())
        .map(|s| s.control_port)
        .unwrap_or(9090);
    let client = state
        .control_client(control_port)
        .map_err(|e| e.to_string())?;
    client
        .close_all_connections()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn open_logs_dir(state: State<'_, AppState>) -> Result<String, String> {
    let dir = state.paths.logs_dir.clone();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dir_str = dir.to_string_lossy().to_string();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        std::process::Command::new("explorer")
            .arg(&dir)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(&dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(dir_str)
}

#[tauri::command]
pub fn clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    if let Ok(mut guard) = state.logs.lock() {
        guard.clear();
    }
    Ok(())
}

#[tauri::command]
pub async fn restore_netguard_now(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreInfo, String> {
    if state.current_capture_mode() != CaptureMode::Off {
        let _ = state.apply_capture_mode(CaptureMode::Off).await;
    }
    state.disarm_system_proxy().map_err(|e| e.to_string())?;
    if let Ok(store) = state.store.lock() {
        if let Ok(mut settings) = store.load_settings() {
            settings.system_proxy_enabled = false;
            settings.app_proxy_enabled = false;
            settings.tun_enabled = false;
            let _ = store.save_settings(&settings);
        }
    }
    tray::update_tray_icon_state(&app, false, false);
    state.push_log(
        "INFO",
        "netguard: manual network recovery disabled system proxy and active capture",
    );
    notify_sync(&app);
    Ok(state.build_core_info())
}

#[tauri::command]
pub fn hide_to_tray(app: AppHandle) -> Result<(), String> {
    tray::hide_main_window(&app);
    Ok(())
}

#[tauri::command]
pub fn show_main_window(app: AppHandle) -> Result<(), String> {
    tray::show_main_window(&app);
    Ok(())
}

#[tauri::command]
pub fn hide_tray_popup(app: AppHandle) -> Result<(), String> {
    tray::hide_tray_popup(&app);
    Ok(())
}

#[tauri::command]
pub fn quit_app(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.shutdown_cleanly();
    app.exit(0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_import_auto_starts_only_on_first_import_when_eligible() {
        assert_eq!(
            decide_post_import_core_action(false, 3, true, false, true),
            PostImportCoreAction::AutoStart
        );
        // Auto-start disabled in settings -> stay stopped
        assert_eq!(
            decide_post_import_core_action(false, 3, false, false, true),
            PostImportCoreAction::None
        );
        // Core not installed -> stay stopped
        assert_eq!(
            decide_post_import_core_action(false, 3, true, false, false),
            PostImportCoreAction::None
        );
        // Empty import -> no action
        assert_eq!(
            decide_post_import_core_action(false, 0, true, false, true),
            PostImportCoreAction::None
        );
        assert_eq!(
            decide_post_import_core_action(true, 0, true, true, true),
            PostImportCoreAction::None
        );
    }

    #[test]
    fn post_import_reloads_when_core_already_running() {
        assert_eq!(
            decide_post_import_core_action(true, 2, true, true, true),
            PostImportCoreAction::Reload
        );
        assert_eq!(
            decide_post_import_core_action(false, 1, true, true, true),
            PostImportCoreAction::Reload
        );
        // Subsequent import while core is stopped does not force-start
        assert_eq!(
            decide_post_import_core_action(true, 2, true, false, true),
            PostImportCoreAction::None
        );
    }

    #[test]
    fn open_external_url_rejects_command_injection_and_untrusted_urls() {
        assert_eq!(
            validate_external_url(" https://github.com/Nexusyyan/bypax/releases/tag/v0.3.13 "),
            Ok("https://github.com/Nexusyyan/bypax/releases/tag/v0.3.13")
        );
        for bad in [
            "https://github.com/Nexusyyan/bypax/releases&calc.exe",
            "https://github.com/Nexusyyan/bypax/releases|cmd.exe",
            "https://github.com/Nexusyyan/bypax/releases^&calc",
            "https://github.com/Nexusyyan/bypax/releases/%TEMP%",
            "https://github.com/Nexusyyan/bypax/releases\"&calc",
            "https://github.com/Nexusyyan/bypax/releases'&calc",
            "https://github.com/Nexusyyan/bypax/releases\r\ncalc",
            "https://github.com/Nexusyyan/bypax/releases calc",
            "https://user@github.com/Nexusyyan/bypax/releases",
            "https://github.com/Nexusyyan/bypax/../other",
            "https://evil.example/Nexusyyan/bypax/releases",
        ] {
            let err = open_external_url(bad.to_string())
                .expect_err(&format!("must reject malicious url: {bad:?}"));
            assert!(err.contains("untrusted"), "unexpected err for {bad:?}: {err}");
        }
    }
}
