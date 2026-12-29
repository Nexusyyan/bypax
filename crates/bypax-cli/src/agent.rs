use crate::error::{AppError, AppResult, AuditSource};
use crate::service_cmd::query_os_service_status;
use anyhow::{anyhow, bail, Result};
use bypax_appproxy::{AppRuleTestQuery, ProcessTracker, RuleEngine, SnapshotProcessTracker};
use bypax_core::compiler::build_app_proxy_target_bindings_with_groups;
use bypax_core::core_manager::CoreManager;
use bypax_core::exit_ip::ExitIpProbeConfig;
use bypax_core::logging::{
    emit_audit_event, read_jsonl_log_lines, redact_sensitive_text, JSONL_LOG_PREFIX,
};
use bypax_core::model::{AppProxyRule, CaptureMode, NodeIR, RouteMode};
use bypax_core::netguard::NetGuard;
use bypax_core::route_eval::evaluate_route_target_full;
use bypax_core::rule_cache::RuleCache;
use bypax_core::storage::{redact_settings_for_cli, DataPaths, Store};
use bypax_core::tester::{batch_real_delay_ext, BatchTestOptions};
use bypax_core::updater::{fetch_text_via_channels, is_safe_release_url, RELEASES_PAGE_URL};
use bypax_core::xray_manager::XrayManager;
use bypax_ipc::{
    load_ipc_token, profile_ctl_endpoint, profile_svc_endpoint, send_ctl_request,
    send_service_request, AppProxyRuleWire, CtlEnvelope, CtlRequest, CtlResponse, DriverProbeDto,
    ProcessInfoDto, ServiceCommand, ServiceEnvelope, ServiceResponse,
};
use bypax_windivert::probe_windivert;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zip::write::SimpleFileOptions;

const CTL_NORMAL_TIMEOUT: Duration = Duration::from_secs(6);
const CTL_LONG_TIMEOUT: Duration = Duration::from_secs(60);
const SVC_TIMEOUT: Duration = Duration::from_secs(3);

/// Unified control client shared by `bypax-cli ctl`, `bypax-cli mcp`, `doctor`, and `ps`.
///
/// - **Live Mode**: communicates with the running non-elevated Bypax GUI over Plane 2
///   (`\\.\pipe\bypax-ctl-v1` / `<runtime_dir>/bypax-ctl.sock`), guaranteeing 0ms hot-switches
///   and immediate `bypax-state-sync` UI refreshes.
/// - **Offline Fallback**: when Plane 2 is unreachable (GUI closed), transparently reads/writes
///   SQLite WAL (`bypax.db` with `busy_timeout = 5000`) and talks directly to Plane 1
///   `bypax-service` IPC where available.
pub struct AgentClient {
    ctl_endpoint: String,
    svc_endpoint: String,
    paths: DataPaths,
    isolated_profile: bool,
    remote_url: Option<String>,
    remote_token: Option<String>,
}

impl AgentClient {
    pub fn new(
        ctl_endpoint: Option<String>,
        svc_endpoint: Option<String>,
        profile_override: Option<PathBuf>,
    ) -> Result<Self> {
        let (paths, isolated_profile) = DataPaths::resolve_with_profile(profile_override)?;
        let ctl_ep = ctl_endpoint
            .unwrap_or_else(|| profile_ctl_endpoint(&paths.runtime_dir, isolated_profile));
        let svc_ep = svc_endpoint
            .unwrap_or_else(|| profile_svc_endpoint(&paths.runtime_dir, isolated_profile));
        Ok(Self {
            ctl_endpoint: ctl_ep,
            svc_endpoint: svc_ep,
            paths,
            isolated_profile,
            remote_url: None,
            remote_token: None,
        })
    }

    pub fn paths(&self) -> &DataPaths {
        &self.paths
    }

    pub fn with_remote(
        mut self,
        remote_url: Option<String>,
        remote_token: Option<String>,
    ) -> Self {
        self.remote_url = remote_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        self.remote_token = remote_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        self
    }

    fn open_store(&self) -> Result<Store> {
        Store::open(&self.paths.db_path)
    }

    async fn try_ctl(&self, req: &CtlRequest) -> Option<CtlResponse> {
        let timeout = match req {
            CtlRequest::TestLatency { .. } | CtlRequest::RefreshSubscriptions { .. } => {
                CTL_LONG_TIMEOUT
            }
            _ => CTL_NORMAL_TIMEOUT,
        };
        let env = CtlEnvelope {
            id: format!("cli-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
            request: req.clone(),
        };
        send_ctl_request(&self.ctl_endpoint, &env, timeout)
            .await
            .ok()
    }

    async fn try_service(&self, cmd: ServiceCommand) -> Option<ServiceResponse> {
        let token = load_ipc_token(Some(&self.paths.runtime_dir)).unwrap_or_default();
        let env = ServiceEnvelope {
            id: format!("cli-svc-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
            session_token: token,
            command: cmd,
        };
        send_service_request(&self.svc_endpoint, &env, SVC_TIMEOUT)
            .await
            .ok()
    }

    /// Dispatches a `CtlRequest` via remote HTTP (`--remote`), Plane 2 (Live Mode),
    /// or SQLite WAL + Plane 1 `bypax-service` (Offline Mode) if the GUI/daemon is closed.
    pub async fn execute(&self, req: CtlRequest) -> Result<Value> {
        if let Some(ref base_url) = self.remote_url {
            return self.execute_remote(base_url, req).await;
        }
        if let Some(resp) = self.try_ctl(&req).await {
            if resp.ok {
                return Ok(resp
                    .data
                    .unwrap_or_else(|| json!({ "ok": true, "message": resp.message })));
            }
            bail!("{}", resp.message);
        }

        self.execute_offline(req).await
    }

    /// Executes a `CtlRequest`, returning a machine-readable `AppError` and emitting a
    /// structured `audit` log event whenever a mutation succeeds.
    pub async fn execute_audited(&self, req: CtlRequest, source: AuditSource) -> AppResult {
        let audit_meta = mutation_audit_meta(&req);
        let result = self.execute(req).await.map_err(AppError::from_anyhow)?;
        if let Some((action, object_id)) = audit_meta {
            emit_audit_event(source.as_str(), action, &object_id, "applied");
        }
        Ok(result)
    }

    /// Previews a mutating `CtlRequest` without persisting state or mutating live services.
    pub async fn preview_mutation(&self, req: &CtlRequest) -> AppResult {
        match req {
            CtlRequest::SetMode { mode } => {
                let parsed = parse_route_mode(mode).map_err(AppError::from_anyhow)?;
                Ok(json!({
                    "dry_run": true,
                    "action": "set_mode",
                    "wouldApply": { "routeMode": parsed.as_str() }
                }))
            }
            CtlRequest::ToggleCore { enabled } => Ok(json!({
                "dry_run": true,
                "action": "toggle_core",
                "wouldApply": { "enabled": enabled }
            })),
            CtlRequest::ToggleSystemProxy { enabled } => Ok(json!({
                "dry_run": true,
                "action": "toggle_system_proxy",
                "wouldApply": { "enabled": enabled }
            })),
            CtlRequest::ToggleTun { enabled } => Ok(json!({
                "dry_run": true,
                "action": "toggle_tun",
                "wouldApply": { "enabled": enabled }
            })),
            CtlRequest::SetCaptureMode { mode } => {
                let parsed = CaptureMode::parse(mode).ok_or_else(|| {
                    AppError::new(
                        "INVALID_ARGUMENT",
                        format!("Invalid capture mode '{mode}': expected off, apps, or tun"),
                        "Retry with mode set to 'off', 'apps', or 'tun'.",
                    )
                })?;
                Ok(json!({
                    "dry_run": true,
                    "action": "set_capture_mode",
                    "wouldApply": { "captureMode": parsed.as_str() }
                }))
            }
            CtlRequest::SelectNode { node_id } => {
                let trimmed = node_id.trim();
                if trimmed.is_empty() {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        "node_id cannot be empty",
                        "Call list_nodes / bypax_list_nodes to find a valid node_id.",
                    ));
                }
                let store = self.open_store().map_err(AppError::from_anyhow)?;
                let exists = if let Some(cid) = trimmed.strip_prefix("chain:") {
                    store
                        .list_proxy_chains()
                        .map_err(AppError::from_anyhow)?
                        .iter()
                        .any(|c| c.id == cid)
                } else if let Some(gid) = trimmed.strip_prefix("group:") {
                    store
                        .list_groups()
                        .map_err(AppError::from_anyhow)?
                        .iter()
                        .any(|g| g.id == gid)
                } else {
                    store
                        .list_nodes()
                        .map_err(AppError::from_anyhow)?
                        .iter()
                        .any(|n| n.id == trimmed)
                };
                if !exists {
                    return Err(AppError::new(
                        "NOT_FOUND",
                        format!("Node, chain, or group '{trimmed}' not found"),
                        "Call bypax_list_nodes or list configured groups/chains to find a valid target ID.",
                    ));
                }
                Ok(json!({
                    "dry_run": true,
                    "action": "select_node",
                    "wouldApply": { "mainNodeId": trimmed }
                }))
            }
            CtlRequest::TestLatency { node_ids, kind } => Ok(json!({
                "dry_run": true,
                "action": "test_latency",
                "wouldApply": { "kind": kind, "nodeIds": node_ids }
            })),
            CtlRequest::RefreshSubscriptions { subscription_id } => Ok(json!({
                "dry_run": true,
                "action": "refresh_subscriptions",
                "wouldApply": { "subscriptionId": subscription_id }
            })),
            CtlRequest::AppToggle { enabled } => Ok(json!({
                "dry_run": true,
                "action": "app_toggle",
                "wouldApply": { "enabled": enabled }
            })),
            CtlRequest::AppUpsertRule { rule } => {
                if rule.name.trim().is_empty() {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        "App proxy rule name cannot be empty",
                        "Provide a non-empty rule name.",
                    ));
                }
                Ok(json!({
                    "dry_run": true,
                    "action": "app_upsert_rule",
                    "wouldApply": {
                        "name": rule.name.trim(),
                        "target": if rule.target.trim().is_empty() { "follow" } else { rule.target.trim() },
                        "enabled": rule.enabled
                    }
                }))
            }
            CtlRequest::AppDeleteRule { id } => {
                let trimmed = id.trim();
                if trimmed.is_empty() {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        "Rule id or name cannot be empty",
                        "Call bypax_app_list_rules to find the rule ID or name.",
                    ));
                }
                let store = self.open_store().map_err(AppError::from_anyhow)?;
                let rules = store
                    .list_app_proxy_rules()
                    .map_err(AppError::from_anyhow)?;
                let matched = rules
                    .iter()
                    .find(|r| r.id == trimmed || r.name.eq_ignore_ascii_case(trimmed))
                    .ok_or_else(|| {
                        AppError::new(
                            "NOT_FOUND",
                            format!("App proxy rule '{trimmed}' not found"),
                            "Call bypax_app_list_rules to see existing rules.",
                        )
                    })?;
                Ok(json!({
                    "dry_run": true,
                    "action": "app_delete_rule",
                    "wouldDelete": { "id": matched.id, "name": matched.name }
                }))
            }
            CtlRequest::UpdateDnsConfig { patch } => {
                if patch.is_empty() {
                    return Err(AppError::new(
                        "INVALID_ARGUMENT",
                        "No DNS fields specified to update",
                        "Specify at least one DNS field such as --detour, --remote-dns, --local-dns, --bootstrap-dns, or --fake-ip.",
                    ));
                }
                let mut preview_settings = self
                    .open_store()
                    .map_err(AppError::from_anyhow)?
                    .load_settings()
                    .map_err(AppError::from_anyhow)?;
                preview_settings
                    .apply_dns_updates(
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
                    )
                    .map_err(|msg| {
                        AppError::new(
                            "INVALID_ARGUMENT",
                            msg,
                            "Check the DNS field format and allowed values.",
                        )
                    })?;
                Ok(json!({
                    "dry_run": true,
                    "action": "update_dns_config",
                    "wouldApply": patch,
                    "resultingDns": preview_settings.dns_config_json()
                }))
            }
            _ => Ok(json!({
                "dry_run": true,
                "action": "mutation",
                "note": "No changes written during dry_run preview"
            })),
        }
    }

    /// Reads the most recent structured daily JSONL log lines (`<profile>/logs/app.jsonl*`).
    pub async fn tail_logs(&self, lines: usize, min_level: Option<String>) -> AppResult {
        let cap = lines.clamp(1, 500);
        let parsed = read_jsonl_log_lines(&self.paths.logs_dir, cap, min_level.as_deref());
        Ok(json!({
            "logDir": self.paths.logs_dir.to_string_lossy(),
            "total": parsed.len(),
            "lines": parsed
        }))
    }

    /// Creates a redacted offline diagnostic ZIP archive containing logs, redacted settings,
    /// `doctor`, `status`, and version metadata.
    pub async fn create_debug_bundle(&self, out_path: &Path, source: AuditSource) -> AppResult {
        if out_path.as_os_str().is_empty() {
            return Err(AppError::new(
                "INVALID_ARGUMENT",
                "output path for debug-bundle cannot be empty",
                "Pass a destination file path via --out <path.zip>.",
            ));
        }
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                AppError::new(
                    "PERMISSION_DENIED",
                    format!("cannot create parent directory {}: {e}", parent.display()),
                    "Choose a writable destination path via --out <path.zip>.",
                )
            })?;
        }

        let doctor = self
            .execute(CtlRequest::Doctor)
            .await
            .unwrap_or_else(|e| json!({ "error": e.to_string() }));
        let status = self
            .execute(CtlRequest::Status)
            .await
            .unwrap_or_else(|e| json!({ "error": e.to_string() }));
        let settings_redacted = self
            .open_store()
            .and_then(|s| s.load_settings())
            .map(|s| serde_json::to_value(redact_settings_for_cli(&s)).unwrap_or_else(|_| json!({})))
            .unwrap_or_else(|e| json!({ "error": e.to_string() }));

        let file = std::fs::File::create(out_path).map_err(|e| {
            AppError::new(
                "PERMISSION_DENIED",
                format!("cannot create debug bundle {}: {e}", out_path.display()),
                "Choose a writable destination path via --out <path.zip>.",
            )
        })?;
        let mut zip = zip::ZipWriter::new(file);
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let mut included = Vec::new();

        let write_entry = |zip: &mut zip::ZipWriter<std::fs::File>,
                           included: &mut Vec<String>,
                           name: &str,
                           body: &str|
         -> Result<(), AppError> {
            zip.start_file(name, opts).map_err(|e| {
                AppError::new("INTERNAL_ERROR", e.to_string(), "Retry writing to a temp path.")
            })?;
            let redacted = redact_sensitive_text(body);
            zip.write_all(redacted.as_bytes()).map_err(|e| {
                AppError::new("INTERNAL_ERROR", e.to_string(), "Retry writing to a temp path.")
            })?;
            included.push(name.to_string());
            Ok(())
        };

        let doctor_str = serde_json::to_string_pretty(&doctor).unwrap_or_else(|_| "{}".to_string());
        write_entry(&mut zip, &mut included, "doctor.json", &doctor_str)?;

        let status_str = serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string());
        write_entry(&mut zip, &mut included, "status.json", &status_str)?;

        let settings_str =
            serde_json::to_string_pretty(&settings_redacted).unwrap_or_else(|_| "{}".to_string());
        write_entry(&mut zip, &mut included, "settings-redacted.json", &settings_str)?;

        let mut log_files: Vec<PathBuf> = std::fs::read_dir(&self.paths.logs_dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_file()
                            && p.file_name().and_then(|n| n.to_str()).is_some_and(|name| {
                                name.starts_with(JSONL_LOG_PREFIX) || name.ends_with(".log")
                            })
                    })
                    .collect()
            })
            .unwrap_or_default();
        log_files.sort();
        for log_path in log_files.into_iter().rev().take(14) {
            if let (Some(fname), Ok(raw)) = (
                log_path.file_name().and_then(|n| n.to_str()),
                std::fs::read_to_string(&log_path),
            ) {
                write_entry(&mut zip, &mut included, &format!("logs/{fname}"), &raw)?;
            }
        }

        let manifest = json!({
            "app": "bypax",
            "version": env!("CARGO_PKG_VERSION"),
            "platform": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "createdAt": chrono::Utc::now().to_rfc3339(),
            "isolatedProfile": self.isolated_profile,
            "filesIncluded": included,
        });
        let manifest_str =
            serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".to_string());
        write_entry(&mut zip, &mut included, "manifest.json", &manifest_str)?;

        zip.finish().map_err(|e| {
            AppError::new("INTERNAL_ERROR", e.to_string(), "Retry creating debug bundle.")
        })?;

        let bytes_written = std::fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
        emit_audit_event(
            source.as_str(),
            "debug_bundle",
            &out_path.to_string_lossy(),
            &format!("files={}", included.len()),
        );
        Ok(json!({
            "outPath": out_path.to_string_lossy(),
            "filesIncluded": included,
            "bytesWritten": bytes_written
        }))
    }

    async fn execute_remote(&self, base_url: &str, req: CtlRequest) -> Result<Value> {
        let (rpc_cmd, payload): (&str, Value) = match req {
            CtlRequest::Status | CtlRequest::Doctor | CtlRequest::GatewayStatus => {
                ("get_gateway_status", json!({}))
            }
            CtlRequest::ToggleCore { enabled } => (
                if enabled { "start_core" } else { "stop_core" },
                json!({}),
            ),
            CtlRequest::ReloadGateway => ("start_core", json!({})),
            CtlRequest::SyncGeo => ("sync_geo_and_rulesets", json!({})),
            CtlRequest::SetMode { mode } => ("set_route_mode", json!({ "mode": mode })),
            CtlRequest::SelectNode { node_id } => ("select_main_node", json!({ "id": node_id })),
            CtlRequest::TestLatency { node_ids, .. } => {
                ("run_batch_real_delay", json!({ "nodeIds": node_ids }))
            }
            CtlRequest::ImportNodes {
                payload,
                group_name,
            } => (
                "import_nodes",
                json!({ "payload": payload, "groupName": group_name.unwrap_or_else(|| "Manual".to_string()) }),
            ),
            CtlRequest::DeleteNode { id } => ("delete_node", json!({ "id": id })),
            CtlRequest::ListGroups => ("list_groups", json!({})),
            CtlRequest::UpsertGroup { group } => ("save_group", json!({ "group": group })),
            CtlRequest::DeleteGroup { id } => ("delete_group", json!({ "id": id })),
            CtlRequest::SelectGroupMember { group_id, member } => (
                "select_group_member",
                json!({ "groupId": group_id, "member": member }),
            ),
            CtlRequest::ProbeGroupNow { group_id } => (
                "probe_group_now",
                json!({ "groupId": group_id }),
            ),
            CtlRequest::GetDnsConfig => ("get_dns_config", json!({})),
            CtlRequest::UpdateDnsConfig { patch } => {
                ("update_dns_config", serde_json::to_value(patch)?)
            }
            CtlRequest::RefreshSubscriptions { subscription_id } => (
                "refresh_subscriptions",
                json!({ "subscriptionId": subscription_id }),
            ),
            CtlRequest::UpsertPort { port } => ("save_inbound_port", json!({ "port": port })),
            CtlRequest::DeletePort { id } => ("delete_inbound_port", json!({ "id": id })),
            CtlRequest::ExportSubscriptionUrl { host, format } => (
                "export_subscription_url",
                json!({ "host": host, "format": format }),
            ),
            CtlRequest::TestRoute {
                input,
                process_name,
            } => (
                "test_route_target",
                json!({ "input": input, "processName": process_name }),
            ),
            CtlRequest::ListConnections { .. } | CtlRequest::GetLogs { .. } => {
                ("get_live_monitor", json!({}))
            }
            CtlRequest::ListNodes { .. }
            | CtlRequest::ListRouteRules
            | CtlRequest::ListPorts => ("get_bootstrap_state", json!({})),
            other => {
                bail!("Remote HTTP router does not support desktop-only request: {:?}", other);
            }
        };

        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(CTL_LONG_TIMEOUT)
            .build()?;
        let mut builder = http
            .post(format!("{}/api/rpc/{}", base_url, rpc_cmd))
            .json(&payload);
        if let Some(ref tok) = self.remote_token {
            builder = builder.header(reqwest::header::AUTHORIZATION, format!("Bearer {}", tok));
        }
        let resp = builder.send().await?;
        let status = resp.status();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !status.is_success() {
            let err = val
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("remote RPC error");
            bail!("HTTP {}: {}", status.as_u16(), err);
        }
        Ok(val)
    }

    async fn execute_offline(&self, req: CtlRequest) -> Result<Value> {
        match req {
            CtlRequest::Status => self.offline_status().await,
            CtlRequest::ToggleCore { enabled } => self.offline_toggle_core(enabled).await,
            CtlRequest::SetMode { mode } => self.offline_set_mode(&mode),
            CtlRequest::ToggleSystemProxy { enabled } => self.offline_toggle_system_proxy(enabled),
            CtlRequest::ToggleTun { enabled } => self.offline_toggle_tun(enabled).await,
            CtlRequest::SetCaptureMode { mode } => self.offline_set_capture_mode(&mode).await,
            CtlRequest::ListNodes {
                group,
                region,
                query,
            } => self.offline_list_nodes(group, region, query),
            CtlRequest::SelectNode { node_id } => self.offline_select_node(&node_id),
            CtlRequest::TestLatency { node_ids, kind } => {
                self.offline_test_latency(node_ids, &kind).await
            }
            CtlRequest::RefreshSubscriptions { subscription_id } => {
                self.offline_refresh_subscriptions(subscription_id).await
            }
            CtlRequest::ListRouteRules => self.offline_list_route_rules(),
            CtlRequest::TestRoute {
                input,
                process_name,
            } => self.offline_test_route(&input, process_name),
            CtlRequest::ListConnections { source, query } => {
                self.offline_list_connections(source, query).await
            }
            CtlRequest::GetLogs { level, limit } => self.offline_get_logs(level, limit),
            CtlRequest::Doctor => self.offline_doctor().await,
            CtlRequest::AppToggle { enabled } => self.offline_app_toggle(enabled).await,
            CtlRequest::AppListRules => self.offline_app_list_rules(),
            CtlRequest::AppUpsertRule { rule } => self.offline_app_upsert_rule(rule),
            CtlRequest::AppDeleteRule { id } => self.offline_app_delete_rule(&id),
            CtlRequest::AppTestRule {
                process_name,
                exe_path,
                host,
                dst_ip,
                dst_port,
                protocol,
            } => self.offline_app_test_rule(
                process_name,
                exe_path,
                host,
                dst_ip,
                dst_port,
                protocol,
            ),
            CtlRequest::ListProcesses { filter } => self.offline_list_processes(filter).await,
            CtlRequest::ImportNodes {
                payload,
                group_name,
            } => {
                let summary =
                    bypax_core::parser::parse_payload(&payload, group_name.as_deref().unwrap_or("Manual"))?;
                if !summary.nodes.is_empty() {
                    let mut store = self.open_store()?;
                    store.upsert_nodes(&summary.nodes)?;
                }
                Ok(serde_json::to_value(summary)?)
            }
            CtlRequest::DeleteNode { id } => {
                let removed = self.open_store()?.delete_node(&id)?;
                Ok(json!({ "controlMode": "offline", "deleted": removed, "id": id }))
            }
            CtlRequest::ListGroups => {
                let groups = self.open_store()?.list_groups()?;
                Ok(json!({ "controlMode": "offline", "groups": groups }))
            }
            CtlRequest::UpsertGroup { group } => {
                let parsed: bypax_core::model::OutboundGroup = serde_json::from_value(group)?;
                self.open_store()?.upsert_group(&parsed)?;
                Ok(json!({ "controlMode": "offline", "group": parsed }))
            }
            CtlRequest::DeleteGroup { id } => {
                let removed = self.open_store()?.delete_group(&id)?;
                Ok(json!({ "controlMode": "offline", "deleted": removed, "id": id }))
            }
            CtlRequest::GetDnsConfig => {
                let settings = self.open_store()?.load_settings()?;
                let mut val = settings.dns_config_json();
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("controlMode".to_string(), json!("offline"));
                }
                Ok(val)
            }
            CtlRequest::UpdateDnsConfig { patch } => {
                if patch.is_empty() {
                    bail!("No DNS fields specified to update");
                }
                let store = self.open_store()?;
                let mut settings = store.load_settings()?;
                settings
                    .apply_dns_updates(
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
                    )
                    .map_err(|e| anyhow!(e))?;
                store.save_settings(&settings)?;
                let mut val = settings.dns_config_json();
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("controlMode".to_string(), json!("offline"));
                    obj.insert("persisted".to_string(), json!(true));
                }
                Ok(val)
            }
            CtlRequest::ListPorts => {
                let ports = self.open_store()?.list_inbound_ports()?;
                Ok(json!({ "controlMode": "offline", "ports": ports }))
            }
            CtlRequest::UpsertPort { port } => {
                let parsed: bypax_core::model::InboundPort = serde_json::from_value(port)?;
                self.open_store()?.upsert_inbound_port(&parsed)?;
                Ok(json!({ "controlMode": "offline", "port": parsed }))
            }
            CtlRequest::DeletePort { id } => {
                let removed = self.open_store()?.delete_inbound_port(&id)?;
                Ok(json!({ "controlMode": "offline", "deleted": removed, "id": id }))
            }
            CtlRequest::SelectGroupMember { .. }
            | CtlRequest::ProbeGroupNow { .. }
            | CtlRequest::GatewayStatus
            | CtlRequest::ReloadGateway
            | CtlRequest::SyncGeo
            | CtlRequest::ExportSubscriptionUrl { .. } => {
                bail!("Live daemon connection required: start bypax-routerd or pass --remote <url> --token <token>")
            }
        }
    }

    async fn offline_status(&self) -> Result<Value> {
        let store = self.open_store()?;
        let raw_settings = store.load_settings()?;
        let settings = redact_settings_for_cli(&raw_settings);
        let nodes = store.list_nodes()?;
        let rules = store.list_rules()?;
        let app_rules = store.list_app_proxy_rules()?;

        let core_mgr = CoreManager::new(self.paths.core_dir.clone());
        let xray_mgr = XrayManager::new(self.paths.core_dir.clone());
        let netguard = NetGuard::new(&self.paths.runtime_dir);
        let os_service = query_os_service_status();

        let svc_ping = self.try_service(ServiceCommand::Ping).await;
        let svc_connected = svc_ping.as_ref().map(|r| r.ok).unwrap_or(false);
        let core_status = if svc_connected {
            self.try_service(ServiceCommand::CoreStatus)
                .await
                .and_then(|r| r.core_status)
        } else {
            None
        };
        let app_status = if svc_connected {
            self.try_service(ServiceCommand::AppProxyStatus)
                .await
                .and_then(|r| r.app_proxy_status)
        } else {
            None
        };

        let capture_mode = if settings.tun_enabled {
            "tun"
        } else if settings.app_proxy_enabled {
            "apps"
        } else {
            "off"
        };

        let last_error = read_jsonl_log_lines(&self.paths.logs_dir, 1, Some("ERROR"))
            .into_iter()
            .last()
            .and_then(|v| {
                v.get("fields")
                    .and_then(|f| f.get("message"))
                    .and_then(Value::as_str)
                    .or_else(|| v.get("raw").and_then(Value::as_str))
                    .map(str::to_string)
            });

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
            "mainWindowCreated": false,
            "mainWindowVisible": false,
            "trayPopupVisible": false,
        });
        let tray_state = json!({
            "available": false,
            "takeoverActive": netguard.is_armed(),
        });

        let mut payload = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "profile": self.paths.root_dir.to_string_lossy(),
            "isolatedProfile": self.isolated_profile,
            "logDir": self.paths.logs_dir.to_string_lossy(),
            "controlMode": "offline",
            "appVersion": env!("CARGO_PKG_VERSION"),
            "platform": std::env::consts::OS,
            "portableMode": self.paths.portable_mode,
            "dataDir": self.paths.root_dir.to_string_lossy(),
            "routeMode": settings.route_mode.as_str(),
            "captureMode": capture_mode,
            "mainNodeId": settings.main_node_id,
            "mixedPort": settings.mixed_port,
            "controlPort": settings.control_port,
            "systemProxyEnabled": settings.system_proxy_enabled,
            "netguardArmed": netguard.is_armed(),
            "appProxyEnabled": settings.app_proxy_enabled,
            "tunEnabled": settings.tun_enabled,
            "coreInstalled": core_mgr.is_installed(),
            "coreVersion": core_mgr.detect_version(),
            "coreRunning": core_status.as_ref().map(|c| c.running).unwrap_or(false),
            "xraySidecarInstalled": xray_mgr.is_installed(),
            "xraySidecarVersion": xray_mgr.detect_version(),
            "xraySidecarRunning": false,
            "appProxyRunning": app_status.as_ref().map(|a| a.running).unwrap_or(false),
            "serviceMode": settings.service_mode,
            "serviceInstalled": os_service.installed,
            "serviceRunning": os_service.running,
            "serviceConnected": svc_connected,
            "nodeCount": nodes.len(),
            "routeRuleCount": rules.len(),
            "appRuleCount": app_rules.len(),
            "enabledAppRuleCount": app_rules.iter().filter(|r| r.enabled).count(),
        });
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("configSummary".to_string(), config_summary);
            obj.insert("windowState".to_string(), window_state);
            obj.insert("trayState".to_string(), tray_state);
            obj.insert("lastError".to_string(), json!(last_error));
        }
        Ok(payload)
    }

    async fn offline_toggle_core(&self, enabled: bool) -> Result<Value> {
        if !enabled {
            if let Some(resp) = self.try_service(ServiceCommand::StopCore).await {
                if resp.ok {
                    return Ok(json!({
                        "ok": true,
                        "controlMode": "offline",
                        "coreRunning": false,
                        "message": resp.message
                    }));
                }
            }
            return Ok(json!({
                "ok": true,
                "controlMode": "offline",
                "coreRunning": false,
                "message": "GUI is closed and no proxy core was running"
            }));
        }

        bail!(
            "GUI_NOT_RUNNING: Bypax GUI must be open to start the proxy core. \
             Launch Bypax first so proxy lifecycle stays bound to the GUI."
        );
    }

    fn offline_set_mode(&self, mode_raw: &str) -> Result<Value> {
        let mode = parse_route_mode(mode_raw)?;
        let store = self.open_store()?;
        let mut settings = store.load_settings()?;
        settings.route_mode = mode;
        store.save_settings(&settings)?;
        Ok(json!({
            "ok": true,
            "controlMode": "offline",
            "routeMode": mode.as_str(),
            "persisted": true
        }))
    }

    fn offline_toggle_system_proxy(&self, enabled: bool) -> Result<Value> {
        if enabled {
            bail!(
                "GUI_NOT_RUNNING: Refusing to enable OS system proxy while Bypax GUI is closed \
                 because the local proxy core is not running. Launch Bypax first."
            );
        }
        let guard = NetGuard::new(&self.paths.runtime_dir);
        guard.disable_system_proxy()?;
        let store = self.open_store()?;
        let mut settings = store.load_settings()?;
        settings.system_proxy_enabled = false;
        store.save_settings(&settings)?;
        Ok(json!({
            "ok": true,
            "controlMode": "offline",
            "systemProxyEnabled": false,
            "mixedPort": settings.mixed_port,
            "netguardArmed": guard.is_armed()
        }))
    }

    async fn offline_toggle_tun(&self, enabled: bool) -> Result<Value> {
        let target_mode = if enabled { "tun" } else { "off" };
        self.offline_set_capture_mode(target_mode).await
    }

    async fn offline_app_toggle(&self, enabled: bool) -> Result<Value> {
        let target_mode = if enabled { "apps" } else { "off" };
        self.offline_set_capture_mode(target_mode).await
    }

    async fn offline_set_capture_mode(&self, raw: &str) -> Result<Value> {
        let mode = CaptureMode::parse(raw)
            .ok_or_else(|| anyhow!("Invalid capture mode '{raw}': expected off, apps, or tun"))?;
        if mode != CaptureMode::Off {
            bail!(
                "GUI_NOT_RUNNING: Launch Bypax GUI to activate {} capture. \
                 Live proxy and per-app capture are strictly bound to the GUI lifecycle.",
                mode.as_str()
            );
        }
        let store = self.open_store()?;
        let mut settings = store.load_settings()?;
        settings.app_proxy_enabled = false;
        settings.tun_enabled = false;
        store.save_settings(&settings)?;

        let mut service_synced = false;
        if let Some(r) = self.try_service(ServiceCommand::StopAppProxy).await {
            service_synced |= r.ok;
        }
        if let Some(r) = self.try_service(ServiceCommand::StopCore).await {
            service_synced |= r.ok;
        }

        Ok(json!({
            "ok": true,
            "controlMode": "offline",
            "captureMode": "off",
            "appProxyEnabled": false,
            "tunEnabled": false,
            "serviceSynced": service_synced
        }))
    }

    fn offline_list_nodes(
        &self,
        group: Option<String>,
        region: Option<String>,
        query: Option<String>,
    ) -> Result<Value> {
        let store = self.open_store()?;
        let settings = store.load_settings()?;
        let group_f = group.map(|s| s.trim().to_ascii_lowercase());
        let region_f = region.map(|s| s.trim().to_ascii_uppercase());
        let query_f = query.map(|s| s.trim().to_ascii_lowercase());

        let nodes: Vec<NodeIR> = store
            .list_nodes()?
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

        Ok(json!({
            "controlMode": "offline",
            "mainNodeId": settings.main_node_id,
            "total": nodes.len(),
            "nodes": nodes
        }))
    }

    fn offline_select_node(&self, node_id: &str) -> Result<Value> {
        let store = self.open_store()?;
        let remark = if let Some(cid) = node_id.strip_prefix("chain:") {
            let chains = store.list_proxy_chains()?;
            let matched = chains
                .iter()
                .find(|c| c.id == cid)
                .ok_or_else(|| anyhow!("Proxy chain '{}' not found", cid))?;
            matched.name.clone()
        } else if let Some(gid) = node_id.strip_prefix("group:") {
            let groups = store.list_groups()?;
            let matched = groups
                .iter()
                .find(|g| g.id == gid)
                .ok_or_else(|| anyhow!("Outbound group '{}' not found", gid))?;
            matched.name.clone()
        } else {
            let nodes = store.list_nodes()?;
            let matched = nodes
                .iter()
                .find(|n| n.id == node_id)
                .ok_or_else(|| anyhow!("Node '{}' not found", node_id))?;
            matched.remark.clone()
        };
        let mut settings = store.load_settings()?;
        settings.main_node_id = Some(node_id.to_string());
        store.save_settings(&settings)?;
        Ok(json!({
            "ok": true,
            "controlMode": "offline",
            "hotSwitched": false,
            "mainNodeId": node_id,
            "remark": remark
        }))
    }

    async fn offline_test_latency(&self, node_ids: Vec<String>, _kind: &str) -> Result<Value> {
        let store = self.open_store()?;
        let settings = store.load_settings()?;
        let all = store.list_nodes()?;
        let targets: Vec<NodeIR> = if node_ids.is_empty() {
            all.clone()
        } else {
            all.iter()
                .filter(|n| node_ids.contains(&n.id))
                .cloned()
                .collect()
        };

        let core_mgr = CoreManager::new(self.paths.core_dir.clone());
        let xray_mgr = XrayManager::new(self.paths.core_dir.clone());
        let xray_path = xray_mgr.resolve_binary_path();
        let needs_singbox = targets
            .iter()
            .any(|n| !n.requires_xray_sidecar() || n.detour.is_some());
        let bin = if needs_singbox {
            core_mgr
                .resolve_binary_path()
                .ok_or_else(|| anyhow!("CORE_NOT_INSTALLED"))?
        } else {
            core_mgr
                .resolve_binary_path()
                .unwrap_or_else(|| core_mgr.binary_path())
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
        let results = batch_real_delay_ext(
            &bin,
            &targets,
            &all,
            &settings.latency_test_url,
            &opts,
            |_| {},
        )
        .await?;

        for r in &results {
            if let Err(err) = store.record_latency_result(r) {
                tracing::warn!(
                    node_id = %r.node_id,
                    error = %err,
                    "failed to persist offline latency result"
                );
            }
        }

        Ok(json!({
            "controlMode": "offline",
            "kind": "real_delay",
            "total": results.len(),
            "results": results
        }))
    }

    async fn offline_refresh_subscriptions(&self, subscription_id: Option<String>) -> Result<Value> {
        let mut store = self.open_store()?;
        let subs = store.list_subscriptions()?;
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

        let mut updated_list = Vec::new();
        let mut errors = Vec::new();

        for sub in targets {
            match fetch_text_via_channels(
                &sub.url,
                None,
                Some(&format!("Bypax/{}", env!("CARGO_PKG_VERSION"))),
                None,
                20,
            )
            .await
            {
                Ok((body, via)) => match store.apply_subscription_payload(&sub, &body) {
                    Ok((next, _)) => {
                        updated_list.push(json!({
                            "id": next.id,
                            "name": next.name,
                            "nodeCount": next.node_count,
                            "via": via
                        }));
                    }
                    Err(e) => errors.push(format!("{}: {}", sub.name, e)),
                },
                Err(e) => errors.push(format!("{}: {}", sub.name, e)),
            }
        }

        Ok(json!({
            "controlMode": "offline",
            "refreshed": updated_list,
            "errors": errors
        }))
    }

    fn offline_list_route_rules(&self) -> Result<Value> {
        let store = self.open_store()?;
        let rules = store.list_rules()?;
        Ok(json!({
            "controlMode": "offline",
            "total": rules.len(),
            "rules": rules
        }))
    }

    fn offline_test_route(&self, input: &str, process_name: Option<String>) -> Result<Value> {
        let store = self.open_store()?;
        let settings = store.load_settings()?;
        let rules = store.list_rules()?;
        let app_rules = store.list_app_proxy_rules()?;
        let nodes = store.list_nodes()?;
        let chains = store.list_proxy_chains()?;
        let groups = store.list_groups()?;
        let rule_cache = RuleCache::new(self.paths.rule_sets_dir.clone());
        let core_mgr = CoreManager::new(self.paths.core_dir.clone());
        let bin = core_mgr.resolve_binary_path();
        let res = evaluate_route_target_full(
            input,
            process_name.as_deref(),
            &settings,
            &rules,
            &app_rules,
            &nodes,
            &chains,
            &groups,
            Some(&rule_cache),
            bin.as_deref(),
        );
        Ok(serde_json::to_value(res)?)
    }

    async fn offline_list_connections(
        &self,
        source: Option<String>,
        query: Option<String>,
    ) -> Result<Value> {
        let mut connections = Vec::new();
        if let Some(resp) = self.try_service(ServiceCommand::AppProxyStatus).await {
            if let Some(status) = resp.app_proxy_status {
                let src_f = source.as_deref().map(|s| s.trim().to_ascii_lowercase());
                let q_f = query.as_deref().map(|s| s.trim().to_ascii_lowercase());
                for conn in status.stats.local_connections {
                    if let Some(ref sf) = src_f {
                        if !sf.is_empty() && sf != "app_proxy" && sf != "all" {
                            continue;
                        }
                    }
                    if let Some(ref qf) = q_f {
                        if !qf.is_empty()
                            && !conn.process_name.to_ascii_lowercase().contains(qf)
                            && !conn.destination.to_ascii_lowercase().contains(qf)
                            && !conn.rule_name.to_ascii_lowercase().contains(qf)
                        {
                            continue;
                        }
                    }
                    connections.push(conn);
                }
            }
        }
        Ok(json!({
            "controlMode": "offline",
            "coreRunning": false,
            "total": connections.len(),
            "connections": connections
        }))
    }

    fn offline_get_logs(&self, level: Option<String>, limit: Option<usize>) -> Result<Value> {
        let cap = limit.unwrap_or(100).clamp(1, 500);
        let entries = read_jsonl_log_lines(&self.paths.logs_dir, cap, level.as_deref());
        Ok(json!({
            "controlMode": "offline",
            "logDir": self.paths.logs_dir.to_string_lossy(),
            "total": entries.len(),
            "lines": entries,
            "logs": entries
        }))
    }

    async fn offline_doctor(&self) -> Result<Value> {
        let store = self.open_store()?;
        let raw_settings = store.load_settings()?;
        let settings = redact_settings_for_cli(&raw_settings);
        let nodes = store.list_nodes()?;
        let subs = store.list_subscriptions()?;
        let rules = store.list_rules()?;
        let app_rules = store.list_app_proxy_rules()?;

        let core_mgr = CoreManager::new(self.paths.core_dir.clone());
        let xray_mgr = XrayManager::new(self.paths.core_dir.clone());
        let xray_info = xray_mgr.info(false, 0);
        let netguard = NetGuard::new(&self.paths.runtime_dir);
        let os_svc = query_os_service_status();

        let svc_ping = self.try_service(ServiceCommand::Ping).await;
        let svc_connected = svc_ping.as_ref().map(|r| r.ok).unwrap_or(false);
        let wd_override = settings
            .app_proxy_windivert_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::Path::new);
        let driver: DriverProbeDto = if svc_connected {
            self.try_service(ServiceCommand::ProbeDriver {
                windivert_dir: settings.app_proxy_windivert_dir.clone(),
            })
            .await
            .and_then(|r| r.driver)
            .unwrap_or_else(|| probe_windivert(wd_override).to_dto())
        } else {
            probe_windivert(wd_override).to_dto()
        };

        let probe_file = self.paths.root_dir.join(".bypax-doctor-probe");
        let profile_writable = std::fs::write(&probe_file, b"ok")
            .and_then(|_| std::fs::remove_file(&probe_file))
            .is_ok();
        let logs_writable = self.paths.logs_dir.is_dir();
        let config_valid =
            settings.mixed_port > 0 && settings.control_port > 0 && settings.mixed_port != settings.control_port;
        let loopback_ok = std::net::TcpListener::bind("127.0.0.1:0").is_ok();
        let updater_ok = is_safe_release_url(RELEASES_PAGE_URL);
        let core_installed = core_mgr.is_installed();
        let core_version = core_mgr.detect_version();
        let permissions_ok = if cfg!(target_os = "windows") {
            driver.error_kind.as_deref().is_none_or(|k| k == "access_denied")
        } else {
            true
        };
        let checks = vec![
            json!({
                "id": "profile_writable",
                "ok": profile_writable,
                "detail": self.paths.root_dir.to_string_lossy(),
                "hint": "Pass a writable directory via --profile <DIR> or fix directory permissions."
            }),
            json!({
                "id": "storage_sqlite",
                "ok": true,
                "detail": self.paths.db_path.to_string_lossy(),
                "hint": "SQLite WAL database opened cleanly; restore bypax.db from backup if corruption occurs."
            }),
            json!({
                "id": "config_valid",
                "ok": config_valid,
                "detail": format!("mixed_port={}, control_port={}, route_mode={}", settings.mixed_port, settings.control_port, settings.route_mode.as_str()),
                "hint": "Ensure mixed_port and control_port are distinct non-zero ports."
            }),
            json!({
                "id": "logs_dir",
                "ok": logs_writable,
                "detail": self.paths.logs_dir.to_string_lossy(),
                "hint": "Ensure the logs directory is writable for daily app.jsonl.YYYY-MM-DD rotation."
            }),
            json!({
                "id": "permissions",
                "ok": permissions_ok,
                "detail": if cfg!(target_os = "macos") {
                    format!("non-elevated CLI/GUI; launchd service installed={}", os_svc.installed)
                } else {
                    format!("elevated={}, driver_loaded={}", driver.elevated, driver.dll_loaded)
                },
                "hint": "On macOS install com.bypax.service for TUN/App Proxy; on Windows authorize UAC in GUI when enabling App Proxy/TUN."
            }),
            json!({
                "id": "core_binary",
                "ok": core_installed,
                "detail": core_version.clone().unwrap_or_else(|| "not installed".to_string()),
                "hint": "Download official sing-box in Bypax GUI (Core view) or run scripts/fetch-core.ps1."
            }),
            json!({
                "id": "netguard_state",
                "ok": !netguard.is_armed(),
                "detail": if netguard.is_armed() { "armed (snapshot active on disk)" } else { "clean (disarmed)" },
                "hint": "If system proxy is stuck while GUI is closed, run 'bypax-cli ctl sys-proxy off'."
            }),
            json!({
                "id": "network_loopback",
                "ok": loopback_ok,
                "detail": if loopback_ok { "127.0.0.1 loopback bind ok" } else { "127.0.0.1 loopback bind failed" },
                "hint": "Check local firewall or OS loopback interface settings."
            }),
            json!({
                "id": "updater_channel",
                "ok": updater_ok,
                "detail": RELEASES_PAGE_URL,
                "hint": "Check for updates in Bypax GUI (Settings -> Updates) or download from GitHub Releases."
            }),
        ];
        let healthy = checks
            .iter()
            .all(|c| c.get("ok").and_then(Value::as_bool).unwrap_or(false));

        Ok(json!({
            "healthy": healthy,
            "version": env!("CARGO_PKG_VERSION"),
            "checks": checks,
            "controlMode": "offline",
            "platform": std::env::consts::OS,
            "appVersion": env!("CARGO_PKG_VERSION"),
            "guiConnected": false,
            "ctlEndpoint": self.ctl_endpoint,
            "svcEndpoint": self.svc_endpoint,
            "storage": {
                "portableMode": self.paths.portable_mode,
                "dataDir": self.paths.root_dir.to_string_lossy(),
                "dbPath": self.paths.db_path.to_string_lossy(),
                "logsDir": self.paths.logs_dir.to_string_lossy(),
                "walEnabled": true
            },
            "core": {
                "installed": core_installed,
                "version": core_version,
                "binaryPath": core_mgr
                    .resolve_binary_path()
                    .unwrap_or_else(|| core_mgr.binary_path())
                    .to_string_lossy()
            },
            "xraySidecarInstalled": xray_info.installed,
            "xraySidecarVersion": xray_info.version,
            "xraySidecarRunning": false,
            "xray": {
                "installed": xray_info.installed,
                "running": false,
                "version": xray_info.version,
                "binaryPath": xray_info.binary_path,
                "activeBridges": 0
            },
            "service": {
                "name": os_svc.service_name,
                "mode": settings.service_mode,
                "installed": os_svc.installed,
                "running": os_svc.running,
                "state": os_svc.state,
                "legacyServices": os_svc.legacy_services,
                "plane1Connected": svc_connected,
                "servicePid": svc_ping.as_ref().and_then(|r| r.service_pid),
                "elevated": svc_ping.as_ref().and_then(|r| r.elevated).unwrap_or(false)
            },
            "driver": driver,
            "netguard": {
                "armed": netguard.is_armed(),
                "snapshotPath": netguard.snapshot_path().to_string_lossy()
            },
            "counts": {
                "nodes": nodes.len(),
                "subscriptions": subs.len(),
                "routeRules": rules.len(),
                "appRules": app_rules.len()
            }
        }))
    }

    fn offline_app_list_rules(&self) -> Result<Value> {
        let store = self.open_store()?;
        let rules = store.list_app_proxy_rules()?;
        Ok(json!({
            "controlMode": "offline",
            "total": rules.len(),
            "rules": rules
        }))
    }

    fn offline_app_upsert_rule(&self, wire: AppProxyRuleWire) -> Result<Value> {
        let store = self.open_store()?;
        let mut rule: AppProxyRule = wire.into();
        if rule.name.trim().is_empty() {
            bail!("App proxy rule name cannot be empty");
        }
        let existing = store.list_app_proxy_rules()?;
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
        store.upsert_app_proxy_rule(&rule)?;
        let all = store.list_app_proxy_rules()?;
        Ok(json!({
            "ok": true,
            "controlMode": "offline",
            "rule": rule,
            "totalRules": all.len()
        }))
    }

    fn offline_app_delete_rule(&self, selector: &str) -> Result<Value> {
        let store = self.open_store()?;
        let trimmed = selector.trim();
        let rules = store.list_app_proxy_rules()?;
        let target_id = if rules.iter().any(|r| r.id == trimmed) {
            trimmed.to_string()
        } else if let Some(found) = rules.iter().find(|r| r.name.eq_ignore_ascii_case(trimmed)) {
            found.id.clone()
        } else {
            bail!("App proxy rule '{}' not found", trimmed);
        };
        let deleted = store.delete_app_proxy_rule(&target_id)?;
        let remaining = store.list_app_proxy_rules()?.len();
        Ok(json!({
            "ok": deleted,
            "controlMode": "offline",
            "deletedId": target_id,
            "remainingRules": remaining
        }))
    }

    fn offline_app_test_rule(
        &self,
        process_name: Option<String>,
        exe_path: Option<String>,
        host: Option<String>,
        dst_ip: Option<String>,
        dst_port: u16,
        protocol: String,
    ) -> Result<Value> {
        let store = self.open_store()?;
        let rules = store.list_app_proxy_rules()?;
        let settings = store.load_settings()?;
        let nodes = store.list_nodes()?;
        let chains = store.list_proxy_chains()?;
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
            &rules,
            &query,
            &nodes,
            &chains,
            settings.main_node_id.as_deref(),
            settings.app_proxy_bypass_lan,
        );
        Ok(serde_json::to_value(trace)?)
    }

    async fn offline_list_processes(&self, filter: Option<String>) -> Result<Value> {
        if let Some(resp) = self
            .try_service(ServiceCommand::ListProcesses {
                filter: filter.clone(),
            })
            .await
        {
            if resp.ok {
                let procs = resp.processes.unwrap_or_default();
                return Ok(json!({
                    "controlMode": "offline",
                    "source": "bypax-service",
                    "total": procs.len(),
                    "processes": procs
                }));
            }
        }

        let (rules, nodes, chains, groups, bypass_lan) = self
            .open_store()
            .and_then(|s| {
                let st = s.load_settings()?;
                Ok((
                    s.list_app_proxy_rules()?,
                    s.list_nodes()?,
                    s.list_proxy_chains()?,
                    s.list_groups()?,
                    st.app_proxy_bypass_lan,
                ))
            })
            .unwrap_or_else(|_| (Vec::new(), Vec::new(), Vec::new(), Vec::new(), true));

        let bindings = build_app_proxy_target_bindings_with_groups(&rules, &nodes, &chains, &groups);
        let engine = RuleEngine::from_rules(&rules, &bindings, bypass_lan, &[]).ok();
        let tracker = SnapshotProcessTracker::new(Duration::from_millis(500));

        let needle = filter
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let mut procs = Vec::new();
        for p in tracker.list_processes() {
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
            let chain: Vec<String> = tracker
                .ancestor_chain(p.pid)
                .into_iter()
                .skip(1)
                .map(|a| a.name)
                .collect();
            let matched = engine
                .as_ref()
                .and_then(|e| e.match_process_rule(p.pid, &tracker));
            procs.push(ProcessInfoDto {
                pid: p.pid,
                parent_pid: p.parent_pid,
                name: p.name,
                exe_path: p.exe_path,
                ancestor_chain: chain,
                matched_rule_id: matched.as_ref().map(|(id, _)| id.clone()),
                matched_rule_name: matched.map(|(_, name)| name),
            });
        }
        procs.sort_by_key(|p| p.pid);

        Ok(json!({
            "controlMode": "offline",
            "source": "local",
            "total": procs.len(),
            "processes": procs
        }))
    }
}

fn mutation_audit_meta(req: &CtlRequest) -> Option<(&'static str, String)> {
    match req {
        CtlRequest::ToggleCore { enabled } => Some(("toggle_core", enabled.to_string())),
        CtlRequest::SetMode { mode } => Some(("set_mode", mode.clone())),
        CtlRequest::ToggleSystemProxy { enabled } => {
            Some(("toggle_system_proxy", enabled.to_string()))
        }
        CtlRequest::ToggleTun { enabled } => Some(("toggle_tun", enabled.to_string())),
        CtlRequest::SetCaptureMode { mode } => Some(("set_capture_mode", mode.clone())),
        CtlRequest::SelectNode { node_id } => Some(("select_node", node_id.clone())),
        CtlRequest::RefreshSubscriptions { subscription_id } => Some((
            "refresh_subscriptions",
            subscription_id.clone().unwrap_or_else(|| "all".to_string()),
        )),
        CtlRequest::AppToggle { enabled } => Some(("app_toggle", enabled.to_string())),
        CtlRequest::AppUpsertRule { rule } => Some(("app_upsert_rule", rule.name.clone())),
        CtlRequest::AppDeleteRule { id } => Some(("app_delete_rule", id.clone())),
        CtlRequest::ImportNodes { group_name, .. } => Some((
            "import_nodes",
            group_name.clone().unwrap_or_else(|| "Manual".to_string()),
        )),
        CtlRequest::DeleteNode { id } => Some(("delete_node", id.clone())),
        CtlRequest::UpsertGroup { group } => Some((
            "upsert_group",
            group
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("group")
                .to_string(),
        )),
        CtlRequest::DeleteGroup { id } => Some(("delete_group", id.clone())),
        CtlRequest::SelectGroupMember { group_id, member } => {
            Some(("select_group_member", format!("{group_id}:{member}")))
        }
        CtlRequest::UpdateDnsConfig { .. } => Some(("update_dns_config", "dns".to_string())),
        CtlRequest::UpsertPort { port } => Some((
            "upsert_port",
            port.get("id")
                .and_then(Value::as_str)
                .unwrap_or("port")
                .to_string(),
        )),
        CtlRequest::DeletePort { id } => Some(("delete_port", id.clone())),
        CtlRequest::ReloadGateway => Some(("reload_gateway", "router".to_string())),
        CtlRequest::SyncGeo => Some(("sync_geo", "router".to_string())),
        _ => None,
    }
}

pub fn parse_route_mode(raw: &str) -> Result<RouteMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rule" => Ok(RouteMode::Rule),
        "global" => Ok(RouteMode::Global),
        "direct" => Ok(RouteMode::Direct),
        other => bail!("Invalid route mode '{other}': expected rule, global, or direct"),
    }
}

/// Machine-readable capability manifest and schema for AI Agents (`bypax-cli ctl schema`).
pub fn capability_schema() -> Value {
    json!({
        "name": "bypax-cli",
        "version": env!("CARGO_PKG_VERSION"),
        "mcpServerName": "bypax-mcp",
        "mcpSdk": "rmcp-3.x",
        "profileIsolation": {
            "flag": "--profile <DIR>",
            "env": bypax_core::storage::PROFILE_ENV_VAR,
            "logEnv": bypax_core::logging::LOG_FILTER_ENV,
            "logPattern": "logs/app.jsonl.YYYY-MM-DD"
        },
        "ipc": {
            "plane1Service": bypax_ipc::default_svc_endpoint(),
            "plane2Control": {
                "windows": bypax_ipc::WINDOWS_CTL_PIPE_NAME,
                "unixSocketName": bypax_ipc::UNIX_CTL_SOCKET_NAME
            }
        },
        "interfaces": {
            "cliJson": "bypax-cli --json [--profile <DIR>] <subcommand>",
            "mcpStdio": "bypax-cli mcp",
            "mcpPrintConfig": "bypax-cli mcp --print-config",
            "debugBundle": "bypax-cli debug-bundle --out <ZIP>"
        },
        "cliCommands": [
            "status [--json]",
            "doctor [--json]",
            "logs [--lines <n>] [--level INFO|WARN|ERROR] [--json]",
            "debug-bundle --out <path.zip> [--json]",
            "mcp [--print-config]",
            "ctl --json status",
            "ctl --json core start|stop [--dry-run]",
            "ctl --json mode rule|global|direct [--dry-run]",
            "ctl --json sys-proxy on|off [--dry-run]",
            "ctl --json tun on|off [--dry-run]",
            "ctl --json capture off|apps|tun [--dry-run]",
            "ctl --json node list [--group <g>] [--region <r>] [--query <q>]",
            "ctl --json node select <node_id> [--dry-run]",
            "ctl --json node test [--kind real] [--node-id <id>...]",
            "ctl --json sub refresh [--id <subscription_id>] [--dry-run]",
            "ctl --json dns get",
            "ctl --json dns set [--local-dns <srv>] [--remote-dns <srv>] [--bootstrap-dns <srv>] [--detour <target>] [--strategy <mode>] [--fake-ip on|off] [--dry-run]",
            "ctl --json group probe <group_id>",
            "ctl --json route list",
            "ctl --json route test --target <host_or_url> [--process <name>]",
            "ctl --json connections [--source <kind>] [--query <text>]",
            "ctl --json logs [--level INFO|WARN|ERROR] [--limit <n>]",
            "ctl --json doctor",
            "ctl --json app toggle on|off [--dry-run]",
            "ctl --json app list-rules",
            "ctl --json app upsert-rule --name <name> [--target <target>] [--dry-run] ...",
            "ctl --json app delete-rule <id_or_name> --confirm [--dry-run]",
            "ctl --json app test [--process <name>] [--path <exe>] [--host <host>] [--port 443]",
            "ctl --json ps [--filter <text>]",
            "ctl schema",
            "ps [--filter <text>] [--json]",
            "service install|uninstall|cleanup|start|stop|status [--json]"
        ],
        "mcpTools": [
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
            "bypax_update_dns_config"
        ]
    })
}
