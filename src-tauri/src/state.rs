use bypax_appproxy::process::SnapshotProcessTracker;
use bypax_core::compiler::{
    build_app_proxy_target_bindings_with_groups, CompileInput, CompilePlatform, SingBox114Compiler,
};
use bypax_core::control::ControlClient;
use bypax_core::core_manager::CoreManager;
use bypax_core::failover::{FailoverEvent, FallbackWatchdog};
use bypax_core::logging::{RotatingLogFile, DEFAULT_MAX_LOG_BYTES};
use bypax_core::model::{
    AppProxyRule, AppSettings, CaptureMode, CompileOutput, ConnectionHistoryRecord, ConnectionItem,
    CoreInfo, LiveGroupStatus, NodeIR, OutboundGroup, PreflightReport, ProxyChain, TrafficSample,
    XraySidecarInfo,
};
use bypax_core::netguard::{NetGuard, OsNetworkAdapter, SystemNetworkAdapter};
use bypax_core::rule_cache::RuleCache;
use bypax_core::storage::{classify_platform, extract_host, DataPaths, Store};
use bypax_core::supervisor::{
    CoreSupervisor, LogRing, XraySidecarSupervisor, MAX_LOG_RING_ENTRIES,
};
use bypax_core::updater::{
    take_last_update_result, AppUpdateCheckReport, AppUpdateStage, AppUpdateState,
    UpdateApplyResult,
};
use bypax_core::xray_compiler::preflight_check_xray;
use bypax_core::xray_manager::XrayManager;
use bypax_ipc::{
    generate_session_token, load_ipc_token, resolve_or_create_ipc_token, send_service_request, worker_svc_endpoint, AppProxyLocalConnectionDto, AppProxyRuleWire,
    AppProxyStartConfig, AppProxyStatusDto, DriverProbeDto, FlowOriginDto, ServiceCommand,
    ServiceEnvelope, ServiceResponse,
};
use bypax_windivert::probe_windivert;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegedServiceStatus {
    pub platform: String,
    pub mode: String,
    pub installed: bool,
    pub running: bool,
    pub connected: bool,
    pub elevated: bool,
    pub state: String,
    pub service_pid: Option<u32>,
    pub app_proxy_running: bool,
    pub tun_running: bool,
    #[serde(default)]
    pub legacy_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_detail: Option<String>,
    pub error: Option<String>,
    pub error_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureModeResult {
    pub capture_mode: CaptureMode,
    pub core_info: CoreInfo,
    pub service_status: PrivilegedServiceStatus,
    pub app_proxy_status: Option<AppProxyStatusDto>,
    pub compiled: CompileOutput,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectProxyResult {
    pub core_info: CoreInfo,
    pub settings: AppSettings,
    pub capture_mode: CaptureMode,
    pub preflight: PreflightReport,
    pub needs_auth_for: Option<CaptureMode>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliIntegrationInfo {
    pub ready: bool,
    pub cli_path: Option<String>,
    pub mcp_config_json: String,
    pub cli_examples: Vec<String>,
}

const MIN_TRAFFIC_SAMPLE_WINDOW_SECS: f64 = 0.5;

pub struct TrafficCursor {
    pub initialized: bool,
    pub last_core_up: u64,
    pub last_core_down: u64,
    pub last_local_up: u64,
    pub last_local_down: u64,
    pub last_at: Instant,
    pub last_up_bps: u64,
    pub last_down_bps: u64,
}

impl Default for TrafficCursor {
    fn default() -> Self {
        Self {
            initialized: false,
            last_core_up: 0,
            last_core_down: 0,
            last_local_up: 0,
            last_local_down: 0,
            last_at: Instant::now(),
            last_up_bps: 0,
            last_down_bps: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CachedTrafficSnapshot {
    pub core_running: bool,
    pub traffic: TrafficSample,
    pub updated_at: Instant,
}

#[derive(Debug, Clone)]
pub struct CachedMonitorSnapshot {
    pub core_running: bool,
    pub connections: Vec<ConnectionItem>,
    pub traffic: TrafficSample,
    pub app_proxy_status: Option<AppProxyStatusDto>,
    pub local_direct_bytes: u64,
    pub local_reject_count: u64,
    pub updated_at: Instant,
}

const HISTORY_FLUSH_BATCH_SIZE: usize = 32;
const HISTORY_FLUSH_INTERVAL: Duration = Duration::from_secs(5);

pub struct ConnectionTracker {
    active: HashMap<String, ConnectionItem>,
    active_local: Vec<ConnectionItem>,
    pending_history: Vec<ConnectionHistoryRecord>,
    last_flush: Instant,
}

impl Default for ConnectionTracker {
    fn default() -> Self {
        Self {
            active: HashMap::new(),
            active_local: Vec::new(),
            pending_history: Vec::new(),
            last_flush: Instant::now(),
        }
    }
}

impl ConnectionTracker {
    /// Updates active connection map from a live Clash API snapshot (plus active local
    /// App Proxy connections) and returns records for core connections that just closed
    /// so they can be persisted to SQLite.
    pub fn sync_snapshot(&mut self, live: &[ConnectionItem]) -> Vec<ConnectionHistoryRecord> {
        let mut live_ids: HashSet<&str> = HashSet::with_capacity(live.len());
        self.active_local.clear();
        for item in live {
            if item.id.is_empty() {
                continue;
            }
            if item.local_action.is_some() {
                self.active_local.push(item.clone());
                continue;
            }
            live_ids.insert(item.id.as_str());
            self.active.insert(item.id.clone(), item.clone());
        }

        let closed_ids: Vec<String> = self
            .active
            .keys()
            .filter(|id| !live_ids.contains(id.as_str()))
            .cloned()
            .collect();

        let now = chrono::Utc::now().to_rfc3339();
        let mut closed = Vec::with_capacity(closed_ids.len());
        for id in closed_ids {
            if let Some(item) = self.active.remove(&id) {
                closed.push(to_history_record(item, &now));
            }
        }
        closed
    }

    /// Buffers closed connections and returns a batch to write to SQLite only when
    /// the batch threshold or flush interval is reached, avoiding WAL thrash on every poll.
    pub fn queue_snapshot(&mut self, live: &[ConnectionItem]) -> Option<Vec<ConnectionHistoryRecord>> {
        let closed = self.sync_snapshot(live);
        if !closed.is_empty() {
            self.pending_history.extend(closed);
        }
        self.maybe_take_flush_batch()
    }

    /// Enqueues closed `local_direct` / `local_reject` connections reported by `bypax-service`
    /// with their exact final byte counts and removes any matching IDs from `active_local` to
    /// prevent double-counting in `get_platform_traffic`.
    pub fn queue_closed_local(
        &mut self,
        closed: &[AppProxyLocalConnectionDto],
    ) -> Option<Vec<ConnectionHistoryRecord>> {
        if closed.is_empty() {
            return None;
        }
        let closed_ids: HashSet<&str> = closed.iter().map(|c| c.id.as_str()).collect();
        self.active_local
            .retain(|c| !closed_ids.contains(c.id.as_str()));

        let fallback_now = chrono::Utc::now().to_rfc3339();
        for rec in closed {
            self.pending_history
                .push(local_dto_to_history_record(rec, &fallback_now));
        }
        self.maybe_take_flush_batch()
    }

    fn maybe_take_flush_batch(&mut self) -> Option<Vec<ConnectionHistoryRecord>> {
        if self.pending_history.len() >= HISTORY_FLUSH_BATCH_SIZE
            || (!self.pending_history.is_empty()
                && self.last_flush.elapsed() >= HISTORY_FLUSH_INTERVAL)
        {
            self.last_flush = Instant::now();
            Some(std::mem::take(&mut self.pending_history))
        } else {
            None
        }
    }

    pub fn take_pending_history(&mut self) -> Vec<ConnectionHistoryRecord> {
        self.last_flush = Instant::now();
        std::mem::take(&mut self.pending_history)
    }

    pub fn drain_all(&mut self) -> Vec<ConnectionHistoryRecord> {
        let now = chrono::Utc::now().to_rfc3339();
        self.last_flush = Instant::now();
        let mut out = std::mem::take(&mut self.pending_history);
        out.extend(
            self.active
                .drain()
                .map(|(_, item)| to_history_record(item, &now)),
        );
        out.extend(
            self.active_local
                .drain(..)
                .map(|item| to_history_record(item, &now)),
        );
        out
    }

    pub fn snapshot_active(&self) -> Vec<ConnectionItem> {
        let mut out = Vec::with_capacity(self.active.len() + self.active_local.len());
        out.extend(self.active.values().cloned());
        out.extend(self.active_local.iter().cloned());
        out
    }
}

fn local_dto_to_history_record(
    rec: &AppProxyLocalConnectionDto,
    fallback_closed_at: &str,
) -> ConnectionHistoryRecord {
    let host = extract_host(&rec.destination);
    let process_hint = if rec.process_name.is_empty() {
        rec.ancestor_app.as_deref().unwrap_or("")
    } else {
        rec.process_name.as_str()
    };
    let platform = classify_platform(&host, process_hint);
    let closed_at = rec
        .closed_at
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_closed_at)
        .to_string();
    let started_at = if rec.started_at.is_empty() {
        closed_at.clone()
    } else {
        rec.started_at.clone()
    };
    let rule = if rec.rule_name.is_empty() {
        rec.local_action.clone()
    } else {
        rec.rule_name.clone()
    };
    ConnectionHistoryRecord {
        id: rec.id.clone(),
        process: if rec.process_name.is_empty() {
            rec.ancestor_app
                .clone()
                .unwrap_or_else(|| "Local App".to_string())
        } else {
            rec.process_name.clone()
        },
        destination: rec.destination.clone(),
        host,
        platform,
        inbound: "App Proxy".to_string(),
        rule,
        chain: vec![rec.local_action.clone()],
        upload_bytes: rec.upload_bytes,
        download_bytes: rec.download_bytes,
        started_at,
        closed_at,
    }
}

fn to_history_record(item: ConnectionItem, closed_at: &str) -> ConnectionHistoryRecord {
    let host = extract_host(&item.destination);
    let platform = classify_platform(&host, &item.process);
    ConnectionHistoryRecord {
        id: item.id,
        process: item.process,
        destination: item.destination,
        host,
        platform,
        inbound: item.inbound,
        rule: item.rule,
        chain: item.chain,
        upload_bytes: item.upload_bytes,
        download_bytes: item.download_bytes,
        started_at: if item.start.is_empty() {
            closed_at.to_string()
        } else {
            item.start
        },
        closed_at: closed_at.to_string(),
    }
}

pub trait LocalCoreRuntime: Send {
    fn is_running(&mut self) -> bool;
    fn apply_config(
        &mut self,
        sing_box_path: &std::path::Path,
        candidate_config: serde_json::Value,
    ) -> anyhow::Result<PreflightReport>;
    fn stop(&mut self);
    fn require_running_pid(&mut self) -> anyhow::Result<u32>;
}

impl LocalCoreRuntime for CoreSupervisor {
    fn is_running(&mut self) -> bool {
        CoreSupervisor::is_running(self)
    }

    fn apply_config(
        &mut self,
        sing_box_path: &std::path::Path,
        candidate_config: serde_json::Value,
    ) -> anyhow::Result<PreflightReport> {
        CoreSupervisor::apply_config(self, sing_box_path, candidate_config)
    }

    fn stop(&mut self) {
        CoreSupervisor::stop(self);
    }

    fn require_running_pid(&mut self) -> anyhow::Result<u32> {
        CoreSupervisor::require_running_pid(self)
    }
}

pub struct AppState {
    pub paths: DataPaths,
    pub isolated_profile: bool,
    pub updates_dir: PathBuf,
    pub update_result_file: PathBuf,
    pub store: Mutex<Store>,
    pub netguard: Mutex<NetGuard<Arc<dyn SystemNetworkAdapter>>>,
    pub rule_cache: RuleCache,
    pub core_manager: CoreManager,
    pub xray_manager: XrayManager,
    pub supervisor: Mutex<Box<dyn LocalCoreRuntime>>,
    pub xray_supervisor: Mutex<XraySidecarSupervisor>,
    pub logs: Arc<Mutex<LogRing>>,
    #[allow(dead_code)]
    pub app_log_file: Option<Arc<RotatingLogFile>>,
    pub control_secret: String,
    pub control_http: reqwest::Client,
    pub ipc_token: Mutex<String>,
    pub service_endpoint: String,
    pub process_tracker: Arc<SnapshotProcessTracker>,
    pub core_via_service: AtomicBool,
    pub app_proxy_active: AtomicBool,
    pub tun_active: AtomicBool,
    pub netguard_armed_by_session: AtomicBool,
    pub service_pid: AtomicU32,
    pub recovered_from_crash: bool,
    pub traffic_cursor: Mutex<TrafficCursor>,
    pub live_traffic_cache: Mutex<Option<CachedTrafficSnapshot>>,
    pub last_monitor_snapshot: Mutex<Option<CachedMonitorSnapshot>>,
    pub monitor_collect_lock: tokio::sync::Mutex<()>,
    pub service_log_seq: AtomicU64,
    pub app_proxy_closed_seq: AtomicU64,
    pub conn_tracker: Mutex<ConnectionTracker>,
    pub app_update_report: Mutex<Option<AppUpdateCheckReport>>,
    pub app_update_state: Mutex<AppUpdateState>,
    pub app_update_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub rule_set_sync_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub speed_test_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub last_update_result: Mutex<Option<UpdateApplyResult>>,
    pub last_service_error: Mutex<Option<(String, Option<String>)>>,
    pub last_error: Mutex<Option<String>>,
    pub fallback_watchdog: Arc<FallbackWatchdog>,
    pub group_probe_port: AtomicU16,
    pub active_ui_jobs: AtomicU32,
    pub shutting_down: AtomicBool,
}

pub struct UiJobGuard<'a> {
    counter: &'a AtomicU32,
}

impl Drop for UiJobGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

impl AppState {
    pub fn initialize() -> anyhow::Result<Self> {
        let cli_args: Vec<String> = std::env::args().skip(1).collect();
        let profile_override = bypax_core::storage::parse_profile_from_args_or_env(&cli_args);
        let (paths, isolated_profile) = DataPaths::resolve_with_profile(profile_override)?;
        let updates_dir = paths.runtime_dir.join("updates");
        let update_result_file = paths.runtime_dir.join("last-update-result.json");
        let _ = std::fs::create_dir_all(&updates_dir);

        let store = Store::open(&paths.db_path)?;
        let netguard = NetGuard::with_adapter(
            &paths.runtime_dir,
            Arc::new(OsNetworkAdapter) as Arc<dyn SystemNetworkAdapter>,
        );
        let (recovered_from_crash, recovery_error) = match netguard.recover_if_dirty() {
            Ok(v) => (v, None),
            Err(err) => (false, Some(err.to_string())),
        };
        let last_update_result = take_last_update_result(&update_result_file);

        let app_log_file = RotatingLogFile::open(
            paths.logs_dir.join("bypax-app.log"),
            DEFAULT_MAX_LOG_BYTES,
        )
        .ok();
        let logs = Arc::new(Mutex::new(match app_log_file.as_ref() {
            Some(sink) => LogRing::with_file_sink(MAX_LOG_RING_ENTRIES, Arc::clone(sink)),
            None => LogRing::new(MAX_LOG_RING_ENTRIES),
        }));
        if let Ok(mut guard) = logs.lock() {
            guard.push(
                "INFO",
                format!(
                    "bypax initialized (portable={}, data_dir={}, logs_dir={})",
                    paths.portable_mode,
                    paths.root_dir.display(),
                    paths.logs_dir.display()
                ),
            );
            if recovered_from_crash {
                guard.push(
                    "WARN",
                    "netguard: detected unclean exit snapshot and restored OS proxy/DNS cleanly",
                );
            }
            if let Some(ref err) = recovery_error {
                guard.push(
                    "ERROR",
                    format!(
                        "netguard: failed to recover dirty exit snapshot (kept on disk for retry/inspection): {}",
                        err
                    ),
                );
            }
            if let Some(ref res) = last_update_result {
                if res.success {
                    guard.push(
                        "INFO",
                        format!(
                            "updater: upgraded Bypax v{} -> v{}",
                            res.from_version, res.to_version
                        ),
                    );
                } else {
                    guard.push(
                        "WARN",
                        format!(
                            "updater: update to {} rolled back ({})",
                            res.to_tag,
                            res.error.as_deref().unwrap_or("unknown error")
                        ),
                    );
                }
            }
        }

        let rule_cache = RuleCache::new(paths.rule_sets_dir.clone());
        let core_manager = CoreManager::new(paths.core_dir.clone());
        let xray_manager = XrayManager::new(paths.core_dir.clone());
        let supervisor: Box<dyn LocalCoreRuntime> =
            Box::new(CoreSupervisor::new(paths.runtime_dir.clone(), Arc::clone(&logs)));
        let xray_supervisor =
            XraySidecarSupervisor::new(paths.runtime_dir.clone(), Arc::clone(&logs));
        let control_secret = generate_session_token();
        let control_http = ControlClient::build_loopback_http_client()?;
        let (ipc_token, service_endpoint) = if cfg!(target_os = "windows") {
            // Windows uses an ephemeral per-GUI-session named pipe + random token strictly
            // bound to this GUI PID (zero SCM registration, zero cross-account token split).
            let nonce = uuid::Uuid::new_v4().simple().to_string();
            let ep = worker_svc_endpoint(&paths.runtime_dir, std::process::id(), &nonce[..8]);
            (generate_session_token(), ep)
        } else {
            (
                resolve_or_create_ipc_token(Some(&paths.runtime_dir)),
                bypax_ipc::profile_svc_endpoint(&paths.runtime_dir, isolated_profile),
            )
        };
        let process_tracker = Arc::new(SnapshotProcessTracker::new(Duration::from_millis(800)));

        Ok(Self {
            paths,
            isolated_profile,
            updates_dir,
            update_result_file,
            store: Mutex::new(store),
            netguard: Mutex::new(netguard),
            rule_cache,
            core_manager,
            xray_manager,
            supervisor: Mutex::new(supervisor),
            xray_supervisor: Mutex::new(xray_supervisor),
            logs,
            app_log_file,
            control_secret,
            control_http,
            ipc_token: Mutex::new(ipc_token),
            service_endpoint,
            process_tracker,
            core_via_service: AtomicBool::new(false),
            app_proxy_active: AtomicBool::new(false),
            tun_active: AtomicBool::new(false),
            netguard_armed_by_session: AtomicBool::new(false),
            service_pid: AtomicU32::new(0),
            recovered_from_crash,
            traffic_cursor: Mutex::new(TrafficCursor::default()),
            live_traffic_cache: Mutex::new(None),
            last_monitor_snapshot: Mutex::new(None),
            monitor_collect_lock: tokio::sync::Mutex::new(()),
            service_log_seq: AtomicU64::new(0),
            app_proxy_closed_seq: AtomicU64::new(0),
            conn_tracker: Mutex::new(ConnectionTracker::default()),
            app_update_report: Mutex::new(None),
            app_update_state: Mutex::new(AppUpdateState::default()),
            app_update_cancel: Mutex::new(None),
            rule_set_sync_cancel: Mutex::new(None),
            speed_test_cancel: Mutex::new(None),
            last_update_result: Mutex::new(last_update_result),
            last_service_error: Mutex::new(None),
            last_error: Mutex::new(recovery_error),
            fallback_watchdog: Arc::new(FallbackWatchdog::new()),
            group_probe_port: AtomicU16::new(0),
            active_ui_jobs: AtomicU32::new(0),
            shutting_down: AtomicBool::new(false),
        })
    }

    pub fn enter_ui_job(&self) -> UiJobGuard<'_> {
        self.active_ui_jobs.fetch_add(1, Ordering::AcqRel);
        UiJobGuard {
            counter: &self.active_ui_jobs,
        }
    }

    pub fn has_active_background_ui_job(&self) -> bool {
        if self.active_ui_jobs.load(Ordering::Acquire) > 0 {
            return true;
        }
        self.app_update_state
            .lock()
            .map(|st| {
                matches!(
                    st.stage,
                    AppUpdateStage::Downloading
                        | AppUpdateStage::Verifying
                        | AppUpdateStage::Extracting
                )
            })
            .unwrap_or(false)
    }

    pub fn mark_shutting_down(&self) {
        self.shutting_down.store(true, Ordering::Release);
    }

    pub fn is_app_exiting(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub fn is_shutting_down(&self) -> bool {
        self.is_app_exiting() || bypax_core::core_manager::is_os_shutting_down()
    }

    pub fn platform_name(&self) -> &'static str {
        if cfg!(target_os = "windows") {
            "windows"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        }
    }

    pub fn push_log(&self, level: &str, msg: impl Into<String>) {
        let text = msg.into();
        let redacted = bypax_core::logging::redact_sensitive_text(&text);
        match level.trim().to_ascii_uppercase().as_str() {
            "ERROR" => {
                self.record_last_error(&redacted);
                tracing::error!(target: "bypax_gui", "{}", redacted);
            }
            "WARN" | "WARNING" => {
                tracing::warn!(target: "bypax_gui", "{}", redacted);
            }
            "DEBUG" => {
                tracing::debug!(target: "bypax_gui", "{}", redacted);
            }
            _ => {
                tracing::info!(target: "bypax_gui", "{}", redacted);
            }
        }
        if let Ok(mut guard) = self.logs.lock() {
            guard.push(level, redacted);
        }
    }

    pub fn record_last_error(&self, err: impl Into<String>) {
        let clean = bypax_core::logging::redact_sensitive_text(&err.into());
        if let Ok(mut slot) = self.last_error.lock() {
            *slot = Some(clean);
        }
    }

    pub fn get_last_error(&self) -> Option<String> {
        if let Ok(slot) = self.last_error.lock() {
            if let Some(ref msg) = *slot {
                return Some(msg.clone());
            }
        }
        self.last_service_error
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(|(msg, _)| msg.clone()))
    }

    pub fn is_core_running(&self) -> bool {
        let local = self
            .supervisor
            .lock()
            .map(|mut s| s.is_running())
            .unwrap_or(false);
        local || self.core_via_service.load(Ordering::Relaxed)
    }

    pub fn current_capture_mode(&self) -> CaptureMode {
        if self.tun_active.load(Ordering::Relaxed) {
            CaptureMode::Tun
        } else if self.app_proxy_active.load(Ordering::Relaxed) {
            CaptureMode::Apps
        } else {
            CaptureMode::Off
        }
    }

    pub fn current_service_pid(&self) -> Option<u32> {
        let pid = self.service_pid.load(Ordering::Relaxed);
        if pid > 0 {
            Some(pid)
        } else {
            None
        }
    }

    pub fn set_service_pid(&self, pid: Option<u32>) {
        self.service_pid
            .store(pid.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn active_local_proxy_port(&self) -> Option<u16> {
        if !self.is_core_running() {
            return None;
        }
        self.store
            .lock()
            .ok()
            .and_then(|s| s.load_settings().ok())
            .map(|s| s.mixed_port)
    }

    pub fn control_client(&self, port: u16) -> anyhow::Result<ControlClient> {
        ControlClient::with_http_client(self.control_http.clone(), port, &self.control_secret)
    }

    pub fn update_traffic_sample(
        &self,
        core_running: bool,
        up_total: u64,
        down_total: u64,
        memory_bytes: u64,
        active_connections: usize,
    ) -> TrafficSample {
        self.update_traffic_sample_with_local(
            core_running,
            up_total,
            down_total,
            None,
            None,
            memory_bytes,
            active_connections,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_traffic_sample_with_local(
        &self,
        core_running: bool,
        core_up_total: u64,
        core_down_total: u64,
        local_up_total: Option<u64>,
        local_down_total: Option<u64>,
        memory_bytes: u64,
        active_connections: usize,
    ) -> TrafficSample {
        let mut up_bps = 0u64;
        let mut down_bps = 0u64;
        if let Ok(mut cursor) = self.traffic_cursor.lock() {
            if !core_running {
                cursor.initialized = false;
                cursor.last_core_up = 0;
                cursor.last_core_down = 0;
                cursor.last_local_up = 0;
                cursor.last_local_down = 0;
                cursor.last_up_bps = 0;
                cursor.last_down_bps = 0;
                cursor.last_at = Instant::now();
            } else if !cursor.initialized {
                cursor.initialized = true;
                cursor.last_core_up = core_up_total;
                cursor.last_core_down = core_down_total;
                cursor.last_local_up = local_up_total.unwrap_or(0);
                cursor.last_local_down = local_down_total.unwrap_or(0);
                cursor.last_up_bps = 0;
                cursor.last_down_bps = 0;
                cursor.last_at = Instant::now();
            } else {
                let elapsed = cursor.last_at.elapsed().as_secs_f64();
                if elapsed < MIN_TRAFFIC_SAMPLE_WINDOW_SECS {
                    // Prevent concurrent or closely-spaced callers from thrashing the rate
                    // cursor or distorting speed across sub-500ms windows.
                    up_bps = cursor.last_up_bps;
                    down_bps = cursor.last_down_bps;
                } else {
                    let core_monotonic = core_up_total >= cursor.last_core_up
                        && core_down_total >= cursor.last_core_down;
                    let core_restarted = (core_up_total == 0 && core_down_total == 0)
                        || core_down_total.saturating_mul(10)
                            < cursor.last_core_down.saturating_mul(9)
                        || core_up_total.saturating_mul(10)
                            < cursor.last_core_up.saturating_mul(9);

                    if !core_monotonic && !core_restarted {
                        // Ignore minor out-of-order concurrent response without rewinding cursor.
                        up_bps = cursor.last_up_bps;
                        down_bps = cursor.last_down_bps;
                    } else {
                        let (core_up_delta, core_down_delta) = if core_monotonic {
                            (
                                core_up_total - cursor.last_core_up,
                                core_down_total - cursor.last_core_down,
                            )
                        } else {
                            (0, 0)
                        };
                        cursor.last_core_up = core_up_total;
                        cursor.last_core_down = core_down_total;

                        let local_up_delta = match local_up_total {
                            Some(lu) => {
                                let d = lu.saturating_sub(cursor.last_local_up);
                                cursor.last_local_up = lu;
                                d
                            }
                            None => 0,
                        };
                        let local_down_delta = match local_down_total {
                            Some(ld) => {
                                let d = ld.saturating_sub(cursor.last_local_down);
                                cursor.last_local_down = ld;
                                d
                            }
                            None => 0,
                        };

                        up_bps =
                            ((core_up_delta.saturating_add(local_up_delta)) as f64 / elapsed) as u64;
                        down_bps = ((core_down_delta.saturating_add(local_down_delta)) as f64
                            / elapsed) as u64;
                        cursor.last_up_bps = up_bps;
                        cursor.last_down_bps = down_bps;
                        cursor.last_at = Instant::now();
                    }
                }
            }
        }
        let sample = TrafficSample {
            up_bytes_per_sec: up_bps,
            down_bytes_per_sec: down_bps,
            memory_bytes,
            active_connections,
        };
        if let Ok(mut cache) = self.live_traffic_cache.lock() {
            *cache = Some(CachedTrafficSnapshot {
                core_running,
                traffic: sample.clone(),
                updated_at: Instant::now(),
            });
        }
        sample
    }

    pub fn last_known_traffic(&self) -> Option<TrafficSample> {
        self.live_traffic_cache
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.traffic.clone()))
    }

    pub fn fresh_cached_traffic(
        &self,
        core_running: bool,
        max_age: Duration,
    ) -> Option<TrafficSample> {
        let guard = self.live_traffic_cache.lock().ok()?;
        let snap = guard.as_ref()?;
        if snap.core_running == core_running && snap.updated_at.elapsed() <= max_age {
            Some(snap.traffic.clone())
        } else {
            None
        }
    }

    pub fn record_connections_snapshot(&self, conns: &[ConnectionItem]) {
        let batch = if let Ok(mut tracker) = self.conn_tracker.lock() {
            tracker.queue_snapshot(conns)
        } else {
            None
        };
        if let Some(closed) = batch {
            if !closed.is_empty() {
                if let Ok(mut store) = self.store.lock() {
                    let _ = store.insert_connection_history(&closed);
                }
            }
        }
    }

    pub fn flush_pending_history(&self) {
        let pending = if let Ok(mut tracker) = self.conn_tracker.lock() {
            tracker.take_pending_history()
        } else {
            Vec::new()
        };
        if !pending.is_empty() {
            if let Ok(mut store) = self.store.lock() {
                let _ = store.insert_connection_history(&pending);
            }
        }
    }

    pub fn flush_active_connections(&self) {
        let flushed = if let Ok(mut tracker) = self.conn_tracker.lock() {
            tracker.drain_all()
        } else {
            Vec::new()
        };
        if !flushed.is_empty() {
            if let Ok(mut store) = self.store.lock() {
                let _ = store.insert_connection_history(&flushed);
            }
        }
    }

    pub fn is_xray_running(&self) -> bool {
        self.xray_supervisor
            .lock()
            .map(|mut s| s.is_running())
            .unwrap_or(false)
    }

    pub fn current_xray_pid(&self) -> Option<u32> {
        self.xray_supervisor
            .lock()
            .ok()
            .and_then(|mut s| s.pid())
    }

    pub fn build_xray_info(&self) -> XraySidecarInfo {
        let (running, active_bridges) = self
            .xray_supervisor
            .lock()
            .map(|mut s| (s.is_running(), s.active_bridge_count()))
            .unwrap_or((false, 0));
        self.xray_manager
            .info_with_shutdown(running, active_bridges, self.is_shutting_down())
    }

    pub fn collect_exempt_exe_paths(&self) -> Vec<String> {
        let mut raw_paths: Vec<PathBuf> = vec![
            self.core_manager.binary_path(),
            self.xray_manager.binary_path(),
        ];
        if let Some(resolved) = self.core_manager.resolve_binary_path() {
            raw_paths.push(resolved);
        }
        if let Some(resolved) = self.xray_manager.resolve_binary_path() {
            raw_paths.push(resolved);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sb_name = if cfg!(target_os = "windows") {
                    "sing-box.exe"
                } else {
                    "sing-box"
                };
                let xr_name = if cfg!(target_os = "windows") {
                    "xray.exe"
                } else {
                    "xray"
                };
                raw_paths.push(dir.join("core").join(sb_name));
                raw_paths.push(dir.join("core").join(xr_name));
            }
        }

        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for p in raw_paths {
            let s = p.to_string_lossy().to_string();
            let clean = s.strip_prefix(r"\\?\").unwrap_or(&s).trim().to_string();
            if clean.is_empty() {
                continue;
            }
            let key = if cfg!(target_os = "windows") {
                clean.replace('/', "\\").to_ascii_lowercase()
            } else {
                clean.clone()
            };
            if seen.insert(key) {
                out.push(clean);
            }
        }
        out
    }

    pub fn target_requires_xray(&self, target_id: &str) -> Result<bool, String> {
        let (nodes, chains, groups) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            (
                store.list_nodes().map_err(|e| e.to_string())?,
                store.list_proxy_chains().map_err(|e| e.to_string())?,
                store.list_groups().map_err(|e| e.to_string())?,
            )
        };
        Ok(target_id_requires_xray_with_groups(
            target_id, &nodes, &chains, &groups,
        ))
    }

    pub async fn query_live_group_states(&self) -> Vec<LiveGroupStatus> {
        let (groups, control_port) = match self.store.lock() {
            Ok(store) => (
                store.list_groups().unwrap_or_default(),
                store
                    .load_settings()
                    .map(|s| s.control_port)
                    .unwrap_or(9090),
            ),
            Err(_) => return Vec::new(),
        };
        let running = self.is_core_running();
        let client = if running {
            self.control_client(control_port).ok()
        } else {
            None
        };
        self.fallback_watchdog
            .query_live_group_states(client.as_ref(), &groups, running)
            .await
    }

    pub async fn tick_fallback_groups(&self) -> Vec<FailoverEvent> {
        if !self.is_core_running() {
            return Vec::new();
        }
        let (groups, control_port, test_url, strip_handshake) = match self.store.lock() {
            Ok(store) => {
                let groups = store.list_groups().unwrap_or_default();
                let settings = store.load_settings().unwrap_or_default();
                (
                    groups,
                    settings.control_port,
                    settings.latency_test_url,
                    settings.latency_strip_handshake,
                )
            }
            Err(_) => return Vec::new(),
        };
        let Ok(client) = self.control_client(control_port) else {
            return Vec::new();
        };
        let events = self
            .fallback_watchdog
            .tick_due_groups(&client, &groups, &test_url, strip_handshake)
            .await;
        for ev in &events {
            let verb = if ev.is_failback {
                "failback"
            } else {
                "failover"
            };
            let delay_str = ev
                .delay_ms
                .map(|ms| format!(" ({}ms)", ms))
                .unwrap_or_default();
            self.push_log(
                "INFO",
                format!(
                    "{}: group [{}] switched {} -> {}{}",
                    verb, ev.group_name, ev.from_member, ev.to_member, delay_str
                ),
            );
        }
        events
    }

    fn ensure_group_probe_port(
        &self,
        settings: &AppSettings,
        extra_ports: &[bypax_core::model::InboundPort],
    ) -> Option<u16> {
        let mut reserved: HashSet<u16> = HashSet::new();
        if settings.mixed_port > 0 {
            reserved.insert(settings.mixed_port);
        }
        if settings.control_port > 0 {
            reserved.insert(settings.control_port);
        }
        let app_port = if settings.app_proxy_port == 0 {
            10818
        } else {
            settings.app_proxy_port
        };
        reserved.insert(app_port);
        for p in extra_ports.iter().filter(|p| p.enabled && p.port > 0) {
            reserved.insert(p.port);
        }

        let current = self.group_probe_port.load(Ordering::Relaxed);
        if current >= 1024
            && !reserved.contains(&current)
            && (self.is_core_running()
                || std::net::TcpListener::bind(("127.0.0.1", current)).is_ok())
        {
            return Some(current);
        }

        for _ in 0..16 {
            if let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") {
                if let Ok(addr) = listener.local_addr() {
                    let port = addr.port();
                    if port >= 1024 && !reserved.contains(&port) {
                        self.group_probe_port.store(port, Ordering::Relaxed);
                        return Some(port);
                    }
                }
            }
        }
        None
    }

    pub fn compile_with_settings(&self, settings: &AppSettings) -> Result<CompileOutput, String> {
        let store = self
            .store
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let nodes = store.list_nodes().map_err(|e| e.to_string())?;
        let chains = store.list_proxy_chains().map_err(|e| e.to_string())?;
        let groups = store.list_groups().map_err(|e| e.to_string())?;
        let rules = store.list_rules().map_err(|e| e.to_string())?;
        let app_rules = store.list_app_proxy_rules().map_err(|e| e.to_string())?;
        let extra_ports = store.list_inbound_ports().map_err(|e| e.to_string())?;
        let cache_db = self.paths.runtime_dir.join("cache.db");
        let xray_bin = self.xray_manager.resolve_binary_path();
        let probe_port = self.ensure_group_probe_port(settings, &extra_ports);

        SingBox114Compiler::compile_with_xray_and_probe_port(
            &CompileInput {
                nodes: &nodes,
                chains: &chains,
                groups: &groups,
                rules: &rules,
                app_rules: &app_rules,
                extra_ports: &extra_ports,
                settings,
                control_secret: &self.control_secret,
                cache_db_path: Some(&cache_db),
                rule_cache: Some(&self.rule_cache),
                platform: CompilePlatform::current(),
            },
            xray_bin.as_deref(),
            probe_port,
        )
        .map_err(|e| e.to_string())
    }

    pub fn compile_current(&self) -> Result<CompileOutput, String> {
        let settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            store.load_settings().map_err(|e| e.to_string())?
        };
        self.compile_with_settings(&settings)
    }

    pub fn build_core_info(&self) -> CoreInfo {
        let (installed, bin_path, version, sha256) =
            self.core_manager.binary_meta(self.is_shutting_down());
        let running = self.is_core_running();
        let netguard_armed = self
            .netguard
            .lock()
            .map(|g| g.is_armed())
            .unwrap_or(false);

        CoreInfo {
            installed,
            running,
            version,
            binary_path: bin_path.to_string_lossy().to_string(),
            sha256,
            portable_mode: self.paths.portable_mode,
            data_dir: self.paths.root_dir.to_string_lossy().to_string(),
            netguard_armed,
            netguard_recovered_from_crash: self.recovered_from_crash,
        }
    }

    /// Resolves an installed sing-box binary or returns a structured `CORE_NOT_INSTALLED` error
    /// immediately (never silently hanging on blocked GitHub networks during start or latency test).
    pub fn require_core_binary(&self) -> Result<PathBuf, String> {
        self.core_manager
            .resolve_binary_path()
            .ok_or_else(|| "CORE_NOT_INSTALLED".to_string())
    }

    pub fn find_sidecar_binary(&self, stem: &str) -> Option<PathBuf> {
        let file_name = if cfg!(windows) {
            format!("{}.exe", stem)
        } else {
            stem.to_string()
        };

        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join(&file_name));
                candidates.push(dir.join("bin").join(&file_name));
            }
        }
        candidates.push(self.paths.root_dir.join(&file_name));
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("target").join("release").join(&file_name));
            candidates.push(cwd.join("target").join("debug").join(&file_name));
            candidates.push(cwd.join(&file_name));
        }
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                candidates.push(dir.join(&file_name));
            }
        }

        candidates.into_iter().find(|p| p.is_file())
    }

    pub fn get_cli_integration_info(&self) -> CliIntegrationInfo {
        let cli_path = self
            .find_sidecar_binary("bypax-cli")
            .map(|p| p.to_string_lossy().to_string());
        let cmd_str = cli_path
            .clone()
            .unwrap_or_else(|| {
                if cfg!(windows) {
                    "bypax-cli.exe".to_string()
                } else {
                    "bypax-cli".to_string()
                }
            });
        let mcp_json = serde_json::json!({
            "mcpServers": {
                "bypax": {
                    "command": cmd_str,
                    "args": ["mcp"]
                }
            }
        });
        let mcp_config_json =
            serde_json::to_string_pretty(&mcp_json).unwrap_or_else(|_| "{}".to_string());

        CliIntegrationInfo {
            ready: cli_path.is_some(),
            cli_path,
            mcp_config_json,
            cli_examples: vec![
                "bypax-cli status --json".to_string(),
                "bypax-cli doctor --json".to_string(),
                "bypax-cli logs --lines 50 --json".to_string(),
                "bypax-cli mcp --print-config".to_string(),
                "bypax-cli debug-bundle --out bypax-debug.zip --json".to_string(),
            ],
        }
    }

    pub fn probe_windivert(&self, custom_dir: Option<&str>) -> DriverProbeDto {
        let fallback_dir = if custom_dir.is_none() {
            self.store
                .lock()
                .ok()
                .and_then(|s| s.load_settings().ok())
                .and_then(|s| s.app_proxy_windivert_dir)
        } else {
            None
        };
        let dir = custom_dir
            .filter(|s| !s.trim().is_empty())
            .or(fallback_dir.as_deref())
            .map(std::path::Path::new);
        normalize_gui_driver_probe(probe_windivert(dir).to_dto(), false)
    }

    pub async fn probe_windivert_with_service(
        &self,
        custom_dir: Option<&str>,
        service_connected: bool,
    ) -> DriverProbeDto {
        if service_connected {
            let fallback_dir = if custom_dir.is_none() {
                self.store
                    .lock()
                    .ok()
                    .and_then(|s| s.load_settings().ok())
                    .and_then(|s| s.app_proxy_windivert_dir)
            } else {
                None
            };
            let windivert_dir = custom_dir
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .or(fallback_dir);
            if let Ok(resp) = self
                .service_request(
                    ServiceCommand::ProbeDriver { windivert_dir },
                    Duration::from_millis(800),
                )
                .await
            {
                if let Some(driver) = resp.driver {
                    return normalize_gui_driver_probe(driver, true);
                }
            }
        }
        self.probe_windivert(custom_dir)
    }

    pub fn current_ipc_token(&self) -> String {
        if cfg!(target_os = "windows") {
            return self
                .ipc_token
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
        }
        if let Some(disk_token) = load_ipc_token(Some(&self.paths.runtime_dir)) {
            if let Ok(mut guard) = self.ipc_token.lock() {
                if *guard != disk_token {
                    *guard = disk_token.clone();
                }
            }
            return disk_token;
        }
        self.ipc_token
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn persist_service_mode(&self, mode: &str) {
        if let Ok(store) = self.store.lock() {
            if let Ok(mut settings) = store.load_settings() {
                if settings.service_mode != mode {
                    settings.service_mode = mode.to_string();
                    let _ = store.save_settings(&settings);
                }
            }
        }
    }

    pub async fn service_request(
        &self,
        cmd: ServiceCommand,
        timeout: Duration,
    ) -> Result<ServiceResponse, String> {
        let token = self.current_ipc_token();
        let env = ServiceEnvelope {
            id: uuid::Uuid::new_v4().simple().to_string(),
            session_token: token.clone(),
            command: cmd.clone(),
        };
        let resp = send_service_request(&self.service_endpoint, &env, timeout)
            .await
            .map_err(|e| e.to_string())?;
        if !cfg!(target_os = "windows")
            && !resp.ok
            && resp.message.to_ascii_lowercase().contains("unauthorized")
        {
            if let Some(fresh_token) = load_ipc_token(Some(&self.paths.runtime_dir)) {
                if fresh_token != token {
                    if let Ok(mut guard) = self.ipc_token.lock() {
                        *guard = fresh_token.clone();
                    }
                    let retry_env = ServiceEnvelope {
                        id: uuid::Uuid::new_v4().simple().to_string(),
                        session_token: fresh_token,
                        command: cmd,
                    };
                    return send_service_request(&self.service_endpoint, &retry_env, timeout)
                        .await
                        .map_err(|e| e.to_string());
                }
            }
        }
        Ok(resp)
    }

    pub fn is_netguard_armed(&self) -> bool {
        self.netguard
            .lock()
            .map(|g| g.is_armed())
            .unwrap_or(false)
    }

    /// Enables the OS system proxy through NetGuard and marks this GUI session as having
    /// armed NetGuard so out-of-band teardown can be reconciled without racing cold start.
    pub fn arm_system_proxy(
        &self,
        host: &str,
        port: u16,
    ) -> anyhow::Result<bypax_core::model::NetworkSnapshot> {
        let guard = self
            .netguard
            .lock()
            .map_err(|_| anyhow::anyhow!("netguard lock poisoned"))?;
        let snap = guard.enable_system_proxy(host, port)?;
        self.netguard_armed_by_session.store(true, Ordering::Release);
        Ok(snap)
    }

    /// Enables the OS system proxy only if NetGuard is not already armed, synchronizing
    /// `netguard_armed_by_session` in either case.
    pub fn arm_system_proxy_if_unarmed(&self, host: &str, port: u16) -> anyhow::Result<bool> {
        let guard = self
            .netguard
            .lock()
            .map_err(|_| anyhow::anyhow!("netguard lock poisoned"))?;
        if guard.is_armed() {
            self.netguard_armed_by_session.store(true, Ordering::Release);
            return Ok(false);
        }
        guard.enable_system_proxy(host, port)?;
        self.netguard_armed_by_session.store(true, Ordering::Release);
        Ok(true)
    }

    /// Updates the OS system proxy target port only when NetGuard is already armed.
    pub fn rearm_system_proxy_if_armed(&self, host: &str, port: u16) -> anyhow::Result<bool> {
        let guard = self
            .netguard
            .lock()
            .map_err(|_| anyhow::anyhow!("netguard lock poisoned"))?;
        if !guard.is_armed() {
            return Ok(false);
        }
        guard.enable_system_proxy(host, port)?;
        self.netguard_armed_by_session.store(true, Ordering::Release);
        Ok(true)
    }

    /// Disables the OS system proxy through NetGuard and updates `netguard_armed_by_session`
    /// based on whether any partial-restore snapshot remains armed on disk.
    pub fn disarm_system_proxy(&self) -> anyhow::Result<bool> {
        let guard = self
            .netguard
            .lock()
            .map_err(|_| anyhow::anyhow!("netguard lock poisoned"))?;
        let res = guard.disable_system_proxy();
        let still_armed = guard.is_armed();
        self.netguard_armed_by_session
            .store(still_armed, Ordering::Release);
        res
    }

    /// Reconciles persisted `system_proxy_enabled` when the privileged helper tore down
    /// capture and restored NetGuard out-of-band (leaving `!netguard.is_armed()` while
    /// SQLite still reports `system_proxy_enabled = true`).
    pub fn sync_disarmed_system_proxy_from_netguard(&self, reason: &str) -> bool {
        let netguard_armed = self.is_netguard_armed();
        if netguard_armed {
            return false;
        }
        self.netguard_armed_by_session
            .store(false, Ordering::Release);
        let cleared = self
            .store
            .lock()
            .ok()
            .and_then(|store| {
                let mut settings = store.load_settings().ok()?;
                if !settings.system_proxy_enabled {
                    return Some(false);
                }
                settings.system_proxy_enabled = false;
                store.save_settings(&settings).ok()?;
                Some(true)
            })
            .unwrap_or(false);
        if cleared {
            self.push_log(
                "WARN",
                format!(
                    "netguard: system proxy was disarmed out-of-band ({reason}); synced systemProxyEnabled to off"
                ),
            );
        }
        cleared
    }

    /// Detects when NetGuard was armed during this GUI session but its persisted snapshot
    /// was later removed or disarmed out-of-band, and syncs SQLite `system_proxy_enabled`
    /// to `false`. Because it requires `netguard_armed_by_session == true`, it never races
    /// with cold-start preference restoration before NetGuard is armed.
    pub fn reconcile_session_netguard_disarm(&self, reason: &str) -> bool {
        if !self.netguard_armed_by_session.load(Ordering::Acquire) {
            return false;
        }
        if self.is_netguard_armed() {
            return false;
        }
        self.netguard_armed_by_session
            .store(false, Ordering::Release);
        self.sync_disarmed_system_proxy_from_netguard(reason)
    }

    /// Sends a heartbeat to the active privileged helper and returns `true` if the helper
    /// disconnected or reported an unexpected capture pause so callers can sync UI state.
    pub async fn send_service_heartbeat(&self) -> bool {
        let active = self.core_via_service.load(Ordering::Relaxed)
            || self.app_proxy_active.load(Ordering::Relaxed)
            || self.tun_active.load(Ordering::Relaxed);
        if !active {
            return false;
        }
        let mut last_resp: Option<ServiceResponse> = None;
        for attempt in 0..3 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            if let Ok(resp) = self
                .service_request(
                    ServiceCommand::Heartbeat {
                        gui_pid: std::process::id(),
                    },
                    Duration::from_millis(1500),
                )
                .await
            {
                if resp.ok {
                    last_resp = Some(resp);
                    break;
                }
            }
        }

        let Some(resp) = last_resp else {
            self.core_via_service.store(false, Ordering::Relaxed);
            self.app_proxy_active.store(false, Ordering::Relaxed);
            self.tun_active.store(false, Ordering::Relaxed);
            self.set_service_pid(None);
            self.push_log(
                "WARN",
                "helper: privileged helper disconnected after 3 heartbeat attempts; reset capture state to off",
            );
            self.sync_disarmed_system_proxy_from_netguard("privileged helper disconnected");
            return true;
        };

        if let Some(pid) = resp.service_pid {
            self.set_service_pid(Some(pid));
        }

        let mut changed = false;
        if cfg!(target_os = "windows") && self.app_proxy_active.load(Ordering::Relaxed) {
            if let Some(ref st) = resp.app_proxy_status {
                if !st.running {
                    self.app_proxy_active.store(false, Ordering::Relaxed);
                    let detail = st
                        .last_error
                        .as_deref()
                        .unwrap_or("App Proxy engine is no longer running");
                    self.push_log(
                        "WARN",
                        format!("app-proxy: helper reported App Proxy stopped ({detail})"),
                    );
                    changed = true;
                }
            }
        }
        if self.core_via_service.load(Ordering::Relaxed) {
            if let Some(ref cs) = resp.core_status {
                if !cs.running {
                    self.core_via_service.store(false, Ordering::Relaxed);
                    self.tun_active.store(false, Ordering::Relaxed);
                    if !cfg!(target_os = "windows") {
                        self.app_proxy_active.store(false, Ordering::Relaxed);
                    }
                    self.push_log(
                        "WARN",
                        "helper: privileged proxy core reported stopped; synced capture state",
                    );
                    changed = true;
                }
            }
        }
        if changed {
            self.sync_disarmed_system_proxy_from_netguard("privileged helper stopped capture");
        }
        changed
    }

    /// Inspects Windows SCM (read-only) for legacy persistent services (`BypaxService`,
    /// active/enabled `BypathService`) or an externally locked `WinDivert` kernel driver.
    pub fn detect_windows_conflicts(&self, own_app_proxy_running: bool) -> (Vec<String>, Option<String>) {
        #[cfg(target_os = "windows")]
        {
            use windows::core::PCWSTR;
            use windows::Win32::System::Services::{
                CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
                QueryServiceStatus, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_DISABLED,
                SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING,
                SERVICE_STATUS, SERVICE_STOP_PENDING,
            };

            fn wide(s: &str) -> Vec<u16> {
                s.encode_utf16().chain(std::iter::once(0)).collect()
            }

            let mut legacy = Vec::new();
            let mut detail: Option<String> = None;

            unsafe {
                let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                else {
                    return (legacy, detail);
                };

                for name in ["BypaxService", "BypathService"] {
                    let w = wide(name);
                    let Ok(svc) = OpenServiceW(
                        scm,
                        PCWSTR(w.as_ptr()),
                        SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
                    ) else {
                        continue;
                    };
                    let mut st = SERVICE_STATUS::default();
                    let running = QueryServiceStatus(svc, &mut st).is_ok()
                        && (st.dwCurrentState == SERVICE_RUNNING
                            || st.dwCurrentState == SERVICE_START_PENDING);
                    let mut disabled = false;
                    let mut needed = 0u32;
                    let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
                    if needed > 0 {
                        let mut buf = vec![0u8; needed as usize];
                        if QueryServiceConfigW(
                            svc,
                            Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                            needed,
                            &mut needed,
                        )
                        .is_ok()
                        {
                            let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                            disabled = cfg.dwStartType == SERVICE_DISABLED;
                        }
                    }
                    let _ = CloseServiceHandle(svc);

                    if name == "BypaxService" || running || !disabled {
                        legacy.push(name.to_string());
                    }
                }

                // Check if WinDivert kernel driver service is externally locked or stuck deleting.
                let wd_w = wide("WinDivert");
                if let Ok(wd_svc) = OpenServiceW(
                    scm,
                    PCWSTR(wd_w.as_ptr()),
                    SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
                ) {
                    let mut st = SERVICE_STATUS::default();
                    if QueryServiceStatus(wd_svc, &mut st).is_ok() {
                        if st.dwCurrentState == SERVICE_STOP_PENDING {
                            detail = Some(
                                "WinDivert kernel driver is pending unload from another process"
                                    .to_string(),
                            );
                        } else if !own_app_proxy_running
                            && (st.dwCurrentState == SERVICE_RUNNING
                                || st.dwCurrentState == SERVICE_START_PENDING)
                        {
                            detail = Some(
                                "WinDivert kernel driver is currently held by another service or process"
                                    .to_string(),
                            );
                        }
                    }
                    let _ = CloseServiceHandle(wd_svc);
                }

                let _ = CloseServiceHandle(scm);
            }

            if detail.is_none() && !legacy.is_empty() {
                detail = Some(format!(
                    "Legacy background proxy service detected: {}",
                    legacy.join(", ")
                ));
            }
            (legacy, detail)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = own_app_proxy_running;
            (Vec::new(), None)
        }
    }

    pub fn is_service_installed_on_os(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            // Windows uses the GUI-bound on-demand helper (`worker-run`), not an SCM service.
            false
        }
        #[cfg(target_os = "macos")]
        {
            std::path::Path::new("/Library/LaunchDaemons/com.bypax.service.plist").is_file()
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::path::Path::new("/etc/systemd/system/bypax-service.service").is_file()
        }
    }

    pub async fn query_service_status(&self) -> PrivilegedServiceStatus {
        let (mode, capture_requested) = self
            .store
            .lock()
            .ok()
            .and_then(|s| s.load_settings().ok())
            .map(|s| (s.service_mode, s.app_proxy_enabled || s.tun_enabled))
            .unwrap_or_else(|| ("off".to_string(), false));
        let installed = self.is_service_installed_on_os();

        let ping = self
            .service_request(ServiceCommand::Ping, Duration::from_millis(450))
            .await;
        match ping {
            Ok(resp) if resp.ok => {
                let service_pid = resp.service_pid;
                self.set_service_pid(service_pid);
                let elevated = resp.elevated.unwrap_or(false);
                let core_st = self
                    .service_request(ServiceCommand::CoreStatus, Duration::from_millis(450))
                    .await
                    .ok();
                let app_st = self
                    .service_request(ServiceCommand::AppProxyStatus, Duration::from_millis(450))
                    .await
                    .ok();

                let (svc_core_running, svc_tun_running) = core_st
                    .and_then(|r| r.core_status)
                    .map(|st| (st.running, st.tun_active && st.running))
                    .unwrap_or((false, false));
                let svc_app_running = app_st
                    .and_then(|r| r.app_proxy_status)
                    .map(|st| st.running)
                    .unwrap_or(false);

                self.core_via_service
                    .store(svc_core_running, Ordering::Relaxed);
                self.tun_active.store(svc_tun_running, Ordering::Relaxed);
                if cfg!(target_os = "windows") {
                    self.app_proxy_active
                        .store(svc_app_running, Ordering::Relaxed);
                } else {
                    let mac_apps = svc_core_running && !svc_tun_running;
                    self.app_proxy_active.store(mac_apps, Ordering::Relaxed);
                }

                let (legacy_services, conflict_detail) =
                    self.detect_windows_conflicts(svc_app_running);
                let has_legacy_conflict = !legacy_services.is_empty();

                if let Ok(mut err_g) = self.last_service_error.lock() {
                    if has_legacy_conflict {
                        *err_g = Some((
                            conflict_detail.clone().unwrap_or_default(),
                            Some("legacy_conflict".to_string()),
                        ));
                    } else {
                        *err_g = None;
                    }
                }

                let effective_mode = if cfg!(target_os = "windows") {
                    "elevated_worker".to_string()
                } else if installed && mode != "elevated_worker" {
                    "service".to_string()
                } else {
                    "elevated_worker".to_string()
                };

                PrivilegedServiceStatus {
                    platform: self.platform_name().to_string(),
                    mode: effective_mode,
                    installed,
                    running: true,
                    connected: true,
                    elevated,
                    state: "connected".to_string(),
                    service_pid,
                    app_proxy_running: self.app_proxy_active.load(Ordering::Relaxed),
                    tun_running: svc_tun_running,
                    legacy_services,
                    conflict_detail: conflict_detail.clone(),
                    error: if has_legacy_conflict {
                        conflict_detail
                    } else {
                        None
                    },
                    error_kind: if has_legacy_conflict {
                        Some("legacy_conflict".to_string())
                    } else {
                        None
                    },
                }
            }
            Ok(resp) => {
                let (legacy_services, conflict_detail) = self.detect_windows_conflicts(false);
                let kind = if !legacy_services.is_empty() || conflict_detail.is_some() {
                    Some("legacy_conflict".to_string())
                } else {
                    classify_service_error_kind(&resp.message, installed, capture_requested)
                };
                let err_msg = conflict_detail.clone().unwrap_or(resp.message);
                let has_fault = kind.is_some();
                if let Ok(mut err_g) = self.last_service_error.lock() {
                    if has_fault {
                        *err_g = Some((err_msg.clone(), kind.clone()));
                    } else {
                        *err_g = None;
                    }
                }
                PrivilegedServiceStatus {
                    platform: self.platform_name().to_string(),
                    mode: "off".to_string(),
                    installed,
                    running: false,
                    connected: false,
                    elevated: false,
                    state: if has_fault {
                        "error".to_string()
                    } else if installed {
                        "stopped".to_string()
                    } else {
                        "not_installed".to_string()
                    },
                    service_pid: None,
                    app_proxy_running: false,
                    tun_running: false,
                    legacy_services,
                    conflict_detail,
                    error: if has_fault { Some(err_msg) } else { None },
                    error_kind: kind,
                }
            }
            Err(connect_err) => {
                self.core_via_service.store(false, Ordering::Relaxed);
                self.app_proxy_active.store(false, Ordering::Relaxed);
                self.tun_active.store(false, Ordering::Relaxed);
                self.set_service_pid(None);

                let (legacy_services, conflict_detail) = self.detect_windows_conflicts(false);
                if !legacy_services.is_empty() || conflict_detail.is_some() {
                    let msg = conflict_detail.clone().unwrap_or_else(|| {
                        format!(
                            "Legacy background proxy service detected: {}",
                            legacy_services.join(", ")
                        )
                    });
                    let kind = Some("legacy_conflict".to_string());
                    if let Ok(mut err_g) = self.last_service_error.lock() {
                        *err_g = Some((msg.clone(), kind.clone()));
                    }
                    return PrivilegedServiceStatus {
                        platform: self.platform_name().to_string(),
                        mode: "off".to_string(),
                        installed,
                        running: false,
                        connected: false,
                        elevated: false,
                        state: "conflict".to_string(),
                        service_pid: None,
                        app_proxy_running: false,
                        tun_running: false,
                        legacy_services,
                        conflict_detail,
                        error: Some(msg),
                        error_kind: kind,
                    };
                }

                if !installed && !capture_requested {
                    if let Ok(mut err_g) = self.last_service_error.lock() {
                        *err_g = None;
                    }
                    return PrivilegedServiceStatus {
                        platform: self.platform_name().to_string(),
                        mode: "off".to_string(),
                        installed: false,
                        running: false,
                        connected: false,
                        elevated: false,
                        state: "stopped".to_string(),
                        service_pid: None,
                        app_proxy_running: false,
                        tun_running: false,
                        legacy_services: Vec::new(),
                        conflict_detail: None,
                        error: None,
                        error_kind: None,
                    };
                }

                let cached_error = self
                    .last_service_error
                    .lock()
                    .ok()
                    .and_then(|g| g.clone());
                let (error, error_kind) = if let Some((m, k)) = cached_error {
                    (Some(m), k)
                } else if capture_requested || (installed && mode == "service") {
                    (
                        Some(format!("SERVICE_UNAVAILABLE: {connect_err}")),
                        Some("pipe_timeout".to_string()),
                    )
                } else {
                    (None, None)
                };
                let effective_mode = if !cfg!(target_os = "windows") && mode == "service" {
                    "service".to_string()
                } else {
                    "off".to_string()
                };
                PrivilegedServiceStatus {
                    platform: self.platform_name().to_string(),
                    mode: effective_mode,
                    installed,
                    running: false,
                    connected: false,
                    elevated: false,
                    state: if error_kind.is_some() {
                        "error".to_string()
                    } else {
                        "stopped".to_string()
                    },
                    service_pid: None,
                    app_proxy_running: false,
                    tun_running: false,
                    legacy_services: Vec::new(),
                    conflict_detail: None,
                    error,
                    error_kind,
                }
            }
        }
    }

    pub async fn query_app_proxy_status(&self) -> Option<AppProxyStatusDto> {
        if !self.app_proxy_active.load(Ordering::Relaxed)
            && !self.core_via_service.load(Ordering::Relaxed)
        {
            return None;
        }
        match self
            .service_request(ServiceCommand::AppProxyStatus, Duration::from_millis(450))
            .await
        {
            Ok(resp) if resp.ok => resp.app_proxy_status,
            _ => None,
        }
    }

    fn build_app_proxy_start_config(
        &self,
        settings: &AppSettings,
        app_rules: &[AppProxyRule],
        sing_box_pid: u32,
    ) -> Result<AppProxyStartConfig, String> {
        let (nodes, chains, groups) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            (
                store.list_nodes().map_err(|e| e.to_string())?,
                store.list_proxy_chains().map_err(|e| e.to_string())?,
                store.list_groups().map_err(|e| e.to_string())?,
            )
        };
        let bindings =
            build_app_proxy_target_bindings_with_groups(app_rules, &nodes, &chains, &groups);
        let wire_rules: Vec<AppProxyRuleWire> =
            app_rules.iter().map(AppProxyRuleWire::from).collect();
        let mut exempt_pids = vec![std::process::id()];
        if sing_box_pid != 0 {
            exempt_pids.push(sing_box_pid);
        }
        if let Some(xray_pid) = self.current_xray_pid() {
            if xray_pid != 0 && !exempt_pids.contains(&xray_pid) {
                exempt_pids.push(xray_pid);
            }
        }
        let exempt_exe_paths = self.collect_exempt_exe_paths();
        Ok(AppProxyStartConfig {
            app_proxy_port: settings.app_proxy_port,
            control_secret: self.control_secret.clone(),
            bypass_lan: settings.app_proxy_bypass_lan,
            block_quic_when_needed: settings.app_proxy_block_quic_when_needed,
            windivert_dir: settings.app_proxy_windivert_dir.clone(),
            gui_pid: Some(std::process::id()),
            sing_box_pid: if sing_box_pid != 0 {
                Some(sing_box_pid)
            } else {
                None
            },
            exempt_pids,
            exempt_exe_paths,
            rules: wire_rules,
            target_bindings: bindings,
        })
    }

    async fn ensure_service_connected(&self) -> Result<(), String> {
        if let Ok(r) = self
            .service_request(ServiceCommand::Ping, Duration::from_millis(400))
            .await
        {
            if r.ok {
                if let Some(pid) = r.service_pid {
                    self.set_service_pid(Some(pid));
                }
                return Ok(());
            }
        }

        if cfg!(target_os = "windows") {
            // Windows strictly uses the GUI-bound on-demand elevated helper (zero SCM service).
            let status = self.perform_service_action("start_worker").await?;
            return if status.connected {
                Ok(())
            } else {
                Err(status.error.unwrap_or_else(|| {
                    "SERVICE_UNAVAILABLE: Unable to connect to Bypax elevated helper".to_string()
                }))
            };
        }

        let service_mode = self
            .store
            .lock()
            .ok()
            .and_then(|s| s.load_settings().ok())
            .map(|s| s.service_mode)
            .unwrap_or_else(|| "auto".to_string());

        if service_mode == "off" {
            return Err("SERVICE_DISABLED: Privileged service is disabled in settings".to_string());
        }

        let action = if self.is_service_installed_on_os() && service_mode != "elevated_worker" {
            "start"
        } else {
            "start_worker"
        };

        let status = self.perform_service_action(action).await?;
        if status.connected {
            Ok(())
        } else {
            Err(status.error.unwrap_or_else(|| {
                "SERVICE_UNAVAILABLE: Unable to connect to Bypax helper".to_string()
            }))
        }
    }

    pub async fn is_service_connected_now(&self) -> bool {
        if let Ok(r) = self
            .service_request(ServiceCommand::Ping, Duration::from_millis(450))
            .await
        {
            if r.ok {
                if let Some(pid) = r.service_pid {
                    self.set_service_pid(Some(pid));
                }
                return true;
            }
        }
        false
    }

    fn extract_xray_ports_from_config(cfg: &serde_json::Value) -> Vec<u16> {
        cfg.get("inbounds")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|inb| inb.get("port").and_then(|p| p.as_u64()))
                    .filter_map(|p| u16::try_from(p).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn snapshot_xray_state(&self) -> (bool, Option<serde_json::Value>, Vec<u16>) {
        self.xray_supervisor
            .lock()
            .map(|mut xr| {
                let running = xr.is_running();
                let cfg = xr.active_config().cloned();
                let ports = cfg
                    .as_ref()
                    .map(Self::extract_xray_ports_from_config)
                    .unwrap_or_default();
                (running, cfg, ports)
            })
            .unwrap_or((false, None, Vec::new()))
    }

    fn rollback_xray_state(
        &self,
        xray_bin: Option<&std::path::Path>,
        was_running: bool,
        prev_cfg: Option<serde_json::Value>,
        prev_ports: &[u16],
    ) {
        if let Ok(mut xr) = self.xray_supervisor.lock() {
            if was_running {
                if let (Some(bin), Some(cfg)) = (xray_bin, prev_cfg) {
                    if let Err(err) = xr.apply_config(bin, cfg, prev_ports) {
                        drop(xr);
                        self.push_log(
                            "WARN",
                            format!("xray: rollback to previous sidecar config failed: {}", err),
                        );
                    }
                    return;
                }
            }
            xr.stop();
        }
    }

    /// Runs dual preflight validation (`xray run -test -c` when Xray sidecar is required,
    /// followed by `sing-box check -c`). Returns structured `XRAY_NOT_INSTALLED` if Xray
    /// is required but missing.
    pub fn run_dual_preflight(
        &self,
        sing_box_bin: &std::path::Path,
        compiled: &CompileOutput,
    ) -> Result<PreflightReport, String> {
        let mut xray_warnings: Vec<String> = Vec::new();
        if compiled.xray_required {
            let xray_bin = self
                .xray_manager
                .resolve_binary_path()
                .ok_or_else(|| "XRAY_NOT_INSTALLED".to_string())?;
            if let Some(ref xray_cfg) = compiled.xray_config {
                let mut xr_report =
                    preflight_check_xray(&xray_bin, xray_cfg).map_err(|e| e.to_string())?;
                if !xr_report.ok {
                    if xr_report.stderr.trim().is_empty() && !xr_report.stdout.trim().is_empty() {
                        xr_report.stderr = xr_report.stdout.clone();
                    }
                    return Ok(xr_report);
                }
                xray_warnings = xr_report.deprecated_warnings;
            }
        }
        let mut sb_report = SingBox114Compiler::preflight_check(sing_box_bin, &compiled.config)
            .map_err(|e| e.to_string())?;
        for w in xray_warnings {
            sb_report.deprecated_warnings.push(format!("xray: {}", w));
        }
        Ok(sb_report)
    }

    /// Atomically starts or reloads local `sing-box` alongside the optional non-elevated
    /// `xray` outbound sidecar:
    /// - When Xray is required: starts/swaps `xray` BEFORE `sing-box` and rolls `xray` back
    ///   if `sing-box` preflight or startup fails.
    /// - When Xray is not required: swaps `sing-box` FIRST and stops idle `xray` SECOND.
    fn apply_local_dual_core(
        &self,
        sing_box_bin: &std::path::Path,
        compiled: &CompileOutput,
    ) -> Result<PreflightReport, String> {
        if compiled.xray_required && !self.xray_manager.is_installed() {
            return Err("XRAY_NOT_INSTALLED".to_string());
        }

        if let Some(ref xray_cfg) = compiled.xray_config {
            let xray_bin = self
                .xray_manager
                .resolve_binary_path()
                .ok_or_else(|| "XRAY_NOT_INSTALLED".to_string())?;
            let (xray_was_running, prev_xray_cfg, prev_xray_ports) = self.snapshot_xray_state();

            let mut xr_report = {
                let mut xr = self
                    .xray_supervisor
                    .lock()
                    .map_err(|_| "xray supervisor lock poisoned".to_string())?;
                xr.apply_config(&xray_bin, xray_cfg.clone(), &compiled.xray_probe_ports)
                    .map_err(|e| e.to_string())?
            };
            if !xr_report.ok {
                if xr_report.stderr.trim().is_empty() && !xr_report.stdout.trim().is_empty() {
                    xr_report.stderr = xr_report.stdout.clone();
                }
                return Ok(xr_report);
            }

            let sb_res = {
                let mut sup = self
                    .supervisor
                    .lock()
                    .map_err(|_| "supervisor lock poisoned".to_string())?;
                sup.apply_config(sing_box_bin, compiled.config.clone())
            };
            match sb_res {
                Ok(mut report) if report.ok => {
                    self.fallback_watchdog
                        .set_probe_endpoint(compiled.group_probe.clone());
                    for w in xr_report.deprecated_warnings {
                        report.deprecated_warnings.push(format!("xray: {}", w));
                    }
                    Ok(report)
                }
                Ok(report) => {
                    self.rollback_xray_state(
                        Some(&xray_bin),
                        xray_was_running,
                        prev_xray_cfg,
                        &prev_xray_ports,
                    );
                    Ok(report)
                }
                Err(err) => {
                    self.rollback_xray_state(
                        Some(&xray_bin),
                        xray_was_running,
                        prev_xray_cfg,
                        &prev_xray_ports,
                    );
                    Err(err.to_string())
                }
            }
        } else {
            let report = {
                let mut sup = self
                    .supervisor
                    .lock()
                    .map_err(|_| "supervisor lock poisoned".to_string())?;
                sup.apply_config(sing_box_bin, compiled.config.clone())
                    .map_err(|e| e.to_string())?
            };
            if report.ok {
                self.fallback_watchdog
                    .set_probe_endpoint(compiled.group_probe.clone());
                if let Ok(mut xr) = self.xray_supervisor.lock() {
                    xr.stop();
                }
            }
            Ok(report)
        }
    }

    async fn apply_privileged_dual_core_after_preflight(
        &self,
        sing_box_bin: &std::path::Path,
        compiled: &CompileOutput,
        mut preflight: PreflightReport,
        tun_mode: bool,
        timeout: Duration,
        stop_local_first: bool,
    ) -> Result<PreflightReport, String> {
        let (xray_was_running, prev_xray_cfg, prev_xray_ports) = self.snapshot_xray_state();
        let xray_bin = self.xray_manager.resolve_binary_path();

        if let Some(ref xray_cfg) = compiled.xray_config {
            let xb = xray_bin
                .as_deref()
                .ok_or_else(|| "XRAY_NOT_INSTALLED".to_string())?;
            let mut xr_report = {
                let mut xr = self
                    .xray_supervisor
                    .lock()
                    .map_err(|_| "xray supervisor lock poisoned".to_string())?;
                xr.apply_config(xb, xray_cfg.clone(), &compiled.xray_probe_ports)
                    .map_err(|e| e.to_string())?
            };
            if !xr_report.ok {
                if xr_report.stderr.trim().is_empty() && !xr_report.stdout.trim().is_empty() {
                    xr_report.stderr = xr_report.stdout.clone();
                }
                return Ok(xr_report);
            }
            for w in xr_report.deprecated_warnings {
                let prefixed = format!("xray: {}", w);
                if !preflight.deprecated_warnings.contains(&preflight_warning_norm(&prefixed)) {
                    preflight.deprecated_warnings.push(prefixed);
                }
            }
        }

        if stop_local_first {
            if let Ok(mut sup) = self.supervisor.lock() {
                sup.stop();
            }
        }

        let config_json = match serde_json::to_string(&compiled.config) {
            Ok(s) => s,
            Err(e) => {
                if compiled.xray_config.is_some() {
                    self.rollback_xray_state(
                        xray_bin.as_deref(),
                        xray_was_running,
                        prev_xray_cfg,
                        &prev_xray_ports,
                    );
                }
                return Err(e.to_string());
            }
        };

        let resp = match self
            .service_request(
                ServiceCommand::StartCore {
                    sing_box_path: sing_box_bin.to_string_lossy().to_string(),
                    config_json,
                    tun_mode,
                    gui_pid: Some(std::process::id()),
                },
                timeout,
            )
            .await
        {
            Ok(r) => r,
            Err(err) => {
                if compiled.xray_config.is_some() {
                    self.rollback_xray_state(
                        xray_bin.as_deref(),
                        xray_was_running,
                        prev_xray_cfg,
                        &prev_xray_ports,
                    );
                }
                return Err(err);
            }
        };

        if !resp.ok || !resp.core_running.unwrap_or(false) {
            if compiled.xray_config.is_some() {
                self.rollback_xray_state(
                    xray_bin.as_deref(),
                    xray_was_running,
                    prev_xray_cfg,
                    &prev_xray_ports,
                );
            }
            if !stop_local_first && resp.core_running == Some(false) {
                self.core_via_service.store(false, Ordering::Relaxed);
                self.tun_active.store(false, Ordering::Relaxed);
            }
            let msg = if resp.message.is_empty() {
                if stop_local_first {
                    "Privileged service failed to start sing-box".to_string()
                } else {
                    "Privileged service failed to reload proxy core".to_string()
                }
            } else {
                resp.message
            };
            if !stop_local_first {
                self.push_log("ERROR", format!("service reload failed: {}", msg));
            }
            return Err(msg);
        }

        self.fallback_watchdog
            .set_probe_endpoint(compiled.group_probe.clone());
        if compiled.xray_config.is_none() {
            if let Ok(mut xr) = self.xray_supervisor.lock() {
                xr.stop();
            }
        }
        Ok(preflight)
    }

    /// Starts ONLY the local non-privileged `sing-box` proxy core (and optional `xray`
    /// sidecar when required; never spawns UAC / WinDivert).
    pub async fn start_local_core_only(&self) -> Result<(CoreInfo, PreflightReport), String> {
        let bin = self.require_core_binary()?;
        let settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            store.load_settings().map_err(|e| e.to_string())?
        };
        let compiled = self.compile_current()?;
        let report = self.apply_local_dual_core(&bin, &compiled)?;
        if !report.ok {
            return Ok((self.build_core_info(), report));
        }
        self.core_via_service.store(false, Ordering::Relaxed);
        self.tun_active.store(false, Ordering::Relaxed);
        self.sync_clash_control(&settings).await;
        Ok((self.build_core_info(), report))
    }

    /// Safely toggles the OS system proxy via NetGuard.
    /// When `enabled == true`, verifies at least one node is configured, ensures the proxy core
    /// is installed and running (auto-starting local core if stopped), and only then enables the
    /// OS system proxy and persists `system_proxy_enabled = true`.
    pub async fn toggle_system_proxy_safe(
        &self,
        enabled: bool,
        log_prefix: &str,
    ) -> Result<CoreInfo, String> {
        if enabled {
            let (has_nodes, mixed_port) = {
                let store = self
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let has_nodes = !store.list_nodes().map_err(|e| e.to_string())?.is_empty();
                let settings = store.load_settings().map_err(|e| e.to_string())?;
                (has_nodes, settings.mixed_port)
            };

            if !has_nodes {
                return Err("NO_NODES_CONFIGURED".to_string());
            }

            if !self.is_core_running() {
                if !self.core_manager.is_installed() {
                    return Err("CORE_NOT_INSTALLED".to_string());
                }
                let (_info, report) = self.start_local_core_only().await?;
                if !report.ok {
                    return Err(format!(
                        "sing-box preflight failed (exit {}): {}",
                        report.exit_code, report.stderr
                    ));
                }
                if !self.is_core_running() {
                    return Err(
                        "Proxy core exited immediately after start; refusing to enable system proxy"
                            .to_string(),
                    );
                }
            }

            self.arm_system_proxy("127.0.0.1", mixed_port)
                .map_err(|e| e.to_string())?;

            let save_res = {
                let store = self
                    .store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let mut settings = store.load_settings().map_err(|e| e.to_string())?;
                settings.system_proxy_enabled = true;
                store.save_settings(&settings).map_err(|e| e.to_string())
            };
            if let Err(err) = save_res {
                let _ = self.disarm_system_proxy();
                return Err(err);
            }

            self.push_log(
                "INFO",
                format!(
                    "{}: enabled system proxy 127.0.0.1:{}",
                    log_prefix, mixed_port
                ),
            );
            return Ok(self.build_core_info());
        }

        self.disarm_system_proxy().map_err(|e| e.to_string())?;
        {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            let mut settings = store.load_settings().map_err(|e| e.to_string())?;
            settings.system_proxy_enabled = false;
            store.save_settings(&settings).map_err(|e| e.to_string())?;
        }
        self.push_log(
            "INFO",
            format!("{}: disabled system proxy & restored snapshot", log_prefix),
        );
        Ok(self.build_core_info())
    }

    pub async fn start_core_flow(&self) -> Result<(CoreInfo, PreflightReport), String> {
        let bin = self.require_core_binary()?;
        let (settings, app_rules) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            (
                store.load_settings().map_err(|e| e.to_string())?,
                store.list_app_proxy_rules().map_err(|e| e.to_string())?,
            )
        };
        let compiled = self.compile_current()?;
        if compiled.xray_required && !self.xray_manager.is_installed() {
            return Err("XRAY_NOT_INSTALLED".to_string());
        }

        // Determine if sing-box itself must run inside privileged bypax-service (TUN or macOS App Proxy utun).
        let needs_privileged_core = settings.tun_enabled
            || (cfg!(target_os = "macos") && settings.app_proxy_enabled);

        if needs_privileged_core {
            let preflight = self.run_dual_preflight(&bin, &compiled)?;
            if !preflight.ok {
                return Ok((self.build_core_info(), preflight));
            }
            self.ensure_service_connected().await?;
            let applied = self
                .apply_privileged_dual_core_after_preflight(
                    &bin,
                    &compiled,
                    preflight,
                    settings.tun_enabled,
                    Duration::from_secs(8),
                    true,
                )
                .await?;
            if !applied.ok {
                return Ok((self.build_core_info(), applied));
            }
            self.core_via_service.store(true, Ordering::Relaxed);
            self.tun_active
                .store(settings.tun_enabled, Ordering::Relaxed);
            self.app_proxy_active.store(
                !settings.tun_enabled && settings.app_proxy_enabled,
                Ordering::Relaxed,
            );
            self.send_service_heartbeat().await;
            self.sync_clash_control(&settings).await;
            return Ok((self.build_core_info(), applied));
        }

        // Non-privileged local sing-box startup (also serves Windows App Proxy via app-proxy-in).
        let report = self.apply_local_dual_core(&bin, &compiled)?;
        if !report.ok {
            return Ok((self.build_core_info(), report));
        }

        self.core_via_service.store(false, Ordering::Relaxed);
        self.tun_active.store(false, Ordering::Relaxed);
        self.sync_clash_control(&settings).await;

        // If Windows App Proxy is enabled in settings, attach WinDivert capture via bypax-service.
        if cfg!(target_os = "windows") && settings.app_proxy_enabled && !settings.tun_enabled {
            let sing_box_pid = self
                .supervisor
                .lock()
                .ok()
                .and_then(|mut s| s.require_running_pid().ok())
                .unwrap_or(0);
            match self.ensure_service_connected().await {
                Ok(()) => {
                    let cfg =
                        self.build_app_proxy_start_config(&settings, &app_rules, sing_box_pid)?;
                    match self
                        .service_request(
                            ServiceCommand::StartAppProxy { config: cfg },
                            Duration::from_secs(8),
                        )
                        .await
                    {
                        Ok(resp) if resp.ok => {
                            let running = resp
                                .app_proxy_status
                                .as_ref()
                                .map(|st| st.running)
                                .unwrap_or(true);
                            self.app_proxy_active.store(running, Ordering::Relaxed);
                            if running {
                                self.send_service_heartbeat().await;
                            }
                        }
                        Ok(resp) => {
                            self.push_log(
                                "WARN",
                                format!("app-proxy: auto-attach failed: {}", resp.message),
                            );
                        }
                        Err(err) => {
                            self.push_log(
                                "WARN",
                                format!("app-proxy: auto-attach IPC failed: {}", err),
                            );
                        }
                    }
                }
                Err(err) => {
                    self.push_log(
                        "WARN",
                        format!("app-proxy: service unavailable during core start: {}", err),
                    );
                }
            }
        }

        Ok((self.build_core_info(), report))
    }

    async fn sync_clash_control(&self, settings: &AppSettings) {
        if let Ok(client) = self.control_client(settings.control_port) {
            if client.wait_ready(2000).await {
                let _ = client.set_mode(settings.route_mode.as_str()).await;
                if let Some(ref main_id) = settings.main_node_id {
                    let selector_tag = main_id
                        .strip_prefix("chain:")
                        .map(bypax_core::compiler::chain_outbound_tag)
                        .unwrap_or_else(|| main_id.clone());
                    let _ = client.select_proxy("main-exit", &selector_tag).await;
                }
            }
        }
    }

    /// Restores any app-owned NetGuard system proxy snapshot and syncs persisted
    /// `system_proxy_enabled = false`. Never wipes pre-existing external proxies when
    /// NetGuard was not armed.
    pub fn restore_owned_system_proxy(&self, log_prefix: &str) -> Result<bool, String> {
        let restored = self.disarm_system_proxy().map_err(|e| e.to_string())?;
        if let Ok(store) = self.store.lock() {
            if let Ok(mut settings) = store.load_settings() {
                if settings.system_proxy_enabled {
                    settings.system_proxy_enabled = false;
                    let _ = store.save_settings(&settings);
                }
            }
        }
        if restored {
            self.push_log(
                "INFO",
                format!(
                    "{}: restored app-owned system proxy snapshot before stopping listener",
                    log_prefix
                ),
            );
        }
        Ok(restored)
    }

    async fn stop_core_processes_only(&self) {
        self.flush_active_connections();
        self.fallback_watchdog.set_probe_endpoint(None);
        if self.app_proxy_active.swap(false, Ordering::Relaxed) {
            let _ = self
                .service_request(ServiceCommand::StopAppProxy, Duration::from_secs(3))
                .await;
        }
        if self.core_via_service.swap(false, Ordering::Relaxed) {
            let _ = self
                .service_request(ServiceCommand::StopCore, Duration::from_secs(3))
                .await;
        }
        self.tun_active.store(false, Ordering::Relaxed);
        if let Ok(mut sup) = self.supervisor.lock() {
            sup.stop();
        }
        // Stop optional Xray sidecar strictly AFTER sing-box (local & privileged) has stopped.
        if let Ok(mut xr) = self.xray_supervisor.lock() {
            xr.stop();
        }
    }

    /// Manual core stop (main UI, tray, or CLI/MCP): restores app-owned system proxy
    /// snapshot BEFORE closing the proxy listener so clients never blackhole on a dead port.
    pub async fn stop_core_flow(&self) -> Result<CoreInfo, String> {
        self.restore_owned_system_proxy("stop-core")?;
        self.stop_core_processes_only().await;
        Ok(self.build_core_info())
    }

    /// Master Proxy Connect flow: starts core (and optional Xray sidecar), then restores
    /// the last saved takeover combination (defaulting to System Proxy on first run,
    /// keeping local-only if explicitly saved, or reporting `needs_auth_for` when saved
    /// Apps/TUN capture requires launching the privileged helper).
    pub async fn connect_proxy_flow(&self) -> Result<ConnectProxyResult, String> {
        let (initial_settings, has_nodes) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            (
                store.load_settings().map_err(|e| e.to_string())?,
                !store.list_nodes().map_err(|e| e.to_string())?.is_empty(),
            )
        };
        let (want_sys_proxy, want_capture) = resolve_connect_takeover_plan(&initial_settings);
        let service_connected = if want_capture != CaptureMode::Off {
            self.is_service_connected_now().await
        } else {
            false
        };

        if want_sys_proxy && !has_nodes {
            return Err("NO_NODES_CONFIGURED".to_string());
        }

        let bin = self.require_core_binary()?;
        let preflight = if !self.is_core_running() {
            if want_capture == CaptureMode::Tun && service_connected {
                let compiled = self.compile_current()?;
                if compiled.xray_required && !self.xray_manager.is_installed() {
                    return Err("XRAY_NOT_INSTALLED".to_string());
                }
                let report = self.run_dual_preflight(&bin, &compiled)?;
                if !report.ok {
                    return Ok(ConnectProxyResult {
                        core_info: self.build_core_info(),
                        settings: initial_settings,
                        capture_mode: self.current_capture_mode(),
                        preflight: report,
                        needs_auth_for: None,
                    });
                }
                report
            } else {
                let (core_info, report) = self.start_local_core_only().await?;
                if !report.ok {
                    return Ok(ConnectProxyResult {
                        core_info,
                        settings: initial_settings,
                        capture_mode: self.current_capture_mode(),
                        preflight: report,
                        needs_auth_for: None,
                    });
                }
                report
            }
        } else {
            PreflightReport {
                ok: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                deprecated_warnings: Vec::new(),
            }
        };

        if want_sys_proxy && want_capture != CaptureMode::Tun {
            let already_armed = self
                .netguard
                .lock()
                .map(|g| g.is_armed())
                .unwrap_or(false);
            if !already_armed || !initial_settings.system_proxy_enabled {
                self.toggle_system_proxy_safe(true, "connect-proxy").await?;
            }
        }

        let mut needs_auth_for: Option<CaptureMode> = None;
        if want_capture != CaptureMode::Off {
            if service_connected {
                if self.current_capture_mode() != want_capture {
                    self.apply_capture_mode(want_capture).await?;
                }
            } else {
                needs_auth_for = Some(want_capture);
            }
        }

        let final_settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            store.load_settings().map_err(|e| e.to_string())?
        };
        let final_capture = self.current_capture_mode();
        let final_core = self.build_core_info();
        self.push_log(
            "INFO",
            format!(
                "proxy: connected (sys_proxy={}, capture={}, needs_auth={:?})",
                final_settings.system_proxy_enabled,
                final_capture.as_str(),
                needs_auth_for
            ),
        );
        Ok(ConnectProxyResult {
            core_info: final_core,
            settings: final_settings,
            capture_mode: final_capture,
            preflight,
            needs_auth_for,
        })
    }

    /// Master Proxy Disconnect flow: snapshots active `(system_proxy_enabled, capture_mode)`
    /// into `last_takeover_sys_proxy` and `last_takeover_capture_mode` before stopping
    /// NetGuard, App Proxy/TUN, `sing-box`, and `xray` sidecar cleanly.
    pub async fn disconnect_proxy_flow(&self) -> Result<CoreInfo, String> {
        let live_capture = self.current_capture_mode();
        let netguard_armed = self
            .netguard
            .lock()
            .map(|g| g.is_armed())
            .unwrap_or(false);

        let (snap_sys, snap_cap) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            let mut settings = store.load_settings().map_err(|e| e.to_string())?;
            let effective_sys = if live_capture == CaptureMode::Tun {
                false
            } else {
                netguard_armed || settings.system_proxy_enabled
            };
            let effective_cap = live_capture.as_str().to_string();
            settings.last_takeover_sys_proxy = Some(effective_sys);
            settings.last_takeover_capture_mode = Some(effective_cap.clone());
            settings.app_proxy_enabled = false;
            settings.tun_enabled = false;
            store.save_settings(&settings).map_err(|e| e.to_string())?;
            (effective_sys, effective_cap)
        };

        let info = self.stop_core_flow().await?;
        self.push_log(
            "INFO",
            format!(
                "proxy: disconnected cleanly (saved takeover sys_proxy={}, capture={})",
                snap_sys, snap_cap
            ),
        );
        Ok(info)
    }

    /// Internal core stop used solely during binary swap/restart where the core will be
    /// restarted immediately on the same port. Callers MUST invoke
    /// `restore_system_proxy_after_core_failure` if the subsequent restart fails.
    pub async fn stop_core_for_restart(&self) -> CoreInfo {
        self.stop_core_processes_only().await;
        self.build_core_info()
    }

    /// Safety net for internal core swap/restart: if bringing the core back up fails,
    /// restore any app-owned system proxy snapshot so the OS is never left pointing to a dead port.
    pub fn restore_system_proxy_after_core_failure(&self, reason: &str) {
        match self.restore_owned_system_proxy("core-restart-fallback") {
            Ok(true) => {
                self.push_log(
                    "WARN",
                    format!(
                        "netguard: restored system proxy because core restart failed ({})",
                        reason
                    ),
                );
            }
            Ok(false) => {}
            Err(err) => {
                self.push_log(
                    "ERROR",
                    format!(
                        "netguard: failed to restore system proxy after core restart failure ({}): {}",
                        reason, err
                    ),
                );
            }
        }
    }

    pub async fn apply_capture_mode(&self, mode: CaptureMode) -> Result<CaptureModeResult, String> {
        let prev_settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            store.load_settings().map_err(|e| e.to_string())?
        };
        let was_core_running = self.is_core_running();

        let (want_app, want_tun) = match mode {
            CaptureMode::Off => (false, false),
            CaptureMode::Apps => (true, false),
            CaptureMode::Tun => (false, true),
        };

        {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            let mut updated = prev_settings.clone();
            updated.app_proxy_enabled = want_app;
            updated.tun_enabled = want_tun;
            store.save_settings(&updated).map_err(|e| e.to_string())?;
        }

        let res: Result<(), String> = async {
            match mode {
                CaptureMode::Off => {
                    if self.app_proxy_active.swap(false, Ordering::Relaxed) {
                        let _ = self
                            .service_request(ServiceCommand::StopAppProxy, Duration::from_secs(3))
                            .await;
                    }
                    let had_service_core = self.core_via_service.swap(false, Ordering::Relaxed);
                    self.tun_active.store(false, Ordering::Relaxed);
                    if had_service_core {
                        let _ = self
                            .service_request(ServiceCommand::StopCore, Duration::from_secs(3))
                            .await;
                    }
                    if was_core_running {
                        // Keep local proxy core running cleanly without capture.
                        let _ = self.start_core_flow().await?;
                    }
                    self.push_log("INFO", "capture: switched capture mode -> off");
                    Ok(())
                }
                CaptureMode::Apps => {
                    let bin = self.require_core_binary()?;
                    let pre_compiled = self.compile_current()?;
                    if pre_compiled.xray_required && !self.xray_manager.is_installed() {
                        return Err("XRAY_NOT_INSTALLED".to_string());
                    }
                    self.ensure_service_connected().await?;

                    if cfg!(target_os = "windows") {
                        // Stop privileged TUN core if active so local sing-box owns ports.
                        if self.core_via_service.swap(false, Ordering::Relaxed) {
                            let _ = self
                                .service_request(ServiceCommand::StopCore, Duration::from_secs(3))
                                .await;
                        }
                        self.tun_active.store(false, Ordering::Relaxed);

                        let (settings, app_rules) = {
                            let store = self
                                .store
                                .lock()
                                .map_err(|_| "store lock poisoned".to_string())?;
                            (
                                store.load_settings().map_err(|e| e.to_string())?,
                                store.list_app_proxy_rules().map_err(|e| e.to_string())?,
                            )
                        };
                        let compiled = self.compile_current()?;
                        let report = self.apply_local_dual_core(&bin, &compiled)?;
                        if !report.ok {
                            return Err(format!(
                                "sing-box preflight failed (exit {}): {}",
                                report.exit_code, report.stderr
                            ));
                        }
                        self.sync_clash_control(&settings).await;
                        let sing_box_pid = self
                            .supervisor
                            .lock()
                            .ok()
                            .and_then(|mut s| s.require_running_pid().ok())
                            .unwrap_or(0);

                        let start_cfg =
                            self.build_app_proxy_start_config(&settings, &app_rules, sing_box_pid)?;
                        let resp = self
                            .service_request(
                                ServiceCommand::StartAppProxy { config: start_cfg },
                                Duration::from_secs(8),
                            )
                            .await?;
                        if resp.ok {
                            if let Some(st) = resp.app_proxy_status {
                                if st.running {
                                    self.app_proxy_active.store(true, Ordering::Relaxed);
                                    self.send_service_heartbeat().await;
                                    self.push_log(
                                        "INFO",
                                        format!(
                                            "capture: Windows App Proxy active (port={}, rules={})",
                                            settings.app_proxy_port, st.active_rules
                                        ),
                                    );
                                    Ok(())
                                } else {
                                    Err(st.last_error.unwrap_or_else(|| {
                                        "WinDivert App Proxy did not enter running state".to_string()
                                    }))
                                }
                            } else {
                                self.app_proxy_active.store(true, Ordering::Relaxed);
                                self.send_service_heartbeat().await;
                                Ok(())
                            }
                        } else {
                            Err(resp.message)
                        }
                    } else {
                        // macOS / Linux: run sing-box utun with .app process_path_regex inside bypax-service.
                        let (_info, report) = self.start_core_flow().await?;
                        if !report.ok {
                            return Err(format!(
                                "sing-box preflight failed (exit {}): {}",
                                report.exit_code, report.stderr
                            ));
                        }
                        self.push_log("INFO", "capture: macOS/Unix App Proxy utun mode active");
                        Ok(())
                    }
                }
                CaptureMode::Tun => {
                    let _bin = self.require_core_binary()?;
                    let pre_compiled = self.compile_current()?;
                    if pre_compiled.xray_required && !self.xray_manager.is_installed() {
                        return Err("XRAY_NOT_INSTALLED".to_string());
                    }
                    self.ensure_service_connected().await?;

                    // Mutual exclusion: stop WinDivert App Proxy before starting TUN.
                    if self.app_proxy_active.swap(false, Ordering::Relaxed) {
                        let _ = self
                            .service_request(ServiceCommand::StopAppProxy, Duration::from_secs(3))
                            .await;
                    }
                    let (_info, report) = self.start_core_flow().await?;
                    if !report.ok {
                        return Err(format!(
                            "sing-box TUN preflight failed (exit {}): {}",
                            report.exit_code, report.stderr
                        ));
                    }
                    // Smart Takeover Linkage: automatically disarm redundant System Proxy when
                    // switching to Full TUN so OS traffic is never double-proxied.
                    if let Err(err) = self.restore_owned_system_proxy("tun-auto-disarm") {
                        self.push_log(
                            "WARN",
                            format!(
                                "capture: TUN active but failed to disarm redundant system proxy: {}",
                                err
                            ),
                        );
                    }
                    self.push_log("INFO", "capture: Full TUN mode active via bypax-service");
                    Ok(())
                }
            }
        }
        .await;

        if let Err(err) = res {
            // Roll back persisted capture settings on failure (e.g., UAC cancelled or missing driver).
            if let Ok(store) = self.store.lock() {
                let _ = store.save_settings(&prev_settings);
            }
            if let Ok(mut err_g) = self.last_service_error.lock() {
                if err.contains("UAC_CANCELLED") {
                    // User intentionally dismissed UAC prompt: do not leave a sticky fault banner.
                    *err_g = None;
                } else {
                    let installed = self.is_service_installed_on_os();
                    let kind = classify_service_error_kind(&err, installed, true);
                    if kind.is_some() {
                        *err_g = Some((err.clone(), kind));
                    } else {
                        *err_g = None;
                    }
                }
            }
            return Err(err);
        }

        let service_status = self.query_service_status().await;
        let app_proxy_status = self.query_app_proxy_status().await;
        let compiled = self.compile_current()?;

        Ok(CaptureModeResult {
            capture_mode: self.current_capture_mode(),
            core_info: self.build_core_info(),
            service_status,
            app_proxy_status,
            compiled,
        })
    }

    /// Synchronizes the running Windows `bypax-service` App Proxy engine with the current
    /// rules, settings, and live local `sing-box` PID (so core reloads never trigger a
    /// watchdog false-positive or leave the new `sing-box` PID unexempted).
    pub async fn sync_app_proxy_with_helper(&self, reason: &str) -> bool {
        if !cfg!(target_os = "windows") || !self.app_proxy_active.load(Ordering::Relaxed) {
            return false;
        }
        let (settings, app_rules) = match self.store.lock() {
            Ok(store) => match (store.load_settings(), store.list_app_proxy_rules()) {
                (Ok(s), Ok(r)) => (s, r),
                _ => return false,
            },
            Err(_) => return false,
        };
        let sing_box_pid = self
            .supervisor
            .lock()
            .ok()
            .and_then(|mut s| s.require_running_pid().ok())
            .unwrap_or(0);
        let Ok(cfg) = self.build_app_proxy_start_config(&settings, &app_rules, sing_box_pid)
        else {
            return false;
        };

        match self
            .service_request(
                ServiceCommand::ReloadAppProxy {
                    config: cfg.clone(),
                },
                Duration::from_secs(4),
            )
            .await
        {
            Ok(resp)
                if resp.ok
                    && resp
                        .app_proxy_status
                        .as_ref()
                        .is_some_and(|st| st.running) =>
            {
                self.push_log(
                    "INFO",
                    format!(
                        "app-proxy: synced helper ({reason}, core_pid={sing_box_pid}, rules={})",
                        app_rules.iter().filter(|r| r.enabled).count()
                    ),
                );
                true
            }
            Ok(resp) if resp.message.to_ascii_lowercase().contains("not running") => {
                // Recover seamlessly if the helper paused App Proxy during a slow core restart.
                match self
                    .service_request(
                        ServiceCommand::StartAppProxy { config: cfg },
                        Duration::from_secs(8),
                    )
                    .await
                {
                    Ok(start_resp)
                        if start_resp.ok
                            && start_resp
                                .app_proxy_status
                                .as_ref()
                                .is_some_and(|st| st.running) =>
                    {
                        self.push_log(
                            "INFO",
                            format!(
                                "app-proxy: resumed helper after {reason} (core_pid={sing_box_pid})"
                            ),
                        );
                        true
                    }
                    Ok(start_resp) => {
                        self.push_log(
                            "WARN",
                            format!(
                                "app-proxy: failed to resume helper after {reason}: {}",
                                start_resp.message
                            ),
                        );
                        false
                    }
                    Err(err) => {
                        self.push_log(
                            "WARN",
                            format!("app-proxy: IPC error resuming helper after {reason}: {err}"),
                        );
                        false
                    }
                }
            }
            Ok(resp) => {
                self.push_log(
                    "WARN",
                    format!("app-proxy: reload sync failed ({reason}): {}", resp.message),
                );
                false
            }
            Err(err) => {
                self.push_log(
                    "WARN",
                    format!("app-proxy: reload IPC error ({reason}): {err}"),
                );
                false
            }
        }
    }

    pub async fn sync_app_proxy_if_running(&self) -> bool {
        if !self.app_proxy_active.load(Ordering::Relaxed) {
            return false;
        }
        if cfg!(target_os = "windows") {
            // Reload local sing-box first so any new auth_user bindings exist before WinDivert dials them.
            let _ = self.reload_core_if_running();
            let settings_opt = self.store.lock().ok().and_then(|s| s.load_settings().ok());
            if let Some(settings) = settings_opt {
                self.sync_clash_control(&settings).await;
            }
            self.sync_app_proxy_with_helper("rule update").await
        } else {
            self.reload_core_if_running_async().await.is_ok()
        }
    }

    pub fn reload_core_if_running(&self) -> Result<Option<PreflightReport>, String> {
        let running = self
            .supervisor
            .lock()
            .map(|mut s| s.is_running())
            .unwrap_or(false);
        let Some(bin_path) = self.core_manager.resolve_binary_path() else {
            return Ok(None);
        };
        if !running {
            return Ok(None);
        }
        let compiled = self.compile_current()?;
        self.apply_local_reload(&bin_path, &compiled)
    }

    fn apply_local_reload(
        &self,
        bin_path: &std::path::Path,
        compiled: &CompileOutput,
    ) -> Result<Option<PreflightReport>, String> {
        let running = self
            .supervisor
            .lock()
            .map(|mut s| s.is_running())
            .unwrap_or(false);
        if !running {
            return Ok(None);
        }
        let report = match self.apply_local_dual_core(bin_path, compiled) {
            Ok(r) => r,
            Err(e) => {
                if e == "XRAY_NOT_INSTALLED" {
                    return Err(e);
                }
                let msg = format!("reload failed: {}", e);
                self.push_log("ERROR", &msg);
                return Err(msg);
            }
        };
        if !report.ok {
            self.push_log(
                "ERROR",
                format!("reload blocked by preflight (exit {})", report.exit_code),
            );
        }
        Ok(Some(report))
    }

    async fn reload_core_with_candidate_async(
        &self,
        candidate_settings: &AppSettings,
        compiled: &CompileOutput,
        sync_app_proxy_after: bool,
    ) -> Result<Option<PreflightReport>, String> {
        if self.core_via_service.load(Ordering::Relaxed) {
            let Some(bin_path) = self.core_manager.resolve_binary_path() else {
                return Ok(None);
            };
            if compiled.xray_required && !self.xray_manager.is_installed() {
                return Err("XRAY_NOT_INSTALLED".to_string());
            }
            let preflight = self.run_dual_preflight(&bin_path, compiled)?;
            if !preflight.ok {
                self.push_log(
                    "ERROR",
                    format!(
                        "service reload blocked by preflight (exit {})",
                        preflight.exit_code
                    ),
                );
                return Ok(Some(preflight));
            }
            let tun_mode = self.tun_active.load(Ordering::Relaxed);
            let applied = self
                .apply_privileged_dual_core_after_preflight(
                    &bin_path,
                    compiled,
                    preflight,
                    tun_mode,
                    Duration::from_secs(6),
                    false,
                )
                .await?;
            if !applied.ok {
                self.push_log(
                    "ERROR",
                    format!(
                        "service reload blocked by sidecar preflight (exit {})",
                        applied.exit_code
                    ),
                );
                return Ok(Some(applied));
            }
            self.sync_clash_control(candidate_settings).await;
            return Ok(Some(applied));
        }

        let running = self
            .supervisor
            .lock()
            .map(|mut s| s.is_running())
            .unwrap_or(false);
        if !running {
            return Ok(None);
        }
        let Some(bin_path) = self.core_manager.resolve_binary_path() else {
            return Ok(None);
        };
        let report = self.apply_local_reload(&bin_path, compiled)?;
        if report.as_ref().is_some_and(|r| r.ok) {
            self.sync_clash_control(candidate_settings).await;
            if sync_app_proxy_after
                && cfg!(target_os = "windows")
                && self.app_proxy_active.load(Ordering::Relaxed)
            {
                self.sync_app_proxy_with_helper("core reload").await;
            }
        }
        Ok(report)
    }

    pub async fn reload_core_if_running_async(&self) -> Result<Option<PreflightReport>, String> {
        if !self.is_core_running() {
            return Ok(None);
        }
        let settings = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            store.load_settings().map_err(|e| e.to_string())?
        };
        let compiled = self.compile_with_settings(&settings)?;
        self.reload_core_with_candidate_async(&settings, &compiled, true)
            .await
    }

    fn validate_candidate_ports(
        settings: &AppSettings,
        extra_ports: &[bypax_core::model::InboundPort],
    ) -> Result<(), String> {
        if settings.mixed_port == 0 {
            return Err("Mixed listen port must be between 1 and 65535".to_string());
        }
        if settings.control_port == 0 {
            return Err("Control port must be between 1 and 65535".to_string());
        }
        if settings.mixed_port == settings.control_port {
            return Err(format!(
                "Mixed listen port ({}) cannot match control port ({})",
                settings.mixed_port, settings.control_port
            ));
        }
        if cfg!(target_os = "windows") && settings.app_proxy_enabled {
            if settings.app_proxy_port == 0 {
                return Err("App Proxy listen port must be between 1 and 65535".to_string());
            }
            if settings.app_proxy_port == settings.mixed_port
                || settings.app_proxy_port == settings.control_port
            {
                return Err(format!(
                    "App Proxy port ({}) conflicts with mixed/control port",
                    settings.app_proxy_port
                ));
            }
        }
        for ep in extra_ports.iter().filter(|p| p.enabled) {
            if ep.port == settings.mixed_port || ep.port == settings.control_port {
                return Err(format!(
                    "Listen port {} conflicts with dedicated inbound port :{}",
                    ep.port, ep.port
                ));
            }
        }
        Ok(())
    }

    fn probe_local_port_available(port: u16, label: &str) -> Result<(), String> {
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
            .map(drop)
            .map_err(|e| format!("{} port {} is unavailable: {}", label, port, e))
    }

    /// Transactionally validates candidate settings, verifies core reload (when running),
    /// and ONLY THEN switches an armed system proxy and commits persisted settings to SQLite.
    /// On any failure, active listener, system proxy, and saved settings remain consistent.
    pub async fn apply_settings_update(&self, settings: AppSettings) -> Result<CompileOutput, String> {
        let (prev_settings, extra_ports) = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            (
                store.load_settings().map_err(|e| e.to_string())?,
                store.list_inbound_ports().map_err(|e| e.to_string())?,
            )
        };

        Self::validate_candidate_ports(&settings, &extra_ports)?;
        let compiled = self.compile_with_settings(&settings)?;

        let prev_port = prev_settings.mixed_port;
        let prev_control_port = prev_settings.control_port;
        let prev_app_port = prev_settings.app_proxy_port;
        let prev_autostart = prev_settings.launch_at_login;
        let port_changed = prev_port != settings.mixed_port;
        let needs_core_reload = prev_settings.affects_core_config(&settings);
        let needs_app_proxy_sync = prev_settings.affects_app_proxy_engine(&settings);
        let core_was_running = self.is_core_running();

        let mut core_reloaded = false;
        if core_was_running && needs_core_reload {
            if port_changed {
                Self::probe_local_port_available(settings.mixed_port, "Mixed listen")?;
            }
            if prev_control_port != settings.control_port {
                Self::probe_local_port_available(settings.control_port, "Control")?;
            }
            if cfg!(target_os = "windows")
                && settings.app_proxy_enabled
                && prev_app_port != settings.app_proxy_port
            {
                Self::probe_local_port_available(settings.app_proxy_port, "App Proxy")?;
            }

            match self
                .reload_core_with_candidate_async(&settings, &compiled, false)
                .await
            {
                Ok(Some(report)) if report.ok => {
                    core_reloaded = true;
                }
                Ok(Some(report)) => {
                    if !self.is_core_running() {
                        self.restore_system_proxy_after_core_failure(
                            "settings reload preflight left core stopped",
                        );
                    }
                    let detail = report.stderr.trim();
                    return Err(if detail.is_empty() {
                        format!(
                            "Core reload rejected by preflight check (exit {})",
                            report.exit_code
                        )
                    } else {
                        format!(
                            "Core reload rejected by preflight check (exit {}): {}",
                            report.exit_code, detail
                        )
                    });
                }
                Ok(None) => {
                    if !self.is_core_running() {
                        self.restore_system_proxy_after_core_failure(
                            "settings reload aborted because core is no longer running",
                        );
                    }
                    return Err("CORE_NOT_INSTALLED".to_string());
                }
                Err(err) => {
                    if !self.is_core_running() {
                        self.restore_system_proxy_after_core_failure(
                            "settings reload and rollback left core stopped",
                        );
                    }
                    return Err(err);
                }
            }
        }

        let mut autostart_changed = false;
        if prev_autostart != settings.launch_at_login {
            if let Err(err) = bypax_core::autostart::set_autostart_enabled(settings.launch_at_login)
            {
                if core_reloaded {
                    if let Ok(prev_compiled) = self.compile_with_settings(&prev_settings) {
                        let _ = self
                            .reload_core_with_candidate_async(&prev_settings, &prev_compiled, false)
                            .await;
                    }
                    if !self.is_core_running() {
                        self.restore_system_proxy_after_core_failure(
                            "settings rollback after autostart failure left core stopped",
                        );
                    }
                }
                return Err(err.to_string());
            }
            autostart_changed = true;
            self.push_log(
                "INFO",
                format!(
                    "autostart: {} launch at OS login",
                    if settings.launch_at_login {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ),
            );
        }

        let mut proxy_port_switched = false;
        if port_changed {
            let switch_res = self
                .rearm_system_proxy_if_armed("127.0.0.1", settings.mixed_port)
                .map_err(|e| e.to_string());
            match switch_res {
                Ok(switched) => proxy_port_switched = switched,
                Err(err) => {
                    if autostart_changed {
                        let _ = bypax_core::autostart::set_autostart_enabled(prev_autostart);
                    }
                    if core_reloaded {
                        if let Ok(prev_compiled) = self.compile_with_settings(&prev_settings) {
                            let _ = self
                                .reload_core_with_candidate_async(
                                    &prev_settings,
                                    &prev_compiled,
                                    false,
                                )
                                .await;
                        }
                        if !self.is_core_running() {
                            self.restore_system_proxy_after_core_failure(
                                "settings rollback after proxy switch failure left core stopped",
                            );
                        }
                    }
                    return Err(format!(
                        "Failed to update system proxy to port {}: {}",
                        settings.mixed_port, err
                    ));
                }
            }
        }

        let save_res = {
            let store = self
                .store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            store.save_settings(&settings).map_err(|e| e.to_string())
        };
        if let Err(err) = save_res {
            if proxy_port_switched {
                let _ = self.arm_system_proxy("127.0.0.1", prev_port);
            }
            if autostart_changed {
                let _ = bypax_core::autostart::set_autostart_enabled(prev_autostart);
            }
            if core_reloaded {
                if let Ok(prev_compiled) = self.compile_with_settings(&prev_settings) {
                    let _ = self
                        .reload_core_with_candidate_async(&prev_settings, &prev_compiled, false)
                        .await;
                }
                if !self.is_core_running() {
                    self.restore_system_proxy_after_core_failure(
                        "settings rollback after persistence failure left core stopped",
                    );
                }
            }
            return Err(err);
        }

        if prev_settings.latency_strip_handshake != settings.latency_strip_handshake
            || prev_settings.latency_test_url != settings.latency_test_url
        {
            self.fallback_watchdog.invalidate_probe_cache();
        }

        if cfg!(target_os = "windows") && self.app_proxy_active.load(Ordering::Relaxed) {
            if core_reloaded {
                self.sync_app_proxy_with_helper("core reload").await;
            } else if needs_app_proxy_sync {
                self.sync_app_proxy_with_helper("settings update").await;
            }
        }

        Ok(compiled)
    }

    /// Queries Plane 1 `LookupAppProxyOrigins` and `AppProxyStatus` to attribute
    /// `app-proxy-in` connections to real ancestor -> process chains (never leaking
    /// `bypax-service.exe`) and appends `local_direct`/`local_reject` rows without
    /// double-counting proxied traffic.
    /// Enriches WinDivert `app_proxy` connections with process/ancestor origins only when
    /// actual `app_proxy` sockets exist. Makes zero IPC calls on macOS or when no WinDivert
    /// sockets are present.
    pub async fn enrich_connections_origins_only(&self, conns: &mut [ConnectionItem]) {
        let app_ports: Vec<u16> = conns
            .iter()
            .filter(|c| c.source_kind == "app_proxy")
            .filter_map(|c| c.source_port)
            .collect();
        if app_ports.is_empty() {
            return;
        }

        let origins: HashMap<u16, FlowOriginDto> = match self
            .service_request(
                ServiceCommand::LookupAppProxyOrigins {
                    local_ports: app_ports,
                },
                Duration::from_millis(350),
            )
            .await
        {
            Ok(resp) if resp.ok => resp
                .origins
                .unwrap_or_default()
                .into_iter()
                .map(|o| (o.local_port, o))
                .collect(),
            _ => HashMap::new(),
        };

        for conn in conns.iter_mut() {
            if conn.source_kind != "app_proxy" {
                continue;
            }
            if let Some(origin) = conn.source_port.and_then(|p| origins.get(&p)) {
                conn.process = origin.process_name.clone();
                conn.pid = Some(origin.pid);
                conn.ancestor_app = origin.ancestor_name.clone();
                conn.ancestor_chain = origin.ancestor_chain.clone();
                conn.app_rule_name = if origin.rule_name.is_empty() {
                    None
                } else {
                    Some(origin.rule_name.clone())
                };
                conn.origin_expired = origin.expired;
            } else {
                // Never leak bypax-service.exe into the UI when an origin entry expired.
                let lower = conn.process.to_ascii_lowercase();
                if lower.is_empty() || lower.contains("bypax-service") || lower.contains("service") {
                    conn.process = "App Proxy (origin expired)".to_string();
                }
                conn.origin_expired = true;
            }
        }
    }

    pub async fn enrich_connections_with_origins(
        &self,
        conns: &mut Vec<ConnectionItem>,
    ) -> (Option<AppProxyStatusDto>, u64, u64) {
        let app_running = self.app_proxy_active.load(Ordering::Relaxed);
        let has_app_ports = conns
            .iter()
            .any(|c| c.source_kind == "app_proxy" && c.source_port.is_some());
        if !app_running && !has_app_ports {
            return (None, 0, 0);
        }

        if has_app_ports {
            self.enrich_connections_origins_only(conns).await;
        }

        let status = self.query_app_proxy_status().await;
        let mut local_direct_bytes = 0u64;
        let mut local_reject_count = 0u64;

        if let Some(ref st) = status {
            local_direct_bytes = st.stats.local_direct_bytes_tx + st.stats.local_direct_bytes_rx;
            local_reject_count = st.stats.local_reject_connections;
            for local in st.stats.local_connections.iter().filter(|c| c.active) {
                conns.push(ConnectionItem {
                    id: local.id.clone(),
                    process: local.process_name.clone(),
                    destination: local.destination.clone(),
                    inbound: "App Proxy".to_string(),
                    rule: if local.rule_name.is_empty() {
                        local.local_action.clone()
                    } else {
                        local.rule_name.clone()
                    },
                    chain: vec![local.local_action.clone()],
                    upload_bytes: local.upload_bytes,
                    download_bytes: local.download_bytes,
                    start: local.started_at.clone(),
                    source_port: None,
                    source_kind: "app_proxy".to_string(),
                    ancestor_app: local.ancestor_app.clone(),
                    ancestor_chain: local.ancestor_chain.clone(),
                    pid: local.pid,
                    app_rule_name: if local.rule_name.is_empty() {
                        None
                    } else {
                        Some(local.rule_name.clone())
                    },
                    origin_expired: false,
                    local_action: Some(local.local_action.clone()),
                });
            }
        }

        (status, local_direct_bytes, local_reject_count)
    }

    fn has_service_sync_target(&self) -> bool {
        self.service_pid.load(Ordering::Relaxed) > 0
            || self.app_proxy_active.load(Ordering::Relaxed)
            || self.core_via_service.load(Ordering::Relaxed)
    }

    /// Incrementally pulls new logs from `bypax-service` (service-managed `sing-box` in TUN
    /// or macOS App Proxy mode plus `bypax-appproxy` direct/reject events) into the GUI `LogRing`.
    pub async fn sync_service_logs(&self) {
        if !self.has_service_sync_target() {
            return;
        }
        let mut since_seq = self.service_log_seq.load(Ordering::Acquire);
        for attempt in 0..2 {
            let Ok(resp) = self
                .service_request(
                    ServiceCommand::GetLogs {
                        since_seq,
                        limit: 400,
                    },
                    Duration::from_millis(350),
                )
                .await
            else {
                return;
            };
            if !resp.ok {
                return;
            }
            let latest = resp.latest_log_seq.unwrap_or(0);
            if latest < since_seq && attempt == 0 {
                // Privileged service restarted with a fresh sequence counter; resync from 0.
                self.service_log_seq.store(0, Ordering::Release);
                since_seq = 0;
                continue;
            }
            if let Some(entries) = resp.logs {
                if !entries.is_empty() {
                    if let Ok(mut guard) = self.logs.lock() {
                        for entry in entries {
                            guard.push_external(entry.timestamp, entry.level, entry.message);
                        }
                    }
                }
            }
            if latest > since_seq {
                self.service_log_seq.store(latest, Ordering::Release);
            }
            break;
        }
    }

    /// Incrementally pulls closed `local_direct` / `local_reject` connections from `bypax-service`
    /// and feeds them into `ConnectionTracker` so every non-core flow enters History & Platforms
    /// with its exact final byte totals.
    pub async fn sync_closed_app_proxy_connections(&self) {
        if !self.has_service_sync_target() {
            return;
        }
        let mut since_seq = self.app_proxy_closed_seq.load(Ordering::Acquire);
        for attempt in 0..2 {
            let Ok(resp) = self
                .service_request(
                    ServiceCommand::GetAppProxyClosed {
                        since_seq,
                        limit: 512,
                    },
                    Duration::from_millis(350),
                )
                .await
            else {
                return;
            };
            if !resp.ok {
                return;
            }
            let latest = resp.latest_closed_seq.unwrap_or(0);
            if latest < since_seq && attempt == 0 {
                self.app_proxy_closed_seq.store(0, Ordering::Release);
                since_seq = 0;
                continue;
            }
            if let Some(closed) = resp.closed_connections {
                if !closed.is_empty() {
                    let batch = self
                        .conn_tracker
                        .lock()
                        .ok()
                        .and_then(|mut t| t.queue_closed_local(&closed));
                    if let Some(records) = batch {
                        if !records.is_empty() {
                            if let Ok(mut store) = self.store.lock() {
                                let _ = store.insert_connection_history(&records);
                            }
                        }
                    }
                }
            }
            if latest > since_seq {
                self.app_proxy_closed_seq.store(latest, Ordering::Release);
            }
            break;
        }
    }

    /// Single-flight live monitor snapshot collector shared by the 1s background collector
    /// and the `get_live_monitor` Tauri command so both never race on `traffic_cursor` or
    /// issue duplicate `GET /connections` requests.
    pub async fn collect_live_monitor_snapshot(
        &self,
        max_cache_age: Option<Duration>,
    ) -> CachedMonitorSnapshot {
        let running = self.is_core_running();
        if let Some(max_age) = max_cache_age {
            if let Ok(guard) = self.last_monitor_snapshot.lock() {
                if let Some(ref snap) = *guard {
                    if snap.core_running == running && snap.updated_at.elapsed() <= max_age {
                        return snap.clone();
                    }
                }
            }
        }

        let _collect_guard = self.monitor_collect_lock.lock().await;

        let running = self.is_core_running();
        if let Some(max_age) = max_cache_age {
            if let Ok(guard) = self.last_monitor_snapshot.lock() {
                if let Some(ref snap) = *guard {
                    if snap.core_running == running && snap.updated_at.elapsed() <= max_age {
                        return snap.clone();
                    }
                }
            }
        }

        let control_port = self
            .store
            .lock()
            .ok()
            .and_then(|s| s.load_settings().ok())
            .map(|s| s.control_port)
            .unwrap_or(9090);

        let mut connections = Vec::new();
        let mut core_fetched = false;
        let mut core_up_total = 0u64;
        let mut core_down_total = 0u64;
        let mut memory_bytes = 0u64;

        if running {
            if let Ok(client) = self.control_client(control_port) {
                if let Ok((conns, up_total, down_total, mem)) = client.get_connections().await {
                    connections = conns;
                    core_up_total = up_total;
                    core_down_total = down_total;
                    memory_bytes = mem;
                    core_fetched = true;
                }
            }
        }

        let (app_proxy_status, local_direct_bytes, local_reject_count) =
            self.enrich_connections_with_origins(&mut connections).await;

        self.sync_closed_app_proxy_connections().await;
        self.sync_service_logs().await;

        let (local_up_total, local_down_total) = app_proxy_status
            .as_ref()
            .map(|st| {
                (
                    Some(st.stats.local_direct_bytes_tx),
                    Some(st.stats.local_direct_bytes_rx),
                )
            })
            .unwrap_or((None, None));

        let traffic = if running && core_fetched {
            self.record_connections_snapshot(&connections);
            self.update_traffic_sample_with_local(
                true,
                core_up_total,
                core_down_total,
                local_up_total,
                local_down_total,
                memory_bytes,
                connections.len(),
            )
        } else if running {
            self.fresh_cached_traffic(true, Duration::from_secs(10))
                .unwrap_or(TrafficSample {
                    up_bytes_per_sec: 0,
                    down_bytes_per_sec: 0,
                    memory_bytes: 0,
                    active_connections: connections.len(),
                })
        } else {
            self.update_traffic_sample(false, 0, 0, 0, 0)
        };

        let snapshot = CachedMonitorSnapshot {
            core_running: running,
            connections,
            traffic,
            app_proxy_status,
            local_direct_bytes,
            local_reject_count,
            updated_at: Instant::now(),
        };
        if let Ok(mut guard) = self.last_monitor_snapshot.lock() {
            *guard = Some(snapshot.clone());
        }
        snapshot
    }

    pub async fn perform_service_action(
        &self,
        action: &str,
    ) -> Result<PrivilegedServiceStatus, String> {
        match action {
            "stop_worker" => {
                self.app_proxy_active.store(false, Ordering::Relaxed);
                self.tun_active.store(false, Ordering::Relaxed);
                self.core_via_service.store(false, Ordering::Relaxed);
                let _ = self
                    .service_request(ServiceCommand::Shutdown, Duration::from_secs(3))
                    .await;
                self.persist_service_mode("off");
                tokio::time::sleep(Duration::from_millis(250)).await;
                return Ok(self.query_service_status().await);
            }
            "install"
            | "uninstall"
            | "start"
            | "stop"
            | "restart"
            | "start_worker"
            | "cleanup_legacy" => {}
            other => {
                return Err(format!("Unknown service action: {}", other));
            }
        }

        let svc_bin = self
            .find_sidecar_binary("bypax-service")
            .ok_or_else(|| "SERVICE_BINARY_NOT_FOUND: bypax-service executable not found".to_string())?;

        #[cfg(target_os = "windows")]
        {
            match action {
                "install" => {
                    return Err(
                        "WINDOWS_SERVICE_REMOVED: Windows Bypax uses the GUI-bound on-demand \
                         elevated helper instead of registering a background system service."
                            .to_string(),
                    );
                }
                "uninstall" | "cleanup_legacy" => {
                    self.app_proxy_active.store(false, Ordering::Relaxed);
                    self.tun_active.store(false, Ordering::Relaxed);
                    self.core_via_service.store(false, Ordering::Relaxed);
                    let _ = self
                        .service_request(ServiceCommand::Shutdown, Duration::from_secs(2))
                        .await;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    run_elevated_windows(&svc_bin, &["cleanup-legacy"], true)?;
                    if let Ok(mut err_g) = self.last_service_error.lock() {
                        *err_g = None;
                    }
                    self.persist_service_mode("off");
                }
                "stop" => {
                    self.app_proxy_active.store(false, Ordering::Relaxed);
                    self.tun_active.store(false, Ordering::Relaxed);
                    self.core_via_service.store(false, Ordering::Relaxed);
                    let _ = self
                        .service_request(ServiceCommand::Shutdown, Duration::from_secs(2))
                        .await;
                    self.persist_service_mode("off");
                }
                "start" | "restart" | "start_worker" => {
                    if action == "restart" {
                        self.app_proxy_active.store(false, Ordering::Relaxed);
                        self.tun_active.store(false, Ordering::Relaxed);
                        self.core_via_service.store(false, Ordering::Relaxed);
                        let _ = self
                            .service_request(ServiceCommand::Shutdown, Duration::from_secs(2))
                            .await;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    let pid_str = std::process::id().to_string();
                    let token = self.current_ipc_token();
                    let token_file = self.paths.runtime_dir.join(format!(
                        "worker-{}-{}.token",
                        std::process::id(),
                        &uuid::Uuid::new_v4().simple().to_string()[..8]
                    ));
                    std::fs::create_dir_all(&self.paths.runtime_dir)
                        .map_err(|e| format!("Failed to prepare runtime directory: {e}"))?;
                    std::fs::write(&token_file, &token)
                        .map_err(|e| format!("Failed to write ephemeral helper token: {e}"))?;

                    let ep_str = self.service_endpoint.clone();
                    let tf_str = token_file.to_string_lossy().to_string();
                    let rt_str = self.paths.runtime_dir.to_string_lossy().to_string();
                    let launch_res = run_elevated_windows(
                        &svc_bin,
                        &[
                            "worker-run",
                            "--parent-pid",
                            &pid_str,
                            "--endpoint",
                            &ep_str,
                            "--token-file",
                            &tf_str,
                            "--runtime-dir",
                            &rt_str,
                        ],
                        false,
                    );
                    if let Err(err) = launch_res {
                        let _ = std::fs::remove_file(&token_file);
                        return Err(err);
                    }
                    self.persist_service_mode("elevated_worker");
                }
                _ => {}
            }
        }

        #[cfg(target_os = "macos")]
        {
            match action {
                "install" => {
                    run_elevated_macos(&svc_bin, &["install-launchd"])?;
                    self.persist_service_mode("service");
                }
                "uninstall" => {
                    self.app_proxy_active.store(false, Ordering::Relaxed);
                    self.tun_active.store(false, Ordering::Relaxed);
                    self.core_via_service.store(false, Ordering::Relaxed);
                    run_elevated_macos(&svc_bin, &["uninstall-launchd"])?;
                    self.persist_service_mode("off");
                }
                "start" | "restart" => {
                    run_elevated_macos(&svc_bin, &["install-launchd"])?;
                    self.persist_service_mode("service");
                }
                "stop" => {
                    self.app_proxy_active.store(false, Ordering::Relaxed);
                    self.tun_active.store(false, Ordering::Relaxed);
                    self.core_via_service.store(false, Ordering::Relaxed);
                    let _ = self
                        .service_request(ServiceCommand::Shutdown, Duration::from_secs(2))
                        .await;
                    self.persist_service_mode("off");
                }
                "start_worker" => {
                    let pid_str = std::process::id().to_string();
                    let token = self.current_ipc_token();
                    run_elevated_macos(
                        &svc_bin,
                        &[
                            "daemon-run",
                            "--parent-pid",
                            &pid_str,
                            "--token",
                            &token,
                        ],
                    )?;
                    self.persist_service_mode("elevated_worker");
                }
                _ => {}
            }
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let _ = svc_bin;
            Err(format!(
                "Privileged service action '{}' is not automated on this OS; run bypax-service daemon-run manually",
                action
            ))
        }

        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            // Poll until connected for start / restart / start_worker / install.
            if matches!(action, "install" | "start" | "restart" | "start_worker") {
                for _ in 0..20 {
                    let st = self.query_service_status().await;
                    if st.connected {
                        return Ok(st);
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                let msg = if cfg!(target_os = "macos") {
                    format!(
                        "SERVICE_UNAVAILABLE: launchd daemon did not connect on {} (check /Library/Logs/Bypax/bypax-service-launchd.log)",
                        self.service_endpoint
                    )
                } else {
                    format!(
                        "SERVICE_UNAVAILABLE: Unable to connect to Bypax helper on {}",
                        self.service_endpoint
                    )
                };
                if let Ok(mut err_g) = self.last_service_error.lock() {
                    *err_g = Some((msg.clone(), Some("pipe_timeout".to_string())));
                }
                self.push_log("WARN", &msg);
            }

            Ok(self.query_service_status().await)
        }
    }

    pub fn shutdown_cleanly(&self) {
        self.mark_shutting_down();
        self.flush_active_connections();

        let stop_app = self.app_proxy_active.swap(false, Ordering::Relaxed);
        let stop_svc_core = self.core_via_service.swap(false, Ordering::Relaxed);
        self.tun_active.store(false, Ordering::Relaxed);
        self.set_service_pid(None);

        if cfg!(target_os = "windows") || stop_app || stop_svc_core {
            let endpoint = self.service_endpoint.clone();
            let token = self.current_ipc_token();
            let _ = std::thread::spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    rt.block_on(async {
                        if cfg!(target_os = "windows") {
                            // Gracefully terminate the GUI-bound elevated helper (also releases
                            // WinDivert handles and any privileged TUN core atomically).
                            let env = ServiceEnvelope {
                                id: "shutdown-worker".to_string(),
                                session_token: token,
                                command: ServiceCommand::Shutdown,
                            };
                            let _ = send_service_request(
                                &endpoint,
                                &env,
                                Duration::from_millis(1200),
                            )
                            .await;
                            return;
                        }
                        if stop_app {
                            let env = ServiceEnvelope {
                                id: "shutdown-app".to_string(),
                                session_token: token.clone(),
                                command: ServiceCommand::StopAppProxy,
                            };
                            let _ = send_service_request(
                                &endpoint,
                                &env,
                                Duration::from_millis(1200),
                            )
                            .await;
                        }
                        if stop_svc_core {
                            let env = ServiceEnvelope {
                                id: "shutdown-core".to_string(),
                                session_token: token,
                                command: ServiceCommand::StopCore,
                            };
                            let _ = send_service_request(
                                &endpoint,
                                &env,
                                Duration::from_millis(1200),
                            )
                            .await;
                        }
                    });
                }
            })
            .join();
        }

        if self.is_netguard_armed() {
            let _ = self.disarm_system_proxy();
        }
        if let Ok(mut sup) = self.supervisor.lock() {
            sup.stop();
        }
        // Always terminate optional Xray sidecar strictly AFTER sing-box (local & privileged).
        if let Ok(mut xr) = self.xray_supervisor.lock() {
            xr.stop();
        }
    }
}

fn preflight_warning_norm(s: &str) -> String {
    s.trim().to_string()
}

/// Returns `true` if the target node (including transitive `detour` hops), `chain:<id>`,
/// or `group:<id>` requires the optional Xray outbound sidecar.
#[cfg(test)]
pub fn target_id_requires_xray(
    target_id: &str,
    nodes: &[NodeIR],
    chains: &[ProxyChain],
) -> bool {
    target_id_requires_xray_with_groups(target_id, nodes, chains, &[])
}

pub fn target_id_requires_xray_with_groups(
    target_id: &str,
    nodes: &[NodeIR],
    chains: &[ProxyChain],
    groups: &[OutboundGroup],
) -> bool {
    let node_map: HashMap<&str, &NodeIR> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    fn node_closure_needs_xray(start_id: &str, node_map: &HashMap<&str, &NodeIR>) -> bool {
        let mut visited: HashSet<&str> = HashSet::new();
        let mut cur = node_map.get(start_id).copied();
        while let Some(node) = cur {
            if !visited.insert(node.id.as_str()) {
                break;
            }
            if node.requires_xray_sidecar() {
                return true;
            }
            cur = node
                .detour
                .as_deref()
                .and_then(|dep_id| node_map.get(dep_id).copied());
        }
        false
    }

    if let Some(group_id) = target_id.strip_prefix("group:") {
        if let Some(group) = groups.iter().find(|g| g.id == group_id) {
            return group.members.iter().any(|m| {
                if let Some(cid) = m.strip_prefix("chain:") {
                    chains.iter().find(|c| c.id == cid).is_some_and(|c| {
                        c.hops.iter().any(|hop| node_closure_needs_xray(hop, &node_map))
                    })
                } else {
                    let clean = m.strip_prefix("node:").unwrap_or(m);
                    node_closure_needs_xray(clean, &node_map)
                }
            });
        }
        return false;
    }

    if let Some(chain_id) = target_id.strip_prefix("chain:") {
        if let Some(chain) = chains.iter().find(|c| c.id == chain_id) {
            return chain
                .hops
                .iter()
                .any(|hop| node_closure_needs_xray(hop, &node_map));
        }
        return false;
    }

    let clean_id = target_id.strip_prefix("node:").unwrap_or(target_id);
    node_closure_needs_xray(clean_id, &node_map)
}

/// Prefers the first native (non-Xray) node when auto-selecting a fallback `main_node_id`
/// while Xray is not installed; falls back to the first node if all nodes require Xray.
pub fn pick_fallback_main_node_id(nodes: &[NodeIR], xray_installed: bool) -> Option<String> {
    if !xray_installed {
        if let Some(native) = nodes.iter().find(|n| !n.requires_xray_sidecar()) {
            return Some(native.id.clone());
        }
    }
    nodes.first().map(|n| n.id.clone())
}

/// Resolves the desired `(system_proxy_enabled, capture_mode)` pair when clicking
/// Connect (`connect_proxy`) based on the saved takeover memory fields:
/// - First-time default (`None`, `None`) -> `(true, Off)` (System Proxy)
/// - Explicit local-only (`Some(false)`, `Some("off")`) -> `(false, Off)`
/// - Saved `"tun"` -> `(false, Tun)` (TUN always disarms System Proxy)
/// - Saved `"apps"` -> `(saved_sys.unwrap_or(false), Apps)`
/// - Saved `sys_proxy == Some(true)` (with capture != `"tun"`) -> `(true, saved_cap)`
pub fn resolve_connect_takeover_plan(settings: &AppSettings) -> (bool, CaptureMode) {
    let saved_sys = settings.last_takeover_sys_proxy;
    let saved_cap = settings
        .last_takeover_capture_mode
        .as_deref()
        .and_then(CaptureMode::parse);
    match (saved_sys, saved_cap) {
        (None, None) => (true, CaptureMode::Off),
        (Some(false), Some(CaptureMode::Off)) => (false, CaptureMode::Off),
        (_, Some(CaptureMode::Tun)) => (false, CaptureMode::Tun),
        (Some(sys), Some(CaptureMode::Apps)) => (sys, CaptureMode::Apps),
        (None, Some(CaptureMode::Apps)) => (false, CaptureMode::Apps),
        (Some(sys), None) => (sys, CaptureMode::Off),
        (Some(true), Some(CaptureMode::Off)) => (true, CaptureMode::Off),
        (None, Some(CaptureMode::Off)) => (false, CaptureMode::Off),
    }
}

#[cfg(target_os = "windows")]
fn run_elevated_windows(exe: &std::path::Path, args: &[&str], wait: bool) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows::Win32::System::Threading::WaitForSingleObject;
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = format!("{}\0", exe.display()).encode_utf16().collect();
    let joined_args = args
        .iter()
        .map(|a| {
            if a.contains(' ') {
                format!("\"{}\"", a)
            } else {
                (*a).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let params: Vec<u16> = format!("{}\0", joined_args).encode_utf16().collect();

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    unsafe {
        if ShellExecuteExW(&mut info).is_err() {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                return Err("UAC_CANCELLED".to_string());
            }
            return Err(format!("Windows elevation failed (error {})", err.0));
        }
        if !info.hProcess.is_invalid() {
            if wait {
                let _ = WaitForSingleObject(info.hProcess, 15_000);
            }
            let _ = CloseHandle(info.hProcess);
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_elevated_macos(exe: &std::path::Path, args: &[&str]) -> Result<(), String> {
    let mut cmd_parts = vec![shell_escape_single(&exe.to_string_lossy())];
    for a in args {
        cmd_parts.push(shell_escape_single(a));
    }
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        cmd_parts.join(" ").replace('\\', "\\\\").replace('"', "\\\"")
    );
    let output = std::process::Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
            return Err("UAC_CANCELLED".to_string());
        }
        return Err(format!("macOS elevation failed: {}", stderr.trim()));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn shell_escape_single(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Normalizes a driver probe DTO to the canonical frontend recovery vocabulary
/// (`driver_missing` | `hvci_blocked` | `signature_failed` | `pipe_timeout`),
/// treating non-elevated `access_denied` in standby GUI mode as healthy (no error).
pub fn normalize_gui_driver_probe(
    mut dto: DriverProbeDto,
    service_connected: bool,
) -> DriverProbeDto {
    let canonical = match dto.error_kind.as_deref() {
        Some("driver_missing" | "missing_dll" | "missing_sys") => {
            Some("driver_missing".to_string())
        }
        Some("hvci_blocked" | "blocked_by_security") => Some("hvci_blocked".to_string()),
        Some("signature_failed" | "invalid_signature") => Some("signature_failed".to_string()),
        Some("legacy_conflict") => Some("legacy_conflict".to_string()),
        Some("pipe_timeout") => Some("pipe_timeout".to_string()),
        Some("access_denied") => {
            if !dto.elevated && !service_connected {
                dto.error = None;
            }
            None
        }
        _ => None,
    };
    dto.error_kind = canonical;
    dto
}

/// Classifies a privileged service / capture error message into the canonical UI
/// recovery vocabulary, reporting `pipe_timeout` only when the OS service is installed
/// or the user actively requested capture.
pub fn classify_service_error_kind(
    msg: &str,
    service_installed: bool,
    capture_requested: bool,
) -> Option<String> {
    if msg.contains("UAC_CANCELLED") {
        return None;
    }
    let lower = msg.to_ascii_lowercase();
    if lower.contains("hvci")
        || lower.contains("antivirus")
        || lower.contains("os error 1275")
        || lower.contains("blocked_by_security")
        || lower.contains("hvci_blocked")
    {
        return Some("hvci_blocked".to_string());
    }
    if lower.contains("signature")
        || lower.contains("os error 577")
        || lower.contains("invalid_signature")
        || lower.contains("signature_failed")
    {
        return Some("signature_failed".to_string());
    }
    if lower.contains("driver_missing")
        || lower.contains("missing_dll")
        || lower.contains("missing_sys")
        || lower.contains("windivert.dll not found")
        || lower.contains("windivert64.sys")
    {
        return Some("driver_missing".to_string());
    }
    if lower.contains("legacy_conflict")
        || lower.contains("os error 87")
        || lower.contains("os error 1072")
        || lower.contains("marked for deletion")
        || lower.contains("conflicting windivert")
        || lower.contains("same layer/priority")
        || lower.contains("legacy background proxy service")
    {
        return Some("legacy_conflict".to_string());
    }
    if (service_installed || capture_requested)
        && (lower.contains("pipe")
            || lower.contains("timed out")
            || lower.contains("timeout")
            || lower.contains("service_unavailable")
            || lower.contains("unable to connect")
            || lower.contains("unauthorized")
            || lower.contains("session token"))
    {
        return Some("pipe_timeout".to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_driver_dto(elevated: bool, dll_loaded: bool, kind: Option<&str>) -> DriverProbeDto {
        DriverProbeDto {
            platform: "windows".to_string(),
            elevated,
            dll_loaded,
            dll_path: if dll_loaded {
                Some(r"C:\Bypax\runtime\windivert\WinDivert.dll".to_string())
            } else {
                None
            },
            driver_opened: false,
            driver_version: None,
            error: kind.map(|k| format!("sample error ({k})")),
            error_kind: kind.map(str::to_string),
        }
    }

    #[test]
    fn non_elevated_access_denied_is_healthy_standby() {
        let dto = sample_driver_dto(false, true, Some("access_denied"));
        let norm = normalize_gui_driver_probe(dto, false);
        assert!(norm.dll_loaded);
        assert_eq!(norm.error_kind, None);
        assert_eq!(norm.error, None);
    }

    #[test]
    fn maps_driver_error_kinds_to_canonical_frontend_vocabulary() {
        assert_eq!(
            normalize_gui_driver_probe(sample_driver_dto(false, false, Some("missing_dll")), false)
                .error_kind
                .as_deref(),
            Some("driver_missing")
        );
        assert_eq!(
            normalize_gui_driver_probe(sample_driver_dto(true, true, Some("missing_sys")), true)
                .error_kind
                .as_deref(),
            Some("driver_missing")
        );
        assert_eq!(
            normalize_gui_driver_probe(
                sample_driver_dto(true, true, Some("blocked_by_security")),
                true
            )
            .error_kind
            .as_deref(),
            Some("hvci_blocked")
        );
        assert_eq!(
            normalize_gui_driver_probe(
                sample_driver_dto(true, true, Some("invalid_signature")),
                true
            )
            .error_kind
            .as_deref(),
            Some("signature_failed")
        );
        assert_eq!(
            normalize_gui_driver_probe(sample_driver_dto(false, true, Some("other")), false)
                .error_kind,
            None
        );
    }

    #[test]
    fn service_error_classification_respects_standby_vs_capture() {
        assert_eq!(
            classify_service_error_kind("IPC pipe timed out", false, false),
            None
        );
        assert_eq!(
            classify_service_error_kind("IPC pipe timed out", true, false).as_deref(),
            Some("pipe_timeout")
        );
        assert_eq!(
            classify_service_error_kind("SERVICE_UNAVAILABLE: pipe busy", false, true).as_deref(),
            Some("pipe_timeout")
        );
        assert_eq!(classify_service_error_kind("UAC_CANCELLED", true, true), None);
        assert_eq!(
            classify_service_error_kind("WinDivertOpen failed (os error 1275 HVCI)", true, true)
                .as_deref(),
            Some("hvci_blocked")
        );
        assert_eq!(
            classify_service_error_kind("os error 577 signature error", true, true).as_deref(),
            Some("signature_failed")
        );
        assert_eq!(
            classify_service_error_kind("WinDivert.dll not found", false, true).as_deref(),
            Some("driver_missing")
        );
        assert_eq!(
            classify_service_error_kind("Unauthorized session token", true, false).as_deref(),
            Some("pipe_timeout")
        );
    }

    fn build_isolated_test_state_with(
        root: &std::path::Path,
        adapter: Arc<dyn SystemNetworkAdapter>,
        runtime: Box<dyn LocalCoreRuntime>,
    ) -> AppState {
        let paths = DataPaths::from_root(root.to_path_buf(), true).expect("data paths");
        let updates_dir = paths.runtime_dir.join("updates");
        let update_result_file = paths.runtime_dir.join("last-update-result.json");
        let _ = std::fs::create_dir_all(&updates_dir);
        let store = Store::open(&paths.db_path).expect("open store");
        let netguard = NetGuard::with_adapter(&paths.runtime_dir, adapter);
        let logs = Arc::new(Mutex::new(LogRing::new(MAX_LOG_RING_ENTRIES)));
        let rule_cache = RuleCache::new(paths.rule_sets_dir.clone());
        let core_manager = CoreManager::new(paths.core_dir.clone());
        let xray_manager = XrayManager::new(paths.core_dir.clone());
        let xray_supervisor =
            XraySidecarSupervisor::new(paths.runtime_dir.clone(), Arc::clone(&logs));
        let process_tracker = Arc::new(SnapshotProcessTracker::new(Duration::from_millis(800)));

        AppState {
            paths,
            isolated_profile: true,
            updates_dir,
            update_result_file,
            store: Mutex::new(store),
            netguard: Mutex::new(netguard),
            rule_cache,
            core_manager,
            xray_manager,
            supervisor: Mutex::new(runtime),
            xray_supervisor: Mutex::new(xray_supervisor),
            logs,
            app_log_file: None,
            control_secret: "test-secret".to_string(),
            control_http: ControlClient::build_loopback_http_client().expect("loopback client"),
            ipc_token: Mutex::new("test-token".to_string()),
            service_endpoint: "test-endpoint".to_string(),
            process_tracker,
            core_via_service: AtomicBool::new(false),
            app_proxy_active: AtomicBool::new(false),
            tun_active: AtomicBool::new(false),
            netguard_armed_by_session: AtomicBool::new(false),
            service_pid: AtomicU32::new(0),
            recovered_from_crash: false,
            traffic_cursor: Mutex::new(TrafficCursor::default()),
            live_traffic_cache: Mutex::new(None),
            last_monitor_snapshot: Mutex::new(None),
            monitor_collect_lock: tokio::sync::Mutex::new(()),
            service_log_seq: AtomicU64::new(0),
            app_proxy_closed_seq: AtomicU64::new(0),
            conn_tracker: Mutex::new(ConnectionTracker::default()),
            app_update_report: Mutex::new(None),
            app_update_state: Mutex::new(AppUpdateState::default()),
            app_update_cancel: Mutex::new(None),
            rule_set_sync_cancel: Mutex::new(None),
            speed_test_cancel: Mutex::new(None),
            last_update_result: Mutex::new(None),
            last_service_error: Mutex::new(None),
            last_error: Mutex::new(None),
            fallback_watchdog: Arc::new(FallbackWatchdog::new()),
            group_probe_port: AtomicU16::new(0),
            active_ui_jobs: AtomicU32::new(0),
            shutting_down: AtomicBool::new(false),
        }
    }

    #[derive(Default)]
    struct TestOsProxyState {
        proxy_enable: bool,
        proxy_server: String,
        proxy_override: String,
        dns_servers: Vec<String>,
        events: Vec<String>,
    }

    struct TestMockNetAdapter {
        state: Arc<Mutex<TestOsProxyState>>,
    }

    impl SystemNetworkAdapter for TestMockNetAdapter {
        fn capture_snapshot(&self) -> anyhow::Result<bypax_core::model::NetworkSnapshot> {
            let g = self.state.lock().unwrap();
            Ok(bypax_core::model::NetworkSnapshot {
                platform: "mock".to_string(),
                proxy_enable: g.proxy_enable,
                proxy_server: g.proxy_server.clone(),
                proxy_override: g.proxy_override.clone(),
                dns_servers: g.dns_servers.clone(),
                captured_at: "2026-12-01T00:00:00Z".to_string(),
                active_sentinel: false,
                macos_services: Vec::new(),
            })
        }

        fn apply_system_proxy(&self, host: &str, port: u16, bypass: &str) -> anyhow::Result<()> {
            let mut g = self.state.lock().unwrap();
            g.proxy_enable = true;
            g.proxy_server = format!("{}:{}", host, port);
            g.proxy_override = bypass.to_string();
            g.events.push(format!("proxy:apply:{}:{}", host, port));
            Ok(())
        }

        fn restore_snapshot(
            &self,
            snapshot: &bypax_core::model::NetworkSnapshot,
        ) -> anyhow::Result<()> {
            let mut g = self.state.lock().unwrap();
            g.proxy_enable = snapshot.proxy_enable;
            g.proxy_server = snapshot.proxy_server.clone();
            g.proxy_override = snapshot.proxy_override.clone();
            g.dns_servers = snapshot.dns_servers.clone();
            g.events.push("proxy:restore".to_string());
            Ok(())
        }
    }

    fn build_isolated_test_state(root: &std::path::Path) -> AppState {
        let os = Arc::new(Mutex::new(TestOsProxyState::default()));
        let paths = DataPaths::from_root(root.to_path_buf(), true).expect("data paths");
        let logs = Arc::new(Mutex::new(LogRing::new(MAX_LOG_RING_ENTRIES)));
        let supervisor: Box<dyn LocalCoreRuntime> =
            Box::new(CoreSupervisor::new(paths.runtime_dir.clone(), logs));
        build_isolated_test_state_with(
            root,
            Arc::new(TestMockNetAdapter { state: os }),
            supervisor,
        )
    }

    #[tokio::test]
    async fn toggle_system_proxy_rejects_when_no_nodes_configured() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = build_isolated_test_state(tmp.path());

        let err = state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect_err("must reject enabling system proxy with 0 nodes");
        assert_eq!(err, "NO_NODES_CONFIGURED");

        let settings = state
            .store
            .lock()
            .expect("store lock")
            .load_settings()
            .expect("load settings");
        assert!(!settings.system_proxy_enabled);
        assert!(!state.netguard.lock().expect("netguard lock").is_armed());
    }

    #[tokio::test]
    async fn toggle_system_proxy_rejects_without_mutating_proxy_when_core_missing_or_fails() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = build_isolated_test_state(tmp.path());

        let node = bypax_core::model::NodeIR::new(
            "node-test-1",
            bypax_core::model::Protocol::Socks,
            "Test Node",
            "127.0.0.1",
            10808,
            "Test",
        );
        state
            .store
            .lock()
            .expect("store lock")
            .upsert_nodes(&[node])
            .expect("upsert node");

        if !state.core_manager.is_installed() {
            let err = state
                .toggle_system_proxy_safe(true, "test")
                .await
                .expect_err("must reject enabling system proxy when core is not installed");
            assert_eq!(err, "CORE_NOT_INSTALLED");
            let settings = state
                .store
                .lock()
                .expect("store lock")
                .load_settings()
                .expect("load settings");
            assert!(!settings.system_proxy_enabled);
            assert!(!state.netguard.lock().expect("netguard lock").is_armed());
        }

        // Write an unrunnable stub binary in the isolated core dir so resolve_binary_path()
        // picks it first, and verify start failure never enables OS system proxy.
        std::fs::write(state.core_manager.binary_path(), b"not-a-valid-binary")
            .expect("write invalid stub binary");
        let err = state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect_err("must reject enabling system proxy when core fails to start");
        assert!(!err.is_empty());

        let settings = state
            .store
            .lock()
            .expect("store lock")
            .load_settings()
            .expect("load settings");
        assert!(!settings.system_proxy_enabled);
        assert!(!state.netguard.lock().expect("netguard lock").is_armed());
    }

    struct MockCoreState {
        running: bool,
        active_port: Option<u16>,
        next_preflight_ok: bool,
        next_apply_err: Option<String>,
        next_apply_err_stops_core: bool,
        events: Arc<Mutex<TestOsProxyState>>,
    }

    struct MockLocalCoreRuntime {
        state: Arc<Mutex<MockCoreState>>,
    }

    impl LocalCoreRuntime for MockLocalCoreRuntime {
        fn is_running(&mut self) -> bool {
            self.state.lock().unwrap().running
        }

        fn apply_config(
            &mut self,
            _sing_box_path: &std::path::Path,
            candidate_config: serde_json::Value,
        ) -> anyhow::Result<PreflightReport> {
            let mut st = self.state.lock().unwrap();
            let port = candidate_config["inbounds"]
                .as_array()
                .and_then(|arr| {
                    arr.iter()
                        .find(|i| i["tag"] == "mixed-in")
                        .or_else(|| arr.iter().find(|i| i["type"] == "mixed"))
                })
                .and_then(|i| i["listen_port"].as_u64())
                .map(|p| p as u16);

            if !st.next_preflight_ok {
                st.events
                    .lock()
                    .unwrap()
                    .events
                    .push(format!("core:preflight_fail:{:?}", port));
                return Ok(PreflightReport {
                    ok: false,
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: "simulated preflight failure".to_string(),
                    deprecated_warnings: Vec::new(),
                });
            }
            if let Some(err) = st.next_apply_err.take() {
                if st.next_apply_err_stops_core {
                    st.next_apply_err_stops_core = false;
                    st.running = false;
                    st.active_port = None;
                }
                st.events
                    .lock()
                    .unwrap()
                    .events
                    .push(format!("core:apply_err:{:?}", port));
                return Err(anyhow::anyhow!(err));
            }
            st.running = true;
            st.active_port = port;
            st.events
                .lock()
                .unwrap()
                .events
                .push(format!("core:apply:{}", port.unwrap_or(0)));
            Ok(PreflightReport {
                ok: true,
                exit_code: 0,
                stdout: "ok".to_string(),
                stderr: String::new(),
                deprecated_warnings: Vec::new(),
            })
        }

        fn stop(&mut self) {
            let mut st = self.state.lock().unwrap();
            st.running = false;
            st.active_port = None;
            st.events.lock().unwrap().events.push("core:stop".to_string());
        }

        fn require_running_pid(&mut self) -> anyhow::Result<u32> {
            if self.state.lock().unwrap().running {
                Ok(4242)
            } else {
                Err(anyhow::anyhow!("mock core not running"))
            }
        }
    }

    #[tokio::test]
    async fn manual_stop_core_restores_system_proxy_before_stopping_listener() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState {
            proxy_enable: true,
            proxy_server: "corp.proxy:8080".to_string(),
            proxy_override: "localhost;*.corp".to_string(),
            dns_servers: vec!["10.0.0.53".to_string()],
            events: Vec::new(),
        }));
        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: true,
            active_port: Some(21808),
            next_preflight_ok: true,
            next_apply_err: None,
            next_apply_err_stops_core: false,
            events: Arc::clone(&os),
        }));
        let state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );

        let node = bypax_core::model::NodeIR::new(
            "n-1",
            bypax_core::model::Protocol::Socks,
            "Test Node",
            "127.0.0.1",
            21808,
            "Test",
        );
        {
            let mut store = state.store.lock().unwrap();
            store.upsert_nodes(&[node]).unwrap();
            let mut s = store.load_settings().unwrap();
            s.mixed_port = 21808;
            store.save_settings(&s).unwrap();
        }

        let enabled_info = state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect("enable system proxy");
        assert!(enabled_info.netguard_armed);
        assert_eq!(os.lock().unwrap().proxy_server, "127.0.0.1:21808");
        os.lock().unwrap().events.clear();

        // Manual stop MUST restore app-owned system proxy BEFORE stopping listener.
        let stopped_info = state.stop_core_flow().await.expect("manual stop core");
        assert!(!stopped_info.running);
        assert!(!stopped_info.netguard_armed);
        assert!(!core_st.lock().unwrap().running);

        let settings = state.store.lock().unwrap().load_settings().unwrap();
        assert!(!settings.system_proxy_enabled);

        let os_guard = os.lock().unwrap();
        assert!(os_guard.proxy_enable);
        assert_eq!(os_guard.proxy_server, "corp.proxy:8080");
        assert_eq!(os_guard.proxy_override, "localhost;*.corp");
        assert_eq!(
            os_guard.events,
            vec!["proxy:restore".to_string(), "core:stop".to_string()],
            "system proxy snapshot MUST be restored strictly before core listener stops"
        );
    }

    #[tokio::test]
    async fn internal_core_restart_keeps_proxy_armed_and_restores_on_restart_failure() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState {
            proxy_enable: false,
            proxy_server: String::new(),
            proxy_override: "custom.local".to_string(),
            dns_servers: Vec::new(),
            events: Vec::new(),
        }));
        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: true,
            active_port: Some(21808),
            next_preflight_ok: true,
            next_apply_err: None,
            next_apply_err_stops_core: false,
            events: Arc::clone(&os),
        }));
        let state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );

        let node = bypax_core::model::NodeIR::new(
            "n-1",
            bypax_core::model::Protocol::Socks,
            "Test Node",
            "127.0.0.1",
            21808,
            "Test",
        );
        {
            let mut store = state.store.lock().unwrap();
            store.upsert_nodes(&[node]).unwrap();
            let mut s = store.load_settings().unwrap();
            s.mixed_port = 21808;
            store.save_settings(&s).unwrap();
        }

        state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect("enable system proxy");

        // Internal restart stop must NOT tear down armed proxy while binary swap is in progress.
        let mid_info = state.stop_core_for_restart().await;
        assert!(!mid_info.running);
        assert!(mid_info.netguard_armed);
        assert_eq!(os.lock().unwrap().proxy_server, "127.0.0.1:21808");

        // If the subsequent restart fails, fallback MUST restore OS proxy and clear settings flag.
        state.restore_system_proxy_after_core_failure("simulated restart failure");
        assert!(!state.netguard.lock().unwrap().is_armed());
        assert!(!state.store.lock().unwrap().load_settings().unwrap().system_proxy_enabled);
        let os_guard = os.lock().unwrap();
        assert!(!os_guard.proxy_enable);
        assert_eq!(os_guard.proxy_override, "custom.local");
    }

    #[tokio::test]
    async fn update_settings_port_change_verifies_reload_before_switching_proxy_and_persisting() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState::default()));

        // Pick two ephemeral local ports safely without colliding with any host proxy.
        let initial_port = {
            let l = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let free_target_port = {
            let l = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        // Keep this listener bound to simulate an already-occupied port.
        let occupied_listener =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied_port = occupied_listener.local_addr().unwrap().port();

        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: true,
            active_port: Some(initial_port),
            next_preflight_ok: false,
            next_apply_err: None,
            next_apply_err_stops_core: false,
            events: Arc::clone(&os),
        }));
        let state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );

        // Place a dummy binary file so `core_manager.resolve_binary_path()` resolves locally.
        std::fs::write(state.core_manager.binary_path(), b"mock-bin").unwrap();

        let node = bypax_core::model::NodeIR::new(
            "n-port-test",
            bypax_core::model::Protocol::Socks,
            "Test Node",
            "127.0.0.1",
            initial_port,
            "Test",
        );
        let initial_settings = {
            let mut store = state.store.lock().unwrap();
            store.upsert_nodes(&[node]).unwrap();
            let mut s = store.load_settings().unwrap();
            s.mixed_port = initial_port;
            s.control_port = if initial_port == 19090 { 19091 } else { 19090 };
            store.save_settings(&s).unwrap();
            s
        };

        state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect("enable system proxy on initial port");
        assert_eq!(
            os.lock().unwrap().proxy_server,
            format!("127.0.0.1:{}", initial_port)
        );
        os.lock().unwrap().events.clear();

        // Case 1: Preflight fails during reload -> system proxy, active listener, and DB stay on initial_port.
        let mut candidate_fail = initial_settings.clone();
        candidate_fail.mixed_port = free_target_port;
        candidate_fail.system_proxy_enabled = true;
        let err1 = state
            .apply_settings_update(candidate_fail.clone())
            .await
            .expect_err("failing preflight must reject port update");
        assert!(err1.contains("preflight"));
        assert_eq!(
            os.lock().unwrap().proxy_server,
            format!("127.0.0.1:{}", initial_port)
        );
        assert_eq!(core_st.lock().unwrap().active_port, Some(initial_port));
        assert_eq!(
            state.store.lock().unwrap().load_settings().unwrap().mixed_port,
            initial_port
        );

        // Case 2: Runtime apply error -> system proxy, active listener, and DB stay on initial_port.
        {
            let mut cs = core_st.lock().unwrap();
            cs.next_preflight_ok = true;
            cs.next_apply_err = Some("simulated listener bind failure".to_string());
        }
        let err2 = state
            .apply_settings_update(candidate_fail.clone())
            .await
            .expect_err("failing runtime reload must reject port update");
        assert!(err2.contains("simulated listener bind failure"));
        assert_eq!(
            os.lock().unwrap().proxy_server,
            format!("127.0.0.1:{}", initial_port)
        );
        assert_eq!(core_st.lock().unwrap().active_port, Some(initial_port));
        assert_eq!(
            state.store.lock().unwrap().load_settings().unwrap().mixed_port,
            initial_port
        );

        // Case 3: Target port already occupied on 127.0.0.1 -> rejected BEFORE core/proxy/DB mutation.
        let mut candidate_busy = initial_settings.clone();
        candidate_busy.mixed_port = occupied_port;
        candidate_busy.system_proxy_enabled = true;
        let err3 = state
            .apply_settings_update(candidate_busy)
            .await
            .expect_err("occupied port must be rejected");
        assert!(err3.contains("unavailable"));
        assert_eq!(
            os.lock().unwrap().proxy_server,
            format!("127.0.0.1:{}", initial_port)
        );
        assert_eq!(core_st.lock().unwrap().active_port, Some(initial_port));
        assert_eq!(
            state.store.lock().unwrap().load_settings().unwrap().mixed_port,
            initial_port
        );
        drop(occupied_listener);

        // Case 4: Reload succeeds -> core reloads FIRST, THEN system proxy switches, THEN DB commits.
        os.lock().unwrap().events.clear();
        state
            .apply_settings_update(candidate_fail)
            .await
            .expect("valid reload must succeed");
        assert_eq!(core_st.lock().unwrap().active_port, Some(free_target_port));
        assert_eq!(
            os.lock().unwrap().proxy_server,
            format!("127.0.0.1:{}", free_target_port)
        );
        assert_eq!(
            state.store.lock().unwrap().load_settings().unwrap().mixed_port,
            free_target_port
        );
        assert_eq!(
            os.lock().unwrap().events,
            vec![
                format!("core:apply:{}", free_target_port),
                format!("proxy:apply:127.0.0.1:{}", free_target_port),
            ],
            "core reload MUST complete strictly before system proxy switches to new port"
        );
    }

    #[tokio::test]
    async fn update_settings_reload_and_rollback_failure_restores_system_proxy() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState {
            proxy_enable: true,
            proxy_server: "corp.proxy:8080".to_string(),
            proxy_override: "localhost;*.corp".to_string(),
            dns_servers: vec!["10.0.0.53".to_string()],
            events: Vec::new(),
        }));

        let initial_port = {
            let l = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let target_port = {
            let l = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        };

        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: true,
            active_port: Some(initial_port),
            next_preflight_ok: true,
            next_apply_err: Some("simulated reload and rollback failure".to_string()),
            next_apply_err_stops_core: true,
            events: Arc::clone(&os),
        }));
        let state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );
        std::fs::write(state.core_manager.binary_path(), b"mock-bin").unwrap();

        let node = bypax_core::model::NodeIR::new(
            "n-rollback-fail",
            bypax_core::model::Protocol::Socks,
            "Test Node",
            "127.0.0.1",
            initial_port,
            "Test",
        );
        let initial_settings = {
            let mut store = state.store.lock().unwrap();
            store.upsert_nodes(&[node]).unwrap();
            let mut s = store.load_settings().unwrap();
            s.mixed_port = initial_port;
            s.control_port = if initial_port == 19090 { 19091 } else { 19090 };
            store.save_settings(&s).unwrap();
            s
        };

        state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect("enable system proxy");
        assert!(state.netguard.lock().unwrap().is_armed());
        assert_eq!(
            os.lock().unwrap().proxy_server,
            format!("127.0.0.1:{}", initial_port)
        );
        os.lock().unwrap().events.clear();

        let mut candidate = initial_settings.clone();
        candidate.mixed_port = target_port;
        candidate.system_proxy_enabled = true;

        let err = state
            .apply_settings_update(candidate)
            .await
            .expect_err("reload + rollback failure must return error");
        assert!(err.contains("simulated reload and rollback failure"));

        // Core is stopped, so NetGuard MUST restore pre-existing OS proxy and clear system_proxy_enabled.
        assert!(!state.is_core_running());
        assert!(!state.netguard.lock().unwrap().is_armed());

        let persisted = state.store.lock().unwrap().load_settings().unwrap();
        assert_eq!(persisted.mixed_port, initial_port);
        assert!(!persisted.system_proxy_enabled);

        let os_guard = os.lock().unwrap();
        assert!(os_guard.proxy_enable);
        assert_eq!(os_guard.proxy_server, "corp.proxy:8080");
        assert_eq!(os_guard.proxy_override, "localhost;*.corp");
        assert_eq!(
            os_guard.events,
            vec![
                format!("core:apply_err:Some({})", target_port),
                "proxy:restore".to_string(),
            ],
            "failed reload that leaves core stopped must restore OS proxy snapshot"
        );
    }

    #[test]
    fn fallback_main_node_and_target_xray_detection_work_for_nodes_detours_and_chains() {
        let mut xhttp_node = NodeIR::new(
            "n-xray",
            bypax_core::model::Protocol::Vless,
            "US XHTTP",
            "x.example.com",
            443,
            "Test",
        );
        xhttp_node.transport = Some(bypax_core::model::TransportConfig {
            transport_type: "xhttp".to_string(),
            path: Some("/".to_string()),
            ..Default::default()
        });
        let native_node = NodeIR::new(
            "n-native",
            bypax_core::model::Protocol::Socks,
            "JP Native",
            "jp.example.com",
            1080,
            "Test",
        );
        let mut detour_to_xray = NodeIR::new(
            "n-detour",
            bypax_core::model::Protocol::Socks,
            "Front Detour",
            "front.example.com",
            1080,
            "Test",
        );
        detour_to_xray.detour = Some("n-xray".to_string());

        let nodes = vec![xhttp_node, native_node, detour_to_xray];
        let chains = vec![ProxyChain {
            id: "c-mix".to_string(),
            name: "Mixed Chain".to_string(),
            hops: vec!["n-native".to_string(), "n-xray".to_string()],
            enabled: true,
            real_delay_ms: None,
            exit_ip: None,
            speed_test: None,
            description: None,
            created_at: "2026-12-01T00:00:00Z".to_string(),
        }];

        // When Xray is uninstalled, fallback prefers first native node over leading Xray node.
        assert_eq!(
            pick_fallback_main_node_id(&nodes, false).as_deref(),
            Some("n-native")
        );
        assert_eq!(
            pick_fallback_main_node_id(&nodes, true).as_deref(),
            Some("n-xray")
        );

        assert!(target_id_requires_xray("n-xray", &nodes, &chains));
        assert!(target_id_requires_xray("n-detour", &nodes, &chains));
        assert!(target_id_requires_xray("chain:c-mix", &nodes, &chains));
        assert!(!target_id_requires_xray("n-native", &nodes, &chains));
    }

    #[test]
    fn app_proxy_start_config_exempts_sing_box_and_xray_exe_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = build_isolated_test_state(tmp.path());
        let settings = state.store.lock().unwrap().load_settings().unwrap();
        let cfg = state
            .build_app_proxy_start_config(&settings, &[], 5555)
            .expect("build app proxy start config");
        assert!(cfg.exempt_pids.contains(&std::process::id()));
        assert!(cfg.exempt_pids.contains(&5555));
        let lower_paths: Vec<String> = cfg
            .exempt_exe_paths
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .collect();
        assert!(
            lower_paths.iter().any(|p| p.contains("sing-box")),
            "exempt_exe_paths must include sing-box: {:?}",
            cfg.exempt_exe_paths
        );
        assert!(
            lower_paths.iter().any(|p| p.contains("xray")),
            "exempt_exe_paths must include xray: {:?}",
            cfg.exempt_exe_paths
        );
    }

    #[tokio::test]
    async fn connect_and_disconnect_proxy_honor_takeover_memory_and_needs_auth() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState::default()));
        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: false,
            active_port: None,
            next_preflight_ok: true,
            next_apply_err: None,
            next_apply_err_stops_core: false,
            events: Arc::clone(&os),
        }));
        let state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );
        std::fs::write(state.core_manager.binary_path(), b"mock-bin").unwrap();

        let node = NodeIR::new(
            "n-1",
            bypax_core::model::Protocol::Socks,
            "Native Node",
            "127.0.0.1",
            22808,
            "Test",
        );
        {
            let mut store = state.store.lock().unwrap();
            store.upsert_nodes(&[node]).unwrap();
            let mut s = store.load_settings().unwrap();
            s.mixed_port = 22808;
            s.main_node_id = Some("n-1".to_string());
            store.save_settings(&s).unwrap();
        }

        // 1. First-time Connect (both last_takeover_* None) -> enables System Proxy.
        let r1 = state.connect_proxy_flow().await.expect("first connect");
        assert!(r1.preflight.ok);
        assert!(r1.core_info.running);
        assert!(r1.settings.system_proxy_enabled);
        assert_eq!(r1.capture_mode, CaptureMode::Off);
        assert_eq!(r1.needs_auth_for, None);

        // 2. Disconnect -> snapshots (Some(true), Some("off")) and restores OS proxy.
        let d1 = state.disconnect_proxy_flow().await.expect("disconnect");
        assert!(!d1.running);
        assert!(!d1.netguard_armed);
        let saved = state.store.lock().unwrap().load_settings().unwrap();
        assert_eq!(saved.last_takeover_sys_proxy, Some(true));
        assert_eq!(saved.last_takeover_capture_mode.as_deref(), Some("off"));
        assert!(!saved.system_proxy_enabled);

        // 3. Explicit local-only (Some(false), Some("off")) -> leaves OS proxy off.
        {
            let store = state.store.lock().unwrap();
            let mut s = store.load_settings().unwrap();
            s.last_takeover_sys_proxy = Some(false);
            s.last_takeover_capture_mode = Some("off".to_string());
            store.save_settings(&s).unwrap();
        }
        let r2 = state.connect_proxy_flow().await.expect("local-only connect");
        assert!(r2.core_info.running);
        assert!(!r2.settings.system_proxy_enabled);
        assert!(!r2.core_info.netguard_armed);
        assert_eq!(r2.needs_auth_for, None);
        let _ = state.disconnect_proxy_flow().await.unwrap();

        // 4. Saved Apps + SysProxy without connected helper -> enables SysProxy & sets needs_auth_for=Apps.
        {
            let store = state.store.lock().unwrap();
            let mut s = store.load_settings().unwrap();
            s.last_takeover_sys_proxy = Some(true);
            s.last_takeover_capture_mode = Some("apps".to_string());
            store.save_settings(&s).unwrap();
        }
        let r3 = state.connect_proxy_flow().await.expect("apps connect");
        assert!(r3.core_info.running);
        assert!(r3.settings.system_proxy_enabled);
        assert_eq!(r3.needs_auth_for, Some(CaptureMode::Apps));
        let _ = state.disconnect_proxy_flow().await.unwrap();

        // 5. Saved TUN without connected helper -> keeps SysProxy OFF & sets needs_auth_for=Tun.
        {
            let store = state.store.lock().unwrap();
            let mut s = store.load_settings().unwrap();
            s.last_takeover_sys_proxy = Some(true);
            s.last_takeover_capture_mode = Some("tun".to_string());
            store.save_settings(&s).unwrap();
        }
        let r4 = state.connect_proxy_flow().await.expect("tun connect");
        assert!(r4.core_info.running);
        assert!(!r4.settings.system_proxy_enabled);
        assert_eq!(r4.needs_auth_for, Some(CaptureMode::Tun));
        let _ = state.disconnect_proxy_flow().await.unwrap();

        // 6. Preflight failure returns clean ConnectProxyResult with preflight.ok == false.
        core_st.lock().unwrap().next_preflight_ok = false;
        let r5 = state
            .connect_proxy_flow()
            .await
            .expect("preflight failure must return clean ConnectProxyResult");
        assert!(!r5.preflight.ok);
        assert!(!r5.core_info.running);
        assert_eq!(r5.needs_auth_for, None);
    }

    #[tokio::test]
    async fn start_local_core_returns_xray_not_installed_when_active_node_requires_xray() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState::default()));
        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: false,
            active_port: None,
            next_preflight_ok: true,
            next_apply_err: None,
            next_apply_err_stops_core: false,
            events: Arc::clone(&os),
        }));
        let state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );
        std::fs::write(state.core_manager.binary_path(), b"mock-bin").unwrap();

        let mut xhttp_node = NodeIR::new(
            "n-xray-only",
            bypax_core::model::Protocol::Vless,
            "US XHTTP",
            "x.example.com",
            443,
            "Test",
        );
        xhttp_node.uuid = Some("11111111-1111-1111-1111-111111111111".to_string());
        xhttp_node.transport = Some(bypax_core::model::TransportConfig {
            transport_type: "xhttp".to_string(),
            path: Some("/".to_string()),
            ..Default::default()
        });
        {
            let mut store = state.store.lock().unwrap();
            store.upsert_nodes(&[xhttp_node]).unwrap();
            let mut s = store.load_settings().unwrap();
            s.main_node_id = Some("n-xray-only".to_string());
            store.save_settings(&s).unwrap();
        }

        if !state.xray_manager.is_installed() {
            let err = state
                .start_local_core_only()
                .await
                .expect_err("must return XRAY_NOT_INSTALLED");
            assert_eq!(err, "XRAY_NOT_INSTALLED");

            let err_proxy = state
                .toggle_system_proxy_safe(true, "test")
                .await
                .expect_err("toggle system proxy must preserve XRAY_NOT_INSTALLED");
            assert_eq!(err_proxy, "XRAY_NOT_INSTALLED");
            assert!(!state.netguard.lock().unwrap().is_armed());
        }
    }

    #[test]
    fn shutdown_state_guards_core_and_xray_info_probes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState::default()));
        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: false,
            active_port: None,
            next_preflight_ok: true,
            next_apply_err: None,
            next_apply_err_stops_core: false,
            events: Arc::clone(&os),
        }));
        let state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );
        std::fs::write(state.core_manager.binary_path(), b"mock-sing-box").unwrap();
        std::fs::write(state.xray_manager.binary_path(), b"mock-xray").unwrap();

        assert!(!state.is_app_exiting());
        state.mark_shutting_down();
        assert!(state.is_app_exiting());
        assert!(state.is_shutting_down());

        // Cold cache under shutdown must not spawn child probes or hash files on disk.
        let core_info = state.build_core_info();
        assert!(core_info.installed);
        assert_eq!(core_info.version, None);
        assert_eq!(core_info.sha256, None);

        let xray_info = state.build_xray_info();
        assert!(xray_info.installed);
        assert_eq!(xray_info.version, None);
        assert_eq!(xray_info.sha256, None);
    }

    #[tokio::test]
    async fn sync_disarmed_system_proxy_reconciles_out_of_band_netguard_teardown() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState::default()));
        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: true,
            active_port: Some(21808),
            next_preflight_ok: true,
            next_apply_err: None,
            next_apply_err_stops_core: false,
            events: Arc::clone(&os),
        }));
        let state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );

        let node = bypax_core::model::NodeIR::new(
            "n-1",
            bypax_core::model::Protocol::Socks,
            "Test Node",
            "127.0.0.1",
            21808,
            "Test",
        );
        {
            let mut store = state.store.lock().unwrap();
            store.upsert_nodes(&[node]).unwrap();
            let mut s = store.load_settings().unwrap();
            s.mixed_port = 21808;
            store.save_settings(&s).unwrap();
        }

        state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect("enable system proxy");
        assert!(state.netguard.lock().unwrap().is_armed());
        assert!(state.store.lock().unwrap().load_settings().unwrap().system_proxy_enabled);

        // While NetGuard is still armed, reconciliation must be a no-op.
        assert!(!state.sync_disarmed_system_proxy_from_netguard("still armed"));
        assert!(state.store.lock().unwrap().load_settings().unwrap().system_proxy_enabled);

        // Simulate bypax-service calling `recover_if_dirty()` out-of-band without touching SQLite.
        let helper_guard = NetGuard::with_adapter(
            &state.paths.runtime_dir,
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }) as Arc<dyn SystemNetworkAdapter>,
        );
        assert!(helper_guard.recover_if_dirty().expect("out-of-band recover"));
        assert!(!state.netguard.lock().unwrap().is_armed());
        assert!(state.store.lock().unwrap().load_settings().unwrap().system_proxy_enabled);

        // Reconciling must sync `system_proxy_enabled` to false and be idempotent afterwards.
        assert!(state.sync_disarmed_system_proxy_from_netguard("helper teardown"));
        assert!(!state.store.lock().unwrap().load_settings().unwrap().system_proxy_enabled);
        assert!(!state.sync_disarmed_system_proxy_from_netguard("idempotent check"));
    }

    #[tokio::test]
    async fn reconcile_session_netguard_disarm_preserves_cold_start_and_syncs_out_of_band_teardown() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState::default()));
        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: true,
            active_port: Some(21809),
            next_preflight_ok: true,
            next_apply_err: None,
            next_apply_err_stops_core: false,
            events: Arc::clone(&os),
        }));
        let state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );

        let node = bypax_core::model::NodeIR::new(
            "n-1",
            bypax_core::model::Protocol::Socks,
            "Test Node",
            "127.0.0.1",
            21809,
            "Test",
        );
        {
            let mut store = state.store.lock().unwrap();
            store.upsert_nodes(&[node]).unwrap();
            let mut s = store.load_settings().unwrap();
            s.mixed_port = 21809;
            // Simulate persisted preference on cold start before startup task arms NetGuard.
            s.system_proxy_enabled = true;
            store.save_settings(&s).unwrap();
        }

        // Before this session arms NetGuard, reconciliation MUST NOT clobber saved preference.
        assert!(!state.netguard_armed_by_session.load(Ordering::Acquire));
        assert!(!state.reconcile_session_netguard_disarm("cold-start window"));
        assert!(
            state
                .store
                .lock()
                .unwrap()
                .load_settings()
                .unwrap()
                .system_proxy_enabled,
            "Cold-start saved system_proxy_enabled must be preserved before session arms NetGuard"
        );

        // Once this session arms NetGuard, active snapshot stays untouched.
        state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect("arm system proxy");
        assert!(state.netguard_armed_by_session.load(Ordering::Acquire));
        assert!(!state.reconcile_session_netguard_disarm("still armed"));
        assert!(
            state
                .store
                .lock()
                .unwrap()
                .load_settings()
                .unwrap()
                .system_proxy_enabled
        );

        // External / out-of-band teardown removes snapshot without touching SQLite.
        let external_guard = NetGuard::with_adapter(
            &state.paths.runtime_dir,
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }) as Arc<dyn SystemNetworkAdapter>,
        );
        assert!(external_guard.recover_if_dirty().expect("external teardown"));
        assert!(!state.is_netguard_armed());

        // Reconciliation detects the drift, syncs SQLite to off, and is idempotent afterwards.
        assert!(state.reconcile_session_netguard_disarm("external teardown"));
        assert!(!state.netguard_armed_by_session.load(Ordering::Acquire));
        assert!(
            !state
                .store
                .lock()
                .unwrap()
                .load_settings()
                .unwrap()
                .system_proxy_enabled
        );
        assert!(!state.reconcile_session_netguard_disarm("idempotent repeat"));

        // Intentional disarm via GUI clears session armed flag cleanly without triggering drift.
        state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect("re-arm system proxy");
        state
            .toggle_system_proxy_safe(false, "test")
            .await
            .expect("intentional disarm");
        assert!(!state.netguard_armed_by_session.load(Ordering::Acquire));
        assert!(!state.reconcile_session_netguard_disarm("after intentional disarm"));
    }

    #[tokio::test]
    async fn send_service_heartbeat_syncs_system_proxy_when_helper_stops_capture_and_restores_netguard() {
        use bypax_ipc::{
            AppProxyStatusDto, CoreStatusDto, PipeAclMode, ServiceHandler, ServiceIpcServer,
        };
        use std::future::Future;
        use std::pin::Pin;
        use tokio::sync::oneshot;

        struct StoppedCaptureHandler;

        impl ServiceHandler for StoppedCaptureHandler {
            fn handle(
                &self,
                env: ServiceEnvelope,
            ) -> Pin<Box<dyn Future<Output = (ServiceResponse, bool)> + Send + '_>> {
                Box::pin(async move {
                    let mut resp = ServiceResponse::success(env.id, "heartbeat ok");
                    resp.service_pid = Some(std::process::id());
                    resp.core_status = Some(CoreStatusDto {
                        running: false,
                        pid: None,
                        tun_active: false,
                        capture_mode: "off".to_string(),
                    });
                    resp.app_proxy_status = Some(AppProxyStatusDto {
                        running: false,
                        mode: "inactive".to_string(),
                        active_rules: 0,
                        exempt_pids: Vec::new(),
                        last_error: None,
                        error_kind: None,
                        stats: Default::default(),
                    });
                    (resp, false)
                })
            }
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let os = Arc::new(Mutex::new(TestOsProxyState::default()));
        let core_st = Arc::new(Mutex::new(MockCoreState {
            running: true,
            active_port: Some(21808),
            next_preflight_ok: true,
            next_apply_err: None,
            next_apply_err_stops_core: false,
            events: Arc::clone(&os),
        }));
        let mut state = build_isolated_test_state_with(
            tmp.path(),
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }),
            Box::new(MockLocalCoreRuntime {
                state: Arc::clone(&core_st),
            }),
        );

        #[cfg(windows)]
        let ep = format!(r"\\.\pipe\bypax-hb-sync-unit-{}", std::process::id());
        #[cfg(unix)]
        let ep = tmp.path().join("hb-sync.sock").to_string_lossy().to_string();

        state.service_endpoint = ep.clone();
        let server = ServiceIpcServer::new(
            ep,
            PipeAclMode::PrivilegedService,
            Arc::new(StoppedCaptureHandler),
        );
        let (tx, rx) = oneshot::channel();
        let srv_task = tokio::spawn(server.run(rx));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let node = bypax_core::model::NodeIR::new(
            "n-1",
            bypax_core::model::Protocol::Socks,
            "Test Node",
            "127.0.0.1",
            21808,
            "Test",
        );
        {
            let mut store = state.store.lock().unwrap();
            store.upsert_nodes(&[node]).unwrap();
            let mut s = store.load_settings().unwrap();
            s.mixed_port = 21808;
            store.save_settings(&s).unwrap();
        }
        state
            .toggle_system_proxy_safe(true, "test")
            .await
            .expect("enable system proxy");
        state.app_proxy_active.store(true, Ordering::Relaxed);
        state.core_via_service.store(true, Ordering::Relaxed);

        // Simulate helper teardown restoring NetGuard out-of-band before the next GUI heartbeat.
        let helper_guard = NetGuard::with_adapter(
            &state.paths.runtime_dir,
            Arc::new(TestMockNetAdapter {
                state: Arc::clone(&os),
            }) as Arc<dyn SystemNetworkAdapter>,
        );
        assert!(helper_guard.recover_if_dirty().expect("helper restore"));

        assert!(state.send_service_heartbeat().await);
        assert!(!state.app_proxy_active.load(Ordering::Relaxed));
        assert!(!state.core_via_service.load(Ordering::Relaxed));
        assert!(!state.netguard.lock().unwrap().is_armed());
        assert!(
            !state
                .store
                .lock()
                .unwrap()
                .load_settings()
                .unwrap()
                .system_proxy_enabled,
            "Heartbeat sync must clear stale systemProxyEnabled when helper already disarmed NetGuard"
        );

        let _ = tx.send(());
        let _ = srv_task.await;
    }

    #[test]
    fn connection_tracker_batches_closed_history_and_flushes_on_demand() {
        let mut tracker = ConnectionTracker::default();
        let make_conn = |id: &str| ConnectionItem {
            id: id.to_string(),
            process: "curl".to_string(),
            destination: "example.com:443".to_string(),
            inbound: ":10808".to_string(),
            rule: "final".to_string(),
            chain: vec!["main-exit".to_string()],
            upload_bytes: 100,
            download_bytes: 200,
            start: "2026-01-01T00:00:00Z".to_string(),
            source_port: None,
            source_kind: "sys_proxy".to_string(),
            ancestor_app: None,
            ancestor_chain: Vec::new(),
            pid: None,
            app_rule_name: None,
            origin_expired: false,
            local_action: None,
        };

        assert!(tracker.queue_snapshot(&[make_conn("c1"), make_conn("c2")]).is_none());
        // Closing 1 connection below batch threshold stays buffered (avoids WAL thrash).
        assert!(tracker.queue_snapshot(&[make_conn("c2")]).is_none());
        let flushed = tracker.take_pending_history();
        assert_eq!(flushed.len(), 1);
        assert_eq!(flushed[0].id, "c1");

        // Second take is empty.
        assert!(tracker.take_pending_history().is_empty());
    }

    #[test]
    fn live_traffic_cache_tracks_running_state_and_freshness() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = build_isolated_test_state(tmp.path());
        assert!(state
            .fresh_cached_traffic(true, Duration::from_secs(5))
            .is_none());

        let sample = state.update_traffic_sample(true, 1024, 2048, 32_000_000, 7);
        assert_eq!(sample.active_connections, 7);
        assert_eq!(sample.memory_bytes, 32_000_000);

        let cached = state
            .fresh_cached_traffic(true, Duration::from_secs(5))
            .expect("fresh cached traffic");
        assert_eq!(cached.active_connections, 7);
        // Mismatched core_running state invalidates cache immediately.
        assert!(state
            .fresh_cached_traffic(false, Duration::from_secs(5))
            .is_none());
    }

    #[test]
    fn background_ui_job_guard_tracks_jobs_and_active_update_stages() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = build_isolated_test_state(tmp.path());
        assert!(!state.has_active_background_ui_job());

        {
            let _g1 = state.enter_ui_job();
            assert!(state.has_active_background_ui_job());
            {
                let _g2 = state.enter_ui_job();
                assert_eq!(state.active_ui_jobs.load(Ordering::Acquire), 2);
            }
            assert_eq!(state.active_ui_jobs.load(Ordering::Acquire), 1);
            assert!(state.has_active_background_ui_job());
        }
        assert_eq!(state.active_ui_jobs.load(Ordering::Acquire), 0);
        assert!(!state.has_active_background_ui_job());

        state.app_update_state.lock().unwrap().stage = AppUpdateStage::Downloading;
        assert!(state.has_active_background_ui_job());
        state.app_update_state.lock().unwrap().stage = AppUpdateStage::ReadyToRestart;
        assert!(!state.has_active_background_ui_job());
    }

    #[test]
    fn traffic_cursor_merges_local_direct_and_prevents_sub_window_thrash_and_rewind() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = build_isolated_test_state(tmp.path());

        // First sample after startup only establishes a baseline (zero artificial spike).
        let s0 = state.update_traffic_sample_with_local(
            true,
            1_000_000,
            10_000_000,
            Some(100_000),
            Some(5_000_000),
            40_000_000,
            10,
        );
        assert_eq!(s0.up_bytes_per_sec, 0);
        assert_eq!(s0.down_bytes_per_sec, 0);

        // Advance cursor timestamp artificially by 1.0s to deterministically test rate math.
        {
            let mut cur = state.traffic_cursor.lock().unwrap();
            cur.last_at = Instant::now() - Duration::from_secs(1);
        }
        let s1 = state.update_traffic_sample_with_local(
            true,
            1_100_000,
            12_000_000,
            Some(150_000),
            Some(8_000_000),
            41_000_000,
            12,
        );
        // Expected: up = (100k + 50k)/1s ~= 150k, down = (2M + 3M)/1s ~= 5M.
        assert!((120_000..=180_000).contains(&s1.up_bytes_per_sec));
        assert!((4_500_000..=5_500_000).contains(&s1.down_bytes_per_sec));

        // Immediate duplicate call (< 500ms) must preserve smooth rate without resetting cursor.
        let s2 = state.update_traffic_sample_with_local(
            true,
            1_100_500,
            12_010_000,
            Some(150_000),
            Some(8_000_000),
            41_000_000,
            13,
        );
        assert_eq!(s2.up_bytes_per_sec, s1.up_bytes_per_sec);
        assert_eq!(s2.down_bytes_per_sec, s1.down_bytes_per_sec);
        assert_eq!(s2.active_connections, 13);

        // Minor out-of-order response after >= 1s must NOT drop to zero or rewind cursor.
        {
            let mut cur = state.traffic_cursor.lock().unwrap();
            cur.last_at = Instant::now() - Duration::from_secs(1);
        }
        let s3 = state.update_traffic_sample_with_local(
            true,
            1_100_000,
            11_900_000,
            Some(150_000),
            Some(8_000_000),
            41_000_000,
            12,
        );
        assert_eq!(s3.down_bytes_per_sec, s1.down_bytes_per_sec);
        assert_eq!(state.traffic_cursor.lock().unwrap().last_core_down, 12_000_000);
    }

    #[test]
    fn connection_tracker_tracks_active_and_closed_local_direct_without_double_counting() {
        let mut tracker = ConnectionTracker::default();
        let active_local = ConnectionItem {
            id: "ap-dir-1".into(),
            process: "steam.exe".into(),
            destination: "static-gslb-cm.sycontroller.com:80".into(),
            inbound: "App Proxy".into(),
            rule: "Steam".into(),
            chain: vec!["local_direct".into()],
            upload_bytes: 512,
            download_bytes: 500_000,
            start: "2026-12-18T14:00:00Z".into(),
            source_port: None,
            source_kind: "app_proxy".into(),
            ancestor_app: Some("Steam".into()),
            ancestor_chain: vec!["Steam".into(), "steam.exe".into()],
            pid: Some(4242),
            app_rule_name: Some("Steam".into()),
            origin_expired: false,
            local_action: Some("local_direct".into()),
        };

        assert!(tracker.queue_snapshot(&[active_local]).is_none());
        let snap = tracker.snapshot_active();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].id, "ap-dir-1");
        assert_eq!(snap[0].download_bytes, 500_000);

        // Once closed by bypax-service, exact final bytes are queued and removed from active_local.
        let closed_dto = AppProxyLocalConnectionDto {
            id: "ap-dir-1".into(),
            pid: Some(4242),
            process_name: "steam.exe".into(),
            ancestor_app: Some("Steam".into()),
            ancestor_chain: vec!["Steam".into(), "steam.exe".into()],
            destination: "static-gslb-cm.sycontroller.com:80".into(),
            rule_name: "Steam".into(),
            local_action: "local_direct".into(),
            upload_bytes: 1024,
            download_bytes: 1_048_576,
            started_at: "2026-12-18T14:00:00Z".into(),
            closed_at: Some("2026-12-18T14:00:02Z".into()),
            active: false,
        };
        let _ = tracker.queue_closed_local(&[closed_dto]);
        assert!(tracker.snapshot_active().is_empty());

        let pending = tracker.take_pending_history();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "ap-dir-1");
        assert_eq!(pending[0].platform, "Steam");
        assert_eq!(pending[0].download_bytes, 1_048_576);
        assert_eq!(pending[0].chain, vec!["local_direct".to_string()]);
    }
}
