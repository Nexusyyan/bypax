use crate::platform_svc;
#[cfg(windows)]
use bypax_appproxy::engine::AppProxyEngine;
use bypax_appproxy::engine::AppProxyHandle;
use bypax_appproxy::process::{ProcessTracker, SnapshotProcessTracker};
use bypax_appproxy::rules::RuleEngine;
use bypax_appproxy::telemetry::AppProxyTelemetry;
use bypax_core::logging::{logs_dir_from_runtime_dir, RotatingLogFile, DEFAULT_MAX_LOG_BYTES};
use bypax_core::netguard::NetGuard;
use bypax_core::storage::DataPaths;
use bypax_core::supervisor::{CoreSupervisor, LogRing, MAX_LOG_RING_ENTRIES};
use bypax_ipc::{
    AppProxyStartConfig, AppProxyStatusDto, CoreStatusDto, ProcessInfoDto, ServiceCommand,
    ServiceEnvelope, ServiceHandler, ServiceLogEntryDto, ServiceResponse, HEARTBEAT_TIMEOUT_SECS,
};
#[cfg(windows)]
use bypax_windivert::WinDivertCaptureEngine;
use bypax_windivert::{is_elevated, probe_windivert};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tracing::{info, warn};

#[cfg_attr(not(windows), allow(dead_code))]
struct RunningAppProxy {
    handle: AppProxyHandle,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    last_config: AppProxyStartConfig,
    sing_box_pid: Option<u32>,
    dead_core_ticks: u8,
}

struct InnerState {
    expected_token: String,
    logs: Arc<Mutex<LogRing>>,
    supervisor: CoreSupervisor,
    tun_active: bool,
    netguard: NetGuard,
    last_heartbeat: Option<Instant>,
    missed_heartbeat_ticks: u8,
    gui_pid: Option<u32>,
    app_proxy: Option<RunningAppProxy>,
    last_app_proxy_telemetry: Option<Arc<AppProxyTelemetry>>,
    last_app_proxy_error: Option<String>,
    last_app_proxy_error_kind: Option<String>,
}

/// Core privileged helper controller shared by Windows GUI-bound on-demand worker (`worker-run`),
/// macOS `launchd` LaunchDaemon (`daemon-run`), and integration tests. Enforces a strict GUI
/// lease boundary so no proxy capture or TUN can run while the desktop GUI is closed.
pub struct ServiceController {
    inner: Mutex<InnerState>,
    capture_mutex: tokio::sync::Mutex<()>,
    tracker: Arc<SnapshotProcessTracker>,
}

impl ServiceController {
    pub(crate) const WATCHDOG_INTERVAL: Duration = Duration::from_secs(2);
    pub(crate) const MAX_MISSED_HEARTBEAT_TICKS: u8 = 5;

    pub fn new(paths: &DataPaths, expected_token: String) -> Arc<Self> {
        Self::new_with_runtime_dir(paths.runtime_dir.clone(), expected_token)
    }

    pub fn new_with_runtime_dir(runtime_dir: PathBuf, expected_token: String) -> Arc<Self> {
        let log_file = RotatingLogFile::open(
            logs_dir_from_runtime_dir(&runtime_dir).join("bypax-service-core.log"),
            DEFAULT_MAX_LOG_BYTES,
        )
        .ok();
        let logs = Arc::new(Mutex::new(match log_file {
            Some(sink) => LogRing::with_file_sink(MAX_LOG_RING_ENTRIES, sink),
            None => LogRing::new(MAX_LOG_RING_ENTRIES),
        }));
        let tracker = Arc::new(SnapshotProcessTracker::default());
        Arc::new(Self {
            inner: Mutex::new(InnerState {
                expected_token,
                logs: Arc::clone(&logs),
                supervisor: CoreSupervisor::new(runtime_dir.clone(), logs),
                tun_active: false,
                netguard: NetGuard::new(&runtime_dir),
                last_heartbeat: None,
                missed_heartbeat_ticks: 0,
                gui_pid: None,
                app_proxy: None,
                last_app_proxy_telemetry: None,
                last_app_proxy_error: None,
                last_app_proxy_error_kind: None,
            }),
            capture_mutex: tokio::sync::Mutex::new(()),
            tracker,
        })
    }

    pub fn push_service_log(&self, level: &str, message: impl Into<String>) {
        if let Ok(st) = self.inner.lock() {
            if let Ok(mut guard) = st.logs.lock() {
                guard.push(level, message);
            }
        }
    }

    /// Binds this controller to a specific parent GUI PID before IPC starts.
    pub fn set_gui_pid(&self, gui_pid: u32) {
        if let Ok(mut st) = self.inner.lock() {
            st.gui_pid = Some(gui_pid);
            st.last_heartbeat = Some(Instant::now());
            st.missed_heartbeat_ticks = 0;
        }
    }

    /// Validates that a live desktop GUI process holds the lease before activating capture.
    fn require_live_gui_lease(&self, incoming_gui_pid: Option<u32>) -> Result<u32, String> {
        let candidate = {
            let Ok(st) = self.inner.lock() else {
                return Err("State lock poisoned".to_string());
            };
            incoming_gui_pid.filter(|&p| p > 0).or(st.gui_pid)
        };
        let Some(pid) = candidate else {
            return Err(
                "GUI_LEASE_REQUIRED: Launch Bypax GUI to activate App Proxy or TUN capture"
                    .to_string(),
            );
        };
        if !platform_svc::is_parent_alive(pid) {
            return Err(format!(
                "GUI_LEASE_REQUIRED: Bound Bypax GUI process (pid {pid}) is no longer running"
            ));
        }
        if let Ok(mut st) = self.inner.lock() {
            st.gui_pid = Some(pid);
            st.last_heartbeat = Some(Instant::now());
            st.missed_heartbeat_ticks = 0;
        }
        Ok(pid)
    }

    /// Stops all active data planes (App Proxy + Core Supervisor) and restores NetGuard if dirty.
    pub async fn stop_all_and_restore(&self) {
        let _guard = self.capture_mutex.lock().await;
        self.stop_app_proxy_locked().await;
        if let Ok(mut st) = self.inner.lock() {
            st.supervisor.stop();
            st.tun_active = false;
            let _ = st.netguard.recover_if_dirty();
            st.last_heartbeat = None;
            st.missed_heartbeat_ticks = 0;
        }
    }

    /// Executes one watchdog tick; returns `true` if a dead GUI lease, sustained heartbeat
    /// timeout, or unexpected local proxy core exit triggered automatic fail-safe teardown.
    pub async fn check_heartbeat_timeout(&self, timeout: Duration) -> bool {
        const MAX_DEAD_CORE_TICKS: u8 = 3;

        let (should_stop_all, reason, missed_ticks, pause_app_proxy_only) = {
            let Ok(mut st) = self.inner.lock() else {
                return false;
            };
            let active = st.supervisor.is_running() || st.app_proxy.is_some();
            if !active {
                st.missed_heartbeat_ticks = 0;
                (false, "", 0u8, false)
            } else if st
                .gui_pid
                .is_some_and(|pid| !platform_svc::is_parent_alive(pid))
            {
                (true, "bound GUI process exited", st.missed_heartbeat_ticks, false)
            } else {
                let mut stop_all = false;
                let mut stop_reason = "";

                if st
                    .last_heartbeat
                    .is_some_and(|last| last.elapsed() > timeout)
                {
                    st.missed_heartbeat_ticks = st.missed_heartbeat_ticks.saturating_add(1);
                    if st.missed_heartbeat_ticks == 1 {
                        warn!(
                            timeout_secs = timeout.as_secs(),
                            grace_ticks = Self::MAX_MISSED_HEARTBEAT_TICKS,
                            gui_pid = ?st.gui_pid,
                            "GUI heartbeat delayed (e.g. OS sleep/wake); waiting for recovery before teardown"
                        );
                    }
                    if st.missed_heartbeat_ticks >= Self::MAX_MISSED_HEARTBEAT_TICKS {
                        stop_all = true;
                        stop_reason = "GUI heartbeat timed out";
                    }
                } else {
                    st.missed_heartbeat_ticks = 0;
                }

                if stop_all {
                    (true, stop_reason, st.missed_heartbeat_ticks, false)
                } else if let Some(ref mut running) = st.app_proxy {
                    if running.task.is_finished() {
                        (
                            false,
                            "App Proxy engine task terminated unexpectedly",
                            st.missed_heartbeat_ticks,
                            true,
                        )
                    } else if let Some(sb_pid) = running.sing_box_pid.filter(|&p| p > 4) {
                        if !platform_svc::is_parent_alive(sb_pid) {
                            // Before assuming the proxy core died, check whether a reloaded
                            // sing-box is already listening on `app_proxy_port` with a new PID.
                            let adopted_pid = running
                                .handle
                                .find_upstream_listener_pid()
                                .filter(|&p| p > 4 && p != sb_pid && platform_svc::is_parent_alive(p));
                            if let Some(new_pid) = adopted_pid {
                                info!(
                                    old_pid = sb_pid,
                                    new_pid,
                                    port = running.last_config.app_proxy_port,
                                    "adopted reloaded local proxy core listener pid; keeping App Proxy active"
                                );
                                running.sing_box_pid = Some(new_pid);
                                running.dead_core_ticks = 0;
                                running.handle.add_exempt_pid(new_pid);
                                running
                                    .handle
                                    .reset_proxied_sessions("local proxy core restarted with new pid");
                                (false, "", st.missed_heartbeat_ticks, false)
                            } else {
                                running.dead_core_ticks = running.dead_core_ticks.saturating_add(1);
                                if running.dead_core_ticks == 1 {
                                    warn!(
                                        old_pid = sb_pid,
                                        port = running.last_config.app_proxy_port,
                                        "local proxy core pid exited and no listener found yet; resetting proxied sessions"
                                    );
                                    running
                                        .handle
                                        .reset_proxied_sessions("local proxy core process exited");
                                }
                                if running.dead_core_ticks >= MAX_DEAD_CORE_TICKS {
                                    (
                                        false,
                                        "local proxy core exited unexpectedly",
                                        st.missed_heartbeat_ticks,
                                        true,
                                    )
                                } else {
                                    (false, "", st.missed_heartbeat_ticks, false)
                                }
                            }
                        } else {
                            running.dead_core_ticks = 0;
                            (false, "", st.missed_heartbeat_ticks, false)
                        }
                    } else {
                        (false, "", st.missed_heartbeat_ticks, false)
                    }
                } else {
                    (false, "", st.missed_heartbeat_ticks, false)
                }
            }
        };

        if should_stop_all {
            warn!(
                reason,
                timeout_secs = timeout.as_secs(),
                missed_ticks,
                "GUI lease lost; stopping App Proxy & Core and restoring NetGuard"
            );
            self.stop_all_and_restore().await;
            return true;
        }

        if pause_app_proxy_only {
            warn!(
                reason,
                "local proxy core disappeared; pausing WinDivert App Proxy (fail-open)"
            );
            let _guard = self.capture_mutex.lock().await;
            self.stop_app_proxy_locked().await;
            if let Ok(mut st) = self.inner.lock() {
                st.last_app_proxy_error = Some(
                    "Proxy core exited unexpectedly; App Proxy paused to prevent traffic blackhole"
                        .to_string(),
                );
                st.last_app_proxy_error_kind = Some("core_exited".to_string());
                if !st.supervisor.is_running() {
                    st.last_heartbeat = None;
                    st.missed_heartbeat_ticks = 0;
                }
            }
            return true;
        }
        false
    }

    pub fn spawn_watchdog(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        self.spawn_watchdog_with(
            Self::WATCHDOG_INTERVAL,
            Duration::from_secs(HEARTBEAT_TIMEOUT_SECS),
        )
    }

    pub(crate) fn spawn_watchdog_with(
        self: &Arc<Self>,
        tick_interval: Duration,
        timeout: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let ctrl = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick_interval);
            // Never burst missed ticks after OS Modern Standby, sleep, or hibernate resume;
            // each grace tick must wait a full interval so the GUI heartbeat task can wake.
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let _ = ctrl.check_heartbeat_timeout(timeout).await;
            }
        })
    }

    async fn stop_app_proxy_locked(&self) {
        let taken = {
            let Ok(mut st) = self.inner.lock() else {
                return;
            };
            st.app_proxy.take()
        };
        if let Some(mut running) = taken {
            if let Some(tx) = running.shutdown_tx.take() {
                let _ = tx.send(());
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), running.task).await;
            running.handle.telemetry().close_all_active();
            if let Ok(mut st) = self.inner.lock() {
                st.last_app_proxy_telemetry = Some(running.handle.telemetry());
            }
            info!("bypax-service: stopped App Proxy engine");
            self.push_service_log("INFO", "bypax-service: stopped App Proxy engine");
        }
    }

    async fn start_app_proxy(&self, id: String, mut cfg: AppProxyStartConfig) -> ServiceResponse {
        let _lock = self.capture_mutex.lock().await;

        let leased_gui_pid = match self.require_live_gui_lease(cfg.gui_pid) {
            Ok(pid) => pid,
            Err(msg) => {
                let mut resp = ServiceResponse::error(id, msg);
                resp.app_proxy_status = Some(self.build_app_proxy_status());
                return resp;
            }
        };

        // Kernel-level mutual exclusion: stop TUN core if currently active before starting WinDivert.
        {
            if let Ok(mut st) = self.inner.lock() {
                if st.tun_active && st.supervisor.is_running() {
                    info!("bypax-service: stopping privileged TUN core before starting App Proxy");
                    st.supervisor.stop();
                    st.tun_active = false;
                }
            }
        }
        if !cfg.exempt_pids.contains(&leased_gui_pid) {
            cfg.exempt_pids.push(leased_gui_pid);
        }
        let self_pid = std::process::id();
        if !cfg.exempt_pids.contains(&self_pid) {
            cfg.exempt_pids.push(self_pid);
        }
        let sing_box_pid = cfg.sing_box_pid;

        // Stop any previous App Proxy engine cleanly first.
        self.stop_app_proxy_locked().await;

        #[cfg(not(windows))]
        {
            let _ = sing_box_pid;
            // On macOS/Linux, App Proxy runs via `sing-box` `utun` path routing (StartCore).
            let mut resp = ServiceResponse::success(
                id,
                "Non-Windows platforms use sing-box utun path routing via StartCore",
            );
            resp.app_proxy_status = Some(self.build_app_proxy_status());
            resp
        }

        #[cfg(windows)]
        {
            let preferred = cfg.windivert_dir.as_deref().map(Path::new);
            let capture = match WinDivertCaptureEngine::with_process_tracker(
                preferred,
                Some(Arc::clone(&self.tracker) as Arc<dyn ProcessTracker>),
            ) {
                Ok(c) => Arc::new(c),
                Err(err) => {
                    let msg = err.to_string();
                    let kind = bypax_windivert::windows_engine::classify_windivert_error(false, &msg);
                    if let Ok(mut st) = self.inner.lock() {
                        st.last_app_proxy_error = Some(msg.clone());
                        st.last_app_proxy_error_kind = Some(kind);
                    }
                    let mut resp = ServiceResponse::error(id, msg);
                    resp.app_proxy_status = Some(self.build_app_proxy_status());
                    return resp;
                }
            };

            let engine = match AppProxyEngine::new(
                &cfg,
                capture,
                Arc::clone(&self.tracker) as Arc<dyn ProcessTracker>,
            ) {
                Ok(e) => {
                    let logs_arc = self.inner.lock().ok().map(|st| Arc::clone(&st.logs));
                    if let Some(logs_arc) = logs_arc {
                        e.with_log_sink(Arc::new(move |level, message| {
                            if let Ok(mut guard) = logs_arc.lock() {
                                guard.push_core_line(level, message);
                            }
                        }))
                    } else {
                        e
                    }
                }
                Err(err) => {
                    let msg = format!("Failed to compile App Proxy rules: {err}");
                    if let Ok(mut st) = self.inner.lock() {
                        st.last_app_proxy_error = Some(msg.clone());
                        st.last_app_proxy_error_kind = Some("other".to_string());
                    }
                    return ServiceResponse::error(id, msg);
                }
            };

            let handle = engine.handle();
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let (started_tx, started_rx) = oneshot::channel::<Result<(), String>>();

            let task = tokio::spawn(async move {
                let _ = engine.run_with_ready(shutdown_rx, Some(started_tx)).await;
            });

            // Await deterministic capture startup (WinDivertOpen across SOCKET/FLOW/NETWORK)
            // instead of a fixed sleep that can miss slow driver loads or report dead tasks as running.
            match tokio::time::timeout(Duration::from_secs(5), started_rx).await {
                Ok(Ok(Ok(()))) => {
                    if let Ok(mut st) = self.inner.lock() {
                        st.last_app_proxy_error = None;
                        st.last_app_proxy_error_kind = None;
                        st.last_heartbeat = Some(Instant::now());
                        st.missed_heartbeat_ticks = 0;
                        st.last_app_proxy_telemetry = Some(handle.telemetry());
                        st.app_proxy = Some(RunningAppProxy {
                            handle,
                            shutdown_tx: Some(shutdown_tx),
                            task,
                            last_config: cfg,
                            sing_box_pid,
                            dead_core_ticks: 0,
                        });
                    }
                    self.push_service_log("INFO", "bypax-service: started WinDivert App Proxy engine");
                    let mut resp = ServiceResponse::success(id, "App Proxy started");
                    resp.app_proxy_status = Some(self.build_app_proxy_status());
                    resp
                }
                Ok(Ok(Err(err_msg))) => {
                    let kind =
                        bypax_windivert::windows_engine::classify_windivert_error(true, &err_msg);
                    if let Ok(mut st) = self.inner.lock() {
                        st.last_app_proxy_error = Some(err_msg.clone());
                        st.last_app_proxy_error_kind = Some(kind);
                    }
                    let mut resp = ServiceResponse::error(id, err_msg);
                    resp.app_proxy_status = Some(self.build_app_proxy_status());
                    resp
                }
                Ok(Err(_)) => {
                    let err_msg = "App Proxy engine task exited before signaling readiness".to_string();
                    if let Ok(mut st) = self.inner.lock() {
                        st.last_app_proxy_error = Some(err_msg.clone());
                        st.last_app_proxy_error_kind = Some("other".to_string());
                    }
                    let mut resp = ServiceResponse::error(id, err_msg);
                    resp.app_proxy_status = Some(self.build_app_proxy_status());
                    resp
                }
                Err(_) => {
                    let _ = shutdown_tx.send(());
                    let err_msg = "Timed out waiting for WinDivert App Proxy startup".to_string();
                    if let Ok(mut st) = self.inner.lock() {
                        st.last_app_proxy_error = Some(err_msg.clone());
                        st.last_app_proxy_error_kind = Some("other".to_string());
                    }
                    let mut resp = ServiceResponse::error(id, err_msg);
                    resp.app_proxy_status = Some(self.build_app_proxy_status());
                    resp
                }
            }
        }
    }

    async fn reload_app_proxy(&self, id: String, mut cfg: AppProxyStartConfig) -> ServiceResponse {
        let _lock = self.capture_mutex.lock().await;
        let self_pid = std::process::id();
        if !cfg.exempt_pids.contains(&self_pid) {
            cfg.exempt_pids.push(self_pid);
        }
        let next_sb_pid = cfg.sing_box_pid;
        let res = {
            let Ok(mut st) = self.inner.lock() else {
                return ServiceResponse::error(id, "State lock poisoned");
            };
            if let Some(gui_pid) = st.gui_pid {
                if !cfg.exempt_pids.contains(&gui_pid) {
                    cfg.exempt_pids.push(gui_pid);
                }
            }
            if let Some(ref mut running) = st.app_proxy {
                let prev_sb_pid = running.sing_box_pid;
                let prev_port = running.last_config.app_proxy_port;
                let next_port = cfg.app_proxy_port;
                let r = running.handle.reload_config(&cfg);
                if r.is_ok() {
                    let sb_restarted = prev_sb_pid.is_some()
                        && next_sb_pid.filter(|&p| p > 0).is_some()
                        && prev_sb_pid != next_sb_pid;
                    let port_changed = prev_port != next_port;
                    if sb_restarted || port_changed {
                        running
                            .handle
                            .reset_proxied_sessions("sing-box restarted or app-proxy port changed");
                    }
                    running.last_config = cfg;
                    if let Some(pid) = next_sb_pid.filter(|&p| p > 0) {
                        running.sing_box_pid = Some(pid);
                        running.dead_core_ticks = 0;
                    }
                }
                Some(r)
            } else {
                None
            }
        };

        match res {
            Some(Ok(())) => {
                let mut resp = ServiceResponse::success(id, "App Proxy reloaded");
                resp.app_proxy_status = Some(self.build_app_proxy_status());
                resp
            }
            Some(Err(e)) => ServiceResponse::error(id, format!("Reload failed: {e}")),
            None => ServiceResponse::error(id, "App Proxy is not running"),
        }
    }

    fn build_core_status(&self) -> CoreStatusDto {
        let Ok(mut st) = self.inner.lock() else {
            return CoreStatusDto::default();
        };
        let running = st.supervisor.is_running();
        let pid = if running {
            st.supervisor.require_running_pid().ok()
        } else {
            None
        };
        let app_running = st
            .app_proxy
            .as_ref()
            .is_some_and(|r| !r.task.is_finished());
        let mac_utun_apps = !cfg!(windows) && running && !st.tun_active;
        let capture_mode = if running && st.tun_active {
            "tun"
        } else if app_running || mac_utun_apps {
            "apps"
        } else {
            "off"
        };
        CoreStatusDto {
            running,
            pid,
            tun_active: running && st.tun_active,
            capture_mode: capture_mode.to_string(),
        }
    }

    fn build_app_proxy_status(&self) -> AppProxyStatusDto {
        let Ok(mut st) = self.inner.lock() else {
            return AppProxyStatusDto::default();
        };
        if let Some(ref running) = st.app_proxy {
            if !running.task.is_finished() {
                return AppProxyStatusDto {
                    running: true,
                    mode: "windivert_zero_tun".to_string(),
                    active_rules: running.handle.active_rule_count(),
                    exempt_pids: running.handle.exempt_pids(),
                    last_error: st.last_app_proxy_error.clone(),
                    error_kind: st.last_app_proxy_error_kind.clone(),
                    stats: running.handle.stats_snapshot(),
                };
            }
        }
        if !cfg!(windows) && st.supervisor.is_running() && !st.tun_active {
            return AppProxyStatusDto {
                running: true,
                mode: "macos_utun_path_routing".to_string(),
                active_rules: 0,
                exempt_pids: Vec::new(),
                last_error: st.last_app_proxy_error.clone(),
                error_kind: st.last_app_proxy_error_kind.clone(),
                stats: Default::default(),
            };
        }
        AppProxyStatusDto {
            running: false,
            mode: "inactive".to_string(),
            active_rules: 0,
            exempt_pids: Vec::new(),
            last_error: st.last_app_proxy_error.clone(),
            error_kind: st.last_app_proxy_error_kind.clone(),
            stats: Default::default(),
        }
    }

    fn list_processes(&self, filter: Option<&str>) -> Vec<ProcessInfoDto> {
        let needle = filter
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let rule_engine: Option<RuleEngine> = self.inner.lock().ok().and_then(|st| {
            st.app_proxy.as_ref().and_then(|r| {
                RuleEngine::from_wire(
                    &r.last_config.rules,
                    &r.last_config.target_bindings,
                    r.last_config.bypass_lan,
                    &r.last_config.exempt_pids,
                )
                .map(|engine| engine.with_exempt_exe_paths(r.last_config.exempt_exe_paths.clone()))
                .ok()
            })
        });

        let procs = self.tracker.list_processes();
        let mut out = Vec::new();
        for p in procs {
            if let Some(ref q) = needle {
                let name_hit = p.name.to_ascii_lowercase().contains(q);
                let path_hit = p
                    .exe_path
                    .as_deref()
                    .is_some_and(|e| e.to_ascii_lowercase().contains(q));
                if !name_hit && !path_hit {
                    continue;
                }
            }
            let chain: Vec<String> = self
                .tracker
                .ancestor_chain(p.pid)
                .into_iter()
                .map(|a| a.name)
                .collect();
            let (matched_rule_id, matched_rule_name) = rule_engine
                .as_ref()
                .and_then(|re| re.match_process_rule(p.pid, self.tracker.as_ref()))
                .map(|(id, name)| (Some(id), Some(name)))
                .unwrap_or((None, None));
            out.push(ProcessInfoDto {
                pid: p.pid,
                parent_pid: p.parent_pid,
                name: p.name,
                exe_path: p.exe_path,
                ancestor_chain: chain,
                matched_rule_id,
                matched_rule_name,
            });
        }
        out
    }
}

impl ServiceHandler for ServiceController {
    fn handle(
        &self,
        env: ServiceEnvelope,
    ) -> Pin<Box<dyn Future<Output = (ServiceResponse, bool)> + Send + '_>> {
        Box::pin(async move {
            {
                let Ok(st) = self.inner.lock() else {
                    return (ServiceResponse::error(env.id, "State lock poisoned"), false);
                };
                if env.session_token != st.expected_token {
                    return (
                        ServiceResponse::error(env.id, "Unauthorized session token"),
                        false,
                    );
                }
            }

            match env.command {
                ServiceCommand::Ping => {
                    let mut resp = ServiceResponse::success(env.id, "pong");
                    resp.version = Some(env!("CARGO_PKG_VERSION").to_string());
                    resp.service_pid = Some(std::process::id());
                    resp.elevated = Some(is_elevated());
                    (resp, false)
                }
                ServiceCommand::Heartbeat { gui_pid } => {
                    if let Ok(mut st) = self.inner.lock() {
                        st.last_heartbeat = Some(Instant::now());
                        st.missed_heartbeat_ticks = 0;
                        st.gui_pid = Some(gui_pid);
                    }
                    let mut resp =
                        ServiceResponse::success(env.id, format!("heartbeat ok (pid {gui_pid})"));
                    resp.service_pid = Some(std::process::id());
                    resp.core_status = Some(self.build_core_status());
                    resp.app_proxy_status = Some(self.build_app_proxy_status());
                    (resp, false)
                }
                ServiceCommand::StartCore {
                    sing_box_path,
                    config_json,
                    tun_mode,
                    gui_pid,
                } => {
                    let _lock = self.capture_mutex.lock().await;
                    if let Err(msg) = self.require_live_gui_lease(gui_pid) {
                        return (ServiceResponse::error(env.id, msg), false);
                    }
                    if tun_mode {
                        // Kernel-level mutual exclusion: stop App Proxy before starting TUN.
                        self.stop_app_proxy_locked().await;
                    }
                    let parsed: serde_json::Value = match serde_json::from_str(&config_json) {
                        Ok(v) => v,
                        Err(e) => {
                            return (
                                ServiceResponse::error(env.id, format!("Invalid JSON: {e}")),
                                false,
                            )
                        }
                    };
                    let mut st = match self.inner.lock() {
                        Ok(g) => g,
                        Err(_) => {
                            return (ServiceResponse::error(env.id, "State lock poisoned"), false)
                        }
                    };
                    match st
                        .supervisor
                        .apply_config(&PathBuf::from(sing_box_path), parsed)
                    {
                        Ok(rep) if rep.ok => {
                            st.tun_active = tun_mode;
                            st.last_heartbeat = Some(Instant::now());
                            st.missed_heartbeat_ticks = 0;
                            let pid = st.supervisor.require_running_pid().ok();
                            drop(st);
                            let mut resp = ServiceResponse::success(env.id, "Core started");
                            resp.core_running = Some(true);
                            resp.core_pid = pid;
                            resp.core_status = Some(self.build_core_status());
                            (resp, false)
                        }
                        Ok(rep) => (
                            ServiceResponse::error(
                                env.id,
                                format!("Preflight failed: {}", rep.stderr),
                            ),
                            false,
                        ),
                        Err(e) => (
                            ServiceResponse::error(env.id, format!("Start error: {e}")),
                            false,
                        ),
                    }
                }
                ServiceCommand::StopCore => {
                    let _lock = self.capture_mutex.lock().await;
                    if let Ok(mut st) = self.inner.lock() {
                        st.supervisor.stop();
                        st.tun_active = false;
                        if st.app_proxy.is_none() {
                            st.last_heartbeat = None;
                            st.missed_heartbeat_ticks = 0;
                        }
                    }
                    let mut resp = ServiceResponse::success(env.id, "Core stopped");
                    resp.core_running = Some(false);
                    resp.core_status = Some(self.build_core_status());
                    (resp, false)
                }
                ServiceCommand::CoreStatus => {
                    let cs = self.build_core_status();
                    let mut resp = ServiceResponse::success(env.id, "ok");
                    resp.core_running = Some(cs.running);
                    resp.core_pid = cs.pid;
                    resp.core_status = Some(cs);
                    resp.service_pid = Some(std::process::id());
                    resp.elevated = Some(is_elevated());
                    (resp, false)
                }
                ServiceCommand::StartAppProxy { config } => {
                    (self.start_app_proxy(env.id, config).await, false)
                }
                ServiceCommand::StopAppProxy => {
                    let _lock = self.capture_mutex.lock().await;
                    self.stop_app_proxy_locked().await;
                    if let Ok(mut st) = self.inner.lock() {
                        if !st.supervisor.is_running() {
                            st.last_heartbeat = None;
                            st.missed_heartbeat_ticks = 0;
                        }
                    }
                    let mut resp = ServiceResponse::success(env.id, "App Proxy stopped");
                    resp.app_proxy_status = Some(self.build_app_proxy_status());
                    (resp, false)
                }
                ServiceCommand::ReloadAppProxy { config } => {
                    (self.reload_app_proxy(env.id, config).await, false)
                }
                ServiceCommand::AppProxyStatus => {
                    let mut resp = ServiceResponse::success(env.id, "ok");
                    resp.app_proxy_status = Some(self.build_app_proxy_status());
                    (resp, false)
                }
                ServiceCommand::LookupAppProxyOrigins { local_ports } => {
                    let origins = self
                        .inner
                        .lock()
                        .ok()
                        .and_then(|st| {
                            st.app_proxy
                                .as_ref()
                                .map(|r| r.handle.lookup_origins(&local_ports))
                        })
                        .unwrap_or_default();
                    let mut resp = ServiceResponse::success(env.id, "ok");
                    resp.origins = Some(origins);
                    (resp, false)
                }
                ServiceCommand::GetAppProxyClosed { since_seq, limit } => {
                    let (closed, latest_seq) = self
                        .inner
                        .lock()
                        .ok()
                        .and_then(|st| {
                            if let Some(ref running) = st.app_proxy {
                                Some(running.handle.closed_connections_since(since_seq, limit))
                            } else {
                                st.last_app_proxy_telemetry
                                    .as_ref()
                                    .map(|tel| tel.closed_since(since_seq, limit))
                            }
                        })
                        .unwrap_or((Vec::new(), 0));
                    let mut resp = ServiceResponse::success(env.id, "ok");
                    resp.closed_connections = Some(closed);
                    resp.latest_closed_seq = Some(latest_seq);
                    (resp, false)
                }
                ServiceCommand::GetLogs { since_seq, limit } => {
                    let (entries, latest_seq) = self
                        .inner
                        .lock()
                        .ok()
                        .and_then(|st| {
                            st.logs
                                .lock()
                                .ok()
                                .map(|ring| ring.entries_since(since_seq, limit))
                        })
                        .unwrap_or((Vec::new(), 0));
                    let dto_entries: Vec<ServiceLogEntryDto> = entries
                        .into_iter()
                        .map(|(seq, entry)| ServiceLogEntryDto {
                            seq,
                            timestamp: entry.timestamp,
                            level: entry.level,
                            message: entry.message,
                        })
                        .collect();
                    let mut resp = ServiceResponse::success(env.id, "ok");
                    resp.logs = Some(dto_entries);
                    resp.latest_log_seq = Some(latest_seq);
                    (resp, false)
                }
                ServiceCommand::ProbeDriver { windivert_dir } => {
                    let dir = windivert_dir.as_deref().map(Path::new);
                    let report = probe_windivert(dir);
                    let mut resp = ServiceResponse::success(env.id, "ok");
                    resp.driver = Some(report.to_dto());
                    (resp, false)
                }
                ServiceCommand::ListProcesses { filter } => {
                    let list = self.list_processes(filter.as_deref());
                    let mut resp = ServiceResponse::success(env.id, "ok");
                    resp.processes = Some(list);
                    (resp, false)
                }
                ServiceCommand::RestoreNetwork => {
                    let res = self
                        .inner
                        .lock()
                        .map_err(|_| anyhow::anyhow!("State lock poisoned"))
                        .and_then(|st| st.netguard.disable_system_proxy());
                    match res {
                        Ok(_) => (ServiceResponse::success(env.id, "Network restored"), false),
                        Err(e) => (
                            ServiceResponse::error(env.id, format!("Restore failed: {e}")),
                            false,
                        ),
                    }
                }
                ServiceCommand::Shutdown => {
                    self.stop_all_and_restore().await;
                    (ServiceResponse::success(env.id, "Shutting down"), true)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bypax_ipc::{
        generate_session_token, send_service_request, PipeAclMode, ServiceIpcServer,
    };

    #[tokio::test]
    async fn service_controller_ipc_roundtrip_and_heartbeat_watchdog() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = DataPaths::from_root(tmp.path().to_path_buf(), true).unwrap();
        let token = generate_session_token();
        let ctrl = ServiceController::new(&paths, token.clone());

        #[cfg(windows)]
        let ep = format!(r"\\.\pipe\bypax-svc-unit-{}", std::process::id());
        #[cfg(unix)]
        let ep = tmp.path().join("svc.sock").to_string_lossy().to_string();

        let server = ServiceIpcServer::new(ep.clone(), PipeAclMode::PrivilegedService, ctrl.clone());
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(server.run(rx));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let ping = send_service_request(
            &ep,
            &ServiceEnvelope {
                id: "p1".into(),
                session_token: token.clone(),
                command: ServiceCommand::Ping,
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(ping.ok);
        assert_eq!(ping.message, "pong");

        // Strict GUI lease: StartCore MUST be rejected when no live GUI PID holds a lease.
        let denied_start = send_service_request(
            &ep,
            &ServiceEnvelope {
                id: "sc-denied".into(),
                session_token: token.clone(),
                command: ServiceCommand::StartCore {
                    sing_box_path: "nonexistent".into(),
                    config_json: "{}".into(),
                    tun_mode: true,
                    gui_pid: None,
                },
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(!denied_start.ok);
        assert!(denied_start.message.contains("GUI_LEASE_REQUIRED"));

        // Dead GUI PID MUST also be rejected.
        let denied_dead = send_service_request(
            &ep,
            &ServiceEnvelope {
                id: "sc-dead".into(),
                session_token: token.clone(),
                command: ServiceCommand::StartCore {
                    sing_box_path: "nonexistent".into(),
                    config_json: "{}".into(),
                    tun_mode: true,
                    gui_pid: Some(1),
                },
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(!denied_dead.ok);
        assert!(denied_dead.message.contains("GUI_LEASE_REQUIRED"));

        let hb = send_service_request(
            &ep,
            &ServiceEnvelope {
                id: "h1".into(),
                session_token: token.clone(),
                command: ServiceCommand::Heartbeat {
                    gui_pid: std::process::id(),
                },
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(hb.ok);

        let procs = send_service_request(
            &ep,
            &ServiceEnvelope {
                id: "ps1".into(),
                session_token: token.clone(),
                command: ServiceCommand::ListProcesses { filter: None },
            },
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert!(procs.ok);
        assert!(!procs.processes.unwrap_or_default().is_empty());

        // Verify watchdog triggers when heartbeat is stale and no active crash occurs.
        assert!(!ctrl.check_heartbeat_timeout(Duration::from_secs(15)).await);

        // Stopping App Proxy when no core is active must clear the recorded heartbeat so
        // a later start is never killed immediately by a stale timestamp.
        let stop_app = send_service_request(
            &ep,
            &ServiceEnvelope {
                id: "sa1".into(),
                session_token: token.clone(),
                command: ServiceCommand::StopAppProxy,
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(stop_app.ok);
        assert!(ctrl.inner.lock().unwrap().last_heartbeat.is_none());

        let _ = tx.send(());
        let _ = task.await;
    }

    #[tokio::test]
    async fn watchdog_adopts_reloaded_listener_pid_and_tolerates_sleep_wake_jump() {
        use bypax_appproxy::capture::{CaptureEngine, CapturedPacket, FiveTuple, PacketMeta};
        use bypax_appproxy::engine::AppProxyEngine;
        use std::sync::atomic::{AtomicU32, Ordering};
        use tokio::sync::mpsc;

        struct MockCapture {
            listener_pid: Arc<AtomicU32>,
        }

        impl CaptureEngine for MockCapture {
            fn start(&self, _tx: mpsc::Sender<CapturedPacket>) -> anyhow::Result<()> {
                Ok(())
            }
            fn inject(&self, _packet: &[u8], _meta: &PacketMeta) -> anyhow::Result<()> {
                Ok(())
            }
            fn lookup_pid(&self, _tuple: &FiveTuple) -> Option<u32> {
                None
            }
            fn find_local_tcp_listener_pid(&self, _port: u16) -> Option<u32> {
                let p = self.listener_pid.load(Ordering::Relaxed);
                (p > 0).then_some(p)
            }
            fn shutdown(&self) -> anyhow::Result<()> {
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let paths = DataPaths::from_root(tmp.path().to_path_buf(), true).unwrap();
        let ctrl = ServiceController::new(&paths, generate_session_token());
        ctrl.set_gui_pid(std::process::id());

        let live_pid = std::process::id();
        let listener_pid = Arc::new(AtomicU32::new(live_pid));
        let capture = Arc::new(MockCapture {
            listener_pid: Arc::clone(&listener_pid),
        });
        let cfg = AppProxyStartConfig {
            app_proxy_port: 10818,
            control_secret: "secret".into(),
            bypass_lan: true,
            block_quic_when_needed: true,
            windivert_dir: None,
            gui_pid: Some(live_pid),
            sing_box_pid: Some(999_991), // Deliberately dead/old PID
            exempt_pids: vec![],
            exempt_exe_paths: vec![],
            rules: vec![],
            target_bindings: vec![],
        };
        let engine = AppProxyEngine::new(
            &cfg,
            capture,
            Arc::clone(&ctrl.tracker) as Arc<dyn ProcessTracker>,
        )
        .unwrap();
        let handle = engine.handle();
        let (sd_tx, sd_rx) = oneshot::channel();
        let engine_task = tokio::spawn(async move {
            let _ = engine.run(sd_rx).await;
        });

        {
            let mut st = ctrl.inner.lock().unwrap();
            st.app_proxy = Some(RunningAppProxy {
                handle: handle.clone(),
                shutdown_tx: Some(sd_tx),
                task: engine_task,
                last_config: cfg,
                sing_box_pid: Some(999_991),
                dead_core_ticks: 0,
            });
            st.last_heartbeat = Some(Instant::now());
        }

        // 1. Old sing-box PID is dead, but a reloaded listener PID (`live_pid`) is listening:
        //    watchdog MUST adopt `live_pid` and keep App Proxy running instead of stopping it!
        assert!(!ctrl.check_heartbeat_timeout(Duration::from_secs(15)).await);
        {
            let st = ctrl.inner.lock().unwrap();
            let running = st.app_proxy.as_ref().expect("App Proxy must stay active");
            assert_eq!(running.sing_box_pid, Some(live_pid));
            assert_eq!(running.dead_core_ticks, 0);
            assert!(running.handle.exempt_pids().contains(&live_pid));
        }

        // 2. Simulate OS sleep/wake where `last_heartbeat.elapsed()` jumps past 15s:
        //    ticks 1..4 must NOT tear down capture while GUI process is still alive.
        {
            let mut st = ctrl.inner.lock().unwrap();
            st.last_heartbeat = Some(Instant::now() - Duration::from_secs(60));
        }
        for _ in 1..ServiceController::MAX_MISSED_HEARTBEAT_TICKS {
            assert!(!ctrl.check_heartbeat_timeout(Duration::from_secs(15)).await);
            assert!(ctrl.inner.lock().unwrap().app_proxy.is_some());
        }

        // 3. Sustained hang (final consecutive missed tick) DOES tear down safely.
        assert!(ctrl.check_heartbeat_timeout(Duration::from_secs(15)).await);
        assert!(ctrl.inner.lock().unwrap().app_proxy.is_none());
    }

    #[tokio::test]
    async fn reload_app_proxy_propagates_exempt_exe_paths() {
        use bypax_appproxy::capture::{CaptureEngine, CapturedPacket, FiveTuple, PacketMeta};
        use bypax_appproxy::engine::AppProxyEngine;
        use tokio::sync::mpsc;

        struct NoopCapture;

        impl CaptureEngine for NoopCapture {
            fn start(&self, _tx: mpsc::Sender<CapturedPacket>) -> anyhow::Result<()> {
                Ok(())
            }
            fn inject(&self, _packet: &[u8], _meta: &PacketMeta) -> anyhow::Result<()> {
                Ok(())
            }
            fn lookup_pid(&self, _tuple: &FiveTuple) -> Option<u32> {
                None
            }
            fn find_local_tcp_listener_pid(&self, _port: u16) -> Option<u32> {
                None
            }
            fn shutdown(&self) -> anyhow::Result<()> {
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let paths = DataPaths::from_root(tmp.path().to_path_buf(), true).unwrap();
        let ctrl = ServiceController::new(&paths, generate_session_token());
        let live_pid = std::process::id();
        ctrl.set_gui_pid(live_pid);

        let initial_exe = if cfg!(windows) {
            r"C:\Bypax\core\sing-box.exe"
        } else {
            "/opt/bypax/core/sing-box"
        };
        let xray_exe = if cfg!(windows) {
            r"C:\Bypax\core\xray.exe"
        } else {
            "/opt/bypax/core/xray"
        };

        let mut cfg = AppProxyStartConfig {
            app_proxy_port: 10818,
            control_secret: "secret".into(),
            bypass_lan: true,
            block_quic_when_needed: true,
            windivert_dir: None,
            gui_pid: Some(live_pid),
            sing_box_pid: Some(live_pid),
            exempt_pids: vec![live_pid],
            exempt_exe_paths: vec![initial_exe.to_string()],
            rules: vec![],
            target_bindings: vec![],
        };
        let engine = AppProxyEngine::new(
            &cfg,
            Arc::new(NoopCapture),
            Arc::clone(&ctrl.tracker) as Arc<dyn ProcessTracker>,
        )
        .unwrap();
        let handle = engine.handle();
        assert_eq!(handle.exempt_exe_paths().len(), 1);
        let (sd_tx, sd_rx) = oneshot::channel();
        let engine_task = tokio::spawn(async move {
            let _ = engine.run(sd_rx).await;
        });

        {
            let mut st = ctrl.inner.lock().unwrap();
            st.app_proxy = Some(RunningAppProxy {
                handle: handle.clone(),
                shutdown_tx: Some(sd_tx),
                task: engine_task,
                last_config: cfg.clone(),
                sing_box_pid: Some(live_pid),
                dead_core_ticks: 0,
            });
        }

        cfg.exempt_exe_paths.push(xray_exe.to_string());
        let resp = ctrl.reload_app_proxy("r1".into(), cfg).await;
        assert!(resp.ok, "reload_app_proxy failed: {}", resp.message);
        assert_eq!(handle.exempt_exe_paths().len(), 2);
        {
            let st = ctrl.inner.lock().unwrap();
            let running = st.app_proxy.as_ref().expect("app_proxy running");
            assert_eq!(running.last_config.exempt_exe_paths.len(), 2);
        }

        ctrl.stop_all_and_restore().await;
    }

    #[tokio::test]
    async fn spawn_watchdog_does_not_burst_missed_ticks_after_sleep_wake() {
        use bypax_appproxy::capture::{CaptureEngine, CapturedPacket, FiveTuple, PacketMeta};
        use bypax_appproxy::engine::AppProxyEngine;
        use tokio::sync::mpsc;

        struct HoldCapture {
            tx_slot: Mutex<Option<mpsc::Sender<CapturedPacket>>>,
        }

        impl CaptureEngine for HoldCapture {
            fn start(&self, tx: mpsc::Sender<CapturedPacket>) -> anyhow::Result<()> {
                if let Ok(mut g) = self.tx_slot.lock() {
                    *g = Some(tx);
                }
                Ok(())
            }
            fn inject(&self, _packet: &[u8], _meta: &PacketMeta) -> anyhow::Result<()> {
                Ok(())
            }
            fn lookup_pid(&self, _tuple: &FiveTuple) -> Option<u32> {
                None
            }
            fn find_local_tcp_listener_pid(&self, _port: u16) -> Option<u32> {
                None
            }
            fn shutdown(&self) -> anyhow::Result<()> {
                if let Ok(mut g) = self.tx_slot.lock() {
                    *g = None;
                }
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let paths = DataPaths::from_root(tmp.path().to_path_buf(), true).unwrap();
        let ctrl = ServiceController::new(&paths, generate_session_token());
        let live_pid = std::process::id();
        ctrl.set_gui_pid(live_pid);

        let cfg = AppProxyStartConfig {
            app_proxy_port: 10818,
            control_secret: "secret".into(),
            bypass_lan: true,
            block_quic_when_needed: true,
            windivert_dir: None,
            gui_pid: Some(live_pid),
            sing_box_pid: Some(live_pid),
            exempt_pids: vec![live_pid],
            exempt_exe_paths: vec![],
            rules: vec![],
            target_bindings: vec![],
        };
        let engine = AppProxyEngine::new(
            &cfg,
            Arc::new(HoldCapture {
                tx_slot: Mutex::new(None),
            }),
            Arc::clone(&ctrl.tracker) as Arc<dyn ProcessTracker>,
        )
        .unwrap();
        let handle = engine.handle();
        let (sd_tx, sd_rx) = oneshot::channel();
        let engine_task = tokio::spawn(async move {
            let _ = engine.run(sd_rx).await;
        });

        {
            let mut st = ctrl.inner.lock().unwrap();
            st.app_proxy = Some(RunningAppProxy {
                handle,
                shutdown_tx: Some(sd_tx),
                task: engine_task,
                last_config: cfg,
                sing_box_pid: Some(live_pid),
                dead_core_ticks: 0,
            });
            st.last_heartbeat = Some(Instant::now());
        }

        // Use a 150ms interval on the single-threaded runtime so blocking the thread for 900ms
        // reproduces an OS Modern Standby / sleep pause that leaves 6 ticks overdue upon wake
        // while staying immune to Windows CI timer jitter (~15.6ms).
        let tick = Duration::from_millis(150);
        let watchdog = ctrl.spawn_watchdog_with(tick, Duration::from_secs(15));
        tokio::task::yield_now().await;
        assert_eq!(ctrl.inner.lock().unwrap().missed_heartbeat_ticks, 0);

        // Simulate OS suspend/resume: freeze the runtime across 6 missed intervals and jump
        // `last_heartbeat` past the 15s timeout.
        {
            let mut st = ctrl.inner.lock().unwrap();
            st.last_heartbeat = Some(Instant::now() - Duration::from_secs(60));
        }
        std::thread::sleep(Duration::from_millis(900));

        // Immediately upon wake (allow the single overdue tick to fire without waiting another
        // full 150ms period), only one grace tick may run; App Proxy MUST stay active.
        tokio::time::sleep(Duration::from_millis(15)).await;
        {
            let st = ctrl.inner.lock().unwrap();
            assert!(
                st.app_proxy.is_some(),
                "App Proxy was torn down immediately on OS wake (missed tick burst)"
            );
            assert_eq!(
                st.missed_heartbeat_ticks, 1,
                "Only one overdue watchdog tick may execute on wake"
            );
        }

        // Simulate GUI heartbeat resuming before remaining grace ticks elapse.
        {
            let mut st = ctrl.inner.lock().unwrap();
            st.last_heartbeat = Some(Instant::now());
            st.missed_heartbeat_ticks = 0;
        }
        tokio::time::sleep(Duration::from_millis(320)).await;
        {
            let st = ctrl.inner.lock().unwrap();
            assert!(st.app_proxy.is_some());
            assert_eq!(st.missed_heartbeat_ticks, 0);
        }

        // Now simulate a genuine sustained GUI hang (no heartbeats across all 5 spaced ticks):
        // poll with generous upper bound so busy CI runners never flake.
        {
            let mut st = ctrl.inner.lock().unwrap();
            st.last_heartbeat = Some(Instant::now() - Duration::from_secs(60));
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if ctrl.inner.lock().unwrap().app_proxy.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            ctrl.inner.lock().unwrap().app_proxy.is_none(),
            "Sustained heartbeat timeout must tear down App Proxy after grace ticks"
        );

        watchdog.abort();
        let _ = watchdog.await;
    }

    #[tokio::test]
    async fn service_controller_streams_logs_and_closed_local_connections_by_cursor() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = DataPaths::from_root(tmp.path().to_path_buf(), true).unwrap();
        let token = generate_session_token();
        let ctrl = ServiceController::new(&paths, token.clone());

        ctrl.push_service_log("INFO", "service log line 1");
        ctrl.push_service_log("WARN", "service log line 2");

        let tel = AppProxyTelemetry::new();
        let lid = tel.open_local_direct(
            Some(9001),
            "steam.exe".into(),
            Some("Steam".into()),
            vec!["Steam".into(), "steam.exe".into()],
            "xz.sycontroller.com:80".into(),
            "Steam".into(),
        );
        tel.add_local_direct_bytes(&lid, 512, 2_097_152);
        tel.close_local_direct(&lid);
        ctrl.inner.lock().unwrap().last_app_proxy_telemetry = Some(tel);

        #[cfg(windows)]
        let ep = format!(r"\\.\pipe\bypax-svc-logs-{}", std::process::id());
        #[cfg(unix)]
        let ep = tmp.path().join("svc-logs.sock").to_string_lossy().to_string();

        let server = ServiceIpcServer::new(ep.clone(), PipeAclMode::PrivilegedService, ctrl.clone());
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(server.run(rx));
        tokio::time::sleep(Duration::from_millis(50)).await;

        let r1 = send_service_request(
            &ep,
            &ServiceEnvelope {
                id: "logs-1".into(),
                session_token: token.clone(),
                command: ServiceCommand::GetLogs {
                    since_seq: 0,
                    limit: 1,
                },
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(r1.ok);
        let logs1 = r1.logs.unwrap();
        assert_eq!(logs1.len(), 1);
        assert_eq!(logs1[0].message, "service log line 1");
        let seq1 = r1.latest_log_seq.unwrap();
        assert_eq!(seq1, 1);

        let r2 = send_service_request(
            &ep,
            &ServiceEnvelope {
                id: "logs-2".into(),
                session_token: token.clone(),
                command: ServiceCommand::GetLogs {
                    since_seq: seq1,
                    limit: 10,
                },
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(r2.ok);
        let logs2 = r2.logs.unwrap();
        assert_eq!(logs2.len(), 1);
        assert_eq!(logs2[0].message, "service log line 2");
        assert_eq!(r2.latest_log_seq.unwrap(), 2);

        let closed_resp = send_service_request(
            &ep,
            &ServiceEnvelope {
                id: "closed-1".into(),
                session_token: token.clone(),
                command: ServiceCommand::GetAppProxyClosed {
                    since_seq: 0,
                    limit: 50,
                },
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(closed_resp.ok);
        let closed = closed_resp.closed_connections.unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].destination, "xz.sycontroller.com:80");
        assert_eq!(closed[0].download_bytes, 2_097_152);
        assert!(!closed[0].active);
        assert_eq!(closed_resp.latest_closed_seq.unwrap(), 1);

        let _ = tx.send(());
        let _ = task.await;
    }
}
