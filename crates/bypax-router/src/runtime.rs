use crate::export::{build_subscription_url, render_client_subscription};
use crate::firewall::{
    apply_rendered_firewall, is_firewall_table_active, read_gateway_stats,
    render_firewall_from_disk, resolve_proxy_server_hosts, teardown_fail_open, FirewallConfig,
    GatewayBypassStats,
};
use crate::scheduler::{sync_all_router_geo, GeoSyncReport};
use anyhow::{anyhow, Context, Result};
use bypax_core::compiler::{
    group_outbound_tag, CompileInput, CompilePlatform, SingBox114Compiler,
};
use bypax_core::control::ControlClient;
use bypax_core::core_manager::CoreManager;
use bypax_core::failover::FallbackWatchdog;
use bypax_core::logging::{RotatingLogFile, DEFAULT_MAX_LOG_BYTES};
pub use bypax_core::model::LiveGroupStatus;
use bypax_core::model::{
    AppProxyRule, AppSettings, CompileOutput, CoreInfo, InboundPort, LatencyProgressEvent,
    LatencyResult, NodeIR, OutboundGroup, PreflightReport, ProxyChain, RouteCaseStatus, RouteMode,
    RouteRegressionCase, RouteRegressionCaseResult, RouteRegressionRunReport, RouteTestResult,
    SimpleRoutingRule, SubscriptionGroup, TrafficSample,
};
use bypax_core::parser::parse_payload;
use bypax_core::route_eval::evaluate_route_target_with_groups;
use bypax_core::rule_cache::RuleCache;
use bypax_core::speedtest::{
    run_speed_test_batch, SpeedTestContext, SpeedTestOptions, SpeedTestProgressEvent,
};
use bypax_core::storage::{rule_preset_catalog, DataPaths, Store};
use bypax_core::supervisor::{CoreSupervisor, LogRing, MAX_LOG_RING_ENTRIES};
use bypax_core::tester::{
    batch_real_delay_with_progress, probe_exit_ip_for_target, test_proxy_chain_real_delay,
};
use bypax_ipc::{CtlEnvelope, CtlHandler, CtlRequest, CtlResponse};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::broadcast;
use tracing::{error, info, warn};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouterSseEvent {
    pub event: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayStatusDto {
    pub core_running: bool,
    pub core_version: Option<String>,
    pub transparent_mode: String,
    pub firewall_managed: bool,
    pub ipv6_enabled: bool,
    pub adblock_enabled: bool,
    pub listen_interfaces: Vec<String>,
    pub export_host: String,
    pub web_port: u16,
    pub subscription_url: String,
    pub exported_port_count: usize,
    pub bypass_stats: GatewayBypassStats,
    pub group_states: Vec<LiveGroupStatus>,
    pub last_config_hash: Option<String>,
    pub last_error: Option<String>,
}

struct TrafficCursor {
    last_up: u64,
    last_down: u64,
    last_at: Instant,
}

impl Default for TrafficCursor {
    fn default() -> Self {
        Self {
            last_up: 0,
            last_down: 0,
            last_at: Instant::now(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchAssignRoutingPayload {
    #[serde(default)]
    main_node_id: Option<String>,
    #[serde(default)]
    dns_remote_detour: Option<String>,
    #[serde(default)]
    routing_rules: Vec<SimpleRoutingRule>,
    #[serde(default)]
    #[allow(dead_code)]
    app_rules: Vec<AppProxyRule>,
    #[serde(default)]
    inbound_ports: Vec<InboundPort>,
}

struct CachedCoreBinaryMeta {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    version: Option<String>,
    sha256: Option<String>,
}

pub struct RouterRuntime {
    pub paths: DataPaths,
    pub geo_dir: PathBuf,
    pub nft_path: PathBuf,
    pub manage_firewall: bool,
    pub api_token: String,
    pub sub_token: String,
    pub control_secret: String,
    control_http: reqwest::Client,
    pub store: Mutex<Store>,
    pub supervisor: Mutex<CoreSupervisor>,
    pub core_manager: CoreManager,
    pub rule_cache: RuleCache,
    pub logs: Arc<Mutex<LogRing>>,
    pub events_tx: broadcast::Sender<RouterSseEvent>,
    traffic_cursor: Mutex<TrafficCursor>,
    last_config_hash: Mutex<Option<String>>,
    last_firewall_hash: Mutex<Option<String>>,
    resolved_direct_hosts: Mutex<HashMap<String, Vec<IpAddr>>>,
    core_binary_cache: Mutex<Option<CachedCoreBinaryMeta>>,
    last_error: Mutex<Option<String>>,
    reload_lock: tokio::sync::Mutex<()>,
    fallback_watchdog: Arc<FallbackWatchdog>,
    group_probe_port: AtomicU16,
    rule_set_sync_cancel: Mutex<Option<Arc<AtomicBool>>>,
    speed_test_cancel: Mutex<Option<Arc<AtomicBool>>>,
}

impl RouterRuntime {
    pub fn initialize(
        data_dir: PathBuf,
        runtime_dir: PathBuf,
        manage_firewall: bool,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(&runtime_dir)?;
        let core_dir = data_dir.join("core");
        let rule_sets_dir = data_dir.join("rule-sets");
        let geo_dir = data_dir.join("geo");
        let logs_dir = runtime_dir.join("logs");
        std::fs::create_dir_all(&core_dir)?;
        std::fs::create_dir_all(&rule_sets_dir)?;
        std::fs::create_dir_all(&geo_dir)?;
        std::fs::create_dir_all(&logs_dir)?;

        let paths = DataPaths {
            portable_mode: false,
            db_path: data_dir.join("bypax.db"),
            root_dir: data_dir.clone(),
            core_dir: core_dir.clone(),
            rule_sets_dir: rule_sets_dir.clone(),
            runtime_dir: runtime_dir.clone(),
            logs_dir: logs_dir.clone(),
        };

        let store = Store::open(&paths.db_path)?;
        // Ensure router settings are initialized for headless router operation.
        let mut settings = store.load_settings()?;
        if !settings.router.enabled {
            settings.router.enabled = true;
            settings.find_process = false;
            settings.system_proxy_enabled = false;
            settings.tun_enabled = false;
            settings.app_proxy_enabled = false;
            settings.allow_lan = true;
            if settings.mixed_port == 10808 {
                settings.mixed_port = 5330;
            }
            if settings.router.port_auth_username.is_none() {
                settings.router.port_auth_username = Some("bypax".to_string());
                settings.router.port_auth_password = Some(generate_random_hex(12));
            }
            store.save_settings(&settings)?;
        }

        let api_token = load_or_create_secret_file(&data_dir.join("api.token"), 24)?;
        let sub_token = load_or_create_secret_file(&data_dir.join("sub.token"), 20)?;
        let control_secret = generate_random_hex(16);
        let control_http = ControlClient::build_loopback_http_client()?;

        let log_file =
            RotatingLogFile::open(logs_dir.join("bypax-router.log"), DEFAULT_MAX_LOG_BYTES).ok();
        let ring = match log_file {
            Some(sink) => LogRing::with_file_sink(MAX_LOG_RING_ENTRIES, sink),
            None => LogRing::new(MAX_LOG_RING_ENTRIES),
        };
        let logs = Arc::new(Mutex::new(ring));
        let supervisor = CoreSupervisor::new(runtime_dir.clone(), Arc::clone(&logs));
        let core_manager = CoreManager::new(core_dir);
        let rule_cache = RuleCache::new(rule_sets_dir);
        let (events_tx, _) = broadcast::channel(128);

        let rt = Arc::new(Self {
            nft_path: runtime_dir.join("bypax-router.nft"),
            paths,
            geo_dir,
            manage_firewall,
            api_token,
            sub_token,
            control_secret,
            control_http,
            store: Mutex::new(store),
            supervisor: Mutex::new(supervisor),
            core_manager,
            rule_cache,
            logs,
            events_tx,
            traffic_cursor: Mutex::new(TrafficCursor::default()),
            last_config_hash: Mutex::new(None),
            last_firewall_hash: Mutex::new(None),
            resolved_direct_hosts: Mutex::new(HashMap::new()),
            core_binary_cache: Mutex::new(None),
            last_error: Mutex::new(None),
            reload_lock: tokio::sync::Mutex::new(()),
            fallback_watchdog: Arc::new(FallbackWatchdog::new()),
            group_probe_port: AtomicU16::new(0),
            rule_set_sync_cancel: Mutex::new(None),
            speed_test_cancel: Mutex::new(None),
        });
        rt.push_log("info", "Bypax Router daemon initialized");
        Ok(rt)
    }

    pub fn push_log(&self, level: &str, msg: impl Into<String>) {
        if let Ok(mut logs) = self.logs.lock() {
            logs.push(level, msg);
        }
    }

    pub fn emit_state_sync(&self) {
        let _ = self.events_tx.send(RouterSseEvent {
            event: "bypax-state-sync".to_string(),
            payload: json!({ "ts": chrono::Utc::now().to_rfc3339() }),
        });
    }

    pub fn is_core_running(&self) -> bool {
        self.supervisor
            .lock()
            .map(|mut s| s.is_running())
            .unwrap_or(false)
    }

    pub fn require_core_binary(&self) -> Result<PathBuf> {
        self.core_manager.resolve_binary_path().ok_or_else(|| {
            anyhow!(
                "sing-box v1.14+ binary not found in {} or PATH",
                self.paths.core_dir.display()
            )
        })
    }

    fn cached_core_binary_meta(&self) -> (bool, PathBuf, Option<String>, Option<String>) {
        let Some(resolved) = self.core_manager.resolve_binary_path() else {
            if let Ok(mut guard) = self.core_binary_cache.lock() {
                *guard = None;
            }
            return (false, self.core_manager.binary_path(), None, None);
        };
        let meta = std::fs::metadata(&resolved).ok();
        let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let modified = meta.and_then(|m| m.modified().ok());
        if let Ok(guard) = self.core_binary_cache.lock() {
            if let Some(cached) = guard.as_ref() {
                if cached.path == resolved && cached.len == len && cached.modified == modified {
                    return (
                        true,
                        resolved,
                        cached.version.clone(),
                        cached.sha256.clone(),
                    );
                }
            }
        }
        let version = self.core_manager.detect_version();
        let sha256 = self.core_manager.sha256_of_binary().ok().flatten();
        if let Ok(mut guard) = self.core_binary_cache.lock() {
            *guard = Some(CachedCoreBinaryMeta {
                path: resolved.clone(),
                len,
                modified,
                version: version.clone(),
                sha256: sha256.clone(),
            });
        }
        (true, resolved, version, sha256)
    }

    pub fn build_core_info(&self) -> CoreInfo {
        let (installed, binary_path, version, sha256) = self.cached_core_binary_meta();
        let running = self.is_core_running();
        let table_active = is_firewall_table_active(&self.nft_path);
        CoreInfo {
            installed,
            running,
            version,
            binary_path: binary_path.to_string_lossy().to_string(),
            sha256,
            portable_mode: false,
            data_dir: self.paths.root_dir.to_string_lossy().to_string(),
            netguard_armed: table_active,
            netguard_recovered_from_crash: false,
        }
    }

    fn ensure_group_probe_port(&self, settings: &AppSettings, extra_ports: &[InboundPort]) -> Option<u16> {
        let mut reserved: HashSet<u16> = HashSet::new();
        if settings.mixed_port > 0 {
            reserved.insert(settings.mixed_port);
        }
        if settings.control_port > 0 {
            reserved.insert(settings.control_port);
        }
        if settings.router.dns_in_port > 0 {
            reserved.insert(settings.router.dns_in_port);
        }
        if settings.router.redirect_port > 0 {
            reserved.insert(settings.router.redirect_port);
        }
        if settings.router.tproxy_port > 0 {
            reserved.insert(settings.router.tproxy_port);
        }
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

    pub fn compile_current(&self) -> Result<CompileOutput> {
        let store = self
            .store
            .lock()
            .map_err(|_| anyhow!("store lock poisoned"))?;
        let nodes = store.list_nodes()?;
        let chains = store.list_proxy_chains()?;
        let groups = store.list_groups()?;
        let rules = store.list_rules()?;
        let extra_ports = store.list_inbound_ports()?;
        let settings = store.load_settings()?;
        let cache_db = self.paths.runtime_dir.join("cache.db");
        let probe_port = self.ensure_group_probe_port(&settings, &extra_ports);

        SingBox114Compiler::compile_with_xray_and_probe_port(
            &CompileInput {
                nodes: &nodes,
                chains: &chains,
                groups: &groups,
                rules: &rules,
                app_rules: &[],
                extra_ports: &extra_ports,
                settings: &settings,
                control_secret: &self.control_secret,
                cache_db_path: Some(&cache_db),
                rule_cache: Some(&self.rule_cache),
                platform: CompilePlatform::current(),
            },
            None,
            probe_port,
        )
    }

    pub fn control_client(&self) -> Result<ControlClient> {
        let port = self
            .store
            .lock()
            .map_err(|_| anyhow!("store lock poisoned"))?
            .load_settings()?
            .control_port;
        ControlClient::with_http_client(self.control_http.clone(), port, &self.control_secret)
    }

    /// Transactional core start/reload + atomic `table inet bypax` activation.
    pub async fn start_or_reload_transactional(
        &self,
        force_restart: bool,
    ) -> Result<(CoreInfo, PreflightReport)> {
        let _guard = self.reload_lock.lock().await;

        let sb = self.require_core_binary()?;
        let compiled = self.compile_current()?;
        let canonical = serde_json::to_string(&compiled.config)?;
        let config_hash = hex::encode(Sha256::digest(canonical.as_bytes()));

        let already_running = self.is_core_running();
        let unchanged = !force_restart
            && already_running
            && self
                .last_config_hash
                .lock()
                .ok()
                .and_then(|h| h.clone())
                .as_deref()
                == Some(config_hash.as_str());

        let report = if unchanged {
            PreflightReport {
                ok: true,
                exit_code: 0,
                stdout: "config unchanged; skipped core restart".to_string(),
                stderr: String::new(),
                deprecated_warnings: Vec::new(),
            }
        } else {
            let report = {
                let mut sup = self
                    .supervisor
                    .lock()
                    .map_err(|_| anyhow!("supervisor lock poisoned"))?;
                sup.apply_config(&sb, compiled.config.clone())?
            };
            if !report.ok {
                let msg = format!(
                    "sing-box preflight failed (exit {}): {}",
                    report.exit_code, report.stderr
                );
                self.set_last_error(Some(msg.clone()));
                self.push_log("error", &msg);
                return Ok((self.build_core_info(), report));
            }
            if let Ok(client) = self.control_client() {
                if !client.wait_ready(10_000).await {
                    warn!("sing-box Clash API did not respond within 10s after start");
                }
            }
            if let Ok(mut h) = self.last_config_hash.lock() {
                *h = Some(config_hash);
            }
            report
        };
        if report.ok {
            self.fallback_watchdog
                .set_probe_endpoint(compiled.group_probe.clone());
        }

        if self.manage_firewall {
            let (router_cfg, nodes, ports, mixed_port) = {
                let store = self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))?;
                let settings = store.load_settings()?;
                (
                    settings.router,
                    store.list_nodes()?,
                    store.list_inbound_ports()?,
                    settings.mixed_port,
                )
            };
            let resolved = self.resolve_and_cache_direct_hosts(&nodes).await;
            let fw_cfg = FirewallConfig::from_state_with_resolved(
                &router_cfg,
                &nodes,
                &ports,
                mixed_port,
                &resolved,
            );
            let rendered = render_firewall_from_disk(&fw_cfg, &self.geo_dir);
            let prev_fw_hash = self
                .last_firewall_hash
                .lock()
                .ok()
                .and_then(|h| h.clone());
            // Only probe kernel table existence when hashes match to avoid extra nft forks on normal changes.
            let table_active = !force_restart
                && prev_fw_hash.as_deref() == Some(rendered.hash.as_str())
                && is_firewall_table_active(&self.nft_path);
            if should_apply_firewall(
                force_restart,
                prev_fw_hash.as_deref(),
                &rendered.hash,
                table_active,
            ) {
                if let Err(err) = apply_rendered_firewall(&fw_cfg, &rendered, &self.nft_path) {
                    if let Ok(mut h) = self.last_firewall_hash.lock() {
                        *h = None;
                    }
                    let msg = format!("firewall apply failed: {}", err);
                    self.set_last_error(Some(msg.clone()));
                    self.push_log("error", &msg);
                    return Err(err);
                }
                if let Ok(mut h) = self.last_firewall_hash.lock() {
                    *h = Some(rendered.hash);
                }
                self.push_log(
                    "info",
                    format!(
                        "firewall: applied nftables bypass ({} direct_v4, {} direct_v6, {} resolved hosts)",
                        fw_cfg.direct_v4.len(),
                        fw_cfg.direct_v6.len(),
                        resolved.len()
                    ),
                );
            }
        }

        self.set_last_error(None);
        self.emit_state_sync();
        Ok((self.build_core_info(), report))
    }

    pub async fn reload_if_running(&self) -> Result<Option<PreflightReport>> {
        if !self.is_core_running() {
            return Ok(None);
        }
        let (_, report) = self.start_or_reload_transactional(false).await?;
        Ok(Some(report))
    }

    /// Fail-Open stop: tears down `table inet bypax` FIRST so LAN traffic immediately goes direct,
    /// then stops `sing-box`.
    pub async fn stop_core_fail_open(&self) -> CoreInfo {
        let _guard = self.reload_lock.lock().await;
        if self.manage_firewall {
            if let Ok(store) = self.store.lock() {
                if let Ok(s) = store.load_settings() {
                    teardown_fail_open(s.router.tproxy_mark, s.router.route_table);
                }
            }
        }
        if let Ok(mut sup) = self.supervisor.lock() {
            sup.stop();
        }
        self.fallback_watchdog.set_probe_endpoint(None);
        if let Ok(mut h) = self.last_config_hash.lock() {
            *h = None;
        }
        if let Ok(mut h) = self.last_firewall_hash.lock() {
            *h = None;
        }
        self.push_log("info", "Stopped proxy core and tore down Fail-Open firewall");
        self.emit_state_sync();
        self.build_core_info()
    }

    pub fn spawn_watchdog(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut consecutive_dead: u8 = 0;
            loop {
                interval.tick().await;
                let expected_active = rt
                    .last_config_hash
                    .lock()
                    .ok()
                    .and_then(|h| h.clone())
                    .is_some();
                if !expected_active {
                    consecutive_dead = 0;
                    continue;
                }
                if rt.is_core_running() {
                    consecutive_dead = 0;
                    rt.tick_fallback_groups().await;
                    continue;
                }
                consecutive_dead = consecutive_dead.saturating_add(1);
                warn!(
                    consecutive_dead,
                    "watchdog detected unexpected sing-box exit"
                );
                if consecutive_dead == 1 {
                    if let Err(err) = rt.start_or_reload_transactional(true).await {
                        error!(error = %err, "watchdog auto-restart failed");
                    } else {
                        info!("watchdog recovered sing-box core");
                        consecutive_dead = 0;
                        continue;
                    }
                }
                if consecutive_dead >= 3 {
                    error!("watchdog exhausted retries; tearing down firewall fail-open");
                    rt.stop_core_fail_open().await;
                    rt.set_last_error(Some(
                        "Core crashed repeatedly; Fail-Open firewall torn down to protect LAN"
                            .to_string(),
                    ));
                    consecutive_dead = 0;
                }
            }
        })
    }

    async fn resolve_and_cache_direct_hosts(&self, nodes: &[NodeIR]) -> HashMap<String, Vec<IpAddr>> {
        let prev = self
            .resolved_direct_hosts
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let next = resolve_proxy_server_hosts(nodes, &prev, Duration::from_secs(3)).await;
        if let Ok(mut guard) = self.resolved_direct_hosts.lock() {
            *guard = next.clone();
        }
        next
    }

    /// Periodically re-resolves domain-based proxy server hostnames so DDNS IP changes
    /// update `direct_v4`/`direct_v6` atomically without restarting `sing-box`.
    pub fn spawn_firewall_dns_refresher(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            if !rt.manage_firewall {
                return;
            }
            const REFRESH_INTERVAL: Duration = Duration::from_secs(15 * 60);
            tokio::time::sleep(REFRESH_INTERVAL).await;
            let mut interval = tokio::time::interval(REFRESH_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                if !rt.is_core_running() {
                    continue;
                }
                let snapshot = rt.store.lock().ok().and_then(|store| {
                    let settings = store.load_settings().ok()?;
                    let nodes = store.list_nodes().ok()?;
                    let ports = store.list_inbound_ports().ok()?;
                    Some((settings.router, nodes, ports, settings.mixed_port))
                });
                let Some((router_cfg, nodes, ports, mixed_port)) = snapshot else {
                    continue;
                };
                if !router_cfg.enabled {
                    continue;
                }
                let resolved = rt.resolve_and_cache_direct_hosts(&nodes).await;
                let fw_cfg = FirewallConfig::from_state_with_resolved(
                    &router_cfg,
                    &nodes,
                    &ports,
                    mixed_port,
                    &resolved,
                );
                let rendered = render_firewall_from_disk(&fw_cfg, &rt.geo_dir);
                let prev_fw_hash = rt.last_firewall_hash.lock().ok().and_then(|h| h.clone());
                if prev_fw_hash.as_deref() == Some(rendered.hash.as_str()) {
                    continue;
                }
                let _guard = rt.reload_lock.lock().await;
                if !rt.is_core_running() {
                    continue;
                }
                match apply_rendered_firewall(&fw_cfg, &rendered, &rt.nft_path) {
                    Ok(_) => {
                        if let Ok(mut h) = rt.last_firewall_hash.lock() {
                            *h = Some(rendered.hash);
                        }
                        info!(
                            direct_v4 = fw_cfg.direct_v4.len(),
                            direct_v6 = fw_cfg.direct_v6.len(),
                            "DDNS refresh updated nftables direct proxy bypass sets"
                        );
                        rt.push_log(
                            "info",
                            format!(
                                "firewall: DDNS refresh updated bypass sets ({} direct_v4, {} direct_v6)",
                                fw_cfg.direct_v4.len(),
                                fw_cfg.direct_v6.len()
                            ),
                        );
                    }
                    Err(err) => {
                        warn!(error = %err, "DDNS refresh failed to reapply nftables firewall");
                    }
                }
            }
        })
    }

    pub fn spawn_geo_scheduler(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            let missing_rule_srs = rt
                .store
                .lock()
                .ok()
                .and_then(|s| s.list_rules().ok())
                .map(|rules| {
                    rules.into_iter().filter(|r| r.enabled).any(|r| {
                        r.rule_set
                            .as_deref()
                            .map(str::trim)
                            .filter(|t| !t.is_empty())
                            .map(|t| rt.rule_cache.local_srs_path(t).is_none())
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false);
            let initial_delay = if missing_rule_srs
                || !rt.geo_dir.join("china_ip4.txt").exists()
                || rt.rule_cache.list_cached().is_empty()
            {
                5
            } else {
                30
            };
            tokio::time::sleep(Duration::from_secs(initial_delay)).await;
            let mut interval = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                let needs_bootstrap = !rt.geo_dir.join("china_ip4.txt").exists()
                    || rt.rule_cache.list_cached().is_empty();
                if needs_bootstrap || rt.is_core_running() {
                    let report = rt.sync_geo_and_rulesets(Vec::new()).await;
                    info!(
                        v4 = report.china_v4_count,
                        v6 = report.china_v6_count,
                        errs = report.errors.len(),
                        "scheduled router geo/srs sync completed"
                    );
                }
            }
        })
    }

    /// Downloads any missing `.srs` rule-set files in parallel so newly added or strategy-applied
    /// rules compile with real binary rule-sets immediately rather than waiting for the 24h cron.
    pub async fn ensure_rule_sets_cached(&self, tags: &[String]) -> usize {
        let mut missing: Vec<String> = Vec::new();
        for raw in tags {
            let clean = raw.trim();
            if !clean.is_empty()
                && !missing.iter().any(|x| x == clean)
                && self.rule_cache.local_srs_path(clean).is_none()
            {
                missing.push(clean.to_string());
            }
        }
        if missing.is_empty() {
            return 0;
        }
        let proxy_port = if self.is_core_running() {
            self.store
                .lock()
                .ok()
                .and_then(|s| s.load_settings().ok())
                .map(|s| s.mixed_port)
                .filter(|&p| p > 0)
        } else {
            None
        };
        let futs = missing
            .iter()
            .map(|tag| self.rule_cache.refresh_rule_set_auto(tag, proxy_port));
        let statuses = futures::future::join_all(futs).await;
        let cached = statuses.iter().filter(|st| st.cached_locally).count();
        if cached > 0 {
            self.push_log(
                "info",
                format!(
                    "rule-sets: auto-cached {}/{} missing .srs files",
                    cached,
                    missing.len()
                ),
            );
        }
        cached
    }

    pub async fn sync_geo_and_rulesets(&self, extra_tags: Vec<String>) -> GeoSyncReport {
        let proxy_port = if self.is_core_running() {
            self.store
                .lock()
                .ok()
                .and_then(|s| s.load_settings().ok())
                .map(|s| s.mixed_port)
                .filter(|&p| p > 0)
        } else {
            None
        };
        let mut tags = extra_tags;
        if let Ok(store) = self.store.lock() {
            if let Ok(rules) = store.list_rules() {
                for r in rules.into_iter().filter(|r| r.enabled) {
                    if let Some(tag) = r.rule_set {
                        if !tag.trim().is_empty() {
                            tags.push(tag);
                        }
                    }
                }
            }
        }
        let report = sync_all_router_geo(&self.geo_dir, &self.rule_cache, &tags, proxy_port).await;
        if report.errors.is_empty() && self.is_core_running() {
            let _ = self.start_or_reload_transactional(false).await;
        }
        self.emit_state_sync();
        report
    }

    pub async fn tick_fallback_groups(&self) {
        if !self.is_core_running() {
            return;
        }
        let (groups, test_url, strip_handshake) = match self.store.lock() {
            Ok(store) => {
                let settings = store.load_settings().unwrap_or_default();
                (
                    store.list_groups().unwrap_or_default(),
                    settings.latency_test_url,
                    settings.latency_strip_handshake,
                )
            }
            Err(_) => return,
        };
        let Ok(client) = self.control_client() else {
            return;
        };
        let events = self
            .fallback_watchdog
            .tick_due_groups(&client, &groups, &test_url, strip_handshake)
            .await;
        if !events.is_empty() {
            for ev in &events {
                let verb = if ev.is_failback { "failback" } else { "failover" };
                self.push_log(
                    "info",
                    format!(
                        "{}: group [{}] switched {} -> {}",
                        verb, ev.group_name, ev.from_member, ev.to_member
                    ),
                );
            }
            self.emit_state_sync();
        }
    }

    pub async fn query_live_group_states(&self) -> Vec<LiveGroupStatus> {
        let groups = self
            .store
            .lock()
            .ok()
            .and_then(|s| s.list_groups().ok())
            .unwrap_or_default();
        let running = self.is_core_running();
        let client = if running {
            self.control_client().ok()
        } else {
            None
        };
        self.fallback_watchdog
            .query_live_group_states(client.as_ref(), &groups, running)
            .await
    }

    pub async fn build_gateway_status(&self) -> Result<GatewayStatusDto> {
        let (settings, ports) = {
            let store = self
                .store
                .lock()
                .map_err(|_| anyhow!("store lock poisoned"))?;
            (store.load_settings()?, store.list_inbound_ports()?)
        };
        let exported_port_count = ports
            .iter()
            .filter(|p| p.enabled && p.export_to_clients && p.port > 0)
            .count();
        let sub_url = build_subscription_url(
            &settings.router.export_host,
            settings.router.web_port,
            &self.sub_token,
            "base64",
        );
        let group_states = self.query_live_group_states().await;
        let bypass_stats = read_gateway_stats(&self.geo_dir);
        let (_, _, core_version, _) = self.cached_core_binary_meta();
        Ok(GatewayStatusDto {
            core_running: self.is_core_running(),
            core_version,
            transparent_mode: settings.router.transparent_mode,
            firewall_managed: self.manage_firewall,
            ipv6_enabled: settings.router.ipv6_enabled,
            adblock_enabled: settings.router.adblock_enabled,
            listen_interfaces: settings.router.listen_interfaces,
            export_host: settings.router.export_host,
            web_port: settings.router.web_port,
            subscription_url: sub_url,
            exported_port_count,
            bypass_stats,
            group_states,
            last_config_hash: self.last_config_hash.lock().ok().and_then(|h| h.clone()),
            last_error: self.last_error.lock().ok().and_then(|e| e.clone()),
        })
    }

    pub async fn build_bootstrap_payload(&self) -> Result<Value> {
        let (
            settings,
            nodes,
            chains,
            groups,
            subscriptions,
            subscription_undos,
            rules,
            route_regression_cases,
            extra_ports,
        ) = {
            let store = self
                .store
                .lock()
                .map_err(|_| anyhow!("store lock poisoned"))?;
            (
                store.load_settings()?,
                store.list_nodes()?,
                store.list_proxy_chains()?,
                store.list_groups()?,
                store.list_subscriptions()?,
                store.list_subscription_undos().unwrap_or_default(),
                store.list_rules()?,
                store.list_route_regression_cases().unwrap_or_default(),
                store.list_inbound_ports()?,
            )
        };
        let compiled = self.compile_current()?;
        let core_info = self.build_core_info();
        let gateway_status = self.build_gateway_status().await?;
        let logs = self
            .logs
            .lock()
            .map(|l| l.snapshot())
            .unwrap_or_default();

        Ok(json!({
            "appVersion": env!("CARGO_PKG_VERSION"),
            "platform": "linux",
            "runtimeKind": "router",
            "captureMode": "off",
            "coreInfo": core_info,
            "settings": settings,
            "nodes": nodes,
            "chains": chains,
            "groups": groups,
            "groupStates": gateway_status.group_states,
            "subscriptions": subscriptions,
            "subscriptionUndos": subscription_undos,
            "rules": rules,
            "routeRegressionCases": route_regression_cases,
            "extraPorts": extra_ports,
            "ruleSets": self.rule_cache.list_cached(),
            "compiled": compiled,
            "logs": logs,
            "gatewayStatus": gateway_status,
            "appUpdateState": {
                "stage": "idle",
                "downloadedBytes": 0
            },
            "lastUpdateResult": null,
            "appRules": [],
            "appPresets": []
        }))
    }

    pub async fn get_live_traffic(&self) -> Result<Value> {
        let running = self.is_core_running();
        if !running {
            return Ok(json!({
                "coreRunning": false,
                "traffic": TrafficSample {
                    up_bytes_per_sec: 0,
                    down_bytes_per_sec: 0,
                    memory_bytes: 0,
                    active_connections: 0,
                },
            }));
        }

        let client = self.control_client()?;
        let (up_total, down_total, mem, active_count) = client
            .get_traffic_summary()
            .await
            .unwrap_or((0, 0, 0, 0));

        let (up_rate, down_rate) = if let Ok(mut cur) = self.traffic_cursor.lock() {
            let dt = cur.last_at.elapsed().as_secs_f64().max(0.2);
            let du = up_total.saturating_sub(cur.last_up);
            let dd = down_total.saturating_sub(cur.last_down);
            cur.last_up = up_total;
            cur.last_down = down_total;
            cur.last_at = Instant::now();
            ((du as f64 / dt) as u64, (dd as f64 / dt) as u64)
        } else {
            (0, 0)
        };

        Ok(json!({
            "coreRunning": true,
            "traffic": TrafficSample {
                up_bytes_per_sec: up_rate,
                down_bytes_per_sec: down_rate,
                memory_bytes: mem,
                active_connections: active_count,
            },
        }))
    }

    pub async fn get_live_monitor(&self) -> Result<Value> {
        let running = self.is_core_running();
        let logs = self
            .logs
            .lock()
            .map(|l| l.snapshot())
            .unwrap_or_default();

        let group_states = self.query_live_group_states().await;
        if !running {
            return Ok(json!({
                "coreRunning": false,
                "connections": [],
                "traffic": TrafficSample {
                    up_bytes_per_sec: 0,
                    down_bytes_per_sec: 0,
                    memory_bytes: 0,
                    active_connections: 0,
                },
                "logs": logs,
                "groupStates": group_states,
            }));
        }

        let client = self.control_client()?;
        let (conns, up_total, down_total, mem) = client
            .get_connections()
            .await
            .unwrap_or_else(|_| (Vec::new(), 0, 0, 0));

        let (up_rate, down_rate) = if let Ok(mut cur) = self.traffic_cursor.lock() {
            let dt = cur.last_at.elapsed().as_secs_f64().max(0.2);
            let du = up_total.saturating_sub(cur.last_up);
            let dd = down_total.saturating_sub(cur.last_down);
            cur.last_up = up_total;
            cur.last_down = down_total;
            cur.last_at = Instant::now();
            ((du as f64 / dt) as u64, (dd as f64 / dt) as u64)
        } else {
            (0, 0)
        };

        Ok(json!({
            "coreRunning": true,
            "connections": conns,
            "traffic": TrafficSample {
                up_bytes_per_sec: up_rate,
                down_bytes_per_sec: down_rate,
                memory_bytes: mem,
                active_connections: conns.len(),
            },
            "logs": logs,
            "groupStates": group_states,
        }))
    }

    pub fn render_subscription(&self, host_override: Option<&str>, format: &str) -> Result<String> {
        let store = self
            .store
            .lock()
            .map_err(|_| anyhow!("store lock poisoned"))?;
        let ports = store.list_inbound_ports()?;
        let groups = store.list_groups()?;
        let nodes = store.list_nodes()?;
        let settings = store.load_settings()?;
        Ok(render_client_subscription(
            &ports,
            &groups,
            &nodes,
            &settings,
            host_override,
            format,
        ))
    }

    pub async fn execute_rpc(&self, command: &str, params: Value) -> Result<Value> {
        match command {
            "get_bootstrap_state" => self.build_bootstrap_payload().await,
            "get_gateway_status" => Ok(serde_json::to_value(self.build_gateway_status().await?)?),
            "sync_geo_and_rulesets" => {
                let tags: Vec<String> = params
                    .get("tags")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let report = self.sync_geo_and_rulesets(tags).await;
                Ok(serde_json::to_value(report)?)
            }
            "import_nodes" => {
                let payload = params["payload"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing payload"))?;
                let group_name = params["groupName"].as_str().unwrap_or("Manual");
                let summary = parse_payload(payload, group_name)?;
                if !summary.nodes.is_empty() {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.upsert_nodes(&summary.nodes)?;
                }
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(summary)?)
            }
            "save_node" => {
                let node: NodeIR = serde_json::from_value(params["node"].clone())?;
                {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.upsert_nodes(std::slice::from_ref(&node))?;
                }
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(node)?)
            }
            "delete_node" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                let removed = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.delete_node(id)?
                };
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(json!(removed))
            }
            "list_groups" => {
                let groups = self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))?
                    .list_groups()?;
                Ok(serde_json::to_value(groups)?)
            }
            "save_group" => {
                let group: OutboundGroup = serde_json::from_value(params["group"].clone())?;
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.upsert_group(&group)?;
                }
                self.fallback_watchdog.clear_group(&group.id);
                let _ = self.reload_if_running().await;
                let compiled = self.compile_current()?;
                self.emit_state_sync();
                Ok(json!({
                    "groups": self.store.lock().map_err(|_| anyhow!("store lock poisoned"))?.list_groups()?,
                    "compiled": compiled,
                }))
            }
            "delete_group" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.delete_group(id)?;
                }
                self.fallback_watchdog.clear_group(id);
                let _ = self.reload_if_running().await;
                let compiled = self.compile_current()?;
                self.emit_state_sync();
                Ok(json!({
                    "groups": self.store.lock().map_err(|_| anyhow!("store lock poisoned"))?.list_groups()?,
                    "compiled": compiled,
                }))
            }
            "select_group_member" => {
                let group_id = params["groupId"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing groupId"))?;
                let member = params["member"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing member"))?;
                let group_opt = self
                    .store
                    .lock()
                    .ok()
                    .and_then(|s| s.list_groups().ok())
                    .and_then(|list| list.into_iter().find(|g| g.id == group_id));
                let tag = group_outbound_tag(group_id);
                let client = self.control_client()?;
                client.select_proxy(&tag, member).await?;
                if let Some(ref g) = group_opt {
                    self.fallback_watchdog.record_manual_select(g, member);
                }
                self.emit_state_sync();
                Ok(json!({ "groupId": group_id, "outboundTag": tag, "selected": member }))
            }
            "probe_group_now" => {
                let group_id = params["groupId"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing groupId"))?;
                if self.is_core_running() {
                    let (group_opt, test_url, strip_handshake) = self
                        .store
                        .lock()
                        .ok()
                        .map(|s| {
                            let g = s
                                .list_groups()
                                .ok()
                                .and_then(|list| list.into_iter().find(|x| x.id == group_id));
                            let st = s.load_settings().unwrap_or_default();
                            (g, st.latency_test_url, st.latency_strip_handshake)
                        })
                        .unwrap_or((None, String::new(), true));
                    if let (Some(group), Ok(client)) = (group_opt, self.control_client()) {
                        let _ = self
                            .fallback_watchdog
                            .probe_group_now(&client, &group, &test_url, strip_handshake)
                            .await;
                    }
                    self.emit_state_sync();
                }
                Ok(serde_json::to_value(self.query_live_group_states().await)?)
            }
            "select_main_node" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                let mut settings = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.load_settings()?
                };
                settings.main_node_id = Some(id.to_string());
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.save_settings(&settings)?;
                }
                let compiled = self.compile_current()?;
                let mut hot_switched = false;
                if self.is_core_running() {
                    let target_tag = if let Some(gid) = id.strip_prefix("group:") {
                        group_outbound_tag(gid)
                    } else if let Some(cid) = id.strip_prefix("chain:") {
                        bypax_core::compiler::chain_outbound_tag(cid)
                    } else {
                        id.to_string()
                    };
                    if let Ok(client) = self.control_client() {
                        if client.select_proxy("main-exit", &target_tag).await.is_ok() {
                            hot_switched = true;
                        }
                    }
                    if !hot_switched {
                        let _ = self.start_or_reload_transactional(false).await;
                    }
                }
                self.emit_state_sync();
                Ok(json!({
                    "hotSwitched": hot_switched,
                    "mainNodeId": id,
                    "compiled": compiled,
                }))
            }
            "set_route_mode" => {
                let mode: RouteMode = serde_json::from_value(params["mode"].clone())?;
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    let mut settings = store.load_settings()?;
                    settings.route_mode = mode;
                    store.save_settings(&settings)?;
                }
                if self.is_core_running() {
                    if let Ok(client) = self.control_client() {
                        let _ = client.set_mode(mode.as_str()).await;
                    }
                }
                self.emit_state_sync();
                Ok(serde_json::to_value(self.compile_current()?)?)
            }
            "save_inbound_port" => {
                let port: InboundPort = serde_json::from_value(params["port"].clone())?;
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.upsert_inbound_port(&port)?;
                }
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(self.compile_current()?)?)
            }
            "delete_inbound_port" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.delete_inbound_port(id)?;
                }
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(self.compile_current()?)?)
            }
            "save_rule" => {
                let rule: SimpleRoutingRule = serde_json::from_value(params["rule"].clone())?;
                let srs_tag = if rule.enabled {
                    rule.rule_set.clone()
                } else {
                    None
                };
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.upsert_rule(&rule)?;
                }
                if let Some(tag) = srs_tag {
                    let _ = self.ensure_rule_sets_cached(&[tag]).await;
                }
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(self.compile_current()?)?)
            }
            "batch_assign_routing" => {
                let payload_val = params.get("payload").cloned().unwrap_or(params.clone());
                let payload: BatchAssignRoutingPayload = serde_json::from_value(payload_val)?;
                let mut srs_tags: Vec<String> = Vec::new();
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    if payload.main_node_id.is_some() || payload.dns_remote_detour.is_some() {
                        let mut settings = store.load_settings()?;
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
                        store.save_settings(&settings)?;
                    }
                    for rule in &payload.routing_rules {
                        store.upsert_rule(rule)?;
                        if rule.enabled {
                            if let Some(ref tag) = rule.rule_set {
                                srs_tags.push(tag.clone());
                            }
                        }
                    }
                    for port in &payload.inbound_ports {
                        store.upsert_inbound_port(port)?;
                    }
                }
                if !srs_tags.is_empty() {
                    let _ = self.ensure_rule_sets_cached(&srs_tags).await;
                }
                self.push_log(
                    "info",
                    format!(
                        "routing: batch-assigned (main={}, dns={}, rules={}, ports={})",
                        payload.main_node_id.is_some(),
                        payload.dns_remote_detour.is_some(),
                        payload.routing_rules.len(),
                        payload.inbound_ports.len()
                    ),
                );
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(self.compile_current()?)?)
            }
            "delete_rule" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.delete_rule(id)?;
                }
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(self.compile_current()?)?)
            }
            "list_rule_presets" => Ok(serde_json::to_value(rule_preset_catalog())?),
            "list_rule_sets" => Ok(serde_json::to_value(self.rule_cache.list_cached())?),
            "apply_routing_strategy" => {
                let strategy_id = params["strategyId"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing strategyId"))?;
                let rules = {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.apply_routing_strategy(strategy_id)?
                };
                let srs_tags: Vec<String> = rules
                    .iter()
                    .filter(|r| r.enabled)
                    .filter_map(|r| r.rule_set.clone())
                    .collect();
                if !srs_tags.is_empty() {
                    let _ = self.ensure_rule_sets_cached(&srs_tags).await;
                }
                let _ = self.reload_if_running().await;
                let compiled = self.compile_current()?;
                self.emit_state_sync();
                Ok(json!({
                    "rules": rules,
                    "ruleSets": self.rule_cache.list_cached(),
                    "compiled": compiled,
                }))
            }
            "list_route_regression_cases" => {
                let cases = self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))?
                    .list_route_regression_cases()?;
                Ok(serde_json::to_value(cases)?)
            }
            "save_route_regression_case" => {
                let case: RouteRegressionCase = serde_json::from_value(params["case"].clone())?;
                let saved = {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.upsert_route_regression_case(&case)?
                };
                self.emit_state_sync();
                Ok(serde_json::to_value(saved)?)
            }
            "delete_route_regression_case" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                let removed = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.delete_route_regression_case(id)?
                };
                if removed {
                    self.emit_state_sync();
                }
                Ok(json!(removed))
            }
            "run_route_regression_cases" => {
                let (cases, routing_rules, settings, nodes, chains, groups) = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    (
                        store.list_route_regression_cases()?,
                        store.list_rules()?,
                        store.load_settings()?,
                        store.list_nodes()?,
                        store.list_proxy_chains()?,
                        store.list_groups()?,
                    )
                };
                let sb = self.core_manager.resolve_binary_path();
                let ran_at = chrono::Utc::now().to_rfc3339();
                let mut passed = 0usize;
                let mut failed = 0usize;
                let mut changed_count = 0usize;
                let mut results = Vec::with_capacity(cases.len());

                for case in &cases {
                    let eval = evaluate_route_target_with_groups(
                        &case.target_host,
                        case.process_name.as_deref(),
                        &settings,
                        &routing_rules,
                        &nodes,
                        &chains,
                        &groups,
                        Some(&self.rule_cache),
                        sb.as_deref(),
                    );
                    let actual_target = eval.target.clone();
                    let expected_norm = case.expected_target.trim();
                    let matches = actual_target == expected_norm
                        || expected_norm
                            .strip_prefix("group:")
                            .map(|gid| actual_target == group_outbound_tag(gid))
                            .unwrap_or(false)
                        || (expected_norm == "main" && actual_target == "main-exit");
                    let status = if matches {
                        passed += 1;
                        RouteCaseStatus::Pass
                    } else {
                        failed += 1;
                        RouteCaseStatus::Fail
                    };
                    let changed = case.last_status.map(|prev| prev != status).unwrap_or(false)
                        || case
                            .last_actual_target
                            .as_deref()
                            .map(|prev| prev != actual_target)
                            .unwrap_or(false);
                    if changed {
                        changed_count += 1;
                    }
                    results.push(RouteRegressionCaseResult {
                        case_id: case.id.clone(),
                        case_name: case.name.clone(),
                        status,
                        changed,
                        previous_status: case.last_status,
                        previous_actual_target: case.last_actual_target.clone(),
                        previous_matched_rule_name: case.last_matched_rule_name.clone(),
                        expected_target: case.expected_target.clone(),
                        expected_label: case.expected_target.clone(),
                        actual_target: Some(actual_target.clone()),
                        actual_label: eval.resolved_exit_label.clone(),
                        matched_layer: "routing".to_string(),
                        matched_rule_id: eval.matched_rule_id.clone(),
                        matched_rule_name: eval.matched_rule_title.clone(),
                        matched_by: eval.matched_by.clone(),
                        unknown_reason: None,
                        trace_steps: vec![format!(
                            "{} -> {} (DNS: {})",
                            eval.matched_by, eval.resolved_exit_label, eval.dns_server
                        )],
                    });
                }
                let report = RouteRegressionRunReport {
                    ran_at: ran_at.clone(),
                    total: results.len(),
                    passed,
                    failed,
                    unknown: 0,
                    changed: changed_count,
                    results,
                };
                {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.record_route_regression_results(&ran_at, &report.results)?;
                }
                self.emit_state_sync();
                Ok(serde_json::to_value(report)?)
            }
            "sync_rule_sets" => {
                let tags: Vec<String> = params
                    .get("tags")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let (target_tags, proxy_port, core_running) = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    let settings = store.load_settings()?;
                    let rules = store.list_rules()?;
                    let running = self.is_core_running();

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
                        if running && settings.mixed_port > 0 {
                            Some(settings.mixed_port)
                        } else {
                            None
                        },
                        running,
                    )
                };

                let cancel_flag = Arc::new(AtomicBool::new(false));
                if let Ok(mut guard) = self.rule_set_sync_cancel.lock() {
                    if let Some(prev) = guard.replace(Arc::clone(&cancel_flag)) {
                        prev.store(true, Ordering::Relaxed);
                    }
                }

                let run_id = format!("rs-{}", chrono::Utc::now().timestamp_millis());
                let tx = self.events_tx.clone();
                let mut emit_progress = |ev: bypax_core::rule_cache::RuleSetSyncProgressEvent| {
                    let _ = tx.send(RouterSseEvent {
                        event: "bypax-ruleset-sync-progress".to_string(),
                        payload: serde_json::to_value(ev).unwrap_or(Value::Null),
                    });
                };

                let (mut tracker, _statuses) = self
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

                if let Ok(mut guard) = self.rule_set_sync_cancel.lock() {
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
                        match self.start_or_reload_transactional(false).await {
                            Ok(_) => reloaded = true,
                            Err(err) => {
                                reload_note = Some(format!(
                                    "Rule-sets cached, but router core reload failed: {}",
                                    err
                                ));
                            }
                        }
                    }
                    let reload_ms = reload_start.elapsed().as_millis() as u64;
                    tracker.finish_reload(
                        &mut emit_progress,
                        reloaded,
                        reload_ms,
                        reload_note.as_deref(),
                    );
                }

                self.emit_state_sync();
                Ok(json!({
                    "statuses": self.rule_cache.list_cached(),
                    "compiled": self.compile_current()?,
                    "runId": run_id,
                    "cancelled": tracker.is_cancelled(),
                    "total": target_tags.len(),
                    "succeeded": tracker.succeeded(),
                    "fallbackCount": tracker.fallback_count(),
                    "failedCount": tracker.failed_count(),
                    "totalBytes": tracker.total_bytes(),
                    "elapsedMs": tracker.elapsed_ms(),
                    "reloaded": reloaded,
                }))
            }
            "cancel_rule_set_sync" => {
                if let Ok(guard) = self.rule_set_sync_cancel.lock() {
                    if let Some(flag) = guard.as_ref() {
                        flag.store(true, Ordering::Relaxed);
                    }
                }
                Ok(json!(null))
            }
            "run_speed_test" => {
                let target_ids: Vec<String> = params
                    .get("targetIds")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                if target_ids.is_empty() {
                    return Err(anyhow!("No speed test targets provided"));
                }
                let provider = params
                    .get("provider")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let preset = params
                    .get("preset")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let threads = params
                    .get("threads")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.clamp(1, 8) as u8);
                let download_only = params
                    .get("downloadOnly")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let (settings, nodes, chains, groups, core_running) = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    (
                        store.load_settings()?,
                        store.list_nodes()?,
                        store.list_proxy_chains()?,
                        store.list_groups()?,
                        self.is_core_running(),
                    )
                };

                let sing_box_path = self
                    .core_manager
                    .resolve_binary_path()
                    .unwrap_or_else(|| self.core_manager.binary_path());

                let cancel_flag = Arc::new(AtomicBool::new(false));
                if let Ok(mut guard) = self.speed_test_cancel.lock() {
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
                    download_only,
                    custom_download_url: settings.speed_test_download_url.clone(),
                    custom_upload_url: settings.speed_test_upload_url.clone(),
                    local_dns_server: Some(settings.dns_local_server.clone()),
                    dns_strategy: Some(settings.dns_strategy.clone()),
                };

                let ctx = SpeedTestContext {
                    sing_box_path: &sing_box_path,
                    xray_path: None,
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
                let tx = self.events_tx.clone();
                let res = run_speed_test_batch(
                    run_id,
                    &target_ids,
                    &ctx,
                    &opts,
                    Some(&cancel_flag),
                    move |ev: SpeedTestProgressEvent| {
                        let _ = tx.send(RouterSseEvent {
                            event: "bypax-speedtest-progress".to_string(),
                            payload: serde_json::to_value(ev).unwrap_or(Value::Null),
                        });
                    },
                    |tid, info| {
                        if let Ok(store) = self.store.lock() {
                            let _ = store.record_speed_test(tid, info);
                        }
                    },
                )
                .await;

                if let Ok(mut guard) = self.speed_test_cancel.lock() {
                    if guard
                        .as_ref()
                        .is_some_and(|existing| Arc::ptr_eq(existing, &cancel_flag))
                    {
                        *guard = None;
                    }
                }
                self.emit_state_sync();
                Ok(serde_json::to_value(res)?)
            }
            "cancel_speed_test" => {
                if let Ok(guard) = self.speed_test_cancel.lock() {
                    if let Some(flag) = guard.as_ref() {
                        flag.store(true, Ordering::Relaxed);
                    }
                }
                Ok(json!(null))
            }
            "test_route_target" => {
                let input = params["input"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing input"))?;
                let proc_name = params["processName"].as_str();
                let (settings, nodes, chains, groups, rules) = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    (
                        store.load_settings()?,
                        store.list_nodes()?,
                        store.list_proxy_chains()?,
                        store.list_groups()?,
                        store.list_rules()?,
                    )
                };
                let sb_path = self.core_manager.resolve_binary_path();
                let res: RouteTestResult = evaluate_route_target_with_groups(
                    input,
                    proc_name,
                    &settings,
                    &rules,
                    &nodes,
                    &chains,
                    &groups,
                    Some(&self.rule_cache),
                    sb_path.as_deref(),
                );
                Ok(serde_json::to_value(res)?)
            }
            "save_proxy_chain" => {
                let chain: ProxyChain = serde_json::from_value(params["chain"].clone())?;
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.upsert_proxy_chain(&chain)?;
                }
                let _ = self.reload_if_running().await;
                let chains = self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))?
                    .list_proxy_chains()?;
                let compiled = self.compile_current()?;
                self.emit_state_sync();
                Ok(json!({ "chains": chains, "compiled": compiled }))
            }
            "delete_proxy_chain" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.delete_proxy_chain(id)?;
                }
                let _ = self.reload_if_running().await;
                let chains = self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))?
                    .list_proxy_chains()?;
                let compiled = self.compile_current()?;
                self.emit_state_sync();
                Ok(json!({ "chains": chains, "compiled": compiled }))
            }
            "test_proxy_chain_delay" => {
                let chain_id = params["chainId"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing chainId"))?;
                let sb = self.require_core_binary()?;
                let (nodes, chains, settings) = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    (
                        store.list_nodes()?,
                        store.list_proxy_chains()?,
                        store.load_settings()?,
                    )
                };
                let chain = chains
                    .iter()
                    .find(|c| c.id == chain_id)
                    .ok_or_else(|| anyhow!("proxy chain not found: {}", chain_id))?;
                let res = test_proxy_chain_real_delay(
                    &sb,
                    chain,
                    &nodes,
                    &settings.latency_test_url,
                    5000,
                    Some(&settings.dns_local_server),
                    settings.latency_strip_handshake,
                )
                .await?;
                if let Ok(store) = self.store.lock() {
                    let _ = store.record_latency_result(&res);
                }
                Ok(serde_json::to_value(res)?)
            }
            "probe_exit_ip" => {
                let target = params["target"].as_str().map(String::from);
                let provider = params["provider"].as_str().map(String::from);
                let core_running = self.is_core_running();
                let bin = self.core_manager.resolve_binary_path();
                let (settings, nodes, chains, groups, extra_ports) = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    (
                        store.load_settings()?,
                        store.list_nodes()?,
                        store.list_proxy_chains()?,
                        store.list_groups()?,
                        store.list_inbound_ports()?,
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
                .await?;
                Ok(serde_json::to_value(report)?)
            }
            "import_subscription" => {
                let name = params["name"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing name"))?;
                let url = params["url"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing url"))?;
                let auto_hours = params["autoUpdateHours"].as_u64().unwrap_or(24) as u32;
                let user_agent = params["userAgent"].as_str().map(String::from);
                let body = fetch_subscription_text(url, user_agent.as_deref()).await?;
                let summary = parse_payload(&body, name)?;
                let sub = SubscriptionGroup {
                    id: format!("sub-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                    name: name.to_string(),
                    url: url.to_string(),
                    auto_update_hours: auto_hours,
                    last_updated: Some(chrono::Utc::now().to_rfc3339()),
                    node_count: summary.nodes.len(),
                    group_by: None,
                    group_rule: None,
                    user_agent,
                };
                {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.replace_group_nodes(&sub.name, &summary.nodes)?;
                    store.upsert_subscription(&sub)?;
                }
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(sub)?)
            }
            "get_dns_config" => {
                let settings = self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))?
                    .load_settings()?;
                Ok(settings.dns_config_json())
            }
            "update_dns_config" => {
                let patch: bypax_ipc::DnsConfigPatch = serde_json::from_value(params.clone())?;
                let updated_json = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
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
                    settings.dns_config_json()
                };
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(updated_json)
            }
            "refresh_subscription" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                let mut sub = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store
                        .list_subscriptions()?
                        .into_iter()
                        .find(|s| s.id == id || s.name.eq_ignore_ascii_case(id))
                        .ok_or_else(|| anyhow!("subscription not found: {}", id))?
                };
                let body = fetch_subscription_text(&sub.url, sub.user_agent.as_deref()).await?;
                let (next_sub, _) = {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.apply_subscription_payload(&sub, &body)?
                };
                sub = next_sub;
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(sub)?)
            }
            "refresh_subscriptions" => {
                let requested = params
                    .get("subscriptionId")
                    .or_else(|| params.get("id"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let subs = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.list_subscriptions()?
                };
                let targets: Vec<_> = match requested {
                    Some(ref needle) => {
                        let by_id: Vec<_> =
                            subs.iter().filter(|s| s.id == *needle).cloned().collect();
                        if !by_id.is_empty() {
                            by_id
                        } else {
                            let by_name: Vec<_> = subs
                                .into_iter()
                                .filter(|s| s.name.eq_ignore_ascii_case(needle))
                                .collect();
                            if by_name.is_empty() {
                                return Err(anyhow!("subscription not found: {}", needle));
                            }
                            by_name
                        }
                    }
                    None => subs,
                };
                let mut refreshed = Vec::new();
                let mut errors = Vec::new();
                for sub in targets {
                    match fetch_subscription_text(&sub.url, sub.user_agent.as_deref()).await {
                        Ok(body) => {
                            let apply_res = self
                                .store
                                .lock()
                                .map_err(|_| anyhow!("store lock poisoned"))
                                .and_then(|mut store| {
                                    store.apply_subscription_payload(&sub, &body)
                                });
                            match apply_res {
                                Ok((next, _)) => refreshed.push(json!({
                                    "id": next.id,
                                    "name": next.name,
                                    "nodeCount": next.node_count,
                                    "via": "direct"
                                })),
                                Err(e) => errors.push(format!("{}: {}", sub.name, e)),
                            }
                        }
                        Err(e) => errors.push(format!("{}: {}", sub.name, e)),
                    }
                }
                if !refreshed.is_empty() {
                    let _ = self.reload_if_running().await;
                    self.emit_state_sync();
                }
                Ok(json!({
                    "controlMode": "router",
                    "refreshed": refreshed,
                    "errors": errors,
                }))
            }
            "preview_subscription_refresh" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                let existing = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store
                        .list_subscriptions()?
                        .into_iter()
                        .find(|s| s.id == id)
                        .ok_or_else(|| anyhow!("subscription not found: {}", id))?
                };
                let body =
                    fetch_subscription_text(&existing.url, existing.user_agent.as_deref()).await?;
                let preview = {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.preview_subscription_payload(&existing.id, &body, Some("direct"))?
                };
                Ok(serde_json::to_value(preview)?)
            }
            "commit_subscription_refresh" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                let preview_token = params["previewToken"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing previewToken"))?;
                let result = {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.commit_subscription_preview(id, preview_token)?
                };
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(result)?)
            }
            "cancel_subscription_preview" => {
                let preview_token = params["previewToken"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing previewToken"))?;
                let cancelled = self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))?
                    .cancel_subscription_preview(preview_token)?;
                Ok(json!(cancelled))
            }
            "undo_subscription_refresh" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                let result = {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.undo_subscription_refresh(id)?
                };
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(serde_json::to_value(result)?)
            }
            "resolve_legacy_subscription_ownership" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                let claim_unowned = params["claimUnowned"].as_bool().unwrap_or(false);
                let updated = {
                    let mut store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.resolve_legacy_subscription_ownership(id, claim_unowned)?
                };
                self.emit_state_sync();
                Ok(json!(updated))
            }
            "list_subscription_undos" => {
                let undos = self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))?
                    .list_subscription_undos()?;
                Ok(serde_json::to_value(undos)?)
            }
            "update_subscription" => {
                let sub: SubscriptionGroup = serde_json::from_value(params["sub"].clone())?;
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.upsert_subscription(&sub)?;
                }
                self.emit_state_sync();
                Ok(serde_json::to_value(sub)?)
            }
            "delete_subscription" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                let delete_nodes = params["deleteNodes"].as_bool().unwrap_or(false);
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    if delete_nodes {
                        if let Some(sub) = store.list_subscriptions()?.into_iter().find(|s| s.id == id) {
                            let _ = store.delete_group_nodes(&sub.name);
                        }
                    }
                    store.delete_subscription(id)?;
                }
                let _ = self.reload_if_running().await;
                self.emit_state_sync();
                Ok(json!(null))
            }
            "update_settings" => {
                let mut new_settings: AppSettings =
                    serde_json::from_value(params["settings"].clone())?;
                new_settings.router.enabled = true;
                new_settings.find_process = false;
                let old_settings = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    let old = store.load_settings()?;
                    store.save_settings(&new_settings)?;
                    old
                };
                if old_settings.latency_strip_handshake != new_settings.latency_strip_handshake
                    || old_settings.latency_test_url != new_settings.latency_test_url
                {
                    self.fallback_watchdog.invalidate_probe_cache();
                }
                if self.is_core_running() {
                    let needs_core_or_fw = old_settings.affects_core_config(&new_settings)
                        || old_settings.router != new_settings.router;
                    if needs_core_or_fw {
                        let _ = self.start_or_reload_transactional(false).await;
                    }
                }
                self.emit_state_sync();
                Ok(serde_json::to_value(self.compile_current()?)?)
            }
            "compile_preview" => Ok(serde_json::to_value(self.compile_current()?)?),
            "run_preflight_check" => {
                let sb = self.require_core_binary()?;
                let compiled = self.compile_current()?;
                let mut cfg = compiled.config;
                if params["simulateBad"].as_bool().unwrap_or(false) {
                    cfg["inbounds"] = json!([{ "type": "invalid_type_for_test" }]);
                }
                let report = SingBox114Compiler::preflight_check(&sb, &cfg)?;
                Ok(serde_json::to_value(report)?)
            }
            "start_core" => {
                let (info, report) = self.start_or_reload_transactional(true).await?;
                Ok(json!([info, report]))
            }
            "stop_core" => {
                let info = self.stop_core_fail_open().await;
                Ok(serde_json::to_value(info)?)
            }
            "run_batch_real_delay" => {
                let node_ids: Vec<String> = params
                    .get("nodeIds")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let sb = self.require_core_binary()?;
                let (all_nodes, settings) = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    (store.list_nodes()?, store.load_settings()?)
                };
                let targets: Vec<NodeIR> = if node_ids.is_empty() {
                    all_nodes.clone()
                } else {
                    all_nodes
                        .iter()
                        .filter(|n| node_ids.iter().any(|id| id == &n.id))
                        .cloned()
                        .collect()
                };
                let tx = self.events_tx.clone();
                let results: Vec<LatencyResult> = batch_real_delay_with_progress(
                    &sb,
                    &targets,
                    &all_nodes,
                    &settings.latency_test_url,
                    5000,
                    12,
                    Some(&settings.dns_local_server),
                    settings.latency_strip_handshake,
                    move |ev: LatencyProgressEvent| {
                        let _ = tx.send(RouterSseEvent {
                            event: "bypax-latency-progress".to_string(),
                            payload: serde_json::to_value(ev).unwrap_or(Value::Null),
                        });
                    },
                )
                .await?;
                if let Ok(store) = self.store.lock() {
                    for r in &results {
                        let _ = store.record_latency_result(r);
                    }
                }
                self.emit_state_sync();
                Ok(serde_json::to_value(results)?)
            }
            "get_live_monitor" => self.get_live_monitor().await,
            "get_live_traffic" => self.get_live_traffic().await,
            "get_connection_history" => Ok(json!({
                "items": [],
                "total": 0,
                "page": 1,
                "pageSize": 25
            })),
            "get_platform_traffic" => Ok(json!({
                "items": [],
                "totalUpload": 0,
                "totalDownload": 0,
                "totalConnections": 0
            })),
            "clear_connection_history" => Ok(json!(0)),
            "close_connection" => {
                let id = params["id"].as_str().ok_or_else(|| anyhow!("missing id"))?;
                if let Ok(client) = self.control_client() {
                    let _ = client.close_connection(id).await;
                }
                Ok(json!(null))
            }
            "close_all_connections" => {
                if let Ok(client) = self.control_client() {
                    let _ = client.close_all_connections().await;
                }
                Ok(json!(null))
            }
            "clear_logs" => {
                if let Ok(mut logs) = self.logs.lock() {
                    logs.clear();
                }
                Ok(json!(null))
            }
            "check_core_update" => {
                let report = self.core_manager.check_for_core_update(None).await?;
                Ok(serde_json::to_value(report)?)
            }
            "download_official_core" => {
                let tx = self.events_tx.clone();
                let (staged, _ver, _via) = self
                    .core_manager
                    .stage_official_core(None, None, move |ev| {
                        let _ = tx.send(RouterSseEvent {
                            event: "bypax-core-download-progress".to_string(),
                            payload: serde_json::to_value(ev).unwrap_or(Value::Null),
                        });
                    })
                    .await?;
                let was_running = self.is_core_running();
                if was_running {
                    self.stop_core_fail_open().await;
                }
                let _ = self.core_manager.commit_staged_binary(&staged)?;
                if let Ok(mut guard) = self.core_binary_cache.lock() {
                    *guard = None;
                }
                if was_running {
                    let _ = self.start_or_reload_transactional(true).await;
                }
                Ok(serde_json::to_value(self.build_core_info())?)
            }
            "restore_netguard_now" => {
                let info = self.stop_core_fail_open().await;
                Ok(serde_json::to_value(info)?)
            }
            "export_subscription_url" => {
                let settings = self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))?
                    .load_settings()?;
                let fmt = params["format"].as_str().unwrap_or("base64");
                let host = params["host"]
                    .as_str()
                    .unwrap_or(&settings.router.export_host);
                let url = build_subscription_url(
                    host,
                    settings.router.web_port,
                    &self.sub_token,
                    fmt,
                );
                Ok(json!({ "url": url, "format": fmt }))
            }
            other => Err(anyhow!("unsupported router RPC command: {}", other)),
        }
    }

    fn set_last_error(&self, err: Option<String>) {
        if let Ok(mut slot) = self.last_error.lock() {
            *slot = err;
        }
    }
}

impl CtlHandler for RouterRuntime {
    fn handle(
        &self,
        envelope: CtlEnvelope,
    ) -> Pin<Box<dyn Future<Output = CtlResponse> + Send + '_>> {
        Box::pin(async move {
            let id = envelope.id;
            let res: Result<Value> = match envelope.request {
                CtlRequest::Status => self.build_gateway_status().await.map(|g| {
                    json!({
                        "runtimeKind": "router",
                        "coreInfo": self.build_core_info(),
                        "gateway": g,
                    })
                }),
                CtlRequest::ToggleCore { enabled } => {
                    if enabled {
                        self.start_or_reload_transactional(true)
                            .await
                            .map(|(info, report)| json!({ "coreInfo": info, "preflight": report }))
                    } else {
                        let info = self.stop_core_fail_open().await;
                        Ok(json!({ "coreInfo": info }))
                    }
                }
                CtlRequest::SetMode { mode } => {
                    self.execute_rpc("set_route_mode", json!({ "mode": mode }))
                        .await
                }
                CtlRequest::ListNodes {
                    group,
                    region,
                    query,
                } => self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))
                    .and_then(|s| s.list_nodes())
                    .map(|nodes| {
                        let filtered: Vec<NodeIR> = nodes
                            .into_iter()
                            .filter(|n| {
                                group
                                    .as_deref()
                                    .is_none_or(|g| n.group.eq_ignore_ascii_case(g))
                                    && region
                                        .as_deref()
                                        .is_none_or(|r| n.region.eq_ignore_ascii_case(r))
                                    && query.as_deref().is_none_or(|q| {
                                        let ql = q.to_ascii_lowercase();
                                        n.remark.to_ascii_lowercase().contains(&ql)
                                            || n.server.to_ascii_lowercase().contains(&ql)
                                            || n.id.to_ascii_lowercase().contains(&ql)
                                    })
                            })
                            .collect();
                        json!({ "nodes": filtered })
                    }),
                CtlRequest::SelectNode { node_id } => {
                    self.execute_rpc("select_main_node", json!({ "id": node_id }))
                        .await
                }
                CtlRequest::TestLatency { node_ids, .. } => {
                    self.execute_rpc("run_batch_real_delay", json!({ "nodeIds": node_ids }))
                        .await
                }
                CtlRequest::ListRouteRules => self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))
                    .and_then(|s| s.list_rules())
                    .map(|rules| json!({ "rules": rules })),
                CtlRequest::TestRoute {
                    input,
                    process_name,
                } => {
                    self.execute_rpc(
                        "test_route_target",
                        json!({ "input": input, "processName": process_name }),
                    )
                    .await
                }
                CtlRequest::ListConnections { .. } => self.get_live_monitor().await,
                CtlRequest::GetLogs { level, limit } => {
                    let all = self
                        .logs
                        .lock()
                        .map(|l| l.snapshot())
                        .unwrap_or_default();
                    let filtered: Vec<_> = all
                        .into_iter()
                        .filter(|e| {
                            level
                                .as_deref()
                                .is_none_or(|lv| e.level.eq_ignore_ascii_case(lv))
                        })
                        .rev()
                        .take(limit.unwrap_or(100))
                        .collect();
                    Ok(json!({ "logs": filtered }))
                }
                CtlRequest::Doctor => self.build_gateway_status().await.map(|g| {
                    json!({
                        "runtimeKind": "router",
                        "core": self.build_core_info(),
                        "gateway": g,
                    })
                }),
                CtlRequest::ImportNodes {
                    payload,
                    group_name,
                } => {
                    self.execute_rpc(
                        "import_nodes",
                        json!({ "payload": payload, "groupName": group_name.unwrap_or_else(|| "Manual".to_string()) }),
                    )
                    .await
                }
                CtlRequest::DeleteNode { id } => {
                    self.execute_rpc("delete_node", json!({ "id": id })).await
                }
                CtlRequest::ListGroups => self.execute_rpc("list_groups", json!({})).await,
                CtlRequest::UpsertGroup { group } => {
                    self.execute_rpc("save_group", json!({ "group": group })).await
                }
                CtlRequest::DeleteGroup { id } => {
                    self.execute_rpc("delete_group", json!({ "id": id })).await
                }
                CtlRequest::SelectGroupMember { group_id, member } => {
                    self.execute_rpc(
                        "select_group_member",
                        json!({ "groupId": group_id, "member": member }),
                    )
                    .await
                }
                CtlRequest::ProbeGroupNow { group_id } => {
                    self.execute_rpc("probe_group_now", json!({ "groupId": group_id }))
                        .await
                }
                CtlRequest::GetDnsConfig => self.execute_rpc("get_dns_config", json!({})).await,
                CtlRequest::UpdateDnsConfig { patch } => match serde_json::to_value(patch) {
                    Ok(v) => self.execute_rpc("update_dns_config", v).await,
                    Err(e) => Err(e.into()),
                },
                CtlRequest::RefreshSubscriptions { subscription_id } => {
                    self.execute_rpc(
                        "refresh_subscriptions",
                        json!({ "subscriptionId": subscription_id }),
                    )
                    .await
                }
                CtlRequest::ListPorts => self
                    .store
                    .lock()
                    .map_err(|_| anyhow!("store lock poisoned"))
                    .and_then(|s| s.list_inbound_ports())
                    .map(|ports| json!({ "ports": ports })),
                CtlRequest::UpsertPort { port } => {
                    self.execute_rpc("save_inbound_port", json!({ "port": port }))
                        .await
                }
                CtlRequest::DeletePort { id } => {
                    self.execute_rpc("delete_inbound_port", json!({ "id": id }))
                        .await
                }
                CtlRequest::GatewayStatus => {
                    self.execute_rpc("get_gateway_status", json!({})).await
                }
                CtlRequest::ReloadGateway => {
                    self.start_or_reload_transactional(true)
                        .await
                        .map(|(info, report)| json!({ "coreInfo": info, "preflight": report }))
                }
                CtlRequest::SyncGeo => {
                    self.execute_rpc("sync_geo_and_rulesets", json!({})).await
                }
                CtlRequest::ExportSubscriptionUrl { host, format } => {
                    self.execute_rpc(
                        "export_subscription_url",
                        json!({ "host": host, "format": format }),
                    )
                    .await
                }
                _ => Err(anyhow!("operation is desktop-only and not supported in router mode")),
            };

            match res {
                Ok(data) => CtlResponse::success(id, "ok", Some(data)),
                Err(err) => CtlResponse::error(id, err.to_string()),
            }
        })
    }
}

async fn fetch_subscription_text(url: &str, user_agent: Option<&str>) -> Result<String> {
    let ua = user_agent
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Bypax/Router");
    let client = reqwest::Client::builder()
        .user_agent(ua)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(anyhow!("subscription HTTP {}", resp.status()));
    }
    Ok(resp.text().await?)
}

pub fn generate_random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn load_or_create_secret_file(path: &Path, num_bytes: usize) -> Result<String> {
    if let Ok(raw) = std::fs::read_to_string(path) {
        let trimmed = raw.trim();
        if trimmed.len() >= 16 {
            return Ok(trimmed.to_string());
        }
    }
    let token = generate_random_hex(num_bytes);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, format!("{}\n", token))
        .with_context(|| format!("failed to persist token at {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(token)
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn should_apply_firewall(
    force_restart: bool,
    last_hash: Option<&str>,
    new_hash: &str,
    table_active: bool,
) -> bool {
    force_restart || !table_active || last_hash != Some(new_hash)
}

#[allow(dead_code)]
fn _keep_hashmap_import(_: HashMap<String, String>) {}

#[cfg(test)]
mod tests {
    use super::should_apply_firewall;

    #[test]
    fn firewall_skip_guard_handles_all_invalidation_cases() {
        // First apply (no cached hash) must apply.
        assert!(should_apply_firewall(false, None, "abc", true));
        // Matching hash + active table + non-forced reload skips redundant nft apply.
        assert!(!should_apply_firewall(false, Some("abc"), "abc", true));
        // Hash changed (port/settings/geo/direct IP diff) must re-apply.
        assert!(should_apply_firewall(false, Some("abc"), "def", true));
        // External teardown (table missing from kernel) must re-apply even when hash matches.
        assert!(should_apply_firewall(false, Some("abc"), "abc", false));
        // Forced restart (start_core / watchdog recovery) always re-applies.
        assert!(should_apply_firewall(true, Some("abc"), "abc", true));
    }
}
