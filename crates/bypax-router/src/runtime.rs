use crate::export::{build_subscription_url, render_client_subscription};
use crate::firewall::{
    apply_rendered_firewall, is_firewall_table_active, read_gateway_stats,
    render_firewall_from_disk, teardown_fail_open, FirewallConfig, GatewayBypassStats,
};
use crate::scheduler::{sync_all_router_geo, GeoSyncReport};
use anyhow::{anyhow, Context, Result};
use bypax_core::compiler::{
    auto_group_outbound_tag, group_outbound_tag, CompileInput, CompilePlatform, SingBox114Compiler,
};
use bypax_core::control::ControlClient;
use bypax_core::core_manager::CoreManager;
use bypax_core::logging::{RotatingLogFile, DEFAULT_MAX_LOG_BYTES};
use bypax_core::model::{
    AppSettings, CompileOutput, CoreInfo, InboundPort, LatencyProgressEvent, LatencyResult,
    NodeIR, OutboundGroup, PreflightReport, ProxyChain, RouteMode, RouteTestResult,
    SimpleRoutingRule, SubscriptionGroup, TrafficSample,
};
use bypax_core::parser::parse_payload;
use bypax_core::route_eval::evaluate_route_target;
use bypax_core::rule_cache::RuleCache;
use bypax_core::storage::{rule_preset_catalog, DataPaths, Store};
use bypax_core::supervisor::{CoreSupervisor, LogRing, MAX_LOG_RING_ENTRIES};
use bypax_core::tester::{batch_real_delay_with_progress, test_proxy_chain_real_delay};
use bypax_ipc::{CtlEnvelope, CtlHandler, CtlRequest, CtlResponse};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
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
pub struct LiveGroupStatus {
    pub group_id: String,
    pub outbound_tag: String,
    pub active_member: Option<String>,
    pub auto_winner: Option<String>,
    pub delay_ms: Option<i32>,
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
    pub store: Mutex<Store>,
    pub supervisor: Mutex<CoreSupervisor>,
    pub core_manager: CoreManager,
    pub rule_cache: RuleCache,
    pub logs: Arc<Mutex<LogRing>>,
    pub events_tx: broadcast::Sender<RouterSseEvent>,
    traffic_cursor: Mutex<TrafficCursor>,
    last_config_hash: Mutex<Option<String>>,
    last_firewall_hash: Mutex<Option<String>>,
    core_binary_cache: Mutex<Option<CachedCoreBinaryMeta>>,
    last_error: Mutex<Option<String>>,
    reload_lock: tokio::sync::Mutex<()>,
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
            store: Mutex::new(store),
            supervisor: Mutex::new(supervisor),
            core_manager,
            rule_cache,
            logs,
            events_tx,
            traffic_cursor: Mutex::new(TrafficCursor::default()),
            last_config_hash: Mutex::new(None),
            last_firewall_hash: Mutex::new(None),
            core_binary_cache: Mutex::new(None),
            last_error: Mutex::new(None),
            reload_lock: tokio::sync::Mutex::new(()),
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

        SingBox114Compiler::compile(&CompileInput {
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
        })
    }

    pub fn control_client(&self) -> Result<ControlClient> {
        let port = self
            .store
            .lock()
            .map_err(|_| anyhow!("store lock poisoned"))?
            .load_settings()?
            .control_port;
        ControlClient::new(port, &self.control_secret)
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
            let fw_cfg = FirewallConfig::from_state(&router_cfg, &nodes, &ports, mixed_port);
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

    pub fn spawn_geo_scheduler(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            // Wait briefly after startup, then refresh every 24h.
            tokio::time::sleep(Duration::from_secs(30)).await;
            let mut interval = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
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

    pub async fn query_live_group_states(&self) -> Vec<LiveGroupStatus> {
        let groups = self
            .store
            .lock()
            .ok()
            .and_then(|s| s.list_groups().ok())
            .unwrap_or_default();
        if !self.is_core_running() {
            return groups
                .into_iter()
                .map(|g| LiveGroupStatus {
                    outbound_tag: group_outbound_tag(&g.id),
                    group_id: g.id,
                    active_member: None,
                    auto_winner: None,
                    delay_ms: None,
                })
                .collect();
        }
        let proxies_map = match self.control_client() {
            Ok(client) => client
                .get_proxies()
                .await
                .ok()
                .and_then(|v| v.get("proxies").cloned())
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            Err(_) => serde_json::Map::new(),
        };

        groups
            .into_iter()
            .map(|g| {
                let tag = group_outbound_tag(&g.id);
                let auto_tag = auto_group_outbound_tag(&g.id);
                let active_member = proxies_map
                    .get(&tag)
                    .and_then(|p| p.get("now"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let auto_winner = proxies_map
                    .get(&auto_tag)
                    .and_then(|p| p.get("now"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let lookup_tag = match active_member.as_deref() {
                    Some(cur) if cur == auto_tag => auto_winner.as_deref().unwrap_or(cur),
                    Some(cur) => cur,
                    None => tag.as_str(),
                };
                let delay_ms = proxies_map
                    .get(lookup_tag)
                    .and_then(|p| p.get("history"))
                    .and_then(|h| h.as_array())
                    .and_then(|arr| arr.last())
                    .and_then(|item| item.get("delay"))
                    .and_then(|d| d.as_i64())
                    .filter(|&d| d > 0)
                    .map(|d| d as i32);
                LiveGroupStatus {
                    group_id: g.id,
                    outbound_tag: tag,
                    active_member,
                    auto_winner,
                    delay_ms,
                }
            })
            .collect()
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
        let (settings, nodes, chains, groups, subscriptions, rules, extra_ports) = {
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
                store.list_rules()?,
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
            "subscriptions": subscriptions,
            "rules": rules,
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

    pub async fn get_live_monitor(&self) -> Result<Value> {
        let running = self.is_core_running();
        let logs = self
            .logs
            .lock()
            .map(|l| l.snapshot())
            .unwrap_or_default();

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
                let tag = group_outbound_tag(group_id);
                let client = self.control_client()?;
                client.select_proxy(&tag, member).await?;
                self.emit_state_sync();
                Ok(json!({ "groupId": group_id, "outboundTag": tag, "selected": member }))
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
                {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    store.upsert_rule(&rule)?;
                }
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
                let _ = self.reload_if_running().await;
                let compiled = self.compile_current()?;
                self.emit_state_sync();
                Ok(json!({
                    "rules": rules,
                    "ruleSets": self.rule_cache.list_cached(),
                    "compiled": compiled,
                }))
            }
            "sync_rule_sets" => {
                let tags: Vec<String> = params
                    .get("tags")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let report = self.sync_geo_and_rulesets(tags).await;
                Ok(json!({
                    "statuses": report.rule_sets,
                    "compiled": self.compile_current()?,
                }))
            }
            "test_route_target" => {
                let input = params["input"]
                    .as_str()
                    .ok_or_else(|| anyhow!("missing input"))?;
                let proc_name = params["processName"].as_str();
                let (settings, nodes, chains, rules) = {
                    let store = self
                        .store
                        .lock()
                        .map_err(|_| anyhow!("store lock poisoned"))?;
                    (
                        store.load_settings()?,
                        store.list_nodes()?,
                        store.list_proxy_chains()?,
                        store.list_rules()?,
                    )
                };
                let sb_path = self.core_manager.resolve_binary_path();
                let res: RouteTestResult = evaluate_route_target(
                    input,
                    proc_name,
                    &settings,
                    &rules,
                    &nodes,
                    &chains,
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
                        .find(|s| s.id == id)
                        .ok_or_else(|| anyhow!("subscription not found: {}", id))?
                };
                let body = fetch_subscription_text(&sub.url, sub.user_agent.as_deref()).await?;
                let summary = parse_payload(&body, &sub.name)?;
                sub.node_count = summary.nodes.len();
                sub.last_updated = Some(chrono::Utc::now().to_rfc3339());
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
