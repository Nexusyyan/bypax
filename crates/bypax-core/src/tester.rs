use crate::compiler::{
    chain_outbound_tag, compile_chain_hops_inductive, compile_dns_server, compile_proxy_outbound,
    compile_proxy_outbound_with_overrides, compile_standalone_nodes_with_xray,
    compile_wireguard_endpoint, compile_wireguard_endpoint_with_overrides, validate_chain_hops,
    XrayCompileAccumulator,
};
use crate::control::ControlClient;
use crate::exit_ip::{probe_exit_ip_with_client, ExitIpProbeConfig};
use crate::model::{
    ExitIpInfo, ExitIpReport, InboundPort, LatencyProgressEvent, LatencyResult, NodeIR,
    OutboundGroup, Protocol, ProxyChain,
};
use crate::supervisor::{spawn_managed_process, spawn_managed_xray_process, ManagedProcess};
use crate::xray_compiler::{
    build_xray_sidecar_config, compile_xray_outbound, XrayBridgeAllocator, XrayBridgeInbound,
};
use anyhow::{anyhow, Result};
use futures::stream::{self, StreamExt};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

const XRAY_PROBE_CHUNK_SIZE: usize = 48;
const EXIT_IP_MAX_CONCURRENCY: usize = 6;

#[derive(Debug, Clone)]
pub struct BatchTestOptions<'a> {
    pub xray_path: Option<&'a Path>,
    pub exit_ip_cfg: Option<&'a ExitIpProbeConfig>,
    pub local_dns_server: Option<&'a str>,
    pub dns_strategy: Option<&'a str>,
    pub strip_handshake: bool,
    pub timeout_ms: u32,
    pub concurrency: usize,
}

impl Default for BatchTestOptions<'_> {
    fn default() -> Self {
        Self {
            xray_path: None,
            exit_ip_cfg: None,
            local_dns_server: None,
            dns_strategy: None,
            strip_handshake: true,
            timeout_ms: 5000,
            concurrency: 8,
        }
    }
}

fn allocate_free_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeRuntimeKind {
    Native,
    PureXray,
    MixedXray,
}

fn classify_node_runtime(node: &NodeIR, all_map: &HashMap<&str, &NodeIR>) -> NodeRuntimeKind {
    let mut visited: HashSet<&str> = HashSet::new();
    let mut has_native = false;
    let mut has_xray = false;
    let mut cur: Option<&NodeIR> = Some(node);

    while let Some(n) = cur {
        if !visited.insert(n.id.as_str()) {
            break;
        }
        if n.requires_xray_sidecar() {
            has_xray = true;
        } else {
            has_native = true;
        }
        cur = n
            .detour
            .as_deref()
            .and_then(|dep_id| all_map.get(dep_id).copied());
    }

    match (has_native, has_xray) {
        (_, false) => NodeRuntimeKind::Native,
        (false, true) => NodeRuntimeKind::PureXray,
        (true, true) => NodeRuntimeKind::MixedXray,
    }
}

fn chain_requires_xray(chain: &ProxyChain, node_map: &HashMap<&str, &NodeIR>) -> bool {
    chain
        .hops
        .iter()
        .filter_map(|id| node_map.get(id.as_str()))
        .any(|n| n.requires_xray_sidecar())
}

/// Isolated zero-disruption batch real-delay tester (defaults to unified strip-handshake RTT):
/// launches a temporary no-TUN `sing-box` process bound to ephemeral loopback ports,
/// probes all target nodes concurrently, and unconditionally kills and cleans up the process
/// via RAII guard + Windows Job Object (leaving zero orphan processes).
pub async fn batch_real_delay(
    sing_box_path: &Path,
    nodes: &[NodeIR],
    test_url: &str,
    timeout_ms: u32,
    concurrency: usize,
) -> Result<Vec<LatencyResult>> {
    batch_real_delay_with_progress(
        sing_box_path,
        nodes,
        nodes,
        test_url,
        timeout_ms,
        concurrency,
        None,
        true,
        |_| {},
    )
    .await
}

/// Backward-compatible batch real-delay tester with incremental progress reporting.
#[allow(clippy::too_many_arguments)]
pub async fn batch_real_delay_with_progress<F>(
    sing_box_path: &Path,
    nodes: &[NodeIR],
    all_nodes: &[NodeIR],
    test_url: &str,
    timeout_ms: u32,
    concurrency: usize,
    local_dns_server: Option<&str>,
    strip_handshake: bool,
    on_progress: F,
) -> Result<Vec<LatencyResult>>
where
    F: Fn(LatencyProgressEvent) + Send + Sync + 'static,
{
    let opts = BatchTestOptions {
        xray_path: None,
        exit_ip_cfg: None,
        local_dns_server,
        dns_strategy: None,
        strip_handshake,
        timeout_ms,
        concurrency,
    };
    batch_real_delay_ext(sing_box_path, nodes, all_nodes, test_url, &opts, on_progress).await
}

fn build_socks_probe_client(
    proxy_port: u16,
    auth_user: &str,
    auth_pass: &str,
    timeout_ms: u32,
) -> Result<reqwest::Client> {
    let proxy_url = format!(
        "socks5h://{}:{}@127.0.0.1:{}",
        auth_user, auth_pass, proxy_port
    );
    let per_req_timeout = Duration::from_millis((timeout_ms as u64).max(800));
    Ok(reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(&proxy_url)?)
        .pool_max_idle_per_host(2)
        .pool_idle_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(per_req_timeout)
        .build()?)
}

async fn measure_http_rtt_with_client(
    http: &reqwest::Client,
    test_url: &str,
    strip_handshake: bool,
) -> Result<i32> {
    let is_https = test_url.trim().to_ascii_lowercase().starts_with("https://");

    let delay_ms = if strip_handshake {
        // Pass 1: Warm up DNS + proxy tunnel + inner TLS handshake.
        let mut req1 = http.head(test_url);
        if !is_https {
            req1 = req1.header(reqwest::header::CONNECTION, "keep-alive");
        }
        let resp1 = req1.send().await?;
        let _ = resp1.bytes().await;

        // Pass 2: Timed pure round-trip over the warm keep-alive tunnel.
        let started = Instant::now();
        let mut req2 = http.head(test_url);
        if !is_https {
            req2 = req2.header(reqwest::header::CONNECTION, "keep-alive");
        }
        let resp2 = req2.send().await?;
        let elapsed_ms = started.elapsed().as_millis().clamp(1, i32::MAX as u128) as i32;
        let _ = resp2.bytes().await;
        elapsed_ms
    } else {
        let started = Instant::now();
        let resp = http.head(test_url).send().await?;
        let elapsed_ms = started.elapsed().as_millis().clamp(1, i32::MAX as u128) as i32;
        let _ = resp.bytes().await;
        elapsed_ms
    };

    Ok(delay_ms.max(1))
}

/// Shared real-delay probe over a local authenticated SOCKS5 inbound (`socks5h://`).
/// Used by both batch node/chain testers and live outbound-group health probing so latency
/// metrics remain 100% consistent across Nodes, Routing, and Sidebar views.
pub async fn measure_socks_http_rtt(
    proxy_port: u16,
    auth_user: &str,
    auth_pass: &str,
    test_url: &str,
    timeout_ms: u32,
    strip_handshake: bool,
) -> Result<i32> {
    let http = build_socks_probe_client(proxy_port, auth_user, auth_pass, timeout_ms)?;
    measure_http_rtt_with_client(&http, test_url, strip_handshake).await
}

/// Measures single-node or chain real HTTP RTT over an ephemeral `socks` (SOCKS5) inbound,
/// and if RTT succeeded AND `exit_ip_cfg` is provided, reuses the exact same warm SOCKS5
/// `reqwest::Client` under a bounded concurrency semaphore to fetch `ExitIpInfo`.
/// Exit IP lookup failures are strictly non-fatal and NEVER discard a valid `delay_ms`.
#[allow(clippy::too_many_arguments)]
async fn probe_node_rtt_and_exit_ip(
    proxy_port: u16,
    auth_user: &str,
    auth_pass: &str,
    test_url: &str,
    timeout_ms: u32,
    strip_handshake: bool,
    exit_ip_cfg: Option<&ExitIpProbeConfig>,
    exit_ip_sem: Option<&Arc<Semaphore>>,
) -> Result<(i32, Option<ExitIpInfo>)> {
    let http = build_socks_probe_client(proxy_port, auth_user, auth_pass, timeout_ms)?;
    let delay_ms = measure_http_rtt_with_client(&http, test_url, strip_handshake).await?;

    let exit_ip = if let Some(cfg) = exit_ip_cfg {
        let _permit = match exit_ip_sem {
            Some(sem) => sem.acquire().await.ok(),
            None => None,
        };
        probe_exit_ip_with_client(&http, cfg).await.ok()
    } else {
        None
    };

    Ok((delay_ms.max(1), exit_ip))
}

fn build_ephemeral_dns_servers(local_dns_server: Option<&str>) -> Vec<Value> {
    let dns_spec = local_dns_server.unwrap_or("223.5.5.5");
    let (local_dns, needs_boot) = compile_dns_server("dns-local", dns_spec, None);
    let mut dns_servers = Vec::new();
    if needs_boot {
        dns_servers.push(json!({
            "type": "udp",
            "tag": "dns-bootstrap",
            "server": "223.5.5.5"
        }));
    }
    dns_servers.push(local_dns);
    dns_servers
}

const LOCAL_PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);

async fn tcp_port_ready(port: u16) -> bool {
    tokio::time::timeout(
        LOCAL_PROBE_CONNECT_TIMEOUT,
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .is_ok_and(|res| res.is_ok())
}

async fn wait_for_tcp_ports(ports: &[u16], max_attempts: usize) -> bool {
    if ports.is_empty() {
        return true;
    }
    for _ in 0..max_attempts {
        let mut all_ok = true;
        for &port in ports {
            if !tcp_port_ready(port).await {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    false
}

struct ProgressTracker<F> {
    cb: Arc<F>,
    total: usize,
    strip_handshake: bool,
    completed: Arc<AtomicUsize>,
    passed: Arc<AtomicUsize>,
    failed: Arc<AtomicUsize>,
}

impl<F> Clone for ProgressTracker<F> {
    fn clone(&self) -> Self {
        Self {
            cb: Arc::clone(&self.cb),
            total: self.total,
            strip_handshake: self.strip_handshake,
            completed: Arc::clone(&self.completed),
            passed: Arc::clone(&self.passed),
            failed: Arc::clone(&self.failed),
        }
    }
}

impl<F: Fn(LatencyProgressEvent) + Send + Sync + 'static> ProgressTracker<F> {
    fn emit_phase(&self, phase: &str) {
        (self.cb)(LatencyProgressEvent {
            kind: "real".to_string(),
            phase: phase.to_string(),
            completed: self.completed.load(Ordering::SeqCst),
            total: self.total,
            passed: self.passed.load(Ordering::SeqCst),
            failed: self.failed.load(Ordering::SeqCst),
            strip_handshake: self.strip_handshake,
            latest: None,
        });
    }

    fn record(&self, res: LatencyResult) -> LatencyResult {
        let done = self.completed.fetch_add(1, Ordering::SeqCst) + 1;
        let is_ok = res.delay_ms.is_some_and(|ms| ms > 0);
        let p = if is_ok {
            self.passed.fetch_add(1, Ordering::SeqCst) + 1
        } else {
            self.passed.load(Ordering::SeqCst)
        };
        let f = if !is_ok {
            self.failed.fetch_add(1, Ordering::SeqCst) + 1
        } else {
            self.failed.load(Ordering::SeqCst)
        };
        (self.cb)(LatencyProgressEvent {
            kind: "real".to_string(),
            phase: if done >= self.total { "done" } else { "testing" }.to_string(),
            completed: done,
            total: self.total,
            passed: p,
            failed: f,
            strip_handshake: self.strip_handshake,
            latest: Some(res.clone()),
        });
        res
    }
}

/// Extended isolated batch real-delay tester supporting native `sing-box` nodes, optional
/// `xray-probe` sidecar nodes (batched in chunks of 48), mixed-core `detour` nodes, and
/// integrated post-RTT Exit IP detection over the same warm SOCKS5 tunnel.
pub async fn batch_real_delay_ext<F>(
    sing_box_path: &Path,
    nodes: &[NodeIR],
    all_nodes: &[NodeIR],
    test_url: &str,
    opts: &BatchTestOptions<'_>,
    on_progress: F,
) -> Result<Vec<LatencyResult>>
where
    F: Fn(LatencyProgressEvent) + Send + Sync + 'static,
{
    let total = nodes.len();
    let tracker = ProgressTracker {
        cb: Arc::new(on_progress),
        total,
        strip_handshake: opts.strip_handshake,
        completed: Arc::new(AtomicUsize::new(0)),
        passed: Arc::new(AtomicUsize::new(0)),
        failed: Arc::new(AtomicUsize::new(0)),
    };

    if total == 0 {
        tracker.emit_phase("done");
        return Ok(Vec::new());
    }

    let all_map: HashMap<&str, &NodeIR> = all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut native_nodes: Vec<NodeIR> = Vec::new();
    let mut pure_xray_nodes: Vec<NodeIR> = Vec::new();
    let mut mixed_xray_nodes: Vec<NodeIR> = Vec::new();

    for node in nodes {
        match classify_node_runtime(node, &all_map) {
            NodeRuntimeKind::Native => native_nodes.push(node.clone()),
            NodeRuntimeKind::PureXray => pure_xray_nodes.push(node.clone()),
            NodeRuntimeKind::MixedXray => mixed_xray_nodes.push(node.clone()),
        }
    }

    let needs_singbox = !native_nodes.is_empty()
        || (!mixed_xray_nodes.is_empty() && opts.xray_path.is_some());
    if needs_singbox && !sing_box_path.exists() {
        return Err(anyhow!(
            "sing-box binary not found at {}",
            sing_box_path.display()
        ));
    }

    tracker.emit_phase("starting");

    let exit_ip_sem = Arc::new(Semaphore::new(EXIT_IP_MAX_CONCURRENCY));
    let exit_ip_cfg_arc: Option<Arc<ExitIpProbeConfig>> =
        opts.exit_ip_cfg.cloned().map(Arc::new);
    let mut all_results: Vec<LatencyResult> = Vec::with_capacity(total);

    // 1. If Xray is not installed, fail Xray targets explicitly with `XRAY_NOT_INSTALLED`
    //    while allowing all native targets to test normally.
    if opts.xray_path.is_none() && (!pure_xray_nodes.is_empty() || !mixed_xray_nodes.is_empty()) {
        for node in pure_xray_nodes.iter().chain(mixed_xray_nodes.iter()) {
            let res = LatencyResult {
                node_id: node.id.clone(),
                kind: "real".to_string(),
                delay_ms: Some(-1),
                error: Some("XRAY_NOT_INSTALLED".to_string()),
                exit_ip: None,
            };
            all_results.push(tracker.record(res));
        }
    }

    // 2. Test native `sing-box` nodes.
    if !native_nodes.is_empty() {
        let native_res = run_native_batch_probe(
            sing_box_path,
            &native_nodes,
            &all_map,
            test_url,
            opts,
            exit_ip_cfg_arc.clone(),
            Arc::clone(&exit_ip_sem),
            tracker.clone(),
        )
        .await?;
        all_results.extend(native_res);
    }

    // 3. Test pure Xray nodes in chunks of 48 via ephemeral `xray-probe`.
    if let Some(xray_path) = opts.xray_path {
        if !pure_xray_nodes.is_empty() {
            for chunk in pure_xray_nodes.chunks(XRAY_PROBE_CHUNK_SIZE) {
                let chunk_res = run_pure_xray_chunk_probe(
                    xray_path,
                    chunk,
                    &all_map,
                    test_url,
                    opts,
                    exit_ip_cfg_arc.clone(),
                    Arc::clone(&exit_ip_sem),
                    tracker.clone(),
                )
                .await?;
                all_results.extend(chunk_res);
            }
        }

        // 4. Test mixed-core detour nodes (Native <-> Xray) in chunks of 48.
        if !mixed_xray_nodes.is_empty() {
            for chunk in mixed_xray_nodes.chunks(XRAY_PROBE_CHUNK_SIZE) {
                let chunk_res = run_mixed_detour_chunk_probe(
                    sing_box_path,
                    xray_path,
                    chunk,
                    &all_map,
                    test_url,
                    opts,
                    exit_ip_cfg_arc.clone(),
                    Arc::clone(&exit_ip_sem),
                    tracker.clone(),
                )
                .await?;
                all_results.extend(chunk_res);
            }
        }
    }

    if tracker.completed.load(Ordering::SeqCst) < total {
        tracker.emit_phase("done");
    }

    Ok(all_results)
}

#[allow(clippy::too_many_arguments)]
async fn run_native_batch_probe<F>(
    sing_box_path: &Path,
    nodes: &[NodeIR],
    all_map: &HashMap<&str, &NodeIR>,
    test_url: &str,
    opts: &BatchTestOptions<'_>,
    exit_ip_cfg: Option<Arc<ExitIpProbeConfig>>,
    exit_ip_sem: Arc<Semaphore>,
    tracker: ProgressTracker<F>,
) -> Result<Vec<LatencyResult>>
where
    F: Fn(LatencyProgressEvent) + Send + Sync + 'static,
{
    let control_port = allocate_free_loopback_port()?;
    let proxy_port = allocate_free_loopback_port()?;
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let tmp_dir = std::env::temp_dir().join(format!("bypax-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)?;
    let cfg_path = tmp_dir.join("tester.json");

    let mut emitted_ids: HashSet<String> = HashSet::new();
    let mut outbounds: Vec<Value> = vec![json!({ "type": "direct", "tag": "direct" })];
    let mut endpoints: Vec<Value> = Vec::new();
    let mut users: Vec<Value> = Vec::new();
    let mut route_rules: Vec<Value> = Vec::new();
    let mut probe_items: Vec<(NodeIR, String)> = Vec::with_capacity(nodes.len());

    let mut queue: Vec<NodeIR> = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        if emitted_ids.insert(node.id.clone()) {
            queue.push(node.clone());
        }
        let auth_user = format!("u{}", idx);
        users.push(json!({ "username": auth_user, "password": "p" }));
        route_rules.push(json!({ "auth_user": [auth_user], "outbound": node.id }));
        probe_items.push((node.clone(), auth_user));
    }

    while let Some(node) = queue.pop() {
        if let Some(ref detour_id) = node.detour {
            if let Some(dep) = all_map.get(detour_id.as_str()) {
                if emitted_ids.insert(dep.id.clone()) {
                    queue.push((*dep).clone());
                }
            }
        }
        if node.protocol == Protocol::Wireguard {
            endpoints.push(compile_wireguard_endpoint(&node));
        } else {
            outbounds.push(compile_proxy_outbound(&node));
        }
    }

    let dns_servers = build_ephemeral_dns_servers(opts.local_dns_server);
    let mut route_obj = serde_json::Map::new();
    route_obj.insert("auto_detect_interface".to_string(), json!(true));
    route_obj.insert("default_domain_resolver".to_string(), json!("dns-local"));
    if !route_rules.is_empty() {
        route_obj.insert("rules".to_string(), Value::Array(route_rules));
    }
    route_obj.insert("final".to_string(), json!("direct"));

    let mut cfg = serde_json::Map::new();
    cfg.insert("log".to_string(), json!({ "level": "error" }));
    cfg.insert(
        "dns".to_string(),
        json!({
            "servers": dns_servers,
            "final": "dns-local"
        }),
    );
    if !endpoints.is_empty() {
        cfg.insert("endpoints".to_string(), Value::Array(endpoints));
    }
    cfg.insert(
        "inbounds".to_string(),
        json!([{
            "type": "socks",
            "tag": "probe-socks",
            "listen": "127.0.0.1",
            "listen_port": proxy_port,
            "users": users
        }]),
    );
    cfg.insert("outbounds".to_string(), Value::Array(outbounds));
    cfg.insert("route".to_string(), Value::Object(route_obj));
    cfg.insert(
        "experimental".to_string(),
        json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", control_port),
                "secret": secret
            }
        }),
    );
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&Value::Object(cfg))?)?;

    let mut guard = spawn_managed_process(sing_box_path, &cfg_path)?;
    let client = Arc::new(ControlClient::new(control_port, &secret)?);

    let mut ready = false;
    for _ in 0..40 {
        let api_ok = client.get_version().await.is_ok();
        let proxy_ok = tcp_port_ready(proxy_port).await;
        if api_ok && proxy_ok {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let results = if ready {
        tracker.emit_phase("testing");
        let url_arc = Arc::new(test_url.to_string());
        let limit = opts.concurrency.clamp(1, 32);
        let timeout_ms = opts.timeout_ms;
        let strip_handshake = opts.strip_handshake;

        stream::iter(probe_items)
            .map(|(node, auth_user)| {
                let u = Arc::clone(&url_arc);
                let cfg_opt = exit_ip_cfg.clone();
                let sem = Arc::clone(&exit_ip_sem);
                let tr = tracker.clone();
                async move {
                    let probe = probe_node_rtt_and_exit_ip(
                        proxy_port,
                        &auth_user,
                        "p",
                        &u,
                        timeout_ms,
                        strip_handshake,
                        cfg_opt.as_deref(),
                        Some(&sem),
                    )
                    .await;
                    let res = match probe {
                        Ok((ms, exit_ip)) => LatencyResult {
                            node_id: node.id,
                            kind: "real".to_string(),
                            delay_ms: Some(ms.max(1)),
                            error: None,
                            exit_ip,
                        },
                        Err(err) => LatencyResult {
                            node_id: node.id,
                            kind: "real".to_string(),
                            delay_ms: Some(-1),
                            error: Some(err.to_string()),
                            exit_ip: None,
                        },
                    };
                    tr.record(res)
                }
            })
            .buffer_unordered(limit)
            .collect()
            .await
    } else {
        nodes
            .iter()
            .map(|n| {
                tracker.record(LatencyResult {
                    node_id: n.id.clone(),
                    kind: "real".to_string(),
                    delay_ms: Some(-1),
                    error: Some("Isolated tester failed to start".to_string()),
                    exit_ip: None,
                })
            })
            .collect()
    };

    guard.terminate();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(results)
}

#[allow(clippy::too_many_arguments)]
async fn run_pure_xray_chunk_probe<F>(
    xray_path: &Path,
    chunk: &[NodeIR],
    all_map: &HashMap<&str, &NodeIR>,
    test_url: &str,
    opts: &BatchTestOptions<'_>,
    exit_ip_cfg: Option<Arc<ExitIpProbeConfig>>,
    exit_ip_sem: Arc<Semaphore>,
    tracker: ProgressTracker<F>,
) -> Result<Vec<LatencyResult>>
where
    F: Fn(LatencyProgressEvent) + Send + Sync + 'static,
{
    if !xray_path.is_file() {
        return Ok(chunk
            .iter()
            .map(|n| {
                tracker.record(LatencyResult {
                    node_id: n.id.clone(),
                    kind: "real".to_string(),
                    delay_ms: Some(-1),
                    error: Some("XRAY_NOT_INSTALLED".to_string()),
                    exit_ip: None,
                })
            })
            .collect());
    }

    let tmp_dir = std::env::temp_dir().join(format!("bypax-xray-probe-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)?;
    let cfg_path = tmp_dir.join("xray-probe.json");

    // Collect chunk targets + transitive Xray detour dependencies.
    let mut closure: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<&NodeIR> = chunk.iter().collect();
    while let Some(node) = queue.pop() {
        if closure.insert(node.id.clone()) {
            if let Some(ref dep_id) = node.detour {
                if let Some(dep) = all_map.get(dep_id.as_str()) {
                    queue.push(*dep);
                }
            }
        }
    }

    let mut alloc = XrayBridgeAllocator::new();
    let secret = alloc.secret().to_string();
    let mut node_to_xr_tag: HashMap<String, String> = HashMap::new();
    for id in &closure {
        let tag = format!("xp-out-{}", alloc.next_bridge_id());
        node_to_xr_tag.insert(id.clone(), tag);
    }

    let mut xr_outbounds: Vec<Value> = Vec::new();
    let mut failed_compile: HashMap<String, String> = HashMap::new();
    for id in &closure {
        let Some(node) = all_map.get(id.as_str()).copied().or_else(|| chunk.iter().find(|n| &n.id == id)) else {
            continue;
        };
        let xr_tag = &node_to_xr_tag[id];
        let dialer_proxy = node
            .detour
            .as_ref()
            .filter(|dep| *dep != id)
            .and_then(|dep| node_to_xr_tag.get(dep))
            .map(|s| s.as_str());
        match compile_xray_outbound(node, xr_tag, dialer_proxy) {
            Ok(val) => xr_outbounds.push(val),
            Err(e) => {
                failed_compile.insert(id.clone(), e.to_string());
            }
        }
    }

    let mut xr_inbounds: Vec<XrayBridgeInbound> = Vec::new();
    let mut probe_items: Vec<(NodeIR, u16, String)> = Vec::new();
    let mut immediate_failures: Vec<LatencyResult> = Vec::new();
    let mut listen_ports: Vec<u16> = Vec::new();

    for (idx, node) in chunk.iter().enumerate() {
        if let Some(err_msg) = failed_compile.get(&node.id) {
            immediate_failures.push(tracker.record(LatencyResult {
                node_id: node.id.clone(),
                kind: "real".to_string(),
                delay_ms: Some(-1),
                error: Some(err_msg.clone()),
                exit_ip: None,
            }));
            continue;
        }
        let port = alloc.allocate_port()?;
        let auth_user = format!("xp_{}", idx);
        let inbound_tag = format!("xp-in-{}", idx);
        let target_tag = node_to_xr_tag[&node.id].clone();
        xr_inbounds.push(XrayBridgeInbound {
            inbound_tag,
            listen_port: port,
            auth_user: auth_user.clone(),
            auth_pass: secret.clone(),
            target_outbound_tag: target_tag,
        });
        listen_ports.push(port);
        probe_items.push((node.clone(), port, auth_user));
    }

    // Release temporary TcpListeners before spawning xray-probe.
    drop(alloc);

    if probe_items.is_empty() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Ok(immediate_failures);
    }

    let xray_cfg = build_xray_sidecar_config(
        &xr_inbounds,
        xr_outbounds,
        opts.local_dns_server.unwrap_or("223.5.5.5"),
        opts.dns_strategy.unwrap_or("prefer_ipv4"),
        "error",
    );
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&xray_cfg)?)?;

    let mut guard = spawn_managed_xray_process(xray_path, &cfg_path)?;
    let ready = wait_for_tcp_ports(&listen_ports, 50).await;

    let mut results = immediate_failures;
    if ready {
        tracker.emit_phase("testing");
        let url_arc = Arc::new(test_url.to_string());
        let secret_arc = Arc::new(secret);
        let limit = opts.concurrency.clamp(1, 32);
        let timeout_ms = opts.timeout_ms;
        let strip_handshake = opts.strip_handshake;

        let probed: Vec<LatencyResult> = stream::iter(probe_items)
            .map(|(node, port, auth_user)| {
                let u = Arc::clone(&url_arc);
                let pw = Arc::clone(&secret_arc);
                let cfg_opt = exit_ip_cfg.clone();
                let sem = Arc::clone(&exit_ip_sem);
                let tr = tracker.clone();
                async move {
                    let probe = probe_node_rtt_and_exit_ip(
                        port,
                        &auth_user,
                        &pw,
                        &u,
                        timeout_ms,
                        strip_handshake,
                        cfg_opt.as_deref(),
                        Some(&sem),
                    )
                    .await;
                    let res = match probe {
                        Ok((ms, exit_ip)) => LatencyResult {
                            node_id: node.id,
                            kind: "real".to_string(),
                            delay_ms: Some(ms.max(1)),
                            error: None,
                            exit_ip,
                        },
                        Err(err) => LatencyResult {
                            node_id: node.id,
                            kind: "real".to_string(),
                            delay_ms: Some(-1),
                            error: Some(err.to_string()),
                            exit_ip: None,
                        },
                    };
                    tr.record(res)
                }
            })
            .buffer_unordered(limit)
            .collect()
            .await;
        results.extend(probed);
    } else {
        for (node, _, _) in probe_items {
            results.push(tracker.record(LatencyResult {
                node_id: node.id,
                kind: "real".to_string(),
                delay_ms: Some(-1),
                error: Some("Isolated xray-probe failed to start".to_string()),
                exit_ip: None,
            }));
        }
    }

    guard.terminate();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(results)
}

#[allow(clippy::too_many_arguments)]
async fn run_mixed_detour_chunk_probe<F>(
    sing_box_path: &Path,
    xray_path: &Path,
    chunk: &[NodeIR],
    all_map: &HashMap<&str, &NodeIR>,
    test_url: &str,
    opts: &BatchTestOptions<'_>,
    exit_ip_cfg: Option<Arc<ExitIpProbeConfig>>,
    exit_ip_sem: Arc<Semaphore>,
    tracker: ProgressTracker<F>,
) -> Result<Vec<LatencyResult>>
where
    F: Fn(LatencyProgressEvent) + Send + Sync + 'static,
{
    let control_port = allocate_free_loopback_port()?;
    let proxy_port = allocate_free_loopback_port()?;
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let tmp_dir =
        std::env::temp_dir().join(format!("bypax-mixed-probe-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)?;
    let sb_cfg_path = tmp_dir.join("tester.json");
    let xr_cfg_path = tmp_dir.join("xray-probe.json");

    let mut local_map: HashMap<&str, &NodeIR> = all_map.clone();
    for n in chunk {
        local_map.insert(n.id.as_str(), n);
    }

    let mut reachable: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<&NodeIR> = chunk.iter().collect();
    while let Some(node) = queue.pop() {
        if reachable.insert(node.id.clone()) {
            if let Some(ref dep_id) = node.detour {
                if let Some(dep) = local_map.get(dep_id.as_str()) {
                    queue.push(*dep);
                }
            }
        }
    }

    let mut sb_outbounds: Vec<Value> = vec![json!({ "type": "direct", "tag": "direct" })];
    let mut sb_endpoints: Vec<Value> = Vec::new();
    let mut xray_acc = XrayCompileAccumulator::new(XrayBridgeAllocator::new());

    compile_standalone_nodes_with_xray(
        &reachable,
        &local_map,
        &mut sb_outbounds,
        &mut sb_endpoints,
        &mut xray_acc,
    )?;

    let mut sb_inbounds: Vec<Value> = Vec::new();
    let mut users: Vec<Value> = Vec::new();
    let mut probe_items: Vec<(NodeIR, String)> = Vec::with_capacity(chunk.len());
    let mut route_rules: Vec<Value> = xray_acc.build_singbox_front_relay_rules();

    if let Some(relay_in) = xray_acc.build_singbox_front_relay_inbound() {
        sb_inbounds.push(relay_in);
    }

    for (idx, node) in chunk.iter().enumerate() {
        let auth_user = format!("m{}", idx);
        users.push(json!({ "username": auth_user, "password": "p" }));
        route_rules.push(json!({
            "inbound": ["probe-socks"],
            "auth_user": [auth_user],
            "outbound": node.id
        }));
        probe_items.push((node.clone(), auth_user));
    }

    sb_inbounds.push(json!({
        "type": "socks",
        "tag": "probe-socks",
        "listen": "127.0.0.1",
        "listen_port": proxy_port,
        "users": users
    }));

    let xray_probe_ports = xray_acc.probe_ports.clone();
    let xray_cfg = build_xray_sidecar_config(
        &xray_acc.inbounds,
        xray_acc.outbounds.clone(),
        opts.local_dns_server.unwrap_or("223.5.5.5"),
        opts.dns_strategy.unwrap_or("prefer_ipv4"),
        "error",
    );
    // Drop allocator listeners before spawning processes!
    drop(xray_acc);

    let dns_servers = build_ephemeral_dns_servers(opts.local_dns_server);
    let mut sb_cfg = serde_json::Map::new();
    sb_cfg.insert("log".to_string(), json!({ "level": "error" }));
    sb_cfg.insert(
        "dns".to_string(),
        json!({ "servers": dns_servers, "final": "dns-local" }),
    );
    if !sb_endpoints.is_empty() {
        sb_cfg.insert("endpoints".to_string(), Value::Array(sb_endpoints));
    }
    sb_cfg.insert("inbounds".to_string(), Value::Array(sb_inbounds));
    sb_cfg.insert("outbounds".to_string(), Value::Array(sb_outbounds));
    sb_cfg.insert(
        "route".to_string(),
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rules": route_rules,
            "final": "direct"
        }),
    );
    sb_cfg.insert(
        "experimental".to_string(),
        json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", control_port),
                "secret": secret
            }
        }),
    );

    std::fs::write(&xr_cfg_path, serde_json::to_string_pretty(&xray_cfg)?)?;
    std::fs::write(&sb_cfg_path, serde_json::to_string_pretty(&Value::Object(sb_cfg))?)?;

    let mut xr_guard = spawn_managed_xray_process(xray_path, &xr_cfg_path)?;
    let xr_ready = wait_for_tcp_ports(&xray_probe_ports, 50).await;

    let mut sb_guard = if xr_ready {
        Some(spawn_managed_process(sing_box_path, &sb_cfg_path)?)
    } else {
        None
    };

    let mut sb_ready = false;
    if sb_guard.is_some() {
        let client = ControlClient::new(control_port, &secret)?;
        for _ in 0..40 {
            let api_ok = client.get_version().await.is_ok();
            let proxy_ok = tcp_port_ready(proxy_port).await;
            if api_ok && proxy_ok {
                sb_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    let results = if xr_ready && sb_ready {
        tracker.emit_phase("testing");
        let url_arc = Arc::new(test_url.to_string());
        let limit = opts.concurrency.clamp(1, 32);
        let timeout_ms = opts.timeout_ms;
        let strip_handshake = opts.strip_handshake;

        stream::iter(probe_items)
            .map(|(node, auth_user)| {
                let u = Arc::clone(&url_arc);
                let cfg_opt = exit_ip_cfg.clone();
                let sem = Arc::clone(&exit_ip_sem);
                let tr = tracker.clone();
                async move {
                    let probe = probe_node_rtt_and_exit_ip(
                        proxy_port,
                        &auth_user,
                        "p",
                        &u,
                        timeout_ms,
                        strip_handshake,
                        cfg_opt.as_deref(),
                        Some(&sem),
                    )
                    .await;
                    let res = match probe {
                        Ok((ms, exit_ip)) => LatencyResult {
                            node_id: node.id,
                            kind: "real".to_string(),
                            delay_ms: Some(ms.max(1)),
                            error: None,
                            exit_ip,
                        },
                        Err(err) => LatencyResult {
                            node_id: node.id,
                            kind: "real".to_string(),
                            delay_ms: Some(-1),
                            error: Some(err.to_string()),
                            exit_ip: None,
                        },
                    };
                    tr.record(res)
                }
            })
            .buffer_unordered(limit)
            .collect()
            .await
    } else {
        chunk
            .iter()
            .map(|n| {
                tracker.record(LatencyResult {
                    node_id: n.id.clone(),
                    kind: "real".to_string(),
                    delay_ms: Some(-1),
                    error: Some("Isolated mixed-core tester failed to start".to_string()),
                    exit_ip: None,
                })
            })
            .collect()
    };

    if let Some(mut sb) = sb_guard.take() {
        sb.terminate();
    }
    xr_guard.terminate();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(results)
}

/// Backward-compatible single-chain real-delay tester.
pub async fn test_proxy_chain_real_delay(
    sing_box_path: &Path,
    chain: &ProxyChain,
    all_nodes: &[NodeIR],
    test_url: &str,
    timeout_ms: u32,
    local_dns_server: Option<&str>,
    strip_handshake: bool,
) -> Result<LatencyResult> {
    let opts = BatchTestOptions {
        xray_path: None,
        exit_ip_cfg: None,
        local_dns_server,
        dns_strategy: None,
        strip_handshake,
        timeout_ms,
        concurrency: 1,
    };
    test_proxy_chain_real_delay_ext(sing_box_path, chain, all_nodes, test_url, &opts).await
}

/// Extended end-to-end HTTP RTT + optional Exit IP tester for native AND mixed-core `ProxyChain`s.
pub async fn test_proxy_chain_real_delay_ext(
    sing_box_path: &Path,
    chain: &ProxyChain,
    all_nodes: &[NodeIR],
    test_url: &str,
    opts: &BatchTestOptions<'_>,
) -> Result<LatencyResult> {
    if !sing_box_path.exists() {
        return Err(anyhow!(
            "sing-box binary not found at {}",
            sing_box_path.display()
        ));
    }
    let node_map: HashMap<&str, &NodeIR> = all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    if let Err(missing) = validate_chain_hops(chain, &node_map) {
        return Ok(LatencyResult {
            node_id: format!("chain:{}", chain.id),
            kind: "real".to_string(),
            delay_ms: Some(-1),
            error: Some(if missing.is_empty() {
                "Proxy chain has no valid hops".to_string()
            } else {
                format!("Missing hop nodes: {}", missing.join(", "))
            }),
            exit_ip: None,
        });
    }

    let needs_xray = chain_requires_xray(chain, &node_map);
    if needs_xray && opts.xray_path.is_none() {
        return Ok(LatencyResult {
            node_id: format!("chain:{}", chain.id),
            kind: "real".to_string(),
            delay_ms: Some(-1),
            error: Some("XRAY_NOT_INSTALLED".to_string()),
            exit_ip: None,
        });
    }

    let control_port = allocate_free_loopback_port()?;
    let proxy_port = allocate_free_loopback_port()?;
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let tmp_dir = std::env::temp_dir().join(format!("bypax-chain-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)?;
    let cfg_path = tmp_dir.join("chain-tester.json");
    let xray_cfg_path = tmp_dir.join("chain-xray.json");

    let mut outbounds: Vec<Value> = vec![json!({ "type": "direct", "tag": "direct" })];
    let mut endpoints: Vec<Value> = Vec::new();
    let base_tag = chain_outbound_tag(&chain.id);
    let mut xray_acc = XrayCompileAccumulator::new(XrayBridgeAllocator::new());

    compile_chain_hops_inductive(
        chain,
        &node_map,
        &mut outbounds,
        &mut endpoints,
        &mut xray_acc,
    )?;

    let mut inbounds: Vec<Value> = Vec::new();
    let mut route_rules: Vec<Value> = xray_acc.build_singbox_front_relay_rules();
    if let Some(relay_in) = xray_acc.build_singbox_front_relay_inbound() {
        inbounds.push(relay_in);
    }
    inbounds.push(json!({
        "type": "socks",
        "tag": "probe-socks",
        "listen": "127.0.0.1",
        "listen_port": proxy_port,
        "users": [{ "username": "chain", "password": "p" }]
    }));
    route_rules.push(json!({
        "inbound": ["probe-socks"],
        "auth_user": ["chain"],
        "outbound": base_tag
    }));

    let xray_probe_ports = xray_acc.probe_ports.clone();
    let xray_cfg = if xray_acc.has_xray_bridges() {
        Some(build_xray_sidecar_config(
            &xray_acc.inbounds,
            xray_acc.outbounds.clone(),
            opts.local_dns_server.unwrap_or("223.5.5.5"),
            opts.dns_strategy.unwrap_or("prefer_ipv4"),
            "error",
        ))
    } else {
        None
    };
    drop(xray_acc);

    let dns_servers = build_ephemeral_dns_servers(opts.local_dns_server);
    let mut cfg = serde_json::Map::new();
    cfg.insert("log".to_string(), json!({ "level": "error" }));
    cfg.insert(
        "dns".to_string(),
        json!({
            "servers": dns_servers,
            "final": "dns-local"
        }),
    );
    if !endpoints.is_empty() {
        cfg.insert("endpoints".to_string(), Value::Array(endpoints));
    }
    cfg.insert("inbounds".to_string(), Value::Array(inbounds));
    cfg.insert("outbounds".to_string(), Value::Array(outbounds));
    cfg.insert(
        "route".to_string(),
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rules": route_rules,
            "final": "direct"
        }),
    );
    cfg.insert(
        "experimental".to_string(),
        json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", control_port),
                "secret": secret
            }
        }),
    );
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&Value::Object(cfg))?)?;

    let mut xray_guard = if let (Some(x_cfg), Some(x_path)) = (&xray_cfg, opts.xray_path) {
        std::fs::write(&xray_cfg_path, serde_json::to_string_pretty(x_cfg)?)?;
        let proc = spawn_managed_xray_process(x_path, &xray_cfg_path)?;
        if !wait_for_tcp_ports(&xray_probe_ports, 50).await {
            drop(proc);
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Ok(LatencyResult {
                node_id: format!("chain:{}", chain.id),
                kind: "real".to_string(),
                delay_ms: Some(-1),
                error: Some("Isolated chain Xray sidecar failed to start".to_string()),
                exit_ip: None,
            });
        }
        Some(proc)
    } else {
        None
    };

    let mut guard = spawn_managed_process(sing_box_path, &cfg_path)?;
    let client = ControlClient::new(control_port, &secret)?;

    let mut ready = false;
    for _ in 0..40 {
        let api_ok = client.get_version().await.is_ok();
        let proxy_ok = tcp_port_ready(proxy_port).await;
        if api_ok && proxy_ok {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let result = if ready {
        match probe_node_rtt_and_exit_ip(
            proxy_port,
            "chain",
            "p",
            test_url,
            opts.timeout_ms,
            opts.strip_handshake,
            opts.exit_ip_cfg,
            None,
        )
        .await
        {
            Ok((ms, exit_ip)) => LatencyResult {
                node_id: format!("chain:{}", chain.id),
                kind: "real".to_string(),
                delay_ms: Some(ms.max(1)),
                error: None,
                exit_ip,
            },
            Err(err) => LatencyResult {
                node_id: format!("chain:{}", chain.id),
                kind: "real".to_string(),
                delay_ms: Some(-1),
                error: Some(err.to_string()),
                exit_ip: None,
            },
        }
    } else {
        LatencyResult {
            node_id: format!("chain:{}", chain.id),
            kind: "real".to_string(),
            delay_ms: Some(-1),
            error: Some("Isolated chain tester failed to start".to_string()),
            exit_ip: None,
        }
    };

    guard.terminate();
    if let Some(mut xr) = xray_guard.take() {
        xr.terminate();
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(result)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExitIpProviderSpec {
    id: &'static str,
    endpoint: &'static str,
    web_url: &'static str,
    user_agent: &'static str,
    accept: &'static str,
}

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const EXIT_IP_PROVIDERS: [ExitIpProviderSpec; 4] = [
    ExitIpProviderSpec {
        id: "ipwho.is",
        endpoint: "https://ipwho.is/",
        web_url: "https://ipwho.is",
        user_agent: BROWSER_UA,
        accept: "application/json",
    },
    ExitIpProviderSpec {
        id: "ip.sb",
        endpoint: "https://api.ip.sb/geoip",
        web_url: "https://ip.sb",
        user_agent: BROWSER_UA,
        accept: "application/json",
    },
    ExitIpProviderSpec {
        id: "ipinfo.io",
        endpoint: "https://ipinfo.io/json",
        web_url: "https://ipinfo.io",
        user_agent: "curl/8.7.1",
        accept: "application/json",
    },
    ExitIpProviderSpec {
        id: "cloudflare",
        endpoint: "https://cloudflare.com/cdn-cgi/trace",
        web_url: "https://cloudflare.com/cdn-cgi/trace",
        user_agent: BROWSER_UA,
        accept: "text/plain",
    },
];

fn select_exit_ip_providers(preferred: Option<&str>) -> Vec<ExitIpProviderSpec> {
    let pref = preferred.unwrap_or("auto").trim().to_ascii_lowercase();
    if pref.is_empty() || pref == "auto" {
        return EXIT_IP_PROVIDERS.to_vec();
    }
    let matched: Vec<ExitIpProviderSpec> = EXIT_IP_PROVIDERS
        .iter()
        .copied()
        .filter(|p| p.id == pref)
        .collect();
    if matched.is_empty() {
        EXIT_IP_PROVIDERS.to_vec()
    } else {
        matched
    }
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn format_asn_value(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::Number(n)) => n.as_u64().filter(|&k| k > 0).map(|k| format!("AS{}", k)),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.to_ascii_uppercase().starts_with("AS") {
                Some(trimmed.to_ascii_uppercase())
            } else {
                Some(format!("AS{}", trimmed))
            }
        }
        _ => None,
    }
}

fn detect_ip_version(ip: &str) -> String {
    if ip.contains(':') {
        "IPv6".to_string()
    } else {
        "IPv4".to_string()
    }
}

fn parse_ipinfo_org(raw: Option<String>) -> (Option<String>, Option<String>) {
    let Some(s) = raw else {
        return (None, None);
    };
    let mut parts = s.splitn(2, ' ');
    let first = parts.next().unwrap_or("").trim();
    let rest = parts.next().map(str::trim).filter(|r| !r.is_empty());
    if first.to_ascii_uppercase().starts_with("AS")
        && first.len() > 2
        && first[2..].chars().all(|c| c.is_ascii_digit())
    {
        (Some(first.to_ascii_uppercase()), rest.map(String::from))
    } else {
        (None, Some(s))
    }
}

fn parse_exit_ip_response(
    spec: ExitIpProviderSpec,
    body: &str,
    target: &str,
    target_label: &str,
    latency_ms: u32,
) -> Result<ExitIpReport> {
    let checked_at = chrono::Utc::now().to_rfc3339();
    if spec.id == "cloudflare" {
        let mut ip: Option<String> = None;
        let mut loc: Option<String> = None;
        for line in body.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let val = v.trim();
                if val.is_empty() {
                    continue;
                }
                match k.trim() {
                    "ip" => ip = Some(val.to_string()),
                    "loc" if val != "XX" && val != "T1" => loc = Some(val.to_ascii_uppercase()),
                    _ => {}
                }
            }
        }
        let ip = ip.ok_or_else(|| anyhow!("cloudflare trace missing ip field"))?;
        let ip_version = detect_ip_version(&ip);
        return Ok(ExitIpReport {
            target: target.to_string(),
            target_label: target_label.to_string(),
            ip,
            ip_version,
            country: loc.clone(),
            country_code: loc,
            region: None,
            city: None,
            isp: None,
            asn: None,
            organization: None,
            timezone: None,
            provider: spec.id.to_string(),
            provider_url: spec.web_url.to_string(),
            latency_ms,
            checked_at,
        });
    }

    let val: Value =
        serde_json::from_str(body).map_err(|e| anyhow!("{}: invalid JSON: {}", spec.id, e))?;

    match spec.id {
        "ip.sb" => {
            let ip = non_empty_str(val.get("ip"))
                .ok_or_else(|| anyhow!("ip.sb response missing ip"))?;
            let ip_version = detect_ip_version(&ip);
            let asn = format_asn_value(val.get("asn"));
            let org = non_empty_str(val.get("asn_organization"))
                .or_else(|| non_empty_str(val.get("organization")));
            let isp = non_empty_str(val.get("isp")).or_else(|| org.clone());
            Ok(ExitIpReport {
                target: target.to_string(),
                target_label: target_label.to_string(),
                ip,
                ip_version,
                country: non_empty_str(val.get("country")),
                country_code: non_empty_str(val.get("country_code"))
                    .map(|s| s.to_ascii_uppercase()),
                region: non_empty_str(val.get("region")),
                city: non_empty_str(val.get("city")),
                isp,
                asn,
                organization: org,
                timezone: non_empty_str(val.get("timezone")),
                provider: spec.id.to_string(),
                provider_url: spec.web_url.to_string(),
                latency_ms,
                checked_at,
            })
        }
        "ipwho.is" => {
            if val.get("success").and_then(|v| v.as_bool()) == Some(false) {
                let msg = non_empty_str(val.get("message")).unwrap_or_else(|| "lookup failed".into());
                return Err(anyhow!("ipwho.is error: {}", msg));
            }
            let ip = non_empty_str(val.get("ip"))
                .ok_or_else(|| anyhow!("ipwho.is response missing ip"))?;
            let ip_version = detect_ip_version(&ip);
            let conn = val.get("connection");
            let asn = format_asn_value(conn.and_then(|c| c.get("asn")));
            let org = non_empty_str(conn.and_then(|c| c.get("org")));
            let isp = non_empty_str(conn.and_then(|c| c.get("isp"))).or_else(|| org.clone());
            let tz = non_empty_str(val.get("timezone").and_then(|t| t.get("id")))
                .or_else(|| non_empty_str(val.get("timezone")));
            Ok(ExitIpReport {
                target: target.to_string(),
                target_label: target_label.to_string(),
                ip,
                ip_version,
                country: non_empty_str(val.get("country")),
                country_code: non_empty_str(val.get("country_code"))
                    .map(|s| s.to_ascii_uppercase()),
                region: non_empty_str(val.get("region")),
                city: non_empty_str(val.get("city")),
                isp,
                asn,
                organization: org,
                timezone: tz,
                provider: spec.id.to_string(),
                provider_url: spec.web_url.to_string(),
                latency_ms,
                checked_at,
            })
        }
        "ipinfo.io" => {
            let ip = non_empty_str(val.get("ip"))
                .ok_or_else(|| anyhow!("ipinfo.io response missing ip"))?;
            let ip_version = detect_ip_version(&ip);
            let cc = non_empty_str(val.get("country")).map(|s| s.to_ascii_uppercase());
            let (asn, org) = parse_ipinfo_org(non_empty_str(val.get("org")));
            Ok(ExitIpReport {
                target: target.to_string(),
                target_label: target_label.to_string(),
                ip,
                ip_version,
                country: cc.clone(),
                country_code: cc,
                region: non_empty_str(val.get("region")),
                city: non_empty_str(val.get("city")),
                isp: org.clone(),
                asn,
                organization: org,
                timezone: non_empty_str(val.get("timezone")),
                provider: spec.id.to_string(),
                provider_url: spec.web_url.to_string(),
                latency_ms,
                checked_at,
            })
        }
        _ => Err(anyhow!("unsupported exit IP provider: {}", spec.id)),
    }
}

/// Probes public exit IP & geolocation via real IP-check websites (`ip.sb`, `ipwho.is`,
/// `ipinfo.io`, `cloudflare.com/cdn-cgi/trace`), optionally tunneling through `proxy_url`
/// (e.g. `socks5h://127.0.0.1:10808`).
pub async fn probe_exit_ip_over_proxy_url(
    proxy_url: Option<&str>,
    target: &str,
    target_label: &str,
    preferred_provider: Option<&str>,
    timeout_ms: u32,
) -> Result<ExitIpReport> {
    let per_req_timeout = Duration::from_millis((timeout_ms as u64).clamp(2500, 15_000));
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(per_req_timeout);
    if let Some(url) = proxy_url {
        builder = builder.proxy(reqwest::Proxy::all(url)?);
    }
    let http = builder.build()?;

    let providers = select_exit_ip_providers(preferred_provider);
    let mut errors: Vec<String> = Vec::new();
    for spec in providers {
        let started = Instant::now();
        let resp = match http
            .get(spec.endpoint)
            .header(reqwest::header::USER_AGENT, spec.user_agent)
            .header(reqwest::header::ACCEPT, spec.accept)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                errors.push(format!("{}: {}", spec.id, err));
                continue;
            }
        };
        let status = resp.status();
        if !status.is_success() {
            errors.push(format!("{}: HTTP {}", spec.id, status.as_u16()));
            continue;
        }
        let body = match resp.text().await {
            Ok(text) => text,
            Err(err) => {
                errors.push(format!("{}: {}", spec.id, err));
                continue;
            }
        };
        let latency_ms = started.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
        match parse_exit_ip_response(spec, &body, target, target_label, latency_ms) {
            Ok(report) => return Ok(report),
            Err(err) => errors.push(err.to_string()),
        }
    }

    Err(anyhow!(
        "Exit IP check failed across providers: {}",
        errors.join("; ")
    ))
}

/// Probes the real exit IP of a single `NodeIR` (including transitive `detour` dependencies)
/// using an isolated ephemeral `sing-box` instance with RAII cleanup.
pub async fn probe_node_exit_ip(
    sing_box_path: &Path,
    node: &NodeIR,
    all_nodes: &[NodeIR],
    local_dns_server: Option<&str>,
    preferred_provider: Option<&str>,
    timeout_ms: u32,
) -> Result<ExitIpReport> {
    if !sing_box_path.exists() {
        return Err(anyhow!(
            "sing-box binary not found at {}",
            sing_box_path.display()
        ));
    }

    let control_port = allocate_free_loopback_port()?;
    let proxy_port = allocate_free_loopback_port()?;
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let tmp_dir = std::env::temp_dir().join(format!("bypax-ip-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)?;
    let cfg_path = tmp_dir.join("ip-probe.json");

    let all_map: HashMap<&str, &NodeIR> = all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut emitted_ids: HashSet<String> = HashSet::new();
    let mut outbounds: Vec<Value> = vec![json!({ "type": "direct", "tag": "direct" })];
    let mut endpoints: Vec<Value> = Vec::new();
    let mut queue: Vec<NodeIR> = vec![node.clone()];
    emitted_ids.insert(node.id.clone());

    while let Some(item) = queue.pop() {
        if let Some(ref detour_id) = item.detour {
            if let Some(dep) = all_map.get(detour_id.as_str()) {
                if emitted_ids.insert(dep.id.clone()) {
                    queue.push((*dep).clone());
                }
            }
        }
        if item.protocol == Protocol::Wireguard {
            endpoints.push(compile_wireguard_endpoint(&item));
        } else {
            outbounds.push(compile_proxy_outbound(&item));
        }
    }

    let dns_servers = build_ephemeral_dns_servers(local_dns_server);
    let mut cfg = serde_json::Map::new();
    cfg.insert("log".to_string(), json!({ "level": "error" }));
    cfg.insert(
        "dns".to_string(),
        json!({
            "servers": dns_servers,
            "final": "dns-local"
        }),
    );
    if !endpoints.is_empty() {
        cfg.insert("endpoints".to_string(), Value::Array(endpoints));
    }
    cfg.insert(
        "inbounds".to_string(),
        json!([{
            "type": "socks",
            "tag": "probe-socks",
            "listen": "127.0.0.1",
            "listen_port": proxy_port,
            "users": [{ "username": "ip", "password": "p" }]
        }]),
    );
    cfg.insert("outbounds".to_string(), Value::Array(outbounds));
    cfg.insert(
        "route".to_string(),
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rules": [{ "auth_user": ["ip"], "outbound": node.id }],
            "final": "direct"
        }),
    );
    cfg.insert(
        "experimental".to_string(),
        json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", control_port),
                "secret": secret
            }
        }),
    );
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&Value::Object(cfg))?)?;

    let mut guard = spawn_managed_process(sing_box_path, &cfg_path)?;
    let client = ControlClient::new(control_port, &secret)?;

    let mut ready = false;
    for _ in 0..40 {
        let api_ok = client.get_version().await.is_ok();
        let proxy_ok = tcp_port_ready(proxy_port).await;
        if api_ok && proxy_ok {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let result = if ready {
        let proxy_url = format!("socks5h://ip:p@127.0.0.1:{}", proxy_port);
        probe_exit_ip_over_proxy_url(
            Some(&proxy_url),
            &format!("node:{}", node.id),
            &node.remark,
            preferred_provider,
            timeout_ms,
        )
        .await
    } else {
        Err(anyhow!("Isolated exit IP prober failed to start"))
    };

    guard.terminate();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    result
}

/// Probes the real exit IP of a multi-hop `ProxyChain` using an isolated ephemeral `sing-box`.
pub async fn probe_chain_exit_ip(
    sing_box_path: &Path,
    chain: &ProxyChain,
    all_nodes: &[NodeIR],
    local_dns_server: Option<&str>,
    preferred_provider: Option<&str>,
    timeout_ms: u32,
) -> Result<ExitIpReport> {
    if !sing_box_path.exists() {
        return Err(anyhow!(
            "sing-box binary not found at {}",
            sing_box_path.display()
        ));
    }
    let node_map: HashMap<&str, &NodeIR> = all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    if let Err(missing) = validate_chain_hops(chain, &node_map) {
        return Err(anyhow!(
            "{}",
            if missing.is_empty() {
                "Proxy chain has no valid hops".to_string()
            } else {
                format!("Missing hop nodes: {}", missing.join(", "))
            }
        ));
    }

    let control_port = allocate_free_loopback_port()?;
    let proxy_port = allocate_free_loopback_port()?;
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let tmp_dir = std::env::temp_dir().join(format!("bypax-chain-ip-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir)?;
    let cfg_path = tmp_dir.join("chain-ip-probe.json");

    let mut outbounds: Vec<Value> = vec![json!({ "type": "direct", "tag": "direct" })];
    let mut endpoints: Vec<Value> = Vec::new();
    let base_tag = chain_outbound_tag(&chain.id);
    let hop_count = chain.hops.len();
    for (idx, hop_id) in chain.hops.iter().enumerate() {
        if let Some(node) = node_map.get(hop_id.as_str()) {
            let is_last = idx + 1 == hop_count;
            let hop_tag = if is_last {
                base_tag.clone()
            } else {
                format!("{}-hop-{}", base_tag, idx)
            };
            let prev_detour = if idx == 0 {
                None
            } else {
                Some(format!("{}-hop-{}", base_tag, idx - 1))
            };
            if node.protocol == Protocol::Wireguard {
                endpoints.push(compile_wireguard_endpoint_with_overrides(
                    node,
                    Some(&hop_tag),
                    prev_detour.as_deref(),
                ));
            } else {
                outbounds.push(compile_proxy_outbound_with_overrides(
                    node,
                    Some(&hop_tag),
                    prev_detour.as_deref(),
                ));
            }
        }
    }

    let dns_servers = build_ephemeral_dns_servers(local_dns_server);
    let mut cfg = serde_json::Map::new();
    cfg.insert("log".to_string(), json!({ "level": "error" }));
    cfg.insert(
        "dns".to_string(),
        json!({
            "servers": dns_servers,
            "final": "dns-local"
        }),
    );
    if !endpoints.is_empty() {
        cfg.insert("endpoints".to_string(), Value::Array(endpoints));
    }
    cfg.insert(
        "inbounds".to_string(),
        json!([{
            "type": "socks",
            "tag": "probe-socks",
            "listen": "127.0.0.1",
            "listen_port": proxy_port,
            "users": [{ "username": "chain", "password": "p" }]
        }]),
    );
    cfg.insert("outbounds".to_string(), Value::Array(outbounds));
    cfg.insert(
        "route".to_string(),
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local",
            "rules": [{ "auth_user": ["chain"], "outbound": base_tag }],
            "final": "direct"
        }),
    );
    cfg.insert(
        "experimental".to_string(),
        json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", control_port),
                "secret": secret
            }
        }),
    );
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&Value::Object(cfg))?)?;

    let mut guard = spawn_managed_process(sing_box_path, &cfg_path)?;
    let client = ControlClient::new(control_port, &secret)?;

    let mut ready = false;
    for _ in 0..40 {
        let api_ok = client.get_version().await.is_ok();
        let proxy_ok = tcp_port_ready(proxy_port).await;
        if api_ok && proxy_ok {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let result = if ready {
        let proxy_url = format!("socks5h://chain:p@127.0.0.1:{}", proxy_port);
        probe_exit_ip_over_proxy_url(
            Some(&proxy_url),
            &format!("chain:{}", chain.id),
            &chain.name,
            preferred_provider,
            timeout_ms,
        )
        .await
    } else {
        Err(anyhow!("Isolated chain exit IP prober failed to start"))
    };

    guard.terminate();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    result
}

fn build_local_port_proxy_url(
    port: u16,
    port_cfg: Option<&InboundPort>,
    default_port_auth: Option<(&str, &str)>,
) -> Result<String> {
    let proto = port_cfg
        .map(|p| p.protocol.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "mixed".to_string());
    let scheme = if proto == "http" { "http" } else { "socks5h" };
    let mut url = url::Url::parse(&format!("{}://127.0.0.1:{}", scheme, port))
        .map_err(|e| anyhow!("invalid local proxy URL: {}", e))?;

    let explicit_user = port_cfg
        .and_then(|p| p.username.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_pass = port_cfg
        .and_then(|p| p.password.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let creds = match (explicit_user, explicit_pass) {
        (Some(u), Some(p)) => Some((u, p)),
        _ => default_port_auth.filter(|(u, p)| !u.is_empty() && !p.is_empty()),
    };

    if let Some((user, pass)) = creds {
        let _ = url.set_username(user);
        let _ = url.set_password(Some(pass));
    }
    Ok(url.to_string())
}

/// High-level exit IP probe dispatcher shared by Desktop (`src-tauri`) and Router (`bypax-router`).
/// Supports:
/// - `None` / `"active"` / `"main"`: active local mixed port if running, else isolated probe of main exit
/// - `"direct"`: direct host internet without proxy
/// - `"port:<num>"`: live local running inbound port (e.g. Router dedicated lane `:7890`)
/// - `"chain:<id>"`: isolated ephemeral probe of a saved `ProxyChain`
/// - `"group:<id>"`: resolves the group's active/default member and probes it
/// - `"node:<id>"` or raw `<node_id>`: isolated ephemeral probe of a single `NodeIR`
#[allow(clippy::too_many_arguments)]
pub async fn probe_exit_ip_for_target(
    sing_box_path: Option<&Path>,
    core_running: bool,
    mixed_port: u16,
    main_node_id: Option<&str>,
    nodes: &[NodeIR],
    chains: &[ProxyChain],
    groups: &[OutboundGroup],
    extra_ports: &[InboundPort],
    default_port_auth: Option<(&str, &str)>,
    local_dns_server: Option<&str>,
    target: Option<&str>,
    preferred_provider: Option<&str>,
    timeout_ms: u32,
) -> Result<ExitIpReport> {
    let raw = target.unwrap_or("active").trim();
    let effective = if raw.is_empty() { "active" } else { raw };

    if effective == "direct" {
        return probe_exit_ip_over_proxy_url(
            None,
            "direct",
            "Direct",
            preferred_provider,
            timeout_ms,
        )
        .await;
    }

    if let Some(port_str) = effective.strip_prefix("port:") {
        let port: u16 = port_str
            .trim()
            .parse()
            .map_err(|_| anyhow!("Invalid port target: {}", effective))?;
        if !core_running {
            return Err(anyhow!(
                "Core is not running; start core before probing port :{}",
                port
            ));
        }
        let port_cfg = extra_ports.iter().find(|p| p.port == port);
        let label = port_cfg
            .map(|p| format!(":{} {}", port, p.note))
            .unwrap_or_else(|| format!(":{}", port));
        let auth = if port == mixed_port && port_cfg.is_none() {
            None
        } else {
            default_port_auth
        };
        let proxy_url = build_local_port_proxy_url(port, port_cfg, auth)?;
        return probe_exit_ip_over_proxy_url(
            Some(&proxy_url),
            effective,
            &label,
            preferred_provider,
            timeout_ms,
        )
        .await;
    }

    let resolve_main_label = || -> String {
        if let Some(mid) = main_node_id {
            if let Some(gid) = mid.strip_prefix("group:") {
                if let Some(g) = groups.iter().find(|g| g.id == gid) {
                    return g.name.clone();
                }
            }
            if let Some(cid) = mid.strip_prefix("chain:") {
                if let Some(c) = chains.iter().find(|c| c.id == cid) {
                    return c.name.clone();
                }
            }
            let clean = mid.strip_prefix("node:").unwrap_or(mid);
            if let Some(n) = nodes.iter().find(|n| n.id == clean) {
                return n.remark.clone();
            }
        }
        format!("Main Exit (:{})", mixed_port)
    };

    if effective == "active" || effective == "main" {
        let label = resolve_main_label();
        if core_running && mixed_port > 0 {
            let proxy_url = format!("socks5h://127.0.0.1:{}", mixed_port);
            return probe_exit_ip_over_proxy_url(
                Some(&proxy_url),
                "active",
                &label,
                preferred_provider,
                timeout_ms,
            )
            .await;
        }
        // Core is stopped: fall back to probing configured main exit via isolated ephemeral sing-box.
        if let Some(mid) = main_node_id.filter(|s| !s.trim().is_empty()) {
            let mut report = Box::pin(probe_exit_ip_for_target(
                sing_box_path,
                false,
                mixed_port,
                None,
                nodes,
                chains,
                groups,
                extra_ports,
                default_port_auth,
                local_dns_server,
                Some(mid),
                preferred_provider,
                timeout_ms,
            ))
            .await?;
            report.target = "active".to_string();
            report.target_label = label;
            return Ok(report);
        }
        if let Some(first) = nodes.first() {
            let bin = sing_box_path.ok_or_else(|| anyhow!("CORE_NOT_INSTALLED"))?;
            let mut report = probe_node_exit_ip(
                bin,
                first,
                nodes,
                local_dns_server,
                preferred_provider,
                timeout_ms,
            )
            .await?;
            report.target = "active".to_string();
            return Ok(report);
        }
        return Err(anyhow!("No active exit node configured"));
    }

    let bin = sing_box_path.ok_or_else(|| anyhow!("CORE_NOT_INSTALLED"))?;

    if let Some(cid) = effective.strip_prefix("chain:") {
        let chain = chains
            .iter()
            .find(|c| c.id == cid)
            .ok_or_else(|| anyhow!("Proxy chain '{}' not found", cid))?;
        return probe_chain_exit_ip(
            bin,
            chain,
            nodes,
            local_dns_server,
            preferred_provider,
            timeout_ms,
        )
        .await;
    }

    if let Some(gid) = effective.strip_prefix("group:") {
        let group = groups
            .iter()
            .find(|g| g.id == gid)
            .ok_or_else(|| anyhow!("Outbound group '{}' not found", gid))?;
        let candidate = group
            .default_member
            .as_deref()
            .filter(|m| !m.trim().is_empty())
            .or_else(|| group.members.first().map(String::as_str))
            .ok_or_else(|| anyhow!("Outbound group '{}' has no members", group.name))?;
        let mut report = if let Some(cid) = candidate.strip_prefix("chain:") {
            let chain = chains
                .iter()
                .find(|c| c.id == cid)
                .ok_or_else(|| anyhow!("Proxy chain '{}' not found", cid))?;
            probe_chain_exit_ip(
                bin,
                chain,
                nodes,
                local_dns_server,
                preferred_provider,
                timeout_ms,
            )
            .await?
        } else {
            let clean = candidate.strip_prefix("node:").unwrap_or(candidate);
            let node = nodes
                .iter()
                .find(|n| n.id == clean)
                .ok_or_else(|| anyhow!("Group member node '{}' not found", clean))?;
            probe_node_exit_ip(
                bin,
                node,
                nodes,
                local_dns_server,
                preferred_provider,
                timeout_ms,
            )
            .await?
        };
        report.target = effective.to_string();
        report.target_label = group.name.clone();
        return Ok(report);
    }

    let clean_id = effective.strip_prefix("node:").unwrap_or(effective);
    let node = nodes
        .iter()
        .find(|n| n.id == clean_id)
        .ok_or_else(|| anyhow!("Node '{}' not found", clean_id))?;
    probe_node_exit_ip(
        bin,
        node,
        nodes,
        local_dns_server,
        preferred_provider,
        timeout_ms,
    )
    .await
}

/// On-demand single-target Exit IP probe supporting concrete node IDs (native, pure Xray,
/// or mixed detour) as well as `"chain:<id>"` (native or mixed-core ProxyChains).
#[allow(clippy::too_many_arguments)]
pub async fn probe_single_target_exit_ip(
    sing_box_path: &Path,
    xray_path: Option<&Path>,
    target_id: &str,
    all_nodes: &[NodeIR],
    all_chains: &[ProxyChain],
    exit_ip_cfg: &ExitIpProbeConfig,
    local_dns_server: Option<&str>,
    dns_strategy: Option<&str>,
) -> Result<ExitIpInfo> {
    let node_map: HashMap<&str, &NodeIR> = all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    if let Some(chain_id) = target_id.strip_prefix("chain:") {
        let chain = all_chains
            .iter()
            .find(|c| c.id == chain_id)
            .ok_or_else(|| anyhow!("Proxy chain '{}' not found", chain_id))?;
        if let Err(missing) = validate_chain_hops(chain, &node_map) {
            return Err(anyhow!("Proxy chain has invalid or missing hops: {:?}", missing));
        }
        let needs_xray = chain_requires_xray(chain, &node_map);
        if needs_xray && xray_path.is_none() {
            return Err(anyhow!("XRAY_NOT_INSTALLED"));
        }
        if !sing_box_path.exists() {
            return Err(anyhow!(
                "sing-box binary not found at {}",
                sing_box_path.display()
            ));
        }

        let control_port = allocate_free_loopback_port()?;
        let proxy_port = allocate_free_loopback_port()?;
        let secret = uuid::Uuid::new_v4().simple().to_string();
        let tmp_dir =
            std::env::temp_dir().join(format!("bypax-exitip-chain-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir)?;
        let sb_cfg_path = tmp_dir.join("exitip-chain.json");
        let xr_cfg_path = tmp_dir.join("exitip-xray.json");

        let mut outbounds: Vec<Value> = vec![json!({ "type": "direct", "tag": "direct" })];
        let mut endpoints: Vec<Value> = Vec::new();
        let base_tag = chain_outbound_tag(&chain.id);
        let mut xray_acc = XrayCompileAccumulator::new(XrayBridgeAllocator::new());
        compile_chain_hops_inductive(
            chain,
            &node_map,
            &mut outbounds,
            &mut endpoints,
            &mut xray_acc,
        )?;

        let mut inbounds: Vec<Value> = Vec::new();
        let mut route_rules: Vec<Value> = xray_acc.build_singbox_front_relay_rules();
        if let Some(relay_in) = xray_acc.build_singbox_front_relay_inbound() {
            inbounds.push(relay_in);
        }
        inbounds.push(json!({
            "type": "socks",
            "tag": "probe-socks",
            "listen": "127.0.0.1",
            "listen_port": proxy_port,
            "users": [{ "username": "exitip", "password": "p" }]
        }));
        route_rules.push(json!({
            "inbound": ["probe-socks"],
            "auth_user": ["exitip"],
            "outbound": base_tag
        }));

        let xray_probe_ports = xray_acc.probe_ports.clone();
        let xray_cfg = if xray_acc.has_xray_bridges() {
            Some(build_xray_sidecar_config(
                &xray_acc.inbounds,
                xray_acc.outbounds.clone(),
                local_dns_server.unwrap_or("223.5.5.5"),
                dns_strategy.unwrap_or("prefer_ipv4"),
                "error",
            ))
        } else {
            None
        };
        drop(xray_acc);

        let dns_servers = build_ephemeral_dns_servers(local_dns_server);
        let mut cfg = serde_json::Map::new();
        cfg.insert("log".to_string(), json!({ "level": "error" }));
        cfg.insert(
            "dns".to_string(),
            json!({ "servers": dns_servers, "final": "dns-local" }),
        );
        if !endpoints.is_empty() {
            cfg.insert("endpoints".to_string(), Value::Array(endpoints));
        }
        cfg.insert("inbounds".to_string(), Value::Array(inbounds));
        cfg.insert("outbounds".to_string(), Value::Array(outbounds));
        cfg.insert(
            "route".to_string(),
            json!({
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-local",
                "rules": route_rules,
                "final": "direct"
            }),
        );
        cfg.insert(
            "experimental".to_string(),
            json!({
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{}", control_port),
                    "secret": secret
                }
            }),
        );
        std::fs::write(&sb_cfg_path, serde_json::to_string_pretty(&Value::Object(cfg))?)?;

        let mut xr_guard = if let (Some(x_cfg), Some(x_path)) = (&xray_cfg, xray_path) {
            std::fs::write(&xr_cfg_path, serde_json::to_string_pretty(x_cfg)?)?;
            let proc = spawn_managed_xray_process(x_path, &xr_cfg_path)?;
            if !wait_for_tcp_ports(&xray_probe_ports, 50).await {
                drop(proc);
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(anyhow!("Isolated Xray sidecar failed to start"));
            }
            Some(proc)
        } else {
            None
        };

        let mut sb_guard = spawn_managed_process(sing_box_path, &sb_cfg_path)?;
        let ctrl = ControlClient::new(control_port, &secret)?;
        let mut ready = false;
        for _ in 0..40 {
            if ctrl.get_version().await.is_ok()
                && tcp_port_ready(proxy_port).await
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let res = if ready {
            let http = build_socks_probe_client(proxy_port, "exitip", "p", 5000)?;
            probe_exit_ip_with_client(&http, exit_ip_cfg).await
        } else {
            Err(anyhow!("Isolated exit IP tester failed to start"))
        };

        sb_guard.terminate();
        if let Some(mut xr) = xr_guard.take() {
            xr.terminate();
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return res;
    }

    let clean_id = target_id.strip_prefix("node:").unwrap_or(target_id);
    let node = *node_map
        .get(clean_id)
        .ok_or_else(|| anyhow!("Node '{}' not found", clean_id))?;

    match classify_node_runtime(node, &node_map) {
        NodeRuntimeKind::PureXray => {
            let Some(x_path) = xray_path else {
                return Err(anyhow!("XRAY_NOT_INSTALLED"));
            };
            let tmp_dir =
                std::env::temp_dir().join(format!("bypax-exitip-xray-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&tmp_dir)?;
            let xr_cfg_path = tmp_dir.join("exitip-xray.json");

            let mut closure: BTreeSet<String> = BTreeSet::new();
            let mut queue: Vec<&NodeIR> = vec![node];
            while let Some(n) = queue.pop() {
                if closure.insert(n.id.clone()) {
                    if let Some(ref dep_id) = n.detour {
                        if let Some(dep) = node_map.get(dep_id.as_str()) {
                            queue.push(*dep);
                        }
                    }
                }
            }

            let mut alloc = XrayBridgeAllocator::new();
            let secret = alloc.secret().to_string();
            let mut tags: HashMap<String, String> = HashMap::new();
            for id in &closure {
                tags.insert(id.clone(), format!("xe-out-{}", alloc.next_bridge_id()));
            }
            let mut xr_outbounds = Vec::new();
            for id in &closure {
                let n = node_map[id.as_str()];
                let dp = n
                    .detour
                    .as_ref()
                    .filter(|d| *d != id)
                    .and_then(|d| tags.get(d))
                    .map(|s| s.as_str());
                xr_outbounds.push(compile_xray_outbound(n, &tags[id], dp)?);
            }
            let port = alloc.allocate_port()?;
            let ib = XrayBridgeInbound {
                inbound_tag: "xe-in-0".to_string(),
                listen_port: port,
                auth_user: "exitip".to_string(),
                auth_pass: secret.clone(),
                target_outbound_tag: tags[&node.id].clone(),
            };
            drop(alloc);

            let xray_cfg = build_xray_sidecar_config(
                &[ib],
                xr_outbounds,
                local_dns_server.unwrap_or("223.5.5.5"),
                dns_strategy.unwrap_or("prefer_ipv4"),
                "error",
            );
            std::fs::write(&xr_cfg_path, serde_json::to_string_pretty(&xray_cfg)?)?;

            let mut guard = spawn_managed_xray_process(x_path, &xr_cfg_path)?;
            let res = if wait_for_tcp_ports(&[port], 50).await {
                let http = build_socks_probe_client(port, "exitip", &secret, 5000)?;
                probe_exit_ip_with_client(&http, exit_ip_cfg).await
            } else {
                Err(anyhow!("Isolated Xray exit IP tester failed to start"))
            };
            guard.terminate();
            let _ = std::fs::remove_dir_all(&tmp_dir);
            res
        }
        NodeRuntimeKind::Native | NodeRuntimeKind::MixedXray => {
            let needs_xray = classify_node_runtime(node, &node_map) == NodeRuntimeKind::MixedXray;
            if needs_xray && xray_path.is_none() {
                return Err(anyhow!("XRAY_NOT_INSTALLED"));
            }
            if !sing_box_path.exists() {
                return Err(anyhow!(
                    "sing-box binary not found at {}",
                    sing_box_path.display()
                ));
            }

            let control_port = allocate_free_loopback_port()?;
            let proxy_port = allocate_free_loopback_port()?;
            let secret = uuid::Uuid::new_v4().simple().to_string();
            let tmp_dir =
                std::env::temp_dir().join(format!("bypax-exitip-node-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&tmp_dir)?;
            let sb_cfg_path = tmp_dir.join("exitip-node.json");
            let xr_cfg_path = tmp_dir.join("exitip-xray.json");

            let mut reachable: BTreeSet<String> = BTreeSet::new();
            let mut queue: Vec<&NodeIR> = vec![node];
            while let Some(n) = queue.pop() {
                if reachable.insert(n.id.clone()) {
                    if let Some(ref dep_id) = n.detour {
                        if let Some(dep) = node_map.get(dep_id.as_str()) {
                            queue.push(*dep);
                        }
                    }
                }
            }

            let mut sb_outbounds: Vec<Value> = vec![json!({ "type": "direct", "tag": "direct" })];
            let mut sb_endpoints: Vec<Value> = Vec::new();
            let mut xray_acc = XrayCompileAccumulator::new(XrayBridgeAllocator::new());
            compile_standalone_nodes_with_xray(
                &reachable,
                &node_map,
                &mut sb_outbounds,
                &mut sb_endpoints,
                &mut xray_acc,
            )?;

            let mut sb_inbounds: Vec<Value> = Vec::new();
            let mut route_rules: Vec<Value> = xray_acc.build_singbox_front_relay_rules();
            if let Some(relay_in) = xray_acc.build_singbox_front_relay_inbound() {
                sb_inbounds.push(relay_in);
            }
            sb_inbounds.push(json!({
                "type": "socks",
                "tag": "probe-socks",
                "listen": "127.0.0.1",
                "listen_port": proxy_port,
                "users": [{ "username": "exitip", "password": "p" }]
            }));
            route_rules.push(json!({
                "inbound": ["probe-socks"],
                "auth_user": ["exitip"],
                "outbound": node.id
            }));

            let xray_probe_ports = xray_acc.probe_ports.clone();
            let xray_cfg = if xray_acc.has_xray_bridges() {
                Some(build_xray_sidecar_config(
                    &xray_acc.inbounds,
                    xray_acc.outbounds.clone(),
                    local_dns_server.unwrap_or("223.5.5.5"),
                    dns_strategy.unwrap_or("prefer_ipv4"),
                    "error",
                ))
            } else {
                None
            };
            drop(xray_acc);

            let dns_servers = build_ephemeral_dns_servers(local_dns_server);
            let mut cfg = serde_json::Map::new();
            cfg.insert("log".to_string(), json!({ "level": "error" }));
            cfg.insert(
                "dns".to_string(),
                json!({ "servers": dns_servers, "final": "dns-local" }),
            );
            if !sb_endpoints.is_empty() {
                cfg.insert("endpoints".to_string(), Value::Array(sb_endpoints));
            }
            cfg.insert("inbounds".to_string(), Value::Array(sb_inbounds));
            cfg.insert("outbounds".to_string(), Value::Array(sb_outbounds));
            cfg.insert(
                "route".to_string(),
                json!({
                    "auto_detect_interface": true,
                    "default_domain_resolver": "dns-local",
                    "rules": route_rules,
                    "final": "direct"
                }),
            );
            cfg.insert(
                "experimental".to_string(),
                json!({
                    "clash_api": {
                        "external_controller": format!("127.0.0.1:{}", control_port),
                        "secret": secret
                    }
                }),
            );
            std::fs::write(&sb_cfg_path, serde_json::to_string_pretty(&Value::Object(cfg))?)?;

            let mut xr_guard = if let (Some(x_cfg), Some(x_path)) = (&xray_cfg, xray_path) {
                std::fs::write(&xr_cfg_path, serde_json::to_string_pretty(x_cfg)?)?;
                let proc = spawn_managed_xray_process(x_path, &xr_cfg_path)?;
                if !wait_for_tcp_ports(&xray_probe_ports, 50).await {
                    drop(proc);
                    let _ = std::fs::remove_dir_all(&tmp_dir);
                    return Err(anyhow!("Isolated Xray sidecar failed to start"));
                }
                Some(proc)
            } else {
                None
            };

            let mut sb_guard = spawn_managed_process(sing_box_path, &sb_cfg_path)?;
            let ctrl = ControlClient::new(control_port, &secret)?;
            let mut ready = false;
            for _ in 0..40 {
                if ctrl.get_version().await.is_ok()
                    && tcp_port_ready(proxy_port).await
                {
                    ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }

            let res = if ready {
                let http = build_socks_probe_client(proxy_port, "exitip", "p", 5000)?;
                probe_exit_ip_with_client(&http, exit_ip_cfg).await
            } else {
                Err(anyhow!("Isolated exit IP tester failed to start"))
            };

            sb_guard.terminate();
            if let Some(mut xr) = xr_guard.take() {
                xr.terminate();
            }
            let _ = std::fs::remove_dir_all(&tmp_dir);
            res
        }
    }
}

/// Isolated zero-disruption loopback SOCKS5 tunnel for a single node (native, pure Xray,
/// or mixed detour) or `chain:<id>`, automatically tearing down all managed child processes
/// and temporary config directories on drop.
pub struct EphemeralTargetTunnel {
    proxy_url: String,
    sb_guard: Option<ManagedProcess>,
    xr_guard: Option<ManagedProcess>,
    tmp_dir: std::path::PathBuf,
}

impl EphemeralTargetTunnel {
    pub fn proxy_url(&self) -> &str {
        &self.proxy_url
    }
}

impl Drop for EphemeralTargetTunnel {
    fn drop(&mut self) {
        if let Some(mut sb) = self.sb_guard.take() {
            sb.terminate();
        }
        if let Some(mut xr) = self.xr_guard.take() {
            xr.terminate();
        }
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}

/// Spawns an isolated no-TUN loopback SOCKS5 tunnel bound exclusively to `target_id`
/// (`node:<id>`, raw `<id>`, or `chain:<id>`). Caller drops the returned guard to tear down.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_ephemeral_target_tunnel(
    sing_box_path: &Path,
    xray_path: Option<&Path>,
    target_id: &str,
    all_nodes: &[NodeIR],
    all_chains: &[ProxyChain],
    local_dns_server: Option<&str>,
    dns_strategy: Option<&str>,
) -> Result<EphemeralTargetTunnel> {
    let node_map: HashMap<&str, &NodeIR> = all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    if let Some(chain_id) = target_id.strip_prefix("chain:") {
        let chain = all_chains
            .iter()
            .find(|c| c.id == chain_id)
            .ok_or_else(|| anyhow!("Proxy chain '{}' not found", chain_id))?;
        if let Err(missing) = validate_chain_hops(chain, &node_map) {
            return Err(anyhow!(
                "Proxy chain has invalid or missing hops: {:?}",
                missing
            ));
        }
        let needs_xray = chain_requires_xray(chain, &node_map);
        if needs_xray && xray_path.is_none() {
            return Err(anyhow!("XRAY_NOT_INSTALLED"));
        }
        if !sing_box_path.exists() {
            return Err(anyhow!(
                "CORE_NOT_INSTALLED: sing-box binary not found at {}",
                sing_box_path.display()
            ));
        }

        let control_port = allocate_free_loopback_port()?;
        let proxy_port = allocate_free_loopback_port()?;
        let secret = uuid::Uuid::new_v4().simple().to_string();
        let tmp_dir =
            std::env::temp_dir().join(format!("bypax-speed-chain-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir)?;
        let sb_cfg_path = tmp_dir.join("speed-chain.json");
        let xr_cfg_path = tmp_dir.join("speed-xray.json");

        let mut outbounds: Vec<Value> = vec![json!({ "type": "direct", "tag": "direct" })];
        let mut endpoints: Vec<Value> = Vec::new();
        let base_tag = chain_outbound_tag(&chain.id);
        let mut xray_acc = XrayCompileAccumulator::new(XrayBridgeAllocator::new());
        compile_chain_hops_inductive(
            chain,
            &node_map,
            &mut outbounds,
            &mut endpoints,
            &mut xray_acc,
        )?;

        let mut inbounds: Vec<Value> = Vec::new();
        let mut route_rules: Vec<Value> = xray_acc.build_singbox_front_relay_rules();
        if let Some(relay_in) = xray_acc.build_singbox_front_relay_inbound() {
            inbounds.push(relay_in);
        }
        inbounds.push(json!({
            "type": "socks",
            "tag": "speed-socks",
            "listen": "127.0.0.1",
            "listen_port": proxy_port,
            "users": [{ "username": "speed", "password": &secret }]
        }));
        route_rules.push(json!({
            "inbound": ["speed-socks"],
            "auth_user": ["speed"],
            "outbound": base_tag
        }));

        let xray_probe_ports = xray_acc.probe_ports.clone();
        let xray_cfg = if xray_acc.has_xray_bridges() {
            Some(build_xray_sidecar_config(
                &xray_acc.inbounds,
                xray_acc.outbounds.clone(),
                local_dns_server.unwrap_or("223.5.5.5"),
                dns_strategy.unwrap_or("prefer_ipv4"),
                "error",
            ))
        } else {
            None
        };
        drop(xray_acc);

        let dns_servers = build_ephemeral_dns_servers(local_dns_server);
        let mut cfg = serde_json::Map::new();
        cfg.insert("log".to_string(), json!({ "level": "error" }));
        cfg.insert(
            "dns".to_string(),
            json!({ "servers": dns_servers, "final": "dns-local" }),
        );
        if !endpoints.is_empty() {
            cfg.insert("endpoints".to_string(), Value::Array(endpoints));
        }
        cfg.insert("inbounds".to_string(), Value::Array(inbounds));
        cfg.insert("outbounds".to_string(), Value::Array(outbounds));
        cfg.insert(
            "route".to_string(),
            json!({
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-local",
                "rules": route_rules,
                "final": "direct"
            }),
        );
        cfg.insert(
            "experimental".to_string(),
            json!({
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{}", control_port),
                    "secret": &secret
                }
            }),
        );
        std::fs::write(&sb_cfg_path, serde_json::to_string_pretty(&Value::Object(cfg))?)?;

        let xr_guard = if let (Some(x_cfg), Some(x_path)) = (&xray_cfg, xray_path) {
            std::fs::write(&xr_cfg_path, serde_json::to_string_pretty(x_cfg)?)?;
            let proc = spawn_managed_xray_process(x_path, &xr_cfg_path)?;
            if !wait_for_tcp_ports(&xray_probe_ports, 50).await {
                drop(proc);
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(anyhow!("Isolated Xray sidecar failed to start"));
            }
            Some(proc)
        } else {
            None
        };

        let sb_guard = spawn_managed_process(sing_box_path, &sb_cfg_path)?;
        let mut tunnel = EphemeralTargetTunnel {
            proxy_url: format!("socks5h://speed:{}@127.0.0.1:{}", secret, proxy_port),
            sb_guard: Some(sb_guard),
            xr_guard,
            tmp_dir,
        };

        let ctrl = ControlClient::new(control_port, &secret)?;
        for _ in 0..45 {
            if ctrl.get_version().await.is_ok()
                && tcp_port_ready(proxy_port).await
            {
                return Ok(tunnel);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Drop tunnel cleanly on timeout
        tunnel.proxy_url.clear();
        return Err(anyhow!("Isolated proxy chain speed-test tunnel failed to start"));
    }

    let clean_id = target_id.strip_prefix("node:").unwrap_or(target_id);
    let node = *node_map
        .get(clean_id)
        .ok_or_else(|| anyhow!("Node '{}' not found", clean_id))?;

    match classify_node_runtime(node, &node_map) {
        NodeRuntimeKind::PureXray => {
            let Some(x_path) = xray_path else {
                return Err(anyhow!("XRAY_NOT_INSTALLED"));
            };
            let tmp_dir =
                std::env::temp_dir().join(format!("bypax-speed-xray-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&tmp_dir)?;
            let xr_cfg_path = tmp_dir.join("speed-xray.json");

            let mut closure: BTreeSet<String> = BTreeSet::new();
            let mut queue: Vec<&NodeIR> = vec![node];
            while let Some(n) = queue.pop() {
                if closure.insert(n.id.clone()) {
                    if let Some(ref dep_id) = n.detour {
                        if let Some(dep) = node_map.get(dep_id.as_str()) {
                            queue.push(*dep);
                        }
                    }
                }
            }

            let mut alloc = XrayBridgeAllocator::new();
            let secret = alloc.secret().to_string();
            let mut tags: HashMap<String, String> = HashMap::new();
            for id in &closure {
                tags.insert(id.clone(), format!("xs-out-{}", alloc.next_bridge_id()));
            }
            let mut xr_outbounds = Vec::new();
            for id in &closure {
                let n = node_map[id.as_str()];
                let dp = n
                    .detour
                    .as_ref()
                    .filter(|d| *d != id)
                    .and_then(|d| tags.get(d))
                    .map(|s| s.as_str());
                xr_outbounds.push(compile_xray_outbound(n, &tags[id], dp)?);
            }
            let port = alloc.allocate_port()?;
            let ib = XrayBridgeInbound {
                inbound_tag: "xs-in-0".to_string(),
                listen_port: port,
                auth_user: "speed".to_string(),
                auth_pass: secret.clone(),
                target_outbound_tag: tags[&node.id].clone(),
            };
            drop(alloc);

            let xray_cfg = build_xray_sidecar_config(
                &[ib],
                xr_outbounds,
                local_dns_server.unwrap_or("223.5.5.5"),
                dns_strategy.unwrap_or("prefer_ipv4"),
                "error",
            );
            std::fs::write(&xr_cfg_path, serde_json::to_string_pretty(&xray_cfg)?)?;

            let guard = spawn_managed_xray_process(x_path, &xr_cfg_path)?;
            let tunnel = EphemeralTargetTunnel {
                proxy_url: format!("socks5h://speed:{}@127.0.0.1:{}", secret, port),
                sb_guard: None,
                xr_guard: Some(guard),
                tmp_dir,
            };
            if wait_for_tcp_ports(&[port], 50).await {
                Ok(tunnel)
            } else {
                Err(anyhow!("Isolated Xray speed-test tunnel failed to start"))
            }
        }
        NodeRuntimeKind::Native | NodeRuntimeKind::MixedXray => {
            let needs_xray = classify_node_runtime(node, &node_map) == NodeRuntimeKind::MixedXray;
            if needs_xray && xray_path.is_none() {
                return Err(anyhow!("XRAY_NOT_INSTALLED"));
            }
            if !sing_box_path.exists() {
                return Err(anyhow!(
                    "CORE_NOT_INSTALLED: sing-box binary not found at {}",
                    sing_box_path.display()
                ));
            }

            let control_port = allocate_free_loopback_port()?;
            let proxy_port = allocate_free_loopback_port()?;
            let secret = uuid::Uuid::new_v4().simple().to_string();
            let tmp_dir =
                std::env::temp_dir().join(format!("bypax-speed-node-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&tmp_dir)?;
            let sb_cfg_path = tmp_dir.join("speed-node.json");
            let xr_cfg_path = tmp_dir.join("speed-xray.json");

            let mut reachable: BTreeSet<String> = BTreeSet::new();
            let mut queue: Vec<&NodeIR> = vec![node];
            while let Some(n) = queue.pop() {
                if reachable.insert(n.id.clone()) {
                    if let Some(ref dep_id) = n.detour {
                        if let Some(dep) = node_map.get(dep_id.as_str()) {
                            queue.push(*dep);
                        }
                    }
                }
            }

            let mut sb_outbounds: Vec<Value> = vec![json!({ "type": "direct", "tag": "direct" })];
            let mut sb_endpoints: Vec<Value> = Vec::new();
            let mut xray_acc = XrayCompileAccumulator::new(XrayBridgeAllocator::new());
            compile_standalone_nodes_with_xray(
                &reachable,
                &node_map,
                &mut sb_outbounds,
                &mut sb_endpoints,
                &mut xray_acc,
            )?;

            let mut sb_inbounds: Vec<Value> = Vec::new();
            let mut route_rules: Vec<Value> = xray_acc.build_singbox_front_relay_rules();
            if let Some(relay_in) = xray_acc.build_singbox_front_relay_inbound() {
                sb_inbounds.push(relay_in);
            }
            sb_inbounds.push(json!({
                "type": "socks",
                "tag": "speed-socks",
                "listen": "127.0.0.1",
                "listen_port": proxy_port,
                "users": [{ "username": "speed", "password": &secret }]
            }));
            route_rules.push(json!({
                "inbound": ["speed-socks"],
                "auth_user": ["speed"],
                "outbound": node.id
            }));

            let xray_probe_ports = xray_acc.probe_ports.clone();
            let xray_cfg = if xray_acc.has_xray_bridges() {
                Some(build_xray_sidecar_config(
                    &xray_acc.inbounds,
                    xray_acc.outbounds.clone(),
                    local_dns_server.unwrap_or("223.5.5.5"),
                    dns_strategy.unwrap_or("prefer_ipv4"),
                    "error",
                ))
            } else {
                None
            };
            drop(xray_acc);

            let dns_servers = build_ephemeral_dns_servers(local_dns_server);
            let mut cfg = serde_json::Map::new();
            cfg.insert("log".to_string(), json!({ "level": "error" }));
            cfg.insert(
                "dns".to_string(),
                json!({ "servers": dns_servers, "final": "dns-local" }),
            );
            if !sb_endpoints.is_empty() {
                cfg.insert("endpoints".to_string(), Value::Array(sb_endpoints));
            }
            cfg.insert("inbounds".to_string(), Value::Array(sb_inbounds));
            cfg.insert("outbounds".to_string(), Value::Array(sb_outbounds));
            cfg.insert(
                "route".to_string(),
                json!({
                    "auto_detect_interface": true,
                    "default_domain_resolver": "dns-local",
                    "rules": route_rules,
                    "final": "direct"
                }),
            );
            cfg.insert(
                "experimental".to_string(),
                json!({
                    "clash_api": {
                        "external_controller": format!("127.0.0.1:{}", control_port),
                        "secret": &secret
                    }
                }),
            );
            std::fs::write(&sb_cfg_path, serde_json::to_string_pretty(&Value::Object(cfg))?)?;

            let xr_guard = if let (Some(x_cfg), Some(x_path)) = (&xray_cfg, xray_path) {
                std::fs::write(&xr_cfg_path, serde_json::to_string_pretty(x_cfg)?)?;
                let proc = spawn_managed_xray_process(x_path, &xr_cfg_path)?;
                if !wait_for_tcp_ports(&xray_probe_ports, 50).await {
                    drop(proc);
                    let _ = std::fs::remove_dir_all(&tmp_dir);
                    return Err(anyhow!("Isolated Xray sidecar failed to start"));
                }
                Some(proc)
            } else {
                None
            };

            let sb_guard = spawn_managed_process(sing_box_path, &sb_cfg_path)?;
            let tunnel = EphemeralTargetTunnel {
                proxy_url: format!("socks5h://speed:{}@127.0.0.1:{}", secret, proxy_port),
                sb_guard: Some(sb_guard),
                xr_guard,
                tmp_dir,
            };

            let ctrl = ControlClient::new(control_port, &secret)?;
            for _ in 0..45 {
                if ctrl.get_version().await.is_ok()
                    && tcp_port_ready(proxy_port).await
                {
                    return Ok(tunnel);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(anyhow!("Isolated node speed-test tunnel failed to start"))
        }
    }
}

#[cfg(test)]
mod exit_ip_tests {
    use super::*;

    #[test]
    fn parses_ip_sb_geoip_payload() {
        let body = r#"{
            "ip": "203.0.113.42",
            "country": "Japan",
            "country_code": "jp",
            "region": "Tokyo",
            "city": "Tokyo",
            "isp": "Example Transit",
            "asn": 64500,
            "asn_organization": "Example Cloud JP",
            "timezone": "Asia/Tokyo"
        }"#;
        let rep = parse_exit_ip_response(EXIT_IP_PROVIDERS[1], body, "node:n1", "JP-01", 88)
            .expect("ip.sb parse");
        assert_eq!(rep.ip, "203.0.113.42");
        assert_eq!(rep.ip_version, "IPv4");
        assert_eq!(rep.country.as_deref(), Some("Japan"));
        assert_eq!(rep.country_code.as_deref(), Some("JP"));
        assert_eq!(rep.city.as_deref(), Some("Tokyo"));
        assert_eq!(rep.asn.as_deref(), Some("AS64500"));
        assert_eq!(rep.isp.as_deref(), Some("Example Transit"));
        assert_eq!(rep.organization.as_deref(), Some("Example Cloud JP"));
        assert_eq!(rep.provider, "ip.sb");
        assert_eq!(rep.latency_ms, 88);
    }

    #[test]
    fn parses_ipwho_is_payload_and_errors() {
        let body = r#"{
            "success": true,
            "ip": "2001:db8::1",
            "country": "United States",
            "country_code": "US",
            "region": "California",
            "city": "San Jose",
            "connection": { "asn": 13335, "org": "Cloudflare, Inc.", "isp": "Cloudflare" },
            "timezone": { "id": "America/Los_Angeles" }
        }"#;
        let rep = parse_exit_ip_response(EXIT_IP_PROVIDERS[0], body, "active", "Main Exit", 142)
            .expect("ipwho.is parse");
        assert_eq!(rep.ip_version, "IPv6");
        assert_eq!(rep.country_code.as_deref(), Some("US"));
        assert_eq!(rep.asn.as_deref(), Some("AS13335"));
        assert_eq!(rep.timezone.as_deref(), Some("America/Los_Angeles"));

        let err_body = r#"{"success": false, "message": "rate limited"}"#;
        assert!(parse_exit_ip_response(EXIT_IP_PROVIDERS[0], err_body, "active", "Main", 10).is_err());
    }

    #[test]
    fn parses_ipinfo_and_cloudflare_trace() {
        let ipinfo = r#"{
            "ip": "198.51.100.7",
            "city": "Frankfurt",
            "region": "Hesse",
            "country": "DE",
            "org": "AS24940 Hetzner Online GmbH",
            "timezone": "Europe/Berlin"
        }"#;
        let rep = parse_exit_ip_response(EXIT_IP_PROVIDERS[2], ipinfo, "direct", "Direct", 55)
            .expect("ipinfo parse");
        assert_eq!(rep.asn.as_deref(), Some("AS24940"));
        assert_eq!(rep.organization.as_deref(), Some("Hetzner Online GmbH"));
        assert_eq!(rep.country_code.as_deref(), Some("DE"));

        let cf = "fl=123f45\nh=cloudflare.com\nip=192.0.2.99\nloc=SG\n";
        let rep_cf = parse_exit_ip_response(EXIT_IP_PROVIDERS[3], cf, "port:7890", ":7890", 31)
            .expect("cf trace parse");
        assert_eq!(rep_cf.ip, "192.0.2.99");
        assert_eq!(rep_cf.country_code.as_deref(), Some("SG"));
        assert_eq!(rep_cf.provider, "cloudflare");
    }

    #[test]
    fn builds_authenticated_local_port_proxy_urls() {
        let mut port = InboundPort {
            id: "in-7890".to_string(),
            port: 7890,
            note: "Lane".to_string(),
            note_en: "Lane".to_string(),
            target: "group:g1".to_string(),
            enabled: true,
            allow_lan: true,
            listen_addr: None,
            protocol: "mixed".to_string(),
            username: None,
            password: None,
            bypass_route_mode: true,
            export_to_clients: true,
            machine_id: None,
            lane: None,
            managed_by: None,
        };
        let url = build_local_port_proxy_url(7890, Some(&port), Some(("alice", "p@ss:1")))
            .expect("auth url");
        assert_eq!(url, "socks5h://alice:p%40ss%3A1@127.0.0.1:7890");

        port.protocol = "http".to_string();
        port.username = Some("bob".to_string());
        port.password = Some("sec".to_string());
        let url2 = build_local_port_proxy_url(7890, Some(&port), Some(("alice", "ignored")))
            .expect("explicit http auth url");
        assert_eq!(url2, "http://bob:sec@127.0.0.1:7890/");
    }
}
