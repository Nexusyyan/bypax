use crate::model::{NodeIR, OutboundGroup, ProxyChain, SpeedTestInfo};
use crate::tester::{spawn_ephemeral_target_tunnel, EphemeralTargetTunnel};
use anyhow::{anyhow, Result};
use futures::stream;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const BROWSER_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const CF_DOWN_URL_10M: &str = "https://speed.cloudflare.com/__down?bytes=10000000";
const CF_DOWN_URL_25M: &str = "https://speed.cloudflare.com/__down?bytes=25000000";
const CF_PING_URL: &str = "https://speed.cloudflare.com/__down?bytes=0";
const CF_UP_URL: &str = "https://speed.cloudflare.com/__up";
const CF_META_URL: &str = "https://speed.cloudflare.com/meta";

const CACHEFLY_50M: &str = "https://cachefly.cachefly.net/50mb.test";
const CACHEFLY_100M: &str = "https://cachefly.cachefly.net/100mb.test";

const SAMPLE_INTERVAL_MS: u64 = 200;
const MAX_SAMPLES: usize = 140;
const BATCH_COOLDOWN_MS: u64 = 450;

static UPLOAD_CHUNK_64K: [u8; 65_536] = [0x5a; 65_536];

#[derive(Debug, Clone, Copy)]
struct PresetTiming {
    down_duration_ms: u64,
    up_duration_ms: u64,
    down_byte_cap: u64,
    up_byte_cap: u64,
    warmup_ms: u64,
    use_100m_cachefly: bool,
}

fn preset_timing(preset: &str) -> PresetTiming {
    match preset.trim().to_ascii_lowercase().as_str() {
        "fast" => PresetTiming {
            down_duration_ms: 4_000,
            up_duration_ms: 3_000,
            down_byte_cap: 60 * 1024 * 1024,
            up_byte_cap: 25 * 1024 * 1024,
            warmup_ms: 600,
            use_100m_cachefly: false,
        },
        "deep" => PresetTiming {
            down_duration_ms: 15_000,
            up_duration_ms: 10_000,
            down_byte_cap: 350 * 1024 * 1024,
            up_byte_cap: 120 * 1024 * 1024,
            warmup_ms: 1_000,
            use_100m_cachefly: true,
        },
        _ => PresetTiming {
            down_duration_ms: 8_000,
            up_duration_ms: 6_000,
            down_byte_cap: 150 * 1024 * 1024,
            up_byte_cap: 60 * 1024 * 1024,
            warmup_ms: 800,
            use_100m_cachefly: false,
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestOptions {
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default = "default_preset")]
    pub preset: String,
    #[serde(default = "default_threads")]
    pub threads: u8,
    #[serde(default)]
    pub download_only: bool,
    #[serde(default)]
    pub custom_download_url: Option<String>,
    #[serde(default)]
    pub custom_upload_url: Option<String>,
    #[serde(default)]
    pub local_dns_server: Option<String>,
    #[serde(default)]
    pub dns_strategy: Option<String>,
}

fn default_provider() -> String {
    "auto".to_string()
}

fn default_preset() -> String {
    "standard".to_string()
}

fn default_threads() -> u8 {
    4
}

impl Default for SpeedTestOptions {
    fn default() -> Self {
        Self {
            provider: default_provider(),
            preset: default_preset(),
            threads: default_threads(),
            download_only: false,
            custom_download_url: None,
            custom_upload_url: None,
            local_dns_server: None,
            dns_strategy: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestTargetSpec {
    pub target_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestStepDurations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepare: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestSamplePoint {
    pub offset_ms: u64,
    pub phase: String,
    pub mbps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestQueueItem {
    pub target_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_down_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_up_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub down_bytes: u64,
    #[serde(default)]
    pub up_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colo: Option<String>,
    #[serde(default)]
    pub upload_skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_skip_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SpeedTestQueueItem {
    pub fn to_speed_test_info(&self) -> Option<SpeedTestInfo> {
        if self.state != "done" || (self.down_mbps.is_none() && self.up_mbps.is_none()) {
            return None;
        }
        Some(SpeedTestInfo {
            down_mbps: self.down_mbps,
            up_mbps: self.up_mbps,
            peak_down_mbps: self.peak_down_mbps,
            peak_up_mbps: self.peak_up_mbps,
            ping_ms: self.ping_ms,
            jitter_ms: self.jitter_ms,
            down_bytes: self.down_bytes,
            up_bytes: self.up_bytes,
            provider: self
                .provider
                .clone()
                .unwrap_or_else(|| "cloudflare".to_string()),
            colo: self.colo.clone(),
            upload_skipped: self.upload_skipped,
            tested_at: chrono::Utc::now().timestamp(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestLogEntry {
    pub offset_ms: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestProgressEvent {
    pub run_id: String,
    pub phase: String,
    pub elapsed_ms: u64,
    pub step_durations_ms: SpeedTestStepDurations,
    pub target_id: String,
    pub target_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_protocol: Option<String>,
    pub provider: String,
    pub preset: String,
    pub threads: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ping_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_down_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_down_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_down_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_up_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_up_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_up_mbps: Option<f64>,
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub upload_skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_skip_reason: Option<String>,
    pub samples: Vec<SpeedTestSamplePoint>,
    pub queue_index: usize,
    pub queue_total: usize,
    pub queue: Vec<SpeedTestQueueItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_log: Option<SpeedTestLogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestRunResult {
    pub run_id: String,
    pub cancelled: bool,
    pub elapsed_ms: u64,
    pub results: Vec<SpeedTestQueueItem>,
}

/// Configurable endpoint set (defaults to official Cloudflare + CacheFly URLs;
/// overridable in tests with local HTTP loopback listeners).
#[derive(Debug, Clone)]
pub struct SpeedTestEndpoints {
    pub cf_ping_url: String,
    pub cf_down_small_url: String,
    pub cf_down_large_url: String,
    pub cf_up_url: String,
    pub cf_meta_url: String,
    pub cachefly_50m_url: String,
    pub cachefly_100m_url: String,
    pub referer: Option<String>,
}

impl Default for SpeedTestEndpoints {
    fn default() -> Self {
        Self {
            cf_ping_url: CF_PING_URL.to_string(),
            cf_down_small_url: CF_DOWN_URL_10M.to_string(),
            cf_down_large_url: CF_DOWN_URL_25M.to_string(),
            cf_up_url: CF_UP_URL.to_string(),
            cf_meta_url: CF_META_URL.to_string(),
            cachefly_50m_url: CACHEFLY_50M.to_string(),
            cachefly_100m_url: CACHEFLY_100M.to_string(),
            referer: Some("https://speed.cloudflare.com/".to_string()),
        }
    }
}

pub struct SpeedTestContext<'a> {
    pub sing_box_path: &'a Path,
    pub xray_path: Option<&'a Path>,
    pub active_mixed_port: Option<u16>,
    pub main_node_id: Option<&'a str>,
    pub nodes: &'a [NodeIR],
    pub chains: &'a [ProxyChain],
    pub groups: &'a [OutboundGroup],
}

fn round1(v: f64) -> f64 {
    if !v.is_finite() || v < 0.0 {
        0.0
    } else {
        (v * 10.0).round() / 10.0
    }
}

fn bytes_to_mbps(bytes: u64, elapsed_secs: f64) -> f64 {
    if elapsed_secs <= 0.001 {
        0.0
    } else {
        (bytes as f64 * 8.0) / (elapsed_secs * 1_000_000.0)
    }
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

async fn sleep_interruptible(total_ms: u64, cancel: Option<&AtomicBool>) -> bool {
    let deadline = Instant::now() + Duration::from_millis(total_ms);
    while Instant::now() < deadline {
        if is_cancelled(cancel) {
            return true;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(rem.min(Duration::from_millis(50))).await;
    }
    is_cancelled(cancel)
}

fn build_speed_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(BROWSER_UA)
        .connect_timeout(Duration::from_secs(8))
        .pool_max_idle_per_host(12);
    if let Some(url) = proxy_url {
        builder = builder.proxy(reqwest::Proxy::all(url)?);
    } else {
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
}

fn parse_colo_from_headers(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let ray = headers.get("cf-ray")?.to_str().ok()?;
    let colo = ray.rsplit('-').next()?.trim();
    if colo.len() == 3 && colo.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(colo.to_ascii_uppercase())
    } else {
        None
    }
}

async fn probe_cf_meta_colo(client: &reqwest::Client, meta_url: &str) -> Option<String> {
    let resp = client
        .get(meta_url)
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: serde_json::Value = resp.json().await.ok()?;
    let colo = val.get("colo").and_then(|v| v.as_str()).map(|s| s.trim());
    let city = val.get("city").and_then(|v| v.as_str()).map(|s| s.trim());
    match (colo, city) {
        (Some(c), Some(ct)) if !c.is_empty() && !ct.is_empty() => Some(format!("{} ({})", c, ct)),
        (Some(c), _) if !c.is_empty() => Some(c.to_string()),
        _ => None,
    }
}

/// Resolves a target ID into a human-friendly spec (label, region, protocol).
pub fn resolve_target_spec(
    target_id: &str,
    ctx: &SpeedTestContext<'_>,
) -> SpeedTestTargetSpec {
    if target_id == "direct" {
        return SpeedTestTargetSpec {
            target_id: "direct".to_string(),
            label: "Direct".to_string(),
            region: None,
            protocol: Some("DIRECT".to_string()),
        };
    }
    if target_id == "active" {
        if let Some(main_id) = ctx.main_node_id {
            let resolved = resolve_target_spec(main_id, ctx);
            return SpeedTestTargetSpec {
                target_id: "active".to_string(),
                label: resolved.label,
                region: resolved.region,
                protocol: resolved.protocol,
            };
        }
        return SpeedTestTargetSpec {
            target_id: "active".to_string(),
            label: "Main Exit".to_string(),
            region: None,
            protocol: None,
        };
    }
    if let Some(group_id) = target_id.strip_prefix("group:") {
        if let Some(g) = ctx.groups.iter().find(|x| x.id == group_id) {
            return SpeedTestTargetSpec {
                target_id: target_id.to_string(),
                label: g.name.clone(),
                region: g.region.clone(),
                protocol: Some("GROUP".to_string()),
            };
        }
    }
    if let Some(chain_id) = target_id.strip_prefix("chain:") {
        if let Some(c) = ctx.chains.iter().find(|x| x.id == chain_id) {
            let last_region = c
                .hops
                .last()
                .and_then(|hid| ctx.nodes.iter().find(|n| &n.id == hid))
                .map(|n| n.region.clone());
            return SpeedTestTargetSpec {
                target_id: target_id.to_string(),
                label: c.name.clone(),
                region: last_region,
                protocol: Some(format!("{}H CHAIN", c.hops.len())),
            };
        }
    }
    let clean_id = target_id.strip_prefix("node:").unwrap_or(target_id);
    if let Some(n) = ctx.nodes.iter().find(|x| x.id == clean_id) {
        return SpeedTestTargetSpec {
            target_id: n.id.clone(),
            label: n.remark.clone(),
            region: Some(n.region.clone()),
            protocol: Some(format!("{:?}", n.protocol).to_ascii_uppercase()),
        };
    }
    SpeedTestTargetSpec {
        target_id: target_id.to_string(),
        label: target_id.to_string(),
        region: None,
        protocol: None,
    }
}

async fn resolve_proxy_for_target(
    target_id: &str,
    ctx: &SpeedTestContext<'_>,
    opts: &SpeedTestOptions,
) -> Result<(Option<String>, Option<EphemeralTargetTunnel>, String)> {
    if target_id == "direct" {
        return Ok((None, None, "Direct (no proxy)".to_string()));
    }

    if target_id == "active" {
        if let Some(port) = ctx.active_mixed_port {
            let proxy = format!("socks5h://127.0.0.1:{}", port);
            return Ok((
                Some(proxy),
                None,
                format!("Active local proxy 127.0.0.1:{}", port),
            ));
        }
        if let Some(main_id) = ctx.main_node_id {
            let effective = resolve_concrete_tunnel_target(main_id, ctx)?;
            let tunnel = spawn_ephemeral_target_tunnel(
                ctx.sing_box_path,
                ctx.xray_path,
                &effective,
                ctx.nodes,
                ctx.chains,
                opts.local_dns_server.as_deref(),
                opts.dns_strategy.as_deref(),
            )
            .await?;
            let url = tunnel.proxy_url().to_string();
            return Ok((
                Some(url),
                Some(tunnel),
                "Isolated ephemeral tunnel for main exit".to_string(),
            ));
        }
        return Err(anyhow!("NO_NODES_CONFIGURED"));
    }

    let concrete = resolve_concrete_tunnel_target(target_id, ctx)?;
    let tunnel = spawn_ephemeral_target_tunnel(
        ctx.sing_box_path,
        ctx.xray_path,
        &concrete,
        ctx.nodes,
        ctx.chains,
        opts.local_dns_server.as_deref(),
        opts.dns_strategy.as_deref(),
    )
    .await?;
    let url = tunnel.proxy_url().to_string();
    Ok((
        Some(url),
        Some(tunnel),
        format!("Isolated ephemeral tunnel for {}", concrete),
    ))
}

fn resolve_concrete_tunnel_target(target_id: &str, ctx: &SpeedTestContext<'_>) -> Result<String> {
    if let Some(group_id) = target_id.strip_prefix("group:") {
        let group = ctx
            .groups
            .iter()
            .find(|g| g.id == group_id)
            .ok_or_else(|| anyhow!("Outbound group '{}' not found", group_id))?;
        let first = group
            .default_member
            .as_deref()
            .or_else(|| group.members.first().map(|s| s.as_str()))
            .ok_or_else(|| anyhow!("Outbound group '{}' has no members", group.name))?;
        return Ok(first.to_string());
    }
    Ok(target_id.to_string())
}

#[derive(Debug)]
struct TransferPhaseOutcome {
    avg_mbps: f64,
    peak_mbps: f64,
    total_bytes: u64,
    duration_ms: u64,
    rate_limited_status: Option<u16>,
    colo: Option<String>,
    first_error: Option<String>,
    cancelled: bool,
}

#[allow(clippy::too_many_arguments)]
async fn run_download_phase<F>(
    client: &reqwest::Client,
    small_url: &str,
    large_url: &str,
    referer: Option<&str>,
    threads: u8,
    timing: PresetTiming,
    run_started: Instant,
    cancel: Option<&AtomicBool>,
    mut on_tick: F,
) -> TransferPhaseOutcome
where
    F: FnMut(f64, f64, f64, u64, SpeedTestSamplePoint),
{
    let phase_start = Instant::now();
    let bytes_total = Arc::new(AtomicU64::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let rate_limited = Arc::new(AtomicU16::new(0));
    let first_err: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let detected_colo: Arc<std::sync::Mutex<Option<String>>> =
        Arc::new(std::sync::Mutex::new(None));

    let worker_count = threads.clamp(1, 8) as usize;
    let mut handles = Vec::with_capacity(worker_count);

    for worker_idx in 0..worker_count {
        let client = client.clone();
        let small = small_url.to_string();
        let large = large_url.to_string();
        let referer_owned = referer.map(|s| s.to_string());
        let bytes_ref = Arc::clone(&bytes_total);
        let stop_ref = Arc::clone(&stop_flag);
        let rl_ref = Arc::clone(&rate_limited);
        let err_ref = Arc::clone(&first_err);
        let colo_ref = Arc::clone(&detected_colo);
        let cap = timing.down_byte_cap;

        handles.push(tokio::spawn(async move {
            let mut req_idx = 0usize;
            while !stop_ref.load(Ordering::Relaxed) && bytes_ref.load(Ordering::Relaxed) < cap {
                let url = if req_idx == 0 && worker_idx == 0 {
                    &small
                } else {
                    &large
                };
                req_idx += 1;

                let mut req = client
                    .get(url)
                    .header("Accept", "*/*")
                    .header("Cache-Control", "no-cache");
                if let Some(ref rf) = referer_owned {
                    req = req.header("Referer", rf);
                }

                let resp = match req.timeout(Duration::from_secs(20)).send().await {
                    Ok(r) => r,
                    Err(e) => {
                        if let Ok(mut g) = err_ref.lock() {
                            if g.is_none() {
                                *g = Some(compact_err(&e.to_string()));
                            }
                        }
                        break;
                    }
                };

                let status = resp.status();
                if status.as_u16() == 429 || status.as_u16() == 403 {
                    rl_ref.compare_exchange(
                        0,
                        status.as_u16(),
                        Ordering::SeqCst,
                        Ordering::Relaxed,
                    )
                    .ok();
                    stop_ref.store(true, Ordering::Relaxed);
                    break;
                }
                if !status.is_success() {
                    if let Ok(mut g) = err_ref.lock() {
                        if g.is_none() {
                            *g = Some(format!("HTTP {}", status));
                        }
                    }
                    break;
                }

                if let Some(colo) = parse_colo_from_headers(resp.headers()) {
                    if let Ok(mut g) = colo_ref.lock() {
                        if g.is_none() {
                            *g = Some(colo);
                        }
                    }
                }

                let mut resp_stream = resp.bytes_stream();
                use futures::StreamExt;
                while let Some(chunk_res) = resp_stream.next().await {
                    if stop_ref.load(Ordering::Relaxed) {
                        break;
                    }
                    match chunk_res {
                        Ok(chunk) => {
                            let prev = bytes_ref.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                            if prev.saturating_add(chunk.len() as u64) >= cap {
                                stop_ref.store(true, Ordering::Relaxed);
                                break;
                            }
                        }
                        Err(e) => {
                            if !stop_ref.load(Ordering::Relaxed) {
                                if let Ok(mut g) = err_ref.lock() {
                                    if g.is_none() {
                                        *g = Some(compact_err(&e.to_string()));
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }));
    }

    let mut prev_bytes = 0u64;
    let mut prev_tick = phase_start;
    let mut warmup_snapshot: Option<(Instant, u64)> = None;
    let mut peak_mbps = 0.0f64;
    let mut was_cancelled = false;

    loop {
        tokio::time::sleep(Duration::from_millis(SAMPLE_INTERVAL_MS)).await;
        if is_cancelled(cancel) {
            was_cancelled = true;
            stop_flag.store(true, Ordering::Relaxed);
            break;
        }
        let now = Instant::now();
        let elapsed_ms = now.duration_since(phase_start).as_millis() as u64;
        let now_bytes = bytes_total.load(Ordering::Relaxed);
        let dt_secs = now.duration_since(prev_tick).as_secs_f64();
        let delta_bytes = now_bytes.saturating_sub(prev_bytes);
        let inst_mbps = bytes_to_mbps(delta_bytes, dt_secs);
        if dt_secs >= 0.08 && inst_mbps > peak_mbps {
            peak_mbps = inst_mbps;
        }
        if warmup_snapshot.is_none() && elapsed_ms >= timing.warmup_ms {
            warmup_snapshot = Some((now, now_bytes));
        }
        let avg_mbps = compute_steady_avg(now, now_bytes, phase_start, warmup_snapshot);

        on_tick(
            round1(inst_mbps),
            round1(avg_mbps),
            round1(peak_mbps),
            now_bytes,
            SpeedTestSamplePoint {
                offset_ms: run_started.elapsed().as_millis() as u64,
                phase: "download".to_string(),
                mbps: round1(inst_mbps),
            },
        );

        prev_bytes = now_bytes;
        prev_tick = now;

        let all_done = handles.iter().all(|h| h.is_finished());
        if all_done
            || elapsed_ms >= timing.down_duration_ms
            || now_bytes >= timing.down_byte_cap
            || rate_limited.load(Ordering::Relaxed) != 0
        {
            stop_flag.store(true, Ordering::Relaxed);
            break;
        }
    }

    for h in &handles {
        h.abort();
    }
    for h in handles {
        let _ = h.await;
    }

    let final_bytes = bytes_total.load(Ordering::Relaxed);
    let final_now = Instant::now();
    let final_avg = compute_steady_avg(final_now, final_bytes, phase_start, warmup_snapshot);
    let rl_code = rate_limited.load(Ordering::Relaxed);

    TransferPhaseOutcome {
        avg_mbps: round1(final_avg.max(0.0)),
        peak_mbps: round1(peak_mbps.max(final_avg)),
        total_bytes: final_bytes,
        duration_ms: final_now.duration_since(phase_start).as_millis() as u64,
        rate_limited_status: if rl_code != 0 { Some(rl_code) } else { None },
        colo: detected_colo.lock().ok().and_then(|g| g.clone()),
        first_error: first_err.lock().ok().and_then(|g| g.clone()),
        cancelled: was_cancelled,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_upload_phase<F>(
    client: &reqwest::Client,
    upload_url: &str,
    referer: Option<&str>,
    threads: u8,
    timing: PresetTiming,
    run_started: Instant,
    cancel: Option<&AtomicBool>,
    mut on_tick: F,
) -> TransferPhaseOutcome
where
    F: FnMut(f64, f64, f64, u64, SpeedTestSamplePoint),
{
    let phase_start = Instant::now();
    let bytes_total = Arc::new(AtomicU64::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let rate_limited = Arc::new(AtomicU16::new(0));
    let first_err: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let detected_colo: Arc<std::sync::Mutex<Option<String>>> =
        Arc::new(std::sync::Mutex::new(None));

    let worker_count = threads.clamp(1, 8) as usize;
    let mut handles = Vec::with_capacity(worker_count);

    for _ in 0..worker_count {
        let client = client.clone();
        let url = upload_url.to_string();
        let referer_owned = referer.map(|s| s.to_string());
        let bytes_ref = Arc::clone(&bytes_total);
        let stop_ref = Arc::clone(&stop_flag);
        let rl_ref = Arc::clone(&rate_limited);
        let err_ref = Arc::clone(&first_err);
        let colo_ref = Arc::clone(&detected_colo);
        let cap = timing.up_byte_cap;

        handles.push(tokio::spawn(async move {
            let mut req_idx = 0usize;
            while !stop_ref.load(Ordering::Relaxed) && bytes_ref.load(Ordering::Relaxed) < cap {
                // Ramp up POST body size: 2 MB first chunk, then 6 MB subsequent chunks.
                let chunk_count: usize = if req_idx == 0 { 32 } else { 96 };
                req_idx += 1;

                let stream_bytes = Arc::clone(&bytes_ref);
                let stream_stop = Arc::clone(&stop_ref);
                let body_stream = stream::unfold(0usize, move |sent_chunks| {
                    let sb = Arc::clone(&stream_bytes);
                    let ss = Arc::clone(&stream_stop);
                    async move {
                        if sent_chunks >= chunk_count
                            || ss.load(Ordering::Relaxed)
                            || sb.load(Ordering::Relaxed) >= cap
                        {
                            return None;
                        }
                        let prev = sb.fetch_add(UPLOAD_CHUNK_64K.len() as u64, Ordering::Relaxed);
                        if prev.saturating_add(UPLOAD_CHUNK_64K.len() as u64) >= cap {
                            ss.store(true, Ordering::Relaxed);
                        }
                        let slice: &'static [u8] = &UPLOAD_CHUNK_64K;
                        Some((Ok::<&'static [u8], std::io::Error>(slice), sent_chunks + 1))
                    }
                });

                let mut req = client
                    .post(&url)
                    .header("Content-Type", "application/octet-stream")
                    .header("Accept", "*/*")
                    .body(reqwest::Body::wrap_stream(body_stream));
                if let Some(ref rf) = referer_owned {
                    req = req.header("Referer", rf);
                }

                let resp = match req.timeout(Duration::from_secs(20)).send().await {
                    Ok(r) => r,
                    Err(e) => {
                        if !stop_ref.load(Ordering::Relaxed) {
                            if let Ok(mut g) = err_ref.lock() {
                                if g.is_none() {
                                    *g = Some(compact_err(&e.to_string()));
                                }
                            }
                        }
                        break;
                    }
                };

                let status = resp.status();
                if status.as_u16() == 429 || status.as_u16() == 403 {
                    rl_ref
                        .compare_exchange(0, status.as_u16(), Ordering::SeqCst, Ordering::Relaxed)
                        .ok();
                    stop_ref.store(true, Ordering::Relaxed);
                    break;
                }
                if !status.is_success() {
                    if let Ok(mut g) = err_ref.lock() {
                        if g.is_none() {
                            *g = Some(format!("HTTP {}", status));
                        }
                    }
                    break;
                }
                if let Some(colo) = parse_colo_from_headers(resp.headers()) {
                    if let Ok(mut g) = colo_ref.lock() {
                        if g.is_none() {
                            *g = Some(colo);
                        }
                    }
                }
            }
        }));
    }

    let mut prev_bytes = 0u64;
    let mut prev_tick = phase_start;
    let mut warmup_snapshot: Option<(Instant, u64)> = None;
    let mut peak_mbps = 0.0f64;
    let mut was_cancelled = false;

    loop {
        tokio::time::sleep(Duration::from_millis(SAMPLE_INTERVAL_MS)).await;
        if is_cancelled(cancel) {
            was_cancelled = true;
            stop_flag.store(true, Ordering::Relaxed);
            break;
        }
        let now = Instant::now();
        let elapsed_ms = now.duration_since(phase_start).as_millis() as u64;
        let now_bytes = bytes_total.load(Ordering::Relaxed);
        let dt_secs = now.duration_since(prev_tick).as_secs_f64();
        let delta_bytes = now_bytes.saturating_sub(prev_bytes);
        let inst_mbps = bytes_to_mbps(delta_bytes, dt_secs);
        if dt_secs >= 0.08 && inst_mbps > peak_mbps {
            peak_mbps = inst_mbps;
        }
        if warmup_snapshot.is_none() && elapsed_ms >= timing.warmup_ms {
            warmup_snapshot = Some((now, now_bytes));
        }
        let avg_mbps = compute_steady_avg(now, now_bytes, phase_start, warmup_snapshot);

        on_tick(
            round1(inst_mbps),
            round1(avg_mbps),
            round1(peak_mbps),
            now_bytes,
            SpeedTestSamplePoint {
                offset_ms: run_started.elapsed().as_millis() as u64,
                phase: "upload".to_string(),
                mbps: round1(inst_mbps),
            },
        );

        prev_bytes = now_bytes;
        prev_tick = now;

        let all_done = handles.iter().all(|h| h.is_finished());
        if all_done
            || elapsed_ms >= timing.up_duration_ms
            || now_bytes >= timing.up_byte_cap
            || rate_limited.load(Ordering::Relaxed) != 0
        {
            stop_flag.store(true, Ordering::Relaxed);
            break;
        }
    }

    for h in &handles {
        h.abort();
    }
    for h in handles {
        let _ = h.await;
    }

    let final_bytes = bytes_total.load(Ordering::Relaxed);
    let final_now = Instant::now();
    let final_avg = compute_steady_avg(final_now, final_bytes, phase_start, warmup_snapshot);
    let rl_code = rate_limited.load(Ordering::Relaxed);

    TransferPhaseOutcome {
        avg_mbps: round1(final_avg.max(0.0)),
        peak_mbps: round1(peak_mbps.max(final_avg)),
        total_bytes: final_bytes,
        duration_ms: final_now.duration_since(phase_start).as_millis() as u64,
        rate_limited_status: if rl_code != 0 { Some(rl_code) } else { None },
        colo: detected_colo.lock().ok().and_then(|g| g.clone()),
        first_error: first_err.lock().ok().and_then(|g| g.clone()),
        cancelled: was_cancelled,
    }
}

fn compute_steady_avg(
    now: Instant,
    now_bytes: u64,
    phase_start: Instant,
    warmup_snapshot: Option<(Instant, u64)>,
) -> f64 {
    if let Some((w_time, w_bytes)) = warmup_snapshot {
        let steady_secs = now.duration_since(w_time).as_secs_f64();
        let steady_bytes = now_bytes.saturating_sub(w_bytes);
        if steady_secs >= 0.4 && steady_bytes > 0 {
            return bytes_to_mbps(steady_bytes, steady_secs);
        }
    }
    bytes_to_mbps(now_bytes, now.duration_since(phase_start).as_secs_f64())
}

async fn run_ping_probes(
    client: &reqwest::Client,
    ping_url: &str,
    use_head: bool,
    referer: Option<&str>,
    cancel: Option<&AtomicBool>,
) -> (Option<u32>, Option<f64>, Option<String>, Option<u16>) {
    let mut rtts: Vec<f64> = Vec::with_capacity(5);
    let mut detected_colo: Option<String> = None;
    let mut rl_status: Option<u16> = None;

    for _ in 0..5 {
        if is_cancelled(cancel) {
            break;
        }
        let t0 = Instant::now();
        let mut req = if use_head {
            client.head(ping_url)
        } else {
            client.get(ping_url)
        };
        if let Some(rf) = referer {
            req = req.header("Referer", rf);
        }
        match req.timeout(Duration::from_secs(4)).send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if code == 429 || code == 403 {
                    rl_status = Some(code);
                    break;
                }
                if detected_colo.is_none() {
                    detected_colo = parse_colo_from_headers(resp.headers());
                }
                let _ = resp.bytes().await;
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                rtts.push(ms);
            }
            Err(_) => {
                // Skip single failed probe
            }
        }
    }

    if rtts.is_empty() {
        return (None, None, detected_colo, rl_status);
    }

    // Discard cold TLS first sample when >= 3 samples succeeded so ping reflects warm RTT.
    let steady = if rtts.len() >= 3 {
        &rtts[1..]
    } else {
        &rtts[..]
    };
    let avg = steady.iter().sum::<f64>() / steady.len() as f64;
    let jitter = if steady.len() >= 2 {
        let diffs: f64 = steady
            .windows(2)
            .map(|w| (w[1] - w[0]).abs())
            .sum::<f64>();
        round1(diffs / (steady.len() - 1) as f64)
    } else {
        0.0
    };
    (
        Some(avg.round().max(1.0) as u32),
        Some(jitter),
        detected_colo,
        rl_status,
    )
}

fn compact_err(raw: &str) -> String {
    let line = raw.lines().next().unwrap_or(raw).trim();
    if line.len() > 140 {
        format!("{}...", &line[..137])
    } else {
        line.to_string()
    }
}

/// Runs a single or serial-batch speedtest across one or more target IDs, emitting live
/// `SpeedTestProgressEvent` updates and calling `on_target_persist` after each completed target.
#[allow(clippy::too_many_arguments)]
pub async fn run_speed_test_batch<F, P>(
    run_id: String,
    target_ids: &[String],
    ctx: &SpeedTestContext<'_>,
    opts: &SpeedTestOptions,
    cancel: Option<&AtomicBool>,
    mut on_event: F,
    mut on_target_persist: P,
) -> SpeedTestRunResult
where
    F: FnMut(SpeedTestProgressEvent),
    P: FnMut(&str, &SpeedTestInfo),
{
    run_speed_test_batch_with_endpoints(
        run_id,
        target_ids,
        ctx,
        opts,
        &SpeedTestEndpoints::default(),
        cancel,
        &mut on_event,
        &mut on_target_persist,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_speed_test_batch_with_endpoints<F, P>(
    run_id: String,
    target_ids: &[String],
    ctx: &SpeedTestContext<'_>,
    opts: &SpeedTestOptions,
    endpoints: &SpeedTestEndpoints,
    cancel: Option<&AtomicBool>,
    on_event: &mut F,
    on_target_persist: &mut P,
) -> SpeedTestRunResult
where
    F: FnMut(SpeedTestProgressEvent),
    P: FnMut(&str, &SpeedTestInfo),
{
    let run_started = Instant::now();
    let threads = opts.threads.clamp(1, 8);
    let timing = preset_timing(&opts.preset);
    let provider_pref = opts.provider.trim().to_ascii_lowercase();

    let mut queue: Vec<SpeedTestQueueItem> = target_ids
        .iter()
        .map(|tid| {
            let spec = resolve_target_spec(tid, ctx);
            SpeedTestQueueItem {
                target_id: spec.target_id,
                label: spec.label,
                region: spec.region,
                protocol: spec.protocol,
                state: "pending".to_string(),
                down_mbps: None,
                up_mbps: None,
                peak_down_mbps: None,
                peak_up_mbps: None,
                ping_ms: None,
                jitter_ms: None,
                down_bytes: 0,
                up_bytes: 0,
                provider: None,
                colo: None,
                upload_skipped: false,
                upload_skip_reason: None,
                elapsed_ms: None,
                error: None,
            }
        })
        .collect();

    if queue.is_empty() {
        return SpeedTestRunResult {
            run_id,
            cancelled: false,
            elapsed_ms: 0,
            results: Vec::new(),
        };
    }

    let queue_total = queue.len();
    let mut cancelled_any = false;

    for idx in 0..queue_total {
        if is_cancelled(cancel) {
            cancelled_any = true;
            for rem in queue.iter_mut().skip(idx) {
                if rem.state == "pending" || rem.state == "running" {
                    rem.state = "cancelled".to_string();
                }
            }
            break;
        }

        if idx > 0 && sleep_interruptible(BATCH_COOLDOWN_MS, cancel).await {
            cancelled_any = true;
            for rem in queue.iter_mut().skip(idx) {
                if rem.state == "pending" {
                    rem.state = "cancelled".to_string();
                }
            }
            break;
        }

        let target_started = Instant::now();
        let target_id = queue[idx].target_id.clone();
        let target_label = queue[idx].label.clone();
        let target_region = queue[idx].region.clone();
        let target_protocol = queue[idx].protocol.clone();
        queue[idx].state = "running".to_string();

        let mut step_durations = SpeedTestStepDurations::default();
        let mut samples: Vec<SpeedTestSamplePoint> = Vec::new();
        let mut active_provider = match provider_pref.as_str() {
            "cachefly" => "cachefly".to_string(),
            "custom" => "custom".to_string(),
            _ => "cloudflare".to_string(),
        };
        let mut colo: Option<String> = None;
        let mut ping_ms: Option<u32> = None;
        let mut jitter_ms: Option<f64> = None;
        let mut live_down: Option<f64> = None;
        let mut avg_down: Option<f64> = None;
        let mut peak_down: Option<f64> = None;
        let mut live_up: Option<f64> = None;
        let mut avg_up: Option<f64> = None;
        let mut peak_up: Option<f64> = None;
        let mut down_bytes: u64 = 0;
        let mut up_bytes: u64 = 0;
        let mut upload_skipped = false;
        let mut upload_skip_reason: Option<String> = None;

        macro_rules! emit_ev {
            ($phase:expr, $level:expr, $msg:expr, $err:expr) => {{
                let offset = run_started.elapsed().as_millis() as u64;
                on_event(SpeedTestProgressEvent {
                    run_id: run_id.clone(),
                    phase: $phase.to_string(),
                    elapsed_ms: offset,
                    step_durations_ms: step_durations.clone(),
                    target_id: target_id.clone(),
                    target_label: target_label.clone(),
                    target_region: target_region.clone(),
                    target_protocol: target_protocol.clone(),
                    provider: active_provider.clone(),
                    preset: opts.preset.clone(),
                    threads,
                    colo: colo.clone(),
                    ping_ms,
                    jitter_ms,
                    live_down_mbps: live_down,
                    avg_down_mbps: avg_down,
                    peak_down_mbps: peak_down,
                    live_up_mbps: live_up,
                    avg_up_mbps: avg_up,
                    peak_up_mbps: peak_up,
                    down_bytes,
                    up_bytes,
                    upload_skipped,
                    upload_skip_reason: upload_skip_reason.clone(),
                    samples: samples.clone(),
                    queue_index: idx,
                    queue_total,
                    queue: queue.clone(),
                    latest_log: Some(SpeedTestLogEntry {
                        offset_ms: offset,
                        level: $level.to_string(),
                        message: $msg,
                    }),
                    error: $err,
                });
            }};
        }

        // Phase 1: Prepare isolated tunnel / direct client
        let prep_start = Instant::now();
        emit_ev!(
            "prepare",
            "info",
            format!(
                "[{}/{}] Preparing speed test for {} ({}, {} streams)...",
                idx + 1,
                queue_total,
                target_label,
                opts.preset,
                threads
            ),
            None
        );

        let resolved = resolve_proxy_for_target(&target_id, ctx, opts).await;
        let (proxy_url, _tunnel_guard, route_desc) = match resolved {
            Ok(v) => v,
            Err(e) => {
                let err_str = compact_err(&e.to_string());
                queue[idx].state = "failed".to_string();
                queue[idx].error = Some(err_str.clone());
                queue[idx].elapsed_ms = Some(target_started.elapsed().as_millis() as u64);
                emit_ev!(
                    if idx + 1 == queue_total { "error" } else { "prepare" },
                    "error",
                    format!("Failed to prepare tunnel for {}: {}", target_label, err_str),
                    Some(err_str)
                );
                continue;
            }
        };

        let http_client = match build_speed_http_client(proxy_url.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                let err_str = compact_err(&e.to_string());
                queue[idx].state = "failed".to_string();
                queue[idx].error = Some(err_str.clone());
                queue[idx].elapsed_ms = Some(target_started.elapsed().as_millis() as u64);
                emit_ev!(
                    if idx + 1 == queue_total { "error" } else { "prepare" },
                    "error",
                    format!("Failed to build HTTP client: {}", err_str),
                    Some(err_str)
                );
                continue;
            }
        };

        if active_provider == "cloudflare" {
            colo = probe_cf_meta_colo(&http_client, &endpoints.cf_meta_url).await;
        }
        step_durations.prepare = Some(prep_start.elapsed().as_millis() as u64);
        emit_ev!(
            "prepare",
            "ok",
            format!(
                "Tunnel ready ({}){}",
                route_desc,
                colo.as_deref()
                    .map(|c| format!(" | PoP {}", c))
                    .unwrap_or_default()
            ),
            None
        );

        if is_cancelled(cancel) {
            cancelled_any = true;
            queue[idx].state = "cancelled".to_string();
            for rem in queue.iter_mut().skip(idx + 1) {
                rem.state = "cancelled".to_string();
            }
            emit_ev!(
                "cancelled",
                "warn",
                "Speed test cancelled by user.".to_string(),
                None
            );
            break;
        }

        // Phase 2: Ping & Jitter
        let ping_start = Instant::now();
        let cachefly_url = if timing.use_100m_cachefly {
            &endpoints.cachefly_100m_url
        } else {
            &endpoints.cachefly_50m_url
        };
        let (ping_url, use_head, ping_ref) = match active_provider.as_str() {
            "cachefly" => (cachefly_url.as_str(), true, None),
            "custom" => {
                let custom_down = opts
                    .custom_download_url
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(cachefly_url.as_str());
                (custom_down, true, None)
            }
            _ => (
                endpoints.cf_ping_url.as_str(),
                false,
                endpoints.referer.as_deref(),
            ),
        };
        emit_ev!(
            "ping",
            "info",
            format!("Measuring RTT & jitter via {}...", active_provider),
            None
        );

        let (p_ms, j_ms, ping_colo, ping_rl) =
            run_ping_probes(&http_client, ping_url, use_head, ping_ref, cancel).await;
        if let Some(c) = ping_colo {
            if colo.is_none() {
                colo = Some(c);
            }
        }
        ping_ms = p_ms;
        jitter_ms = j_ms;

        // If Cloudflare rate-limited during ping in auto mode, immediately fall back to CacheFly.
        if let Some(rl_code) = ping_rl {
            if provider_pref == "auto" && active_provider == "cloudflare" {
                active_provider = "cachefly".to_string();
                upload_skipped = true;
                upload_skip_reason = Some(format!(
                    "Cloudflare HTTP {}; fell back to CacheFly (download-only)",
                    rl_code
                ));
                emit_ev!(
                    "ping",
                    "warn",
                    format!(
                        "Cloudflare returned HTTP {}; switching to CacheFly CDN fallback.",
                        rl_code
                    ),
                    None
                );
                let (fp_ms, fj_ms, _, _) =
                    run_ping_probes(&http_client, cachefly_url, true, None, cancel).await;
                ping_ms = fp_ms;
                jitter_ms = fj_ms;
            }
        }

        if is_cancelled(cancel) {
            cancelled_any = true;
            queue[idx].state = "cancelled".to_string();
            for rem in queue.iter_mut().skip(idx + 1) {
                rem.state = "cancelled".to_string();
            }
            emit_ev!(
                "cancelled",
                "warn",
                "Speed test cancelled by user.".to_string(),
                None
            );
            break;
        }

        step_durations.ping = Some(ping_start.elapsed().as_millis() as u64);
        emit_ev!(
            "ping",
            if ping_ms.is_some() { "ok" } else { "warn" },
            match (ping_ms, jitter_ms) {
                (Some(p), Some(j)) => format!("RTT {} ms | jitter {:.1} ms", p, j),
                _ => "Ping probe timed out; continuing to throughput test.".to_string(),
            },
            None
        );

        // Phase 3: Download throughput
        let (mut dl_small, mut dl_large, mut dl_ref) = match active_provider.as_str() {
            "cachefly" => (cachefly_url.as_str(), cachefly_url.as_str(), None),
            "custom" => {
                let u = opts
                    .custom_download_url
                    .as_deref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty());
                match u {
                    Some(url) => (url, url, None),
                    None => (cachefly_url.as_str(), cachefly_url.as_str(), None),
                }
            }
            _ => (
                endpoints.cf_down_small_url.as_str(),
                endpoints.cf_down_large_url.as_str(),
                endpoints.referer.as_deref(),
            ),
        };

        emit_ev!(
            "download",
            "info",
            format!(
                "Starting {}-stream download test via {}...",
                threads, active_provider
            ),
            None
        );

        let mut dl_out = run_download_phase(
            &http_client,
            dl_small,
            dl_large,
            dl_ref,
            threads,
            timing,
            run_started,
            cancel,
            |inst, avg, peak, bytes, sample| {
                live_down = Some(inst);
                avg_down = Some(avg);
                peak_down = Some(peak);
                down_bytes = bytes;
                if samples.len() < MAX_SAMPLES {
                    samples.push(sample);
                }
                let offset = run_started.elapsed().as_millis() as u64;
                on_event(SpeedTestProgressEvent {
                    run_id: run_id.clone(),
                    phase: "download".to_string(),
                    elapsed_ms: offset,
                    step_durations_ms: step_durations.clone(),
                    target_id: target_id.clone(),
                    target_label: target_label.clone(),
                    target_region: target_region.clone(),
                    target_protocol: target_protocol.clone(),
                    provider: active_provider.clone(),
                    preset: opts.preset.clone(),
                    threads,
                    colo: colo.clone(),
                    ping_ms,
                    jitter_ms,
                    live_down_mbps: live_down,
                    avg_down_mbps: avg_down,
                    peak_down_mbps: peak_down,
                    live_up_mbps: live_up,
                    avg_up_mbps: avg_up,
                    peak_up_mbps: peak_up,
                    down_bytes,
                    up_bytes,
                    upload_skipped,
                    upload_skip_reason: upload_skip_reason.clone(),
                    samples: samples.clone(),
                    queue_index: idx,
                    queue_total,
                    queue: queue.clone(),
                    latest_log: None,
                    error: None,
                });
            },
        )
        .await;

        if dl_out.cancelled {
            cancelled_any = true;
            queue[idx].state = "cancelled".to_string();
            for rem in queue.iter_mut().skip(idx + 1) {
                rem.state = "cancelled".to_string();
            }
            emit_ev!(
                "cancelled",
                "warn",
                "Speed test cancelled during download.".to_string(),
                None
            );
            break;
        }

        if let Some(c) = dl_out.colo.clone() {
            if colo.is_none() {
                colo = Some(c);
            }
        }

        // Automatic fallback from Cloudflare to CacheFly on 429/403 or zero-byte failure in auto mode.
        let should_fallback_cachefly = provider_pref == "auto"
            && active_provider == "cloudflare"
            && (dl_out.rate_limited_status.is_some() || dl_out.total_bytes == 0);

        if should_fallback_cachefly {
            let reason = match dl_out.rate_limited_status {
                Some(code) => format!("Cloudflare returned HTTP {}", code),
                None => dl_out
                    .first_error
                    .clone()
                    .unwrap_or_else(|| "Cloudflare download failed".to_string()),
            };
            active_provider = "cachefly".to_string();
            upload_skipped = true;
            upload_skip_reason = Some(format!("{}; CacheFly fallback (download-only)", reason));
            samples.clear();
            live_down = None;
            avg_down = None;
            peak_down = None;
            down_bytes = 0;

            emit_ev!(
                "download",
                "warn",
                format!("{}; switching to CacheFly CDN fallback...", reason),
                None
            );

            dl_small = cachefly_url.as_str();
            dl_large = cachefly_url.as_str();
            dl_ref = None;

            dl_out = run_download_phase(
                &http_client,
                dl_small,
                dl_large,
                dl_ref,
                threads,
                timing,
                run_started,
                cancel,
                |inst, avg, peak, bytes, sample| {
                    live_down = Some(inst);
                    avg_down = Some(avg);
                    peak_down = Some(peak);
                    down_bytes = bytes;
                    if samples.len() < MAX_SAMPLES {
                        samples.push(sample);
                    }
                    let offset = run_started.elapsed().as_millis() as u64;
                    on_event(SpeedTestProgressEvent {
                        run_id: run_id.clone(),
                        phase: "download".to_string(),
                        elapsed_ms: offset,
                        step_durations_ms: step_durations.clone(),
                        target_id: target_id.clone(),
                        target_label: target_label.clone(),
                        target_region: target_region.clone(),
                        target_protocol: target_protocol.clone(),
                        provider: active_provider.clone(),
                        preset: opts.preset.clone(),
                        threads,
                        colo: colo.clone(),
                        ping_ms,
                        jitter_ms,
                        live_down_mbps: live_down,
                        avg_down_mbps: avg_down,
                        peak_down_mbps: peak_down,
                        live_up_mbps: live_up,
                        avg_up_mbps: avg_up,
                        peak_up_mbps: peak_up,
                        down_bytes,
                        up_bytes,
                        upload_skipped,
                        upload_skip_reason: upload_skip_reason.clone(),
                        samples: samples.clone(),
                        queue_index: idx,
                        queue_total,
                        queue: queue.clone(),
                        latest_log: None,
                        error: None,
                    });
                },
            )
            .await;

            if dl_out.cancelled {
                cancelled_any = true;
                queue[idx].state = "cancelled".to_string();
                for rem in queue.iter_mut().skip(idx + 1) {
                    rem.state = "cancelled".to_string();
                }
                emit_ev!(
                    "cancelled",
                    "warn",
                    "Speed test cancelled during CacheFly fallback download.".to_string(),
                    None
                );
                break;
            }
        }

        if dl_out.total_bytes == 0 {
            let err_msg = dl_out
                .rate_limited_status
                .map(|c| format!("HTTP {} (rate limited)", c))
                .or(dl_out.first_error.clone())
                .unwrap_or_else(|| "Download test transferred 0 bytes".to_string());
            queue[idx].state = "failed".to_string();
            queue[idx].ping_ms = ping_ms;
            queue[idx].jitter_ms = jitter_ms;
            queue[idx].provider = Some(active_provider.clone());
            queue[idx].colo = colo.clone();
            queue[idx].error = Some(err_msg.clone());
            queue[idx].elapsed_ms = Some(target_started.elapsed().as_millis() as u64);
            emit_ev!(
                if idx + 1 == queue_total { "error" } else { "download" },
                "error",
                format!("Download failed for {}: {}", target_label, err_msg),
                Some(err_msg)
            );
            continue;
        }

        avg_down = Some(dl_out.avg_mbps);
        peak_down = Some(dl_out.peak_mbps);
        live_down = Some(dl_out.avg_mbps);
        down_bytes = dl_out.total_bytes;
        step_durations.download = Some(dl_out.duration_ms);
        emit_ev!(
            "download",
            "ok",
            format!(
                "Download {:.1} Mbps ({:.1} MB/s, peak {:.1} Mbps, {:.1} MB)",
                dl_out.avg_mbps,
                dl_out.avg_mbps / 8.0,
                dl_out.peak_mbps,
                dl_out.total_bytes as f64 / (1024.0 * 1024.0),
            ),
            None
        );

        // Phase 4: Upload throughput (when supported and enabled)
        let upload_url_opt: Option<(&str, Option<&str>)> = if opts.download_only {
            upload_skipped = true;
            upload_skip_reason = Some("Download-only mode".to_string());
            None
        } else if active_provider == "cachefly" {
            upload_skipped = true;
            if upload_skip_reason.is_none() {
                upload_skip_reason = Some("CacheFly CDN is download-only".to_string());
            }
            None
        } else if active_provider == "custom" {
            match opts
                .custom_upload_url
                .as_deref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                Some(u) => Some((u, None)),
                None => {
                    upload_skipped = true;
                    upload_skip_reason = Some("No custom upload URL configured".to_string());
                    None
                }
            }
        } else {
            Some((endpoints.cf_up_url.as_str(), endpoints.referer.as_deref()))
        };

        if let Some((up_url, up_ref)) = upload_url_opt {
            emit_ev!(
                "upload",
                "info",
                format!(
                    "Starting {}-stream upload test via {}...",
                    threads, active_provider
                ),
                None
            );

            let up_out = run_upload_phase(
                &http_client,
                up_url,
                up_ref,
                threads,
                timing,
                run_started,
                cancel,
                |inst, avg, peak, bytes, sample| {
                    live_up = Some(inst);
                    avg_up = Some(avg);
                    peak_up = Some(peak);
                    up_bytes = bytes;
                    if samples.len() < MAX_SAMPLES {
                        samples.push(sample);
                    }
                    let offset = run_started.elapsed().as_millis() as u64;
                    on_event(SpeedTestProgressEvent {
                        run_id: run_id.clone(),
                        phase: "upload".to_string(),
                        elapsed_ms: offset,
                        step_durations_ms: step_durations.clone(),
                        target_id: target_id.clone(),
                        target_label: target_label.clone(),
                        target_region: target_region.clone(),
                        target_protocol: target_protocol.clone(),
                        provider: active_provider.clone(),
                        preset: opts.preset.clone(),
                        threads,
                        colo: colo.clone(),
                        ping_ms,
                        jitter_ms,
                        live_down_mbps: live_down,
                        avg_down_mbps: avg_down,
                        peak_down_mbps: peak_down,
                        live_up_mbps: live_up,
                        avg_up_mbps: avg_up,
                        peak_up_mbps: peak_up,
                        down_bytes,
                        up_bytes,
                        upload_skipped,
                        upload_skip_reason: upload_skip_reason.clone(),
                        samples: samples.clone(),
                        queue_index: idx,
                        queue_total,
                        queue: queue.clone(),
                        latest_log: None,
                        error: None,
                    });
                },
            )
            .await;

            if up_out.cancelled {
                cancelled_any = true;
                queue[idx].state = "cancelled".to_string();
                for rem in queue.iter_mut().skip(idx + 1) {
                    rem.state = "cancelled".to_string();
                }
                emit_ev!(
                    "cancelled",
                    "warn",
                    "Speed test cancelled during upload.".to_string(),
                    None
                );
                break;
            }

            step_durations.upload = Some(up_out.duration_ms);
            if let Some(rl) = up_out.rate_limited_status {
                upload_skipped = true;
                upload_skip_reason = Some(format!("Upload rate-limited (HTTP {})", rl));
                live_up = None;
                avg_up = None;
                peak_up = None;
                emit_ev!(
                    "upload",
                    "warn",
                    format!(
                        "Upload returned HTTP {}; keeping verified download speed.",
                        rl
                    ),
                    None
                );
            } else if up_out.total_bytes == 0 {
                upload_skipped = true;
                upload_skip_reason = Some(
                    up_out
                        .first_error
                        .unwrap_or_else(|| "Upload returned 0 bytes".to_string()),
                );
                live_up = None;
                avg_up = None;
                peak_up = None;
                emit_ev!(
                    "upload",
                    "warn",
                    format!(
                        "Upload unavailable ({}); keeping download speed.",
                        upload_skip_reason.as_deref().unwrap_or("error")
                    ),
                    None
                );
            } else {
                avg_up = Some(up_out.avg_mbps);
                peak_up = Some(up_out.peak_mbps);
                live_up = Some(up_out.avg_mbps);
                up_bytes = up_out.total_bytes;
                emit_ev!(
                    "upload",
                    "ok",
                    format!(
                        "Upload {:.1} Mbps ({:.1} MB/s, peak {:.1} Mbps, {:.1} MB)",
                        up_out.avg_mbps,
                        up_out.avg_mbps / 8.0,
                        up_out.peak_mbps,
                        up_out.total_bytes as f64 / (1024.0 * 1024.0),
                    ),
                    None
                );
            }
        } else {
            step_durations.upload = Some(0);
            emit_ev!(
                "upload",
                "warn",
                format!(
                    "Upload skipped: {}.",
                    upload_skip_reason
                        .as_deref()
                        .unwrap_or("not supported by provider")
                ),
                None
            );
        }

        // Record item completion and persist immediately
        let item_elapsed = target_started.elapsed().as_millis() as u64;
        queue[idx].state = "done".to_string();
        queue[idx].down_mbps = avg_down;
        queue[idx].up_mbps = avg_up;
        queue[idx].peak_down_mbps = peak_down;
        queue[idx].peak_up_mbps = peak_up;
        queue[idx].ping_ms = ping_ms;
        queue[idx].jitter_ms = jitter_ms;
        queue[idx].down_bytes = down_bytes;
        queue[idx].up_bytes = up_bytes;
        queue[idx].provider = Some(active_provider.clone());
        queue[idx].colo = colo.clone();
        queue[idx].upload_skipped = upload_skipped;
        queue[idx].upload_skip_reason = upload_skip_reason.clone();
        queue[idx].elapsed_ms = Some(item_elapsed);

        if let Some(info) = queue[idx].to_speed_test_info() {
            on_target_persist(&target_id, &info);
        }

        let is_last = idx + 1 == queue_total;
        emit_ev!(
            if is_last { "done" } else { "upload" },
            "ok",
            format!(
                "[{}/{}] {} finished: down {:.1} Mbps{} ({:.1}s)",
                idx + 1,
                queue_total,
                target_label,
                avg_down.unwrap_or(0.0),
                avg_up
                    .map(|u| format!(", up {:.1} Mbps", u))
                    .unwrap_or_else(|| ", up skipped".to_string()),
                item_elapsed as f64 / 1000.0,
            ),
            None
        );
    }

    // If a batch ended after the last item failed (and didn't emit terminal done), ensure terminal state.
    if !cancelled_any && queue_total > 1 {
        let ok_count = queue.iter().filter(|q| q.state == "done").count();
        if queue.last().is_some_and(|q| q.state == "failed") && ok_count > 0 {
            let last = queue.last().unwrap().clone();
            let offset = run_started.elapsed().as_millis() as u64;
            on_event(SpeedTestProgressEvent {
                run_id: run_id.clone(),
                phase: "done".to_string(),
                elapsed_ms: offset,
                step_durations_ms: SpeedTestStepDurations::default(),
                target_id: last.target_id,
                target_label: last.label,
                target_region: last.region,
                target_protocol: last.protocol,
                provider: last.provider.unwrap_or_else(|| provider_pref.clone()),
                preset: opts.preset.clone(),
                threads,
                colo: last.colo,
                ping_ms: last.ping_ms,
                jitter_ms: last.jitter_ms,
                live_down_mbps: last.down_mbps,
                avg_down_mbps: last.down_mbps,
                peak_down_mbps: last.peak_down_mbps,
                live_up_mbps: last.up_mbps,
                avg_up_mbps: last.up_mbps,
                peak_up_mbps: last.peak_up_mbps,
                down_bytes: last.down_bytes,
                up_bytes: last.up_bytes,
                upload_skipped: last.upload_skipped,
                upload_skip_reason: last.upload_skip_reason,
                samples: Vec::new(),
                queue_index: queue_total - 1,
                queue_total,
                queue: queue.clone(),
                latest_log: Some(SpeedTestLogEntry {
                    offset_ms: offset,
                    level: "warn".to_string(),
                    message: format!(
                        "Batch speed test completed: {}/{} targets succeeded.",
                        ok_count, queue_total
                    ),
                }),
                error: None,
            });
        }
    }

    SpeedTestRunResult {
        run_id,
        cancelled: cancelled_any,
        elapsed_ms: run_started.elapsed().as_millis() as u64,
        results: queue,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_speed_server(cf_status: u16) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");

                    if path.starts_with("/meta") {
                        let body = r#"{"colo":"NRT","city":"Tokyo"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                        return;
                    }

                    if path.starts_with("/__down?bytes=0") {
                        let resp = format!(
                            "HTTP/1.1 {} OK\r\ncf-ray: 1234567890-NRT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            cf_status
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                        return;
                    }

                    if path.starts_with("/__down") {
                        if cf_status != 200 {
                            let resp = format!(
                                "HTTP/1.1 {} Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                cf_status
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                            return;
                        }
                        let payload_len = 2 * 1024 * 1024usize;
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\ncf-ray: abcdef-NRT\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload_len
                        );
                        if sock.write_all(hdr.as_bytes()).await.is_ok() {
                            let chunk = vec![0x42u8; 65536];
                            let mut rem = payload_len;
                            while rem > 0 {
                                let step = rem.min(chunk.len());
                                if sock.write_all(&chunk[..step]).await.is_err() {
                                    break;
                                }
                                rem -= step;
                            }
                        }
                        let _ = sock.shutdown().await;
                        return;
                    }

                    if path.starts_with("/__up") && method == "POST" {
                        // Drain request body gently until client closes or finishes chunked stream
                        let mut drain = vec![0u8; 32768];
                        let deadline = Instant::now() + Duration::from_secs(2);
                        while Instant::now() < deadline {
                            match tokio::time::timeout(
                                Duration::from_millis(80),
                                sock.read(&mut drain),
                            )
                            .await
                            {
                                Ok(Ok(0)) | Err(_) => break,
                                Ok(Ok(_)) => {}
                                Ok(Err(_)) => break,
                            }
                        }
                        let resp = format!(
                            "HTTP/1.1 {} OK\r\ncf-ray: abcdef-NRT\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            cf_status
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                        return;
                    }

                    if path.starts_with("/cachefly") {
                        if method == "HEAD" {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                            return;
                        }
                        let payload_len = 2 * 1024 * 1024usize;
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload_len
                        );
                        if sock.write_all(hdr.as_bytes()).await.is_ok() {
                            let chunk = vec![0x55u8; 65536];
                            let mut rem = payload_len;
                            while rem > 0 {
                                let step = rem.min(chunk.len());
                                if sock.write_all(&chunk[..step]).await.is_err() {
                                    break;
                                }
                                rem -= step;
                            }
                        }
                        let _ = sock.shutdown().await;
                    }
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn direct_speedtest_measures_down_and_up_and_supports_cancel() {
        let (addr, server) = spawn_mock_speed_server(200).await;
        let base = format!("http://{}", addr);
        let endpoints = SpeedTestEndpoints {
            cf_ping_url: format!("{}/__down?bytes=0", base),
            cf_down_small_url: format!("{}/__down?bytes=2000000", base),
            cf_down_large_url: format!("{}/__down?bytes=2000000", base),
            cf_up_url: format!("{}/__up", base),
            cf_meta_url: format!("{}/meta", base),
            cachefly_50m_url: format!("{}/cachefly/50mb.test", base),
            cachefly_100m_url: format!("{}/cachefly/100mb.test", base),
            referer: None,
        };
        let ctx = SpeedTestContext {
            sing_box_path: Path::new("nonexistent"),
            xray_path: None,
            active_mixed_port: None,
            main_node_id: None,
            nodes: &[],
            chains: &[],
            groups: &[],
        };
        let opts = SpeedTestOptions {
            provider: "auto".to_string(),
            preset: "fast".to_string(),
            threads: 2,
            download_only: false,
            ..Default::default()
        };
        let cancel = AtomicBool::new(false);
        let mut events = Vec::new();
        let res = run_speed_test_batch_with_endpoints(
            "st-unit-1".to_string(),
            &["direct".to_string()],
            &ctx,
            &opts,
            &endpoints,
            Some(&cancel),
            &mut |ev| events.push(ev),
            &mut |_, _| {},
        )
        .await;

        assert!(!res.cancelled);
        assert_eq!(res.results.len(), 1);
        let item = &res.results[0];
        assert_eq!(item.state, "done");
        assert_eq!(item.provider.as_deref(), Some("cloudflare"));
        assert_eq!(item.colo.as_deref(), Some("NRT (Tokyo)"));
        assert!(item.down_mbps.unwrap_or(0.0) > 0.0);
        assert!(item.up_mbps.unwrap_or(0.0) > 0.0);
        assert!(item.ping_ms.is_some());
        assert_eq!(events.last().map(|e| e.phase.as_str()), Some("done"));

        // Verify immediate cancel works cleanly
        let pre_cancel = AtomicBool::new(true);
        let cancel_res = run_speed_test_batch_with_endpoints(
            "st-unit-cancel".to_string(),
            &["direct".to_string()],
            &ctx,
            &opts,
            &endpoints,
            Some(&pre_cancel),
            &mut |_| {},
            &mut |_, _| {},
        )
        .await;
        assert!(cancel_res.cancelled);
        assert_eq!(cancel_res.results[0].state, "cancelled");

        server.abort();
    }

    #[tokio::test]
    async fn cloudflare_429_falls_back_to_cachefly_download_only() {
        let (addr, server) = spawn_mock_speed_server(429).await;
        let base = format!("http://{}", addr);
        let endpoints = SpeedTestEndpoints {
            cf_ping_url: format!("{}/__down?bytes=0", base),
            cf_down_small_url: format!("{}/__down?bytes=2000000", base),
            cf_down_large_url: format!("{}/__down?bytes=2000000", base),
            cf_up_url: format!("{}/__up", base),
            cf_meta_url: format!("{}/meta", base),
            cachefly_50m_url: format!("{}/cachefly/50mb.test", base),
            cachefly_100m_url: format!("{}/cachefly/100mb.test", base),
            referer: None,
        };
        let ctx = SpeedTestContext {
            sing_box_path: Path::new("nonexistent"),
            xray_path: None,
            active_mixed_port: None,
            main_node_id: None,
            nodes: &[],
            chains: &[],
            groups: &[],
        };
        let opts = SpeedTestOptions {
            provider: "auto".to_string(),
            preset: "fast".to_string(),
            threads: 2,
            download_only: false,
            ..Default::default()
        };
        let res = run_speed_test_batch_with_endpoints(
            "st-unit-429".to_string(),
            &["direct".to_string()],
            &ctx,
            &opts,
            &endpoints,
            None,
            &mut |_| {},
            &mut |_, _| {},
        )
        .await;

        assert!(!res.cancelled);
        let item = &res.results[0];
        assert_eq!(item.state, "done");
        assert_eq!(item.provider.as_deref(), Some("cachefly"));
        assert!(item.down_mbps.unwrap_or(0.0) > 0.0);
        assert!(item.upload_skipped);
        assert!(item.up_mbps.is_none());

        server.abort();
    }
}
