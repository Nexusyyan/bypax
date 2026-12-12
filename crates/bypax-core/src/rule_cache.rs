use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetStatus {
    pub tag: String,
    pub cached_locally: bool,
    pub bytes: u64,
    pub fallback_mode: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetSyncStepDurations {
    pub collect: Option<u64>,
    pub channel: Option<u64>,
    pub download: Option<u64>,
    pub verify: Option<u64>,
    pub reload: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetSyncItemSnapshot {
    pub tag: String,
    pub state: String,
    pub bytes: u64,
    pub previous_bytes: u64,
    pub srs_version: Option<u8>,
    pub mirror: Option<String>,
    pub via: Option<String>,
    pub elapsed_ms: Option<u64>,
    pub attempts: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetSyncLogEntry {
    pub offset_ms: u64,
    pub level: String,
    pub tag: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetSyncProgressEvent {
    pub run_id: String,
    pub phase: String,
    pub elapsed_ms: u64,
    pub step_durations_ms: RuleSetSyncStepDurations,
    pub total: usize,
    pub completed: usize,
    pub succeeded: usize,
    pub fallback_count: usize,
    pub failed_count: usize,
    pub total_bytes: u64,
    pub current_tag: Option<String>,
    pub active_channel: String,
    pub active_mirror: Option<String>,
    pub cache_dir: String,
    pub core_running: bool,
    pub reloaded: Option<bool>,
    pub items: Vec<RuleSetSyncItemSnapshot>,
    pub latest_log: Option<RuleSetSyncLogEntry>,
}

#[derive(Debug, Clone)]
pub struct RuleSetSyncRunSummary {
    pub run_id: String,
    pub cancelled: bool,
    pub total: usize,
    pub succeeded: usize,
    pub fallback_count: usize,
    pub failed_count: usize,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    pub statuses: Vec<RuleSetStatus>,
}

/// Live state tracker for an active rule-set sync run, shared across Desktop (Tauri)
/// and Router (Web SSE) backends so all 5 phases emit consistent, truthful progress events.
pub struct RuleSetSyncTracker {
    run_id: String,
    started_at: Instant,
    phase: String,
    step_durations_ms: RuleSetSyncStepDurations,
    items: Vec<RuleSetSyncItemSnapshot>,
    completed: usize,
    succeeded: usize,
    fallback_count: usize,
    failed_count: usize,
    total_bytes: u64,
    current_tag: Option<String>,
    active_channel: String,
    active_mirror: Option<String>,
    cache_dir: String,
    core_running: bool,
    reloaded: Option<bool>,
    cancelled: bool,
}

impl RuleSetSyncTracker {
    pub fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    pub fn succeeded(&self) -> usize {
        self.succeeded
    }

    pub fn fallback_count(&self) -> usize {
        self.fallback_count
    }

    pub fn failed_count(&self) -> usize {
        self.failed_count
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    fn snapshot(&self, latest_log: Option<RuleSetSyncLogEntry>) -> RuleSetSyncProgressEvent {
        RuleSetSyncProgressEvent {
            run_id: self.run_id.clone(),
            phase: self.phase.clone(),
            elapsed_ms: self.elapsed_ms(),
            step_durations_ms: self.step_durations_ms.clone(),
            total: self.items.len(),
            completed: self.completed,
            succeeded: self.succeeded,
            fallback_count: self.fallback_count,
            failed_count: self.failed_count,
            total_bytes: self.total_bytes,
            current_tag: self.current_tag.clone(),
            active_channel: self.active_channel.clone(),
            active_mirror: self.active_mirror.clone(),
            cache_dir: self.cache_dir.clone(),
            core_running: self.core_running,
            reloaded: self.reloaded,
            items: self.items.clone(),
            latest_log,
        }
    }

    fn emit_log<F>(&self, on_event: &mut F, level: &str, tag: Option<&str>, message: String)
    where
        F: FnMut(RuleSetSyncProgressEvent),
    {
        let entry = RuleSetSyncLogEntry {
            offset_ms: self.elapsed_ms(),
            level: level.to_string(),
            tag: tag.map(|t| t.to_string()),
            message,
        };
        on_event(self.snapshot(Some(entry)));
    }

    pub fn begin_reload<F>(&mut self, on_event: &mut F)
    where
        F: FnMut(RuleSetSyncProgressEvent),
    {
        self.phase = "reload".to_string();
        self.current_tag = None;
        if self.core_running {
            self.emit_log(
                on_event,
                "info",
                None,
                "Reloading active proxy core with updated rule-sets...".to_string(),
            );
        } else {
            self.emit_log(
                on_event,
                "info",
                None,
                "Proxy core is idle; skipping hot reload (cached rule-sets apply on next start)."
                    .to_string(),
            );
        }
    }

    pub fn finish_reload<F>(&mut self, on_event: &mut F, reloaded: bool, reload_ms: u64, note: Option<&str>)
    where
        F: FnMut(RuleSetSyncProgressEvent),
    {
        self.step_durations_ms.reload = Some(reload_ms);
        self.reloaded = Some(reloaded);
        self.phase = "done".to_string();
        self.current_tag = None;

        let summary = if let Some(extra) = note {
            extra.to_string()
        } else if self.items.is_empty() {
            "No active rule-set references to sync.".to_string()
        } else if self.failed_count == 0 && self.fallback_count == 0 {
            format!(
                "Sync complete: {}/{} rule-sets updated ({}) in {:.2}s{}",
                self.succeeded,
                self.items.len(),
                format_bytes_human(self.total_bytes),
                self.elapsed_ms() as f64 / 1000.0,
                if reloaded { " (core reloaded)" } else { "" }
            )
        } else {
            format!(
                "Sync finished with fallback: {} updated, {} cached fallback, {} failed ({}) in {:.2}s",
                self.succeeded,
                self.fallback_count,
                self.failed_count,
                format_bytes_human(self.total_bytes),
                self.elapsed_ms() as f64 / 1000.0,
            )
        };
        let level = if self.failed_count > 0 {
            "error"
        } else if self.fallback_count > 0 {
            "warn"
        } else {
            "ok"
        };
        self.emit_log(on_event, level, None, summary);
    }

    pub fn finish_cancelled<F>(&mut self, on_event: &mut F)
    where
        F: FnMut(RuleSetSyncProgressEvent),
    {
        self.cancelled = true;
        self.phase = "cancelled".to_string();
        self.current_tag = None;
        for item in &mut self.items {
            if item.state == "pending" || item.state == "downloading" || item.state == "verifying" {
                item.state = "cancelled".to_string();
            }
        }
        self.emit_log(
            on_event,
            "warn",
            None,
            format!(
                "Sync cancelled by user after {:.2}s ({}/{} completed; existing cache preserved).",
                self.elapsed_ms() as f64 / 1000.0,
                self.completed,
                self.items.len(),
            ),
        );
    }
}

/// Validates that `data` starts with the official `SRS` binary magic header and returns
/// the SRS format version byte (`data[3]`). Rejects empty payloads and HTML error pages
/// returned with HTTP 200 by misconfigured mirrors or captive portals.
pub fn validate_srs_binary(data: &[u8]) -> Result<u8> {
    if data.len() < 4 {
        return Err(anyhow!(
            "Invalid .srs payload: too short ({} bytes)",
            data.len()
        ));
    }
    if &data[0..3] != b"SRS" {
        return Err(anyhow!(
            "Invalid .srs binary header (expected 'SRS', got {:02x} {:02x} {:02x})",
            data[0],
            data[1],
            data[2]
        ));
    }
    let version = data[3];
    if version == 0 || version > 16 {
        return Err(anyhow!("Unsupported .srs binary version {}", version));
    }
    Ok(version)
}

/// Formats a concise human-readable mirror identifier from a candidate download URL.
pub fn mirror_label_for_url(url: &str) -> String {
    if url.contains("cdn.jsdelivr.net/gh/SagerNet/") {
        return "jsDelivr (SagerNet)".to_string();
    }
    if url.contains("cdn.jsdelivr.net/gh/MetaCubeX/") {
        return "jsDelivr (MetaCubeX)".to_string();
    }
    if url.contains("ghfast.top/") {
        return "ghfast.top".to_string();
    }
    if url.contains("raw.githubusercontent.com/SagerNet/") {
        return "GitHub Raw (SagerNet)".to_string();
    }
    if url.contains("raw.githubusercontent.com/MetaCubeX/") {
        return "GitHub Raw (MetaCubeX)".to_string();
    }
    url.split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .filter(|host| !host.is_empty())
        .unwrap_or("custom-mirror")
        .to_string()
}

fn format_bytes_human(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Builds candidate download URLs for official SagerNet sing-geosite / sing-geoip binary `.srs`
/// files with MetaCubeX `meta-rules-dat@sing` mirror fallback (which also hosts service GeoIP sets
/// such as `geoip-telegram`, `geoip-google`, `geoip-netflix`, and `geoip-cloudflare` that are not
/// published by SagerNet's country-only `sing-geoip` repo).
pub fn default_rule_set_urls(tag: &str) -> Vec<String> {
    let clean = sanitize_tag(tag);
    if let Some(suffix) = clean.strip_prefix("geoip-") {
        let sager_raw = format!(
            "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{}.srs",
            clean
        );
        let meta_raw = format!(
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/{}.srs",
            suffix
        );
        return vec![
            format!(
                "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/{}.srs",
                clean
            ),
            format!(
                "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geoip/{}.srs",
                suffix
            ),
            sager_raw,
            meta_raw.clone(),
            format!("https://ghfast.top/{}", meta_raw),
        ];
    }

    let sager_raw = format!(
        "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{}.srs",
        clean
    );
    let mut urls = vec![format!(
        "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/{}.srs",
        clean
    )];
    if let Some(suffix) = clean.strip_prefix("geosite-") {
        urls.push(format!(
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/{}.srs",
            suffix
        ));
    }
    urls.push(sager_raw.clone());
    if let Some(suffix) = clean.strip_prefix("geosite-") {
        urls.push(format!(
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/{}.srs",
            suffix
        ));
    }
    urls.push(format!("https://ghfast.top/{}", sager_raw));
    urls
}

/// 3-tier `.srs` rule-set cache:
/// 1. Existing local `.srs` file in `<data_dir>/rule-sets/<tag>.srs`
/// 2. Dual-channel download (via local proxy port first, then direct / CDN mirrors)
/// 3. Offline fallback: never blocks startup; compiler transparently falls back to domain suffixes.
pub struct RuleCache {
    dir: PathBuf,
}

impl RuleCache {
    pub fn new(dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&dir);
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn local_srs_path(&self, tag: &str) -> Option<PathBuf> {
        let candidate = self.dir.join(format!("{}.srs", sanitize_tag(tag)));
        if candidate.exists() && candidate.metadata().map(|m| m.len() > 0).unwrap_or(false) {
            Some(candidate)
        } else {
            None
        }
    }

    pub fn list_cached(&self) -> Vec<RuleSetStatus> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("srs") {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        out.push(RuleSetStatus {
                            tag: stem.to_string(),
                            cached_locally: bytes > 0,
                            bytes,
                            fallback_mode: bytes == 0,
                        });
                    }
                }
            }
        }
        out.sort_by(|a, b| a.tag.cmp(&b.tag));
        out
    }

    /// Evaluates whether `target` (domain or IP address) matches a locally cached binary `.srs`
    /// file using `sing-box rule-set match -f binary`. Returns `None` if binary or `.srs` is absent.
    pub fn match_local_srs(
        &self,
        sing_box_path: &Path,
        tag: &str,
        target: &str,
    ) -> Option<bool> {
        if !sing_box_path.exists() {
            return None;
        }
        if crate::core_manager::is_os_shutting_down() {
            return None;
        }
        let srs_path = self.local_srs_path(tag)?;
        let mut cmd = Command::new(sing_box_path);
        cmd.arg("rule-set")
            .arg("match")
            .arg("-f")
            .arg("binary")
            .arg(&srs_path)
            .arg(target);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let out = cmd.output().ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let matched = stdout.contains("match ") || stderr.contains("match ");
        Some(matched)
    }

    /// Executes a detailed, cancellable multi-stage sync for `target_tags` using `default_rule_set_urls`,
    /// emitting live `RuleSetSyncProgressEvent` updates across phases `collect`, `channel`, `download`,
    /// and `verify`. Callers should invoke `tracker.begin_reload` and `tracker.finish_reload` (or
    /// `tracker.finish_cancelled`) to complete the 5th phase (`reload`).
    pub async fn sync_tags_with_progress<F>(
        &self,
        run_id: String,
        target_tags: &[String],
        local_proxy_port: Option<u16>,
        core_running: bool,
        cancel: Option<&AtomicBool>,
        on_event: &mut F,
    ) -> (RuleSetSyncTracker, Vec<RuleSetStatus>)
    where
        F: FnMut(RuleSetSyncProgressEvent),
    {
        self.sync_tags_with_url_builder(
            run_id,
            target_tags,
            local_proxy_port,
            core_running,
            cancel,
            default_rule_set_urls,
            on_event,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn sync_tags_with_url_builder<F, U>(
        &self,
        run_id: String,
        target_tags: &[String],
        local_proxy_port: Option<u16>,
        core_running: bool,
        cancel: Option<&AtomicBool>,
        url_builder: U,
        on_event: &mut F,
    ) -> (RuleSetSyncTracker, Vec<RuleSetStatus>)
    where
        F: FnMut(RuleSetSyncProgressEvent),
        U: Fn(&str) -> Vec<String>,
    {
        let started_at = Instant::now();
        let collect_start = Instant::now();

        let mut items = Vec::with_capacity(target_tags.len());
        let mut already_cached_count = 0usize;
        for raw_tag in target_tags {
            let safe_tag = sanitize_tag(raw_tag);
            let existing = self
                .dir
                .join(format!("{}.srs", safe_tag))
                .metadata()
                .map(|m| m.len())
                .unwrap_or(0);
            if existing > 0 {
                already_cached_count += 1;
            }
            items.push(RuleSetSyncItemSnapshot {
                tag: safe_tag,
                state: "pending".to_string(),
                bytes: existing,
                previous_bytes: existing,
                srs_version: None,
                mirror: None,
                via: None,
                elapsed_ms: None,
                attempts: 0,
                error: None,
            });
        }

        let active_channel = match local_proxy_port {
            Some(port) => format!("proxy:{} -> direct", port),
            None => "direct".to_string(),
        };

        let mut tracker = RuleSetSyncTracker {
            run_id,
            started_at,
            phase: "collect".to_string(),
            step_durations_ms: RuleSetSyncStepDurations::default(),
            items,
            completed: 0,
            succeeded: 0,
            fallback_count: 0,
            failed_count: 0,
            total_bytes: 0,
            current_tag: None,
            active_channel,
            active_mirror: None,
            cache_dir: self.dir.to_string_lossy().to_string(),
            core_running,
            reloaded: None,
            cancelled: false,
        };

        tracker.emit_log(
            on_event,
            "info",
            None,
            format!(
                "Resolved {} target rule-set{} ({} cached locally, {} missing).",
                tracker.items.len(),
                if tracker.items.len() == 1 { "" } else { "s" },
                already_cached_count,
                tracker.items.len().saturating_sub(already_cached_count),
            ),
        );
        let collect_ms = collect_start.elapsed().as_millis() as u64;
        tracker.step_durations_ms.collect = Some(collect_ms);

        if is_cancelled(cancel) {
            tracker.finish_cancelled(on_event);
            return (tracker, Vec::new());
        }

        // Phase 2: Prepare download channels (reused HTTP clients).
        let channel_start = Instant::now();
        tracker.phase = "channel".to_string();
        let proxy_client = local_proxy_port.and_then(|port| build_http_client(Some(port)).ok());
        let direct_client = build_http_client(None).ok();
        let channel_msg = match (local_proxy_port, proxy_client.is_some()) {
            (Some(port), true) => format!(
                "Prepared dual channel: local proxy 127.0.0.1:{} with direct CDN mirror fallback.",
                port
            ),
            (Some(port), false) => format!(
                "Local proxy 127.0.0.1:{} client unavailable; using direct CDN mirrors.",
                port
            ),
            (None, _) => {
                "Prepared direct mirror channel (jsDelivr / MetaCubeX / GitHub Raw / ghfast)."
                    .to_string()
            }
        };
        let channel_ms = channel_start.elapsed().as_millis() as u64;
        tracker.step_durations_ms.channel = Some(channel_ms);
        tracker.emit_log(on_event, "info", None, channel_msg);

        if tracker.items.is_empty() {
            tracker.step_durations_ms.download = Some(0);
            tracker.step_durations_ms.verify = Some(0);
            return (tracker, Vec::new());
        }

        if is_cancelled(cancel) {
            tracker.finish_cancelled(on_event);
            return (tracker, Vec::new());
        }

        // Phase 3: Download each rule-set with mirror fallback + SRS binary verification.
        tracker.phase = "download".to_string();
        let download_phase_start = Instant::now();
        let mut verify_accum_ms: u64 = 0;
        let mut statuses = Vec::with_capacity(tracker.items.len());
        let total = tracker.items.len();

        for idx in 0..total {
            if is_cancelled(cancel) {
                tracker.finish_cancelled(on_event);
                return (tracker, statuses);
            }

            let tag = tracker.items[idx].tag.clone();
            let dest = self.dir.join(format!("{}.srs", tag));
            let urls = url_builder(&tag);
            let item_start = Instant::now();

            tracker.current_tag = Some(tag.clone());
            tracker.items[idx].state = "downloading".to_string();
            tracker.emit_log(
                on_event,
                "info",
                Some(&tag),
                format!(
                    "[{}/{}] Syncing {} ({} candidate mirrors)...",
                    idx + 1,
                    total,
                    tag,
                    urls.len()
                ),
            );

            let mut channels: Vec<(Option<u16>, String, &reqwest::Client)> = Vec::new();
            if let (Some(port), Some(client)) = (local_proxy_port, proxy_client.as_ref()) {
                channels.push((Some(port), format!("proxy:{}", port), client));
            }
            if let Some(client) = direct_client.as_ref() {
                channels.push((None, "direct".to_string(), client));
            }

            let mut last_error: Option<String> = None;
            let mut updated_status: Option<RuleSetStatus> = None;
            let mut was_cancelled = false;

            'channels: for (_port, via_label, client) in channels {
                for url in &urls {
                    if is_cancelled(cancel) {
                        was_cancelled = true;
                        break 'channels;
                    }
                    let mirror_label = mirror_label_for_url(url);
                    tracker.items[idx].attempts += 1;
                    tracker.active_mirror = Some(mirror_label.clone());
                    let attempt_start = Instant::now();

                    match fetch_bytes_with_client(client, url, cancel).await {
                        Ok(bytes) => {
                            let fetch_ms = attempt_start.elapsed().as_millis() as u64;
                            tracker.items[idx].state = "verifying".to_string();
                            let verify_start = Instant::now();
                            match validate_srs_binary(&bytes) {
                                Ok(srs_version) => match write_atomic(&dest, &bytes) {
                                    Ok(()) => {
                                        verify_accum_ms = verify_accum_ms
                                            .saturating_add(verify_start.elapsed().as_millis() as u64);
                                        let len = bytes.len() as u64;
                                        let total_item_ms = item_start.elapsed().as_millis() as u64;
                                        tracker.items[idx].state = "updated".to_string();
                                        tracker.items[idx].bytes = len;
                                        tracker.items[idx].srs_version = Some(srs_version);
                                        tracker.items[idx].mirror = Some(mirror_label.clone());
                                        tracker.items[idx].via = Some(via_label.clone());
                                        tracker.items[idx].elapsed_ms = Some(total_item_ms);
                                        tracker.items[idx].error = None;
                                        tracker.completed += 1;
                                        tracker.succeeded += 1;
                                        tracker.total_bytes = tracker.total_bytes.saturating_add(len);
                                        tracker.emit_log(
                                            on_event,
                                            "ok",
                                            Some(&tag),
                                            format!(
                                                "[{}/{}] {} <- {} ({}) {} in {} ms (SRS v{} verified)",
                                                idx + 1,
                                                total,
                                                tag,
                                                mirror_label,
                                                via_label,
                                                format_bytes_human(len),
                                                fetch_ms,
                                                srs_version,
                                            ),
                                        );
                                        updated_status = Some(RuleSetStatus {
                                            tag: tag.clone(),
                                            cached_locally: true,
                                            bytes: len,
                                            fallback_mode: false,
                                        });
                                        break 'channels;
                                    }
                                    Err(e) => {
                                        let msg = format!("atomic write failed: {}", e);
                                        last_error = Some(msg.clone());
                                        tracker.emit_log(
                                            on_event,
                                            "warn",
                                            Some(&tag),
                                            format!("[{}/{}] {} {}", idx + 1, total, tag, msg),
                                        );
                                    }
                                },
                                Err(e) => {
                                    verify_accum_ms = verify_accum_ms
                                        .saturating_add(verify_start.elapsed().as_millis() as u64);
                                    let msg = format!("{} ({}): {}", mirror_label, via_label, e);
                                    last_error = Some(msg.clone());
                                    tracker.emit_log(
                                        on_event,
                                        "warn",
                                        Some(&tag),
                                        format!(
                                            "[{}/{}] {} rejected payload from {} ({}): {}; trying next mirror",
                                            idx + 1,
                                            total,
                                            tag,
                                            mirror_label,
                                            via_label,
                                            e,
                                        ),
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            if is_cancelled(cancel) || e.to_string().contains("SYNC_CANCELLED") {
                                was_cancelled = true;
                                break 'channels;
                            }
                            let brief = compact_error_message(&e.to_string());
                            last_error = Some(format!("{} ({}): {}", mirror_label, via_label, brief));
                            tracker.emit_log(
                                on_event,
                                "warn",
                                Some(&tag),
                                format!(
                                    "[{}/{}] {} via {} ({}) failed: {}",
                                    idx + 1,
                                    total,
                                    tag,
                                    mirror_label,
                                    via_label,
                                    brief,
                                ),
                            );
                        }
                    }
                }
            }

            if was_cancelled {
                tracker.finish_cancelled(on_event);
                return (tracker, statuses);
            }

            if let Some(st) = updated_status {
                statuses.push(st);
            } else {
                let existing_len = dest.metadata().map(|m| m.len()).unwrap_or(0);
                let total_item_ms = item_start.elapsed().as_millis() as u64;
                tracker.completed += 1;
                tracker.items[idx].elapsed_ms = Some(total_item_ms);
                tracker.items[idx].error = last_error.clone();
                if existing_len > 0 {
                    tracker.fallback_count += 1;
                    tracker.items[idx].state = "fallback".to_string();
                    tracker.items[idx].bytes = existing_len;
                    tracker.emit_log(
                        on_event,
                        "warn",
                        Some(&tag),
                        format!(
                            "[{}/{}] {} unreachable across all mirrors; keeping cached local .srs ({})",
                            idx + 1,
                            total,
                            tag,
                            format_bytes_human(existing_len),
                        ),
                    );
                } else {
                    tracker.failed_count += 1;
                    tracker.items[idx].state = "failed".to_string();
                    tracker.items[idx].bytes = 0;
                    tracker.emit_log(
                        on_event,
                        "error",
                        Some(&tag),
                        format!(
                            "[{}/{}] {} failed on all mirrors (no local cache; falling back to inline suffixes)",
                            idx + 1,
                            total,
                            tag,
                        ),
                    );
                }
                statuses.push(RuleSetStatus {
                    tag,
                    cached_locally: existing_len > 0,
                    bytes: existing_len,
                    fallback_mode: true,
                });
            }
        }

        let download_total_ms = download_phase_start.elapsed().as_millis() as u64;
        tracker.step_durations_ms.download = Some(download_total_ms);

        // Phase 4: Verify cached .srs integrity on disk.
        tracker.phase = "verify".to_string();
        tracker.current_tag = None;
        let verify_pass_start = Instant::now();
        let mut verified_on_disk = 0usize;
        for item in &tracker.items {
            let path = self.dir.join(format!("{}.srs", item.tag));
            if let Ok(head) = read_file_head(&path, 4) {
                if validate_srs_binary(&head).is_ok() {
                    verified_on_disk += 1;
                }
            }
        }
        let verify_total_ms =
            verify_accum_ms.saturating_add(verify_pass_start.elapsed().as_millis() as u64);
        tracker.step_durations_ms.verify = Some(verify_total_ms);
        tracker.emit_log(
            on_event,
            if verified_on_disk == total { "ok" } else { "warn" },
            None,
            format!(
                "Verified {}/{} binary .srs files on disk ({} downloaded this run).",
                verified_on_disk,
                total,
                format_bytes_human(tracker.total_bytes),
            ),
        );

        (tracker, statuses)
    }

    /// Attempts multi-mirror download (via active local proxy first, then direct CDN/mirrors).
    pub async fn refresh_rule_set_auto(
        &self,
        tag: &str,
        local_proxy_port: Option<u16>,
    ) -> RuleSetStatus {
        let safe_tag = sanitize_tag(tag);
        let dest = self.dir.join(format!("{}.srs", safe_tag));
        let urls = default_rule_set_urls(&safe_tag);

        if let Some(port) = local_proxy_port {
            if let Ok(client) = build_http_client(Some(port)) {
                for url in &urls {
                    if let Ok(bytes) = fetch_bytes_with_client(&client, url, None).await {
                        if validate_srs_binary(&bytes).is_ok() && write_atomic(&dest, &bytes).is_ok()
                        {
                            return RuleSetStatus {
                                tag: safe_tag,
                                cached_locally: true,
                                bytes: bytes.len() as u64,
                                fallback_mode: false,
                            };
                        }
                    }
                }
            }
        }

        if let Ok(client) = build_http_client(None) {
            for url in &urls {
                if let Ok(bytes) = fetch_bytes_with_client(&client, url, None).await {
                    if validate_srs_binary(&bytes).is_ok() && write_atomic(&dest, &bytes).is_ok() {
                        return RuleSetStatus {
                            tag: safe_tag,
                            cached_locally: true,
                            bytes: bytes.len() as u64,
                            fallback_mode: false,
                        };
                    }
                }
            }
        }

        let existing_len = dest.metadata().map(|m| m.len()).unwrap_or(0);
        RuleSetStatus {
            tag: safe_tag,
            cached_locally: existing_len > 0,
            bytes: existing_len,
            fallback_mode: true,
        }
    }

    /// Attempts dual-channel download (proxy -> direct); on network failure, degrades cleanly
    /// to existing local cache or offline fallback without returning an unrecoverable error.
    pub async fn refresh_rule_set(
        &self,
        tag: &str,
        remote_url: &str,
        local_proxy_port: Option<u16>,
    ) -> RuleSetStatus {
        let safe_tag = sanitize_tag(tag);
        let dest = self.dir.join(format!("{}.srs", safe_tag));

        // Channel 1: Try via local proxy if available.
        if let Some(port) = local_proxy_port {
            if let Ok(client) = build_http_client(Some(port)) {
                if let Ok(bytes) = fetch_bytes_with_client(&client, remote_url, None).await {
                    if validate_srs_binary(&bytes).is_ok() && write_atomic(&dest, &bytes).is_ok() {
                        return RuleSetStatus {
                            tag: safe_tag,
                            cached_locally: true,
                            bytes: bytes.len() as u64,
                            fallback_mode: false,
                        };
                    }
                }
            }
        }

        // Channel 2: Try direct download.
        if let Ok(client) = build_http_client(None) {
            if let Ok(bytes) = fetch_bytes_with_client(&client, remote_url, None).await {
                if validate_srs_binary(&bytes).is_ok() && write_atomic(&dest, &bytes).is_ok() {
                    return RuleSetStatus {
                        tag: safe_tag,
                        cached_locally: true,
                        bytes: bytes.len() as u64,
                        fallback_mode: false,
                    };
                }
            }
        }

        // Channel 3: Graceful degradation to existing cache or built-in offline domain list.
        let existing_len = dest.metadata().map(|m| m.len()).unwrap_or(0);
        RuleSetStatus {
            tag: safe_tag,
            cached_locally: existing_len > 0,
            bytes: existing_len,
            fallback_mode: true,
        }
    }
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

fn build_http_client(proxy_port: Option<u16>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent("Bypax/0.1")
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(20));
    if let Some(port) = proxy_port {
        builder = builder.proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", port))?);
    } else {
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
}

async fn wait_for_cancel(cancel: &AtomicBool) {
    loop {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

async fn fetch_bytes_with_client(
    client: &reqwest::Client,
    url: &str,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    if is_cancelled(cancel) {
        return Err(anyhow!("SYNC_CANCELLED"));
    }

    let request_fut = async {
        let resp = client.get(url).send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("HTTP {}", resp.status()));
        }
        let bytes = resp.bytes().await?.to_vec();
        if bytes.is_empty() {
            return Err(anyhow!("Empty .srs payload"));
        }
        Ok(bytes)
    };

    if let Some(flag) = cancel {
        tokio::select! {
            res = request_fut => res,
            _ = wait_for_cancel(flag) => Err(anyhow!("SYNC_CANCELLED")),
        }
    } else {
        request_fut.await
    }
}

fn read_file_head(path: &Path, len: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; len];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn compact_error_message(raw: &str) -> String {
    let single_line = raw.lines().next().unwrap_or(raw).trim();
    if single_line.len() > 140 {
        format!("{}...", &single_line[..137])
    } else {
        single_line.to_string()
    }
}

fn write_atomic(dest: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("srs.tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, dest)?;
    Ok(())
}

pub fn sanitize_tag(tag: &str) -> String {
    tag.trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '!' | '@' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect()
}
