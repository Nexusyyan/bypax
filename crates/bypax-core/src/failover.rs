use crate::compiler::{
    auto_group_outbound_tag, auto_target_to_tag, chain_outbound_tag, group_outbound_tag,
};
use crate::control::ControlClient;
use crate::model::{GroupProbeInbound, LiveGroupStatus, OutboundGroup, OutboundGroupKind};
use crate::tester::measure_socks_http_rtt;
use futures::future::join_all;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_FALLBACK_INTERVAL_SECS: u64 = 30;
const MIN_INTERVAL_SECS: u64 = 10;
const MAX_INTERVAL_SECS: u64 = 600;
const PROBE_TIMEOUT_MS: u32 = 3500;
const FAILBACK_STREAK_REQUIRED: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverEvent {
    pub group_id: String,
    pub group_name: String,
    pub from_member: String,
    pub to_member: String,
    pub delay_ms: Option<i32>,
    pub is_failback: bool,
}

#[derive(Debug, Default, Clone)]
struct GroupWatchState {
    last_tick: Option<Instant>,
    last_checked_at: Option<i64>,
    unhealthy_members: Vec<String>,
    healthy_streaks: HashMap<String, u8>,
    member_delays: HashMap<String, i32>,
    manual_pin: Option<String>,
}

/// Shared health-probe and priority-failover watchdog for custom `OutboundGroup`s.
/// Runs across both the desktop Tauri app and headless router runtime. When the compiled
/// runtime exposes the internal `group-probe-in` loopback SOCKS5 inbound, probes reuse the
/// exact same `tester::measure_socks_http_rtt` warm keep-alive algorithm as Nodes real-delay
/// testing; otherwise it falls back gracefully to sing-box Clash API delay probes.
#[derive(Debug, Default)]
pub struct FallbackWatchdog {
    states: Mutex<HashMap<String, GroupWatchState>>,
    probe_inbound: Mutex<Option<GroupProbeInbound>>,
    last_probe_profile: Mutex<Option<(String, bool)>>,
}

pub fn parse_interval_secs(raw: Option<&str>, default_secs: u64) -> u64 {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return default_secs.clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS);
    };
    let lower = text.to_ascii_lowercase();
    let parsed = if let Some(num) = lower.strip_suffix("ms") {
        num.trim().parse::<u64>().ok().map(|v| (v / 1000).max(1))
    } else if let Some(num) = lower.strip_suffix('s') {
        num.trim().parse::<u64>().ok()
    } else if let Some(num) = lower.strip_suffix('m') {
        num.trim().parse::<u64>().ok().map(|v| v.saturating_mul(60))
    } else if let Some(num) = lower.strip_suffix('h') {
        num.trim()
            .parse::<u64>()
            .ok()
            .map(|v| v.saturating_mul(3600))
    } else {
        lower.parse::<u64>().ok()
    };
    parsed
        .unwrap_or(default_secs)
        .clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS)
}

pub fn resolve_group_member_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "reject" {
        return None;
    }
    if trimmed == "direct" {
        return Some("direct".to_string());
    }
    if trimmed == "main" {
        return Some("main-exit".to_string());
    }
    if trimmed.starts_with("auto:") {
        return Some(auto_target_to_tag(trimmed));
    }
    if let Some(cid) = trimmed.strip_prefix("chain:") {
        return Some(chain_outbound_tag(cid));
    }
    if let Some(gid) = trimmed.strip_prefix("group:") {
        return Some(group_outbound_tag(gid));
    }
    let clean = trimmed.strip_prefix("node:").unwrap_or(trimmed).trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

pub fn ordered_member_tags(group: &OutboundGroup) -> Vec<String> {
    let base_tag = group_outbound_tag(&group.id);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in &group.members {
        if let Some(tag) = resolve_group_member_tag(raw) {
            if tag == base_tag || tag == "main-exit" {
                continue;
            }
            if seen.insert(tag.clone()) {
                out.push(tag);
            }
        }
    }
    out
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Pure decision helper for unit-testing failover/failback transitions without network I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailoverDecision {
    Stay {
        active: String,
    },
    Switch {
        from: String,
        to: String,
        delay_ms: Option<i32>,
        is_failback: bool,
    },
}

pub fn decide_fallback_transition(
    members: &[String],
    current_idx: usize,
    probes: &HashMap<String, Option<i32>>,
    streaks: &mut HashMap<String, u8>,
    auto_failback: bool,
    manual_pinned: bool,
    immediate: bool,
) -> FailoverDecision {
    if members.is_empty() {
        return FailoverDecision::Stay {
            active: String::new(),
        };
    }
    let idx = current_idx.min(members.len() - 1);
    let current = &members[idx];
    let current_ok = probes.get(current).and_then(|v| *v).is_some();

    // Update healthy streaks for higher-priority candidates whenever probed.
    let required_streak = if immediate {
        1
    } else {
        FAILBACK_STREAK_REQUIRED
    };
    for candidate in &members[..idx] {
        if let Some(result) = probes.get(candidate) {
            if result.is_some() {
                let entry = streaks.entry(candidate.clone()).or_insert(0);
                *entry = entry.saturating_add(1);
            } else {
                streaks.insert(candidate.clone(), 0);
            }
        }
    }

    // 1. If currently on a backup node and auto-failback is allowed, recover to highest-priority
    // member that has passed consecutive health checks.
    if idx > 0 && auto_failback && !manual_pinned {
        for candidate in &members[..idx] {
            if streaks.get(candidate).copied().unwrap_or(0) >= required_streak {
                let delay = probes.get(candidate).and_then(|v| *v);
                return FailoverDecision::Switch {
                    from: current.clone(),
                    to: candidate.clone(),
                    delay_ms: delay,
                    is_failback: true,
                };
            }
        }
    }

    // 2. If active member is healthy, stay on it.
    if current_ok {
        return FailoverDecision::Stay {
            active: current.clone(),
        };
    }

    // 3. Active member failed: pick the highest-priority healthy member in strict list order.
    for (i, candidate) in members.iter().enumerate() {
        if i == idx {
            continue;
        }
        if let Some(Some(delay)) = probes.get(candidate) {
            return FailoverDecision::Switch {
                from: current.clone(),
                to: candidate.clone(),
                delay_ms: Some(*delay),
                is_failback: i < idx,
            };
        }
    }

    FailoverDecision::Stay {
        active: current.clone(),
    }
}

async fn probe_member_with_retry(
    client: &ControlClient,
    probe_ep: Option<&GroupProbeInbound>,
    tag: &str,
    test_url: &str,
    strip_handshake: bool,
    retry_on_fail: bool,
) -> Option<i32> {
    if tag == "direct" {
        return Some(1);
    }
    if let Some(ep) = probe_ep {
        if let Some(auth_user) = ep.tag_users.get(tag) {
            match measure_socks_http_rtt(
                ep.port,
                auth_user,
                &ep.password,
                test_url,
                PROBE_TIMEOUT_MS,
                strip_handshake,
            )
            .await
            {
                Ok(ms) if ms > 0 => return Some(ms),
                _ => {}
            }
            if retry_on_fail {
                tokio::time::sleep(Duration::from_millis(350)).await;
                if let Ok(ms) = measure_socks_http_rtt(
                    ep.port,
                    auth_user,
                    &ep.password,
                    test_url,
                    PROBE_TIMEOUT_MS,
                    strip_handshake,
                )
                .await
                {
                    if ms > 0 {
                        return Some(ms);
                    }
                }
            }
            return None;
        }
    }

    match client.get_proxy_delay(tag, test_url, PROBE_TIMEOUT_MS).await {
        Ok(ms) if ms > 0 => return Some(ms as i32),
        _ => {}
    }
    if retry_on_fail {
        tokio::time::sleep(Duration::from_millis(350)).await;
        if let Ok(ms) = client.get_proxy_delay(tag, test_url, PROBE_TIMEOUT_MS).await {
            if ms > 0 {
                return Some(ms as i32);
            }
        }
    }
    None
}

fn extract_clash_proxy_delay(proxies_map: &Map<String, Value>, tag: &str) -> Option<i32> {
    proxies_map
        .get(tag)
        .and_then(|p| p.get("history"))
        .and_then(|h| h.as_array())
        .and_then(|arr| arr.last())
        .and_then(|item| item.get("delay"))
        .and_then(|d| d.as_i64())
        .filter(|&d| d > 0)
        .map(|d| d as i32)
}

fn resolve_test_url<'a>(group: &'a OutboundGroup, default_url: &'a str) -> &'a str {
    group
        .urltest_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if default_url.trim().is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            default_url.trim()
        })
}

fn resolve_active_lookup_tag<'a>(
    group: &OutboundGroup,
    proxies_map: &'a Map<String, Value>,
) -> Option<&'a str> {
    let tag = group_outbound_tag(&group.id);
    let auto_tag = auto_group_outbound_tag(&group.id);
    let active_member = proxies_map
        .get(&tag)
        .and_then(|p| p.get("now"))
        .and_then(|v| v.as_str())?;
    if active_member == auto_tag {
        proxies_map
            .get(&auto_tag)
            .and_then(|p| p.get("now"))
            .and_then(|v| v.as_str())
            .or(Some(active_member))
    } else {
        Some(active_member)
    }
}

impl FallbackWatchdog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or clears the active internal `group-probe-in` loopback SOCKS5 inbound
    /// matching the currently running `sing-box` config.
    pub fn set_probe_endpoint(&self, endpoint: Option<GroupProbeInbound>) {
        let cleared = endpoint.is_none();
        if let Ok(mut guard) = self.probe_inbound.lock() {
            *guard = endpoint;
        }
        if cleared {
            self.invalidate_probe_cache();
        }
    }

    /// Clears cached member delays and probe schedules so the next watchdog tick re-measures
    /// immediately (for example after toggling `latency_strip_handshake` or changing `latency_test_url`).
    pub fn invalidate_probe_cache(&self) {
        if let Ok(mut guard) = self.states.lock() {
            for st in guard.values_mut() {
                st.member_delays.clear();
                st.last_tick = None;
            }
        }
    }

    fn sync_probe_profile(&self, default_url: &str, strip_handshake: bool) {
        let profile = (default_url.trim().to_string(), strip_handshake);
        let changed = self
            .last_probe_profile
            .lock()
            .map(|mut guard| {
                if guard.as_ref() != Some(&profile) {
                    let had_prev = guard.is_some();
                    *guard = Some(profile);
                    had_prev
                } else {
                    false
                }
            })
            .unwrap_or(false);
        if changed {
            self.invalidate_probe_cache();
        }
    }

    fn current_probe_endpoint(&self) -> Option<GroupProbeInbound> {
        self.probe_inbound.lock().ok().and_then(|g| g.clone())
    }

    /// Records a manual member selection on a group. Selecting the primary member
    /// (or `"auto"`) clears manual pin so priority failback remains active.
    pub fn record_manual_select(
        &self,
        group: &OutboundGroup,
        selected_tag: &str,
    ) {
        let members = ordered_member_tags(group);
        let is_primary = members
            .first()
            .map(|first| first == selected_tag)
            .unwrap_or(true);
        if let Ok(mut guard) = self.states.lock() {
            let entry = guard.entry(group.id.clone()).or_default();
            entry.last_tick = None;
            if is_primary || selected_tag == auto_group_outbound_tag(&group.id) {
                entry.manual_pin = None;
            } else {
                entry.manual_pin = Some(selected_tag.to_string());
            }
        }
    }

    pub fn clear_group(&self, group_id: &str) {
        if let Ok(mut guard) = self.states.lock() {
            guard.remove(group_id);
        }
    }

    pub fn reset_all(&self) {
        if let Ok(mut guard) = self.states.lock() {
            guard.clear();
        }
    }

    pub async fn tick_due_groups(
        &self,
        client: &ControlClient,
        groups: &[OutboundGroup],
        default_url: &str,
        strip_handshake: bool,
    ) -> Vec<FailoverEvent> {
        self.sync_probe_profile(default_url, strip_handshake);
        let active_groups: Vec<&OutboundGroup> = groups
            .iter()
            .filter(|g| !g.members.is_empty())
            .collect();
        if active_groups.is_empty() {
            return Vec::new();
        }

        let proxies_map = client
            .get_proxies()
            .await
            .ok()
            .and_then(|v| v.get("proxies").cloned())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();

        let probe_ep = self.current_probe_endpoint();
        let mut events = Vec::new();
        for group in active_groups {
            let interval_secs =
                parse_interval_secs(group.interval.as_deref(), DEFAULT_FALLBACK_INTERVAL_SECS);
            let is_due = self
                .states
                .lock()
                .ok()
                .and_then(|map| map.get(&group.id).and_then(|st| st.last_tick))
                .map(|last| last.elapsed() >= Duration::from_secs(interval_secs))
                .unwrap_or(true);
            if !is_due {
                continue;
            }
            if group.kind == OutboundGroupKind::Fallback && ordered_member_tags(group).len() > 1 {
                if let Some(ev) = self
                    .evaluate_group_inner(
                        client,
                        probe_ep.as_ref(),
                        group,
                        default_url,
                        strip_handshake,
                        &proxies_map,
                        false,
                    )
                    .await
                {
                    events.push(ev);
                }
            } else {
                self.probe_active_member_only(
                    client,
                    probe_ep.as_ref(),
                    group,
                    default_url,
                    strip_handshake,
                    &proxies_map,
                )
                .await;
            }
        }
        events
    }

    pub async fn probe_group_now(
        &self,
        client: &ControlClient,
        group: &OutboundGroup,
        default_url: &str,
        strip_handshake: bool,
    ) -> Option<FailoverEvent> {
        self.sync_probe_profile(default_url, strip_handshake);
        let proxies_map = client
            .get_proxies()
            .await
            .ok()
            .and_then(|v| v.get("proxies").cloned())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        let probe_ep = self.current_probe_endpoint();

        if group.kind != OutboundGroupKind::Fallback || ordered_member_tags(group).len() <= 1 {
            self.probe_all_members_only(
                client,
                probe_ep.as_ref(),
                group,
                default_url,
                strip_handshake,
                &proxies_map,
            )
            .await;
            return None;
        }

        // Explicit manual probe also clears manual pin so priority order can be restored if healthy.
        if let Ok(mut guard) = self.states.lock() {
            if let Some(st) = guard.get_mut(&group.id) {
                st.manual_pin = None;
            }
        }

        self.evaluate_group_inner(
            client,
            probe_ep.as_ref(),
            group,
            default_url,
            strip_handshake,
            &proxies_map,
            true,
        )
        .await
    }

    async fn probe_all_members_only(
        &self,
        client: &ControlClient,
        probe_ep: Option<&GroupProbeInbound>,
        group: &OutboundGroup,
        default_url: &str,
        strip_handshake: bool,
        proxies_map: &Map<String, Value>,
    ) {
        let base_tag = group_outbound_tag(&group.id);
        if !proxies_map.contains_key(&base_tag) {
            return;
        }
        let members = ordered_member_tags(group);
        if members.is_empty() {
            return;
        }

        let test_url = resolve_test_url(group, default_url);
        let results = join_all(members.iter().map(|tag| async move {
            let delay = probe_member_with_retry(
                client,
                probe_ep,
                tag,
                test_url,
                strip_handshake,
                false,
            )
            .await;
            (tag.clone(), delay)
        }))
        .await;

        if let Ok(mut guard) = self.states.lock() {
            let st = guard.entry(group.id.clone()).or_default();
            st.last_tick = Some(Instant::now());
            st.last_checked_at = Some(unix_now_secs());
            let mut unhealthy = Vec::new();
            for (tag, delay) in results {
                if let Some(ms) = delay {
                    st.member_delays.insert(tag, ms);
                } else {
                    st.member_delays.remove(&tag);
                    unhealthy.push(tag);
                }
            }
            st.unhealthy_members = unhealthy;
        }
    }

    async fn probe_active_member_only(
        &self,
        client: &ControlClient,
        probe_ep: Option<&GroupProbeInbound>,
        group: &OutboundGroup,
        default_url: &str,
        strip_handshake: bool,
        proxies_map: &Map<String, Value>,
    ) {
        let base_tag = group_outbound_tag(&group.id);
        if !proxies_map.contains_key(&base_tag) {
            return;
        }
        let members = ordered_member_tags(group);
        let Some(lookup_tag) = resolve_active_lookup_tag(group, proxies_map)
            .map(str::to_string)
            .or_else(|| members.first().cloned())
        else {
            return;
        };

        let test_url = resolve_test_url(group, default_url);
        let delay = probe_member_with_retry(
            client,
            probe_ep,
            &lookup_tag,
            test_url,
            strip_handshake,
            false,
        )
        .await;

        if let Ok(mut guard) = self.states.lock() {
            let st = guard.entry(group.id.clone()).or_default();
            st.last_tick = Some(Instant::now());
            st.last_checked_at = Some(unix_now_secs());
            if let Some(ms) = delay {
                st.member_delays.insert(lookup_tag.clone(), ms);
                st.unhealthy_members.retain(|m| m != &lookup_tag);
            } else {
                st.member_delays.remove(&lookup_tag);
                if !st.unhealthy_members.contains(&lookup_tag) {
                    st.unhealthy_members.push(lookup_tag);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn evaluate_group_inner(
        &self,
        client: &ControlClient,
        probe_ep: Option<&GroupProbeInbound>,
        group: &OutboundGroup,
        default_url: &str,
        strip_handshake: bool,
        proxies_map: &Map<String, Value>,
        force_immediate: bool,
    ) -> Option<FailoverEvent> {
        let base_tag = group_outbound_tag(&group.id);
        let Some(proxy_obj) = proxies_map.get(&base_tag) else {
            // Group is tree-shaken out of active runtime config (not referenced by any route/main).
            return None;
        };

        let members = ordered_member_tags(group);
        if members.is_empty() {
            return None;
        }

        let current_now = proxy_obj
            .get("now")
            .and_then(|v| v.as_str())
            .unwrap_or(&members[0])
            .to_string();
        let cur_idx = members
            .iter()
            .position(|m| m == &current_now)
            .unwrap_or(0);

        let test_url = resolve_test_url(group, default_url);

        let manual_pinned = self
            .states
            .lock()
            .ok()
            .and_then(|m| m.get(&group.id).and_then(|s| s.manual_pin.clone()))
            .is_some_and(|pin| pin == current_now);

        let mut probes: HashMap<String, Option<i32>> = HashMap::new();

        // Always probe current active member first (with 1 fast retry on failure to avoid transient jitter).
        let cur_tag = members[cur_idx].clone();
        let cur_delay = probe_member_with_retry(
            client,
            probe_ep,
            &cur_tag,
            test_url,
            strip_handshake,
            true,
        )
        .await;
        probes.insert(cur_tag.clone(), cur_delay);

        if force_immediate {
            // Manual probe: concurrently check all remaining members so UI gets full health and
            // latency visibility in a single round-trip rather than serial timeouts.
            let remaining: Vec<String> = members
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != cur_idx)
                .map(|(_, tag)| tag.clone())
                .collect();
            let results = join_all(remaining.iter().map(|candidate| async move {
                let delay = probe_member_with_retry(
                    client,
                    probe_ep,
                    candidate,
                    test_url,
                    strip_handshake,
                    false,
                )
                .await;
                (candidate.clone(), delay)
            }))
            .await;
            for (candidate, delay) in results {
                probes.insert(candidate, delay);
            }
        } else if cur_delay.is_none() {
            // Active member failed: scan all other members in strict priority order until one succeeds.
            for (i, candidate) in members.iter().enumerate() {
                if i == cur_idx {
                    continue;
                }
                let delay = probe_member_with_retry(
                    client,
                    probe_ep,
                    candidate,
                    test_url,
                    strip_handshake,
                    false,
                )
                .await;
                let ok = delay.is_some();
                probes.insert(candidate.clone(), delay);
                if ok {
                    break;
                }
            }
        } else if cur_idx > 0 && group.auto_failback && !manual_pinned {
            // Active backup is healthy; check higher-priority members for recovery.
            for candidate in &members[..cur_idx] {
                let delay = probe_member_with_retry(
                    client,
                    probe_ep,
                    candidate,
                    test_url,
                    strip_handshake,
                    false,
                )
                .await;
                let ok = delay.is_some();
                probes.insert(candidate.clone(), delay);
                if ok {
                    break;
                }
            }
        }

        let (decision, now_ts) = {
            let mut guard = self.states.lock().ok()?;
            let st = guard.entry(group.id.clone()).or_default();
            let now_ts = unix_now_secs();
            st.last_tick = Some(Instant::now());
            st.last_checked_at = Some(now_ts);

            for (tag, res) in &probes {
                if let Some(ms) = res {
                    st.member_delays.insert(tag.clone(), *ms);
                } else {
                    st.member_delays.remove(tag);
                }
            }

            let decision = decide_fallback_transition(
                &members,
                cur_idx,
                &probes,
                &mut st.healthy_streaks,
                group.auto_failback,
                manual_pinned,
                force_immediate,
            );

            // Track unhealthy members observed during this check.
            let mut unhealthy = Vec::new();
            for m in &members {
                match probes.get(m) {
                    Some(None) => unhealthy.push(m.clone()),
                    Some(Some(_)) => {}
                    None => {
                        if st.unhealthy_members.contains(m) {
                            unhealthy.push(m.clone());
                        }
                    }
                }
            }
            st.unhealthy_members = unhealthy;
            if matches!(decision, FailoverDecision::Switch { .. }) {
                // Switching automatically clears stale manual pin on dead node.
                st.manual_pin = None;
            }
            (decision, now_ts)
        };

        let _ = now_ts;
        match decision {
            FailoverDecision::Switch {
                from,
                to,
                delay_ms,
                is_failback,
            } => {
                if client.select_proxy(&base_tag, &to).await.is_ok() {
                    return Some(FailoverEvent {
                        group_id: group.id.clone(),
                        group_name: group.name.clone(),
                        from_member: from,
                        to_member: to,
                        delay_ms,
                        is_failback,
                    });
                }
                None
            }
            FailoverDecision::Stay { .. } => None,
        }
    }

    pub async fn query_live_group_states(
        &self,
        client: Option<&ControlClient>,
        groups: &[OutboundGroup],
        core_running: bool,
    ) -> Vec<LiveGroupStatus> {
        if !core_running {
            return groups
                .iter()
                .map(|g| LiveGroupStatus {
                    group_id: g.id.clone(),
                    outbound_tag: group_outbound_tag(&g.id),
                    active_member: None,
                    auto_winner: None,
                    delay_ms: None,
                    failed_over: false,
                    unhealthy_members: Vec::new(),
                    member_delays: BTreeMap::new(),
                    last_checked_at: None,
                })
                .collect();
        }

        let proxies_map = match client {
            Some(c) => c
                .get_proxies()
                .await
                .ok()
                .and_then(|v| v.get("proxies").cloned())
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            None => Map::new(),
        };

        let state_snapshot: HashMap<String, GroupWatchState> = self
            .states
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        groups
            .iter()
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
                let clash_delay = extract_clash_proxy_delay(&proxies_map, lookup_tag);

                let watch = state_snapshot.get(&g.id);
                let watched_delay = watch.and_then(|st| st.member_delays.get(lookup_tag).copied());
                let delay_ms = watched_delay.or(clash_delay);
                let members = ordered_member_tags(g);
                let mut member_delays = BTreeMap::new();
                for m in &members {
                    let m_delay = watch
                        .and_then(|st| st.member_delays.get(m).copied())
                        .or_else(|| extract_clash_proxy_delay(&proxies_map, m));
                    if let Some(ms) = m_delay {
                        member_delays.insert(m.clone(), ms);
                    }
                }
                let failed_over = g.kind == OutboundGroupKind::Fallback
                    && active_member.as_deref().is_some_and(|cur| {
                        members
                            .first()
                            .is_some_and(|primary| primary != cur && members.iter().any(|m| m == cur))
                    });

                LiveGroupStatus {
                    group_id: g.id.clone(),
                    outbound_tag: tag,
                    active_member,
                    auto_winner,
                    delay_ms,
                    failed_over,
                    unhealthy_members: watch
                        .map(|st| st.unhealthy_members.clone())
                        .unwrap_or_default(),
                    member_delays,
                    last_checked_at: watch.and_then(|st| st.last_checked_at),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_interval_units_and_clamps_bounds() {
        assert_eq!(parse_interval_secs(None, 30), 30);
        assert_eq!(parse_interval_secs(Some("15s"), 30), 15);
        assert_eq!(parse_interval_secs(Some("2m"), 30), 120);
        assert_eq!(parse_interval_secs(Some("3s"), 30), MIN_INTERVAL_SECS);
        assert_eq!(parse_interval_secs(Some("2h"), 30), MAX_INTERVAL_SECS);
    }

    #[test]
    fn fallback_switches_from_dead_udp_nodes_to_first_healthy_tcp_backup() {
        let members = vec![
            "edge-hy2".to_string(),
            "edge-tuic".to_string(),
            "edge-anytls".to_string(),
            "edge-vless".to_string(),
        ];
        let mut probes = HashMap::new();
        probes.insert("edge-hy2".to_string(), None);
        probes.insert("edge-tuic".to_string(), None);
        probes.insert("edge-anytls".to_string(), Some(139));
        let mut streaks = HashMap::new();

        let dec = decide_fallback_transition(
            &members,
            0,
            &probes,
            &mut streaks,
            true,
            false,
            false,
        );
        assert_eq!(
            dec,
            FailoverDecision::Switch {
                from: "edge-hy2".to_string(),
                to: "edge-anytls".to_string(),
                delay_ms: Some(139),
                is_failback: false,
            }
        );
    }

    #[test]
    fn fallback_requires_two_consecutive_healthy_checks_before_failback() {
        let members = vec![
            "edge-hy2".to_string(),
            "edge-tuic".to_string(),
            "edge-anytls".to_string(),
        ];
        let mut probes = HashMap::new();
        probes.insert("edge-hy2".to_string(), Some(144));
        probes.insert("edge-anytls".to_string(), Some(139));
        let mut streaks = HashMap::new();

        // First healthy probe: streak=1, stay on backup to prevent UDP flap.
        let dec1 = decide_fallback_transition(
            &members,
            2,
            &probes,
            &mut streaks,
            true,
            false,
            false,
        );
        assert_eq!(
            dec1,
            FailoverDecision::Stay {
                active: "edge-anytls".to_string()
            }
        );

        // Second consecutive healthy probe: streak=2, failback to #1 HY2 even though AnyTLS is 5ms faster.
        let dec2 = decide_fallback_transition(
            &members,
            2,
            &probes,
            &mut streaks,
            true,
            false,
            false,
        );
        assert_eq!(
            dec2,
            FailoverDecision::Switch {
                from: "edge-anytls".to_string(),
                to: "edge-hy2".to_string(),
                delay_ms: Some(144),
                is_failback: true,
            }
        );
    }

    #[test]
    fn fallback_stays_on_backup_when_auto_failback_disabled() {
        let members = vec!["edge-hy2".to_string(), "edge-anytls".to_string()];
        let mut probes = HashMap::new();
        probes.insert("edge-hy2".to_string(), Some(144));
        probes.insert("edge-anytls".to_string(), Some(139));
        let mut streaks = HashMap::new();
        streaks.insert("edge-hy2".to_string(), 5);

        let dec = decide_fallback_transition(
            &members,
            1,
            &probes,
            &mut streaks,
            false,
            false,
            false,
        );
        assert_eq!(
            dec,
            FailoverDecision::Stay {
                active: "edge-anytls".to_string()
            }
        );
    }

    #[test]
    fn fallback_fails_over_again_when_current_backup_dies() {
        let members = vec![
            "edge-hy2".to_string(),
            "edge-anytls".to_string(),
            "edge-cdn-wss".to_string(),
        ];
        let mut probes = HashMap::new();
        probes.insert("edge-hy2".to_string(), None);
        probes.insert("edge-anytls".to_string(), None);
        probes.insert("edge-cdn-wss".to_string(), Some(309));
        let mut streaks = HashMap::new();

        let dec = decide_fallback_transition(
            &members,
            1,
            &probes,
            &mut streaks,
            false,
            false,
            false,
        );
        assert_eq!(
            dec,
            FailoverDecision::Switch {
                from: "edge-anytls".to_string(),
                to: "edge-cdn-wss".to_string(),
                delay_ms: Some(309),
                is_failback: false,
            }
        );
    }

    #[test]
    fn invalidate_probe_cache_clears_delays_and_ticks_while_keeping_manual_pin() {
        let group = OutboundGroup {
            id: "edge-tw-safe".to_string(),
            name: "TW Edge Failover".to_string(),
            kind: OutboundGroupKind::Fallback,
            members: vec!["n-1".to_string(), "n-2".to_string()],
            default_member: Some("n-1".to_string()),
            machine_id: None,
            lane: None,
            region: Some("TW".to_string()),
            urltest_url: None,
            interval: Some("30s".to_string()),
            tolerance: None,
            auto_failback: true,
            managed_by: None,
        };
        let watchdog = FallbackWatchdog::new();
        watchdog.record_manual_select(&group, "n-2");
        {
            let mut guard = watchdog.states.lock().expect("lock");
            let st = guard.entry(group.id.clone()).or_default();
            st.member_delays.insert("n-2".to_string(), 47);
            st.last_tick = Some(Instant::now());
        }

        watchdog.invalidate_probe_cache();
        {
            let guard = watchdog.states.lock().expect("lock");
            let st = guard.get(&group.id).expect("group state");
            assert!(st.member_delays.is_empty());
            assert!(st.last_tick.is_none());
            assert_eq!(st.manual_pin.as_deref(), Some("n-2"));
        }
    }

    #[tokio::test]
    async fn query_live_group_states_exposes_watched_member_delays() {
        let group = OutboundGroup {
            id: "au-failover".to_string(),
            name: "AU Failover".to_string(),
            kind: OutboundGroupKind::Fallback,
            members: vec!["n-tuic".to_string(), "n-hy2".to_string(), "n-vless".to_string()],
            default_member: Some("n-tuic".to_string()),
            machine_id: None,
            lane: None,
            region: Some("AU".to_string()),
            urltest_url: None,
            interval: Some("30s".to_string()),
            tolerance: None,
            auto_failback: true,
            managed_by: None,
        };
        let watchdog = FallbackWatchdog::new();
        {
            let mut guard = watchdog.states.lock().expect("lock");
            let st = guard.entry(group.id.clone()).or_default();
            st.member_delays.insert("n-tuic".to_string(), 142);
            st.member_delays.insert("n-vless".to_string(), 218);
            st.unhealthy_members.push("n-hy2".to_string());
        }

        let states = watchdog
            .query_live_group_states(None, std::slice::from_ref(&group), true)
            .await;
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].member_delays.get("n-tuic"), Some(&142));
        assert_eq!(states[0].member_delays.get("n-vless"), Some(&218));
        assert!(!states[0].member_delays.contains_key("n-hy2"));
        assert_eq!(states[0].unhealthy_members, vec!["n-hy2".to_string()]);

        let serialized = serde_json::to_value(&states[0]).expect("serialize");
        assert_eq!(serialized["memberDelays"]["n-tuic"], 142);
        assert_eq!(serialized["memberDelays"]["n-vless"], 218);
    }
}
