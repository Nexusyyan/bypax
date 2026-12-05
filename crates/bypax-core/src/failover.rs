use crate::compiler::{
    auto_group_outbound_tag, auto_target_to_tag, chain_outbound_tag, group_outbound_tag,
};
use crate::control::ControlClient;
use crate::model::{LiveGroupStatus, OutboundGroup, OutboundGroupKind};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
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

/// Shared priority-failover watchdog for `OutboundGroupKind::Fallback` groups.
/// Runs across both the desktop Tauri app and headless router runtime using
/// standard sing-box Clash API delay probes and 0ms selector switches.
#[derive(Debug, Default)]
pub struct FallbackWatchdog {
    states: Mutex<HashMap<String, GroupWatchState>>,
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
    tag: &str,
    test_url: &str,
    retry_on_fail: bool,
) -> Option<i32> {
    if tag == "direct" {
        return Some(1);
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

impl FallbackWatchdog {
    pub fn new() -> Self {
        Self::default()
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
    ) -> Vec<FailoverEvent> {
        let fallback_groups: Vec<&OutboundGroup> = groups
            .iter()
            .filter(|g| g.kind == OutboundGroupKind::Fallback && g.members.len() > 1)
            .collect();
        if fallback_groups.is_empty() {
            return Vec::new();
        }

        let proxies_map = client
            .get_proxies()
            .await
            .ok()
            .and_then(|v| v.get("proxies").cloned())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();

        let mut events = Vec::new();
        for group in fallback_groups {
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
            if let Some(ev) = self
                .evaluate_group_inner(client, group, default_url, &proxies_map, false)
                .await
            {
                events.push(ev);
            }
        }
        events
    }

    pub async fn probe_group_now(
        &self,
        client: &ControlClient,
        group: &OutboundGroup,
        default_url: &str,
    ) -> Option<FailoverEvent> {
        let proxies_map = client
            .get_proxies()
            .await
            .ok()
            .and_then(|v| v.get("proxies").cloned())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();

        // Explicit manual probe also clears manual pin so priority order can be restored if healthy.
        if let Ok(mut guard) = self.states.lock() {
            if let Some(st) = guard.get_mut(&group.id) {
                st.manual_pin = None;
            }
        }

        self.evaluate_group_inner(client, group, default_url, &proxies_map, true)
            .await
    }

    async fn evaluate_group_inner(
        &self,
        client: &ControlClient,
        group: &OutboundGroup,
        default_url: &str,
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

        let test_url = group
            .urltest_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(if default_url.trim().is_empty() {
                "https://www.gstatic.com/generate_204"
            } else {
                default_url.trim()
            });

        let manual_pinned = self
            .states
            .lock()
            .ok()
            .and_then(|m| m.get(&group.id).and_then(|s| s.manual_pin.clone()))
            .is_some_and(|pin| pin == current_now);

        let mut probes: HashMap<String, Option<i32>> = HashMap::new();

        // Always probe current active member first (with 1 fast retry on failure to avoid transient jitter).
        let cur_tag = members[cur_idx].clone();
        let cur_delay = probe_member_with_retry(client, &cur_tag, test_url, true).await;
        probes.insert(cur_tag.clone(), cur_delay);

        if cur_delay.is_none() {
            // Active member failed: scan all other members in strict priority order until one succeeds
            // (or all when force_immediate is true so UI gets full health visibility).
            for (i, candidate) in members.iter().enumerate() {
                if i == cur_idx {
                    continue;
                }
                let delay = probe_member_with_retry(client, candidate, test_url, false).await;
                let ok = delay.is_some();
                probes.insert(candidate.clone(), delay);
                if ok && !force_immediate {
                    break;
                }
            }
        } else if cur_idx > 0 && (group.auto_failback || force_immediate) && !manual_pinned {
            // Active backup is healthy; check higher-priority members for recovery.
            for candidate in &members[..cur_idx] {
                let delay = probe_member_with_retry(client, candidate, test_url, false).await;
                let ok = delay.is_some();
                probes.insert(candidate.clone(), delay);
                if ok && !force_immediate {
                    break;
                }
            }
        } else if force_immediate {
            // Manual probe while on primary: probe remaining members so UI can show backup readiness.
            for (i, candidate) in members.iter().enumerate() {
                if i == cur_idx {
                    continue;
                }
                let delay = probe_member_with_retry(client, candidate, test_url, false).await;
                probes.insert(candidate.clone(), delay);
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
                let clash_delay = proxies_map
                    .get(lookup_tag)
                    .and_then(|p| p.get("history"))
                    .and_then(|h| h.as_array())
                    .and_then(|arr| arr.last())
                    .and_then(|item| item.get("delay"))
                    .and_then(|d| d.as_i64())
                    .filter(|&d| d > 0)
                    .map(|d| d as i32);

                let watch = state_snapshot.get(&g.id);
                let delay_ms = clash_delay.or_else(|| {
                    watch.and_then(|st| st.member_delays.get(lookup_tag).copied())
                });
                let members = ordered_member_tags(g);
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
            "oracle-hy2".to_string(),
            "oracle-tuic".to_string(),
            "oracle-anytls".to_string(),
            "oracle-vless".to_string(),
        ];
        let mut probes = HashMap::new();
        probes.insert("oracle-hy2".to_string(), None);
        probes.insert("oracle-tuic".to_string(), None);
        probes.insert("oracle-anytls".to_string(), Some(139));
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
                from: "oracle-hy2".to_string(),
                to: "oracle-anytls".to_string(),
                delay_ms: Some(139),
                is_failback: false,
            }
        );
    }

    #[test]
    fn fallback_requires_two_consecutive_healthy_checks_before_failback() {
        let members = vec![
            "oracle-hy2".to_string(),
            "oracle-tuic".to_string(),
            "oracle-anytls".to_string(),
        ];
        let mut probes = HashMap::new();
        probes.insert("oracle-hy2".to_string(), Some(144));
        probes.insert("oracle-anytls".to_string(), Some(139));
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
                active: "oracle-anytls".to_string()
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
                from: "oracle-anytls".to_string(),
                to: "oracle-hy2".to_string(),
                delay_ms: Some(144),
                is_failback: true,
            }
        );
    }

    #[test]
    fn fallback_stays_on_backup_when_auto_failback_disabled() {
        let members = vec!["oracle-hy2".to_string(), "oracle-anytls".to_string()];
        let mut probes = HashMap::new();
        probes.insert("oracle-hy2".to_string(), Some(144));
        probes.insert("oracle-anytls".to_string(), Some(139));
        let mut streaks = HashMap::new();
        streaks.insert("oracle-hy2".to_string(), 5);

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
                active: "oracle-anytls".to_string()
            }
        );
    }

    #[test]
    fn fallback_fails_over_again_when_current_backup_dies() {
        let members = vec![
            "oracle-hy2".to_string(),
            "oracle-anytls".to_string(),
            "oracle-cf-wss".to_string(),
        ];
        let mut probes = HashMap::new();
        probes.insert("oracle-hy2".to_string(), None);
        probes.insert("oracle-anytls".to_string(), None);
        probes.insert("oracle-cf-wss".to_string(), Some(309));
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
                from: "oracle-anytls".to_string(),
                to: "oracle-cf-wss".to_string(),
                delay_ms: Some(309),
                is_failback: false,
            }
        );
    }
}
