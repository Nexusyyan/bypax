use crate::capture::{FiveTuple, TransportProtocol};
use crate::process::{MockProcessTracker, ProcessInfo, ProcessTracker};
use bypax_core::compiler::{
    build_app_proxy_target_bindings, match_auto_nodes, offline_srs_fallback_domains,
    MESH_AND_LOCAL_DOMAIN_SUFFIXES,
};
use bypax_core::model::{
    AppProxyRule, AppSettings, DomainOverrideAction, NodeIR, ProxyChain, RouteCaseStatus,
    RouteMode, RouteRegressionCase, RouteRegressionCaseResult, RouteRegressionRunReport,
    SimpleRoutingRule,
};
use bypax_core::route_eval::{ip_matches_cidr, is_private_ip, normalize_test_target};
use bypax_core::rule_cache::RuleCache;
use bypax_ipc::{AppProxyRuleWire, AppProxyTargetBinding};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::RwLock;

fn default_test_port() -> u16 {
    443
}

fn default_test_protocol() -> String {
    "tcp".to_string()
}

/// Dry-run input query for GUI Drawer, CLI `ctl`, and MCP `bypax_app_test_rule`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRuleTestQuery {
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub exe_path: Option<String>,
    #[serde(default)]
    pub ancestor_name: Option<String>,
    #[serde(default)]
    pub ancestor_path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default = "default_test_port")]
    pub dst_port: u16,
    #[serde(default = "default_test_protocol")]
    pub protocol: String,
}

/// Structured 3-step dry-run trace aligned with `bypax-ux-spec.md` section 3.5.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRuleTestTrace {
    pub step1_process_match: String,
    pub step2_domain_override: String,
    pub step3_final_exit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_via_ancestor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_domain_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_override_action: Option<String>, // "proxy" | "direct" | "reject"
    pub final_action: String, // "proxy" | "direct" | "reject"
    pub final_target: String, // "follow" | "main" | "auto:US" | "node:..." | "direct" | "reject"
    pub resolved_label: String,
    pub bypassed_to_routing: bool,
}

/// Phase 1 (L4) verdict before SNI/HTTP Host inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L4RouteDecision {
    Direct {
        reason: &'static str,
    },
    /// Rule itself targets `direct` but carries L7 domain overrides -> intercept TCP to sniff SNI/Host.
    InspectDirect {
        rule_id: String,
        rule_name: String,
        matched_ancestor: Option<String>,
    },
    Reject {
        rule_id: String,
        rule_name: String,
        matched_ancestor: Option<String>,
    },
    Proxy {
        rule_id: String,
        rule_name: String,
        target: String,
        auth_user: String,
        matched_ancestor: Option<String>,
    },
}

/// Phase 2 (L7) domain override verdict after TLS SNI or HTTP Host recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L7DomainDecision {
    Direct {
        rule_id: String,
        rule_name: String,
        pattern: String,
    },
    Reject {
        rule_id: String,
        rule_name: String,
        pattern: String,
    },
    Proxy {
        rule_id: String,
        rule_name: String,
        pattern: String,
        target: String,
        auth_user: String,
    },
}

#[derive(Debug, Clone)]
enum DomainPattern {
    Exact(String),
    Suffix(String),
    Glob(String),
}

impl DomainPattern {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(rest) = trimmed.strip_prefix("*.") {
            if !rest.is_empty() && !rest.contains('*') && !rest.contains('?') {
                return Some(Self::Suffix(rest.to_string()));
            }
        }
        if let Some(rest) = trimmed.strip_prefix('.') {
            if !rest.is_empty() && !rest.contains('*') && !rest.contains('?') {
                return Some(Self::Suffix(rest.to_string()));
            }
        }
        if trimmed.contains('*') || trimmed.contains('?') {
            return Some(Self::Glob(trimmed));
        }
        Some(Self::Exact(trimmed))
    }

    fn matches(&self, normalized_host: &str) -> bool {
        match self {
            Self::Exact(d) => normalized_host == d,
            Self::Suffix(suffix) => {
                normalized_host == suffix
                    || (normalized_host.len() > suffix.len()
                        && normalized_host.ends_with(suffix)
                        && normalized_host.as_bytes()[normalized_host.len() - suffix.len() - 1]
                            == b'.')
            }
            Self::Glob(pat) => glob_matches(pat.as_bytes(), normalized_host.as_bytes()),
        }
    }
}

fn glob_matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

struct CompiledDomainOverride {
    raw_pattern: String,
    pattern: DomainPattern,
    action: DomainOverrideAction,
}

struct CompiledAppRule {
    id: String,
    name: String,
    process_names_lower: Vec<String>,
    path_prefixes_norm: Vec<String>,
    path_contains_norm: Vec<String>,
    mac_bundle_paths_norm: Vec<String>,
    include_children: bool,
    dst_cidrs: Vec<IpNet>,
    dst_ports: Vec<u16>,
    protocols: Vec<TransportProtocol>,
    domains: Vec<CompiledDomainOverride>,
    target: String,
    auth_user: String,
    local_action: Option<String>, // Some("direct") | Some("reject") | None (proxy)
}

impl CompiledAppRule {
    fn has_proc_criteria(&self) -> bool {
        !self.process_names_lower.is_empty()
            || !self.path_prefixes_norm.is_empty()
            || !self.path_contains_norm.is_empty()
            || !self.mac_bundle_paths_norm.is_empty()
    }
}

/// Cross-platform two-phase (L4 process tree + L7 SNI/Host override) rule engine.
pub struct RuleEngine {
    bypass_lan: bool,
    exempt_pids: RwLock<HashSet<u32>>,
    exempt_exe_paths: Vec<String>,
    rules: Vec<CompiledAppRule>,
    lan_nets: Vec<IpNet>,
}

impl RuleEngine {
    pub fn from_rules(
        rules: &[AppProxyRule],
        bindings: &[AppProxyTargetBinding],
        bypass_lan: bool,
        exempt_pids: &[u32],
    ) -> anyhow::Result<Self> {
        let binding_map: HashMap<&str, &AppProxyTargetBinding> = bindings
            .iter()
            .map(|b| (b.target.as_str(), b))
            .collect();

        let mut enabled: Vec<&AppProxyRule> = rules.iter().filter(|r| r.enabled).collect();
        enabled.sort_by_key(|r| r.priority);

        let mut compiled = Vec::with_capacity(enabled.len());
        for rule in enabled {
            compiled.push(compile_app_rule(rule, &binding_map)?);
        }

        let mut exempt: HashSet<u32> = exempt_pids.iter().copied().filter(|&p| p != 0).collect();
        exempt.insert(std::process::id());

        let lan_nets = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "fc00::/7",
            "fe80::/10",
        ]
        .iter()
        .map(|s| s.parse::<IpNet>().expect("valid built-in CIDR"))
        .collect();

        Ok(Self {
            bypass_lan,
            exempt_pids: RwLock::new(exempt),
            exempt_exe_paths: Vec::new(),
            rules: compiled,
            lan_nets,
        })
    }

    pub fn from_wire(
        wire_rules: &[AppProxyRuleWire],
        bindings: &[AppProxyTargetBinding],
        bypass_lan: bool,
        exempt_pids: &[u32],
    ) -> anyhow::Result<Self> {
        let domain_rules: Vec<AppProxyRule> =
            wire_rules.iter().cloned().map(AppProxyRule::from).collect();
        Self::from_rules(&domain_rules, bindings, bypass_lan, exempt_pids)
    }

    /// Configures highest-priority executable-path exemptions checked directly against the
    /// originating process executable (`chain.first()`) before evaluating user rules.
    pub fn with_exempt_exe_paths(mut self, paths: Vec<String>) -> Self {
        let mut seen = HashSet::new();
        let mut normalized = Vec::new();
        for raw in paths {
            let norm = normalize_exempt_exe_path(&raw);
            if !norm.is_empty() && seen.insert(norm.clone()) {
                normalized.push(norm);
            }
        }
        self.exempt_exe_paths = normalized;
        self
    }

    pub fn exempt_exe_paths(&self) -> &[String] {
        &self.exempt_exe_paths
    }

    fn is_exempt_exe_path(&self, chain: &[ProcessInfo]) -> bool {
        if self.exempt_exe_paths.is_empty() {
            return false;
        }
        let Some(exe) = chain.first().and_then(|p| p.exe_path.as_deref()) else {
            return false;
        };
        let norm = normalize_exempt_exe_path(exe);
        if norm.is_empty() {
            return false;
        }
        self.exempt_exe_paths.iter().any(|exempt| exempt == &norm)
    }

    pub fn add_exempt_pid(&self, pid: u32) -> bool {
        if pid != 0 {
            if let Ok(mut guard) = self.exempt_pids.write() {
                return guard.insert(pid);
            }
        }
        false
    }

    pub fn exempt_pids_snapshot(&self) -> Vec<u32> {
        self.exempt_pids
            .read()
            .map(|g| {
                let mut v: Vec<u32> = g.iter().copied().collect();
                v.sort_unstable();
                v
            })
            .unwrap_or_default()
    }

    pub fn active_rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Returns the first enabled rule matching a running process (for GUI Process Picker badge).
    pub fn match_process_rule(
        &self,
        pid: u32,
        tracker: &dyn ProcessTracker,
    ) -> Option<(String, String)> {
        let chain = tracker.ancestor_chain(pid);
        if self.is_exempt_exe_path(&chain) {
            return None;
        }
        for rule in &self.rules {
            if !rule.has_proc_criteria() {
                continue;
            }
            if match_process_chain(rule, &chain).is_some() {
                return Some((rule.id.clone(), rule.name.clone()));
            }
        }
        None
    }

    /// Phase 1 (L4) evaluation before SNI/Host sniffing.
    pub fn evaluate_l4(
        &self,
        pid: Option<u32>,
        tuple: &FiveTuple,
        tracker: &dyn ProcessTracker,
    ) -> L4RouteDecision {
        if is_always_direct_ip(tuple.dst_ip) {
            return L4RouteDecision::Direct {
                reason: "loopback_or_special",
            };
        }
        if let Some(p) = pid {
            if let Ok(guard) = self.exempt_pids.read() {
                if guard.contains(&p) {
                    return L4RouteDecision::Direct {
                        reason: "exempt_pid",
                    };
                }
            }
        }
        if self.bypass_lan && self.lan_nets.iter().any(|net| net.contains(&tuple.dst_ip)) {
            return L4RouteDecision::Direct { reason: "lan_cidr" };
        }

        let chain: Vec<ProcessInfo> = match pid {
            Some(p) if p != 0 => tracker.ancestor_chain(p),
            _ => Vec::new(),
        };
        if self.is_exempt_exe_path(&chain) {
            return L4RouteDecision::Direct {
                reason: "exempt_exe_path",
            };
        }

        for rule in &self.rules {
            let Some(matched_ancestor) = rule_matches_l4_and_proc(rule, tuple, &chain) else {
                continue;
            };
            match rule.local_action.as_deref() {
                Some("reject") => {
                    return L4RouteDecision::Reject {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        matched_ancestor,
                    };
                }
                Some("direct") => {
                    return L4RouteDecision::InspectDirect {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        matched_ancestor,
                    };
                }
                _ => {
                    return L4RouteDecision::Proxy {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        target: rule.target.clone(),
                        auth_user: rule.auth_user.clone(),
                        matched_ancestor,
                    };
                }
            }
        }

        L4RouteDecision::Direct {
            reason: "default_direct",
        }
    }

    /// Phase 2 (L7) domain override evaluation after TLS SNI or HTTP Host recovery.
    pub fn evaluate_l7(
        &self,
        pid: Option<u32>,
        tuple: &FiveTuple,
        host: &str,
        tracker: &dyn ProcessTracker,
    ) -> Option<L7DomainDecision> {
        let norm_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm_host.is_empty() {
            return None;
        }
        if !self.rules.iter().any(|r| !r.domains.is_empty()) {
            return None;
        }

        let chain: Vec<ProcessInfo> = match pid {
            Some(p) if p != 0 => tracker.ancestor_chain(p),
            _ => Vec::new(),
        };
        if self.is_exempt_exe_path(&chain) {
            return None;
        }

        for rule in &self.rules {
            if rule_matches_l4_and_proc(rule, tuple, &chain).is_none() {
                continue;
            }
            if let Some(ov) = rule.domains.iter().find(|d| d.pattern.matches(&norm_host)) {
                return Some(match ov.action {
                    DomainOverrideAction::Reject => L7DomainDecision::Reject {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        pattern: ov.raw_pattern.clone(),
                    },
                    DomainOverrideAction::Direct => L7DomainDecision::Direct {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        pattern: ov.raw_pattern.clone(),
                    },
                    DomainOverrideAction::Proxy => {
                        let (target, auth_user) = if rule.local_action.is_some() {
                            ("follow".to_string(), "bx_follow".to_string())
                        } else {
                            (rule.target.clone(), rule.auth_user.clone())
                        };
                        L7DomainDecision::Proxy {
                            rule_id: rule.id.clone(),
                            rule_name: rule.name.clone(),
                            pattern: ov.raw_pattern.clone(),
                            target,
                            auth_user,
                        }
                    }
                });
            }
            // First matching process rule owns its flow; stop scanning lower-priority rules.
            break;
        }
        None
    }

    /// Returns true if the matching rule for this flow defines any domain-reject override,
    /// signalling that encrypted QUIC (`UDP/443`) should be dropped to trigger TCP SNI fallback.
    pub fn has_domain_block_rules_for_flow(
        &self,
        pid: Option<u32>,
        tuple: &FiveTuple,
        tracker: &dyn ProcessTracker,
    ) -> bool {
        let chain: Vec<ProcessInfo> = match pid {
            Some(p) if p != 0 => tracker.ancestor_chain(p),
            _ => Vec::new(),
        };
        if self.is_exempt_exe_path(&chain) {
            return false;
        }
        for rule in &self.rules {
            if rule_matches_proc_and_target(rule, tuple, &chain).is_some() {
                return rule
                    .domains
                    .iter()
                    .any(|d| d.action == DomainOverrideAction::Reject);
            }
        }
        false
    }

    /// Runs a deterministic 3-step dry-run trace for GUI Drawer, CLI, and MCP tools.
    pub fn dry_run_trace(
        rules: &[AppProxyRule],
        query: &AppRuleTestQuery,
        nodes: &[NodeIR],
        chains: &[ProxyChain],
        main_node_id: Option<&str>,
        bypass_lan: bool,
    ) -> AppRuleTestTrace {
        let bindings = build_app_proxy_target_bindings(rules, nodes, chains);
        let engine = match Self::from_rules(rules, &bindings, bypass_lan, &[]) {
            Ok(e) => e,
            Err(err) => {
                return AppRuleTestTrace {
                    step1_process_match: format!("Rule compilation error: {err}"),
                    step2_domain_override: "None".to_string(),
                    step3_final_exit: "Direct".to_string(),
                    matched_rule_id: None,
                    matched_rule_name: None,
                    matched_via_ancestor: None,
                    matched_domain_pattern: None,
                    domain_override_action: None,
                    final_action: "direct".to_string(),
                    final_target: "direct".to_string(),
                    resolved_label: "Direct".to_string(),
                    bypassed_to_routing: true,
                };
            }
        };

        let protocol = match query.protocol.trim().to_ascii_lowercase().as_str() {
            "udp" | "quic" => TransportProtocol::Udp,
            _ => TransportProtocol::Tcp,
        };
        let dst_ip = query
            .dst_ip
            .as_deref()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78)));
        let tuple = FiveTuple {
            protocol,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            src_port: 55000,
            dst_ip,
            dst_port: query.dst_port,
        };

        let mut procs = Vec::new();
        let mut parent_pid = 4u32;
        if let Some(anc_name) = query
            .ancestor_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parent_pid = 41000;
            procs.push(ProcessInfo {
                pid: parent_pid,
                parent_pid: 4,
                name: anc_name.to_string(),
                exe_path: query
                    .ancestor_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            });
        }

        let proc_name = query
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                query
                    .exe_path
                    .as_deref()
                    .and_then(|p| p.rsplit(['\\', '/']).next())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });

        let pid = if let Some(name) = proc_name {
            procs.push(ProcessInfo {
                pid: 42424,
                parent_pid,
                name,
                exe_path: query
                    .exe_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            });
            Some(42424)
        } else {
            None
        };

        let tracker = MockProcessTracker::with_processes(procs);
        let p1 = engine.evaluate_l4(pid, &tuple, &tracker);

        let (
            step1,
            mut matched_rule_id,
            mut matched_rule_name,
            matched_via_ancestor,
            mut final_action,
            mut final_target,
            mut bypassed_to_routing,
        ) = match p1 {
            L4RouteDecision::Direct { reason } => (
                format!("No App Proxy rule matched ({reason})"),
                None,
                None,
                None,
                "direct".to_string(),
                "direct".to_string(),
                true,
            ),
            L4RouteDecision::InspectDirect {
                rule_id,
                rule_name,
                matched_ancestor,
            } => {
                let via = matched_ancestor
                    .as_deref()
                    .map(|a| format!(" (via ancestor {a})"))
                    .unwrap_or_default();
                (
                    format!("Matched rule {rule_name}{via} -> inspect SNI/Host"),
                    Some(rule_id),
                    Some(rule_name),
                    matched_ancestor,
                    "direct".to_string(),
                    "direct".to_string(),
                    false,
                )
            }
            L4RouteDecision::Reject {
                rule_id,
                rule_name,
                matched_ancestor,
            } => {
                let via = matched_ancestor
                    .as_deref()
                    .map(|a| format!(" (via ancestor {a})"))
                    .unwrap_or_default();
                (
                    format!("Matched rule {rule_name}{via}"),
                    Some(rule_id),
                    Some(rule_name),
                    matched_ancestor,
                    "reject".to_string(),
                    "reject".to_string(),
                    false,
                )
            }
            L4RouteDecision::Proxy {
                rule_id,
                rule_name,
                target,
                matched_ancestor,
                ..
            } => {
                let via = matched_ancestor
                    .as_deref()
                    .map(|a| format!(" (via ancestor {a})"))
                    .unwrap_or_default();
                (
                    format!("Matched rule {rule_name}{via}"),
                    Some(rule_id),
                    Some(rule_name),
                    matched_ancestor,
                    "proxy".to_string(),
                    target,
                    false,
                )
            }
        };

        let mut step2 = "No domain override matched".to_string();
        let mut matched_domain_pattern: Option<String> = None;
        let mut domain_override_action: Option<String> = None;
        if !bypassed_to_routing {
            if let Some(host) = query
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let norm_host = normalize_host_input(host);
                if let Some(d2) = engine.evaluate_l7(pid, &tuple, &norm_host, &tracker) {
                    match d2 {
                        L7DomainDecision::Reject {
                            rule_id,
                            rule_name,
                            pattern,
                        } => {
                            step2 = format!("{norm_host} matched override {pattern} -> Reject");
                            matched_domain_pattern = Some(pattern);
                            domain_override_action = Some("reject".to_string());
                            matched_rule_id = Some(rule_id);
                            matched_rule_name = Some(rule_name);
                            final_action = "reject".to_string();
                            final_target = "reject".to_string();
                        }
                        L7DomainDecision::Direct {
                            rule_id,
                            rule_name,
                            pattern,
                        } => {
                            step2 = format!("{norm_host} matched override {pattern} -> Direct");
                            matched_domain_pattern = Some(pattern);
                            domain_override_action = Some("direct".to_string());
                            matched_rule_id = Some(rule_id);
                            matched_rule_name = Some(rule_name);
                            final_action = "direct".to_string();
                            final_target = "direct".to_string();
                        }
                        L7DomainDecision::Proxy {
                            rule_id,
                            rule_name,
                            pattern,
                            target,
                            ..
                        } => {
                            step2 = format!("{norm_host} matched override {pattern} -> Proxy");
                            matched_domain_pattern = Some(pattern);
                            domain_override_action = Some("proxy".to_string());
                            matched_rule_id = Some(rule_id);
                            matched_rule_name = Some(rule_name);
                            final_action = "proxy".to_string();
                            final_target = target;
                            bypassed_to_routing = false;
                        }
                    }
                }
            }
        }

        let resolved_label = describe_target(&final_target, nodes, chains, main_node_id);
        let step3 = if bypassed_to_routing {
            "Bypasses App Proxy (handled by Routing or Direct)".to_string()
        } else {
            resolved_label.clone()
        };

        AppRuleTestTrace {
            step1_process_match: step1,
            step2_domain_override: step2,
            step3_final_exit: step3,
            matched_rule_id,
            matched_rule_name,
            matched_via_ancestor,
            matched_domain_pattern,
            domain_override_action,
            final_action,
            final_target,
            resolved_label,
            bypassed_to_routing,
        }
    }
}

fn normalize_host_input(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(idx) = trimmed.find("://") {
        let rest = &trimmed[idx + 3..];
        let before_slash = rest.split('/').next().unwrap_or(rest);
        let host = before_slash.split(':').next().unwrap_or(before_slash);
        return host.trim_end_matches('.').to_ascii_lowercase();
    }
    let before_slash = trimmed.split('/').next().unwrap_or(trimmed);
    let host = before_slash.split(':').next().unwrap_or(before_slash);
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn describe_target(
    target: &str,
    nodes: &[NodeIR],
    chains: &[ProxyChain],
    main_node_id: Option<&str>,
) -> String {
    let main_label = main_node_id
        .and_then(|id| {
            if let Some(cid) = id.strip_prefix("chain:") {
                chains
                    .iter()
                    .find(|c| c.id == cid)
                    .map(|c| format!("Chain: {}", c.name))
            } else {
                nodes.iter().find(|n| n.id == id).map(|n| n.remark.clone())
            }
        })
        .or_else(|| nodes.first().map(|n| n.remark.clone()));

    match target {
        "direct" => "Direct".to_string(),
        "reject" => "Reject".to_string(),
        "follow" => match main_label {
            Some(name) => format!("Follow Routing (Main Exit: {name})"),
            None => "Follow Routing".to_string(),
        },
        "main" => match main_label {
            Some(name) => format!("Main Exit: {name}"),
            None => "Main Exit".to_string(),
        },
        t if t.starts_with("auto:") => {
            let matched = match_auto_nodes(t, nodes);
            let region = t.strip_prefix("auto:").unwrap_or("ALL");
            format!("Auto Region {} ({} nodes)", region, matched.len())
        }
        t if t.starts_with("group:") => {
            let gid = t.strip_prefix("group:").unwrap_or_default();
            format!("Group: {}", gid)
        }
        t if t.starts_with("chain:") => {
            let cid = t.strip_prefix("chain:").unwrap_or("");
            if let Some(chain) = chains.iter().find(|c| c.id == cid) {
                format!("Chain: {} ({} hops)", chain.name, chain.hops.len())
            } else {
                "Follow Routing (chain missing fallback)".to_string()
            }
        }
        other => {
            let clean = other.strip_prefix("node:").unwrap_or(other);
            if let Some(n) = nodes.iter().find(|n| n.id == clean) {
                format!("Node: {}", n.remark)
            } else {
                "Follow Routing (node missing fallback)".to_string()
            }
        }
    }
}

fn compile_app_rule(
    rule: &AppProxyRule,
    binding_map: &HashMap<&str, &AppProxyTargetBinding>,
) -> anyhow::Result<CompiledAppRule> {
    let mut dst_cidrs = Vec::with_capacity(rule.dst_cidrs.len());
    for cidr in &rule.dst_cidrs {
        let trimmed = cidr.trim();
        if !trimmed.is_empty() {
            dst_cidrs.push(trimmed.parse::<IpNet>()?);
        }
    }

    let mut protocols = Vec::with_capacity(rule.protocols.len());
    for p in &rule.protocols {
        match p.trim().to_ascii_lowercase().as_str() {
            "tcp" => protocols.push(TransportProtocol::Tcp),
            "udp" | "quic" => protocols.push(TransportProtocol::Udp),
            "" => {}
            other => anyhow::bail!("unsupported protocol '{other}' in rule '{}'", rule.name),
        }
    }

    let domains = rule
        .domains
        .iter()
        .filter_map(|d| {
            DomainPattern::parse(&d.pattern).map(|pattern| CompiledDomainOverride {
                raw_pattern: d.pattern.trim().to_string(),
                pattern,
                action: d.action,
            })
        })
        .collect();

    let target = if rule.target.trim().is_empty() {
        "follow".to_string()
    } else {
        rule.target.trim().to_string()
    };

    let (auth_user, local_action) = match target.as_str() {
        "direct" => (String::new(), Some("direct".to_string())),
        "reject" => (String::new(), Some("reject".to_string())),
        other => {
            if let Some(binding) = binding_map.get(other) {
                (binding.auth_user.clone(), binding.local_action.clone())
            } else if other == "main" {
                ("bx_main".to_string(), None)
            } else {
                ("bx_follow".to_string(), None)
            }
        }
    };

    Ok(CompiledAppRule {
        id: rule.id.clone(),
        name: rule.name.clone(),
        process_names_lower: rule
            .process_names
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
        path_prefixes_norm: rule
            .path_prefixes
            .iter()
            .map(|s| normalize_path(s))
            .filter(|s| !s.is_empty())
            .collect(),
        path_contains_norm: rule
            .path_contains
            .iter()
            .map(|s| normalize_path(s))
            .filter(|s| !s.is_empty())
            .collect(),
        mac_bundle_paths_norm: rule
            .mac_bundle_paths
            .iter()
            .map(|s| normalize_path(s))
            .filter(|s| !s.is_empty())
            .collect(),
        include_children: rule.include_children,
        dst_cidrs,
        dst_ports: rule.dst_ports.clone(),
        protocols,
        domains,
        target,
        auth_user,
        local_action,
    })
}

/// Normalizes both `/` and `\` path separators to lowercase forward slashes so rules match
/// identically regardless of which slash style the user or preset supplied.
pub fn normalize_path(p: &str) -> String {
    p.trim().replace('\\', "/").to_ascii_lowercase()
}

/// Normalizes an executable path for exact anti-loop exemption matching.
/// On Windows, normalizes path separators, strips verbatim `\\?\` prefixes, and lowercases
/// via `normalize_path`. On Unix, trims and normalizes slashes while preserving case.
fn normalize_exempt_exe_path(p: &str) -> String {
    let trimmed = p.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    #[cfg(windows)]
    {
        let mut norm = normalize_path(trimmed);
        if let Some(unc) = norm.strip_prefix("//?/unc/") {
            norm = format!("//{unc}");
        } else if let Some(rest) = norm.strip_prefix("//?/") {
            norm = rest.to_string();
        }
        norm
    }
    #[cfg(not(windows))]
    {
        trimmed.replace('\\', "/")
    }
}

fn is_always_direct_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

/// Returns `Some(matched_ancestor_name_if_not_self)` when the rule matches, or `None`.
fn rule_matches_l4_and_proc(
    rule: &CompiledAppRule,
    tuple: &FiveTuple,
    chain: &[ProcessInfo],
) -> Option<Option<String>> {
    if !rule.protocols.is_empty() && !rule.protocols.contains(&tuple.protocol) {
        return None;
    }
    rule_matches_proc_and_target(rule, tuple, chain)
}

fn rule_matches_proc_and_target(
    rule: &CompiledAppRule,
    tuple: &FiveTuple,
    chain: &[ProcessInfo],
) -> Option<Option<String>> {
    if !rule.dst_ports.is_empty() && !rule.dst_ports.contains(&tuple.dst_port) {
        return None;
    }
    if !rule.dst_cidrs.is_empty() && !rule.dst_cidrs.iter().any(|net| net.contains(&tuple.dst_ip)) {
        return None;
    }
    if !rule.has_proc_criteria() {
        return Some(None);
    }
    match_process_chain(rule, chain)
}

fn match_process_chain(rule: &CompiledAppRule, chain: &[ProcessInfo]) -> Option<Option<String>> {
    if chain.is_empty() {
        return None;
    }
    let candidates: &[ProcessInfo] = if rule.include_children {
        chain
    } else {
        &chain[..1]
    };
    for (idx, proc_info) in candidates.iter().enumerate() {
        let name_lower = proc_info.name.to_ascii_lowercase();
        let mut hit = rule.process_names_lower.iter().any(|n| n == &name_lower);
        if !hit {
            if let Some(ref exe) = proc_info.exe_path {
                let norm = normalize_path(exe);
                if rule.path_prefixes_norm.iter().any(|pref| norm.starts_with(pref))
                    || rule.path_contains_norm.iter().any(|sub| norm.contains(sub))
                    || rule.mac_bundle_paths_norm.iter().any(|b| {
                        let trimmed = b.trim_end_matches('/');
                        norm == trimmed || norm.starts_with(&format!("{trimmed}/"))
                    })
                {
                    hit = true;
                }
            }
        }
        if hit {
            let ancestor = if idx > 0 {
                Some(proc_info.name.clone())
            } else {
                None
            };
            return Some(ancestor);
        }
    }
    None
}

/// Offline evaluation inputs for saved route regression cases (100% offline, zero network I/O).
pub struct RouteRegressionEvalContext<'a> {
    pub app_rules: &'a [AppProxyRule],
    pub routing_rules: &'a [SimpleRoutingRule],
    pub settings: &'a AppSettings,
    pub nodes: &'a [NodeIR],
    pub chains: &'a [ProxyChain],
    pub rule_cache: Option<&'a RuleCache>,
    pub sing_box_path: Option<&'a Path>,
}

fn canonical_target_key(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "direct" => "direct".to_string(),
        "reject" => "reject".to_string(),
        "main" => "main".to_string(),
        "follow" => "follow".to_string(),
        _ => {
            if let Some(rest) = trimmed.strip_prefix("auto:") {
                format!("auto:{}", rest.trim().to_ascii_uppercase())
            } else if let Some(rest) = trimmed.strip_prefix("AUTO:") {
                format!("auto:{}", rest.trim().to_ascii_uppercase())
            } else if let Some(rest) = trimmed.strip_prefix("group:") {
                format!("group:{}", rest.trim())
            } else if let Some(rest) = trimmed.strip_prefix("chain:") {
                format!("chain:{}", rest.trim())
            } else if let Some(rest) = trimmed.strip_prefix("node:") {
                format!("node:{}", rest.trim())
            } else {
                format!("node:{}", trimmed)
            }
        }
    }
}

fn targets_match(expected: &str, actual: &str) -> bool {
    canonical_target_key(expected) == canonical_target_key(actual)
}

fn domain_matches_suffix_local(host: &str, suffix: &str) -> bool {
    let clean = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    host == clean || host.ends_with(&format!(".{clean}"))
}

struct RegressionOutcomeDraft {
    status: RouteCaseStatus,
    actual_target: Option<String>,
    actual_label: String,
    matched_layer: String,
    matched_rule_id: Option<String>,
    matched_rule_name: Option<String>,
    matched_by: String,
    unknown_reason: Option<String>,
    trace_steps: Vec<String>,
}

fn finalize_regression_result(
    case: &RouteRegressionCase,
    ctx: &RouteRegressionEvalContext<'_>,
    draft: RegressionOutcomeDraft,
) -> RouteRegressionCaseResult {
    let expected_label = describe_target(
        &case.expected_target,
        ctx.nodes,
        ctx.chains,
        ctx.settings.main_node_id.as_deref(),
    );
    let changed = match case.last_status {
        Some(prev_status) => {
            prev_status != draft.status
                || case.last_actual_target != draft.actual_target
                || case.last_matched_rule_id != draft.matched_rule_id
        }
        None => false,
    };
    RouteRegressionCaseResult {
        case_id: case.id.clone(),
        case_name: case.name.clone(),
        status: draft.status,
        changed,
        previous_status: case.last_status,
        previous_actual_target: case.last_actual_target.clone(),
        previous_matched_rule_name: case.last_matched_rule_name.clone(),
        expected_target: case.expected_target.clone(),
        expected_label,
        actual_target: draft.actual_target,
        actual_label: draft.actual_label,
        matched_layer: draft.matched_layer,
        matched_rule_id: draft.matched_rule_id,
        matched_rule_name: draft.matched_rule_name,
        matched_by: draft.matched_by,
        unknown_reason: draft.unknown_reason,
        trace_steps: draft.trace_steps,
    }
}

/// Evaluates a single saved route regression case 100% offline, reusing `RuleEngine`
/// (`dry_run_trace`) for App Proxy rules and deterministic routing rules evaluation,
/// while reporting `RouteCaseStatus::Unknown` whenever a candidate rule depends on
/// runtime-only information (live DNS for CIDR/GeoIP, runtime exe path, or TLS SNI).
pub fn evaluate_route_regression_case(
    case: &RouteRegressionCase,
    ctx: &RouteRegressionEvalContext<'_>,
) -> RouteRegressionCaseResult {
    let normalized_host = normalize_test_target(&case.target_host);
    let parsed_ip = normalized_host.parse::<IpAddr>().ok();
    let is_ip = parsed_ip.is_some();
    let is_private = parsed_ip.map(is_private_ip).unwrap_or(false);
    let protocol = match case.protocol.trim().to_ascii_lowercase().as_str() {
        "udp" | "quic" => TransportProtocol::Udp,
        _ => TransportProtocol::Tcp,
    };
    let port = if case.target_port == 0 {
        443
    } else {
        case.target_port
    };

    let mut trace_steps: Vec<String> = Vec::new();
    let main_id = ctx.settings.main_node_id.as_deref();

    // 1. Evaluate App Proxy rules first (if not already bypassed by private IP + bypass_lan).
    let lan_bypassed_at_app_layer = parsed_ip
        .map(|ip| is_always_direct_ip(ip) || (ctx.settings.app_proxy_bypass_lan && is_private_ip(ip)))
        .unwrap_or(false);

    if !lan_bypassed_at_app_layer && ctx.app_rules.iter().any(|r| r.enabled) {
        let bindings = build_app_proxy_target_bindings(ctx.app_rules, ctx.nodes, ctx.chains);
        if let Ok(engine) =
            RuleEngine::from_rules(ctx.app_rules, &bindings, ctx.settings.app_proxy_bypass_lan, &[])
        {
            let mut procs = Vec::new();
            let mut parent_pid = 4u32;
            if let Some(anc) = case
                .ancestor_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                parent_pid = 41000;
                procs.push(ProcessInfo {
                    pid: parent_pid,
                    parent_pid: 4,
                    name: anc.to_string(),
                    exe_path: None,
                });
            }
            let resolved_proc_name = case
                .process_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    case.exe_path
                        .as_deref()
                        .and_then(|p| p.rsplit(['\\', '/']).next())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                });
            let pid = if let Some(ref pname) = resolved_proc_name {
                procs.push(ProcessInfo {
                    pid: 42424,
                    parent_pid,
                    name: pname.clone(),
                    exe_path: case
                        .exe_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                });
                Some(42424)
            } else {
                None
            };
            let tracker = MockProcessTracker::with_processes(procs);
            let chain = pid
                .map(|p| tracker.ancestor_chain(p))
                .unwrap_or_default();
            let has_exe_path = case
                .exe_path
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());

            // Pre-scan compiled App Proxy rules in priority order to surface runtime-only
            // Unknown conditions before falling back or using placeholder IPs.
            let mut matched_direct_app_rule: Option<(String, String, Option<String>)> = None;
            let mut matched_app_rule_for_trace = false;
            for rule in &engine.rules {
                if !rule.protocols.is_empty() && !rule.protocols.contains(&protocol) {
                    continue;
                }
                if !rule.dst_ports.is_empty() && !rule.dst_ports.contains(&port) {
                    continue;
                }
                let matched_ancestor = if rule.has_proc_criteria() {
                    if let Some(anc) = match_process_chain(rule, &chain) {
                        anc
                    } else {
                        let path_only_rule = rule.process_names_lower.is_empty()
                            && (!rule.path_prefixes_norm.is_empty()
                                || !rule.path_contains_norm.is_empty()
                                || !rule.mac_bundle_paths_norm.is_empty());
                        if path_only_rule && resolved_proc_name.is_some() && !has_exe_path {
                            let reason = format!(
                                "App rule '{}' matches by executable or bundle path, which requires runtime process path information",
                                rule.name
                            );
                            trace_steps.push(reason.clone());
                            return finalize_regression_result(
                                case,
                                ctx,
                                RegressionOutcomeDraft {
                                    status: RouteCaseStatus::Unknown,
                                    actual_target: None,
                                    actual_label: "Unknown".to_string(),
                                    matched_layer: "app_proxy".to_string(),
                                    matched_rule_id: Some(rule.id.clone()),
                                    matched_rule_name: Some(rule.name.clone()),
                                    matched_by: "runtime_exe_path_required".to_string(),
                                    unknown_reason: Some(reason),
                                    trace_steps,
                                },
                            );
                        }
                        continue;
                    }
                } else {
                    None
                };

                // Process, port, and protocol matched: check dst_cidrs next.
                if !rule.dst_cidrs.is_empty() {
                    let Some(ip) = parsed_ip else {
                        let reason = format!(
                            "App rule '{}' filters by destination CIDR, which requires runtime DNS resolution for '{}'",
                            rule.name, normalized_host
                        );
                        trace_steps.push(reason.clone());
                        return finalize_regression_result(
                            case,
                            ctx,
                            RegressionOutcomeDraft {
                                status: RouteCaseStatus::Unknown,
                                actual_target: None,
                                actual_label: "Unknown".to_string(),
                                matched_layer: "app_proxy".to_string(),
                                matched_rule_id: Some(rule.id.clone()),
                                matched_rule_name: Some(rule.name.clone()),
                                matched_by: "runtime_dns_for_app_cidr".to_string(),
                                unknown_reason: Some(reason),
                                trace_steps,
                            },
                        );
                    };
                    if !rule.dst_cidrs.iter().any(|net| net.contains(&ip)) {
                        continue;
                    }
                }

                // Rule definitely matched at L4. Check if L7 domain overrides need runtime SNI.
                if !rule.domains.is_empty() && is_ip && protocol == TransportProtocol::Tcp {
                    let reason = format!(
                        "App rule '{}' defines L7 domain overrides that require runtime TLS SNI / HTTP Host for raw IP '{}'",
                        rule.name, normalized_host
                    );
                    trace_steps.push(reason.clone());
                    return finalize_regression_result(
                        case,
                        ctx,
                        RegressionOutcomeDraft {
                            status: RouteCaseStatus::Unknown,
                            actual_target: None,
                            actual_label: "Unknown".to_string(),
                            matched_layer: "app_proxy".to_string(),
                            matched_rule_id: Some(rule.id.clone()),
                            matched_rule_name: Some(rule.name.clone()),
                            matched_by: "runtime_sni_required".to_string(),
                            unknown_reason: Some(reason),
                            trace_steps,
                        },
                    );
                }

                if rule.local_action.as_deref() == Some("direct") && rule.domains.is_empty() {
                    matched_direct_app_rule =
                        Some((rule.id.clone(), rule.name.clone(), matched_ancestor));
                } else {
                    matched_app_rule_for_trace = true;
                }
                break;
            }

            if let Some((rule_id, rule_name, matched_ancestor)) = matched_direct_app_rule {
                let via = matched_ancestor
                    .as_deref()
                    .map(|a| format!(" (via ancestor {a})"))
                    .unwrap_or_default();
                trace_steps.push(format!("App Proxy: matched rule {rule_name}{via} -> Direct"));
                let status = if targets_match(&case.expected_target, "direct") {
                    RouteCaseStatus::Pass
                } else {
                    RouteCaseStatus::Fail
                };
                return finalize_regression_result(
                    case,
                    ctx,
                    RegressionOutcomeDraft {
                        status,
                        actual_target: Some("direct".to_string()),
                        actual_label: describe_target("direct", ctx.nodes, ctx.chains, main_id),
                        matched_layer: "app_proxy".to_string(),
                        matched_rule_id: Some(rule_id),
                        matched_rule_name: Some(rule_name),
                        matched_by: "app_rule:direct".to_string(),
                        unknown_reason: None,
                        trace_steps,
                    },
                );
            }

            if matched_app_rule_for_trace {
                let query = AppRuleTestQuery {
                    process_name: case.process_name.clone(),
                    exe_path: case.exe_path.clone(),
                    ancestor_name: case.ancestor_name.clone(),
                    ancestor_path: None,
                    host: if is_ip { None } else { Some(normalized_host.clone()) },
                    dst_ip: parsed_ip.map(|ip| ip.to_string()),
                    dst_port: port,
                    protocol: case.protocol.clone(),
                };
                let trace = RuleEngine::dry_run_trace(
                    ctx.app_rules,
                    &query,
                    ctx.nodes,
                    ctx.chains,
                    main_id,
                    ctx.settings.app_proxy_bypass_lan,
                );
                trace_steps.push(trace.step1_process_match.clone());
                if trace.matched_domain_pattern.is_some() {
                    trace_steps.push(trace.step2_domain_override.clone());
                }

                if !trace.bypassed_to_routing {
                    let delegates_to_routing = trace.final_target == "follow"
                        && !targets_match(&case.expected_target, "follow");
                    if !delegates_to_routing {
                        trace_steps.push(format!("Final exit: {}", trace.resolved_label));
                        let matched_by = if let Some(ref pat) = trace.matched_domain_pattern {
                            format!(
                                "app_domain_override:{pat}:{}",
                                trace.domain_override_action.as_deref().unwrap_or("proxy")
                            )
                        } else if let Some(ref anc) = trace.matched_via_ancestor {
                            format!("app_rule_ancestor:{anc}")
                        } else {
                            "app_rule".to_string()
                        };
                        let status = if targets_match(&case.expected_target, &trace.final_target) {
                            RouteCaseStatus::Pass
                        } else {
                            RouteCaseStatus::Fail
                        };
                        return finalize_regression_result(
                            case,
                            ctx,
                            RegressionOutcomeDraft {
                                status,
                                actual_target: Some(trace.final_target),
                                actual_label: trace.resolved_label,
                                matched_layer: "app_proxy".to_string(),
                                matched_rule_id: trace.matched_rule_id,
                                matched_rule_name: trace.matched_rule_name,
                                matched_by,
                                unknown_reason: None,
                                trace_steps,
                            },
                        );
                    }
                    trace_steps.push(
                        "App Proxy rule delegates to Routing rules (Follow Routing)".to_string(),
                    );
                }
            }
        }
    }

    // 2. Private / LAN IP and internal domain suffixes always go direct.
    if is_private {
        let matched_by = match parsed_ip {
            Some(IpAddr::V4(v4))
                if v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]) =>
            {
                "ip_cidr:100.64.0.0/10".to_string()
            }
            _ => "ip_is_private".to_string(),
        };
        trace_steps.push(format!("Built-in LAN bypass ({matched_by}) -> Direct"));
        let status = if targets_match(&case.expected_target, "direct") {
            RouteCaseStatus::Pass
        } else {
            RouteCaseStatus::Fail
        };
        return finalize_regression_result(
            case,
            ctx,
            RegressionOutcomeDraft {
                status,
                actual_target: Some("direct".to_string()),
                actual_label: describe_target("direct", ctx.nodes, ctx.chains, main_id),
                matched_layer: "builtin".to_string(),
                matched_rule_id: None,
                matched_rule_name: Some("Private & LAN Bypass".to_string()),
                matched_by,
                unknown_reason: None,
                trace_steps,
            },
        );
    }

    if !is_ip {
        if let Some(suf) = MESH_AND_LOCAL_DOMAIN_SUFFIXES
            .iter()
            .find(|s| domain_matches_suffix_local(&normalized_host, s))
        {
            let matched_by = format!("private_domain_suffix:{suf}");
            trace_steps.push(format!("Built-in LAN domain ({matched_by}) -> Direct"));
            let status = if targets_match(&case.expected_target, "direct") {
                RouteCaseStatus::Pass
            } else {
                RouteCaseStatus::Fail
            };
            return finalize_regression_result(
                case,
                ctx,
                RegressionOutcomeDraft {
                    status,
                    actual_target: Some("direct".to_string()),
                    actual_label: describe_target("direct", ctx.nodes, ctx.chains, main_id),
                    matched_layer: "builtin".to_string(),
                    matched_rule_id: None,
                    matched_rule_name: Some("Private & LAN Bypass".to_string()),
                    matched_by,
                    unknown_reason: None,
                    trace_steps,
                },
            );
        }
    }

    // 3. Global / Direct route modes override rule list.
    if ctx.settings.route_mode == RouteMode::Direct {
        trace_steps.push("Route mode Direct -> Direct".to_string());
        let status = if targets_match(&case.expected_target, "direct") {
            RouteCaseStatus::Pass
        } else {
            RouteCaseStatus::Fail
        };
        return finalize_regression_result(
            case,
            ctx,
            RegressionOutcomeDraft {
                status,
                actual_target: Some("direct".to_string()),
                actual_label: describe_target("direct", ctx.nodes, ctx.chains, main_id),
                matched_layer: "mode".to_string(),
                matched_rule_id: None,
                matched_rule_name: Some("Direct Mode".to_string()),
                matched_by: "clash_mode:direct".to_string(),
                unknown_reason: None,
                trace_steps,
            },
        );
    }

    if ctx.settings.route_mode == RouteMode::Global {
        trace_steps.push("Route mode Global -> Main Exit".to_string());
        let status = if targets_match(&case.expected_target, "main") {
            RouteCaseStatus::Pass
        } else {
            RouteCaseStatus::Fail
        };
        return finalize_regression_result(
            case,
            ctx,
            RegressionOutcomeDraft {
                status,
                actual_target: Some("main".to_string()),
                actual_label: describe_target("main", ctx.nodes, ctx.chains, main_id),
                matched_layer: "mode".to_string(),
                matched_rule_id: None,
                matched_rule_name: Some("Global Mode".to_string()),
                matched_by: "clash_mode:global".to_string(),
                unknown_reason: None,
                trace_steps,
            },
        );
    }

    // 4. Rule mode: walk enabled routing rules in strict priority order.
    let proc_clean = case
        .process_name
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut sorted: Vec<&SimpleRoutingRule> =
        ctx.routing_rules.iter().filter(|r| r.enabled).collect();
    sorted.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    for rule in sorted {
        let rule_label = if rule.title_en.trim().is_empty() {
            rule.title.clone()
        } else {
            rule.title_en.clone()
        };
        let mut matched_by: Option<String> = None;
        let mut srs_checked_locally = false;

        if let Some(ref srs_tag) = rule.rule_set {
            let clean_tag = srs_tag.trim();
            if !clean_tag.is_empty() {
                if let (Some(cache), Some(sb)) = (ctx.rule_cache, ctx.sing_box_path) {
                    if let Some(hit) = cache.match_local_srs(sb, clean_tag, &normalized_host) {
                        srs_checked_locally = true;
                        if hit {
                            matched_by = Some(format!("rule_set:{clean_tag}.srs"));
                        }
                    }
                }
                if !srs_checked_locally && !is_ip && rule.patterns.is_empty() {
                    let fallbacks = offline_srs_fallback_domains(clean_tag);
                    if let Some(pat) = fallbacks
                        .iter()
                        .find(|p| domain_matches_suffix_local(&normalized_host, p))
                    {
                        matched_by = Some(format!("rule_set:{clean_tag}(fallback:{pat})"));
                    }
                }
            }
        }

        if matched_by.is_none() && !is_ip {
            if let Some(pat) = rule
                .patterns
                .iter()
                .find(|p| domain_matches_suffix_local(&normalized_host, p))
            {
                matched_by = Some(format!(
                    "domain_suffix:{}",
                    pat.trim().trim_start_matches('.')
                ));
            }
        }

        if matched_by.is_none() && !is_ip {
            if let Some(kw) = rule.domain_keywords.iter().find(|k| {
                let needle = k.trim().to_ascii_lowercase();
                !needle.is_empty() && normalized_host.contains(&needle)
            }) {
                matched_by = Some(format!("domain_keyword:{}", kw.trim()));
            }
        }

        if matched_by.is_none() {
            if let Some(ip) = parsed_ip {
                if let Some(cidr) = rule.ip_cidrs.iter().find(|c| ip_matches_cidr(ip, c)) {
                    matched_by = Some(format!("ip_cidr:{}", cidr.trim()));
                }
            }
        }

        if matched_by.is_none() {
            if let Some(ref proc_val) = proc_clean {
                if let Some(p) = rule
                    .process_names
                    .iter()
                    .find(|pn| pn.trim().eq_ignore_ascii_case(proc_val))
                {
                    matched_by = Some(format!("process_name:{}", p.trim()));
                }
            }
        }

        if let Some(reason) = matched_by {
            let actual_label = describe_target(&rule.target, ctx.nodes, ctx.chains, main_id);
            trace_steps.push(format!(
                "Routing: matched '{}' ({reason}) -> {}",
                rule_label, actual_label
            ));
            let status = if targets_match(&case.expected_target, &rule.target) {
                RouteCaseStatus::Pass
            } else {
                RouteCaseStatus::Fail
            };
            return finalize_regression_result(
                case,
                ctx,
                RegressionOutcomeDraft {
                    status,
                    actual_target: Some(rule.target.clone()),
                    actual_label,
                    matched_layer: "routing".to_string(),
                    matched_rule_id: Some(rule.id.clone()),
                    matched_rule_name: Some(rule_label),
                    matched_by: reason,
                    unknown_reason: None,
                    trace_steps,
                },
            );
        }

        // Did not match deterministically: check if this rule requires runtime-only info.
        if !is_ip && !rule.ip_cidrs.is_empty() {
            let reason = format!(
                "Routing rule '{}' uses IP/CIDR matchers, which require runtime DNS resolution for '{}'",
                rule_label, normalized_host
            );
            trace_steps.push(reason.clone());
            return finalize_regression_result(
                case,
                ctx,
                RegressionOutcomeDraft {
                    status: RouteCaseStatus::Unknown,
                    actual_target: None,
                    actual_label: "Unknown".to_string(),
                    matched_layer: "routing".to_string(),
                    matched_rule_id: Some(rule.id.clone()),
                    matched_rule_name: Some(rule_label),
                    matched_by: "runtime_dns_for_ip_rule".to_string(),
                    unknown_reason: Some(reason),
                    trace_steps,
                },
            );
        }

        if let Some(ref srs_tag) = rule.rule_set {
            let clean_tag = srs_tag.trim();
            if !clean_tag.is_empty() {
                if !is_ip && clean_tag.to_ascii_lowercase().starts_with("geoip-") {
                    let reason = format!(
                        "Routing rule '{}' uses GeoIP rule-set '{}', which requires runtime DNS resolution for '{}'",
                        rule_label, clean_tag, normalized_host
                    );
                    trace_steps.push(reason.clone());
                    return finalize_regression_result(
                        case,
                        ctx,
                        RegressionOutcomeDraft {
                            status: RouteCaseStatus::Unknown,
                            actual_target: None,
                            actual_label: "Unknown".to_string(),
                            matched_layer: "routing".to_string(),
                            matched_rule_id: Some(rule.id.clone()),
                            matched_rule_name: Some(rule_label),
                            matched_by: format!("runtime_dns_for_geoip:{clean_tag}"),
                            unknown_reason: Some(reason),
                            trace_steps,
                        },
                    );
                }
                if !srs_checked_locally
                    && offline_srs_fallback_domains(clean_tag).is_empty()
                    && rule.patterns.is_empty()
                    && rule.domain_keywords.is_empty()
                    && rule.ip_cidrs.is_empty()
                    && rule.process_names.is_empty()
                    && rule.protocols.is_empty()
                {
                    let reason = format!(
                        "Routing rule '{}' depends on uncached rule-set '{}', which cannot be evaluated offline",
                        rule_label, clean_tag
                    );
                    trace_steps.push(reason.clone());
                    return finalize_regression_result(
                        case,
                        ctx,
                        RegressionOutcomeDraft {
                            status: RouteCaseStatus::Unknown,
                            actual_target: None,
                            actual_label: "Unknown".to_string(),
                            matched_layer: "routing".to_string(),
                            matched_rule_id: Some(rule.id.clone()),
                            matched_rule_name: Some(rule_label),
                            matched_by: format!("uncached_rule_set:{clean_tag}"),
                            unknown_reason: Some(reason),
                            trace_steps,
                        },
                    );
                }
            }
        }
    }

    // 5. Default fallback (`final: main`).
    let actual_label = describe_target("main", ctx.nodes, ctx.chains, main_id);
    trace_steps.push(format!("Default fallback (final) -> {}", actual_label));
    let status = if targets_match(&case.expected_target, "main") {
        RouteCaseStatus::Pass
    } else {
        RouteCaseStatus::Fail
    };
    finalize_regression_result(
        case,
        ctx,
        RegressionOutcomeDraft {
            status,
            actual_target: Some("main".to_string()),
            actual_label,
            matched_layer: "fallback".to_string(),
            matched_rule_id: None,
            matched_rule_name: Some("Default Fallback".to_string()),
            matched_by: "final".to_string(),
            unknown_reason: None,
            trace_steps,
        },
    )
}

/// Evaluates all saved route regression cases 100% offline and aggregates summary counts.
pub fn evaluate_route_regression_suite(
    cases: &[RouteRegressionCase],
    ctx: &RouteRegressionEvalContext<'_>,
) -> RouteRegressionRunReport {
    let ran_at = chrono::Utc::now().to_rfc3339();
    let mut results = Vec::with_capacity(cases.len());
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut unknown = 0usize;
    let mut changed = 0usize;

    for case in cases {
        let res = evaluate_route_regression_case(case, ctx);
        match res.status {
            RouteCaseStatus::Pass => passed += 1,
            RouteCaseStatus::Fail => failed += 1,
            RouteCaseStatus::Unknown => unknown += 1,
            RouteCaseStatus::NotRun => {}
        }
        if res.changed {
            changed += 1;
        }
        results.push(res);
    }

    RouteRegressionRunReport {
        ran_at,
        total: results.len(),
        passed,
        failed,
        unknown,
        changed,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presets::preset_to_rule;
    use bypax_core::model::{DomainOverride, Protocol};

    fn tcp_tuple(dst: [u8; 4], port: u16) -> FiveTuple {
        FiveTuple {
            protocol: TransportProtocol::Tcp,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            src_port: 55000,
            dst_ip: IpAddr::V4(Ipv4Addr::from(dst)),
            dst_port: port,
        }
    }

    #[test]
    fn grandchild_inherits_rule_and_path_separators_normalize() {
        let mut rule = preset_to_rule("antigravity", "auto:US", 10).unwrap();
        rule.path_contains.push(r"Programs\Antigravity".to_string());
        rule.domains.push(DomainOverride {
            pattern: "*.telemetry.example.com".to_string(),
            action: DomainOverrideAction::Reject,
        });
        let nodes = vec![NodeIR::new("n-us", Protocol::Vless, "US-01", "us.example.com", 443, "Sub")];
        let bindings = build_app_proxy_target_bindings(std::slice::from_ref(&rule), &nodes, &[]);
        let engine = RuleEngine::from_rules(
            std::slice::from_ref(&rule),
            &bindings,
            true,
            &[9999],
        )
        .unwrap();

        let tracker = MockProcessTracker::with_processes([
            ProcessInfo {
                pid: 1000,
                parent_pid: 4,
                name: "Antigravity.exe".into(),
                exe_path: Some("C:/Users/dev/AppData/Local/Programs/Antigravity/Antigravity.exe".into()),
            },
            ProcessInfo {
                pid: 1001,
                parent_pid: 1000,
                name: "language_server_windows_x64.exe".into(),
                exe_path: Some(r"C:\Users\dev\AppData\Local\Programs\Antigravity\ls.exe".into()),
            },
            ProcessInfo {
                pid: 1002,
                parent_pid: 1001,
                name: "node.exe".into(),
                exe_path: Some(r"C:\Program Files\nodejs\node.exe".into()),
            },
        ]);

        // Grandchild node.exe inherits Antigravity rule -> bx_auto_us
        let d = engine.evaluate_l4(Some(1002), &tcp_tuple([142, 250, 190, 78], 443), &tracker);
        assert!(matches!(
            d,
            L4RouteDecision::Proxy { ref auth_user, matched_ancestor: Some(_), .. }
            if auth_user == "bx_auto_us"
        ));

        // Phase 2 domain override blocks telemetry subdomain
        let d7 = engine.evaluate_l7(
            Some(1002),
            &tcp_tuple([142, 250, 190, 78], 443),
            "metrics.telemetry.example.com",
            &tracker,
        );
        assert!(matches!(d7, Some(L7DomainDecision::Reject { .. })));

        // Dry-run 3-step trace works end-to-end
        let trace = RuleEngine::dry_run_trace(
            std::slice::from_ref(&rule),
            &AppRuleTestQuery {
                process_name: Some("node.exe".into()),
                exe_path: Some(r"C:\Program Files\nodejs\node.exe".into()),
                ancestor_name: Some("Antigravity.exe".into()),
                ancestor_path: Some(r"C:\Users\dev\Programs\Antigravity\Antigravity.exe".into()),
                host: Some("metrics.telemetry.example.com".into()),
                dst_ip: None,
                dst_port: 443,
                protocol: "tcp".into(),
            },
            &nodes,
            &[],
            Some("n-us"),
            true,
        );
        assert_eq!(trace.final_action, "reject");
        assert_eq!(trace.matched_via_ancestor.as_deref(), Some("Antigravity.exe"));
        assert_eq!(
            trace.matched_domain_pattern.as_deref(),
            Some("*.telemetry.example.com")
        );
        assert_eq!(trace.domain_override_action.as_deref(), Some("reject"));
        assert!(!trace.bypassed_to_routing);
    }

    #[test]
    fn regression_cases_priority_reorder_breaks_only_affected_case_and_restores_offline() {
        use bypax_core::storage::Store;

        let tmp = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(&tmp.path().join("route-regression.db")).expect("open store");

        let nodes = vec![
            NodeIR::new("n-jp-02", Protocol::Vless, "JP Tokyo-02", "jp2.example.com", 443, "Sub"),
            NodeIR::new("n-us-01", Protocol::Trojan, "US SanJose-01", "us1.example.com", 443, "Sub"),
        ];
        let settings = AppSettings {
            main_node_id: Some("n-us-01".to_string()),
            route_mode: RouteMode::Rule,
            app_proxy_bypass_lan: true,
            ..Default::default()
        };

        let mut routing_rules = vec![
            SimpleRoutingRule {
                id: "r-intranet".to_string(),
                title: "Intranet Direct".to_string(),
                title_en: "Intranet Direct".to_string(),
                description: "intranet.corp".to_string(),
                patterns: vec!["intranet.corp".to_string()],
                domain_keywords: Vec::new(),
                ip_cidrs: Vec::new(),
                process_names: Vec::new(),
                protocols: Vec::new(),
                rule_set: None,
                target: "direct".to_string(),
                enabled: true,
                priority: 10,
            },
            SimpleRoutingRule {
                id: "r-corp-proxy".to_string(),
                title: "Corp Catch-All Proxy".to_string(),
                title_en: "Corp Catch-All Proxy".to_string(),
                description: "corp".to_string(),
                patterns: vec!["corp".to_string()],
                domain_keywords: Vec::new(),
                ip_cidrs: Vec::new(),
                process_names: Vec::new(),
                protocols: Vec::new(),
                rule_set: None,
                target: "n-us-01".to_string(),
                enabled: true,
                priority: 20,
            },
        ];

        let mut app_rules = vec![
            AppProxyRule {
                id: "app-cursor-jp".to_string(),
                name: "Cursor -> JP".to_string(),
                enabled: true,
                priority: 1,
                preset_id: None,
                process_names: vec!["Cursor.exe".to_string()],
                path_prefixes: Vec::new(),
                path_contains: Vec::new(),
                mac_bundle_paths: Vec::new(),
                ignored_external_children: Vec::new(),
                include_children: true,
                domains: Vec::new(),
                dst_cidrs: Vec::new(),
                dst_ports: Vec::new(),
                protocols: vec!["tcp".to_string()],
                target: "node:n-jp-02".to_string(),
            },
            AppProxyRule {
                id: "app-cursor-direct-override".to_string(),
                name: "Cursor Direct Override".to_string(),
                enabled: true,
                priority: 2,
                preset_id: None,
                process_names: vec!["Cursor.exe".to_string()],
                path_prefixes: Vec::new(),
                path_contains: Vec::new(),
                mac_bundle_paths: Vec::new(),
                ignored_external_children: Vec::new(),
                include_children: true,
                domains: Vec::new(),
                dst_cidrs: Vec::new(),
                dst_ports: Vec::new(),
                protocols: vec!["tcp".to_string()],
                target: "direct".to_string(),
            },
        ];

        // Persist the two acceptance test cases locally via Store CRUD.
        let case_intranet = store
            .upsert_route_regression_case(&RouteRegressionCase {
                id: "rc-intranet".to_string(),
                name: "Intranet site direct".to_string(),
                process_name: None,
                exe_path: None,
                ancestor_name: None,
                target_host: "portal.intranet.corp".to_string(),
                target_port: 443,
                protocol: "tcp".to_string(),
                expected_target: "direct".to_string(),
                notes: None,
                created_at: String::new(),
                updated_at: String::new(),
                last_status: None,
                last_actual_target: None,
                last_matched_rule_id: None,
                last_matched_rule_name: None,
                last_run_at: None,
            })
            .expect("save intranet case");
        let case_app = store
            .upsert_route_regression_case(&RouteRegressionCase {
                id: "rc-cursor-jp".to_string(),
                name: "Cursor -> JP Node".to_string(),
                process_name: Some("Cursor.exe".to_string()),
                exe_path: None,
                ancestor_name: None,
                target_host: "api.openai.com".to_string(),
                target_port: 443,
                protocol: "tcp".to_string(),
                expected_target: "node:n-jp-02".to_string(),
                notes: None,
                created_at: String::new(),
                updated_at: String::new(),
                last_status: None,
                last_actual_target: None,
                last_matched_rule_id: None,
                last_matched_rule_name: None,
                last_run_at: None,
            })
            .expect("save app case");
        assert_eq!(store.list_route_regression_cases().unwrap().len(), 2);

        // Run 1: initial baseline -> both PASS offline.
        let cases1 = store.list_route_regression_cases().unwrap();
        let rep1 = evaluate_route_regression_suite(
            &cases1,
            &RouteRegressionEvalContext {
                app_rules: &app_rules,
                routing_rules: &routing_rules,
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(rep1.total, 2);
        assert_eq!(rep1.passed, 2);
        assert_eq!(rep1.failed, 0);
        assert_eq!(rep1.unknown, 0);
        assert_eq!(rep1.changed, 0);
        store
            .record_route_regression_results(&rep1.ran_at, &rep1.results)
            .unwrap();

        // Run 2: invert App Proxy rule priority -> ONLY "Cursor -> JP Node" fails & reports changed.
        app_rules[0].priority = 2;
        app_rules[1].priority = 1;
        let cases2 = store.list_route_regression_cases().unwrap();
        let rep2 = evaluate_route_regression_suite(
            &cases2,
            &RouteRegressionEvalContext {
                app_rules: &app_rules,
                routing_rules: &routing_rules,
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(rep2.passed, 1);
        assert_eq!(rep2.failed, 1);
        assert_eq!(rep2.changed, 1);
        let r2_intra = rep2.results.iter().find(|r| r.case_id == case_intranet.id).unwrap();
        let r2_app = rep2.results.iter().find(|r| r.case_id == case_app.id).unwrap();
        assert_eq!(r2_intra.status, RouteCaseStatus::Pass);
        assert!(!r2_intra.changed);
        assert_eq!(r2_app.status, RouteCaseStatus::Fail);
        assert!(r2_app.changed);
        assert_eq!(r2_app.previous_status, Some(RouteCaseStatus::Pass));
        assert_eq!(
            r2_app.matched_rule_name.as_deref(),
            Some("Cursor Direct Override")
        );
        store
            .record_route_regression_results(&rep2.ran_at, &rep2.results)
            .unwrap();

        // Run 3: restore App Proxy rule priority -> BOTH pass again, with Cursor marked changed (Fail -> Pass).
        app_rules[0].priority = 1;
        app_rules[1].priority = 2;
        let cases3 = store.list_route_regression_cases().unwrap();
        let rep3 = evaluate_route_regression_suite(
            &cases3,
            &RouteRegressionEvalContext {
                app_rules: &app_rules,
                routing_rules: &routing_rules,
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(rep3.passed, 2);
        assert_eq!(rep3.failed, 0);
        assert_eq!(rep3.changed, 1);
        let r3_app = rep3.results.iter().find(|r| r.case_id == case_app.id).unwrap();
        assert_eq!(r3_app.status, RouteCaseStatus::Pass);
        assert!(r3_app.changed);
        assert_eq!(r3_app.previous_status, Some(RouteCaseStatus::Fail));
        store
            .record_route_regression_results(&rep3.ran_at, &rep3.results)
            .unwrap();

        // Run 4: invert Routing rule priority -> ONLY "Intranet site direct" fails while Cursor stays Pass.
        routing_rules[0].priority = 30;
        routing_rules[1].priority = 5;
        let cases4 = store.list_route_regression_cases().unwrap();
        let rep4 = evaluate_route_regression_suite(
            &cases4,
            &RouteRegressionEvalContext {
                app_rules: &app_rules,
                routing_rules: &routing_rules,
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(rep4.passed, 1);
        assert_eq!(rep4.failed, 1);
        assert_eq!(rep4.changed, 1);
        let r4_intra = rep4.results.iter().find(|r| r.case_id == case_intranet.id).unwrap();
        assert_eq!(r4_intra.status, RouteCaseStatus::Fail);
        assert!(r4_intra.changed);
        assert_eq!(
            r4_intra.matched_rule_name.as_deref(),
            Some("Corp Catch-All Proxy")
        );
        store
            .record_route_regression_results(&rep4.ran_at, &rep4.results)
            .unwrap();

        // Run 5: restore Routing rule priority -> all pass again.
        routing_rules[0].priority = 10;
        routing_rules[1].priority = 20;
        let cases5 = store.list_route_regression_cases().unwrap();
        let rep5 = evaluate_route_regression_suite(
            &cases5,
            &RouteRegressionEvalContext {
                app_rules: &app_rules,
                routing_rules: &routing_rules,
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(rep5.passed, 2);
        assert_eq!(rep5.failed, 0);

        // Delete CRUD check.
        assert!(store.delete_route_regression_case(&case_intranet.id).unwrap());
        assert_eq!(store.list_route_regression_cases().unwrap().len(), 1);
    }

    #[test]
    fn regression_evaluator_reports_unknown_for_runtime_only_conditions() {
        let nodes = vec![NodeIR::new(
            "n-jp-02",
            Protocol::Vless,
            "JP-02",
            "jp2.example.com",
            443,
            "Sub",
        )];
        let settings = AppSettings {
            main_node_id: Some("n-jp-02".to_string()),
            route_mode: RouteMode::Rule,
            app_proxy_bypass_lan: true,
            ..Default::default()
        };

        let mk_case = |proc_name: Option<&str>, exe: Option<&str>, host: &str| RouteRegressionCase {
            id: "rc-u".to_string(),
            name: "Unknown Check".to_string(),
            process_name: proc_name.map(str::to_string),
            exe_path: exe.map(str::to_string),
            ancestor_name: None,
            target_host: host.to_string(),
            target_port: 443,
            protocol: "tcp".to_string(),
            expected_target: "direct".to_string(),
            notes: None,
            created_at: String::new(),
            updated_at: String::new(),
            last_status: None,
            last_actual_target: None,
            last_matched_rule_id: None,
            last_matched_rule_name: None,
            last_run_at: None,
        };

        // 1. App Proxy rule with dst_cidrs against an unresolved domain -> Unknown.
        let cidr_app_rule = vec![AppProxyRule {
            id: "app-cidr".to_string(),
            name: "Curl Intranet CIDR".to_string(),
            enabled: true,
            priority: 1,
            preset_id: None,
            process_names: vec!["curl.exe".to_string()],
            path_prefixes: Vec::new(),
            path_contains: Vec::new(),
            mac_bundle_paths: Vec::new(),
            ignored_external_children: Vec::new(),
            include_children: false,
            domains: Vec::new(),
            dst_cidrs: vec!["10.20.0.0/16".to_string()],
            dst_ports: Vec::new(),
            protocols: vec!["tcp".to_string()],
            target: "direct".to_string(),
        }];
        let res_cidr = evaluate_route_regression_case(
            &mk_case(Some("curl.exe"), None, "internal.example.com"),
            &RouteRegressionEvalContext {
                app_rules: &cidr_app_rule,
                routing_rules: &[],
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(res_cidr.status, RouteCaseStatus::Unknown);
        assert_eq!(res_cidr.matched_by, "runtime_dns_for_app_cidr");
        assert!(res_cidr.unknown_reason.is_some());

        // 2. Path-only App Proxy rule when test case omits exe_path -> Unknown; supplying exe_path -> Pass.
        let path_app_rule = vec![AppProxyRule {
            id: "app-path".to_string(),
            name: "Path-Only Tool".to_string(),
            enabled: true,
            priority: 1,
            preset_id: None,
            process_names: Vec::new(),
            path_prefixes: Vec::new(),
            path_contains: vec![r"\Programs\MyTool\".to_string()],
            mac_bundle_paths: Vec::new(),
            ignored_external_children: Vec::new(),
            include_children: false,
            domains: Vec::new(),
            dst_cidrs: Vec::new(),
            dst_ports: Vec::new(),
            protocols: vec!["tcp".to_string()],
            target: "direct".to_string(),
        }];
        let res_no_path = evaluate_route_regression_case(
            &mk_case(Some("mytool.exe"), None, "api.example.com"),
            &RouteRegressionEvalContext {
                app_rules: &path_app_rule,
                routing_rules: &[],
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(res_no_path.status, RouteCaseStatus::Unknown);
        assert_eq!(res_no_path.matched_by, "runtime_exe_path_required");

        let res_with_path = evaluate_route_regression_case(
            &mk_case(
                Some("mytool.exe"),
                Some(r"C:\Programs\MyTool\mytool.exe"),
                "api.example.com",
            ),
            &RouteRegressionEvalContext {
                app_rules: &path_app_rule,
                routing_rules: &[],
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(res_with_path.status, RouteCaseStatus::Pass);

        // 3. App Proxy rule with L7 domain overrides evaluated on a raw public IP without SNI -> Unknown.
        let sni_app_rule = vec![AppProxyRule {
            id: "app-sni".to_string(),
            name: "Browser L7 Override".to_string(),
            enabled: true,
            priority: 1,
            preset_id: None,
            process_names: vec!["browser.exe".to_string()],
            path_prefixes: Vec::new(),
            path_contains: Vec::new(),
            mac_bundle_paths: Vec::new(),
            ignored_external_children: Vec::new(),
            include_children: false,
            domains: vec![DomainOverride {
                pattern: "*.corp.example".to_string(),
                action: DomainOverrideAction::Direct,
            }],
            dst_cidrs: Vec::new(),
            dst_ports: Vec::new(),
            protocols: vec!["tcp".to_string()],
            target: "node:n-jp-02".to_string(),
        }];
        let res_sni = evaluate_route_regression_case(
            &mk_case(Some("browser.exe"), None, "93.184.216.34"),
            &RouteRegressionEvalContext {
                app_rules: &sni_app_rule,
                routing_rules: &[],
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(res_sni.status, RouteCaseStatus::Unknown);
        assert_eq!(res_sni.matched_by, "runtime_sni_required");

        // 4. Routing rule with GeoIP rule-set on a domain name -> Unknown offline.
        let geoip_rules = vec![SimpleRoutingRule {
            id: "classic-geoip-cn".to_string(),
            title: "China IPs".to_string(),
            title_en: "China IPs".to_string(),
            description: "geoip-cn".to_string(),
            patterns: Vec::new(),
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            process_names: Vec::new(),
            protocols: Vec::new(),
            rule_set: Some("geoip-cn".to_string()),
            target: "direct".to_string(),
            enabled: true,
            priority: 10,
        }];
        let res_geoip = evaluate_route_regression_case(
            &mk_case(None, None, "mystery-host.example"),
            &RouteRegressionEvalContext {
                app_rules: &[],
                routing_rules: &geoip_rules,
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(res_geoip.status, RouteCaseStatus::Unknown);
        assert!(res_geoip.matched_by.starts_with("runtime_dns_for_geoip:"));

        // 5. Routing rule with uncached custom rule-set (no fallback) -> Unknown offline.
        let custom_srs_rules = vec![SimpleRoutingRule {
            id: "r-custom-srs".to_string(),
            title: "Custom Org Set".to_string(),
            title_en: "Custom Org Set".to_string(),
            description: "geosite-custom-org".to_string(),
            patterns: Vec::new(),
            domain_keywords: Vec::new(),
            ip_cidrs: Vec::new(),
            process_names: Vec::new(),
            protocols: Vec::new(),
            rule_set: Some("geosite-custom-org".to_string()),
            target: "direct".to_string(),
            enabled: true,
            priority: 10,
        }];
        let res_srs = evaluate_route_regression_case(
            &mk_case(None, None, "mystery-host.example"),
            &RouteRegressionEvalContext {
                app_rules: &[],
                routing_rules: &custom_srs_rules,
                settings: &settings,
                nodes: &nodes,
                chains: &[],
                rule_cache: None,
                sing_box_path: None,
            },
        );
        assert_eq!(res_srs.status, RouteCaseStatus::Unknown);
        assert!(res_srs.matched_by.starts_with("uncached_rule_set:"));
    }

    #[test]
    fn exempt_exe_path_overrides_ancestor_include_children_rule() {
        let mut rule = preset_to_rule("antigravity", "auto:US", 1).unwrap();
        rule.include_children = true;
        rule.domains.push(DomainOverride {
            pattern: "*.blocked.example".to_string(),
            action: DomainOverrideAction::Reject,
        });
        let nodes = vec![NodeIR::new(
            "n-us",
            Protocol::Vless,
            "US-01",
            "us.example.com",
            443,
            "Sub",
        )];
        let bindings = build_app_proxy_target_bindings(std::slice::from_ref(&rule), &nodes, &[]);
        let xray_path = if cfg!(windows) {
            r"C:\Bypax\core\xray.exe"
        } else {
            "/opt/bypax/core/xray"
        };
        let engine = RuleEngine::from_rules(
            std::slice::from_ref(&rule),
            &bindings,
            true,
            &[9999],
        )
        .unwrap()
        .with_exempt_exe_paths(vec![
            "".to_string(),
            "   ".to_string(),
            xray_path.to_string(),
            xray_path.to_string(),
        ]);

        assert_eq!(engine.exempt_exe_paths().len(), 1);

        let tracker = MockProcessTracker::with_processes([
            ProcessInfo {
                pid: 1000,
                parent_pid: 4,
                name: "Antigravity.exe".into(),
                exe_path: Some("C:/Programs/Antigravity/Antigravity.exe".into()),
            },
            ProcessInfo {
                pid: 1001,
                parent_pid: 1000,
                name: "pwsh.exe".into(),
                exe_path: Some("C:/Program Files/PowerShell/7/pwsh.exe".into()),
            },
            ProcessInfo {
                pid: 1002,
                parent_pid: 1001,
                name: "xray.exe".into(),
                exe_path: Some(xray_path.into()),
            },
            ProcessInfo {
                pid: 9999,
                parent_pid: 1001,
                name: "xray.exe".into(),
                exe_path: Some(xray_path.into()),
            },
        ]);

        let dst = tcp_tuple([142, 250, 190, 78], 443);

        // Exempted executable spawned under Antigravity.exe (include_children: true) goes direct.
        assert_eq!(
            engine.evaluate_l4(Some(1002), &dst, &tracker),
            L4RouteDecision::Direct {
                reason: "exempt_exe_path",
            }
        );
        assert_eq!(engine.match_process_rule(1002, &tracker), None);
        assert_eq!(
            engine.evaluate_l7(Some(1002), &dst, "api.blocked.example", &tracker),
            None
        );
        assert!(!engine.has_domain_block_rules_for_flow(Some(1002), &dst, &tracker));

        // Fast-path exempt_pids still takes precedence before ancestor/path resolution.
        assert_eq!(
            engine.evaluate_l4(Some(9999), &dst, &tracker),
            L4RouteDecision::Direct {
                reason: "exempt_pid",
            }
        );

        // Non-exempt parent shell under Antigravity.exe still proxies via the ancestor rule.
        assert!(matches!(
            engine.evaluate_l4(Some(1001), &dst, &tracker),
            L4RouteDecision::Proxy {
                ref auth_user,
                matched_ancestor: Some(ref anc),
                ..
            } if auth_user == "bx_auto_us" && anc == "Antigravity.exe"
        ));
    }

    #[test]
    fn exempt_exe_path_normalizes_slashes_and_platform_casing() {
        let mut rule = preset_to_rule("antigravity", "auto:US", 1).unwrap();
        rule.include_children = true;
        let nodes = vec![NodeIR::new(
            "n-us",
            Protocol::Vless,
            "US-01",
            "us.example.com",
            443,
            "Sub",
        )];
        let bindings = build_app_proxy_target_bindings(std::slice::from_ref(&rule), &nodes, &[]);
        let dst = tcp_tuple([142, 250, 190, 78], 443);

        #[cfg(windows)]
        {
            let engine = RuleEngine::from_rules(
                std::slice::from_ref(&rule),
                &bindings,
                true,
                &[],
            )
            .unwrap()
            .with_exempt_exe_paths(vec![
                "C:/Tools/xray.exe".to_string(),
                r"  c:\tools\Xray.EXE  ".to_string(),
                r"\\?\C:\Tools\XRAY.exe".to_string(),
            ]);
            assert_eq!(engine.exempt_exe_paths(), &["c:/tools/xray.exe"]);

            let tracker = MockProcessTracker::with_processes([
                ProcessInfo {
                    pid: 1000,
                    parent_pid: 4,
                    name: "Antigravity.exe".into(),
                    exe_path: Some(r"C:\Programs\Antigravity\Antigravity.exe".into()),
                },
                ProcessInfo {
                    pid: 1001,
                    parent_pid: 1000,
                    name: "Xray.EXE".into(),
                    exe_path: Some(r"c:\tools\Xray.EXE".into()),
                },
                ProcessInfo {
                    pid: 1002,
                    parent_pid: 1000,
                    name: "xray.exe".into(),
                    exe_path: Some(r"\\?\C:\Tools\xray.exe".into()),
                },
            ]);

            assert_eq!(
                engine.evaluate_l4(Some(1001), &dst, &tracker),
                L4RouteDecision::Direct {
                    reason: "exempt_exe_path",
                }
            );
            assert_eq!(
                engine.evaluate_l4(Some(1002), &dst, &tracker),
                L4RouteDecision::Direct {
                    reason: "exempt_exe_path",
                }
            );
        }

        #[cfg(not(windows))]
        {
            let engine = RuleEngine::from_rules(
                std::slice::from_ref(&rule),
                &bindings,
                true,
                &[],
            )
            .unwrap()
            .with_exempt_exe_paths(vec![
                "/opt/Tools/xray".to_string(),
                r"  \opt\Tools\xray  ".to_string(),
            ]);
            assert_eq!(engine.exempt_exe_paths(), &["/opt/Tools/xray"]);

            let tracker = MockProcessTracker::with_processes([
                ProcessInfo {
                    pid: 1000,
                    parent_pid: 1,
                    name: "Antigravity.exe".into(),
                    exe_path: Some("/Applications/Antigravity.app/Contents/MacOS/Antigravity".into()),
                },
                ProcessInfo {
                    pid: 1001,
                    parent_pid: 1000,
                    name: "xray".into(),
                    exe_path: Some("/opt/Tools/xray".into()),
                },
                ProcessInfo {
                    pid: 1002,
                    parent_pid: 1000,
                    name: "xray".into(),
                    exe_path: Some("/opt/tools/xray".into()),
                },
            ]);

            assert_eq!(
                engine.evaluate_l4(Some(1001), &dst, &tracker),
                L4RouteDecision::Direct {
                    reason: "exempt_exe_path",
                }
            );
            // Case mismatch on Unix must NOT match exempt_exe_paths.
            assert!(matches!(
                engine.evaluate_l4(Some(1002), &dst, &tracker),
                L4RouteDecision::Proxy { .. }
            ));
        }
    }

    #[test]
    fn exempt_exe_path_does_not_exempt_child_processes() {
        let mut rule = preset_to_rule("antigravity", "auto:US", 1).unwrap();
        rule.include_children = true;
        let nodes = vec![NodeIR::new(
            "n-us",
            Protocol::Vless,
            "US-01",
            "us.example.com",
            443,
            "Sub",
        )];
        let bindings = build_app_proxy_target_bindings(std::slice::from_ref(&rule), &nodes, &[]);
        let exempt_exe = "/opt/bypax/core/xray";
        let engine = RuleEngine::from_rules(
            std::slice::from_ref(&rule),
            &bindings,
            true,
            &[],
        )
        .unwrap()
        .with_exempt_exe_paths(vec![exempt_exe.to_string()]);

        let tracker = MockProcessTracker::with_processes([
            ProcessInfo {
                pid: 1000,
                parent_pid: 4,
                name: "Antigravity.exe".into(),
                exe_path: Some("/opt/apps/Antigravity.exe".into()),
            },
            ProcessInfo {
                pid: 1001,
                parent_pid: 1000,
                name: "xray".into(),
                exe_path: Some(exempt_exe.into()),
            },
            ProcessInfo {
                pid: 1002,
                parent_pid: 1001,
                name: "curl".into(),
                exe_path: Some("/usr/bin/curl".into()),
            },
        ]);

        let dst = tcp_tuple([142, 250, 190, 78], 443);

        // The exempted binary itself goes direct.
        assert_eq!(
            engine.evaluate_l4(Some(1001), &dst, &tracker),
            L4RouteDecision::Direct {
                reason: "exempt_exe_path",
            }
        );

        // A child process spawned by the exempted binary is NOT exempted via ancestors
        // and still inherits the Antigravity.exe proxy rule.
        assert!(matches!(
            engine.evaluate_l4(Some(1002), &dst, &tracker),
            L4RouteDecision::Proxy {
                ref auth_user,
                matched_ancestor: Some(ref anc),
                ..
            } if auth_user == "bx_auto_us" && anc == "Antigravity.exe"
        ));
    }

    #[test]
    fn app_proxy_start_config_json_without_exempt_exe_paths_defaults_empty() {
        let json = r#"{
            "appProxyPort": 10818,
            "controlSecret": "s3cr3t",
            "exemptPids": [42],
            "rules": [],
            "targetBindings": []
        }"#;
        let cfg: bypax_ipc::AppProxyStartConfig =
            serde_json::from_str(json).expect("deserialize legacy AppProxyStartConfig");
        assert!(cfg.exempt_exe_paths.is_empty());
        let engine = RuleEngine::from_wire(
            &cfg.rules,
            &cfg.target_bindings,
            cfg.bypass_lan,
            &cfg.exempt_pids,
        )
        .unwrap()
        .with_exempt_exe_paths(cfg.exempt_exe_paths);
        assert!(engine.exempt_exe_paths().is_empty());
    }

    #[test]
    fn explicit_direct_app_rule_uses_observable_inspect_direct_while_unmatched_stays_fast_direct() {
        let steam_rule = preset_to_rule("steam", "direct", 1).unwrap();
        let bindings = build_app_proxy_target_bindings(std::slice::from_ref(&steam_rule), &[], &[]);
        let wire_rules = vec![AppProxyRuleWire::from(&steam_rule)];
        let engine = RuleEngine::from_wire(&wire_rules, &bindings, true, &[]).unwrap();

        let tracker = MockProcessTracker::with_processes([
            ProcessInfo {
                pid: 2001,
                parent_pid: 4,
                name: "steam.exe".into(),
                exe_path: Some(r"C:\Program Files (x86)\Steam\steam.exe".into()),
            },
            ProcessInfo {
                pid: 2002,
                parent_pid: 4,
                name: "notepad.exe".into(),
                exe_path: Some(r"C:\Windows\System32\notepad.exe".into()),
            },
        ]);

        let tcp_dst = tcp_tuple([203, 0, 113, 10], 80);
        assert!(matches!(
            engine.evaluate_l4(Some(2001), &tcp_dst, &tracker),
            L4RouteDecision::InspectDirect { ref rule_name, .. } if rule_name == "Steam"
        ));

        let udp_dst = FiveTuple {
            protocol: TransportProtocol::Udp,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            src_port: 55100,
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            dst_port: 27015,
        };
        assert!(matches!(
            engine.evaluate_l4(Some(2001), &udp_dst, &tracker),
            L4RouteDecision::InspectDirect { ref rule_name, .. } if rule_name == "Steam"
        ));

        // Unmatched processes remain zero-overhead pass-through direct.
        assert_eq!(
            engine.evaluate_l4(Some(2002), &tcp_dst, &tracker),
            L4RouteDecision::Direct {
                reason: "default_direct",
            }
        );

        // LAN destinations still bypass before rule matching.
        let lan_dst = tcp_tuple([192, 168, 1, 20], 445);
        assert_eq!(
            engine.evaluate_l4(Some(2001), &lan_dst, &tracker),
            L4RouteDecision::Direct { reason: "lan_cidr" }
        );
    }
}
