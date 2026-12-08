use crate::compiler::{
    match_auto_nodes, offline_srs_fallback_domains, validate_chain_hops,
    MESH_AND_LOCAL_DOMAIN_SUFFIXES,
};
use crate::model::{
    AppProxyRule, AppSettings, DomainOverrideAction, NodeIR, OutboundGroup, ProxyChain, RouteMode,
    RouteTestResult, SimpleRoutingRule,
};
use crate::rule_cache::RuleCache;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Extracts a clean lowercase hostname or IP address from user input
/// (supports full URLs, `host:port`, `[ipv6]:port`, or bare domains/IPs).
pub fn normalize_test_target(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("://") {
        if let Ok(parsed) = url::Url::parse(trimmed) {
            if let Some(host) = parsed.host_str() {
                return host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
            }
        }
    }
    // Strip path/query if user pasted `example.com/path?x=1` without scheme.
    let before_slash = trimmed.split('/').next().unwrap_or(trimmed);
    if before_slash.starts_with('[') {
        if let Some(end) = before_slash.find(']') {
            return before_slash[1..end].to_ascii_lowercase();
        }
    }
    if before_slash.parse::<IpAddr>().is_ok() {
        return before_slash.to_ascii_lowercase();
    }
    if let Some((host, port)) = before_slash.rsplit_once(':') {
        if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return host.trim_end_matches('.').to_ascii_lowercase();
        }
    }
    before_slash.trim_end_matches('.').to_ascii_lowercase()
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
}

fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

pub fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let trimmed = cidr.trim();
    if let Ok(exact) = trimmed.parse::<IpAddr>() {
        return ip == exact;
    }
    let Some((net_str, prefix_str)) = trimmed.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn domain_matches_suffix(host: &str, suffix: &str) -> bool {
    let clean = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    host == clean || host.ends_with(&format!(".{}", clean))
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

fn domain_matches_override_pattern(host: &str, pattern: &str) -> bool {
    let trimmed = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("*.") {
        if !rest.is_empty() && !rest.contains('*') && !rest.contains('?') {
            return domain_matches_suffix(host, rest);
        }
    }
    if let Some(rest) = trimmed.strip_prefix('.') {
        if !rest.is_empty() && !rest.contains('*') && !rest.contains('?') {
            return domain_matches_suffix(host, rest);
        }
    }
    if trimmed.contains('*') || trimmed.contains('?') {
        return glob_matches(trimmed.as_bytes(), host.as_bytes());
    }
    host == trimmed
}

fn app_rule_matches_process_query(rule: &AppProxyRule, proc_lower: &str) -> bool {
    let norm = proc_lower.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    if rule
        .process_names
        .iter()
        .any(|n| n.trim().eq_ignore_ascii_case(base))
    {
        return true;
    }
    if norm.contains('/') {
        if rule.mac_bundle_paths.iter().any(|b| {
            let clean = b.trim().replace('\\', "/").trim_end_matches('/').to_ascii_lowercase();
            !clean.is_empty() && (norm == clean || norm.starts_with(&format!("{clean}/")))
        }) {
            return true;
        }
        if rule.path_prefixes.iter().any(|p| {
            let clean = p.trim().replace('\\', "/").to_ascii_lowercase();
            !clean.is_empty() && norm.starts_with(&clean)
        }) {
            return true;
        }
        if rule.path_contains.iter().any(|sub| {
            let clean = sub.trim().replace('\\', "/").to_ascii_lowercase();
            !clean.is_empty() && norm.contains(&clean)
        }) {
            return true;
        }
    }
    false
}

fn resolve_explicit_app_target(
    rule: &AppProxyRule,
    node_map: &HashMap<&str, &NodeIR>,
    chains: &[ProxyChain],
    groups: &[OutboundGroup],
) -> Option<String> {
    let clean = rule.target.trim();
    if clean.is_empty() || clean == "follow" {
        return None;
    }
    let stripped = clean.strip_prefix("node:").unwrap_or(clean);
    if matches!(stripped, "direct" | "reject" | "main") || stripped.starts_with("auto:") {
        return Some(stripped.to_string());
    }
    if let Some(cid) = stripped.strip_prefix("chain:") {
        let valid = chains
            .iter()
            .find(|c| c.id == cid)
            .is_some_and(|c| validate_chain_hops(c, node_map).is_ok());
        return valid.then(|| stripped.to_string());
    }
    if let Some(gid) = stripped.strip_prefix("group:") {
        let valid = groups
            .iter()
            .find(|g| g.id == gid)
            .is_some_and(|g| !g.members.is_empty());
        return valid.then(|| stripped.to_string());
    }
    node_map.contains_key(stripped).then(|| stripped.to_string())
}

pub fn latency_sort_key(ms: Option<i32>) -> i32 {
    match ms {
        Some(v) if v > 0 => v,
        None => i32::MAX - 1,
        Some(_) => i32::MAX,
    }
}

fn resolve_chain_exit(
    chain_id: &str,
    chains: &[ProxyChain],
    nodes: &[NodeIR],
) -> Option<(String, String, Option<String>, Option<String>)> {
    let chain = chains.iter().find(|c| c.id == chain_id && c.enabled)?;
    if chain.hops.is_empty() {
        return None;
    }
    let exit_region = chain
        .hops
        .last()
        .and_then(|hid| nodes.iter().find(|n| n.id == *hid))
        .map(|n| n.region.clone());
    Some((
        "chain".to_string(),
        chain.name.clone(),
        Some(format!("chain:{}", chain.id)),
        exit_region,
    ))
}

fn resolve_group_exit(
    group_id: &str,
    groups: &[OutboundGroup],
    nodes: &[NodeIR],
) -> Option<(String, String, Option<String>, Option<String>)> {
    let group = groups.iter().find(|g| g.id == group_id)?;
    let region = group
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            group.members.first().and_then(|m| {
                let clean = m.trim().strip_prefix("node:").unwrap_or(m.trim());
                nodes.iter().find(|n| n.id == clean).map(|n| n.region.clone())
            })
        });
    Some((
        "group".to_string(),
        group.name.clone(),
        Some(format!("group:{}", group.id)),
        region,
    ))
}

fn resolve_exit(
    target: &str,
    nodes: &[NodeIR],
    chains: &[ProxyChain],
    groups: &[OutboundGroup],
    main_node_id: Option<&str>,
) -> (String, String, Option<String>, Option<String>) {
    if target == "direct" {
        return ("direct".to_string(), "direct".to_string(), None, None);
    }
    if target == "reject" {
        return ("reject".to_string(), "reject".to_string(), None, None);
    }
    let main_node = main_node_id
        .filter(|id| !id.starts_with("chain:") && !id.starts_with("group:"))
        .and_then(|id| nodes.iter().find(|n| n.id == id))
        .or_else(|| nodes.first());

    if target == "main" {
        if let Some(gid) = main_node_id.and_then(|id| id.strip_prefix("group:")) {
            if let Some(resolved) = resolve_group_exit(gid, groups, nodes) {
                return resolved;
            }
        }
        if let Some(cid) = main_node_id.and_then(|id| id.strip_prefix("chain:")) {
            if let Some(resolved) = resolve_chain_exit(cid, chains, nodes) {
                return resolved;
            }
        }
        return match main_node {
            Some(n) => (
                "node".to_string(),
                n.remark.clone(),
                Some(n.id.clone()),
                Some(n.region.clone()),
            ),
            None => ("none".to_string(), "none".to_string(), None, None),
        };
    }

    if let Some(gid) = target.strip_prefix("group:") {
        if let Some(resolved) = resolve_group_exit(gid, groups, nodes) {
            return resolved;
        }
        return match main_node {
            Some(n) => (
                "node".to_string(),
                n.remark.clone(),
                Some(n.id.clone()),
                Some(n.region.clone()),
            ),
            None => ("none".to_string(), "none".to_string(), None, None),
        };
    }

    if let Some(cid) = target.strip_prefix("chain:") {
        if let Some(resolved) = resolve_chain_exit(cid, chains, nodes) {
            return resolved;
        }
        return match main_node {
            Some(n) => (
                "node".to_string(),
                n.remark.clone(),
                Some(n.id.clone()),
                Some(n.region.clone()),
            ),
            None => ("none".to_string(), "none".to_string(), None, None),
        };
    }

    if target.starts_with("auto:") {
        let matched_ids = match_auto_nodes(target, nodes);
        let candidates: Vec<&NodeIR> = if matched_ids.is_empty() {
            nodes.iter().collect()
        } else {
            nodes
                .iter()
                .filter(|n| matched_ids.contains(&n.id))
                .collect()
        };
        let best = candidates
            .into_iter()
            .min_by_key(|n| latency_sort_key(n.real_delay_ms));
        return match best {
            Some(n) => (
                "auto".to_string(),
                n.remark.clone(),
                Some(n.id.clone()),
                Some(n.region.clone()),
            ),
            None => ("none".to_string(), "none".to_string(), None, None),
        };
    }

    let clean = target.strip_prefix("node:").unwrap_or(target);
    let specific = nodes.iter().find(|n| n.id == clean).or(main_node);
    match specific {
        Some(n) => (
            "node".to_string(),
            n.remark.clone(),
            Some(n.id.clone()),
            Some(n.region.clone()),
        ),
        None => ("none".to_string(), "none".to_string(), None, None),
    }
}

fn evaluate_dns_decision(
    host: &str,
    is_ip: bool,
    settings: &AppSettings,
    rules: &[SimpleRoutingRule],
    rule_cache: Option<&RuleCache>,
    sing_box_path: Option<&Path>,
) -> (String, String) {
    if is_ip {
        return ("none".to_string(), "ip-literal".to_string());
    }
    for h in &settings.dns_hosts {
        if h.domain.trim().eq_ignore_ascii_case(host) && !h.ips.is_empty() {
            return ("dns-hosts".to_string(), format!("hosts:{}", h.ips[0]));
        }
    }
    for custom in settings.dns_custom_rules.iter().filter(|r| r.enabled) {
        let mut hit = false;
        if let Some(ref tag) = custom.rule_set {
            if let (Some(cache), Some(sb)) = (rule_cache, sing_box_path) {
                if cache.match_local_srs(sb, tag, host) == Some(true) {
                    hit = true;
                }
            }
        }
        if !hit && custom.domains.iter().any(|d| domain_matches_suffix(host, d)) {
            hit = true;
        }
        if hit {
            let reason = if custom.title.trim().is_empty() {
                "dns-custom".to_string()
            } else {
                format!("dns-rule:{}", custom.title.trim())
            };
            return (custom.server.clone(), reason);
        }
    }
    if let Some(suf) = MESH_AND_LOCAL_DOMAIN_SUFFIXES
        .iter()
        .find(|s| domain_matches_suffix(host, s))
    {
        return ("dns-system".to_string(), format!("private-domain:{}", suf));
    }
    if let (Some(cache), Some(sb)) = (rule_cache, sing_box_path) {
        if cache.match_local_srs(sb, "geosite-private", host) == Some(true) {
            return ("dns-system".to_string(), "rule_set:geosite-private".to_string());
        }
    }
    if settings.route_mode == RouteMode::Direct {
        return ("dns-local".to_string(), "mode:direct".to_string());
    }
    if domain_matches_suffix(host, "cn") {
        return ("dns-local".to_string(), "domain_suffix:cn".to_string());
    }
    for rule in rules.iter().filter(|r| r.enabled && r.target == "direct") {
        if rule.patterns.iter().any(|p| domain_matches_suffix(host, p)) {
            return ("dns-local".to_string(), format!("direct-rule:{}", rule.id));
        }
    }
    if let (Some(cache), Some(sb)) = (rule_cache, sing_box_path) {
        if cache.match_local_srs(sb, "geosite-cn", host) == Some(true) {
            return ("dns-local".to_string(), "rule_set:geosite-cn".to_string());
        }
    }
    if settings.dns_fake_ip {
        return ("dns-fakeip".to_string(), "fakeip".to_string());
    }
    if settings.route_mode == RouteMode::Global {
        return ("dns-remote".to_string(), "mode:global".to_string());
    }
    ("dns-remote".to_string(), "final".to_string())
}

/// Evaluates how Bypax's compiled sing-box v1.14+ ruleset will route and resolve a target
/// domain, URL, or IP address (including locally cached binary `.srs` rule-set checks).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_route_target(
    raw_input: &str,
    process_name: Option<&str>,
    settings: &AppSettings,
    rules: &[SimpleRoutingRule],
    nodes: &[NodeIR],
    chains: &[ProxyChain],
    rule_cache: Option<&RuleCache>,
    sing_box_path: Option<&Path>,
) -> RouteTestResult {
    evaluate_route_target_with_groups(
        raw_input,
        process_name,
        settings,
        rules,
        nodes,
        chains,
        &[],
        rule_cache,
        sing_box_path,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_route_target_with_groups(
    raw_input: &str,
    process_name: Option<&str>,
    settings: &AppSettings,
    rules: &[SimpleRoutingRule],
    nodes: &[NodeIR],
    chains: &[ProxyChain],
    groups: &[OutboundGroup],
    rule_cache: Option<&RuleCache>,
    sing_box_path: Option<&Path>,
) -> RouteTestResult {
    evaluate_route_target_full(
        raw_input,
        process_name,
        settings,
        rules,
        &[],
        nodes,
        chains,
        groups,
        rule_cache,
        sing_box_path,
    )
}

/// Evaluates how Bypax's compiled sing-box v1.14+ ruleset routes a target across
/// LAN bypass, Direct mode, active App Proxy explicit rules (covering both capture
/// and System Proxy mixed inbound), Global mode, and standard Routing rules.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_route_target_full(
    raw_input: &str,
    process_name: Option<&str>,
    settings: &AppSettings,
    rules: &[SimpleRoutingRule],
    app_rules: &[AppProxyRule],
    nodes: &[NodeIR],
    chains: &[ProxyChain],
    groups: &[OutboundGroup],
    rule_cache: Option<&RuleCache>,
    sing_box_path: Option<&Path>,
) -> RouteTestResult {
    let normalized = normalize_test_target(raw_input);
    let parsed_ip = normalized.parse::<IpAddr>().ok();
    let is_ip = parsed_ip.is_some();
    let private = parsed_ip.map(is_private_ip).unwrap_or(false);
    let proc_clean = process_name
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let (dns_server, dns_reason) =
        evaluate_dns_decision(&normalized, is_ip, settings, rules, rule_cache, sing_box_path);

    // 1. Private / CGNAT / Mesh IP always goes direct (matches `ip_is_private` + `100.64.0.0/10`).
    if private {
        let matched_by = match parsed_ip {
            Some(IpAddr::V4(v4))
                if v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]) =>
            {
                "ip_cidr:100.64.0.0/10".to_string()
            }
            _ => "ip_is_private".to_string(),
        };
        let (kind, label, node_id, region) =
            resolve_exit("direct", nodes, chains, groups, settings.main_node_id.as_deref());
        return RouteTestResult {
            input: raw_input.to_string(),
            normalized_host: normalized,
            is_ip,
            is_private_ip: true,
            route_mode: settings.route_mode,
            matched_rule_id: None,
            matched_rule_title: None,
            matched_by,
            target: "direct".to_string(),
            resolved_exit_kind: kind,
            resolved_exit_label: label,
            resolved_node_id: node_id,
            resolved_node_region: region,
            dns_server,
            dns_reason,
        };
    }

    // 1b. Standard LAN & Mesh VPN internal suffixes always go direct before clash_mode.
    if !is_ip {
        if let Some(suf) = MESH_AND_LOCAL_DOMAIN_SUFFIXES
            .iter()
            .find(|s| domain_matches_suffix(&normalized, s))
        {
            let (kind, label, node_id, region) =
                resolve_exit("direct", nodes, chains, groups, settings.main_node_id.as_deref());
            return RouteTestResult {
                input: raw_input.to_string(),
                normalized_host: normalized,
                is_ip: false,
                is_private_ip: true,
                route_mode: settings.route_mode,
                matched_rule_id: None,
                matched_rule_title: None,
                matched_by: format!("private_domain_suffix:{}", suf),
                target: "direct".to_string(),
                resolved_exit_kind: kind,
                resolved_exit_label: label,
                resolved_node_id: node_id,
                resolved_node_region: region,
                dns_server,
                dns_reason,
            };
        }
    }

    // 2. Direct clash_mode short-circuits before App Proxy & standard rules.
    if settings.route_mode == RouteMode::Direct {
        let (kind, label, node_id, region) =
            resolve_exit("direct", nodes, chains, groups, settings.main_node_id.as_deref());
        return RouteTestResult {
            input: raw_input.to_string(),
            normalized_host: normalized,
            is_ip,
            is_private_ip: false,
            route_mode: RouteMode::Direct,
            matched_rule_id: None,
            matched_rule_title: None,
            matched_by: "clash_mode:direct".to_string(),
            target: "direct".to_string(),
            resolved_exit_kind: kind,
            resolved_exit_label: label,
            resolved_node_id: node_id,
            resolved_node_region: region,
            dns_server,
            dns_reason,
        };
    }

    // 2b. Active App Proxy explicit rules take precedence over Global mode & System Proxy rules.
    if !settings.router.enabled && settings.app_proxy_enabled && !settings.tun_enabled {
        if let Some(ref proc_val) = proc_clean {
            let node_map: HashMap<&str, &NodeIR> =
                nodes.iter().map(|n| (n.id.as_str(), n)).collect();
            let mut sorted_apps: Vec<&AppProxyRule> =
                app_rules.iter().filter(|r| r.enabled).collect();
            sorted_apps.sort_by_key(|r| r.priority);

            for app_rule in sorted_apps {
                if !app_rule_matches_process_query(app_rule, proc_val) {
                    continue;
                }
                if !app_rule.dst_cidrs.is_empty() {
                    let cidr_hit = parsed_ip.is_some_and(|ip| {
                        app_rule.dst_cidrs.iter().any(|c| ip_matches_cidr(ip, c))
                    });
                    if !cidr_hit {
                        continue;
                    }
                }

                let resolved_target =
                    resolve_explicit_app_target(app_rule, &node_map, chains, groups);

                // Per-rule L7 domain overrides evaluate before the rule's process-level target.
                if !is_ip {
                    for dom in &app_rule.domains {
                        if domain_matches_override_pattern(&normalized, &dom.pattern) {
                            let (target_str, action_label) = match dom.action {
                                DomainOverrideAction::Reject => ("reject", "reject"),
                                DomainOverrideAction::Direct => ("direct", "direct"),
                                DomainOverrideAction::Proxy => {
                                    let out = resolved_target
                                        .as_deref()
                                        .filter(|t| *t != "direct" && *t != "reject")
                                        .unwrap_or("main");
                                    (out, "proxy")
                                }
                            };
                            let (kind, label, node_id, region) = resolve_exit(
                                target_str,
                                nodes,
                                chains,
                                groups,
                                settings.main_node_id.as_deref(),
                            );
                            return RouteTestResult {
                                input: raw_input.to_string(),
                                normalized_host: normalized,
                                is_ip,
                                is_private_ip: false,
                                route_mode: settings.route_mode,
                                matched_rule_id: Some(app_rule.id.clone()),
                                matched_rule_title: Some(app_rule.name.clone()),
                                matched_by: format!(
                                    "app_proxy_domain:{}:{}",
                                    dom.pattern.trim(),
                                    action_label
                                ),
                                target: target_str.to_string(),
                                resolved_exit_kind: kind,
                                resolved_exit_label: label,
                                resolved_node_id: node_id,
                                resolved_node_region: region,
                                dns_server,
                                dns_reason,
                            };
                        }
                    }
                }

                // Explicit non-follow process target short-circuits before Global / Routing rules.
                if let Some(ref target_str) = resolved_target {
                    let (kind, label, node_id, region) = resolve_exit(
                        target_str,
                        nodes,
                        chains,
                        groups,
                        settings.main_node_id.as_deref(),
                    );
                    return RouteTestResult {
                        input: raw_input.to_string(),
                        normalized_host: normalized,
                        is_ip,
                        is_private_ip: false,
                        route_mode: settings.route_mode,
                        matched_rule_id: Some(app_rule.id.clone()),
                        matched_rule_title: Some(app_rule.name.clone()),
                        matched_by: format!("app_proxy:{}", app_rule.id),
                        target: target_str.clone(),
                        resolved_exit_kind: kind,
                        resolved_exit_label: label,
                        resolved_node_id: node_id,
                        resolved_node_region: region,
                        dns_server,
                        dns_reason,
                    };
                }
            }
        }
    }

    if settings.route_mode == RouteMode::Global {
        let (kind, label, node_id, region) =
            resolve_exit("main", nodes, chains, groups, settings.main_node_id.as_deref());
        return RouteTestResult {
            input: raw_input.to_string(),
            normalized_host: normalized,
            is_ip,
            is_private_ip: false,
            route_mode: RouteMode::Global,
            matched_rule_id: None,
            matched_rule_title: None,
            matched_by: "clash_mode:global".to_string(),
            target: "main".to_string(),
            resolved_exit_kind: kind,
            resolved_exit_label: label,
            resolved_node_id: node_id,
            resolved_node_region: region,
            dns_server,
            dns_reason,
        };
    }

    // 3. Rule mode: walk enabled rules in strict priority order.
    let mut sorted: Vec<&SimpleRoutingRule> = rules.iter().filter(|r| r.enabled).collect();
    sorted.sort_by_key(|r| r.priority);

    for rule in sorted {
        let mut matched_by: Option<String> = None;

        // Check local .srs binary rule-set first (if synced & sing-box available),
        // falling back to minimal built-in domains only when `.srs` is not yet cached.
        if let Some(ref srs_tag) = rule.rule_set {
            let clean_tag = srs_tag.trim();
            if !clean_tag.is_empty() {
                let mut checked_srs = false;
                if let (Some(cache), Some(sb)) = (rule_cache, sing_box_path) {
                    if let Some(hit) = cache.match_local_srs(sb, clean_tag, &normalized) {
                        checked_srs = true;
                        if hit {
                            matched_by = Some(format!("rule_set:{}.srs", clean_tag));
                        }
                    }
                }
                if !checked_srs && !is_ip && rule.patterns.is_empty() {
                    let fallbacks = offline_srs_fallback_domains(clean_tag);
                    if let Some(pat) = fallbacks
                        .iter()
                        .find(|p| domain_matches_suffix(&normalized, p))
                    {
                        matched_by = Some(format!("rule_set:{}(fallback:{})", clean_tag, pat));
                    }
                }
            }
        }

        // Check domain_suffix patterns.
        if matched_by.is_none() && !is_ip {
            if let Some(pat) = rule
                .patterns
                .iter()
                .find(|p| domain_matches_suffix(&normalized, p))
            {
                matched_by = Some(format!("domain_suffix:{}", pat.trim().trim_start_matches('.')));
            }
        }

        // Check domain_keyword patterns.
        if matched_by.is_none() && !is_ip {
            if let Some(kw) = rule.domain_keywords.iter().find(|k| {
                let needle = k.trim().to_ascii_lowercase();
                !needle.is_empty() && normalized.contains(&needle)
            }) {
                matched_by = Some(format!("domain_keyword:{}", kw.trim()));
            }
        }

        // Check IP CIDRs.
        if matched_by.is_none() {
            if let Some(ip) = parsed_ip {
                if let Some(cidr) = rule.ip_cidrs.iter().find(|c| ip_matches_cidr(ip, c)) {
                    matched_by = Some(format!("ip_cidr:{}", cidr.trim()));
                }
            }
        }

        // Check optional process name.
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
            let (kind, label, node_id, region) =
                resolve_exit(&rule.target, nodes, chains, groups, settings.main_node_id.as_deref());
            return RouteTestResult {
                input: raw_input.to_string(),
                normalized_host: normalized,
                is_ip,
                is_private_ip: false,
                route_mode: RouteMode::Rule,
                matched_rule_id: Some(rule.id.clone()),
                matched_rule_title: Some(rule.title_en.clone()),
                matched_by: reason,
                target: rule.target.clone(),
                resolved_exit_kind: kind,
                resolved_exit_label: label,
                resolved_node_id: node_id,
                resolved_node_region: region,
                dns_server,
                dns_reason,
            };
        }
    }

    // 4. Fallback (`final: main-exit`).
    let (kind, label, node_id, region) =
        resolve_exit("main", nodes, chains, groups, settings.main_node_id.as_deref());
    RouteTestResult {
        input: raw_input.to_string(),
        normalized_host: normalized,
        is_ip,
        is_private_ip: false,
        route_mode: RouteMode::Rule,
        matched_rule_id: None,
        matched_rule_title: None,
        matched_by: "final".to_string(),
        target: "main".to_string(),
        resolved_exit_kind: kind,
        resolved_exit_label: label,
        resolved_node_id: node_id,
        resolved_node_region: region,
        dns_server,
        dns_reason,
    }
}
