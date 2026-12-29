use crate::model::{
    AppProxyRule, AppSettings, CompileOutput, DomainOverrideAction, GroupProbeInbound, InboundPort,
    MissingAppTargetWarning, MissingChainWarning, NodeIR, OutboundGroup, OutboundGroupKind,
    PreflightReport, Protocol, ProxyChain, SimpleRoutingRule,
};
use crate::rule_cache::RuleCache;
use crate::xray_compiler::{
    build_xray_sidecar_config, compile_xray_outbound, compile_xray_reverse_relay_outbound,
    XrayBridgeAllocator, XrayBridgeInbound, XrayReverseRelayOutbound,
};
use anyhow::{anyhow, Context, Result};
use bypax_ipc::AppProxyTargetBinding;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::process::Command;

/// RFC 6598 Shared Address Space (CGNAT / Tailscale / NetBird / EasyTier / WireGuard mesh).
/// sing-box `ip_is_private` covers RFC 1918, loopback, link-local, and IPv6 ULA (`fc00::/7`),
/// but does NOT match `100.64.0.0/10`, so we emit an explicit direct rule alongside it.
pub const CGNAT_MESH_CIDRS: &[&str] = &["100.64.0.0/10"];

/// Standard LAN and mesh VPN internal DNS suffixes that must always bypass remote proxies
/// and resolve through the host OS resolver rather than public DoH or FakeIP.
pub const MESH_AND_LOCAL_DOMAIN_SUFFIXES: &[&str] = &[
    "local",
    "lan",
    "localhost",
    "localdomain",
    "home.arpa",
    "internal",
    "ts.net",
    "netbird.selfhosted",
    "netbird.cloud",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompilePlatform {
    Windows,
    MacOs,
    Linux,
}

impl CompilePlatform {
    pub fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            CompilePlatform::Windows
        }
        #[cfg(target_os = "macos")]
        {
            CompilePlatform::MacOs
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            CompilePlatform::Linux
        }
    }
}

pub struct CompileInput<'a> {
    pub nodes: &'a [NodeIR],
    pub chains: &'a [ProxyChain],
    pub groups: &'a [OutboundGroup],
    pub rules: &'a [SimpleRoutingRule],
    pub app_rules: &'a [AppProxyRule],
    pub extra_ports: &'a [InboundPort],
    pub settings: &'a AppSettings,
    pub control_secret: &'a str,
    pub cache_db_path: Option<&'a Path>,
    pub rule_cache: Option<&'a RuleCache>,
    pub platform: CompilePlatform,
}

pub fn group_outbound_tag(group_id: &str) -> String {
    let clean: String = group_id
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    if trimmed.is_empty() {
        "grp-default".to_string()
    } else if trimmed.starts_with("grp-") {
        trimmed.to_string()
    } else {
        format!("grp-{}", trimmed)
    }
}

pub fn auto_group_outbound_tag(group_id: &str) -> String {
    format!("auto-{}", group_outbound_tag(group_id))
}

pub fn chain_outbound_tag(chain_id: &str) -> String {
    let clean: String = chain_id
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    if trimmed.is_empty() {
        "chain-default".to_string()
    } else {
        format!("chain-{}", trimmed)
    }
}

pub fn validate_chain_hops(
    chain: &ProxyChain,
    node_map: &HashMap<&str, &NodeIR>,
) -> std::result::Result<(), Vec<String>> {
    if !chain.enabled || chain.hops.is_empty() {
        return Err(Vec::new());
    }
    let mut seen: HashSet<&str> = HashSet::new();
    let mut missing: Vec<String> = Vec::new();
    for hop in &chain.hops {
        let trimmed = hop.trim();
        if trimmed.is_empty() || !seen.insert(trimmed) {
            missing.push(hop.clone());
            continue;
        }
        if !node_map.contains_key(trimmed) {
            missing.push(trimmed.to_string());
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

pub fn sanitize_auth_suffix(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('_');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Builds deterministic target-to-`auth_user` bindings shared between `SingBox114Compiler`
/// and `bypax-appproxy` (Windows single-port SOCKS5 multiplexing).
pub fn build_app_proxy_target_bindings(
    app_rules: &[AppProxyRule],
    nodes: &[NodeIR],
    chains: &[ProxyChain],
) -> Vec<AppProxyTargetBinding> {
    build_app_proxy_target_bindings_with_groups(app_rules, nodes, chains, &[])
}

pub fn build_app_proxy_target_bindings_with_groups(
    app_rules: &[AppProxyRule],
    nodes: &[NodeIR],
    chains: &[ProxyChain],
    groups: &[OutboundGroup],
) -> Vec<AppProxyTargetBinding> {
    let node_map: HashMap<&str, &NodeIR> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let chain_map: HashMap<&str, &ProxyChain> = chains.iter().map(|c| (c.id.as_str(), c)).collect();
    let group_map: HashMap<&str, &OutboundGroup> =
        groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let mut map: BTreeMap<String, AppProxyTargetBinding> = BTreeMap::new();
    map.insert(
        "follow".to_string(),
        AppProxyTargetBinding {
            target: "follow".to_string(),
            auth_user: "bx_follow".to_string(),
            local_action: None,
        },
    );
    map.insert(
        "main".to_string(),
        AppProxyTargetBinding {
            target: "main".to_string(),
            auth_user: "bx_main".to_string(),
            local_action: None,
        },
    );
    map.insert(
        "direct".to_string(),
        AppProxyTargetBinding {
            target: "direct".to_string(),
            auth_user: String::new(),
            local_action: Some("direct".to_string()),
        },
    );
    map.insert(
        "reject".to_string(),
        AppProxyTargetBinding {
            target: "reject".to_string(),
            auth_user: String::new(),
            local_action: Some("reject".to_string()),
        },
    );

    for rule in app_rules.iter().filter(|r| r.enabled) {
        let t = rule.target.trim();
        if t.is_empty() || map.contains_key(t) {
            continue;
        }
        if let Some(region) = t.strip_prefix("auto:") {
            map.insert(
                t.to_string(),
                AppProxyTargetBinding {
                    target: t.to_string(),
                    auth_user: format!("bx_auto_{}", sanitize_auth_suffix(region)),
                    local_action: None,
                },
            );
        } else if let Some(group_id) = t.strip_prefix("group:") {
            let valid = group_map
                .get(group_id)
                .is_some_and(|g| !g.members.is_empty());
            map.insert(
                t.to_string(),
                AppProxyTargetBinding {
                    target: t.to_string(),
                    auth_user: if valid {
                        format!("bx_group_{}", sanitize_auth_suffix(group_id))
                    } else {
                        "bx_follow".to_string()
                    },
                    local_action: None,
                },
            );
        } else if let Some(chain_id) = t.strip_prefix("chain:") {
            let valid = chain_map
                .get(chain_id)
                .is_some_and(|c| validate_chain_hops(c, &node_map).is_ok());
            map.insert(
                t.to_string(),
                AppProxyTargetBinding {
                    target: t.to_string(),
                    auth_user: if valid {
                        format!("bx_chain_{}", sanitize_auth_suffix(chain_id))
                    } else {
                        "bx_follow".to_string()
                    },
                    local_action: None,
                },
            );
        } else {
            let clean_id = t.strip_prefix("node:").unwrap_or(t);
            if node_map.contains_key(clean_id) {
                map.insert(
                    t.to_string(),
                    AppProxyTargetBinding {
                        target: t.to_string(),
                        auth_user: format!("bx_node_{}", sanitize_auth_suffix(clean_id)),
                        local_action: None,
                    },
                );
            } else {
                // Deleted/missing node safely falls back to `bx_follow`.
                map.insert(
                    t.to_string(),
                    AppProxyTargetBinding {
                        target: t.to_string(),
                        auth_user: "bx_follow".to_string(),
                        local_action: None,
                    },
                );
            }
        }
    }

    map.into_values().collect()
}

pub struct SingBox114Compiler;

pub(crate) struct XrayCompileAccumulator {
    pub alloc: XrayBridgeAllocator,
    pub inbounds: Vec<XrayBridgeInbound>,
    pub outbounds: Vec<Value>,
    pub bridged_node_ids: BTreeSet<String>,
    pub probe_ports: Vec<u16>,
    pub front_relay_port: Option<u16>,
    pub reverse_relays: Vec<(String, String)>,
}

impl XrayCompileAccumulator {
    pub fn new(alloc: XrayBridgeAllocator) -> Self {
        Self {
            alloc,
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            bridged_node_ids: BTreeSet::new(),
            probe_ports: Vec::new(),
            front_relay_port: None,
            reverse_relays: Vec::new(),
        }
    }

    pub fn add_bridge_to_singbox(
        &mut self,
        sb_outbounds: &mut Vec<Value>,
        sb_tag: &str,
        xray_out_tag: &str,
    ) -> Result<u16> {
        let idx = self.alloc.next_bridge_id();
        let port = self.alloc.allocate_port()?;
        let auth_user = format!("xb_{}", idx);
        let auth_pass = self.alloc.secret().to_string();
        let inbound_tag = format!("xr-in-{}", idx);
        self.inbounds.push(XrayBridgeInbound {
            inbound_tag,
            listen_port: port,
            auth_user: auth_user.clone(),
            auth_pass: auth_pass.clone(),
            target_outbound_tag: xray_out_tag.to_string(),
        });
        self.probe_ports.push(port);
        sb_outbounds.push(json!({
            "type": "socks",
            "tag": sb_tag,
            "server": "127.0.0.1",
            "server_port": port,
            "version": "5",
            "username": auth_user,
            "password": auth_pass,
        }));
        Ok(port)
    }

    pub fn add_reverse_relay(&mut self, singbox_front_tag: &str) -> Result<String> {
        let relay_port = match self.front_relay_port {
            Some(p) => p,
            None => {
                let p = self.alloc.allocate_port()?;
                self.front_relay_port = Some(p);
                p
            }
        };
        let r_idx = self.reverse_relays.len();
        let auth_user = format!("xf_{}", r_idx);
        let xr_front_tag = format!("xr-front-{}", r_idx);
        self.reverse_relays
            .push((auth_user.clone(), singbox_front_tag.to_string()));
        self.outbounds
            .push(compile_xray_reverse_relay_outbound(&XrayReverseRelayOutbound {
                tag: xr_front_tag.clone(),
                singbox_relay_port: relay_port,
                auth_user,
                auth_pass: self.alloc.secret().to_string(),
            }));
        Ok(xr_front_tag)
    }

    pub fn has_xray_bridges(&self) -> bool {
        !self.inbounds.is_empty()
    }

    pub fn build_singbox_front_relay_inbound(&self) -> Option<Value> {
        let port = self.front_relay_port?;
        if self.reverse_relays.is_empty() {
            return None;
        }
        let secret = self.alloc.secret();
        let users: Vec<Value> = self
            .reverse_relays
            .iter()
            .map(|(user, _)| json!({ "username": user, "password": secret }))
            .collect();
        Some(json!({
            "type": "socks",
            "tag": "xray-front-relay",
            "listen": "127.0.0.1",
            "listen_port": port,
            "users": users,
        }))
    }

    pub fn build_singbox_front_relay_rules(&self) -> Vec<Value> {
        self.reverse_relays
            .iter()
            .map(|(auth_user, front_tag)| {
                json!({
                    "inbound": ["xray-front-relay"],
                    "auth_user": [auth_user],
                    "outbound": front_tag,
                })
            })
            .collect()
    }
}

/// Inductive N-hop `ProxyChain` compiler supporting all 4 hop transitions:
/// `Native -> Native`, `Native -> Xray` (via `xray-front-relay`), `Xray -> Xray` (in-process
/// `sockopt.dialerProxy`), and `Xray -> Native` (via loopback SOCKS5 bridge).
pub(crate) fn compile_chain_hops_inductive(
    chain: &ProxyChain,
    node_map: &HashMap<&str, &NodeIR>,
    sb_outbounds: &mut Vec<Value>,
    sb_endpoints: &mut Vec<Value>,
    xray_acc: &mut XrayCompileAccumulator,
) -> Result<()> {
    enum PrevHop {
        None,
        Native {
            sb_tag: String,
        },
        Xray {
            xray_out_tag: String,
            sb_bridge_tag: Option<String>,
            hop_idx: usize,
        },
    }

    let base_tag = chain_outbound_tag(&chain.id);
    let hop_count = chain.hops.len();
    let mut prev = PrevHop::None;

    for (idx, hop_id) in chain.hops.iter().enumerate() {
        let Some(node) = node_map.get(hop_id.as_str()) else {
            continue;
        };
        let is_last = idx + 1 == hop_count;
        let sb_tag = if is_last {
            base_tag.clone()
        } else {
            format!("{}-hop-{}", base_tag, idx)
        };

        if !node.requires_xray_sidecar() {
            let prev_detour = match prev {
                PrevHop::None => None,
                PrevHop::Native { sb_tag: prev_sb } => Some(prev_sb),
                PrevHop::Xray {
                    xray_out_tag,
                    sb_bridge_tag,
                    hop_idx,
                } => {
                    let bridge_tag = match sb_bridge_tag {
                        Some(existing) => existing,
                        None => {
                            let tag = format!("{}-hop-{}", base_tag, hop_idx);
                            xray_acc.add_bridge_to_singbox(sb_outbounds, &tag, &xray_out_tag)?;
                            tag
                        }
                    };
                    Some(bridge_tag)
                }
            };

            if node.protocol == Protocol::Wireguard {
                sb_endpoints.push(compile_wireguard_endpoint_with_overrides(
                    node,
                    Some(&sb_tag),
                    prev_detour.as_deref(),
                ));
            } else {
                sb_outbounds.push(compile_proxy_outbound_with_overrides(
                    node,
                    Some(&sb_tag),
                    prev_detour.as_deref(),
                ));
            }
            prev = PrevHop::Native { sb_tag };
        } else {
            let dialer_proxy = match prev {
                PrevHop::None => None,
                PrevHop::Native { sb_tag: prev_sb } => {
                    Some(xray_acc.add_reverse_relay(&prev_sb)?)
                }
                PrevHop::Xray { xray_out_tag, .. } => Some(xray_out_tag),
            };
            let xr_out_tag = format!("xr-out-{}", xray_acc.alloc.next_bridge_id());
            let compiled = compile_xray_outbound(node, &xr_out_tag, dialer_proxy.as_deref())?;
            xray_acc.outbounds.push(compiled);
            xray_acc.bridged_node_ids.insert(node.id.clone());

            let sb_bridge_tag = if is_last {
                xray_acc.add_bridge_to_singbox(sb_outbounds, &base_tag, &xr_out_tag)?;
                Some(base_tag.clone())
            } else {
                None
            };
            prev = PrevHop::Xray {
                xray_out_tag: xr_out_tag,
                sb_bridge_tag,
                hop_idx: idx,
            };
        }
    }
    Ok(())
}

fn has_detour_cycle(
    start_id: &str,
    node_map: &HashMap<&str, &NodeIR>,
    reachable: &BTreeSet<String>,
) -> bool {
    let mut visited: HashSet<&str> = HashSet::new();
    let mut cur = start_id;
    while visited.insert(cur) {
        let Some(node) = node_map.get(cur) else {
            return false;
        };
        let Some(ref next_id) = node.detour else {
            return false;
        };
        if !reachable.contains(next_id) {
            return false;
        }
        if next_id == start_id {
            return true;
        }
        cur = next_id.as_str();
    }
    false
}

/// Emits reachable standalone nodes (with transitive `node.detour` across native & Xray cores).
pub(crate) fn compile_standalone_nodes_with_xray(
    reachable: &BTreeSet<String>,
    node_map: &HashMap<&str, &NodeIR>,
    sb_outbounds: &mut Vec<Value>,
    sb_endpoints: &mut Vec<Value>,
    xray_acc: &mut XrayCompileAccumulator,
) -> Result<()> {
    let mut xray_node_tags: HashMap<String, String> = HashMap::new();
    for id in reachable {
        if let Some(node) = node_map.get(id.as_str()) {
            if node.requires_xray_sidecar() {
                let tag = format!("xr-node-{}", xray_acc.alloc.next_bridge_id());
                xray_node_tags.insert(id.clone(), tag);
            }
        }
    }

    for id in reachable {
        let Some(node) = node_map.get(id.as_str()) else {
            continue;
        };
        if !node.requires_xray_sidecar() {
            if node.protocol == Protocol::Wireguard {
                sb_endpoints.push(compile_wireguard_endpoint(node));
            } else {
                sb_outbounds.push(compile_proxy_outbound(node));
            }
        } else {
            let xr_tag = xray_node_tags
                .get(id)
                .cloned()
                .unwrap_or_else(|| format!("xr-node-{}", xray_acc.alloc.next_bridge_id()));
            let dialer_proxy = if has_detour_cycle(id, node_map, reachable) {
                None
            } else if let Some(ref detour_id) = node.detour {
                if detour_id != id && reachable.contains(detour_id) {
                    if let Some(dep_xr_tag) = xray_node_tags.get(detour_id) {
                        Some(dep_xr_tag.clone())
                    } else if node_map.contains_key(detour_id.as_str()) {
                        Some(xray_acc.add_reverse_relay(detour_id)?)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let compiled = compile_xray_outbound(node, &xr_tag, dialer_proxy.as_deref())?;
            xray_acc.outbounds.push(compiled);
            xray_acc.bridged_node_ids.insert(node.id.clone());
            xray_acc.add_bridge_to_singbox(sb_outbounds, &node.id, &xr_tag)?;
        }
    }
    Ok(())
}

fn pick_fallback_main_node(nodes: &[NodeIR], allow_xray: bool) -> Option<&NodeIR> {
    if !allow_xray {
        if let Some(native) = nodes.iter().find(|n| !n.requires_xray_sidecar()) {
            return Some(native);
        }
    }
    nodes.first()
}

impl SingBox114Compiler {
    /// Backward-compatible compilation entry point (compiles without an installed Xray binary).
    pub fn compile(input: &CompileInput<'_>) -> Result<CompileOutput> {
        Self::compile_with_xray(input, None)
    }

    /// Compiles Bypax's plain-language model into a strict zero-deprecation
    /// `sing-box v1.14+` configuration plus an optional stateless Xray v26 loopback
    /// sidecar configuration whenever any reachable node or chain hop requires Xray.
    pub fn compile_with_xray(
        input: &CompileInput<'_>,
        xray_binary_path: Option<&Path>,
    ) -> Result<CompileOutput> {
        Self::compile_with_xray_and_probe_port(input, xray_binary_path, None)
    }

    /// Same as `compile_with_xray`, with an optional process-stable loopback port pinned for
    /// the internal `group-probe-in` inbound so repeated compiles produce identical JSON hashes.
    pub fn compile_with_xray_and_probe_port(
        input: &CompileInput<'_>,
        xray_binary_path: Option<&Path>,
        group_probe_port: Option<u16>,
    ) -> Result<CompileOutput> {
        let mut alloc = XrayBridgeAllocator::new();
        if let Some(port) = group_probe_port {
            alloc = alloc.with_group_probe_port(port);
        }
        Self::compile_with_xray_allocator(input, xray_binary_path, &mut alloc)
    }

    /// Deterministic test-friendly entry point accepting a caller-supplied `XrayBridgeAllocator`.
    pub fn compile_with_xray_allocator(
        input: &CompileInput<'_>,
        xray_binary_path: Option<&Path>,
        bridge_alloc: &mut XrayBridgeAllocator,
    ) -> Result<CompileOutput> {
        let allow_xray_in_auto = xray_binary_path.is_some();
        let node_map: HashMap<&str, &NodeIR> =
            input.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let chain_map: HashMap<&str, &ProxyChain> =
            input.chains.iter().map(|c| (c.id.as_str(), c)).collect();
        let group_map: HashMap<&str, &OutboundGroup> =
            input.groups.iter().map(|g| (g.id.as_str(), g)).collect();

        // Collect all referenced logical auto-groups, concrete node IDs, proxy chains, and outbound groups.
        let mut needed_autos: BTreeSet<String> = BTreeSet::new();
        let mut reachable: BTreeSet<String> = BTreeSet::new();
        let mut reachable_chains: BTreeSet<String> = BTreeSet::new();
        let mut reachable_groups: BTreeSet<String> = BTreeSet::new();
        let mut visited_groups: HashSet<String> = HashSet::new();
        let mut missing_app_rule_targets: Vec<MissingAppTargetWarning> = Vec::new();
        let mut missing_chain_warnings: Vec<MissingChainWarning> = Vec::new();
        let mut warned_chains: HashSet<String> = HashSet::new();

        // Pick active main exit (supports `group:<id>`, `chain:<id>`, concrete node ID, or first eligible fallback).
        let default_member: String = match input.settings.main_node_id.as_deref() {
            Some(raw) if raw.starts_with("group:") => {
                let gid = raw.trim_start_matches("group:");
                if group_map.contains_key(gid) {
                    collect_target_reachability(
                        raw,
                        &node_map,
                        &chain_map,
                        &group_map,
                        input.nodes,
                        allow_xray_in_auto,
                        &mut needed_autos,
                        &mut reachable,
                        &mut reachable_chains,
                        &mut reachable_groups,
                        &mut visited_groups,
                        &mut missing_chain_warnings,
                        &mut warned_chains,
                    );
                    group_outbound_tag(gid)
                } else if let Some(first) =
                    pick_fallback_main_node(input.nodes, allow_xray_in_auto)
                {
                    reachable.insert(first.id.clone());
                    first.id.clone()
                } else {
                    "direct".to_string()
                }
            }
            Some(raw) if raw.starts_with("chain:") => {
                let cid = raw.trim_start_matches("chain:");
                match chain_map.get(cid) {
                    Some(c) => match validate_chain_hops(c, &node_map) {
                        Ok(()) => {
                            reachable_chains.insert(c.id.clone());
                            chain_outbound_tag(&c.id)
                        }
                        Err(missing) => {
                            if !missing.is_empty() && warned_chains.insert(c.id.clone()) {
                                missing_chain_warnings.push(MissingChainWarning {
                                    chain_id: c.id.clone(),
                                    chain_name: c.name.clone(),
                                    missing_hop_ids: missing,
                                });
                            }
                            if let Some(first) =
                                pick_fallback_main_node(input.nodes, allow_xray_in_auto)
                            {
                                reachable.insert(first.id.clone());
                                first.id.clone()
                            } else {
                                "direct".to_string()
                            }
                        }
                    },
                    None => {
                        if let Some(first) =
                            pick_fallback_main_node(input.nodes, allow_xray_in_auto)
                        {
                            reachable.insert(first.id.clone());
                            first.id.clone()
                        } else {
                            "direct".to_string()
                        }
                    }
                }
            }
            Some(id) if node_map.contains_key(id) => {
                reachable.insert(id.to_string());
                id.to_string()
            }
            _ => {
                if input.settings.router.enabled {
                    if let Some(first_grp) = input.groups.iter().find(|g| !g.members.is_empty()) {
                        let ref_str = format!("group:{}", first_grp.id);
                        collect_target_reachability(
                            &ref_str,
                            &node_map,
                            &chain_map,
                            &group_map,
                            input.nodes,
                            allow_xray_in_auto,
                            &mut needed_autos,
                            &mut reachable,
                            &mut reachable_chains,
                            &mut reachable_groups,
                            &mut visited_groups,
                            &mut missing_chain_warnings,
                            &mut warned_chains,
                        );
                        group_outbound_tag(&first_grp.id)
                    } else if let Some(first) =
                        pick_fallback_main_node(input.nodes, allow_xray_in_auto)
                    {
                        reachable.insert(first.id.clone());
                        first.id.clone()
                    } else {
                        "direct".to_string()
                    }
                } else if let Some(first) = pick_fallback_main_node(input.nodes, allow_xray_in_auto)
                {
                    reachable.insert(first.id.clone());
                    first.id.clone()
                } else {
                    "direct".to_string()
                }
            }
        };

        // In router mode, keep all configured non-empty OutboundGroups reachable so the gateway
        // `main-exit` selector can switch between any machine group in 0ms without core restart.
        if input.settings.router.enabled {
            for grp in input.groups.iter().filter(|g| !g.members.is_empty()) {
                let ref_str = format!("group:{}", grp.id);
                collect_target_reachability(
                    &ref_str,
                    &node_map,
                    &chain_map,
                    &group_map,
                    input.nodes,
                    allow_xray_in_auto,
                    &mut needed_autos,
                    &mut reachable,
                    &mut reachable_chains,
                    &mut reachable_groups,
                    &mut visited_groups,
                    &mut missing_chain_warnings,
                    &mut warned_chains,
                );
            }
        }

        // Always collect targets from enabled rules, extra ports, app rules, and remote DNS detour
        // so 0ms live `clash_mode` switching between direct / global / rule works without restarting core.
        for port in input.extra_ports.iter().filter(|p| p.enabled) {
            collect_target_reachability(
                &port.target,
                &node_map,
                &chain_map,
                &group_map,
                input.nodes,
                allow_xray_in_auto,
                &mut needed_autos,
                &mut reachable,
                &mut reachable_chains,
                &mut reachable_groups,
                &mut visited_groups,
                &mut missing_chain_warnings,
                &mut warned_chains,
            );
        }
        for rule in input.rules.iter().filter(|r| r.enabled) {
            collect_target_reachability(
                &rule.target,
                &node_map,
                &chain_map,
                &group_map,
                input.nodes,
                allow_xray_in_auto,
                &mut needed_autos,
                &mut reachable,
                &mut reachable_chains,
                &mut reachable_groups,
                &mut visited_groups,
                &mut missing_chain_warnings,
                &mut warned_chains,
            );
        }
        for app_rule in input.app_rules.iter().filter(|r| r.enabled) {
            let target = app_rule.target.trim();
            if matches!(target, "" | "follow" | "main" | "direct" | "reject") {
                continue;
            }
            if target.starts_with("auto:") || target.starts_with("group:") {
                collect_target_reachability(
                    target,
                    &node_map,
                    &chain_map,
                    &group_map,
                    input.nodes,
                    allow_xray_in_auto,
                    &mut needed_autos,
                    &mut reachable,
                    &mut reachable_chains,
                    &mut reachable_groups,
                    &mut visited_groups,
                    &mut missing_chain_warnings,
                    &mut warned_chains,
                );
            } else if let Some(cid) = target.strip_prefix("chain:") {
                let ok = chain_map
                    .get(cid)
                    .map(|c| match validate_chain_hops(c, &node_map) {
                        Ok(()) => {
                            reachable_chains.insert(c.id.clone());
                            true
                        }
                        Err(missing) => {
                            if !missing.is_empty() && warned_chains.insert(c.id.clone()) {
                                missing_chain_warnings.push(MissingChainWarning {
                                    chain_id: c.id.clone(),
                                    chain_name: c.name.clone(),
                                    missing_hop_ids: missing,
                                });
                            }
                            false
                        }
                    })
                    .unwrap_or(false);
                if !ok {
                    missing_app_rule_targets.push(MissingAppTargetWarning {
                        rule_id: app_rule.id.clone(),
                        rule_name: app_rule.name.clone(),
                        original_target: target.to_string(),
                        fallback_target: "follow".to_string(),
                    });
                }
            } else {
                let clean_id = target.strip_prefix("node:").unwrap_or(target);
                if node_map.contains_key(clean_id) {
                    reachable.insert(clean_id.to_string());
                } else {
                    missing_app_rule_targets.push(MissingAppTargetWarning {
                        rule_id: app_rule.id.clone(),
                        rule_name: app_rule.name.clone(),
                        original_target: target.to_string(),
                        fallback_target: "follow".to_string(),
                    });
                }
            }
        }
        collect_target_reachability(
            &input.settings.dns_remote_detour,
            &node_map,
            &chain_map,
            &group_map,
            input.nodes,
            allow_xray_in_auto,
            &mut needed_autos,
            &mut reachable,
            &mut reachable_chains,
            &mut reachable_groups,
            &mut visited_groups,
            &mut missing_chain_warnings,
            &mut warned_chains,
        );

        // Expand chained proxy detours transitively so no dangling detour tag is produced.
        let mut queue: Vec<String> = reachable.iter().cloned().collect();
        let mut visited: HashSet<String> = reachable.iter().cloned().collect();
        while let Some(id) = queue.pop() {
            if let Some(node) = node_map.get(id.as_str()) {
                if let Some(ref detour_id) = node.detour {
                    if node_map.contains_key(detour_id.as_str()) && visited.insert(detour_id.clone())
                    {
                        reachable.insert(detour_id.clone());
                        queue.push(detour_id.clone());
                    }
                }
            }
        }

        // Determine active platform capture topology (mutually exclusive: TUN vs App Proxy).
        let router_active = input.settings.router.enabled;
        let router_transparent_active = router_active
            && input
                .settings
                .router
                .transparent_mode
                .eq_ignore_ascii_case("redirect_tproxy");
        let windows_app_proxy_active = !router_active
            && input.platform == CompilePlatform::Windows
            && input.settings.app_proxy_enabled
            && !input.settings.tun_enabled;
        let macos_app_proxy_active = !router_active
            && input.platform == CompilePlatform::MacOs
            && input.settings.app_proxy_enabled
            && !input.settings.tun_enabled;
        let emit_tun_inbound =
            !router_active && (input.settings.tun_enabled || macos_app_proxy_active);

        // Build inbounds: primary mixed port + router transparent/DNS inbounds + enabled dedicated ports.
        let mut inbounds: Vec<Value> = Vec::new();
        let mut reserved_ports: HashSet<u16> = HashSet::new();
        if input.settings.control_port > 0 {
            reserved_ports.insert(input.settings.control_port);
        }

        if router_transparent_active {
            let dns_port = if input.settings.router.dns_in_port == 0 {
                5333
            } else {
                input.settings.router.dns_in_port
            };
            let redir_port = if input.settings.router.redirect_port == 0 {
                5331
            } else {
                input.settings.router.redirect_port
            };
            let tproxy_port = if input.settings.router.tproxy_port == 0 {
                5332
            } else {
                input.settings.router.tproxy_port
            };
            inbounds.push(json!({
                "type": "direct",
                "tag": "dns-in",
                "listen": "::",
                "listen_port": dns_port,
            }));
            inbounds.push(json!({
                "type": "redirect",
                "tag": "redirect-in",
                "listen": "::",
                "listen_port": redir_port,
            }));
            inbounds.push(json!({
                "type": "tproxy",
                "tag": "tproxy-in",
                "listen": "::",
                "listen_port": tproxy_port,
                "network": "udp",
            }));
            reserved_ports.insert(dns_port);
            reserved_ports.insert(redir_port);
            reserved_ports.insert(tproxy_port);
        }

        let extra_overrides_mixed = router_active
            && input
                .extra_ports
                .iter()
                .any(|p| p.enabled && p.port == input.settings.mixed_port);
        let mut primary_mixed_tag: Option<String> = None;
        if input.settings.mixed_port > 0
            && !extra_overrides_mixed
            && !reserved_ports.contains(&input.settings.mixed_port)
        {
            let listen_addr = if input.settings.allow_lan {
                "0.0.0.0"
            } else {
                "127.0.0.1"
            };
            let tag = format!("in-{}", input.settings.mixed_port);
            inbounds.push(json!({
                "type": "mixed",
                "tag": tag,
                "listen": listen_addr,
                "listen_port": input.settings.mixed_port,
            }));
            primary_mixed_tag = Some(tag);
            reserved_ports.insert(input.settings.mixed_port);
        }

        let mut active_extra_ports: Vec<&InboundPort> = Vec::new();
        for p in input.extra_ports.iter().filter(|p| p.enabled && p.port > 0) {
            if reserved_ports.contains(&p.port) {
                continue;
            }
            reserved_ports.insert(p.port);
            active_extra_ports.push(p);

            let p_type = match p.protocol.trim().to_ascii_lowercase().as_str() {
                "socks" | "socks5" => "socks",
                "http" => "http",
                _ => "mixed",
            };
            let default_p_listen = if p.allow_lan || input.settings.allow_lan {
                "0.0.0.0"
            } else {
                "127.0.0.1"
            };
            let p_listen = p
                .listen_addr
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_p_listen);
            let mut in_obj = Map::new();
            in_obj.insert("type".to_string(), json!(p_type));
            in_obj.insert("tag".to_string(), json!(p.id));
            in_obj.insert("listen".to_string(), json!(p_listen));
            in_obj.insert("listen_port".to_string(), json!(p.port));

            let port_creds = match (
                p.username.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                p.password.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            ) {
                (Some(u), Some(pw)) => Some((u, pw)),
                _ if router_active && input.settings.router.port_auth_enabled => match (
                    input
                        .settings
                        .router
                        .port_auth_username
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    input
                        .settings
                        .router
                        .port_auth_password
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) {
                    (Some(u), Some(pw)) => Some((u, pw)),
                    _ => None,
                },
                _ => None,
            };
            if let Some((u, pw)) = port_creds {
                in_obj.insert(
                    "users".to_string(),
                    json!([{ "username": u, "password": pw }]),
                );
            }
            inbounds.push(Value::Object(in_obj));
        }

        let mut win_app_auth_routes: Vec<(String, String)> = Vec::new();
        if windows_app_proxy_active {
            let bindings = build_app_proxy_target_bindings_with_groups(
                input.app_rules,
                input.nodes,
                input.chains,
                input.groups,
            );
            let mut users: Vec<Value> = Vec::new();
            let mut seen_users: BTreeSet<String> = BTreeSet::new();

            for binding in bindings {
                if binding.local_action.is_some() || binding.auth_user.is_empty() {
                    continue;
                }
                if seen_users.insert(binding.auth_user.clone()) {
                    users.push(json!({
                        "username": binding.auth_user,
                        "password": input.control_secret,
                    }));
                    if binding.auth_user != "bx_follow" {
                        win_app_auth_routes.push((binding.auth_user, binding.target));
                    }
                }
            }

            let app_port = if input.settings.app_proxy_port == 0 {
                10818
            } else {
                input.settings.app_proxy_port
            };
            reserved_ports.insert(app_port);
            inbounds.push(json!({
                "type": "socks",
                "tag": "app-proxy-in",
                "listen": "127.0.0.1",
                "listen_port": app_port,
                "users": users,
            }));
        }

        if emit_tun_inbound {
            let addr = if input.settings.tun_inet4_address.trim().is_empty() {
                "172.19.0.1/30"
            } else {
                input.settings.tun_inet4_address.trim()
            };
            let stack = match input.settings.tun_stack.as_str() {
                "system" | "gvisor" | "mixed" => input.settings.tun_stack.as_str(),
                _ => "mixed",
            };
            let mtu = input.settings.tun_mtu.clamp(1280, 65535);
            let strict_route = if macos_app_proxy_active {
                false
            } else {
                input.settings.tun_strict_route
            };

            let mut tun_obj = Map::new();
            tun_obj.insert("type".to_string(), json!("tun"));
            tun_obj.insert("tag".to_string(), json!("tun-in"));

            // macOS requires `utun[0-9]+` interface names; omit interface_name on macOS unless
            // explicitly a `utun` name so sing-box picks an unused utun interface cleanly.
            let raw_iface = input.settings.tun_interface_name.trim();
            if input.platform == CompilePlatform::MacOs {
                if raw_iface.starts_with("utun") {
                    tun_obj.insert("interface_name".to_string(), json!(raw_iface));
                }
            } else {
                let iface = if raw_iface.is_empty() {
                    "bypax-tun0"
                } else {
                    raw_iface
                };
                tun_obj.insert("interface_name".to_string(), json!(iface));
            }

            tun_obj.insert("address".to_string(), json!([addr]));
            tun_obj.insert("mtu".to_string(), json!(mtu));
            tun_obj.insert("stack".to_string(), json!(stack));
            tun_obj.insert(
                "auto_route".to_string(),
                json!(if macos_app_proxy_active {
                    true
                } else {
                    input.settings.tun_auto_route
                }),
            );
            tun_obj.insert("strict_route".to_string(), json!(strict_route));

            let mut protected_cidrs: Vec<String> = vec![addr.to_string()];
            if input.settings.dns_fake_ip {
                let fake4 = if input.settings.dns_fake_ip_inet4.trim().is_empty() {
                    "198.18.0.0/15"
                } else {
                    input.settings.dns_fake_ip_inet4.trim()
                };
                let fake6 = if input.settings.dns_fake_ip_inet6.trim().is_empty() {
                    "fc00::/18"
                } else {
                    input.settings.dns_fake_ip_inet6.trim()
                };
                protected_cidrs.push(fake4.to_string());
                protected_cidrs.push(fake6.to_string());
            }

            let raw_exclude_cidrs: Vec<String> = input
                .settings
                .tun_route_exclude_cidrs
                .iter()
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect();
            let exclude_cidrs = subtract_protected_cidrs(&raw_exclude_cidrs, &protected_cidrs);
            if !exclude_cidrs.is_empty() {
                tun_obj.insert("route_exclude_address".to_string(), json!(exclude_cidrs));
            }
            inbounds.push(Value::Object(tun_obj));
        }

        // Build outbounds & v1.14 WireGuard endpoints.
        let mut outbounds: Vec<Value> = Vec::new();
        let mut endpoints: Vec<Value> = Vec::new();
        let mut synthesized_groups: Vec<String> = Vec::new();

        // Always synthesize `main-exit` selector so Control API hot-switch works in 0ms.
        let mut main_selector_members: Vec<String> = Vec::new();
        let mut main_seen: HashSet<String> = HashSet::new();
        for gid in &reachable_groups {
            let tag = group_outbound_tag(gid);
            if main_seen.insert(tag.clone()) {
                main_selector_members.push(tag);
            }
        }
        for nid in &reachable {
            if main_seen.insert(nid.clone()) {
                main_selector_members.push(nid.clone());
            }
        }
        for cid in &reachable_chains {
            let tag = chain_outbound_tag(cid);
            if main_seen.insert(tag.clone()) {
                main_selector_members.push(tag);
            }
        }
        if main_seen.insert("direct".to_string()) {
            main_selector_members.push("direct".to_string());
        }
        let effective_default_member = if main_seen.contains(&default_member) {
            default_member.clone()
        } else {
            main_selector_members
                .first()
                .cloned()
                .unwrap_or_else(|| "direct".to_string())
        };

        outbounds.push(json!({
            "type": "selector",
            "tag": "main-exit",
            "outbounds": main_selector_members,
            "default": effective_default_member,
        }));
        synthesized_groups.push("main-exit".to_string());

        // Synthesize dynamic urltest groups (auto-us, auto-jp, auto-hk, auto-sg, auto-all, auto-regex:*).
        let urltest_interval = if input.settings.urltest_interval.trim().is_empty() {
            "3m"
        } else {
            input.settings.urltest_interval.trim()
        };
        let urltest_tolerance = input.settings.urltest_tolerance.clamp(10, 2000);
        let mut auto_tag_map: HashMap<String, String> = HashMap::new();
        let mut skipped_xray_auto_nodes: usize = 0;
        for auto_key in &needed_autos {
            let tag = auto_target_to_tag(auto_key);
            let (matched, skipped) =
                match_auto_nodes_filtered(auto_key, input.nodes, allow_xray_in_auto);
            skipped_xray_auto_nodes += skipped;
            let members: Vec<String> = if matched.is_empty() {
                vec![effective_default_member.clone()]
            } else {
                matched
            };
            outbounds.push(json!({
                "type": "urltest",
                "tag": tag,
                "outbounds": members,
                "url": input.settings.latency_test_url,
                "interval": urltest_interval,
                "tolerance": urltest_tolerance,
            }));
            synthesized_groups.push(tag.clone());
            auto_tag_map.insert(auto_key.clone(), tag);
        }

        // Synthesize explicit OutboundGroups (machine direct pools, CDN/relay selectors, etc.)
        // and collect concrete member tags so `group-probe-in` can run warm keep-alive RTT probes.
        let mut group_probe_targets: BTreeSet<String> = BTreeSet::new();
        for gid in &reachable_groups {
            let Some(group) = group_map.get(gid.as_str()) else {
                continue;
            };
            let base_tag = group_outbound_tag(&group.id);
            let mut resolved_members: Vec<String> = Vec::new();
            let mut seen_mem: HashSet<String> = HashSet::new();
            for raw_m in &group.members {
                let clean = raw_m.trim().strip_prefix("node:").unwrap_or(raw_m.trim());
                if clean.is_empty() {
                    continue;
                }
                let tag = resolve_compiled_outbound(
                    clean,
                    &auto_tag_map,
                    &reachable,
                    &reachable_chains,
                    &reachable_groups,
                );
                if tag == "reject" || tag == base_tag || tag == "main-exit" {
                    continue;
                }
                if seen_mem.insert(tag.clone()) {
                    if tag != "direct" {
                        group_probe_targets.insert(tag.clone());
                    }
                    resolved_members.push(tag);
                }
            }
            if resolved_members.is_empty() {
                resolved_members.push("direct".to_string());
            }

            let grp_url = group
                .urltest_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&input.settings.latency_test_url);
            let grp_interval = group
                .interval
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(urltest_interval);
            let grp_tol = group.tolerance.unwrap_or(urltest_tolerance).clamp(10, 2000);

            match group.kind {
                OutboundGroupKind::Selector | OutboundGroupKind::Fallback => {
                    let def = group
                        .default_member
                        .as_deref()
                        .map(|m| {
                            let clean = m.trim().strip_prefix("node:").unwrap_or(m.trim());
                            resolve_compiled_outbound(
                                clean,
                                &auto_tag_map,
                                &reachable,
                                &reachable_chains,
                                &reachable_groups,
                            )
                        })
                        .filter(|t| resolved_members.contains(t))
                        .unwrap_or_else(|| resolved_members[0].clone());
                    outbounds.push(json!({
                        "type": "selector",
                        "tag": base_tag,
                        "outbounds": resolved_members,
                        "default": def,
                        "interrupt_exist_connections": false,
                    }));
                    synthesized_groups.push(base_tag);
                }
                OutboundGroupKind::UrlTest => {
                    outbounds.push(json!({
                        "type": "urltest",
                        "tag": base_tag,
                        "outbounds": resolved_members,
                        "url": grp_url,
                        "interval": grp_interval,
                        "tolerance": grp_tol,
                    }));
                    synthesized_groups.push(base_tag);
                }
                OutboundGroupKind::AutoSelector => {
                    let auto_tag = auto_group_outbound_tag(&group.id);
                    outbounds.push(json!({
                        "type": "urltest",
                        "tag": auto_tag,
                        "outbounds": resolved_members,
                        "url": grp_url,
                        "interval": grp_interval,
                        "tolerance": grp_tol,
                    }));
                    let mut sel_members = Vec::with_capacity(resolved_members.len() + 1);
                    sel_members.push(auto_tag.clone());
                    sel_members.extend(resolved_members);
                    let def = group
                        .default_member
                        .as_deref()
                        .map(|m| {
                            let clean = m.trim().strip_prefix("node:").unwrap_or(m.trim());
                            resolve_compiled_outbound(
                                clean,
                                &auto_tag_map,
                                &reachable,
                                &reachable_chains,
                                &reachable_groups,
                            )
                        })
                        .filter(|t| sel_members.contains(t))
                        .unwrap_or_else(|| auto_tag.clone());
                    outbounds.push(json!({
                        "type": "selector",
                        "tag": base_tag,
                        "outbounds": sel_members,
                        "default": def,
                        "interrupt_exist_connections": false,
                    }));
                    synthesized_groups.push(auto_tag);
                    synthesized_groups.push(base_tag);
                }
            }
        }

        // Direct outbound is always present.
        outbounds.push(json!({
            "type": "direct",
            "tag": "direct"
        }));

        // Prepare Xray bridge accumulator using caller-provided allocator.
        let mut xray_acc = XrayCompileAccumulator::new(std::mem::take(bridge_alloc));

        // Emit only the reachable nodes (Tree-Shaking!) across native sing-box & Xray sidecar.
        compile_standalone_nodes_with_xray(
            &reachable,
            &node_map,
            &mut outbounds,
            &mut endpoints,
            &mut xray_acc,
        )?;

        // Synthesize isolated detour hop chains for every reachable ProxyChain (inductive N-hop
        // across all 4 transitions: Native->Native, Native->Xray, Xray->Xray, Xray->Native).
        for cid in &reachable_chains {
            if let Some(chain) = chain_map.get(cid.as_str()) {
                let base_tag = chain_outbound_tag(&chain.id);
                compile_chain_hops_inductive(
                    chain,
                    &node_map,
                    &mut outbounds,
                    &mut endpoints,
                    &mut xray_acc,
                )?;
                synthesized_groups.push(base_tag);
            }
        }

        let xray_required = xray_acc.has_xray_bridges();
        let xray_missing = xray_required && xray_binary_path.is_none();
        if let Some(relay_inbound) = xray_acc.build_singbox_front_relay_inbound() {
            if let Some(p) = relay_inbound["listen_port"].as_u64().and_then(|v| u16::try_from(v).ok()) {
                reserved_ports.insert(p);
            }
            inbounds.push(relay_inbound);
        }
        let xray_config = if xray_required {
            Some(build_xray_sidecar_config(
                &xray_acc.inbounds,
                xray_acc.outbounds.clone(),
                &input.settings.dns_local_server,
                &input.settings.dns_strategy,
                &input.settings.log_level,
            ))
        } else {
            None
        };
        let xray_bridged_node_ids: Vec<String> = xray_acc.bridged_node_ids.iter().cloned().collect();
        let xray_probe_ports: Vec<u16> = xray_acc.probe_ports.clone();
        for &p in &xray_probe_ports {
            reserved_ports.insert(p);
        }

        // Internal loopback SOCKS5 inbound for unified warm-RTT outbound-group health probes.
        // Uses `auth_user` routing so probes share the exact same `strip_handshake` algorithm as
        // `tester.rs` without spawning temporary cores or touching user traffic / clash_mode.
        let mut group_probe: Option<GroupProbeInbound> = None;
        let mut group_probe_rules: Vec<Value> = Vec::new();
        if !group_probe_targets.is_empty() {
            let probe_port = match xray_acc.alloc.group_probe_port() {
                Some(p) if p >= 1024 && !reserved_ports.contains(&p) => p,
                _ => {
                    let mut chosen = None;
                    for _ in 0..16 {
                        let candidate = xray_acc.alloc.allocate_port()?;
                        if !reserved_ports.contains(&candidate) {
                            chosen = Some(candidate);
                            break;
                        }
                    }
                    chosen.ok_or_else(|| anyhow!("Failed to allocate non-colliding group probe port"))?
                }
            };
            reserved_ports.insert(probe_port);

            let probe_password = if !input.control_secret.trim().is_empty() {
                input.control_secret.trim().to_string()
            } else {
                xray_acc.alloc.secret().to_string()
            };

            let mut probe_users: Vec<Value> = Vec::with_capacity(group_probe_targets.len());
            let mut tag_users: BTreeMap<String, String> = BTreeMap::new();
            for (idx, target_tag) in group_probe_targets.iter().enumerate() {
                let auth_user = format!("gp_{}", idx);
                probe_users.push(json!({
                    "username": auth_user,
                    "password": probe_password,
                }));
                group_probe_rules.push(json!({
                    "inbound": ["group-probe-in"],
                    "auth_user": [auth_user],
                    "outbound": target_tag,
                }));
                tag_users.insert(target_tag.clone(), auth_user);
            }

            inbounds.push(json!({
                "type": "socks",
                "tag": "group-probe-in",
                "listen": "127.0.0.1",
                "listen_port": probe_port,
                "users": probe_users,
            }));
            group_probe = Some(GroupProbeInbound {
                port: probe_port,
                password: probe_password,
                tag_users,
            });
        }

        // Build route rules & optional local .srs rule sets (3-tier offline fallback).
        // 1. Reverse-relay rules (`xray-front-relay` -> front hop) and internal `group-probe-in`
        //    health-probe rules MUST be placed FIRST, BEFORE `sniff`, `hijack-dns`, `ip_is_private`,
        //    and `clash_mode`.
        // 2. TUN/utun anti-loop rule for managed `xray` sits immediately after `hijack-dns`
        //    and BEFORE `clash_mode` / `macos_app_proxy_active` / user rules.
        // 3. `clash_mode` rules sit immediately after sniff / hijack-dns / private LAN bypass and
        //    pinned dedicated ports so PATCH /configs {"mode":"direct"|"global"|"rule"} switches
        //    LAN/system traffic in 0ms without disrupting pinned machine-group ports.
        let mut route_rules: Vec<Value> = xray_acc.build_singbox_front_relay_rules();
        route_rules.extend(group_probe_rules);
        if input.settings.sniff_enabled {
            let timeout = input.settings.sniff_timeout.trim();
            if timeout.is_empty() {
                route_rules.push(json!({ "action": "sniff" }));
            } else {
                route_rules.push(json!({ "action": "sniff", "timeout": timeout }));
            }
        }
        if router_transparent_active {
            route_rules.push(json!({ "inbound": ["dns-in"], "action": "hijack-dns" }));
        }
        route_rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
        let force_tun_xray_exempt = emit_tun_inbound && xray_required && xray_binary_path.is_some();
        if force_tun_xray_exempt {
            if let Some(xray_path) = xray_binary_path {
                let raw_path = xray_path.to_string_lossy();
                let clean_path = raw_path.strip_prefix(r"\\?\").unwrap_or(&raw_path);
                route_rules.push(json!({
                    "process_path": [clean_path],
                    "outbound": "direct"
                }));
            }
        }
        route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
        route_rules.push(json!({ "ip_cidr": CGNAT_MESH_CIDRS, "outbound": "direct" }));
        route_rules.push(json!({
            "domain_suffix": MESH_AND_LOCAL_DOMAIN_SUFFIXES,
            "outbound": "direct"
        }));

        // Dedicated ports with `bypass_route_mode: true` sit BEFORE `clash_mode` so switching
        // LAN gateway mode never hijacks remote Mac machine-group ports or Home Direct ports.
        for port in active_extra_ports.iter().filter(|p| p.bypass_route_mode) {
            let clean_target = port.target.trim().strip_prefix("node:").unwrap_or(port.target.trim());
            let resolved = resolve_compiled_outbound(
                clean_target,
                &auto_tag_map,
                &reachable,
                &reachable_chains,
                &reachable_groups,
            );
            if resolved == "reject" {
                route_rules.push(json!({
                    "inbound": [port.id],
                    "action": "reject"
                }));
            } else {
                route_rules.push(json!({
                    "inbound": [port.id],
                    "outbound": resolved
                }));
            }
        }

        let router_direct_suffixes: Vec<String> = if router_active {
            input
                .settings
                .router
                .direct_domain_suffixes
                .iter()
                .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            Vec::new()
        };
        if !router_direct_suffixes.is_empty() {
            route_rules.push(json!({
                "domain_suffix": router_direct_suffixes,
                "outbound": "direct"
            }));
        }

        route_rules.push(json!({ "clash_mode": "direct", "outbound": "direct" }));

        // Return allocator back to caller (dropping held listeners once compile finishes).
        *bridge_alloc = xray_acc.alloc;

        // Windows App Proxy single-port SOCKS5 `auth_user` routing (explicit non-follow pins),
        // plus primary mixed-port `find_process` rules so proxy-aware apps dialing `in-<mixed_port>`
        // still honor explicit App Proxy rules instead of silently bypassing them.
        // `bx_follow` / `target: "follow"` intentionally falls through to clash_mode & routing rules.
        if windows_app_proxy_active {
            for (auth_user, target) in &win_app_auth_routes {
                let clean_target = target.strip_prefix("node:").unwrap_or(target);
                let resolved = resolve_compiled_outbound(
                    clean_target,
                    &auto_tag_map,
                    &reachable,
                    &reachable_chains,
                    &reachable_groups,
                );
                if resolved == "reject" {
                    route_rules.push(json!({
                        "inbound": ["app-proxy-in"],
                        "auth_user": [auth_user],
                        "action": "reject"
                    }));
                } else {
                    route_rules.push(json!({
                        "inbound": ["app-proxy-in"],
                        "auth_user": [auth_user],
                        "outbound": resolved
                    }));
                }
            }

            if let Some(ref mixed_tag) = primary_mixed_tag {
                let mixed_inbounds = vec![mixed_tag.as_str()];
                emit_explicit_process_app_rules(
                    input.app_rules,
                    CompilePlatform::Windows,
                    &mixed_inbounds,
                    &auto_tag_map,
                    &reachable,
                    &reachable_chains,
                    &reachable_groups,
                    &mut route_rules,
                );
            }
        }

        // macOS zero-cert App Proxy path routing over `tun-in` + primary mixed port (`in-<mixed_port>`),
        // paired with a trailing nested `invert: true` direct gate scoped strictly to `tun-in` so
        // unconfigured System Proxy traffic is never forced direct.
        if macos_app_proxy_active {
            let mut explicit_inbounds: Vec<&str> = vec!["tun-in"];
            if let Some(ref mixed_tag) = primary_mixed_tag {
                explicit_inbounds.push(mixed_tag.as_str());
            }

            let all_enabled_proc_matchers = emit_explicit_process_app_rules(
                input.app_rules,
                CompilePlatform::MacOs,
                &explicit_inbounds,
                &auto_tag_map,
                &reachable,
                &reachable_chains,
                &reachable_groups,
                &mut route_rules,
            );

            // Nested `invert: true` direct gate: any `tun-in` flow NOT from an enabled app goes direct.
            if all_enabled_proc_matchers.is_empty() {
                route_rules.push(json!({
                    "inbound": ["tun-in"],
                    "outbound": "direct"
                }));
            } else {
                route_rules.push(json!({
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        { "inbound": ["tun-in"] },
                        {
                            "type": "logical",
                            "mode": "or",
                            "invert": true,
                            "rules": all_enabled_proc_matchers
                        }
                    ],
                    "outbound": "direct"
                }));
            }
        }

        route_rules.push(json!({ "clash_mode": "global", "outbound": "main-exit" }));

        let mut rule_sets: Vec<Value> = Vec::new();
        let mut added_rule_sets: HashSet<String> = HashSet::new();

        // Dedicated extra port bindings with `bypass_route_mode: false` take priority over generic domain rules in rule mode.
        for port in active_extra_ports.iter().filter(|p| !p.bypass_route_mode) {
            let clean_target = port.target.trim().strip_prefix("node:").unwrap_or(port.target.trim());
            let resolved = resolve_compiled_outbound(
                clean_target,
                &auto_tag_map,
                &reachable,
                &reachable_chains,
                &reachable_groups,
            );
            if resolved == "reject" {
                route_rules.push(json!({
                    "inbound": [port.id],
                    "action": "reject"
                }));
            } else {
                route_rules.push(json!({
                    "inbound": [port.id],
                    "outbound": resolved
                }));
            }
        }

        let mut sorted_rules: Vec<&SimpleRoutingRule> =
            input.rules.iter().filter(|r| r.enabled).collect();
        sorted_rules.sort_by_key(|r| r.priority);

        for rule in sorted_rules {
            let mut branches: Vec<Map<String, Value>> = Vec::new();

            // Use local cached .srs file if available, and keep any user-added patterns/keywords/CIDRs
            // as OR branches so custom entries are never silently dropped.
            // If `.srs` is not yet cached locally and `patterns` is empty, emit a minimal offline
            // emergency domain fallback for core rules so offline cold-start never breaks.
            let mut srs_attached = false;
            if let Some(ref srs_tag) = rule.rule_set {
                let tag_clean = srs_tag.trim();
                if !tag_clean.is_empty() {
                    if let Some(cache) = input.rule_cache {
                        if let Some(local_path) = cache.local_srs_path(tag_clean) {
                            if added_rule_sets.insert(tag_clean.to_string()) {
                                rule_sets.push(json!({
                                    "type": "local",
                                    "tag": tag_clean,
                                    "format": "binary",
                                    "path": local_path.to_string_lossy(),
                                }));
                            }
                            let mut b = Map::new();
                            b.insert("rule_set".to_string(), json!([tag_clean]));
                            branches.push(b);
                            srs_attached = true;
                        }
                    }
                    if !srs_attached && rule.patterns.is_empty() {
                        let emergency = offline_srs_fallback_domains(tag_clean);
                        if !emergency.is_empty() {
                            let mut b = Map::new();
                            b.insert("domain_suffix".to_string(), json!(emergency));
                            branches.push(b);
                        }
                    }
                }
            }

            let clean_domains: Vec<String> = rule
                .patterns
                .iter()
                .map(|p| p.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .collect();
            if !clean_domains.is_empty() {
                let mut b = Map::new();
                b.insert("domain_suffix".to_string(), json!(clean_domains));
                branches.push(b);
            }

            let clean_keywords: Vec<String> = rule
                .domain_keywords
                .iter()
                .map(|k| k.trim().to_ascii_lowercase())
                .filter(|k| !k.is_empty())
                .collect();
            if !clean_keywords.is_empty() {
                let mut b = Map::new();
                b.insert("domain_keyword".to_string(), json!(clean_keywords));
                branches.push(b);
            }

            let clean_cidrs: Vec<String> = rule
                .ip_cidrs
                .iter()
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect();
            if !clean_cidrs.is_empty() {
                let mut b = Map::new();
                b.insert("ip_cidr".to_string(), json!(clean_cidrs));
                branches.push(b);
            }

            let clean_procs: Vec<String> = rule
                .process_names
                .iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
            if !clean_procs.is_empty() {
                let mut b = Map::new();
                b.insert("process_name".to_string(), json!(clean_procs));
                branches.push(b);
            }

            let clean_protocols: Vec<String> = rule
                .protocols
                .iter()
                .map(|p| p.trim().to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .collect();
            if !clean_protocols.is_empty() {
                let mut b = Map::new();
                b.insert("protocol".to_string(), json!(clean_protocols));
                branches.push(b);
            }

            if branches.is_empty() {
                continue;
            }

            let mut rule_obj = if branches.len() == 1 {
                branches.remove(0)
            } else {
                let mut logical = Map::new();
                logical.insert("type".to_string(), json!("logical"));
                logical.insert("mode".to_string(), json!("or"));
                logical.insert(
                    "rules".to_string(),
                    Value::Array(branches.into_iter().map(Value::Object).collect()),
                );
                logical
            };

            let resolved = resolve_compiled_outbound(
                &rule.target,
                &auto_tag_map,
                &reachable,
                &reachable_chains,
                &reachable_groups,
            );
            if resolved == "reject" {
                rule_obj.insert("action".to_string(), json!("reject"));
            } else {
                rule_obj.insert("outbound".to_string(), json!(resolved));
            }
            route_rules.push(Value::Object(rule_obj));
        }

        let final_outbound = "main-exit";

        // Strict sing-box v1.14+ DNS section honoring user-configured local/remote/bootstrap DNS,
        // detour, strategy, hosts, custom rules, cache behavior, and optional FakeIP mode.
        let mut dns_servers: Vec<Value> = Vec::new();
        let (local_srv, local_needs_boot) = compile_dns_server(
            "dns-local",
            &input.settings.dns_local_server,
            None,
        );
        let remote_detour_resolved = resolve_compiled_outbound(
            &input.settings.dns_remote_detour,
            &auto_tag_map,
            &reachable,
            &reachable_chains,
            &reachable_groups,
        );
        let remote_detour_opt = if remote_detour_resolved == "direct"
            || remote_detour_resolved == "reject"
            || input.settings.dns_remote_detour.trim().eq_ignore_ascii_case("direct")
        {
            None
        } else {
            Some(remote_detour_resolved.as_str())
        };
        let (remote_srv, remote_needs_boot) = compile_dns_server(
            "dns-remote",
            &input.settings.dns_remote_server,
            remote_detour_opt,
        );
        if local_needs_boot || remote_needs_boot {
            let boot_srv = if input.settings.dns_bootstrap_server.trim().is_empty() {
                "223.5.5.5"
            } else {
                input.settings.dns_bootstrap_server.trim()
            };
            dns_servers.push(json!({
                "type": "udp",
                "tag": "dns-bootstrap",
                "server": boot_srv
            }));
        }
        dns_servers.push(json!({
            "type": "local",
            "tag": "dns-system"
        }));
        dns_servers.push(local_srv);
        dns_servers.push(remote_srv);

        let mut host_domains: Vec<String> = Vec::new();
        let mut predefined_hosts = Map::new();
        for entry in &input.settings.dns_hosts {
            let dom = entry.domain.trim().to_ascii_lowercase();
            let ips: Vec<String> = entry
                .ips
                .iter()
                .map(|ip| ip.trim().to_string())
                .filter(|ip| !ip.is_empty())
                .collect();
            if !dom.is_empty() && !ips.is_empty() {
                host_domains.push(dom.clone());
                predefined_hosts.insert(dom, json!(ips));
            }
        }
        if !predefined_hosts.is_empty() {
            dns_servers.push(json!({
                "type": "hosts",
                "tag": "dns-hosts",
                "predefined": Value::Object(predefined_hosts)
            }));
        }

        if input.settings.dns_fake_ip {
            let inet4 = if input.settings.dns_fake_ip_inet4.trim().is_empty() {
                "198.18.0.0/15"
            } else {
                input.settings.dns_fake_ip_inet4.trim()
            };
            let inet6 = if input.settings.dns_fake_ip_inet6.trim().is_empty() {
                "fc00::/18"
            } else {
                input.settings.dns_fake_ip_inet6.trim()
            };
            dns_servers.push(json!({
                "type": "fakeip",
                "tag": "dns-fakeip",
                "inet4_range": inet4,
                "inet6_range": inet6
            }));
        }

        let mut direct_domains: Vec<String> = vec!["cn".to_string()];
        for rule in input.rules.iter().filter(|r| r.enabled && r.target == "direct") {
            for p in &rule.patterns {
                let cleaned = p.trim().trim_start_matches('.').to_ascii_lowercase();
                if !cleaned.is_empty() && !direct_domains.contains(&cleaned) {
                    direct_domains.push(cleaned);
                }
            }
        }

        let mut dns_rules: Vec<Value> = Vec::new();
        if !host_domains.is_empty() {
            dns_rules.push(json!({
                "domain": host_domains,
                "server": "dns-hosts"
            }));
        }

        let apply_custom_dns_target = |r_obj: &mut Map<String, Value>, server: &str| {
            match server {
                "reject" => {
                    r_obj.insert("action".to_string(), json!("reject"));
                }
                "dns-fakeip" if input.settings.dns_fake_ip => {
                    r_obj.insert("server".to_string(), json!("dns-fakeip"));
                }
                "dns-system" => {
                    r_obj.insert("server".to_string(), json!("dns-system"));
                }
                "dns-local" => {
                    r_obj.insert("server".to_string(), json!("dns-local"));
                }
                _ => {
                    r_obj.insert("server".to_string(), json!("dns-remote"));
                }
            }
        };

        for custom in input.settings.dns_custom_rules.iter().filter(|r| r.enabled) {
            if let Some(ref srs_tag) = custom.rule_set {
                let tag_clean = srs_tag.trim();
                if !tag_clean.is_empty() {
                    if let Some(cache) = input.rule_cache {
                        if let Some(local_path) = cache.local_srs_path(tag_clean) {
                            if added_rule_sets.insert(tag_clean.to_string()) {
                                rule_sets.push(json!({
                                    "type": "local",
                                    "tag": tag_clean,
                                    "format": "binary",
                                    "path": local_path.to_string_lossy(),
                                }));
                            }
                            let mut r_obj = Map::new();
                            r_obj.insert("rule_set".to_string(), json!([tag_clean]));
                            apply_custom_dns_target(&mut r_obj, custom.server.as_str());
                            dns_rules.push(Value::Object(r_obj));
                        }
                    }
                }
            }
            let doms: Vec<String> = custom
                .domains
                .iter()
                .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect();
            if !doms.is_empty() {
                let mut r_obj = Map::new();
                r_obj.insert("domain_suffix".to_string(), json!(doms));
                apply_custom_dns_target(&mut r_obj, custom.server.as_str());
                dns_rules.push(Value::Object(r_obj));
            }
        }

        dns_rules.push(json!({
            "domain_suffix": MESH_AND_LOCAL_DOMAIN_SUFFIXES,
            "server": "dns-system"
        }));
        if !router_direct_suffixes.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": router_direct_suffixes,
                "server": "dns-local"
            }));
        }
        if router_active && input.settings.router.adblock_enabled {
            let ads_tag = "geosite-category-ads-all";
            if !added_rule_sets.contains(ads_tag) {
                if let Some(cache) = input.rule_cache {
                    if let Some(local_path) = cache.local_srs_path(ads_tag) {
                        added_rule_sets.insert(ads_tag.to_string());
                        rule_sets.push(json!({
                            "type": "local",
                            "tag": ads_tag,
                            "format": "binary",
                            "path": local_path.to_string_lossy(),
                        }));
                    }
                }
            }
            if added_rule_sets.contains(ads_tag) {
                dns_rules.push(json!({
                    "rule_set": [ads_tag],
                    "action": "predefined",
                    "rcode": "NXDOMAIN"
                }));
            }
        }
        if added_rule_sets.contains("geosite-private") {
            dns_rules.push(json!({
                "rule_set": ["geosite-private"],
                "server": "dns-system"
            }));
        }

        dns_rules.push(json!({
            "clash_mode": "direct",
            "server": "dns-local"
        }));
        if input.settings.dns_fake_ip {
            dns_rules.push(json!({
                "domain_suffix": direct_domains,
                "server": "dns-local"
            }));
            if added_rule_sets.contains("geosite-cn") {
                dns_rules.push(json!({
                    "rule_set": ["geosite-cn"],
                    "server": "dns-local"
                }));
            }
            dns_rules.push(json!({
                "clash_mode": "global",
                "query_type": ["A", "AAAA"],
                "server": "dns-fakeip"
            }));
            dns_rules.push(json!({
                "query_type": ["A", "AAAA"],
                "server": "dns-fakeip"
            }));
        } else {
            dns_rules.push(json!({
                "clash_mode": "global",
                "server": "dns-remote"
            }));
            dns_rules.push(json!({
                "domain_suffix": direct_domains,
                "server": "dns-local"
            }));
            if added_rule_sets.contains("geosite-cn") {
                dns_rules.push(json!({
                    "rule_set": ["geosite-cn"],
                    "server": "dns-local"
                }));
            }
            if added_rule_sets.contains("geoip-cn") {
                dns_rules.push(json!({
                    "action": "evaluate",
                    "server": "dns-local"
                }));
                dns_rules.push(json!({
                    "rule_set": ["geoip-cn"],
                    "match_response": true,
                    "action": "respond"
                }));
            }
        }

        let dns_strategy = match input.settings.dns_strategy.as_str() {
            "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only" => {
                input.settings.dns_strategy.as_str()
            }
            _ => "prefer_ipv4",
        };

        let mut dns_obj = Map::new();
        dns_obj.insert("servers".to_string(), Value::Array(dns_servers));
        dns_obj.insert("rules".to_string(), Value::Array(dns_rules));
        dns_obj.insert("final".to_string(), json!("dns-remote"));
        dns_obj.insert("strategy".to_string(), json!(dns_strategy));
        if input.settings.dns_disable_cache {
            dns_obj.insert("disable_cache".to_string(), json!(true));
        }
        if input.settings.dns_disable_expire {
            dns_obj.insert("disable_expire".to_string(), json!(true));
        }
        if input.settings.dns_reverse_mapping {
            dns_obj.insert("reverse_mapping".to_string(), json!(true));
        }
        if input.settings.dns_cache_capacity > 0 && input.settings.dns_cache_capacity != 4096 {
            dns_obj.insert(
                "cache_capacity".to_string(),
                json!(input.settings.dns_cache_capacity),
            );
        }
        if let Some(ref subnet) = input.settings.dns_client_subnet {
            let trimmed = subnet.trim();
            if !trimmed.is_empty() {
                dns_obj.insert("client_subnet".to_string(), json!(trimmed));
            }
        }

        let mut route_obj = Map::new();
        route_obj.insert(
            "find_process".to_string(),
            json!(if router_active {
                false
            } else {
                input.settings.find_process
                    || macos_app_proxy_active
                    || windows_app_proxy_active
                    || force_tun_xray_exempt
            }),
        );
        if router_active
            && input.platform == CompilePlatform::Linux
            && input.settings.router.routing_mark > 0
        {
            route_obj.insert(
                "default_mark".to_string(),
                json!(input.settings.router.routing_mark),
            );
        }
        route_obj.insert("default_http_client".to_string(), json!("proxy-http"));
        route_obj.insert("default_domain_resolver".to_string(), json!("dns-local"));
        route_obj.insert(
            "auto_detect_interface".to_string(),
            json!(input.settings.auto_detect_interface),
        );
        if !rule_sets.is_empty() {
            route_obj.insert("rule_set".to_string(), Value::Array(rule_sets));
        }
        route_obj.insert("rules".to_string(), Value::Array(route_rules));
        route_obj.insert("final".to_string(), json!(final_outbound));

        let mut cache_file_obj = Map::new();
        cache_file_obj.insert("enabled".to_string(), json!(input.settings.cache_file_enabled));
        if input.settings.cache_file_enabled {
            if let Some(p) = input.cache_db_path {
                cache_file_obj.insert("path".to_string(), json!(p.to_string_lossy()));
            }
            if input.settings.dns_fake_ip && input.settings.cache_store_fakeip {
                cache_file_obj.insert("store_fakeip".to_string(), json!(true));
            }
        }

        let log_level = match input.settings.log_level.as_str() {
            "trace" | "debug" | "info" | "warn" | "error" => input.settings.log_level.as_str(),
            _ => "info",
        };

        let mut root = Map::new();
        root.insert("log".to_string(), json!({ "level": log_level, "timestamp": true }));
        root.insert(
            "http_clients".to_string(),
            json!([
                { "tag": "proxy-http", "detour": "main-exit" },
                { "tag": "direct-http", "detour": "direct" }
            ]),
        );
        root.insert("dns".to_string(), Value::Object(dns_obj));
        if !endpoints.is_empty() {
            root.insert("endpoints".to_string(), Value::Array(endpoints));
        }
        root.insert("inbounds".to_string(), Value::Array(inbounds));
        root.insert("outbounds".to_string(), Value::Array(outbounds));
        root.insert("route".to_string(), Value::Object(route_obj));
        root.insert(
            "experimental".to_string(),
            json!({
                "cache_file": Value::Object(cache_file_obj),
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{}", input.settings.control_port),
                    "secret": input.control_secret,
                    "default_mode": input.settings.route_mode.as_str()
                }
            }),
        );

        let mut config_value = Value::Object(root);

        // Layer 3 geek escape hatch: optional JSON merge patch override.
        if let Some(ref raw_override) = input.settings.custom_json_override {
            let trimmed = raw_override.trim();
            if !trimmed.is_empty() {
                let patch: Value =
                    serde_json::from_str(trimmed).context("Invalid custom JSON override")?;
                merge_json(&mut config_value, patch);
            }
        }

        let mut reachable_count_set: BTreeSet<String> = reachable.clone();
        for cid in &reachable_chains {
            if let Some(c) = chain_map.get(cid.as_str()) {
                for h in &c.hops {
                    reachable_count_set.insert(h.clone());
                }
            }
        }
        let reachable_node_ids: Vec<String> = reachable_count_set.into_iter().collect();
        Ok(CompileOutput {
            config: config_value,
            total_nodes: input.nodes.len(),
            reachable_nodes: reachable_node_ids.len(),
            reachable_node_ids,
            synthesized_groups,
            control_secret: input.control_secret.to_string(),
            missing_app_rule_targets,
            missing_chain_warnings,
            xray_config,
            xray_required,
            xray_missing,
            xray_bridged_node_ids,
            xray_probe_ports,
            skipped_xray_auto_nodes,
            group_probe,
        })
    }

    /// Runs `sing-box check -c <temp.json>` to validate a candidate config before activation.
    pub fn preflight_check(sing_box_path: &Path, config: &Value) -> Result<PreflightReport> {
        if !sing_box_path.exists() {
            return Err(anyhow!(
                "sing-box binary not found at {}",
                sing_box_path.display()
            ));
        }
        if crate::core_manager::is_os_shutting_down() {
            anyhow::bail!("OS session is shutting down; skipping sing-box preflight check");
        }
        let tmp_dir =
            std::env::temp_dir().join(format!("bypax-preflight-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir)?;
        let cfg_path = tmp_dir.join("candidate.json");
        let pretty = serde_json::to_string_pretty(config)?;
        std::fs::write(&cfg_path, pretty)?;

        let mut cmd = Command::new(sing_box_path);
        cmd.arg("check").arg("-c").arg(&cfg_path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let output = cmd.output().context("Failed to execute sing-box check")?;
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let combined = format!("{}\n{}", stdout, stderr);
        let deprecated_warnings: Vec<String> = combined
            .lines()
            .filter(|line| {
                let lower = line.to_ascii_lowercase();
                lower.contains("deprecated") || lower.contains("legacy")
            })
            .map(|l| l.trim().to_string())
            .collect();

        Ok(PreflightReport {
            ok: output.status.success(),
            exit_code: output.status.code().unwrap_or(-1),
            stdout,
            stderr,
            deprecated_warnings,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_target_reachability(
    target: &str,
    node_map: &HashMap<&str, &NodeIR>,
    chain_map: &HashMap<&str, &ProxyChain>,
    group_map: &HashMap<&str, &OutboundGroup>,
    all_nodes: &[NodeIR],
    allow_xray_in_auto: bool,
    needed_autos: &mut BTreeSet<String>,
    reachable: &mut BTreeSet<String>,
    reachable_chains: &mut BTreeSet<String>,
    reachable_groups: &mut BTreeSet<String>,
    visited_groups: &mut HashSet<String>,
    missing_chain_warnings: &mut Vec<MissingChainWarning>,
    warned_chains: &mut HashSet<String>,
) {
    let target = target.trim();
    if target.is_empty() || target == "direct" || target == "reject" || target == "main" {
        return;
    }
    if target.starts_with("auto:") {
        needed_autos.insert(target.to_string());
        let (matched, _) = match_auto_nodes_filtered(target, all_nodes, allow_xray_in_auto);
        for id in matched {
            reachable.insert(id);
        }
        return;
    }
    if let Some(gid) = target.strip_prefix("group:") {
        if let Some(group) = group_map.get(gid) {
            reachable_groups.insert(group.id.clone());
            if visited_groups.insert(group.id.clone()) {
                for member in &group.members {
                    collect_target_reachability(
                        member,
                        node_map,
                        chain_map,
                        group_map,
                        all_nodes,
                        allow_xray_in_auto,
                        needed_autos,
                        reachable,
                        reachable_chains,
                        reachable_groups,
                        visited_groups,
                        missing_chain_warnings,
                        warned_chains,
                    );
                }
            }
        }
        return;
    }
    if let Some(cid) = target.strip_prefix("chain:") {
        if let Some(chain) = chain_map.get(cid) {
            match validate_chain_hops(chain, node_map) {
                Ok(()) => {
                    reachable_chains.insert(chain.id.clone());
                }
                Err(missing) => {
                    if !missing.is_empty() && warned_chains.insert(chain.id.clone()) {
                        missing_chain_warnings.push(MissingChainWarning {
                            chain_id: chain.id.clone(),
                            chain_name: chain.name.clone(),
                            missing_hop_ids: missing,
                        });
                    }
                }
            }
        }
        return;
    }
    let clean_id = target.strip_prefix("node:").unwrap_or(target);
    if node_map.contains_key(clean_id) {
        reachable.insert(clean_id.to_string());
    }
}

pub fn auto_target_to_tag(target: &str) -> String {
    let suffix = target
        .strip_prefix("auto:")
        .unwrap_or(target)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    format!("auto-{}", suffix.trim_matches('-'))
}

pub fn match_auto_nodes(target: &str, nodes: &[NodeIR]) -> Vec<String> {
    match_auto_nodes_filtered(target, nodes, true).0
}

pub fn match_auto_nodes_filtered(
    target: &str,
    nodes: &[NodeIR],
    allow_xray: bool,
) -> (Vec<String>, usize) {
    let key = target.strip_prefix("auto:").unwrap_or("ALL");
    let matched_all: Vec<&NodeIR> = if key.eq_ignore_ascii_case("ALL") {
        nodes.iter().collect()
    } else if let Some(pattern) = key.strip_prefix("regex:") {
        if let Ok(re) = regex::RegexBuilder::new(pattern).case_insensitive(true).build() {
            nodes
                .iter()
                .filter(|n| re.is_match(&n.remark) || re.is_match(&n.group) || re.is_match(&n.region))
                .collect()
        } else {
            let upper = key.to_ascii_uppercase();
            nodes
                .iter()
                .filter(|n| {
                    n.region.eq_ignore_ascii_case(&upper)
                        || n.remark.to_ascii_uppercase().contains(&upper)
                })
                .collect()
        }
    } else {
        let upper = key.to_ascii_uppercase();
        nodes
            .iter()
            .filter(|n| {
                n.region.eq_ignore_ascii_case(&upper)
                    || n.remark.to_ascii_uppercase().contains(&upper)
            })
            .collect()
    };

    if allow_xray {
        return (matched_all.into_iter().map(|n| n.id.clone()).collect(), 0);
    }

    let mut kept = Vec::new();
    let mut skipped = 0usize;
    for n in matched_all {
        if n.requires_xray_sidecar() {
            skipped += 1;
        } else {
            kept.push(n.id.clone());
        }
    }
    (kept, skipped)
}

fn resolve_compiled_outbound(
    target: &str,
    auto_tag_map: &HashMap<String, String>,
    reachable: &BTreeSet<String>,
    reachable_chains: &BTreeSet<String>,
    reachable_groups: &BTreeSet<String>,
) -> String {
    match target {
        "direct" => "direct".to_string(),
        "reject" => "reject".to_string(),
        "main" => "main-exit".to_string(),
        t if t.starts_with("auto:") => auto_tag_map
            .get(t)
            .cloned()
            .unwrap_or_else(|| "main-exit".to_string()),
        t if t.starts_with("group:") => {
            let gid = t.trim_start_matches("group:");
            if reachable_groups.contains(gid) {
                group_outbound_tag(gid)
            } else {
                "main-exit".to_string()
            }
        }
        t if t.starts_with("chain:") => {
            let cid = t.trim_start_matches("chain:");
            if reachable_chains.contains(cid) {
                chain_outbound_tag(cid)
            } else {
                "main-exit".to_string()
            }
        }
        id if reachable.contains(id) => id.to_string(),
        _ => "main-exit".to_string(),
    }
}

fn compile_tls(node: &NodeIR) -> Option<Value> {
    let tls = node.tls.as_ref()?;
    if !tls.enabled {
        return None;
    }
    let mut obj = Map::new();
    obj.insert("enabled".to_string(), json!(true));
    if let Some(ref sni) = tls.server_name {
        if !sni.is_empty() {
            obj.insert("server_name".to_string(), json!(sni));
        }
    }
    if tls.insecure {
        obj.insert("insecure".to_string(), json!(true));
    }
    if !tls.alpn.is_empty() {
        obj.insert("alpn".to_string(), json!(tls.alpn));
    }
    if !matches!(node.protocol, Protocol::Hysteria2 | Protocol::Tuic) {
        if let Some(ref fp) = tls.fingerprint {
            if !fp.is_empty() {
                obj.insert("utls".to_string(), json!({ "enabled": true, "fingerprint": fp }));
            }
        }
    }
    if let Some(ref pbk) = tls.reality_public_key {
        if !pbk.is_empty() {
            let mut reality = Map::new();
            reality.insert("enabled".to_string(), json!(true));
            reality.insert("public_key".to_string(), json!(pbk));
            if let Some(ref sid) = tls.reality_short_id {
                reality.insert("short_id".to_string(), json!(sid));
            }
            obj.insert("reality".to_string(), Value::Object(reality));
            if !obj.contains_key("utls") {
                obj.insert("utls".to_string(), json!({ "enabled": true, "fingerprint": "chrome" }));
            }
        }
    }
    Some(Value::Object(obj))
}

fn compile_transport(node: &NodeIR) -> Option<Value> {
    let tr = node.transport.as_ref()?;
    let mut obj = Map::new();
    obj.insert("type".to_string(), json!(tr.transport_type));
    match tr.transport_type.as_str() {
        "ws" => {
            if let Some(ref path) = tr.path {
                obj.insert("path".to_string(), json!(path));
            }
            if !tr.headers.is_empty() {
                obj.insert("headers".to_string(), json!(tr.headers));
            } else if let Some(ref host) = tr.host {
                obj.insert("headers".to_string(), json!({ "Host": host }));
            }
        }
        "grpc" => {
            if let Some(ref svc) = tr.service_name {
                obj.insert("service_name".to_string(), json!(svc));
            }
        }
        "httpupgrade" => {
            if let Some(ref path) = tr.path {
                obj.insert("path".to_string(), json!(path));
            }
            if let Some(ref host) = tr.host {
                obj.insert("host".to_string(), json!(host));
            }
        }
        _ => {}
    }
    Some(Value::Object(obj))
}

pub fn compile_proxy_outbound(node: &NodeIR) -> Value {
    compile_proxy_outbound_with_overrides(node, None, None)
}

pub fn compile_proxy_outbound_with_overrides(
    node: &NodeIR,
    tag_override: Option<&str>,
    detour_override: Option<&str>,
) -> Value {
    let mut obj = Map::new();
    obj.insert("type".to_string(), json!(node.protocol.as_singbox_type()));
    obj.insert(
        "tag".to_string(),
        json!(tag_override.unwrap_or(node.id.as_str())),
    );
    obj.insert("server".to_string(), json!(node.server));
    obj.insert("server_port".to_string(), json!(node.port));

    match node.protocol {
        Protocol::Vless => {
            obj.insert(
                "uuid".to_string(),
                json!(node.uuid.as_deref().unwrap_or("00000000-0000-0000-0000-000000000000")),
            );
            if let Some(ref flow) = node.flow {
                if !flow.is_empty() {
                    obj.insert("flow".to_string(), json!(flow));
                }
            }
        }
        Protocol::Vmess => {
            obj.insert(
                "uuid".to_string(),
                json!(node.uuid.as_deref().unwrap_or("00000000-0000-0000-0000-000000000000")),
            );
            obj.insert(
                "security".to_string(),
                json!(node.security.as_deref().unwrap_or("auto")),
            );
            obj.insert("alter_id".to_string(), json!(node.alter_id.unwrap_or(0)));
        }
        Protocol::Trojan => {
            obj.insert(
                "password".to_string(),
                json!(node.password.as_deref().unwrap_or("")),
            );
        }
        Protocol::Shadowsocks => {
            obj.insert(
                "method".to_string(),
                json!(node.method.as_deref().unwrap_or("aes-256-gcm")),
            );
            obj.insert(
                "password".to_string(),
                json!(node.password.as_deref().unwrap_or("")),
            );
        }
        Protocol::Hysteria2 => {
            obj.insert(
                "password".to_string(),
                json!(node.password.as_deref().unwrap_or("")),
            );
            if !node.server_ports.is_empty() {
                obj.remove("server_port");
                obj.insert("server_ports".to_string(), json!(node.server_ports));
                if let Some(ref hop) = node.hop_interval {
                    if !hop.is_empty() {
                        obj.insert("hop_interval".to_string(), json!(hop));
                    }
                }
            }
            if let Some(up) = node.up_mbps {
                obj.insert("up_mbps".to_string(), json!(up));
            }
            if let Some(down) = node.down_mbps {
                obj.insert("down_mbps".to_string(), json!(down));
            }
            if let Some(ref obfs) = node.obfs_type {
                let clean = obfs.trim();
                if !clean.is_empty() && !clean.eq_ignore_ascii_case("none") {
                    let mut obfs_obj = Map::new();
                    obfs_obj.insert("type".to_string(), json!(clean));
                    if let Some(ref pass) = node.obfs_password {
                        if !pass.is_empty() {
                            obfs_obj.insert("password".to_string(), json!(pass));
                        }
                    }
                    obj.insert("obfs".to_string(), Value::Object(obfs_obj));
                }
            }
        }
        Protocol::Tuic => {
            obj.insert(
                "uuid".to_string(),
                json!(node.uuid.as_deref().unwrap_or("00000000-0000-0000-0000-000000000000")),
            );
            obj.insert(
                "password".to_string(),
                json!(node.password.as_deref().unwrap_or("")),
            );
            obj.insert(
                "congestion_control".to_string(),
                json!(node.congestion_control.as_deref().unwrap_or("bbr")),
            );
        }
        Protocol::Anytls => {
            obj.insert(
                "password".to_string(),
                json!(node.password.as_deref().unwrap_or("")),
            );
        }
        Protocol::Http => {
            if let Some(ref user) = node.username {
                if !user.is_empty() {
                    obj.insert("username".to_string(), json!(user));
                }
            }
            if let Some(ref pass) = node.password {
                if !pass.is_empty() {
                    obj.insert("password".to_string(), json!(pass));
                }
            }
            if let Some(ref path) = node.http_path {
                let clean = path.trim();
                if !clean.is_empty() && clean != "/" {
                    obj.insert("path".to_string(), json!(clean));
                }
            }
            if !node.http_headers.is_empty() {
                obj.insert("headers".to_string(), json!(node.http_headers));
            }
        }
        Protocol::Socks => {
            obj.insert(
                "version".to_string(),
                json!(node.socks_version.as_deref().unwrap_or("5")),
            );
            if let Some(ref user) = node.username {
                if !user.is_empty() {
                    obj.insert("username".to_string(), json!(user));
                }
            }
            if let Some(ref pass) = node.password {
                if !pass.is_empty() {
                    obj.insert("password".to_string(), json!(pass));
                }
            }
        }
        Protocol::Wireguard => {}
    }

    if let Some(tls) = compile_tls(node) {
        obj.insert("tls".to_string(), tls);
    } else if matches!(
        node.protocol,
        Protocol::Trojan | Protocol::Hysteria2 | Protocol::Tuic | Protocol::Anytls
    ) {
        obj.insert(
            "tls".to_string(),
            json!({ "enabled": true, "server_name": node.server }),
        );
    }

    if !matches!(
        node.protocol,
        Protocol::Http | Protocol::Socks | Protocol::Wireguard
    ) {
        if let Some(tr) = compile_transport(node) {
            obj.insert("transport".to_string(), tr);
        }
    }

    let effective_detour = match detour_override {
        Some(d) => Some(d),
        None => node.detour.as_deref(),
    };
    if let Some(detour) = effective_detour {
        if !detour.is_empty() {
            obj.insert("detour".to_string(), json!(detour));
        }
    }

    Value::Object(obj)
}

pub fn compile_wireguard_endpoint(node: &NodeIR) -> Value {
    compile_wireguard_endpoint_with_overrides(node, None, None)
}

pub fn compile_wireguard_endpoint_with_overrides(
    node: &NodeIR,
    tag_override: Option<&str>,
    detour_override: Option<&str>,
) -> Value {
    let addresses = if node.wg_local_address.is_empty() {
        vec!["10.0.0.2/32".to_string()]
    } else {
        node.wg_local_address.clone()
    };
    let mut peer = Map::new();
    peer.insert("address".to_string(), json!(node.server));
    peer.insert("port".to_string(), json!(node.port));
    peer.insert(
        "public_key".to_string(),
        json!(node
            .wg_peer_public_key
            .as_deref()
            .unwrap_or("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")),
    );
    peer.insert("allowed_ips".to_string(), json!(["0.0.0.0/0", "::/0"]));
    if let Some(ref psk) = node.wg_preshared_key {
        if !psk.is_empty() {
            peer.insert("pre_shared_key".to_string(), json!(psk));
        }
    }
    if let Some(ref reserved) = node.wg_reserved {
        if reserved.len() == 3 {
            peer.insert("reserved".to_string(), json!(reserved));
        }
    }

    let mut obj = Map::new();
    obj.insert("type".to_string(), json!("wireguard"));
    obj.insert(
        "tag".to_string(),
        json!(tag_override.unwrap_or(node.id.as_str())),
    );
    obj.insert("address".to_string(), json!(addresses));
    obj.insert(
        "private_key".to_string(),
        json!(node
            .wg_private_key
            .as_deref()
            .unwrap_or("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")),
    );
    if let Some(mtu) = node.wg_mtu {
        obj.insert("mtu".to_string(), json!(mtu));
    }
    let effective_detour = match detour_override {
        Some(d) => Some(d),
        None => node.detour.as_deref(),
    };
    if let Some(detour) = effective_detour {
        if !detour.is_empty() {
            obj.insert("detour".to_string(), json!(detour));
        }
    }
    obj.insert("peers".to_string(), Value::Array(vec![Value::Object(peer)]));
    Value::Object(obj)
}

pub(crate) fn compile_dns_server(tag: &str, raw_spec: &str, detour: Option<&str>) -> (Value, bool) {
    let spec = raw_spec.trim();
    let fallback_ip = if detour.is_some() { "1.1.1.1" } else { "223.5.5.5" };
    let effective = if spec.is_empty() { fallback_ip } else { spec };

    let mut obj = Map::new();
    obj.insert("tag".to_string(), json!(tag));
    let mut needs_bootstrap = false;

    if let Ok(parsed) = url::Url::parse(effective) {
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host = parsed.host_str().unwrap_or(fallback_ip).to_string();
        let is_domain = host.parse::<std::net::IpAddr>().is_err();
        match scheme.as_str() {
            "https" | "h3" => {
                obj.insert("type".to_string(), json!(scheme));
                obj.insert("server".to_string(), json!(host));
                if let Some(port) = parsed.port() {
                    obj.insert("server_port".to_string(), json!(port));
                }
                let path = if parsed.path().is_empty() || parsed.path() == "/" {
                    "/dns-query"
                } else {
                    parsed.path()
                };
                obj.insert("path".to_string(), json!(path));
                if is_domain {
                    obj.insert("domain_resolver".to_string(), json!("dns-bootstrap"));
                    needs_bootstrap = true;
                }
            }
            "tls" | "quic" => {
                obj.insert("type".to_string(), json!(scheme));
                obj.insert("server".to_string(), json!(host));
                if let Some(port) = parsed.port() {
                    obj.insert("server_port".to_string(), json!(port));
                }
                if is_domain {
                    obj.insert("domain_resolver".to_string(), json!("dns-bootstrap"));
                    needs_bootstrap = true;
                }
            }
            "tcp" => {
                obj.insert("type".to_string(), json!("tcp"));
                obj.insert("server".to_string(), json!(host));
                if let Some(port) = parsed.port() {
                    obj.insert("server_port".to_string(), json!(port));
                }
            }
            _ => {
                obj.insert("type".to_string(), json!("udp"));
                obj.insert("server".to_string(), json!(host));
                if let Some(port) = parsed.port() {
                    obj.insert("server_port".to_string(), json!(port));
                }
            }
        }
    } else {
        obj.insert("type".to_string(), json!("udp"));
        obj.insert("server".to_string(), json!(effective));
    }

    if let Some(d) = detour {
        obj.insert("detour".to_string(), json!(d));
    }
    (Value::Object(obj), needs_bootstrap)
}

pub fn offline_srs_fallback_domains(tag: &str) -> Vec<&'static str> {
    match tag {
        "geosite-cn" => vec!["cn", "baidu.com", "qq.com", "bilibili.com", "taobao.com", "jd.com", "zhihu.com"],
        "geosite-private" => MESH_AND_LOCAL_DOMAIN_SUFFIXES.to_vec(),
        "geosite-steam@cn" => vec!["steamcontent.com", "steamserver.net", "dl.steam.clngaa.com"],
        "geosite-gfw" | "geosite-geolocation-!cn" => vec!["google.com", "youtube.com", "github.com", "openai.com"],
        "geosite-category-ai-!cn" | "geosite-openai" => vec![
            "openai.com",
            "chatgpt.com",
            "claude.ai",
            "anthropic.com",
            "gemini.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
            "deepmind.google",
            "bard.google.com",
            "labs.google",
            "perplexity.ai",
            "grok.com",
            "x.ai",
        ],
        "geosite-google" => vec![
            "google.com",
            "googleapis.com",
            "gstatic.com",
            "googleusercontent.com",
            "ggpht.com",
            "gvt1.com",
            "gvt2.com",
        ],
        "geosite-github" => vec![
            "github.com",
            "githubusercontent.com",
            "githubassets.com",
            "github.io",
        ],
        "geosite-netflix" => vec!["netflix.com", "nflxvideo.net"],
        "geosite-youtube" => vec!["youtube.com", "youtu.be", "googlevideo.com"],
        "geosite-telegram" => vec!["telegram.org", "t.me"],
        _ => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_explicit_process_app_rules(
    app_rules: &[AppProxyRule],
    platform: CompilePlatform,
    explicit_inbounds: &[&str],
    auto_tag_map: &HashMap<String, String>,
    reachable: &BTreeSet<String>,
    reachable_chains: &BTreeSet<String>,
    reachable_groups: &BTreeSet<String>,
    route_rules: &mut Vec<Value>,
) -> Vec<Value> {
    let mut sorted_app_rules: Vec<&AppProxyRule> =
        app_rules.iter().filter(|r| r.enabled).collect();
    sorted_app_rules.sort_by_key(|r| r.priority);

    let mut all_enabled_proc_matchers: Vec<Value> = Vec::new();
    for app_rule in sorted_app_rules {
        let proc_matcher = match platform {
            CompilePlatform::Windows => build_windows_process_matcher(app_rule),
            CompilePlatform::MacOs => build_macos_process_matcher(app_rule),
            CompilePlatform::Linux => None,
        };
        let Some(proc_matcher) = proc_matcher else {
            continue;
        };
        all_enabled_proc_matchers.push(proc_matcher.clone());

        let clean_target = app_rule.target.trim();
        let resolved_target = if clean_target.is_empty() || clean_target == "follow" {
            None
        } else {
            let stripped = clean_target.strip_prefix("node:").unwrap_or(clean_target);
            let valid_chain = stripped
                .strip_prefix("chain:")
                .is_some_and(|cid| reachable_chains.contains(cid));
            let valid_group = stripped
                .strip_prefix("group:")
                .is_some_and(|gid| reachable_groups.contains(gid));
            if matches!(stripped, "direct" | "reject" | "main")
                || stripped.starts_with("auto:")
                || valid_chain
                || valid_group
                || reachable.contains(stripped)
            {
                Some(resolve_compiled_outbound(
                    stripped,
                    auto_tag_map,
                    reachable,
                    reachable_chains,
                    reachable_groups,
                ))
            } else {
                // Missing node or broken chain safely falls back to `follow`.
                None
            }
        };

        // Emit per-rule L7 domain overrides before process-level routing.
        for dom in &app_rule.domains {
            if let Some(dom_matcher) = build_domain_override_matcher(&dom.pattern) {
                let mut and_rules = vec![
                    json!({ "inbound": explicit_inbounds }),
                    proc_matcher.clone(),
                    dom_matcher,
                ];
                append_optional_l4_matchers(app_rule, &mut and_rules);
                let mut r_obj = Map::new();
                r_obj.insert("type".to_string(), json!("logical"));
                r_obj.insert("mode".to_string(), json!("and"));
                r_obj.insert("rules".to_string(), Value::Array(and_rules));
                match dom.action {
                    DomainOverrideAction::Reject => {
                        r_obj.insert("action".to_string(), json!("reject"));
                    }
                    DomainOverrideAction::Direct => {
                        r_obj.insert("outbound".to_string(), json!("direct"));
                    }
                    DomainOverrideAction::Proxy => {
                        let out = resolved_target
                            .as_deref()
                            .filter(|o| *o != "direct" && *o != "reject")
                            .unwrap_or("main-exit");
                        r_obj.insert("outbound".to_string(), json!(out));
                    }
                }
                route_rules.push(Value::Object(r_obj));
            }
        }

        // Emit process-level explicit target rule (follow rules skip this and fall through).
        if let Some(ref resolved) = resolved_target {
            let mut and_rules = vec![json!({ "inbound": explicit_inbounds }), proc_matcher];
            append_optional_l4_matchers(app_rule, &mut and_rules);
            let mut r_obj = Map::new();
            r_obj.insert("type".to_string(), json!("logical"));
            r_obj.insert("mode".to_string(), json!("and"));
            r_obj.insert("rules".to_string(), Value::Array(and_rules));
            if resolved == "reject" {
                r_obj.insert("action".to_string(), json!("reject"));
            } else {
                r_obj.insert("outbound".to_string(), json!(resolved));
            }
            route_rules.push(Value::Object(r_obj));
        }
    }

    all_enabled_proc_matchers
}

fn windows_path_regex_fragment(raw: &str) -> String {
    raw.split(['\\', '/'])
        .map(regex::escape)
        .collect::<Vec<String>>()
        .join(r"[\\/]")
}

fn build_windows_process_matcher(rule: &AppProxyRule) -> Option<Value> {
    let mut path_regexes: Vec<String> = Vec::new();
    for prefix in &rule.path_prefixes {
        let trimmed = prefix.trim();
        if !trimmed.is_empty() {
            path_regexes.push(format!("(?i)^{}.*", windows_path_regex_fragment(trimmed)));
        }
    }
    for sub in &rule.path_contains {
        let trimmed = sub.trim();
        if !trimmed.is_empty() {
            path_regexes.push(format!("(?i).*{}.*", windows_path_regex_fragment(trimmed)));
        }
    }
    for proc_name in &rule.process_names {
        let trimmed = proc_name.trim();
        if !trimmed.is_empty() {
            path_regexes.push(format!(r"(?i)(?:^|[\\/]){}$", regex::escape(trimmed)));
        }
    }
    if path_regexes.is_empty() {
        None
    } else {
        Some(json!({ "process_path_regex": path_regexes }))
    }
}

fn build_macos_process_matcher(rule: &AppProxyRule) -> Option<Value> {
    let mut path_regexes: Vec<String> = Vec::new();
    for bundle in &rule.mac_bundle_paths {
        let trimmed = bundle.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            path_regexes.push(format!("^{}/.*", regex::escape(trimmed)));
        }
    }
    for prefix in &rule.path_prefixes {
        let trimmed = prefix.trim();
        if !trimmed.is_empty() {
            let unix_pref = trimmed.replace('\\', "/");
            path_regexes.push(format!("^{}.*", regex::escape(&unix_pref)));
        }
    }
    for sub in &rule.path_contains {
        let trimmed = sub.trim();
        if !trimmed.is_empty() {
            let unix_sub = trimmed.replace('\\', "/");
            path_regexes.push(format!("(?i).*{}.*", regex::escape(&unix_sub)));
        }
    }
    let proc_names: Vec<String> = rule
        .process_names
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut branches: Vec<Value> = Vec::new();
    if !path_regexes.is_empty() {
        branches.push(json!({ "process_path_regex": path_regexes }));
    }
    if !proc_names.is_empty() {
        branches.push(json!({ "process_name": proc_names }));
    }
    match branches.len() {
        0 => None,
        1 => branches.pop(),
        _ => Some(json!({
            "type": "logical",
            "mode": "or",
            "rules": branches
        })),
    }
}

fn build_domain_override_matcher(pattern: &str) -> Option<Value> {
    let trimmed = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("*.") {
        if !rest.is_empty() && !rest.contains('*') && !rest.contains('?') {
            return Some(json!({ "domain_suffix": [rest] }));
        }
    }
    if let Some(rest) = trimmed.strip_prefix('.') {
        if !rest.is_empty() && !rest.contains('*') && !rest.contains('?') {
            return Some(json!({ "domain_suffix": [rest] }));
        }
    }
    if trimmed.contains('*') || trimmed.contains('?') {
        let mut re_str = String::from("^");
        for ch in trimmed.chars() {
            match ch {
                '*' => re_str.push_str(".*"),
                '?' => re_str.push('.'),
                other => re_str.push_str(&regex::escape(&other.to_string())),
            }
        }
        re_str.push('$');
        return Some(json!({ "domain_regex": [re_str] }));
    }
    Some(json!({ "domain": [trimmed] }))
}

fn append_optional_l4_matchers(rule: &AppProxyRule, and_rules: &mut Vec<Value>) {
    let cidrs: Vec<String> = rule
        .dst_cidrs
        .iter()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();
    if !cidrs.is_empty() {
        and_rules.push(json!({ "ip_cidr": cidrs }));
    }
    if !rule.dst_ports.is_empty() {
        and_rules.push(json!({ "port": rule.dst_ports }));
    }
    let nets: Vec<String> = rule
        .protocols
        .iter()
        .filter_map(|p| match p.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some("tcp".to_string()),
            "udp" | "quic" => Some("udp".to_string()),
            _ => None,
        })
        .collect();
    if !nets.is_empty() {
        and_rules.push(json!({ "network": nets }));
    }
}

fn merge_json(base: &mut Value, patch: Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                if v.is_null() {
                    b.remove(&k);
                } else {
                    merge_json(b.entry(k).or_insert(Value::Null), v);
                }
            }
        }
        (b, p) => *b = p,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V4Net {
    net: u32,
    prefix: u8,
}

impl V4Net {
    fn parse(raw: &str) -> Option<Self> {
        let (ip_s, pfx_s) = match raw.split_once('/') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (raw.trim(), None),
        };
        let ip: std::net::Ipv4Addr = ip_s.parse().ok()?;
        let prefix = match pfx_s {
            Some(p) => p.parse::<u8>().ok()?,
            None => 32,
        };
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        Some(Self {
            net: u32::from(ip) & mask,
            prefix,
        })
    }

    fn contains(self, other: Self) -> bool {
        if self.prefix > other.prefix {
            return false;
        }
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        };
        (other.net & mask) == self.net
    }

    fn subtract(self, cut: Self) -> Vec<Self> {
        if cut.contains(self) {
            return Vec::new();
        }
        if !self.contains(cut) {
            return vec![self];
        }
        let mut out = Vec::new();
        let mut cur = self;
        while cur.prefix < cut.prefix {
            let next_prefix = cur.prefix + 1;
            let bit = 1u32 << (32 - next_prefix);
            let left = Self {
                net: cur.net,
                prefix: next_prefix,
            };
            let right = Self {
                net: cur.net | bit,
                prefix: next_prefix,
            };
            if left.contains(cut) {
                out.push(right);
                cur = left;
            } else {
                out.push(left);
                cur = right;
            }
        }
        out
    }

    fn format(self) -> String {
        format!("{}/{}", std::net::Ipv4Addr::from(self.net), self.prefix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V6Net {
    net: u128,
    prefix: u8,
}

impl V6Net {
    fn parse(raw: &str) -> Option<Self> {
        let (ip_s, pfx_s) = match raw.split_once('/') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (raw.trim(), None),
        };
        let ip: std::net::Ipv6Addr = ip_s.parse().ok()?;
        let prefix = match pfx_s {
            Some(p) => p.parse::<u8>().ok()?,
            None => 128,
        };
        if prefix > 128 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        Some(Self {
            net: u128::from(ip) & mask,
            prefix,
        })
    }

    fn contains(self, other: Self) -> bool {
        if self.prefix > other.prefix {
            return false;
        }
        let mask = if self.prefix == 0 {
            0
        } else {
            u128::MAX << (128 - self.prefix)
        };
        (other.net & mask) == self.net
    }

    fn subtract(self, cut: Self) -> Vec<Self> {
        if cut.contains(self) {
            return Vec::new();
        }
        if !self.contains(cut) {
            return vec![self];
        }
        let mut out = Vec::new();
        let mut cur = self;
        while cur.prefix < cut.prefix {
            let next_prefix = cur.prefix + 1;
            let bit = 1u128 << (128 - next_prefix);
            let left = Self {
                net: cur.net,
                prefix: next_prefix,
            };
            let right = Self {
                net: cur.net | bit,
                prefix: next_prefix,
            };
            if left.contains(cut) {
                out.push(right);
                cur = left;
            } else {
                out.push(left);
                cur = right;
            }
        }
        out
    }

    fn format(self) -> String {
        format!("{}/{}", std::net::Ipv6Addr::from(self.net), self.prefix)
    }
}

/// Removes protected TUN / FakeIP subnets from `route_exclude_address` so
/// sing-box `auto_route` never creates a routing hole over its own TUN peer IP
/// (e.g. `172.19.0.2` inside `172.16.0.0/12`) or active FakeIP pool.
pub(crate) fn subtract_protected_cidrs(excludes: &[String], protected: &[String]) -> Vec<String> {
    let cuts_v4: Vec<V4Net> = protected.iter().filter_map(|p| V4Net::parse(p)).collect();
    let cuts_v6: Vec<V6Net> = protected.iter().filter_map(|p| V6Net::parse(p)).collect();

    let mut out = Vec::with_capacity(excludes.len());
    for raw in excludes {
        if let Some(net4) = V4Net::parse(raw) {
            let mut pieces = vec![net4];
            for cut in &cuts_v4 {
                let mut next = Vec::new();
                for piece in pieces {
                    next.extend(piece.subtract(*cut));
                }
                pieces = next;
            }
            for p in pieces {
                out.push(p.format());
            }
        } else if let Some(net6) = V6Net::parse(raw) {
            let mut pieces = vec![net6];
            for cut in &cuts_v6 {
                let mut next = Vec::new();
                for piece in pieces {
                    next.extend(piece.subtract(*cut));
                }
                pieces = next;
            }
            for p in pieces {
                out.push(p.format());
            }
        } else {
            out.push(raw.clone());
        }
    }
    out
}
