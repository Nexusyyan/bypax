use anyhow::{anyhow, Context, Result};
use bypax_core::model::{InboundPort, NodeIR, RouterSettings};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tracing::{info, warn};

pub const NFT_TABLE_NAME: &str = "bypax";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayBypassStats {
    pub table_active: bool,
    pub china_v4_packets: u64,
    pub china_v4_bytes: u64,
    pub china_v6_packets: u64,
    pub china_v6_bytes: u64,
    pub proxied_tcp_packets: u64,
    pub proxied_tcp_bytes: u64,
    pub proxied_udp_packets: u64,
    pub proxied_udp_bytes: u64,
    pub wan_dropped_packets: u64,
    pub china_v4_cidrs: usize,
    pub china_v6_cidrs: usize,
}

#[derive(Debug, Clone)]
pub struct FirewallConfig {
    pub transparent_enabled: bool,
    pub ipv6_enabled: bool,
    pub proxy_router_self: bool,
    pub listen_interfaces: Vec<String>,
    pub redirect_port: u16,
    pub tproxy_port: u16,
    pub dns_in_port: u16,
    pub routing_mark: u32,
    pub tproxy_mark: u32,
    pub route_table: u32,
    pub web_port: u16,
    pub service_ports: Vec<u16>,
    pub direct_src_ports: Vec<u16>,
    pub direct_v4: Vec<String>,
    pub direct_v6: Vec<String>,
}

impl FirewallConfig {
    pub fn from_state(
        router: &RouterSettings,
        nodes: &[NodeIR],
        ports: &[InboundPort],
        mixed_port: u16,
    ) -> Self {
        Self::from_state_with_resolved(router, nodes, ports, mixed_port, &HashMap::new())
    }

    pub fn from_state_with_resolved(
        router: &RouterSettings,
        nodes: &[NodeIR],
        ports: &[InboundPort],
        mixed_port: u16,
        resolved_hosts: &HashMap<String, Vec<IpAddr>>,
    ) -> Self {
        let transparent_enabled = router.enabled
            && router
                .transparent_mode
                .eq_ignore_ascii_case("redirect_tproxy");
        let (direct_v4, direct_v6) = collect_proxy_server_ips_with_resolved(
            nodes,
            &router.wan_direct_cidrs,
            resolved_hosts,
        );

        let mut service_ports_set: BTreeSet<u16> = BTreeSet::new();
        if router.web_port > 0 {
            service_ports_set.insert(router.web_port);
        }
        if mixed_port > 0 {
            service_ports_set.insert(mixed_port);
        }
        for p in ports.iter().filter(|p| p.enabled && p.port > 0) {
            service_ports_set.insert(p.port);
        }

        let direct_src_ports_set: BTreeSet<u16> = router
            .direct_src_ports
            .iter()
            .copied()
            .filter(|&p| p > 0)
            .collect();

        let listen_interfaces: Vec<String> = router
            .listen_interfaces
            .iter()
            .filter_map(|i| sanitize_iface_name(i))
            .collect();
        let listen_interfaces = if listen_interfaces.is_empty() {
            vec!["br-lan".to_string(), "wt0".to_string()]
        } else {
            listen_interfaces
        };

        Self {
            transparent_enabled,
            ipv6_enabled: router.ipv6_enabled,
            proxy_router_self: router.proxy_router_self,
            listen_interfaces,
            redirect_port: if router.redirect_port == 0 {
                5331
            } else {
                router.redirect_port
            },
            tproxy_port: if router.tproxy_port == 0 {
                5332
            } else {
                router.tproxy_port
            },
            dns_in_port: if router.dns_in_port == 0 {
                5333
            } else {
                router.dns_in_port
            },
            routing_mark: if router.routing_mark == 0 {
                100
            } else {
                router.routing_mark
            },
            tproxy_mark: if router.tproxy_mark == 0 {
                101
            } else {
                router.tproxy_mark
            },
            route_table: if router.route_table == 0 {
                100
            } else {
                router.route_table
            },
            web_port: if router.web_port == 0 {
                8880
            } else {
                router.web_port
            },
            service_ports: service_ports_set.into_iter().collect(),
            direct_src_ports: direct_src_ports_set.into_iter().collect(),
            direct_v4,
            direct_v6,
        }
    }
}

pub fn sanitize_iface_name(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    if clean.is_empty() || clean.len() > 15 {
        None
    } else {
        Some(clean)
    }
}

pub fn normalize_cidr_v4(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
        let ip: Ipv4Addr = ip_s.trim().parse().ok()?;
        let pfx: u8 = pfx_s.trim().parse().ok()?;
        if pfx > 32 {
            return None;
        }
        Some(format!("{}/{}", ip, pfx))
    } else {
        let ip: Ipv4Addr = trimmed.parse().ok()?;
        Some(format!("{}/32", ip))
    }
}

pub fn normalize_cidr_v6(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
        let ip: Ipv6Addr = ip_s.trim().parse().ok()?;
        let pfx: u8 = pfx_s.trim().parse().ok()?;
        if pfx > 128 {
            return None;
        }
        Some(format!("{}/{}", ip, pfx))
    } else {
        let ip: Ipv6Addr = trimmed.parse().ok()?;
        Some(format!("{}/128", ip))
    }
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (18..=19).contains(&b)))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80)
        }
    }
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from_be_bytes(net) & mask)
}

fn ipv6_in_cidr(ip: Ipv6Addr, net: [u16; 8], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    let net_ip = Ipv6Addr::new(
        net[0], net[1], net[2], net[3], net[4], net[5], net[6], net[7],
    );
    (u128::from(ip) & mask) == (u128::from(net_ip) & mask)
}

/// Returns true if `ip` belongs to published shared Anycast CDN proxy pools (currently Cloudflare).
/// Adding shared Anycast CDN IPs to router-wide `direct_v4`/`direct_v6` would inadvertently bypass
/// transparent proxying for unrelated blocked websites hosted behind the same edge IP.
pub fn is_shared_cdn_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            const CF_V4: &[([u8; 4], u8)] = &[
                ([173, 245, 48, 0], 20),
                ([103, 21, 244, 0], 22),
                ([103, 22, 200, 0], 22),
                ([103, 31, 4, 0], 22),
                ([141, 101, 64, 0], 18),
                ([108, 162, 192, 0], 18),
                ([190, 93, 240, 0], 20),
                ([188, 114, 96, 0], 20),
                ([197, 234, 240, 0], 22),
                ([198, 41, 128, 0], 17),
                ([162, 158, 0, 0], 15),
                ([104, 16, 0, 0], 13),
                ([104, 24, 0, 0], 14),
                ([172, 64, 0, 0], 13),
                ([131, 0, 72, 0], 22),
            ];
            CF_V4.iter().any(|&(net, pfx)| ipv4_in_cidr(v4, net, pfx))
        }
        IpAddr::V6(v6) => {
            const CF_V6: &[([u16; 8], u8)] = &[
                ([0x2400, 0xcb00, 0, 0, 0, 0, 0, 0], 32),
                ([0x2606, 0x4700, 0, 0, 0, 0, 0, 0], 32),
                ([0x2803, 0xf800, 0, 0, 0, 0, 0, 0], 32),
                ([0x2405, 0xb500, 0, 0, 0, 0, 0, 0], 32),
                ([0x2405, 0x8100, 0, 0, 0, 0, 0, 0], 32),
                ([0x2a06, 0x98c0, 0, 0, 0, 0, 0, 0], 29),
                ([0x2c0f, 0xf248, 0, 0, 0, 0, 0, 0], 32),
            ];
            CF_V6.iter().any(|&(net, pfx)| ipv6_in_cidr(v6, net, pfx))
        }
    }
}

pub fn is_cdn_transport(node: &NodeIR) -> bool {
    node.transport.as_ref().is_some_and(|tr| {
        matches!(
            tr.transport_type.trim().to_ascii_lowercase().as_str(),
            "ws" | "websocket" | "httpupgrade" | "grpc" | "http" | "h2" | "xhttp" | "splithttp"
        )
    })
}

pub fn normalize_proxy_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    if trimmed == "localhost"
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".lan")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".home.arpa")
        || trimmed.ends_with(".netbird.selfhosted")
        || trimmed.ends_with(".ts.net")
    {
        return None;
    }
    Some(trimmed)
}

/// Returns deduplicated `(hostname, is_cdn_only)` pairs for all domain-based proxy nodes.
/// `is_cdn_only` is true only when every node targeting that hostname uses a CDN-capable transport.
pub fn collect_resolvable_proxy_hosts(nodes: &[NodeIR]) -> Vec<(String, bool)> {
    let mut hosts: BTreeMap<String, bool> = BTreeMap::new();
    for node in nodes {
        let Some(host) = normalize_proxy_hostname(&node.server) else {
            continue;
        };
        let is_cdn = is_cdn_transport(node);
        hosts
            .entry(host)
            .and_modify(|cdn_only| *cdn_only &= is_cdn)
            .or_insert(is_cdn);
    }
    hosts.into_iter().collect()
}

fn push_direct_ip(
    ip: IpAddr,
    skip_shared_cdn: bool,
    v4: &mut BTreeSet<String>,
    v6: &mut BTreeSet<String>,
) {
    if !is_public_ip(ip) {
        return;
    }
    if skip_shared_cdn && is_shared_cdn_ip(ip) {
        return;
    }
    match ip {
        IpAddr::V4(a) => {
            v4.insert(format!("{}/32", a));
        }
        IpAddr::V6(a) => {
            v6.insert(format!("{}/128", a));
        }
    }
}

pub fn collect_proxy_server_ips(
    nodes: &[NodeIR],
    extra_cidrs: &[String],
) -> (Vec<String>, Vec<String>) {
    collect_proxy_server_ips_with_resolved(nodes, extra_cidrs, &HashMap::new())
}

pub fn collect_proxy_server_ips_with_resolved(
    nodes: &[NodeIR],
    extra_cidrs: &[String],
    resolved_hosts: &HashMap<String, Vec<IpAddr>>,
) -> (Vec<String>, Vec<String>) {
    let mut v4: BTreeSet<String> = BTreeSet::new();
    let mut v6: BTreeSet<String> = BTreeSet::new();

    for node in nodes {
        if let Ok(ip) = node.server.trim().parse::<IpAddr>() {
            push_direct_ip(ip, is_cdn_transport(node), &mut v4, &mut v6);
        }
    }
    for (host, is_cdn_only) in collect_resolvable_proxy_hosts(nodes) {
        if let Some(ips) = resolved_hosts.get(&host) {
            for &ip in ips {
                push_direct_ip(ip, is_cdn_only, &mut v4, &mut v6);
            }
        }
    }
    for raw in extra_cidrs {
        if let Some(c) = normalize_cidr_v4(raw) {
            v4.insert(c);
        } else if let Some(c) = normalize_cidr_v6(raw) {
            v6.insert(c);
        }
    }
    (v4.into_iter().collect(), v6.into_iter().collect())
}

/// Concurrently resolves unique domain-based proxy node hostnames with a bounded per-host timeout.
/// Preserves last-known-good IPs from `prev_cache` on transient lookup failures and drops removed hosts.
pub async fn resolve_proxy_server_hosts(
    nodes: &[NodeIR],
    prev_cache: &HashMap<String, Vec<IpAddr>>,
    per_host_timeout: Duration,
) -> HashMap<String, Vec<IpAddr>> {
    let targets = collect_resolvable_proxy_hosts(nodes);
    if targets.is_empty() {
        return HashMap::new();
    }

    let futs = targets.into_iter().map(|(host, _is_cdn_only)| {
        let prev = prev_cache.get(&host).cloned();
        async move {
            let resolved = {
                let lookup = tokio::time::timeout(
                    per_host_timeout,
                    tokio::net::lookup_host((host.as_str(), 0)),
                )
                .await;
                match lookup {
                    Ok(Ok(addrs)) => {
                        let ips: Vec<IpAddr> = addrs
                            .map(|sa| sa.ip())
                            .filter(|&ip| is_public_ip(ip))
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        if !ips.is_empty() {
                            Some(ips)
                        } else {
                            prev
                        }
                    }
                    Ok(Err(err)) => {
                        warn!(host = %host, error = %err, "failed to resolve proxy host for direct nft bypass");
                        prev
                    }
                    Err(_) => {
                        warn!(host = %host, timeout_ms = per_host_timeout.as_millis() as u64, "timed out resolving proxy host for direct nft bypass");
                        prev
                    }
                }
            };
            (host, resolved)
        }
    });

    let mut out = HashMap::new();
    for (host, ips) in futures::future::join_all(futs).await {
        if let Some(list) = ips {
            if !list.is_empty() {
                out.insert(host, list);
            }
        }
    }
    out
}

struct CachedCidrEntry {
    raw_hash: [u8; 32],
    cidrs: Arc<Vec<String>>,
}

fn cidr_cache() -> &'static Mutex<HashMap<(PathBuf, bool), CachedCidrEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<(PathBuf, bool), CachedCidrEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn load_cidr_file_cached<F>(path: &Path, is_v6: bool, normalizer: F) -> Arc<Vec<String>>
where
    F: Fn(&str) -> Option<String>,
{
    let key = (path.to_path_buf(), is_v6);
    let Ok(bytes) = std::fs::read(path) else {
        if let Ok(mut guard) = cidr_cache().lock() {
            guard.remove(&key);
        }
        return Arc::new(Vec::new());
    };
    let raw_hash: [u8; 32] = Sha256::digest(&bytes).into();
    if let Ok(guard) = cidr_cache().lock() {
        if let Some(entry) = guard.get(&key) {
            if entry.raw_hash == raw_hash {
                return Arc::clone(&entry.cidrs);
            }
        }
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut set: BTreeSet<String> = BTreeSet::new();
    for line in text.lines() {
        if let Some(c) = normalizer(line) {
            set.insert(c);
        }
    }
    let cidrs = Arc::new(set.into_iter().collect());
    if let Ok(mut guard) = cidr_cache().lock() {
        if guard.len() > 64 {
            guard.clear();
        }
        guard.insert(
            key,
            CachedCidrEntry {
                raw_hash,
                cidrs: Arc::clone(&cidrs),
            },
        );
    }
    cidrs
}

pub fn load_cidr_file_v4_cached(path: &Path) -> Arc<Vec<String>> {
    load_cidr_file_cached(path, false, normalize_cidr_v4)
}

pub fn load_cidr_file_v6_cached(path: &Path) -> Arc<Vec<String>> {
    load_cidr_file_cached(path, true, normalize_cidr_v6)
}

pub fn load_cidr_file_v4(path: &Path) -> Vec<String> {
    (*load_cidr_file_v4_cached(path)).clone()
}

pub fn load_cidr_file_v6(path: &Path) -> Vec<String> {
    (*load_cidr_file_v6_cached(path)).clone()
}

fn format_quoted_set(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| format!("\"{}\"", s)).collect();
    format!("{{ {} }}", parts.join(", "))
}

fn format_port_set(ports: &[u16]) -> String {
    let parts: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
    format!("{{ {} }}", parts.join(", "))
}

fn write_ip_set(out: &mut String, name: &str, ty: &str, elements: &[String]) {
    out.push_str(&format!("    set {} {{\n", name));
    out.push_str(&format!("        type {}\n", ty));
    out.push_str("        flags interval\n");
    out.push_str("        auto-merge\n");
    if !elements.is_empty() {
        out.push_str("        elements = {\n");
        for chunk in elements.chunks(6) {
            out.push_str("            ");
            out.push_str(&chunk.join(", "));
            out.push_str(",\n");
        }
        out.push_str("        }\n");
    }
    out.push_str("    }\n\n");
}

/// Renders an atomic, self-contained nftables ruleset defining `table inet bypax`.
/// Never modifies OpenWrt `table inet fw4` so teardown is a single `nft delete table inet bypax`.
pub fn render_nft_ruleset(
    cfg: &FirewallConfig,
    china_v4: &[String],
    china_v6: &[String],
) -> String {
    let mark_hex = format!("0x{:08x}", cfg.routing_mark);
    let tproxy_hex = format!("0x{:08x}", cfg.tproxy_mark);

    let mut trusted_ifaces: Vec<String> = vec!["lo".to_string()];
    for iface in &cfg.listen_interfaces {
        if !trusted_ifaces.contains(iface) {
            trusted_ifaces.push(iface.clone());
        }
    }
    let trusted_set = format_quoted_set(&trusted_ifaces);
    let listen_set = format_quoted_set(&cfg.listen_interfaces);

    let mut out = String::with_capacity(64 * 1024);
    out.push_str("# Managed by bypax-routerd (Fail-Open independent table)\n");
    out.push_str(&format!("table inet {}\n", NFT_TABLE_NAME));
    out.push_str(&format!("delete table inet {}\n\n", NFT_TABLE_NAME));
    out.push_str(&format!("table inet {} {{\n", NFT_TABLE_NAME));

    let local_v4: Vec<String> = vec![
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/3",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let local_v6: Vec<String> = vec![
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    write_ip_set(&mut out, "local_v4", "ipv4_addr", &local_v4);
    write_ip_set(&mut out, "local_v6", "ipv6_addr", &local_v6);
    write_ip_set(&mut out, "direct_v4", "ipv4_addr", &cfg.direct_v4);
    write_ip_set(&mut out, "direct_v6", "ipv6_addr", &cfg.direct_v6);
    write_ip_set(&mut out, "china_v4", "ipv4_addr", china_v4);
    write_ip_set(&mut out, "china_v6", "ipv6_addr", china_v6);

    if !cfg.service_ports.is_empty() {
        out.push_str("    set service_ports {\n");
        out.push_str("        type inet_service\n");
        out.push_str(&format!(
            "        elements = {}\n",
            format_port_set(&cfg.service_ports)
        ));
        out.push_str("    }\n\n");
    }

    if !cfg.direct_src_ports.is_empty() {
        out.push_str("    set direct_src_ports {\n");
        out.push_str("        type inet_service\n");
        out.push_str(&format!(
            "        elements = {}\n",
            format_port_set(&cfg.direct_src_ports)
        ));
        out.push_str("    }\n\n");
    }

    // Input defense-in-depth: strictly restrict Web UI & dedicated proxy ports to LAN + Mesh VPN + lo.
    out.push_str("    chain input {\n");
    out.push_str("        type filter hook input priority filter - 5; policy accept;\n");
    if !cfg.service_ports.is_empty() {
        out.push_str(&format!(
            "        iifname != {} meta l4proto {{ tcp, udp }} th dport @service_ports counter drop comment \"bypax-wan-drop\"\n",
            trusted_set
        ));
        out.push_str(&format!(
            "        iifname {} meta l4proto {{ tcp, udp }} th dport @service_ports counter accept\n",
            trusted_set
        ));
    }
    if cfg.transparent_enabled {
        let trans_ports = format_port_set(&[cfg.redirect_port, cfg.tproxy_port, cfg.dns_in_port]);
        out.push_str(&format!(
            "        iifname != {} meta l4proto {{ tcp, udp }} th dport {} counter drop comment \"bypax-wan-drop\"\n",
            trusted_set, trans_ports
        ));
        out.push_str(&format!(
            "        iifname {} meta l4proto {{ tcp, udp }} th dport {} counter accept\n",
            trusted_set, trans_ports
        ));
    }
    out.push_str("    }\n\n");

    if cfg.transparent_enabled {
        let proto_family = if cfg.ipv6_enabled {
            "{ ipv4, ipv6 }"
        } else {
            "ipv4"
        };

        out.push_str("    chain dstnat {\n");
        out.push_str("        type nat hook prerouting priority dstnat - 5; policy accept;\n");
        for iface in &cfg.listen_interfaces {
            if iface.starts_with("wt") || iface.starts_with("tailscale") || iface.starts_with("wg")
            {
                out.push_str(&format!(
                    "        iifname \"{}\" meta l4proto {{ udp, tcp }} th dport 53 counter redirect to :{} comment \"bypax-mesh-dns\"\n",
                    iface, cfg.dns_in_port
                ));
            } else {
                out.push_str(&format!(
                    "        iifname \"{}\" meta nfproto {} udp dport 53 counter redirect to :53 comment \"bypax-lan-dns\"\n",
                    iface, proto_family
                ));
            }
        }
        out.push_str(&format!(
            "        iifname {} meta nfproto {} meta l4proto tcp jump redirect_tcp\n",
            listen_set, proto_family
        ));
        out.push_str("    }\n\n");

        if cfg.proxy_router_self {
            out.push_str("    chain output_nat {\n");
            out.push_str("        type nat hook output priority -105; policy accept;\n");
            out.push_str(&format!(
                "        meta mark {} counter return\n",
                mark_hex
            ));
            out.push_str(&format!(
                "        meta nfproto {} meta l4proto tcp jump redirect_tcp\n",
                proto_family
            ));
            out.push_str("    }\n\n");
        }

        out.push_str("    chain redirect_tcp {\n");
        out.push_str(&format!(
            "        meta mark {} counter return\n",
            mark_hex
        ));
        // Never hijack LAN reply packets belonging to inbound WAN->LAN UDP flows (e.g. IPv6 BT/uTP/DHT).
        out.push_str("        ct direction reply counter return comment \"bypax-inbound-reply\"\n");
        out.push_str("        ip daddr @local_v4 counter return\n");
        if cfg.ipv6_enabled {
            out.push_str("        ip6 daddr @local_v6 counter return\n");
        }
        if !cfg.direct_v4.is_empty() {
            out.push_str("        ip daddr @direct_v4 counter return\n");
        }
        if cfg.ipv6_enabled && !cfg.direct_v6.is_empty() {
            out.push_str("        ip6 daddr @direct_v6 counter return\n");
        }
        if !china_v4.is_empty() {
            out.push_str(
                "        ip daddr @china_v4 counter return comment \"bypax-china-v4\"\n",
            );
        }
        if cfg.ipv6_enabled && !china_v6.is_empty() {
            out.push_str(
                "        ip6 daddr @china_v6 counter return comment \"bypax-china-v6\"\n",
            );
        }
        if !cfg.direct_src_ports.is_empty() {
            out.push_str(
                "        tcp sport @direct_src_ports counter return comment \"bypax-direct-sport\"\n",
            );
        }
        out.push_str(&format!(
            "        meta l4proto tcp counter redirect to :{} comment \"bypax-proxied-tcp\"\n",
            cfg.redirect_port
        ));
        out.push_str("    }\n\n");

        // Run at `mangle + 5` (-145), strictly AFTER mesh VPN hooks such as NetBird (`priority mangle`, -150)
        // which stamp `ct state new meta mark` on `wt0` and LAN traffic. Local/China/direct UDP returns early
        // preserving mesh VPN marks for masquerade, while proxied overseas UDP cleanly overrides to `tproxy_mark`.
        out.push_str("    chain mangle_prerouting {\n");
        out.push_str("        type filter hook prerouting priority mangle + 5; policy accept;\n");
        out.push_str(&format!(
            "        iifname != {} counter return\n",
            trusted_set
        ));
        out.push_str("        iifname != \"lo\" udp dport 53 counter return\n");
        out.push_str(&format!(
            "        meta mark {} counter return\n",
            mark_hex
        ));
        // Never hijack LAN reply packets belonging to inbound WAN->LAN UDP flows (e.g. IPv6 BT/uTP/DHT).
        out.push_str("        ct direction reply counter return comment \"bypax-inbound-reply\"\n");
        out.push_str("        ip daddr @local_v4 counter return\n");
        if cfg.ipv6_enabled {
            out.push_str("        ip6 daddr @local_v6 counter return\n");
        }
        if !cfg.direct_v4.is_empty() {
            out.push_str("        ip daddr @direct_v4 counter return\n");
        }
        if cfg.ipv6_enabled && !cfg.direct_v6.is_empty() {
            out.push_str("        ip6 daddr @direct_v6 counter return\n");
        }
        if !china_v4.is_empty() {
            out.push_str(
                "        ip daddr @china_v4 counter return comment \"bypax-china-v4\"\n",
            );
        }
        if cfg.ipv6_enabled && !china_v6.is_empty() {
            out.push_str(
                "        ip6 daddr @china_v6 counter return comment \"bypax-china-v6\"\n",
            );
        }
        if !cfg.direct_src_ports.is_empty() {
            out.push_str(
                "        udp sport @direct_src_ports counter return comment \"bypax-direct-sport\"\n",
            );
        }
        out.push_str(&format!(
            "        meta nfproto ipv4 meta l4proto udp meta mark set {} tproxy ip to 127.0.0.1:{} counter accept comment \"bypax-proxied-udp\"\n",
            tproxy_hex, cfg.tproxy_port
        ));
        if cfg.ipv6_enabled {
            out.push_str(&format!(
                "        meta nfproto ipv6 meta l4proto udp meta mark set {} tproxy ip6 to [::1]:{} counter accept comment \"bypax-proxied-udp\"\n",
                tproxy_hex, cfg.tproxy_port
            ));
        }
        out.push_str("    }\n");
    }

    out.push_str("}\n");
    out
}

pub fn validate_nft_file(path: &Path) -> Result<()> {
    let out = Command::new("nft")
        .arg("-c")
        .arg("-f")
        .arg(path)
        .output()
        .context("failed to execute `nft -c -f`")?;
    if !out.status.success() {
        return Err(anyhow!(
            "nft dry-run check failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct RenderedFirewall {
    pub script: String,
    pub hash: String,
    pub china_v4_count: usize,
    pub china_v6_count: usize,
}

pub fn render_firewall_from_disk(cfg: &FirewallConfig, geo_dir: &Path) -> RenderedFirewall {
    let china_v4 = load_cidr_file_v4_cached(&geo_dir.join("china_ip4.txt"));
    let china_v6 = load_cidr_file_v6_cached(&geo_dir.join("china_ip6.txt"));
    let script = render_nft_ruleset(cfg, &china_v4, &china_v6);
    let hash = hex::encode(Sha256::digest(script.as_bytes()));
    RenderedFirewall {
        script,
        hash,
        china_v4_count: china_v4.len(),
        china_v6_count: china_v6.len(),
    }
}

pub fn is_firewall_table_active(nft_path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let _ = nft_path;
        let Ok(out) = Command::new("nft").args(["list", "tables"]).output() else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let expected = format!("table inet {}", NFT_TABLE_NAME);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|line| line.trim() == expected)
    }
    #[cfg(not(target_os = "linux"))]
    {
        nft_path.exists()
    }
}

pub fn apply_rendered_firewall(
    cfg: &FirewallConfig,
    rendered: &RenderedFirewall,
    nft_path: &Path,
) -> Result<(usize, usize)> {
    if let Some(parent) = nft_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(nft_path, &rendered.script)?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        info!(
            path = %nft_path.display(),
            china_v4 = rendered.china_v4_count,
            china_v6 = rendered.china_v6_count,
            "non-Linux host: wrote nftables script preview without kernel apply"
        );
        Ok((rendered.china_v4_count, rendered.china_v6_count))
    }

    #[cfg(target_os = "linux")]
    {
        validate_nft_file(nft_path)?;
        if cfg.transparent_enabled {
            ensure_policy_routes(cfg.tproxy_mark, cfg.route_table, cfg.ipv6_enabled)?;
        } else {
            cleanup_policy_routes(cfg.tproxy_mark, cfg.route_table);
        }
        let out = Command::new("nft")
            .arg("-f")
            .arg(nft_path)
            .output()
            .context("failed to execute `nft -f`")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            teardown_fail_open(cfg.tproxy_mark, cfg.route_table);
            return Err(anyhow!("nft apply failed (rolled back fail-open): {}", err));
        }
        info!(
            transparent = cfg.transparent_enabled,
            ipv6 = cfg.ipv6_enabled,
            china_v4 = rendered.china_v4_count,
            china_v6 = rendered.china_v6_count,
            "applied atomic table inet bypax"
        );
        Ok((rendered.china_v4_count, rendered.china_v6_count))
    }
}

pub fn apply_firewall(
    cfg: &FirewallConfig,
    nft_path: &Path,
    geo_dir: &Path,
) -> Result<(usize, usize)> {
    let rendered = render_firewall_from_disk(cfg, geo_dir);
    apply_rendered_firewall(cfg, &rendered, nft_path)
}

#[cfg(target_os = "linux")]
fn ensure_policy_routes(tproxy_mark: u32, route_table: u32, ipv6_enabled: bool) -> Result<()> {
    let mark_s = format!("0x{:x}", tproxy_mark);
    let table_s = route_table.to_string();

    // Idempotent replace: delete existing matching rule first, then add.
    let _ = Command::new("ip")
        .args(["rule", "del", "fwmark", &mark_s, "table", &table_s])
        .status();
    let status = Command::new("ip")
        .args(["rule", "add", "fwmark", &mark_s, "table", &table_s])
        .status()
        .context("failed to run `ip rule add`")?;
    if !status.success() {
        return Err(anyhow!("`ip rule add fwmark {} table {}` failed", mark_s, table_s));
    }
    let _ = Command::new("ip")
        .args(["route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", &table_s])
        .status();

    if ipv6_enabled {
        let _ = Command::new("ip")
            .args(["-6", "rule", "del", "fwmark", &mark_s, "table", &table_s])
            .status();
        let status6 = Command::new("ip")
            .args(["-6", "rule", "add", "fwmark", &mark_s, "table", &table_s])
            .status()
            .context("failed to run `ip -6 rule add`")?;
        if !status6.success() {
            warn!("ip -6 rule add failed; continuing with IPv4 policy routing");
        } else {
            let _ = Command::new("ip")
                .args(["-6", "route", "replace", "local", "::/0", "dev", "lo", "table", &table_s])
                .status();
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn cleanup_policy_routes(tproxy_mark: u32, route_table: u32) {
    let mark_s = format!("0x{:x}", tproxy_mark);
    let table_s = route_table.to_string();
    let _ = Command::new("ip")
        .args(["rule", "del", "fwmark", &mark_s, "table", &table_s])
        .status();
    let _ = Command::new("ip")
        .args(["route", "flush", "table", &table_s])
        .status();
    let _ = Command::new("ip")
        .args(["-6", "rule", "del", "fwmark", &mark_s, "table", &table_s])
        .status();
    let _ = Command::new("ip")
        .args(["-6", "route", "flush", "table", &table_s])
        .status();
}

/// Fail-Open teardown: removes `table inet bypax` and TProxy policy routes cleanly so LAN traffic
/// immediately falls back to direct WAN forwarding without blackholing.
pub fn teardown_fail_open(_tproxy_mark: u32, _route_table: u32) {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", NFT_TABLE_NAME])
            .status();
        cleanup_policy_routes(_tproxy_mark, _route_table);
        info!("teardown_fail_open: removed table inet bypax and policy routes");
    }
}

pub fn parse_nft_counters(json_bytes: &[u8], stats: &mut GatewayBypassStats) {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(json_bytes) else {
        return;
    };
    let Some(entries) = val.get("nftables").and_then(|v| v.as_array()) else {
        return;
    };
    for item in entries {
        let Some(rule) = item.get("rule") else {
            continue;
        };
        let comment = rule.get("comment").and_then(|c| c.as_str()).unwrap_or("");
        let Some(exprs) = rule.get("expr").and_then(|e| e.as_array()) else {
            continue;
        };
        let mut pkts = 0u64;
        let mut bytes = 0u64;
        for expr in exprs {
            if let Some(cnt) = expr.get("counter") {
                pkts = cnt.get("packets").and_then(|v| v.as_u64()).unwrap_or(0);
                bytes = cnt.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            }
        }
        match comment {
            "bypax-china-v4" => {
                stats.china_v4_packets += pkts;
                stats.china_v4_bytes += bytes;
            }
            "bypax-china-v6" => {
                stats.china_v6_packets += pkts;
                stats.china_v6_bytes += bytes;
            }
            "bypax-proxied-tcp" => {
                stats.proxied_tcp_packets += pkts;
                stats.proxied_tcp_bytes += bytes;
            }
            "bypax-proxied-udp" => {
                stats.proxied_udp_packets += pkts;
                stats.proxied_udp_bytes += bytes;
            }
            "bypax-wan-drop" => {
                stats.wan_dropped_packets += pkts;
            }
            _ => {}
        }
    }
}

pub fn read_gateway_stats(geo_dir: &Path) -> GatewayBypassStats {
    #[allow(unused_mut)]
    let mut stats = GatewayBypassStats {
        china_v4_cidrs: load_cidr_file_v4_cached(&geo_dir.join("china_ip4.txt")).len(),
        china_v6_cidrs: load_cidr_file_v6_cached(&geo_dir.join("china_ip6.txt")).len(),
        ..Default::default()
    };

    #[cfg(target_os = "linux")]
    {
        // `-t` (terse) omits set elements (thousands of China CIDRs) while preserving all rule counters.
        let Ok(out) = Command::new("nft")
            .args(["-j", "-t", "list", "table", "inet", NFT_TABLE_NAME])
            .output()
        else {
            return stats;
        };
        if !out.status.success() {
            return stats;
        }
        stats.table_active = true;
        parse_nft_counters(&out.stdout, &mut stats);
    }

    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_atomic_nft_script_with_empty_and_populated_sets() {
        let cfg = FirewallConfig {
            transparent_enabled: true,
            ipv6_enabled: true,
            proxy_router_self: true,
            listen_interfaces: vec!["br-lan".to_string(), "wt0".to_string()],
            redirect_port: 5331,
            tproxy_port: 5332,
            dns_in_port: 5333,
            routing_mark: 100,
            tproxy_mark: 101,
            route_table: 100,
            web_port: 8880,
            service_ports: vec![8880, 10801, 10802, 10803, 10808],
            direct_src_ports: vec![29120],
            direct_v4: vec!["198.51.100.10/32".to_string()],
            direct_v6: Vec::new(),
        };
        let script = render_nft_ruleset(
            &cfg,
            &["1.0.1.0/24".to_string(), "223.5.5.0/24".to_string()],
            &["2400:3200::/32".to_string()],
        );
        assert!(script.starts_with("# Managed by bypax-routerd"));
        assert!(script.contains("delete table inet bypax"));
        assert!(script.contains("iifname \"wt0\" meta l4proto { udp, tcp } th dport 53 counter redirect to :5333"));
        assert!(script.contains("iifname \"br-lan\" meta nfproto { ipv4, ipv6 } udp dport 53 counter redirect to :53"));
        assert!(script.contains("ct direction reply counter return comment \"bypax-inbound-reply\""));
        assert!(script.contains("set direct_src_ports"));
        assert!(script.contains("tcp sport @direct_src_ports counter return comment \"bypax-direct-sport\""));
        assert!(script.contains("udp sport @direct_src_ports counter return comment \"bypax-direct-sport\""));
        assert!(script.contains("tproxy ip6 to [::1]:5332"));
        assert!(script.contains("priority mangle + 5"));
        assert!(script.contains("8880, 10801, 10802, 10803, 10808"));
        // Empty direct_v6 set must NOT emit empty `elements = { }` or reference `@direct_v6`.
        assert!(!script.contains("ip6 daddr @direct_v6"));
    }

    #[test]
    fn collects_only_public_proxy_ips_and_skips_loopback_splice() {
        let nodes = vec![
            NodeIR::new("n1", bypax_core::model::Protocol::Hysteria2, "Pub", "198.51.100.11", 443, "g"),
            NodeIR::new("n2", bypax_core::model::Protocol::Vless, "Splice", "127.0.0.1", 20443, "g"),
            NodeIR::new("n3", bypax_core::model::Protocol::Vless, "Domain", "example.com", 443, "g"),
            NodeIR::new("n4", bypax_core::model::Protocol::Vless, "V6", "2001:db8::1", 443, "g"),
            NodeIR::new("n5", bypax_core::model::Protocol::Vless, "FakeIP", "198.18.0.5", 443, "g"),
        ];
        let (v4, v6) = collect_proxy_server_ips(&nodes, &["203.0.113.5".to_string()]);
        assert_eq!(v4, vec!["198.51.100.11/32".to_string(), "203.0.113.5/32".to_string()]);
        assert_eq!(v6, vec!["2001:db8::1/128".to_string()]);
    }

    #[test]
    fn resolves_domain_nodes_into_direct_sets_while_filtering_shared_cdn_anycast() {
        let direct_domain = NodeIR::new(
            "n1",
            bypax_core::model::Protocol::Hysteria2,
            "DirectVPS",
            "vps1.example.net.",
            8443,
            "self",
        );
        let mut cf_ws = NodeIR::new(
            "n2",
            bypax_core::model::Protocol::Vless,
            "CfWss",
            "ws-vps1.example.net",
            443,
            "self",
        );
        cf_ws.transport = Some(bypax_core::model::TransportConfig {
            transport_type: "ws".to_string(),
            path: Some("/ws".to_string()),
            ..Default::default()
        });
        let mut dedicated_ws = NodeIR::new(
            "n3",
            bypax_core::model::Protocol::Vless,
            "DedicatedWs",
            "origin-ws.example.net",
            443,
            "self",
        );
        dedicated_ws.transport = Some(bypax_core::model::TransportConfig {
            transport_type: "ws".to_string(),
            path: Some("/ws".to_string()),
            ..Default::default()
        });
        let literal_v4 = NodeIR::new(
            "n4",
            bypax_core::model::Protocol::Vless,
            "LiteralV4",
            "203.0.113.10",
            8443,
            "self",
        );
        let local_host = NodeIR::new(
            "n5",
            bypax_core::model::Protocol::Socks,
            "Local",
            "router.lan",
            1080,
            "mesh",
        );

        let nodes = vec![direct_domain, cf_ws, dedicated_ws, literal_v4, local_host];
        let hosts = collect_resolvable_proxy_hosts(&nodes);
        assert_eq!(
            hosts,
            vec![
                ("origin-ws.example.net".to_string(), true),
                ("vps1.example.net".to_string(), false),
                ("ws-vps1.example.net".to_string(), true),
            ]
        );

        let mut resolved: HashMap<String, Vec<IpAddr>> = HashMap::new();
        resolved.insert(
            "vps1.example.net".to_string(),
            vec![
                "198.51.100.42".parse().unwrap(),
                "2001:db8::42".parse().unwrap(),
                "198.18.0.9".parse().unwrap(), // FakeIP must be filtered
                "100.100.10.2".parse().unwrap(), // CGNAT must be filtered
            ],
        );
        resolved.insert(
            "ws-vps1.example.net".to_string(),
            vec![
                "104.21.12.34".parse().unwrap(), // Cloudflare Anycast v4 must be skipped for CDN-only WS node
                "172.67.150.10".parse().unwrap(), // Cloudflare Anycast v4 must be skipped
                "2606:4700:3031::ac43:960a".parse().unwrap(), // Cloudflare Anycast v6 must be skipped
            ],
        );
        resolved.insert(
            "origin-ws.example.net".to_string(),
            vec!["198.51.100.77".parse().unwrap()], // Non-CDN dedicated IP on WS node is allowed
        );

        let (v4, v6) = collect_proxy_server_ips_with_resolved(&nodes, &[], &resolved);
        assert_eq!(
            v4,
            vec![
                "198.51.100.42/32".to_string(),
                "198.51.100.77/32".to_string(),
                "203.0.113.10/32".to_string(),
            ]
        );
        assert_eq!(v6, vec!["2001:db8::42/128".to_string()]);
    }

    #[test]
    fn shared_cdn_ip_classifier_matches_cloudflare_only() {
        assert!(is_shared_cdn_ip("104.21.55.12".parse().unwrap()));
        assert!(is_shared_cdn_ip("172.67.200.1".parse().unwrap()));
        assert!(is_shared_cdn_ip("162.158.10.1".parse().unwrap()));
        assert!(is_shared_cdn_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_shared_cdn_ip("198.51.100.10".parse().unwrap()));
        assert!(!is_shared_cdn_ip("104.28.1.1".parse().unwrap()));
        assert!(!is_shared_cdn_ip("2001:db8::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn resolve_proxy_server_hosts_keeps_cached_ips_on_error_and_prunes_removed_hosts() {
        let active = NodeIR::new(
            "n1",
            bypax_core::model::Protocol::Hysteria2,
            "Unresolvable",
            "nonexistent.invalid",
            8443,
            "self",
        );
        let mut prev: HashMap<String, Vec<IpAddr>> = HashMap::new();
        prev.insert(
            "nonexistent.invalid".to_string(),
            vec!["198.51.100.88".parse().unwrap()],
        );
        prev.insert(
            "removed.invalid".to_string(),
            vec!["198.51.100.99".parse().unwrap()],
        );

        let next = resolve_proxy_server_hosts(&[active], &prev, Duration::from_secs(1)).await;
        assert_eq!(
            next.get("nonexistent.invalid"),
            Some(&vec!["198.51.100.88".parse::<IpAddr>().unwrap()]),
            "transient lookup failure must retain last-known-good IP"
        );
        assert!(
            !next.contains_key("removed.invalid"),
            "hosts no longer present in active nodes must be pruned"
        );
    }

    #[test]
    fn cidr_cache_reuses_arc_and_invalidates_on_content_change_or_delete() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let v4_path = tmp.path().join("china_ip4.txt");
        std::fs::write(&v4_path, "1.0.1.0/24\n223.5.5.0/24\n").expect("write v4");

        let first = load_cidr_file_v4_cached(&v4_path);
        let second = load_cidr_file_v4_cached(&v4_path);
        assert!(Arc::ptr_eq(&first, &second), "unchanged file must reuse cached Arc");
        assert_eq!(first.len(), 2);

        // Overwrite with same byte length and different content: content-addressed hash must invalidate immediately.
        std::fs::write(&v4_path, "1.0.2.0/24\n223.5.5.0/24\n").expect("rewrite v4");
        let third = load_cidr_file_v4_cached(&v4_path);
        assert!(!Arc::ptr_eq(&first, &third), "modified file must invalidate cache");
        assert_eq!(third.as_slice(), &["1.0.2.0/24".to_string(), "223.5.5.0/24".to_string()]);

        std::fs::remove_file(&v4_path).expect("remove v4");
        let fourth = load_cidr_file_v4_cached(&v4_path);
        assert!(fourth.is_empty(), "removed file must clear cache entry");
    }

    #[test]
    fn render_firewall_from_disk_hash_changes_only_when_effective_ruleset_changes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("china_ip4.txt"), "223.5.5.0/24\n").expect("write v4");
        let mut cfg = FirewallConfig {
            transparent_enabled: true,
            ipv6_enabled: true,
            proxy_router_self: true,
            listen_interfaces: vec!["br-lan".to_string(), "wt0".to_string()],
            redirect_port: 5331,
            tproxy_port: 5332,
            dns_in_port: 5333,
            routing_mark: 100,
            tproxy_mark: 101,
            route_table: 100,
            web_port: 8880,
            service_ports: vec![7890, 8880],
            direct_src_ports: Vec::new(),
            direct_v4: vec!["198.51.100.10/32".to_string()],
            direct_v6: Vec::new(),
        };

        let r1 = render_firewall_from_disk(&cfg, tmp.path());
        let r2 = render_firewall_from_disk(&cfg, tmp.path());
        assert_eq!(r1.hash, r2.hash);
        assert_eq!(r1.china_v4_count, 1);

        // Adding a service port must change the hash.
        cfg.service_ports.push(7894);
        let r3 = render_firewall_from_disk(&cfg, tmp.path());
        assert_ne!(r1.hash, r3.hash);

        // Updating geo CIDR file must also change the hash.
        std::fs::write(
            tmp.path().join("china_ip4.txt"),
            "223.5.5.0/24\n114.114.114.0/24\n",
        )
        .expect("update v4");
        let r4 = render_firewall_from_disk(&cfg, tmp.path());
        assert_ne!(r3.hash, r4.hash);
        assert_eq!(r4.china_v4_count, 2);
    }

    #[test]
    fn parses_terse_nft_json_counters() {
        let sample = br#"{
            "nftables": [
                {"rule": {"comment": "bypax-china-v4", "expr": [{"counter": {"packets": 100, "bytes": 12000}}]}},
                {"rule": {"comment": "bypax-china-v4", "expr": [{"counter": {"packets": 50, "bytes": 3000}}]}},
                {"rule": {"comment": "bypax-china-v6", "expr": [{"counter": {"packets": 12, "bytes": 960}}]}},
                {"rule": {"comment": "bypax-proxied-tcp", "expr": [{"counter": {"packets": 44, "bytes": 8800}}]}},
                {"rule": {"comment": "bypax-proxied-udp", "expr": [{"counter": {"packets": 9, "bytes": 1440}}]}},
                {"rule": {"comment": "bypax-wan-drop", "expr": [{"counter": {"packets": 3, "bytes": 180}}]}}
            ]
        }"#;
        let mut stats = GatewayBypassStats::default();
        parse_nft_counters(sample, &mut stats);
        assert_eq!(stats.china_v4_packets, 150);
        assert_eq!(stats.china_v4_bytes, 15000);
        assert_eq!(stats.china_v6_packets, 12);
        assert_eq!(stats.china_v6_bytes, 960);
        assert_eq!(stats.proxied_tcp_packets, 44);
        assert_eq!(stats.proxied_tcp_bytes, 8800);
        assert_eq!(stats.proxied_udp_packets, 9);
        assert_eq!(stats.proxied_udp_bytes, 1440);
        assert_eq!(stats.wan_dropped_packets, 3);
    }
}
