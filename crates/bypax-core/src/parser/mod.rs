pub mod clash_yaml;
pub mod singbox_json;
pub mod uri;

use crate::model::{NodeIR, Protocol};
use anyhow::{anyhow, Result};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub nodes: Vec<NodeIR>,
    pub skipped: usize,
    pub warnings: Vec<String>,
}

/// Auto-detects format (sing-box JSON, Clash YAML, raw URI lines, or Base64 subscription)
/// and parses all supported nodes into strongly typed `NodeIR`.
pub fn parse_payload(raw: &str, default_group: &str) -> Result<ImportSummary> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(ImportSummary {
            nodes: Vec::new(),
            skipped: 0,
            warnings: Vec::new(),
        });
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(summary) = singbox_json::parse_singbox_json(trimmed, default_group) {
            if !summary.nodes.is_empty() {
                return Ok(summary);
            }
        }
    }

    if trimmed.contains("proxies:") && !trimmed.contains("://") {
        if let Ok(summary) = clash_yaml::parse_clash_yaml(trimmed, default_group) {
            if !summary.nodes.is_empty() {
                return Ok(summary);
            }
        }
    }

    // Try direct URI lines first; if none found, attempt Base64 subscription decode.
    let direct = uri::parse_uri_batch(trimmed, default_group);
    if !direct.nodes.is_empty() {
        return Ok(direct);
    }

    if let Some(decoded) = uri::try_decode_base64_text(trimmed) {
        let decoded_trim = decoded.trim();
        if decoded_trim.contains("proxies:") && !decoded_trim.contains("://") {
            if let Ok(summary) = clash_yaml::parse_clash_yaml(decoded_trim, default_group) {
                if !summary.nodes.is_empty() {
                    return Ok(summary);
                }
            }
        }
        return Ok(uri::parse_uri_batch(decoded_trim, default_group));
    }

    // Last attempt: Clash YAML even if URIs existed in comments
    if trimmed.contains("proxies:") {
        if let Ok(summary) = clash_yaml::parse_clash_yaml(trimmed, default_group) {
            if !summary.nodes.is_empty() {
                return Ok(summary);
            }
        }
    }

    Ok(direct)
}

fn looks_like_html_document(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
    {
        return true;
    }
    lower.starts_with('<')
        && (lower.contains("</html>")
            || lower.contains("</body>")
            || lower.contains("</head>")
            || lower.contains("</title>"))
}

fn is_bare_web_url_without_proxy_markers(node: &NodeIR) -> bool {
    if node.protocol != Protocol::Http || node.username.is_some() || node.password.is_some() {
        return false;
    }
    let Some(ref raw) = node.raw_uri else {
        return false;
    };
    let lower = raw.trim().to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    // Explicit non-empty `#remark` fragment indicates a deliberately crafted proxy share URI.
    if rest
        .split_once('#')
        .is_some_and(|(_, frag)| !frag.trim().is_empty())
    {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let has_explicit_port = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket.contains("]:")
    } else {
        authority.contains(':')
    };
    if has_explicit_port {
        return false;
    }
    // Any unauthenticated http(s):// URI without credentials, an explicit port, or a
    // `#remark` fragment is indistinguishable from an ordinary web URL (such as a billing
    // or maintenance link) and must not be accepted as a proxy node.
    true
}

fn is_valid_subscription_node(node: &NodeIR) -> bool {
    let server = node.server.trim();
    if server.is_empty()
        || server.chars().any(|c| c.is_whitespace())
        || server.contains('<')
        || server.contains('>')
    {
        return false;
    }
    if node.port == 0 && node.server_ports.is_empty() {
        return false;
    }
    if is_bare_web_url_without_proxy_markers(node) {
        return false;
    }
    true
}

/// Shared subscription validation used across manual import/refresh, save-and-refresh,
/// CLI/MCP refresh, and background auto-refresh. Rejects empty bodies, HTML maintenance
/// pages, expiry notices, and payloads yielding zero valid nodes so previous nodes are
/// never wiped accidentally.
pub fn parse_subscription_payload(raw: &str, default_group: &str) -> Result<ImportSummary> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!(
            "Subscription response is empty (0 valid nodes); existing nodes were preserved"
        ));
    }
    if looks_like_html_document(trimmed) {
        return Err(anyhow!(
            "Subscription returned an HTML page instead of proxy nodes (0 valid nodes); existing nodes were preserved"
        ));
    }
    if let Some(decoded) = uri::try_decode_base64_text(trimmed) {
        if looks_like_html_document(&decoded) {
            return Err(anyhow!(
                "Subscription returned a Base64-encoded HTML page instead of proxy nodes (0 valid nodes); existing nodes were preserved"
            ));
        }
    }

    let mut summary = parse_payload(trimmed, default_group)?;
    let before = summary.nodes.len();
    summary.nodes.retain(is_valid_subscription_node);
    summary.skipped += before - summary.nodes.len();

    if summary.nodes.is_empty() {
        return Err(anyhow!(
            "Subscription response contained 0 valid nodes (possible maintenance page or expired subscription); existing nodes were preserved"
        ));
    }

    Ok(summary)
}

/// Normalizes Hysteria2 port-hopping specifications (`"20000-30000,40000"`, `"20000:30000"`)
/// into strict sing-box v1.14 `server_ports` range entries (`"start:end"`).
pub(crate) fn normalize_port_ranges(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in raw.split([',', ';']) {
        let part = token.trim();
        if part.is_empty() {
            continue;
        }
        let parsed = if let Some((a, b)) = part.split_once(':') {
            parse_port_pair(a, b)
        } else if let Some((a, b)) = part.split_once('-') {
            parse_port_pair(a, b)
        } else {
            part.parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .map(|p| (p, p))
        };
        if let Some((start, end)) = parsed {
            let formatted = format!("{}:{}", start, end);
            if !out.contains(&formatted) {
                out.push(formatted);
            }
        }
    }
    out
}

fn parse_port_pair(a: &str, b: &str) -> Option<(u16, u16)> {
    let start = a.trim().parse::<u16>().ok().filter(|&p| p > 0)?;
    let end = b.trim().parse::<u16>().ok().filter(|&p| p > 0)?;
    if start <= end {
        Some((start, end))
    } else {
        Some((end, start))
    }
}

/// Extracts the first valid starting port from normalized `start:end` ranges.
pub(crate) fn first_port_from_ranges(ranges: &[String]) -> Option<u16> {
    ranges.iter().find_map(|r| {
        r.split_once(':')
            .and_then(|(start, _)| start.parse::<u16>().ok())
            .filter(|&p| p > 0)
    })
}

/// Parses bandwidth values such as `"100"`, `"100 Mbps"`, `"100mbps"`, or `"1 Gbps"` into Mbps.
pub(crate) fn parse_bandwidth_mbps(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_str, multiplier) = if let Some(v) = lower.strip_suffix("gbps") {
        (v.trim(), 1000u32)
    } else if let Some(v) = lower.strip_suffix("g") {
        (v.trim(), 1000u32)
    } else if let Some(v) = lower.strip_suffix("mbps") {
        (v.trim(), 1u32)
    } else if let Some(v) = lower.strip_suffix("m") {
        (v.trim(), 1u32)
    } else {
        (lower.as_str(), 1u32)
    };
    let val = num_str.parse::<u32>().ok().filter(|&v| v > 0)?;
    val.checked_mul(multiplier)
}

/// Normalizes hop interval inputs (`"30"`, `"30s"`, `"1m"`) into a sing-box duration string.
pub(crate) fn normalize_hop_interval(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let secs = trimmed.parse::<u64>().ok().filter(|&s| s > 0)?;
        return Some(format!("{}s", secs));
    }
    Some(trimmed.to_string())
}

/// Validates and normalizes an XHTTP `extra` JSON object into a canonical compact JSON string.
pub(crate) fn normalize_extra_json(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    if !val.is_object() {
        return None;
    }
    serde_json::to_string(&val).ok()
}

/// Normalizes VLESS `encryption` parameter; returns `None` for empty or `"none"`.
pub(crate) fn normalize_vless_encryption(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    Some(trimmed.to_string())
}
