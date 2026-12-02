use crate::firewall::{normalize_cidr_v4, normalize_cidr_v6};
use anyhow::{anyhow, Result};
use bypax_core::rule_cache::{RuleCache, RuleSetStatus};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use tracing::{info, warn};

const CHINA_IP4_URLS: &[&str] = &[
    "https://fastly.jsdelivr.net/gh/1715173329/IPCIDR-CHINA@master/ipv4.txt",
    "https://cdn.jsdelivr.net/gh/1715173329/IPCIDR-CHINA@master/ipv4.txt",
    "https://raw.githubusercontent.com/1715173329/IPCIDR-CHINA/master/ipv4.txt",
];

const CHINA_IP6_URLS: &[&str] = &[
    "https://fastly.jsdelivr.net/gh/1715173329/IPCIDR-CHINA@master/ipv6.txt",
    "https://cdn.jsdelivr.net/gh/1715173329/IPCIDR-CHINA@master/ipv6.txt",
    "https://raw.githubusercontent.com/1715173329/IPCIDR-CHINA/master/ipv6.txt",
];

pub const DEFAULT_ROUTER_SRS_TAGS: &[&str] = &[
    "geosite-cn",
    "geoip-cn",
    "geosite-geolocation-!cn",
    "geosite-private",
    "geosite-category-ads-all",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoSyncReport {
    pub china_v4_count: usize,
    pub china_v6_count: usize,
    pub rule_sets: Vec<RuleSetStatus>,
    pub errors: Vec<String>,
}

async fn download_first_valid_text(
    urls: &[&str],
    local_proxy_port: Option<u16>,
) -> Result<String> {
    let mut clients: Vec<reqwest::Client> = Vec::new();
    if let Some(port) = local_proxy_port.filter(|&p| p > 0) {
        if let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{}", port)) {
            if let Ok(c) = reqwest::Client::builder()
                .proxy(proxy)
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(30))
                .build()
            {
                clients.push(c);
            }
        }
    }
    if let Ok(c) = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(30))
        .build()
    {
        clients.push(c);
    }

    let mut last_err = String::from("no HTTP client available");
    for client in &clients {
        for url in urls {
            match client.get(*url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.text().await {
                    Ok(body) if !body.trim().is_empty() => return Ok(body),
                    Ok(_) => last_err = format!("empty response from {}", url),
                    Err(e) => last_err = format!("read error from {}: {}", url, e),
                },
                Ok(resp) => last_err = format!("HTTP {} from {}", resp.status(), url),
                Err(e) => last_err = format!("request error for {}: {}", url, e),
            }
        }
    }
    Err(anyhow!("failed to fetch geo list: {}", last_err))
}

pub async fn sync_china_ip_lists(
    geo_dir: &Path,
    local_proxy_port: Option<u16>,
) -> Result<(usize, usize)> {
    std::fs::create_dir_all(geo_dir)?;

    let raw4 = download_first_valid_text(CHINA_IP4_URLS, local_proxy_port).await?;
    let valid4: Vec<String> = raw4.lines().filter_map(normalize_cidr_v4).collect();
    if valid4.len() < 100 {
        return Err(anyhow!(
            "china_ip4 list suspiciously small ({} entries); refusing overwrite",
            valid4.len()
        ));
    }
    let tmp4 = geo_dir.join("china_ip4.txt.tmp");
    std::fs::write(&tmp4, valid4.join("\n") + "\n")?;
    std::fs::rename(&tmp4, geo_dir.join("china_ip4.txt"))?;

    let raw6 = download_first_valid_text(CHINA_IP6_URLS, local_proxy_port).await?;
    let valid6: Vec<String> = raw6.lines().filter_map(normalize_cidr_v6).collect();
    if valid6.len() < 50 {
        return Err(anyhow!(
            "china_ip6 list suspiciously small ({} entries); refusing overwrite",
            valid6.len()
        ));
    }
    let tmp6 = geo_dir.join("china_ip6.txt.tmp");
    std::fs::write(&tmp6, valid6.join("\n") + "\n")?;
    std::fs::rename(&tmp6, geo_dir.join("china_ip6.txt"))?;

    info!(
        v4 = valid4.len(),
        v6 = valid6.len(),
        "updated China IPv4/IPv6 CIDR lists"
    );
    Ok((valid4.len(), valid6.len()))
}

pub async fn sync_all_router_geo(
    geo_dir: &Path,
    rule_cache: &RuleCache,
    extra_tags: &[String],
    local_proxy_port: Option<u16>,
) -> GeoSyncReport {
    let mut errors: Vec<String> = Vec::new();
    let (v4, v6) = match sync_china_ip_lists(geo_dir, local_proxy_port).await {
        Ok(counts) => counts,
        Err(e) => {
            warn!(error = %e, "failed to refresh China IP CIDR lists");
            errors.push(e.to_string());
            (
                crate::firewall::load_cidr_file_v4(&geo_dir.join("china_ip4.txt")).len(),
                crate::firewall::load_cidr_file_v6(&geo_dir.join("china_ip6.txt")).len(),
            )
        }
    };

    let mut tags: Vec<String> = DEFAULT_ROUTER_SRS_TAGS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for t in extra_tags {
        let clean = t.trim();
        if !clean.is_empty() && !tags.iter().any(|x| x == clean) {
            tags.push(clean.to_string());
        }
    }

    let mut statuses: Vec<RuleSetStatus> = Vec::new();
    for tag in &tags {
        let st = rule_cache
            .refresh_rule_set_auto(tag, local_proxy_port)
            .await;
        if !st.cached_locally {
            errors.push(format!("failed to cache rule-set {}", tag));
        }
        statuses.push(st);
    }

    GeoSyncReport {
        china_v4_count: v4,
        china_v6_count: v6,
        rule_sets: statuses,
        errors,
    }
}
