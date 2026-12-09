use crate::model::ConnectionItem;
use anyhow::{anyhow, Result};
use reqwest::header::{HeaderValue, AUTHORIZATION};
use reqwest::Method;
use serde_json::{json, Value};
use std::time::Duration;

const MAX_COMPACT_RULE_CHARS: usize = 220;

#[derive(Debug, Clone)]
pub struct ControlClient {
    base_url: String,
    auth_header: Option<HeaderValue>,
    http: reqwest::Client,
}

impl ControlClient {
    /// Builds a reusable loopback HTTP/1.1 client for the local sing-box Clash API.
    /// Callers should build this once per runtime/AppState and share it via
    /// `ControlClient::with_http_client` to avoid rebuilding TLS/pool state on every tick.
    pub fn build_loopback_http_client() -> Result<reqwest::Client> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .pool_max_idle_per_host(2)
            .pool_idle_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(http)
    }

    /// Creates a lightweight ControlClient sharing an existing `reqwest::Client` pool.
    pub fn with_http_client(http: reqwest::Client, port: u16, secret: &str) -> Result<Self> {
        let auth_header = if !secret.is_empty() {
            Some(HeaderValue::from_str(&format!("Bearer {}", secret))?)
        } else {
            None
        };
        Ok(Self {
            base_url: format!("http://127.0.0.1:{}", port),
            auth_header,
            http,
        })
    }

    pub fn new(port: u16, secret: &str) -> Result<Self> {
        let http = Self::build_loopback_http_client()?;
        Self::with_http_client(http, port, secret)
    }

    fn request(&self, method: Method, url: String) -> reqwest::RequestBuilder {
        let builder = self.http.request(method, url);
        if let Some(ref auth) = self.auth_header {
            builder.header(AUTHORIZATION, auth.clone())
        } else {
            builder
        }
    }

    pub async fn get_version(&self) -> Result<String> {
        let resp = self
            .request(Method::GET, format!("{}/version", self.base_url))
            .send()
            .await?;
        let val: Value = resp.json().await?;
        Ok(val["version"].as_str().unwrap_or("unknown").to_string())
    }

    /// 0ms zero-downtime selector hot-switch via sing-box Clash API.
    pub async fn select_proxy(&self, group_tag: &str, outbound_tag: &str) -> Result<()> {
        let url = format!("{}/proxies/{}", self.base_url, group_tag);
        let resp = self
            .request(Method::PUT, url)
            .json(&json!({ "name": outbound_tag }))
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("Control API select_proxy failed ({}): {}", status, body));
        }
        Ok(())
    }

    pub async fn get_proxy_now(&self, group_tag: &str) -> Result<String> {
        let url = format!("{}/proxies/{}", self.base_url, group_tag);
        let val: Value = self
            .request(Method::GET, url)
            .send()
            .await?
            .json()
            .await?;
        Ok(val["now"].as_str().unwrap_or_default().to_string())
    }

    pub async fn get_proxies(&self) -> Result<Value> {
        let url = format!("{}/proxies", self.base_url);
        let resp = self.request(Method::GET, url).send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("GET /proxies failed: {}", resp.status()));
        }
        let val: Value = resp.json().await?;
        Ok(val)
    }

    /// 0ms live route-mode switch (`rule` | `global` | `direct`) via sing-box Clash API.
    pub async fn set_mode(&self, mode: &str) -> Result<()> {
        let url = format!("{}/configs", self.base_url);
        let resp = self
            .request(Method::PATCH, url)
            .json(&json!({ "mode": mode }))
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("Control API set_mode failed ({}): {}", status, body));
        }
        Ok(())
    }

    pub async fn get_mode(&self) -> Result<String> {
        let url = format!("{}/configs", self.base_url);
        let val: Value = self
            .request(Method::GET, url)
            .send()
            .await?
            .json()
            .await?;
        Ok(val["mode"].as_str().unwrap_or("rule").to_string())
    }

    pub async fn wait_ready(&self, max_wait_ms: u64) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_millis(max_wait_ms);
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let probe = tokio::time::timeout(
                remaining.min(Duration::from_millis(400)),
                self.get_version(),
            )
            .await;
            if matches!(probe, Ok(Ok(_))) {
                return true;
            }
            let sleep_for = deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(Duration::from_millis(50));
            if sleep_for.is_zero() {
                return false;
            }
            tokio::time::sleep(sleep_for).await;
        }
    }

    pub async fn get_proxy_delay(
        &self,
        proxy_tag: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> Result<u32> {
        let resp = self
            .request(
                Method::GET,
                format!("{}/proxies/{}/delay", self.base_url, proxy_tag),
            )
            .query(&[
                ("url", test_url),
                ("timeout", &timeout_ms.to_string()),
            ])
            .timeout(Duration::from_millis((timeout_ms as u64) + 1500))
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "Delay probe failed with status {}: {}",
                status,
                body.trim()
            ));
        }
        let val: Value = resp.json().await?;
        val["delay"]
            .as_u64()
            .map(|d| d as u32)
            .ok_or_else(|| anyhow!("Missing delay field in response"))
    }

    /// Lightweight traffic-only query returning `(upload_total, download_total, memory_bytes, active_count)`
    /// without allocating full `ConnectionItem` records.
    pub async fn get_traffic_summary(&self) -> Result<(u64, u64, u64, usize)> {
        let resp = self
            .request(Method::GET, format!("{}/connections", self.base_url))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("GET /connections failed: {}", resp.status()));
        }
        let val: Value = resp.json().await?;
        let upload_total = val["uploadTotal"].as_u64().unwrap_or(0);
        let download_total = val["downloadTotal"].as_u64().unwrap_or(0);
        let memory_bytes = val["memory"].as_u64().unwrap_or(0);
        let active_count = val["connections"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter(|c| {
                        let meta = &c["metadata"];
                        let raw_inbound = meta["inboundName"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .or_else(|| meta["type"].as_str())
                            .unwrap_or("");
                        !raw_inbound.to_ascii_lowercase().contains("group-probe-in")
                    })
                    .count()
            })
            .unwrap_or(0);
        Ok((upload_total, download_total, memory_bytes, active_count))
    }

    pub async fn get_connections(&self) -> Result<(Vec<ConnectionItem>, u64, u64, u64)> {
        let resp = self
            .request(Method::GET, format!("{}/connections", self.base_url))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("GET /connections failed: {}", resp.status()));
        }
        let val: Value = resp.json().await?;
        let upload_total = val["uploadTotal"].as_u64().unwrap_or(0);
        let download_total = val["downloadTotal"].as_u64().unwrap_or(0);
        let memory_bytes = val["memory"].as_u64().unwrap_or(0);
        let mut items = Vec::new();
        if let Some(arr) = val["connections"].as_array() {
            items.reserve(arr.len());
            for c in arr {
                let meta = &c["metadata"];
                let host = meta["host"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .or_else(|| meta["destinationIP"].as_str())
                    .unwrap_or("unknown");
                let port = meta["destinationPort"].as_str().unwrap_or("");
                let dest = if port.is_empty() {
                    host.to_string()
                } else {
                    format!("{}:{}", host, port)
                };
                let proc_name = meta["processPath"]
                    .as_str()
                    .and_then(|p| p.rsplit(['\\', '/']).next())
                    .filter(|s| !s.is_empty())
                    .or_else(|| meta["process"].as_str().filter(|s| !s.is_empty()))
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| {
                        let src_ip = meta["sourceIP"].as_str().unwrap_or("");
                        if src_ip.is_empty() || src_ip == "127.0.0.1" || src_ip == "::1" {
                            "Local App".to_string()
                        } else {
                            src_ip.to_string()
                        }
                    });
                let raw_inbound = meta["inboundName"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .or_else(|| meta["type"].as_str())
                    .unwrap_or("mixed");
                if raw_inbound.to_ascii_lowercase().contains("group-probe-in") {
                    continue;
                }
                let inbound = normalize_inbound_label(raw_inbound);
                let source_kind = classify_inbound_source(raw_inbound);
                let source_port = meta["sourcePort"]
                    .as_str()
                    .and_then(|s| s.parse::<u16>().ok())
                    .or_else(|| meta["sourcePort"].as_u64().and_then(|n| u16::try_from(n).ok()));
                let chains = c["chains"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let rule = compact_rule_label(c["rule"].as_str().unwrap_or("final"));
                items.push(ConnectionItem {
                    id: c["id"].as_str().unwrap_or_default().to_string(),
                    process: proc_name,
                    destination: dest,
                    inbound,
                    rule,
                    chain: chains,
                    upload_bytes: c["upload"].as_u64().unwrap_or(0),
                    download_bytes: c["download"].as_u64().unwrap_or(0),
                    start: c["start"].as_str().unwrap_or_default().to_string(),
                    source_port,
                    source_kind,
                    ancestor_app: None,
                    ancestor_chain: Vec::new(),
                    pid: None,
                    app_rule_name: None,
                    origin_expired: false,
                    local_action: None,
                });
            }
        }
        Ok((items, upload_total, download_total, memory_bytes))
    }

    pub async fn close_connection(&self, id: &str) -> Result<()> {
        let resp = self
            .request(Method::DELETE, format!("{}/connections/{}", self.base_url, id))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("DELETE /connections/{} failed", id));
        }
        Ok(())
    }

    pub async fn close_all_connections(&self) -> Result<()> {
        let resp = self
            .request(Method::DELETE, format!("{}/connections", self.base_url))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("DELETE /connections failed"));
        }
        Ok(())
    }
}

/// Compacts verbose generated sing-box rule descriptions (notably the macOS App Proxy
/// `invert: true` direct-fallback gate that embeds every app regex/process list) so live
/// connection payloads and SQLite history stay lean without losing display meaning.
pub fn compact_rule_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "final".to_string();
    }
    if trimmed.contains("inbound=tun-in && !(") && trimmed.contains("route(direct)") {
        return "inbound=tun-in (unmatched direct)".to_string();
    }
    if trimmed.chars().count() <= MAX_COMPACT_RULE_CHARS {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(MAX_COMPACT_RULE_CHARS).collect();
    out.push_str("...");
    out
}

pub fn normalize_inbound_label(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("app-proxy") {
        return "App Proxy".to_string();
    }
    if lower.contains("tun") {
        return "TUN".to_string();
    }
    let tail = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if let Some(port) = tail.strip_prefix("in-") {
        if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            return format!(":{}", port);
        }
    }
    tail.to_string()
}

pub fn classify_inbound_source(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("app-proxy") {
        "app_proxy".to_string()
    } else if lower.contains("tun") {
        "tun".to_string()
    } else {
        "sys_proxy".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_rule_label_collapses_macos_app_proxy_invert_gate() {
        let verbose = "inbound=tun-in && !(process_path_regex=[^/Applications/Antigravity\\.app/.*] || process_name=[Antigravity agy] || process_path_regex=[^/Applications/Telegram\\.app/.*]) => route(direct)";
        assert_eq!(
            compact_rule_label(verbose),
            "inbound=tun-in (unmatched direct)"
        );
    }

    #[test]
    fn compact_rule_label_preserves_standard_rules_and_bounds_huge_strings() {
        assert_eq!(compact_rule_label(""), "final");
        assert_eq!(
            compact_rule_label("rule_set=[geosite-cn] => route(direct)"),
            "rule_set=[geosite-cn] => route(direct)"
        );
        let huge = "a".repeat(500);
        let compacted = compact_rule_label(&huge);
        assert_eq!(compacted.len(), MAX_COMPACT_RULE_CHARS + 3);
        assert!(compacted.ends_with("..."));
    }

    #[test]
    fn with_http_client_shares_loopback_pool() {
        let http = ControlClient::build_loopback_http_client().expect("loopback http client");
        let c1 = ControlClient::with_http_client(http.clone(), 9090, "secret-1").expect("c1");
        let c2 = ControlClient::with_http_client(http, 9091, "").expect("c2");
        assert_eq!(c1.base_url, "http://127.0.0.1:9090");
        assert!(c1.auth_header.is_some());
        assert_eq!(c2.base_url, "http://127.0.0.1:9091");
        assert!(c2.auth_header.is_none());
    }
}
