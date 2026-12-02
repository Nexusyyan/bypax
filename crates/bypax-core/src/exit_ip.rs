use crate::model::{AppSettings, ExitIpInfo};
use crate::updater::build_proxy_channels;
use anyhow::{anyhow, bail, Result};
use reqwest::header::{HeaderName, HeaderValue, AUTHORIZATION};
use serde_json::Value;
use std::net::IpAddr;
use std::time::Duration;

pub const EXIT_IP_TIMEOUT_SECS: u64 = 4;
pub const EXIT_IP_MAX_BODY_BYTES: usize = 64 * 1024;

pub const BUILTIN_EXIT_IP_PROVIDERS: &[&str] = &[
    "ipwho_is",
    "ipapi_is",
    "ipinfo_io",
    "ip_api_com",
    "cloudflare",
];

#[derive(Clone, PartialEq, Eq)]
pub struct ExitIpProbeConfig {
    pub provider: String,
    pub custom_url: Option<String>,
    pub custom_auth: Option<String>,
}

impl std::fmt::Debug for ExitIpProbeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExitIpProbeConfig")
            .field("provider", &self.provider)
            .field("custom_url", &self.custom_url)
            .field(
                "custom_auth",
                &self.custom_auth.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl ExitIpProbeConfig {
    pub fn from_settings(settings: &AppSettings) -> Option<Self> {
        if !settings.exit_ip_check_enabled {
            return None;
        }
        Some(Self {
            provider: settings.exit_ip_provider.clone(),
            custom_url: settings.exit_ip_custom_url.clone(),
            custom_auth: settings.exit_ip_custom_auth.clone(),
        })
    }
}

/// Resolves provider ID + validated HTTP(S) endpoint URL.
pub fn resolve_provider_endpoint(cfg: &ExitIpProbeConfig) -> Result<(String, String)> {
    let normalized = cfg.provider.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | "ipwho_is" => Ok(("ipwho_is".to_string(), "https://ipwho.is/".to_string())),
        "ipapi_is" => Ok(("ipapi_is".to_string(), "https://api.ipapi.is/".to_string())),
        "ipinfo_io" => Ok(("ipinfo_io".to_string(), "https://ipinfo.io/json".to_string())),
        "ip_api_com" => Ok((
            "ip_api_com".to_string(),
            "http://ip-api.com/json/?fields=status,message,country,countryCode,regionName,city,isp,org,as,query".to_string(),
        )),
        "cloudflare" => Ok((
            "cloudflare".to_string(),
            "https://www.cloudflare.com/cdn-cgi/trace".to_string(),
        )),
        "custom" => {
            let raw = cfg
                .custom_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("Custom exit IP API URL is required"))?;
            validate_http_url(raw)?;
            Ok(("custom".to_string(), raw.to_string()))
        }
        other => bail!("Unsupported exit IP provider '{}'", other),
    }
}

pub fn validate_http_url(raw: &str) -> Result<url::Url> {
    let parsed = url::Url::parse(raw.trim()).map_err(|_| anyhow!("Invalid exit IP API URL"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        bail!("Exit IP API URL must use http:// or https:// scheme");
    }
    if parsed.host_str().is_none() {
        bail!("Exit IP API URL must contain a valid host");
    }
    Ok(parsed)
}

/// Parses optional user-provided custom auth string without ever echoing the secret in errors.
/// Supports:
/// - `"Header-Name: Header-Value"` (custom header)
/// - `"Bearer <token>"` / `"Basic <creds>"` / `"Token <token>"` (`Authorization` header)
/// - Raw token -> auto-formatted as `Authorization: Bearer <token>`
pub fn parse_custom_auth_header(raw_auth: &str) -> Result<(HeaderName, HeaderValue)> {
    let trimmed = raw_auth.trim();
    if trimmed.is_empty() {
        bail!("Empty custom authorization header");
    }
    if trimmed.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
        bail!("Invalid exit IP custom authorization header format");
    }
    if let Some((lhs, rhs)) = trimmed.split_once(':') {
        let name_str = lhs.trim();
        let val_str = rhs.trim();
        let looks_like_header_name = !name_str.is_empty()
            && name_str
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if looks_like_header_name && !val_str.is_empty() {
            let name = HeaderName::from_bytes(name_str.as_bytes())
                .map_err(|_| anyhow!("Invalid exit IP custom authorization header name"))?;
            let val = HeaderValue::from_str(val_str)
                .map_err(|_| anyhow!("Invalid exit IP custom authorization header value"))?;
            return Ok((name, val));
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    let auth_val = if lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.starts_with("token ")
    {
        trimmed.to_string()
    } else {
        format!("Bearer {}", trimmed)
    };
    let val = HeaderValue::from_str(&auth_val)
        .map_err(|_| anyhow!("Invalid exit IP custom authorization header value"))?;
    Ok((AUTHORIZATION, val))
}

pub fn normalize_country_code(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.len() != 2 || !upper.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    if upper == "XX" || upper == "ZZ" {
        return None;
    }
    if upper == "UK" {
        return Some("GB".to_string());
    }
    Some(upper)
}

pub fn detect_ip_type(ip: &str) -> Option<String> {
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => Some("IPv4".to_string()),
        Ok(IpAddr::V6(_)) => Some("IPv6".to_string()),
        Err(_) => None,
    }
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    let val = v?;
    match val {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn normalize_asn(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first = trimmed.split_whitespace().next().unwrap_or(trimmed);
    let upper = first.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("AS") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some(format!("AS{}", rest));
        }
    }
    if first.bytes().all(|b| b.is_ascii_digit()) {
        return Some(format!("AS{}", first));
    }
    Some(trimmed.to_string())
}

fn split_as_org(raw: &str) -> (Option<String>, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Some((first, rest)) = trimmed.split_once(' ') {
        let upper = first.to_ascii_uppercase();
        if let Some(digits) = upper.strip_prefix("AS") {
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                let org = rest.trim();
                return (
                    Some(format!("AS{}", digits)),
                    (!org.is_empty()).then(|| org.to_string()),
                );
            }
        }
    }
    (None, Some(trimmed.to_string()))
}

fn parse_trace_body(provider_id: &str, body: &str, checked_at: i64) -> Result<ExitIpInfo> {
    let mut ip: Option<String> = None;
    let mut country_code: Option<String> = None;
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "ip" && !val.is_empty() {
                ip = Some(val.to_string());
            } else if (key == "loc" || key == "country" || key == "country_code")
                && country_code.is_none()
            {
                country_code = normalize_country_code(val);
            }
        }
    }
    let ip_str = ip.ok_or_else(|| anyhow!("Exit IP trace response missing ip field"))?;
    let ip_type =
        detect_ip_type(&ip_str).ok_or_else(|| anyhow!("Exit IP response contained invalid IP"))?;
    Ok(ExitIpInfo {
        ip: ip_str,
        country_code,
        country: None,
        region: None,
        city: None,
        isp: None,
        asn: None,
        org: None,
        ip_type: Some(ip_type),
        provider: provider_id.to_string(),
        checked_at,
    })
}

/// Parses provider response bodies for all 5 built-in providers + flexible `custom` schema.
pub fn parse_exit_ip_response(provider_id: &str, body: &str, checked_at: i64) -> Result<ExitIpInfo> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        bail!("Exit IP provider returned empty body");
    }

    match provider_id {
        "cloudflare" => parse_trace_body("cloudflare", trimmed, checked_at),
        "ipwho_is" => {
            let v: Value = serde_json::from_str(trimmed)
                .map_err(|_| anyhow!("Invalid JSON from ipwho.is"))?;
            if v.get("success").and_then(Value::as_bool) == Some(false) {
                let msg = v
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("request failed");
                bail!("ipwho.is error: {}", msg);
            }
            let ip = non_empty_str(v.get("ip"))
                .ok_or_else(|| anyhow!("ipwho.is response missing ip"))?;
            let ip_type =
                detect_ip_type(&ip).ok_or_else(|| anyhow!("ipwho.is returned invalid IP"))?;
            let conn = v.get("connection");
            let asn = non_empty_str(conn.and_then(|c| c.get("asn")))
                .and_then(|s| normalize_asn(&s));
            Ok(ExitIpInfo {
                ip,
                country_code: non_empty_str(v.get("country_code"))
                    .and_then(|c| normalize_country_code(&c)),
                country: non_empty_str(v.get("country")),
                region: non_empty_str(v.get("region")),
                city: non_empty_str(v.get("city")),
                isp: non_empty_str(conn.and_then(|c| c.get("isp"))),
                asn,
                org: non_empty_str(conn.and_then(|c| c.get("org"))),
                ip_type: Some(ip_type),
                provider: "ipwho_is".to_string(),
                checked_at,
            })
        }
        "ipapi_is" => {
            let v: Value = serde_json::from_str(trimmed)
                .map_err(|_| anyhow!("Invalid JSON from ipapi.is"))?;
            let ip = non_empty_str(v.get("ip"))
                .ok_or_else(|| anyhow!("ipapi.is response missing ip"))?;
            let ip_type =
                detect_ip_type(&ip).ok_or_else(|| anyhow!("ipapi.is returned invalid IP"))?;
            let loc = v.get("location");
            let asn_obj = v.get("asn");
            let company = v.get("company");
            let asn = non_empty_str(asn_obj.and_then(|a| a.get("asn")))
                .and_then(|s| normalize_asn(&s));
            let org = non_empty_str(asn_obj.and_then(|a| a.get("org")))
                .or_else(|| non_empty_str(company.and_then(|c| c.get("name"))));
            let isp = non_empty_str(company.and_then(|c| c.get("name"))).or_else(|| org.clone());
            Ok(ExitIpInfo {
                ip,
                country_code: non_empty_str(loc.and_then(|l| l.get("country_code")))
                    .and_then(|c| normalize_country_code(&c)),
                country: non_empty_str(loc.and_then(|l| l.get("country"))),
                region: non_empty_str(loc.and_then(|l| l.get("state"))),
                city: non_empty_str(loc.and_then(|l| l.get("city"))),
                isp,
                asn,
                org,
                ip_type: Some(ip_type),
                provider: "ipapi_is".to_string(),
                checked_at,
            })
        }
        "ipinfo_io" => {
            let v: Value = serde_json::from_str(trimmed)
                .map_err(|_| anyhow!("Invalid JSON from ipinfo.io"))?;
            let ip = non_empty_str(v.get("ip"))
                .ok_or_else(|| anyhow!("ipinfo.io response missing ip"))?;
            let ip_type =
                detect_ip_type(&ip).ok_or_else(|| anyhow!("ipinfo.io returned invalid IP"))?;
            let raw_country = non_empty_str(v.get("country"));
            let country_code = raw_country.as_deref().and_then(normalize_country_code);
            let country = raw_country.filter(|s| s.len() > 2);
            let (asn, org) = match non_empty_str(v.get("org")) {
                Some(raw_org) => split_as_org(&raw_org),
                None => (None, None),
            };
            Ok(ExitIpInfo {
                ip,
                country_code,
                country,
                region: non_empty_str(v.get("region")),
                city: non_empty_str(v.get("city")),
                isp: org.clone(),
                asn,
                org,
                ip_type: Some(ip_type),
                provider: "ipinfo_io".to_string(),
                checked_at,
            })
        }
        "ip_api_com" => {
            let v: Value = serde_json::from_str(trimmed)
                .map_err(|_| anyhow!("Invalid JSON from ip-api.com"))?;
            if v.get("status").and_then(Value::as_str) == Some("fail") {
                let msg = v
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("request failed");
                bail!("ip-api.com error: {}", msg);
            }
            let ip = non_empty_str(v.get("query"))
                .ok_or_else(|| anyhow!("ip-api.com response missing query IP"))?;
            let ip_type =
                detect_ip_type(&ip).ok_or_else(|| anyhow!("ip-api.com returned invalid IP"))?;
            let (asn_split, org_from_as) = match non_empty_str(v.get("as")) {
                Some(raw_as) => split_as_org(&raw_as),
                None => (None, None),
            };
            let asn = asn_split.or_else(|| {
                non_empty_str(v.get("as")).and_then(|s| normalize_asn(&s))
            });
            let org = non_empty_str(v.get("org")).or(org_from_as);
            Ok(ExitIpInfo {
                ip,
                country_code: non_empty_str(v.get("countryCode"))
                    .and_then(|c| normalize_country_code(&c)),
                country: non_empty_str(v.get("country")),
                region: non_empty_str(v.get("regionName")),
                city: non_empty_str(v.get("city")),
                isp: non_empty_str(v.get("isp")),
                asn,
                org,
                ip_type: Some(ip_type),
                provider: "ip_api_com".to_string(),
                checked_at,
            })
        }
        _ => parse_custom_response(provider_id, trimmed, checked_at),
    }
}

fn parse_custom_response(provider_id: &str, trimmed: &str, checked_at: i64) -> Result<ExitIpInfo> {
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        let root = v.get("data").filter(|d| d.is_object()).unwrap_or(&v);
        let loc = root.get("location");
        let conn = root.get("connection");
        let asn_obj = root.get("asn");
        let company = root.get("company");

        let ip = non_empty_str(root.get("ip"))
            .or_else(|| non_empty_str(root.get("query")))
            .or_else(|| non_empty_str(root.get("ipAddress")))
            .or_else(|| non_empty_str(root.get("ip_address")))
            .or_else(|| non_empty_str(root.get("address")))
            .or_else(|| non_empty_str(root.get("client_ip")))
            .or_else(|| non_empty_str(root.get("YourFuckingIPAddress")))
            .ok_or_else(|| anyhow!("Custom exit IP JSON missing ip field"))?;
        let ip_type =
            detect_ip_type(&ip).ok_or_else(|| anyhow!("Custom exit IP JSON returned invalid IP"))?;

        let raw_country = non_empty_str(root.get("country"))
            .or_else(|| non_empty_str(loc.and_then(|l| l.get("country"))));
        let country_code = non_empty_str(root.get("country_code"))
            .or_else(|| non_empty_str(root.get("countryCode")))
            .or_else(|| non_empty_str(root.get("country_iso")))
            .or_else(|| non_empty_str(root.get("countryIso")))
            .or_else(|| non_empty_str(root.get("iso_code")))
            .or_else(|| non_empty_str(root.get("loc")))
            .or_else(|| non_empty_str(loc.and_then(|l| l.get("country_code"))))
            .or_else(|| non_empty_str(loc.and_then(|l| l.get("countryCode"))))
            .or_else(|| {
                raw_country
                    .as_deref()
                    .filter(|s| s.trim().len() == 2)
                    .map(str::to_string)
            })
            .and_then(|c| normalize_country_code(&c));

        let country = non_empty_str(root.get("country_name"))
            .or_else(|| non_empty_str(root.get("countryName")))
            .or_else(|| raw_country.filter(|s| s.trim().len() > 2));

        let region = non_empty_str(root.get("region"))
            .or_else(|| non_empty_str(root.get("regionName")))
            .or_else(|| non_empty_str(root.get("region_name")))
            .or_else(|| non_empty_str(root.get("state")))
            .or_else(|| non_empty_str(root.get("province")))
            .or_else(|| non_empty_str(loc.and_then(|l| l.get("state"))))
            .or_else(|| non_empty_str(loc.and_then(|l| l.get("region"))));

        let city = non_empty_str(root.get("city"))
            .or_else(|| non_empty_str(loc.and_then(|l| l.get("city"))));

        let raw_org = non_empty_str(root.get("org"))
            .or_else(|| non_empty_str(root.get("organization")))
            .or_else(|| non_empty_str(conn.and_then(|c| c.get("org"))))
            .or_else(|| non_empty_str(asn_obj.and_then(|a| a.get("org"))));
        let (asn_from_org, clean_org) = match raw_org {
            Some(ref s) => split_as_org(s),
            None => (None, None),
        };

        let raw_as = non_empty_str(root.get("asn"))
            .or_else(|| non_empty_str(root.get("as")))
            .or_else(|| non_empty_str(conn.and_then(|c| c.get("asn"))))
            .or_else(|| non_empty_str(asn_obj.and_then(|a| a.get("asn"))));
        let asn = raw_as
            .as_deref()
            .and_then(|s| split_as_org(s).0.or_else(|| normalize_asn(s)))
            .or(asn_from_org);

        let isp = non_empty_str(root.get("isp"))
            .or_else(|| non_empty_str(conn.and_then(|c| c.get("isp"))))
            .or_else(|| non_empty_str(company.and_then(|c| c.get("name"))))
            .or_else(|| clean_org.clone());

        return Ok(ExitIpInfo {
            ip,
            country_code,
            country,
            region,
            city,
            isp,
            asn,
            org: clean_org,
            ip_type: Some(ip_type),
            provider: provider_id.to_string(),
            checked_at,
        });
    }

    if trimmed.contains('=') {
        return parse_trace_body(provider_id, trimmed, checked_at);
    }

    // Plain-text single IP endpoint (e.g. `https://api.ipify.org`).
    let first_line = trimmed.lines().next().unwrap_or_default().trim();
    if let Some(ip_type) = detect_ip_type(first_line) {
        return Ok(ExitIpInfo {
            ip: first_line.to_string(),
            country_code: None,
            country: None,
            region: None,
            city: None,
            isp: None,
            asn: None,
            org: None,
            ip_type: Some(ip_type),
            provider: provider_id.to_string(),
            checked_at,
        });
    }

    bail!("Unable to parse custom exit IP response (expected JSON, key=value trace, or plain IP)")
}

async fn read_body_limited(mut resp: reqwest::Response, max_bytes: usize) -> Result<String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| anyhow!("Failed to read exit IP response body"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("Exit IP response exceeded {} byte limit", max_bytes);
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|_| anyhow!("Exit IP response is not valid UTF-8"))
}

/// Probes Exit IP using an existing warm `reqwest::Client` (e.g. the same SOCKS5 keep-alive
/// client used for unified RTT testing). Never leaks `custom_auth` in any error or log string.
pub async fn probe_exit_ip_with_client(
    client: &reqwest::Client,
    cfg: &ExitIpProbeConfig,
) -> Result<ExitIpInfo> {
    let (provider_id, endpoint_url) = resolve_provider_endpoint(cfg)?;
    let mut req = client
        .get(&endpoint_url)
        .header(reqwest::header::ACCEPT, "application/json, text/plain;q=0.9")
        .timeout(Duration::from_secs(EXIT_IP_TIMEOUT_SECS));

    // Only transmit `custom_auth` to user-configured `custom` endpoints so switching back
    // to a built-in provider never leaks a custom API key to a third party.
    if provider_id == "custom" {
        if let Some(raw_auth) = cfg
            .custom_auth
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (header_name, header_val) = parse_custom_auth_header(raw_auth)?;
            req = req.header(header_name, header_val);
        }
    }

    let resp = req
        .send()
        .await
        .map_err(|e| anyhow!("Exit IP request to '{}' failed: {}", provider_id, redact_reqwest_err(&e)))?;

    let status = resp.status();
    if !status.is_success() {
        bail!(
            "Exit IP provider '{}' returned HTTP {}",
            provider_id,
            status.as_u16()
        );
    }

    let body = read_body_limited(resp, EXIT_IP_MAX_BODY_BYTES).await?;
    let checked_at = chrono::Utc::now().timestamp();
    parse_exit_ip_response(&provider_id, &body, checked_at)
}

fn redact_reqwest_err(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "request timed out".to_string()
    } else if err.is_connect() {
        "connection failed".to_string()
    } else if err.is_redirect() {
        "redirect error".to_string()
    } else if let Some(status) = err.status() {
        format!("HTTP {}", status.as_u16())
    } else {
        "network error".to_string()
    }
}

/// Tests an Exit IP provider directly from Settings (Bypax local proxy -> system proxy -> direct).
pub async fn test_exit_ip_provider_direct(
    cfg: &ExitIpProbeConfig,
    local_proxy_port: Option<u16>,
) -> Result<ExitIpInfo> {
    let (provider_id, _url) = resolve_provider_endpoint(cfg)?;
    // Validate custom auth header syntax upfront before network calls.
    if provider_id == "custom" {
        if let Some(raw_auth) = cfg
            .custom_auth
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = parse_custom_auth_header(raw_auth)?;
        }
    }

    let channels = build_proxy_channels(local_proxy_port);
    let mut last_err = String::new();
    for ch in &channels {
        let client = match ch.build_client(EXIT_IP_TIMEOUT_SECS, EXIT_IP_TIMEOUT_SECS) {
            Ok(c) => c,
            Err(e) => {
                last_err = format!("{}: {}", ch.label(), e);
                continue;
            }
        };
        match probe_exit_ip_with_client(&client, cfg).await {
            Ok(info) => return Ok(info),
            Err(e) => {
                last_err = format!("{}: {}", ch.label(), e);
            }
        }
    }
    Err(anyhow!(
        "Exit IP provider '{}' test failed ({})",
        provider_id,
        last_err
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_five_builtin_providers() {
        let ts = 1_700_000_000;

        let ipwho = r#"{
            "ip": "203.0.113.10",
            "success": true,
            "country": "Japan",
            "country_code": "JP",
            "region": "Tokyo",
            "city": "Tokyo",
            "connection": { "asn": 2497, "org": "Internet Initiative Japan", "isp": "IIJ" }
        }"#;
        let info = parse_exit_ip_response("ipwho_is", ipwho, ts).unwrap();
        assert_eq!(info.ip, "203.0.113.10");
        assert_eq!(info.country_code.as_deref(), Some("JP"));
        assert_eq!(info.city.as_deref(), Some("Tokyo"));
        assert_eq!(info.asn.as_deref(), Some("AS2497"));
        assert_eq!(info.isp.as_deref(), Some("IIJ"));
        assert_eq!(info.ip_type.as_deref(), Some("IPv4"));

        let ipapi = r#"{
            "ip": "2001:db8::42",
            "asn": { "asn": 13335, "org": "Cloudflare, Inc." },
            "company": { "name": "Cloudflare" },
            "location": { "country": "United Kingdom", "country_code": "UK", "state": "England", "city": "London" }
        }"#;
        let info = parse_exit_ip_response("ipapi_is", ipapi, ts).unwrap();
        assert_eq!(info.ip, "2001:db8::42");
        assert_eq!(info.country_code.as_deref(), Some("GB")); // UK -> GB normalized!
        assert_eq!(info.ip_type.as_deref(), Some("IPv6"));
        assert_eq!(info.asn.as_deref(), Some("AS13335"));
        assert_eq!(info.isp.as_deref(), Some("Cloudflare"));

        let ipinfo = r#"{
            "ip": "198.51.100.22",
            "city": "San Jose",
            "region": "California",
            "country": "US",
            "org": "AS15169 Google LLC"
        }"#;
        let info = parse_exit_ip_response("ipinfo_io", ipinfo, ts).unwrap();
        assert_eq!(info.country_code.as_deref(), Some("US"));
        assert_eq!(info.asn.as_deref(), Some("AS15169"));
        assert_eq!(info.org.as_deref(), Some("Google LLC"));

        let ip_api_com = r#"{
            "status": "success",
            "country": "Singapore",
            "countryCode": "SG",
            "regionName": "Central Singapore",
            "city": "Singapore",
            "isp": "DigitalOcean, LLC",
            "org": "DigitalOcean",
            "as": "AS14061 DigitalOcean, LLC",
            "query": "192.0.2.55"
        }"#;
        let info = parse_exit_ip_response("ip_api_com", ip_api_com, ts).unwrap();
        assert_eq!(info.ip, "192.0.2.55");
        assert_eq!(info.country_code.as_deref(), Some("SG"));
        assert_eq!(info.asn.as_deref(), Some("AS14061"));

        let cf_trace = "fl=21f100\nh=www.cloudflare.com\nip=198.51.100.7\nloc=TW\n";
        let info = parse_exit_ip_response("cloudflare", cf_trace, ts).unwrap();
        assert_eq!(info.ip, "198.51.100.7");
        assert_eq!(info.country_code.as_deref(), Some("TW"));
    }

    #[test]
    fn custom_parser_handles_variants_and_rejects_bad_urls_or_payloads() {
        let ts = 1_700_000_000;
        let custom_json = r#"{
            "ipAddress": "203.0.113.88",
            "countryIso": "UK",
            "countryName": "United Kingdom",
            "city": "Manchester",
            "organization": "AS9009 M247 Europe"
        }"#;
        let info = parse_exit_ip_response("custom", custom_json, ts).unwrap();
        assert_eq!(info.ip, "203.0.113.88");
        assert_eq!(info.country_code.as_deref(), Some("GB"));
        assert_eq!(info.asn.as_deref(), Some("AS9009"));
        assert_eq!(info.org.as_deref(), Some("M247 Europe"));

        let plain = parse_exit_ip_response("custom", "203.0.113.99\n", ts).unwrap();
        assert_eq!(plain.ip, "203.0.113.99");
        assert_eq!(plain.ip_type.as_deref(), Some("IPv4"));

        assert!(parse_exit_ip_response("custom", "<html>error</html>", ts).is_err());
        assert!(validate_http_url("file:///etc/passwd").is_err());
        assert!(validate_http_url("ftp://example.com/ip").is_err());
        assert!(validate_http_url("https://ip.example.com/json").is_ok());
    }

    #[test]
    fn custom_auth_header_formats_and_redacts_secret() {
        let (k1, v1) = parse_custom_auth_header("secret-token-123").unwrap();
        assert_eq!(k1, AUTHORIZATION);
        assert_eq!(v1.to_str().unwrap(), "Bearer secret-token-123");

        let (k2, v2) = parse_custom_auth_header("Bearer already-prefixed").unwrap();
        assert_eq!(k2, AUTHORIZATION);
        assert_eq!(v2.to_str().unwrap(), "Bearer already-prefixed");

        let (k3, v3) = parse_custom_auth_header("X-Api-Key: my-key").unwrap();
        assert_eq!(k3.as_str(), "x-api-key");
        assert_eq!(v3.to_str().unwrap(), "my-key");

        let err = parse_custom_auth_header("bad\nsecret-leak").unwrap_err();
        assert!(!err.to_string().contains("secret-leak"));

        let cfg = ExitIpProbeConfig {
            provider: "custom".to_string(),
            custom_url: Some("https://ip.example.com".to_string()),
            custom_auth: Some("super-secret-api-key".to_string()),
        };
        let dbg = format!("{:?}", cfg);
        assert!(!dbg.contains("super-secret-api-key"));
        assert!(dbg.contains("<redacted>"));
    }
}
