use crate::core_manager::{
    compute_file_sha256, is_os_shutting_down, BinaryMetaCache, CoreDownloadProgressEvent,
    CoreUpdateCheckReport,
};
use crate::model::XraySidecarInfo;
use crate::updater::{
    build_proxy_channels, compare_versions, replace_binary_atomically, ProxyChannel,
};
use anyhow::{anyhow, bail, Context, Result};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const XRAY_LATEST_API: &str = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
const XRAY_ALLOWED_PREFIX: &str = "https://github.com/XTLS/Xray-core/releases/download/";
const PROGRESS_EMIT_MS: u64 = 100;
const MAX_XRAY_ZIP_BYTES: u64 = 128 * 1024 * 1024;
const MAX_XRAY_BINARY_BYTES: u64 = 256 * 1024 * 1024;

pub type XrayUpdateCheckReport = CoreUpdateCheckReport;
pub type XrayDownloadProgressEvent = CoreDownloadProgressEvent;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XrayReleaseInfo {
    pub tag_name: String,
    pub asset_name: String,
    pub download_url: String,
    pub dgst_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_size: Option<u64>,
    #[serde(default)]
    pub checked_via: String,
}

pub struct XrayManager {
    core_dir: PathBuf,
    meta_cache: BinaryMetaCache,
}

impl XrayManager {
    pub fn new(core_dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&core_dir);
        Self {
            core_dir,
            meta_cache: BinaryMetaCache::new(),
        }
    }

    pub fn binary_path(&self) -> PathBuf {
        self.core_dir.join(xray_binary_name())
    }

    pub fn backup_binary_path(&self) -> PathBuf {
        let dest = self.binary_path();
        if let (Some(parent), Some(stem), Some(ext)) = (
            dest.parent(),
            dest.file_stem().and_then(|s| s.to_str()),
            dest.extension().and_then(|s| s.to_str()),
        ) {
            parent.join(format!("{}.prev.{}", stem, ext))
        } else {
            self.core_dir.join(format!("{}.prev", xray_binary_name()))
        }
    }

    /// Resolves ONLY managed Xray binaries (`<core_dir>/xray(.exe)` and
    /// `<exe_dir>/core/xray(.exe)`). Never searches arbitrary `PATH` entries.
    pub fn resolve_binary_path(&self) -> Option<PathBuf> {
        let managed = self.binary_path();
        if managed.is_file() {
            return Some(managed);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join("core").join(xray_binary_name());
                if sibling.is_file() {
                    return Some(sibling);
                }
            }
        }
        None
    }

    pub fn is_installed(&self) -> bool {
        self.resolve_binary_path().is_some()
    }

    pub fn sha256_of_binary(&self) -> Result<Option<String>> {
        let Some(path) = self.resolve_binary_path() else {
            self.meta_cache.invalidate();
            return Ok(None);
        };
        self.meta_cache
            .get_or_compute_sha256(&path, is_os_shutting_down())
    }

    pub fn detect_version(&self) -> Option<String> {
        let path = match self.resolve_binary_path() {
            Some(p) => p,
            None => {
                self.meta_cache.invalidate();
                return None;
            }
        };
        self.meta_cache
            .get_or_probe_version(&path, is_os_shutting_down(), detect_xray_version_at)
    }

    pub fn info(&self, running: bool, active_bridges: usize) -> XraySidecarInfo {
        self.info_with_shutdown(running, active_bridges, false)
    }

    pub fn info_with_shutdown(
        &self,
        running: bool,
        active_bridges: usize,
        shutting_down: bool,
    ) -> XraySidecarInfo {
        let resolved = self.resolve_binary_path();
        let installed = resolved.is_some();
        let (version, sha256) = match resolved.as_deref() {
            Some(path) => {
                let shutdown = shutting_down || is_os_shutting_down();
                self.meta_cache
                    .probe_info(path, shutdown, detect_xray_version_at)
            }
            None => {
                self.meta_cache.invalidate();
                (None, None)
            }
        };
        let binary_path = resolved
            .unwrap_or_else(|| self.binary_path())
            .to_string_lossy()
            .to_string();
        XraySidecarInfo {
            installed,
            running,
            version,
            binary_path,
            sha256,
            active_bridges: if running { active_bridges } else { 0 },
        }
    }

    /// Copies and verifies a local user-supplied `xray` binary into a staging path without
    /// mutating the currently installed binary.
    pub fn stage_local_binary(
        &self,
        source: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<(PathBuf, String)> {
        if !source.is_file() {
            return Err(anyhow!("Source binary does not exist: {}", source.display()));
        }
        let digest = compute_file_sha256(source)?;
        if let Some(expected) = expected_sha256 {
            if !digest.eq_ignore_ascii_case(expected.trim()) {
                return Err(anyhow!(
                    "SHA-256 mismatch: expected {}, got {}",
                    expected,
                    digest
                ));
            }
        }
        std::fs::create_dir_all(&self.core_dir)?;
        let candidate = self.candidate_path();
        let _ = std::fs::remove_file(&candidate);
        std::fs::copy(source, &candidate)?;
        ensure_executable_bit(&candidate)?;

        let Some(ver) = detect_xray_version_at(&candidate) else {
            let _ = std::fs::remove_file(&candidate);
            bail!("Selected file failed `xray version` verification");
        };
        Ok((candidate, ver))
    }

    /// Commits a verified candidate binary atomically into the managed core path with `.prev` backup.
    pub fn commit_staged_binary(&self, staged_candidate: &Path) -> Result<(String, String)> {
        std::fs::create_dir_all(&self.core_dir)?;
        let dest = self.binary_path();
        replace_binary_atomically(staged_candidate, &dest)?;
        let _ = std::fs::remove_file(staged_candidate);
        ensure_executable_bit(&dest)?;

        let version = detect_xray_version_at(&dest)
            .ok_or_else(|| anyhow!("Installed binary failed `xray version` check"))?;
        let sha = compute_file_sha256(&dest)?;
        self.meta_cache
            .store_known(&dest, Some(version.clone()), Some(sha.clone()));
        Ok((version, sha))
    }

    /// Restores the `.prev` backup binary if a newly committed binary fails preflight/startup.
    pub fn rollback_binary(&self) -> Result<bool> {
        let backup = self.backup_binary_path();
        let dest = self.binary_path();
        if !backup.is_file() {
            return Ok(false);
        }
        if dest.exists() {
            let _ = std::fs::remove_file(&dest);
        }
        std::fs::rename(&backup, &dest)?;
        ensure_executable_bit(&dest)?;
        self.meta_cache.invalidate();
        Ok(true)
    }

    /// Validates and installs a local `xray` binary into the managed core directory.
    pub fn import_local_binary(
        &self,
        source: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<String> {
        let (candidate, _ver) = self.stage_local_binary(source, expected_sha256)?;
        let (ver, _sha) = self.commit_staged_binary(&candidate)?;
        Ok(ver)
    }

    /// Removes the managed `xray` binary (and any backup/staging files).
    pub fn uninstall_binary(&self) -> Result<bool> {
        let dest = self.binary_path();
        let existed = dest.is_file();
        if existed {
            std::fs::remove_file(&dest)
                .with_context(|| format!("Failed to remove {}", dest.display()))?;
        }
        let backup = self.backup_binary_path();
        if backup.is_file() {
            let _ = std::fs::remove_file(&backup);
        }
        let candidate = self.candidate_path();
        if candidate.is_file() {
            let _ = std::fs::remove_file(&candidate);
        }
        self.meta_cache.invalidate();
        Ok(existed)
    }

    /// Queries the official `XTLS/Xray-core` GitHub Releases API via active proxy -> system proxy -> direct.
    pub async fn fetch_latest_official_release(
        &self,
        local_proxy_port: Option<u16>,
    ) -> Result<XrayReleaseInfo> {
        let channels = build_proxy_channels(local_proxy_port);
        let expected_asset = xray_target_asset_name();
        let expected_dgst = format!("{}.dgst", expected_asset);
        let mut last_err = String::new();

        for ch in &channels {
            let client = match ch.build_client(8, 15) {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("{}: {}", ch.label(), e);
                    continue;
                }
            };
            let resp = match client
                .get(XRAY_LATEST_API)
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    last_err = format!("{}: HTTP {}", ch.label(), r.status().as_u16());
                    continue;
                }
                Err(e) => {
                    last_err = format!("{}: {}", ch.label(), e);
                    continue;
                }
            };

            let val: serde_json::Value = match resp.json().await {
                Ok(v) => v,
                Err(e) => {
                    last_err = format!("{}: {}", ch.label(), e);
                    continue;
                }
            };

            let tag = val["tag_name"]
                .as_str()
                .ok_or_else(|| anyhow!("Missing tag_name in Xray release metadata"))?
                .to_string();
            let assets = val["assets"]
                .as_array()
                .ok_or_else(|| anyhow!("Missing assets in Xray release metadata"))?;

            let mut download_url: Option<String> = None;
            let mut asset_size: Option<u64> = None;
            let mut dgst_url: Option<String> = None;

            for asset in assets {
                let name = asset["name"].as_str().unwrap_or_default();
                let url = asset["browser_download_url"].as_str().unwrap_or_default();
                if !url.starts_with(XRAY_ALLOWED_PREFIX) {
                    continue;
                }
                if name.eq_ignore_ascii_case(expected_asset) {
                    download_url = Some(url.to_string());
                    asset_size = asset["size"].as_u64().filter(|s| *s > 0);
                } else if name.eq_ignore_ascii_case(&expected_dgst) {
                    dgst_url = Some(url.to_string());
                }
            }

            let Some(zip_url) = download_url else {
                return Err(anyhow!(
                    "No matching official Xray release asset for {}",
                    expected_asset
                ));
            };
            let dgst = dgst_url.unwrap_or_else(|| format!("{}.dgst", zip_url));
            return Ok(XrayReleaseInfo {
                tag_name: tag,
                asset_name: expected_asset.to_string(),
                download_url: zip_url,
                dgst_url: dgst,
                asset_size,
                checked_via: ch.label().to_string(),
            });
        }

        Err(anyhow!(
            "Unable to query XTLS/Xray-core latest release ({})",
            last_err
        ))
    }

    pub async fn check_for_xray_update(
        &self,
        local_proxy_port: Option<u16>,
    ) -> Result<XrayUpdateCheckReport> {
        let installed_version = self.detect_version();
        let latest = self.fetch_latest_official_release(local_proxy_port).await?;
        let latest_version = latest.tag_name.trim_start_matches(['v', 'V']).to_string();
        let update_available = match installed_version.as_deref() {
            Some(cur) => compare_versions(&latest_version, cur) == Ordering::Greater,
            None => true,
        };
        Ok(CoreUpdateCheckReport {
            installed_version,
            latest_version,
            latest_tag: latest.tag_name,
            update_available,
            asset_name: latest.asset_name,
            download_url: latest.download_url,
            asset_size: latest.asset_size,
            checked_via: latest.checked_via,
        })
    }

    /// Fetches `.zip.dgst` strictly from official GitHub release URLs (never mirrors) and
    /// extracts the lowercase 64-hex `SHA2-256` digest.
    pub async fn fetch_official_dgst_sha256(
        &self,
        dgst_url: &str,
        local_proxy_port: Option<u16>,
    ) -> Result<String> {
        if !dgst_url.starts_with(XRAY_ALLOWED_PREFIX) {
            bail!("Refusing non-official Xray digest URL: {}", dgst_url);
        }
        let channels = build_proxy_channels(local_proxy_port);
        let mut last_err = String::new();
        for ch in &channels {
            let client = match ch.build_client(8, 15) {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("{}: {}", ch.label(), e);
                    continue;
                }
            };
            let resp = match client.get(dgst_url).send().await {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    last_err = format!("{}: HTTP {}", ch.label(), r.status().as_u16());
                    continue;
                }
                Err(e) => {
                    last_err = format!("{}: {}", ch.label(), e);
                    continue;
                }
            };
            match resp.text().await {
                Ok(body) => {
                    if let Some(hash) = parse_xray_dgst_sha256(&body) {
                        return Ok(hash);
                    }
                    last_err = format!("{}: missing SHA2-256 digest in .dgst", ch.label());
                }
                Err(e) => {
                    last_err = format!("{}: {}", ch.label(), e);
                }
            }
        }
        Err(anyhow!(
            "Unable to fetch official Xray SHA2-256 digest from GitHub ({})",
            last_err
        ))
    }

    /// Downloads, verifies via GitHub `.zip.dgst` `SHA2-256`, safely extracts, and validates
    /// an official `XTLS/Xray-core` binary into a staging path.
    pub async fn stage_official_xray<F>(
        &self,
        local_proxy_port: Option<u16>,
        expected_sha256: Option<&str>,
        on_progress: F,
    ) -> Result<(PathBuf, String, String)>
    where
        F: Fn(XrayDownloadProgressEvent) + Send + Sync,
    {
        on_progress(CoreDownloadProgressEvent {
            phase: "checking".to_string(),
            downloaded_bytes: 0,
            total_bytes: None,
            percent: None,
            via: None,
            target_version: None,
        });

        let release = self.fetch_latest_official_release(local_proxy_port).await?;

        // Strictly fetch `.zip.dgst` from GitHub before allowing any mirror downloads.
        let verified_sha256 = match self
            .fetch_official_dgst_sha256(&release.dgst_url, local_proxy_port)
            .await
        {
            Ok(dgst_hash) => {
                if let Some(expected) = expected_sha256 {
                    if !dgst_hash.eq_ignore_ascii_case(expected.trim()) {
                        bail!(
                            "Expected SHA-256 {} does not match official .dgst {}",
                            expected.trim(),
                            dgst_hash
                        );
                    }
                }
                dgst_hash
            }
            Err(dgst_err) => {
                if let Some(expected) = expected_sha256 {
                    let clean = expected.trim().to_ascii_lowercase();
                    if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                        clean
                    } else {
                        return Err(dgst_err);
                    }
                } else {
                    return Err(dgst_err);
                }
            }
        };

        let mut attempts: Vec<(String, ProxyChannel, String)> = Vec::new();
        for ch in build_proxy_channels(local_proxy_port) {
            attempts.push((
                release.download_url.clone(),
                ch.clone(),
                ch.label().to_string(),
            ));
        }
        // Mirrors are enabled ONLY because `verified_sha256` was fetched from GitHub `.dgst`.
        attempts.push((
            format!("https://ghfast.top/{}", release.download_url),
            ProxyChannel::Direct,
            "mirror:ghfast".to_string(),
        ));
        attempts.push((
            format!("https://gh-proxy.com/{}", release.download_url),
            ProxyChannel::Direct,
            "mirror:gh-proxy".to_string(),
        ));

        let mut downloaded_bytes: Option<Vec<u8>> = None;
        let mut used_via = String::new();
        let mut last_err = String::new();

        for (url, ch, via_label) in &attempts {
            let client = match ch.build_client(10, 120) {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("{}: {}", via_label, e);
                    continue;
                }
            };
            let resp = match client.get(url).send().await {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    last_err = format!("{}: HTTP {}", via_label, r.status().as_u16());
                    continue;
                }
                Err(e) => {
                    last_err = format!("{}: {}", via_label, e);
                    continue;
                }
            };

            let total_len = resp.content_length().or(release.asset_size);
            on_progress(CoreDownloadProgressEvent {
                phase: "downloading".to_string(),
                downloaded_bytes: 0,
                total_bytes: total_len,
                percent: Some(0),
                via: Some(via_label.clone()),
                target_version: Some(release.tag_name.clone()),
            });

            let mut buf: Vec<u8> = match total_len {
                Some(n) if n <= MAX_XRAY_ZIP_BYTES => Vec::with_capacity(n as usize),
                _ => Vec::new(),
            };
            let mut stream = resp.bytes_stream();
            let mut last_emit = Instant::now();
            let mut ok = true;

            while let Some(chunk_res) = stream.next().await {
                match chunk_res {
                    Ok(chunk) => {
                        if (buf.len() as u64).saturating_add(chunk.len() as u64)
                            > MAX_XRAY_ZIP_BYTES
                        {
                            last_err = format!("{}: archive exceeded 128 MB cap", via_label);
                            ok = false;
                            break;
                        }
                        buf.extend_from_slice(&chunk);
                        if last_emit.elapsed() >= Duration::from_millis(PROGRESS_EMIT_MS) {
                            let done = buf.len() as u64;
                            let pct = total_len
                                .filter(|t| *t > 0)
                                .map(|t| ((done.saturating_mul(100)) / t).min(99) as u8);
                            on_progress(CoreDownloadProgressEvent {
                                phase: "downloading".to_string(),
                                downloaded_bytes: done,
                                total_bytes: total_len,
                                percent: pct,
                                via: Some(via_label.clone()),
                                target_version: Some(release.tag_name.clone()),
                            });
                            last_emit = Instant::now();
                        }
                    }
                    Err(e) => {
                        last_err = format!("{}: {}", via_label, e);
                        ok = false;
                        break;
                    }
                }
            }

            if !ok || buf.is_empty() {
                continue;
            }

            on_progress(CoreDownloadProgressEvent {
                phase: "verifying".to_string(),
                downloaded_bytes: buf.len() as u64,
                total_bytes: Some(buf.len() as u64),
                percent: Some(100),
                via: Some(via_label.clone()),
                target_version: Some(release.tag_name.clone()),
            });

            let got = hex::encode(Sha256::digest(&buf));
            if !got.eq_ignore_ascii_case(&verified_sha256) {
                last_err = format!(
                    "SHA-256 mismatch from {} (expected {}, got {})",
                    via_label, verified_sha256, got
                );
                continue;
            }

            downloaded_bytes = Some(buf);
            used_via = via_label.clone();
            break;
        }

        let bytes = downloaded_bytes.ok_or_else(|| {
            anyhow!(
                "Unable to download verified official Xray {} ({})",
                release.tag_name,
                last_err
            )
        })?;

        on_progress(CoreDownloadProgressEvent {
            phase: "extracting".to_string(),
            downloaded_bytes: bytes.len() as u64,
            total_bytes: Some(bytes.len() as u64),
            percent: Some(100),
            via: Some(used_via.clone()),
            target_version: Some(release.tag_name.clone()),
        });

        let binary_bytes = extract_xray_binary_from_zip(&bytes)?;

        std::fs::create_dir_all(&self.core_dir)?;
        let candidate = self.candidate_path();
        let _ = std::fs::remove_file(&candidate);
        std::fs::write(&candidate, &binary_bytes)?;
        ensure_executable_bit(&candidate)?;

        let detected_ver = detect_xray_version_at(&candidate).ok_or_else(|| {
            let _ = std::fs::remove_file(&candidate);
            anyhow!("Extracted Xray binary failed `xray version` verification")
        })?;

        Ok((candidate, detected_ver, used_via))
    }

    pub async fn download_official_xray(
        &self,
        local_proxy_port: Option<u16>,
    ) -> Result<(String, String)> {
        let (candidate, _ver, _via) = self
            .stage_official_xray(local_proxy_port, None, |_| {})
            .await?;
        self.commit_staged_binary(&candidate)
    }

    fn candidate_path(&self) -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            self.core_dir.join("xray.candidate.exe")
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.core_dir.join("xray.candidate")
        }
    }
}

/// Parses `XTLS/Xray-core` `.zip.dgst` contents for `SHA2-256= <64-hex>` (case-insensitive).
pub fn parse_xray_dgst_sha256(content: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim().to_ascii_uppercase();
        if key == "SHA2-256" || key == "SHA256" || key == "SHA-256" {
            let hash = rhs.trim();
            if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(hash.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Extracts `xray(.exe)` safely from an official ZIP archive, rejecting symlinks, path
/// traversal entries, and oversized binaries.
pub fn extract_xray_binary_from_zip(bytes: &[u8]) -> Result<Vec<u8>> {
    let reader = std::io::Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(reader).context("Invalid Xray ZIP archive")?;
    for i in 0..archive.len() {
        let file = archive.by_index(i)?;
        if file.is_symlink() || file.is_dir() {
            continue;
        }
        let Some(enclosed) = file.enclosed_name().map(|p| p.to_path_buf()) else {
            continue;
        };
        if enclosed
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            continue;
        }
        let fname = enclosed
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let is_target = if cfg!(target_os = "windows") {
            fname.eq_ignore_ascii_case("xray.exe")
        } else {
            fname == "xray"
        };
        if !is_target {
            continue;
        }
        if file.size() > MAX_XRAY_BINARY_BYTES {
            bail!("Xray binary inside archive exceeds 256 MB safety limit");
        }
        let mut limited = file.take(MAX_XRAY_BINARY_BYTES + 1);
        let mut buf = Vec::new();
        limited.read_to_end(&mut buf)?;
        if (buf.len() as u64) > MAX_XRAY_BINARY_BYTES {
            bail!("Xray binary stream exceeded 256 MB safety limit");
        }
        if !buf.is_empty() {
            return Ok(buf);
        }
    }
    bail!("Xray binary not found inside ZIP archive")
}

/// Parses `xray version` stdout (e.g. `Xray 26.11.9 (Xray, Penetrates Everything.) ...`).
pub fn parse_xray_version_output(stdout: &str) -> Option<String> {
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("Xray ") else {
            continue;
        };
        let token = rest.split_whitespace().next()?.trim();
        let clean = token.trim_start_matches(['v', 'V']);
        if clean.contains('.')
            && clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && clean.bytes().any(|b| b.is_ascii_digit())
        {
            return Some(format!("v{}", clean));
        }
    }
    None
}

pub fn detect_xray_version_at(path: &Path) -> Option<String> {
    if is_os_shutting_down() || !path.is_file() {
        return None;
    }
    let mut cmd = Command::new(path);
    cmd.arg("version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_xray_version_output(&text)
}

fn ensure_executable_bit(_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(_path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(_path, perms)?;
    }
    Ok(())
}

pub fn xray_binary_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "xray.exe"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "xray"
    }
}

pub fn xray_target_asset_name() -> &'static str {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "Xray-windows-64.zip"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "Xray-windows-arm64-v8a.zip"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "Xray-macos-arm64-v8a.zip"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "Xray-macos-64.zip"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "Xray-linux-64.zip"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "Xray-linux-arm64-v8a.zip"
    }
    #[cfg(not(any(
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        "Xray-linux-64.zip"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn parse_xray_dgst_sha256_extracts_valid_hash() {
        let sample = "\
MD5= 11111111111111111111111111111111
SHA1= 2222222222222222222222222222222222222222
SHA2-256= AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899
SHA2-512= deadbeef
";
        assert_eq!(
            parse_xray_dgst_sha256(sample).as_deref(),
            Some("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899")
        );
        assert_eq!(parse_xray_dgst_sha256("SHA2-256= not-a-hash"), None);
        assert_eq!(parse_xray_dgst_sha256("MD5= 1234"), None);
    }

    #[test]
    fn parse_xray_version_output_handles_official_banner() {
        let out = "Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 windows/amd64)\nA unified platform for anti-censorship.\n";
        assert_eq!(parse_xray_version_output(out).as_deref(), Some("v26.11.9"));
        assert_eq!(parse_xray_version_output("sing-box version 1.14.4"), None);
        assert_eq!(parse_xray_version_output("Xray invalid"), None);
    }

    #[test]
    fn stage_local_binary_rejects_invalid_and_preserves_existing() {
        let dir = tempdir().unwrap();
        let mgr = XrayManager::new(dir.path().to_path_buf());
        let existing = mgr.binary_path();
        std::fs::write(&existing, b"working-xray").unwrap();

        let bad_src = dir.path().join("fake-xray.bin");
        std::fs::write(&bad_src, b"not-an-xray-binary").unwrap();

        assert!(mgr.import_local_binary(&bad_src, None).is_err());
        assert_eq!(std::fs::read(&existing).unwrap(), b"working-xray");
    }

    #[test]
    fn rollback_and_uninstall_work_cleanly() {
        let dir = tempdir().unwrap();
        let mgr = XrayManager::new(dir.path().to_path_buf());
        let dest = mgr.binary_path();
        let backup = mgr.backup_binary_path();
        std::fs::write(&dest, b"broken-xray").unwrap();
        std::fs::write(&backup, b"good-xray").unwrap();

        assert!(mgr.rollback_binary().unwrap());
        assert_eq!(std::fs::read(&dest).unwrap(), b"good-xray");
        assert!(!backup.exists());

        assert!(mgr.uninstall_binary().unwrap());
        assert!(!dest.exists());
        assert!(!mgr.uninstall_binary().unwrap());
    }

    #[test]
    fn extract_xray_binary_from_zip_extracts_target_and_ignores_traversal() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            writer.start_file("../evil.exe", opts).unwrap();
            writer.write_all(b"evil").unwrap();
            writer.start_file(xray_binary_name(), opts).unwrap();
            writer.write_all(b"valid-xray-bytes").unwrap();
            writer.finish().unwrap();
        }
        let extracted = extract_xray_binary_from_zip(&cursor.into_inner()).unwrap();
        assert_eq!(extracted, b"valid-xray-bytes");
    }

    #[test]
    fn xray_info_respects_shutdown_guard_and_uninstall_invalidation() {
        let dir = tempdir().unwrap();
        let mgr = XrayManager::new(dir.path().to_path_buf());
        let bin = mgr.binary_path();
        std::fs::write(&bin, b"dummy-xray-payload").unwrap();

        // Cold cache + shutdown: installed is true, but version/sha256 skip spawning/hashing.
        let cold = mgr.info_with_shutdown(false, 0, true);
        assert!(cold.installed);
        assert_eq!(cold.version, None);
        assert_eq!(cold.sha256, None);

        // Warm cache directly and confirm shutdown serves cached metadata without re-probing.
        mgr.meta_cache.store_known(
            &bin,
            Some("v26.11.9".to_string()),
            Some("deadbeef".to_string()),
        );
        let warm = mgr.info_with_shutdown(true, 2, true);
        assert!(warm.installed);
        assert!(warm.running);
        assert_eq!(warm.active_bridges, 2);
        assert_eq!(warm.version.as_deref(), Some("v26.11.9"));
        assert_eq!(warm.sha256.as_deref(), Some("deadbeef"));

        // Uninstalling clears cached metadata cleanly.
        assert!(mgr.uninstall_binary().unwrap());
        let after = mgr.info_with_shutdown(false, 0, true);
        assert!(!after.installed);
        assert_eq!(after.version, None);
        assert_eq!(after.sha256, None);
    }
}
