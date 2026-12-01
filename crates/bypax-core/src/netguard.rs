use crate::model::{MacOsServiceSnapshot, NetworkSnapshot};
use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const DEFAULT_BYPASS_LIST: &str = concat!(
    "localhost;127.*;10.*;",
    "172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;",
    "172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;",
    "192.168.*;169.254.*;",
    "100.64.*;100.65.*;100.66.*;100.67.*;100.68.*;100.69.*;100.70.*;100.71.*;",
    "100.72.*;100.73.*;100.74.*;100.75.*;100.76.*;100.77.*;100.78.*;100.79.*;",
    "100.80.*;100.81.*;100.82.*;100.83.*;100.84.*;100.85.*;100.86.*;100.87.*;",
    "100.88.*;100.89.*;100.90.*;100.91.*;100.92.*;100.93.*;100.94.*;100.95.*;",
    "100.96.*;100.97.*;100.98.*;100.99.*;100.100.*;100.101.*;100.102.*;100.103.*;",
    "100.104.*;100.105.*;100.106.*;100.107.*;100.108.*;100.109.*;100.110.*;100.111.*;",
    "100.112.*;100.113.*;100.114.*;100.115.*;100.116.*;100.117.*;100.118.*;100.119.*;",
    "100.120.*;100.121.*;100.122.*;100.123.*;100.124.*;100.125.*;100.126.*;100.127.*;",
    "*.local;*.lan;*.home.arpa;*.internal;*.ts.net;*.netbird.selfhosted;*.netbird.cloud;<local>"
);

/// Distinct states of the persisted NetGuard snapshot file so callers can tell
/// never-taken-over apart from inactive, active, and corrupted snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistedSnapshotState {
    /// Snapshot file does not exist: Bypax has not taken over OS proxy (or already restored it).
    NotPresent,
    /// Snapshot file exists and parses cleanly, but `active_sentinel` is false.
    Inactive(NetworkSnapshot),
    /// Snapshot file exists, parses cleanly, and `active_sentinel` is true (owned takeover).
    Active(NetworkSnapshot),
}

/// Result of restoring a snapshot across one or more OS network targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Every target in the snapshot was restored cleanly.
    Complete,
    /// Some targets failed to restore; `remaining_snapshot` holds ONLY the un-restored
    /// entries so subsequent retries or cold-start recovery resume cleanly.
    Partial {
        remaining_snapshot: NetworkSnapshot,
        errors: Vec<String>,
    },
}

/// Abstraction over OS system proxy and DNS controls so crash-recovery rollback
/// can be verified deterministically in tests without mutating the developer's host OS.
pub trait SystemNetworkAdapter: Send + Sync {
    fn capture_snapshot(&self) -> Result<NetworkSnapshot>;
    fn apply_system_proxy(&self, host: &str, port: u16, bypass: &str) -> Result<()>;
    fn restore_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<()>;

    /// Restores a snapshot while allowing multi-target adapters (such as macOS per-service
    /// `networksetup`) to report partial failures and return a narrowed snapshot for retry.
    fn restore_snapshot_tracked(&self, snapshot: &NetworkSnapshot) -> Result<RestoreOutcome> {
        self.restore_snapshot(snapshot)?;
        Ok(RestoreOutcome::Complete)
    }
}

impl SystemNetworkAdapter for Arc<dyn SystemNetworkAdapter> {
    fn capture_snapshot(&self) -> Result<NetworkSnapshot> {
        (**self).capture_snapshot()
    }

    fn apply_system_proxy(&self, host: &str, port: u16, bypass: &str) -> Result<()> {
        (**self).apply_system_proxy(host, port, bypass)
    }

    fn restore_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<()> {
        (**self).restore_snapshot(snapshot)
    }

    fn restore_snapshot_tracked(&self, snapshot: &NetworkSnapshot) -> Result<RestoreOutcome> {
        (**self).restore_snapshot_tracked(snapshot)
    }
}

/// Executes a single macOS `networksetup` command (arguments only, excluding binary name)
/// and MUST fail on both process spawn errors and non-zero exit statuses.
pub trait NetworkSetupRunner: Send + Sync {
    fn run(&self, args: &[String]) -> Result<()>;
}

fn run_networksetup_step<R: NetworkSetupRunner>(
    runner: &R,
    args: &[String],
    errs: &mut Vec<String>,
) {
    if let Err(err) = runner.run(args) {
        errs.push(err.to_string());
    }
}

/// Restores proxy, bypass domains, and DNS for a single macOS network service,
/// inspecting every `networksetup` invocation's spawn and exit status.
pub fn restore_single_macos_service<R: NetworkSetupRunner>(
    runner: &R,
    svc_snap: &MacOsServiceSnapshot,
) -> Result<()> {
    let svc = svc_snap.service_name.trim();
    if svc.is_empty() {
        return Err(anyhow!("macOS service snapshot has an empty service_name"));
    }

    let mut errs = Vec::new();

    if svc_snap.web_enabled && !svc_snap.web_server.is_empty() && svc_snap.web_port > 0 {
        let p = svc_snap.web_port.to_string();
        run_networksetup_step(
            runner,
            &[
                "-setwebproxy".to_string(),
                svc.to_string(),
                svc_snap.web_server.clone(),
                p,
            ],
            &mut errs,
        );
        run_networksetup_step(
            runner,
            &[
                "-setwebproxystate".to_string(),
                svc.to_string(),
                "on".to_string(),
            ],
            &mut errs,
        );
    } else {
        run_networksetup_step(
            runner,
            &[
                "-setwebproxystate".to_string(),
                svc.to_string(),
                "off".to_string(),
            ],
            &mut errs,
        );
    }

    if svc_snap.secure_web_enabled
        && !svc_snap.secure_web_server.is_empty()
        && svc_snap.secure_web_port > 0
    {
        let p = svc_snap.secure_web_port.to_string();
        run_networksetup_step(
            runner,
            &[
                "-setsecurewebproxy".to_string(),
                svc.to_string(),
                svc_snap.secure_web_server.clone(),
                p,
            ],
            &mut errs,
        );
        run_networksetup_step(
            runner,
            &[
                "-setsecurewebproxystate".to_string(),
                svc.to_string(),
                "on".to_string(),
            ],
            &mut errs,
        );
    } else {
        run_networksetup_step(
            runner,
            &[
                "-setsecurewebproxystate".to_string(),
                svc.to_string(),
                "off".to_string(),
            ],
            &mut errs,
        );
    }

    if svc_snap.socks_enabled && !svc_snap.socks_server.is_empty() && svc_snap.socks_port > 0 {
        let p = svc_snap.socks_port.to_string();
        run_networksetup_step(
            runner,
            &[
                "-setsocksfirewallproxy".to_string(),
                svc.to_string(),
                svc_snap.socks_server.clone(),
                p,
            ],
            &mut errs,
        );
        run_networksetup_step(
            runner,
            &[
                "-setsocksfirewallproxystate".to_string(),
                svc.to_string(),
                "on".to_string(),
            ],
            &mut errs,
        );
    } else {
        run_networksetup_step(
            runner,
            &[
                "-setsocksfirewallproxystate".to_string(),
                svc.to_string(),
                "off".to_string(),
            ],
            &mut errs,
        );
    }

    if svc_snap.bypass_domains.is_empty() {
        run_networksetup_step(
            runner,
            &[
                "-setproxybypassdomains".to_string(),
                svc.to_string(),
                "Empty".to_string(),
            ],
            &mut errs,
        );
    } else {
        let mut args = vec!["-setproxybypassdomains".to_string(), svc.to_string()];
        args.extend(svc_snap.bypass_domains.clone());
        run_networksetup_step(runner, &args, &mut errs);
    }

    if svc_snap.dns_servers.is_empty() {
        run_networksetup_step(
            runner,
            &[
                "-setdnsservers".to_string(),
                svc.to_string(),
                "Empty".to_string(),
            ],
            &mut errs,
        );
    } else {
        let mut args = vec!["-setdnsservers".to_string(), svc.to_string()];
        args.extend(svc_snap.dns_servers.clone());
        run_networksetup_step(runner, &args, &mut errs);
    }

    if errs.is_empty() {
        Ok(())
    } else {
        Err(anyhow!(
            "service '{}' restore failed ({} command error(s)): {}",
            svc,
            errs.len(),
            errs.join(" | ")
        ))
    }
}

/// Restores all macOS network services in `snapshot`, retaining any failed services in
/// `RestoreOutcome::Partial` so the snapshot is never deleted before every service succeeds.
pub fn restore_macos_snapshot_with_runner<R: NetworkSetupRunner>(
    runner: &R,
    snapshot: &NetworkSnapshot,
) -> Result<RestoreOutcome> {
    if snapshot.macos_services.is_empty() {
        return Err(anyhow!(
            "macOS NetGuard snapshot has no verifiable per-service records; refusing to overwrite system proxy or DNS"
        ));
    }

    let mut remaining_services = Vec::new();
    let mut errors = Vec::new();

    for svc_snap in &snapshot.macos_services {
        if let Err(err) = restore_single_macos_service(runner, svc_snap) {
            errors.push(err.to_string());
            remaining_services.push(svc_snap.clone());
        }
    }

    if remaining_services.is_empty() {
        Ok(RestoreOutcome::Complete)
    } else {
        let mut remaining_snapshot = snapshot.clone();
        remaining_snapshot.active_sentinel = true;
        remaining_snapshot.macos_services = remaining_services;
        Ok(RestoreOutcome::Partial {
            remaining_snapshot,
            errors,
        })
    }
}

fn is_macos_platform(platform: &str) -> bool {
    let trimmed = platform.trim();
    trimmed == "macos" || trimmed.starts_with("macos:")
}

fn validate_snapshot(snapshot: &NetworkSnapshot, path: &Path) -> Result<()> {
    if snapshot.platform.trim().is_empty() {
        return Err(anyhow!(
            "NetGuard snapshot at {} is corrupted: missing platform field",
            path.display()
        ));
    }
    if snapshot.captured_at.trim().is_empty() {
        return Err(anyhow!(
            "NetGuard snapshot at {} is corrupted: missing capturedAt timestamp",
            path.display()
        ));
    }
    if is_macos_platform(&snapshot.platform) && snapshot.macos_services.is_empty() {
        return Err(anyhow!(
            "NetGuard snapshot at {} is corrupted: macOS snapshot is missing per-service records",
            path.display()
        ));
    }
    Ok(())
}

/// Transactional OS proxy/DNS guard with disk-persisted crash recovery.
pub struct NetGuard<A: SystemNetworkAdapter = OsNetworkAdapter> {
    snapshot_file: PathBuf,
    adapter: A,
}

impl NetGuard<OsNetworkAdapter> {
    pub fn new(runtime_dir: &Path) -> Self {
        Self::with_adapter(runtime_dir, OsNetworkAdapter)
    }
}

impl<A: SystemNetworkAdapter> NetGuard<A> {
    pub fn with_adapter(runtime_dir: &Path, adapter: A) -> Self {
        let _ = std::fs::create_dir_all(runtime_dir);
        Self {
            snapshot_file: runtime_dir.join("netguard-snapshot.json"),
            adapter,
        }
    }

    pub fn snapshot_path(&self) -> &Path {
        &self.snapshot_file
    }

    /// Reads and validates the persisted snapshot, strictly distinguishing
    /// never-taken-over (`NotPresent`), inactive (`Inactive`), active (`Active`),
    /// and unreadable/corrupted snapshot files (`Err`).
    pub fn inspect_persisted_snapshot(&self) -> Result<PersistedSnapshotState> {
        let raw = match std::fs::read_to_string(&self.snapshot_file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PersistedSnapshotState::NotPresent);
            }
            Err(e) => {
                return Err(anyhow!(
                    "NetGuard snapshot at {} could not be read: {}",
                    self.snapshot_file.display(),
                    e
                ));
            }
        };

        let snapshot: NetworkSnapshot = serde_json::from_str(&raw).map_err(|e| {
            anyhow!(
                "NetGuard snapshot at {} is corrupted and cannot be parsed: {}",
                self.snapshot_file.display(),
                e
            )
        })?;
        validate_snapshot(&snapshot, &self.snapshot_file)?;

        if snapshot.active_sentinel {
            Ok(PersistedSnapshotState::Active(snapshot))
        } else {
            Ok(PersistedSnapshotState::Inactive(snapshot))
        }
    }

    pub fn load_persisted_snapshot(&self) -> Option<NetworkSnapshot> {
        match self.inspect_persisted_snapshot().ok()? {
            PersistedSnapshotState::Active(s) | PersistedSnapshotState::Inactive(s) => Some(s),
            PersistedSnapshotState::NotPresent => None,
        }
    }

    pub fn is_armed(&self) -> bool {
        matches!(
            self.inspect_persisted_snapshot(),
            Ok(PersistedSnapshotState::Active(_))
        )
    }

    fn execute_restore(&self, snapshot: &NetworkSnapshot) -> Result<()> {
        match self.adapter.restore_snapshot_tracked(snapshot)? {
            RestoreOutcome::Complete => match std::fs::remove_file(&self.snapshot_file) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(anyhow!(
                    "Restored OS network settings, but failed to remove NetGuard snapshot {}: {}",
                    self.snapshot_file.display(),
                    e
                )),
            },
            RestoreOutcome::Partial {
                remaining_snapshot,
                errors,
            } => {
                self.persist_snapshot(&remaining_snapshot)?;
                Err(anyhow!(
                    "Partial system proxy restore failure ({} service(s) kept in snapshot for retry): {}",
                    remaining_snapshot.macos_services.len(),
                    errors.join("; ")
                ))
            }
        }
    }

    /// Cold-start recovery: if a previous session crashed while system proxy/TUN
    /// was active, restore the pre-activation OS settings cleanly.
    pub fn recover_if_dirty(&self) -> Result<bool> {
        match self.inspect_persisted_snapshot()? {
            PersistedSnapshotState::NotPresent | PersistedSnapshotState::Inactive(_) => Ok(false),
            PersistedSnapshotState::Active(snapshot) => {
                self.execute_restore(&snapshot)?;
                Ok(true)
            }
        }
    }

    /// Captures current OS proxy/DNS snapshot to disk BEFORE enabling proxy.
    pub fn enable_system_proxy(&self, host: &str, port: u16) -> Result<NetworkSnapshot> {
        let snapshot = match self.inspect_persisted_snapshot()? {
            PersistedSnapshotState::Active(existing) => existing,
            PersistedSnapshotState::NotPresent | PersistedSnapshotState::Inactive(_) => {
                let mut fresh = self.adapter.capture_snapshot()?;
                fresh.active_sentinel = true;
                self.persist_snapshot(&fresh)?;
                fresh
            }
        };

        self.adapter
            .apply_system_proxy(host, port, DEFAULT_BYPASS_LIST)?;
        Ok(snapshot)
    }

    /// Restores the original OS proxy/DNS snapshot and removes the crash sentinel.
    /// Never overwrites OS settings when no verifiable app-owned snapshot exists;
    /// returns an explicit error if the snapshot file on disk is corrupted or unreadable.
    pub fn disable_system_proxy(&self) -> Result<bool> {
        match self.inspect_persisted_snapshot()? {
            PersistedSnapshotState::NotPresent => Ok(false),
            PersistedSnapshotState::Inactive(_) => {
                let _ = std::fs::remove_file(&self.snapshot_file);
                Ok(false)
            }
            PersistedSnapshotState::Active(snapshot) => {
                self.execute_restore(&snapshot)?;
                Ok(true)
            }
        }
    }

    fn persist_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<()> {
        if let Some(parent) = self.snapshot_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = self.snapshot_file.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(snapshot)?)?;
        std::fs::rename(&tmp, &self.snapshot_file)?;
        Ok(())
    }
}

pub struct OsNetworkAdapter;

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use anyhow::anyhow;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
    };

    const INTERNET_SETTINGS_SUBKEY: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn read_reg_dword(key: HKEY, name: &str) -> u32 {
        let wname = to_wide_null(name);
        let mut data: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut ty = REG_VALUE_TYPE(0);
        unsafe {
            let status = RegQueryValueExW(
                key,
                PCWSTR(wname.as_ptr()),
                None,
                Some(&mut ty),
                Some(&mut data as *mut u32 as *mut u8),
                Some(&mut size),
            );
            if status.is_ok() {
                data
            } else {
                0
            }
        }
    }

    fn read_reg_string(key: HKEY, name: &str) -> String {
        let wname = to_wide_null(name);
        let mut size: u32 = 0;
        let mut ty = REG_VALUE_TYPE(0);
        unsafe {
            if RegQueryValueExW(key, PCWSTR(wname.as_ptr()), None, Some(&mut ty), None, Some(&mut size))
                .is_err()
                || size < 2
            {
                return String::new();
            }
            let mut buf: Vec<u16> = vec![0; (size as usize) / 2];
            if RegQueryValueExW(
                key,
                PCWSTR(wname.as_ptr()),
                None,
                Some(&mut ty),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut size),
            )
            .is_err()
            {
                return String::new();
            }
            while buf.last() == Some(&0) {
                buf.pop();
            }
            String::from_utf16_lossy(&buf)
        }
    }

    fn write_reg_dword(key: HKEY, name: &str, value: u32) -> Result<()> {
        let wname = to_wide_null(name);
        let bytes = value.to_le_bytes();
        unsafe {
            RegSetValueExW(key, PCWSTR(wname.as_ptr()), 0, REG_DWORD, Some(&bytes))
                .ok()
                .map_err(|e| anyhow!("RegSetValueExW({}) failed: {}", name, e))?;
        }
        Ok(())
    }

    fn write_reg_string(key: HKEY, name: &str, value: &str) -> Result<()> {
        let wname = to_wide_null(name);
        let wval = to_wide_null(value);
        let bytes = unsafe {
            std::slice::from_raw_parts(wval.as_ptr() as *const u8, wval.len() * 2)
        };
        unsafe {
            RegSetValueExW(key, PCWSTR(wname.as_ptr()), 0, REG_SZ, Some(bytes))
                .ok()
                .map_err(|e| anyhow!("RegSetValueExW({}) failed: {}", name, e))?;
        }
        Ok(())
    }

    fn notify_wininet() {
        unsafe {
            let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
            let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
        }
    }

    impl SystemNetworkAdapter for OsNetworkAdapter {
        fn capture_snapshot(&self) -> Result<NetworkSnapshot> {
            let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
            let mut hkey = HKEY::default();
            unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(subkey.as_ptr()),
                    0,
                    KEY_READ,
                    &mut hkey,
                )
                .ok()
                .map_err(|e| anyhow!("RegOpenKeyExW(read) failed: {}", e))?;
            }
            let proxy_enable = read_reg_dword(hkey, "ProxyEnable") != 0;
            let proxy_server = read_reg_string(hkey, "ProxyServer");
            let proxy_override = read_reg_string(hkey, "ProxyOverride");
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            Ok(NetworkSnapshot {
                platform: "windows".to_string(),
                proxy_enable,
                proxy_server,
                proxy_override,
                dns_servers: Vec::new(),
                captured_at: chrono::Utc::now().to_rfc3339(),
                active_sentinel: false,
                macos_services: Vec::new(),
            })
        }

        fn apply_system_proxy(&self, host: &str, port: u16, bypass: &str) -> Result<()> {
            let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
            let mut hkey = HKEY::default();
            unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(subkey.as_ptr()),
                    0,
                    KEY_SET_VALUE,
                    &mut hkey,
                )
                .ok()
                .map_err(|e| anyhow!("RegOpenKeyExW(write) failed: {}", e))?;
            }
            let addr = format!("{}:{}", host, port);
            let res = write_reg_dword(hkey, "ProxyEnable", 1)
                .and_then(|_| write_reg_string(hkey, "ProxyServer", &addr))
                .and_then(|_| write_reg_string(hkey, "ProxyOverride", bypass));
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            notify_wininet();
            res
        }

        fn restore_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<()> {
            let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
            let mut hkey = HKEY::default();
            unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(subkey.as_ptr()),
                    0,
                    KEY_SET_VALUE,
                    &mut hkey,
                )
                .ok()
                .map_err(|e| anyhow!("RegOpenKeyExW(restore) failed: {}", e))?;
            }
            let res = write_reg_dword(hkey, "ProxyEnable", if snapshot.proxy_enable { 1 } else { 0 })
                .and_then(|_| write_reg_string(hkey, "ProxyServer", &snapshot.proxy_server))
                .and_then(|_| write_reg_string(hkey, "ProxyOverride", &snapshot.proxy_override));
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            notify_wininet();
            res
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use crate::model::MacOsServiceSnapshot;
    use std::process::Command;

    const MACOS_DEFAULT_BYPASS: &[&str] = &[
        "127.0.0.1",
        "localhost",
        "*.local",
        "*.lan",
        "*.home.arpa",
        "*.internal",
        "*.ts.net",
        "*.netbird.selfhosted",
        "*.netbird.cloud",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "198.19.0.0/16",
    ];

    fn is_virtual_macos_service(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        lower.contains("bluetooth")
            || lower.contains("thunderbolt bridge")
            || lower.contains("iphone usb")
            || lower.contains("ipad usb")
            || lower.contains("utun")
            || lower.contains("vpn")
            || lower.contains("tailscale")
            || lower.contains("orbstack")
            || lower.contains("wireguard")
            || lower.contains("docker")
    }

    fn enabled_macos_network_services() -> Vec<String> {
        let out = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output();
        let mut services = Vec::new();
        if let Ok(o) = out {
            let text = String::from_utf8_lossy(&o.stdout);
            for line in text.lines().skip(1) {
                let s = line.trim();
                if !s.is_empty() && !s.starts_with('*') && !is_virtual_macos_service(s) {
                    services.push(s.to_string());
                }
            }
        }
        if services.is_empty() {
            services.push("Wi-Fi".to_string());
        }
        services
    }

    fn parse_proxy_output(text: &str) -> (bool, String, u16) {
        let mut enabled = false;
        let mut server = String::new();
        let mut port = 0u16;
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                match key {
                    "Enabled" => enabled = val.eq_ignore_ascii_case("yes"),
                    "Server" => server = val.to_string(),
                    "Port" => port = val.parse::<u16>().unwrap_or(0),
                    _ => {}
                }
            }
        }
        (enabled, server, port)
    }

    fn query_proxy_state(flag: &str, svc: &str) -> (bool, String, u16) {
        let text = Command::new("networksetup")
            .args([flag, svc])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        parse_proxy_output(&text)
    }

    fn snapshot_single_service(svc: &str) -> MacOsServiceSnapshot {
        let (web_enabled, web_server, web_port) = query_proxy_state("-getwebproxy", svc);
        let (secure_web_enabled, secure_web_server, secure_web_port) =
            query_proxy_state("-getsecurewebproxy", svc);
        let (socks_enabled, socks_server, socks_port) =
            query_proxy_state("-getsocksfirewallproxy", svc);

        let bypass_out = Command::new("networksetup")
            .args(["-getproxybypassdomains", svc])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let bypass_domains: Vec<String> = bypass_out
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.contains("aren't any"))
            .collect();

        let dns_out = Command::new("networksetup")
            .args(["-getdnsservers", svc])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let dns_servers: Vec<String> = dns_out
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.contains("aren't any"))
            .collect();

        MacOsServiceSnapshot {
            service_name: svc.to_string(),
            web_enabled,
            web_server,
            web_port,
            secure_web_enabled,
            secure_web_server,
            secure_web_port,
            socks_enabled,
            socks_server,
            socks_port,
            bypass_domains,
            dns_servers,
        }
    }

    struct OsNetworkSetupRunner;

    impl NetworkSetupRunner for OsNetworkSetupRunner {
        fn run(&self, args: &[String]) -> Result<()> {
            let output = Command::new("networksetup")
                .args(args)
                .output()
                .map_err(|e| anyhow!("failed to launch networksetup {:?}: {}", args, e))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                return Err(anyhow!(
                    "networksetup {:?} exited with {}{}",
                    args,
                    output.status,
                    if detail.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", detail)
                    }
                ));
            }
            Ok(())
        }
    }

    impl SystemNetworkAdapter for OsNetworkAdapter {
        fn capture_snapshot(&self) -> Result<NetworkSnapshot> {
            let services = enabled_macos_network_services();
            let macos_services: Vec<MacOsServiceSnapshot> = services
                .iter()
                .map(|s| snapshot_single_service(s))
                .collect();
            let primary = macos_services.first();
            Ok(NetworkSnapshot {
                platform: format!(
                    "macos:{}",
                    primary
                        .map(|s| s.service_name.as_str())
                        .unwrap_or("Wi-Fi")
                ),
                proxy_enable: primary
                    .map(|s| s.web_enabled || s.secure_web_enabled || s.socks_enabled)
                    .unwrap_or(false),
                proxy_server: primary.map(|s| s.web_server.clone()).unwrap_or_default(),
                proxy_override: primary
                    .map(|s| s.bypass_domains.join(";"))
                    .unwrap_or_default(),
                dns_servers: primary.map(|s| s.dns_servers.clone()).unwrap_or_default(),
                captured_at: chrono::Utc::now().to_rfc3339(),
                active_sentinel: false,
                macos_services,
            })
        }

        fn apply_system_proxy(&self, host: &str, port: u16, _bypass: &str) -> Result<()> {
            let runner = OsNetworkSetupRunner;
            let services = enabled_macos_network_services();
            let port_s = port.to_string();
            let mut errors = Vec::new();
            for svc in &services {
                let steps: Vec<Vec<String>> = vec![
                    vec![
                        "-setwebproxy".to_string(),
                        svc.clone(),
                        host.to_string(),
                        port_s.clone(),
                    ],
                    vec![
                        "-setsecurewebproxy".to_string(),
                        svc.clone(),
                        host.to_string(),
                        port_s.clone(),
                    ],
                    vec![
                        "-setsocksfirewallproxy".to_string(),
                        svc.clone(),
                        host.to_string(),
                        port_s.clone(),
                    ],
                    {
                        let mut bypass_args =
                            vec!["-setproxybypassdomains".to_string(), svc.clone()];
                        bypass_args
                            .extend(MACOS_DEFAULT_BYPASS.iter().map(|s| (*s).to_string()));
                        bypass_args
                    },
                ];
                for args in steps {
                    if let Err(err) = runner.run(&args) {
                        errors.push(format!("{}: {}", svc, err));
                    }
                }
            }
            if errors.is_empty() {
                Ok(())
            } else {
                Err(anyhow!(
                    "Failed to apply macOS system proxy: {}",
                    errors.join("; ")
                ))
            }
        }

        fn restore_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<()> {
            match self.restore_snapshot_tracked(snapshot)? {
                RestoreOutcome::Complete => Ok(()),
                RestoreOutcome::Partial { errors, .. } => Err(anyhow!(
                    "Partial macOS system proxy restore failure: {}",
                    errors.join("; ")
                )),
            }
        }

        fn restore_snapshot_tracked(&self, snapshot: &NetworkSnapshot) -> Result<RestoreOutcome> {
            restore_macos_snapshot_with_runner(&OsNetworkSetupRunner, snapshot)
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod platform {
    use super::*;
    use std::process::Command;

    impl SystemNetworkAdapter for OsNetworkAdapter {
        fn capture_snapshot(&self) -> Result<NetworkSnapshot> {
            let mode = Command::new("gsettings")
                .args(["get", "org.gnome.system.proxy", "mode"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            Ok(NetworkSnapshot {
                platform: "linux".to_string(),
                proxy_enable: mode.contains("manual"),
                proxy_server: String::new(),
                proxy_override: String::new(),
                dns_servers: Vec::new(),
                captured_at: chrono::Utc::now().to_rfc3339(),
                active_sentinel: false,
                macos_services: Vec::new(),
            })
        }

        fn apply_system_proxy(&self, host: &str, port: u16, _bypass: &str) -> Result<()> {
            let port_s = port.to_string();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "manual"])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "host", host])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "port", &port_s])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "host", host])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "port", &port_s])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "host", host])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "port", &port_s])
                .status();
            Ok(())
        }

        fn restore_snapshot(&self, snapshot: &NetworkSnapshot) -> Result<()> {
            let mode = if snapshot.proxy_enable { "manual" } else { "none" };
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", mode])
                .status();
            Ok(())
        }
    }
}
