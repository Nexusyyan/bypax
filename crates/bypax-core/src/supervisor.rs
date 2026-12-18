use crate::compiler::SingBox114Compiler;
use crate::logging::RotatingLogFile;
use crate::model::{LogEntry, PreflightReport};
use crate::xray_compiler::preflight_check_xray;
use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_LOG_RING_ENTRIES: usize = 5000;

/// Bounded ring buffer keeping long-running desktop memory strictly flat, with optional
/// persistent rotating file sink for lifecycle events and warnings/errors.
#[derive(Default)]
pub struct LogRing {
    entries: VecDeque<(u64, LogEntry)>,
    next_seq: u64,
    cap: usize,
    file_sink: Option<Arc<RotatingLogFile>>,
}

impl std::fmt::Debug for LogRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogRing")
            .field("len", &self.entries.len())
            .field("cap", &self.cap)
            .field("next_seq", &self.next_seq)
            .field("has_file_sink", &self.file_sink.is_some())
            .finish()
    }
}

impl LogRing {
    pub fn new(cap: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(cap.max(1)),
            next_seq: 0,
            cap: cap.max(1),
            file_sink: None,
        }
    }

    pub fn with_file_sink(cap: usize, file_sink: Arc<RotatingLogFile>) -> Self {
        Self {
            entries: VecDeque::with_capacity(cap.max(1)),
            next_seq: 0,
            cap: cap.max(1),
            file_sink: Some(file_sink),
        }
    }

    /// Pushes an application or supervisor lifecycle entry to the memory ring AND persists it
    /// to the rotating application log file when attached.
    pub fn push(&mut self, level: impl Into<String>, message: impl Into<String>) {
        let lvl = level.into();
        let msg = message.into();
        if let Some(ref sink) = self.file_sink {
            sink.append_entry(&lvl, &msg);
        }
        self.push_memory_only(
            chrono::Local::now().format("%H:%M:%S").to_string(),
            lvl,
            msg,
        );
    }

    /// Pushes a raw proxy core output line to the memory ring, persisting only WARN/ERROR
    /// and non-per-connection lifecycle lines to disk so `bypax-app.log` remains high-signal.
    pub fn push_core_line(&mut self, level: impl Into<String>, message: impl Into<String>) {
        let lvl = level.into();
        let msg = message.into();
        if let Some(ref sink) = self.file_sink {
            if should_persist_core_line(&lvl, &msg) {
                sink.append_entry(&lvl, &format!("core: {msg}"));
            }
        }
        self.push_memory_only(
            chrono::Local::now().format("%H:%M:%S").to_string(),
            lvl,
            msg,
        );
    }

    /// Appends an already-timestamped external entry (e.g. synced from `bypax-service`)
    /// into the memory ring without re-writing to the local app log file.
    pub fn push_external(
        &mut self,
        timestamp: impl Into<String>,
        level: impl Into<String>,
        message: impl Into<String>,
    ) {
        let ts = timestamp.into();
        let resolved_ts = if ts.trim().is_empty() {
            chrono::Local::now().format("%H:%M:%S").to_string()
        } else {
            ts
        };
        self.push_memory_only(resolved_ts, level.into(), message.into());
    }

    fn push_memory_only(&mut self, timestamp: String, level: String, message: String) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        if self.entries.len() >= self.cap {
            self.entries.pop_back();
        }
        self.entries.push_front((
            seq,
            LogEntry {
                timestamp,
                level,
                message,
            },
        ));
    }

    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.entries.iter().map(|(_, e)| e.clone()).collect()
    }

    pub fn latest_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns entries strictly newer than `since_seq` in chronological order (oldest first)
    /// along with the cursor sequence of the last returned entry (or `latest_seq` if empty).
    pub fn entries_since(&self, since_seq: u64, limit: usize) -> (Vec<(u64, LogEntry)>, u64) {
        let cap = if limit == 0 {
            500
        } else {
            limit.clamp(1, self.cap)
        };
        let mut out = Vec::new();
        let mut cursor = since_seq;
        for (seq, entry) in self.entries.iter().rev() {
            if *seq <= since_seq {
                continue;
            }
            out.push((*seq, entry.clone()));
            cursor = *seq;
            if out.len() >= cap {
                break;
            }
        }
        if out.is_empty() {
            (out, self.next_seq)
        } else {
            (out, cursor)
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

fn should_persist_core_line(level: &str, message: &str) -> bool {
    let upper = level.to_ascii_uppercase();
    if upper == "WARN" || upper == "ERROR" {
        return true;
    }
    // Skip high-frequency per-connection INFO lines (`[<conn_id> <dur>] ...` or
    // `app-proxy: local_direct ...`) on disk while keeping startup/interface/listener
    // lifecycle milestones and all WARN/ERROR events.
    let is_per_conn = (message.starts_with('[')
        && message
            .as_bytes()
            .get(1)
            .is_some_and(|b| b.is_ascii_digit()))
        || message.starts_with("app-proxy: local_direct ");
    !is_per_conn
}

/// Owns a spawned `sing-box` child process and ensures clean termination on drop.
/// On Windows, binds the child to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// so crashing or killing Bypax never leaves an orphaned `sing-box.exe` behind.
pub struct ManagedProcess {
    child: Child,
    #[cfg(windows)]
    job: Option<WindowsJobGuard>,
}

impl ManagedProcess {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn terminate(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        #[cfg(windows)]
        {
            self.job = None;
        }
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[cfg(windows)]
struct WindowsJobGuard(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for WindowsJobGuard {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobGuard {}

#[cfg(windows)]
impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn attach_kill_on_close_job(child: &Child) -> Option<WindowsJobGuard> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    unsafe {
        let job = CreateJobObjectW(None, None).ok()?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok.is_err() {
            let _ = windows::Win32::Foundation::CloseHandle(job);
            return None;
        }
        let proc_handle = HANDLE(child.as_raw_handle());
        if AssignProcessToJobObject(job, proc_handle).is_err() {
            let _ = windows::Win32::Foundation::CloseHandle(job);
            return None;
        }
        Some(WindowsJobGuard(job))
    }
}

pub fn spawn_managed_process(sing_box_path: &Path, config_path: &Path) -> Result<ManagedProcess> {
    if crate::core_manager::is_os_shutting_down() {
        anyhow::bail!("OS session is shutting down; refusing to spawn sing-box");
    }
    let mut cmd = Command::new(sing_box_path);
    cmd.arg("run")
        .arg("-c")
        .arg(config_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn {}", sing_box_path.display()))?;
    #[cfg(windows)]
    let job = attach_kill_on_close_job(&child);
    Ok(ManagedProcess {
        child,
        #[cfg(windows)]
        job,
    })
}

/// Spawns a non-elevated managed `xray` sidecar process (`xray run -c <config>`) bound to a
/// Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for zero-orphan lifecycle guarantees.
pub fn spawn_managed_xray_process(xray_path: &Path, config_path: &Path) -> Result<ManagedProcess> {
    if crate::core_manager::is_os_shutting_down() {
        anyhow::bail!("OS session is shutting down; refusing to spawn xray");
    }
    let mut cmd = Command::new(xray_path);
    cmd.arg("run")
        .arg("-c")
        .arg(config_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn {}", xray_path.display()))?;
    #[cfg(windows)]
    let job = attach_kill_on_close_job(&child);
    Ok(ManagedProcess {
        child,
        #[cfg(windows)]
        job,
    })
}

/// Supervises the optional stateless `xray` outbound sidecar with preflight validation,
/// `0600` config permissions on Unix, redacted `xray:` logs, loopback readiness probes,
/// and automatic rollback on startup failure.
pub struct XraySidecarSupervisor {
    runtime_dir: PathBuf,
    process: Option<ManagedProcess>,
    active_config: Option<Value>,
    active_probe_ports: Vec<u16>,
    logs: Arc<Mutex<LogRing>>,
}

impl XraySidecarSupervisor {
    pub fn new(runtime_dir: PathBuf, logs: Arc<Mutex<LogRing>>) -> Self {
        let _ = std::fs::create_dir_all(&runtime_dir);
        Self {
            runtime_dir,
            process: None,
            active_config: None,
            active_probe_ports: Vec::new(),
            logs,
        }
    }

    pub fn is_running(&mut self) -> bool {
        match self.process.as_mut() {
            Some(p) => p.is_running(),
            None => false,
        }
    }

    pub fn pid(&mut self) -> Option<u32> {
        let p = self.process.as_mut()?;
        if p.is_running() {
            Some(p.pid())
        } else {
            None
        }
    }

    pub fn active_config(&self) -> Option<&Value> {
        self.active_config.as_ref()
    }

    pub fn active_bridge_count(&mut self) -> usize {
        if self.is_running() {
            self.active_probe_ports.len()
        } else {
            0
        }
    }

    fn write_runtime_config(&self, config: &Value) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.runtime_dir)?;
        let cfg_path = self.runtime_dir.join("xray-runtime.json");
        let tmp_path = self.runtime_dir.join("xray-runtime.json.tmp");
        std::fs::write(&tmp_path, serde_json::to_string_pretty(config)?)?;
        set_owner_only_permissions(&tmp_path)?;
        std::fs::rename(&tmp_path, &cfg_path)?;
        set_owner_only_permissions(&cfg_path)?;
        Ok(cfg_path)
    }

    fn spawn_and_attach(&self, xray_path: &Path, cfg_path: &Path) -> Result<ManagedProcess> {
        let mut proc = spawn_managed_xray_process(xray_path, cfg_path)?;
        let stdout = proc.child.stdout.take();
        let stderr = proc.child.stderr.take();
        spawn_xray_log_reader(stdout, Arc::clone(&self.logs));
        spawn_xray_log_reader(stderr, Arc::clone(&self.logs));
        Ok(proc)
    }

    fn verify_started_process(proc: &mut ManagedProcess, probe_ports: &[u16]) -> Result<()> {
        let deadline = Instant::now() + Duration::from_millis(2000);
        let min_liveness_check = Instant::now() + Duration::from_millis(180);
        loop {
            if !proc.is_running() {
                return Err(anyhow!(
                    "xray sidecar exited immediately after startup (check config or loopback ports)"
                ));
            }
            if !probe_ports.is_empty() {
                let all_ready = probe_ports.iter().all(|&port| {
                    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                    TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok()
                });
                if all_ready {
                    return Ok(());
                }
            } else if Instant::now() >= min_liveness_check {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return if proc.is_running() {
                    if probe_ports.is_empty() {
                        Ok(())
                    } else {
                        Err(anyhow!(
                            "xray sidecar started but loopback bridge ports did not become ready in time"
                        ))
                    }
                } else {
                    Err(anyhow!("xray sidecar exited before opening its listeners"))
                };
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    /// Runs `xray run -test -c` first, then swaps the running sidecar atomically with
    /// TCP loopback readiness verification and rollback to the previous working config.
    pub fn apply_config(
        &mut self,
        xray_path: &Path,
        candidate_config: Value,
        probe_ports: &[u16],
    ) -> Result<PreflightReport> {
        let report = preflight_check_xray(xray_path, &candidate_config)?;
        if !report.ok {
            self.push_log(
                "ERROR",
                format!(
                    "xray: preflight blocked bad sidecar config (exit {}): {}",
                    report.exit_code,
                    redact_xray_log_text(first_line(&report.stderr))
                ),
            );
            return Ok(report);
        }

        let was_running = self.is_running();
        let prev_config = self.active_config.clone();
        let prev_ports = self.active_probe_ports.clone();

        let cfg_path = self.write_runtime_config(&candidate_config)?;

        if let Some(mut old) = self.process.take() {
            old.terminate();
        }

        let start_res = self
            .spawn_and_attach(xray_path, &cfg_path)
            .and_then(|mut proc| {
                if let Err(err) = Self::verify_started_process(&mut proc, probe_ports) {
                    proc.terminate();
                    return Err(err);
                }
                Ok(proc)
            });

        match start_res {
            Ok(proc) => {
                self.push_log(
                    "INFO",
                    format!(
                        "xray: started sidecar (pid {}, {} bridge(s))",
                        proc.pid(),
                        probe_ports.len()
                    ),
                );
                self.process = Some(proc);
                self.active_config = Some(candidate_config);
                self.active_probe_ports = probe_ports.to_vec();
                Ok(report)
            }
            Err(err) => {
                self.push_log(
                    "ERROR",
                    format!(
                        "xray: failed to start new sidecar config ({}); attempting rollback",
                        err
                    ),
                );
                if was_running {
                    if let Some(old_cfg) = prev_config {
                        if let Ok(old_path) = self.write_runtime_config(&old_cfg) {
                            if let Ok(mut restored) = self.spawn_and_attach(xray_path, &old_path) {
                                if Self::verify_started_process(&mut restored, &prev_ports).is_ok()
                                {
                                    self.push_log(
                                        "WARN",
                                        format!(
                                            "xray: rolled back to previous sidecar config (pid {})",
                                            restored.pid()
                                        ),
                                    );
                                    self.process = Some(restored);
                                    self.active_config = Some(old_cfg);
                                    self.active_probe_ports = prev_ports;
                                } else {
                                    restored.terminate();
                                }
                            }
                        }
                    }
                }
                Err(err)
            }
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut proc) = self.process.take() {
            let pid = proc.pid();
            proc.terminate();
            self.push_log("INFO", format!("xray: stopped sidecar (pid {})", pid));
        }
        self.active_config = None;
        self.active_probe_ports.clear();
    }

    fn push_log(&self, level: &str, msg: String) {
        if let Ok(mut guard) = self.logs.lock() {
            guard.push(level, msg);
        }
    }
}

fn set_owner_only_permissions(_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(_path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(_path, perms)?;
    }
    Ok(())
}

/// Supervises the active runtime `sing-box` instance with preflight-before-swap rollback.
pub struct CoreSupervisor {
    runtime_dir: PathBuf,
    process: Option<ManagedProcess>,
    active_config: Option<Value>,
    logs: Arc<Mutex<LogRing>>,
}

impl CoreSupervisor {
    pub fn new(runtime_dir: PathBuf, logs: Arc<Mutex<LogRing>>) -> Self {
        let _ = std::fs::create_dir_all(&runtime_dir);
        Self {
            runtime_dir,
            process: None,
            active_config: None,
            logs,
        }
    }

    pub fn is_running(&mut self) -> bool {
        match self.process.as_mut() {
            Some(p) => p.is_running(),
            None => false,
        }
    }

    pub fn active_config(&self) -> Option<&Value> {
        self.active_config.as_ref()
    }

    fn write_runtime_config(&self, config: &Value) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.runtime_dir)?;
        let cfg_path = self.runtime_dir.join("runtime.json");
        let tmp_path = self.runtime_dir.join("runtime.json.tmp");
        std::fs::write(&tmp_path, serde_json::to_string_pretty(config)?)?;
        std::fs::rename(&tmp_path, &cfg_path)?;
        Ok(cfg_path)
    }

    fn spawn_and_attach(&self, sing_box_path: &Path, cfg_path: &Path) -> Result<ManagedProcess> {
        let mut proc = spawn_managed_process(sing_box_path, cfg_path)?;
        let stdout = proc.child.stdout.take();
        let stderr = proc.child.stderr.take();
        // sing-box writes all normal INFO logs to stderr by default; never classify stderr as WARN.
        spawn_log_reader(stdout, Arc::clone(&self.logs));
        spawn_log_reader(stderr, Arc::clone(&self.logs));
        Ok(proc)
    }

    fn verify_started_process(proc: &mut ManagedProcess, expected_port: Option<u16>) -> Result<()> {
        let deadline = Instant::now() + Duration::from_millis(1200);
        let min_liveness_check = Instant::now() + Duration::from_millis(180);
        loop {
            if !proc.is_running() {
                return Err(anyhow!(
                    "sing-box process exited immediately after startup (check listen port conflicts or config errors)"
                ));
            }
            if let Some(port) = expected_port {
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                if TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok() {
                    return Ok(());
                }
            } else if Instant::now() >= min_liveness_check {
                return Ok(());
            }
            if Instant::now() >= deadline {
                // Process stayed alive through the readiness window.
                return if proc.is_running() {
                    Ok(())
                } else {
                    Err(anyhow!(
                        "sing-box process exited before opening its listener"
                    ))
                };
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    /// Runs `sing-box check -c` first. If preflight fails, the currently running `sing-box`
    /// process is NEVER stopped or interrupted, preserving active connections cleanly.
    /// If the spawned process exits immediately (e.g. port bind error), rolls back to the
    /// previous working config automatically.
    pub fn apply_config(
        &mut self,
        sing_box_path: &Path,
        candidate_config: Value,
    ) -> Result<PreflightReport> {
        let report = SingBox114Compiler::preflight_check(sing_box_path, &candidate_config)?;
        if !report.ok {
            self.push_log(
                "ERROR",
                format!(
                    "preflight blocked bad config (exit {}): {}",
                    report.exit_code,
                    first_line(&report.stderr)
                ),
            );
            return Ok(report);
        }

        let was_running = self.is_running();
        let prev_config = self.active_config.clone();
        let expected_port = extract_mixed_inbound_port(&candidate_config);

        // Write verified candidate atomically to runtime.json.
        let cfg_path = self.write_runtime_config(&candidate_config)?;

        // Stop previous instance only AFTER preflight passed.
        if let Some(mut old) = self.process.take() {
            old.terminate();
        }

        let start_res = self
            .spawn_and_attach(sing_box_path, &cfg_path)
            .and_then(|mut proc| {
                if let Err(err) = Self::verify_started_process(&mut proc, expected_port) {
                    proc.terminate();
                    return Err(err);
                }
                Ok(proc)
            });

        match start_res {
            Ok(proc) => {
                self.push_log(
                    "INFO",
                    format!("supervisor: started sing-box (pid {})", proc.pid()),
                );
                self.process = Some(proc);
                self.active_config = Some(candidate_config);
                Ok(report)
            }
            Err(err) => {
                self.push_log(
                    "ERROR",
                    format!("supervisor: failed to start new config ({}); attempting rollback", err),
                );
                if was_running {
                    if let Some(old_cfg) = prev_config {
                        if let Ok(old_path) = self.write_runtime_config(&old_cfg) {
                            if let Ok(mut restored) = self.spawn_and_attach(sing_box_path, &old_path)
                            {
                                let old_port = extract_mixed_inbound_port(&old_cfg);
                                if Self::verify_started_process(&mut restored, old_port).is_ok() {
                                    self.push_log(
                                        "WARN",
                                        format!(
                                            "supervisor: rolled back to previous sing-box config (pid {})",
                                            restored.pid()
                                        ),
                                    );
                                    self.process = Some(restored);
                                    self.active_config = Some(old_cfg);
                                } else {
                                    restored.terminate();
                                }
                            }
                        }
                    }
                }
                Err(err)
            }
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut proc) = self.process.take() {
            let pid = proc.pid();
            proc.terminate();
            self.push_log("INFO", format!("supervisor: stopped sing-box (pid {})", pid));
        }
    }

    pub fn require_running_pid(&mut self) -> Result<u32> {
        if let Some(p) = self.process.as_mut() {
            if p.is_running() {
                return Ok(p.pid());
            }
        }
        Err(anyhow!("sing-box core is not running"))
    }

    fn push_log(&self, level: &str, msg: String) {
        if let Ok(mut guard) = self.logs.lock() {
            guard.push(level, msg);
        }
    }
}

pub fn parse_singbox_log_line(raw: &str) -> (&'static str, String) {
    let clean = strip_ansi_codes(raw);
    let trimmed = clean.trim();

    // Format 1: "+0800 2026-11-26 00:46:45 INFO inbound/mixed[in-10808]: ..."
    let tokens: Vec<&str> = trimmed.splitn(5, ' ').collect();
    if tokens.len() == 5
        && (tokens[0].starts_with('+') || tokens[0].starts_with('-') || tokens[0] == "UTC")
        && tokens[1].contains('-')
        && tokens[2].contains(':')
    {
        if let Some(level) = normalize_log_level(tokens[3]) {
            return (level, tokens[4].trim().to_string());
        }
    }

    // Format 2: "INFO[0000] ..." or "ERROR[0012] ..."
    for (prefix, level) in [
        ("FATAL[", "ERROR"),
        ("ERROR[", "ERROR"),
        ("WARN[", "WARN"),
        ("INFO[", "INFO"),
        ("DEBUG[", "DEBUG"),
        ("TRACE[", "DEBUG"),
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            if let Some((_, msg)) = rest.split_once(']') {
                return (level, msg.trim().to_string());
            }
        }
    }

    // Fallback level detection by standalone token.
    let upper = trimmed.to_ascii_uppercase();
    let level = if upper.contains(" FATAL ") || upper.contains(" ERROR ") || upper.starts_with("FATAL") || upper.starts_with("ERROR") {
        "ERROR"
    } else if upper.contains(" WARN ") || upper.starts_with("WARN") {
        "WARN"
    } else if upper.contains(" DEBUG ") || upper.starts_with("DEBUG") {
        "DEBUG"
    } else {
        "INFO"
    };
    (level, trimmed.to_string())
}

fn normalize_log_level(tok: &str) -> Option<&'static str> {
    match tok.to_ascii_uppercase().as_str() {
        "FATAL" | "PANIC" | "ERROR" => Some("ERROR"),
        "WARN" | "WARNING" => Some("WARN"),
        "INFO" => Some("INFO"),
        "DEBUG" | "TRACE" => Some("DEBUG"),
        _ => None,
    }
}

fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn spawn_log_reader<R: std::io::Read + Send + 'static>(
    stream: Option<R>,
    logs: Arc<Mutex<LogRing>>,
) {
    let Some(reader) = stream else {
        return;
    };
    std::thread::spawn(move || {
        let buf = BufReader::new(reader);
        for line in buf.lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            let (level, message) = parse_singbox_log_line(&line);
            if message.is_empty() {
                continue;
            }
            if let Ok(mut guard) = logs.lock() {
                guard.push_core_line(level, message);
            }
        }
    });
}

pub fn parse_xray_log_line(raw: &str) -> (&'static str, String) {
    let clean = strip_ansi_codes(raw);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return ("INFO", String::new());
    }

    // Xray format: "2026/12/03 00:50:00.123456 [Info] [1234] ..."
    for (marker, level) in [
        ("[Error]", "ERROR"),
        ("[Warning]", "WARN"),
        ("[Info]", "INFO"),
        ("[Debug]", "DEBUG"),
    ] {
        if let Some(pos) = trimmed.find(marker) {
            let msg = trimmed[pos + marker.len()..].trim();
            return (level, redact_xray_log_text(msg));
        }
    }

    let upper = trimmed.to_ascii_uppercase();
    let level = if upper.contains("FAILED") || upper.contains("ERROR") || upper.contains("FATAL") {
        "ERROR"
    } else if upper.contains("WARN") {
        "WARN"
    } else if upper.contains("DEBUG") {
        "DEBUG"
    } else {
        "INFO"
    };
    (level, redact_xray_log_text(trimmed))
}

fn redact_xray_log_text(input: &str) -> String {
    let mut out = input.to_string();
    for marker in ["password=", "pass=", "Bearer ", "Authorization: "] {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let Some(rel) = out[search_from..].find(marker) else {
                break;
            };
            let val_start = search_from + rel + marker.len();
            let rest = &out[val_start..];
            let val_len = rest
                .find(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '"' || c == '}')
                .unwrap_or(rest.len());
            out.replace_range(val_start..val_start + val_len, "<redacted>");
            search_from = val_start + "<redacted>".len();
        }
    }
    out
}

fn spawn_xray_log_reader<R: std::io::Read + Send + 'static>(
    stream: Option<R>,
    logs: Arc<Mutex<LogRing>>,
) {
    let Some(reader) = stream else {
        return;
    };
    std::thread::spawn(move || {
        let buf = BufReader::new(reader);
        for line in buf.lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            let (level, message) = parse_xray_log_line(&line);
            if message.is_empty() {
                continue;
            }
            if let Ok(mut guard) = logs.lock() {
                guard.push_core_line(level, format!("xray: {}", message));
            }
        }
    });
}

fn extract_mixed_inbound_port(config: &Value) -> Option<u16> {
    let inbounds = config.get("inbounds")?.as_array()?;
    let mixed = inbounds
        .iter()
        .find(|i| i.get("tag").and_then(Value::as_str) == Some("mixed-in"))
        .or_else(|| {
            inbounds
                .iter()
                .find(|i| i.get("type").and_then(Value::as_str) == Some("mixed"))
        })?;
    let port = mixed.get("listen_port")?.as_u64()?;
    u16::try_from(port).ok().filter(|&p| p > 0)
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("unknown error")
}
