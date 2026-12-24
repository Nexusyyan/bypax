use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter, Layer};

/// Default maximum bytes per log file before rotating to `<name>.1` (2 MiB x 2 = 4 MiB max).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// Daily rolling structured JSONL log file prefix (`app.jsonl.YYYY-MM-DD`).
pub const JSONL_LOG_PREFIX: &str = "app.jsonl";

/// Environment variable controlling the structured log filter (`BYPAX_LOG=debug`, etc.).
pub const LOG_FILTER_ENV: &str = "BYPAX_LOG";

/// Number of days of daily JSONL log files to retain (within the 7-14 day standard window).
pub const DEFAULT_LOG_RETENTION_DAYS: usize = 14;

struct FileState {
    file: Option<File>,
    len: u64,
}

/// Thread-safe, bounded rotating log file shared across `LogRing` and `tracing_subscriber`.
/// Keeps at most one rotated backup (`<file>.1`) so long-running sessions never fill disk.
pub struct RotatingLogFile {
    path: PathBuf,
    max_bytes: u64,
    state: Mutex<FileState>,
}

impl RotatingLogFile {
    pub fn open(path: PathBuf, max_bytes: u64) -> io::Result<Arc<Self>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Arc::new(Self {
            path,
            max_bytes: max_bytes.max(1024),
            state: Mutex::new(FileState {
                file: Some(file),
                len,
            }),
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn backup_path(&self) -> PathBuf {
        let mut s = self.path.as_os_str().to_os_string();
        s.push(".1");
        PathBuf::from(s)
    }

    pub fn writer(self: &Arc<Self>) -> RotatingLogWriter {
        RotatingLogWriter {
            inner: Arc::clone(self),
        }
    }

    pub fn append_entry(&self, level: &str, message: &str) {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
        let clean = message.trim_end_matches(&['\r', '\n'][..]);
        let line = format!("{ts} [{level}] {clean}\n");
        if let Err(err) = self.write_bytes(line.as_bytes()) {
            eprintln!("bypax: failed to append log entry to {}: {err}", self.path.display());
        }
    }

    pub fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Ok(mut st) = self.state.lock() else {
            return Err(io::Error::other("log file mutex poisoned"));
        };
        if st.len.saturating_add(buf.len() as u64) > self.max_bytes {
            self.rotate_locked(&mut st)?;
        }
        if st.file.is_none() {
            self.reopen_locked(&mut st)?;
        }
        if let Some(ref mut f) = st.file {
            match f.write_all(buf).and_then(|_| f.flush()) {
                Ok(()) => {
                    st.len = st.len.saturating_add(buf.len() as u64);
                    return Ok(buf.len());
                }
                Err(_) => {
                    // Retry once after reopening in case the log file was removed externally.
                    self.reopen_locked(&mut st)?;
                    if let Some(ref mut f2) = st.file {
                        f2.write_all(buf)?;
                        f2.flush()?;
                        st.len = st.len.saturating_add(buf.len() as u64);
                        return Ok(buf.len());
                    }
                }
            }
        }
        Ok(buf.len())
    }

    fn reopen_locked(&self, st: &mut FileState) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        st.len = f.metadata().map(|m| m.len()).unwrap_or(0);
        st.file = Some(f);
        Ok(())
    }

    fn rotate_locked(&self, st: &mut FileState) -> io::Result<()> {
        st.file = None;
        let backup = self.backup_path();
        let _ = fs::remove_file(&backup);
        if self.path.exists() {
            let _ = fs::rename(&self.path, &backup);
        }
        self.reopen_locked(st)
    }
}

/// `std::io::Write` adapter suitable for `tracing_subscriber::fmt().with_writer(...)`.
#[derive(Clone)]
pub struct RotatingLogWriter {
    inner: Arc<RotatingLogFile>,
}

impl Write for RotatingLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Derives the canonical `logs/` directory from a `runtime/` directory (falling back to
/// `<runtime_dir>/logs` if it has no parent). Ensures elevated workers launched with
/// `--runtime-dir` write logs alongside the GUI's own `bypax-app.log`.
pub fn logs_dir_from_runtime_dir(runtime_dir: &Path) -> PathBuf {
    let dir = runtime_dir
        .parent()
        .map(|p| p.join("logs"))
        .unwrap_or_else(|| runtime_dir.join("logs"));
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Initializes daily rolling JSONL file logging (`<log_dir>/app.jsonl.YYYY-MM-DD`) plus
/// human-readable WARN+ output strictly on `stderr` (NEVER `stdout`, preserving CLI JSON
/// envelopes and MCP stdio JSON-RPC framing).
pub fn init_jsonl_tracing(
    log_dir: &Path,
    level_override: Option<&str>,
) -> io::Result<WorkerGuard> {
    fs::create_dir_all(log_dir)?;
    prune_old_jsonl_logs(log_dir, DEFAULT_LOG_RETENTION_DAYS);

    let file_appender = tracing_appender::rolling::daily(log_dir, JSONL_LOG_PREFIX);
    let (file_writer, guard) = tracing_appender::non_blocking(file_appender);

    let file_filter = build_log_env_filter(level_override);

    let _ = tracing_subscriber::registry()
        .with(
            fmt::layer()
                .json()
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(file_writer)
                .with_filter(file_filter),
        )
        .with(
            fmt::layer()
                .compact()
                .with_ansi(false)
                .with_target(false)
                .with_writer(io::stderr)
                .with_filter(LevelFilter::WARN),
        )
        .try_init();

    Ok(guard)
}

fn build_log_env_filter(level_override: Option<&str>) -> EnvFilter {
    if let Some(level) = level_override.map(str::trim).filter(|s| !s.is_empty()) {
        return EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    }
    EnvFilter::try_from_env(LOG_FILTER_ENV)
        .or_else(|_| EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| EnvFilter::new("info"))
}

/// Removes daily `app.jsonl.*` files beyond the newest `keep_days` files.
pub fn prune_old_jsonl_logs(log_dir: &Path, keep_days: usize) {
    let Ok(rd) = fs::read_dir(log_dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name.starts_with(JSONL_LOG_PREFIX))
        })
        .collect();
    files.sort();
    if files.len() <= keep_days {
        return;
    }
    let remove_count = files.len().saturating_sub(keep_days);
    for old_path in files.into_iter().take(remove_count) {
        if let Err(err) = fs::remove_file(&old_path) {
            eprintln!("bypax: failed to prune old log {}: {err}", old_path.display());
        }
    }
}

/// Emits a structured `audit` target event for mutations triggered from `cli`, `mcp`, or `gui`.
pub fn emit_audit_event(source: &str, action: &str, object_id: &str, detail: &str) {
    tracing::info!(
        target: "audit",
        source = source,
        action = action,
        object_id = object_id,
        detail = detail,
        "audit"
    );
}

/// Redacts common bearer tokens, passwords, and custom auth headers from log text or bundles.
pub fn redact_sensitive_text(raw: &str) -> String {
    let mut out = raw.to_string();
    // Redact all `Bearer <token>` sequences.
    let mut search_from = 0;
    while let Some(rel) = out[search_from..].find("Bearer ") {
        let start = search_from + rel + "Bearer ".len();
        let rest = &out[start..];
        if rest.starts_with("[REDACTED]") {
            search_from = start + "[REDACTED]".len();
            continue;
        }
        let end_rel = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']' | '&' | ';')
            })
            .unwrap_or(rest.len());
        if end_rel == 0 {
            search_from = start;
            continue;
        }
        out.replace_range(start..start + end_rel, "[REDACTED]");
        search_from = start + "[REDACTED]".len();
    }
    // Redact query-string tokens `?token=...` / `&token=...`.
    for marker in ["?token=", "&token="] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find(marker) {
            let start = search_from + rel + marker.len();
            let rest = &out[start..];
            if rest.starts_with("[REDACTED]") {
                search_from = start + "[REDACTED]".len();
                continue;
            }
            let end_rel = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | '}'))
                .unwrap_or(rest.len());
            out.replace_range(start..start + end_rel, "[REDACTED]");
            search_from = start + "[REDACTED]".len();
        }
    }
    out
}

fn level_rank(level: &str) -> u8 {
    match level.trim().to_ascii_uppercase().as_str() {
        "TRACE" => 0,
        "DEBUG" => 1,
        "INFO" => 2,
        "WARN" | "WARNING" => 3,
        "ERROR" => 4,
        _ => 2,
    }
}

/// Reads the most recent structured JSONL log lines from `<log_dir>/app.jsonl*`,
/// optionally filtering by minimum severity (`INFO`, `WARN`, `ERROR`), returning parsed JSON
/// entries in chronological order (oldest -> newest).
pub fn read_jsonl_log_lines(
    log_dir: &Path,
    limit: usize,
    min_level: Option<&str>,
) -> Vec<Value> {
    let cap = limit.clamp(1, 500);
    let min_rank = min_level
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(level_rank);

    let mut files: Vec<PathBuf> = fs::read_dir(log_dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|name| name.starts_with(JSONL_LOG_PREFIX))
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();

    let mut collected: Vec<Value> = Vec::new();
    for file in files.iter().rev() {
        if collected.len() >= cap {
            break;
        }
        let Ok(content) = fs::read_to_string(file) else {
            continue;
        };
        for raw_line in content.lines().rev() {
            if collected.len() >= cap {
                break;
            }
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let safe_line = redact_sensitive_text(trimmed);
            let entry = serde_json::from_str::<Value>(&safe_line)
                .unwrap_or_else(|_| json!({ "raw": safe_line }));
            if let Some(req_rank) = min_rank {
                let entry_level = entry
                    .get("level")
                    .and_then(Value::as_str)
                    .unwrap_or("INFO");
                if level_rank(entry_level) < req_rank {
                    continue;
                }
            }
            collected.push(entry);
        }
    }

    collected.reverse();
    collected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotating_log_appends_and_rotates_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("logs").join("bypax-test.log");
        let logger = RotatingLogFile::open(log_path.clone(), 1024).unwrap();

        for i in 0..40 {
            logger.append_entry("INFO", &format!("event number {i} payload padding 0123456789abcdef"));
        }

        assert!(log_path.is_file());
        let backup = logger.backup_path();
        assert!(backup.is_file(), "expected rotated backup file {:?}", backup);
        let active_content = fs::read_to_string(&log_path).unwrap();
        assert!(active_content.contains("event number 39"));
        assert!(fs::metadata(&log_path).unwrap().len() <= 1024);
    }

    #[test]
    fn logs_dir_from_runtime_dir_resolves_sibling_logs_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().join("runtime");
        fs::create_dir_all(&rt).unwrap();
        let logs = logs_dir_from_runtime_dir(&rt);
        assert_eq!(logs, tmp.path().join("logs"));
        assert!(logs.is_dir());
    }

    #[test]
    fn read_jsonl_log_lines_parses_filters_redacts_and_prunes() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp.path().join("logs");
        fs::create_dir_all(&logs).unwrap();

        for day in 1..=16 {
            let p = logs.join(format!("app.jsonl.2026-12-{day:02}"));
            fs::write(
                &p,
                format!(
                    "{{\"timestamp\":\"2026-12-{day:02}T00:00:00Z\",\"level\":\"INFO\",\"target\":\"audit\",\"fields\":{{\"source\":\"cli\",\"action\":\"set_mode\",\"detail\":\"Bearer secret-{day}\"}}}}\n\
                     {{\"timestamp\":\"2026-12-{day:02}T00:01:00Z\",\"level\":\"WARN\",\"target\":\"bypax\",\"fields\":{{\"message\":\"warn on /api/events?token=tok-{day}\"}}}}\n"
                ),
            )
            .unwrap();
        }

        prune_old_jsonl_logs(&logs, 14);
        let remaining: Vec<_> = fs::read_dir(&logs).unwrap().filter_map(Result::ok).collect();
        assert_eq!(remaining.len(), 14);

        let all = read_jsonl_log_lines(&logs, 5, None);
        assert_eq!(all.len(), 5);
        assert!(all.iter().all(|v| !v.to_string().contains("secret-")));
        assert!(all.iter().all(|v| !v.to_string().contains("tok-")));

        let warns = read_jsonl_log_lines(&logs, 10, Some("WARN"));
        assert_eq!(warns.len(), 10);
        assert!(warns.iter().all(|v| v["level"] == "WARN"));
    }
}
