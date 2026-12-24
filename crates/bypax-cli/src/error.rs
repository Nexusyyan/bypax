//! Machine-readable error envelope and audit source shared by CLI (`--json`) and MCP.

use serde::Serialize;
use serde_json::{json, Value};

/// Stable structured error payload emitted under `{"ok":false,"error":{...}}`.
#[derive(Debug, Clone, Serialize)]
pub struct AppError {
    pub code: &'static str,
    pub message: String,
    /// Concrete next step an agent or human should take to recover.
    pub hint: String,
}

impl AppError {
    pub fn new(
        code: &'static str,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            hint: hint.into(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({ "ok": false, "error": self })
    }

    pub fn from_anyhow(err: anyhow::Error) -> Self {
        let msg = bypax_core::logging::redact_sensitive_text(&err.to_string());
        let lower = msg.to_ascii_lowercase();

        if msg.contains("GUI_NOT_RUNNING") {
            return Self::new(
                "GUI_NOT_RUNNING",
                msg,
                "Launch Bypax GUI first, or inspect offline state with 'bypax-cli status --json'.",
            );
        }
        if msg.contains("NO_NODES_CONFIGURED") {
            return Self::new(
                "NO_NODES_CONFIGURED",
                msg,
                "Import at least one proxy node via 'bypax-cli ctl node import --file <path>' or Bypax GUI.",
            );
        }
        if msg.contains("CORE_NOT_INSTALLED") {
            return Self::new(
                "CORE_NOT_INSTALLED",
                msg,
                "Install official sing-box via Bypax GUI (Core view) or run 'bypax-cli doctor --json'.",
            );
        }
        if msg.contains("XRAY_NOT_INSTALLED") {
            return Self::new(
                "XRAY_NOT_INSTALLED",
                msg,
                "Install the optional Xray Outbound Plugin in Bypax GUI (Core view) or select a native node.",
            );
        }
        if msg.contains("CONFIRMATION_REQUIRED") {
            return Self::new(
                "CONFIRMATION_REQUIRED",
                msg,
                "Pass confirm=true (MCP) or --confirm (CLI) to execute this destructive action.",
            );
        }
        if lower.contains("not found") {
            return Self::new(
                "NOT_FOUND",
                msg,
                "List existing items first (for example 'bypax-cli ctl --json node list' or 'bypax-cli ctl --json app list-rules').",
            );
        }
        if lower.contains("invalid ")
            || lower.contains("cannot be empty")
            || lower.contains("missing required")
            || lower.contains("expected ")
        {
            return Self::new(
                "INVALID_ARGUMENT",
                msg,
                "Verify arguments with '--help' or call 'bypax-cli ctl schema'.",
            );
        }
        if lower.contains("live daemon connection required")
            || lower.contains("router gateway commands require")
        {
            return Self::new(
                "REMOTE_REQUIRED",
                msg,
                "Start bypax-routerd or pass --remote <URL> --token <TOKEN>.",
            );
        }
        if lower.contains("permission denied") || lower.contains("access is denied") {
            return Self::new(
                "PERMISSION_DENIED",
                msg,
                "Run 'bypax-cli doctor --json' to inspect profile permissions and helper status.",
            );
        }
        if lower.contains("sqlite") || lower.contains("database") {
            return Self::new(
                "STORAGE_ERROR",
                msg,
                "Run 'bypax-cli doctor --json' to inspect SQLite WAL storage health.",
            );
        }
        Self::new(
            "INTERNAL_ERROR",
            msg,
            "Run 'bypax-cli doctor --json' and collect 'bypax-cli debug-bundle --out bypax-debug.zip'.",
        )
    }
}

pub type AppResult = Result<Value, AppError>;

/// Which surface triggered a mutation (recorded in `audit` target JSONL events).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditSource {
    Cli,
    Mcp,
}

impl AuditSource {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditSource::Cli => "cli",
            AuditSource::Mcp => "mcp",
        }
    }
}
