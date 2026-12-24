//! Real-binary CLI contract tests in an isolated `--profile` directory:
//! verifies `--json` envelopes, exit codes `0`/`1`/`2`, `doctor`, `status`,
//! `logs` (daily JSONL + `audit` trail), `dry_run`, `confirm` gate,
//! `mcp --print-config`, `BYPAX_PROFILE`, and redacted `debug-bundle`.

use serde_json::Value;
use std::io::Read;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn cli_json_envelopes_exit_codes_audit_logs_and_debug_bundle() {
    let dir = tempdir().expect("tempdir");
    let profile_str = dir.path().to_string_lossy().to_string();
    let secret = "super-secret-cli-contract-token-99999";

    // Seed a custom Exit IP auth secret so we can prove redaction across status, logs, and debug-bundle.
    {
        let paths =
            bypax_core::storage::DataPaths::from_root(dir.path().to_path_buf(), true).unwrap();
        let store = bypax_core::storage::Store::open(&paths.db_path).unwrap();
        let mut settings = store.load_settings().unwrap();
        settings.exit_ip_provider = "custom".to_string();
        settings.exit_ip_custom_url = Some("https://ip.example.internal/geo".to_string());
        settings.exit_ip_custom_auth = Some(format!("Bearer {secret}"));
        store.save_settings(&settings).unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_bypax-cli");
    let run = |args: &[&str]| {
        Command::new(bin)
            .args(["--json", "--profile", &profile_str])
            .args(args)
            .output()
            .expect("spawn bypax-cli")
    };

    // 1. doctor --json -> exit 0, standard envelope + checks array
    let doctor_out = run(&["doctor"]);
    assert_eq!(doctor_out.status.code(), Some(0));
    let doctor: Value = serde_json::from_slice(&doctor_out.stdout).expect("doctor json");
    assert_eq!(doctor["ok"], true);
    assert!(doctor["data"]["version"].is_string());
    assert!(doctor["data"]["healthy"].is_boolean());
    let checks = doctor["data"]["checks"].as_array().expect("checks array");
    assert!(checks.len() >= 6);
    for check in checks {
        assert!(check["id"].is_string());
        assert!(check["ok"].is_boolean());
        assert!(check["detail"].is_string());
        assert!(check["hint"].is_string());
    }
    for required_ok in [
        "profile_writable",
        "storage_sqlite",
        "config_valid",
        "logs_dir",
        "network_loopback",
        "updater_channel",
    ] {
        let item = checks
            .iter()
            .find(|c| c["id"] == required_ok)
            .unwrap_or_else(|| panic!("missing doctor check {required_ok}"));
        assert_eq!(item["ok"], true, "expected {required_ok} ok=true: {item}");
    }
    assert!(!String::from_utf8_lossy(&doctor_out.stdout).contains(secret));

    // 2. status --json -> exit 0, redacted config summary, window/tray state, lastError
    let status_out = run(&["status"]);
    assert_eq!(status_out.status.code(), Some(0));
    let status: Value = serde_json::from_slice(&status_out.stdout).expect("status json");
    assert_eq!(status["ok"], true);
    assert_eq!(status["data"]["isolatedProfile"], true);
    assert!(status["data"]["configSummary"].is_object());
    assert_eq!(status["data"]["configSummary"]["customExitIpAuthConfigured"], true);
    assert!(status["data"]["windowState"].is_object());
    assert!(status["data"]["trayState"].is_object());
    assert!(status["data"].get("lastError").is_some());
    assert!(!String::from_utf8_lossy(&status_out.stdout).contains(secret));

    // 3. Domain error -> exit 1 + {ok:false, error:{code,message,hint}} on stdout
    let bad_mode = run(&["ctl", "mode", "invalid-mode"]);
    assert_eq!(bad_mode.status.code(), Some(1));
    let bad_json: Value = serde_json::from_slice(&bad_mode.stdout).expect("error envelope json");
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["error"]["code"], "INVALID_ARGUMENT");
    assert!(bad_json["error"]["message"].is_string());
    assert!(bad_json["error"]["hint"].is_string());

    // 4. Usage error -> exit 2 from clap
    let bad_usage = Command::new(bin)
        .args(["--profile", &profile_str, "--nonexistent-flag"])
        .output()
        .expect("spawn usage err");
    assert_eq!(bad_usage.status.code(), Some(2));

    // 5. dry_run preview must not mutate storage
    let dry_mode = run(&["ctl", "mode", "global", "--dry-run"]);
    assert_eq!(dry_mode.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry_mode.stdout).expect("dry json");
    assert_eq!(dry_json["ok"], true);
    assert_eq!(dry_json["data"]["dry_run"], true);
    let after_dry = run(&["status"]);
    let after_dry_json: Value = serde_json::from_slice(&after_dry.stdout).unwrap();
    assert_eq!(after_dry_json["data"]["routeMode"], "rule");

    // 6. Real mutation writes audit event to daily JSONL log readable via `logs --lines N --json`
    let set_global = run(&["ctl", "mode", "global"]);
    assert_eq!(set_global.status.code(), Some(0));
    let logs_out = run(&["logs", "--lines", "30"]);
    assert_eq!(logs_out.status.code(), Some(0));
    let logs_json: Value = serde_json::from_slice(&logs_out.stdout).expect("logs json");
    assert_eq!(logs_json["ok"], true);
    let lines = logs_json["data"]["lines"].as_array().expect("lines array");
    let has_audit = lines.iter().any(|line| {
        line["target"] == "audit"
            && line["fields"]["source"] == "cli"
            && line["fields"]["action"] == "set_mode"
    });
    assert!(has_audit, "expected cli audit event in JSONL logs: {logs_json}");

    // 7. Destructive app delete-rule requires --confirm
    let upsert_out = run(&[
        "ctl",
        "app",
        "upsert-rule",
        "--name",
        "TempApp",
        "--process",
        "temp.exe",
        "--target",
        "main",
    ]);
    assert_eq!(upsert_out.status.code(), Some(0));

    let del_no_confirm = run(&["ctl", "app", "delete-rule", "TempApp"]);
    assert_eq!(del_no_confirm.status.code(), Some(1));
    let del_err: Value = serde_json::from_slice(&del_no_confirm.stdout).unwrap();
    assert_eq!(del_err["ok"], false);
    assert_eq!(del_err["error"]["code"], "CONFIRMATION_REQUIRED");

    let del_dry = run(&["ctl", "app", "delete-rule", "TempApp", "--dry-run"]);
    assert_eq!(del_dry.status.code(), Some(0));
    let del_dry_json: Value = serde_json::from_slice(&del_dry.stdout).unwrap();
    assert_eq!(del_dry_json["data"]["dry_run"], true);

    let del_ok = run(&["ctl", "app", "delete-rule", "TempApp", "--confirm"]);
    assert_eq!(del_ok.status.code(), Some(0));

    // 8. mcp --print-config outputs ready-to-paste mcpServers JSON
    let print_cfg = Command::new(bin)
        .args(["mcp", "--print-config"])
        .output()
        .expect("mcp print-config");
    assert_eq!(print_cfg.status.code(), Some(0));
    let cfg_json: Value = serde_json::from_slice(&print_cfg.stdout).expect("mcp config json");
    assert!(cfg_json["mcpServers"]["bypax"]["command"].is_string());
    assert_eq!(cfg_json["mcpServers"]["bypax"]["args"], serde_json::json!(["mcp"]));

    // 9. debug-bundle creates a redacted ZIP with manifest, doctor, status, settings, and JSONL logs
    let bundle_path = dir.path().join("out").join("bypax-debug.zip");
    let bundle_out = run(&["debug-bundle", "--out", &bundle_path.to_string_lossy()]);
    assert_eq!(bundle_out.status.code(), Some(0));
    let bundle_json: Value = serde_json::from_slice(&bundle_out.stdout).expect("bundle json");
    assert_eq!(bundle_json["ok"], true);
    assert!(bundle_path.is_file());

    let f = std::fs::File::open(&bundle_path).expect("open zip");
    let mut archive = zip::ZipArchive::new(f).expect("valid zip");
    let mut names = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).expect("zip entry");
        let name = entry.name().to_string();
        let mut body = String::new();
        entry.read_to_string(&mut body).expect("utf8 entry");
        assert!(
            !body.contains(secret),
            "debug bundle entry {name} leaked secret"
        );
        names.push(name);
    }
    for expected in [
        "manifest.json",
        "doctor.json",
        "status.json",
        "settings-redacted.json",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "missing {expected} in bundle: {names:?}"
        );
    }
    assert!(
        names.iter().any(|n| n.starts_with("logs/app.jsonl")),
        "missing daily JSONL log in bundle: {names:?}"
    );

    // 10. BYPAX_PROFILE env var works without passing --profile
    let env_status = Command::new(bin)
        .env("BYPAX_PROFILE", &profile_str)
        .args(["--json", "status"])
        .output()
        .expect("BYPAX_PROFILE status");
    assert_eq!(env_status.status.code(), Some(0));
    let env_json: Value = serde_json::from_slice(&env_status.stdout).unwrap();
    assert_eq!(env_json["ok"], true);
    assert_eq!(env_json["data"]["isolatedProfile"], true);
}
