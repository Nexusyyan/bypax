---
name: bypax-agent
description: Operate and automate Bypax cross-platform proxy routing, per-application capture rules, node/policy-group selection, DNS configuration, latency tests, live traffic monitoring, and diagnostics via the built-in official rmcp 3.x 25-tool Stdio MCP Server (`bypax-cli mcp`) or structured JSON CLI (`bypax-cli --json`).
---

# Bypax Agent Automation Skill

Use this skill when the user asks you to inspect or control Bypax, switch proxy modes or exit nodes, run latency tests, configure per-application proxy rules (Windows WinDivert Zero-TUN or macOS launchd + utun path routing), dry-run routing or app rules, inspect live connections/logs, or diagnose service and driver issues.

## 1. Quick Setup (Antigravity / Claude Code / Cursor)

### Stdio MCP Server (Preferred)

Register `bypax-cli` as a local Stdio MCP server powered by official `rmcp` 3.x (`serverInfo.name: "bypax-mcp"`, 25 tools with annotations, `instructions`, `dry_run` preview, and `confirm: true` destructive gating). Daily JSONL logs go to `<profile>/logs/app.jsonl.YYYY-MM-DD` and human WARN+ logs go strictly to `stderr` so `stdout` carries only valid JSON-RPC frames.

Print a ready-to-paste client snippet with:

```bash
bypax-cli mcp --print-config
```

Windows example (`mcp_config.json` / `.mcp.json`):

```json
{
  "mcpServers": {
    "bypax": {
      "command": "C:\\path\\to\\bypax\\bypax-cli.exe",
      "args": ["mcp"]
    }
  }
}
```

macOS / Linux example:

```json
{
  "mcpServers": {
    "bypax": {
      "command": "/Applications/Bypax.app/Contents/MacOS/bypax-cli",
      "args": ["mcp"]
    }
  }
}
```

Claude Code CLI: `claude mcp add bypax -- /Applications/Bypax.app/Contents/MacOS/bypax-cli mcp`

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.bypax]
command = "/Applications/Bypax.app/Contents/MacOS/bypax-cli"
args = ["mcp"]
```

Tip: Open **Settings -> AI Agent Integration** inside Bypax to copy a ready-to-paste snippet with the exact detected executable path.

### Structured JSON CLI (Zero-Setup Terminal Fallback)

Every control capability is also exposed via `bypax-cli --json` (emitting `{"ok":true,"data":...}` or `{"ok":false,"error":{"code","message","hint"}}`, exit `0`/`1`/`2`; always pass `--profile <DIR>` or `BYPAX_PROFILE` for isolated tests):

```bash
bypax-cli status --json
bypax-cli doctor --json
bypax-cli logs --lines 50 --json
bypax-cli debug-bundle --out bypax-debug.zip --json
bypax-cli ctl --json core start --dry-run
bypax-cli ctl --json mode rule
bypax-cli ctl --json node list
bypax-cli ctl --json node select <node_id>
bypax-cli ctl --json node test --kind real
bypax-cli ctl --json group probe <group_id>
bypax-cli ctl --json dns get
bypax-cli ctl --json dns set --detour direct --remote-dns https://1.1.1.1/dns-query --dry-run
bypax-cli ctl --json sub refresh [--id <subscription_id>]
bypax-cli ctl --json app list-rules
bypax-cli ctl --json app delete-rule <id_or_name> --confirm
bypax-cli ctl --json app test --process Cursor.exe --host api.openai.com --port 443
bypax-cli ctl --json route test --target https://github.com
bypax-cli ctl --json connections --source app_proxy
bypax-cli ctl schema
bypax-cli ps --filter code --json
bypax-cli service status --json
bypax-cli service cleanup
```

## 2. Live Mode vs. Automatic Offline Fallback

- **Live Mode (GUI open)**: `bypax-cli` connects to the non-elevated Bypax GUI over Plane 2 Control IPC (`\\.\pipe\bypax-ctl-v1` on Windows, `<runtime_dir>/bypax-ctl.sock` with mode `0600` on macOS/Linux). Node switches are 0ms hot-switches, and every mutation emits `bypax-state-sync` so the desktop UI refreshes immediately. Enabling System Proxy requires at least one configured node (otherwise returns `NO_NODES_CONFIGURED`).
- **Offline Fallback (GUI closed)**: If Plane 2 is unavailable, `bypax-cli` automatically falls back to SQLite WAL (`bypax.db` with `busy_timeout = 5000`) for persistent settings, nodes, and rules. **No-GUI, No-Active-Proxy boundary**: offline mode can inspect state, edit nodes/rules, and run stop/disable/cleanup operations, but enabling active core, OS system proxy, App Proxy, or TUN returns `GUI_NOT_RUNNING` until Bypax GUI is open.

## 3. Complete 25-Tool MCP Catalog

### Standard AI-First Diagnostics (3 tools)

| Tool | Purpose |
| :--- | :--- |
| `doctor` | Read-only environment self-diagnostics returning `{healthy, version, checks: [{id, ok, detail, hint}], ...}`. |
| `status` | Read-only runtime snapshot including redacted `configSummary`, `windowState`, `trayState`, `lastError`, and counts. |
| `tail_logs` | Reads the most recent structured daily JSONL log lines (`lines`, optional `min_level`), including `audit` events. |

### Core & Nodes (9 tools)

| Tool | Purpose |
| :--- | :--- |
| `bypax_status` | Returns runtime mode (`live` / `offline`), primary core status, optional Xray sidecar telemetry (`xraySidecarInstalled`, `xraySidecarVersion`, `xraySidecarRunning`), route mode, takeover state (system proxy / app proxy / TUN), privileged service status, and counts. Sensitive local-only credentials such as custom Exit IP auth headers are strictly redacted. |
| `bypax_toggle_core` | Starts or stops the proxy core (and optional Xray sidecar if required by active nodes/chains) with dual preflight validation (`action: "start" \| "stop"`). |
| `bypax_set_mode` | Switches routing mode (`mode: "rule" \| "global" \| "direct"`). |
| `bypax_toggle_system_proxy` | Enables or disables the OS system proxy via NetGuard (`enabled: boolean`); auto-starts core if stopped. |
| `bypax_toggle_tun` | Enables or disables Global TUN capture (`enabled: boolean`); mutually exclusive with App Proxy and automatically disarms redundant System Proxy to avoid double-proxy confusion. |
| `bypax_list_nodes` | Lists proxy nodes (including `exitIp` and XHTTP/ECH transport metadata) with optional `group`, `region`, and `query` filters. |
| `bypax_select_node` | Selects the active main exit node, `chain:<id>`, or `group:<id>` (`node_id`), hot-switching in 0ms when live (returns `XRAY_NOT_INSTALLED` if an Xray target is selected while running without the optional Xray plugin). |
| `bypax_test_latency` | Runs batch real-delay latency tests (`kind: "real"`, optional `node_ids`) across native nodes, Xray nodes, and mixed detours, plus integrated post-RTT Exit IP detection when enabled in Settings; failed/timed-out probes persist `-1ms`. |
| `bypax_refresh_subscriptions` | Refreshes one subscription (`subscription_id`) or all subscriptions and reloads if running. |

### Routing & Monitor (5 tools)

| Tool | Purpose |
| :--- | :--- |
| `bypax_list_route_rules` | Lists configured routing rules in priority order. |
| `bypax_test_route` | Dry-runs domain/IP routing evaluation (`target`, optional `process_name`) and explains matched rule + DNS server. |
| `bypax_list_connections` | Lists live active connections with attributed ancestor/process names, source (`sys_proxy` / `app_proxy` / `tun` / `dedicated_port`), and optional `query` (or `process`) and `source` filters. |
| `bypax_get_logs` | Retrieves recent diagnostic log entries (`min_level: "INFO" \| "WARN" \| "ERROR"`, `limit`). |
| `bypax_doctor` | Runs full environment diagnostics: primary core binary, optional Xray sidecar (`xraySidecarInstalled`, `xraySidecarVersion`, `xraySidecarRunning`), database/WAL, Plane 1 service, WinDivert driver (Windows) or launchd daemon (macOS), and NetGuard state. |

### App Proxy (6 tools)

| Tool | Purpose |
| :--- | :--- |
| `bypax_app_toggle` | Enables or disables per-application capture (`enabled: boolean`); atomically pauses Global TUN if active. |
| `bypax_app_list_rules` | Lists per-application capture rules in priority order. |
| `bypax_app_upsert_rule` | Creates or updates a per-application rule (process names, path prefixes/substrings, macOS `.app` bundle paths, `include_children`, L7 domain overrides, CIDRs, ports, protocols, outbound `target`). |
| `bypax_app_delete_rule` | Permanently deletes a per-application rule by `id` or exact `name`. Requires `confirm: true` unless `dry_run: true`. |
| `bypax_app_test_rule` | Runs the 3-step dry-run trace (L4 process/tree match -> L7 SNI/Host override -> final exit target). |
| `bypax_list_processes` | Lists running OS processes with PID, PPID, executable path, and currently matched app rule (`filter`). |

### DNS Configuration (2 tools)

| Tool | Purpose |
| :--- | :--- |
| `bypax_get_dns_config` | Reads current local/remote/bootstrap DNS servers, remote DNS outbound detour, IP strategy, FakeIP settings, static hosts, and custom DNS rules. |
| `bypax_update_dns_config` | Updates one or more DNS configuration fields (including `dns_remote_detour` to `direct`, `main`, `group:<id>`, `chain:<id>`, or a node ID, plus `dns_remote_server`, `dns_local_server`, `dns_bootstrap_server`, `dns_strategy`, or `dns_fake_ip`), with `dry_run` preview support. |

## 4. Per-App Rule Recipes

### Valid Outbound Targets (`target`)

- `follow` (recommended): Follow Bypax routing rules (direct for local/CN, proxy for global).
- `main`: Always route through the active main exit node.
- `auto:<region>`: Auto-select lowest latency node in a region (e.g. `auto:US`, `auto:JP`, `auto:SG`).
- `node:<id>`: Pin to a specific node ID from `bypax_list_nodes`.
- `chain:<id>`: Route through a saved multi-hop proxy chain.
- `direct`: Bypass proxy locally (zero proxy core hop on Windows).
- `reject`: Block matching traffic immediately.

### Recipe A: Proxy an AI IDE Process Tree While Keeping Intranet Direct

1. Discover exact process names and paths:
   - Call `bypax_list_processes` with `filter: "cursor"` (or `"antigravity"`, `"code"`).
2. Create or update the app rule with process-tree inheritance:
   - Call `bypax_app_upsert_rule`:
     ```json
     {
       "name": "Cursor IDE",
       "enabled": true,
       "process_names": ["Cursor.exe"],
       "path_contains": ["\\Programs\\cursor\\"],
       "mac_bundle_paths": ["/Applications/Cursor.app"],
       "include_children": true,
       "target": "main"
     }
     ```
3. Add an L7 domain bypass override if corporate domains must stay direct:
   - Either add `domains: [{"pattern": "*.corp.internal", "action": "direct"}]` on the Cursor rule, or add a higher-priority rule (lower `priority`) with `target: "direct"`.
4. Always dry-run verify both cases before enabling:
   - Call `bypax_app_test_rule` with `process_name: "Cursor.exe"`, `host: "api.openai.com"`, `dst_port: 443` (expect `main`).
   - Call `bypax_app_test_rule` with `process_name: "Cursor.exe"`, `host: "git.corp.internal"`, `dst_port: 443` (expect `direct`).
5. Enable App Proxy capture:
   - Call `bypax_app_toggle` with `enabled: true`.

### Recipe B: Pin a Single App to a Regional Exit

1. Verify region nodes exist via `bypax_list_nodes` (`region: "JP"`).
2. Upsert rule with `target: "auto:JP"` and verify via `bypax_app_test_rule`.

### Recipe C: Switch Between App Proxy and Global TUN Safely

- App Proxy (`bypax_app_toggle`) and Global TUN (`bypax_toggle_tun`) are mutually exclusive.
- Enabling one atomically pauses the other while preserving all saved app rules.
- System Proxy (`bypax_toggle_system_proxy`) can run alongside App Proxy, while enabling Global TUN automatically disarms redundant System Proxy to prevent double-proxy confusion.

## 5. Troubleshooting SOP

1. **Always start with `bypax_doctor` and `bypax_status`**:
   - Confirm `controlMode` (`live` vs `offline`), primary core and optional Xray sidecar status (`xraySidecarInstalled`, `xraySidecarVersion`, `xraySidecarRunning`), and privileged service readiness.
2. **Windows WinDivert blocked by Memory Integrity (HVCI)**:
   - If `bypax_doctor` reports `WinDivert64.sys` blocked by Windows Security / HVCI, inform the user and offer the immediate fallback: switch to Global TUN via `bypax_toggle_tun(enabled: true)`.
3. **Missing WinDivert files (`-nodriver` package)**:
   - Instruct the user to run `.\scripts\fetch-windivert.ps1` or place verified `WinDivert.dll` and `WinDivert64.sys` into `runtime/windivert/`.
4. **Missing optional Xray Outbound Plugin (`XRAY_NOT_INSTALLED`)**:
   - When selecting or testing `VLESS + XHTTP / SplitHTTP`, dynamic `ECH`, post-quantum VLESS encryption, or mixed-core chains returns `XRAY_NOT_INSTALLED`, check `xraySidecarInstalled` via `bypax_status` and instruct the user to install the official verified plugin in **Core -> Xray Outbound Plugin** (or switch to a native node via `bypax_select_node`).
5. **Unexpected routing or bypassed child processes**:
   - Inspect live attribution via `bypax_list_connections` (filter by `process`) and recent warnings via `bypax_get_logs(min_level: "WARN")`.
   - Run `bypax_app_test_rule` and `bypax_test_route` to detect higher-priority rule shadowing.
   - On macOS, child processes spawned outside `.app` bundles (such as `/opt/homebrew/bin/node`) can be included by adding their path prefix to `path_prefixes` or `process_names`.
6. **Service & legacy driver cleanup from terminal**:
   - On Windows, Bypax uses a GUI-bound ephemeral UAC helper (`bypax-service.exe worker-run`, `elevated_worker`, strictly bound to the GUI PID via Win32 `WaitForSingleObject` for 0ms teardown on exit/crash) with zero Windows SCM background service. Run `bypax-cli service cleanup` (or `bypax-cli doctor`) to detect and remove any legacy background services or stale WinDivert locks.
   - On macOS, use `bypax-cli service status`, `bypax-cli service install`, `bypax-cli service start`, `bypax-cli service stop`, or `bypax-cli service uninstall`.
