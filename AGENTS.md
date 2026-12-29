# Bypax -- Repository Agent Guide

Cross-platform app routing and proxy workbench built with Rust, Tauri v2, and React for the native `sing-box` v1.14+ schema.

## Stack & Workspace Layout

- **Stack**: Rust + Tauri v2 + React 19 + TypeScript + Tailwind CSS v4 + `pnpm` (single root Cargo Workspace)
- **Key paths**:
  - `crates/bypax-core/` -- Core domain models, URI/Base64/JSON/YAML parsers, `sing-box` v1.14+ reachability tree-shaking compiler (Windows `app-proxy-in` loopback mux + macOS `utun` `.app` path routing), Clash API control client, isolated batch latency tester, NetGuard proxy/DNS snapshot manager, SQLite WAL storage (`bypax.db` + `app_proxy_rules`), `.srs` rule cache, core downloader, process supervisor, and multi-binary self-updater (`updater.rs`)
  - `crates/bypax-appproxy/` -- Cross-platform per-app routing engine: process-tree tracker (Windows `NtQueryInformationProcess` + `CreateToolhelp32Snapshot`, macOS `libproc` + `sysctl`), 7 built-in presets, two-phase L4/L7 rule engine, PQ-TLS SNI / HTTP / QUIC sniffer, `smoltcp` userspace netstack, UDP relay, dry-run tester, and `OriginRegistry` connection attribution
  - `crates/bypax-windivert/` -- Windows runtime dynamic `libloading` loader for signed `WinDivert.dll` + `WinDivert64.sys` (`SOCKET`/`FLOW`/`NETWORK` capture; compiles as no-op stub on Unix)
  - `crates/bypax-ipc/` -- Dual-plane typed JSON-RPC IPC protocol: Plane 1 privileged helper (Windows ephemeral per-session `\\.\pipe\bypax-worker-<gui_pid>-<nonce>` with SDDL + single-use token file; macOS fixed LaunchDaemon `/var/run/bypax-svc.sock` + `BYPAX_IPC_TOKEN`, profile-scoped under `<profile>/runtime/` when `--profile` is active) and Plane 2 user control (`\\.\pipe\bypax-ctl-v1` / `<runtime_dir>/bypax-ctl.sock` `0600`, profile-scoped under `--profile`)
  - `crates/bypax-service/` -- Privileged helper (`worker-run` on-demand UAC helper strictly bound to GUI PID via Win32 `WaitForSingleObject` + `cleanup-legacy` on Windows, zero SCM background service; macOS `launchd` `com.bypax.service` with GUI lease enforcement) enforcing mutual exclusion between App Proxy and Global TUN, GUI heartbeat + `sing-box` fail-open watchdog, and NetGuard rollback
  - `crates/bypax-cli/` -- Standalone AI-First console CLI (`bypax-cli --json` unified `{ok,data/error:{code,message,hint}}` envelopes, `status`, `doctor`, `logs`, `debug-bundle`, `ctl`, `ps`, `service`) and official `rmcp` 3.x 25-tool Stdio MCP Server (`bypax-cli mcp`, `mcp --print-config`, `serverInfo.name = "bypax-mcp"`, tool annotations, `instructions`, `dry_run`, `confirm: true`) with live Plane 2 IPC and automatic offline SQLite WAL fallback
  - `src-tauri/` -- Non-elevated Tauri v2 desktop host (`bypax` / `com.bypax.desktop`), tray popover, `--profile` / `BYPAX_PROFILE` sandboxed launch support, single-instance guard, daily JSONL logger, Plane 2 control server, and IPC commands
  - `src/` -- React + TypeScript bilingual UI (`src/locales/{en,zh-CN}.json`, 7 views: `Nodes`, `Apps`, `Routing`, `DNS`, `Monitor`, `Core`, `Settings`)
  - `DESIGN.md` -- Canonical **Studio Slate** UI design system with `@google/design.md` YAML frontmatter tokens (`#F6F7F9/#FFFFFF/#0F172A` Light, `#0B1120/#0D1117/#161B22` Dark) and Rainbow Overpass X brand specification
  - `skills/bypax-agent/SKILL.md` -- Bundled AI Agent skill guide for Antigravity, Claude Code, Codex, and Cursor
  - `scripts/` -- `check-privacy.mjs`, `generate-bypax-assets.mjs`, `fetch-core.ps1`, `fetch-windivert.ps1`
  - `.github/workflows/{ci,release}.yml` & `.github/dependabot.yml` -- Automated cross-platform CI (`windows-latest`, `macos-latest`, `ubuntu-latest`), idempotent Release matrix, and monthly grouped Dependabot

## Agent Interfaces

- **CLI**: `bypax-cli --json [--profile <DIR>] <command>` -> `{"ok":true,"data":...}` / `{"ok":false,"error":{"code","message","hint"}}`; exit `0` ok, `1` domain error, `2` usage.
- **MCP**: `bypax-cli mcp` (official `rmcp` 3.x stdio server exposing 25 tools: `doctor`, `status`, `tail_logs`, plus all 22 `bypax_*` tools including DNS config read/write, with annotations, `instructions`, `dry_run` preview, and `confirm: true` destructive gating). Print client config: `bypax-cli mcp --print-config`.
- **Diagnostics**: `bypax-cli doctor --json`, `bypax-cli status --json`, `bypax-cli logs --lines 100 --json`, `bypax-cli debug-bundle --out <path.zip> --json`.
- **Logs**: `<PROFILE_DIR>/logs/app.jsonl.YYYY-MM-DD` (daily rolling JSONL, 14-day retention, `BYPAX_LOG` env filter, human WARN+ on `stderr` only; never writes logs to `stdout`; mutations emit `audit` target events with `source=cli|mcp|gui`).
- **Isolation**: always pass `--profile <TEMP_DIR>` (or `BYPAX_PROFILE`) when testing CLI, MCP, or GUI; isolated profiles scope data, SQLite DB, logs, Plane 2 control endpoint, and Plane 1 endpoint inside `<TEMP_DIR>` so tests never touch the live user profile or live macOS `com.bypax.service` (`/var/run/bypax-svc.sock`).

## Verification Commands

```bash
# 1. Pure 7-bit ASCII source check & DESIGN.md token lint
node -e 'const fs=require("fs"),p=require("path"),ex=/\.(rs|ts|tsx|js|jsx|mjs|cjs|py|ps1|yml|yaml|go|sh|c|h)$/,bad=[];(function w(d){for(const e of fs.readdirSync(d,{withFileTypes:true})){if(["target","node_modules","dist",".git"].includes(e.name))continue;const f=p.join(d,e.name);if(e.isDirectory())w(f);else if(ex.test(e.name)&&fs.readFileSync(f).some(b=>b>127))bad.push(f);}})(".");if(bad.length){console.error("Non-ASCII:",bad);process.exit(1);}console.log("OK: pure 7-bit ASCII");'
npx -p @google/design.md designmd lint DESIGN.md

# 2. Generic repository privacy & secret hygiene check
node scripts/check-privacy.mjs

# 3. Frontend typecheck, unit tests, and production bundle
pnpm typecheck
pnpm test
pnpm build

# 4. Rust workspace lint (deny warnings) and full tests (incl. CLI/MCP contract tests)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 5. Isolated profile agent-interface smoke run (never touches live Bypax)
TMP_PROFILE="$(mktemp -d)"
cargo run -p bypax-cli -- --profile "$TMP_PROFILE" --json doctor
cargo run -p bypax-cli -- --profile "$TMP_PROFILE" --json status
cargo run -p bypax-cli -- mcp --print-config
rm -rf "$TMP_PROFILE"

# 6. Release binaries (CLI, privileged service, and standalone Tauri GUI)
cargo build --release -p bypax-cli -p bypax-service
pnpm tauri build --no-bundle
```

## Project-Specific Constraints

- Keep all `*.rs`, `*.ts`, `*.tsx`, `*.js`, `*.jsx`, `*.mjs`, `*.py`, `*.ps1`, `*.yml`, and `*.yaml` files 100% pure 7-bit ASCII English; place Simplified Chinese UI copy exclusively in `src/locales/zh-CN.json` (and Chinese docs in `README.zh-CN.md`).
- Follow `DESIGN.md` (**Studio Slate**) strictly: Light `#F6F7F9/#FFFFFF/#0F172A`, Dark `#0B1120/#0D1117/#161B22` with mandatory dark canvas hairline border, zero external font/CDN origins, rainbow colors isolated solely to `src/components/BrandLogo.tsx`, and `@container` responsive tables with zero fixed `min-width`.
- Never include `sing-box` in product names, repository names, crate names, or bundle identifiers (`com.bypax.desktop`).
- Never link `libbox` or copy `hiddify-app` code; invoke only unmodified external official `sing-box` v1.14+ binaries out-of-process with SHA-256 verification.
- Never statically link `WinDivert.dll`; load dynamically via `libloading` at runtime and preserve LGPLv3 Section 4d user-replaceability.
- Describe macOS App Proxy accurately as **zero-cert `launchd` + `utun` path routing** (zero paid Apple Developer certificate; never claim Apple System Extension APIs).
- Always run `sing-box check -c` preflight validation before swapping active runtime configs, and always snapshot OS proxy/DNS settings via `NetGuard` before mutating network state.
- Keep the Windows GUI strictly non-elevated (Medium Integrity); isolate privileged WinDivert and TUN operations to `bypax-service`.
- Keep `.gitignore` runtime ignores anchored with leading slashes (`/core/`, `/runtime/windivert/`, `/bypax-data/`, `/target/`, `/node_modules/`, `/dist/`) so source files such as `src/features/core/CoreView.tsx` are always tracked.
- Ensure `src/locales/en.json` and `src/locales/zh-CN.json` always maintain exact key parity.
