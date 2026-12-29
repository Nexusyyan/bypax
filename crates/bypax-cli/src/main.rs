mod agent;
mod error;
mod mcp;
mod service_cmd;

use crate::agent::{capability_schema, AgentClient};
use crate::error::{AppError, AppResult, AuditSource};
use crate::service_cmd::{query_os_service_status, run_service_subcommand, ServiceStatusReport};
use anyhow::{bail, Result};
use bypax_core::logging::init_jsonl_tracing;
use bypax_ipc::{AppProxyRuleWire, CtlRequest, DnsConfigPatch, DomainOverrideWire};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "bypax-cli",
    version,
    about = "Bypax cross-platform proxy control CLI and official rmcp Stdio MCP server"
)]
struct Cli {
    /// Emit a single machine-readable JSON envelope on stdout: {ok:true,data} or {ok:false,error:{code,message,hint}}
    #[arg(long, global = true)]
    json: bool,

    /// Isolated profile directory (data, DB, logs, and IPC endpoints; env: BYPAX_PROFILE)
    #[arg(long, global = true, env = "BYPAX_PROFILE")]
    profile: Option<PathBuf>,

    /// Override log level (trace, debug, info, warn, error; env: BYPAX_LOG)
    #[arg(long, global = true)]
    log_level: Option<String>,

    /// Legacy alias for --profile (Bypax data directory override)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Optional Plane 2 GUI control IPC endpoint override
    #[arg(long, global = true)]
    ctl_endpoint: Option<String>,

    /// Optional Plane 1 privileged service IPC endpoint override
    #[arg(long, global = true)]
    svc_endpoint: Option<String>,

    /// Optional remote Bypax Router HTTP URL (or set BYPAX_REMOTE_URL)
    #[arg(long, global = true)]
    remote: Option<String>,

    /// Bearer API token for remote Bypax Router control (or set BYPAX_REMOTE_TOKEN)
    #[arg(long, global = true)]
    token: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Return read-only runtime status snapshot (live GUI or offline WAL fallback)
    Status,

    /// Run full environment, profile, storage, config, core, service, and updater diagnostics
    Doctor,

    /// Tail structured daily JSONL logs from the active profile
    Logs {
        /// Number of most recent log lines to return (1-500)
        #[arg(long, alias = "limit", default_value_t = 50)]
        lines: usize,

        /// Optional minimum severity filter (TRACE, DEBUG, INFO, WARN, ERROR)
        #[arg(long)]
        level: Option<String>,
    },

    /// Export a redacted offline diagnostic ZIP archive (logs, redacted config, doctor, status)
    DebugBundle {
        /// Destination ZIP file path
        #[arg(long)]
        out: PathBuf,
    },

    /// Control Bypax via Plane 2 GUI IPC with automatic SQLite WAL + Plane 1 offline fallback
    Ctl {
        #[command(subcommand)]
        action: Box<CtlAction>,
    },

    /// Run the official rmcp Stdio MCP server (23 tools)
    Mcp {
        /// Print a ready-to-paste mcpServers JSON snippet pointing at this binary and exit
        #[arg(long)]
        print_config: bool,
    },

    /// List running OS processes (PID, PPID, name, path, matched rule)
    Ps {
        /// Case-insensitive substring filter applied to process name and path
        #[arg(long, short)]
        filter: Option<String>,
    },

    /// Manage the Bypax privileged service (Windows legacy cleanup / macOS launchd)
    Service {
        /// Explicit path to bypax-service executable
        #[arg(long, global = true)]
        service_exe: Option<PathBuf>,

        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Subcommand, Debug)]
enum ServiceAction {
    /// Install the privileged Bypax helper (macOS launchd only; Windows uses GUI-bound helper)
    Install,
    /// Uninstall any legacy Windows Service or macOS LaunchDaemon
    Uninstall,
    /// Clean up legacy Windows services (BypaxService/BypathService) and stale driver locks
    Cleanup,
    /// Start the installed service (macOS)
    Start,
    /// Stop the installed service
    Stop,
    /// Query privileged service installation and runtime status
    Status,
}

#[derive(Subcommand, Debug)]
enum CtlAction {
    /// Show live or offline Bypax status
    Status,
    /// Start or stop the proxy core
    Core {
        /// Action: start or stop
        action: String,
        /// Preview the change without writing or toggling live core
        #[arg(long)]
        dry_run: bool,
    },
    /// Set routing mode (rule | global | direct)
    Mode {
        /// Routing mode: rule, global, or direct
        mode: String,
        /// Preview the mode change without writing
        #[arg(long)]
        dry_run: bool,
    },
    /// Toggle OS system proxy (on | off)
    SysProxy {
        /// State: on or off
        state: String,
        /// Preview without mutating OS proxy
        #[arg(long)]
        dry_run: bool,
    },
    /// Toggle Global TUN capture (on | off)
    Tun {
        /// State: on or off
        state: String,
        /// Preview without mutating TUN
        #[arg(long)]
        dry_run: bool,
    },
    /// Set capture mode (off | apps | tun)
    Capture {
        /// Capture mode: off, apps, or tun
        mode: String,
        /// Preview without mutating capture mode
        #[arg(long)]
        dry_run: bool,
    },
    /// Manage proxy nodes (list, select, test, import, delete)
    Node {
        #[command(subcommand)]
        action: NodeAction,
    },
    /// Manage OutboundGroups (machine direct pools, CDN/relay selectors)
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },
    /// Manage dedicated inbound proxy ports (e.g. direct / CDN / standalone ports)
    Port {
        #[command(subcommand)]
        action: PortAction,
    },
    /// Manage headless Bypax Router transparent gateway and geo data
    Gateway {
        #[command(subcommand)]
        action: GatewayAction,
    },
    /// Manage subscription groups
    Sub {
        #[command(subcommand)]
        action: SubAction,
    },
    /// Inspect and update DNS resolver settings
    Dns {
        #[command(subcommand)]
        action: DnsAction,
    },
    /// Inspect and dry-run traffic routing rules
    Route {
        #[command(subcommand)]
        action: RouteAction,
    },
    /// List active connections
    Connections {
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        query: Option<String>,
    },
    /// Fetch recent diagnostic logs
    Logs {
        #[arg(long)]
        level: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Run full environment diagnostics
    Doctor,
    /// Manage per-application proxy capture and rules
    App {
        #[command(subcommand)]
        action: Box<AppAction>,
    },
    /// List running OS processes with matched app rules
    Ps {
        #[arg(long, short)]
        filter: Option<String>,
    },
    /// Print machine-readable CLI and MCP capability schema
    Schema,
}

#[derive(Subcommand, Debug)]
enum NodeAction {
    /// List configured proxy nodes
    List {
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        query: Option<String>,
    },
    /// Select active main exit node by ID
    Select {
        node_id: String,
        /// Validate target without changing active node
        #[arg(long)]
        dry_run: bool,
    },
    /// Run batch real-delay latency test across selected or all nodes
    Test {
        #[arg(long, default_value = "real")]
        kind: String,
        #[arg(long = "node-id")]
        node_ids: Vec<String>,
    },
    /// Import nodes from URI/Base64/JSON/YAML file (pass '-' for stdin)
    Import {
        #[arg(long)]
        file: String,
        #[arg(long, default_value = "Manual")]
        group: String,
    },
    /// Delete a proxy node by ID
    Delete { node_id: String },
}

#[derive(Subcommand, Debug)]
enum GroupAction {
    /// List configured OutboundGroups
    List,
    /// Create or update an OutboundGroup
    Upsert {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "auto_selector")]
        kind: String,
        #[arg(long = "member")]
        members: Vec<String>,
        #[arg(long)]
        default_member: Option<String>,
        #[arg(long)]
        machine: Option<String>,
        #[arg(long)]
        lane: Option<String>,
        #[arg(long)]
        region: Option<String>,
    },
    /// Delete an OutboundGroup by ID
    Delete { id: String },
    /// Hot-switch active member inside a selector OutboundGroup in 0ms
    Select { group_id: String, member: String },
    /// Trigger an immediate health probe on an OutboundGroup
    Probe { group_id: String },
}

#[derive(Subcommand, Debug)]
enum PortAction {
    /// List configured dedicated inbound ports
    List,
    /// Create or update a dedicated inbound port
    Upsert {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long, default_value = "mixed")]
        protocol: String,
        #[arg(long)]
        auth_user: Option<String>,
        #[arg(long)]
        auth_pass: Option<String>,
        #[arg(long)]
        machine: Option<String>,
        #[arg(long)]
        lane: Option<String>,
        #[arg(long)]
        no_export: bool,
        #[arg(long)]
        follow_mode: bool,
        #[arg(long)]
        disabled: bool,
    },
    /// Delete a dedicated inbound port by ID
    Delete { id: String },
    /// Print the authenticated client subscription export URL for Mac/desktop Bypax
    ExportUrl {
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value = "base64")]
        format: String,
    },
}

#[derive(Subcommand, Debug)]
enum GatewayAction {
    /// Show transparent gateway, firewall counters, and group status
    Status,
    /// Force preflight check, core reload, and atomic nftables reapply
    Reload,
    /// Refresh China IPv4/IPv6 CIDR lists and binary .srs rule-sets
    SyncGeo,
}

#[derive(Subcommand, Debug)]
enum SubAction {
    /// Refresh one subscription or all subscriptions
    Refresh {
        #[arg(long)]
        id: Option<String>,
        /// Preview without fetching remote subscription payloads
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand, Debug)]
enum DnsAction {
    /// Print current DNS servers, detour, strategy, FakeIP, hosts, and custom rules
    Get,
    /// Update one or more DNS configuration fields
    Set(Box<DnsSetArgs>),
}

#[derive(clap::Args, Debug)]
struct DnsSetArgs {
    /// Local / direct DNS server (e.g. 223.5.5.5 or https://dns.alidns.com/dns-query)
    #[arg(long = "local-dns", alias = "local")]
    local_dns: Option<String>,
    /// Remote / proxy DNS server (e.g. https://1.1.1.1/dns-query)
    #[arg(long = "remote-dns")]
    remote_dns: Option<String>,
    /// Bootstrap DNS IP for resolving DoH/DoT hostnames (e.g. 223.5.5.5)
    #[arg(long = "bootstrap-dns", alias = "bootstrap")]
    bootstrap_dns: Option<String>,
    /// Remote DNS outbound detour: main, direct, auto:<REGION>, group:<id>, chain:<id>, or <node_id>
    #[arg(long)]
    detour: Option<String>,
    /// IP resolution strategy: prefer_ipv4, ipv4_only, prefer_ipv6, or ipv6_only
    #[arg(long)]
    strategy: Option<String>,
    /// Enable or disable FakeIP (on | off)
    #[arg(long)]
    fake_ip: Option<String>,
    /// FakeIP IPv4 CIDR range
    #[arg(long)]
    fake_ip4: Option<String>,
    /// FakeIP IPv6 CIDR range
    #[arg(long)]
    fake_ip6: Option<String>,
    /// Disable DNS cache (on | off)
    #[arg(long)]
    disable_cache: Option<String>,
    /// Disable DNS cache expiration (on | off)
    #[arg(long)]
    disable_expire: Option<String>,
    /// Enable DNS reverse mapping (on | off)
    #[arg(long)]
    reverse_mapping: Option<String>,
    /// DNS cache entry capacity (64..=65536)
    #[arg(long)]
    cache_capacity: Option<u32>,
    /// EDNS Client Subnet CIDR (pass empty string "" to clear)
    #[arg(long)]
    client_subnet: Option<String>,
    /// Preview DNS changes without saving or reloading
    #[arg(long)]
    dry_run: bool,
}

#[derive(Subcommand, Debug)]
enum RouteAction {
    /// List configured routing rules
    List,
    /// Dry-run route evaluation for a domain, URL, or IP
    Test {
        #[arg(long)]
        target: String,
        #[arg(long)]
        process: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum AppAction {
    /// Toggle per-application capture (on | off)
    Toggle { state: String },
    /// List per-application capture rules
    ListRules,
    /// Create or update a per-application capture rule
    UpsertRule {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "follow")]
        target: String,
        #[arg(long)]
        priority: Option<i32>,
        #[arg(long)]
        preset_id: Option<String>,
        #[arg(long = "process")]
        process_names: Vec<String>,
        #[arg(long = "path-prefix")]
        path_prefixes: Vec<String>,
        #[arg(long = "path-contains")]
        path_contains: Vec<String>,
        #[arg(long = "mac-bundle")]
        mac_bundle_paths: Vec<String>,
        #[arg(long = "domain")]
        domains: Vec<String>,
        #[arg(long = "cidr")]
        dst_cidrs: Vec<String>,
        #[arg(long = "port")]
        dst_ports: Vec<u16>,
        #[arg(long = "proto")]
        protocols: Vec<String>,
        #[arg(long)]
        no_children: bool,
        #[arg(long)]
        disabled: bool,
        /// Preview without saving rule
        #[arg(long)]
        dry_run: bool,
    },
    /// Delete a per-application capture rule by ID or exact name
    DeleteRule {
        id: String,
        /// Explicit confirmation required for destructive delete
        #[arg(long)]
        confirm: bool,
        /// Preview which rule would be deleted without removing it
        #[arg(long)]
        dry_run: bool,
    },
    /// Dry-run 3-step per-application rule evaluation
    Test {
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        ip: Option<String>,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long, default_value = "tcp")]
        proto: String,
    },
}

fn emit_with<F>(json_mode: bool, result: AppResult, print_human: F) -> ExitCode
where
    F: FnOnce(&Value),
{
    match result {
        Ok(data) => {
            if json_mode {
                let envelope = json!({ "ok": true, "data": data });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                print_human(&data);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&err.to_json())
                        .unwrap_or_else(|_| err.to_json().to_string())
                );
            } else {
                eprintln!("error [{}]: {}\nhint: {}", err.code, err.message, err.hint);
            }
            ExitCode::from(1)
        }
    }
}

fn print_value_pretty(data: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(data).unwrap_or_else(|_| data.to_string())
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let profile_override = cli.profile.clone().or_else(|| cli.data_dir.clone());

    if let Commands::Mcp { print_config: true } = cli.command {
        let cfg = mcp::build_mcp_print_config(profile_override.as_deref());
        println!(
            "{}",
            serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| cfg.to_string())
        );
        return ExitCode::SUCCESS;
    }

    let remote_url = cli
        .remote
        .clone()
        .or_else(|| std::env::var("BYPAX_REMOTE_URL").ok());
    let remote_token = cli
        .token
        .clone()
        .or_else(|| std::env::var("BYPAX_REMOTE_TOKEN").ok());

    let client = match AgentClient::new(
        cli.ctl_endpoint.clone(),
        cli.svc_endpoint.clone(),
        profile_override,
    ) {
        Ok(c) => c.with_remote(remote_url, remote_token),
        Err(err) => {
            return emit_with(cli.json, Err(AppError::from_anyhow(err)), print_value_pretty);
        }
    };

    // CRITICAL: Daily JSONL logs go to `<profile>/logs/app.jsonl.YYYY-MM-DD`; human WARN+ goes
    // strictly to `stderr` so `stdout` carries ONLY CLI JSON envelopes or MCP JSON-RPC frames.
    let _log_guard = init_jsonl_tracing(&client.paths().logs_dir, cli.log_level.as_deref()).ok();

    match cli.command {
        Commands::Mcp {
            print_config: false,
        } => match mcp::run_mcp_stdio(client).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                tracing::error!(error = %err, "mcp server failed");
                ExitCode::from(1)
            }
        },
        Commands::Mcp { print_config: true } => unreachable!(),
        Commands::Status => {
            let res = client.execute_audited(CtlRequest::Status, AuditSource::Cli).await;
            emit_with(cli.json, res, print_value_pretty)
        }
        Commands::Doctor => {
            let res = client.execute_audited(CtlRequest::Doctor, AuditSource::Cli).await;
            emit_with(cli.json, res, print_doctor_human)
        }
        Commands::Logs { lines, level } => {
            let res = client.tail_logs(lines, level).await;
            emit_with(cli.json, res, print_value_pretty)
        }
        Commands::DebugBundle { out } => {
            let res = client.create_debug_bundle(&out, AuditSource::Cli).await;
            emit_with(cli.json, res, print_value_pretty)
        }
        Commands::Ps { filter } => {
            let res = client
                .execute_audited(CtlRequest::ListProcesses { filter }, AuditSource::Cli)
                .await;
            emit_with(cli.json, res, print_processes_human)
        }
        Commands::Service {
            service_exe,
            action,
        } => {
            let res = handle_service_command(action, service_exe.as_deref());
            emit_with(cli.json, res, |data| {
                if let Some(msg) = data.get("human").and_then(Value::as_str) {
                    println!("{msg}");
                } else {
                    print_value_pretty(data);
                }
            })
        }
        Commands::Ctl { action } => {
            if matches!(*action, CtlAction::Schema) {
                return emit_with(cli.json, Ok(capability_schema()), print_value_pretty);
            }
            let (req, dry_run, needs_confirm) = match ctl_action_to_request(*action) {
                Ok(v) => v,
                Err(err) => {
                    return emit_with(cli.json, Err(AppError::from_anyhow(err)), print_value_pretty);
                }
            };
            let is_doctor = matches!(req, CtlRequest::Doctor);
            let is_ps = matches!(req, CtlRequest::ListProcesses { .. });
            let res = if dry_run {
                client.preview_mutation(&req).await
            } else if needs_confirm {
                Err(AppError::new(
                    "CONFIRMATION_REQUIRED",
                    "CONFIRMATION_REQUIRED: refusing destructive delete without --confirm",
                    "Re-run with --confirm to execute deletion, or --dry-run to preview.",
                ))
            } else {
                client.execute_audited(req, AuditSource::Cli).await
            };
            emit_with(cli.json, res, |data| {
                if is_doctor {
                    print_doctor_human(data);
                } else if is_ps {
                    print_processes_human(data);
                } else {
                    print_value_pretty(data);
                }
            })
        }
    }
}

fn parse_toggle_arg(raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "start" | "enable" | "true" | "1" => Ok(true),
        "off" | "stop" | "disable" | "false" | "0" => Ok(false),
        other => bail!("Invalid toggle value '{other}': expected on|off or start|stop"),
    }
}

fn parse_cli_domain_override(raw: &str) -> DomainOverrideWire {
    let trimmed = raw.trim();
    if let Some((prefix, pat)) = trimmed.split_once(':') {
        let low = prefix.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "proxy" | "direct" | "reject" | "block") {
            return DomainOverrideWire {
                pattern: pat.trim().to_string(),
                action: if low == "block" {
                    "reject".to_string()
                } else {
                    low
                },
            };
        }
    }
    DomainOverrideWire {
        pattern: trimmed.to_string(),
        action: "proxy".to_string(),
    }
}

fn ctl_action_to_request(action: CtlAction) -> Result<(CtlRequest, bool, bool)> {
    let mut dry_run = false;
    let mut needs_confirm = false;
    let req = match action {
        CtlAction::Status => CtlRequest::Status,
        CtlAction::Core {
            action,
            dry_run: dr,
        } => {
            dry_run = dr;
            CtlRequest::ToggleCore {
                enabled: parse_toggle_arg(&action)?,
            }
        }
        CtlAction::Mode { mode, dry_run: dr } => {
            dry_run = dr;
            CtlRequest::SetMode { mode }
        }
        CtlAction::SysProxy { state, dry_run: dr } => {
            dry_run = dr;
            CtlRequest::ToggleSystemProxy {
                enabled: parse_toggle_arg(&state)?,
            }
        }
        CtlAction::Tun { state, dry_run: dr } => {
            dry_run = dr;
            CtlRequest::ToggleTun {
                enabled: parse_toggle_arg(&state)?,
            }
        }
        CtlAction::Capture { mode, dry_run: dr } => {
            dry_run = dr;
            CtlRequest::SetCaptureMode { mode }
        }
        CtlAction::Node { action } => match action {
            NodeAction::List {
                group,
                region,
                query,
            } => CtlRequest::ListNodes {
                group,
                region,
                query,
            },
            NodeAction::Select {
                node_id,
                dry_run: dr,
            } => {
                dry_run = dr;
                CtlRequest::SelectNode { node_id }
            }
            NodeAction::Test { kind, node_ids } => CtlRequest::TestLatency { node_ids, kind },
            NodeAction::Import { file, group } => {
                let payload = if file == "-" {
                    use std::io::Read;
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    buf
                } else {
                    std::fs::read_to_string(&file)?
                };
                CtlRequest::ImportNodes {
                    payload,
                    group_name: Some(group),
                }
            }
            NodeAction::Delete { node_id } => CtlRequest::DeleteNode { id: node_id },
        },
        CtlAction::Group { action } => match action {
            GroupAction::List => CtlRequest::ListGroups,
            GroupAction::Upsert {
                id,
                name,
                kind,
                members,
                default_member,
                machine,
                lane,
                region,
            } => CtlRequest::UpsertGroup {
                group: json!({
                    "id": id,
                    "name": name,
                    "kind": kind,
                    "members": members,
                    "defaultMember": default_member,
                    "machineId": machine,
                    "lane": lane,
                    "region": region,
                }),
            },
            GroupAction::Delete { id } => CtlRequest::DeleteGroup { id },
            GroupAction::Select { group_id, member } => {
                CtlRequest::SelectGroupMember { group_id, member }
            }
            GroupAction::Probe { group_id } => CtlRequest::ProbeGroupNow { group_id },
        },
        CtlAction::Port { action } => match action {
            PortAction::List => CtlRequest::ListPorts,
            PortAction::Upsert {
                id,
                port,
                target,
                note,
                listen,
                protocol,
                auth_user,
                auth_pass,
                machine,
                lane,
                no_export,
                follow_mode,
                disabled,
            } => {
                let port_id = id.unwrap_or_else(|| format!("port-{}", port));
                let note_clean = if note.trim().is_empty() {
                    format!("Port {}", port)
                } else {
                    note
                };
                CtlRequest::UpsertPort {
                    port: json!({
                        "id": port_id,
                        "port": port,
                        "note": note_clean,
                        "noteEn": note_clean,
                        "target": target,
                        "enabled": !disabled,
                        "allowLan": true,
                        "listenAddr": listen,
                        "protocol": protocol,
                        "username": auth_user,
                        "password": auth_pass,
                        "bypassRouteMode": !follow_mode,
                        "exportToClients": !no_export,
                        "machineId": machine,
                        "lane": lane,
                    }),
                }
            }
            PortAction::Delete { id } => CtlRequest::DeletePort { id },
            PortAction::ExportUrl { host, format } => CtlRequest::ExportSubscriptionUrl {
                host,
                format: Some(format),
            },
        },
        CtlAction::Gateway { action } => match action {
            GatewayAction::Status => CtlRequest::GatewayStatus,
            GatewayAction::Reload => CtlRequest::ReloadGateway,
            GatewayAction::SyncGeo => CtlRequest::SyncGeo,
        },
        CtlAction::Sub { action } => match action {
            SubAction::Refresh { id, dry_run: dr } => {
                dry_run = dr;
                CtlRequest::RefreshSubscriptions {
                    subscription_id: id,
                }
            }
        },
        CtlAction::Dns { action } => match action {
            DnsAction::Get => CtlRequest::GetDnsConfig,
            DnsAction::Set(args) => {
                let DnsSetArgs {
                    local_dns,
                    remote_dns,
                    bootstrap_dns,
                    detour,
                    strategy,
                    fake_ip,
                    fake_ip4,
                    fake_ip6,
                    disable_cache,
                    disable_expire,
                    reverse_mapping,
                    cache_capacity,
                    client_subnet,
                    dry_run: dr,
                } = *args;
                dry_run = dr;
                let patch = DnsConfigPatch {
                    dns_local_server: local_dns,
                    dns_remote_server: remote_dns,
                    dns_bootstrap_server: bootstrap_dns,
                    dns_remote_detour: detour,
                    dns_strategy: strategy,
                    dns_fake_ip: fake_ip.as_deref().map(parse_toggle_arg).transpose()?,
                    dns_fake_ip_inet4: fake_ip4,
                    dns_fake_ip_inet6: fake_ip6,
                    dns_disable_cache: disable_cache.as_deref().map(parse_toggle_arg).transpose()?,
                    dns_disable_expire: disable_expire
                        .as_deref()
                        .map(parse_toggle_arg)
                        .transpose()?,
                    dns_reverse_mapping: reverse_mapping
                        .as_deref()
                        .map(parse_toggle_arg)
                        .transpose()?,
                    dns_cache_capacity: cache_capacity,
                    dns_client_subnet: client_subnet,
                };
                if patch.is_empty() {
                    bail!("No DNS fields specified to update; pass at least one flag such as --detour or --remote-dns");
                }
                CtlRequest::UpdateDnsConfig { patch }
            }
        },
        CtlAction::Route { action } => match action {
            RouteAction::List => CtlRequest::ListRouteRules,
            RouteAction::Test { target, process } => CtlRequest::TestRoute {
                input: target,
                process_name: process,
            },
        },
        CtlAction::Connections { source, query } => CtlRequest::ListConnections { source, query },
        CtlAction::Logs { level, limit } => CtlRequest::GetLogs {
            level,
            limit: Some(limit),
        },
        CtlAction::Doctor => CtlRequest::Doctor,
        CtlAction::App { action } => match *action {
            AppAction::Toggle { state } => CtlRequest::AppToggle {
                enabled: parse_toggle_arg(&state)?,
            },
            AppAction::ListRules => CtlRequest::AppListRules,
            AppAction::UpsertRule {
                id,
                name,
                target,
                priority,
                preset_id,
                process_names,
                path_prefixes,
                path_contains,
                mac_bundle_paths,
                domains,
                dst_cidrs,
                dst_ports,
                protocols,
                no_children,
                disabled,
                dry_run: dr,
            } => {
                dry_run = dr;
                CtlRequest::AppUpsertRule {
                    rule: AppProxyRuleWire {
                        id: id.unwrap_or_default(),
                        name,
                        enabled: !disabled,
                        priority: priority.unwrap_or(0),
                        preset_id,
                        process_names,
                        path_prefixes,
                        path_contains,
                        mac_bundle_paths,
                        ignored_external_children: Vec::new(),
                        include_children: !no_children,
                        domains: domains
                            .iter()
                            .map(|d| parse_cli_domain_override(d))
                            .collect(),
                        dst_cidrs,
                        dst_ports,
                        protocols,
                        target,
                    },
                }
            }
            AppAction::DeleteRule {
                id,
                confirm,
                dry_run: dr,
            } => {
                dry_run = dr;
                needs_confirm = !confirm;
                CtlRequest::AppDeleteRule { id }
            }
            AppAction::Test {
                process,
                path,
                host,
                ip,
                port,
                proto,
            } => CtlRequest::AppTestRule {
                process_name: process,
                exe_path: path,
                host,
                dst_ip: ip,
                dst_port: port,
                protocol: proto,
            },
        },
        CtlAction::Ps { filter } => CtlRequest::ListProcesses { filter },
        CtlAction::Schema => unreachable!(),
    };
    Ok((req, dry_run, needs_confirm))
}

fn handle_service_command(
    action: ServiceAction,
    service_exe: Option<&std::path::Path>,
) -> AppResult {
    match action {
        ServiceAction::Status => {
            let report = query_os_service_status();
            let human = format_service_status_human(&report);
            let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("human".to_string(), Value::String(human));
            }
            Ok(val)
        }
        ServiceAction::Install => {
            let msg =
                run_service_subcommand("install", service_exe).map_err(AppError::from_anyhow)?;
            Ok(build_service_result("install", &msg))
        }
        ServiceAction::Uninstall => {
            let msg =
                run_service_subcommand("uninstall", service_exe).map_err(AppError::from_anyhow)?;
            Ok(build_service_result("uninstall", &msg))
        }
        ServiceAction::Cleanup => {
            let msg =
                run_service_subcommand("cleanup", service_exe).map_err(AppError::from_anyhow)?;
            Ok(build_service_result("cleanup", &msg))
        }
        ServiceAction::Start => {
            let msg =
                run_service_subcommand("start", service_exe).map_err(AppError::from_anyhow)?;
            Ok(build_service_result("start", &msg))
        }
        ServiceAction::Stop => {
            let msg =
                run_service_subcommand("stop", service_exe).map_err(AppError::from_anyhow)?;
            Ok(build_service_result("stop", &msg))
        }
    }
}

fn build_service_result(action: &str, message: &str) -> Value {
    json!({
        "action": action,
        "message": message,
        "human": message,
        "status": query_os_service_status()
    })
}

fn format_service_status_human(report: &ServiceStatusReport) -> String {
    if report.platform.eq_ignore_ascii_case("windows") {
        if !report.legacy_services.is_empty() {
            return format!(
                "Service (windows): mode=gui_bound_worker legacy=[{}] (run 'bypax-cli service cleanup')",
                report.legacy_services.join(", ")
            );
        }
        return "Service (windows): mode=gui_bound_worker running=false (starts on demand when GUI enables App Proxy/TUN)".to_string();
    }
    format!(
        "Service '{}' ({}): installed={} running={} state={}",
        report.service_name,
        report.platform,
        report.installed,
        report.running,
        report.state
    )
}

fn contains_os_error_code(lower: &str, code: &str) -> bool {
    let needle = format!("os error {code}");
    for (idx, _) in lower.match_indices(&needle) {
        let after = idx + needle.len();
        let next_is_digit = lower[after..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit());
        if !next_is_digit {
            return true;
        }
    }
    false
}

fn format_doctor_human(data: &Value) -> String {
    let mut lines = Vec::new();
    let platform = data
        .get("platform")
        .and_then(Value::as_str)
        .unwrap_or(std::env::consts::OS);
    let is_windows = platform.eq_ignore_ascii_case("windows");

    lines.push("=== Bypax Doctor ===".to_string());
    lines.push(format!(
        "Control Mode : {}",
        data.get("controlMode")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
    ));
    lines.push(format!("Platform     : {}", platform));

    if let Some(core) = data.get("core") {
        lines.push(format!(
            "Core Binary  : installed={} version={} path={}",
            core.get("installed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            core.get("version")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            core.get("binaryPath")
                .and_then(Value::as_str)
                .unwrap_or("-")
        ));
    }

    if let Some(installed) = data.get("xraySidecarInstalled").and_then(Value::as_bool) {
        let running = data
            .get("xraySidecarRunning")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ver = data
            .get("xraySidecarVersion")
            .and_then(Value::as_str)
            .unwrap_or("-");
        lines.push(format!(
            "Xray Plugin  : installed={} running={} version={}",
            installed, running, ver
        ));
    }

    if let Some(svc) = data.get("service") {
        let plane1 = svc
            .get("plane1Connected")
            .or_else(|| svc.get("connected"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let running = svc
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let legacy_names: Vec<&str> = svc
            .get("legacyServices")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        if is_windows {
            let worker_active = plane1 || (running && legacy_names.is_empty());
            if worker_active {
                let mode = svc
                    .get("mode")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty() && *m != "off")
                    .unwrap_or("elevated_worker");
                lines.push(format!(
                    "Service      : mode={} running=true plane1={}",
                    mode, plane1
                ));
            } else {
                lines.push(
                    "Service      : mode=gui_bound_worker running=false (starts on demand when GUI enables App Proxy/TUN)"
                        .to_string(),
                );
            }
        } else {
            let default_name = if platform.eq_ignore_ascii_case("macos") {
                "com.bypax.service"
            } else {
                "bypax-service"
            };
            lines.push(format!(
                "Service      : name={} installed={} running={} plane1={}",
                svc.get("name").and_then(Value::as_str).unwrap_or(default_name),
                svc.get("installed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                running,
                plane1
            ));
        }

        if !legacy_names.is_empty() {
            lines.push(format!(
                "Legacy Svcs  : {} (run 'bypax-cli service cleanup')",
                legacy_names.join(", ")
            ));
        }
    }

    if let Some(drv) = data.get("driver") {
        let dll_loaded = drv
            .get("dllLoaded")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let driver_opened = drv
            .get("driverOpened")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let elevated = drv
            .get("elevated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let error_kind = drv.get("errorKind").and_then(Value::as_str);
        let error_msg = drv.get("error").and_then(Value::as_str);

        let is_access_denied = match error_kind {
            Some("access_denied") => true,
            Some(other) if other != "other" => false,
            _ => error_msg.is_some_and(|e| {
                let lower = e.to_ascii_lowercase();
                lower.contains("access denied")
                    || lower.contains("access is denied")
                    || contains_os_error_code(&lower, "5")
            }),
        };

        if dll_loaded && !driver_opened && !elevated && is_access_denied {
            lines.push(
                "Driver       : loaded=true opened=standby (non-elevated terminal; opens via elevated worker when GUI enables App Proxy)"
                    .to_string(),
            );
        } else {
            lines.push(format!(
                "Driver       : loaded={} opened={} version={} error={}",
                dll_loaded,
                driver_opened,
                drv.get("driverVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("-"),
                error_msg.unwrap_or("none")
            ));
        }
    }

    if let Some(ng) = data.get("netguard") {
        lines.push(format!(
            "NetGuard     : armed={}",
            ng.get("armed").and_then(Value::as_bool).unwrap_or(false)
        ));
    }

    lines.join("\n")
}

fn print_doctor_human(data: &Value) {
    println!("{}", format_doctor_human(data));
}

fn print_processes_human(data: &Value) {
    let procs = data
        .get("processes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    println!("{:<8} {:<8} {:<28} {:<20} PATH", "PID", "PPID", "NAME", "RULE");
    println!("{}", "-".repeat(104));
    for p in &procs {
        let pid = p.get("pid").and_then(Value::as_u64).unwrap_or(0);
        let ppid = p.get("parentPid").and_then(Value::as_u64).unwrap_or(0);
        let name = p.get("name").and_then(Value::as_str).unwrap_or("-");
        let rule = p
            .get("matchedRuleName")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let path = p.get("exePath").and_then(Value::as_str).unwrap_or("-");
        println!("{:<8} {:<8} {:<28} {:<20} {}", pid, ppid, name, rule, path);
    }
    println!("\nTotal matched processes: {}", procs.len());
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn doctor_human_windows_standby_non_elevated_is_calm_and_accurate() {
        let payload = json!({
            "controlMode": "offline",
            "platform": "windows",
            "core": {
                "installed": true,
                "version": "1.14.0",
                "binaryPath": r"C:\Bypax\core\sing-box.exe"
            },
            "service": {
                "name": "BypaxService",
                "mode": "off",
                "installed": false,
                "running": false,
                "plane1Connected": false,
                "legacyServices": []
            },
            "driver": {
                "platform": "windows",
                "elevated": false,
                "dllLoaded": true,
                "driverOpened": false,
                "driverVersion": null,
                "error": "WinDivertOpen failed (Access Denied: Administrator privileges or BypaxService required): os error 5",
                "errorKind": "access_denied"
            },
            "netguard": {
                "armed": false
            }
        });

        let rendered = format_doctor_human(&payload);
        assert!(rendered.contains(
            "Service      : mode=gui_bound_worker running=false (starts on demand when GUI enables App Proxy/TUN)"
        ));
        assert!(rendered.contains(
            "Driver       : loaded=true opened=standby (non-elevated terminal; opens via elevated worker when GUI enables App Proxy)"
        ));
        assert!(!rendered.contains("BypaxService"));
        assert!(!rendered.contains("Legacy Svcs"));
        assert!(!rendered.contains("Access Denied"));
    }

    #[test]
    fn doctor_human_windows_driver_fallback_distinguishes_access_denied_from_signature_error() {
        let denied_no_kind = json!({
            "controlMode": "offline",
            "platform": "windows",
            "driver": {
                "elevated": false,
                "dllLoaded": true,
                "driverOpened": false,
                "error": "Access Denied (os error 5)"
            }
        });
        let rendered_denied = format_doctor_human(&denied_no_kind);
        assert!(rendered_denied.contains("loaded=true opened=standby"));

        let sig_err = json!({
            "controlMode": "offline",
            "platform": "windows",
            "driver": {
                "elevated": false,
                "dllLoaded": true,
                "driverOpened": false,
                "error": "Driver signature verification failed: os error 577",
                "errorKind": "signature_failed"
            }
        });
        let rendered_sig = format_doctor_human(&sig_err);
        assert!(rendered_sig.contains("loaded=true opened=false version=- error=Driver signature verification failed: os error 577"));
        assert!(!rendered_sig.contains("opened=standby"));
    }

    #[test]
    fn doctor_human_windows_live_elevated_shows_active_worker_and_driver() {
        let payload = json!({
            "controlMode": "live",
            "platform": "windows",
            "core": {
                "installed": true,
                "version": "1.14.0",
                "binaryPath": r"C:\Bypax\core\sing-box.exe"
            },
            "service": {
                "mode": "elevated_worker",
                "installed": false,
                "running": true,
                "connected": true,
                "elevated": true,
                "legacyServices": []
            },
            "driver": {
                "platform": "windows",
                "elevated": true,
                "dllLoaded": true,
                "driverOpened": true,
                "driverVersion": "2.2",
                "error": null,
                "errorKind": null
            },
            "netguard": {
                "armed": true
            }
        });

        let rendered = format_doctor_human(&payload);
        assert!(rendered.contains("Service      : mode=elevated_worker running=true plane1=true"));
        assert!(rendered.contains("Driver       : loaded=true opened=true version=2.2 error=none"));
        assert!(rendered.contains("NetGuard     : armed=true"));
        assert!(!rendered.contains("BypaxService"));
        assert!(!rendered.contains("Legacy Svcs"));
    }

    #[test]
    fn doctor_human_windows_highlights_legacy_services_only_when_non_empty() {
        let payload = json!({
            "controlMode": "offline",
            "platform": "windows",
            "service": {
                "name": "BypaxService",
                "installed": true,
                "running": true,
                "plane1Connected": false,
                "legacyServices": ["BypaxService", "BypathService"]
            }
        });

        let rendered = format_doctor_human(&payload);
        assert!(rendered.contains(
            "Service      : mode=gui_bound_worker running=false (starts on demand when GUI enables App Proxy/TUN)"
        ));
        assert!(rendered.contains(
            "Legacy Svcs  : BypaxService, BypathService (run 'bypax-cli service cleanup')"
        ));
    }

    #[test]
    fn doctor_human_macos_uses_launchd_service_format() {
        let payload = json!({
            "controlMode": "live",
            "platform": "macos",
            "core": {
                "installed": true,
                "version": "1.14.0",
                "binaryPath": "/Users/test/Library/Application Support/Bypax/core/sing-box"
            },
            "service": {
                "installed": true,
                "running": true,
                "connected": true
            },
            "driver": {
                "platform": "macos",
                "elevated": false,
                "dllLoaded": false,
                "driverOpened": false,
                "driverVersion": null,
                "error": "WinDivert is only used on Windows; macOS uses zero-cert launchd + utun path routing"
            },
            "netguard": {
                "armed": false
            }
        });

        let rendered = format_doctor_human(&payload);
        assert!(rendered.contains("Service      : name=com.bypax.service installed=true running=true plane1=true"));
        assert!(rendered.contains("Driver       : loaded=false opened=false version=- error=WinDivert is only used on Windows; macOS uses zero-cert launchd + utun path routing"));
        assert!(!rendered.contains("gui_bound_worker"));
    }

    #[test]
    fn service_subcommand_help_reflects_windows_legacy_cleanup_and_macos_launchd() {
        let cmd = Cli::command();
        let svc = cmd
            .find_subcommand("service")
            .expect("service subcommand exists");
        let about = svc
            .get_about()
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            about.contains("(Windows legacy cleanup / macOS launchd)"),
            "unexpected service about text: {about}"
        );
        assert!(!about.contains("Windows BypaxService"));
    }

    #[test]
    fn service_status_human_formats_windows_and_macos_accurately() {
        let win_clean = ServiceStatusReport {
            platform: "windows".to_string(),
            service_name: "BypaxService".to_string(),
            installed: false,
            running: false,
            state: "not_installed".to_string(),
            legacy_services: Vec::new(),
            binary_path: None,
        };
        let win_out = format_service_status_human(&win_clean);
        assert!(win_out.contains("mode=gui_bound_worker"));
        assert!(!win_out.contains("BypaxService"));

        let win_legacy = ServiceStatusReport {
            legacy_services: vec!["BypaxService".to_string()],
            ..win_clean
        };
        let win_legacy_out = format_service_status_human(&win_legacy);
        assert!(win_legacy_out.contains("legacy=[BypaxService]"));
        assert!(win_legacy_out.contains("bypax-cli service cleanup"));

        let mac = ServiceStatusReport {
            platform: "macos".to_string(),
            service_name: "com.bypax.service".to_string(),
            installed: true,
            running: true,
            state: "running".to_string(),
            legacy_services: Vec::new(),
            binary_path: None,
        };
        assert_eq!(
            format_service_status_human(&mac),
            "Service 'com.bypax.service' (macos): installed=true running=true state=running"
        );
    }

    #[test]
    fn ctl_dns_set_remote_dns_flag_does_not_collide_with_global_remote_router_flag() {
        let parsed = Cli::try_parse_from([
            "bypax-cli",
            "--remote",
            "http://198.51.100.10:9091",
            "ctl",
            "dns",
            "set",
            "--remote-dns",
            "https://example.com/doh/dns-query",
            "--detour",
            "direct",
        ])
        .expect("parse cli with both --remote and --remote-dns");
        assert_eq!(parsed.remote.as_deref(), Some("http://198.51.100.10:9091"));
        match parsed.command {
            Commands::Ctl { action } => match *action {
                CtlAction::Dns {
                    action: DnsAction::Set(args),
                } => {
                    assert_eq!(
                        args.remote_dns.as_deref(),
                        Some("https://example.com/doh/dns-query")
                    );
                    assert_eq!(args.detour.as_deref(), Some("direct"));
                }
                other => panic!("unexpected ctl action: {:?}", other),
            },
            other => panic!("unexpected command: {:?}", other),
        }
    }
}
