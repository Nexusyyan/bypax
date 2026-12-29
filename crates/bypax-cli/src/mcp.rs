//! Official `rmcp` 3.x Stdio MCP server over `AgentClient`.
//!
//! Exposes all 20 `bypax_*` domain tools plus the 3 standard AI-First tools
//! (`doctor`, `status`, `tail_logs`), with full MCP tool annotations, server
//! `instructions`, `dry_run` preview on mutations, explicit `confirm: true`
//! gating on destructive deletions, audit trail logging (`source = "mcp"`),
//! and structured `{ok, data/error:{code,message,hint}}` tool envelopes.

use crate::agent::AgentClient;
use crate::error::{AppError, AppResult, AuditSource};
use bypax_ipc::{AppProxyRuleWire, CtlRequest, DnsConfigPatch, DomainOverrideWire};
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
    transport::stdio,
    ErrorData as McpError, ServerHandler, ServiceExt,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub const MCP_SERVER_NAME: &str = "bypax-mcp";

fn default_true() -> bool {
    true
}

fn default_tail_lines() -> usize {
    50
}

fn default_test_port() -> u16 {
    443
}

fn default_test_protocol() -> String {
    "tcp".to_string()
}

fn default_target_follow() -> String {
    "follow".to_string()
}

fn wrap(result: AppResult) -> Result<CallToolResult, McpError> {
    Ok(match result {
        Ok(data) => CallToolResult::structured(json!({ "ok": true, "data": data })),
        // Domain errors are returned as structured tool results (`isError: true`)
        // so agents can inspect `error.code` and `error.hint` and recover.
        Err(err) => CallToolResult::structured_error(err.to_json()),
    })
}

fn resolve_toggle_bool(
    enabled: Option<bool>,
    action: Option<&str>,
) -> Result<bool, AppError> {
    if let Some(b) = enabled {
        return Ok(b);
    }
    if let Some(s) = action {
        match s.trim().to_ascii_lowercase().as_str() {
            "start" | "on" | "enable" | "true" => return Ok(true),
            "stop" | "off" | "disable" | "false" => return Ok(false),
            other => {
                return Err(AppError::new(
                    "INVALID_ARGUMENT",
                    format!(
                        "invalid 'action' value '{other}': expected start/stop or boolean 'enabled'"
                    ),
                    "Pass enabled=true|false (or action='start'|'stop').",
                ))
            }
        }
    }
    Err(AppError::new(
        "INVALID_ARGUMENT",
        "missing required boolean argument 'enabled'",
        "Pass enabled=true or enabled=false.",
    ))
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ToggleArgs {
    /// Set true to enable/start or false to disable/stop.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Legacy alias for enabled: start|stop|on|off.
    #[serde(default)]
    pub action: Option<String>,
    /// Preview the change without writing state or toggling live services.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct SetModeArgs {
    /// Routing mode: rule, global, or direct.
    pub mode: String,
    /// Preview the mode switch without persisting or hot-reloading.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ListNodesArgs {
    /// Optional subscription/group substring filter.
    #[serde(default)]
    pub group: Option<String>,
    /// Optional 2-letter region filter (for example US, JP, SG, HK).
    #[serde(default)]
    pub region: Option<String>,
    /// Optional substring filter across remark, server, and ID.
    #[serde(default)]
    pub query: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct SelectNodeArgs {
    /// Node ID, `chain:<id>`, or `group:<id>` to activate as the main exit.
    pub node_id: String,
    /// Validate target existence without changing the active node.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct UpdateDnsConfigArgs {
    /// Local / direct DNS server (e.g. 223.5.5.5 or https://dns.alidns.com/dns-query).
    #[serde(default)]
    pub dns_local_server: Option<String>,
    /// Remote / proxy DNS server (e.g. https://1.1.1.1/dns-query).
    #[serde(default)]
    pub dns_remote_server: Option<String>,
    /// Bootstrap DNS server IP for resolving DoH/DoT hostnames.
    #[serde(default)]
    pub dns_bootstrap_server: Option<String>,
    /// Remote DNS outbound detour: main, direct, auto:<REGION>, group:<id>, chain:<id>, or <node_id>.
    #[serde(default)]
    pub dns_remote_detour: Option<String>,
    /// DNS strategy: prefer_ipv4, ipv4_only, prefer_ipv6, or ipv6_only.
    #[serde(default)]
    pub dns_strategy: Option<String>,
    /// Enable or disable FakeIP mode.
    #[serde(default)]
    pub dns_fake_ip: Option<bool>,
    /// FakeIP IPv4 CIDR range.
    #[serde(default)]
    pub dns_fake_ip_inet4: Option<String>,
    /// FakeIP IPv6 CIDR range.
    #[serde(default)]
    pub dns_fake_ip_inet6: Option<String>,
    /// Disable DNS response cache.
    #[serde(default)]
    pub dns_disable_cache: Option<bool>,
    /// Disable DNS cache TTL expiration.
    #[serde(default)]
    pub dns_disable_expire: Option<bool>,
    /// Enable DNS reverse IP-to-domain mapping.
    #[serde(default)]
    pub dns_reverse_mapping: Option<bool>,
    /// DNS cache capacity (64..=65536).
    #[serde(default)]
    pub dns_cache_capacity: Option<u32>,
    /// EDNS Client Subnet CIDR (pass empty string "" to clear).
    #[serde(default)]
    pub dns_client_subnet: Option<String>,
    /// Preview the DNS change without persisting or reloading.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TestLatencyArgs {
    /// Latency test kind (`real` or `real_delay`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Optional list of node IDs to test; omit to test all nodes.
    #[serde(default)]
    pub node_ids: Vec<String>,
    /// Preview which nodes would be probed without executing network probes.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RefreshSubscriptionsArgs {
    /// Optional subscription ID or name; omit to refresh all subscriptions.
    #[serde(default)]
    pub subscription_id: Option<String>,
    /// Preview without fetching remote subscription payloads.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TestRouteArgs {
    /// Domain, URL, or IP address to evaluate.
    #[serde(default)]
    pub target: Option<String>,
    /// Legacy alias for target.
    #[serde(default)]
    pub input: Option<String>,
    /// Optional process name context.
    #[serde(default)]
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ListConnectionsArgs {
    /// Optional capture source filter: sys_proxy, app_proxy, tun, or dedicated_port.
    #[serde(default)]
    pub source: Option<String>,
    /// Optional substring filter on process, host, or rule.
    #[serde(default)]
    pub query: Option<String>,
    /// Legacy alias for query.
    #[serde(default)]
    pub process: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TailLogsArgs {
    /// Number of most recent JSONL log lines to return (1-500).
    #[serde(default = "default_tail_lines")]
    pub lines: usize,
    /// Optional minimum severity filter (TRACE, DEBUG, INFO, WARN, ERROR).
    #[serde(default)]
    pub min_level: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct GetLogsArgs {
    /// Optional minimum severity filter (INFO, WARN, ERROR).
    #[serde(default)]
    pub min_level: Option<String>,
    /// Alias for min_level.
    #[serde(default)]
    pub level: Option<String>,
    /// Maximum log entries to return (1-500).
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum DomainOverrideInput {
    /// Shorthand string such as `"direct:*.corp.internal"` or `"*.openai.com"`.
    Text(String),
    /// Explicit `{pattern, action}` domain override object.
    Object {
        pattern: String,
        #[serde(default)]
        action: Option<String>,
    },
}

fn convert_domain_overrides(items: Vec<DomainOverrideInput>) -> Vec<DomainOverrideWire> {
    let mut out = Vec::new();
    for item in items {
        match item {
            DomainOverrideInput::Text(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some((prefix, pat)) = trimmed.split_once(':') {
                    let low = prefix.trim().to_ascii_lowercase();
                    if matches!(low.as_str(), "proxy" | "direct" | "reject" | "block") {
                        out.push(DomainOverrideWire {
                            pattern: pat.trim().to_string(),
                            action: if low == "block" {
                                "reject".to_string()
                            } else {
                                low
                            },
                        });
                        continue;
                    }
                }
                out.push(DomainOverrideWire {
                    pattern: trimmed.to_string(),
                    action: "proxy".to_string(),
                });
            }
            DomainOverrideInput::Object { pattern, action } => {
                let pat = pattern.trim();
                if pat.is_empty() {
                    continue;
                }
                let act = action.as_deref().map(str::trim).unwrap_or("proxy");
                let norm = if act.eq_ignore_ascii_case("block") {
                    "reject".to_string()
                } else {
                    act.to_ascii_lowercase()
                };
                out.push(DomainOverrideWire {
                    pattern: pat.to_string(),
                    action: norm,
                });
            }
        }
    }
    out
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AppUpsertRuleArgs {
    /// Optional existing rule ID to update in place.
    #[serde(default)]
    pub id: Option<String>,
    /// Human-readable rule name.
    pub name: String,
    /// Whether the rule is enabled (defaults to true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Rule priority (lower numbers evaluate first).
    #[serde(default)]
    pub priority: i32,
    /// Optional built-in preset identifier.
    #[serde(default)]
    pub preset_id: Option<String>,
    /// Process executable names to match (for example Cursor.exe).
    #[serde(default)]
    pub process_names: Vec<String>,
    /// Executable path prefixes to match.
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    /// Substrings matched against the executable path.
    #[serde(default)]
    pub path_contains: Vec<String>,
    /// macOS `.app` bundle paths to match.
    #[serde(default)]
    pub mac_bundle_paths: Vec<String>,
    /// Whether child processes inherit this rule (defaults to true).
    #[serde(default = "default_true")]
    pub include_children: bool,
    /// L7 domain overrides (`{pattern, action}` objects or `"action:pattern"` strings).
    #[serde(default)]
    pub domains: Vec<DomainOverrideInput>,
    /// Destination IP CIDRs to match.
    #[serde(default)]
    pub dst_cidrs: Vec<String>,
    /// Destination TCP/UDP ports to match.
    #[serde(default)]
    pub dst_ports: Vec<u16>,
    /// Protocols (`tcp`, `udp`).
    #[serde(default)]
    pub protocols: Vec<String>,
    /// Outbound target: follow | main | auto:<region> | node:<id> | chain:<id> | direct | reject.
    #[serde(default = "default_target_follow")]
    pub target: String,
    /// Preview the rule change without writing to SQLite or reloading live capture.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AppDeleteRuleArgs {
    /// Rule ID or exact rule name to delete.
    #[serde(default)]
    pub id: Option<String>,
    /// Alias for id.
    #[serde(default)]
    pub selector: Option<String>,
    /// Alias for id.
    #[serde(default)]
    pub name: Option<String>,
    /// Explicit safety confirmation required to delete a rule (must be true unless dry_run=true).
    #[serde(default)]
    pub confirm: bool,
    /// Preview which rule would be deleted without removing it.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AppTestRuleArgs {
    /// Process executable name.
    #[serde(default)]
    pub process_name: Option<String>,
    /// Full executable path.
    #[serde(default)]
    pub exe_path: Option<String>,
    /// Target hostname or TLS SNI.
    #[serde(default)]
    pub host: Option<String>,
    /// Destination IP address.
    #[serde(default)]
    pub dst_ip: Option<String>,
    /// Destination port (defaults to 443).
    #[serde(default = "default_test_port")]
    pub dst_port: u16,
    /// Transport protocol (`tcp` or `udp`, defaults to `tcp`).
    #[serde(default = "default_test_protocol")]
    pub protocol: String,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ListProcessesArgs {
    /// Optional case-insensitive filter on process name or executable path.
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Clone)]
pub struct BypaxMcp {
    client: Arc<AgentClient>,
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl BypaxMcp {
    pub fn new(client: Arc<AgentClient>) -> Self {
        Self {
            client,
            tool_router: Self::tool_router(),
        }
    }

    async fn dispatch_mut(&self, req: CtlRequest, dry_run: bool) -> Result<CallToolResult, McpError> {
        if dry_run {
            wrap(self.client.preview_mutation(&req).await)
        } else {
            wrap(self.client.execute_audited(req, AuditSource::Mcp).await)
        }
    }

    /// Run read-only self-diagnostics covering profile, SQLite WAL storage, config validity, permissions, core binary, NetGuard, and updater channel.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn doctor(&self) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(CtlRequest::Doctor, AuditSource::Mcp)
                .await,
        )
    }

    /// Return a read-only runtime snapshot including redacted config summary, takeover state, window/tray state, and last error.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn status(&self) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(CtlRequest::Status, AuditSource::Mcp)
                .await,
        )
    }

    /// Return the most recent structured daily JSONL log lines from the active profile.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn tail_logs(
        &self,
        Parameters(req): Parameters<TailLogsArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(self.client.tail_logs(req.lines, req.min_level).await)
    }

    // --- Core & Nodes (9) ---

    /// Return live or offline Bypax status: core state, route mode, takeover mode, service status, redacted config summary, window/tray state, and counts.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_status(&self) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(CtlRequest::Status, AuditSource::Mcp)
                .await,
        )
    }

    /// Start or stop the Bypax proxy core with preflight validation. Set dry_run=true to preview.
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_toggle_core(
        &self,
        Parameters(req): Parameters<ToggleArgs>,
    ) -> Result<CallToolResult, McpError> {
        let enabled = match resolve_toggle_bool(req.enabled, req.action.as_deref()) {
            Ok(v) => v,
            Err(err) => return wrap(Err(err)),
        };
        self.dispatch_mut(CtlRequest::ToggleCore { enabled }, req.dry_run)
            .await
    }

    /// Switch active routing mode (rule, global, or direct) without restarting the core when live. Set dry_run=true to preview.
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_set_mode(
        &self,
        Parameters(req): Parameters<SetModeArgs>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch_mut(CtlRequest::SetMode { mode: req.mode }, req.dry_run)
            .await
    }

    /// Enable or disable OS system proxy safely with NetGuard snapshot rollback protection. Set dry_run=true to preview.
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_toggle_system_proxy(
        &self,
        Parameters(req): Parameters<ToggleArgs>,
    ) -> Result<CallToolResult, McpError> {
        let enabled = match resolve_toggle_bool(req.enabled, req.action.as_deref()) {
            Ok(v) => v,
            Err(err) => return wrap(Err(err)),
        };
        self.dispatch_mut(CtlRequest::ToggleSystemProxy { enabled }, req.dry_run)
            .await
    }

    /// Enable or disable Global TUN capture (mutually exclusive with App Proxy; preserves saved app rules). Set dry_run=true to preview.
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_toggle_tun(
        &self,
        Parameters(req): Parameters<ToggleArgs>,
    ) -> Result<CallToolResult, McpError> {
        let enabled = match resolve_toggle_bool(req.enabled, req.action.as_deref()) {
            Ok(v) => v,
            Err(err) => return wrap(Err(err)),
        };
        self.dispatch_mut(CtlRequest::ToggleTun { enabled }, req.dry_run)
            .await
    }

    /// List configured proxy nodes with optional group, region, and search query filters.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_list_nodes(
        &self,
        Parameters(req): Parameters<ListNodesArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(
                    CtlRequest::ListNodes {
                        group: req.group,
                        region: req.region,
                        query: req.query,
                    },
                    AuditSource::Mcp,
                )
                .await,
        )
    }

    /// Select the active main exit node by ID or `chain:<id>` (0ms hot-switch when GUI is running). Set dry_run=true to validate only.
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_select_node(
        &self,
        Parameters(req): Parameters<SelectNodeArgs>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch_mut(
            CtlRequest::SelectNode {
                node_id: req.node_id,
            },
            req.dry_run,
        )
        .await
    }

    /// Run concurrent isolated real-delay latency tests across selected or all nodes. Set dry_run=true to preview.
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_test_latency(
        &self,
        Parameters(req): Parameters<TestLatencyArgs>,
    ) -> Result<CallToolResult, McpError> {
        let kind = req.kind.unwrap_or_else(|| "real".to_string());
        self.dispatch_mut(
            CtlRequest::TestLatency {
                node_ids: req.node_ids,
                kind,
            },
            req.dry_run,
        )
        .await
    }

    /// Refresh one subscription by ID or all configured subscriptions and reload core if running. Set dry_run=true to preview.
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = false))]
    async fn bypax_refresh_subscriptions(
        &self,
        Parameters(req): Parameters<RefreshSubscriptionsArgs>,
    ) -> Result<CallToolResult, McpError> {
        self.dispatch_mut(
            CtlRequest::RefreshSubscriptions {
                subscription_id: req.subscription_id,
            },
            req.dry_run,
        )
        .await
    }

    // --- Routing & Monitor (5) ---

    /// List configured traffic routing rules in priority order.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_list_route_rules(&self) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(CtlRequest::ListRouteRules, AuditSource::Mcp)
                .await,
        )
    }

    /// Dry-run domain or IP routing evaluation and return the matched rule, resolved exit, and DNS server.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_test_route(
        &self,
        Parameters(req): Parameters<TestRouteArgs>,
    ) -> Result<CallToolResult, McpError> {
        let input = req
            .target
            .or(req.input)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let Some(input) = input else {
            return wrap(Err(AppError::new(
                "INVALID_ARGUMENT",
                "missing required string argument 'target'",
                "Pass target with a domain, URL, or IP address (for example target='https://github.com').",
            )));
        };
        wrap(
            self.client
                .execute_audited(
                    CtlRequest::TestRoute {
                        input,
                        process_name: req.process_name,
                    },
                    AuditSource::Mcp,
                )
                .await,
        )
    }

    /// List live active connections with attributed ancestor/process names and capture source.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_list_connections(
        &self,
        Parameters(req): Parameters<ListConnectionsArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(
                    CtlRequest::ListConnections {
                        source: req.source,
                        query: req.query.or(req.process),
                    },
                    AuditSource::Mcp,
                )
                .await,
        )
    }

    /// Retrieve recent structured diagnostic logs from Bypax (live GUI ring + daily JSONL log files).
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_get_logs(
        &self,
        Parameters(req): Parameters<GetLogsArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(
                    CtlRequest::GetLogs {
                        level: req.min_level.or(req.level),
                        limit: req.limit,
                    },
                    AuditSource::Mcp,
                )
                .await,
        )
    }

    /// Run full environment diagnostics covering core binary, SQLite WAL storage, Plane 1 service, WinDivert/launchd status, NetGuard, and updater channel.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_doctor(&self) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(CtlRequest::Doctor, AuditSource::Mcp)
                .await,
        )
    }

    // --- App Proxy (6) ---

    /// Enable or disable per-application capture (mutually exclusive with Global TUN). Set dry_run=true to preview.
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_app_toggle(
        &self,
        Parameters(req): Parameters<ToggleArgs>,
    ) -> Result<CallToolResult, McpError> {
        let enabled = match resolve_toggle_bool(req.enabled, req.action.as_deref()) {
            Ok(v) => v,
            Err(err) => return wrap(Err(err)),
        };
        self.dispatch_mut(CtlRequest::AppToggle { enabled }, req.dry_run)
            .await
    }

    /// List all per-application capture rules in top-to-bottom priority order.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_app_list_rules(&self) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(CtlRequest::AppListRules, AuditSource::Mcp)
                .await,
        )
    }

    /// Create or update a per-application capture rule (process tree, paths, macOS .app bundles, L7 domain overrides, target) and hot-reload. Set dry_run=true to preview.
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_app_upsert_rule(
        &self,
        Parameters(req): Parameters<AppUpsertRuleArgs>,
    ) -> Result<CallToolResult, McpError> {
        let rule = AppProxyRuleWire {
            id: req.id.unwrap_or_default(),
            name: req.name,
            enabled: req.enabled,
            priority: req.priority,
            preset_id: req.preset_id,
            process_names: req.process_names,
            path_prefixes: req.path_prefixes,
            path_contains: req.path_contains,
            mac_bundle_paths: req.mac_bundle_paths,
            ignored_external_children: Vec::new(),
            include_children: req.include_children,
            domains: convert_domain_overrides(req.domains),
            dst_cidrs: req.dst_cidrs,
            dst_ports: req.dst_ports,
            protocols: req.protocols,
            target: req.target,
        };
        self.dispatch_mut(CtlRequest::AppUpsertRule { rule }, req.dry_run)
            .await
    }

    /// Permanently delete a per-application capture rule by ID or exact name. Requires confirm=true unless dry_run=true.
    #[tool(annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = true))]
    async fn bypax_app_delete_rule(
        &self,
        Parameters(req): Parameters<AppDeleteRuleArgs>,
    ) -> Result<CallToolResult, McpError> {
        let id = req
            .id
            .or(req.selector)
            .or(req.name)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let Some(id) = id else {
            return wrap(Err(AppError::new(
                "INVALID_ARGUMENT",
                "missing required string argument 'id'",
                "Pass id (rule ID or exact rule name). Call bypax_app_list_rules to inspect rules.",
            )));
        };
        if req.dry_run {
            return wrap(
                self.client
                    .preview_mutation(&CtlRequest::AppDeleteRule { id })
                    .await,
            );
        }
        if !req.confirm {
            return wrap(Err(AppError::new(
                "CONFIRMATION_REQUIRED",
                format!("CONFIRMATION_REQUIRED: refusing to delete app proxy rule '{id}' without confirm=true"),
                "Retry with confirm=true to delete this rule, or pass dry_run=true to preview.",
            )));
        }
        wrap(
            self.client
                .execute_audited(CtlRequest::AppDeleteRule { id }, AuditSource::Mcp)
                .await,
        )
    }

    /// Dry-run the 3-step per-application rule evaluator (L4 process/path -> L7 domain override -> final exit target).
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_app_test_rule(
        &self,
        Parameters(req): Parameters<AppTestRuleArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(
                    CtlRequest::AppTestRule {
                        process_name: req.process_name,
                        exe_path: req.exe_path,
                        host: req.host,
                        dst_ip: req.dst_ip,
                        dst_port: req.dst_port,
                        protocol: req.protocol,
                    },
                    AuditSource::Mcp,
                )
                .await,
        )
    }

    /// List running OS processes with PID, PPID, executable path, ancestor lineage, and matched Bypax app rule.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_list_processes(
        &self,
        Parameters(req): Parameters<ListProcessesArgs>,
    ) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(
                    CtlRequest::ListProcesses { filter: req.filter },
                    AuditSource::Mcp,
                )
                .await,
        )
    }

    /// Read current DNS upstream servers, remote DNS detour, strategy, FakeIP settings, static hosts, and custom DNS rules.
    #[tool(annotations(read_only_hint = true, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_get_dns_config(&self) -> Result<CallToolResult, McpError> {
        wrap(
            self.client
                .execute_audited(CtlRequest::GetDnsConfig, AuditSource::Mcp)
                .await,
        )
    }

    /// Update one or more DNS configuration fields (including remote DNS server, remote DNS detour to direct/main/group/chain/node, bootstrap DNS, strategy, or FakeIP).
    #[tool(annotations(read_only_hint = false, destructive_hint = false, idempotent_hint = true))]
    async fn bypax_update_dns_config(
        &self,
        Parameters(req): Parameters<UpdateDnsConfigArgs>,
    ) -> Result<CallToolResult, McpError> {
        let patch = DnsConfigPatch {
            dns_local_server: req.dns_local_server,
            dns_remote_server: req.dns_remote_server,
            dns_bootstrap_server: req.dns_bootstrap_server,
            dns_remote_detour: req.dns_remote_detour,
            dns_strategy: req.dns_strategy,
            dns_fake_ip: req.dns_fake_ip,
            dns_fake_ip_inet4: req.dns_fake_ip_inet4,
            dns_fake_ip_inet6: req.dns_fake_ip_inet6,
            dns_disable_cache: req.dns_disable_cache,
            dns_disable_expire: req.dns_disable_expire,
            dns_reverse_mapping: req.dns_reverse_mapping,
            dns_cache_capacity: req.dns_cache_capacity,
            dns_client_subnet: req.dns_client_subnet,
        };
        if patch.is_empty() {
            return wrap(Err(AppError::new(
                "INVALID_ARGUMENT",
                "No DNS fields specified to update",
                "Provide at least one DNS field (for example dns_remote_detour or dns_remote_server).",
            )));
        }
        self.dispatch_mut(CtlRequest::UpdateDnsConfig { patch }, req.dry_run)
            .await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for BypaxMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                MCP_SERVER_NAME,
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Call doctor (or bypax_doctor) first when something fails. \
                 Use status (or bypax_status) for a read-only runtime snapshot and tail_logs for JSONL logs. \
                 Mutating tools accept dry_run=true to preview without writing. \
                 Destructive tools (such as bypax_app_delete_rule) require confirm=true. \
                 Tool errors return {ok:false,error:{code,message,hint}}; follow hint to recover.",
            )
    }
}

/// Runs the official `rmcp` 3.x Stdio MCP server backed by `AgentClient`.
///
/// Caller MUST ensure all tracing/logging is routed exclusively to JSONL files + `stderr`
/// so `stdout` carries ONLY valid MCP JSON-RPC frames.
pub async fn run_mcp_stdio(client: AgentClient) -> anyhow::Result<()> {
    let service = BypaxMcp::new(Arc::new(client)).serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

/// Builds a ready-to-paste MCP client configuration snippet (`bypax-cli mcp --print-config`).
pub fn build_mcp_print_config(profile_override: Option<&std::path::Path>) -> Value {
    let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("bypax-cli"));
    let mut args = Vec::new();
    if let Some(dir) = profile_override {
        args.push("--profile".to_string());
        args.push(dir.display().to_string());
    }
    args.push("mcp".to_string());
    json!({
        "mcpServers": {
            "bypax": {
                "command": exe.display().to_string(),
                "args": args
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn mcp_router_exposes_all_23_tools_with_annotations_and_instructions() {
        let dir = tempdir().unwrap();
        let client = AgentClient::new(None, None, Some(dir.path().to_path_buf())).unwrap();
        let server = BypaxMcp::new(Arc::new(client));

        let info = server.get_info();
        assert_eq!(info.server_info.name, MCP_SERVER_NAME);
        assert!(
            info.instructions
                .as_deref()
                .is_some_and(|s| s.contains("doctor") && s.contains("dry_run") && s.contains("confirm=true")),
            "missing instructions: {:?}",
            info.instructions
        );

        let tools = server.tool_router.list_all();
        assert_eq!(tools.len(), 25, "expected 22 bypax_* + 3 standard AI-First tools");
        for tool in &tools {
            let ann = tool
                .annotations
                .as_ref()
                .unwrap_or_else(|| panic!("tool {} missing annotations", tool.name));
            assert!(
                ann.read_only_hint.is_some(),
                "tool {} missing read_only_hint",
                tool.name
            );
            if tool.name == "bypax_app_delete_rule" {
                assert_eq!(ann.destructive_hint, Some(true));
            }
        }
    }

    #[test]
    fn print_config_contains_mcp_servers_bypax() {
        let cfg = build_mcp_print_config(None);
        assert!(cfg["mcpServers"]["bypax"]["command"].is_string());
        assert_eq!(cfg["mcpServers"]["bypax"]["args"], json!(["mcp"]));
    }
}
