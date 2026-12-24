import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open } from "@tauri-apps/plugin-dialog";
import type {
  AppPresetStatus,
  AppProxyRule,
  AppRulesMutationResult,
  AppRuleTestQuery,
  AppRuleTestTrace,
  AppSettings,
  AppUpdateCheckReport,
  AppUpdateState,
  ApplyStrategyResult,
  BatchAssignRoutingPayload,
  BootstrapPayload,
  CaptureMode,
  ChainMutationResult,
  CliIntegrationInfo,
  CompileOutput,
  ConnectionHistoryPage,
  ConnectProxyResult,
  CoreDownloadProgressEvent,
  CoreInfo,
  CoreUpdateCheckReport,
  DriverProbeDto,
  ExitIpInfo,
  ExitIpProviderId,
  ExitIpReport,
  ExternalChildAlert,
  GatewayStatusDto,
  GeoSyncReport,
  GroupMutationResult,
  ImportSummary,
  InboundPort,
  InstalledAppItem,
  InstanceConflictEvent,
  LatencyProgressEvent,
  LatencyResult,
  LiveGroupStatus,
  LiveMonitorPayload,
  LiveTrafficPayload,
  NodeIR,
  OutboundGroup,
  PlatformTrafficPayload,
  PreflightReport,
  PrivilegedServiceStatus,
  ProcessInfoDto,
  ProxyChain,
  RouteMode,
  RouteRegressionCase,
  RouteRegressionRunReport,
  RouteTestResult,
  RulePresetSpec,
  RuleSetStatus,
  RuleSetSyncProgressEvent,
  SelectNodeResult,
  ServiceActionKind,
  SetCaptureModeResult,
  SimpleRoutingRule,
  SpeedTestProgressEvent,
  SpeedTestRunResult,
  SubscriptionCommitResult,
  SubscriptionExportUrlDto,
  SubscriptionGroup,
  SubscriptionRefreshPreview,
  SubscriptionUndoInfo,
  SubscriptionUndoResult,
  SyncRuleSetsResult,
  TraySnapshotPayload,
  UpdateApplyResult,
  XraySidecarInfo,
} from "../types";

type MockBackendType = typeof import("./mockState").mockBackend;
let cachedMockBackend: MockBackendType | null = null;

async function loadMockBackend(): Promise<MockBackendType> {
  if (!cachedMockBackend) {
    const mod = await import("./mockState");
    cachedMockBackend = mod.mockBackend;
  }
  return cachedMockBackend;
}

const WEB_TOKEN_STORAGE_KEY = "bypax-web-token";

interface BypaxWindowGlobals {
  __TAURI_INTERNALS__?: unknown;
  __BYPAX_WEB__?: boolean;
  __BYPAX_RUNTIME__?: string;
}

export class WebAuthError extends Error {
  readonly code = "AUTH_REQUIRED";

  constructor(message = "Authentication required") {
    super(message);
    this.name = "WebAuthError";
  }
}

export function isWebAuthError(err: unknown): boolean {
  if (err instanceof WebAuthError) return true;
  if (typeof err === "object" && err !== null && "code" in err) {
    return (err as { code?: unknown }).code === "AUTH_REQUIRED";
  }
  return false;
}

function isTauriEnv(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function isWebRuntime(): boolean {
  if (typeof window === "undefined" || isTauriEnv()) return false;
  return Boolean((window as unknown as BypaxWindowGlobals).__BYPAX_WEB__);
}

function getWebToken(): string {
  if (typeof window === "undefined") return "";
  try {
    const sess = window.sessionStorage.getItem(WEB_TOKEN_STORAGE_KEY);
    if (sess) return sess;
    return window.localStorage.getItem(WEB_TOKEN_STORAGE_KEY) ?? "";
  } catch {
    return "";
  }
}

function setWebToken(token: string, persist = true): void {
  if (typeof window === "undefined") return;
  const trimmed = token.trim();
  try {
    if (!trimmed) {
      window.sessionStorage.removeItem(WEB_TOKEN_STORAGE_KEY);
      window.localStorage.removeItem(WEB_TOKEN_STORAGE_KEY);
    } else if (persist) {
      window.localStorage.setItem(WEB_TOKEN_STORAGE_KEY, trimmed);
      window.sessionStorage.removeItem(WEB_TOKEN_STORAGE_KEY);
    } else {
      window.sessionStorage.setItem(WEB_TOKEN_STORAGE_KEY, trimmed);
      window.localStorage.removeItem(WEB_TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage errors
  }
  restartWebSse();
}

function clearWebToken(): void {
  setWebToken("", false);
}

// Shared EventSource multiplex for Router Web UI live updates
type SseListener = (payload: unknown) => void;
const sseListeners = new Map<string, Set<SseListener>>();
let sharedEventSource: EventSource | null = null;
let sseBoundToken = "";

let sseConnectGen = 0;

function closeWebSse(): void {
  sseConnectGen += 1;
  if (sharedEventSource) {
    sharedEventSource.close();
    sharedEventSource = null;
    sseBoundToken = "";
  }
}

function bindWebSse(url: string): void {
  const es = new EventSource(url);
  const dispatch = (eventName: string) => (ev: MessageEvent) => {
    const set = sseListeners.get(eventName);
    if (!set || set.size === 0) return;
    let parsed: unknown = null;
    try {
      parsed = ev.data ? JSON.parse(ev.data) : null;
    } catch {
      parsed = ev.data;
    }
    set.forEach((fn) => fn(parsed));
  };
  es.addEventListener("bypax-state-sync", dispatch("bypax-state-sync"));
  es.addEventListener("bypax-latency-progress", dispatch("bypax-latency-progress"));
  es.addEventListener("bypax-core-download-progress", dispatch("bypax-core-download-progress"));
  es.addEventListener("bypax-xray-download-progress", dispatch("bypax-xray-download-progress"));
  es.addEventListener("bypax-ruleset-sync-progress", dispatch("bypax-ruleset-sync-progress"));
  es.addEventListener("bypax-speedtest-progress", dispatch("bypax-speedtest-progress"));
  sharedEventSource = es;
}

function ensureWebSse(): void {
  if (!isWebRuntime() || typeof EventSource === "undefined") return;
  let totalListeners = 0;
  sseListeners.forEach((set) => {
    totalListeners += set.size;
  });
  if (totalListeners === 0) {
    closeWebSse();
    return;
  }
  const token = getWebToken();
  if (!token) {
    closeWebSse();
    return;
  }
  if (sharedEventSource && sseBoundToken === token) return;
  closeWebSse();
  sseBoundToken = token;
  const myGen = sseConnectGen;
  void (async () => {
    try {
      const resp = await fetch("/api/events/ticket", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      if (myGen !== sseConnectGen) return;
      if (resp.ok) {
        const data = (await resp.json()) as { ticket?: string };
        if (myGen !== sseConnectGen) return;
        if (data.ticket) {
          bindWebSse(`/api/events?ticket=${encodeURIComponent(data.ticket)}`);
          return;
        }
      }
      if (resp.status === 404) {
        // Fallback only for older bypax-routerd servers without /api/events/ticket.
        bindWebSse(`/api/events?token=${encodeURIComponent(token)}`);
      }
    } catch {
      if (myGen === sseConnectGen) {
        sseBoundToken = "";
      }
    }
  })();
}

function restartWebSse(): void {
  closeWebSse();
  ensureWebSse();
}

function subscribeWebSse(eventName: string, listener: SseListener): () => void {
  let set = sseListeners.get(eventName);
  if (!set) {
    set = new Set();
    sseListeners.set(eventName, set);
  }
  set.add(listener);
  ensureWebSse();
  return () => {
    const current = sseListeners.get(eventName);
    if (current) {
      current.delete(listener);
      if (current.size === 0) sseListeners.delete(eventName);
    }
    ensureWebSse();
  };
}

async function webInvoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  const token = getWebToken();
  if (!token) {
    throw new WebAuthError("Missing API token");
  }
  const resp = await fetch(`/api/rpc/${encodeURIComponent(command)}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(args ?? {}),
  });
  if (resp.status === 401) {
    throw new WebAuthError("Invalid or expired API token");
  }
  const text = await resp.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }
  if (!resp.ok) {
    const errMsg =
      typeof parsed === "object" && parsed !== null && "error" in parsed
        ? String((parsed as { error?: unknown }).error)
        : `HTTP ${resp.status}: ${text || resp.statusText}`;
    throw new Error(errMsg);
  }
  return parsed as T;
}

async function invokeRpc<T>(
  command: string,
  args: Record<string, unknown> | undefined,
  mockFn: (mock: MockBackendType) => T | Promise<T>,
): Promise<T> {
  if (isTauriEnv()) {
    return args ? invoke<T>(command, args) : invoke<T>(command);
  }
  if (isWebRuntime()) {
    return webInvoke<T>(command, args);
  }
  return mockFn(await loadMockBackend());
}

export const api = {
  isDesktop: isTauriEnv,
  isWeb: isWebRuntime,
  getWebToken,
  setWebToken,
  clearWebToken,

  async verifyWebAuth(token: string): Promise<boolean> {
    if (!isWebRuntime()) return true;
    const trimmed = token.trim();
    if (!trimmed) return false;
    const resp = await fetch("/api/auth/verify", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${trimmed}`,
      },
    });
    return resp.ok;
  },

  async getBootstrapState(): Promise<BootstrapPayload> {
    return invokeRpc<BootstrapPayload>("get_bootstrap_state", undefined, (mock) =>
      mock.getBootstrapState(),
    );
  },

  // --- Router Gateway & Outbound Groups ---

  async getGatewayStatus(): Promise<GatewayStatusDto> {
    return invokeRpc<GatewayStatusDto>("get_gateway_status", undefined, (mock) =>
      mock.getGatewayStatus(),
    );
  },

  async syncGeoAndRulesets(tags: string[] = []): Promise<GeoSyncReport> {
    return invokeRpc<GeoSyncReport>("sync_geo_and_rulesets", { tags }, (mock) =>
      mock.syncGeoAndRulesets(),
    );
  },

  async listGroups(): Promise<OutboundGroup[]> {
    return invokeRpc<OutboundGroup[]>("list_groups", undefined, (mock) => mock.listGroups());
  },

  async saveGroup(group: OutboundGroup): Promise<GroupMutationResult> {
    return invokeRpc<GroupMutationResult>("save_group", { group }, (mock) =>
      mock.saveGroup(group),
    );
  },

  async deleteGroup(id: string): Promise<GroupMutationResult> {
    return invokeRpc<GroupMutationResult>("delete_group", { id }, (mock) =>
      mock.deleteGroup(id),
    );
  },

  async selectGroupMember(
    groupId: string,
    member: string,
  ): Promise<{ groupId: string; outboundTag: string; selected: string }> {
    return invokeRpc<{ groupId: string; outboundTag: string; selected: string }>(
      "select_group_member",
      { groupId, member },
      (mock) => mock.selectGroupMember(groupId, member),
    );
  },

  async probeGroupNow(groupId: string): Promise<LiveGroupStatus[]> {
    return invokeRpc<LiveGroupStatus[]>(
      "probe_group_now",
      { groupId },
      (mock) => mock.probeGroupNow(groupId),
    );
  },

  async exportSubscriptionUrl(
    host?: string,
    format = "base64",
  ): Promise<SubscriptionExportUrlDto> {
    return invokeRpc<SubscriptionExportUrlDto>(
      "export_subscription_url",
      { host: host || null, format },
      (mock) => mock.exportSubscriptionUrl(host, format),
    );
  },

  // --- Nodes & Subscriptions ---

  async importNodes(payload: string, groupName?: string): Promise<ImportSummary> {
    return invokeRpc<ImportSummary>("import_nodes", { payload, groupName }, (mock) =>
      mock.importNodes(payload, groupName),
    );
  },

  async importSubscription(
    name: string,
    url: string,
    autoUpdateHours?: number,
    userAgent?: string,
  ): Promise<SubscriptionGroup> {
    return invokeRpc<SubscriptionGroup>(
      "import_subscription",
      {
        name,
        url,
        autoUpdateHours: autoUpdateHours ?? null,
        userAgent: userAgent?.trim() || null,
      },
      (mock) => mock.importSubscription(name, url, autoUpdateHours, userAgent),
    );
  },

  async refreshSubscription(id: string): Promise<SubscriptionGroup> {
    return invokeRpc<SubscriptionGroup>("refresh_subscription", { id }, (mock) =>
      mock.refreshSubscription(id),
    );
  },

  async previewSubscriptionRefresh(id: string): Promise<SubscriptionRefreshPreview> {
    return invokeRpc<SubscriptionRefreshPreview>(
      "preview_subscription_refresh",
      { id },
      (mock) => mock.previewSubscriptionRefresh(id),
    );
  },

  async commitSubscriptionRefresh(
    id: string,
    previewToken: string,
  ): Promise<SubscriptionCommitResult> {
    return invokeRpc<SubscriptionCommitResult>(
      "commit_subscription_refresh",
      { id, previewToken },
      (mock) => mock.commitSubscriptionRefresh(id, previewToken),
    );
  },

  async cancelSubscriptionPreview(previewToken: string): Promise<boolean> {
    return invokeRpc<boolean>(
      "cancel_subscription_preview",
      { previewToken },
      (mock) => mock.cancelSubscriptionPreview(previewToken),
    );
  },

  async undoSubscriptionRefresh(id: string): Promise<SubscriptionUndoResult> {
    return invokeRpc<SubscriptionUndoResult>(
      "undo_subscription_refresh",
      { id },
      (mock) => mock.undoSubscriptionRefresh(id),
    );
  },

  async resolveLegacySubscriptionOwnership(
    id: string,
    claimUnowned: boolean,
  ): Promise<number> {
    return invokeRpc<number>(
      "resolve_legacy_subscription_ownership",
      { id, claimUnowned },
      (mock) => mock.resolveLegacySubscriptionOwnership(id, claimUnowned),
    );
  },

  async listSubscriptionUndos(): Promise<SubscriptionUndoInfo[]> {
    return invokeRpc<SubscriptionUndoInfo[]>(
      "list_subscription_undos",
      undefined,
      (mock) => mock.listSubscriptionUndos(),
    );
  },

  async updateSubscription(
    sub: SubscriptionGroup,
    refreshNow = false,
  ): Promise<SubscriptionGroup> {
    return invokeRpc<SubscriptionGroup>("update_subscription", { sub, refreshNow }, (mock) =>
      mock.updateSubscription(sub, refreshNow),
    );
  },

  async deleteSubscription(id: string, deleteNodes = false): Promise<void> {
    await invokeRpc<void>("delete_subscription", { id, deleteNodes }, (mock) => {
      mock.deleteSubscription(id, deleteNodes);
    });
  },

  async saveNode(node: NodeIR): Promise<NodeIR> {
    return invokeRpc<NodeIR>("save_node", { node }, (mock) => mock.saveNode(node));
  },

  async batchAssignRouting(payload: BatchAssignRoutingPayload): Promise<CompileOutput> {
    return invokeRpc<CompileOutput>("batch_assign_routing", { payload }, (mock) =>
      mock.batchAssignRouting(payload),
    );
  },

  async deleteNode(id: string): Promise<boolean> {
    return invokeRpc<boolean>("delete_node", { id }, (mock) => mock.deleteNode(id));
  },

  async selectMainNode(id: string): Promise<SelectNodeResult> {
    return invokeRpc<SelectNodeResult>("select_main_node", { id }, (mock) =>
      mock.selectMainNode(id),
    );
  },

  async setRouteMode(mode: RouteMode): Promise<CompileOutput> {
    return invokeRpc<CompileOutput>("set_route_mode", { mode }, (mock) =>
      mock.setRouteMode(mode),
    );
  },

  async toggleSystemProxy(enabled: boolean): Promise<CoreInfo> {
    if (!isTauriEnv()) return (await loadMockBackend()).toggleSystemProxy(enabled);
    return invoke<CoreInfo>("toggle_system_proxy", { enabled });
  },

  async toggleTun(enabled: boolean): Promise<CompileOutput> {
    if (!isTauriEnv()) {
      const res = (await loadMockBackend()).setCaptureMode(enabled ? "tun" : "off");
      return res.compiled;
    }
    return invoke<CompileOutput>("toggle_tun", { enabled });
  },

  async setCaptureMode(mode: CaptureMode): Promise<SetCaptureModeResult> {
    if (!isTauriEnv()) {
      await new Promise((r) => setTimeout(r, 120));
      return (await loadMockBackend()).setCaptureMode(mode);
    }
    return invoke<SetCaptureModeResult>("set_capture_mode", { mode });
  },

  // --- App Proxy & Privileged Service Commands (Desktop Only) ---

  async listAppProxyRules(): Promise<AppProxyRule[]> {
    if (!isTauriEnv()) return (await loadMockBackend()).getBootstrapState().appRules ?? [];
    return invoke<AppProxyRule[]>("list_app_proxy_rules");
  },

  async saveAppProxyRule(rule: AppProxyRule): Promise<AppRulesMutationResult> {
    if (!isTauriEnv()) return (await loadMockBackend()).saveAppRule(rule);
    return invoke<AppRulesMutationResult>("save_app_proxy_rule", { rule });
  },

  async deleteAppProxyRule(id: string): Promise<AppRulesMutationResult> {
    if (!isTauriEnv()) return (await loadMockBackend()).deleteAppRule(id);
    return invoke<AppRulesMutationResult>("delete_app_proxy_rule", { id });
  },

  async reorderAppProxyRules(ids: string[]): Promise<AppRulesMutationResult> {
    if (!isTauriEnv()) return (await loadMockBackend()).reorderAppRules(ids);
    return invoke<AppRulesMutationResult>("reorder_app_proxy_rules", { ids });
  },

  async listAppPresets(): Promise<AppPresetStatus[]> {
    if (!isTauriEnv()) return (await loadMockBackend()).listAppPresets();
    return invoke<AppPresetStatus[]>("list_app_presets");
  },

  async toggleAppPreset(
    presetId: string,
    enabled: boolean,
    target?: string,
  ): Promise<AppRulesMutationResult> {
    if (!isTauriEnv()) return (await loadMockBackend()).toggleAppPreset(presetId, enabled, target);
    return invoke<AppRulesMutationResult>("toggle_app_preset", {
      presetId,
      enabled,
      target: target ?? null,
    });
  },

  async testAppProxyRule(query: AppRuleTestQuery): Promise<AppRuleTestTrace> {
    if (!isTauriEnv()) return (await loadMockBackend()).testAppRule(query);
    return invoke<AppRuleTestTrace>("test_app_proxy_rule", { query });
  },

  async listRunningProcesses(filter?: string): Promise<ProcessInfoDto[]> {
    if (!isTauriEnv()) return (await loadMockBackend()).listRunningProcesses(filter);
    return invoke<ProcessInfoDto[]>("list_running_processes", {
      filter: filter || null,
    });
  },

  async listInstalledApps(): Promise<InstalledAppItem[]> {
    if (!isTauriEnv()) return (await loadMockBackend()).listInstalledApps();
    return invoke<InstalledAppItem[]>("list_installed_apps");
  },

  async detectExternalChildren(): Promise<ExternalChildAlert[]> {
    if (!isTauriEnv()) return (await loadMockBackend()).getBootstrapState().externalChildren ?? [];
    return invoke<ExternalChildAlert[]>("detect_external_children");
  },

  async includeExternalChild(
    ruleId: string,
    childPath: string,
  ): Promise<AppRulesMutationResult> {
    if (!isTauriEnv()) return (await loadMockBackend()).includeExternalChild(ruleId, childPath);
    return invoke<AppRulesMutationResult>("include_external_child", {
      ruleId,
      childPath,
    });
  },

  async ignoreExternalChild(
    ruleId: string,
    childPath: string,
  ): Promise<AppRulesMutationResult> {
    if (!isTauriEnv()) return (await loadMockBackend()).ignoreExternalChild(ruleId, childPath);
    return invoke<AppRulesMutationResult>("ignore_external_child", {
      ruleId,
      childPath,
    });
  },

  async getServiceStatus(): Promise<PrivilegedServiceStatus> {
    if (!isTauriEnv()) {
      return (await loadMockBackend()).getBootstrapState().serviceStatus as PrivilegedServiceStatus;
    }
    return invoke<PrivilegedServiceStatus>("get_service_status");
  },

  async probeWindivertDriver(customDir?: string): Promise<DriverProbeDto> {
    if (!isTauriEnv()) return (await loadMockBackend()).probeDriver();
    return invoke<DriverProbeDto>("probe_windivert_driver", {
      customDir: customDir ?? null,
    });
  },

  async setWindivertDir(dir: string): Promise<DriverProbeDto> {
    if (!isTauriEnv()) return (await loadMockBackend()).setWindivertDir(dir);
    return invoke<DriverProbeDto>("set_windivert_dir", { dir });
  },

  async serviceAction(action: ServiceActionKind): Promise<PrivilegedServiceStatus> {
    if (!isTauriEnv()) {
      await new Promise((r) => setTimeout(r, 140));
      return (await loadMockBackend()).serviceAction(action);
    }
    return invoke<PrivilegedServiceStatus>("service_action", { action });
  },

  async openWindowsSecurity(): Promise<void> {
    if (!isTauriEnv()) return;
    return invoke("open_windows_security");
  },

  async getCliIntegrationInfo(): Promise<CliIntegrationInfo> {
    if (!isTauriEnv()) {
      return (await loadMockBackend()).getBootstrapState().cliInfo as CliIntegrationInfo;
    }
    return invoke<CliIntegrationInfo>("get_cli_integration_info");
  },

  // --- Routing, DNS, Core & Updates ---

  async saveRule(rule: SimpleRoutingRule): Promise<CompileOutput> {
    return invokeRpc<CompileOutput>("save_rule", { rule }, (mock) => mock.saveRule(rule));
  },

  async deleteRule(id: string): Promise<CompileOutput> {
    return invokeRpc<CompileOutput>("delete_rule", { id }, (mock) => mock.deleteRule(id));
  },

  async listRulePresets(): Promise<RulePresetSpec[]> {
    return invokeRpc<RulePresetSpec[]>("list_rule_presets", undefined, (mock) =>
      mock.listRulePresets(),
    );
  },

  async listRuleSets(): Promise<RuleSetStatus[]> {
    return invokeRpc<RuleSetStatus[]>(
      "list_rule_sets",
      undefined,
      (mock) => mock.getBootstrapState().ruleSets,
    );
  },

  async applyRoutingStrategy(strategyId: string): Promise<ApplyStrategyResult> {
    return invokeRpc<ApplyStrategyResult>("apply_routing_strategy", { strategyId }, (mock) =>
      mock.applyStrategy(strategyId),
    );
  },

  async syncRuleSets(tags: string[]): Promise<SyncRuleSetsResult> {
    return invokeRpc<SyncRuleSetsResult>("sync_rule_sets", { tags }, (mock) =>
      mock.syncRuleSets(tags),
    );
  },

  async cancelRuleSetSync(): Promise<void> {
    await invokeRpc<void>("cancel_rule_set_sync", undefined, (mock) =>
      mock.cancelRuleSetSync(),
    );
  },

  async runSpeedTest(
    targetIds: string[],
    options?: {
      provider?: string;
      preset?: string;
      threads?: number;
      downloadOnly?: boolean;
    },
  ): Promise<SpeedTestRunResult> {
    return invokeRpc<SpeedTestRunResult>(
      "run_speed_test",
      {
        targetIds,
        provider: options?.provider ?? null,
        preset: options?.preset ?? null,
        threads: options?.threads ?? null,
        downloadOnly: options?.downloadOnly ?? false,
      },
      (mock) => mock.runSpeedTest(targetIds, options),
    );
  },

  async cancelSpeedTest(): Promise<void> {
    await invokeRpc<void>("cancel_speed_test", undefined, (mock) =>
      mock.cancelSpeedTest(),
    );
  },

  async testRouteTarget(input: string, processName?: string): Promise<RouteTestResult> {
    return invokeRpc<RouteTestResult>(
      "test_route_target",
      { input, processName: processName || null },
      (mock) => mock.testRouteTarget(input),
    );
  },

  async listRouteRegressionCases(): Promise<RouteRegressionCase[]> {
    return invokeRpc<RouteRegressionCase[]>(
      "list_route_regression_cases",
      undefined,
      (mock) => mock.listRouteRegressionCases(),
    );
  },

  async saveRouteRegressionCase(testCase: RouteRegressionCase): Promise<RouteRegressionCase> {
    return invokeRpc<RouteRegressionCase>(
      "save_route_regression_case",
      { case: testCase },
      (mock) => mock.saveRouteRegressionCase(testCase),
    );
  },

  async deleteRouteRegressionCase(id: string): Promise<boolean> {
    return invokeRpc<boolean>(
      "delete_route_regression_case",
      { id },
      (mock) => mock.deleteRouteRegressionCase(id),
    );
  },

  async runRouteRegressionCases(): Promise<RouteRegressionRunReport> {
    return invokeRpc<RouteRegressionRunReport>(
      "run_route_regression_cases",
      undefined,
      (mock) => mock.runRouteRegressionCases(),
    );
  },

  async saveInboundPort(port: InboundPort): Promise<CompileOutput> {
    return invokeRpc<CompileOutput>("save_inbound_port", { port }, (mock) =>
      mock.saveInboundPort(port),
    );
  },

  async deleteInboundPort(id: string): Promise<CompileOutput> {
    return invokeRpc<CompileOutput>("delete_inbound_port", { id }, (mock) =>
      mock.deleteInboundPort(id),
    );
  },

  async updateSettings(settings: AppSettings): Promise<CompileOutput> {
    return invokeRpc<CompileOutput>("update_settings", { settings }, (mock) =>
      mock.updateSettings(settings),
    );
  },

  async compilePreview(): Promise<CompileOutput> {
    return invokeRpc<CompileOutput>(
      "compile_preview",
      undefined,
      (mock) => mock.getBootstrapState().compiled,
    );
  },

  async runPreflightCheck(simulateBad: boolean): Promise<PreflightReport> {
    return invokeRpc<PreflightReport>("run_preflight_check", { simulateBad }, (mock) =>
      mock.runPreflight(simulateBad),
    );
  },

  async startCore(): Promise<[CoreInfo, PreflightReport]> {
    return invokeRpc<[CoreInfo, PreflightReport]>("start_core", undefined, (mock) =>
      mock.startCore(),
    );
  },

  async stopCore(): Promise<CoreInfo> {
    return invokeRpc<CoreInfo>("stop_core", undefined, (mock) => mock.stopCore());
  },

  async connectProxy(): Promise<ConnectProxyResult> {
    if (!isTauriEnv()) {
      await new Promise((r) => setTimeout(r, 120));
      return (await loadMockBackend()).connectProxy();
    }
    return invoke<ConnectProxyResult>("connect_proxy");
  },

  async disconnectProxy(): Promise<CoreInfo> {
    if (!isTauriEnv()) {
      await new Promise((r) => setTimeout(r, 100));
      return (await loadMockBackend()).disconnectProxy();
    }
    return invoke<CoreInfo>("disconnect_proxy");
  },

  async checkCoreUpdate(): Promise<CoreUpdateCheckReport> {
    return invokeRpc<CoreUpdateCheckReport>("check_core_update", undefined, (mock) =>
      mock.checkCoreUpdate(),
    );
  },

  async downloadOfficialCore(): Promise<CoreInfo> {
    return invokeRpc<CoreInfo>("download_official_core", undefined, (mock) =>
      mock.downloadOfficialCore(),
    );
  },

  async importCoreBinary(path: string): Promise<CoreInfo> {
    if (!isTauriEnv()) return (await loadMockBackend()).downloadOfficialCore();
    return invoke<CoreInfo>("import_core_binary", { path });
  },

  async checkXrayUpdate(): Promise<CoreUpdateCheckReport> {
    return invokeRpc<CoreUpdateCheckReport>("check_xray_update", undefined, (mock) =>
      mock.checkXrayUpdate(),
    );
  },

  async downloadOfficialXray(): Promise<XraySidecarInfo> {
    return invokeRpc<XraySidecarInfo>("download_official_xray", undefined, async (mock) => {
      await new Promise((r) => setTimeout(r, 180));
      return mock.downloadOfficialXray();
    });
  },

  async onXrayDownloadProgress(
    cb: (ev: CoreDownloadProgressEvent) => void,
  ): Promise<() => void> {
    if (isTauriEnv()) {
      return listen<CoreDownloadProgressEvent>("bypax-xray-download-progress", (e) =>
        cb(e.payload),
      );
    }
    if (isWebRuntime()) {
      return subscribeWebSse("bypax-xray-download-progress", (p) =>
        cb(p as CoreDownloadProgressEvent),
      );
    }
    return () => {};
  },

  async importXrayBinary(path: string): Promise<XraySidecarInfo> {
    if (!isTauriEnv()) return (await loadMockBackend()).importXrayBinary(path);
    return invoke<XraySidecarInfo>("import_xray_binary", { path });
  },

  async uninstallXrayBinary(): Promise<XraySidecarInfo> {
    return invokeRpc<XraySidecarInfo>("uninstall_xray_binary", undefined, (mock) =>
      mock.uninstallXrayBinary(),
    );
  },

  async probeSingleExitIp(targetId: string): Promise<ExitIpInfo> {
    return invokeRpc<ExitIpInfo>("probe_single_exit_ip", { targetId }, async (mock) => {
      await new Promise((r) => setTimeout(r, 180));
      return mock.probeSingleExitIp(targetId);
    });
  },

  async testExitIpProvider(
    provider: string,
    customUrl?: string | null,
    customAuth?: string | null,
  ): Promise<ExitIpInfo> {
    return invokeRpc<ExitIpInfo>(
      "test_exit_ip_provider",
      {
        provider,
        customUrl: customUrl?.trim() || null,
        customAuth: customAuth?.trim() || null,
      },
      async (mock) => {
        await new Promise((r) => setTimeout(r, 180));
        return mock.testExitIpProvider(provider, customUrl, customAuth);
      },
    );
  },

  async checkAppUpdate(): Promise<AppUpdateCheckReport> {
    if (!isTauriEnv()) return (await loadMockBackend()).checkAppUpdate();
    return invoke<AppUpdateCheckReport>("check_app_update");
  },

  async downloadAppUpdate(): Promise<AppUpdateState> {
    if (!isTauriEnv()) {
      return {
        stage: "ready_to_restart",
        targetVersion: "0.2.0",
        targetTag: "v0.2.0",
        downloadedBytes: 28_450_000,
        totalBytes: 28_450_000,
        percent: 100,
        via: "local_proxy",
      };
    }
    return invoke<AppUpdateState>("download_app_update");
  },

  async cancelAppUpdate(): Promise<void> {
    if (!isTauriEnv()) return;
    return invoke("cancel_app_update");
  },

  async restartToUpdate(): Promise<void> {
    if (!isTauriEnv()) return;
    return invoke("restart_to_update");
  },

  async getAppUpdateState(): Promise<AppUpdateState> {
    if (!isTauriEnv()) return (await loadMockBackend()).getBootstrapState().appUpdateState;
    return invoke<AppUpdateState>("get_app_update_state");
  },

  async consumeUpdateResult(): Promise<UpdateApplyResult | null> {
    if (!isTauriEnv()) return null;
    return invoke<UpdateApplyResult | null>("consume_update_result");
  },

  async openExternalUrl(url: string): Promise<void> {
    if (!isTauriEnv()) {
      window.open(url, "_blank", "noopener,noreferrer");
      return;
    }
    return invoke("open_external_url", { url });
  },

  async pickBinaryFile(): Promise<string | null> {
    if (!isTauriEnv()) return null;
    const selected = await open({
      multiple: false,
      directory: false,
      filters: [{ name: "Executable", extensions: ["exe", "bin", "*"] }],
    });
    return typeof selected === "string" ? selected : null;
  },

  async pickDirectory(): Promise<string | null> {
    if (!isTauriEnv()) return "C:\\Tools\\Bypax\\runtime\\windivert";
    const selected = await open({
      multiple: false,
      directory: true,
    });
    return typeof selected === "string" ? selected : null;
  },

  async saveProxyChain(chain: ProxyChain): Promise<ChainMutationResult> {
    return invokeRpc<ChainMutationResult>("save_proxy_chain", { chain }, (mock) =>
      mock.saveProxyChain(chain),
    );
  },

  async deleteProxyChain(id: string): Promise<ChainMutationResult> {
    return invokeRpc<ChainMutationResult>("delete_proxy_chain", { id }, (mock) =>
      mock.deleteProxyChain(id),
    );
  },

  async testProxyChainDelay(chainId: string): Promise<LatencyResult> {
    return invokeRpc<LatencyResult>("test_proxy_chain_delay", { chainId }, async (mock) => {
      await new Promise((r) => setTimeout(r, 220));
      return mock.testProxyChainDelay(chainId);
    });
  },

  async probeExitIp(
    target?: string | null,
    provider?: ExitIpProviderId | string | null,
  ): Promise<ExitIpReport> {
    return invokeRpc<ExitIpReport>(
      "probe_exit_ip",
      {
        target: target ?? null,
        provider: provider && provider !== "auto" ? provider : null,
      },
      async (mock) => {
        await new Promise((r) => setTimeout(r, 240));
        return mock.probeExitIp(target ?? "active", provider ?? "auto");
      },
    );
  },

  async runBatchRealDelay(nodeIds: string[]): Promise<LatencyResult[]> {
    return invokeRpc<LatencyResult[]>("run_batch_real_delay", { nodeIds }, async (mock) => {
      await new Promise((r) => setTimeout(r, 240));
      return mock.runBatchRealDelay(nodeIds);
    });
  },

  async onLatencyProgress(
    cb: (ev: LatencyProgressEvent) => void,
  ): Promise<() => void> {
    if (isTauriEnv()) {
      return listen<LatencyProgressEvent>("bypax-latency-progress", (e) => cb(e.payload));
    }
    if (isWebRuntime()) {
      return subscribeWebSse("bypax-latency-progress", (p) => cb(p as LatencyProgressEvent));
    }
    return () => {};
  },

  async onStateSync(cb: () => void): Promise<() => void> {
    if (isTauriEnv()) {
      return listen("bypax-state-sync", () => cb());
    }
    if (isWebRuntime()) {
      return subscribeWebSse("bypax-state-sync", () => cb());
    }
    return () => {};
  },

  async onTrayOpened(cb: () => void): Promise<() => void> {
    if (!isTauriEnv()) return () => {};
    return listen("bypax-tray-opened", () => cb());
  },

  async onWindowVisibility(cb: (visible: boolean) => void): Promise<() => void> {
    if (!isTauriEnv()) return () => {};
    return listen<boolean>("bypax-window-visibility", (e) => cb(Boolean(e.payload)));
  },

  async onInstanceConflict(
    cb: (ev: InstanceConflictEvent) => void,
  ): Promise<() => void> {
    if (!isTauriEnv()) return () => {};
    return listen<InstanceConflictEvent>("bypax-instance-conflict", (e) => cb(e.payload));
  },

  async onAppUpdateProgress(
    cb: (state: AppUpdateState) => void,
  ): Promise<() => void> {
    if (!isTauriEnv()) return () => {};
    return listen<AppUpdateState>("bypax-update-progress", (e) => cb(e.payload));
  },

  async onCoreDownloadProgress(
    cb: (ev: CoreDownloadProgressEvent) => void,
  ): Promise<() => void> {
    if (isTauriEnv()) {
      return listen<CoreDownloadProgressEvent>("bypax-core-download-progress", (e) =>
        cb(e.payload),
      );
    }
    if (isWebRuntime()) {
      return subscribeWebSse("bypax-core-download-progress", (p) =>
        cb(p as CoreDownloadProgressEvent),
      );
    }
    return () => {};
  },

  async onRuleSetSyncProgress(
    cb: (ev: RuleSetSyncProgressEvent) => void,
  ): Promise<() => void> {
    if (isTauriEnv()) {
      return listen<RuleSetSyncProgressEvent>("bypax-ruleset-sync-progress", (e) =>
        cb(e.payload),
      );
    }
    if (isWebRuntime()) {
      return subscribeWebSse("bypax-ruleset-sync-progress", (p) =>
        cb(p as RuleSetSyncProgressEvent),
      );
    }
    const mock = await loadMockBackend();
    return mock.onRuleSetSyncProgress(cb);
  },

  async onSpeedTestProgress(
    cb: (ev: SpeedTestProgressEvent) => void,
  ): Promise<() => void> {
    if (isTauriEnv()) {
      return listen<SpeedTestProgressEvent>("bypax-speedtest-progress", (e) =>
        cb(e.payload),
      );
    }
    if (isWebRuntime()) {
      return subscribeWebSse("bypax-speedtest-progress", (p) =>
        cb(p as SpeedTestProgressEvent),
      );
    }
    const mock = await loadMockBackend();
    return mock.onSpeedTestProgress(cb);
  },

  async getTraySnapshot(): Promise<TraySnapshotPayload> {
    if (!isTauriEnv()) return (await loadMockBackend()).getTraySnapshot();
    return invoke<TraySnapshotPayload>("get_tray_snapshot");
  },

  async getLiveTraffic(): Promise<LiveTrafficPayload> {
    return invokeRpc<LiveTrafficPayload>("get_live_traffic", undefined, (mock) =>
      mock.getLiveTraffic(),
    );
  },

  async getLiveMonitor(): Promise<LiveMonitorPayload> {
    return invokeRpc<LiveMonitorPayload>("get_live_monitor", undefined, (mock) =>
      mock.getLiveMonitor(),
    );
  },

  async getConnectionHistory(
    query: string,
    page: number,
    pageSize: number,
    sortBy?: string,
  ): Promise<ConnectionHistoryPage> {
    return invokeRpc<ConnectionHistoryPage>(
      "get_connection_history",
      { query, page, pageSize, sortBy: sortBy ?? null },
      (mock) => mock.getConnectionHistory(query, page, pageSize, sortBy),
    );
  },

  async getPlatformTraffic(range: string): Promise<PlatformTrafficPayload> {
    return invokeRpc<PlatformTrafficPayload>("get_platform_traffic", { range }, (mock) =>
      mock.getPlatformTraffic(),
    );
  },

  async clearConnectionHistory(): Promise<void> {
    await invokeRpc<void>("clear_connection_history", undefined, () => undefined);
  },

  async closeConnection(id: string): Promise<void> {
    await invokeRpc<void>("close_connection", { id }, () => undefined);
  },

  async closeAllConnections(): Promise<void> {
    await invokeRpc<void>("close_all_connections", undefined, () => undefined);
  },

  async openLogsDir(): Promise<string> {
    if (!isTauriEnv()) return "/tmp/bypax/logs";
    return invoke<string>("open_logs_dir");
  },

  async clearLogs(): Promise<void> {
    await invokeRpc<void>("clear_logs", undefined, () => undefined);
  },

  async restoreNetguardNow(): Promise<CoreInfo> {
    return invokeRpc<CoreInfo>("restore_netguard_now", undefined, (mock) =>
      mock.restoreNetguardNow(),
    );
  },

  async hideToTray(): Promise<void> {
    if (isTauriEnv()) await invoke("hide_to_tray");
  },

  async showMainWindow(): Promise<void> {
    if (isTauriEnv()) await invoke("show_main_window");
  },

  async hideTrayPopup(): Promise<void> {
    if (isTauriEnv()) await invoke("hide_tray_popup");
  },

  async quitApp(): Promise<void> {
    if (isTauriEnv()) await invoke("quit_app");
  },

  windowControls: {
    async minimize(): Promise<void> {
      if (isTauriEnv()) await getCurrentWindow().minimize();
    },
    async toggleMaximize(): Promise<void> {
      if (isTauriEnv()) await getCurrentWindow().toggleMaximize();
    },
    async isMaximized(): Promise<boolean> {
      if (!isTauriEnv()) return false;
      return getCurrentWindow().isMaximized();
    },
    async close(): Promise<void> {
      if (isTauriEnv()) await getCurrentWindow().close();
    },
    async onResized(cb: () => void): Promise<() => void> {
      if (!isTauriEnv()) return () => {};
      return getCurrentWindow().onResized(() => cb());
    },
  },
};
