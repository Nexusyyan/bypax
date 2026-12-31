import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, isWebAuthError } from "./api/client";
import { BootstrapScreen } from "./components/BootstrapScreen";
import { ExitIpModal, type ExitIpModalRequest } from "./components/ExitIpModal";
import { parseFlagText } from "./components/RegionFlag";
import { Sidebar } from "./components/Sidebar";
import { SpeedTestModal } from "./components/SpeedTestModal";
import { TitleBar } from "./components/TitleBar";
import { WebAuthModal } from "./components/WebAuthModal";
import { NodesView } from "./features/nodes/NodesView";
import { NodeRoutingAssignModal } from "./features/nodes/NodeRoutingAssignModal";

const AppsView = lazy(() =>
  import("./features/apps/AppsView").then((m) => ({ default: m.AppsView })),
);
const ChainsView = lazy(() =>
  import("./features/chains/ChainsView").then((m) => ({ default: m.ChainsView })),
);
const CoreView = lazy(() =>
  import("./features/core/CoreView").then((m) => ({ default: m.CoreView })),
);
const DnsView = lazy(() =>
  import("./features/dns/DnsView").then((m) => ({ default: m.DnsView })),
);
const GatewayView = lazy(() =>
  import("./features/gateway/GatewayView").then((m) => ({ default: m.GatewayView })),
);
const MonitorView = lazy(() =>
  import("./features/monitor/MonitorView").then((m) => ({ default: m.MonitorView })),
);
const RoutingView = lazy(() =>
  import("./features/routing/RoutingView").then((m) => ({ default: m.RoutingView })),
);
const SettingsView = lazy(() =>
  import("./features/settings/SettingsView").then((m) => ({ default: m.SettingsView })),
);
import {
  detectInitialLocale,
  getDict,
  LAST_UPDATE_CHECK_KEY,
  LOCALE_STORAGE_KEY,
  persistLocale,
  THEME_STORAGE_KEY,
} from "./i18n";
import type {
  AppPresetStatus,
  AppProxyRule,
  AppProxyStatusDto,
  AppRuleTestQuery,
  AppSettings,
  AppUpdateCheckReport,
  AppUpdateState,
  BatchAssignRoutingPayload,
  CaptureMode,
  CliIntegrationInfo,
  CompileOutput,
  ConnectionItem,
  CoreDownloadProgressEvent,
  CoreInfo,
  CoreUpdateCheckReport,
  DriverProbeDto,
  ExitIpInfo,
  ExternalChildAlert,
  GatewayStatusDto,
  ImportSummary,
  InboundPort,
  LatencyProgressEvent,
  LiveGroupStatus,
  Locale,
  LogEntry,
  NavTab,
  NodeIR,
  OutboundGroup,
  PlatformKind,
  PreflightReport,
  PrivilegedServiceStatus,
  ProxyChain,
  RouteMode,
  RouteRegressionCase,
  RouteRegressionRunReport,
  RulePresetSpec,
  RuleSetStatus,
  RuleSetSyncProgressEvent,
  RuleSetSyncSessionState,
  RuntimeKind,
  ServiceActionKind,
  SimpleRoutingRule,
  SpeedTestInfo,
  SpeedTestPresetId,
  SpeedTestProgressEvent,
  SpeedTestQueueItem,
  SpeedTestSessionState,
  SubscriptionCommitResult,
  SubscriptionGroup,
  SubscriptionRefreshPreview,
  SubscriptionUndoInfo,
  SubscriptionUndoResult,
  ThemeMode,
  ToastMessage,
  XraySidecarInfo,
} from "./types";
import { publishLiveTraffic } from "./utils/liveTrafficStore";
import {
  buildLiveMemberDelayMap,
  buildTakeoverSummary,
  computeMainExitReferences,
  resolveActiveRecoveryFault,
  resolveEffectiveChainDelay,
  resolveEffectiveNodeDelay,
  type NodesListEntry,
} from "./utils/nodes";
import { resolveGroupActiveMemberDisplay } from "./utils/outboundGroups";

const AUTO_CHECK_INTERVAL_MS = 12 * 60 * 60 * 1000;

const DEFAULT_APP_UPDATE_STATE: AppUpdateState = {
  stage: "idle",
  downloadedBytes: 0,
};

const DEFAULT_CORE_INFO: CoreInfo = {
  installed: false,
  running: false,
  version: null,
  binaryPath: "",
  sha256: null,
  portableMode: false,
  dataDir: "",
  netguardArmed: false,
  netguardRecoveredFromCrash: false,
};

const DEFAULT_XRAY_INFO: XraySidecarInfo = {
  installed: false,
  running: false,
  version: null,
  binaryPath: "",
  sha256: null,
  activeBridges: 0,
};

const DEFAULT_SERVICE_STATUS: PrivilegedServiceStatus = {
  platform: "windows",
  mode: "off",
  installed: false,
  running: false,
  connected: false,
  elevated: false,
  state: "stopped",
  servicePid: null,
  appProxyRunning: false,
  tunRunning: false,
  error: null,
  errorKind: null,
  legacyServices: [],
  conflictDetail: null,
};

const DEFAULT_SETTINGS: AppSettings = {
  locale: "zh-CN",
  theme: "system",
  routeMode: "rule",
  mainNodeId: null,
  mixedPort: 10808,
  controlPort: 9090,
  allowLan: false,
  systemProxyEnabled: false,
  tunEnabled: false,
  autoStartCore: true,
  launchAtLogin: false,
  minimizeToTray: true,
  idleMemoryReclaim: "balanced",
  autoCheckUpdates: true,
  dnsLocalServer: "223.5.5.5",
  dnsRemoteServer: "https://1.1.1.1/dns-query",
  dnsBootstrapServer: "223.5.5.5",
  dnsRemoteDetour: "main",
  dnsStrategy: "prefer_ipv4",
  dnsFakeIp: false,
  dnsFakeIpInet4: "198.18.0.0/15",
  dnsFakeIpInet6: "fc00::/18",
  dnsDisableCache: false,
  dnsDisableExpire: false,
  dnsReverseMapping: false,
  dnsCacheCapacity: 4096,
  dnsClientSubnet: null,
  dnsCustomRules: [],
  dnsHosts: [],
  logLevel: "info",
  sniffEnabled: true,
  sniffTimeout: "300ms",
  findProcess: true,
  autoDetectInterface: true,
  tunInterfaceName: "bypax-tun0",
  tunStack: "mixed",
  tunMtu: 9000,
  tunInet4Address: "172.19.0.1/30",
  tunAutoRoute: true,
  tunStrictRoute: true,
  urltestInterval: "3m",
  urltestTolerance: 50,
  cacheFileEnabled: true,
  cacheStoreFakeip: true,
  latencyStripHandshake: true,
  latencyTestUrl: "https://www.gstatic.com/generate_204",
  customJsonOverride: null,
  appProxyEnabled: false,
  appProxyPort: 10818,
  appProxyBypassLan: true,
  appProxyBlockQuicWhenNeeded: true,
  appProxyWindivertDir: null,
  serviceMode: "off",
  tunRouteExcludeCidrs: [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
  ],
  exitIpCheckEnabled: true,
  exitIpProvider: "ipwho_is",
  exitIpCustomUrl: null,
  exitIpCustomAuth: null,
  speedTestProvider: "auto",
  speedTestPreset: "standard",
  speedTestThreads: 4,
  speedTestDownloadUrl: null,
  speedTestUploadUrl: null,
  lastTakeoverSysProxy: null,
  lastTakeoverCaptureMode: null,
};

const EMPTY_COMPILED: CompileOutput = {
  config: {},
  totalNodes: 0,
  reachableNodes: 0,
  reachableNodeIds: [],
  synthesizedGroups: [],
  controlSecret: "",
  missingAppRuleTargets: [],
};

function readInitialTheme(): ThemeMode {
  if (typeof window !== "undefined") {
    const urlTheme = new URLSearchParams(window.location.search).get("theme");
    if (urlTheme === "light" || urlTheme === "dark") return urlTheme;
  }
  try {
    const v = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (v === "light" || v === "dark" || v === "system") return v;
  } catch {
    // ignore
  }
  return "system";
}

function readInitialTab(): NavTab {
  if (typeof window !== "undefined") {
    const params = new URLSearchParams(window.location.search);
    const raw = params.get("tab");
    if (
      raw === "gateway" ||
      raw === "nodes" ||
      raw === "chains" ||
      raw === "apps" ||
      raw === "routing" ||
      raw === "dns" ||
      raw === "monitor" ||
      raw === "core" ||
      raw === "settings"
    ) {
      return raw;
    }
    if (
      api.isWeb() ||
      params.get("mode") === "router" ||
      params.get("scenario") === "router"
    ) {
      return "gateway";
    }
  }
  return "nodes";
}

function detectInitialPlatform(): PlatformKind {
  if (typeof navigator !== "undefined") {
    const ua = `${navigator.platform ?? ""} ${navigator.userAgent ?? ""}`.toLowerCase();
    if (ua.includes("mac")) return "macos";
    if (ua.includes("linux") && !ua.includes("android")) return "linux";
  }
  return "windows";
}

function readPreviewBootMode(): "loading" | "error" | null {
  if (typeof window === "undefined" || api.isDesktop()) return null;
  const raw = new URLSearchParams(window.location.search).get("boot");
  if (raw === "loading" || raw === "error") return raw;
  return null;
}

export default function App() {
  const [locale, setLocale] = useState<Locale>(detectInitialLocale);
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [activeTab, setActiveTab] = useState<NavTab>(readInitialTab);
  const [selectedChainEditId, setSelectedChainEditId] = useState<string | null>(null);
  const [routingTestHost, setRoutingTestHost] = useState<string | null>(null);
  const [exitIpReq, setExitIpReq] = useState<ExitIpModalRequest | null>(null);
  const handleOpenExitIp = useCallback((target: string, label?: string) => {
    setExitIpReq({ target, label });
  }, []);
  const [monitorSubTabReq, setMonitorSubTabReq] = useState<{
    tab: "conns" | "history" | "platforms" | "logs";
    nonce: number;
  } | null>(null);

  const [appVersion, setAppVersion] = useState<string>("0.1.0");
  const [platform, setPlatform] = useState<PlatformKind | string>(detectInitialPlatform);
  const [runtimeKind, setRuntimeKind] = useState<RuntimeKind | string>(() =>
    api.isWeb() ? "router" : "desktop",
  );
  const [webAuthRequired, setWebAuthRequired] = useState<boolean>(
    () => api.isWeb() && !api.getWebToken(),
  );
  const [groups, setGroups] = useState<OutboundGroup[]>([]);
  const [groupStates, setGroupStates] = useState<LiveGroupStatus[]>([]);
  const [gatewayStatus, setGatewayStatus] = useState<GatewayStatusDto | null>(null);
  const [syncingGeo, setSyncingGeo] = useState(false);
  const [captureMode, setCaptureMode] = useState<CaptureMode>("off");
  const [captureSwitching, setCaptureSwitching] = useState(false);
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [authPromptTarget, setAuthPromptTarget] = useState<CaptureMode | null>(null);
  const [authBusyLabel, setAuthBusyLabel] = useState<string | null>(null);
  const [settingsFocusReq, setSettingsFocusReq] = useState<{
    section: "exitIp";
    nonce: number;
  } | null>(null);

  const [coreInfo, setCoreInfo] = useState<CoreInfo>(DEFAULT_CORE_INFO);
  const [xrayInfo, setXrayInfo] = useState<XraySidecarInfo>(DEFAULT_XRAY_INFO);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [nodes, setNodes] = useState<NodeIR[]>([]);
  const [chains, setChains] = useState<ProxyChain[]>([]);
  const [subscriptions, setSubscriptions] = useState<SubscriptionGroup[]>([]);
  const [subscriptionUndos, setSubscriptionUndos] = useState<SubscriptionUndoInfo[]>([]);
  const [rules, setRules] = useState<SimpleRoutingRule[]>([]);
  const [routeRegressionCases, setRouteRegressionCases] = useState<RouteRegressionCase[]>([]);
  const [regressionReport, setRegressionReport] = useState<RouteRegressionRunReport | null>(null);
  const [runningRegression, setRunningRegression] = useState(false);
  const [rulePresets, setRulePresets] = useState<RulePresetSpec[]>([]);
  const [ruleSets, setRuleSets] = useState<RuleSetStatus[]>([]);
  const [extraPorts, setExtraPorts] = useState<InboundPort[]>([]);
  const [compiled, setCompiled] = useState<CompileOutput>(EMPTY_COMPILED);
  const [preflight, setPreflight] = useState<PreflightReport | null>(null);

  const [appRules, setAppRules] = useState<AppProxyRule[]>([]);
  const [appPresets, setAppPresets] = useState<AppPresetStatus[]>([]);
  const [serviceStatus, setServiceStatus] =
    useState<PrivilegedServiceStatus>(DEFAULT_SERVICE_STATUS);
  const [driverStatus, setDriverStatus] = useState<DriverProbeDto | null>(null);
  const [appProxyStatus, setAppProxyStatus] = useState<AppProxyStatusDto | null>(null);
  const [externalChildren, setExternalChildren] = useState<ExternalChildAlert[]>([]);
  const [cliInfo, setCliInfo] = useState<CliIntegrationInfo | null>(null);

  const [connections, setConnections] = useState<ConnectionItem[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [localDirectBytes, setLocalDirectBytes] = useState<number>(0);
  const [localRejectCount, setLocalRejectCount] = useState<number>(0);
  const [windowVisible, setWindowVisible] = useState<boolean>(() =>
    typeof document === "undefined" ? true : !document.hidden,
  );
  const windowVisibleRef = useRef<boolean>(windowVisible);
  windowVisibleRef.current = windowVisible;
  const syncPendingWhileHiddenRef = useRef<boolean>(false);

  const [testingLatency, setTestingLatency] = useState(false);
  const [testingChainId, setTestingChainId] = useState<string | null>(null);
  const [mainNodeTesting, setMainNodeTesting] = useState(false);
  const [testProgress, setTestProgress] = useState<LatencyProgressEvent | null>(null);
  const [testDelayStats, setTestDelayStats] = useState<{ sum: number; count: number }>({
    sum: 0,
    count: 0,
  });
  const [syncingRuleSets, setSyncingRuleSets] = useState(false);
  const [ruleSetSyncModalOpen, setRuleSetSyncModalOpen] = useState(false);
  const [ruleSetSyncSession, setRuleSetSyncSession] =
    useState<RuleSetSyncSessionState | null>(null);
  const [cancellingRuleSetSync, setCancellingRuleSetSync] = useState(false);
  const ruleSetSyncModalOpenRef = useRef(false);
  ruleSetSyncModalOpenRef.current = ruleSetSyncModalOpen;
  const [speedTestRunning, setSpeedTestRunning] = useState(false);
  const [speedTestModalOpen, setSpeedTestModalOpen] = useState(false);
  const [speedTestSession, setSpeedTestSession] =
    useState<SpeedTestSessionState | null>(null);
  const [cancellingSpeedTest, setCancellingSpeedTest] = useState(false);
  const [applyingStrategy, setApplyingStrategy] = useState(false);
  const [coreBusy, setCoreBusy] = useState(false);
  const [downloadingCore, setDownloadingCore] = useState(false);
  const [coreDownloadProgress, setCoreDownloadProgress] =
    useState<CoreDownloadProgressEvent | null>(null);
  const [coreUpdateReport, setCoreUpdateReport] = useState<CoreUpdateCheckReport | null>(null);
  const [checkingCoreUpdate, setCheckingCoreUpdate] = useState(false);
  const [downloadingXray, setDownloadingXray] = useState(false);
  const [xrayDownloadProgress, setXrayDownloadProgress] =
    useState<CoreDownloadProgressEvent | null>(null);
  const [xrayUpdateReport, setXrayUpdateReport] = useState<CoreUpdateCheckReport | null>(null);
  const [checkingXrayUpdate, setCheckingXrayUpdate] = useState(false);
  const [probingExitTargetId, setProbingExitTargetId] = useState<string | null>(null);
  const [testingExitApi, setTestingExitApi] = useState(false);
  const [exitApiPreview, setExitApiPreview] = useState<ExitIpInfo | null>(null);
  const [exitApiError, setExitApiError] = useState<string | null>(null);

  const [appUpdateReport, setAppUpdateReport] = useState<AppUpdateCheckReport | null>(null);
  const [appUpdateState, setAppUpdateState] = useState<AppUpdateState>(DEFAULT_APP_UPDATE_STATE);
  const [checkingAppUpdate, setCheckingAppUpdate] = useState(false);
  const [appUpdateError, setAppUpdateError] = useState<string | null>(null);
  const [bootstrapped, setBootstrapped] = useState(false);
  const [bootstrapError, setBootstrapError] = useState<string | null>(() =>
    readPreviewBootMode() === "error" ? "Local workspace store unavailable (preview)" : null,
  );
  const [retryingBootstrap, setRetryingBootstrap] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const bootstrappedRef = useRef(false);
  const autoCheckTriggeredRef = useRef(false);
  const updateResultHandledRef = useRef(false);
  const batchTestingRef = useRef(false);
  const mainProbeSeqRef = useRef(0);

  const dict = useMemo(() => getDict(locale), [locale]);
  const instanceConflictTplRef = useRef(dict.toast.instanceConflict);
  instanceConflictTplRef.current = dict.toast.instanceConflict;

  const pushToast = useCallback(
    (text: string, tone: ToastMessage["tone"] = "ok", durationMs = 3200) => {
      const id = `${Date.now()}-${Math.random()}`;
      setToasts((prev) => [...prev.slice(-3), { id, text, tone }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, durationMs);
    },
    [],
  );

  // Apply light/dark theme class immediately (R1 + J13); CSS --bg-chrome takes over after pre-paint
  useEffect(() => {
    const root = document.documentElement;
    const apply = () => {
      const dark =
        theme === "dark" ||
        (theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
      root.classList.toggle("dark", dark);
      root.style.removeProperty("background-color");
      root.style.colorScheme = dark ? "dark" : "light";
    };
    apply();
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore
    }
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [theme]);

  // Cross-window storage sync (Tray <-> Main Window)
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (
        e.key === THEME_STORAGE_KEY &&
        (e.newValue === "light" || e.newValue === "dark" || e.newValue === "system")
      ) {
        setTheme(e.newValue);
      }
      if (e.key === LOCALE_STORAGE_KEY && (e.newValue === "zh-CN" || e.newValue === "en")) {
        setLocale(e.newValue);
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const reloadBootstrap = useCallback(async () => {
    try {
      const data = await api.getBootstrapState();
      setWebAuthRequired(false);
      setAppVersion(data.appVersion || "0.1.0");
      setPlatform(data.platform ?? "windows");
      const nextRuntime = data.runtimeKind ?? (api.isWeb() ? "router" : "desktop");
      setRuntimeKind(nextRuntime);
      if (nextRuntime === "router" && !bootstrappedRef.current) {
        const hasTabParam =
          typeof window !== "undefined" &&
          Boolean(new URLSearchParams(window.location.search).get("tab"));
        if (!hasTabParam) {
          setActiveTab("gateway");
        }
      }
      setCoreInfo(data.coreInfo);
      if (data.xrayInfo) setXrayInfo(data.xrayInfo);
      setSettings({ ...DEFAULT_SETTINGS, ...data.settings });
      setNodes(data.nodes);
      setChains(data.chains ?? []);
      setGroups(data.groups ?? []);
      setGroupStates(data.groupStates ?? data.gatewayStatus?.groupStates ?? []);
      setGatewayStatus(data.gatewayStatus ?? null);
      setSubscriptions(data.subscriptions);
      setSubscriptionUndos(data.subscriptionUndos ?? []);
      setRules(data.rules);
      setRouteRegressionCases(data.routeRegressionCases ?? []);
      setRuleSets(data.ruleSets);
      setExtraPorts(data.extraPorts);
      setCompiled(data.compiled);
      setLogs(data.logs);
      setAppRules(data.appRules ?? []);
      setAppPresets(data.appPresets ?? []);
      if (data.serviceStatus) setServiceStatus(data.serviceStatus);
      if (data.driverStatus !== undefined) setDriverStatus(data.driverStatus ?? null);
      if (data.appProxyStatus !== undefined) setAppProxyStatus(data.appProxyStatus ?? null);
      setExternalChildren(data.externalChildren ?? []);
      if (data.cliInfo !== undefined) setCliInfo(data.cliInfo ?? null);
      setCaptureMode(
        data.captureMode ??
          (data.settings.tunEnabled
            ? "tun"
            : data.settings.appProxyEnabled
              ? "apps"
              : "off"),
      );
      if (data.appUpdateState) setAppUpdateState(data.appUpdateState);
      bootstrappedRef.current = true;
      setBootstrapError(null);
      setBootstrapped(true);

      if (data.lastUpdateResult && !updateResultHandledRef.current) {
        updateResultHandledRef.current = true;
        const res = data.lastUpdateResult;
        void api.consumeUpdateResult().catch(() => {});
        if (res.success) {
          pushToast(dict.toast.updateApplied.replace("{version}", res.toVersion), "ok");
        } else {
          pushToast(
            dict.toast.updateRolledBack
              .replace("{tag}", res.toTag)
              .replace("{error}", res.error ?? "unknown error"),
            "err",
          );
        }
      }
    } catch (err) {
      if (isWebAuthError(err)) {
        setWebAuthRequired(true);
        setBootstrapError(null);
        return;
      }
      const msg = String(err);
      if (!bootstrappedRef.current) {
        setBootstrapError(msg);
      } else {
        pushToast(msg, "err");
      }
    }
  }, [dict.toast.updateApplied, dict.toast.updateRolledBack, pushToast]);

  const handleRetryBootstrap = useCallback(async () => {
    setRetryingBootstrap(true);
    setBootstrapError(null);
    try {
      await reloadBootstrap();
    } finally {
      setRetryingBootstrap(false);
    }
  }, [reloadBootstrap]);

  useEffect(() => {
    if (readPreviewBootMode() !== null || webAuthRequired) return;
    void reloadBootstrap();
    void api.listRulePresets().then(setRulePresets).catch(() => {});
  }, [reloadBootstrap, webAuthRequired]);

  // Listen to state sync, instance conflict, app update progress, and core download progress events.
  useEffect(() => {
    if ((!api.isDesktop() && !api.isWeb()) || webAuthRequired) return;
    let active = true;
    let unlistenSync: (() => void) | undefined;
    let unlistenVis: (() => void) | undefined;
    let unlistenConflict: (() => void) | undefined;
    let unlistenAppUpdate: (() => void) | undefined;
    let unlistenCoreProg: (() => void) | undefined;
    let unlistenXrayProg: (() => void) | undefined;

    const onDocVisibility = () => {
      const next = !document.hidden;
      setWindowVisible(next);
      if (next && syncPendingWhileHiddenRef.current) {
        syncPendingWhileHiddenRef.current = false;
        void reloadBootstrap();
      }
    };
    document.addEventListener("visibilitychange", onDocVisibility);

    void api.onStateSync(() => {
      if (windowVisibleRef.current) {
        void reloadBootstrap();
      } else {
        syncPendingWhileHiddenRef.current = true;
      }
    }).then((fn) => {
      if (!active) fn();
      else unlistenSync = fn;
    });
    void api.onWindowVisibility((vis) => {
      setWindowVisible(vis);
      if (vis && syncPendingWhileHiddenRef.current) {
        syncPendingWhileHiddenRef.current = false;
        void reloadBootstrap();
      }
    }).then((fn) => {
      if (!active) fn();
      else unlistenVis = fn;
    });
    void api
      .onInstanceConflict((ev) => {
        const runningPath = ev?.runningPath || ev?.attemptedCwd || "Bypax";
        pushToast(
          instanceConflictTplRef.current.replace("{runningPath}", runningPath),
          "warn",
          6500,
        );
      })
      .then((fn) => {
        if (!active) fn();
        else unlistenConflict = fn;
      });
    void api.onAppUpdateProgress((st) => {
      setAppUpdateState(st);
      if (st.error) setAppUpdateError(st.error);
    }).then((fn) => {
      if (!active) fn();
      else unlistenAppUpdate = fn;
    });
    void api.onCoreDownloadProgress((ev) => {
      setCoreDownloadProgress(ev);
    }).then((fn) => {
      if (!active) fn();
      else unlistenCoreProg = fn;
    });
    void api.onXrayDownloadProgress((ev) => {
      setXrayDownloadProgress(ev);
    }).then((fn) => {
      if (!active) fn();
      else unlistenXrayProg = fn;
    });

    return () => {
      active = false;
      document.removeEventListener("visibilitychange", onDocVisibility);
      if (unlistenSync) unlistenSync();
      if (unlistenVis) unlistenVis();
      if (unlistenConflict) unlistenConflict();
      if (unlistenAppUpdate) unlistenAppUpdate();
      if (unlistenCoreProg) unlistenCoreProg();
      if (unlistenXrayProg) unlistenXrayProg();
    };
  }, [pushToast, reloadBootstrap, webAuthRequired]);

  // Listen to rule-set sync streaming progress events (Desktop Tauri, Router SSE, and Mock Preview).
  useEffect(() => {
    if (webAuthRequired) return;
    let active = true;
    let unlistenRuleSetProg: (() => void) | undefined;
    void api
      .onRuleSetSyncProgress((ev: RuleSetSyncProgressEvent) => {
        const now = Date.now();
        setRuleSetSyncSession((prev) => {
          const sameRun = prev && (prev.runId === ev.runId || prev.runId === "pending");
          const prevLogs = sameRun ? prev.logs : [];
          const nextLogs = ev.latestLog ? [...prevLogs, ev.latestLog] : prevLogs;
          const phaseChanged = !sameRun || prev.phase !== ev.phase;
          return {
            runId: ev.runId,
            startedAtClientMs: sameRun ? prev.startedAtClientMs : now - ev.elapsedMs,
            phase: ev.phase,
            phaseStartedAtClientMs: phaseChanged ? now : prev.phaseStartedAtClientMs,
            elapsedMs: ev.elapsedMs,
            stepDurationsMs: ev.stepDurationsMs ?? {},
            total: ev.total,
            completed: ev.completed,
            succeeded: ev.succeeded,
            fallbackCount: ev.fallbackCount,
            failedCount: ev.failedCount,
            totalBytes: ev.totalBytes,
            currentTag: ev.currentTag ?? null,
            activeChannel: ev.activeChannel,
            activeMirror: ev.activeMirror ?? null,
            cacheDir: ev.cacheDir,
            coreRunning: ev.coreRunning,
            reloaded: ev.reloaded ?? null,
            items: ev.items,
            logs: nextLogs,
            errorMessage: null,
          };
        });
        if (ev.phase === "done" || ev.phase === "cancelled" || ev.phase === "error") {
          setCancellingRuleSetSync(false);
        }
      })
      .then((fn) => {
        if (!active) fn();
        else unlistenRuleSetProg = fn;
      });
    return () => {
      active = false;
      if (unlistenRuleSetProg) unlistenRuleSetProg();
    };
  }, [webAuthRequired]);

  // Listen to bandwidth speed test streaming progress events (Desktop Tauri, Router SSE, and Mock Preview).
  useEffect(() => {
    if (webAuthRequired) return;
    let active = true;
    let unlistenSpeedProg: (() => void) | undefined;
    void api
      .onSpeedTestProgress((ev: SpeedTestProgressEvent) => {
        const now = Date.now();
        setSpeedTestSession((prev) => {
          const sameRun = prev && (prev.runId === ev.runId || prev.runId === "pending");
          const sameTarget = sameRun && prev.queueIndex === ev.queueIndex && prev.targetId === ev.targetId;
          const prevLogs = sameRun ? prev.logs : [];
          const nextLogs = ev.latestLog ? [...prevLogs, ev.latestLog] : prevLogs;
          const phaseChanged = !sameTarget || prev.phase !== ev.phase;
          const nextTargetIds = sameRun
            ? prev.targetIds
            : ev.queue.length > 0
              ? ev.queue.map((q) => q.targetId)
              : [ev.targetId];
          return {
            runId: ev.runId,
            targetIds: nextTargetIds,
            startedAtClientMs: sameRun ? prev.startedAtClientMs : now - ev.elapsedMs,
            phase: ev.phase,
            phaseStartedAtClientMs: phaseChanged ? now : prev.phaseStartedAtClientMs,
            elapsedMs: ev.elapsedMs,
            stepDurationsMs: ev.stepDurationsMs ?? {},
            queueIndex: ev.queueIndex,
            queueTotal: ev.queueTotal,
            targetId: ev.targetId,
            targetLabel: ev.targetLabel,
            targetRegion: ev.targetRegion ?? null,
            targetProtocol: ev.targetProtocol ?? null,
            provider: ev.provider,
            colo: ev.colo ?? (sameTarget ? prev.colo : null),
            preset: ev.preset,
            threads: ev.threads,
            downloadOnly: sameRun ? prev.downloadOnly : ev.uploadSkipped,
            pingMs: ev.pingMs ?? (sameTarget ? prev.pingMs : null),
            jitterMs: ev.jitterMs ?? (sameTarget ? prev.jitterMs : null),
            liveDownMbps: ev.liveDownMbps ?? (sameTarget ? prev.liveDownMbps : null),
            avgDownMbps: ev.avgDownMbps ?? (sameTarget ? prev.avgDownMbps : null),
            peakDownMbps: ev.peakDownMbps ?? (sameTarget ? prev.peakDownMbps : null),
            downBytes: ev.downBytes,
            liveUpMbps: ev.liveUpMbps ?? (sameTarget ? prev.liveUpMbps : null),
            avgUpMbps: ev.avgUpMbps ?? (sameTarget ? prev.avgUpMbps : null),
            peakUpMbps: ev.peakUpMbps ?? (sameTarget ? prev.peakUpMbps : null),
            upBytes: ev.upBytes,
            uploadSkipped: ev.uploadSkipped,
            uploadSkipReason: ev.uploadSkipReason ?? null,
            samples: ev.samples,
            queue: ev.queue,
            logs: nextLogs,
            errorMessage: ev.error ?? (ev.phase === "error" ? prev?.errorMessage ?? null : null),
          };
        });

        // Optimistically reflect completed queue item speeds onto Nodes & Chains rows.
        const completedItems = ev.queue.filter(
          (item) => item.state === "done" && (item.downMbps != null || item.upMbps != null),
        );
        if (completedItems.length > 0) {
          const byTarget = new Map<string, SpeedTestInfo>();
          const testedAt = Math.floor(Date.now() / 1000);
          for (const item of completedItems) {
            byTarget.set(item.targetId, {
              downMbps: item.downMbps ?? null,
              upMbps: item.upMbps ?? null,
              peakDownMbps: item.peakDownMbps ?? null,
              peakUpMbps: item.peakUpMbps ?? null,
              pingMs: item.pingMs ?? null,
              jitterMs: item.jitterMs ?? null,
              downBytes: item.downBytes,
              upBytes: item.upBytes,
              provider: item.provider ?? ev.provider,
              colo: item.colo ?? ev.colo ?? null,
              uploadSkipped: item.uploadSkipped,
              testedAt,
            });
          }
          setNodes((prev) => {
            let changed = false;
            const next = prev.map((n) => {
              const info = byTarget.get(n.id);
              if (!info) return n;
              if (
                n.speedTest?.downMbps === info.downMbps &&
                n.speedTest?.upMbps === info.upMbps &&
                n.speedTest?.pingMs === info.pingMs
              ) {
                return n;
              }
              changed = true;
              return { ...n, speedTest: info };
            });
            return changed ? next : prev;
          });
          setChains((prev) => {
            let changed = false;
            const next = prev.map((c) => {
              const info = byTarget.get(`chain:${c.id}`);
              if (!info) return c;
              if (
                c.speedTest?.downMbps === info.downMbps &&
                c.speedTest?.upMbps === info.upMbps &&
                c.speedTest?.pingMs === info.pingMs
              ) {
                return c;
              }
              changed = true;
              return { ...c, speedTest: info };
            });
            return changed ? next : prev;
          });
        }

        if (ev.phase === "done" || ev.phase === "cancelled" || ev.phase === "error") {
          setCancellingSpeedTest(false);
        }
      })
      .then((fn) => {
        if (!active) fn();
        else unlistenSpeedProg = fn;
      });
    return () => {
      active = false;
      if (unlistenSpeedProg) unlistenSpeedProg();
    };
  }, [webAuthRequired]);

  // Listen to incremental latency test progress events.
  useEffect(() => {
    if ((!api.isDesktop() && !api.isWeb()) || webAuthRequired) return;
    let unlistenProg: (() => void) | undefined;
    void api
      .onLatencyProgress((ev) => {
        if (batchTestingRef.current) {
          setTestProgress(ev);
        }
        const latest = ev.latest;
        if (latest) {
          if (batchTestingRef.current && latest.delayMs != null && latest.delayMs > 0) {
            const ms = latest.delayMs;
            setTestDelayStats((prev) => ({ sum: prev.sum + ms, count: prev.count + 1 }));
          }
          setNodes((prev) =>
            prev.map((n) => {
              if (n.id !== latest.nodeId) return n;
              return {
                ...n,
                realDelayMs: latest.delayMs ?? -1,
                exitIp: latest.exitIp !== undefined ? latest.exitIp : n.exitIp,
              };
            }),
          );
        }
      })
      .then((fn) => {
        unlistenProg = fn;
      });
    return () => {
      if (unlistenProg) unlistenProg();
    };
  }, [webAuthRequired]);

  // Release active connection list memory whenever navigating away from Monitor.
  useEffect(() => {
    if (activeTab !== "monitor") {
      setConnections((prev) => (prev.length === 0 ? prev : []));
    }
  }, [activeTab]);

  // Strict visibility-gated live polling:
  // - Zero polling when hidden to tray / background tab.
  // - Lightweight `getLiveTraffic` on non-Monitor tabs (publishes to external store with 0 App re-renders).
  // - Full `getLiveMonitor` ONLY while visible on the Monitor tab.
  useEffect(() => {
    if (!bootstrapped || webAuthRequired || !windowVisible) return;
    let alive = true;
    let tick = 0;
    const poll = async () => {
      if (!alive || !windowVisibleRef.current) return;
      tick += 1;
      try {
        if (activeTab === "monitor") {
          const snap = await api.getLiveMonitor();
          if (!alive) return;
          setCoreInfo((prev) =>
            prev.running === snap.coreRunning ? prev : { ...prev, running: snap.coreRunning },
          );
          setConnections(snap.connections);
          setLogs(snap.logs);
          if (snap.appProxyStatus !== undefined && snap.appProxyStatus !== null) {
            setAppProxyStatus(snap.appProxyStatus);
          }
          setLocalDirectBytes(snap.localDirectBytes ?? 0);
          setLocalRejectCount(snap.localRejectCount ?? 0);
          if (snap.groupStates) {
            setGroupStates(snap.groupStates);
          }
          publishLiveTraffic(snap.traffic);
        } else {
          const snap = await api.getLiveTraffic();
          if (!alive) return;
          setCoreInfo((prev) =>
            prev.running === snap.coreRunning ? prev : { ...prev, running: snap.coreRunning },
          );
          publishLiveTraffic(snap.traffic);
        }
        if (runtimeKind === "router" && tick % 2 === 1) {
          const gw = await api.getGatewayStatus();
          if (!alive) return;
          setGatewayStatus(gw);
          if (gw.groupStates) {
            setGroupStates(gw.groupStates);
          }
        }
      } catch (err) {
        if (isWebAuthError(err)) {
          setWebAuthRequired(true);
        }
      }
    };
    void poll();
    const pollMs = activeTab === "monitor" ? 1500 : 2000;
    const timer = window.setInterval(() => void poll(), pollMs);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [activeTab, bootstrapped, runtimeKind, webAuthRequired, windowVisible]);

  const mainGroup = useMemo(() => {
    const id = settings.mainNodeId;
    if (!id || !id.startsWith("group:")) return null;
    return groups.find((g) => g.id === id.slice("group:".length)) ?? null;
  }, [groups, settings.mainNodeId]);

  const mainGroupState = useMemo(() => {
    if (!mainGroup) return null;
    return groupStates.find((s) => s.groupId === mainGroup.id) ?? null;
  }, [groupStates, mainGroup]);

  const mainGroupActiveInfo = useMemo(
    () => (mainGroup ? resolveGroupActiveMemberDisplay(mainGroupState, nodes, chains) : null),
    [chains, mainGroup, mainGroupState, nodes],
  );

  const liveMemberDelayByTag = useMemo(
    () => buildLiveMemberDelayMap(groupStates, coreInfo.running),
    [coreInfo.running, groupStates],
  );

  const mainChain = useMemo(() => {
    if (mainGroup) return null;
    const id = settings.mainNodeId;
    if (!id || !id.startsWith("chain:")) return null;
    return chains.find((c) => c.id === id.slice("chain:".length)) ?? null;
  }, [chains, mainGroup, settings.mainNodeId]);

  const mainNode = useMemo(() => {
    if (mainGroup || mainChain) return null;
    return nodes.find((n) => n.id === settings.mainNodeId) ?? nodes[0] ?? null;
  }, [mainChain, mainGroup, nodes, settings.mainNodeId]);

  const mainExitDelayMs = useMemo(() => {
    if (mainGroup) return mainGroupState?.delayMs ?? null;
    if (mainChain) return resolveEffectiveChainDelay(mainChain, liveMemberDelayByTag);
    if (mainNode) return resolveEffectiveNodeDelay(mainNode, liveMemberDelayByTag);
    return null;
  }, [liveMemberDelayByTag, mainChain, mainGroup, mainGroupState, mainNode]);

  const [mainAssignOpen, setMainAssignOpen] = useState(false);

  const mainExitAssignTarget = useMemo<NodesListEntry | null>(() => {
    if (mainGroup) return { kind: "group", group: mainGroup };
    if (mainChain) return { kind: "chain", chain: mainChain };
    if (mainNode) return { kind: "node", node: mainNode };
    return null;
  }, [mainChain, mainGroup, mainNode]);

  const mainExitRefs = useMemo(
    () =>
      computeMainExitReferences({
        mainNodeId: settings.mainNodeId,
        routeMode: settings.routeMode,
        nodes,
        chains,
        groups,
        rules,
        appRules,
        extraPorts,
        dnsRemoteDetour: settings.dnsRemoteDetour,
        isRouter: runtimeKind === "router",
        presetTitles: dict.routing.presetTitles as Record<string, string>,
        labels: {
          defaultFallback: dict.nav.mainRefsDefaultFallback,
          globalTakeover: dict.nav.mainRefsGlobalMode,
          appRefPrefix: dict.nodes.appRefPrefix,
          portRefPrefix: dict.nodes.portRefPrefix,
          dnsRefLabel: dict.nodes.dnsRefTag,
        },
      }),
    [
      appRules,
      chains,
      dict.nav.mainRefsDefaultFallback,
      dict.nav.mainRefsGlobalMode,
      dict.nodes.appRefPrefix,
      dict.nodes.dnsRefTag,
      dict.nodes.portRefPrefix,
      dict.routing.presetTitles,
      extraPorts,
      groups,
      nodes,
      rules,
      runtimeKind,
      settings.dnsRemoteDetour,
      settings.mainNodeId,
      settings.routeMode,
    ],
  );

  const enabledAppCount = useMemo(
    () => appRules.filter((r) => r.enabled).length,
    [appRules],
  );

  const hasRecoveryFault = useMemo(
    () =>
      resolveActiveRecoveryFault({
        captureMode,
        serviceStatus,
        appProxyStatus,
        driverStatus,
      }) !== null,
    [captureMode, serviceStatus, appProxyStatus, driverStatus],
  );

  const takeoverSummary = useMemo(
    () =>
      buildTakeoverSummary(
        settings.routeMode,
        settings.systemProxyEnabled,
        captureMode,
        enabledAppCount,
        {
          modeRule: dict.summary.rule,
          modeGlobal: dict.summary.global,
          modeDirect: dict.summary.direct,
          sysProxy: dict.summary.sysProxy,
          apps: dict.summary.apps,
          appsOne: dict.summary.appsOne,
          noApps: dict.summary.noApps,
          tun: dict.summary.tun,
          none: dict.summary.none,
        },
      ),
    [settings.routeMode, settings.systemProxyEnabled, captureMode, enabledAppCount, dict],
  );

  const handleChangeLocale = (next: Locale) => {
    setLocale(next);
    persistLocale(next);
    const updated = { ...settings, locale: next };
    setSettings(updated);
    void api.updateSettings(updated).then(setCompiled).catch(() => {});
  };

  const handleToggleLocale = () => {
    handleChangeLocale(locale === "zh-CN" ? "en" : "zh-CN");
  };

  const handleChangeTheme = (next: ThemeMode) => {
    setTheme(next);
    const updated = { ...settings, theme: next };
    setSettings(updated);
    void api.updateSettings(updated).then(setCompiled).catch(() => {});
  };

  const handleCycleTheme = () => {
    const next: ThemeMode =
      theme === "system" ? "light" : theme === "light" ? "dark" : "system";
    handleChangeTheme(next);
  };

  const handleSelectMode = async (mode: RouteMode) => {
    setSettings((prev) => ({ ...prev, routeMode: mode }));
    try {
      const nextCompiled = await api.setRouteMode(mode);
      setCompiled(nextCompiled);
      const msg =
        mode === "direct"
          ? dict.toast.modeDirect
          : mode === "global"
            ? dict.toast.modeGlobal
            : dict.toast.modeRule;
      pushToast(msg, "ok");
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleToggleSysProxy = async () => {
    const next = !settings.systemProxyEnabled;
    try {
      const info = await api.toggleSystemProxy(next);
      setCoreInfo(info);
      setSettings((prev) => ({ ...prev, systemProxyEnabled: next }));
      pushToast(next ? dict.toast.sysProxyOn : dict.toast.sysProxyOff);
    } catch (err) {
      const msg = String(err);
      if (msg.includes("NO_NODES_CONFIGURED")) {
        pushToast(dict.toast.noNodesSysProxy, "warn", 4500);
        setActiveTab("nodes");
      } else if (msg.includes("CORE_NOT_INSTALLED")) {
        pushToast(dict.toast.coreMissingAction, "err");
      } else {
        pushToast(msg, "err");
      }
    }
  };

  const executeCaptureSwitch = async (next: CaptureMode) => {
    setCaptureError(null);
    setCaptureSwitching(true);
    try {
      const res = await api.setCaptureMode(next);
      setCaptureMode(res.captureMode);
      setCoreInfo(res.coreInfo);
      setServiceStatus(res.serviceStatus);
      setAppProxyStatus(res.appProxyStatus);
      setCompiled(res.compiled);
      setSettings((prev) => ({
        ...prev,
        systemProxyEnabled: res.captureMode === "tun" ? false : prev.systemProxyEnabled,
        appProxyEnabled: res.captureMode === "apps",
        tunEnabled: res.captureMode === "tun",
      }));
      if (res.captureMode === "tun") {
        pushToast(dict.capture.toastToTun, "ok");
      } else if (res.captureMode === "apps") {
        pushToast(dict.capture.toastToApps, "ok");
      } else {
        pushToast(dict.capture.toastToOff, "neutral");
      }
    } catch (err) {
      const reason = String(err);
      setCaptureError(reason);
      pushToast(dict.capture.switchFailed.replace("{reason}", reason), "err");
      void reloadBootstrap();
    } finally {
      setCaptureSwitching(false);
    }
  };

  const handleSelectCapture = async (next: CaptureMode) => {
    if (next === captureMode) return;
    setCaptureError(null);
    const needsAuth =
      platform === "macos"
        ? serviceStatus.mode === "off" || !serviceStatus.connected
        : !serviceStatus.connected;
    if (next !== "off" && needsAuth) {
      setAuthPromptTarget(next);
      return;
    }
    await executeCaptureSwitch(next);
  };

  const handleAuthAction = async (kind: "once" | "install") => {
    const target = authPromptTarget;
    if (!target) return;
    setAuthBusyLabel(kind === "once" ? dict.service.waitingUac : dict.service.installing);
    try {
      const nextSvc = await api.serviceAction(kind === "once" ? "start_worker" : "install");
      setServiceStatus(nextSvc);
      setAuthPromptTarget(null);
      setAuthBusyLabel(null);
      await executeCaptureSwitch(target);
    } catch (err) {
      const msg = String(err);
      setAuthBusyLabel(null);
      if (msg.includes("UAC_CANCELLED")) {
        setAuthPromptTarget(null);
        pushToast(dict.service.uacCancelled, "neutral");
      } else {
        setAuthPromptTarget(null);
        pushToast(msg, "err");
      }
    }
  };

  const handleOpenLogsDir = async () => {
    try {
      const path = await api.openLogsDir();
      if (!api.isDesktop()) {
        pushToast(path, "neutral");
      }
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleOpenLiveLogs = () => {
    setMonitorSubTabReq((prev) => ({ tab: "logs", nonce: (prev?.nonce ?? 0) + 1 }));
    setActiveTab("monitor");
  };

  const handleServiceAction = async (action: ServiceActionKind) => {
    try {
      if (action === "cleanup_legacy") {
        pushToast(dict.service.cleaningLegacy, "neutral");
      }
      const nextSvc = await api.serviceAction(action);
      setServiceStatus(nextSvc);
      if (action === "cleanup_legacy") {
        pushToast(dict.toast.legacyCleaned, "ok");
      }
      await reloadBootstrap();
    } catch (err) {
      const msg = String(err);
      if (msg.includes("UAC_CANCELLED")) {
        pushToast(dict.service.uacCancelled, "neutral");
      } else {
        pushToast(msg, "err");
      }
    }
  };

  const handleToggleProxyPower = async () => {
    if (runtimeKind === "router") {
      await handleToggleCore();
      return;
    }
    setCoreBusy(true);
    try {
      if (coreInfo.running) {
        const info = await api.disconnectProxy();
        setCoreInfo(info);
        setCaptureMode("off");
        setSettings((prev) => ({
          ...prev,
          systemProxyEnabled: false,
          appProxyEnabled: false,
          tunEnabled: false,
        }));
        await reloadBootstrap();
        pushToast(dict.toast.proxyDisconnected, "neutral");
      } else {
        const res = await api.connectProxy();
        setCoreInfo(res.coreInfo);
        setSettings((prev) => ({ ...prev, ...res.settings }));
        setCaptureMode(res.captureMode);
        setPreflight(res.preflight);
        if (res.needsAuthFor) {
          setAuthPromptTarget(res.needsAuthFor);
        } else {
          pushToast(
            res.preflight.ok ? dict.toast.proxyConnected : dict.toast.preflightBlocked,
            res.preflight.ok ? "ok" : "err",
          );
        }
        void reloadBootstrap();
      }
    } catch (err) {
      const msg = String(err);
      if (msg.includes("NO_NODES_CONFIGURED")) {
        pushToast(dict.toast.noNodesSysProxy, "warn", 4500);
        setActiveTab("nodes");
      } else if (msg.includes("XRAY_NOT_INSTALLED")) {
        pushToast(dict.toast.xrayNotInstalled, "warn", 5000);
        setActiveTab("core");
      } else if (msg.includes("CORE_NOT_INSTALLED")) {
        pushToast(dict.toast.coreMissingAction, "err");
      } else {
        pushToast(msg, "err");
      }
      void reloadBootstrap();
    } finally {
      setCoreBusy(false);
    }
  };

  const handleSelectLocalOnly = async () => {
    setCoreBusy(true);
    try {
      if (settings.systemProxyEnabled) {
        const info = await api.toggleSystemProxy(false);
        setCoreInfo(info);
      }
      if (captureMode !== "off") {
        const res = await api.setCaptureMode("off");
        setCaptureMode(res.captureMode);
        setCoreInfo(res.coreInfo);
        setServiceStatus(res.serviceStatus);
        setAppProxyStatus(res.appProxyStatus);
        setCompiled(res.compiled);
      }
      if (!coreInfo.running) {
        const [info, report] = await api.startCore();
        setCoreInfo(info);
        setPreflight(report);
      }
      setSettings((prev) => ({
        ...prev,
        systemProxyEnabled: false,
        appProxyEnabled: false,
        tunEnabled: false,
      }));
      await reloadBootstrap();
      pushToast(
        dict.takeover.pillLocalOnly.replace("{port}", String(settings.mixedPort)),
        "ok",
      );
    } catch (err) {
      const msg = String(err);
      pushToast(msg.includes("CORE_NOT_INSTALLED") ? dict.toast.coreMissingAction : msg, "err");
      void reloadBootstrap();
    } finally {
      setCoreBusy(false);
    }
  };

  const handleRestartCore = async () => {
    setCoreBusy(true);
    try {
      if (coreInfo.running) {
        await api.stopCore();
      }
      const [info, report] = await api.startCore();
      setCoreInfo(info);
      setPreflight(report);
      await reloadBootstrap();
      pushToast(
        report.ok ? dict.toast.coreStarted : dict.toast.preflightBlocked,
        report.ok ? "ok" : "err",
      );
    } catch (err) {
      const msg = String(err);
      pushToast(msg.includes("CORE_NOT_INSTALLED") ? dict.toast.coreMissingAction : msg, "err");
      void reloadBootstrap();
    } finally {
      setCoreBusy(false);
    }
  };

  const handleToggleCore = async () => {
    setCoreBusy(true);
    try {
      if (coreInfo.running) {
        const info = await api.stopCore();
        setCoreInfo(info);
        setCaptureMode("off");
        setSettings((prev) => ({
          ...prev,
          systemProxyEnabled: info.netguardArmed,
        }));
        await reloadBootstrap();
        pushToast(dict.toast.coreStopped, "neutral");
      } else {
        const [info, report] = await api.startCore();
        setCoreInfo(info);
        setPreflight(report);
        pushToast(report.ok ? dict.toast.coreStarted : dict.toast.preflightBlocked, report.ok ? "ok" : "err");
      }
    } catch (err) {
      const msg = String(err);
      pushToast(msg.includes("CORE_NOT_INSTALLED") ? dict.toast.coreMissingAction : msg, "err");
      void reloadBootstrap();
    } finally {
      setCoreBusy(false);
    }
  };

  const handleProbeMainNode = useCallback(
    async (explicitNodeId?: string) => {
      const targetId = explicitNodeId ?? settings.mainNodeId ?? nodes[0]?.id ?? null;
      if (!targetId) return;
      if (!coreInfo.installed) return;
      const seq = ++mainProbeSeqRef.current;
      setMainNodeTesting(true);
      try {
        if (targetId.startsWith("group:")) {
          const gid = targetId.slice("group:".length);
          const nextStates = await api.probeGroupNow(gid);
          setGroupStates(nextStates);
        } else if (targetId.startsWith("chain:")) {
          const cid = targetId.slice("chain:".length);
          const res = await api.testProxyChainDelay(cid);
          setChains((prev) =>
            prev.map((c) =>
              c.id === cid
                ? {
                    ...c,
                    realDelayMs: res.delayMs ?? -1,
                    exitIp: res.exitIp !== undefined ? res.exitIp : c.exitIp,
                  }
                : c,
            ),
          );
        } else {
          const results = await api.runBatchRealDelay([targetId]);
          const hit = results.find((r) => r.nodeId === targetId) ?? results[0];
          if (hit) {
            setNodes((prev) =>
              prev.map((n) => {
                if (n.id !== targetId) return n;
                return {
                  ...n,
                  realDelayMs: hit.delayMs ?? -1,
                  exitIp: hit.exitIp !== undefined ? hit.exitIp : n.exitIp,
                };
              }),
            );
          }
        }
      } catch (err) {
        const msg = String(err);
        pushToast(msg.includes("CORE_NOT_INSTALLED") ? dict.toast.coreMissingAction : msg, "err");
      } finally {
        if (mainProbeSeqRef.current === seq) {
          setMainNodeTesting(false);
        }
      }
    },
    [coreInfo.installed, dict.toast.coreMissingAction, nodes, pushToast, settings.mainNodeId],
  );

  const handleSelectMainNode = async (id: string) => {
    setSettings((prev) => ({ ...prev, mainNodeId: id }));
    try {
      const res = await api.selectMainNode(id);
      setCompiled(res.compiled);
      pushToast(res.hotSwitched ? dict.toast.hotSwitched : dict.toast.nodeSelected);
      void handleProbeMainNode(id);
    } catch (err) {
      const msg = String(err);
      if (msg.includes("XRAY_NOT_INSTALLED")) {
        pushToast(dict.toast.xrayNotInstalled, "warn", 5000);
        void reloadBootstrap();
      } else {
        pushToast(msg, "err");
      }
    }
  };

  const handleProbeSingleExitIp = async (targetId: string) => {
    setProbingExitTargetId(targetId);
    try {
      const info = await api.probeSingleExitIp(targetId);
      if (targetId.startsWith("chain:")) {
        const cid = targetId.slice("chain:".length);
        setChains((prev) => prev.map((c) => (c.id === cid ? { ...c, exitIp: info } : c)));
      } else {
        setNodes((prev) => prev.map((n) => (n.id === targetId ? { ...n, exitIp: info } : n)));
      }
      pushToast(
        dict.toast.exitIpUpdated
          .replace("{code}", info.countryCode ?? "--")
          .replace("{ip}", info.ip),
        "ok",
      );
    } catch (err) {
      const msg = String(err);
      if (msg.includes("XRAY_NOT_INSTALLED")) {
        pushToast(dict.toast.xrayNotInstalled, "warn", 5000);
      } else if (msg.includes("CORE_NOT_INSTALLED")) {
        pushToast(dict.toast.coreMissingAction, "err");
      } else {
        pushToast(msg, "err");
      }
    } finally {
      setProbingExitTargetId(null);
    }
  };

  const handleTestExitIpProvider = async (
    provider: string,
    customUrl?: string | null,
    customAuth?: string | null,
  ) => {
    setTestingExitApi(true);
    setExitApiError(null);
    try {
      const info = await api.testExitIpProvider(provider, customUrl, customAuth);
      setExitApiPreview(info);
      pushToast(dict.toast.exitIpApiVerified.replace("{ip}", info.ip), "ok");
    } catch (err) {
      setExitApiPreview(null);
      setExitApiError(String(err));
    } finally {
      setTestingExitApi(false);
    }
  };

  const handleDeleteNode = async (id: string) => {
    try {
      await api.deleteNode(id);
      await reloadBootstrap();
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleImportPayload = async (
    payload: string,
    groupName: string,
  ): Promise<ImportSummary> => {
    try {
      const res = await api.importNodes(payload, groupName);
      if (res.nodes.length > 0) {
        await reloadBootstrap();
        if (res.skipped > 0) {
          pushToast(
            dict.nodes.importPartialWarn
              .replace("{count}", String(res.nodes.length))
              .replace("{skipped}", String(res.skipped)),
            "warn",
          );
        } else {
          pushToast(`${dict.toast.imported} (${res.nodes.length})`);
        }
      } else {
        pushToast(dict.nodes.importZeroError, "err");
      }
      return res;
    } catch (err) {
      pushToast(String(err), "err");
      throw err;
    }
  };

  const handleSaveNode = async (node: NodeIR): Promise<NodeIR> => {
    try {
      const saved = await api.saveNode(node);
      await reloadBootstrap();
      pushToast(`${dict.toast.nodeSaved}: ${saved.remark}`);
      return saved;
    } catch (err) {
      pushToast(String(err), "err");
      throw err;
    }
  };

  const handleImportSubscription = async (
    name: string,
    url: string,
    autoUpdateHours?: number,
    userAgent?: string,
  ) => {
    try {
      const sub = await api.importSubscription(name, url, autoUpdateHours, userAgent);
      await reloadBootstrap();
      pushToast(`${dict.toast.subSynced}: ${sub.name} (${sub.nodeCount})`);
    } catch (err) {
      pushToast(String(err), "err");
      throw err;
    }
  };

  const handlePreviewSubscriptionRefresh = async (
    id: string,
  ): Promise<SubscriptionRefreshPreview> => {
    try {
      return await api.previewSubscriptionRefresh(id);
    } catch (err) {
      pushToast(String(err), "err");
      throw err;
    }
  };

  const handleCommitSubscriptionRefresh = async (
    id: string,
    previewToken: string,
  ): Promise<SubscriptionCommitResult> => {
    const res = await api.commitSubscriptionRefresh(id, previewToken);
    await reloadBootstrap();
    pushToast(`${dict.toast.subSynced}: ${res.subscription.name} (${res.appliedNodes})`);
    return res;
  };

  const handleCancelSubscriptionPreview = async (previewToken: string): Promise<void> => {
    try {
      await api.cancelSubscriptionPreview(previewToken);
    } catch {
      // ignore cancel errors
    }
  };

  const handleUndoSubscriptionRefresh = async (id: string): Promise<SubscriptionUndoResult> => {
    try {
      const res = await api.undoSubscriptionRefresh(id);
      await reloadBootstrap();
      pushToast(`${dict.toast.subUndone}: ${res.subscription.name} (${res.restoredNodes})`);
      return res;
    } catch (err) {
      pushToast(String(err), "err");
      throw err;
    }
  };

  const handleResolveLegacySubscriptionOwnership = async (
    id: string,
    claimUnowned: boolean,
  ): Promise<number> => {
    try {
      const count = await api.resolveLegacySubscriptionOwnership(id, claimUnowned);
      await reloadBootstrap();
      pushToast(dict.toast.subLegacyResolved, "ok");
      return count;
    } catch (err) {
      pushToast(String(err), "err");
      throw err;
    }
  };

  const handleSaveRegressionCase = async (testCase: RouteRegressionCase): Promise<void> => {
    try {
      await api.saveRouteRegressionCase(testCase);
      await reloadBootstrap();
      pushToast(dict.toast.regressionCaseSaved, "ok");
    } catch (err) {
      pushToast(String(err), "err");
      throw err;
    }
  };

  const handleDeleteRegressionCase = async (id: string): Promise<void> => {
    try {
      await api.deleteRouteRegressionCase(id);
      setRegressionReport((prev) => {
        if (!prev) return null;
        const filtered = prev.results.filter((r) => r.caseId !== id);
        return {
          ...prev,
          total: filtered.length,
          passed: filtered.filter((r) => r.status === "pass").length,
          failed: filtered.filter((r) => r.status === "fail").length,
          unknown: filtered.filter((r) => r.status === "unknown").length,
          changed: filtered.filter((r) => r.changed).length,
          results: filtered,
        };
      });
      await reloadBootstrap();
      pushToast(dict.toast.regressionCaseDeleted, "neutral");
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleRunRegressionCases = async (): Promise<void> => {
    setRunningRegression(true);
    try {
      const report = await api.runRouteRegressionCases();
      setRegressionReport(report);
      await reloadBootstrap();
      const tone = report.failed > 0 ? "err" : report.unknown > 0 ? "warn" : "ok";
      pushToast(
        dict.toast.regressionRunSummary
          .replace("{passed}", String(report.passed))
          .replace("{failed}", String(report.failed))
          .replace("{unknown}", String(report.unknown)),
        tone,
      );
    } catch (err) {
      pushToast(String(err), "err");
    } finally {
      setRunningRegression(false);
    }
  };

  const handleUpdateSubscription = async (
    sub: SubscriptionGroup,
    refreshNow = false,
    silent = false,
  ) => {
    try {
      const updated = await api.updateSubscription(sub, refreshNow);
      await reloadBootstrap();
      if (!silent) {
        pushToast(
          refreshNow
            ? `${dict.toast.subSynced}: ${updated.name} (${updated.nodeCount})`
            : `${dict.toast.subUpdated}: ${updated.name}`,
        );
      }
    } catch (err) {
      pushToast(String(err), "err");
      throw err;
    }
  };

  const handleDeleteSubscription = async (id: string, deleteNodes = false) => {
    try {
      await api.deleteSubscription(id, deleteNodes);
      await reloadBootstrap();
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleBatchAssignRouting = async (payload: BatchAssignRoutingPayload) => {
    try {
      const nextCompiled = await api.batchAssignRouting(payload);
      setCompiled(nextCompiled);
      await reloadBootstrap();
      pushToast(dict.toast.routingAssigned);
    } catch (err) {
      pushToast(String(err), "err");
      throw err;
    }
  };

  const handleBatchSaveRules = async (updatedRules: SimpleRoutingRule[]) => {
    if (updatedRules.length === 0) return;
    setRules((prev) => {
      const byId = new Map(updatedRules.map((r) => [r.id, r]));
      return prev
        .map((r) => byId.get(r.id) ?? r)
        .slice()
        .sort((a, b) => a.priority - b.priority);
    });
    try {
      const nextCompiled = await api.batchAssignRouting({ routingRules: updatedRules });
      setCompiled(nextCompiled);
      pushToast(dict.toast.routingAssigned);
    } catch (err) {
      pushToast(String(err), "err");
      void reloadBootstrap();
    }
  };

  const handleRunRealDelayTest = async (nodeIds: string[], chainIds: string[] = []) => {
    if (nodeIds.length > 0) {
      batchTestingRef.current = true;
      setTestingLatency(true);
      setTestDelayStats({ sum: 0, count: 0 });
      setTestProgress({
        kind: "real",
        phase: "starting",
        completed: 0,
        total: nodeIds.length,
        passed: 0,
        failed: 0,
        stripHandshake: settings.latencyStripHandshake,
      });
      try {
        await api.runBatchRealDelay(nodeIds);
        await reloadBootstrap();
      } catch (err) {
        const msg = String(err);
        pushToast(msg.includes("CORE_NOT_INSTALLED") ? dict.toast.coreMissingAction : msg, "err");
        return;
      } finally {
        batchTestingRef.current = false;
        setTestingLatency(false);
        setTestProgress(null);
        setTestDelayStats({ sum: 0, count: 0 });
      }
    }

    for (const cid of chainIds) {
      setTestingChainId(cid);
      try {
        const res = await api.testProxyChainDelay(cid);
        setChains((prev) =>
          prev.map((c) =>
            c.id === cid
              ? {
                  ...c,
                  realDelayMs: res.delayMs ?? -1,
                  exitIp: res.exitIp !== undefined ? res.exitIp : c.exitIp,
                }
              : c,
          ),
        );
      } catch (err) {
        const msg = String(err);
        pushToast(msg.includes("CORE_NOT_INSTALLED") ? dict.toast.coreMissingAction : msg, "err");
        if (msg.includes("CORE_NOT_INSTALLED")) {
          break;
        }
      } finally {
        setTestingChainId(null);
      }
    }
  };

  const handleSaveChain = async (chain: ProxyChain): Promise<ProxyChain | null> => {
    try {
      const res = await api.saveProxyChain(chain);
      setChains(res.chains);
      setCompiled(res.compiled);
      pushToast(dict.toast.chainSaved);
      const saved =
        res.chains.find((c) => c.id === chain.id) ??
        res.chains.find((c) => c.name === chain.name) ??
        res.chains[res.chains.length - 1] ??
        null;
      return saved;
    } catch (err) {
      pushToast(String(err), "err");
      return null;
    }
  };

  const handleDeleteChain = async (id: string) => {
    try {
      const res = await api.deleteProxyChain(id);
      setChains(res.chains);
      setCompiled(res.compiled);
      if (settings.mainNodeId === `chain:${id}`) {
        await reloadBootstrap();
      }
      pushToast(dict.toast.chainDeleted, "neutral");
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleTestChainDelay = async (chainId: string) => {
    setTestingChainId(chainId);
    try {
      const res = await api.testProxyChainDelay(chainId);
      setChains((prev) =>
        prev.map((c) =>
          c.id === chainId
            ? {
                ...c,
                realDelayMs: res.delayMs ?? -1,
                exitIp: res.exitIp !== undefined ? res.exitIp : c.exitIp,
              }
            : c,
        ),
      );
    } catch (err) {
      const msg = String(err);
      pushToast(msg.includes("CORE_NOT_INSTALLED") ? dict.toast.coreMissingAction : msg, "err");
    } finally {
      setTestingChainId(null);
    }
  };

  const handleSaveRule = async (rule: SimpleRoutingRule) => {
    setRules((prev) => {
      const exists = prev.some((r) => r.id === rule.id);
      const next = exists ? prev.map((r) => (r.id === rule.id ? rule : r)) : [rule, ...prev];
      return next.slice().sort((a, b) => a.priority - b.priority);
    });
    try {
      const next = await api.saveRule(rule);
      setCompiled(next);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleDeleteRule = async (id: string) => {
    setRules((prev) => prev.filter((r) => r.id !== id));
    try {
      const next = await api.deleteRule(id);
      setCompiled(next);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleSyncRuleSets = async (tags: string[]) => {
    if (syncingRuleSets) {
      setRuleSetSyncModalOpen(true);
      return;
    }
    const now = Date.now();
    setSyncingRuleSets(true);
    setCancellingRuleSetSync(false);
    setRuleSetSyncModalOpen(true);
    setRuleSetSyncSession({
      runId: "pending",
      startedAtClientMs: now,
      phase: "collect",
      phaseStartedAtClientMs: now,
      elapsedMs: 0,
      stepDurationsMs: {},
      total: tags.length,
      completed: 0,
      succeeded: 0,
      fallbackCount: 0,
      failedCount: 0,
      totalBytes: 0,
      currentTag: null,
      activeChannel: coreInfo.running ? `proxy:${settings.mixedPort} -> direct` : "direct",
      activeMirror: null,
      cacheDir: coreInfo.dataDir ? `${coreInfo.dataDir}/rule-sets` : "",
      coreRunning: coreInfo.running,
      reloaded: null,
      items: [],
      logs: [],
      errorMessage: null,
    });
    try {
      const res = await api.syncRuleSets(tags);
      setRuleSets(res.statuses);
      setCompiled(res.compiled);
      setRuleSetSyncSession((prev) => {
        if (!prev) return prev;
        if (prev.phase === "done" || prev.phase === "cancelled") {
          return prev;
        }
        return {
          ...prev,
          runId: res.runId ?? prev.runId,
          phase: res.cancelled ? "cancelled" : "done",
          elapsedMs: res.elapsedMs ?? Date.now() - prev.startedAtClientMs,
          total: res.total ?? prev.total,
          completed: res.total ?? prev.completed,
          succeeded: res.succeeded ?? prev.succeeded,
          fallbackCount: res.fallbackCount ?? prev.fallbackCount,
          failedCount: res.failedCount ?? prev.failedCount,
          totalBytes: res.totalBytes ?? prev.totalBytes,
          reloaded: res.reloaded ?? prev.reloaded,
        };
      });
      if (!ruleSetSyncModalOpenRef.current && !res.cancelled) {
        pushToast(dict.toast.ruleSetsSynced);
      }
    } catch (err) {
      const errMsg = String(err);
      setRuleSetSyncSession((prev) => {
        const base = prev ?? {
          runId: "error",
          startedAtClientMs: now,
          phase: "error",
          phaseStartedAtClientMs: now,
          elapsedMs: Date.now() - now,
          stepDurationsMs: {},
          total: 0,
          completed: 0,
          succeeded: 0,
          fallbackCount: 0,
          failedCount: 0,
          totalBytes: 0,
          currentTag: null,
          activeChannel: "direct",
          activeMirror: null,
          cacheDir: "",
          coreRunning: coreInfo.running,
          reloaded: false,
          items: [],
          logs: [],
        };
        const offsetMs = Math.max(0, Date.now() - base.startedAtClientMs);
        return {
          ...base,
          phase: "error",
          elapsedMs: offsetMs,
          errorMessage: errMsg,
          logs: [
            ...base.logs,
            { offsetMs, level: "error", tag: null, message: errMsg },
          ],
        };
      });
      if (!ruleSetSyncModalOpenRef.current) {
        pushToast(errMsg, "err");
      }
    } finally {
      setSyncingRuleSets(false);
      setCancellingRuleSetSync(false);
    }
  };

  const handleCancelRuleSetSync = async () => {
    if (!syncingRuleSets || cancellingRuleSetSync) return;
    setCancellingRuleSetSync(true);
    try {
      await api.cancelRuleSetSync();
    } catch (err) {
      setCancellingRuleSetSync(false);
      pushToast(String(err), "err");
    }
  };

  const resolveSpeedTargetPreview = useCallback(
    (targetId: string): { label: string; region: string | null; protocol: string | null } => {
      const resolveChainPreview = (chain: ProxyChain) => {
        const lastHopId = chain.hops[chain.hops.length - 1];
        const lastHop = lastHopId ? nodes.find((n) => n.id === lastHopId) : undefined;
        const fallbackRegion = lastHop && lastHop.region !== "OTHER" ? lastHop.region : null;
        const parsed = parseFlagText(chain.name, fallbackRegion);
        return { label: parsed.cleanText, region: parsed.isoCode, protocol: "CHAIN" };
      };
      if (targetId === "direct") {
        return { label: dict.speedTest.directTargetTitle, region: null, protocol: "DIRECT" };
      }
      if (targetId === "active") {
        if (mainGroup) {
          const parsed = parseFlagText(mainGroup.name, mainGroup.region);
          return { label: parsed.cleanText, region: parsed.isoCode, protocol: "GROUP" };
        }
        if (mainChain) {
          return resolveChainPreview(mainChain);
        }
        if (mainNode) {
          const parsed = parseFlagText(mainNode.remark, mainNode.region);
          return {
            label: parsed.cleanText,
            region: parsed.isoCode,
            protocol: mainNode.protocol.toUpperCase(),
          };
        }
        return { label: dict.nav.mainNodeLabel, region: null, protocol: null };
      }
      if (targetId.startsWith("chain:")) {
        const cid = targetId.slice(6);
        const chain = chains.find((c) => c.id === cid);
        return chain
          ? resolveChainPreview(chain)
          : { label: cid, region: null, protocol: "CHAIN" };
      }
      if (targetId.startsWith("group:")) {
        const gid = targetId.slice(6);
        const grp = groups.find((g) => g.id === gid);
        const parsed = grp ? parseFlagText(grp.name, grp.region) : null;
        return {
          label: parsed?.cleanText ?? gid,
          region: parsed?.isoCode ?? null,
          protocol: "GROUP",
        };
      }
      const node = nodes.find((n) => n.id === targetId);
      const parsed = node ? parseFlagText(node.remark, node.region) : null;
      return {
        label: parsed?.cleanText ?? targetId,
        region: parsed?.isoCode ?? null,
        protocol: node ? node.protocol.toUpperCase() : null,
      };
    },
    [chains, dict.nav.mainNodeLabel, dict.speedTest.directTargetTitle, groups, mainChain, mainGroup, mainNode, nodes],
  );

  const handleRunSpeedTest = async (
    targetIds: string[],
    options?: { preset?: SpeedTestPresetId; downloadOnly?: boolean },
  ) => {
    if (speedTestRunning) {
      setSpeedTestModalOpen(true);
      return;
    }
    const normalizedIds = targetIds.length > 0 ? targetIds : ["active"];
    const effectivePreset: SpeedTestPresetId =
      options?.preset ??
      (settings.speedTestPreset === "fast" || settings.speedTestPreset === "deep"
        ? settings.speedTestPreset
        : "standard");
    const effectiveProvider = settings.speedTestProvider || "auto";
    const effectiveThreads = Math.max(1, Math.min(8, settings.speedTestThreads || 4));
    const effectiveDownloadOnly =
      Boolean(options?.downloadOnly) || effectiveProvider === "cachefly";
    const now = Date.now();

    const initialQueue: SpeedTestQueueItem[] = normalizedIds.map((id, idx) => {
      const meta = resolveSpeedTargetPreview(id);
      return {
        targetId: id,
        label: meta.label,
        region: meta.region,
        protocol: meta.protocol,
        state: idx === 0 ? "running" : "pending",
        downMbps: null,
        upMbps: null,
        peakDownMbps: null,
        peakUpMbps: null,
        pingMs: null,
        jitterMs: null,
        downBytes: 0,
        upBytes: 0,
        colo: null,
        uploadSkipped: false,
        error: null,
      };
    });
    const first = initialQueue[0];

    setSpeedTestRunning(true);
    setCancellingSpeedTest(false);
    setSpeedTestModalOpen(true);
    setSpeedTestSession({
      runId: "pending",
      targetIds: normalizedIds,
      startedAtClientMs: now,
      phase: "prepare",
      phaseStartedAtClientMs: now,
      elapsedMs: 0,
      stepDurationsMs: {},
      queueIndex: 0,
      queueTotal: initialQueue.length,
      targetId: first.targetId,
      targetLabel: first.label,
      targetRegion: first.region ?? null,
      targetProtocol: first.protocol ?? null,
      provider: effectiveProvider,
      colo: null,
      preset: effectivePreset,
      threads: effectiveThreads,
      downloadOnly: effectiveDownloadOnly,
      pingMs: null,
      jitterMs: null,
      liveDownMbps: null,
      avgDownMbps: null,
      peakDownMbps: null,
      downBytes: 0,
      liveUpMbps: null,
      avgUpMbps: null,
      peakUpMbps: null,
      upBytes: 0,
      uploadSkipped: false,
      uploadSkipReason: null,
      samples: [],
      queue: initialQueue,
      logs: [],
      errorMessage: null,
    });

    try {
      const res = await api.runSpeedTest(normalizedIds, {
        provider: effectiveProvider,
        preset: effectivePreset,
        threads: effectiveThreads,
        downloadOnly: options?.downloadOnly,
      });

      if (res.results.length > 0) {
        const testedAt = Math.floor(Date.now() / 1000);
        const persistedByTarget = new Map<string, SpeedTestInfo>();
        for (const item of res.results) {
          if (item.state === "done" && (item.downMbps != null || item.upMbps != null)) {
            persistedByTarget.set(item.targetId, {
              downMbps: item.downMbps ?? null,
              upMbps: item.upMbps ?? null,
              peakDownMbps: item.peakDownMbps ?? null,
              peakUpMbps: item.peakUpMbps ?? null,
              pingMs: item.pingMs ?? null,
              jitterMs: item.jitterMs ?? null,
              downBytes: item.downBytes,
              upBytes: item.upBytes,
              provider: item.provider ?? effectiveProvider,
              colo: item.colo ?? null,
              uploadSkipped: item.uploadSkipped,
              testedAt,
            });
          }
        }
        if (persistedByTarget.size > 0) {
          setNodes((prev) =>
            prev.map((n) => {
              const info = persistedByTarget.get(n.id);
              return info ? { ...n, speedTest: info } : n;
            }),
          );
          setChains((prev) =>
            prev.map((c) => {
              const info = persistedByTarget.get(`chain:${c.id}`);
              return info ? { ...c, speedTest: info } : c;
            }),
          );
        }
      }

      setSpeedTestSession((prev) => {
        if (!prev) return prev;
        if (prev.phase === "done" || prev.phase === "cancelled" || prev.phase === "error") {
          return prev;
        }
        return {
          ...prev,
          runId: res.runId || prev.runId,
          phase: res.cancelled ? "cancelled" : "done",
          elapsedMs: res.elapsedMs || Date.now() - prev.startedAtClientMs,
        };
      });
    } catch (err) {
      const errMsg = String(err);
      setSpeedTestSession((prev) => {
        if (!prev) return prev;
        const offsetMs = Math.max(0, Date.now() - prev.startedAtClientMs);
        return {
          ...prev,
          phase: "error",
          elapsedMs: offsetMs,
          errorMessage: errMsg,
          logs: [...prev.logs, { offsetMs, level: "error", message: errMsg }],
        };
      });
    } finally {
      setSpeedTestRunning(false);
      setCancellingSpeedTest(false);
    }
  };

  const handleCancelSpeedTest = async () => {
    if (!speedTestRunning || cancellingSpeedTest) return;
    setCancellingSpeedTest(true);
    try {
      await api.cancelSpeedTest();
    } catch (err) {
      setCancellingSpeedTest(false);
      pushToast(String(err), "err");
    }
  };

  const handleApplyStrategy = async (strategyId: string) => {
    setApplyingStrategy(true);
    try {
      const res = await api.applyRoutingStrategy(strategyId);
      setRules(res.rules);
      setRuleSets(res.ruleSets);
      setCompiled(res.compiled);
      pushToast(dict.toast.strategyApplied);
    } catch (err) {
      pushToast(String(err), "err");
    } finally {
      setApplyingStrategy(false);
    }
  };

  const handleTestRoute = useCallback(async (input: string, processName?: string) => {
    try {
      return await api.testRouteTarget(input, processName);
    } catch {
      return null;
    }
  }, []);

  const handleFetchHistory = useCallback(
    async (q: string, p: number, sz: number, sortBy?: string) => {
      try {
        return await api.getConnectionHistory(q, p, sz, sortBy);
      } catch {
        return null;
      }
    },
    [],
  );

  const handleFetchPlatforms = useCallback(async (range: string) => {
    try {
      return await api.getPlatformTraffic(range);
    } catch {
      return null;
    }
  }, []);

  const handleClearHistory = useCallback(async () => {
    try {
      await api.clearConnectionHistory();
      pushToast(dict.toast.historyCleared, "neutral");
    } catch (err) {
      pushToast(String(err), "err");
    }
  }, [dict.toast.historyCleared, pushToast]);

  const handleSavePort = async (port: InboundPort) => {
    setExtraPorts((prev) => {
      const exists = prev.some((p) => p.id === port.id);
      return exists ? prev.map((p) => (p.id === port.id ? port : p)) : [...prev, port];
    });
    try {
      const next = await api.saveInboundPort(port);
      setCompiled(next);
      if (runtimeKind === "router") {
        void api.getGatewayStatus().then(setGatewayStatus).catch(() => {});
        pushToast(dict.toast.portSaved);
      }
    } catch (err) {
      pushToast(String(err), "err");
      void reloadBootstrap();
    }
  };

  const handleDeletePort = async (id: string) => {
    setExtraPorts((prev) => prev.filter((p) => p.id !== id));
    try {
      const next = await api.deleteInboundPort(id);
      setCompiled(next);
      if (runtimeKind === "router") {
        void api.getGatewayStatus().then(setGatewayStatus).catch(() => {});
        pushToast(dict.toast.portDeleted, "neutral");
      }
    } catch (err) {
      pushToast(String(err), "err");
      void reloadBootstrap();
    }
  };

  const handleSaveGroup = async (group: OutboundGroup) => {
    try {
      const res = await api.saveGroup(group);
      setGroups(res.groups);
      setCompiled(res.compiled);
      if (runtimeKind === "router") {
        void api.getGatewayStatus().then((gw) => {
          setGatewayStatus(gw);
          if (gw.groupStates) setGroupStates(gw.groupStates);
        }).catch(() => {});
      } else {
        void api.getLiveMonitor().then((snap) => {
          if (snap.groupStates) setGroupStates(snap.groupStates);
        }).catch(() => {});
      }
      pushToast(dict.toast.groupSaved);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleDeleteGroup = async (id: string) => {
    try {
      const targetRef = `group:${id}`;
      const hadDanglingSettings =
        settings.dnsRemoteDetour === targetRef || settings.mainNodeId === targetRef;
      const res = await api.deleteGroup(id);
      setGroups(res.groups);
      setCompiled(res.compiled);
      setGroupStates((prev) => prev.filter((s) => s.groupId !== id));
      if (hadDanglingSettings) {
        setSettings((prev) => ({
          ...prev,
          dnsRemoteDetour: prev.dnsRemoteDetour === targetRef ? "main" : prev.dnsRemoteDetour,
          mainNodeId:
            prev.mainNodeId === targetRef ? (nodes[0]?.id ?? null) : prev.mainNodeId,
        }));
        void reloadBootstrap();
      }
      if (runtimeKind === "router") {
        void api.getGatewayStatus().then((gw) => {
          setGatewayStatus(gw);
          if (gw.groupStates) setGroupStates(gw.groupStates);
        }).catch(() => {});
      }
      pushToast(dict.toast.groupDeleted, "neutral");
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleSelectGroupMember = async (groupId: string, member: string) => {
    try {
      await api.selectGroupMember(groupId, member);
      if (runtimeKind === "router") {
        void api.getGatewayStatus().then((gw) => {
          setGatewayStatus(gw);
          if (gw.groupStates) setGroupStates(gw.groupStates);
        }).catch(() => {});
      } else {
        void api.getLiveMonitor().then((snap) => {
          if (snap.groupStates) setGroupStates(snap.groupStates);
        }).catch(() => {});
      }
      pushToast(dict.toast.groupSelected);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleProbeGroupNow = async (groupId: string) => {
    try {
      let liveActive = false;
      if (coreInfo.running) {
        const nextStates = await api.probeGroupNow(groupId);
        setGroupStates(nextStates);
        const targetState = nextStates.find((s) => s.groupId === groupId);
        liveActive = Boolean(targetState?.activeMember);
      }

      // When the core is stopped or the group is currently tree-shaken (standby / unreferenced),
      // probe its member nodes and chains via the isolated real-delay tester so users can still
      // inspect fresh per-member latencies directly on the policy group card.
      if (!liveActive) {
        const grp = groups.find((g) => g.id === groupId);
        if (grp && grp.members.length > 0) {
          const nodeIds: string[] = [];
          const chainIds: string[] = [];
          for (const raw of grp.members) {
            const clean = raw.trim().startsWith("node:")
              ? raw.trim().slice("node:".length)
              : raw.trim();
            if (clean.startsWith("chain:")) {
              const cid = clean.slice("chain:".length);
              if (cid && !chainIds.includes(cid)) chainIds.push(cid);
            } else if (clean && !clean.startsWith("group:") && !nodeIds.includes(clean)) {
              nodeIds.push(clean);
            }
          }

          if (nodeIds.length > 0) {
            const results = await api.runBatchRealDelay(nodeIds);
            const byId = new Map(results.map((r) => [r.nodeId, r]));
            if (byId.size > 0) {
              setNodes((prev) =>
                prev.map((n) => {
                  const hit = byId.get(n.id);
                  if (!hit) return n;
                  return {
                    ...n,
                    realDelayMs: hit.delayMs ?? -1,
                    exitIp: hit.exitIp !== undefined ? hit.exitIp : n.exitIp,
                  };
                }),
              );
            }
          }

          for (const cid of chainIds) {
            const res = await api.testProxyChainDelay(cid);
            setChains((prev) =>
              prev.map((c) =>
                c.id === cid
                  ? {
                      ...c,
                      realDelayMs: res.delayMs ?? -1,
                      exitIp: res.exitIp !== undefined ? res.exitIp : c.exitIp,
                    }
                  : c,
              ),
            );
          }
        }
      }
      pushToast(dict.toast.groupProbed);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleSyncGeo = async () => {
    setSyncingGeo(true);
    try {
      const report = await api.syncGeoAndRulesets();
      setRuleSets(report.ruleSets);
      const gw = await api.getGatewayStatus().catch(() => null);
      if (gw) setGatewayStatus(gw);
      if (report.errors.length > 0) {
        pushToast(report.errors[0], "warn");
      } else {
        pushToast(dict.toast.geoSynced);
      }
    } catch (err) {
      pushToast(String(err), "err");
    } finally {
      setSyncingGeo(false);
    }
  };

  const writeToClipboard = (text: string) => {
    if (navigator.clipboard && window.isSecureContext) {
      void navigator.clipboard.writeText(text).catch(() => {
        fallbackCopyText(text);
      });
    } else {
      fallbackCopyText(text);
    }
  };

  const fallbackCopyText = (text: string) => {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    } catch {
      // ignore clipboard restriction
    }
  };

  const handleCopySubscriptionUrl = async (format: string) => {
    try {
      const res = await api.exportSubscriptionUrl(settings.router?.exportHost, format);
      writeToClipboard(res.url);
      pushToast(dict.toast.subUrlCopied);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleLogoutWeb = () => {
    api.clearWebToken();
    bootstrappedRef.current = false;
    setBootstrapped(false);
    setWebAuthRequired(true);
    pushToast(dict.toast.signedOut, "neutral");
  };

  const handleCopyText = (text: string) => {
    writeToClipboard(text);
    pushToast(dict.toast.copied);
  };

  const handleRunPreflight = async (simulateBad: boolean) => {
    try {
      const report = await api.runPreflightCheck(simulateBad);
      setPreflight(report);
      pushToast(
        report.ok ? dict.toast.preflightPass : dict.toast.preflightBlocked,
        report.ok ? "ok" : "err",
      );
    } catch (err) {
      const msg = String(err);
      pushToast(msg.includes("CORE_NOT_INSTALLED") ? dict.toast.coreMissingAction : msg, "err");
    }
  };

  const handleCheckAppUpdate = useCallback(
    async (silent = false) => {
      setCheckingAppUpdate(true);
      setAppUpdateError(null);
      try {
        const report = await api.checkAppUpdate();
        setAppUpdateReport(report);
        try {
          window.localStorage.setItem(LAST_UPDATE_CHECK_KEY, String(Date.now()));
        } catch {
          // ignore
        }
        if (report.updateAvailable) {
          pushToast(dict.toast.updateAvailable.replace("{tag}", report.latestTag), "ok");
        } else if (!silent) {
          pushToast(dict.toast.updateUpToDate.replace("{version}", report.currentVersion), "neutral");
        }
      } catch (err) {
        const msg = String(err);
        if (!silent) {
          setAppUpdateError(msg);
          pushToast(msg, "err");
        }
      } finally {
        setCheckingAppUpdate(false);
      }
    },
    [dict.toast.updateAvailable, dict.toast.updateUpToDate, pushToast],
  );

  // Silent startup update check (at most once every 12h in desktop mode)
  useEffect(() => {
    if (!api.isDesktop() || !bootstrapped || !settings.autoCheckUpdates) return;
    if (autoCheckTriggeredRef.current) return;
    autoCheckTriggeredRef.current = true;
    try {
      const last = Number(window.localStorage.getItem(LAST_UPDATE_CHECK_KEY) ?? "0");
      if (Number.isFinite(last) && Date.now() - last < AUTO_CHECK_INTERVAL_MS) return;
    } catch {
      // ignore
    }
    const timer = window.setTimeout(() => void handleCheckAppUpdate(true), 3000);
    return () => window.clearTimeout(timer);
  }, [bootstrapped, settings.autoCheckUpdates, handleCheckAppUpdate]);

  const handleDownloadAppUpdate = async () => {
    setAppUpdateError(null);
    try {
      const nextState = await api.downloadAppUpdate();
      setAppUpdateState(nextState);
      if (nextState.stage === "ready_to_restart") {
        pushToast(
          dict.toast.updateReady.replace(
            "{tag}",
            nextState.targetTag ?? appUpdateReport?.latestTag ?? "",
          ),
          "ok",
        );
      } else if (nextState.stage === "idle") {
        pushToast(dict.toast.updateCancelled, "neutral");
      }
    } catch (err) {
      const msg = String(err);
      setAppUpdateError(msg);
      pushToast(msg, "err");
    }
  };

  const handleCancelAppUpdate = async () => {
    await api.cancelAppUpdate().catch(() => {});
  };

  const handleRestartToUpdate = async () => {
    setAppUpdateError(null);
    try {
      await api.restartToUpdate();
    } catch (err) {
      const msg = String(err);
      setAppUpdateError(msg);
      pushToast(msg, "err");
    }
  };

  const handleOpenExternalUrl = async (url: string) => {
    try {
      await api.openExternalUrl(url);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleCheckCoreUpdate = async () => {
    setCheckingCoreUpdate(true);
    try {
      const report = await api.checkCoreUpdate();
      setCoreUpdateReport(report);
      if (report.updateAvailable) {
        pushToast(dict.toast.coreUpdateFound.replace("{tag}", report.latestTag), "ok");
      } else {
        pushToast(dict.toast.coreUpToDate.replace("{tag}", report.latestTag), "neutral");
      }
    } catch (err) {
      pushToast(String(err), "err");
    } finally {
      setCheckingCoreUpdate(false);
    }
  };

  const handleDownloadCore = async () => {
    setDownloadingCore(true);
    setCoreDownloadProgress({ phase: "checking", downloadedBytes: 0 });
    try {
      const info = await api.downloadOfficialCore();
      setCoreInfo(info);
      setCoreUpdateReport((prev) =>
        prev ? { ...prev, installedVersion: info.version ?? prev.installedVersion, updateAvailable: false } : null,
      );
      pushToast(dict.toast.coreDownloaded);
    } catch (err) {
      pushToast(String(err), "err");
    } finally {
      setDownloadingCore(false);
      setCoreDownloadProgress(null);
    }
  };

  const handleImportCoreBinary = async () => {
    try {
      const path = await api.pickBinaryFile();
      if (!path) return;
      const info = await api.importCoreBinary(path);
      setCoreInfo(info);
      pushToast(dict.toast.coreDownloaded);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleCheckXrayUpdate = async () => {
    setCheckingXrayUpdate(true);
    try {
      const report = await api.checkXrayUpdate();
      setXrayUpdateReport(report);
      if (report.updateAvailable) {
        pushToast(dict.toast.xrayUpdateFound.replace("{tag}", report.latestTag), "ok");
      } else {
        pushToast(dict.toast.xrayUpToDate.replace("{tag}", report.latestTag), "neutral");
      }
    } catch (err) {
      pushToast(String(err), "err");
    } finally {
      setCheckingXrayUpdate(false);
    }
  };

  const handleDownloadXray = async () => {
    setDownloadingXray(true);
    setXrayDownloadProgress({ phase: "checking", downloadedBytes: 0 });
    try {
      const info = await api.downloadOfficialXray();
      setXrayInfo(info);
      setXrayUpdateReport((prev) =>
        prev
          ? {
              ...prev,
              installedVersion: info.version ?? prev.installedVersion,
              updateAvailable: false,
            }
          : null,
      );
      await reloadBootstrap();
      pushToast(dict.toast.xrayInstalled);
    } catch (err) {
      pushToast(String(err), "err");
    } finally {
      setDownloadingXray(false);
      setXrayDownloadProgress(null);
    }
  };

  const handleImportXrayBinary = async () => {
    try {
      const path = await api.pickBinaryFile();
      if (!path) return;
      const info = await api.importXrayBinary(path);
      setXrayInfo(info);
      await reloadBootstrap();
      pushToast(dict.toast.xrayInstalled);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleUninstallXrayBinary = async () => {
    try {
      const info = await api.uninstallXrayBinary();
      setXrayInfo(info);
      setXrayUpdateReport(null);
      await reloadBootstrap();
      pushToast(dict.toast.xrayUninstalled, "neutral");
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleUpdateSettings = async (next: AppSettings) => {
    const prevSettings = settings;
    setSettings(next);
    try {
      const nextCompiled = await api.updateSettings(next);
      setCompiled(nextCompiled);
    } catch (err) {
      setSettings(prevSettings);
      pushToast(String(err), "err");
      void reloadBootstrap();
    }
  };

  const handleRestoreNetguard = async () => {
    try {
      const info = await api.restoreNetguardNow();
      setCoreInfo(info);
      setCaptureMode("off");
      setSettings((prev) => ({
        ...prev,
        systemProxyEnabled: false,
        appProxyEnabled: false,
        tunEnabled: false,
      }));
      await reloadBootstrap();
      pushToast(dict.toast.netguardRestored);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleTogglePreset = async (presetId: string, enabled: boolean, target?: string) => {
    try {
      const res = await api.toggleAppPreset(presetId, enabled, target);
      setAppRules(res.rules);
      setCompiled(res.compiled);
      const nextPresets = await api.listAppPresets();
      setAppPresets(nextPresets);
      const presetName = nextPresets.find((p) => p.id === presetId)?.name ?? presetId;
      if (enabled) {
        pushToast(dict.apps.toastPresetAdded.replace("{name}", presetName));
      }
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleSaveAppRule = async (rule: AppProxyRule) => {
    try {
      const res = await api.saveAppProxyRule(rule);
      setAppRules(res.rules);
      setCompiled(res.compiled);
      setAppPresets(await api.listAppPresets());
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleDeleteAppRule = async (id: string) => {
    try {
      const res = await api.deleteAppProxyRule(id);
      setAppRules(res.rules);
      setCompiled(res.compiled);
      setAppPresets(await api.listAppPresets());
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleReorderAppRules = async (ids: string[]) => {
    try {
      const res = await api.reorderAppProxyRules(ids);
      setAppRules(res.rules);
      setCompiled(res.compiled);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handlePickWindivertDir = async () => {
    const dir = await api.pickDirectory();
    if (!dir) return;
    try {
      const probe = await api.setWindivertDir(dir);
      setDriverStatus(probe);
      await reloadBootstrap();
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleProbeDriver = async () => {
    try {
      const probe = await api.probeWindivertDriver();
      setDriverStatus(probe);
      pushToast(probe.driverOpened ? "WinDivert OK" : probe.error ?? "Driver probe failed", probe.driverOpened ? "ok" : "err");
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleIncludeExternalChild = async (ruleId: string, childPath: string) => {
    try {
      const res = await api.includeExternalChild(ruleId, childPath);
      setAppRules(res.rules);
      setCompiled(res.compiled);
      setExternalChildren(await api.detectExternalChildren());
      pushToast(dict.apps.toastChildIncluded);
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleIgnoreExternalChild = async (ruleId: string, childPath: string) => {
    try {
      const res = await api.ignoreExternalChild(ruleId, childPath);
      setAppRules(res.rules);
      setCompiled(res.compiled);
      setExternalChildren(await api.detectExternalChildren());
      pushToast(dict.apps.toastChildIgnored, "neutral");
    } catch (err) {
      pushToast(String(err), "err");
    }
  };

  const handleRunAppDryRun = async (query: AppRuleTestQuery) => {
    try {
      return await api.testAppProxyRule(query);
    } catch {
      return null;
    }
  };

  const handleLoadProcesses = async () => {
    const [processes, installed] = await Promise.all([
      api.listRunningProcesses().catch(() => []),
      api.listInstalledApps().catch(() => []),
    ]);
    return { processes, installed };
  };

  if (webAuthRequired) {
    return (
      <WebAuthModal
        dict={dict}
        onAuthenticated={() => {
          setWebAuthRequired(false);
          void reloadBootstrap();
        }}
      />
    );
  }

  if (!bootstrapped) {
    return (
      <BootstrapScreen
        dict={dict}
        platform={platform}
        error={bootstrapError}
        retrying={retryingBootstrap}
        onRetry={() => void handleRetryBootstrap()}
      />
    );
  }

  const exportedPortCount = extraPorts.filter(
    (p) => p.enabled && p.exportToClients !== false && p.port > 0,
  ).length;
  const transparentActive =
    settings.router?.transparentMode === "redirect_tproxy" &&
    (gatewayStatus?.firewallManaged ?? true);
  const routerSummary =
    runtimeKind === "router"
      ? `${transparentActive ? dict.titlebar.gatewayTransparent : dict.titlebar.gatewayShadow} \u00b7 ${exportedPortCount}P`
      : takeoverSummary;

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-[var(--bg-chrome)]">
      <TitleBar
        dict={dict}
        platform={platform}
        runtimeKind={runtimeKind}
        gatewayStatus={gatewayStatus}
        locale={locale}
        theme={theme}
        coreInfo={coreInfo}
        coreBusy={coreBusy}
        mixedPort={settings.mixedPort}
        routeMode={settings.routeMode}
        sysProxyEnabled={settings.systemProxyEnabled}
        captureMode={captureMode}
        captureSwitching={captureSwitching}
        captureError={captureError}
        enabledAppCount={enabledAppCount}
        hasRecoveryFault={hasRecoveryFault}
        takeoverSummary={routerSummary}
        authPromptTarget={authPromptTarget}
        authBusyLabel={authBusyLabel}
        appUpdateReport={appUpdateReport}
        appUpdateState={appUpdateState}
        onSelectMode={(m) => void handleSelectMode(m)}
        onToggleSysProxy={() => void handleToggleSysProxy()}
        onSelectCapture={(m) => void handleSelectCapture(m)}
        onSelectLocalOnly={() => void handleSelectLocalOnly()}
        onToggleProxyPower={() => void handleToggleProxyPower()}
        onCopyProxyAddress={() => handleCopyText(`http://127.0.0.1:${settings.mixedPort}`)}
        onAuthOnce={() => void handleAuthAction("once")}
        onAuthInstall={() => void handleAuthAction("install")}
        onAuthCancel={() => {
          setAuthPromptTarget(null);
          setAuthBusyLabel(null);
        }}
        onOpenCore={() => setActiveTab("core")}
        onOpenApps={() => setActiveTab("apps")}
        onOpenGateway={() => setActiveTab("gateway")}
        onLogoutWeb={handleLogoutWeb}
        onSeeCaptureError={() => {
          setCaptureError(null);
          if (activeTab === "apps") {
            handleOpenLiveLogs();
          } else {
            setActiveTab("apps");
          }
        }}
        onDismissCaptureError={() => setCaptureError(null)}
        onOpenUpdates={() => setActiveTab("settings")}
        onRestartToUpdate={() => void handleRestartToUpdate()}
        onToggleLocale={handleToggleLocale}
        onCycleTheme={handleCycleTheme}
      />

      <div className="flex min-h-0 flex-1 bg-[var(--bg-chrome)]">
        <Sidebar
          dict={dict}
          runtimeKind={runtimeKind}
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          nodeCount={nodes.length}
          chainCount={chains.length}
          exportedPortCount={exportedPortCount}
          transparentActive={transparentActive}
          enabledAppCount={enabledAppCount}
          hasRecoveryFault={hasRecoveryFault}
          activeRuleCount={rules.filter((r) => r.enabled).length}
          dnsFakeIp={settings.dnsFakeIp}
          hasAppUpdate={
            Boolean(appUpdateReport?.updateAvailable) ||
            appUpdateState.stage === "ready_to_restart"
          }
          mainNode={mainNode}
          mainChain={mainChain}
          mainGroup={mainGroup}
          mainGroupState={mainGroupState}
          mainGroupActiveLabel={mainGroupActiveInfo?.label ?? null}
          mainGroupActiveRegion={mainGroupActiveInfo?.region ?? null}
          mainExitDelayMs={mainExitDelayMs}
          mainExitRefs={mainExitRefs}
          onManageMainRefs={
            mainExitAssignTarget ? () => setMainAssignOpen(true) : undefined
          }
          mainNodeTesting={mainNodeTesting}
          onRetestMainNode={() => void handleProbeMainNode()}
          onSpeedTestMain={() =>
            void handleRunSpeedTest([settings.mainNodeId || "active"])
          }
          onCheckExitIp={handleOpenExitIp}
          mixedPort={settings.mixedPort}
          coreInfo={coreInfo}
          onCopyProxyAddress={() => handleCopyText(`http://127.0.0.1:${settings.mixedPort}`)}
        />

        {/* Mandatory 1px hairline border separating L-chrome (#0B1120/#F6F7F9) from inset canvas (#0D1117/#FFFFFF) */}
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden rounded-tl-[14px] border-t border-l border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
          <Suspense fallback={<div className="flex-1 bg-[var(--bg-canvas)]" />}>
          {activeTab === "gateway" && (
            <GatewayView
              dict={dict}
              locale={locale}
              coreInfo={coreInfo}
              settings={settings}
              gatewayStatus={gatewayStatus}
              nodes={nodes}
              chains={chains}
              groups={groups}
              extraPorts={extraPorts}
              syncingGeo={syncingGeo}
              onSyncGeo={handleSyncGeo}
              onUpdateSettings={(s) => void handleUpdateSettings(s)}
              onSavePort={handleSavePort}
              onDeletePort={handleDeletePort}
              onSaveGroup={handleSaveGroup}
              onDeleteGroup={handleDeleteGroup}
              onSelectGroupMember={handleSelectGroupMember}
              onSelectMainNode={handleSelectMainNode}
              onCopySubscriptionUrl={handleCopySubscriptionUrl}
              onCopyText={handleCopyText}
              onCheckExitIp={handleOpenExitIp}
            />
          )}
          {activeTab === "nodes" && (
            <NodesView
              dict={dict}
              routeMode={settings.routeMode}
              isRouter={runtimeKind === "router"}
              coreInfo={coreInfo}
              xrayInfo={xrayInfo}
              nodes={nodes}
              chains={chains}
              outboundGroups={groups}
              groupStates={groupStates}
              coreRunning={coreInfo.running}
              subscriptions={subscriptions}
              subscriptionUndos={subscriptionUndos}
              rules={rules}
              appRules={appRules}
              extraPorts={extraPorts}
              mainNodeId={settings.mainNodeId}
              dnsRemoteDetour={settings.dnsRemoteDetour}
              exitIpCheckEnabled={settings.exitIpCheckEnabled}
              probingExitTargetId={probingExitTargetId}
              testingLatency={testingLatency}
              testingChainId={testingChainId}
              speedTestRunning={speedTestRunning}
              testProgress={testProgress}
              testAvgMs={
                testDelayStats.count > 0
                  ? Math.round(testDelayStats.sum / testDelayStats.count)
                  : null
              }
              downloadingCore={downloadingCore}
              coreDownloadPercent={coreDownloadProgress?.percent ?? null}
              onDownloadCore={handleDownloadCore}
              onImportCoreBinary={handleImportCoreBinary}
              onSelectMainNode={(id) => void handleSelectMainNode(id)}
              onSaveNode={handleSaveNode}
              onDeleteNode={(id) => void handleDeleteNode(id)}
              onDeleteChain={(id) => void handleDeleteChain(id)}
              onEditChain={(id) => {
                setSelectedChainEditId(id);
                setActiveTab("chains");
              }}
              onTestChainDelay={(id) => void handleTestChainDelay(id)}
              onSaveGroup={handleSaveGroup}
              onDeleteGroup={handleDeleteGroup}
              onSelectGroupMember={handleSelectGroupMember}
              onProbeGroupNow={handleProbeGroupNow}
              onProbeSingleExitIp={handleProbeSingleExitIp}
              onOpenCoreView={() => setActiveTab("core")}
              onOpenExitIpSettings={() => {
                setSettingsFocusReq((prev) => ({
                  section: "exitIp",
                  nonce: (prev?.nonce ?? 0) + 1,
                }));
                setActiveTab("settings");
              }}
              onCopyText={handleCopyText}
              onRunRealDelayTest={(ids, cids) => void handleRunRealDelayTest(ids, cids)}
              onRunSpeedTest={(targetIds) => void handleRunSpeedTest(targetIds)}
              onImportPayload={handleImportPayload}
              onImportSubscription={handleImportSubscription}
              onPreviewSubscriptionRefresh={handlePreviewSubscriptionRefresh}
              onCommitSubscriptionRefresh={handleCommitSubscriptionRefresh}
              onCancelSubscriptionPreview={handleCancelSubscriptionPreview}
              onUndoSubscriptionRefresh={handleUndoSubscriptionRefresh}
              onResolveLegacySubscriptionOwnership={handleResolveLegacySubscriptionOwnership}
              onUpdateSubscription={handleUpdateSubscription}
              onDeleteSubscription={handleDeleteSubscription}
              onBatchAssignRouting={handleBatchAssignRouting}
            />
          )}

          {activeTab === "chains" && (
            <ChainsView
              dict={dict}
              nodes={nodes}
              chains={chains}
              xrayInfo={xrayInfo}
              mainNodeId={settings.mainNodeId}
              initialChainId={selectedChainEditId}
              testingChainId={testingChainId}
              speedTestRunning={speedTestRunning}
              onSaveChain={handleSaveChain}
              onDeleteChain={handleDeleteChain}
              onTestChainDelay={handleTestChainDelay}
              onSpeedTestChain={(cid) => void handleRunSpeedTest([`chain:${cid}`])}
              onSelectMainChain={(cid) => handleSelectMainNode(`chain:${cid}`)}
              onGoToNodes={() => setActiveTab("nodes")}
              onOpenCoreView={() => setActiveTab("core")}
            />
          )}

          {activeTab === "apps" && (
            <AppsView
              dict={dict}
              platform={platform}
              captureMode={captureMode}
              captureSwitching={captureSwitching}
              nodes={nodes}
              chains={chains}
              outboundGroups={groups}
              mainNodeId={settings.mainNodeId}
              appRules={appRules}
              appPresets={appPresets}
              regressionCases={routeRegressionCases}
              regressionReport={regressionReport}
              runningRegression={runningRegression}
              serviceStatus={serviceStatus}
              driverStatus={driverStatus}
              appProxyStatus={appProxyStatus}
              missingTargets={compiled.missingAppRuleTargets ?? []}
              externalChildren={externalChildren}
              onSelectCapture={handleSelectCapture}
              onServiceAction={handleServiceAction}
              onFallbackToTun={() => handleSelectCapture("tun")}
              onOpenWindowsSecurity={() => api.openWindowsSecurity()}
              onPickWindivertDir={handlePickWindivertDir}
              onProbeDriver={handleProbeDriver}
              onOpenLogs={handleOpenLiveLogs}
              onOpenLogsDir={handleOpenLogsDir}
              onTogglePreset={handleTogglePreset}
              onSaveRule={handleSaveAppRule}
              onDeleteRule={handleDeleteAppRule}
              onReorderRules={handleReorderAppRules}
              onRunDryRun={handleRunAppDryRun}
              onSaveRegressionCase={handleSaveRegressionCase}
              onDeleteRegressionCase={handleDeleteRegressionCase}
              onRunRegressionCases={handleRunRegressionCases}
              onLoadProcesses={handleLoadProcesses}
              onIncludeExternalChild={handleIncludeExternalChild}
              onIgnoreExternalChild={handleIgnoreExternalChild}
              onTestInRouting={(host) => {
                setRoutingTestHost(host);
                setActiveTab("routing");
              }}
            />
          )}

          {activeTab === "routing" && (
            <RoutingView
              dict={dict}
              locale={locale}
              routeMode={settings.routeMode}
              nodes={nodes}
              chains={chains}
              groups={groups}
              groupStates={groupStates}
              coreRunning={coreInfo.running}
              rules={rules}
              regressionCases={routeRegressionCases}
              regressionReport={regressionReport}
              runningRegression={runningRegression}
              rulePresets={rulePresets}
              ruleSets={ruleSets}
              extraPorts={extraPorts}
              mainNodeId={settings.mainNodeId}
              mixedPort={settings.mixedPort}
              initialTestHost={routingTestHost}
              syncingRuleSets={syncingRuleSets}
              ruleSetSyncModalOpen={ruleSetSyncModalOpen}
              ruleSetSyncSession={ruleSetSyncSession}
              cancellingRuleSetSync={cancellingRuleSetSync}
              applyingStrategy={applyingStrategy}
              onSaveRule={(r) => void handleSaveRule(r)}
              onBatchSaveRules={(batch) => void handleBatchSaveRules(batch)}
              onDeleteRule={(id) => void handleDeleteRule(id)}
              onSyncRuleSets={handleSyncRuleSets}
              onCloseRuleSetSyncModal={() => setRuleSetSyncModalOpen(false)}
              onCancelRuleSetSync={handleCancelRuleSetSync}
              onApplyStrategy={handleApplyStrategy}
              onTestRoute={handleTestRoute}
              onSaveRegressionCase={handleSaveRegressionCase}
              onDeleteRegressionCase={handleDeleteRegressionCase}
              onRunRegressionCases={handleRunRegressionCases}
              onSavePort={(p) => void handleSavePort(p)}
              onDeletePort={(id) => void handleDeletePort(id)}
              onGoToNodes={() => setActiveTab("nodes")}
              onOpenChains={(cid) => {
                if (cid) setSelectedChainEditId(cid);
                setActiveTab("chains");
              }}
              onCopyText={handleCopyText}
              onInvalidPort={() => pushToast(dict.toast.invalidPort, "err")}
            />
          )}

          {activeTab === "dns" && (
            <DnsView
              dict={dict}
              settings={settings}
              nodes={nodes}
              chains={chains}
              outboundGroups={groups}
              onUpdateSettings={(s) => void handleUpdateSettings(s)}
            />
          )}

          {activeTab === "monitor" && (
            <MonitorView
              dict={dict}
              locale={locale}
              coreRunning={coreInfo.running}
              nodes={nodes}
              chains={chains}
              rules={rules}
              appRules={appRules}
              extraPorts={extraPorts}
              connections={connections}
              logs={logs}
              localDirectBytes={localDirectBytes}
              localRejectCount={localRejectCount}
              windowVisible={windowVisible}
              onStartCore={() => void handleToggleProxyPower()}
              onFetchHistory={handleFetchHistory}
              onFetchPlatforms={handleFetchPlatforms}
              onClearHistory={handleClearHistory}
              onCloseConnection={(id) => {
                if (api.isDesktop() || api.isWeb()) void api.closeConnection(id).catch(() => {});
              }}
              onCloseAllConnections={() => {
                if (api.isDesktop() || api.isWeb()) void api.closeAllConnections().catch(() => {});
              }}
              onClearLogs={() => {
                setLogs([]);
                if (api.isDesktop() || api.isWeb()) void api.clearLogs().catch(() => {});
              }}
              onOpenLogsDir={() => void handleOpenLogsDir()}
              requestedSubTab={monitorSubTabReq?.tab}
              requestedSubTabNonce={monitorSubTabReq?.nonce}
            />
          )}

          {activeTab === "core" && (
            <CoreView
              dict={dict}
              coreInfo={coreInfo}
              xrayInfo={xrayInfo}
              settings={settings}
              compiled={compiled}
              preflight={preflight}
              coreBusy={coreBusy}
              downloadingCore={downloadingCore}
              coreDownloadProgress={coreDownloadProgress}
              coreUpdateReport={coreUpdateReport}
              checkingCoreUpdate={checkingCoreUpdate}
              downloadingXray={downloadingXray}
              xrayDownloadProgress={xrayDownloadProgress}
              xrayUpdateReport={xrayUpdateReport}
              checkingXrayUpdate={checkingXrayUpdate}
              onUpdateSettings={(s) => void handleUpdateSettings(s)}
              onRunPreflight={handleRunPreflight}
              onCheckCoreUpdate={handleCheckCoreUpdate}
              onDownloadCore={handleDownloadCore}
              onImportCoreBinary={handleImportCoreBinary}
              onToggleCore={handleToggleCore}
              onRestartCore={handleRestartCore}
              onOpenLogsDir={() => void handleOpenLogsDir()}
              onCheckXrayUpdate={handleCheckXrayUpdate}
              onDownloadXray={handleDownloadXray}
              onImportXrayBinary={handleImportXrayBinary}
              onUninstallXrayBinary={handleUninstallXrayBinary}
              onCopyJson={handleCopyText}
            />
          )}

          {activeTab === "settings" && (
            <SettingsView
              dict={dict}
              platform={platform}
              runtimeKind={runtimeKind}
              locale={locale}
              theme={theme}
              appVersion={appVersion}
              settings={settings}
              coreInfo={coreInfo}
              cliInfo={cliInfo}
              appUpdateReport={appUpdateReport}
              appUpdateState={appUpdateState}
              checkingAppUpdate={checkingAppUpdate}
              appUpdateError={appUpdateError}
              focusSection={settingsFocusReq?.section ?? null}
              focusSectionNonce={settingsFocusReq?.nonce ?? 0}
              testingExitApi={testingExitApi}
              exitApiPreview={exitApiPreview}
              exitApiError={exitApiError}
              speedTestRunning={speedTestRunning}
              onRunDirectSpeedTest={() => void handleRunSpeedTest(["direct"])}
              onChangeLocale={handleChangeLocale}
              onChangeTheme={handleChangeTheme}
              onUpdateSettings={(s) => void handleUpdateSettings(s)}
              onTestExitIpProvider={handleTestExitIpProvider}
              onRestoreNetguard={() => void handleRestoreNetguard()}
              onCleanupLegacy={() => handleServiceAction("cleanup_legacy")}
              onOpenLogsDir={() => void handleOpenLogsDir()}
              onGoToDns={() => setActiveTab("dns")}
              onLogoutWeb={handleLogoutWeb}
              onCopyText={handleCopyText}
              onCheckAppUpdate={() => handleCheckAppUpdate(false)}
              onDownloadAppUpdate={handleDownloadAppUpdate}
              onCancelAppUpdate={handleCancelAppUpdate}
              onRestartToUpdate={handleRestartToUpdate}
              onOpenExternalUrl={handleOpenExternalUrl}
            />
          )}
          </Suspense>
        </main>
      </div>

      {/* Main Exit Rule Assignment Modal (triggered from Sidebar Main Exit Card) */}
      <NodeRoutingAssignModal
        open={mainAssignOpen && Boolean(mainExitAssignTarget)}
        dict={dict}
        target={mainExitAssignTarget}
        nodes={nodes}
        chains={chains}
        groups={groups}
        groupStates={groupStates}
        coreRunning={coreInfo.running}
        rules={rules}
        appRules={appRules}
        extraPorts={extraPorts}
        mainNodeId={settings.mainNodeId}
        dnsRemoteDetour={settings.dnsRemoteDetour}
        onApply={handleBatchAssignRouting}
        onClose={() => setMainAssignOpen(false)}
      />

      {/* Exit IP Checker Modal */}
      <ExitIpModal
        open={Boolean(exitIpReq)}
        request={exitIpReq}
        dict={dict}
        onClose={() => setExitIpReq(null)}
        onCopyText={handleCopyText}
        onOpenExternalUrl={(url) => void handleOpenExternalUrl(url)}
      />

      {/* Bandwidth Speed Test Modal */}
      <SpeedTestModal
        open={speedTestModalOpen}
        session={speedTestSession}
        cancelling={cancellingSpeedTest}
        onClose={() => setSpeedTestModalOpen(false)}
        onCancel={handleCancelSpeedTest}
        onRerun={handleRunSpeedTest}
        onTestDirect={(preset) => handleRunSpeedTest(["direct"], { preset })}
        onCopyText={handleCopyText}
        dict={dict}
      />

      {/* Floating Toasts */}
      <div
        role="status"
        aria-live="polite"
        className="pointer-events-none fixed right-4 bottom-4 z-50 space-y-2"
      >
        {toasts.map((t) => (
          <div
            key={t.id}
            className="ui-toast pointer-events-auto flex max-w-md items-center gap-2 px-3 py-2 text-[12px] text-[var(--text-primary)]"
          >
            <span
              className="h-1.5 w-1.5 shrink-0 rounded-full"
              style={{
                backgroundColor:
                  t.tone === "err"
                    ? "var(--danger-dot)"
                    : t.tone === "warn"
                      ? "var(--warning-dot)"
                      : t.tone === "ok"
                        ? "var(--success-dot)"
                        : "var(--text-secondary)",
              }}
            />
            <span>{t.text}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
