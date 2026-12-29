/**
 * Stateful in-memory preview backend used when running in a browser (`vite preview`)
 * without `__TAURI_INTERNALS__`. Supports deterministic URL `?scenario=` switches so
 * automated Gate B visual & interactive audits can exercise every view, modal, drawer,
 * empty state, HVCI recovery banner, macOS external child prompt, and Tray Popover.
 */

import type {
  AppPresetStatus,
  AppProxyRule,
  AppProxyStatusDto,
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
  ConnectionItem,
  ConnectProxyResult,
  CoreInfo,
  CoreUpdateCheckReport,
  DriverProbeDto,
  ExitIpInfo,
  ExitIpReport,
  ExternalChildAlert,
  GatewayStatusDto,
  GeoSyncReport,
  GroupMutationResult,
  ImportSummary,
  InboundPort,
  InstalledAppItem,
  LatencyResult,
  LiveGroupStatus,
  LiveMonitorPayload,
  LiveTrafficPayload,
  LogEntry,
  MissingAppTargetWarning,
  NodeIR,
  OutboundGroup,
  PlatformKind,
  PlatformTrafficPayload,
  PreflightReport,
  PrivilegedServiceStatus,
  ProcessInfoDto,
  ProxyChain,
  RouteCaseStatus,
  RouteMode,
  RouteRegressionCase,
  RouteRegressionCaseResult,
  RouteRegressionRunReport,
  RouteTestResult,
  RulePresetSpec,
  RuleSetStatus,
  RuleSetSyncItemSnapshot,
  RuleSetSyncProgressEvent,
  RuleSetSyncStepDurations,
  TrayMainTargetDto,
  TraySnapshotPayload,
  RuntimeKind,
  SelectNodeResult,
  ServiceActionKind,
  SetCaptureModeResult,
  SimpleRoutingRule,
  SpeedTestInfo,
  SpeedTestProgressEvent,
  SpeedTestQueueItem,
  SpeedTestRunResult,
  SpeedTestSamplePoint,
  SpeedTestStepDurations,
  SubscriptionAffectedReference,
  SubscriptionCommitResult,
  SubscriptionExportUrlDto,
  SubscriptionGroup,
  SubscriptionNodeChange,
  SubscriptionNodeSummary,
  SubscriptionRefreshPreview,
  SubscriptionUndoInfo,
  SubscriptionUndoResult,
  SyncRuleSetsResult,
  XraySidecarInfo,
} from "../types";

export type PreviewScenario =
  | "default"
  | "router"
  | "empty"
  | "hvci"
  | "missing-driver"
  | "legacy-conflict"
  | "service-off"
  | "uac-cancel"
  | "macos"
  | "deleted-node"
  | "update-ready"
  | "xray-missing";

let mockSubSeq = 0;
let mockPreviewSeq = 0;
let mockCaseSeq = 0;

interface MockStagedPreview {
  previewToken: string;
  subscriptionId: string;
  baseRevision: string;
  nextNodes: NodeIR[];
}

interface MockUndoSnapshot {
  subscription: SubscriptionGroup;
  nodes: NodeIR[];
  previousMainNodeId: string | null;
  mainInSub: boolean;
  savedAt: string;
}

function readScenario(): PreviewScenario {
  if (typeof window === "undefined") return "default";
  const params = new URLSearchParams(window.location.search);
  const mode = params.get("mode");
  if (mode === "router") return "router";
  const raw = params.get("scenario");
  if (
    raw === "router" ||
    raw === "empty" ||
    raw === "hvci" ||
    raw === "missing-driver" ||
    raw === "legacy-conflict" ||
    raw === "service-off" ||
    raw === "uac-cancel" ||
    raw === "macos" ||
    raw === "deleted-node" ||
    raw === "update-ready" ||
    raw === "xray-missing"
  ) {
    return raw;
  }
  return "default";
}

interface MockStore {
  initialized: boolean;
  scenario: PreviewScenario;
  platform: PlatformKind;
  runtimeKind: RuntimeKind;
  captureMode: CaptureMode;
  coreInfo: CoreInfo;
  xrayInfo: XraySidecarInfo;
  settings: AppSettings;
  nodes: NodeIR[];
  chains: ProxyChain[];
  groups: OutboundGroup[];
  liveGroupStates: LiveGroupStatus[];
  subscriptions: SubscriptionGroup[];
  subscriptionRevisions: Record<string, number>;
  subscriptionPreviews: Record<string, MockStagedPreview>;
  subscriptionUndos: Record<string, MockUndoSnapshot>;
  rules: SimpleRoutingRule[];
  routeRegressionCases: RouteRegressionCase[];
  ruleSets: RuleSetStatus[];
  extraPorts: InboundPort[];
  appRules: AppProxyRule[];
  serviceStatus: PrivilegedServiceStatus;
  driverStatus: DriverProbeDto;
  appProxyStatus: AppProxyStatusDto;
  externalChildren: ExternalChildAlert[];
  cliInfo: CliIntegrationInfo;
  connections: ConnectionItem[];
  logs: LogEntry[];
  appUpdateState: AppUpdateState;
  uacCancelOnce: boolean;
}

const mockRuleSetSyncListeners = new Set<(ev: RuleSetSyncProgressEvent) => void>();
const mockRuleSetSyncCancelFlag = { cancelled: false };

const mockSpeedTestListeners = new Set<(ev: SpeedTestProgressEvent) => void>();
const mockSpeedTestCancelFlag = { cancelled: false };

function emitMockSpeedTest(ev: SpeedTestProgressEvent): void {
  mockSpeedTestListeners.forEach((fn) => fn(ev));
}

function resolveMockSpeedTarget(targetId: string): {
  targetId: string;
  label: string;
  region: string | null;
  protocol: string | null;
} {
  if (targetId === "direct") {
    return { targetId: "direct", label: "Direct", region: null, protocol: "DIRECT" };
  }
  if (targetId === "active") {
    const mainId = store.settings.mainNodeId;
    if (mainId) {
      const resolved = resolveMockSpeedTarget(mainId);
      return { ...resolved, targetId: "active" };
    }
    return { targetId: "active", label: "Main Exit", region: null, protocol: null };
  }
  if (targetId.startsWith("group:")) {
    const gid = targetId.slice("group:".length);
    const g = store.groups.find((x) => x.id === gid);
    if (g) {
      return { targetId, label: g.name, region: g.region ?? null, protocol: "GROUP" };
    }
  }
  if (targetId.startsWith("chain:")) {
    const cid = targetId.slice("chain:".length);
    const c = store.chains.find((x) => x.id === cid);
    if (c) {
      const lastHop = c.hops.length > 0 ? store.nodes.find((n) => n.id === c.hops[c.hops.length - 1]) : null;
      return {
        targetId,
        label: c.name,
        region: lastHop?.region ?? null,
        protocol: `${c.hops.length}H CHAIN`,
      };
    }
  }
  const clean = targetId.startsWith("node:") ? targetId.slice("node:".length) : targetId;
  const node = store.nodes.find((n) => n.id === clean);
  if (node) {
    return {
      targetId: node.id,
      label: node.remark,
      region: node.region,
      protocol: node.protocol.toUpperCase(),
    };
  }
  return { targetId, label: targetId, region: null, protocol: null };
}

async function runMockSpeedTest(
  targetIds: string[],
  options?: {
    provider?: string;
    preset?: string;
    threads?: number;
    downloadOnly?: boolean;
  },
): Promise<SpeedTestRunResult> {
  mockSpeedTestCancelFlag.cancelled = false;
  const runId = `st-mock-${Date.now()}`;
  const runStarted = Date.now();
  const elapsed = () => Math.max(0, Date.now() - runStarted);

  const providerPref = (options?.provider || store.settings.speedTestProvider || "auto").toLowerCase();
  const preset = (options?.preset || store.settings.speedTestPreset || "standard").toLowerCase();
  const threads = Math.min(8, Math.max(1, options?.threads ?? store.settings.speedTestThreads ?? 4));
  const downloadOnly = Boolean(options?.downloadOnly);

  const queue: SpeedTestQueueItem[] = targetIds.map((tid) => {
    const meta = resolveMockSpeedTarget(tid);
    return {
      targetId: meta.targetId,
      label: meta.label,
      region: meta.region,
      protocol: meta.protocol,
      state: "pending",
      downMbps: null,
      upMbps: null,
      peakDownMbps: null,
      peakUpMbps: null,
      pingMs: null,
      jitterMs: null,
      downBytes: 0,
      upBytes: 0,
      provider: null,
      colo: null,
      uploadSkipped: false,
      uploadSkipReason: null,
      elapsedMs: null,
      error: null,
    };
  });

  const colosByRegion: Record<string, string> = {
    JP: "NRT (Tokyo)",
    HK: "HKG (Hong Kong)",
    SG: "SIN (Singapore)",
    TW: "TPE (Taipei)",
    US: "SJC (San Jose)",
    DE: "FRA (Frankfurt)",
    UK: "LHR (London)",
  };

  let cancelledAny = false;

  for (let idx = 0; idx < queue.length; idx += 1) {
    if (mockSpeedTestCancelFlag.cancelled) {
      cancelledAny = true;
      for (let j = idx; j < queue.length; j += 1) {
        queue[j].state = "cancelled";
      }
      break;
    }

    const item = queue[idx];
    const itemStarted = Date.now();
    item.state = "running";
    const stepDurations: SpeedTestStepDurations = {};
    const samples: SpeedTestSamplePoint[] = [];
    const activeProvider = providerPref === "cachefly" ? "cachefly" : providerPref === "custom" ? "custom" : "cloudflare";
    const colo = activeProvider === "cloudflare"
      ? (item.region && colosByRegion[item.region] ? colosByRegion[item.region] : "NRT (Tokyo)")
      : null;

    const hashSeed = item.targetId.split("").reduce((acc, ch) => acc + ch.charCodeAt(0), 0);
    const baseDown = item.targetId === "direct" ? 412.4 : 165 + (hashSeed % 185) + (idx % 3) * 14.3;
    const baseUp = item.targetId === "direct" ? 128.8 : 54 + (hashSeed % 72) + (idx % 2) * 8.6;
    const basePing = item.targetId === "direct" ? 14 : 34 + (hashSeed % 95);
    const baseJitter = Number((1.4 + (hashSeed % 45) / 10).toFixed(1));

    let pingMs: number | null = null;
    let jitterMs: number | null = null;
    let liveDown: number | null = null;
    let avgDown: number | null = null;
    let peakDown: number | null = null;
    let liveUp: number | null = null;
    let avgUp: number | null = null;
    let peakUp: number | null = null;
    let downBytes = 0;
    let upBytes = 0;
    let uploadSkipped = downloadOnly || activeProvider === "cachefly";
    let uploadSkipReason: string | null = downloadOnly
      ? "Download-only mode"
      : activeProvider === "cachefly"
        ? "CacheFly CDN is download-only"
        : null;

    const pushEv = (phase: string, level?: string, msg?: string, error?: string | null) => {
      const off = elapsed();
      emitMockSpeedTest({
        runId,
        phase,
        elapsedMs: off,
        stepDurationsMs: { ...stepDurations },
        targetId: item.targetId,
        targetLabel: item.label,
        targetRegion: item.region,
        targetProtocol: item.protocol,
        provider: activeProvider,
        preset,
        threads,
        colo,
        pingMs,
        jitterMs,
        liveDownMbps: liveDown,
        avgDownMbps: avgDown,
        peakDownMbps: peakDown,
        liveUpMbps: liveUp,
        avgUpMbps: avgUp,
        peakUpMbps: peakUp,
        downBytes,
        upBytes,
        uploadSkipped,
        uploadSkipReason,
        samples: samples.map((s) => ({ ...s })),
        queueIndex: idx,
        queueTotal: queue.length,
        queue: queue.map((q) => ({ ...q })),
        latestLog: level && msg ? { offsetMs: off, level, message: msg } : null,
        error: error ?? null,
      });
    };

    pushEv("prepare", "info", `[${idx + 1}/${queue.length}] Preparing speed test for ${item.label} (${preset}, ${threads} streams)...`);
    await sleepMock(160);
    if (mockSpeedTestCancelFlag.cancelled) {
      cancelledAny = true;
      for (let j = idx; j < queue.length; j += 1) queue[j].state = "cancelled";
      pushEv("cancelled", "warn", "Speed test cancelled by user.");
      break;
    }
    stepDurations.prepare = 160;
    pushEv("prepare", "ok", `Tunnel ready${colo ? ` | PoP ${colo}` : ""}`);

    pushEv("ping", "info", `Measuring RTT & jitter via ${activeProvider}...`);
    await sleepMock(180);
    if (mockSpeedTestCancelFlag.cancelled) {
      cancelledAny = true;
      for (let j = idx; j < queue.length; j += 1) queue[j].state = "cancelled";
      pushEv("cancelled", "warn", "Speed test cancelled by user.");
      break;
    }
    pingMs = basePing;
    jitterMs = baseJitter;
    stepDurations.ping = 180;
    pushEv("ping", "ok", `RTT ${pingMs} ms | jitter ${jitterMs.toFixed(1)} ms`);

    // Download phase: 8 quick samples
    pushEv("download", "info", `Starting ${threads}-stream download test via ${activeProvider}...`);
    const dlTicks = queue.length > 1 ? 5 : 8;
    const dlCurve = [0.42, 0.78, 0.96, 1.08, 1.03, 1.06, 0.98, 1.02];
    let dlSum = 0;
    let dlPeak = 0;
    for (let t = 0; t < dlTicks; t += 1) {
      await sleepMock(110);
      if (mockSpeedTestCancelFlag.cancelled) {
        cancelledAny = true;
        break;
      }
      const val = Number((baseDown * dlCurve[t % dlCurve.length]).toFixed(1));
      dlPeak = Math.max(dlPeak, val);
      dlSum += val;
      liveDown = val;
      avgDown = Number((dlSum / (t + 1)).toFixed(1));
      peakDown = Number(dlPeak.toFixed(1));
      downBytes += Math.round((val * 1_000_000 / 8) * 0.45);
      samples.push({ offsetMs: elapsed(), phase: "download", mbps: val });
      pushEv("download");
    }
    if (cancelledAny) {
      for (let j = idx; j < queue.length; j += 1) queue[j].state = "cancelled";
      pushEv("cancelled", "warn", "Speed test cancelled during download.");
      break;
    }
    avgDown = Number(baseDown.toFixed(1));
    liveDown = avgDown;
    peakDown = Number(Math.max(dlPeak, avgDown * 1.07).toFixed(1));
    stepDurations.download = dlTicks * 110;
    pushEv(
      "download",
      "ok",
      `Download ${avgDown.toFixed(1)} Mbps (${(avgDown / 8).toFixed(1)} MB/s, peak ${peakDown.toFixed(1)} Mbps, ${(downBytes / (1024 * 1024)).toFixed(1)} MB)`,
    );

    if (!uploadSkipped) {
      pushEv("upload", "info", `Starting ${threads}-stream upload test via ${activeProvider}...`);
      const upTicks = queue.length > 1 ? 4 : 6;
      const upCurve = [0.48, 0.84, 1.04, 1.09, 0.99, 1.01];
      let upSum = 0;
      let upPeak = 0;
      for (let t = 0; t < upTicks; t += 1) {
        await sleepMock(110);
        if (mockSpeedTestCancelFlag.cancelled) {
          cancelledAny = true;
          break;
        }
        const val = Number((baseUp * upCurve[t % upCurve.length]).toFixed(1));
        upPeak = Math.max(upPeak, val);
        upSum += val;
        liveUp = val;
        avgUp = Number((upSum / (t + 1)).toFixed(1));
        peakUp = Number(upPeak.toFixed(1));
        upBytes += Math.round((val * 1_000_000 / 8) * 0.45);
        samples.push({ offsetMs: elapsed(), phase: "upload", mbps: val });
        pushEv("upload");
      }
      if (cancelledAny) {
        for (let j = idx; j < queue.length; j += 1) queue[j].state = "cancelled";
        pushEv("cancelled", "warn", "Speed test cancelled during upload.");
        break;
      }
      avgUp = Number(baseUp.toFixed(1));
      liveUp = avgUp;
      peakUp = Number(Math.max(upPeak, avgUp * 1.08).toFixed(1));
      stepDurations.upload = upTicks * 110;
      pushEv(
        "upload",
        "ok",
        `Upload ${avgUp.toFixed(1)} Mbps (${(avgUp / 8).toFixed(1)} MB/s, peak ${peakUp.toFixed(1)} Mbps, ${(upBytes / (1024 * 1024)).toFixed(1)} MB)`,
      );
    } else {
      stepDurations.upload = 0;
      pushEv("upload", "warn", `Upload skipped: ${uploadSkipReason ?? "download-only"}.`);
    }

    item.state = "done";
    item.downMbps = avgDown;
    item.upMbps = avgUp;
    item.peakDownMbps = peakDown;
    item.peakUpMbps = peakUp;
    item.pingMs = pingMs;
    item.jitterMs = jitterMs;
    item.downBytes = downBytes;
    item.upBytes = upBytes;
    item.provider = activeProvider;
    item.colo = colo;
    item.uploadSkipped = uploadSkipped;
    item.uploadSkipReason = uploadSkipReason;
    item.elapsedMs = Date.now() - itemStarted;

    // Persist speed test result onto store nodes / chains
    const persistedInfo: SpeedTestInfo = {
      downMbps: avgDown,
      upMbps: avgUp,
      peakDownMbps: peakDown,
      peakUpMbps: peakUp,
      pingMs,
      jitterMs,
      downBytes,
      upBytes,
      provider: activeProvider,
      colo,
      uploadSkipped,
      testedAt: Math.floor(Date.now() / 1000),
    };
    if (item.targetId.startsWith("chain:")) {
      const cid = item.targetId.slice("chain:".length);
      const chain = store.chains.find((c) => c.id === cid);
      if (chain) chain.speedTest = persistedInfo;
    } else if (item.targetId !== "direct" && item.targetId !== "active" && !item.targetId.startsWith("group:")) {
      const node = store.nodes.find((n) => n.id === item.targetId);
      if (node) node.speedTest = persistedInfo;
    }

    const isLast = idx + 1 === queue.length;
    pushEv(
      isLast ? "done" : "upload",
      "ok",
      `[${idx + 1}/${queue.length}] ${item.label} finished: down ${avgDown?.toFixed(1) ?? "--"} Mbps${avgUp != null ? `, up ${avgUp.toFixed(1)} Mbps` : ", up skipped"}`,
    );
  }

  return {
    runId,
    cancelled: cancelledAny,
    elapsedMs: elapsed(),
    results: queue,
  };
}

function emitMockRuleSetSync(ev: RuleSetSyncProgressEvent): void {
  mockRuleSetSyncListeners.forEach((fn) => fn(ev));
}

function sleepMock(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatMockBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

async function runMockRuleSetSync(requestedTags: string[]): Promise<SyncRuleSetsResult> {
  mockRuleSetSyncCancelFlag.cancelled = false;
  const runId = `rs-mock-${Date.now()}`;
  const startedAt = Date.now();
  const elapsed = () => Math.max(0, Date.now() - startedAt);

  const tagSet = new Set<string>();
  if (requestedTags.length > 0) {
    for (const t of requestedTags) {
      const clean = t.trim();
      if (clean) tagSet.add(clean);
    }
  } else {
    for (const r of store.rules) {
      if (r.enabled && r.ruleSet?.trim()) tagSet.add(r.ruleSet.trim());
    }
    for (const dr of store.settings.dnsCustomRules) {
      if (dr.enabled && dr.ruleSet?.trim()) tagSet.add(dr.ruleSet.trim());
    }
    if (tagSet.has("geosite-cn")) tagSet.add("geoip-cn");
    if (tagSet.size === 0) {
      for (const rs of store.ruleSets) tagSet.add(rs.tag);
    }
  }
  const targetTags = Array.from(tagSet).sort();
  const existingMap = new Map(store.ruleSets.map((rs) => [rs.tag, rs]));
  const items: RuleSetSyncItemSnapshot[] = targetTags.map((tag) => {
    const existing = existingMap.get(tag);
    const prevBytes = existing?.cachedLocally ? existing.bytes : 0;
    return {
      tag,
      state: "pending",
      bytes: prevBytes,
      previousBytes: prevBytes,
      srsVersion: null,
      mirror: null,
      via: null,
      elapsedMs: null,
      attempts: 0,
      error: null,
    };
  });

  const stepDurations: RuleSetSyncStepDurations = {};
  const coreRunning = store.coreInfo.running;
  const proxyPort = coreRunning ? store.settings.mixedPort : null;
  const activeChannel = proxyPort ? `proxy:${proxyPort} -> direct` : "direct";
  const cacheDir = `${store.coreInfo.dataDir}/rule-sets`;

  let completed = 0;
  let succeeded = 0;
  let fallbackCount = 0;
  let failedCount = 0;
  let totalBytes = 0;
  let activeMirror: string | null = null;
  let currentTag: string | null = null;

  const emit = (
    phase: string,
    level: string,
    message: string,
    tag?: string,
    reloaded: boolean | null = null,
  ) => {
    const nowOffset = elapsed();
    emitMockRuleSetSync({
      runId,
      phase,
      elapsedMs: nowOffset,
      stepDurationsMs: { ...stepDurations },
      total: items.length,
      completed,
      succeeded,
      fallbackCount,
      failedCount,
      totalBytes,
      currentTag,
      activeChannel,
      activeMirror,
      cacheDir,
      coreRunning,
      reloaded,
      items: items.map((it) => ({ ...it })),
      latestLog: {
        offsetMs: nowOffset,
        level,
        tag: tag ?? null,
        message,
      },
    });
  };

  const cachedCount = items.filter((i) => i.previousBytes > 0).length;
  stepDurations.collect = 12;
  emit(
    "collect",
    "info",
    `Resolved ${items.length} target rule-set${items.length === 1 ? "" : "s"} (${cachedCount} cached locally, ${items.length - cachedCount} missing).`,
  );
  await sleepMock(180);

  if (mockRuleSetSyncCancelFlag.cancelled) {
    items.forEach((it) => {
      if (it.state === "pending") it.state = "cancelled";
    });
    emit("cancelled", "warn", `Sync cancelled by user after ${(elapsed() / 1000).toFixed(2)}s (0/${items.length} completed).`);
    return {
      statuses: store.ruleSets.map((r) => ({ ...r })),
      compiled: buildCompiled(),
      runId,
      cancelled: true,
      total: items.length,
      succeeded: 0,
      fallbackCount: 0,
      failedCount: 0,
      totalBytes: 0,
      elapsedMs: elapsed(),
      reloaded: false,
    };
  }

  stepDurations.channel = 24;
  emit(
    "channel",
    "info",
    proxyPort
      ? `Prepared dual channel: local proxy 127.0.0.1:${proxyPort} with direct CDN mirror fallback.`
      : "Prepared direct mirror channel (jsDelivr / MetaCubeX / GitHub Raw / ghfast).",
  );
  await sleepMock(180);

  const dlStart = Date.now();
  const baseSizes: Record<string, number> = {
    "geosite-cn": 348240,
    "geoip-cn": 128410,
    "geosite-category-ads-all": 612900,
    "geosite-category-ai-!cn": 42180,
    "geosite-netflix": 26480,
    "geosite-youtube": 31920,
    "geosite-telegram": 14820,
    "geoip-telegram": 6240,
    "geosite-private": 19520,
  };

  for (let i = 0; i < items.length; i += 1) {
    if (mockRuleSetSyncCancelFlag.cancelled) {
      currentTag = null;
      items.forEach((it) => {
        if (it.state === "pending" || it.state === "downloading" || it.state === "verifying") {
          it.state = "cancelled";
        }
      });
      emit(
        "cancelled",
        "warn",
        `Sync cancelled by user after ${(elapsed() / 1000).toFixed(2)}s (${completed}/${items.length} completed; existing cache preserved).`,
      );
      return {
        statuses: store.ruleSets.map((r) => ({ ...r })),
        compiled: buildCompiled(),
        runId,
        cancelled: true,
        total: items.length,
        succeeded,
        fallbackCount,
        failedCount,
        totalBytes,
        elapsedMs: elapsed(),
        reloaded: false,
      };
    }

    const item = items[i];
    const tag = item.tag;
    currentTag = tag;
    item.state = "downloading";
    item.attempts = 1;
    const isServiceGeoIp = tag.startsWith("geoip-") && tag !== "geoip-cn";
    const mirror = isServiceGeoIp ? "jsDelivr (MetaCubeX)" : "jsDelivr (SagerNet)";
    const via = proxyPort ? `proxy:${proxyPort}` : "direct";
    activeMirror = mirror;

    emit("download", "info", `[${i + 1}/${items.length}] Syncing ${tag} (5 candidate mirrors)...`, tag);
    await sleepMock(180);

    if (isServiceGeoIp) {
      item.attempts = 2;
      emit(
        "download",
        "warn",
        `[${i + 1}/${items.length}] ${tag} via jsDelivr (SagerNet) (${via}) failed: HTTP 404 Not Found; trying MetaCubeX mirror`,
        tag,
      );
      await sleepMock(140);
    }

    item.state = "verifying";
    await sleepMock(80);

    const bytes = baseSizes[tag] ?? (item.previousBytes > 0 ? item.previousBytes : 48200 + i * 9120);
    const itemMs = isServiceGeoIp ? 310 : 195 + (i % 3) * 35;
    item.state = "updated";
    item.bytes = bytes;
    item.srsVersion = 3;
    item.mirror = mirror;
    item.via = via;
    item.elapsedMs = itemMs;
    completed += 1;
    succeeded += 1;
    totalBytes += bytes;

    const existingIdx = store.ruleSets.findIndex((r) => r.tag === tag);
    const nextStatus: RuleSetStatus = {
      tag,
      cachedLocally: true,
      bytes,
      fallbackMode: false,
    };
    if (existingIdx >= 0) store.ruleSets[existingIdx] = nextStatus;
    else store.ruleSets.push(nextStatus);

    emit(
      "download",
      "ok",
      `[${i + 1}/${items.length}] ${tag} <- ${mirror} (${via}) ${formatMockBytes(bytes)} in ${itemMs} ms (SRS v3 verified)`,
      tag,
    );
  }

  stepDurations.download = Date.now() - dlStart;
  currentTag = null;
  stepDurations.verify = 18;
  emit(
    "verify",
    "ok",
    `Verified ${items.length}/${items.length} binary .srs files on disk (${formatMockBytes(totalBytes)} downloaded this run).`,
  );
  await sleepMock(160);

  emit(
    "reload",
    "info",
    coreRunning
      ? "Reloading active proxy core with updated rule-sets..."
      : "Proxy core is idle; skipping hot reload (cached rule-sets apply on next start).",
  );
  await sleepMock(coreRunning ? 210 : 80);

  stepDurations.reload = coreRunning ? 210 : 0;
  emit(
    "done",
    "ok",
    `Sync complete: ${succeeded}/${items.length} rule-sets updated (${formatMockBytes(totalBytes)}) in ${(elapsed() / 1000).toFixed(2)}s${coreRunning ? " (core reloaded)" : ""}`,
    undefined,
    coreRunning,
  );

  return {
    statuses: store.ruleSets.map((r) => ({ ...r })),
    compiled: buildCompiled(),
    runId,
    cancelled: false,
    total: items.length,
    succeeded,
    fallbackCount,
    failedCount,
    totalBytes,
    elapsedMs: elapsed(),
    reloaded: coreRunning,
  };
}

const PRESET_CATALOG: Array<{
  id: string;
  name: string;
  category: string;
  description: string;
  processNames: string[];
  pathContains: string[];
  macBundlePaths: string[];
  installed: boolean;
  runningCount: number;
  detectedPaths: string[];
}> = [
  {
    id: "antigravity",
    name: "Antigravity",
    category: "ai-ide",
    description: "AI IDE and language server child processes",
    processNames: ["Antigravity.exe", "language_server_windows_x64.exe"],
    pathContains: ["\\Programs\\Antigravity\\"],
    macBundlePaths: ["/Applications/Antigravity.app"],
    installed: true,
    runningCount: 3,
    detectedPaths: ["C:\\Users\\demo\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe"],
  },
  {
    id: "cursor",
    name: "Cursor",
    category: "ai-ide",
    description: "AI code editor with node/helper subprocesses",
    processNames: ["Cursor.exe"],
    pathContains: ["\\Programs\\cursor\\"],
    macBundlePaths: ["/Applications/Cursor.app"],
    installed: true,
    runningCount: 2,
    detectedPaths: ["C:\\Users\\demo\\AppData\\Local\\Programs\\cursor\\Cursor.exe"],
  },
  {
    id: "vscode",
    name: "VS Code",
    category: "dev",
    description: "Visual Studio Code and extension host",
    processNames: ["Code.exe"],
    pathContains: ["\\Programs\\Microsoft VS Code\\"],
    macBundlePaths: ["/Applications/Visual Studio Code.app"],
    installed: true,
    runningCount: 0,
    detectedPaths: ["C:\\Users\\demo\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"],
  },
  {
    id: "git",
    name: "Git & SSH",
    category: "dev",
    description: "Git CLI, OpenSSH client, and credential helpers",
    processNames: ["git.exe", "git-remote-https.exe", "ssh.exe", "curl.exe"],
    pathContains: ["\\Git\\"],
    macBundlePaths: ["/usr/bin/git", "/usr/bin/ssh"],
    installed: true,
    runningCount: 1,
    detectedPaths: ["C:\\Program Files\\Git\\cmd\\git.exe"],
  },
  {
    id: "discord",
    name: "Discord",
    category: "social",
    description: "Voice and desktop chat client",
    processNames: ["Discord.exe"],
    pathContains: ["\\Discord\\"],
    macBundlePaths: ["/Applications/Discord.app"],
    installed: true,
    runningCount: 2,
    detectedPaths: ["C:\\Users\\demo\\AppData\\Local\\Discord\\app-1.0\\Discord.exe"],
  },
  {
    id: "telegram",
    name: "Telegram",
    category: "social",
    description: "Telegram Desktop native client",
    processNames: ["Telegram.exe"],
    pathContains: ["\\Telegram Desktop\\"],
    macBundlePaths: ["/Applications/Telegram.app"],
    installed: false,
    runningCount: 0,
    detectedPaths: [],
  },
  {
    id: "steam",
    name: "Steam",
    category: "gaming",
    description: "Steam client and store browser helpers",
    processNames: ["steam.exe", "steamwebhelper.exe"],
    pathContains: ["\\Steam\\"],
    macBundlePaths: ["/Applications/Steam.app"],
    installed: false,
    runningCount: 0,
    detectedPaths: [],
  },
];

const NOW_SEC = Math.floor(Date.now() / 1000);

const MOCK_NODES: NodeIR[] = [
  {
    id: "n-jp-02",
    protocol: "vless",
    remark: "JP Tokyo-02 REALITY",
    server: "tokyo02.edge-relay.example",
    port: 443,
    group: "Studio Sub",
    subscriptionId: "sub-studio",
    region: "JP",
    wgLocalAddress: [],
    realDelayMs: 64,
    exitIp: {
      ip: "203.0.113.12",
      countryCode: "JP",
      country: "Japan",
      region: "Tokyo",
      city: "Tokyo",
      isp: "BBIX Tokyo",
      asn: "AS2497",
      org: "Internet Initiative Japan",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 180,
    },
    rawUri: "vless://11111111-1111-1111-1111-111111111111@tokyo02.edge-relay.example:443?security=reality#JP%20Tokyo-02%20REALITY",
    createdAt: "2026-11-26T00:00:00Z",
  },
  {
    id: "n-jp-02-hy2",
    protocol: "hysteria2",
    remark: "JP Tokyo-02 HY2-8443",
    server: "tokyo02.edge-relay.example",
    port: 8443,
    group: "Studio Sub",
    subscriptionId: "sub-studio",
    region: "JP",
    wgLocalAddress: [],
    realDelayMs: 58,
    exitIp: {
      ip: "203.0.113.12",
      countryCode: "JP",
      country: "Japan",
      region: "Tokyo",
      city: "Tokyo",
      isp: "BBIX Tokyo",
      asn: "AS2497",
      org: "Internet Initiative Japan",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 240,
    },
    rawUri: "hysteria2://samplepass@tokyo02.edge-relay.example:8443?sni=tokyo02.edge-relay.example#JP%20Tokyo-02%20HY2-8443",
    createdAt: "2026-11-26T00:00:00Z",
  },
  {
    id: "n-hk-01",
    protocol: "hysteria2",
    remark: "HK Kowloon-01 HY2-8443",
    server: "hk01.edge-relay.example",
    port: 8443,
    group: "Studio Sub",
    subscriptionId: "sub-studio",
    region: "HK",
    wgLocalAddress: [],
    realDelayMs: 42,
    exitIp: {
      ip: "198.51.100.41",
      countryCode: "HK",
      country: "Hong Kong",
      region: "Kowloon",
      city: "Hong Kong",
      isp: "HKT Limited",
      asn: "AS4760",
      org: "PCCW Global",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 300,
    },
    rawUri: "hysteria2://samplepass@hk01.edge-relay.example:8443?sni=hk01.edge-relay.example#HK%20Kowloon-01%20HY2-8443",
    createdAt: "2026-11-26T00:00:00Z",
  },
  {
    id: "n-hk-01-wss",
    protocol: "vless",
    remark: "HK Kowloon-01 WSS (CDN)",
    server: "198.51.100.20",
    port: 2053,
    group: "Studio Sub",
    subscriptionId: "sub-studio",
    region: "HK",
    wgLocalAddress: [],
    realDelayMs: 51,
    exitIp: {
      ip: "198.51.100.44",
      countryCode: "HK",
      country: "Hong Kong",
      region: "Hong Kong",
      city: "Hong Kong",
      isp: "Cloudflare Edge",
      asn: "AS13335",
      org: "Cloudflare, Inc.",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 360,
    },
    rawUri: "vless://22222222-2222-2222-2222-222222222222@198.51.100.20:2053?type=ws&security=tls#HK%20Kowloon-01%20WSS%20(CDN)",
    createdAt: "2026-11-26T00:00:00Z",
  },
  {
    id: "n-sg-01",
    protocol: "trojan",
    remark: "SG Marina-01 Streaming",
    server: "sg01.edge-relay.example",
    port: 443,
    group: "Studio Sub",
    subscriptionId: "sub-studio",
    region: "SG",
    wgLocalAddress: [],
    realDelayMs: 118,
    exitIp: {
      ip: "198.51.100.88",
      countryCode: "SG",
      country: "Singapore",
      region: "Central Singapore",
      city: "Singapore",
      isp: "DigitalOcean LLC",
      asn: "AS14061",
      org: "DigitalOcean Singapore",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 420,
    },
    createdAt: "2026-11-26T00:00:00Z",
  },
  {
    id: "n-tw-xhttp",
    protocol: "vless",
    remark: "TW Taipei-01 XHTTP-ECH",
    server: "edge.fastok.example",
    port: 443,
    group: "Self-Hosted",
    region: "TW",
    uuid: "33333333-3333-3333-3333-333333333333",
    tls: {
      enabled: true,
      serverName: "edge.fastok.example",
      insecure: false,
      alpn: ["h2"],
      fingerprint: "chrome",
      echConfigList: "cloudflare-ech.com+https://1.1.1.1/dns-query",
    },
    transport: {
      transportType: "xhttp",
      path: "/xhttp-edge",
      host: "edge.fastok.example",
      mode: "auto",
      extra: null,
      headers: {},
    },
    wgLocalAddress: [],
    realDelayMs: 74,
    exitIp: {
      ip: "203.0.113.219",
      countryCode: "JP",
      country: "Japan",
      region: "Tokyo",
      city: "Tokyo",
      isp: "Sakura Internet",
      asn: "AS9370",
      org: "Sakura Internet Inc.",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 95,
    },
    rawUri:
      "vless://33333333-3333-3333-3333-333333333333@edge.fastok.example:443?type=xhttp&mode=auto&path=%2Fxhttp-edge&host=edge.fastok.example&security=tls&sni=edge.fastok.example&fp=chrome&ech=cloudflare-ech.com%2Bhttps%3A%2F%2F1.1.1.1%2Fdns-query#TW%20Taipei-01%20XHTTP-ECH",
    createdAt: "2026-11-26T00:00:00Z",
  },
  {
    id: "n-us-01",
    protocol: "vless",
    remark: "US SanJose-01 AI-Residential",
    server: "us-sj01.edge-relay.example",
    port: 443,
    group: "Self-Hosted",
    region: "US",
    wgLocalAddress: [],
    realDelayMs: 214,
    exitIp: {
      ip: "192.0.2.54",
      countryCode: "US",
      country: "United States",
      region: "California",
      city: "San Jose",
      isp: "Comcast Cable",
      asn: "AS7922",
      org: "Comcast Cable Communications",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 500,
    },
    createdAt: "2026-11-26T00:00:00Z",
  },
  {
    id: "n-de-01",
    protocol: "shadowsocks",
    remark: "DE Frankfurt-01 Europe",
    server: "de-fra01.edge-relay.example",
    port: 10443,
    group: "Self-Hosted",
    region: "DE",
    wgLocalAddress: [],
    realDelayMs: 342,
    exitIp: {
      ip: "203.0.113.77",
      countryCode: "DE",
      country: "Germany",
      region: "Hesse",
      city: "Frankfurt",
      isp: "Hetzner Online GmbH",
      asn: "AS24940",
      org: "Hetzner Online GmbH",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 610,
    },
    createdAt: "2026-11-26T00:00:00Z",
  },
  {
    id: "n-uk-01",
    protocol: "tuic",
    remark: "UK London-01 Academic",
    server: "uk-lon01.edge-relay.example",
    port: 443,
    group: "Self-Hosted",
    region: "UK",
    wgLocalAddress: [],
    realDelayMs: -1,
    exitIp: null,
    createdAt: "2026-11-26T00:00:00Z",
  },
];

const MOCK_CHAINS: ProxyChain[] = [
  {
    id: "c-hk-us",
    name: "HK IPLC -> US AI Residential",
    hops: ["n-hk-01", "n-us-01"],
    enabled: true,
    realDelayMs: 186,
    exitIp: {
      ip: "192.0.2.54",
      countryCode: "US",
      country: "United States",
      region: "California",
      city: "San Jose",
      isp: "Comcast Cable",
      asn: "AS7922",
      org: "Comcast Cable Communications",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 140,
    },
    description: null,
    createdAt: "2026-11-27T10:00:00Z",
  },
  {
    id: "c-hk-xhttp",
    name: "HK IPLC -> TW XHTTP-ECH",
    hops: ["n-hk-01", "n-tw-xhttp"],
    enabled: true,
    realDelayMs: 124,
    exitIp: {
      ip: "203.0.113.219",
      countryCode: "JP",
      country: "Japan",
      region: "Tokyo",
      city: "Tokyo",
      isp: "Sakura Internet",
      asn: "AS9370",
      org: "Sakura Internet Inc.",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 95,
    },
    description: null,
    createdAt: "2026-11-27T10:03:00Z",
  },
  {
    id: "c-jp-sg-de",
    name: "JP -> SG -> DE Triple Relay",
    hops: ["n-jp-02", "n-sg-01", "n-de-01"],
    enabled: true,
    realDelayMs: 278,
    exitIp: {
      ip: "203.0.113.77",
      countryCode: "DE",
      country: "Germany",
      region: "Hesse",
      city: "Frankfurt",
      isp: "Hetzner Online GmbH",
      asn: "AS24940",
      org: "Hetzner Online GmbH",
      ipType: "IPv4",
      provider: "ipwho_is",
      checkedAt: NOW_SEC - 320,
    },
    description: null,
    createdAt: "2026-11-27T10:05:00Z",
  },
];

const MOCK_ROUTING_RULES: SimpleRoutingRule[] = [
  {
    id: "classic-private",
    title: "Private & LAN",
    titleEn: "Private & LAN",
    description: "geosite-private",
    patterns: ["local", "lan"],
    processNames: [],
    ruleSet: "geosite-private",
    target: "direct",
    enabled: true,
    priority: 10,
  },
  {
    id: "classic-ai",
    title: "AI Platforms",
    titleEn: "AI Platforms",
    description: "openai.com, anthropic.com, claude.ai",
    patterns: ["openai.com", "chatgpt.com", "anthropic.com", "claude.ai"],
    processNames: [],
    ruleSet: "geosite-openai",
    target: "chain:c-hk-us",
    enabled: true,
    priority: 20,
  },
  {
    id: "r-dev",
    title: "GitHub",
    titleEn: "GitHub",
    description: "github.com, githubusercontent.com",
    patterns: ["github.com", "githubusercontent.com"],
    processNames: [],
    ruleSet: "geosite-github",
    target: "n-jp-02",
    enabled: true,
    priority: 30,
  },
  {
    id: "classic-geosite-cn",
    title: "China Mainland Domains",
    titleEn: "China Mainland Domains",
    description: "geosite-cn",
    patterns: ["cn", "bilibili.com", "zhihu.com"],
    processNames: [],
    ruleSet: "geosite-cn",
    target: "direct",
    enabled: true,
    priority: 40,
  },
];

const MOCK_PROCESSES: ProcessInfoDto[] = [
  {
    pid: 4120,
    parentPid: 1024,
    name: "Antigravity.exe",
    exePath: "C:\\Users\\demo\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe",
    ancestorChain: ["Antigravity.exe"],
    matchedRuleId: "app-antigravity",
    matchedRuleName: "Antigravity",
  },
  {
    pid: 5532,
    parentPid: 4120,
    name: "language_server_windows_x64.exe",
    exePath:
      "C:\\Users\\demo\\AppData\\Local\\Programs\\Antigravity\\resources\\bin\\language_server_windows_x64.exe",
    ancestorChain: ["Antigravity.exe", "language_server_windows_x64.exe"],
    matchedRuleId: "app-antigravity",
    matchedRuleName: "Antigravity",
  },
  {
    pid: 8810,
    parentPid: 5532,
    name: "node.exe",
    exePath: "C:\\Program Files\\nodejs\\node.exe",
    ancestorChain: ["Antigravity.exe", "language_server_windows_x64.exe", "node.exe"],
    matchedRuleId: "app-antigravity",
    matchedRuleName: "Antigravity",
  },
  {
    pid: 6204,
    parentPid: 1024,
    name: "Cursor.exe",
    exePath: "C:\\Users\\demo\\AppData\\Local\\Programs\\cursor\\Cursor.exe",
    ancestorChain: ["Cursor.exe"],
    matchedRuleId: "app-cursor",
    matchedRuleName: "Cursor",
  },
  {
    pid: 6490,
    parentPid: 6204,
    name: "uv.exe",
    exePath: "C:\\Users\\demo\\.local\\bin\\uv.exe",
    ancestorChain: ["Cursor.exe", "uv.exe"],
    matchedRuleId: "app-cursor",
    matchedRuleName: "Cursor",
  },
  {
    pid: 7112,
    parentPid: 1024,
    name: "Code.exe",
    exePath: "C:\\Users\\demo\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
    ancestorChain: ["Code.exe"],
    matchedRuleId: null,
    matchedRuleName: null,
  },
  {
    pid: 9320,
    parentPid: 1024,
    name: "Discord.exe",
    exePath: "C:\\Users\\demo\\AppData\\Local\\Discord\\app-1.0\\Discord.exe",
    ancestorChain: ["Discord.exe"],
    matchedRuleId: "app-discord",
    matchedRuleName: "Discord",
  },
];

const MOCK_INSTALLED_APPS: InstalledAppItem[] = [
  {
    name: "Antigravity",
    path: "C:\\Users\\demo\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe",
    processName: "Antigravity.exe",
    bundlePath: "/Applications/Antigravity.app",
  },
  {
    name: "Cursor",
    path: "C:\\Users\\demo\\AppData\\Local\\Programs\\cursor\\Cursor.exe",
    processName: "Cursor.exe",
    bundlePath: "/Applications/Cursor.app",
  },
  {
    name: "Visual Studio Code",
    path: "C:\\Users\\demo\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
    processName: "Code.exe",
    bundlePath: "/Applications/Visual Studio Code.app",
  },
  {
    name: "Discord",
    path: "C:\\Users\\demo\\AppData\\Local\\Discord\\app-1.0\\Discord.exe",
    processName: "Discord.exe",
    bundlePath: "/Applications/Discord.app",
  },
  {
    name: "Postman",
    path: "C:\\Users\\demo\\AppData\\Local\\Postman\\Postman.exe",
    processName: "Postman.exe",
    bundlePath: "/Applications/Postman.app",
  },
];

const store: MockStore = {
  initialized: false,
  scenario: "default",
  platform: "windows",
  runtimeKind: "desktop",
  captureMode: "apps",
  coreInfo: {
    installed: true,
    running: true,
    version: "1.14.11",
    binaryPath: "core/sing-box.exe",
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    portableMode: true,
    dataDir: "C:\\Tools\\Bypax\\bypax-data",
    netguardArmed: true,
    netguardRecoveredFromCrash: false,
  },
  xrayInfo: {
    installed: true,
    running: true,
    version: "26.11.9",
    binaryPath: "core/xray.exe",
    sha256: "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92",
    activeBridges: 2,
  },
  settings: {
    locale: "zh-CN",
    theme: "system",
    routeMode: "rule",
    mainNodeId: "n-jp-02",
    mixedPort: 10808,
    controlPort: 9090,
    allowLan: false,
    systemProxyEnabled: true,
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
    dnsReverseMapping: true,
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
    appProxyEnabled: true,
    appProxyPort: 10818,
    appProxyBypassLan: true,
    appProxyBlockQuicWhenNeeded: true,
    appProxyWindivertDir: "runtime\\windivert",
    serviceMode: "service",
    tunRouteExcludeCidrs: [
      "10.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16",
      "100.64.0.0/10",
      "198.19.0.0/16",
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
    lastTakeoverSysProxy: true,
    lastTakeoverCaptureMode: "apps",
    router: {
      enabled: false,
      transparentMode: "redirect_tproxy",
      redirectPort: 5331,
      tproxyPort: 5332,
      dnsInPort: 5333,
      ipv6Enabled: true,
      proxyRouterSelf: true,
      listenInterfaces: ["br-lan", "wt0"],
      routingMark: 100,
      tproxyMark: 101,
      routeTable: 100,
      wanDirectCidrs: [],
      directDomainSuffixes: [],
      adblockEnabled: true,
      persistConnectionHistory: false,
      exportHost: "198.51.100.1",
      portAuthEnabled: true,
      portAuthUsername: "bypax",
      portAuthPassword: "demo-preview-password",
      webPort: 8880,
    },
  },
  nodes: [],
  chains: [],
  groups: [],
  liveGroupStates: [],
  subscriptions: [],
  subscriptionRevisions: {},
  subscriptionPreviews: {},
  subscriptionUndos: {},
  rules: [],
  routeRegressionCases: [],
  ruleSets: [],
  extraPorts: [],
  appRules: [],
  serviceStatus: {
    platform: "windows",
    mode: "service",
    installed: true,
    running: true,
    connected: true,
    elevated: true,
    state: "running",
    servicePid: 3288,
    appProxyRunning: true,
    tunRunning: false,
    error: null,
    errorKind: null,
  },
  driverStatus: {
    platform: "windows",
    elevated: true,
    dllLoaded: true,
    dllPath: "runtime\\windivert\\WinDivert.dll",
    driverOpened: true,
    driverVersion: "2.2.2-A",
    error: null,
    errorKind: null,
  },
  appProxyStatus: {
    running: true,
    mode: "windivert_zero_tun",
    activeRules: 3,
    exemptPids: [3288, 4096],
    lastError: null,
    errorKind: null,
    stats: {
      localDirectBytesTx: 2_400_000,
      localDirectBytesRx: 10_600_000,
      localDirectConnections: 14,
      localRejectConnections: 3,
      proxiedConnections: 48,
      activeProxiedConnections: 4,
      localConnections: [],
    },
  },
  externalChildren: [],
  cliInfo: {
    ready: true,
    cliPath: "C:\\Tools\\Bypax\\bypax-cli.exe",
    mcpConfigJson: JSON.stringify(
      {
        mcpServers: {
          bypax: {
            command: "C:\\Tools\\Bypax\\bypax-cli.exe",
            args: ["mcp"],
          },
        },
      },
      null,
      2,
    ),
    cliExamples: [
      "bypax-cli ctl --json status",
      "bypax-cli ctl --json app list-rules",
      "bypax-cli doctor",
    ],
  },
  connections: [],
  logs: [],
  appUpdateState: { stage: "idle", downloadedBytes: 0 },
  uacCancelOnce: false,
};

function computeMissingTargets(): MissingAppTargetWarning[] {
  const nodeIds = new Set(store.nodes.map((n) => n.id));
  const missing: MissingAppTargetWarning[] = [];
  for (const r of store.appRules) {
    if (r.target.startsWith("node:")) {
      const id = r.target.slice("node:".length);
      if (!nodeIds.has(id)) {
        missing.push({
          ruleId: r.id,
          ruleName: r.name,
          originalTarget: r.target,
          fallbackTarget: "follow",
        });
      }
    }
  }
  return missing;
}

function mockNodeRequiresXray(node: NodeIR): boolean {
  const t = (node.transport?.transportType ?? "").trim().toLowerCase();
  if (t === "xhttp" || t === "splithttp") return true;
  if (node.tls?.echConfigList && node.tls.echConfigList.trim().length > 0) return true;
  if (
    node.protocol === "vless" &&
    node.vlessEncryption &&
    node.vlessEncryption.trim().length > 0 &&
    node.vlessEncryption.trim().toLowerCase() !== "none"
  ) {
    return true;
  }
  return false;
}

function buildMockExitIp(
  region: string | null | undefined,
  provider: string,
  salt = 0,
): ExitIpInfo {
  const code = (region || "US").toUpperCase() === "UK" ? "GB" : (region || "US").toUpperCase();
  const table: Record<
    string,
    { ip: string; country: string; region: string; city: string; isp: string; asn: string; org: string }
  > = {
    JP: {
      ip: `203.0.113.${12 + (salt % 200)}`,
      country: "Japan",
      region: "Tokyo",
      city: "Tokyo",
      isp: "BBIX Tokyo",
      asn: "AS2497",
      org: "Internet Initiative Japan",
    },
    HK: {
      ip: `198.51.100.${41 + (salt % 180)}`,
      country: "Hong Kong",
      region: "Kowloon",
      city: "Hong Kong",
      isp: "HKT Limited",
      asn: "AS4760",
      org: "PCCW Global",
    },
    SG: {
      ip: `198.51.100.${88 + (salt % 140)}`,
      country: "Singapore",
      region: "Central Singapore",
      city: "Singapore",
      isp: "DigitalOcean LLC",
      asn: "AS14061",
      org: "DigitalOcean Singapore",
    },
    US: {
      ip: `192.0.2.${54 + (salt % 180)}`,
      country: "United States",
      region: "California",
      city: "San Jose",
      isp: "Comcast Cable",
      asn: "AS7922",
      org: "Comcast Cable Communications",
    },
    DE: {
      ip: `203.0.113.${77 + (salt % 150)}`,
      country: "Germany",
      region: "Hesse",
      city: "Frankfurt",
      isp: "Hetzner Online GmbH",
      asn: "AS24940",
      org: "Hetzner Online GmbH",
    },
    TW: {
      ip: `203.0.113.${165 + (salt % 60)}`,
      country: "Taiwan",
      region: "Taipei",
      city: "Taipei",
      isp: "HiNet Chunghwa Telecom",
      asn: "AS3462",
      org: "Data Communication Business Group",
    },
  };
  const entry = table[code] ?? table.US;
  return {
    ip: entry.ip,
    countryCode: code.length === 2 ? code : "US",
    country: entry.country,
    region: entry.region,
    city: entry.city,
    isp: entry.isp,
    asn: entry.asn,
    org: entry.org,
    ipType: "IPv4",
    provider: provider || "ipwho_is",
    checkedAt: Math.floor(Date.now() / 1000),
  };
}

function buildCompiled(): CompileOutput {
  const xrayNodes = store.nodes.filter(mockNodeRequiresXray);
  const xrayRequired = xrayNodes.length > 0;
  const xrayMissing = xrayRequired && !store.xrayInfo.installed;
  const xrayBridgedNodeIds = xrayRequired && store.xrayInfo.installed ? xrayNodes.map((n) => n.id) : [];
  const xrayProbePorts = xrayBridgedNodeIds.map((_, idx) => 10840 + idx);
  store.xrayInfo.activeBridges = xrayBridgedNodeIds.length;
  store.xrayInfo.running = store.coreInfo.running && store.xrayInfo.installed && xrayRequired;

  const xrayConfig =
    xrayRequired && store.xrayInfo.installed
      ? {
          log: { loglevel: "warning" },
          dns: { servers: [store.settings.dnsLocalServer] },
          inbounds: xrayNodes.map((_, idx) => ({
            tag: `xr-in-${idx}`,
            listen: "127.0.0.1",
            port: 10840 + idx,
            protocol: "socks",
            settings: {
              auth: "password",
              accounts: [{ user: `xr_${idx}`, pass: "***" }],
              udp: true,
              ip: "127.0.0.1",
            },
          })),
          outbounds: xrayNodes.map((n, idx) => ({
            tag: `xr-out-${idx}`,
            protocol: n.protocol,
            settings: {
              vnext: [
                {
                  address: n.server,
                  port: n.port,
                  users: [
                    {
                      id: n.uuid ?? "00000000-0000-0000-0000-000000000000",
                      encryption: n.vlessEncryption || "none",
                    },
                  ],
                },
              ],
            },
            streamSettings: {
              network: n.transport?.transportType || "xhttp",
              security: n.tls?.enabled ? "tls" : "none",
              ...(n.tls?.echConfigList
                ? { tlsSettings: { serverName: n.tls.serverName, echConfigList: n.tls.echConfigList } }
                : {}),
              ...(n.transport?.transportType === "xhttp"
                ? {
                    xhttpSettings: {
                      path: n.transport.path || "/",
                      host: n.transport.host || "",
                      mode: n.transport.mode || "auto",
                    },
                  }
                : {}),
            },
          })),
          routing: {
            domainStrategy: "AsIs",
            rules: xrayNodes.map((_, idx) => ({
              type: "field",
              inboundTag: [`xr-in-${idx}`],
              outboundTag: `xr-out-${idx}`,
            })),
          },
        }
      : null;

  return {
    config: {
      log: { level: store.settings.logLevel, timestamp: true },
      inbounds: [
        { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: store.settings.mixedPort },
        ...(store.captureMode === "apps" && store.platform === "windows"
          ? [
              {
                type: "socks",
                tag: "app-proxy-in",
                listen: "127.0.0.1",
                listen_port: store.settings.appProxyPort,
              },
            ]
          : []),
        ...(store.captureMode === "tun" ||
        (store.captureMode === "apps" && store.platform === "macos")
          ? [{ type: "tun", tag: "tun-in", interface_name: store.settings.tunInterfaceName }]
          : []),
      ],
      outbounds: [
        { type: "selector", tag: "main-exit", outbounds: store.nodes.map((n) => n.id) },
        { type: "direct", tag: "direct" },
      ],
    },
    totalNodes: store.nodes.length,
    reachableNodes: store.nodes.length,
    reachableNodeIds: store.nodes.map((n) => n.id),
    synthesizedGroups: ["main-exit", "auto-us"],
    controlSecret: "preview-secret",
    missingAppRuleTargets: computeMissingTargets(),
    xrayConfig,
    xrayRequired,
    xrayMissing,
    xrayBridgedNodeIds,
    xrayProbePorts,
    skippedXrayAutoNodes: xrayMissing ? xrayNodes.length : 0,
  };
}

function buildPresets(): AppPresetStatus[] {
  const emptyMode = store.scenario === "empty";
  return PRESET_CATALOG.map((p) => {
    const matched = store.appRules.find((r) => r.presetId === p.id);
    return {
      id: p.id,
      name: p.name,
      category: p.category,
      description: p.description,
      processNames: p.processNames,
      pathContains: p.pathContains,
      macBundlePaths: p.macBundlePaths,
      includeChildren: true,
      installed: emptyMode ? false : p.installed,
      runningCount: emptyMode ? 0 : p.runningCount,
      detectedPaths: emptyMode ? [] : p.detectedPaths,
      enabled: Boolean(matched?.enabled),
      ruleId: matched?.id ?? null,
      target: matched?.target ?? "follow",
    };
  });
}

function buildMockGatewayStatus(): GatewayStatusDto {
  const router = store.settings.router ?? {
    enabled: store.runtimeKind === "router",
    transparentMode: "redirect_tproxy",
    redirectPort: 5331,
    tproxyPort: 5332,
    dnsInPort: 5333,
    ipv6Enabled: true,
    proxyRouterSelf: true,
    listenInterfaces: ["br-lan", "wt0"],
    routingMark: 100,
    tproxyMark: 101,
    routeTable: 100,
    wanDirectCidrs: [],
    directDomainSuffixes: [],
    adblockEnabled: true,
    persistConnectionHistory: false,
    exportHost: "198.51.100.1",
    portAuthEnabled: true,
    portAuthUsername: "bypax",
    portAuthPassword: "demo-preview-password",
    webPort: 8880,
  };
  const exportedPortCount = store.extraPorts.filter(
    (p) => p.enabled && p.exportToClients !== false && p.port > 0,
  ).length;
  return {
    coreRunning: store.coreInfo.running,
    coreVersion: store.coreInfo.version ?? "1.14.11",
    transparentMode: router.transparentMode,
    firewallManaged: true,
    ipv6Enabled: router.ipv6Enabled,
    adblockEnabled: router.adblockEnabled,
    listenInterfaces: router.listenInterfaces,
    exportHost: router.exportHost,
    webPort: router.webPort,
    subscriptionUrl: `http://${router.exportHost}:${router.webPort}/api/v1/export/subscription?token=demo-preview-sub-token&format=base64`,
    exportedPortCount,
    bypassStats: {
      tableActive: router.transparentMode === "redirect_tproxy",
      chinaV4Packets: 412_890,
      chinaV4Bytes: 755_400_000,
      chinaV6Packets: 1_942_110,
      chinaV6Bytes: 3_020_800_000,
      proxiedTcpPackets: 845_200,
      proxiedTcpBytes: 1_240_500_000,
      proxiedUdpPackets: 92_140,
      proxiedUdpBytes: 184_200_000,
      wanDroppedPackets: 428,
      chinaV4Cidrs: 8240,
      chinaV6Cidrs: 2910,
    },
    groupStates: store.liveGroupStates.map((g) => ({ ...g })),
    lastConfigHash: "a84c2f91e04b",
    lastError: null,
  };
}

function ensureInit(): void {
  const sc = readScenario();
  if (store.initialized && store.scenario === sc) return;
  store.initialized = true;
  store.scenario = sc;

  const isMac = sc === "macos";
  const isRouter = sc === "router";
  store.runtimeKind = isRouter ? "router" : "desktop";
  store.platform = isRouter ? "linux" : isMac ? "macos" : "windows";
  store.nodes = sc === "empty" ? [] : MOCK_NODES.map((n) => ({ ...n }));
  store.chains = sc === "empty" ? [] : MOCK_CHAINS.map((c) => ({ ...c, hops: [...c.hops] }));
  store.groups = isRouter
    ? [
        {
          id: "g-edge-sg-01-direct",
          name: "SG Edge Direct",
          kind: "auto_selector",
          members: ["n-sg-01", "n-jp-02"],
          machineId: "edge-sg-01",
          lane: "direct",
          region: "SG",
          interval: "3m",
          tolerance: 50,
        },
        {
          id: "g-edge-sg-01-cdn",
          name: "SG Edge CDN",
          kind: "selector",
          members: ["n-hk-01-wss"],
          machineId: "edge-sg-01",
          lane: "cdn",
          region: "SG",
        },
        {
          id: "g-edge-jp-01-direct",
          name: "JP Edge Direct",
          kind: "auto_selector",
          members: ["n-jp-02-hy2", "n-jp-02"],
          machineId: "edge-jp-01",
          lane: "direct",
          region: "JP",
          interval: "3m",
          tolerance: 50,
        },
        {
          id: "g-edge-jp-01-cdn",
          name: "JP Edge CDN",
          kind: "selector",
          members: ["n-hk-01-wss"],
          machineId: "edge-jp-01",
          lane: "cdn",
          region: "JP",
        },
        {
          id: "g-edge-hk-01-direct",
          name: "HK Edge Direct",
          kind: "auto_selector",
          members: ["n-hk-01", "n-hk-01-wss"],
          machineId: "edge-hk-01",
          lane: "direct",
          region: "HK",
          interval: "3m",
          tolerance: 50,
        },
        {
          id: "g-edge-hk-01-cdn",
          name: "HK Edge CDN",
          kind: "selector",
          members: ["n-hk-01-wss"],
          machineId: "edge-hk-01",
          lane: "cdn",
          region: "HK",
        },
        {
          id: "g-edge-us-01-direct",
          name: "US Edge Direct",
          kind: "auto_selector",
          members: ["n-us-01"],
          machineId: "edge-us-01",
          lane: "direct",
          region: "US",
          interval: "3m",
          tolerance: 50,
        },
      ]
    : [
        {
          id: "g-hk-failover",
          name: "HK IPLC Failover",
          kind: "fallback",
          members: ["n-hk-01", "n-hk-01-wss", "n-sg-01"],
          defaultMember: "n-hk-01",
          machineId: "hk-iplc",
          region: "HK",
          interval: "30s",
          autoFailback: true,
        },
      ];
  store.liveGroupStates = isRouter
    ? [
        {
          groupId: "g-edge-sg-01-direct",
          outboundTag: "grp-g-edge-sg-01-direct",
          activeMember: "auto-grp-g-edge-sg-01-direct",
          autoWinner: "n-sg-01",
          delayMs: 118,
        },
        {
          groupId: "g-edge-sg-01-cdn",
          outboundTag: "grp-g-edge-sg-01-cdn",
          activeMember: "n-hk-01-wss",
          autoWinner: null,
          delayMs: 51,
        },
        {
          groupId: "g-edge-jp-01-direct",
          outboundTag: "grp-g-edge-jp-01-direct",
          activeMember: "auto-grp-g-edge-jp-01-direct",
          autoWinner: "n-jp-02-hy2",
          delayMs: 58,
        },
        {
          groupId: "g-edge-jp-01-cdn",
          outboundTag: "grp-g-edge-jp-01-cdn",
          activeMember: "n-hk-01-wss",
          autoWinner: null,
          delayMs: 49,
        },
        {
          groupId: "g-edge-hk-01-direct",
          outboundTag: "grp-g-edge-hk-01-direct",
          activeMember: "auto-grp-g-edge-hk-01-direct",
          autoWinner: "n-hk-01",
          delayMs: 42,
        },
        {
          groupId: "g-edge-hk-01-cdn",
          outboundTag: "grp-g-edge-hk-01-cdn",
          activeMember: "n-hk-01-wss",
          autoWinner: null,
          delayMs: 46,
        },
        {
          groupId: "g-edge-us-01-direct",
          outboundTag: "grp-g-edge-us-01-direct",
          activeMember: "auto-grp-g-edge-us-01-direct",
          autoWinner: "n-us-01",
          delayMs: 214,
        },
      ]
    : [
        {
          groupId: "g-hk-failover",
          outboundTag: "grp-g-hk-failover",
          activeMember: "n-hk-01",
          autoWinner: null,
          delayMs: 42,
          failedOver: false,
          unhealthyMembers: [],
          memberDelays: {
            "n-hk-01": 42,
            "n-hk-01-wss": 56,
          },
          lastCheckedAt: NOW_SEC - 12,
        },
      ];
  store.subscriptions =
    sc === "empty"
      ? []
      : [
          {
            id: "sub-studio",
            name: "Studio Sub",
            url: "https://sub.example.com/bypax",
            autoUpdateHours: 24,
            lastUpdated: "2026-11-26T14:30:00Z",
            nodeCount: 5,
            groupBy: null,
            groupRule: null,
            userAgent: null,
          },
        ];
  store.subscriptionRevisions = { "sub-studio": 1 };
  store.subscriptionPreviews = {};
  store.subscriptionUndos = {};
  store.rules = sc === "empty" ? [] : MOCK_ROUTING_RULES.map((r) => ({ ...r }));
  store.routeRegressionCases =
    sc === "empty"
      ? []
      : [
          {
            id: "rc-intranet-direct",
            name: "Intranet site direct",
            processName: null,
            exePath: null,
            ancestorName: null,
            targetHost: "portal.corp.local",
            targetPort: 443,
            protocol: "tcp",
            expectedTarget: "direct",
            notes: "Internal portal must always bypass proxy",
            createdAt: "2026-11-26T15:00:00Z",
            updatedAt: "2026-11-26T15:00:00Z",
            lastStatus: null,
            lastActualTarget: null,
            lastMatchedRuleId: null,
            lastMatchedRuleName: null,
            lastRunAt: null,
          },
          {
            id: "rc-antigravity-main",
            name: "Antigravity -> Main Exit",
            processName: "Antigravity.exe",
            exePath: null,
            ancestorName: null,
            targetHost: "api.openai.com",
            targetPort: 443,
            protocol: "tcp",
            expectedTarget: "main",
            notes: "IDE traffic must route via Main Exit",
            createdAt: "2026-11-26T15:01:00Z",
            updatedAt: "2026-11-26T15:01:00Z",
            lastStatus: null,
            lastActualTarget: null,
            lastMatchedRuleId: null,
            lastMatchedRuleName: null,
            lastRunAt: null,
          },
        ];
  store.ruleSets = [
    { tag: "geosite-private", cachedLocally: true, bytes: 18420, fallbackMode: false },
    { tag: "geosite-openai", cachedLocally: true, bytes: 6420, fallbackMode: false },
    { tag: "geosite-github", cachedLocally: true, bytes: 14200, fallbackMode: false },
    { tag: "geosite-cn", cachedLocally: true, bytes: 248120, fallbackMode: false },
  ];
  store.extraPorts = isRouter
    ? [
        {
          id: "p-10801",
          port: 10801,
          note: "SG Edge Direct",
          noteEn: "SG Edge Direct",
          target: "group:g-edge-sg-01-direct",
          enabled: true,
          allowLan: true,
          listenAddr: "0.0.0.0",
          protocol: "mixed",
          bypassRouteMode: true,
          exportToClients: true,
          machineId: "edge-sg-01",
          lane: "direct",
        },
        {
          id: "p-10802",
          port: 10802,
          note: "SG Edge CDN",
          noteEn: "SG Edge CDN",
          target: "group:g-edge-sg-01-cdn",
          enabled: true,
          allowLan: true,
          listenAddr: "0.0.0.0",
          protocol: "mixed",
          bypassRouteMode: true,
          exportToClients: true,
          machineId: "edge-sg-01",
          lane: "cdn",
        },
        {
          id: "p-10803",
          port: 10803,
          note: "JP Edge Direct",
          noteEn: "JP Edge Direct",
          target: "group:g-edge-jp-01-direct",
          enabled: true,
          allowLan: true,
          listenAddr: "0.0.0.0",
          protocol: "mixed",
          bypassRouteMode: true,
          exportToClients: true,
          machineId: "edge-jp-01",
          lane: "direct",
        },
        {
          id: "p-10804",
          port: 10804,
          note: "JP Edge CDN",
          noteEn: "JP Edge CDN",
          target: "group:g-edge-jp-01-cdn",
          enabled: true,
          allowLan: true,
          listenAddr: "0.0.0.0",
          protocol: "mixed",
          bypassRouteMode: true,
          exportToClients: true,
          machineId: "edge-jp-01",
          lane: "cdn",
        },
        {
          id: "p-10805",
          port: 10805,
          note: "HK Edge Direct",
          noteEn: "HK Edge Direct",
          target: "group:g-edge-hk-01-direct",
          enabled: true,
          allowLan: true,
          listenAddr: "0.0.0.0",
          protocol: "mixed",
          bypassRouteMode: true,
          exportToClients: true,
          machineId: "edge-hk-01",
          lane: "direct",
        },
        {
          id: "p-10806",
          port: 10806,
          note: "HK Edge CDN",
          noteEn: "HK Edge CDN",
          target: "group:g-edge-hk-01-cdn",
          enabled: true,
          allowLan: true,
          listenAddr: "0.0.0.0",
          protocol: "mixed",
          bypassRouteMode: true,
          exportToClients: true,
          machineId: "edge-hk-01",
          lane: "cdn",
        },
        {
          id: "p-10807",
          port: 10807,
          note: "US Edge Direct",
          noteEn: "US Edge Direct",
          target: "group:g-edge-us-01-direct",
          enabled: true,
          allowLan: true,
          listenAddr: "0.0.0.0",
          protocol: "mixed",
          bypassRouteMode: true,
          exportToClients: true,
          machineId: "edge-us-01",
          lane: "direct",
        },
        {
          id: "p-10808",
          port: 10808,
          note: "Gateway Home Direct",
          noteEn: "Gateway Home Direct",
          target: "direct",
          enabled: true,
          allowLan: true,
          listenAddr: "0.0.0.0",
          protocol: "mixed",
          bypassRouteMode: true,
          exportToClients: true,
          machineId: null,
          lane: "standalone",
        },
      ]
    : [];
  if (isRouter && store.settings.router) {
    store.settings.router = { ...store.settings.router, enabled: true };
    store.coreInfo = {
      ...store.coreInfo,
      binaryPath: "/etc/bypax/core/sing-box",
      dataDir: "/etc/bypax",
      portableMode: false,
      netguardArmed: false,
    };
  }

  store.appRules =
    sc === "empty"
      ? []
      : [
          {
            id: "app-antigravity",
            name: "Antigravity",
            enabled: true,
            priority: 1,
            presetId: "antigravity",
            processNames: ["Antigravity.exe", "language_server_windows_x64.exe"],
            pathPrefixes: [],
            pathContains: ["\\Programs\\Antigravity\\"],
            macBundlePaths: ["/Applications/Antigravity.app"],
            ignoredExternalChildren: [],
            includeChildren: true,
            domains: [
              { pattern: "*.googleapis.com", action: "proxy" },
              { pattern: "localhost", action: "direct" },
              { pattern: "telemetry.example.com", action: "reject" },
            ],
            dstCidrs: [],
            dstPorts: [443],
            protocols: ["tcp", "udp"],
            target: "main",
          },
          {
            id: "app-cursor",
            name: "Cursor",
            enabled: true,
            priority: 2,
            presetId: "cursor",
            processNames: ["Cursor.exe"],
            pathPrefixes: [],
            pathContains: ["\\Programs\\cursor\\"],
            macBundlePaths: ["/Applications/Cursor.app"],
            ignoredExternalChildren: [],
            includeChildren: true,
            domains: [{ pattern: "*.openai.com", action: "proxy" }],
            dstCidrs: [],
            dstPorts: [],
            protocols: ["tcp"],
            target: sc === "deleted-node" ? "node:n-deleted-999" : "follow",
          },
          {
            id: "app-discord",
            name: "Discord",
            enabled: false,
            priority: 3,
            presetId: "discord",
            processNames: ["Discord.exe"],
            pathPrefixes: [],
            pathContains: ["\\Discord\\"],
            macBundlePaths: ["/Applications/Discord.app"],
            ignoredExternalChildren: [],
            includeChildren: true,
            domains: [],
            dstCidrs: [],
            dstPorts: [],
            protocols: ["tcp", "udp"],
            target: "auto:US",
          },
          {
            id: "custom-terminal-git-ssh",
            name: "Terminal & Git / SSH",
            enabled: true,
            priority: 4,
            presetId: null,
            processNames: [
              "pwsh.exe",
              "git.exe",
              "ssh.exe",
              "powershell.exe",
              "cmd.exe",
              "curl.exe",
            ],
            pathPrefixes: [],
            pathContains: [],
            macBundlePaths: [],
            ignoredExternalChildren: [],
            includeChildren: true,
            domains: [],
            dstCidrs: [],
            dstPorts: [],
            protocols: ["tcp", "udp"],
            target: "follow",
          },
          {
            id: "app-steam",
            name: "Steam",
            enabled: true,
            priority: 5,
            presetId: "steam",
            processNames: ["steam.exe", "steamwebhelper.exe"],
            pathPrefixes: [],
            pathContains: ["\\Steam\\"],
            macBundlePaths: ["/Applications/Steam.app"],
            ignoredExternalChildren: [],
            includeChildren: true,
            domains: [],
            dstCidrs: [],
            dstPorts: [],
            protocols: ["tcp", "udp"],
            target: "direct",
          },
        ];

  store.coreInfo = {
    installed: sc !== "empty",
    running: sc !== "empty",
    version: sc === "empty" ? null : "1.14.11",
    binaryPath: isRouter
      ? "/etc/bypax/core/sing-box"
      : isMac
        ? "/Applications/Bypax.app/Contents/MacOS/sing-box"
        : "core/sing-box.exe",
    sha256: sc === "empty" ? null : "a4d912f9b38c6e1189f4e2a177c2d091",
    portableMode: !isMac && !isRouter,
    dataDir: isRouter
      ? "/etc/bypax"
      : isMac
        ? "~/Library/Application Support/Bypax"
        : "C:\\Tools\\Bypax\\bypax-data",
    netguardArmed: !isRouter && sc !== "empty",
    netguardRecoveredFromCrash: false,
  };

  const xrayInstalled = sc !== "empty" && sc !== "xray-missing";
  store.xrayInfo = {
    installed: xrayInstalled,
    running: xrayInstalled && store.coreInfo.running,
    version: xrayInstalled ? "26.11.9" : null,
    binaryPath: isRouter
      ? "/etc/bypax/core/xray"
      : isMac
        ? "/Applications/Bypax.app/Contents/MacOS/xray"
        : "core/xray.exe",
    sha256: xrayInstalled
      ? "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92"
      : null,
    activeBridges: xrayInstalled ? 1 : 0,
  };

  const legacyConflict = sc === "legacy-conflict";
  const serviceOff = sc === "service-off" || sc === "uac-cancel" || legacyConflict;
  store.captureMode = sc === "empty" || serviceOff ? "off" : "apps";
  store.settings.systemProxyEnabled = sc !== "empty";
  store.settings.appProxyEnabled = store.captureMode === "apps";
  store.settings.tunEnabled = false;
  store.settings.mainNodeId = sc === "empty" ? null : "n-jp-02";
  store.settings.serviceMode = serviceOff ? "off" : isMac ? "service" : "elevated_worker";

  const hvci = sc === "hvci";
  const missingDriver = sc === "missing-driver";
  store.serviceStatus = {
    platform: store.platform,
    mode: store.settings.serviceMode,
    installed: isMac ? !serviceOff : false,
    running: !serviceOff,
    connected: !serviceOff,
    elevated: !serviceOff,
    state: serviceOff ? "stopped" : "running",
    servicePid: serviceOff ? null : 3288,
    appProxyRunning: store.captureMode === "apps" && !hvci && !missingDriver,
    tunRunning: false,
    error: legacyConflict
      ? "Legacy background services detected: BypaxService"
      : hvci
        ? "Windows Security or Memory Integrity prevented WinDivert64.sys from loading."
        : missingDriver
          ? "WinDivert.dll or WinDivert64.sys is missing from runtime/windivert."
          : null,
    errorKind: legacyConflict
      ? "legacy_conflict"
      : hvci
        ? "hvci_blocked"
        : missingDriver
          ? "driver_missing"
          : null,
    legacyServices: legacyConflict ? ["BypaxService"] : [],
    conflictDetail: legacyConflict
      ? "Legacy background services detected: BypaxService"
      : null,
  };

  store.driverStatus = {
    platform: store.platform,
    elevated: !serviceOff,
    dllLoaded: !missingDriver,
    dllPath: missingDriver ? null : "runtime\\windivert\\WinDivert.dll",
    driverOpened: !hvci && !missingDriver,
    driverVersion: !hvci && !missingDriver ? "2.2.2-A" : null,
    error: store.serviceStatus.error,
    errorKind: store.serviceStatus.errorKind,
  };

  store.appProxyStatus = {
    running: store.serviceStatus.appProxyRunning,
    mode: isMac ? "macos_utun_path" : "windivert_zero_tun",
    activeRules: store.appRules.filter((r) => r.enabled).length,
    exemptPids: [3288, 4096],
    lastError: store.serviceStatus.error,
    errorKind: store.serviceStatus.errorKind,
    stats: {
      localDirectBytesTx: 2_100_000,
      localDirectBytesRx: 10_900_000,
      localDirectConnections: 14,
      localRejectConnections: 2,
      proxiedConnections: 42,
      activeProxiedConnections: 3,
      localConnections: [],
    },
  };

  store.externalChildren = isMac
    ? [
        {
          ruleId: "app-cursor",
          ruleName: "Cursor",
          appName: "Cursor",
          children: [
            { pid: 8810, name: "node", exePath: "/opt/homebrew/bin/node" },
            { pid: 8842, name: "uv", exePath: "/opt/homebrew/bin/uv" },
          ],
        },
      ]
    : [];

  store.cliInfo = isMac
    ? {
        ready: true,
        cliPath: "/Applications/Bypax.app/Contents/MacOS/bypax-cli",
        mcpConfigJson: JSON.stringify(
          {
            mcpServers: {
              bypax: {
                command: "/Applications/Bypax.app/Contents/MacOS/bypax-cli",
                args: ["mcp"],
              },
            },
          },
          null,
          2,
        ),
        cliExamples: [
          "bypax-cli ctl --json status",
          "bypax-cli ctl --json app list-rules",
          "bypax-cli doctor",
        ],
      }
    : store.cliInfo;

  store.connections =
    sc === "empty"
      ? []
      : [
          {
            id: "c-1",
            process: "node.exe",
            destination: "api.openai.com:443",
            inbound: "app-proxy-in",
            rule: "app_rule=Antigravity",
            chain: ["main-exit", "n-jp-02"],
            uploadBytes: 342_120,
            downloadBytes: 4_812_900,
            start: "2026-11-26T15:02:10Z",
            sourcePort: 54120,
            sourceKind: "app_proxy",
            ancestorApp: "Antigravity",
            ancestorChain: ["Antigravity.exe", "language_server_windows_x64.exe", "node.exe"],
            pid: 8810,
            appRuleName: "Antigravity",
            originExpired: false,
            localAction: null,
          },
          {
            id: "c-2",
            process: "chrome.exe",
            destination: "github.com:443",
            inbound: "mixed-in",
            rule: "rule_set=[geosite-github] => n-jp-02",
            chain: ["n-jp-02"],
            uploadBytes: 128_400,
            downloadBytes: 2_310_000,
            start: "2026-11-26T15:01:44Z",
            sourceKind: "sys_proxy",
            ancestorApp: null,
            ancestorChain: ["chrome.exe"],
            pid: 2110,
            appRuleName: null,
            originExpired: false,
            localAction: null,
          },
          {
            id: "c-3",
            process: "Discord.exe",
            destination: "gateway.discord.gg:443",
            inbound: "app-proxy-in",
            rule: "app_rule=Discord",
            chain: ["auto-us", "n-us-01"],
            uploadBytes: 86_200,
            downloadBytes: 912_000,
            start: "2026-11-26T15:00:12Z",
            sourcePort: 54198,
            sourceKind: "app_proxy",
            ancestorApp: "Discord",
            ancestorChain: ["Discord.exe"],
            pid: 9320,
            appRuleName: "Discord",
            originExpired: false,
            localAction: null,
          },
          {
            id: "c-4",
            process: "steam.exe",
            destination: "static-gslb-cm.sycontroller.com:80",
            inbound: "App Proxy",
            rule: "Steam",
            chain: ["local_direct"],
            uploadBytes: 42_000,
            downloadBytes: 2_840_000,
            start: "2026-11-26T15:03:05Z",
            sourceKind: "app_proxy",
            ancestorApp: "Steam",
            ancestorChain: ["Steam", "steam.exe"],
            pid: 4120,
            appRuleName: "Steam",
            originExpired: false,
            localAction: "local_direct",
          },
          {
            id: "c-4b",
            process: "steam.exe",
            destination: "xz.sycontroller.com:80",
            inbound: ":10808",
            rule: "inbound=in-10808 && (process_name=[steam.exe steamwebhelper.exe] || process_path_regex=[(?i)\\\\Steam\\\\]) => route(direct)",
            chain: ["direct"],
            uploadBytes: 18_400,
            downloadBytes: 1_014_000,
            start: "2026-11-26T15:03:11Z",
            sourceKind: "sys_proxy",
            originExpired: false,
            localAction: null,
          },
          {
            id: "c-5",
            process: "Antigravity.exe",
            destination: "telemetry.example.com:443",
            inbound: "App Proxy",
            rule: "Antigravity",
            chain: ["local_reject"],
            uploadBytes: 0,
            downloadBytes: 0,
            start: "2026-11-26T15:03:18Z",
            sourceKind: "app_proxy",
            ancestorApp: "Antigravity",
            ancestorChain: ["Antigravity.exe"],
            pid: 4120,
            appRuleName: "Antigravity",
            originExpired: false,
            localAction: "local_reject",
          },
          {
            id: "c-6",
            process: "",
            destination: "cdn.jsdelivr.net:443",
            inbound: "app-proxy-in",
            rule: "final",
            chain: ["main-exit", "n-jp-02"],
            uploadBytes: 12_400,
            downloadBytes: 245_000,
            start: "2026-11-26T14:58:10Z",
            sourceKind: "app_proxy",
            originExpired: true,
            localAction: null,
          },
        ];

  store.logs = [
    { timestamp: "2026-11-26T15:00:01Z", level: "INFO", message: "Bypax runtime initialized (preview mode)" },
    { timestamp: "2026-11-26T15:00:02Z", level: "INFO", message: "App Proxy attached (4 active rules)" },
    { timestamp: "2026-11-26T15:03:05Z", level: "INFO", message: "app-proxy: local_direct [Steam] Steam > steam.exe -> static-gslb-cm.sycontroller.com:80" },
    { timestamp: "2026-11-26T15:01:44Z", level: "INFO", message: "inbound/mixed: github.com:443 -> n-jp-02" },
    { timestamp: "2026-11-26T15:02:10Z", level: "INFO", message: "app-proxy: Antigravity > node.exe api.openai.com:443 -> main-exit" },
  ];

  store.appUpdateState =
    sc === "update-ready"
      ? {
          stage: "ready_to_restart",
          targetVersion: "0.2.0",
          targetTag: "v0.2.0",
          assetName: "bypax-v0.2.0-x86_64-windows-portable.zip",
          assetKind: "portable_zip",
          downloadedBytes: 28_450_000,
          totalBytes: 28_450_000,
          percent: 100,
          via: "local_proxy",
          sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        }
      : { stage: "idle", downloadedBytes: 0 };
}

export const mockBackend = {
  getBootstrapState(): BootstrapPayload {
    ensureInit();
    return {
      appVersion: "0.1.0",
      platform: store.platform,
      runtimeKind: store.runtimeKind,
      captureMode: store.captureMode,
      coreInfo: { ...store.coreInfo },
      xrayInfo: { ...store.xrayInfo },
      settings: {
        ...store.settings,
        router: store.settings.router ? { ...store.settings.router } : undefined,
      },
      nodes: store.nodes.map((n) => ({ ...n })),
      chains: store.chains.map((c) => ({ ...c, hops: [...c.hops] })),
      groups: store.groups.map((g) => ({ ...g, members: [...g.members] })),
      groupStates: store.liveGroupStates.map((s) => ({
        ...s,
        unhealthyMembers: s.unhealthyMembers ? [...s.unhealthyMembers] : [],
        memberDelays: s.memberDelays ? { ...s.memberDelays } : undefined,
      })),
      subscriptions: store.subscriptions.map((s) => ({ ...s })),
      subscriptionUndos: Object.entries(store.subscriptionUndos).map(([subId, snap]) => ({
        subscriptionId: subId,
        savedAt: snap.savedAt,
        previousNodeCount: snap.nodes.length,
      })),
      rules: store.rules.map((r) => ({ ...r })),
      routeRegressionCases: store.routeRegressionCases.map((c) => ({ ...c })),
      extraPorts: store.extraPorts.map((p) => ({ ...p })),
      ruleSets: store.ruleSets.map((rs) => ({ ...rs })),
      compiled: buildCompiled(),
      logs: store.logs.map((l) => ({ ...l })),
      gatewayStatus: store.runtimeKind === "router" ? buildMockGatewayStatus() : null,
      appUpdateState: { ...store.appUpdateState },
      lastUpdateResult: null,
      appRules: store.appRules.map((r) => ({ ...r, domains: r.domains.map((d) => ({ ...d })) })),
      appPresets: buildPresets(),
      serviceStatus: { ...store.serviceStatus },
      driverStatus: { ...store.driverStatus },
      appProxyStatus: { ...store.appProxyStatus, stats: { ...store.appProxyStatus.stats } },
      externalChildren: store.externalChildren.map((c) => ({ ...c, children: [...c.children] })),
      cliInfo: { ...store.cliInfo },
    };
  },

  getGatewayStatus(): GatewayStatusDto {
    ensureInit();
    return buildMockGatewayStatus();
  },

  syncGeoAndRulesets(): GeoSyncReport {
    ensureInit();
    return {
      chinaV4Count: 8240,
      chinaV6Count: 2910,
      ruleSets: store.ruleSets.map((r) => ({ ...r })),
      errors: [],
    };
  },

  listGroups(): OutboundGroup[] {
    ensureInit();
    return store.groups.map((g) => ({ ...g, members: [...g.members] }));
  },

  saveGroup(group: OutboundGroup): GroupMutationResult {
    ensureInit();
    const idx = store.groups.findIndex((g) => g.id === group.id);
    if (idx >= 0) store.groups[idx] = { ...group, members: [...group.members] };
    else store.groups.push({ ...group, members: [...group.members] });
    const first = group.members[0] ?? null;
    const stIdx = store.liveGroupStates.findIndex((s) => s.groupId === group.id);
    if (stIdx < 0 && first) {
      store.liveGroupStates.push({
        groupId: group.id,
        outboundTag: `grp-${group.id}`,
        activeMember: first,
        autoWinner: null,
        delayMs: store.nodes.find((n) => n.id === first)?.realDelayMs ?? 65,
        failedOver: false,
        unhealthyMembers: [],
        lastCheckedAt: Math.floor(Date.now() / 1000),
      });
    }
    return {
      groups: store.groups.map((g) => ({ ...g, members: [...g.members] })),
      compiled: buildCompiled(),
    };
  },

  deleteGroup(id: string): GroupMutationResult {
    ensureInit();
    const targetRef = `group:${id}`;
    store.groups = store.groups.filter((g) => g.id !== id);
    store.liveGroupStates = store.liveGroupStates.filter((s) => s.groupId !== id);
    if (store.settings.dnsRemoteDetour === targetRef) {
      store.settings = { ...store.settings, dnsRemoteDetour: "main" };
    }
    if (store.settings.mainNodeId === targetRef) {
      store.settings = {
        ...store.settings,
        mainNodeId: store.nodes[0]?.id ?? null,
      };
    }
    return {
      groups: store.groups.map((g) => ({ ...g, members: [...g.members] })),
      compiled: buildCompiled(),
    };
  },

  selectGroupMember(
    groupId: string,
    member: string,
  ): { groupId: string; outboundTag: string; selected: string } {
    ensureInit();
    const outboundTag = `grp-${groupId}`;
    const grp = store.groups.find((g) => g.id === groupId);
    const isFailedOver =
      grp?.kind === "fallback" && grp.members.length > 0 && grp.members[0] !== member;
    const delayMs = store.nodes.find((n) => n.id === member)?.realDelayMs ?? 65;
    const existing = store.liveGroupStates.find((s) => s.groupId === groupId);
    if (existing) {
      existing.activeMember = member;
      existing.delayMs = delayMs;
      existing.failedOver = Boolean(isFailedOver);
    } else {
      store.liveGroupStates.push({
        groupId,
        outboundTag,
        activeMember: member,
        autoWinner: null,
        delayMs,
        failedOver: Boolean(isFailedOver),
        unhealthyMembers: [],
        lastCheckedAt: Math.floor(Date.now() / 1000),
      });
    }
    return { groupId, outboundTag, selected: member };
  },

  probeGroupNow(groupId: string): LiveGroupStatus[] {
    ensureInit();
    const grp = store.groups.find((g) => g.id === groupId);
    if (grp && grp.members.length > 0) {
      const healthy = grp.members.find((m) => {
        const n = store.nodes.find((x) => x.id === m);
        return !n || (n.realDelayMs ?? 50) > 0;
      });
      const chosen = healthy ?? grp.members[0];
      const delayMs = store.nodes.find((n) => n.id === chosen)?.realDelayMs ?? 58;
      const unhealthy = grp.members.filter((m) => {
        const n = store.nodes.find((x) => x.id === m);
        return n && n.realDelayMs != null && n.realDelayMs < 0;
      });
      const memberDelays: Record<string, number> = {};
      for (const m of grp.members) {
        const n = store.nodes.find((x) => x.id === m);
        if (n && n.realDelayMs != null && n.realDelayMs > 0) {
          memberDelays[m] = n.realDelayMs;
        }
      }
      const existing = store.liveGroupStates.find((s) => s.groupId === groupId);
      const next: LiveGroupStatus = {
        groupId,
        outboundTag: `grp-${groupId}`,
        activeMember: chosen,
        autoWinner: grp.kind === "auto_selector" ? chosen : null,
        delayMs,
        failedOver: grp.kind === "fallback" && chosen !== grp.members[0],
        unhealthyMembers: unhealthy,
        memberDelays,
        lastCheckedAt: Math.floor(Date.now() / 1000),
      };
      if (existing) Object.assign(existing, next);
      else store.liveGroupStates.push(next);
    }
    return store.liveGroupStates.map((s) => ({
      ...s,
      unhealthyMembers: s.unhealthyMembers ? [...s.unhealthyMembers] : [],
      memberDelays: s.memberDelays ? { ...s.memberDelays } : undefined,
    }));
  },

  exportSubscriptionUrl(host?: string, format = "base64"): SubscriptionExportUrlDto {
    ensureInit();
    const h = host?.trim() || store.settings.router?.exportHost || "router.local";
    const p = store.settings.router?.webPort ?? 8880;
    return {
      url: `http://${h}:${p}/api/v1/export/subscription?token=demo-preview-sub-token&format=${encodeURIComponent(format)}`,
      format,
    };
  },

  listRulePresets(): RulePresetSpec[] {
    return [
      {
        id: "r-openai",
        category: "ai",
        title: "OpenAI / ChatGPT",
        titleEn: "OpenAI / ChatGPT",
        description: "openai.com, chatgpt.com",
        patterns: ["openai.com", "chatgpt.com"],
        processNames: [],
        ruleSet: "geosite-openai",
        defaultTarget: "auto:US",
        defaultPriority: 15,
      },
      {
        id: "r-anthropic",
        category: "ai",
        title: "Claude / Anthropic",
        titleEn: "Claude / Anthropic",
        description: "anthropic.com, claude.ai",
        patterns: ["anthropic.com", "claude.ai"],
        processNames: [],
        ruleSet: "geosite-anthropic",
        defaultTarget: "auto:US",
        defaultPriority: 16,
      },
      {
        id: "r-youtube",
        category: "media",
        title: "YouTube",
        titleEn: "YouTube",
        description: "youtube.com, googlevideo.com",
        patterns: ["youtube.com", "googlevideo.com"],
        processNames: [],
        ruleSet: "geosite-youtube",
        defaultTarget: "main",
        defaultPriority: 22,
      },
    ];
  },

  importNodes(payload: string, groupName = "Imported"): ImportSummary {
    ensureInit();
    const rawLines = payload
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
    const added: NodeIR[] = [];
    const warnings: string[] = [];
    let skipped = 0;

    const inferMockRegion = (text: string): string => {
      const up = text.toUpperCase();
      for (const code of ["US", "JP", "HK", "SG", "AU", "DE", "UK", "TW", "KR"]) {
        if (new RegExp(`(^|[^A-Z])${code}([^A-Z]|$)`).test(up)) return code;
      }
      return "OTHER";
    };

    rawLines.forEach((line, idx) => {
      const lower = line.toLowerCase();
      const hashIdx = line.indexOf("#");
      const bodyPart = hashIdx >= 0 ? line.slice(0, hashIdx) : line;
      let remark = "";
      if (hashIdx >= 0) {
        try {
          remark = decodeURIComponent(line.slice(hashIdx + 1)).trim();
        } catch {
          remark = line.slice(hashIdx + 1).trim();
        }
      }

      let protocol: NodeIR["protocol"] | null = null;
      let server = "";
      let port = 443;
      let username: string | undefined;
      let password: string | undefined;
      let tlsEnabled = false;
      let queryParams: URLSearchParams | null = null;
      const qIdx = bodyPart.indexOf("?");
      if (qIdx >= 0) {
        queryParams = new URLSearchParams(bodyPart.slice(qIdx + 1));
      }

      if (lower.startsWith("http://") || lower.startsWith("https://")) {
        protocol = "http";
        tlsEnabled = lower.startsWith("https://");
        const rest = bodyPart.slice(tlsEnabled ? 8 : 7).split("?")[0];
        const atIdx = rest.lastIndexOf("@");
        const hp = (atIdx >= 0 ? rest.slice(atIdx + 1) : rest).split("/")[0];
        if (atIdx >= 0) {
          const ui = rest.slice(0, atIdx);
          const ci = ui.indexOf(":");
          username = ci >= 0 ? ui.slice(0, ci) : ui;
          password = ci >= 0 ? ui.slice(ci + 1) : undefined;
        }
        const colonCount = (hp.match(/:/g) ?? []).length;
        if (atIdx < 0 && colonCount >= 3 && !hp.startsWith("[")) {
          const parts = hp.split(":");
          server = parts[0];
          port = Number.parseInt(parts[1], 10) || (tlsEnabled ? 443 : 8080);
          username = parts[2];
          password = parts.slice(3).join(":");
        } else if (hp.includes(":")) {
          const lastC = hp.lastIndexOf(":");
          server = hp.slice(0, lastC).replace(/^\[|\]$/g, "");
          port = Number.parseInt(hp.slice(lastC + 1), 10) || (tlsEnabled ? 443 : 8080);
        } else {
          server = hp;
          port = tlsEnabled ? 443 : 8080;
        }
      } else if (
        lower.startsWith("socks://") ||
        lower.startsWith("socks5://") ||
        lower.startsWith("socks5h://") ||
        lower.startsWith("socks4://") ||
        lower.startsWith("socks4a://")
      ) {
        protocol = "socks";
        const rest = bodyPart.slice(bodyPart.indexOf("://") + 3).split("?")[0];
        const atIdx = rest.lastIndexOf("@");
        const hp = (atIdx >= 0 ? rest.slice(atIdx + 1) : rest).split("/")[0];
        const lastC = hp.lastIndexOf(":");
        server = (lastC >= 0 ? hp.slice(0, lastC) : hp).replace(/^\[|\]$/g, "");
        port = lastC >= 0 ? Number.parseInt(hp.slice(lastC + 1), 10) || 1080 : 1080;
      } else if (lower.includes("://")) {
        if (lower.startsWith("vless://")) protocol = "vless";
        else if (lower.startsWith("vmess://")) protocol = "vmess";
        else if (lower.startsWith("trojan://")) protocol = "trojan";
        else if (lower.startsWith("ss://")) protocol = "shadowsocks";
        else if (lower.startsWith("hysteria2://") || lower.startsWith("hy2://")) protocol = "hysteria2";
        else if (lower.startsWith("tuic://")) protocol = "tuic";
        else if (lower.startsWith("anytls://")) protocol = "anytls";
        else if (lower.startsWith("wg://") || lower.startsWith("wireguard://")) protocol = "wireguard";
        if (protocol) {
          const rest = bodyPart.slice(bodyPart.indexOf("://") + 3).split("?")[0];
          const atIdx = rest.lastIndexOf("@");
          const hp = (atIdx >= 0 ? rest.slice(atIdx + 1) : rest).split("/")[0];
          const lastC = hp.lastIndexOf(":");
          server = (lastC >= 0 ? hp.slice(0, lastC) : hp).replace(/^\[|\]$/g, "") || `edge-${idx + 1}.example.com`;
          port = lastC >= 0 ? Number.parseInt(hp.slice(lastC + 1), 10) || 443 : 443;
        }
      } else if (/^[^\s/:@]+:\d{1,5}(?::[^\s]+)?$/.test(bodyPart)) {
        const parts = bodyPart.split(":");
        const pNum = Number.parseInt(parts[1], 10);
        if (pNum >= 1 && pNum <= 65535 && (parts[0].includes(".") || parts[0] === "localhost")) {
          protocol = "http";
          server = parts[0];
          port = pNum;
          if (parts.length >= 4) {
            username = parts[2];
            password = parts.slice(3).join(":");
          }
        }
      }

      if (!protocol || !server) {
        skipped += 1;
        warnings.push(`Unsupported line: ${line.slice(0, 48)}`);
        return;
      }

      const finalRemark = remark || `${server}:${port}`;
      const rawType = queryParams?.get("type")?.trim().toLowerCase() || "";
      const normType = rawType === "splithttp" ? "xhttp" : rawType;
      const secParam = queryParams?.get("security")?.trim().toLowerCase() || "";
      const echParam = queryParams?.get("ech")?.trim() || null;
      const spxParam = queryParams?.get("spx")?.trim() || null;
      const pcsParam = queryParams?.get("pcs")?.trim() || null;
      const vcnParam = queryParams?.get("vcn")?.trim() || null;
      const pbkParam = queryParams?.get("pbk")?.trim() || undefined;
      const sidParam = queryParams?.get("sid")?.trim() || undefined;
      const sniParam = queryParams?.get("sni")?.trim() || server;
      const fpParam = queryParams?.get("fp")?.trim() || undefined;
      const encParam = queryParams?.get("encryption")?.trim() || null;
      const hasTls =
        tlsEnabled ||
        secParam === "tls" ||
        secParam === "reality" ||
        Boolean(echParam) ||
        Boolean(pbkParam);

      added.push({
        id: `n-${protocol}-${Date.now()}-${idx}`,
        protocol,
        remark: finalRemark,
        server,
        port,
        group: groupName || "Imported",
        region: inferMockRegion(`${finalRemark} ${server}`),
        username,
        password,
        vlessEncryption:
          protocol === "vless" && encParam && encParam.toLowerCase() !== "none"
            ? encParam
            : undefined,
        tls: hasTls
          ? {
              enabled: true,
              serverName: sniParam,
              insecure: queryParams?.get("insecure") === "1",
              alpn: [],
              fingerprint: fpParam,
              realityPublicKey: pbkParam,
              realityShortId: sidParam,
              realitySpiderX: spxParam,
              echConfigList: echParam,
              pinnedPeerCertSha256: pcsParam,
              verifyPeerCertByName: vcnParam,
            }
          : undefined,
        transport:
          normType && normType !== "tcp"
            ? {
                transportType: normType,
                path: queryParams?.get("path") || "/",
                host: queryParams?.get("host") || undefined,
                serviceName: queryParams?.get("serviceName") || undefined,
                mode: queryParams?.get("mode") || null,
                extra: queryParams?.get("extra") || null,
                headers: {},
              }
            : undefined,
        wgLocalAddress: [],
        realDelayMs: 65 + idx * 24,
        rawUri: line,
        createdAt: new Date().toISOString(),
      });
    });

    if (added.length > 0) {
      store.nodes = [...store.nodes, ...added];
      if (!store.settings.mainNodeId && store.nodes.length > 0) {
        store.settings.mainNodeId = store.nodes[0].id;
      }
    }
    return { nodes: added, skipped, warnings };
  },

  saveNode(node: NodeIR): NodeIR {
    ensureInit();
    const cleanServer = node.server.trim().replace(/^\[|\]$/g, "");
    if (!cleanServer) {
      throw new Error("Server host cannot be empty");
    }
    const cleanPort = Number(node.port) || 0;
    if (cleanPort < 1 || cleanPort > 65535) {
      throw new Error("Server port must be between 1 and 65535");
    }
    const saved: NodeIR = {
      ...node,
      id: node.id?.trim() || `n-${node.protocol}-${Date.now().toString(36)}`,
      server: cleanServer,
      port: cleanPort,
      remark: node.remark?.trim() || `${cleanServer}:${cleanPort}`,
      group: node.group?.trim() || "Manual",
      region: node.region?.trim() ? node.region.trim().toUpperCase() : "OTHER",
      wgLocalAddress: node.wgLocalAddress ?? [],
      createdAt: node.createdAt || new Date().toISOString(),
    };
    const exists = store.nodes.some((n) => n.id === saved.id);
    store.nodes = exists
      ? store.nodes.map((n) => (n.id === saved.id ? saved : n))
      : [...store.nodes, saved];
    if (!store.settings.mainNodeId) {
      store.settings.mainNodeId = saved.id;
    }
    return saved;
  },

  importSubscription(
    name: string,
    url: string,
    autoUpdateHours = 24,
    userAgent?: string,
  ): SubscriptionGroup {
    ensureInit();
    const cleanName = name.trim() || "Subscription";
    const cleanUrl = url.trim();
    const seq = ++mockSubSeq;
    const sub: SubscriptionGroup = {
      id: `sub-${Date.now().toString(36)}-${seq}`,
      name: cleanName,
      url: cleanUrl,
      autoUpdateHours,
      lastUpdated: new Date().toISOString(),
      nodeCount: 2,
      groupBy: null,
      groupRule: null,
      userAgent: userAgent?.trim() || null,
    };
    store.subscriptions = [...store.subscriptions, sub];
    const extra: NodeIR[] = [
      {
        id: `n-sub-${Date.now()}-${seq}-1`,
        protocol: "vless",
        remark: `US ${cleanName}-Edge-01 REALITY`,
        server: "edge01.sub-demo.example",
        port: 443,
        group: cleanName,
        subscriptionId: sub.id,
        region: "US",
        wgLocalAddress: [],
        realDelayMs: 95,
        createdAt: new Date().toISOString(),
      },
      {
        id: `n-sub-${Date.now()}-${seq}-2`,
        protocol: "hysteria2",
        remark: `US ${cleanName}-Edge-01 HY2-8443`,
        server: "edge01.sub-demo.example",
        port: 8443,
        group: cleanName,
        subscriptionId: sub.id,
        region: "US",
        wgLocalAddress: [],
        realDelayMs: 82,
        createdAt: new Date().toISOString(),
      },
    ];
    store.nodes = [...store.nodes, ...extra];
    return sub;
  },

  refreshSubscription(id: string): SubscriptionGroup {
    ensureInit();
    const existing = store.subscriptions.find((s) => s.id === id);
    if (!existing) throw new Error("Subscription not found");
    const rev = (store.subscriptionRevisions[id] ?? 0) + 1;
    store.subscriptionRevisions[id] = rev;
    const updated: SubscriptionGroup = {
      ...existing,
      lastUpdated: new Date().toISOString(),
      nodeCount: store.nodes.filter((n) =>
        n.subscriptionId ? n.subscriptionId === existing.id : n.group === existing.name,
      ).length,
    };
    store.subscriptions = store.subscriptions.map((s) => (s.id === id ? updated : s));
    return updated;
  },

  previewSubscriptionRefresh(id: string): SubscriptionRefreshPreview {
    ensureInit();
    const sub = store.subscriptions.find((s) => s.id === id);
    if (!sub) throw new Error("Subscription not found");

    const ownedNodes = store.nodes.filter((n) =>
      n.subscriptionId ? n.subscriptionId === sub.id : n.group === sub.name,
    );
    const rev = store.subscriptionRevisions[sub.id] ?? 1;
    const baseRevision = `r${rev}:mock-${ownedNodes.length}`;
    const previewToken = `prev-mock-${++mockPreviewSeq}`;

    // Build realistic simulated diff for preview (add 1 node, update port on 1st node, remove last node when >= 2).
    const nextNodes: NodeIR[] = [];
    const added: SubscriptionNodeSummary[] = [];
    const removed: SubscriptionNodeSummary[] = [];
    const changed: SubscriptionNodeChange[] = [];
    let unchangedCount = 0;

    ownedNodes.forEach((node, idx) => {
      if (idx === 0) {
        const nextPort = node.port === 443 ? 8443 : 443;
        const updatedNode: NodeIR = {
          ...node,
          port: nextPort,
          subscriptionId: sub.id,
          group: sub.name,
        };
        nextNodes.push(updatedNode);
        changed.push({
          nodeId: node.id,
          before: {
            id: node.id,
            remark: node.remark,
            protocol: node.protocol,
            server: node.server,
            port: node.port,
            region: node.region,
          },
          after: {
            id: updatedNode.id,
            remark: updatedNode.remark,
            protocol: updatedNode.protocol,
            server: updatedNode.server,
            port: updatedNode.port,
            region: updatedNode.region,
          },
          changes: [{ field: "port", before: String(node.port), after: String(nextPort) }],
        });
      } else if (ownedNodes.length >= 2 && idx === ownedNodes.length - 1) {
        removed.push({
          id: node.id,
          remark: node.remark,
          protocol: node.protocol,
          server: node.server,
          port: node.port,
          region: node.region,
        });
      } else {
        nextNodes.push({ ...node, subscriptionId: sub.id, group: sub.name });
        unchangedCount += 1;
      }
    });

    const newNode: NodeIR = {
      id: `n-tw-new-${mockPreviewSeq}`,
      protocol: "vless",
      remark: "TW Taipei-01 REALITY",
      server: "taipei01.edge-relay.example",
      port: 443,
      group: sub.name,
      subscriptionId: sub.id,
      region: "TW",
      wgLocalAddress: [],
      realDelayMs: 46,
      createdAt: new Date().toISOString(),
    };
    nextNodes.push(newNode);
    added.push({
      id: newNode.id,
      remark: newNode.remark,
      protocol: newNode.protocol,
      server: newNode.server,
      port: newNode.port,
      region: newNode.region,
    });

    const affectedMap = new Map<string, { impact: "removed" | "changed"; remark: string }>();
    for (const r of removed) affectedMap.set(r.id, { impact: "removed", remark: r.remark });
    for (const c of changed) affectedMap.set(c.nodeId, { impact: "changed", remark: c.before.remark });

    const affectedReferences: SubscriptionAffectedReference[] = [];
    if (store.settings.mainNodeId && affectedMap.has(store.settings.mainNodeId)) {
      const hit = affectedMap.get(store.settings.mainNodeId)!;
      affectedReferences.push({
        kind: "main_exit",
        targetId: "main",
        targetName: "Main Exit",
        nodeId: store.settings.mainNodeId,
        nodeRemark: hit.remark,
        impact: hit.impact,
      });
    }
    for (const r of store.rules) {
      const hit = affectedMap.get(r.target);
      if (hit) {
        affectedReferences.push({
          kind: "routing_rule",
          targetId: r.id,
          targetName: r.titleEn || r.title,
          nodeId: r.target,
          nodeRemark: hit.remark,
          impact: hit.impact,
        });
      }
    }
    for (const ar of store.appRules) {
      const rawId = ar.target.startsWith("node:") ? ar.target.slice(5) : ar.target;
      const hit = affectedMap.get(rawId);
      if (hit) {
        affectedReferences.push({
          kind: "app_rule",
          targetId: ar.id,
          targetName: ar.name,
          nodeId: rawId,
          nodeRemark: hit.remark,
          impact: hit.impact,
        });
      }
    }
    for (const ch of store.chains) {
      for (const hop of new Set(ch.hops)) {
        const hit = affectedMap.get(hop);
        if (hit) {
          affectedReferences.push({
            kind: "proxy_chain",
            targetId: ch.id,
            targetName: ch.name,
            nodeId: hop,
            nodeRemark: hit.remark,
            impact: hit.impact,
          });
        }
      }
    }

    store.subscriptionPreviews[previewToken] = {
      previewToken,
      subscriptionId: sub.id,
      baseRevision,
      nextNodes,
    };

    return {
      previewToken,
      subscriptionId: sub.id,
      subscriptionName: sub.name,
      baseRevision,
      fetchedVia: "preview_mock",
      totalIncoming: nextNodes.length,
      unchangedCount,
      added,
      removed,
      changed,
      affectedReferences,
      requiresLegacyDisambiguation: false,
      legacyAmbiguity: null,
      warnings: [],
    };
  },

  commitSubscriptionRefresh(id: string, previewToken: string): SubscriptionCommitResult {
    ensureInit();
    const staged = store.subscriptionPreviews[previewToken];
    if (!staged || staged.subscriptionId !== id) {
      throw new Error("STALE_PREVIEW: Preview expired or already consumed; please recalculate preview");
    }
    const sub = store.subscriptions.find((s) => s.id === id);
    if (!sub) throw new Error("Subscription not found");

    const ownedNodes = store.nodes.filter((n) =>
      n.subscriptionId ? n.subscriptionId === sub.id : n.group === sub.name,
    );
    const curRev = `r${store.subscriptionRevisions[sub.id] ?? 1}:mock-${ownedNodes.length}`;
    if (curRev !== staged.baseRevision) {
      throw new Error(
        `STALE_PREVIEW: Subscription changed since preview was generated (expected ${staged.baseRevision}, current ${curRev}); please recalculate preview`,
      );
    }

    const now = new Date().toISOString();
    const mainInSub = Boolean(
      store.settings.mainNodeId && ownedNodes.some((n) => n.id === store.settings.mainNodeId),
    );
    store.subscriptionUndos[sub.id] = {
      subscription: { ...sub },
      nodes: ownedNodes.map((n) => ({ ...n })),
      previousMainNodeId: store.settings.mainNodeId ?? null,
      mainInSub,
      savedAt: now,
    };

    const others = store.nodes.filter((n) =>
      n.subscriptionId ? n.subscriptionId !== sub.id : n.group !== sub.name,
    );
    store.nodes = [...others, ...staged.nextNodes.map((n) => ({ ...n }))];
    if (
      mainInSub &&
      store.settings.mainNodeId &&
      !store.nodes.some((n) => n.id === store.settings.mainNodeId)
    ) {
      store.settings.mainNodeId = staged.nextNodes[0]?.id ?? store.nodes[0]?.id ?? null;
    }

    const updated: SubscriptionGroup = {
      ...sub,
      lastUpdated: now,
      nodeCount: staged.nextNodes.length,
    };
    store.subscriptions = store.subscriptions.map((s) => (s.id === id ? updated : s));
    store.subscriptionRevisions[sub.id] = (store.subscriptionRevisions[sub.id] ?? 1) + 1;
    for (const key of Object.keys(store.subscriptionPreviews)) {
      if (store.subscriptionPreviews[key].subscriptionId === sub.id) {
        delete store.subscriptionPreviews[key];
      }
    }

    return {
      subscription: updated,
      undoInfo: {
        subscriptionId: sub.id,
        savedAt: now,
        previousNodeCount: ownedNodes.length,
      },
      appliedNodes: updated.nodeCount,
    };
  },

  cancelSubscriptionPreview(previewToken: string): boolean {
    ensureInit();
    if (previewToken in store.subscriptionPreviews) {
      delete store.subscriptionPreviews[previewToken];
      return true;
    }
    return false;
  },

  undoSubscriptionRefresh(id: string): SubscriptionUndoResult {
    ensureInit();
    const snap = store.subscriptionUndos[id];
    if (!snap) {
      throw new Error("No previous subscription snapshot available to undo");
    }
    const currentSub = store.subscriptions.find((s) => s.id === id);
    if (!currentSub) throw new Error("Subscription not found");

    const others = store.nodes.filter((n) =>
      n.subscriptionId ? n.subscriptionId !== id : n.group !== currentSub.name,
    );
    const restoredNodes = snap.nodes.map((n) => ({
      ...n,
      subscriptionId: id,
      group: currentSub.name,
    }));
    store.nodes = [...others, ...restoredNodes];
    let restoredMainNodeId: string | null = null;
    if (
      snap.mainInSub &&
      snap.previousMainNodeId &&
      restoredNodes.some((n) => n.id === snap.previousMainNodeId)
    ) {
      store.settings.mainNodeId = snap.previousMainNodeId;
      restoredMainNodeId = snap.previousMainNodeId;
    }

    const restoredSub: SubscriptionGroup = {
      ...currentSub,
      nodeCount: restoredNodes.length,
      lastUpdated: snap.subscription.lastUpdated ?? null,
    };
    store.subscriptions = store.subscriptions.map((s) => (s.id === id ? restoredSub : s));
    delete store.subscriptionUndos[id];
    store.subscriptionRevisions[id] = (store.subscriptionRevisions[id] ?? 1) + 1;

    return {
      subscription: restoredSub,
      restoredNodes: restoredNodes.length,
      restoredMainNodeId,
    };
  },

  resolveLegacySubscriptionOwnership(_id: string, _claimUnowned: boolean): number {
    ensureInit();
    return 0;
  },

  listSubscriptionUndos(): SubscriptionUndoInfo[] {
    ensureInit();
    return Object.entries(store.subscriptionUndos).map(([subId, snap]) => ({
      subscriptionId: subId,
      savedAt: snap.savedAt,
      previousNodeCount: snap.nodes.length,
    }));
  },

  listRouteRegressionCases(): RouteRegressionCase[] {
    ensureInit();
    return store.routeRegressionCases.map((c) => ({ ...c }));
  },

  saveRouteRegressionCase(testCase: RouteRegressionCase): RouteRegressionCase {
    ensureInit();
    const name = testCase.name.trim();
    const targetHost = testCase.targetHost.trim();
    if (!name) throw new Error("Test case name cannot be empty");
    if (!targetHost) throw new Error("Target host or IP cannot be empty");
    const now = new Date().toISOString();
    const existing = store.routeRegressionCases.find((c) => c.id === testCase.id);
    const saved: RouteRegressionCase = {
      ...testCase,
      id: testCase.id?.trim() || `rc-mock-${++mockCaseSeq}`,
      name,
      processName: testCase.processName?.trim() || null,
      exePath: testCase.exePath?.trim() || null,
      ancestorName: testCase.ancestorName?.trim() || null,
      targetHost,
      targetPort: testCase.targetPort > 0 ? testCase.targetPort : 443,
      protocol: testCase.protocol || "tcp",
      expectedTarget: testCase.expectedTarget.trim() || "direct",
      notes: testCase.notes?.trim() || null,
      createdAt: existing?.createdAt || testCase.createdAt || now,
      updatedAt: now,
      lastStatus: testCase.lastStatus ?? existing?.lastStatus ?? null,
      lastActualTarget: testCase.lastActualTarget ?? existing?.lastActualTarget ?? null,
      lastMatchedRuleId: testCase.lastMatchedRuleId ?? existing?.lastMatchedRuleId ?? null,
      lastMatchedRuleName: testCase.lastMatchedRuleName ?? existing?.lastMatchedRuleName ?? null,
      lastRunAt: testCase.lastRunAt ?? existing?.lastRunAt ?? null,
    };
    store.routeRegressionCases = existing
      ? store.routeRegressionCases.map((c) => (c.id === saved.id ? saved : c))
      : [...store.routeRegressionCases, saved];
    return { ...saved };
  },

  deleteRouteRegressionCase(id: string): boolean {
    ensureInit();
    const before = store.routeRegressionCases.length;
    store.routeRegressionCases = store.routeRegressionCases.filter((c) => c.id !== id);
    return store.routeRegressionCases.length < before;
  },

  runRouteRegressionCases(): RouteRegressionRunReport {
    ensureInit();
    const ranAt = new Date().toISOString();
    const canon = (raw: string): string => {
      const t = raw.trim();
      const lower = t.toLowerCase();
      if (lower === "direct" || lower === "reject" || lower === "main" || lower === "follow") {
        return lower;
      }
      if (lower.startsWith("auto:")) return `auto:${t.slice(5).trim().toUpperCase()}`;
      if (t.startsWith("chain:")) return t;
      return t.startsWith("node:") ? t : `node:${t}`;
    };
    const describe = (target: string): string => {
      if (target === "direct") return "Direct";
      if (target === "reject") return "Reject";
      if (target === "main") {
        const mn = store.nodes.find((n) => n.id === store.settings.mainNodeId) ?? store.nodes[0];
        return mn ? `Main Exit: ${mn.remark}` : "Main Exit";
      }
      if (target === "follow") return "Follow Routing";
      if (target.startsWith("auto:")) return `Auto Region ${target.slice(5).toUpperCase()}`;
      if (target.startsWith("chain:")) {
        const ch = store.chains.find((c) => c.id === target.slice(6));
        return ch ? `Chain: ${ch.name}` : target;
      }
      const nid = target.startsWith("node:") ? target.slice(5) : target;
      const n = store.nodes.find((x) => x.id === nid);
      return n ? `Node: ${n.remark}` : target;
    };
    const isIpv4 = (h: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
    const isPrivateIp = (h: string) =>
      h === "localhost" ||
      /^127\./.test(h) ||
      /^10\./.test(h) ||
      /^192\.168\./.test(h) ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(h) ||
      /^100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\./.test(h);
    const isLocalSuffix = (h: string) =>
      [".local", ".lan", ".internal", ".home.arpa", ".ts.net"].some(
        (suf) => h === suf.slice(1) || h.endsWith(suf),
      );
    const domainMatches = (host: string, pat: string) => {
      const clean = pat.trim().toLowerCase().replace(/^\*\./, "").replace(/^\./, "");
      return clean.length > 0 && (host === clean || host.endsWith(`.${clean}`));
    };

    const results: RouteRegressionCaseResult[] = [];
    let passed = 0;
    let failed = 0;
    let unknown = 0;
    let changed = 0;

    const sortedAppRules = [...store.appRules]
      .filter((r) => r.enabled)
      .sort((a, b) => a.priority - b.priority);
    const sortedRouting = [...store.rules]
      .filter((r) => r.enabled)
      .sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));

    for (const tc of store.routeRegressionCases) {
      const host = tc.targetHost
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, "")
        .split("/")[0]
        .split(":")[0];
      const ipLiteral = isIpv4(host);
      const proc = (tc.processName ?? "").trim().toLowerCase();
      const exe = (tc.exePath ?? "").trim().toLowerCase();
      const proto = (tc.protocol || "tcp").toLowerCase();
      const port = tc.targetPort || 443;

      let status: RouteCaseStatus = "fail";
      let actualTarget: string | null = null;
      let actualLabel = "Unknown";
      let matchedLayer = "fallback";
      let matchedRuleId: string | null = null;
      let matchedRuleName: string | null = null;
      let matchedBy = "final";
      let unknownReason: string | null = null;
      const traceSteps: string[] = [];

      let decided = false;

      // 1. App Proxy rules
      if (!(ipLiteral && isPrivateIp(host) && store.settings.appProxyBypassLan)) {
        for (const r of sortedAppRules) {
          if (r.protocols.length > 0 && !r.protocols.includes(proto === "quic" ? "udp" : proto)) {
            continue;
          }
          if (r.dstPorts.length > 0 && !r.dstPorts.includes(port)) continue;
          const hasProcCriteria =
            r.processNames.length > 0 ||
            r.pathPrefixes.length > 0 ||
            r.pathContains.length > 0 ||
            r.macBundlePaths.length > 0;
          if (hasProcCriteria) {
            const byName = proc.length > 0 && r.processNames.some((p) => p.toLowerCase() === proc);
            const byPath =
              exe.length > 0 &&
              (r.pathPrefixes.some((p) => exe.startsWith(p.toLowerCase())) ||
                r.pathContains.some((p) => exe.includes(p.toLowerCase())) ||
                r.macBundlePaths.some((p) => exe.startsWith(p.toLowerCase())));
            if (!byName && !byPath) {
              if (r.processNames.length === 0 && proc.length > 0 && exe.length === 0) {
                status = "unknown";
                matchedLayer = "app_proxy";
                matchedRuleId = r.id;
                matchedRuleName = r.name;
                matchedBy = "runtime_exe_path_required";
                unknownReason = `App rule '${r.name}' matches by executable path, which requires runtime path info`;
                traceSteps.push(unknownReason);
                decided = true;
                break;
              }
              continue;
            }
          }
          if (r.dstCidrs.length > 0 && !ipLiteral) {
            status = "unknown";
            matchedLayer = "app_proxy";
            matchedRuleId = r.id;
            matchedRuleName = r.name;
            matchedBy = "runtime_dns_for_app_cidr";
            unknownReason = `App rule '${r.name}' filters by destination CIDR, which requires runtime DNS for '${host}'`;
            traceSteps.push(unknownReason);
            decided = true;
            break;
          }
          if (r.domains.length > 0 && ipLiteral && proto === "tcp") {
            status = "unknown";
            matchedLayer = "app_proxy";
            matchedRuleId = r.id;
            matchedRuleName = r.name;
            matchedBy = "runtime_sni_required";
            unknownReason = `App rule '${r.name}' has domain overrides requiring runtime TLS SNI for '${host}'`;
            traceSteps.push(unknownReason);
            decided = true;
            break;
          }
          let target = r.target || "follow";
          const domHit = !ipLiteral ? r.domains.find((d) => domainMatches(host, d.pattern)) : undefined;
          if (domHit) {
            target = domHit.action === "direct" ? "direct" : domHit.action === "reject" ? "reject" : target;
          }
          if (target === "follow" && canon(tc.expectedTarget) !== "follow") {
            traceSteps.push(`App rule '${r.name}' delegates to Routing rules`);
            break;
          }
          actualTarget = target;
          actualLabel = describe(target);
          matchedLayer = "app_proxy";
          matchedRuleId = r.id;
          matchedRuleName = r.name;
          matchedBy = domHit ? `app_domain_override:${domHit.pattern}:${domHit.action}` : "app_rule";
          status = canon(tc.expectedTarget) === canon(target) ? "pass" : "fail";
          traceSteps.push(`App Proxy: matched '${r.name}' -> ${actualLabel}`);
          decided = true;
          break;
        }
      }

      // 2. Private IP / LAN suffix
      if (!decided && ((ipLiteral && isPrivateIp(host)) || (!ipLiteral && isLocalSuffix(host)))) {
        actualTarget = "direct";
        actualLabel = "Direct";
        matchedLayer = "builtin";
        matchedRuleName = "Private & LAN Bypass";
        matchedBy = ipLiteral ? "ip_is_private" : "private_domain_suffix";
        status = canon(tc.expectedTarget) === "direct" ? "pass" : "fail";
        traceSteps.push(`Built-in LAN bypass (${matchedBy}) -> Direct`);
        decided = true;
      }

      // 3. Route Mode Direct / Global
      if (!decided && store.settings.routeMode === "direct") {
        actualTarget = "direct";
        actualLabel = "Direct";
        matchedLayer = "mode";
        matchedRuleName = "Direct Mode";
        matchedBy = "clash_mode:direct";
        status = canon(tc.expectedTarget) === "direct" ? "pass" : "fail";
        decided = true;
      } else if (!decided && store.settings.routeMode === "global") {
        actualTarget = "main";
        actualLabel = describe("main");
        matchedLayer = "mode";
        matchedRuleName = "Global Mode";
        matchedBy = "clash_mode:global";
        status = canon(tc.expectedTarget) === "main" ? "pass" : "fail";
        decided = true;
      }

      // 4. Routing Rules
      if (!decided) {
        for (const r of sortedRouting) {
          let hitBy: string | null = null;
          if (!ipLiteral && r.patterns.some((p) => domainMatches(host, p))) {
            hitBy = "domain_suffix";
          } else if (
            !ipLiteral &&
            (r.domainKeywords ?? []).some((k) => k.trim() && host.includes(k.trim().toLowerCase()))
          ) {
            hitBy = "domain_keyword";
          } else if (proc.length > 0 && r.processNames.some((p) => p.toLowerCase() === proc)) {
            hitBy = `process_name:${proc}`;
          }
          if (hitBy) {
            actualTarget = r.target;
            actualLabel = describe(r.target);
            matchedLayer = "routing";
            matchedRuleId = r.id;
            matchedRuleName = r.titleEn || r.title;
            matchedBy = hitBy;
            status = canon(tc.expectedTarget) === canon(r.target) ? "pass" : "fail";
            traceSteps.push(`Routing: matched '${matchedRuleName}' (${hitBy}) -> ${actualLabel}`);
            decided = true;
            break;
          }
          if (!ipLiteral && ((r.ipCidrs?.length ?? 0) > 0 || (r.ruleSet ?? "").toLowerCase().startsWith("geoip-"))) {
            status = "unknown";
            matchedLayer = "routing";
            matchedRuleId = r.id;
            matchedRuleName = r.titleEn || r.title;
            matchedBy = "runtime_dns_for_ip_rule";
            unknownReason = `Routing rule '${matchedRuleName}' requires runtime DNS resolution for '${host}'`;
            traceSteps.push(unknownReason);
            decided = true;
            break;
          }
        }
      }

      // 5. Fallback
      if (!decided) {
        actualTarget = "main";
        actualLabel = describe("main");
        matchedLayer = "fallback";
        matchedRuleName = "Default Fallback";
        matchedBy = "final";
        status = canon(tc.expectedTarget) === "main" ? "pass" : "fail";
        traceSteps.push(`Default fallback -> ${actualLabel}`);
      }

      const hasChanged =
        tc.lastStatus != null &&
        (tc.lastStatus !== status ||
          (tc.lastActualTarget ?? null) !== actualTarget ||
          (tc.lastMatchedRuleId ?? null) !== matchedRuleId);

      if (status === "pass") passed += 1;
      else if (status === "fail") failed += 1;
      else if (status === "unknown") unknown += 1;
      if (hasChanged) changed += 1;

      results.push({
        caseId: tc.id,
        caseName: tc.name,
        status,
        changed: hasChanged,
        previousStatus: tc.lastStatus ?? null,
        previousActualTarget: tc.lastActualTarget ?? null,
        previousMatchedRuleName: tc.lastMatchedRuleName ?? null,
        expectedTarget: tc.expectedTarget,
        expectedLabel: describe(tc.expectedTarget),
        actualTarget,
        actualLabel,
        matchedLayer,
        matchedRuleId,
        matchedRuleName,
        matchedBy,
        unknownReason,
        traceSteps,
      });
    }

    // Persist last run metadata on each case for next-run delta comparison.
    const byId = new Map(results.map((r) => [r.caseId, r]));
    store.routeRegressionCases = store.routeRegressionCases.map((tc) => {
      const r = byId.get(tc.id);
      if (!r) return tc;
      return {
        ...tc,
        lastStatus: r.status,
        lastActualTarget: r.actualTarget ?? null,
        lastMatchedRuleId: r.matchedRuleId ?? null,
        lastMatchedRuleName: r.matchedRuleName ?? null,
        lastRunAt: ranAt,
      };
    });

    return {
      ranAt,
      total: results.length,
      passed,
      failed,
      unknown,
      changed,
      results,
    };
  },

  updateSubscription(sub: SubscriptionGroup, refreshNow = false): SubscriptionGroup {
    ensureInit();
    const existing = store.subscriptions.find((s) => s.id === sub.id);
    if (!existing) throw new Error("Subscription not found");
    const cleanName = sub.name.trim();
    const cleanUrl = sub.url.trim();
    if (!cleanName) throw new Error("Subscription name cannot be empty");
    if (!/^https?:\/\//i.test(cleanUrl)) {
      throw new Error("Subscription URL must start with http:// or https://");
    }
    if (existing.name !== cleanName) {
      store.nodes = store.nodes.map((n) =>
        (n.subscriptionId ? n.subscriptionId === existing.id : n.group === existing.name)
          ? { ...n, group: cleanName, subscriptionId: existing.id }
          : n,
      );
    }
    const updated: SubscriptionGroup = {
      ...existing,
      name: cleanName,
      url: cleanUrl,
      autoUpdateHours: sub.autoUpdateHours,
      groupBy: sub.groupBy ?? null,
      groupRule: sub.groupRule ?? null,
      userAgent: sub.userAgent ?? null,
      lastUpdated: refreshNow ? new Date().toISOString() : existing.lastUpdated,
      nodeCount: store.nodes.filter((n) =>
        n.subscriptionId ? n.subscriptionId === existing.id : n.group === cleanName,
      ).length,
    };
    store.subscriptions = store.subscriptions.map((s) => (s.id === sub.id ? updated : s));
    return updated;
  },

  deleteSubscription(id: string, deleteNodes = false): void {
    ensureInit();
    const existing = store.subscriptions.find((s) => s.id === id);
    store.subscriptions = store.subscriptions.filter((s) => s.id !== id);
    if (deleteNodes && existing) {
      store.nodes = store.nodes.filter((n) =>
        n.subscriptionId ? n.subscriptionId !== existing.id : n.group !== existing.name,
      );
      if (
        store.settings.mainNodeId &&
        !store.settings.mainNodeId.startsWith("chain:") &&
        !store.nodes.some((n) => n.id === store.settings.mainNodeId)
      ) {
        store.settings.mainNodeId = store.nodes[0]?.id ?? null;
      }
    }
  },

  batchAssignRouting(payload: BatchAssignRoutingPayload): CompileOutput {
    ensureInit();
    if (payload.mainNodeId) {
      store.settings.mainNodeId = payload.mainNodeId;
    }
    if (payload.dnsRemoteDetour) {
      store.settings.dnsRemoteDetour = payload.dnsRemoteDetour;
    }
    if (payload.routingRules && payload.routingRules.length > 0) {
      const byId = new Map(payload.routingRules.map((r) => [r.id, r]));
      store.rules = store.rules.map((r) => byId.get(r.id) ?? r);
    }
    if (payload.appRules && payload.appRules.length > 0) {
      const byId = new Map(payload.appRules.map((a) => [a.id, a]));
      store.appRules = store.appRules.map((a) => byId.get(a.id) ?? a);
    }
    if (payload.inboundPorts && payload.inboundPorts.length > 0) {
      const byId = new Map(payload.inboundPorts.map((p) => [p.id, p]));
      store.extraPorts = store.extraPorts.map((p) => byId.get(p.id) ?? p);
    }
    return buildCompiled();
  },

  deleteNode(id: string): boolean {
    ensureInit();
    store.nodes = store.nodes.filter((n) => n.id !== id);
    if (store.settings.mainNodeId === id) {
      store.settings.mainNodeId = store.nodes[0]?.id ?? null;
    }
    return true;
  },

  selectMainNode(id: string): SelectNodeResult {
    ensureInit();
    if (!store.xrayInfo.installed) {
      if (id.startsWith("chain:")) {
        const cid = id.slice("chain:".length);
        const chain = store.chains.find((c) => c.id === cid);
        const needsXray = chain?.hops.some((hid) => {
          const hop = store.nodes.find((n) => n.id === hid);
          return hop ? mockNodeRequiresXray(hop) : false;
        });
        if (needsXray) {
          throw new Error("XRAY_NOT_INSTALLED");
        }
      } else {
        const node = store.nodes.find((n) => n.id === id);
        if (node && mockNodeRequiresXray(node)) {
          throw new Error("XRAY_NOT_INSTALLED");
        }
      }
    }
    store.settings.mainNodeId = id;
    return { hotSwitched: store.coreInfo.running, mainNodeId: id, compiled: buildCompiled() };
  },

  setRouteMode(mode: RouteMode): CompileOutput {
    ensureInit();
    store.settings.routeMode = mode;
    return buildCompiled();
  },

  toggleSystemProxy(enabled: boolean): CoreInfo {
    ensureInit();
    if (enabled && store.nodes.length === 0) {
      throw new Error("NO_NODES_CONFIGURED");
    }
    if (enabled && !store.coreInfo.installed) {
      throw new Error("CORE_NOT_INSTALLED");
    }
    if (enabled && !store.coreInfo.running) {
      store.coreInfo.running = true;
    }
    store.settings.systemProxyEnabled = enabled;
    store.coreInfo.netguardArmed = enabled;
    return { ...store.coreInfo };
  },

  setCaptureMode(mode: CaptureMode): SetCaptureModeResult {
    ensureInit();
    if (mode !== "off" && (!store.serviceStatus.connected || store.serviceStatus.mode === "off")) {
      throw new Error("SERVICE_OFF");
    }
    if (mode !== "off" && !store.coreInfo.running) {
      if (!store.coreInfo.installed) throw new Error("CORE_NOT_INSTALLED");
      store.coreInfo.running = true;
    }
    store.captureMode = mode;
    store.settings.appProxyEnabled = mode === "apps";
    store.settings.tunEnabled = mode === "tun";
    store.serviceStatus.appProxyRunning = mode === "apps";
    store.serviceStatus.tunRunning = mode === "tun";
    if (mode === "tun") {
      // Auto-disarm redundant System Proxy when TUN takes over all traffic
      store.settings.systemProxyEnabled = false;
      store.coreInfo.netguardArmed = false;
      // Clear HVCI fault when falling back to TUN
      store.serviceStatus.error = null;
      store.serviceStatus.errorKind = null;
      store.appProxyStatus.lastError = null;
      store.appProxyStatus.errorKind = null;
    }
    store.appProxyStatus.running = mode === "apps";
    store.appProxyStatus.activeRules = store.appRules.filter((r) => r.enabled).length;
    return {
      captureMode: store.captureMode,
      coreInfo: { ...store.coreInfo },
      serviceStatus: { ...store.serviceStatus },
      appProxyStatus: { ...store.appProxyStatus },
      compiled: buildCompiled(),
    };
  },

  serviceAction(action: ServiceActionKind): PrivilegedServiceStatus {
    ensureInit();
    // B8: service-off succeeds cleanly on both "Allow once" and "Install service";
    // use ?scenario=uac-cancel to test the UAC_CANCELLED rollback path deterministically.
    if (action === "start_worker" && store.scenario === "uac-cancel") {
      throw new Error("UAC_CANCELLED");
    }
    if (action === "install" || action === "start" || action === "restart") {
      store.settings.serviceMode = "service";
      store.serviceStatus = {
        ...store.serviceStatus,
        mode: "service",
        installed: true,
        running: true,
        connected: true,
        elevated: true,
        state: "running",
        servicePid: 3288,
        error: null,
        errorKind: null,
      };
    } else if (action === "start_worker") {
      store.settings.serviceMode = "elevated_worker";
      store.serviceStatus = {
        ...store.serviceStatus,
        mode: "elevated_worker",
        installed: false,
        running: true,
        connected: true,
        elevated: true,
        state: "running",
        servicePid: 7744,
        error: null,
        errorKind: null,
      };
    } else if (action === "cleanup_legacy") {
      store.settings.serviceMode = "off";
      store.captureMode = "off";
      store.settings.appProxyEnabled = false;
      store.settings.tunEnabled = false;
      store.serviceStatus = {
        ...store.serviceStatus,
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
      store.driverStatus.error = null;
      store.driverStatus.errorKind = null;
      store.appProxyStatus.running = false;
      store.appProxyStatus.lastError = null;
      store.appProxyStatus.errorKind = null;
    } else if (action === "stop" || action === "stop_worker" || action === "uninstall") {
      store.settings.serviceMode = "off";
      store.captureMode = "off";
      store.settings.appProxyEnabled = false;
      store.settings.tunEnabled = false;
      store.serviceStatus = {
        ...store.serviceStatus,
        mode: "off",
        installed: action === "uninstall" ? false : store.serviceStatus.installed,
        running: false,
        connected: false,
        elevated: false,
        state: "stopped",
        servicePid: null,
        appProxyRunning: false,
        tunRunning: false,
      };
      store.appProxyStatus.running = false;
    }
    return { ...store.serviceStatus };
  },

  saveAppRule(rule: AppProxyRule): AppRulesMutationResult {
    ensureInit();
    const exists = store.appRules.some((r) => r.id === rule.id);
    if (exists) {
      store.appRules = store.appRules.map((r) => (r.id === rule.id ? rule : r));
    } else {
      store.appRules = [...store.appRules, { ...rule, priority: store.appRules.length + 1 }];
    }
    store.appProxyStatus.activeRules = store.appRules.filter((r) => r.enabled).length;
    return {
      rules: store.appRules.map((r) => ({ ...r })),
      compiled: buildCompiled(),
      reloaded: store.captureMode === "apps",
    };
  },

  deleteAppRule(id: string): AppRulesMutationResult {
    ensureInit();
    store.appRules = store.appRules
      .filter((r) => r.id !== id)
      .map((r, idx) => ({ ...r, priority: idx + 1 }));
    store.appProxyStatus.activeRules = store.appRules.filter((r) => r.enabled).length;
    return {
      rules: store.appRules.map((r) => ({ ...r })),
      compiled: buildCompiled(),
      reloaded: store.captureMode === "apps",
    };
  },

  reorderAppRules(ids: string[]): AppRulesMutationResult {
    ensureInit();
    const byId = new Map(store.appRules.map((r) => [r.id, r]));
    const next: AppProxyRule[] = [];
    for (const id of ids) {
      const r = byId.get(id);
      if (r) {
        next.push({ ...r, priority: next.length + 1 });
        byId.delete(id);
      }
    }
    for (const leftover of byId.values()) {
      next.push({ ...leftover, priority: next.length + 1 });
    }
    store.appRules = next;
    return {
      rules: store.appRules.map((r) => ({ ...r })),
      compiled: buildCompiled(),
      reloaded: store.captureMode === "apps",
    };
  },

  toggleAppPreset(presetId: string, enabled: boolean, target?: string): AppRulesMutationResult {
    ensureInit();
    const preset = PRESET_CATALOG.find((p) => p.id === presetId);
    const existing = store.appRules.find((r) => r.presetId === presetId);
    if (existing) {
      store.appRules = store.appRules.map((r) =>
        r.id === existing.id
          ? { ...r, enabled, target: target ?? r.target }
          : r,
      );
    } else if (preset) {
      store.appRules = [
        ...store.appRules,
        {
          id: `app-${preset.id}`,
          name: preset.name,
          enabled,
          priority: store.appRules.length + 1,
          presetId: preset.id,
          processNames: preset.processNames,
          pathPrefixes: [],
          pathContains: preset.pathContains,
          macBundlePaths: preset.macBundlePaths,
          ignoredExternalChildren: [],
          includeChildren: true,
          domains: [],
          dstCidrs: [],
          dstPorts: [],
          protocols: ["tcp", "udp"],
          target: target ?? "follow",
        },
      ];
    }
    store.appProxyStatus.activeRules = store.appRules.filter((r) => r.enabled).length;
    return {
      rules: store.appRules.map((r) => ({ ...r })),
      compiled: buildCompiled(),
      reloaded: store.captureMode === "apps",
    };
  },

  listAppPresets(): AppPresetStatus[] {
    ensureInit();
    return buildPresets();
  },

  testAppRule(query: AppRuleTestQuery): AppRuleTestTrace {
    ensureInit();
    const proc = (query.processName || "").trim().toLowerCase();
    const exe = (query.exePath || "").trim().toLowerCase();
    const host = (query.host || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];

    const matchedIdx = store.appRules.findIndex((r) => {
      if (!r.enabled) return false;
      const byProc = r.processNames.some((p) => {
        const lp = p.toLowerCase();
        return proc === lp || proc.includes(lp.replace(/\.exe$/, ""));
      });
      const pathMatched =
        exe.length > 0 &&
        (r.pathContains.some((c) => exe.includes(c.toLowerCase())) ||
          r.macBundlePaths.some((b) => exe.startsWith(b.toLowerCase())));
      const viaAncestor =
        r.includeChildren &&
        (proc === "node.exe" || proc === "node") &&
        (r.presetId === "antigravity" || r.presetId === "cursor");
      return byProc || pathMatched || viaAncestor;
    });

    if (matchedIdx < 0) {
      return {
        step1ProcessMatch: "No app rule matched this process",
        step2DomainOverride: "No override evaluated",
        step3FinalExit: "Bypassed to Routing / Direct",
        matchedRuleId: null,
        matchedRuleName: null,
        matchedViaAncestor: null,
        matchedDomainPattern: null,
        domainOverrideAction: null,
        finalAction: "bypass",
        finalTarget: "follow",
        resolvedLabel: "Routing / Direct",
        bypassedToRouting: true,
      };
    }

    const rule = store.appRules[matchedIdx];
    const viaAncestor =
      (proc === "node.exe" || proc === "node") && rule.includeChildren
        ? rule.processNames[0] ?? rule.name
        : null;
    const domHit = rule.domains.find((d) => {
      const needle = d.pattern.toLowerCase().replace(/^\*\./, "");
      return host === needle || host.endsWith(`.${needle}`);
    });
    const finalAction = domHit ? domHit.action : rule.target === "direct" ? "direct" : rule.target === "reject" ? "reject" : "proxy";
    const mainNode = store.nodes.find((n) => n.id === store.settings.mainNodeId) ?? store.nodes[0];
    const exitLabel =
      finalAction === "direct"
        ? "Direct"
        : finalAction === "reject"
          ? "Reject"
          : rule.target === "main" || rule.target === "follow"
            ? `Main Exit \u00b7 ${mainNode?.remark ?? "None"}`
            : rule.target;

    return {
      step1ProcessMatch: viaAncestor
        ? `Matched rule #${matchedIdx + 1} ${rule.name} (via parent ${viaAncestor})`
        : `Matched rule #${matchedIdx + 1} ${rule.name}`,
      step2DomainOverride: domHit
        ? `${host || "(host)"} matched override ${domHit.pattern} -> ${domHit.action}`
        : "No domain override",
      step3FinalExit: exitLabel,
      matchedRuleId: rule.id,
      matchedRuleName: rule.name,
      matchedViaAncestor: viaAncestor,
      matchedDomainPattern: domHit?.pattern ?? null,
      domainOverrideAction: domHit?.action ?? null,
      finalAction,
      finalTarget: rule.target,
      resolvedLabel: exitLabel,
      bypassedToRouting: false,
    };
  },

  listRunningProcesses(filter?: string): ProcessInfoDto[] {
    ensureInit();
    const q = (filter || "").trim().toLowerCase();
    if (!q) return MOCK_PROCESSES.map((p) => ({ ...p }));
    return MOCK_PROCESSES.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        (p.exePath && p.exePath.toLowerCase().includes(q)) ||
        p.ancestorChain.some((a) => a.toLowerCase().includes(q)),
    );
  },

  listInstalledApps(): InstalledAppItem[] {
    ensureInit();
    return MOCK_INSTALLED_APPS.map((a) => ({ ...a }));
  },

  includeExternalChild(ruleId: string, childPath: string): AppRulesMutationResult {
    ensureInit();
    store.appRules = store.appRules.map((r) =>
      r.id === ruleId
        ? { ...r, pathPrefixes: Array.from(new Set([...r.pathPrefixes, childPath])) }
        : r,
    );
    store.externalChildren = store.externalChildren
      .map((a) =>
        a.ruleId === ruleId
          ? { ...a, children: a.children.filter((c) => c.exePath !== childPath) }
          : a,
      )
      .filter((a) => a.children.length > 0);
    return {
      rules: store.appRules.map((r) => ({ ...r })),
      compiled: buildCompiled(),
      reloaded: true,
    };
  },

  ignoreExternalChild(ruleId: string, childPath: string): AppRulesMutationResult {
    ensureInit();
    store.appRules = store.appRules.map((r) =>
      r.id === ruleId
        ? {
            ...r,
            ignoredExternalChildren: Array.from(
              new Set([...r.ignoredExternalChildren, childPath]),
            ),
          }
        : r,
    );
    store.externalChildren = store.externalChildren
      .map((a) =>
        a.ruleId === ruleId
          ? { ...a, children: a.children.filter((c) => c.exePath !== childPath) }
          : a,
      )
      .filter((a) => a.children.length > 0);
    return {
      rules: store.appRules.map((r) => ({ ...r })),
      compiled: buildCompiled(),
      reloaded: false,
    };
  },

  probeDriver(): DriverProbeDto {
    ensureInit();
    return { ...store.driverStatus };
  },

  setWindivertDir(dir: string): DriverProbeDto {
    ensureInit();
    store.settings.appProxyWindivertDir = dir;
    store.driverStatus = {
      ...store.driverStatus,
      dllLoaded: true,
      dllPath: `${dir}\\WinDivert.dll`,
      driverOpened: true,
      driverVersion: "2.2.2-A",
      error: null,
      errorKind: null,
    };
    store.serviceStatus.error = null;
    store.serviceStatus.errorKind = null;
    return { ...store.driverStatus };
  },

  getLiveTraffic(): LiveTrafficPayload {
    ensureInit();
    return {
      coreRunning: store.coreInfo.running,
      traffic: {
        upBytesPerSec: store.coreInfo.running ? 86_400 : 0,
        downBytesPerSec: store.coreInfo.running ? 1_280_000 : 0,
        memoryBytes: store.coreInfo.running ? 38_400_000 : 0,
        activeConnections: store.connections.length,
      },
    };
  },

  getTraySnapshot(): TraySnapshotPayload {
    ensureInit();
    const s = store.settings;
    let mainTarget: TrayMainTargetDto | null = null;
    const id = s.mainNodeId;
    if (id && id.startsWith("group:")) {
      const g = store.groups.find((x) => x.id === id.slice("group:".length));
      if (g) {
        mainTarget = { kind: "group", label: g.name, region: g.region ?? null };
      }
    } else if (id && id.startsWith("chain:")) {
      const c = store.chains.find((x) => x.id === id.slice("chain:".length));
      if (c) {
        mainTarget = {
          kind: "chain",
          label: c.name,
          hops: c.hops.length,
          delayMs: c.realDelayMs ?? null,
        };
      }
    } else {
      const n = store.nodes.find((x) => x.id === id) ?? store.nodes[0];
      if (n) {
        mainTarget = {
          kind: "node",
          label: n.remark,
          region: n.region,
          protocol: n.protocol,
          delayMs: n.realDelayMs ?? null,
        };
      }
    }
    const captureMode: CaptureMode = s.tunEnabled
      ? "tun"
      : s.appProxyEnabled
        ? "apps"
        : "off";
    return {
      locale: s.locale,
      theme: s.theme,
      coreInstalled: store.coreInfo.installed,
      coreRunning: store.coreInfo.running,
      routeMode: s.routeMode,
      systemProxyEnabled: s.systemProxyEnabled,
      mixedPort: s.mixedPort,
      captureMode,
      enabledAppCount: store.appRules.filter((r) => r.enabled).length,
      mainTarget,
      serviceStatus: { ...store.serviceStatus },
      driverStatus: { ...store.driverStatus },
      appProxyStatus: { ...store.appProxyStatus },
      traffic: this.getLiveTraffic().traffic,
    };
  },

  getLiveMonitor(): LiveMonitorPayload {
    ensureInit();
    return {
      coreRunning: store.coreInfo.running,
      connections: store.connections.map((c) => ({ ...c })),
      traffic: {
        upBytesPerSec: store.coreInfo.running ? 86_400 : 0,
        downBytesPerSec: store.coreInfo.running ? 1_280_000 : 0,
        memoryBytes: store.coreInfo.running ? 38_400_000 : 0,
        activeConnections: store.connections.length,
      },
      logs: store.logs.map((l) => ({ ...l })),
      appProxyStatus: { ...store.appProxyStatus },
      localDirectBytes:
        store.appProxyStatus.stats.localDirectBytesTx +
        store.appProxyStatus.stats.localDirectBytesRx,
      localRejectCount: store.appProxyStatus.stats.localRejectConnections,
      groupStates: store.liveGroupStates.map((s) => ({
        ...s,
        unhealthyMembers: s.unhealthyMembers ? [...s.unhealthyMembers] : [],
        memberDelays: s.memberDelays ? { ...s.memberDelays } : undefined,
      })),
    };
  },

  getConnectionHistory(
    query: string,
    page: number,
    pageSize: number,
    sortBy = "time_desc",
  ): ConnectionHistoryPage {
    ensureInit();
    const q = query.trim().toLowerCase();
    const allItems = store.connections
      .map((c, idx) => ({
        id: `hist-${c.id}`,
        process: c.ancestorApp ? `${c.ancestorApp} > ${c.process}` : c.process || "App Proxy",
        destination: c.destination,
        host: c.destination.split(":")[0],
        platform: c.destination.includes("openai")
          ? "OpenAI"
          : c.destination.includes("github")
            ? "GitHub"
            : "Other",
        inbound: c.inbound,
        rule: c.rule,
        chain: c.chain,
        uploadBytes: c.uploadBytes,
        downloadBytes: c.downloadBytes,
        startedAt: c.start,
        closedAt: new Date(Date.parse(c.start) + (idx + 1) * 18_000).toISOString(),
      }))
      .filter(
        (rec) =>
          !q ||
          rec.process.toLowerCase().includes(q) ||
          rec.destination.toLowerCase().includes(q) ||
          rec.platform.toLowerCase().includes(q) ||
          rec.rule.toLowerCase().includes(q),
      )
      .sort((a, b) => {
        const ta = a.uploadBytes + a.downloadBytes;
        const tb = b.uploadBytes + b.downloadBytes;
        if (sortBy === "traffic_desc") {
          return tb - ta || b.closedAt.localeCompare(a.closedAt) || a.id.localeCompare(b.id);
        }
        if (sortBy === "traffic_asc") {
          return ta - tb || b.closedAt.localeCompare(a.closedAt) || a.id.localeCompare(b.id);
        }
        if (sortBy === "time_asc") {
          return a.closedAt.localeCompare(b.closedAt) || a.id.localeCompare(b.id);
        }
        return b.closedAt.localeCompare(a.closedAt) || a.id.localeCompare(b.id);
      });
    const safePage = Math.max(1, page);
    const safeSize = Math.max(1, pageSize);
    const items = allItems.slice((safePage - 1) * safeSize, safePage * safeSize);
    return { items, total: allItems.length, page: safePage, pageSize: safeSize };
  },

  getPlatformTraffic(): PlatformTrafficPayload {
    ensureInit();
    return {
      items: [
        {
          platform: "OpenAI",
          uploadBytes: 342_120,
          downloadBytes: 4_812_900,
          totalBytes: 5_155_020,
          connectionCount: 18,
          activeCount: 1,
          topDomains: ["api.openai.com"],
        },
        {
          platform: "GitHub",
          uploadBytes: 128_400,
          downloadBytes: 2_310_000,
          totalBytes: 2_438_400,
          connectionCount: 12,
          activeCount: 1,
          topDomains: ["github.com"],
        },
      ],
      totalUpload: 470_520,
      totalDownload: 7_122_900,
      totalConnections: 30,
    };
  },

  saveRule(rule: SimpleRoutingRule): CompileOutput {
    ensureInit();
    const exists = store.rules.some((r) => r.id === rule.id);
    if (exists) {
      store.rules = store.rules.map((r) => (r.id === rule.id ? { ...rule } : r));
    } else {
      store.rules = [...store.rules, { ...rule }];
    }
    store.rules.sort((a, b) => a.priority - b.priority);
    return buildCompiled();
  },

  deleteRule(id: string): CompileOutput {
    ensureInit();
    store.rules = store.rules.filter((r) => r.id !== id);
    return buildCompiled();
  },

  saveInboundPort(port: InboundPort): CompileOutput {
    ensureInit();
    const exists = store.extraPorts.some((p) => p.id === port.id);
    if (exists) {
      store.extraPorts = store.extraPorts.map((p) => (p.id === port.id ? { ...port } : p));
    } else {
      store.extraPorts = [...store.extraPorts, { ...port }];
    }
    return buildCompiled();
  },

  deleteInboundPort(id: string): CompileOutput {
    ensureInit();
    store.extraPorts = store.extraPorts.filter((p) => p.id !== id);
    return buildCompiled();
  },

  saveProxyChain(chain: ProxyChain): ChainMutationResult {
    ensureInit();
    const trimmedName = chain.name.trim();
    if (!trimmedName) {
      throw new Error("Proxy chain name cannot be empty");
    }
    if (chain.hops.length < 2) {
      throw new Error("Proxy chain requires at least 2 hops");
    }
    const nextChain: ProxyChain = {
      ...chain,
      id: chain.id?.trim() || `chain-${Date.now()}`,
      name: trimmedName,
      hops: [...chain.hops],
      enabled: chain.enabled ?? true,
      createdAt: chain.createdAt || new Date().toISOString(),
    };
    const exists = store.chains.some((c) => c.id === nextChain.id);
    if (exists) {
      store.chains = store.chains.map((c) => (c.id === nextChain.id ? nextChain : c));
    } else {
      store.chains = [...store.chains, nextChain];
    }
    return {
      chains: store.chains.map((c) => ({ ...c, hops: [...c.hops] })),
      compiled: buildCompiled(),
    };
  },

  deleteProxyChain(id: string): ChainMutationResult {
    ensureInit();
    store.chains = store.chains.filter((c) => c.id !== id);
    if (store.settings.mainNodeId === `chain:${id}`) {
      store.settings.mainNodeId = store.nodes[0]?.id ?? null;
    }
    return {
      chains: store.chains.map((c) => ({ ...c, hops: [...c.hops] })),
      compiled: buildCompiled(),
    };
  },

  testProxyChainDelay(chainId: string): LatencyResult {
    ensureInit();
    const chain = store.chains.find((c) => c.id === chainId);
    if (!chain) {
      return { nodeId: `chain:${chainId}`, kind: "real", delayMs: -1, error: "Chain not found", exitIp: null };
    }
    const hops = chain.hops.map((hid) => store.nodes.find((n) => n.id === hid) ?? null);
    if (!store.xrayInfo.installed && hops.some((h) => h && mockNodeRequiresXray(h))) {
      return {
        nodeId: `chain:${chainId}`,
        kind: "real",
        delayMs: -1,
        error: "XRAY_NOT_INSTALLED",
        exitIp: null,
      };
    }
    const hopDelays = hops.map((h) => h?.realDelayMs ?? null);
    const hasFailedHop = hopDelays.some((d) => d != null && d < 0);
    const ms = hasFailedHop
      ? -1
      : hopDelays.reduce<number>((sum, d) => sum + (d && d > 0 ? d : 90), 0);
    const exitHop = hops[hops.length - 1] ?? null;
    const nextExitIp =
      ms > 0 && store.settings.exitIpCheckEnabled
        ? exitHop?.exitIp
          ? { ...exitHop.exitIp, provider: store.settings.exitIpProvider, checkedAt: Math.floor(Date.now() / 1000) }
          : buildMockExitIp(exitHop?.region, store.settings.exitIpProvider, 3)
        : chain.exitIp ?? null;
    store.chains = store.chains.map((c) =>
      c.id === chainId ? { ...c, realDelayMs: ms, exitIp: nextExitIp } : c,
    );
    return {
      nodeId: `chain:${chainId}`,
      kind: "real",
      delayMs: ms,
      error: ms < 0 ? "Hop unreachable" : null,
      exitIp: nextExitIp,
    };
  },

  probeExitIp(target = "active", provider = "auto"): ExitIpReport {
    ensureInit();
    const regionMeta: Record<
      string,
      { ip: string; country: string; region: string; city: string; isp: string; asn: string; tz: string }
    > = {
      JP: {
        ip: "203.0.113.21",
        country: "Japan",
        region: "Tokyo",
        city: "Tokyo",
        isp: "Tokyo Edge Transit",
        asn: "AS64501",
        tz: "Asia/Tokyo",
      },
      HK: {
        ip: "203.0.113.85",
        country: "Hong Kong",
        region: "Hong Kong",
        city: "Kowloon",
        isp: "HK IPLC Backbone",
        asn: "AS64502",
        tz: "Asia/Hong_Kong",
      },
      US: {
        ip: "198.51.100.44",
        country: "United States",
        region: "California",
        city: "San Jose",
        isp: "Pacific Residential Fiber",
        asn: "AS64503",
        tz: "America/Los_Angeles",
      },
      SG: {
        ip: "198.51.100.65",
        country: "Singapore",
        region: "Central Singapore",
        city: "Singapore",
        isp: "Marina Cloud Transit",
        asn: "AS64504",
        tz: "Asia/Singapore",
      },
      DE: {
        ip: "192.0.2.49",
        country: "Germany",
        region: "Hesse",
        city: "Frankfurt",
        isp: "Frankfurt Core Carrier",
        asn: "AS64505",
        tz: "Europe/Berlin",
      },
      UK: {
        ip: "192.0.2.77",
        country: "United Kingdom",
        region: "England",
        city: "London",
        isp: "Thames Network Ltd",
        asn: "AS64506",
        tz: "Europe/London",
      },
    };

    let targetLabel = `Main Exit (:${store.settings.mixedPort})`;
    let regionCode = "JP";
    const norm = (target || "active").trim();

    if (norm === "direct") {
      targetLabel = "Direct";
      regionCode = "SG";
    } else if (norm.startsWith("port:")) {
      const pNum = Number.parseInt(norm.slice(5), 10);
      const foundPort = store.extraPorts.find((p) => p.port === pNum);
      targetLabel = foundPort ? `:${foundPort.port} ${foundPort.note}` : `:${pNum}`;
      regionCode = "HK";
    } else if (norm.startsWith("chain:")) {
      const cid = norm.slice(6);
      const chain = store.chains.find((c) => c.id === cid);
      if (chain) {
        targetLabel = chain.name;
        const exitHop = store.nodes.find((n) => n.id === chain.hops[chain.hops.length - 1]);
        if (exitHop?.region) regionCode = exitHop.region.toUpperCase();
      }
    } else if (norm.startsWith("group:")) {
      const gid = norm.slice(6);
      const grp = store.groups.find((g) => g.id === gid);
      if (grp) {
        targetLabel = grp.name;
        if (grp.region) regionCode = grp.region.toUpperCase();
      }
    } else {
      const lookupId =
        norm === "active" || norm === "main"
          ? store.settings.mainNodeId ?? store.nodes[0]?.id
          : norm.replace(/^node:/, "");
      if (lookupId?.startsWith("chain:")) {
        const chain = store.chains.find((c) => c.id === lookupId.slice(6));
        if (chain) {
          targetLabel = chain.name;
          const exitHop = store.nodes.find((n) => n.id === chain.hops[chain.hops.length - 1]);
          if (exitHop?.region) regionCode = exitHop.region.toUpperCase();
        }
      } else {
        const node = store.nodes.find((n) => n.id === lookupId) ?? store.nodes[0];
        if (node) {
          targetLabel = node.remark;
          if (node.region) regionCode = node.region.toUpperCase();
        }
      }
    }

    const meta = regionMeta[regionCode] ?? regionMeta.JP;
    const providerId = provider && provider !== "auto" ? provider : "ip.sb";
    const providerUrlMap: Record<string, string> = {
      "ip.sb": "https://ip.sb",
      "ipwho.is": "https://ipwho.is",
      "ipinfo.io": "https://ipinfo.io",
      cloudflare: "https://cloudflare.com/cdn-cgi/trace",
    };

    return {
      target: norm || "active",
      targetLabel,
      ip: meta.ip,
      ipVersion: "IPv4",
      country: meta.country,
      countryCode: regionCode === "UK" ? "GB" : regionCode,
      region: meta.region,
      city: meta.city,
      isp: meta.isp,
      asn: meta.asn,
      organization: meta.isp,
      timezone: meta.tz,
      provider: providerId,
      providerUrl: providerUrlMap[providerId] ?? "https://ip.sb",
      latencyMs: providerId === "cloudflare" ? 42 : 76,
      checkedAt: new Date().toISOString(),
    };
  },

  runBatchRealDelay(nodeIds: string[]): LatencyResult[] {
    ensureInit();
    const ids = nodeIds.length > 0 ? nodeIds : store.nodes.map((n) => n.id);
    return ids.map((id, idx) => {
      const target = store.nodes.find((n) => n.id === id);
      if (target && !store.xrayInfo.installed && mockNodeRequiresXray(target)) {
        store.nodes = store.nodes.map((n) => (n.id === id ? { ...n, realDelayMs: -1 } : n));
        return {
          nodeId: id,
          kind: "real",
          delayMs: -1,
          error: "XRAY_NOT_INSTALLED",
          exitIp: null,
        };
      }
      const ms = id === "n-uk-01" ? -1 : 54 + idx * 37;
      const nextExitIp =
        ms > 0 && store.settings.exitIpCheckEnabled && target
          ? target.id === "n-tw-xhttp"
            ? {
                ...(target.exitIp ?? buildMockExitIp("JP", store.settings.exitIpProvider, idx)),
                provider: store.settings.exitIpProvider,
                checkedAt: Math.floor(Date.now() / 1000),
              }
            : buildMockExitIp(target.region, store.settings.exitIpProvider, idx)
          : target?.exitIp ?? null;
      store.nodes = store.nodes.map((n) =>
        n.id === id ? { ...n, realDelayMs: ms, exitIp: nextExitIp } : n,
      );
      return {
        nodeId: id,
        kind: "real",
        delayMs: ms,
        error: ms < 0 ? "Probe timed out" : null,
        exitIp: nextExitIp,
      };
    });
  },

  probeSingleExitIp(targetId: string): ExitIpInfo {
    ensureInit();
    const prov = store.settings.exitIpProvider || "ipwho_is";
    if (targetId.startsWith("group:")) {
      const gid = targetId.slice("group:".length);
      const grp = store.groups.find((g) => g.id === gid);
      const live = store.liveGroupStates.find((s) => s.groupId === gid);
      const resolvedMember =
        (live?.activeMember && !live.activeMember.startsWith("auto-")
          ? live.activeMember
          : live?.autoWinner) ||
        grp?.defaultMember ||
        grp?.members[0];
      if (resolvedMember) {
        return this.probeSingleExitIp(resolvedMember);
      }
      return buildMockExitIp(grp?.region ?? "US", prov, Date.now() % 50);
    }
    if (targetId.startsWith("chain:")) {
      const cid = targetId.slice("chain:".length);
      const chain = store.chains.find((c) => c.id === cid);
      const lastHop = chain ? store.nodes.find((n) => n.id === chain.hops[chain.hops.length - 1]) : null;
      const info =
        lastHop?.id === "n-tw-xhttp"
          ? {
              ...(lastHop.exitIp ?? buildMockExitIp("JP", prov, 7)),
              provider: prov,
              checkedAt: Math.floor(Date.now() / 1000),
            }
          : buildMockExitIp(lastHop?.region ?? "US", prov, Date.now() % 50);
      store.chains = store.chains.map((c) => (c.id === cid ? { ...c, exitIp: info } : c));
      return info;
    }
    const node = store.nodes.find((n) => n.id === targetId);
    const info =
      node?.id === "n-tw-xhttp"
        ? {
            ...(node.exitIp ?? buildMockExitIp("JP", prov, 9)),
            provider: prov,
            checkedAt: Math.floor(Date.now() / 1000),
          }
        : buildMockExitIp(node?.region ?? "US", prov, Date.now() % 50);
    store.nodes = store.nodes.map((n) => (n.id === targetId ? { ...n, exitIp: info } : n));
    return info;
  },

  testExitIpProvider(
    provider: string,
    customUrl?: string | null,
    _customAuth?: string | null,
  ): ExitIpInfo {
    ensureInit();
    if (provider === "custom") {
      const clean = (customUrl ?? "").trim();
      if (!/^https?:\/\//i.test(clean)) {
        throw new Error("Custom Exit IP URL must start with http:// or https://");
      }
    }
    return buildMockExitIp("JP", provider || "ipwho_is", 5);
  },

  startCore(): [CoreInfo, PreflightReport] {
    ensureInit();
    store.coreInfo.installed = true;
    store.coreInfo.running = true;
    buildCompiled();
    return [
      { ...store.coreInfo },
      { ok: true, exitCode: 0, stdout: "preflight ok", stderr: "", deprecatedWarnings: [] },
    ];
  },

  stopCore(): CoreInfo {
    ensureInit();
    store.coreInfo.running = false;
    store.coreInfo.netguardArmed = false;
    store.xrayInfo.running = false;
    store.settings.systemProxyEnabled = false;
    store.settings.appProxyEnabled = false;
    store.settings.tunEnabled = false;
    store.captureMode = "off";
    store.serviceStatus.appProxyRunning = false;
    store.serviceStatus.tunRunning = false;
    store.appProxyStatus.running = false;
    return { ...store.coreInfo };
  },

  connectProxy(): ConnectProxyResult {
    ensureInit();
    if (!store.coreInfo.installed) {
      throw new Error("CORE_NOT_INSTALLED");
    }
    if (store.nodes.length === 0) {
      throw new Error("NO_NODES_CONFIGURED");
    }
    store.coreInfo.running = true;
    const savedSys = store.settings.lastTakeoverSysProxy;
    const savedCap = store.settings.lastTakeoverCaptureMode as CaptureMode | null | undefined;
    let targetSys = savedSys ?? false;
    let targetCap: CaptureMode =
      savedCap === "apps" || savedCap === "tun" || savedCap === "off" ? savedCap : "off";
    if (!targetSys && targetCap === "off") {
      targetSys = true;
    }

    let needsAuthFor: CaptureMode | null = null;
    if (targetCap !== "off" && (!store.serviceStatus.connected || store.serviceStatus.mode === "off")) {
      needsAuthFor = targetCap;
      targetCap = "off";
    }

    if (targetCap === "tun") {
      targetSys = false;
    }

    store.captureMode = targetCap;
    store.settings.systemProxyEnabled = targetSys;
    store.settings.appProxyEnabled = targetCap === "apps";
    store.settings.tunEnabled = targetCap === "tun";
    store.coreInfo.netguardArmed = targetSys;
    store.serviceStatus.appProxyRunning = targetCap === "apps";
    store.serviceStatus.tunRunning = targetCap === "tun";
    store.appProxyStatus.running = targetCap === "apps";
    buildCompiled();

    return {
      coreInfo: { ...store.coreInfo },
      settings: { ...store.settings },
      captureMode: store.captureMode,
      preflight: { ok: true, exitCode: 0, stdout: "preflight ok", stderr: "", deprecatedWarnings: [] },
      needsAuthFor,
    };
  },

  disconnectProxy(): CoreInfo {
    ensureInit();
    store.settings.lastTakeoverSysProxy = store.settings.systemProxyEnabled;
    store.settings.lastTakeoverCaptureMode = store.captureMode;
    return this.stopCore();
  },

  checkXrayUpdate(): CoreUpdateCheckReport {
    ensureInit();
    return {
      installedVersion: store.xrayInfo.version,
      latestVersion: "26.11.9",
      latestTag: "v26.11.9",
      updateAvailable: !store.xrayInfo.installed,
      assetName: "Xray-windows-64.zip",
      downloadUrl: "https://github.com/XTLS/Xray-core/releases",
      checkedVia: "direct",
    };
  },

  downloadOfficialXray(): XraySidecarInfo {
    ensureInit();
    store.xrayInfo = {
      ...store.xrayInfo,
      installed: true,
      version: "26.11.9",
      sha256: "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92",
    };
    buildCompiled();
    return { ...store.xrayInfo };
  },

  importXrayBinary(path: string): XraySidecarInfo {
    ensureInit();
    store.xrayInfo = {
      ...store.xrayInfo,
      installed: true,
      version: "26.11.9",
      binaryPath: path || store.xrayInfo.binaryPath,
      sha256: "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92",
    };
    buildCompiled();
    return { ...store.xrayInfo };
  },

  uninstallXrayBinary(): XraySidecarInfo {
    ensureInit();
    store.xrayInfo = {
      ...store.xrayInfo,
      installed: false,
      running: false,
      version: null,
      sha256: null,
      activeBridges: 0,
    };
    buildCompiled();
    return { ...store.xrayInfo };
  },

  downloadOfficialCore(): CoreInfo {
    ensureInit();
    store.coreInfo.installed = true;
    store.coreInfo.version = "1.14.11";
    return { ...store.coreInfo };
  },

  checkCoreUpdate(): CoreUpdateCheckReport {
    ensureInit();
    return {
      installedVersion: store.coreInfo.version,
      latestVersion: "1.14.11",
      latestTag: "v1.14.11",
      updateAvailable: false,
      assetName: "sing-box-1.14.11-windows-amd64.zip",
      downloadUrl: "https://github.com/SagerNet/sing-box/releases",
      checkedVia: "direct",
    };
  },

  checkAppUpdate(): AppUpdateCheckReport {
    ensureInit();
    return {
      currentVersion: "0.1.0",
      latestVersion: store.scenario === "update-ready" ? "0.2.0" : "0.1.0",
      latestTag: store.scenario === "update-ready" ? "v0.2.0" : "v0.1.0",
      updateAvailable: store.scenario === "update-ready",
      noReleaseYet: false,
      releaseName: "Bypax v0.2.0",
      releaseUrl: "https://github.com/Nexusyyan/bypax/releases",
      publishedAt: "2026-11-26T12:00:00Z",
      releaseNotes: [
        "### What's Changed",
        "",
        "#### Features",
        "- **ui**: unify `NodesView` latency and bandwidth testing into a header split button (`d834a1a`)",
        "- **routing**: expand rule assignment modals, add pointer drag reordering, and show per-member delays (`823a1bb`)",
        "",
        "#### Fixes",
        "- **netstack**: relax Windows loopback RST probe timeout to prevent CI flake (`8c31b7c`)",
        "",
        "**Full Changelog**: https://github.com/Nexusyyan/bypax/compare/v0.1.0...v0.2.0",
        "",
        "### Downloads",
        "",
        "| Package | Platform | Description | SHA-256 |",
        "| --- | --- | --- | --- |",
        "| `bypax-v0.2.0-x86_64-windows-portable.zip` | Windows x64 | Portable bundle | `21f173f050660cf8315acd91edf6d78bb6546908e41284418bb0538e65f630c5` |",
      ].join("\n"),
      installMode: "portable",
      inAppUpdateSupported: true,
      checkedVia: "local_proxy",
      checkedAtMs: Date.now(),
    };
  },

  runPreflight(simulateBad: boolean): PreflightReport {
    return simulateBad
      ? {
          ok: false,
          exitCode: 1,
          stdout: "",
          stderr: "FATAL[0000] decode config: invalid outbound tag",
          deprecatedWarnings: [],
        }
      : { ok: true, exitCode: 0, stdout: "ok", stderr: "", deprecatedWarnings: [] };
  },

  applyStrategy(strategyId: string): ApplyStrategyResult {
    ensureInit();
    void strategyId;
    return {
      rules: store.rules.map((r) => ({ ...r })),
      ruleSets: store.ruleSets.map((rs) => ({ ...rs })),
      compiled: buildCompiled(),
    };
  },

  syncRuleSets(tags: string[] = []): Promise<SyncRuleSetsResult> {
    ensureInit();
    return runMockRuleSetSync(tags);
  },

  cancelRuleSetSync(): void {
    mockRuleSetSyncCancelFlag.cancelled = true;
  },

  onRuleSetSyncProgress(cb: (ev: RuleSetSyncProgressEvent) => void): () => void {
    mockRuleSetSyncListeners.add(cb);
    return () => {
      mockRuleSetSyncListeners.delete(cb);
    };
  },

  runSpeedTest(
    targetIds: string[],
    options?: {
      provider?: string;
      preset?: string;
      threads?: number;
      downloadOnly?: boolean;
    },
  ): Promise<SpeedTestRunResult> {
    ensureInit();
    return runMockSpeedTest(targetIds, options);
  },

  cancelSpeedTest(): void {
    mockSpeedTestCancelFlag.cancelled = true;
  },

  onSpeedTestProgress(cb: (ev: SpeedTestProgressEvent) => void): () => void {
    mockSpeedTestListeners.add(cb);
    return () => {
      mockSpeedTestListeners.delete(cb);
    };
  },

  testRouteTarget(input: string): RouteTestResult {
    ensureInit();
    const host = input
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .split("/")[0]
      .split(":")[0];
    const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(host);
    const isPrivateIp =
      host.startsWith("192.168.") || host.startsWith("10.") || host.startsWith("100.64.");
    if (isPrivateIp) {
      return {
        input,
        normalizedHost: host,
        isIp,
        isPrivateIp,
        routeMode: store.settings.routeMode,
        matchedRuleId: "classic-private",
        matchedRuleTitle: "Private & LAN",
        matchedBy: "ip_is_private",
        target: "direct",
        resolvedExitKind: "direct",
        resolvedExitLabel: "Direct",
        resolvedNodeId: null,
        resolvedNodeRegion: null,
        dnsServer: "dns-system",
        dnsReason: "Private LAN direct bypass",
      };
    }

    const matchedRule =
      store.settings.routeMode === "rule"
        ? store.rules.find((r) => {
            if (!r.enabled) return false;
            return r.patterns.some((p) => {
              const needle = p.trim().toLowerCase().replace(/^\./, "");
              return needle.length > 0 && (host === needle || host.endsWith(`.${needle}`));
            });
          }) ?? null
        : null;

    const target =
      store.settings.routeMode === "direct"
        ? "direct"
        : store.settings.routeMode === "global"
          ? "main"
          : matchedRule?.target ?? "main";

    let resolvedExitKind = "node";
    let resolvedExitLabel = "JP Tokyo-02 Direct-IPLC";
    let resolvedNodeId: string | null = store.settings.mainNodeId ?? "n-jp-02";
    let resolvedNodeRegion: string | null = "JP";

    if (target === "direct") {
      resolvedExitKind = "direct";
      resolvedExitLabel = "Direct";
      resolvedNodeId = null;
      resolvedNodeRegion = null;
    } else if (target === "reject") {
      resolvedExitKind = "reject";
      resolvedExitLabel = "Reject";
      resolvedNodeId = null;
      resolvedNodeRegion = null;
    } else if (target.startsWith("chain:")) {
      const cid = target.slice("chain:".length);
      const chain = store.chains.find((c) => c.id === cid);
      resolvedExitKind = "chain";
      resolvedExitLabel = chain ? chain.name : cid;
      resolvedNodeId = target;
      resolvedNodeRegion = null;
    } else if (target.startsWith("auto:")) {
      const region = target.slice("auto:".length).toUpperCase();
      const cand =
        store.nodes.find((n) => n.region.toUpperCase() === region) ?? store.nodes[0] ?? null;
      resolvedExitKind = "auto";
      resolvedExitLabel = cand ? cand.remark : target;
      resolvedNodeId = cand?.id ?? null;
      resolvedNodeRegion = cand?.region ?? region;
    } else {
      const lookupId = target === "main" ? store.settings.mainNodeId ?? "" : target;
      if (lookupId.startsWith("chain:")) {
        const cid = lookupId.slice("chain:".length);
        const chain = store.chains.find((c) => c.id === cid);
        resolvedExitKind = "chain";
        resolvedExitLabel = chain ? chain.name : cid;
        resolvedNodeId = lookupId;
        resolvedNodeRegion = null;
      } else {
        const node = store.nodes.find((n) => n.id === lookupId) ?? store.nodes[0] ?? null;
        resolvedExitKind = "node";
        resolvedExitLabel = node ? node.remark : "None";
        resolvedNodeId = node?.id ?? null;
        resolvedNodeRegion = node?.region ?? null;
      }
    }

    return {
      input,
      normalizedHost: host,
      isIp,
      isPrivateIp,
      routeMode: store.settings.routeMode,
      matchedRuleId: matchedRule?.id ?? null,
      matchedRuleTitle: matchedRule?.title ?? null,
      matchedBy: matchedRule
        ? matchedRule.ruleSet
          ? `rule_set:${matchedRule.ruleSet}`
          : "domain_suffix"
        : "final",
      target,
      resolvedExitKind,
      resolvedExitLabel,
      resolvedNodeId,
      resolvedNodeRegion,
      dnsServer: target === "direct" ? "dns-local" : "dns-remote",
      dnsReason: target === "direct" ? "Local China DNS" : "Remote encrypted DNS",
    };
  },

  updateSettings(next: AppSettings): CompileOutput {
    ensureInit();
    store.settings = { ...next };
    return buildCompiled();
  },

  restoreNetguardNow(): CoreInfo {
    ensureInit();
    store.captureMode = "off";
    store.settings.systemProxyEnabled = false;
    store.settings.appProxyEnabled = false;
    store.settings.tunEnabled = false;
    store.serviceStatus.appProxyRunning = false;
    store.serviceStatus.tunRunning = false;
    store.appProxyStatus.running = false;
    store.coreInfo.netguardArmed = false;
    return { ...store.coreInfo };
  },
};
