import { describe, expect, it } from "vitest";
import en from "../locales/en.json";
import zhCN from "../locales/zh-CN.json";
import type { NodeIR, OutboundGroup, ProxyChain, SimpleRoutingRule } from "../types";
import {
  buildLiveMemberDelayMap,
  buildTakeoverSummary,
  CHAINS_GROUP_ID,
  GROUPS_GROUP_ID,
  chainIdToOutboundTag,
  chainRequiresXraySidecar,
  computeAvailableRegions,
  computeMainExitReferences,
  delayColorVar,
  evaluateRouteSimulation,
  filterAndSortNodes,
  filterAndSortNodesAndChains,
  formatBytes,
  formatConnectionExit,
  formatConnectionRule,
  formatLatency,
  formatRelativeCheckedAt,
  humanizeLogMessage,
  latencySortKey,
  middleTruncate,
  nodeRequiresXraySidecar,
  nodeXrayMicroTags,
  normalizeRecoveryFaultKind,
  PROTO_BADGES,
  pushRingBuffer,
  resolveActiveRecoveryFault,
  resolveEffectiveChainDelay,
  resolveEffectiveNodeDelay,
  resolveTargetExit,
  summarizeChainHops,
  validateChainHops,
} from "./nodes";
import { latencyTier } from "../components/SignalBars";
import { normalizeIsoCode, parseFlagText } from "../components/RegionFlag";
import {
  applyGroupOrder,
  buildNodeShareUri,
  compileCustomGroupRule,
  extractMachineCluster,
  groupEntriesByDimension,
  moveGroupByOffset,
  renameInGroupOrder,
  reorderGroupList,
} from "./nodeGrouping";
import {
  describeGroupMember,
  resolveGroupActiveMemberDisplay,
  resolveOutboundGroupSummary,
} from "./outboundGroups";
import {
  findLinkedPresetRule,
  sortPresets,
  summarizeRuleChips,
} from "../features/apps/presetHelpers";
import {
  activeSortDirection,
  activeSortKey,
  compareConnectionsBySort,
  toggleConnectionSort,
} from "../features/monitor/sortHelpers";
import { mockBackend } from "../api/mockState";

function collectLeafKeys(obj: Record<string, unknown>, prefix = ""): string[] {
  const keys: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      keys.push(...collectLeafKeys(v as Record<string, unknown>, path));
    } else {
      keys.push(path);
    }
  }
  return keys.sort();
}

const SAMPLE_NODES: NodeIR[] = [
  {
    id: "n-jp-1",
    protocol: "vless",
    remark: "JP-Tokyo-01",
    server: "jp1.example.com",
    port: 443,
    group: "VPS",
    region: "JP",
    wgLocalAddress: [],
    realDelayMs: 52,
    createdAt: "2026-11-25T00:00:00Z",
  },
  {
    id: "n-us-1",
    protocol: "hysteria2",
    remark: "US-LA-Residential",
    server: "us1.example.com",
    port: 8443,
    group: "Sub",
    region: "US",
    wgLocalAddress: [],
    realDelayMs: 145,
    createdAt: "2026-11-25T00:00:00Z",
  },
  {
    id: "n-hk-1",
    protocol: "shadowsocks",
    remark: "HK-IPLC-01",
    server: "hk1.example.com",
    port: 10443,
    group: "Sub",
    region: "HK",
    wgLocalAddress: [],
    realDelayMs: 31,
    createdAt: "2026-11-25T00:00:00Z",
  },
];

describe("Bypax frontend utilities, brand hygiene & i18n parity", () => {
  it("keeps en.json and zh-CN.json key sets strictly identical", () => {
    const enKeys = collectLeafKeys(en as Record<string, unknown>);
    const zhKeys = collectLeafKeys(zhCN as Record<string, unknown>);
    expect(zhKeys).toEqual(enKeys);
  });

  it("excludes legacy brand names and sing-box from user-facing locale strings", () => {
    const allStrings = JSON.stringify({ en, zhCN });
    expect(allStrings).not.toMatch(/portline|bypath|sing-box|Network Extension/i);
  });

  it("provides localized onboarding guards, conflict toast placeholder, and offline demo copy", () => {
    expect(en.toast.noNodesSysProxy.length).toBeGreaterThan(0);
    expect(zhCN.toast.noNodesSysProxy.length).toBeGreaterThan(0);
    expect(en.toast.instanceConflict).toContain("{runningPath}");
    expect(zhCN.toast.instanceConflict).toContain("{runningPath}");
    expect(en.nodes.importSample.toLowerCase()).toContain("preview");
    expect(zhCN.nodes.importSample).toContain("\u4ec5\u9884\u89c8");
    expect(en.nodes.sampleTooltip.length).toBeGreaterThan(0);
    expect(zhCN.nodes.sampleTooltip.length).toBeGreaterThan(0);
  });

  it("formats one-line takeover summary and middle truncation cleanly", () => {
    const labels = {
      modeRule: "Rule",
      modeGlobal: "Global",
      modeDirect: "Direct",
      sysProxy: "Browsers via System Proxy",
      apps: "{count} apps proxied",
      appsOne: "1 app proxied",
      noApps: "App Proxy: no apps selected",
      tun: "All traffic (TUN)",
      none: "Not capturing any traffic",
    };
    expect(buildTakeoverSummary("rule", true, "apps", 3, labels)).toBe(
      "Rule \u00b7 Browsers via System Proxy \u00b7 3 apps proxied",
    );
    expect(buildTakeoverSummary("rule", false, "apps", 1, labels)).toBe(
      "Rule \u00b7 1 app proxied",
    );
    expect(buildTakeoverSummary("direct", false, "off", 0, labels)).toBe(
      "Direct \u00b7 Not capturing any traffic",
    );
    expect(middleTruncate("C:\\Users\\demo\\AppData\\Local\\Cursor.exe", 26).length).toBeLessThanOrEqual(26);
    expect(latencyTier(45).bars).toBe(4);
    expect(latencyTier(580).bars).toBe(1);
    expect(latencyTier(-1)).toEqual({ bars: 0, colorVar: "var(--latency-bad)" });
    expect(delayColorVar(45)).toBe("var(--latency-fast)");
    expect(delayColorVar(-1)).toBe("var(--latency-bad)");
    expect(formatLatency(null)).toBe("--");
    expect(formatLatency(-1)).toBe("-1ms");
    expect(formatLatency(64)).toBe("64 ms");
  });

  it("ranks failed -1ms nodes strictly last when sorting by latency and validates proxy chains", () => {
    const mixed: NodeIR[] = [
      { ...SAMPLE_NODES[0], id: "n-fail", remark: "Failed Node", realDelayMs: -1 },
      { ...SAMPLE_NODES[0], id: "n-untested", remark: "Untested Node", realDelayMs: null },
      { ...SAMPLE_NODES[0], id: "n-slow", remark: "Slow Node", realDelayMs: 280 },
      { ...SAMPLE_NODES[0], id: "n-fast", remark: "Fast Node", realDelayMs: 42 },
    ];
    const sorted = filterAndSortNodes(mixed, "ALL", "", "delay");
    expect(sorted.map((n) => n.id)).toEqual(["n-fast", "n-slow", "n-untested", "n-fail"]);
    expect(latencySortKey(42)).toBeLessThan(latencySortKey(null));
    expect(latencySortKey(null)).toBeLessThan(latencySortKey(-1));

    const httpRelay: NodeIR = {
      ...SAMPLE_NODES[0],
      id: "n-http-relay",
      protocol: "http",
      remark: "HTTP Relay",
    };
    const nodeMap = new Map<string, NodeIR>([
      ...SAMPLE_NODES.map((n) => [n.id, n] as const),
      [httpRelay.id, httpRelay],
    ]);

    const okChain = validateChainHops(["n-hk-1", "n-us-1"], nodeMap);
    expect(okChain.valid).toBe(true);
    expect(okChain.httpOverUdpWarnings).toHaveLength(0);

    const warnChain = validateChainHops(["n-http-relay", "n-us-1"], nodeMap);
    expect(warnChain.valid).toBe(true);
    expect(warnChain.httpOverUdpWarnings).toHaveLength(1);
    expect(warnChain.httpOverUdpWarnings[0].nextProtocol).toBe("hysteria2");

    const dupChain = validateChainHops(["n-hk-1", "n-hk-1"], nodeMap);
    expect(dupChain.valid).toBe(false);
    expect(dupChain.duplicateHopIds).toEqual(["n-hk-1"]);

    const chains: ProxyChain[] = [
      {
        id: "c-hk-us",
        name: "HK -> US Chain",
        hops: ["n-hk-1", "n-us-1"],
        enabled: true,
        realDelayMs: 180,
        createdAt: "2026-11-27T00:00:00Z",
      },
    ];
    const resolved = resolveTargetExit(
      "chain:c-hk-us",
      SAMPLE_NODES,
      "n-jp-1",
      { direct: "Direct", reject: "Reject", noNode: "None" },
      chains,
    );
    expect(resolved.kind).toBe("chain");
    expect(resolved.label).toBe("HK -> US Chain");

    // Exact region match must never confuse "DE" with substring inside "RESIDENTIAL"
    const deRes = resolveTargetExit(
      "auto:DE",
      [
        ...SAMPLE_NODES,
        { ...SAMPLE_NODES[0], id: "n-de-1", remark: "DE-Frankfurt-01", region: "DE", realDelayMs: 320 },
      ],
      "n-jp-1",
      { direct: "Direct", reject: "Reject", noNode: "None" },
      chains,
    );
    expect(deRes.node?.id).toBe("n-de-1");
  });

  it("filters and sorts nodes by group, query, delay, and name", () => {
    const byDelay = filterAndSortNodes(SAMPLE_NODES, "ALL", "", "delay");
    expect(byDelay.map((n) => n.id)).toEqual(["n-hk-1", "n-jp-1", "n-us-1"]);

    const byGroup = filterAndSortNodes(SAMPLE_NODES, "Sub", "hy2", "default");
    expect(byGroup.map((n) => n.id)).toEqual(["n-us-1"]);

    const byName = filterAndSortNodes(SAMPLE_NODES, "ALL", "", "name");
    expect(byName.map((n) => n.id)).toEqual(["n-hk-1", "n-jp-1", "n-us-1"]);
  });

  it("merges proxy chains into All view, isolates Chains group, and summarizes hop paths", () => {
    const chains: ProxyChain[] = [
      {
        id: "c-hk-us",
        name: "HK -> US AI",
        hops: ["n-hk-1", "n-us-1"],
        enabled: true,
        realDelayMs: 90,
        createdAt: "2026-11-28T00:00:00Z",
      },
      {
        id: "c-triple",
        name: "Triple Relay",
        hops: ["n-hk-1", "n-jp-1", "n-us-1"],
        enabled: true,
        realDelayMs: -1,
        createdAt: "2026-11-28T00:00:00Z",
      },
    ];

    const entryKey = (e: (typeof allDefault)[number]) =>
      e.kind === "group" ? `group:${e.group.id}` : e.kind === "chain" ? `chain:${e.chain.id}` : e.node.id;
    const entryRawId = (e: (typeof allDefault)[number]) =>
      e.kind === "group" ? e.group.id : e.kind === "chain" ? e.chain.id : e.node.id;

    // Default sort in ALL pins chains at top followed by regular nodes
    const allDefault = filterAndSortNodesAndChains(SAMPLE_NODES, chains, "ALL", "", "default");
    expect(allDefault.map(entryKey)).toEqual(
      ["chain:c-hk-us", "chain:c-triple", "n-jp-1", "n-us-1", "n-hk-1"],
    );

    // Chains group shows only chains
    const chainsOnly = filterAndSortNodesAndChains(
      SAMPLE_NODES,
      chains,
      CHAINS_GROUP_ID,
      "",
      "default",
    );
    expect(chainsOnly.map(entryRawId)).toEqual([
      "c-hk-us",
      "c-triple",
    ]);

    // Specific node group excludes chains
    const vpsOnly = filterAndSortNodesAndChains(SAMPLE_NODES, chains, "VPS", "", "default");
    expect(vpsOnly.map(entryRawId)).toEqual(["n-jp-1"]);

    // Delay sort ranks positive latencies ascending across nodes + chains, failed -1ms last
    const byDelay = filterAndSortNodesAndChains(SAMPLE_NODES, chains, "ALL", "", "delay");
    expect(byDelay.map(entryKey)).toEqual([
      "n-hk-1",
      "n-jp-1",
      "chain:c-hk-us",
      "n-us-1",
      "chain:c-triple",
    ]);

    // Search matches chain hop metadata (e.g. "3h" or hop server/protocol)
    const search3h = filterAndSortNodesAndChains(SAMPLE_NODES, chains, "ALL", "3h", "default");
    expect(search3h).toHaveLength(1);
    expect(search3h[0].kind).toBe("chain");

    const nodeMap = new Map(SAMPLE_NODES.map((n) => [n.id, n]));
    const summary2 = summarizeChainHops(chains[0], nodeMap);
    expect(summary2.entryRegion).toBe("HK");
    expect(summary2.exitRegion).toBe("US");
    expect(summary2.compactPath).toBe("HK-IPLC-01 -> US-LA-Residential");
    expect(summary2.shortPath).toBe("IPLC-01 -> LA-Reside..");
    expect(summary2.missingCount).toBe(0);

    const summary3 = summarizeChainHops(chains[1], nodeMap);
    expect(summary3.compactPath).toBe("HK-IPLC-01 -> +1 -> US-LA-Residential");
    expect(summary3.fullPath).toBe("HK-IPLC-01 -> JP-Tokyo-01 -> US-LA-Residential");

    const missingSummary = summarizeChainHops(
      { ...chains[0], hops: ["n-hk-1", "n-deleted"] },
      nodeMap,
    );
    expect(missingSummary.missingCount).toBe(1);
  });

  it("caps log ring buffer strictly at configured maximum", () => {
    let buf: number[] = [];
    for (let i = 0; i < 650; i++) {
      buf = pushRingBuffer(buf, i, 500);
    }
    expect(buf.length).toBe(500);
    expect(buf[0]).toBe(649);
    expect(buf[499]).toBe(150);
  });

  it("evaluates plain-language route simulator accurately across modes", () => {
    const rules: SimpleRoutingRule[] = [
      {
        id: "r-ai",
        title: "AI Platforms",
        titleEn: "AI Platforms",
        description: "chatgpt.com",
        patterns: ["chatgpt.com", "openai.com"],
        processNames: [],
        target: "auto:US",
        enabled: true,
        priority: 1,
      },
    ];
    const labels = {
      direct: "Direct",
      reject: "Block",
      noNode: "None",
      defaultFallback: "Fallback",
      directMode: "Direct Mode",
      globalMode: "Global Mode",
      matchedPrefix: "Matched:",
    };

    const hit = evaluateRouteSimulation(
      "chatgpt.com",
      "rule",
      rules,
      SAMPLE_NODES,
      "n-jp-1",
      labels,
      true
    );
    expect(hit.matchedRuleId).toBe("r-ai");
    expect(hit.exit.node?.id).toBe("n-us-1");

    const fallback = evaluateRouteSimulation(
      "youtube.com",
      "rule",
      rules,
      SAMPLE_NODES,
      "n-jp-1",
      labels,
      true
    );
    expect(fallback.matchedRuleId).toBeNull();
    expect(fallback.exit.node?.id).toBe("n-jp-1");

    const direct = evaluateRouteSimulation(
      "chatgpt.com",
      "direct",
      rules,
      SAMPLE_NODES,
      "n-jp-1",
      labels,
      true
    );
    expect(direct.exit.kind).toBe("direct");
  });

  it("formats byte sizes cleanly", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(10 * 1024 * 1024)).toBe("10.0 MB");
  });

  it("derives available regions strictly from imported nodes and supports HTTP/SOCKS", () => {
    const auNodes: NodeIR[] = [
      { ...SAMPLE_NODES[0], id: "a1", protocol: "http", region: "AU" },
      { ...SAMPLE_NODES[0], id: "a2", protocol: "socks", region: "AU" },
      { ...SAMPLE_NODES[0], id: "a3", protocol: "vless", region: "OTHER" },
    ];
    const buckets = computeAvailableRegions(auNodes);
    expect(buckets).toEqual([{ code: "AU", count: 2 }]);
    expect(PROTO_BADGES.http).toBe("HTTP");
    expect(PROTO_BADGES.socks).toBe("SOCKS");
  });

  it("formats connection exits, rules, and log messages into human-readable labels", () => {
    const liveNodes: NodeIR[] = [
      {
        ...SAMPLE_NODES[0],
        id: "n-vless-c36e1afb",
        protocol: "vless",
        remark: "edge-us REALITY (Edge)",
        region: "US",
      },
      {
        ...SAMPLE_NODES[0],
        id: "n-tuic-bf855003",
        protocol: "tuic",
        remark: "AU edge-au TUIC-8443",
        region: "AU",
      },
    ];
    const nodeById = new Map(liveNodes.map((n) => [n.id, n]));
    const exitLabels = {
      direct: "Direct",
      reject: "Blocked",
      mainExit: "Main Exit",
      autoAll: "Auto All",
      autoRegionPrefix: "Auto",
      regions: { AU: "Australia", US: "United States" },
    };

    const mainConn = formatConnectionExit(["n-vless-c36e1afb", "main-exit"], nodeById, exitLabels);
    expect(mainConn.label).toBe("edge-us REALITY (Edge)");
    expect(mainConn.protocol).toBe("VLESS");
    expect(mainConn.groupHint).toBe("Main Exit");

    const autoConn = formatConnectionExit(["n-tuic-bf855003", "auto-au"], nodeById, exitLabels);
    expect(autoConn.label).toBe("AU edge-au TUIC-8443");
    expect(autoConn.protocol).toBe("TUIC");
    expect(autoConn.groupHint).toBe("Auto Australia");

    const directConn = formatConnectionExit(["direct"], nodeById, exitLabels);
    expect(directConn.kind).toBe("direct");
    expect(directConn.label).toBe("Direct");

    const rules: SimpleRoutingRule[] = [
      {
        id: "r-ai",
        title: "AI",
        titleEn: "AI Platforms",
        description: "OpenAI",
        patterns: ["openai.com", "chatgpt.com", "claude.ai"],
        processNames: [],
        target: "auto:AU",
        enabled: true,
        priority: 1,
      },
    ];
    const ruleLabels = {
      defaultFallback: "Default Fallback",
      directMode: "Direct Mode",
      globalMode: "Global Mode",
      lanDirect: "LAN Direct",
      portRulePrefix: "Port",
      domainRuleFallback: "Domain Rule",
      processRuleFallback: "Process Rule",
    };

    const aiRule = formatConnectionRule(
      "domain_suffix=[openai.com chatgpt.com claude.ai...] => route(auto-au)",
      rules,
      [],
      ruleLabels,
      { "r-ai": "AI Platforms" },
      true
    );
    expect(aiRule.label).toBe("AI Platforms");
    expect(aiRule.kind).toBe("rule");

    const finalRule = formatConnectionRule("final", rules, [], ruleLabels, {}, true);
    expect(finalRule.label).toBe("Default Fallback");
    expect(finalRule.kind).toBe("fallback");

    const directModeRule = formatConnectionRule("clash_mode=direct => route(direct)", rules, [], ruleLabels, {}, true);
    expect(directModeRule.label).toBe("Direct Mode");
    expect(directModeRule.kind).toBe("mode");

    const globalModeRule = formatConnectionRule("clash_mode=global => route(main-exit)", rules, [], ruleLabels, {}, true);
    expect(globalModeRule.label).toBe("Global Mode");
    expect(globalModeRule.kind).toBe("mode");

    const lanRule = formatConnectionRule("ip_is_private=true => route(direct)", rules, [], ruleLabels, {}, true);
    expect(lanRule.label).toBe("LAN Direct");

    const cgnatRule = formatConnectionRule("ip_cidr=[100.64.0.0/10] => route(direct)", rules, [], ruleLabels, {}, true);
    expect(cgnatRule.label).toBe("LAN Direct");
    expect(cgnatRule.kind).toBe("lan");

    const meshRule = formatConnectionRule(
      "domain_suffix=[local lan ... netbird.selfhosted netbird.cloud] => route(direct)",
      rules,
      [],
      ruleLabels,
      {},
      true
    );
    expect(meshRule.label).toBe("LAN Direct");
    expect(meshRule.kind).toBe("lan");

    const humanized = humanizeLogMessage(
      "outbound/vless[n-vless-c36e1afb]: outbound connection via [auto-au]",
      nodeById,
      exitLabels
    );
    expect(humanized).toBe(
      "outbound/vless[edge-us REALITY (Edge)]: outbound connection via [Auto Australia]"
    );

    const localDirectExit = formatConnectionExit(["local_direct"], nodeById, exitLabels);
    expect(localDirectExit).toMatchObject({ label: "Direct", kind: "direct" });
    const localRejectExit = formatConnectionExit(["local_reject"], nodeById, exitLabels);
    expect(localRejectExit).toMatchObject({ label: "Blocked", kind: "reject" });

    const mockAppRules = [
      {
        id: "ap-steam",
        name: "Steam",
        enabled: true,
        priority: 10,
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
        notes: "",
      },
    ];
    const steamMixedAppRule = formatConnectionRule(
      "inbound=in-10808 && (process_name=[steam.exe steamwebhelper.exe] || process_path_regex=[(?i)\\\\Steam\\\\]) => route(direct)",
      rules,
      [],
      { ...ruleLabels, appRulePrefix: "App Rule", appUnmatchedDirect: "App Proxy unmatched (Direct)" },
      {},
      true,
      mockAppRules
    );
    expect(steamMixedAppRule.label).toBe("App Rule \u00b7 Steam");

    const unmatchedTun = formatConnectionRule(
      "inbound=tun-in (unmatched direct)",
      rules,
      [],
      { ...ruleLabels, appUnmatchedDirect: "App Proxy unmatched (Direct)" },
      {},
      true,
      mockAppRules
    );
    expect(unmatchedTun.label).toBe("App Proxy unmatched (Direct)");
  });

  it("extracts regional flag emojis cleanly for Windows SVG flag rendering and scales delay thresholds", () => {
    const usFlag = "\u{1F1FA}\u{1F1F8} Los Angeles 01";
    const parsed = parseFlagText(usFlag, "OTHER");
    expect(parsed.isoCode).toBe("US");
    expect(parsed.cleanText).toBe("Los Angeles 01");

    const ukFallback = parseFlagText("London Node", "UK");
    expect(ukFallback.isoCode).toBe("GB");
    expect(ukFallback.cleanText).toBe("London Node");

    expect(normalizeIsoCode("OTHER")).toBeNull();
    expect(delayColorVar(140)).toBe("var(--latency-ok)");
    expect(delayColorVar(280)).toBe("var(--latency-slow)");
    expect(delayColorVar(550)).toBe("var(--latency-bad)");
  });

  it("suppresses false standby alarms and maps canonical recovery faults without unknown pipe fallback", () => {
    const standbyService = {
      platform: "windows" as const,
      mode: "off" as const,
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
    };
    const activeService = {
      ...standbyService,
      mode: "service" as const,
      installed: true,
      running: true,
      connected: true,
      elevated: true,
      state: "running",
    };

    // Healthy standby: NEVER alarm on access_denied, missing_dll, or unknown kinds
    expect(
      resolveActiveRecoveryFault({
        captureMode: "off",
        serviceStatus: standbyService,
        driverStatus: {
          platform: "windows",
          elevated: false,
          dllLoaded: true,
          dllPath: null,
          driverOpened: false,
          driverVersion: null,
          error: "Access denied",
          errorKind: "access_denied",
        },
      }),
    ).toBeNull();
    expect(
      resolveActiveRecoveryFault({
        captureMode: "off",
        serviceStatus: standbyService,
        driverStatus: {
          platform: "windows",
          elevated: false,
          dllLoaded: false,
          dllPath: null,
          driverOpened: false,
          driverVersion: null,
          error: "missing",
          errorKind: "missing_dll",
        },
      }),
    ).toBeNull();

    // Unknown/access_denied/other NEVER fall through to pipe_timeout even when active
    expect(normalizeRecoveryFaultKind("access_denied")).toBeNull();
    expect(normalizeRecoveryFaultKind("other")).toBeNull();
    expect(normalizeRecoveryFaultKind("unexpected_xyz")).toBeNull();
    expect(
      resolveActiveRecoveryFault({
        captureMode: "apps",
        serviceStatus: { ...activeService, errorKind: "other" },
      }),
    ).toBeNull();

    // Canonical mapping for all 4 real actionable faults
    expect(
      resolveActiveRecoveryFault({
        captureMode: "apps",
        serviceStatus: { ...activeService, errorKind: "blocked_by_security" },
      }),
    ).toBe("hvci_blocked");
    expect(
      resolveActiveRecoveryFault({
        captureMode: "apps",
        serviceStatus: activeService,
        driverStatus: {
          platform: "windows",
          elevated: true,
          dllLoaded: false,
          dllPath: null,
          driverOpened: false,
          driverVersion: null,
          error: "missing",
          errorKind: "missing_sys",
        },
      }),
    ).toBe("driver_missing");
    expect(
      resolveActiveRecoveryFault({
        captureMode: "apps",
        serviceStatus: { ...activeService, errorKind: "invalid_signature" },
      }),
    ).toBe("signature_failed");
    expect(
      resolveActiveRecoveryFault({
        captureMode: "apps",
        serviceStatus: { ...activeService, errorKind: "pipe_timeout" },
      }),
    ).toBe("pipe_timeout");

    // Legacy service conflict surfaces even during standby so users can clean up in one click
    expect(normalizeRecoveryFaultKind("legacy_conflict")).toBe("legacy_conflict");
    expect(
      resolveActiveRecoveryFault({
        captureMode: "off",
        serviceStatus: {
          ...standbyService,
          legacyServices: ["BypaxService"],
          errorKind: "legacy_conflict",
        },
      }),
    ).toBe("legacy_conflict");
  });

  it("clusters subscription nodes generically by machine, server, region, protocol, and custom rules", () => {
    const subNodes: NodeIR[] = [
      {
        ...SAMPLE_NODES[0],
        id: "n-a1",
        protocol: "vless",
        remark: "\u{1F1FA}\u{1F1F8} alpha-vps REALITY (Edge)",
        server: "198.51.100.10",
        port: 443,
        region: "US",
        realDelayMs: 92,
      },
      {
        ...SAMPLE_NODES[0],
        id: "n-a2",
        protocol: "vless",
        remark: "\u{1F1FA}\u{1F1F8} alpha-vps WSS (CDN)",
        server: "198.51.100.10",
        port: 2053,
        region: "US",
        realDelayMs: 110,
      },
      {
        ...SAMPLE_NODES[0],
        id: "n-a3",
        protocol: "hysteria2",
        remark: "\u{1F1FA}\u{1F1F8} alpha-vps HY2-8443",
        server: "alpha.example.com",
        port: 8443,
        region: "US",
        realDelayMs: 78,
      },
      {
        ...SAMPLE_NODES[0],
        id: "n-b1",
        protocol: "tuic",
        remark: "\u{1F1E6}\u{1F1FA} beta-arm TUIC-9443",
        server: "beta.example.com",
        port: 9443,
        region: "AU",
        realDelayMs: 135,
      },
      {
        ...SAMPLE_NODES[0],
        id: "n-b2",
        protocol: "http",
        remark: "\u{1F1E6}\u{1F1FA} beta-arm HTTP-8080",
        server: "beta.example.com",
        port: 8080,
        region: "AU",
        realDelayMs: 150,
      },
    ];

    expect(extractMachineCluster(subNodes[0]).key).toBe("machine:alpha-vps");
    expect(extractMachineCluster(subNodes[1]).key).toBe("machine:alpha-vps");
    expect(extractMachineCluster(subNodes[2]).key).toBe("machine:alpha-vps");
    expect(extractMachineCluster(subNodes[3]).key).toBe("machine:beta-arm");
    expect(extractMachineCluster(subNodes[4]).key).toBe("machine:beta-arm");

    const entries = subNodes.map((node) => ({ kind: "node" as const, node }));
    const opts = {
      regionNames: { US: "United States", AU: "Australia" },
      otherLabel: "Other",
      chainsLabel: "Proxy Chains",
    };

    const byMachine = groupEntriesByDimension(entries, "machine", "", opts);
    expect(byMachine.ruleError).toBeNull();
    expect(byMachine.sections).toHaveLength(2);
    expect(byMachine.sections[0].label).toBe("alpha-vps");
    expect(byMachine.sections[0].entries).toHaveLength(3);
    expect(byMachine.sections[0].bestDelayMs).toBe(78);
    expect(byMachine.sections[1].label).toBe("beta-arm");
    expect(byMachine.sections[1].entries).toHaveLength(2);

    const byServer = groupEntriesByDimension(entries, "server", "", opts);
    expect(byServer.sections.map((s) => s.label).sort()).toEqual([
      "198.51.100.10",
      "alpha.example.com",
      "beta.example.com",
    ]);

    const byProtocol = groupEntriesByDimension(entries, "protocol", "", opts);
    expect(byProtocol.sections.map((s) => s.label).sort()).toEqual([
      "HTTP",
      "HY2",
      "TUIC",
      "VLESS",
    ]);

    const byCustomBuckets = groupEntriesByDimension(
      entries,
      "custom",
      "Edge=edge,cdn; Direct=hy2,tuic",
      opts,
    );
    expect(byCustomBuckets.ruleError).toBeNull();
    expect(byCustomBuckets.sections.map((s) => [s.label, s.entries.length])).toEqual([
      ["Direct", 2],
      ["Edge", 2],
      ["Other", 1],
    ]);

    const byCustomRegex = groupEntriesByDimension(
      entries,
      "custom",
      "/([a-z]+-[a-z]+)/i",
      opts,
    );
    expect(byCustomRegex.ruleError).toBeNull();
    expect(byCustomRegex.sections).toHaveLength(2);

    const badRegex = compileCustomGroupRule("/([unclosed/");
    expect(badRegex.error).not.toBeNull();

    const httpUri = buildNodeShareUri({
      ...SAMPLE_NODES[0],
      protocol: "http",
      remark: "Office HTTP",
      server: "198.51.100.5",
      port: 80,
      username: "alice",
      password: "secret",
      httpPath: "/proxy",
      rawUri: undefined,
    });
    expect(httpUri).toBe("http://alice:secret@198.51.100.5:80/proxy#Office%20HTTP");
  });

  it("applies, reorders, keyboard-shifts, and preserves group tab order on rename", () => {
    const current = ["Mesh", "Edge", "SelfHosted"];
    expect(applyGroupOrder(current, [])).toEqual(["Mesh", "Edge", "SelfHosted"]);
    expect(applyGroupOrder(current, ["SelfHosted", "Ghost", "Mesh"])).toEqual([
      "SelfHosted",
      "Mesh",
      "Edge",
    ]);

    const moved = reorderGroupList(["Mesh", "Edge", "SelfHosted"], "SelfHosted", 0);
    expect(moved).toEqual(["SelfHosted", "Mesh", "Edge"]);
    expect(reorderGroupList(moved, "SelfHosted", 0)).toBe(moved);

    expect(moveGroupByOffset(moved, "Mesh", 1)).toEqual(["SelfHosted", "Edge", "Mesh"]);
    expect(moveGroupByOffset(moved, "SelfHosted", -1)).toBe(moved);

    expect(renameInGroupOrder(["SelfHosted", "Mesh", "Edge"], "SelfHosted", "Primary")).toEqual([
      "Primary",
      "Mesh",
      "Edge",
    ]);
    expect(renameInGroupOrder(["SelfHosted", "Mesh"], "SelfHosted", "Mesh")).toEqual(["Mesh"]);
  });

  it("orders app presets canonically, resolves linked rules, and counts overflow processes", () => {
    const ordered = sortPresets([
      { id: "steam" },
      { id: "git" },
      { id: "custom-x" },
      { id: "antigravity" },
      { id: "vscode" },
    ]);
    expect(ordered.map((p) => p.id)).toEqual([
      "antigravity",
      "vscode",
      "git",
      "steam",
      "custom-x",
    ]);

    const rules = [
      {
        id: "preset-git",
        name: "Git & SSH",
        enabled: true,
        priority: 10,
        presetId: "git",
        processNames: ["git.exe", "ssh.exe", "curl.exe", "pwsh.exe"],
        pathPrefixes: [],
        pathContains: ["\\Git\\"],
        macBundlePaths: ["/Applications/Git.app"],
        ignoredExternalChildren: [],
        includeChildren: true,
        domains: [],
        dstCidrs: [],
        dstPorts: [],
        protocols: ["tcp"],
        target: "follow",
      },
    ];

    expect(findLinkedPresetRule({ id: "git", ruleId: null }, rules)?.id).toBe("preset-git");
    expect(findLinkedPresetRule({ id: "steam", ruleId: null }, rules)).toBeUndefined();

    const winSummary = summarizeRuleChips(rules[0], false, 2);
    expect(winSummary.chips).toEqual(["git.exe", "ssh.exe", "path: \\Git\\"]);
    expect(winSummary.extraProcessCount).toBe(2);

    const macSummary = summarizeRuleChips(rules[0], true, 2);
    expect(macSummary.chips).toEqual(["git.exe", "ssh.exe", "/Applications/Git.app"]);
    expect(macSummary.extraProcessCount).toBe(2);
  });

  it("toggles and sorts monitor connections by traffic and timestamp cleanly", () => {
    expect(toggleConnectionSort("traffic_desc", "traffic")).toBe("traffic_asc");
    expect(toggleConnectionSort("traffic_asc", "traffic")).toBe("traffic_desc");
    expect(toggleConnectionSort("time_desc", "traffic")).toBe("traffic_desc");
    expect(toggleConnectionSort("traffic_desc", "time")).toBe("time_desc");
    expect(toggleConnectionSort("time_desc", "time")).toBe("time_asc");

    expect(activeSortKey("traffic_asc")).toBe("traffic");
    expect(activeSortDirection("traffic_asc")).toBe("asc");
    expect(activeSortKey("time_desc")).toBe("time");
    expect(activeSortDirection("time_desc")).toBe("desc");

    const sample = [
      { id: "c1", totalBytes: 500, timestamp: "2026-11-29T01:00:00Z" },
      { id: "c2", totalBytes: 5_000_000, timestamp: "2026-11-29T00:50:00Z" },
      { id: "c3", totalBytes: 120_000, timestamp: "2026-11-29T01:10:00Z" },
    ];

    expect([...sample].sort((a, b) => compareConnectionsBySort(a, b, "traffic_desc")).map((x) => x.id)).toEqual([
      "c2",
      "c3",
      "c1",
    ]);
    expect([...sample].sort((a, b) => compareConnectionsBySort(a, b, "traffic_asc")).map((x) => x.id)).toEqual([
      "c1",
      "c3",
      "c2",
    ]);
    expect([...sample].sort((a, b) => compareConnectionsBySort(a, b, "time_desc")).map((x) => x.id)).toEqual([
      "c3",
      "c1",
      "c2",
    ]);
    expect([...sample].sort((a, b) => compareConnectionsBySort(a, b, "time_asc")).map((x) => x.id)).toEqual([
      "c2",
      "c1",
      "c3",
    ]);
  });

  it("syncs system proxy state on stopCore and isolates same-name subscriptions in preview backend", () => {
    const bootBefore = mockBackend.getBootstrapState();
    expect(bootBefore.coreInfo.running).toBe(true);
    expect(bootBefore.coreInfo.netguardArmed).toBe(true);
    expect(bootBefore.settings.systemProxyEnabled).toBe(true);

    const stopped = mockBackend.stopCore();
    expect(stopped.running).toBe(false);
    expect(stopped.netguardArmed).toBe(false);
    const bootAfterStop = mockBackend.getBootstrapState();
    expect(bootAfterStop.settings.systemProxyEnabled).toBe(false);
    expect(bootAfterStop.captureMode).toBe("off");

    const subA = mockBackend.importSubscription("SharedName", "https://a.example.com/sub");
    const subB = mockBackend.importSubscription("SharedName", "https://b.example.com/sub");
    expect(subA.id).not.toBe(subB.id);

    mockBackend.updateSubscription({ ...subA, name: "RenamedA" }, false);
    const afterRename = mockBackend.getBootstrapState();
    expect(afterRename.nodes.filter((n) => n.subscriptionId === subA.id && n.group === "RenamedA")).toHaveLength(2);
    expect(afterRename.nodes.filter((n) => n.subscriptionId === subB.id && n.group === "SharedName")).toHaveLength(2);

    mockBackend.deleteSubscription(subA.id, true);
    const afterDelete = mockBackend.getBootstrapState();
    expect(afterDelete.nodes.filter((n) => n.subscriptionId === subA.id)).toHaveLength(0);
    expect(afterDelete.nodes.filter((n) => n.subscriptionId === subB.id)).toHaveLength(2);
  });

  it("supports subscription diff preview, stale token rejection, one-step undo, and offline route regression cases", () => {
    // 1. Feature 01 preview -> cancel -> stale token rejection -> commit -> undo (sibling isolated)
    const siblingSub = mockBackend.importSubscription("SiblingSub", "https://sib.example.com/sub");
    const beforeBoot = mockBackend.getBootstrapState();
    const studioBefore = beforeBoot.nodes.filter((n) => n.subscriptionId === "sub-studio");
    const siblingBeforeIds = beforeBoot.nodes
      .filter((n) => n.subscriptionId === siblingSub.id)
      .map((n) => n.id);
    expect(studioBefore.length).toBeGreaterThanOrEqual(2);

    const previewCancel = mockBackend.previewSubscriptionRefresh("sub-studio");
    expect(previewCancel.added.length).toBe(1);
    expect(previewCancel.removed.length).toBe(1);
    expect(previewCancel.changed.length).toBe(1);
    expect(previewCancel.affectedReferences.length).toBeGreaterThan(0);

    // Cancel leaves both subscriptions completely unchanged.
    expect(mockBackend.cancelSubscriptionPreview(previewCancel.previewToken)).toBe(true);
    const afterCancel = mockBackend.getBootstrapState();
    expect(
      afterCancel.nodes.filter((n) => n.subscriptionId === "sub-studio").map((n) => n.id),
    ).toEqual(studioBefore.map((n) => n.id));
    expect(() =>
      mockBackend.commitSubscriptionRefresh("sub-studio", previewCancel.previewToken),
    ).toThrow(/STALE_PREVIEW/);

    // Concurrent previews: committing p1 invalidates p2.
    const p1 = mockBackend.previewSubscriptionRefresh("sub-studio");
    const p2 = mockBackend.previewSubscriptionRefresh("sub-studio");
    const committed = mockBackend.commitSubscriptionRefresh("sub-studio", p1.previewToken);
    expect(committed.undoInfo.subscriptionId).toBe("sub-studio");
    expect(() =>
      mockBackend.commitSubscriptionRefresh("sub-studio", p2.previewToken),
    ).toThrow(/STALE_PREVIEW/);

    // Undo restores exact original node IDs for sub-studio while sibling stays untouched.
    const undone = mockBackend.undoSubscriptionRefresh("sub-studio");
    expect(undone.restoredNodes).toBe(studioBefore.length);
    const afterUndo = mockBackend.getBootstrapState();
    expect(
      afterUndo.nodes.filter((n) => n.subscriptionId === "sub-studio").map((n) => n.id),
    ).toEqual(studioBefore.map((n) => n.id));
    expect(
      afterUndo.nodes.filter((n) => n.subscriptionId === siblingSub.id).map((n) => n.id),
    ).toEqual(siblingBeforeIds);
    expect(() => mockBackend.undoSubscriptionRefresh("sub-studio")).toThrow();

    // 2. Feature 07 savable route regression cases & priority reorder detection offline.
    const bootCases = mockBackend.getBootstrapState();
    const initialCases = bootCases.routeRegressionCases ?? [];
    expect(initialCases.length).toBeGreaterThanOrEqual(2);

    const run1 = mockBackend.runRouteRegressionCases();
    expect(run1.failed).toBe(0);
    expect(run1.passed).toBeGreaterThanOrEqual(2);
    expect(run1.changed).toBe(0);

    // Add a higher-priority conflicting App Proxy rule for Antigravity -> direct.
    const overrideRes = mockBackend.saveAppRule({
      id: "app-anti-override-test",
      name: "Antigravity Direct Override",
      enabled: true,
      priority: 0,
      presetId: null,
      processNames: ["Antigravity.exe"],
      pathPrefixes: [],
      pathContains: [],
      macBundlePaths: [],
      ignoredExternalChildren: [],
      includeChildren: true,
      domains: [],
      dstCidrs: [],
      dstPorts: [],
      protocols: ["tcp"],
      target: "direct",
    });
    const reorderedIds = [
      "app-anti-override-test",
      ...overrideRes.rules.filter((r) => r.id !== "app-anti-override-test").map((r) => r.id),
    ];
    mockBackend.reorderAppRules(reorderedIds);

    const run2 = mockBackend.runRouteRegressionCases();
    const intra2 = run2.results.find((r) => r.caseId === "rc-intranet-direct");
    const anti2 = run2.results.find((r) => r.caseId === "rc-antigravity-main");
    expect(intra2?.status).toBe("pass");
    expect(intra2?.changed).toBe(false);
    expect(anti2?.status).toBe("fail");
    expect(anti2?.changed).toBe(true);
    expect(anti2?.matchedRuleName).toBe("Antigravity Direct Override");

    // Restore order (remove override) -> both pass again.
    mockBackend.deleteAppRule("app-anti-override-test");
    const run3 = mockBackend.runRouteRegressionCases();
    expect(run3.failed).toBe(0);
    expect(run3.results.find((r) => r.caseId === "rc-antigravity-main")?.status).toBe("pass");
    expect(run3.results.find((r) => r.caseId === "rc-antigravity-main")?.changed).toBe(true);
  });

  it("detects Xray sidecar requirements, serializes XHTTP/ECH URIs, and formats relative timestamps", () => {
    const xhttpNode: NodeIR = {
      ...SAMPLE_NODES[0],
      id: "n-xhttp-1",
      protocol: "vless",
      uuid: "33333333-3333-3333-3333-333333333333",
      remark: "TW XHTTP ECH",
      server: "edge.fastok.example",
      port: 443,
      vlessEncryption: "mlkem768x25519plus.native.0rtt.sample",
      tls: {
        enabled: true,
        serverName: "edge.fastok.example",
        insecure: false,
        alpn: ["h2"],
        fingerprint: "chrome",
        realityPublicKey: "PUBKEY123",
        realityShortId: "ab12",
        realitySpiderX: "/spider",
        echConfigList: "cloudflare-ech.com+https://1.1.1.1/dns-query",
        pinnedPeerCertSha256: "deadbeef",
        verifyPeerCertByName: "edge.fastok.example",
      },
      transport: {
        transportType: "xhttp",
        path: "/xhttp-edge",
        host: "edge.fastok.example",
        mode: "auto",
        extra: '{"noGRPCHeader":true}',
        headers: {},
      },
      rawUri: undefined,
    };

    expect(nodeRequiresXraySidecar(SAMPLE_NODES[0])).toBe(false);
    expect(nodeRequiresXraySidecar(xhttpNode)).toBe(true);
    expect(nodeXrayMicroTags(xhttpNode)).toEqual(["XHTTP", "ECH"]);

    const nodeMap = new Map<string, NodeIR>([
      ...SAMPLE_NODES.map((n) => [n.id, n] as const),
      [xhttpNode.id, xhttpNode],
    ]);
    const nativeChain: ProxyChain = {
      id: "c-native",
      name: "Native",
      hops: ["n-hk-1", "n-us-1"],
      enabled: true,
      createdAt: "2026-11-28T00:00:00Z",
    };
    const mixedChain: ProxyChain = {
      id: "c-mixed",
      name: "Mixed",
      hops: ["n-hk-1", "n-xhttp-1"],
      enabled: true,
      createdAt: "2026-11-28T00:00:00Z",
    };
    expect(chainRequiresXraySidecar(nativeChain, nodeMap)).toBe(false);
    expect(chainRequiresXraySidecar(mixedChain, nodeMap)).toBe(true);

    const uri = buildNodeShareUri(xhttpNode);
    expect(uri).not.toBeNull();
    const parsed = new URL(uri!);
    expect(parsed.protocol).toBe("vless:");
    expect(parsed.searchParams.get("type")).toBe("xhttp");
    expect(parsed.searchParams.get("mode")).toBe("auto");
    expect(parsed.searchParams.get("extra")).toBe('{"noGRPCHeader":true}');
    expect(parsed.searchParams.get("ech")).toBe("cloudflare-ech.com+https://1.1.1.1/dns-query");
    expect(parsed.searchParams.get("spx")).toBe("/spider");
    expect(parsed.searchParams.get("pcs")).toBe("deadbeef");
    expect(parsed.searchParams.get("vcn")).toBe("edge.fastok.example");
    expect(parsed.searchParams.get("encryption")).toBe("mlkem768x25519plus.native.0rtt.sample");

    const nowMs = 1_765_000_000_000;
    const labels = {
      justNow: "Just now",
      minutesAgo: "{n}m ago",
      hoursAgo: "{n}h ago",
      daysAgo: "{n}d ago",
    };
    expect(formatRelativeCheckedAt(Math.floor(nowMs / 1000) - 20, labels, nowMs)).toBe("Just now");
    expect(formatRelativeCheckedAt(Math.floor(nowMs / 1000) - 300, labels, nowMs)).toBe("5m ago");
    expect(formatRelativeCheckedAt(nowMs - 7_200_000, labels, nowMs)).toBe("2h ago");
  });

  it("handles master connect/disconnect memory, TUN auto-disarming System Proxy, Exit IP probes, and Xray lifecycle in mockBackend", () => {
    const boot = mockBackend.getBootstrapState();
    expect(boot.xrayInfo?.installed).toBe(true);
    expect(boot.compiled.xrayRequired).toBe(true);
    expect(boot.compiled.xrayConfig).not.toBeNull();

    // Switching to TUN automatically disarms System Proxy
    const tunRes = mockBackend.setCaptureMode("tun");
    expect(tunRes.captureMode).toBe("tun");
    expect(mockBackend.getBootstrapState().settings.systemProxyEnabled).toBe(false);

    // Disconnect remembers TUN, Connect restores TUN
    const disc = mockBackend.disconnectProxy();
    expect(disc.running).toBe(false);
    const reconnected = mockBackend.connectProxy();
    expect(reconnected.coreInfo.running).toBe(true);
    expect(reconnected.captureMode).toBe("tun");
    expect(reconnected.settings.systemProxyEnabled).toBe(false);

    // Single Exit IP probe + custom API validation
    const probed = mockBackend.probeSingleExitIp("n-jp-02");
    expect(probed.ip.length).toBeGreaterThan(0);
    expect(() => mockBackend.testExitIpProvider("custom", "ftp://bad")).toThrow();
    const okApi = mockBackend.testExitIpProvider("ipwho_is", null, null);
    expect(okApi.countryCode).toBe("JP");

    // Xray uninstall -> re-install transitions
    const uninstalled = mockBackend.uninstallXrayBinary();
    expect(uninstalled.installed).toBe(false);
    expect(mockBackend.getBootstrapState().compiled.xrayMissing).toBe(true);
    expect(() => mockBackend.selectMainNode("n-tw-xhttp")).toThrow(/XRAY_NOT_INSTALLED/);

    const installed = mockBackend.downloadOfficialXray();
    expect(installed.installed).toBe(true);
    expect(mockBackend.getBootstrapState().compiled.xrayMissing).toBe(false);
  });

  it("streams 5-phase rule-set sync progress and supports cooperative cancel", async () => {
    const events: Array<{ phase: string; completed: number; total: number }> = [];
    const unsub = mockBackend.onRuleSetSyncProgress((ev) => {
      events.push({ phase: ev.phase, completed: ev.completed, total: ev.total });
    });
    const res = await mockBackend.syncRuleSets(["geosite-cn", "geoip-telegram"]);
    unsub();

    expect(res.cancelled).toBe(false);
    expect(res.succeeded).toBe(2);
    expect(res.total).toBe(2);
    const phases = events.map((e) => e.phase);
    expect(phases).toContain("collect");
    expect(phases).toContain("channel");
    expect(phases).toContain("download");
    expect(phases).toContain("verify");
    expect(phases).toContain("reload");
    expect(phases[phases.length - 1]).toBe("done");

    const cancelPhases: string[] = [];
    const unsubCancel = mockBackend.onRuleSetSyncProgress((ev) => {
      cancelPhases.push(ev.phase);
      if (ev.phase === "collect") {
        mockBackend.cancelRuleSetSync();
      }
    });
    const cancelledRes = await mockBackend.syncRuleSets(["geosite-cn", "geoip-cn"]);
    unsubCancel();
    expect(cancelledRes.cancelled).toBe(true);
    expect(cancelPhases[cancelPhases.length - 1]).toBe("cancelled");
  });

  it("streams serial batch bandwidth speed test, persists results, and supports cancel", async () => {
    const events: Array<{ phase: string; queueIndex: number; targetId: string }> = [];
    const unsub = mockBackend.onSpeedTestProgress((ev) => {
      events.push({ phase: ev.phase, queueIndex: ev.queueIndex, targetId: ev.targetId });
    });

    const boot = mockBackend.getBootstrapState();
    const firstNode = boot.nodes[0];
    const firstChain = boot.chains[0];
    expect(firstNode).toBeTruthy();
    expect(firstChain).toBeTruthy();

    const targets = [firstNode.id, `chain:${firstChain.id}`];
    const res = await mockBackend.runSpeedTest(targets, {
      preset: "fast",
      provider: "auto",
      threads: 4,
    });
    unsub();

    expect(res.cancelled).toBe(false);
    expect(res.results.length).toBe(2);
    expect(res.results[0].downMbps).toBeGreaterThan(0);
    expect(res.results[0].upMbps).toBeGreaterThan(0);
    expect(res.results[1].downMbps).toBeGreaterThan(0);

    const phases = events.map((e) => e.phase);
    expect(phases).toContain("prepare");
    expect(phases).toContain("ping");
    expect(phases).toContain("download");
    expect(phases).toContain("upload");
    expect(phases[phases.length - 1]).toBe("done");

    const after = mockBackend.getBootstrapState();
    expect(after.nodes.find((n) => n.id === firstNode.id)?.speedTest?.downMbps).toBeGreaterThan(0);
    expect(after.chains.find((c) => c.id === firstChain.id)?.speedTest?.downMbps).toBeGreaterThan(0);

    // Cooperative cancel mid-run
    const cancelPhases: string[] = [];
    const unsubCancel = mockBackend.onSpeedTestProgress((ev) => {
      cancelPhases.push(ev.phase);
      if (ev.phase === "download") {
        mockBackend.cancelSpeedTest();
      }
    });
    const cancelledRes = await mockBackend.runSpeedTest([firstNode.id], {
      preset: "fast",
    });
    unsubCancel();
    expect(cancelledRes.cancelled).toBe(true);
    expect(cancelPhases[cancelPhases.length - 1]).toBe("cancelled");
  });

  it("includes OutboundGroups in NodesList filtering, sorting, and active summary", () => {
    const n1: NodeIR = {
      id: "n-au-1",
      protocol: "vless",
      remark: "AU Primary",
      server: "au1.example.com",
      port: 443,
      group: "Self",
      region: "AU",
      wgLocalAddress: [],
      realDelayMs: 185,
      createdAt: "2026-01-01T00:00:00Z",
    };
    const n2: NodeIR = {
      id: "n-au-2",
      protocol: "anytls",
      remark: "AU Backup",
      server: "au2.example.com",
      port: 443,
      group: "Self",
      region: "AU",
      wgLocalAddress: [],
      realDelayMs: 240,
      createdAt: "2026-01-01T00:00:00Z",
    };
    const grp: OutboundGroup = {
      id: "au-failover",
      name: "AU Failover",
      kind: "fallback",
      members: ["n-au-1", "n-au-2"],
      defaultMember: "n-au-1",
      region: "AU",
      autoFailback: true,
    };

    const allEntries = filterAndSortNodesAndChains([n1, n2], [], "ALL", "", "default", "asc", [grp]);
    expect(allEntries[0]).toEqual({ kind: "group", group: grp });
    expect(allEntries.length).toBe(3);

    const groupOnly = filterAndSortNodesAndChains(
      [n1, n2],
      [],
      GROUPS_GROUP_ID,
      "",
      "default",
      "asc",
      [grp],
    );
    expect(groupOnly).toEqual([{ kind: "group", group: grp }]);

    const summary = resolveOutboundGroupSummary(
      grp,
      {
        groupId: "au-failover",
        outboundTag: "grp-au-failover",
        activeMember: "n-au-2",
        delayMs: 230,
        failedOver: true,
        unhealthyMembers: ["n-au-1"],
        memberDelays: { "n-au-2": 230 },
      },
      new Map([
        [n1.id, n1],
        [n2.id, n2],
      ]),
      new Map(),
      true,
    );
    expect(summary.failedOver).toBe(true);
    expect(summary.displayDelayMs).toBe(230);
    expect(summary.activeMember?.info.clean).toBe("n-au-2");
    expect(summary.healthyCount).toBe(1);
  });

  it("computes unified Main Exit references across fallback, rules, apps, ports, and DNS", () => {
    const n1: NodeIR = {
      id: "n-main",
      protocol: "vless",
      remark: "AU Main",
      server: "au.example.com",
      port: 443,
      group: "Self",
      region: "AU",
      wgLocalAddress: [],
      createdAt: "2026-01-01T00:00:00Z",
    };
    const refs = computeMainExitReferences({
      mainNodeId: "n-main",
      routeMode: "rule",
      nodes: [n1],
      chains: [],
      groups: [],
      rules: [
        {
          id: "r-ai",
          title: "AI Services",
          titleEn: "AI Services",
          description: "openai.com",
          patterns: ["openai.com"],
          processNames: [],
          target: "main",
          enabled: true,
          priority: 10,
        },
        {
          id: "r-direct",
          title: "CN Direct",
          titleEn: "CN Direct",
          description: "cn",
          patterns: ["cn"],
          processNames: [],
          target: "direct",
          enabled: true,
          priority: 20,
        },
      ],
      appRules: [
        {
          id: "app-tg",
          name: "Telegram",
          enabled: true,
          priority: 10,
          processNames: ["Telegram"],
          pathPrefixes: [],
          pathContains: [],
          macBundlePaths: [],
          ignoredExternalChildren: [],
          includeChildren: true,
          domains: [],
          dstCidrs: [],
          dstPorts: [],
          protocols: [],
          target: "follow",
        },
      ],
      extraPorts: [
        {
          id: "p-1",
          port: 10809,
          note: "LAN",
          noteEn: "LAN",
          target: "main",
          enabled: true,
          allowLan: false,
        },
      ],
      dnsRemoteDetour: "main",
      presetTitles: {},
      labels: {
        defaultFallback: "Default Fallback",
        globalTakeover: "Global Mode",
        appRefPrefix: "App",
        portRefPrefix: "Port",
        dnsRefLabel: "Remote DNS",
      },
    });
    expect(refs.map((r) => `${r.kind}:${r.label}`)).toEqual([
      "fallback:Default Fallback",
      "rule:AI Services",
      "app:App: Telegram",
      "port:Port: :10809",
      "dns:Remote DNS",
    ]);
  });

  it("strips Unicode flag emojis from chain group members and preserves ISO region code", () => {
    const twFlag = "\u{1F1F9}\u{1F1FC}";
    const krNode: NodeIR = {
      id: "n-kr-hy2",
      protocol: "hysteria2",
      remark: "KR Relay",
      server: "kr.example.com",
      port: 443,
      group: "Self",
      region: "KR",
      wgLocalAddress: [],
      createdAt: "2026-01-01T00:00:00Z",
    };
    const twNode: NodeIR = {
      id: "n-tw-01",
      protocol: "vless",
      remark: "TW Exit",
      server: "tw.example.com",
      port: 443,
      group: "Self",
      region: "TW",
      wgLocalAddress: [],
      createdAt: "2026-01-01T00:00:00Z",
    };
    const twChain: ProxyChain = {
      id: "relay-tw-01",
      name: `${twFlag} KR Relay -> TW Exit`,
      hops: [krNode.id, twNode.id],
      enabled: true,
      realDelayMs: null,
      createdAt: "2026-01-01T00:00:00Z",
    };

    const described = describeGroupMember(
      "chain:relay-tw-01",
      new Map([
        [krNode.id, krNode],
        [twNode.id, twNode],
      ]),
      new Map([[twChain.id, twChain]]),
    );
    expect(described.isChain).toBe(true);
    expect(described.label).toBe("KR Relay -> TW Exit");
    expect(described.region).toBe("TW");
    expect(described.outboundTag).toBe("chain-relay-tw-01");

    // Sidebar active member resolution must handle both `chain-<id>` outbound tags and `chain:<id>` raw refs.
    for (const activeTag of ["chain-relay-tw-01", "chain:relay-tw-01", "relay-tw-01"]) {
      const activeInfo = resolveGroupActiveMemberDisplay(
        {
          groupId: "daily-tw",
          outboundTag: "grp-daily-tw",
          activeMember: activeTag,
          delayMs: 223,
        },
        [krNode, twNode],
        [twChain],
      );
      expect(activeInfo).toEqual({
        label: `${twFlag} KR Relay -> TW Exit`,
        region: "TW",
      });
    }
  });

  it("falls back chain and node delays to live Watchdog member delays when persisted delay is missing", () => {
    const chainA: ProxyChain = {
      id: "relay-tw-01",
      name: "\u{1F1F9}\u{1F1FC} KR -> TW",
      hops: ["n-kr", "n-tw"],
      enabled: true,
      realDelayMs: null,
      createdAt: "2026-01-01T00:00:00Z",
    };
    const chainB: ProxyChain = {
      id: "relay-hk-01",
      name: "\u{1F1ED}\u{1F1F0} KR -> HK",
      hops: ["n-kr", "n-hk"],
      enabled: true,
      realDelayMs: -1,
      createdAt: "2026-01-01T00:00:00Z",
    };
    const chainC: ProxyChain = {
      id: "relay-us-01",
      name: "\u{1F1FA}\u{1F1F8} KR -> US",
      hops: ["n-kr", "n-us"],
      enabled: true,
      realDelayMs: null,
      createdAt: "2026-01-01T00:00:00Z",
    };
    const chainDead: ProxyChain = {
      id: "relay-au-01",
      name: "\u{1F1E6}\u{1F1FA} KR -> AU",
      hops: ["n-kr", "n-au"],
      enabled: true,
      realDelayMs: null,
      createdAt: "2026-01-01T00:00:00Z",
    };

    const groupStates = [
      {
        groupId: "daily-tw",
        outboundTag: "grp-daily-tw",
        activeMember: "chain-relay-tw-01",
        delayMs: 223,
        failedOver: false,
        unhealthyMembers: ["chain-relay-au-01"],
        memberDelays: {
          "chain-relay-tw-01": 223,
          "chain-relay-hk-01": 195,
          // Stale Clash delay on an unhealthy member must be ignored.
          "chain-relay-au-01": 310,
        },
      },
    ];

    expect(chainIdToOutboundTag("relay-tw-01")).toBe("chain-relay-tw-01");

    const liveWhenRunning = buildLiveMemberDelayMap(groupStates, true);
    expect(resolveEffectiveChainDelay(chainA, liveWhenRunning)).toBe(223);
    // Live positive Watchdog RTT overrides stale -1 stored delay.
    expect(resolveEffectiveChainDelay(chainB, liveWhenRunning)).toBe(195);
    // Untested chain not in any group stays null.
    expect(resolveEffectiveChainDelay(chainC, liveWhenRunning)).toBeNull();
    // Unhealthy Watchdog member reports -1 even if stale memberDelays existed.
    expect(resolveEffectiveChainDelay(chainDead, liveWhenRunning)).toBe(-1);

    // Explicit positive stored delay is preserved over older Watchdog value.
    const chainFresh: ProxyChain = { ...chainA, realDelayMs: 180 };
    expect(resolveEffectiveChainDelay(chainFresh, liveWhenRunning)).toBe(180);

    // When core is stopped, live Watchdog map must be empty.
    const liveWhenStopped = buildLiveMemberDelayMap(groupStates, false);
    expect(resolveEffectiveChainDelay(chainA, liveWhenStopped)).toBeNull();
    expect(resolveEffectiveChainDelay(chainB, liveWhenStopped)).toBe(-1);

    // Delay sorting in Nodes list uses live Watchdog fallback delays.
    const sorted = filterAndSortNodesAndChains(
      [],
      [chainC, chainDead, chainA, chainB],
      CHAINS_GROUP_ID,
      "",
      "delay",
      "asc",
      [],
      new Map(groupStates.map((s) => [s.groupId, s])),
      true,
    );
    expect(sorted.map((e) => (e.kind === "chain" ? e.chain.id : ""))).toEqual([
      "relay-hk-01", // 195ms
      "relay-tw-01", // 223ms
      "relay-us-01", // null (untested)
      "relay-au-01", // -1 (failed)
    ]);

    // Node helper also falls back cleanly when stored delay is missing.
    const untestedNode: NodeIR = {
      id: "n-live-only",
      protocol: "vless",
      remark: "Live Node",
      server: "live.example.com",
      port: 443,
      group: "Self",
      region: "HK",
      wgLocalAddress: [],
      realDelayMs: null,
      createdAt: "2026-01-01T00:00:00Z",
    };
    const nodeMap = buildLiveMemberDelayMap(
      [
        {
          groupId: "g1",
          outboundTag: "grp-g1",
          activeMember: "n-live-only",
          delayMs: 88,
        },
      ],
      true,
    );
    expect(resolveEffectiveNodeDelay(untestedNode, nodeMap)).toBe(88);
  });
});
