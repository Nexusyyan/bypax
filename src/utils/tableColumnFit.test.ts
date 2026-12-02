import { describe, expect, it } from "vitest";
import type { NodeIR, ProxyChain } from "../types";
import type { NodesListEntry } from "./nodes";
import {
  buildNodesGridTemplate,
  clampFixedWidthsToBudget,
  COLUMN_BOUNDS,
  computeAutoFitAllWidths,
  computeAutoFitColumnWidth,
  DEFAULT_NODES_COLUMN_WIDTHS,
  getVisibleFixedColumns,
  NAME_COL_MIN_WIDTH,
  NODES_GRID_GAP_PX,
  type AutoFitContext,
} from "./tableColumnFit";

const DEMO_NODES: NodeIR[] = [
  {
    id: "n-1",
    protocol: "vless",
    remark: "TW Taipei-01 XHTTP-ECH",
    server: "very-long-subdomain.edge-relay.fastok.example",
    port: 443,
    group: "Self-Hosted",
    region: "TW",
    tls: {
      enabled: true,
      serverName: "very-long-subdomain.edge-relay.fastok.example",
      insecure: false,
      alpn: ["h2"],
      echConfigList: "cloudflare-ech.com+https://1.1.1.1/dns-query",
    },
    transport: {
      transportType: "xhttp",
      path: "/xhttp",
      host: "edge.fastok.example",
      mode: "auto",
      headers: {},
    },
    wgLocalAddress: [],
    realDelayMs: 1248,
    exitIp: {
      ip: "203.0.113.219",
      countryCode: "JP",
      country: "Japan",
      provider: "ipwho_is",
      checkedAt: 1730000000,
    },
    createdAt: "2026-11-26T00:00:00Z",
  },
  {
    id: "n-2",
    protocol: "hysteria2",
    remark: "HK Kowloon-01",
    server: "hk01.example",
    port: 8443,
    group: "Sub",
    region: "HK",
    wgLocalAddress: [],
    realDelayMs: 42,
    exitIp: {
      ip: "198.51.100.41",
      countryCode: "HK",
      country: "Hong Kong",
      provider: "ipwho_is",
      checkedAt: 1730000000,
    },
    createdAt: "2026-11-26T00:00:00Z",
  },
];

const DEMO_CHAIN: ProxyChain = {
  id: "c-1",
  name: "HK -> TW Mixed Chain",
  hops: ["n-2", "n-1"],
  enabled: true,
  realDelayMs: 165,
  exitIp: DEMO_NODES[0].exitIp,
  createdAt: "2026-11-26T00:00:00Z",
};

const DEMO_ENTRIES: NodesListEntry[] = [
  { kind: "chain", chain: DEMO_CHAIN },
  ...DEMO_NODES.map((node) => ({ kind: "node" as const, node })),
];

function makeCtx(xrayInstalled = true): AutoFitContext {
  return {
    headers: {
      proto: "Protocol",
      server: "Address",
      rules: "Rule Ref",
      exit: "Exit",
      delay: "Latency",
      actions: "Action",
    },
    nodeById: new Map(DEMO_NODES.map((n) => [n.id, n])),
    ruleUsageMap: new Map([
      ["n-1", ["AI Platforms", "GitHub", "App: Antigravity"]],
      ["chain:c-1", ["Streaming Media"]],
    ]),
    xrayInstalled,
    needsXrayLabel: "Needs Xray",
    activeBtnLabel: "Active",
    useBtnLabel: "Use",
  };
}

describe("tableColumnFit -- responsive folding, auto-fit & zero-overflow clamping", () => {
  it("folds fixed columns across the four locked container breakpoints", () => {
    expect(getVisibleFixedColumns(1200)).toEqual([
      "proto",
      "server",
      "rules",
      "exit",
      "delay",
      "actions",
    ]);
    expect(getVisibleFixedColumns(960)).toEqual([
      "proto",
      "server",
      "rules",
      "exit",
      "delay",
      "actions",
    ]);
    expect(getVisibleFixedColumns(959)).toEqual(["proto", "exit", "delay", "actions"]);
    expect(getVisibleFixedColumns(760)).toEqual(["proto", "exit", "delay", "actions"]);
    expect(getVisibleFixedColumns(759)).toEqual(["proto", "exit", "delay"]);
    expect(getVisibleFixedColumns(600)).toEqual(["proto", "exit", "delay"]);
    expect(getVisibleFixedColumns(599)).toEqual(["exit", "delay"]);
  });

  it("computes auto-fit widths bounded strictly within [min, max] per column", () => {
    const ctx = makeCtx(true);
    for (const col of ["proto", "server", "rules", "exit", "delay", "actions"] as const) {
      const w = computeAutoFitColumnWidth(col, DEMO_ENTRIES, ctx);
      expect(w).toBeGreaterThanOrEqual(COLUMN_BOUNDS[col].min);
      expect(w).toBeLessThanOrEqual(COLUMN_BOUNDS[col].max);
    }

    // Long server address expands server column above default width
    const serverW = computeAutoFitColumnWidth("server", DEMO_ENTRIES, ctx);
    expect(serverW).toBeGreaterThan(DEFAULT_NODES_COLUMN_WIDTHS.server);

    // Uninstalled Xray widens proto column to accommodate proto + Needs Xray badge cleanly
    const protoInstalled = computeAutoFitColumnWidth("proto", DEMO_ENTRIES, makeCtx(true));
    const protoMissing = computeAutoFitColumnWidth("proto", DEMO_ENTRIES, makeCtx(false));
    expect(protoInstalled).toBeGreaterThanOrEqual(116);
    expect(protoMissing).toBeGreaterThanOrEqual(120);
    expect(protoMissing).toBeLessThanOrEqual(COLUMN_BOUNDS.proto.max);
  });

  it("clamps total fixed columns to container budget with zero horizontal overflow across all widths", () => {
    const ctx = makeCtx(true);
    const widthsToVerify = [540, 620, 720, 860, 960, 1020, 1220, 1440];
    const paddingX = 32;
    const scrollbarWidth = 8;

    for (const containerWidth of widthsToVerify) {
      const fitted = computeAutoFitAllWidths(DEMO_ENTRIES, ctx, containerWidth, {
        paddingX,
        scrollbarWidth,
      });
      const visible = getVisibleFixedColumns(containerWidth);
      const sumFixed = visible.reduce((acc, col) => acc + fitted[col], 0);
      const gaps = visible.length * NODES_GRID_GAP_PX;
      const totalRequired = NAME_COL_MIN_WIDTH + sumFixed + gaps + paddingX + scrollbarWidth;
      expect(totalRequired).toBeLessThanOrEqual(containerWidth);
    }
  });

  it("prioritizes the actively dragged column by shrinking sibling columns first", () => {
    const desired = {
      ...DEFAULT_NODES_COLUMN_WIDTHS,
      server: 340,
      rules: 220,
    };
    // Tight 960px container where all 6 fixed cols + name >= 160px must fit
    const clamped = clampFixedWidthsToBudget(desired, 960, {
      paddingX: 32,
      scrollbarWidth: 6,
      priorityCol: "server",
    });
    const visible = getVisibleFixedColumns(960);
    const total =
      NAME_COL_MIN_WIDTH +
      visible.reduce((s, c) => s + clamped[c], 0) +
      visible.length * NODES_GRID_GAP_PX +
      32 +
      6;
    expect(total).toBeLessThanOrEqual(960);
    // Sibling rules column yields toward its min so dragged server keeps extra width
    expect(clamped.server).toBeGreaterThan(clamped.rules);
  });

  it("formats CSS grid-template-columns strings matching visible columns", () => {
    const wide = buildNodesGridTemplate(DEFAULT_NODES_COLUMN_WIDTHS, 1200);
    expect(wide.split(" ")).toHaveLength(8); // minmax(160px, 1fr) + 6 fixed tracks (note space inside minmax)
    expect(wide.startsWith("minmax(160px, 1fr) ")).toBe(true);

    const mid = buildNodesGridTemplate(DEFAULT_NODES_COLUMN_WIDTHS, 800);
    expect(mid.match(/\d+px/g)).toHaveLength(5); // 160px + 4 fixed tracks

    const narrow = buildNodesGridTemplate(DEFAULT_NODES_COLUMN_WIDTHS, 560);
    expect(narrow.match(/\d+px/g)).toHaveLength(3); // 160px + 2 fixed tracks
  });
});
