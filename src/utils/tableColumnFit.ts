import type { LiveGroupStatus, NodeIR, OutboundGroupKind, ProxyChain } from "../types";
import {
  buildLiveMemberDelayMap,
  chainRequiresXraySidecar,
  formatLatency,
  nodeRequiresXraySidecar,
  nodeXrayMicroTags,
  PROTO_BADGES,
  resolveEffectiveChainDelay,
  resolveEffectiveNodeDelay,
  summarizeChainHops,
  type NodesListEntry,
} from "./nodes";
import { resolveOutboundGroupSummary, shortGroupKindBadge } from "./outboundGroups";

export type FixedNodesColumn = "proto" | "server" | "rules" | "exit" | "delay" | "actions";

export type NodesColumnWidths = Record<FixedNodesColumn, number>;

export const NODES_COL_WIDTHS_STORAGE_KEY = "bypax-nodes-col-widths-v2";
export const NODES_GRID_GAP_PX = 8;
export const NAME_COL_MIN_WIDTH = 160;

export const FIXED_COLUMN_ORDER: readonly FixedNodesColumn[] = [
  "proto",
  "server",
  "rules",
  "exit",
  "delay",
  "actions",
] as const;

export const COLUMN_BOUNDS: Record<
  FixedNodesColumn,
  { min: number; max: number; defaultWidth: number }
> = {
  proto: { min: 68, max: 196, defaultWidth: 132 },
  server: { min: 112, max: 360, defaultWidth: 168 },
  rules: { min: 76, max: 240, defaultWidth: 112 },
  exit: { min: 64, max: 136, defaultWidth: 74 },
  delay: { min: 86, max: 144, defaultWidth: 98 },
  actions: { min: 100, max: 160, defaultWidth: 116 },
};

export const DEFAULT_NODES_COLUMN_WIDTHS: NodesColumnWidths = {
  proto: COLUMN_BOUNDS.proto.defaultWidth,
  server: COLUMN_BOUNDS.server.defaultWidth,
  rules: COLUMN_BOUNDS.rules.defaultWidth,
  exit: COLUMN_BOUNDS.exit.defaultWidth,
  delay: COLUMN_BOUNDS.delay.defaultWidth,
  actions: COLUMN_BOUNDS.actions.defaultWidth,
};

export interface ColumnBudgetOptions {
  paddingX?: number;
  scrollbarWidth?: number;
  minNameWidth?: number;
  priorityCol?: FixedNodesColumn;
}

export interface AutoFitContext {
  headers: Record<FixedNodesColumn, string>;
  nodeById: Map<string, NodeIR>;
  chainById?: Map<string, ProxyChain>;
  groupStateById?: Map<string, LiveGroupStatus>;
  coreRunning?: boolean;
  groupKindLabels?: Record<OutboundGroupKind, string>;
  ruleUsageMap: Map<string, string[]>;
  xrayInstalled: boolean;
  needsXrayLabel: string;
  activeBtnLabel: string;
  useBtnLabel: string;
}

const FONT_HEADER = '500 11.5px "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif';
const FONT_MONO_SM = '400 11.5px "Cascadia Mono", "SF Mono", ui-monospace, monospace';
const FONT_MONO_MED = '500 12px "Cascadia Mono", "SF Mono", ui-monospace, monospace';
const FONT_BADGE = '500 11px "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif';

let cachedMeasureCtx: CanvasRenderingContext2D | null | undefined;

function getMeasureContext(): CanvasRenderingContext2D | null {
  if (cachedMeasureCtx !== undefined) return cachedMeasureCtx;
  if (
    typeof document === "undefined" ||
    (typeof navigator !== "undefined" && /jsdom/i.test(navigator.userAgent))
  ) {
    cachedMeasureCtx = null;
    return null;
  }
  try {
    const canvas = document.createElement("canvas");
    cachedMeasureCtx = canvas.getContext("2d");
  } catch {
    cachedMeasureCtx = null;
  }
  return cachedMeasureCtx;
}

/**
 * Measures rendered text width using a cached offscreen canvas in browsers,
 * with a deterministic CJK/Latin heuristic fallback in headless/jsdom tests.
 */
export function measureTextWidth(text: string, font: string): number {
  if (!text) return 0;
  const ctx = getMeasureContext();
  if (ctx) {
    ctx.font = font;
    const measured = ctx.measureText(text).width;
    if (Number.isFinite(measured) && measured > 0) {
      return Math.ceil(measured);
    }
  }
  const isMono = font.includes("Mono") || font.includes("monospace");
  const sizeMatch = font.match(/(\d+(?:\.\d+)?)px/);
  const fontSize = sizeMatch ? Number.parseFloat(sizeMatch[1]) : 12;
  let width = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp > 0x2e80) {
      width += fontSize * 1.02;
    } else if (isMono) {
      width += fontSize * 0.62;
    } else if (/[MW@#%&]/.test(ch)) {
      width += fontSize * 0.85;
    } else if (/[ilI1.,:|!'` ]/.test(ch)) {
      width += fontSize * 0.34;
    } else {
      width += fontSize * 0.58;
    }
  }
  return Math.ceil(width);
}

/**
 * Returns the fixed columns rendered at the given table container width,
 * matching the responsive folding tiers in DESIGN.md Section 6:
 * - >= 960px: proto, server, rules, exit, delay, actions (all 7 columns with name)
 * - 760-959px: proto, exit, delay, actions (server + rules fold into name subline)
 * - 600-759px: proto, exit, delay (actions fold into hover overlay)
 * - < 600px: exit, delay (proto folds into name subline)
 */
export function getVisibleFixedColumns(containerWidth: number): FixedNodesColumn[] {
  if (containerWidth >= 960) {
    return ["proto", "server", "rules", "exit", "delay", "actions"];
  }
  if (containerWidth >= 760) {
    return ["proto", "exit", "delay", "actions"];
  }
  if (containerWidth >= 600) {
    return ["proto", "exit", "delay"];
  }
  return ["exit", "delay"];
}

export function clampSingleColumn(col: FixedNodesColumn, rawWidth: number): number {
  const { min, max } = COLUMN_BOUNDS[col];
  return Math.round(Math.max(min, Math.min(max, rawWidth)));
}

/**
 * Clamps all visible fixed column widths so that:
 *   minNameWidth + sum(visibleFixedWidths) + gaps <= usableContainerWidth
 * guaranteeing zero horizontal overflow at every supported viewport (including 940x620).
 */
export function clampFixedWidthsToBudget(
  desired: NodesColumnWidths,
  containerWidth: number,
  options: ColumnBudgetOptions = {},
): NodesColumnWidths {
  const result: NodesColumnWidths = {
    proto: clampSingleColumn("proto", desired.proto),
    server: clampSingleColumn("server", desired.server),
    rules: clampSingleColumn("rules", desired.rules),
    exit: clampSingleColumn("exit", desired.exit),
    delay: clampSingleColumn("delay", desired.delay),
    actions: clampSingleColumn("actions", desired.actions),
  };

  if (!Number.isFinite(containerWidth) || containerWidth <= 0) {
    return result;
  }

  const paddingX = options.paddingX ?? 32;
  const scrollbarWidth = Math.max(0, options.scrollbarWidth ?? 0);
  const minNameWidth = options.minNameWidth ?? NAME_COL_MIN_WIDTH;
  const visible = getVisibleFixedColumns(containerWidth);
  const totalGaps = visible.length * NODES_GRID_GAP_PX;
  const budget = Math.max(120, Math.floor(containerWidth - paddingX - scrollbarWidth - totalGaps - minNameWidth));

  const sumVisible = () => visible.reduce((acc, col) => acc + result[col], 0);
  let overflow = sumVisible() - budget;
  if (overflow <= 0) {
    return result;
  }

  // Pass 1: shrink non-priority visible columns toward their minimum bounds first.
  const shrinkableFirst = visible.filter((c) => c !== options.priorityCol);
  const shrinkGroup = (cols: FixedNodesColumn[], amount: number): number => {
    let remaining = amount;
    const slacks = cols.map((c) => ({ col: c, slack: Math.max(0, result[c] - COLUMN_BOUNDS[c].min) }));
    const totalSlack = slacks.reduce((acc, item) => acc + item.slack, 0);
    if (totalSlack <= 0 || remaining <= 0) return remaining;

    for (const item of slacks) {
      if (item.slack <= 0 || remaining <= 0) continue;
      const cut = Math.min(item.slack, Math.ceil((item.slack / totalSlack) * amount));
      result[item.col] -= cut;
      remaining -= cut;
    }
    // Trim any rounding residue from columns with remaining slack
    for (const item of slacks) {
      if (remaining <= 0) break;
      const avail = result[item.col] - COLUMN_BOUNDS[item.col].min;
      if (avail > 0) {
        const cut = Math.min(avail, remaining);
        result[item.col] -= cut;
        remaining -= cut;
      }
    }
    return remaining;
  };

  overflow = shrinkGroup(shrinkableFirst, overflow);

  // Pass 2: if still overflowing, shrink priorityCol toward its minimum bound.
  if (overflow > 0 && options.priorityCol && visible.includes(options.priorityCol)) {
    overflow = shrinkGroup([options.priorityCol], overflow);
  }

  // Pass 3: extreme narrow container where even sum(min) > budget; scale proportionally.
  if (overflow > 0) {
    const currentSum = sumVisible();
    if (currentSum > budget && currentSum > 0) {
      const ratio = budget / currentSum;
      for (const col of visible) {
        result[col] = Math.max(44, Math.floor(result[col] * ratio));
      }
      let extra = sumVisible() - budget;
      for (const col of visible) {
        if (extra <= 0) break;
        const cut = Math.min(extra, Math.max(0, result[col] - 44));
        result[col] -= cut;
        extra -= cut;
      }
    }
  }

  return result;
}

export function buildNodesGridTemplate(
  widths: NodesColumnWidths,
  containerWidth: number,
  options: ColumnBudgetOptions = {},
): string {
  const clamped = clampFixedWidthsToBudget(widths, containerWidth, options);
  const visible = getVisibleFixedColumns(containerWidth);
  const nameMin = containerWidth > 0 && containerWidth < 460 ? 0 : (options.minNameWidth ?? NAME_COL_MIN_WIDTH);
  const fixedTracks = visible.map((col) => `${clamped[col]}px`).join(" ");
  return `minmax(${nameMin}px, 1fr) ${fixedTracks}`;
}

function compactRuleTag(title: string): string {
  return title.replace(/\s*\((?:Geosite|GeoIP)\)\s*$/i, "").trim();
}

export function computeAutoFitColumnWidth(
  col: FixedNodesColumn,
  entries: NodesListEntry[],
  ctx: AutoFitContext,
): number {
  const headerText = ctx.headers[col] ?? "";
  // Reserve space for header label + sort chevron/padding + divider handle
  const headerExtra = col === "delay" ? 24 : 16;
  let best = measureTextWidth(headerText, FONT_HEADER) + headerExtra;

  const emptyChains = ctx.chainById ?? new Map<string, ProxyChain>();
  const coreRunning = Boolean(ctx.coreRunning);
  const liveMemberDelayByTag =
    col === "delay"
      ? buildLiveMemberDelayMap(ctx.groupStateById?.values(), coreRunning)
      : null;

  for (const entry of entries) {
    if (col === "proto") {
      if (entry.kind === "group") {
        const label =
          ctx.groupKindLabels?.[entry.group.kind] ?? shortGroupKindBadge(entry.group.kind);
        const badge = `${label} ${entry.group.members.length}`;
        const w = measureTextWidth(badge, FONT_MONO_SM) + 34;
        if (w > best) best = w;
      } else if (entry.kind === "chain") {
        const badge = `${entry.chain.hops.length}H`;
        // Badge padding + Waypoints icon
        let w = measureTextWidth(badge, FONT_MONO_SM) + 32;
        if (chainRequiresXraySidecar(entry.chain, ctx.nodeById)) {
          if (!ctx.xrayInstalled) {
            w += 4 + measureTextWidth(ctx.needsXrayLabel, FONT_BADGE) + 16;
          } else {
            w += 4 + measureTextWidth("XRAY", FONT_MONO_SM) + 12;
          }
        }
        if (w > best) best = w;
      } else {
        const n = entry.node;
        const protoText = PROTO_BADGES[n.protocol];
        let w = measureTextWidth(protoText, FONT_MONO_SM) + 18;
        if (!ctx.xrayInstalled && nodeRequiresXraySidecar(n)) {
          w += 4 + measureTextWidth(ctx.needsXrayLabel, FONT_BADGE) + 16;
        } else {
          const microTags = nodeXrayMicroTags(n).slice(0, 2);
          for (const tag of microTags) {
            w += 4 + measureTextWidth(tag, FONT_MONO_SM) + 12;
          }
        }
        if (w > best) best = w;
      }
    } else if (col === "server") {
      if (entry.kind === "group") {
        const summary = resolveOutboundGroupSummary(
          entry.group,
          ctx.groupStateById?.get(entry.group.id),
          ctx.nodeById,
          emptyChains,
          coreRunning,
        );
        const activeText = summary.activeMember?.info.label ?? `${entry.group.members.length}`;
        const w = measureTextWidth(activeText, FONT_MONO_SM) + 56;
        if (w > best) best = w;
      } else if (entry.kind === "chain") {
        const summary = summarizeChainHops(entry.chain, ctx.nodeById);
        // Flags + arrow + shortPath
        const w = measureTextWidth(summary.shortPath, FONT_MONO_SM) + 52;
        if (w > best) best = w;
      } else {
        const addr = `${entry.node.server}:${entry.node.port}`;
        const w = measureTextWidth(addr, FONT_MONO_SM) + 12;
        if (w > best) best = w;
      }
    } else if (col === "rules") {
      const key =
        entry.kind === "group"
          ? `group:${entry.group.id}`
          : entry.kind === "chain"
            ? `chain:${entry.chain.id}`
            : entry.node.id;
      const tags = ctx.ruleUsageMap.get(key) ?? [];
      if (tags.length > 0) {
        const first = compactRuleTag(tags[0]);
        let w = measureTextWidth(first, FONT_BADGE) + 18;
        if (tags.length > 1) {
          w += 4 + measureTextWidth(`+${tags.length - 1}`, FONT_MONO_SM) + 14;
        }
        if (w > best) best = w;
      }
    } else if (col === "exit") {
      const exitIp =
        entry.kind === "group"
          ? resolveOutboundGroupSummary(
              entry.group,
              ctx.groupStateById?.get(entry.group.id),
              ctx.nodeById,
              emptyChains,
              coreRunning,
            ).exitIp
          : entry.kind === "chain"
            ? entry.chain.exitIp
            : entry.node.exitIp;
      if (exitIp?.countryCode) {
        // Flag (16px) + gap (5px) + 2-letter ISO + pill padding (14px) + mismatch dot allowance (6px)
        const w = measureTextWidth(exitIp.countryCode.toUpperCase(), FONT_MONO_SM) + 42;
        if (w > best) best = w;
      }
    } else if (col === "delay") {
      const ms =
        entry.kind === "group"
          ? resolveOutboundGroupSummary(
              entry.group,
              ctx.groupStateById?.get(entry.group.id),
              ctx.nodeById,
              emptyChains,
              coreRunning,
            ).displayDelayMs
          : entry.kind === "chain"
            ? resolveEffectiveChainDelay(entry.chain, liveMemberDelayByTag)
            : resolveEffectiveNodeDelay(entry.node, liveMemberDelayByTag);
      const label = formatLatency(ms);
      // SignalBars (16px) + gap (6px) + text + right slack
      const w = measureTextWidth(label, FONT_MONO_MED) + 28;
      if (w > best) best = w;
    } else if (col === "actions") {
      const btnText =
        ctx.activeBtnLabel.length >= ctx.useBtnLabel.length
          ? ctx.activeBtnLabel
          : ctx.useBtnLabel;
      // Primary use/active pill + 2 icon buttons (28px each) + gaps
      const w = measureTextWidth(btnText, FONT_BADGE) + 18 + 56 + 12;
      if (w > best) best = w;
    }
  }

  return clampSingleColumn(col, best);
}

export function computeAutoFitAllWidths(
  entries: NodesListEntry[],
  ctx: AutoFitContext,
  containerWidth: number,
  options: ColumnBudgetOptions = {},
): NodesColumnWidths {
  const desired: NodesColumnWidths = {
    proto: computeAutoFitColumnWidth("proto", entries, ctx),
    server: computeAutoFitColumnWidth("server", entries, ctx),
    rules: computeAutoFitColumnWidth("rules", entries, ctx),
    exit: computeAutoFitColumnWidth("exit", entries, ctx),
    delay: computeAutoFitColumnWidth("delay", entries, ctx),
    actions: computeAutoFitColumnWidth("actions", entries, ctx),
  };
  return clampFixedWidthsToBudget(desired, containerWidth, options);
}

export function readStoredColumnWidths(): NodesColumnWidths {
  if (typeof window === "undefined") {
    return { ...DEFAULT_NODES_COLUMN_WIDTHS };
  }
  try {
    const raw = window.localStorage.getItem(NODES_COL_WIDTHS_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_NODES_COLUMN_WIDTHS };
    const parsed = JSON.parse(raw) as Partial<Record<FixedNodesColumn, unknown>>;
    const next: NodesColumnWidths = { ...DEFAULT_NODES_COLUMN_WIDTHS };
    for (const col of FIXED_COLUMN_ORDER) {
      const val = parsed[col];
      if (typeof val === "number" && Number.isFinite(val)) {
        next[col] = clampSingleColumn(col, val);
      }
    }
    return next;
  } catch {
    return { ...DEFAULT_NODES_COLUMN_WIDTHS };
  }
}

export function writeStoredColumnWidths(widths: NodesColumnWidths): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(NODES_COL_WIDTHS_STORAGE_KEY, JSON.stringify(widths));
  } catch {
    // ignore storage errors
  }
}

export function clearStoredColumnWidths(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(NODES_COL_WIDTHS_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}
