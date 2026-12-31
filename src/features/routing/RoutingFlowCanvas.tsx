import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesInitialized,
  useNodesState,
  useReactFlow,
  type Connection,
  type Edge,
  type EdgeChange,
  type Node,
  type NodeChange,
  type NodeProps,
} from "@xyflow/react";
import {
  ArrowRight,
  Ban,
  Check,
  ChevronRight,
  Globe,
  Layers,
  LayoutGrid,
  Link2,
  Maximize2,
  PanelRightClose,
  PanelRightOpen,
  Pencil,
  Play,
  Plus,
  Router,
  Search,
  Shield,
  Sparkles,
  Waypoints,
  X,
} from "lucide-react";
import { DraggableDialog } from "../../components/DraggableDialog";
import {
  FlowEdge,
  type BypaxFlowEdge,
  type FlowEdgeVariant,
} from "../../components/flow/FlowEdge";
import { NodeLabel, RegionFlag, parseFlagText } from "../../components/RegionFlag";
import { SignalBars } from "../../components/SignalBars";
import type { Dict } from "../../i18n";
import type {
  Locale,
  NodeIR,
  OutboundGroup,
  ProxyChain,
  RouteMode,
  RouteTestResult,
  RuleSetStatus,
  SimpleRoutingRule,
} from "../../types";
import {
  computeAvailableRegions,
  delayColorVar,
  formatLatency,
  PROTO_BADGES,
  resolveTargetExit,
} from "../../utils/nodes";
import {
  pinRoutingExitState,
  stripEdgeRemoveChanges,
  stripNodeRemoveChanges,
  unpinRoutingExitState,
} from "../../utils/flowCanvas";

const LAYOUT_STORAGE_KEY = "bypax-routing-flow-layout-v1";
const PINNED_TARGETS_STORAGE_KEY = "bypax-routing-flow-pinned-v1";
const HIDDEN_DEFAULTS_STORAGE_KEY = "bypax-routing-flow-hidden-defaults-v1";
const DND_MIME = "application/x-bypax-exit-target";
const INPUT_HUB_ID = "routing-input-hub";
const FALLBACK_ID = "routing-fallback";
const RULE_PREFIX = "rule:";
const EXIT_PREFIX = "exit:";

interface RoutingFlowCanvasProps {
  dict: Dict;
  locale: Locale;
  routeMode: RouteMode;
  nodes: NodeIR[];
  chains: ProxyChain[];
  groups?: OutboundGroup[];
  rules: SimpleRoutingRule[];
  ruleSets: RuleSetStatus[];
  mainNodeId?: string | null;
  mixedPort: number;
  testInput: string;
  onChangeTestInput: (v: string) => void;
  testResult: RouteTestResult | null;
  testingRoute: boolean;
  activeMatchedRuleId: string | null;
  displayMatchedRule: string;
  displayExitLabel: string;
  displayDns: string;
  onRunRouteTest: (overrideInput?: string) => void;
  onSaveRule: (rule: SimpleRoutingRule) => void;
  onBatchSaveRules: (rules: SimpleRoutingRule[]) => void;
  onEditRule: (rule: SimpleRoutingRule) => void;
  onOpenChains: (chainId?: string) => void;
}

interface HubNodeData extends Record<string, unknown> {
  title: string;
  modeLabel: string;
  mixedPort: number;
  activeRulesCount: number;
}

interface RuleNodeData extends Record<string, unknown> {
  rule: SimpleRoutingRule | null;
  isFallback?: boolean;
  title: string;
  subtitle: string;
  priorityBadge: string;
  ruleSetTag?: string | null;
  ruleSetCached?: boolean;
  enabled: boolean;
  isHit: boolean;
  isDimmed: boolean;
  wireActive: boolean;
  onToggleEnabled?: () => void;
  onEdit?: () => void;
  onStartWire?: () => void;
  onHover?: (id: string | null) => void;
}

interface ExitNodeData extends Record<string, unknown> {
  targetValue: string;
  kind: "main" | "direct" | "reject" | "auto" | "group" | "chain" | "node";
  title: string;
  subtitle?: string;
  regionCode?: string | null;
  latencyMs?: number | null;
  protocolBadge?: string;
  hopBadge?: string;
  wiredCount: number;
  wiredLabel?: string;
  batchWireTooltip: string;
  isHit: boolean;
  isDimmed: boolean;
  wireCandidate: boolean;
  canUnpin?: boolean;
  onCompleteWire?: () => void;
  onOpenBatchWire?: () => void;
  onUnpin?: () => void;
  onOpenChain?: () => void;
  onHover?: (id: string | null) => void;
}

type RoutingCanvasNode =
  | Node<HubNodeData, "routingHub">
  | Node<RuleNodeData, "routingRule">
  | Node<ExitNodeData, "routingExit">;

interface PaletteExitItem {
  targetValue: string;
  kind: "auto" | "group" | "chain" | "node";
  title: string;
  subtitle: string;
  groupKey: string;
  regionCode?: string | null;
  protocolBadge?: string;
  hopBadge?: string;
  latencyMs?: number | null;
  searchHaystack: string;
}

function RoutingHubCard({ data }: NodeProps<Node<HubNodeData, "routingHub">>) {
  return (
    <div className="w-[196px] rounded-[14px] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-3.5 shadow-[var(--shadow-card)]">
      <div className="flex items-center gap-2.5">
        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--accent-focus)]">
          <Router className="h-4 w-4" strokeWidth={1.6} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[12.5px] font-semibold text-[var(--text-primary)]">
            {data.title}
          </div>
          <div className="flex items-center gap-1.5 font-mono text-[11px] text-[var(--text-secondary)] num-tabular">
            <span>{data.modeLabel}</span>
            <span>{"\u00b7"}</span>
            <span>:{data.mixedPort}</span>
          </div>
        </div>
      </div>

      <Handle
        id="out"
        type="source"
        position={Position.Right}
        className="bypax-flow-handle bypax-flow-handle-connected"
      />
    </div>
  );
}

function RoutingRuleCard({ data }: NodeProps<Node<RuleNodeData, "routingRule">>) {
  return (
    <div
      onMouseEnter={() =>
        data.onHover?.(data.isFallback ? FALLBACK_ID : `${RULE_PREFIX}${data.rule?.id}`)
      }
      onMouseLeave={() => data.onHover?.(null)}
      className={`w-[266px] rounded-[13px] border bg-[var(--bg-surface)] px-3 py-2.5 shadow-[var(--shadow-card)] transition-all ${
        !data.enabled ? "opacity-55" : ""
      } ${
        data.isHit || data.wireActive
          ? "border-[var(--accent-focus)] hit-ring"
          : data.isDimmed
            ? "border-[var(--border-hairline)] opacity-45"
            : "border-[var(--border-hairline)] hover:border-[var(--border-strong)]"
      }`}
    >
      <Handle
        id="in"
        type="target"
        position={Position.Left}
        className="bypax-flow-handle"
      />

      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-[var(--text-secondary)] num-tabular">
            {data.priorityBadge}
          </span>
          <span
            className="truncate text-[12.5px] font-semibold text-[var(--text-primary)]"
            title={data.title}
          >
            {data.title}
          </span>
        </div>

        <div className="nodrag nopan flex shrink-0 items-center gap-1">
          {!data.isFallback && data.onEdit && (
            <button
              type="button"
              aria-label="Edit rule"
              onClick={(e) => {
                e.stopPropagation();
                data.onEdit?.();
              }}
              className="ui-btn-ghost h-6 w-6 p-0"
            >
              <Pencil className="h-3 w-3" strokeWidth={1.6} />
            </button>
          )}
          {!data.isFallback && data.onToggleEnabled && (
            <button
              type="button"
              role="switch"
              aria-checked={data.enabled}
              aria-label={data.title}
              onClick={(e) => {
                e.stopPropagation();
                data.onToggleEnabled?.();
              }}
              className="ui-switch"
            >
              <span className="ui-switch-knob" />
            </button>
          )}
          {!data.isFallback && data.onStartWire && (
            <button
              type="button"
              aria-label="Wire rule to exit"
              onClick={(e) => {
                e.stopPropagation();
                data.onStartWire?.();
              }}
              className={`flex h-6 w-6 items-center justify-center rounded-[6px] border text-[10px] transition-colors cursor-pointer ${
                data.wireActive
                  ? "border-[var(--accent-focus)] bg-[var(--accent-soft)] text-[var(--accent-focus)]"
                  : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              <ArrowRight className="h-3 w-3" strokeWidth={1.8} />
            </button>
          )}
        </div>
      </div>

      <div className="mt-1 flex items-center justify-between gap-2 text-[11px] text-[var(--text-secondary)]">
        <span className="truncate" title={data.subtitle}>
          {data.subtitle}
        </span>
        {data.ruleSetTag && (
          <span className="inline-flex shrink-0 items-center gap-1 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10px]">
            <span
              className="h-1.5 w-1.5 rounded-full"
              style={{
                backgroundColor: data.ruleSetCached
                  ? "var(--success-dot)"
                  : "var(--text-tertiary)",
              }}
            />
            <span className="max-w-[92px] truncate">{data.ruleSetTag}</span>
          </span>
        )}
      </div>

      <Handle
        id="out"
        type="source"
        position={Position.Right}
        className={`bypax-flow-handle ${
          data.enabled ? "bypax-flow-handle-connected" : ""
        }`}
      />
    </div>
  );
}

function RoutingExitCard({ data }: NodeProps<Node<ExitNodeData, "routingExit">>) {
  const handleClass =
    data.kind === "direct"
      ? "bypax-flow-handle bypax-flow-handle-success"
      : data.kind === "reject"
        ? "bypax-flow-handle bypax-flow-handle-danger"
        : "bypax-flow-handle bypax-flow-handle-connected";

  return (
    <div
      onMouseEnter={() => data.onHover?.(`${EXIT_PREFIX}${data.targetValue}`)}
      onMouseLeave={() => data.onHover?.(null)}
      onClick={() => {
        if (data.wireCandidate) {
          data.onCompleteWire?.();
        }
      }}
      className={`w-[252px] rounded-[13px] border bg-[var(--bg-surface)] px-3 py-2.5 shadow-[var(--shadow-card)] transition-all ${
        data.isHit || data.wireCandidate
          ? "border-[var(--accent-focus)] hit-ring cursor-pointer"
          : data.isDimmed
            ? "border-[var(--border-hairline)] opacity-45"
            : "border-[var(--border-strong)]"
      }`}
    >
      <Handle id="in" type="target" position={Position.Left} className={handleClass} />

      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          {data.kind === "direct" ? (
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] bg-[var(--success-bg)] text-[var(--success-text)]">
              <Globe className="h-3.5 w-3.5" strokeWidth={1.6} />
            </span>
          ) : data.kind === "reject" ? (
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] bg-[var(--danger-bg)] text-[var(--danger-text)]">
              <Ban className="h-3.5 w-3.5" strokeWidth={1.6} />
            </span>
          ) : data.kind === "group" ? (
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] bg-[var(--accent-soft)] text-[var(--accent-focus)]">
              <Layers className="h-3.5 w-3.5" strokeWidth={1.6} />
            </span>
          ) : data.kind === "chain" ? (
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] bg-[var(--accent-soft)] text-[var(--accent-focus)]">
              <Waypoints className="h-3.5 w-3.5" strokeWidth={1.6} />
            </span>
          ) : data.kind === "main" ? (
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] bg-[var(--bg-subtle)] text-[var(--accent-focus)]">
              <Shield className="h-3.5 w-3.5" strokeWidth={1.6} />
            </span>
          ) : data.regionCode ? (
            <RegionFlag code={data.regionCode} size="sm" />
          ) : (
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
              <Sparkles className="h-3.5 w-3.5" strokeWidth={1.5} />
            </span>
          )}

          <div className="min-w-0">
            <div
              className="truncate text-[12.5px] font-semibold text-[var(--text-primary)]"
              title={parseFlagText(data.title, data.regionCode).cleanText}
            >
              {data.kind === "chain" || data.kind === "group" ? (
                <NodeLabel remark={data.title} size="xs" />
              ) : (
                parseFlagText(data.title, data.regionCode).cleanText
              )}
            </div>
            {data.subtitle && (
              <div
                className="truncate text-[11px] text-[var(--text-secondary)]"
                title={data.subtitle}
              >
                {data.subtitle}
              </div>
            )}
          </div>
        </div>

        <div className="nodrag nopan flex shrink-0 items-center gap-1">
          {data.hopBadge && (
            <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-[var(--accent-focus)]">
              {data.hopBadge}
            </span>
          )}
          {data.protocolBadge && (
            <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
              {data.protocolBadge}
            </span>
          )}
          {data.onOpenBatchWire && (
            <button
              type="button"
              aria-label={data.batchWireTooltip}
              title={data.batchWireTooltip}
              onClick={(e) => {
                e.stopPropagation();
                data.onOpenBatchWire?.();
              }}
              className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)] hover:text-[var(--accent-focus)]"
            >
              <Link2 className="h-3.5 w-3.5" strokeWidth={1.6} />
            </button>
          )}
          {data.onOpenChain && (
            <button
              type="button"
              aria-label="Edit proxy chain"
              onClick={(e) => {
                e.stopPropagation();
                data.onOpenChain?.();
              }}
              className="ui-btn-ghost h-6 w-6 p-0"
            >
              <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.6} />
            </button>
          )}
          {data.canUnpin && data.onUnpin && (
            <button
              type="button"
              aria-label="Unpin node"
              onClick={(e) => {
                e.stopPropagation();
                data.onUnpin?.();
              }}
              className="ui-btn-ghost h-6 w-6 p-0"
            >
              <X className="h-3 w-3" strokeWidth={1.6} />
            </button>
          )}
        </div>
      </div>

      <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px]">
        <span className="truncate font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
          {data.wiredCount > 0 ? data.wiredLabel : ""}
        </span>
        {data.latencyMs !== undefined && (
          <div className="flex items-center gap-1.5 font-mono font-medium num-tabular">
            <SignalBars ms={data.latencyMs} />
            <span style={{ color: delayColorVar(data.latencyMs) }}>
              {formatLatency(data.latencyMs)}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}

const NODE_TYPES = {
  routingHub: RoutingHubCard,
  routingRule: RoutingRuleCard,
  routingExit: RoutingExitCard,
};

const EDGE_TYPES = {
  bypaxEdge: FlowEdge,
};

function readSavedPositions(): Record<string, { x: number; y: number }> {
  try {
    const raw = window.localStorage.getItem(LAYOUT_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object") {
      return parsed as Record<string, { x: number; y: number }>;
    }
  } catch {
    // ignore storage errors
  }
  return {};
}

function writeSavedPositions(map: Record<string, { x: number; y: number }>) {
  try {
    window.localStorage.setItem(LAYOUT_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore
  }
}

function readPinnedTargets(): string[] {
  try {
    const raw = window.localStorage.getItem(PINNED_TARGETS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter((x): x is string => typeof x === "string" && x.trim().length > 0);
    }
  } catch {
    // ignore
  }
  return [];
}

function writePinnedTargets(list: string[]) {
  try {
    window.localStorage.setItem(PINNED_TARGETS_STORAGE_KEY, JSON.stringify(list));
  } catch {
    // ignore
  }
}

function readHiddenDefaults(): string[] {
  try {
    const raw = window.localStorage.getItem(HIDDEN_DEFAULTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter((x): x is string => typeof x === "string" && x.trim().length > 0);
    }
  } catch {
    // ignore
  }
  return [];
}

function writeHiddenDefaults(list: string[]) {
  try {
    window.localStorage.setItem(HIDDEN_DEFAULTS_STORAGE_KEY, JSON.stringify(list));
  } catch {
    // ignore
  }
}

function RoutingFlowInner({
  dict,
  locale,
  routeMode,
  nodes,
  chains,
  groups: outboundGroups = [],
  rules,
  ruleSets,
  mainNodeId,
  mixedPort,
  testInput,
  onChangeTestInput,
  testResult,
  testingRoute,
  activeMatchedRuleId,
  displayMatchedRule,
  displayExitLabel,
  displayDns,
  onRunRouteTest,
  onSaveRule,
  onBatchSaveRules,
  onEditRule,
  onOpenChains,
}: RoutingFlowCanvasProps) {
  const { fitView, screenToFlowPosition } = useReactFlow();
  const nodesInitialized = useNodesInitialized();
  const [savedPositions, setSavedPositions] = useState<Record<string, { x: number; y: number }>>(
    readSavedPositions,
  );
  const [pinState, setPinState] = useState<{
    pinnedTargets: string[];
    hiddenDefaults: string[];
  }>(() => ({
    pinnedTargets: readPinnedTargets(),
    hiddenDefaults: readHiddenDefaults(),
  }));
  const pinnedTargets = pinState.pinnedTargets;
  const hiddenDefaults = pinState.hiddenDefaults;
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteSearch, setPaletteSearch] = useState("");
  const [paletteCategory, setPaletteCategory] = useState<string>("ALL");
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [wiringRuleId, setWiringRuleId] = useState<string | null>(null);

  // Batch-wire modal state
  const [batchWireTarget, setBatchWireTarget] = useState<string | null>(null);
  const [batchSearch, setBatchSearch] = useState("");
  const [batchSelectedRuleIds, setBatchSelectedRuleIds] = useState<Set<string>>(new Set());

  const initialFittedRef = useRef(false);

  const presets = dict.routing.presetTitles as Record<string, string>;
  const regionNames = dict.routing.regions as Record<string, string>;
  const availableRegions = useMemo(() => computeAvailableRegions(nodes), [nodes]);
  const defaultAutoTargets = useMemo(
    () => new Set<string>(availableRegions.slice(0, 3).map((b) => `auto:${b.code}`)),
    [availableRegions],
  );
  const unpinExitTarget = useCallback(
    (targetValue: string) => {
      setPinState((prev) => {
        const next = unpinRoutingExitState(prev, targetValue, defaultAutoTargets);
        writePinnedTargets(next.pinnedTargets);
        writeHiddenDefaults(next.hiddenDefaults);
        return next;
      });
      setHoveredId((prev) => (prev === `${EXIT_PREFIX}${targetValue}` ? null : prev));
    },
    [defaultAutoTargets],
  );
  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const ruleSetMap = useMemo(
    () => new Map(ruleSets.map((s) => [s.tag, s])),
    [ruleSets],
  );
  const targetLabels = useMemo(
    () => ({
      direct: dict.routing.optDirect,
      reject: dict.routing.optReject,
      noNode: dict.nav.noNodeSelected,
    }),
    [dict],
  );

  // Wired rule counts per exit target
  const wiredCountMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const r of rules) {
      const norm = r.target.replace(/^node:/, "");
      map.set(norm, (map.get(norm) ?? 0) + 1);
    }
    return map;
  }, [rules]);

  // Build canonical right-column exit target list (core + chains + active/top/pinned auto regions + referenced/pinned nodes)
  const exitEntries = useMemo(() => {
    const seen = new Set<string>();
    const list: Array<{
      targetValue: string;
      kind: ExitNodeData["kind"];
      title: string;
      subtitle?: string;
      regionCode?: string | null;
      latencyMs?: number | null;
      protocolBadge?: string;
      hopBadge?: string;
      canUnpin?: boolean;
      chainId?: string;
    }> = [];

    const pushUnique = (entry: (typeof list)[number]) => {
      if (seen.has(entry.targetValue)) return;
      seen.add(entry.targetValue);
      list.push(entry);
    };

    // 1. Main Exit
    const mainResolved = resolveTargetExit(
      "main",
      nodes,
      mainNodeId,
      targetLabels,
      chains,
      outboundGroups,
    );
    pushUnique({
      targetValue: "main",
      kind: "main",
      title: dict.routing.optMain,
      subtitle: mainResolved.label,
      latencyMs:
        mainResolved.kind === "chain"
          ? mainResolved.chain?.realDelayMs ?? null
          : mainResolved.node?.realDelayMs ?? null,
    });

    // 2. Direct & Reject
    pushUnique({
      targetValue: "direct",
      kind: "direct",
      title: dict.routing.optDirect,
      subtitle: dict.routing.canvasDirectSub,
    });
    pushUnique({
      targetValue: "reject",
      kind: "reject",
      title: dict.routing.optReject,
      subtitle: dict.routing.canvasRejectSub,
    });

    // 3. Saved Outbound Policy Groups & Proxy Chains
    for (const g of outboundGroups) {
      const preview = g.members
        .slice(0, 3)
        .map((mid) => nodeById.get(mid)?.remark || mid)
        .join(" -> ");
      pushUnique({
        targetValue: `group:${g.id}`,
        kind: "group",
        title: g.name,
        subtitle: preview || `${g.members.length}`,
        regionCode: g.region ?? null,
        hopBadge: g.kind === "fallback" ? `FB ${g.members.length}` : `GRP ${g.members.length}`,
      });
    }

    for (const c of chains) {
      const hopPreview = c.hops
        .map((hid) => nodeById.get(hid)?.region || "?")
        .join(" -> ");
      pushUnique({
        targetValue: `chain:${c.id}`,
        kind: "chain",
        title: c.name,
        subtitle: hopPreview,
        hopBadge: `${c.hops.length}H`,
        latencyMs: c.realDelayMs ?? null,
        chainId: c.id,
      });
    }

    // 4. Auto regions referenced by rules + visible top 3 defaults + user-pinned auto targets
    const referencedAutoTargets = new Set(
      rules.map((r) => r.target).filter((t) => t.startsWith("auto:")),
    );
    const hiddenDefaultSet = new Set(hiddenDefaults);
    const visibleDefaultAutoTargets = Array.from(defaultAutoTargets).filter(
      (t) => !hiddenDefaultSet.has(t),
    );
    const pinnedAutoTargets = pinnedTargets.filter((t) => t.startsWith("auto:"));
    const allAutoTargets = new Set<string>([
      ...referencedAutoTargets,
      ...visibleDefaultAutoTargets,
      ...pinnedAutoTargets,
    ]);
    for (const target of allAutoTargets) {
      const code = target.slice("auto:".length).toUpperCase();
      const resolved = resolveTargetExit(target, nodes, mainNodeId, targetLabels, chains);
      pushUnique({
        targetValue: target,
        kind: "auto",
        title:
          code === "ALL"
            ? dict.routing.optAutoAll
            : `${dict.routing.optAutoRegionPrefix} ${regionNames[code] ?? code}`,
        subtitle: resolved.node ? resolved.node.remark : undefined,
        regionCode: code === "ALL" ? null : code,
        latencyMs: resolved.node?.realDelayMs ?? null,
        canUnpin: !referencedAutoTargets.has(target),
      });
    }

    // 5. Referenced specific nodes + user-pinned nodes
    const referencedNodeIds = new Set<string>();
    for (const r of rules) {
      if (
        r.target !== "main" &&
        r.target !== "direct" &&
        r.target !== "reject" &&
        !r.target.startsWith("auto:") &&
        !r.target.startsWith("group:") &&
        !r.target.startsWith("chain:")
      ) {
        referencedNodeIds.add(r.target.replace(/^node:/, ""));
      }
    }
    const pinnedNodeIds = pinnedTargets.filter(
      (t) =>
        t !== "main" &&
        t !== "direct" &&
        t !== "reject" &&
        !t.startsWith("auto:") &&
        !t.startsWith("group:") &&
        !t.startsWith("chain:"),
    );
    for (const nid of [...referencedNodeIds, ...pinnedNodeIds]) {
      const node = nodeById.get(nid);
      if (!node) continue;
      pushUnique({
        targetValue: node.id,
        kind: "node",
        title: node.remark,
        subtitle: `${node.server}:${node.port}`,
        regionCode: node.region,
        protocolBadge: PROTO_BADGES[node.protocol],
        latencyMs: node.realDelayMs ?? null,
        canUnpin: !referencedNodeIds.has(node.id),
      });
    }

    return list;
  }, [
    chains,
    defaultAutoTargets,
    dict.routing,
    hiddenDefaults,
    mainNodeId,
    nodeById,
    nodes,
    outboundGroups,
    pinnedTargets,
    regionNames,
    rules,
    targetLabels,
  ]);

  const shownExitSet = useMemo(
    () => new Set(exitEntries.map((e) => e.targetValue)),
    [exitEntries],
  );

  // Full searchable palette of ALL exit targets (auto regions, chains, all nodes)
  const paletteItems = useMemo<PaletteExitItem[]>(() => {
    const items: PaletteExitItem[] = [];

    // Auto ALL + every available region
    const autoAllResolved = resolveTargetExit("auto:ALL", nodes, mainNodeId, targetLabels, chains);
    items.push({
      targetValue: "auto:ALL",
      kind: "auto",
      title: dict.routing.optAutoAll,
      subtitle: autoAllResolved.node ? autoAllResolved.node.remark : `${nodes.length}`,
      groupKey: "__AUTO__",
      regionCode: null,
      latencyMs: autoAllResolved.node?.realDelayMs ?? null,
      searchHaystack: `auto all ${dict.routing.optAutoAll}`.toLowerCase(),
    });

    for (const bucket of availableRegions) {
      const tVal = `auto:${bucket.code}`;
      const rName = regionNames[bucket.code] ?? bucket.code;
      const resolved = resolveTargetExit(tVal, nodes, mainNodeId, targetLabels, chains);
      items.push({
        targetValue: tVal,
        kind: "auto",
        title: `${dict.routing.optAutoRegionPrefix} ${rName}`,
        subtitle: resolved.node ? resolved.node.remark : `${bucket.count}`,
        groupKey: "__AUTO__",
        regionCode: bucket.code,
        latencyMs: resolved.node?.realDelayMs ?? null,
        searchHaystack: `auto ${bucket.code} ${rName} ${resolved.node?.remark ?? ""}`.toLowerCase(),
      });
    }

    for (const g of outboundGroups) {
      const preview = g.members
        .slice(0, 3)
        .map((mid) => nodeById.get(mid)?.remark || mid)
        .join(" -> ");
      items.push({
        targetValue: `group:${g.id}`,
        kind: "group",
        title: g.name,
        subtitle: preview || `${g.members.length}`,
        groupKey: "__GROUPS__",
        regionCode: g.region ?? null,
        hopBadge: g.kind === "fallback" ? `FB ${g.members.length}` : `GRP ${g.members.length}`,
        searchHaystack: `group ${g.kind} ${g.name} ${preview}`.toLowerCase(),
      });
    }

    for (const c of chains) {
      const hopPreview = c.hops
        .map((hid) => nodeById.get(hid)?.remark || hid)
        .join(" -> ");
      items.push({
        targetValue: `chain:${c.id}`,
        kind: "chain",
        title: c.name,
        subtitle: hopPreview,
        groupKey: "__CHAINS__",
        hopBadge: `${c.hops.length}H`,
        latencyMs: c.realDelayMs ?? null,
        searchHaystack: `chain ${c.name} ${hopPreview}`.toLowerCase(),
      });
    }

    for (const n of nodes) {
      items.push({
        targetValue: n.id,
        kind: "node",
        title: n.remark,
        subtitle: `${n.server}:${n.port}`,
        groupKey: n.group,
        regionCode: n.region,
        protocolBadge: PROTO_BADGES[n.protocol],
        latencyMs: n.realDelayMs ?? null,
        searchHaystack:
          `${n.remark} ${n.server} ${n.port} ${n.protocol} ${PROTO_BADGES[n.protocol]} ${n.region} ${n.group}`.toLowerCase(),
      });
    }

    return items;
  }, [availableRegions, chains, dict.routing, mainNodeId, nodeById, nodes, outboundGroups, regionNames, targetLabels]);

  const paletteCategories = useMemo(() => {
    const nodeGroups = Array.from(new Set(nodes.map((n) => n.group)));
    const cats: Array<{ key: string; label: string }> = [
      { key: "ALL", label: dict.routing.canvasPaletteAll },
      { key: "__AUTO__", label: dict.routing.canvasPaletteAuto },
    ];
    if (outboundGroups.length > 0) {
      cats.push({ key: "__GROUPS__", label: dict.routing.canvasPaletteGroups });
    }
    if (chains.length > 0) {
      cats.push({ key: "__CHAINS__", label: dict.routing.canvasPaletteChains });
    }
    for (const g of nodeGroups) {
      cats.push({ key: g, label: g });
    }
    return cats;
  }, [chains.length, dict.routing, nodes, outboundGroups.length]);

  const filteredPaletteItems = useMemo(() => {
    const q = paletteSearch.trim().toLowerCase();
    return paletteItems.filter((item) => {
      if (paletteCategory !== "ALL" && item.groupKey !== paletteCategory) return false;
      if (q && !item.searchHaystack.includes(q)) return false;
      return true;
    });
  }, [paletteCategory, paletteItems, paletteSearch]);

  const hiddenPaletteCount = useMemo(
    () => paletteItems.filter((item) => !shownExitSet.has(item.targetValue)).length,
    [paletteItems, shownExitSet],
  );

  const pinExitToCanvas = useCallback(
    (targetValue: string, explicitPos?: { x: number; y: number }) => {
      if (!shownExitSet.has(targetValue)) {
        setPinState((prev) => {
          const next = pinRoutingExitState(prev, targetValue, defaultAutoTargets);
          writePinnedTargets(next.pinnedTargets);
          writeHiddenDefaults(next.hiddenDefaults);
          return next;
        });
      }
      if (explicitPos) {
        const canvasId = `${EXIT_PREFIX}${targetValue}`;
        setSavedPositions((prev) => {
          const merged = {
            ...prev,
            [canvasId]: {
              x: Math.round(explicitPos.x),
              y: Math.round(explicitPos.y),
            },
          };
          writeSavedPositions(merged);
          return merged;
        });
      } else {
        window.requestAnimationFrame(() => {
          void fitView({ padding: 0.14, maxZoom: 1.05, duration: 220 });
        });
      }
    },
    [defaultAutoTargets, fitView, shownExitSet],
  );

  const openBatchWireForExit = useCallback(
    (targetValue: string) => {
      if (!shownExitSet.has(targetValue)) {
        pinExitToCanvas(targetValue);
      }
      setBatchWireTarget(targetValue);
      setBatchSearch("");
      const normMatch = (t: string) => t.replace(/^node:/, "");
      setBatchSelectedRuleIds(
        new Set(rules.filter((r) => normMatch(r.target) === targetValue).map((r) => r.id)),
      );
    },
    [pinExitToCanvas, rules, shownExitSet],
  );

  // Determine active route-test hit exit target
  const hitExitTarget = useMemo(() => {
    if (!testResult) return null;
    if (testResult.isPrivateIp || testResult.routeMode === "direct") return "direct";
    if (testResult.routeMode === "global") return "main";
    if (activeMatchedRuleId) {
      const matched = rules.find((r) => r.id === activeMatchedRuleId);
      if (matched) return matched.target.replace(/^node:/, "");
    }
    return "main";
  }, [activeMatchedRuleId, rules, testResult]);

  const fallbackIsHit = Boolean(
    testResult &&
      routeMode === "rule" &&
      activeMatchedRuleId === null &&
      !testResult.isPrivateIp,
  );

  const rewireRuleToExit = useCallback(
    (ruleId: string, exitTargetValue: string) => {
      const rule = rules.find((r) => r.id === ruleId);
      if (!rule || rule.target === exitTargetValue) return;
      onSaveRule({ ...rule, target: exitTargetValue });
      setWiringRuleId(null);
    },
    [onSaveRule, rules],
  );

  const computedGraph = useMemo(() => {
    const col1X = 28;
    const col2X = 284;
    const col3X = 640;
    const ruleStepY = 82;
    const exitStepY = 82;

    const totalRulesH = (rules.length + 1) * ruleStepY;
    const totalExitsH = Math.max(1, exitEntries.length) * exitStepY;
    const maxH = Math.max(totalRulesH, totalExitsH, 320);

    const hubDefaultPos = { x: col1X, y: Math.max(40, Math.round(maxH / 2 - 48)) };
    const modeLabel =
      routeMode === "direct"
        ? dict.titlebar.modeDirect
        : routeMode === "global"
          ? dict.titlebar.modeGlobal
          : dict.titlebar.modeRule;

    const nextNodes: RoutingCanvasNode[] = [
      {
        id: INPUT_HUB_ID,
        type: "routingHub",
        deletable: false,
        position: savedPositions[INPUT_HUB_ID] ?? hubDefaultPos,
        data: {
          title: dict.routing.canvasInputHub,
          modeLabel,
          mixedPort,
          activeRulesCount: rules.filter((r) => r.enabled).length,
        },
      },
    ];

    const nextEdges: BypaxFlowEdge[] = [];

    const hoveredRuleId =
      hoveredId && hoveredId.startsWith(RULE_PREFIX)
        ? hoveredId.slice(RULE_PREFIX.length)
        : null;
    const hoveredExitVal =
      hoveredId && hoveredId.startsWith(EXIT_PREFIX)
        ? hoveredId.slice(EXIT_PREFIX.length)
        : null;

    // Column 2: Rules
    rules.forEach((r, idx) => {
      const canvasId = `${RULE_PREFIX}${r.id}`;
      const normTarget = r.target.replace(/^node:/, "");
      const exitCanvasId = `${EXIT_PREFIX}${normTarget}`;
      const isHit = activeMatchedRuleId === r.id && routeMode === "rule";
      const isRelatedHover =
        !hoveredId ||
        hoveredId === canvasId ||
        (hoveredExitVal !== null && hoveredExitVal === normTarget);

      nextNodes.push({
        id: canvasId,
        type: "routingRule",
        deletable: false,
        position: savedPositions[canvasId] ?? { x: col2X, y: 24 + idx * ruleStepY },
        data: {
          rule: r,
          title: presets[r.id] ?? (locale === "en" ? r.titleEn : r.title),
          subtitle: r.description,
          priorityBadge: `#${idx + 1}`,
          ruleSetTag: r.ruleSet ?? null,
          ruleSetCached: r.ruleSet ? ruleSetMap.get(r.ruleSet)?.cachedLocally : false,
          enabled: r.enabled,
          isHit,
          isDimmed: Boolean(hoveredId) && !isRelatedHover,
          wireActive: wiringRuleId === r.id,
          onToggleEnabled: () => onSaveRule({ ...r, enabled: !r.enabled }),
          onEdit: () => onEditRule(r),
          onStartWire: () =>
            setWiringRuleId((prev) => (prev === r.id ? null : r.id)),
          onHover: setHoveredId,
        },
      });

      // Hub -> Rule edge
      nextEdges.push({
        id: `e:${INPUT_HUB_ID}->${canvasId}`,
        type: "bypaxEdge",
        source: INPUT_HUB_ID,
        sourceHandle: "out",
        target: canvasId,
        targetHandle: "in",
        data: {
          variant: isHit
            ? "hit"
            : hoveredId && !isRelatedHover
              ? "dimmed"
              : "default",
          animated: isHit,
        },
      });

      // Rule -> Exit edge (if exit node exists)
      if (exitEntries.some((e) => e.targetValue === normTarget)) {
        const edgeVariant: FlowEdgeVariant = isHit
          ? "hit"
          : hoveredId && !isRelatedHover
            ? "dimmed"
            : !r.enabled
              ? "dimmed"
              : normTarget === "direct"
                ? "direct"
                : normTarget === "reject"
                  ? "reject"
                  : normTarget.startsWith("chain:")
                    ? "chain"
                    : "proxy";

        nextEdges.push({
          id: `e:${canvasId}->${exitCanvasId}`,
          type: "bypaxEdge",
          source: canvasId,
          sourceHandle: "out",
          target: exitCanvasId,
          targetHandle: "in",
          markerEnd: { type: MarkerType.ArrowClosed, width: 13, height: 13 },
          data: {
            variant: edgeVariant,
            animated:
              isHit ||
              (r.enabled && normTarget.startsWith("chain:") && edgeVariant !== "dimmed"),
          },
        });
      }
    });

    // Column 2 bottom: Default Fallback
    const fbRelatedHover =
      !hoveredId || hoveredId === FALLBACK_ID || hoveredExitVal === "main";
    nextNodes.push({
      id: FALLBACK_ID,
      type: "routingRule",
      deletable: false,
      position: savedPositions[FALLBACK_ID] ?? {
        x: col2X,
        y: 24 + rules.length * ruleStepY,
      },
      data: {
        rule: null,
        isFallback: true,
        title: dict.routing.fallbackTitle,
        subtitle: dict.routing.alwaysOn,
        priorityBadge: "END",
        enabled: true,
        isHit: fallbackIsHit,
        isDimmed: Boolean(hoveredId) && !fbRelatedHover,
        wireActive: false,
        onHover: setHoveredId,
      },
    });

    nextEdges.push(
      {
        id: `e:${INPUT_HUB_ID}->${FALLBACK_ID}`,
        type: "bypaxEdge",
        source: INPUT_HUB_ID,
        sourceHandle: "out",
        target: FALLBACK_ID,
        targetHandle: "in",
        data: {
          variant: fallbackIsHit
            ? "hit"
            : hoveredId && !fbRelatedHover
              ? "dimmed"
              : "default",
          animated: fallbackIsHit,
        },
      },
      {
        id: `e:${FALLBACK_ID}->${EXIT_PREFIX}main`,
        type: "bypaxEdge",
        source: FALLBACK_ID,
        sourceHandle: "out",
        target: `${EXIT_PREFIX}main`,
        targetHandle: "in",
        markerEnd: { type: MarkerType.ArrowClosed, width: 13, height: 13 },
        data: {
          variant: fallbackIsHit
            ? "hit"
            : hoveredId && !fbRelatedHover
              ? "dimmed"
              : "proxy",
          animated: fallbackIsHit,
        },
      },
    );

    // Column 3: Outbound Exits
    exitEntries.forEach((entry, idx) => {
      const canvasId = `${EXIT_PREFIX}${entry.targetValue}`;
      const isHit = hitExitTarget === entry.targetValue;
      const isRelatedHover =
        !hoveredId ||
        hoveredId === canvasId ||
        (hoveredId === FALLBACK_ID && entry.targetValue === "main") ||
        (hoveredRuleId !== null &&
          rules.find((r) => r.id === hoveredRuleId)?.target.replace(/^node:/, "") ===
            entry.targetValue);
      const wiredCount = wiredCountMap.get(entry.targetValue) ?? 0;
      const wiredLabel =
        wiredCount === 1
          ? dict.routing.canvasWiredRulesOne
          : dict.routing.canvasWiredRulesCount.replace("{count}", String(wiredCount));

      nextNodes.push({
        id: canvasId,
        type: "routingExit",
        deletable: Boolean(entry.canUnpin),
        position: savedPositions[canvasId] ?? { x: col3X, y: 24 + idx * exitStepY },
        data: {
          targetValue: entry.targetValue,
          kind: entry.kind,
          title: entry.title,
          subtitle: entry.subtitle,
          regionCode: entry.regionCode,
          latencyMs: entry.latencyMs,
          protocolBadge: entry.protocolBadge,
          hopBadge: entry.hopBadge,
          wiredCount,
          wiredLabel,
          batchWireTooltip: dict.routing.canvasBatchWireBtn,
          isHit,
          isDimmed: Boolean(hoveredId) && !isRelatedHover,
          wireCandidate: wiringRuleId !== null,
          canUnpin: entry.canUnpin,
          onCompleteWire: () => {
            if (wiringRuleId) rewireRuleToExit(wiringRuleId, entry.targetValue);
          },
          onOpenBatchWire: () => openBatchWireForExit(entry.targetValue),
          onUnpin: entry.canUnpin
            ? () => unpinExitTarget(entry.targetValue)
            : undefined,
          onOpenChain: entry.chainId
            ? () => onOpenChains(entry.chainId)
            : undefined,
          onHover: setHoveredId,
        },
      });
    });

    return { nextNodes, nextEdges };
  }, [
    activeMatchedRuleId,
    dict.routing,
    dict.titlebar,
    exitEntries,
    fallbackIsHit,
    hitExitTarget,
    hoveredId,
    locale,
    mixedPort,
    onEditRule,
    onOpenChains,
    onSaveRule,
    openBatchWireForExit,
    presets,
    rewireRuleToExit,
    routeMode,
    ruleSetMap,
    rules,
    savedPositions,
    unpinExitTarget,
    wiredCountMap,
    wiringRuleId,
  ]);

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<RoutingCanvasNode>(
    computedGraph.nextNodes,
  );
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<BypaxFlowEdge>(
    computedGraph.nextEdges,
  );

  const handleNodesChange = useCallback(
    (changes: NodeChange<RoutingCanvasNode>[]) => {
      const safe = stripNodeRemoveChanges(changes);
      if (safe.length > 0) {
        onNodesChange(safe);
      }
    },
    [onNodesChange],
  );

  const handleEdgesChange = useCallback(
    (changes: EdgeChange<BypaxFlowEdge>[]) => {
      const safe = stripEdgeRemoveChanges(changes);
      if (safe.length > 0) {
        onEdgesChange(safe);
      }
    },
    [onEdgesChange],
  );

  const handleBeforeDelete = useCallback(
    async ({ nodes: nodesToDelete }: { nodes: RoutingCanvasNode[]; edges: BypaxFlowEdge[] }) => {
      for (const node of nodesToDelete) {
        if (node.type === "routingExit" && node.data.canUnpin) {
          unpinExitTarget(node.data.targetValue);
        }
      }
      // Return false so ReactFlow never mutates internal nodes/edges directly;
      // all removals flow cleanly through React state -> computedGraph.
      return false;
    },
    [unpinExitTarget],
  );

  useEffect(() => {
    setRfNodes(computedGraph.nextNodes);
    setRfEdges(computedGraph.nextEdges);
  }, [computedGraph, setRfEdges, setRfNodes]);

  useEffect(() => {
    if (!nodesInitialized || initialFittedRef.current) return;
    initialFittedRef.current = true;
    const timer = window.setTimeout(() => {
      void fitView({ padding: 0.14, maxZoom: 1.05, duration: 150 });
    }, 30);
    return () => window.clearTimeout(timer);
  }, [nodesInitialized, fitView]);

  const handleNodeDragStop = useCallback(
    (_event: unknown, node: RoutingCanvasNode) => {
      setSavedPositions((prev) => {
        const merged = {
          ...prev,
          [node.id]: {
            x: Math.round(node.position.x),
            y: Math.round(node.position.y),
          },
        };
        writeSavedPositions(merged);
        return merged;
      });
    },
    [],
  );

  const handleConnect = useCallback(
    (conn: Connection) => {
      if (!conn.source || !conn.target) return;
      if (!conn.source.startsWith(RULE_PREFIX) || !conn.target.startsWith(EXIT_PREFIX)) {
        return;
      }
      const ruleId = conn.source.slice(RULE_PREFIX.length);
      const exitTarget = conn.target.slice(EXIT_PREFIX.length);
      rewireRuleToExit(ruleId, exitTarget);
    },
    [rewireRuleToExit],
  );

  const isValidConnection = useCallback((conn: Edge | Connection) => {
    return Boolean(
      conn.source?.startsWith(RULE_PREFIX) && conn.target?.startsWith(EXIT_PREFIX),
    );
  }, []);

  const handleAutoLayout = () => {
    setSavedPositions({});
    writeSavedPositions({});
    window.requestAnimationFrame(() => {
      void fitView({ padding: 0.16, duration: 220 });
    });
  };

  const handleCanvasDragOver = (e: React.DragEvent) => {
    if (e.dataTransfer.types.includes(DND_MIME)) {
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
    }
  };

  const handleCanvasDrop = (e: React.DragEvent) => {
    const targetVal = e.dataTransfer.getData(DND_MIME);
    if (!targetVal) return;
    e.preventDefault();
    const pos = screenToFlowPosition({ x: e.clientX, y: e.clientY });
    pinExitToCanvas(targetVal, pos);
  };

  // Batch-wire modal helpers
  const activeBatchExit = useMemo(
    () => exitEntries.find((e) => e.targetValue === batchWireTarget) ?? null,
    [batchWireTarget, exitEntries],
  );

  const batchFilteredRules = useMemo(() => {
    const q = batchSearch.trim().toLowerCase();
    if (!q) return rules;
    return rules.filter((r) => {
      const title = (presets[r.id] ?? (locale === "en" ? r.titleEn : r.title)).toLowerCase();
      return (
        title.includes(q) ||
        r.description.toLowerCase().includes(q) ||
        (r.ruleSet ?? "").toLowerCase().includes(q)
      );
    });
  }, [batchSearch, locale, presets, rules]);

  const batchChangedRules = useMemo(() => {
    if (!batchWireTarget) return [];
    const out: SimpleRoutingRule[] = [];
    for (const r of rules) {
      const norm = r.target.replace(/^node:/, "");
      const was = norm === batchWireTarget;
      const now = batchSelectedRuleIds.has(r.id);
      if (was !== now) {
        out.push({
          ...r,
          target: now ? batchWireTarget : "main",
          enabled: now ? true : r.enabled,
        });
      }
    }
    return out;
  }, [batchSelectedRuleIds, batchWireTarget, rules]);

  const handleApplyBatchWire = () => {
    if (batchChangedRules.length > 0) {
      onBatchSaveRules(batchChangedRules);
    }
    setBatchWireTarget(null);
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Compact Non-Overlapping Studio Toolbar */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-2 lg:px-5">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
          <div className="flex min-w-[200px] max-w-[320px] flex-1 items-center gap-1.5">
            <label htmlFor="bypax-flow-route-test" className="sr-only">
              {dict.routing.testTitle}
            </label>
            <input
              id="bypax-flow-route-test"
              type="text"
              value={testInput}
              onChange={(e) => onChangeTestInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                if (e.key === "Enter") onRunRouteTest();
              }}
              placeholder={dict.routing.simPlaceholder}
              className="ui-input h-8 min-w-0 flex-1 px-2.5 font-mono text-[12px]"
            />
            <button
              type="button"
              disabled={testingRoute || !testInput.trim()}
              onClick={() => onRunRouteTest()}
              className="ui-btn-primary h-8 shrink-0 px-2.5 text-[12px]"
            >
              <Play className="h-3 w-3" strokeWidth={1.6} />
              {dict.routing.testBtn}
            </button>
          </div>

          <div className="hidden items-center gap-1 xl:flex">
            {["chatgpt.com", "github.com", "baidu.com", "192.168.1.1"].map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => {
                  onChangeTestInput(sample);
                  onRunRouteTest(sample);
                }}
                className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                {sample}
              </button>
            ))}
          </div>

          {/* Live Test Hit Pill */}
          <div className="inline-flex max-w-[320px] items-center gap-1.5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-[11.5px]">
            <span className="truncate font-medium text-[var(--text-primary)]">
              {displayMatchedRule}
            </span>
            <ArrowRight className="h-3 w-3 shrink-0 text-[var(--text-tertiary)]" strokeWidth={1.6} />
            <span className="truncate font-semibold text-[var(--accent-focus)]">
              {displayExitLabel}
            </span>
            <span className="shrink-0 font-mono text-[10.5px] text-[var(--text-secondary)]">
              {"\u00b7"} {displayDns}
            </span>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {/* Toggle Collapsible Searchable Exit & Node Palette */}
          <button
            type="button"
            onClick={() => setPaletteOpen((v) => !v)}
            className={`h-8 text-[11.5px] ${paletteOpen ? "ui-btn-primary" : "ui-btn-secondary"}`}
          >
            {paletteOpen ? (
              <PanelRightClose className="h-3.5 w-3.5" strokeWidth={1.5} />
            ) : (
              <PanelRightOpen className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
            )}
            <span>{dict.routing.canvasAddNodesBtn}</span>
            {hiddenPaletteCount > 0 && (
              <span className="rounded-[5px] bg-[var(--bg-subtle)] px-1.5 py-0.2 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                +{hiddenPaletteCount}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={handleAutoLayout}
            className="ui-btn-secondary h-8 text-[11.5px]"
          >
            <LayoutGrid className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
            {dict.routing.canvasAutoLayout}
          </button>

          <button
            type="button"
            aria-label={dict.routing.canvasFitView}
            title={dict.routing.canvasFitView}
            onClick={() => void fitView({ padding: 0.16, duration: 220 })}
            className="ui-btn-secondary h-8 w-8 p-0"
          >
            <Maximize2 className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
          </button>
        </div>
      </div>

      {/* Main Split: Interactive ReactFlow Canvas + Collapsible Exit & Node Palette */}
      <div className="relative flex min-h-0 flex-1 overflow-hidden">
        <div
          className="relative min-h-0 min-w-0 flex-1 overflow-hidden"
          onDragOver={handleCanvasDragOver}
          onDrop={handleCanvasDrop}
        >
          <ReactFlow
            nodes={rfNodes}
            edges={rfEdges}
            nodeTypes={NODE_TYPES}
            edgeTypes={EDGE_TYPES}
            onNodesChange={handleNodesChange}
            onNodeDragStop={handleNodeDragStop}
            onEdgesChange={handleEdgesChange}
            onBeforeDelete={handleBeforeDelete}
            onConnect={handleConnect}
            isValidConnection={isValidConnection}
            onPaneClick={() => setWiringRuleId(null)}
            deleteKeyCode={["Backspace", "Delete"]}
            fitView
            fitViewOptions={{ padding: 0.14, maxZoom: 1.05 }}
            minZoom={0.4}
            maxZoom={1.5}
            className="bypax-flow h-full w-full"
          >
            <Background
              variant={BackgroundVariant.Dots}
              gap={18}
              size={1.2}
              color="var(--border-strong)"
            />
            <Controls showInteractive={false} position="bottom-left" />
          </ReactFlow>
        </div>

        {/* Collapsible Right-Side Exit & Node Palette */}
        {paletteOpen && (
          <aside className="flex w-[280px] shrink-0 flex-col border-l border-[var(--border-hairline)] bg-[var(--bg-canvas)]">
            <div className="flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-3 py-2.5">
              <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">
                {dict.routing.canvasPaletteTitle}
              </span>
              <button
                type="button"
                onClick={() => setPaletteOpen(false)}
                aria-label={dict.nodes.cancel}
                className="ui-btn-ghost h-6 w-6 p-0"
              >
                <X className="h-3.5 w-3.5" strokeWidth={1.6} />
              </button>
            </div>

            <div className="space-y-2 border-b border-[var(--border-hairline)] p-2.5">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]"
                  strokeWidth={1.5}
                />
                <input
                  type="text"
                  value={paletteSearch}
                  onChange={(e) => setPaletteSearch(e.target.value)}
                  placeholder={dict.routing.canvasPaletteSearchPh}
                  className="ui-input h-7 w-full pr-2.5 pl-8 text-[11.5px]"
                />
              </div>

              <div className="flex flex-wrap gap-1">
                {paletteCategories.map((cat) => {
                  const active = paletteCategory === cat.key;
                  return (
                    <button
                      key={cat.key}
                      type="button"
                      onClick={() => setPaletteCategory(cat.key)}
                      className={`rounded-[7px] px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer ${
                        active
                          ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                          : "border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      {cat.label}
                    </button>
                  );
                })}
              </div>
              <p className="text-[11px] text-[var(--text-secondary)]">
                {dict.routing.canvasPaletteHint}
              </p>
            </div>

            <div className="min-h-0 flex-1 space-y-1 overflow-y-auto p-2">
              {filteredPaletteItems.length === 0 ? (
                <div className="py-8 text-center text-[12px] text-[var(--text-secondary)]">
                  {dict.nodes.noMatchTitle}
                </div>
              ) : (
                filteredPaletteItems.map((item) => {
                  const onCanvas = shownExitSet.has(item.targetValue);
                  return (
                    <div
                      key={item.targetValue}
                      draggable
                      onDragStart={(e) => {
                        e.dataTransfer.setData(DND_MIME, item.targetValue);
                        e.dataTransfer.effectAllowed = "copy";
                      }}
                      className="group flex items-center justify-between gap-2 rounded-[9px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2.5 py-2 text-[11.5px] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] cursor-grab active:cursor-grabbing"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          {item.kind === "group" ? (
                            <Layers
                              className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                              strokeWidth={1.6}
                            />
                          ) : item.kind === "chain" ? (
                            <Waypoints
                              className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                              strokeWidth={1.6}
                            />
                          ) : item.regionCode ? (
                            <RegionFlag code={item.regionCode} size="xs" />
                          ) : (
                            <Sparkles
                              className="h-3 w-3 shrink-0 text-[var(--text-secondary)]"
                              strokeWidth={1.6}
                            />
                          )}
                          <span
                            className="min-w-0 truncate font-medium text-[var(--text-primary)]"
                            title={parseFlagText(item.title, item.regionCode).cleanText}
                          >
                            {item.kind === "chain" || item.kind === "group" ? (
                              <NodeLabel remark={item.title} size="xs" />
                            ) : (
                              parseFlagText(item.title, item.regionCode).cleanText
                            )}
                          </span>
                        </div>
                        <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                          {item.protocolBadge && (
                            <span className="rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1">
                              {item.protocolBadge}
                            </span>
                          )}
                          {item.hopBadge && (
                            <span className="rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1 text-[var(--accent-focus)]">
                              {item.hopBadge}
                            </span>
                          )}
                          <span className="truncate">{item.subtitle}</span>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-1">
                        {item.latencyMs != null && (
                          <span
                            className="font-mono text-[10.5px] num-tabular"
                            style={{ color: delayColorVar(item.latencyMs) }}
                          >
                            {formatLatency(item.latencyMs)}
                          </span>
                        )}
                        <button
                          type="button"
                          title={dict.routing.canvasPaletteAddAndWire}
                          aria-label={dict.routing.canvasPaletteAddAndWire}
                          onClick={() => openBatchWireForExit(item.targetValue)}
                          className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)] hover:text-[var(--accent-focus)]"
                        >
                          <Link2 className="h-3.5 w-3.5" strokeWidth={1.6} />
                        </button>
                        {onCanvas ? (
                          <span
                            title={dict.routing.canvasPaletteAdded}
                            className="flex h-6 w-6 items-center justify-center rounded-[6px] bg-[var(--accent-soft)] text-[var(--accent-focus)]"
                          >
                            <Check className="h-3 w-3" strokeWidth={1.8} />
                          </span>
                        ) : (
                          <button
                            type="button"
                            title={dict.routing.canvasAddNodesBtn}
                            aria-label={dict.routing.canvasAddNodesBtn}
                            onClick={() => pinExitToCanvas(item.targetValue)}
                            className="ui-btn-secondary h-6 w-6 p-0"
                          >
                            <Plus className="h-3.5 w-3.5" strokeWidth={1.7} />
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </aside>
        )}
      </div>

      {/* Non-Overlapping Studio Footer Hint Bar */}
      <div className="flex h-7 shrink-0 items-center justify-between gap-2 border-t border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 text-[11px] text-[var(--text-secondary)] lg:px-5">
        <span
          className="truncate"
          style={wiringRuleId ? { color: "var(--accent-focus)", fontWeight: 500 } : undefined}
        >
          {wiringRuleId
            ? dict.routing.canvasClickExitHint
            : dict.routing.canvasDragHint}
        </span>
        <span className="shrink-0 font-mono num-tabular text-[var(--text-tertiary)]">
          {rules.filter((r) => r.enabled).length} / {rules.length}
        </span>
      </div>

      {/* Batch-Wire Rules Modal for Any Exit Card */}
      <DraggableDialog
        open={Boolean(batchWireTarget && activeBatchExit)}
        onClose={() => setBatchWireTarget(null)}
        title={dict.routing.canvasBatchWireTitle}
        subtitle={activeBatchExit?.title}
        closeLabel={dict.nodes.cancel}
        dragHandleLabel={dict.nodes.dragWindowHint}
        resetPositionLabel={dict.nodes.resetWindowPos}
        widthClass="w-[min(640px,calc(100vw-32px))]"
        heightClass="h-[min(84dvh,720px)]"
        bodyClassName="flex min-h-0 flex-1 flex-col gap-3 overflow-hidden p-4"
        footer={
          <>
            <span className="font-mono text-[11.5px] text-[var(--text-secondary)] num-tabular">
              {batchSelectedRuleIds.size} / {rules.length}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setBatchWireTarget(null)}
                className="ui-btn-secondary"
              >
                {dict.nodes.cancel}
              </button>
              <button
                type="button"
                disabled={batchChangedRules.length === 0}
                onClick={handleApplyBatchWire}
                className="ui-btn-primary"
              >
                <Check className="h-3.5 w-3.5" strokeWidth={1.7} />
                {dict.routing.canvasBatchWireApply.replace(
                  "{count}",
                  String(batchChangedRules.length),
                )}
              </button>
            </div>
          </>
        }
      >
        {activeBatchExit && (
          <>
            <div className="flex shrink-0 items-center justify-between gap-2 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-2">
              <div className="flex min-w-0 items-center gap-2">
                {activeBatchExit.regionCode ? (
                  <NodeLabel
                    remark={activeBatchExit.title}
                    region={activeBatchExit.regionCode}
                    size="sm"
                    className="font-semibold text-[var(--text-primary)]"
                  />
                ) : (
                  <span className="truncate font-semibold text-[var(--text-primary)]">
                    {activeBatchExit.title}
                  </span>
                )}
              </div>
              <div className="flex shrink-0 items-center gap-2">
                {activeBatchExit.latencyMs != null && (
                  <span
                    className="font-mono text-[11px] font-medium num-tabular"
                    style={{ color: delayColorVar(activeBatchExit.latencyMs) }}
                  >
                    {formatLatency(activeBatchExit.latencyMs)}
                  </span>
                )}
                {activeBatchExit.protocolBadge && (
                  <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                    {activeBatchExit.protocolBadge}
                  </span>
                )}
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <div className="relative flex-1">
                <Search
                  className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]"
                  strokeWidth={1.5}
                />
                <input
                  type="text"
                  value={batchSearch}
                  onChange={(e) => setBatchSearch(e.target.value)}
                  placeholder={dict.nodes.assignSearchPh}
                  className="ui-input h-8 w-full pr-7 pl-8 text-[12px]"
                />
                {batchSearch && (
                  <button
                    type="button"
                    onClick={() => setBatchSearch("")}
                    aria-label={dict.nodes.assignClearAll}
                    className="absolute top-1/2 right-1.5 flex h-5 w-5 -translate-y-1/2 items-center justify-center rounded-[5px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    <X className="h-3 w-3" strokeWidth={1.7} />
                  </button>
                )}
              </div>
              <button
                type="button"
                onClick={() =>
                  setBatchSelectedRuleIds(
                    new Set(
                      batchFilteredRules
                        .filter((r) => r.target !== "direct" && r.target !== "reject")
                        .map((r) => r.id),
                    ),
                  )
                }
                className="ui-btn-secondary h-8 px-2.5 text-[11.5px]"
              >
                {dict.nodes.assignSelectProxyRules}
              </button>
              <button
                type="button"
                onClick={() => setBatchSelectedRuleIds(new Set())}
                className="ui-btn-ghost h-8 px-2 text-[11.5px]"
              >
                {dict.nodes.assignClearAll}
              </button>
            </div>

            <div className="min-h-0 flex-1 divide-y divide-[var(--border-hairline)] overflow-y-auto overscroll-contain rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] [scrollbar-gutter:stable]">
              {batchFilteredRules.map((r) => {
                const checked = batchSelectedRuleIds.has(r.id);
                const title = presets[r.id] ?? (locale === "en" ? r.titleEn : r.title);
                const curRes = resolveTargetExit(
                  r.target,
                  nodes,
                  mainNodeId,
                  targetLabels,
                  chains,
                  outboundGroups,
                );
                const curLabel =
                  r.target === "main"
                    ? dict.routing.optMain
                    : r.target === "direct"
                      ? dict.routing.optDirect
                      : r.target === "reject"
                        ? dict.routing.optReject
                        : r.target.replace(/^node:/, "") === batchWireTarget
                          ? dict.nodes.assignCurrentThis
                          : curRes.label;
                return (
                  <label
                    key={r.id}
                    className={`flex items-center justify-between gap-2.5 px-3 py-2 text-[12px] transition-colors cursor-pointer ${
                      checked ? "bg-[var(--accent-soft)]" : "hover:bg-[var(--bg-hover)]"
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          setBatchSelectedRuleIds((prev) => {
                            const next = new Set(prev);
                            if (next.has(r.id)) next.delete(r.id);
                            else next.add(r.id);
                            return next;
                          })
                        }
                        className="h-3.5 w-3.5 shrink-0 accent-[var(--accent-primary)]"
                      />
                      <div className="min-w-0">
                        <div className="truncate font-medium text-[var(--text-primary)]">
                          {title}
                        </div>
                        <div className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                          {r.ruleSet ?? r.description}
                        </div>
                      </div>
                    </div>
                    <span
                      className="max-w-[140px] shrink-0 truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)]"
                      title={curLabel}
                    >
                      {curLabel}
                    </span>
                  </label>
                );
              })}
            </div>
          </>
        )}
      </DraggableDialog>
    </div>
  );
}

export function RoutingFlowCanvas(props: RoutingFlowCanvasProps) {
  return (
    <ReactFlowProvider>
      <RoutingFlowInner {...props} />
    </ReactFlowProvider>
  );
}
