import { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  Copy,
  Download,
  FolderOpen,
  Gauge,
  Globe,
  GripVertical,
  Layers,
  Link2,
  MoreHorizontal,
  Pencil,
  Plus,
  Search,
  SlidersHorizontal,
  Split,
  Trash2,
  Waypoints,
} from "lucide-react";
import { BrandLogo } from "../../components/BrandLogo";
import { DraggableDialog } from "../../components/DraggableDialog";
import { NodeLabel, RegionFlag } from "../../components/RegionFlag";
import { SignalBars } from "../../components/SignalBars";
import type { Dict } from "../../i18n";
import type {
  AppProxyRule,
  BatchAssignRoutingPayload,
  CoreInfo,
  ImportSummary,
  InboundPort,
  LatencyProgressEvent,
  NodeIR,
  NodeSubGroupMode,
  OutboundGroup,
  ProxyChain,
  SimpleRoutingRule,
  SubscriptionCommitResult,
  SubscriptionGroup,
  SubscriptionRefreshPreview,
  SubscriptionUndoInfo,
  SubscriptionUndoResult,
} from "../../types";
import {
  applyGroupOrder,
  buildNodeShareUri,
  groupEntriesByDimension,
  moveGroupByOffset,
  normalizeSubGroupMode,
  renameInGroupOrder,
  reorderGroupList,
  type NodeSubGroupSection,
} from "../../utils/nodeGrouping";
import {
  CHAINS_GROUP_ID,
  delayColorVar,
  filterAndSortNodesAndChains,
  formatLatency,
  middleTruncate,
  PROTO_BADGES,
  resolveTargetExit,
  SAMPLE_SHARE_URIS,
  summarizeChainHops,
  type NodeSortMode,
  type NodesListEntry,
} from "../../utils/nodes";
import { NodeParamForm } from "./NodeParamForm";
import { NodeRoutingAssignModal } from "./NodeRoutingAssignModal";
import { SubscriptionPreviewModal } from "./SubscriptionPreviewModal";
import { SubscriptionsDialog } from "./SubscriptionsDialog";

const SUBGROUP_PREFS_STORAGE_KEY = "bypax-node-subgroup-prefs-v1";
const GROUP_ORDER_STORAGE_KEY = "bypax-node-group-order-v1";
const SUB_AUTO_UPDATE_HOURS = [0, 6, 12, 24, 48, 168];

function readStoredGroupOrder(): string[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(GROUP_ORDER_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter((v): v is string => typeof v === "string" && v.length > 0);
    }
  } catch {
    // ignore storage errors
  }
  return [];
}

function writeStoredGroupOrder(order: string[]) {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(GROUP_ORDER_STORAGE_KEY, JSON.stringify(order));
  } catch {
    // ignore storage errors
  }
}

interface TabDragVisual {
  group: string;
  count: number;
  active: boolean;
  offsetX: number;
  offsetY: number;
  width: number;
  height: number;
  clientX: number;
  clientY: number;
}

interface StoredGroupPref {
  mode: NodeSubGroupMode;
  rule: string;
}

function readLocalGroupPrefs(): Record<string, StoredGroupPref> {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(SUBGROUP_PREFS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object") {
      return parsed as Record<string, StoredGroupPref>;
    }
  } catch {
    // ignore
  }
  return {};
}

function writeLocalGroupPrefs(prefs: Record<string, StoredGroupPref>) {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(SUBGROUP_PREFS_STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // ignore
  }
}

interface NodesViewProps {
  dict: Dict;
  coreInfo: CoreInfo;
  nodes: NodeIR[];
  chains: ProxyChain[];
  outboundGroups?: OutboundGroup[];
  subscriptions: SubscriptionGroup[];
  subscriptionUndos: SubscriptionUndoInfo[];
  rules: SimpleRoutingRule[];
  appRules: AppProxyRule[];
  extraPorts: InboundPort[];
  mainNodeId?: string | null;
  dnsRemoteDetour: string;
  testingLatency: boolean;
  testingChainId: string | null;
  testProgress: LatencyProgressEvent | null;
  testAvgMs?: number | null;
  downloadingCore: boolean;
  coreDownloadPercent?: number | null;
  onDownloadCore: () => Promise<void>;
  onImportCoreBinary: () => Promise<void>;
  onSelectMainNode: (id: string) => void;
  onSaveNode: (node: NodeIR) => Promise<NodeIR>;
  onDeleteNode: (id: string) => void;
  onDeleteChain: (id: string) => void;
  onEditChain: (id: string) => void;
  onTestChainDelay: (id: string) => void;
  onCopyText: (text: string) => void;
  onRunRealDelayTest: (nodeIds: string[], chainIds?: string[]) => void;
  onImportPayload: (payload: string, groupName: string) => Promise<ImportSummary>;
  onImportSubscription: (
    name: string,
    url: string,
    autoUpdateHours?: number,
    userAgent?: string,
  ) => Promise<void>;
  onPreviewSubscriptionRefresh: (id: string) => Promise<SubscriptionRefreshPreview>;
  onCommitSubscriptionRefresh: (
    id: string,
    previewToken: string,
  ) => Promise<SubscriptionCommitResult>;
  onCancelSubscriptionPreview: (previewToken: string) => Promise<void>;
  onUndoSubscriptionRefresh: (id: string) => Promise<SubscriptionUndoResult>;
  onResolveLegacySubscriptionOwnership: (id: string, claimUnowned: boolean) => Promise<number>;
  onUpdateSubscription: (
    sub: SubscriptionGroup,
    refreshNow?: boolean,
    silent?: boolean,
  ) => Promise<void>;
  onDeleteSubscription: (id: string, deleteNodes?: boolean) => Promise<void>;
  onBatchAssignRouting: (payload: BatchAssignRoutingPayload) => Promise<void>;
  onCheckExitIp?: (target: string, label?: string) => void;
}

type VirtualRowItem =
  | { kind: "section"; section: NodeSubGroupSection }
  | { kind: "entry"; entry: NodesListEntry };

function compactRuleTag(title: string): string {
  return title.replace(/\s*\((?:Geosite|GeoIP)\)\s*$/i, "").trim();
}

export function NodesView({
  dict,
  coreInfo,
  nodes,
  chains,
  outboundGroups = [],
  subscriptions,
  subscriptionUndos,
  rules,
  appRules,
  extraPorts,
  mainNodeId,
  dnsRemoteDetour,
  testingLatency,
  testingChainId,
  testProgress,
  testAvgMs,
  downloadingCore,
  coreDownloadPercent,
  onDownloadCore,
  onImportCoreBinary,
  onSelectMainNode,
  onSaveNode,
  onDeleteNode,
  onDeleteChain,
  onEditChain,
  onTestChainDelay,
  onCopyText,
  onRunRealDelayTest,
  onImportPayload,
  onImportSubscription,
  onPreviewSubscriptionRefresh,
  onCommitSubscriptionRefresh,
  onCancelSubscriptionPreview,
  onUndoSubscriptionRefresh,
  onResolveLegacySubscriptionOwnership,
  onUpdateSubscription,
  onDeleteSubscription,
  onBatchAssignRouting,
  onCheckExitIp,
}: NodesViewProps) {
  const [activeGroup, setActiveGroup] = useState<string>("ALL");
  const [query, setQuery] = useState<string>("");
  const [sortMode, setSortMode] = useState<NodeSortMode>("default");

  // Generalized sub-grouping state
  const [localGroupPrefs, setLocalGroupPrefs] = useState<Record<string, StoredGroupPref>>(
    readLocalGroupPrefs,
  );
  const [subGroupMode, setSubGroupMode] = useState<NodeSubGroupMode>("none");
  const [customGroupRule, setCustomGroupRule] = useState<string>("");
  const [collapsedSections, setCollapsedSections] = useState<Set<string>>(new Set());
  const customRuleSaveTimerRef = useRef<number | null>(null);

  // Import / Manual Add / Edit Node modal state
  const [showImport, setShowImport] = useState(false);
  const [importTab, setImportTab] = useState<"paste" | "manual" | "sub">("paste");
  const [editingNode, setEditingNode] = useState<NodeIR | null>(null);
  const [importGroup, setImportGroup] = useState("");
  const [importPayload, setImportPayload] = useState("");
  const [importFeedback, setImportFeedback] = useState<string | null>(null);
  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [subHours, setSubHours] = useState(24);
  const [subUa, setSubUa] = useState("");
  const [importing, setImporting] = useState(false);

  // Floating Subscriptions dialog + diff preview modal state
  const [showSubs, setShowSubs] = useState(false);
  const [refreshingSubId, setRefreshingSubId] = useState<string | null>(null);
  const [undoingSubId, setUndoingSubId] = useState<string | null>(null);
  const [failedSubIds, setFailedSubIds] = useState<Set<string>>(new Set());
  const [activePreview, setActivePreview] = useState<SubscriptionRefreshPreview | null>(null);
  const [committingPreview, setCommittingPreview] = useState(false);
  const [recalculatingPreview, setRecalculatingPreview] = useState(false);
  const [resolvingLegacy, setResolvingLegacy] = useState(false);
  const [stalePreviewError, setStalePreviewError] = useState<string | null>(null);
  const [commitPreviewError, setCommitPreviewError] = useState<string | null>(null);

  // Multi-select routing assignment modal state
  const [assignTarget, setAssignTarget] = useState<NodesListEntry | null>(null);

  const [hoveredTags, setHoveredTags] = useState<{
    tags: string[];
    x: number;
    y: number;
    placeBelow: boolean;
  } | null>(null);
  const [contextMenu, setContextMenu] = useState<{
    entry: NodesListEntry;
    x: number;
    y: number;
  } | null>(null);
  const contextMenuRef = useRef<HTMLDivElement | null>(null);

  const activeSub = useMemo(
    () => subscriptions.find((s) => s.name === activeGroup) ?? null,
    [activeGroup, subscriptions],
  );

  // Sync sub-group mode when switching group tabs or after subscription update
  useEffect(() => {
    if (customRuleSaveTimerRef.current !== null) {
      window.clearTimeout(customRuleSaveTimerRef.current);
      customRuleSaveTimerRef.current = null;
    }
    if (activeSub) {
      setSubGroupMode(normalizeSubGroupMode(activeSub.groupBy));
      setCustomGroupRule(activeSub.groupRule ?? "");
    } else {
      const saved = localGroupPrefs[activeGroup];
      setSubGroupMode(saved ? saved.mode : "none");
      setCustomGroupRule(saved ? saved.rule : "");
    }
    setCollapsedSections(new Set());
  }, [activeGroup, activeSub?.id, activeSub?.groupBy, activeSub?.groupRule]); // eslint-disable-line react-hooks/exhaustive-deps

  const persistSubGroupPref = (nextMode: NodeSubGroupMode, nextRule: string) => {
    if (activeSub) {
      void onUpdateSubscription(
        {
          ...activeSub,
          groupBy: nextMode === "none" ? null : nextMode,
          groupRule: nextMode === "custom" ? nextRule.trim() || null : null,
        },
        false,
        true,
      ).catch(() => {});
    } else {
      setLocalGroupPrefs((prev) => {
        const next = {
          ...prev,
          [activeGroup]: { mode: nextMode, rule: nextRule },
        };
        writeLocalGroupPrefs(next);
        return next;
      });
    }
  };

  const handleChangeSubGroupMode = (nextMode: NodeSubGroupMode) => {
    if (customRuleSaveTimerRef.current !== null) {
      window.clearTimeout(customRuleSaveTimerRef.current);
      customRuleSaveTimerRef.current = null;
    }
    setSubGroupMode(nextMode);
    setCollapsedSections(new Set());
    persistSubGroupPref(nextMode, customGroupRule);
  };

  const handleChangeCustomGroupRule = (nextRule: string) => {
    setCustomGroupRule(nextRule);
    if (customRuleSaveTimerRef.current !== null) {
      window.clearTimeout(customRuleSaveTimerRef.current);
    }
    customRuleSaveTimerRef.current = window.setTimeout(() => {
      persistSubGroupPref("custom", nextRule);
    }, 450);
  };

  useEffect(() => {
    return () => {
      if (customRuleSaveTimerRef.current !== null) {
        window.clearTimeout(customRuleSaveTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setContextMenu(null);
      }
    };
    const onPointer = (e: MouseEvent) => {
      if (
        contextMenu &&
        contextMenuRef.current &&
        !contextMenuRef.current.contains(e.target as Node)
      ) {
        setContextMenu(null);
      }
    };
    const onWindowBlurOrResize = () => setContextMenu(null);
    window.addEventListener("keydown", onKey);
    window.addEventListener("mousedown", onPointer);
    window.addEventListener("resize", onWindowBlurOrResize);
    window.addEventListener("blur", onWindowBlurOrResize);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("mousedown", onPointer);
      window.removeEventListener("resize", onWindowBlurOrResize);
      window.removeEventListener("blur", onWindowBlurOrResize);
    };
  }, [contextMenu]);

  const openEntryContextMenuAt = (clientX: number, clientY: number, entry: NodesListEntry) => {
    const menuWidth = 236;
    const menuHeight = entry.kind === "chain" ? 304 : 332;
    const pad = 10;
    const x = Math.max(pad, Math.min(clientX, window.innerWidth - menuWidth - pad));
    const y = Math.max(pad, Math.min(clientY, window.innerHeight - menuHeight - pad));
    setHoveredTags(null);
    setContextMenu({ entry, x, y });
  };

  const openEntryContextMenu = (e: React.MouseEvent, entry: NodesListEntry) => {
    e.preventDefault();
    e.stopPropagation();
    openEntryContextMenuAt(e.clientX, e.clientY, entry);
  };

  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  const nodeGroupNames = useMemo(
    () => Array.from(new Set(nodes.map((n) => n.group))),
    [nodes],
  );

  // Persisted drag-to-reorder state for subscription/group tabs on the Nodes bar
  const [groupOrder, setGroupOrder] = useState<string[]>(readStoredGroupOrder);
  const [activeTabDrag, setActiveTabDrag] = useState<TabDragVisual | null>(null);
  const groupTabRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const didTabDragRef = useRef(false);
  const tabDragCleanupRef = useRef<(() => void) | null>(null);

  const orderedNodeGroupNames = useMemo(
    () => applyGroupOrder(nodeGroupNames, groupOrder),
    [nodeGroupNames, groupOrder],
  );
  const orderedNodeGroupNamesRef = useRef<string[]>(orderedNodeGroupNames);
  orderedNodeGroupNamesRef.current = orderedNodeGroupNames;

  const groups = useMemo(() => {
    return chains.length > 0
      ? ["ALL", CHAINS_GROUP_ID, ...orderedNodeGroupNames]
      : ["ALL", ...orderedNodeGroupNames];
  }, [orderedNodeGroupNames, chains.length]);

  useEffect(() => {
    return () => {
      tabDragCleanupRef.current?.();
      tabDragCleanupRef.current = null;
    };
  }, []);

  const handleGroupTabPointerDown = (
    e: React.PointerEvent<HTMLButtonElement>,
    groupName: string,
    count: number,
    isActive: boolean,
  ) => {
    if (e.button !== 0 || orderedNodeGroupNamesRef.current.length < 2) return;
    tabDragCleanupRef.current?.();

    const btn = e.currentTarget;
    const rect = btn.getBoundingClientRect();
    const pointerId = e.pointerId;
    const startX = e.clientX;
    const startY = e.clientY;
    const offsetX = e.clientX - rect.left;
    const offsetY = e.clientY - rect.top;
    const initialOrder = orderedNodeGroupNamesRef.current.slice();
    let dragging = false;

    const prevUserSelect = document.body.style.userSelect;
    const prevCursor = document.body.style.cursor;

    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      window.removeEventListener("keydown", onKeyDown);
      if (dragging) {
        document.body.style.userSelect = prevUserSelect;
        document.body.style.cursor = prevCursor;
      }
      setActiveTabDrag(null);
      tabDragCleanupRef.current = null;
    };

    const computeTargetIndex = (clientX: number, clientY: number): number => {
      const curOrder = orderedNodeGroupNamesRef.current;
      const curIdx = curOrder.indexOf(groupName);
      if (curIdx < 0) return curIdx;

      const measured: Array<{ idx: number; name: string; rect: DOMRect }> = [];
      for (let i = 0; i < curOrder.length; i += 1) {
        const name = curOrder[i];
        const el = groupTabRefs.current.get(name);
        if (!el) continue;
        measured.push({ idx: i, name, rect: el.getBoundingClientRect() });
      }
      if (measured.length < 2) return curIdx;

      // Pick tabs on the visual row matching clientY (handles wrapped multi-row tab bars).
      let rowItems = measured.filter(
        (m) => clientY >= m.rect.top - 8 && clientY <= m.rect.bottom + 8,
      );
      if (rowItems.length === 0) {
        let bestDist = Infinity;
        let bestCenterY = measured[0].rect.top + measured[0].rect.height / 2;
        for (const m of measured) {
          const cy = m.rect.top + m.rect.height / 2;
          const dist = Math.abs(clientY - cy);
          if (dist < bestDist) {
            bestDist = dist;
            bestCenterY = cy;
          }
        }
        rowItems = measured.filter(
          (m) => Math.abs(m.rect.top + m.rect.height / 2 - bestCenterY) <= m.rect.height * 0.65,
        );
      }
      if (rowItems.length === 0) return curIdx;

      const sameRow = rowItems.some((m) => m.idx === curIdx);
      if (sameRow) {
        let rightHit = -1;
        for (const m of rowItems) {
          if (m.idx > curIdx && clientX > m.rect.left + m.rect.width * 0.5) {
            rightHit = m.idx;
          }
        }
        if (rightHit >= 0) return rightHit;

        for (const m of rowItems) {
          if (m.idx < curIdx && clientX < m.rect.left + m.rect.width * 0.5) {
            return m.idx;
          }
        }
        return curIdx;
      }

      // Cross-row drop: find insertion slot on the target row
      for (const m of rowItems) {
        if (clientX < m.rect.left + m.rect.width * 0.5) {
          return curIdx < m.idx ? m.idx - 1 : m.idx;
        }
      }
      const lastIdx = rowItems[rowItems.length - 1].idx;
      return curIdx < lastIdx ? lastIdx : lastIdx + 1;
    };

    const onMove = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      if (!dragging) {
        if (Math.hypot(ev.clientX - startX, ev.clientY - startY) < 5) return;
        dragging = true;
        didTabDragRef.current = true;
        document.body.style.userSelect = "none";
        document.body.style.cursor = "grabbing";
      }
      ev.preventDefault();
      setActiveTabDrag({
        group: groupName,
        count,
        active: isActive,
        offsetX,
        offsetY,
        width: rect.width,
        height: rect.height,
        clientX: ev.clientX,
        clientY: ev.clientY,
      });

      const curOrder = orderedNodeGroupNamesRef.current;
      const curIdx = curOrder.indexOf(groupName);
      const targetIdx = computeTargetIndex(ev.clientX, ev.clientY);
      if (targetIdx !== curIdx && targetIdx >= 0) {
        const next = reorderGroupList(curOrder, groupName, targetIdx);
        if (next !== curOrder) {
          orderedNodeGroupNamesRef.current = next;
          setGroupOrder(next);
          writeStoredGroupOrder(next);
        }
      }
    };

    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && dragging) {
        ev.preventDefault();
        orderedNodeGroupNamesRef.current = initialOrder;
        setGroupOrder(initialOrder);
        writeStoredGroupOrder(initialOrder);
        cleanup();
        window.setTimeout(() => {
          didTabDragRef.current = false;
        }, 0);
      }
    };

    const onUp = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      const wasDragging = dragging;
      cleanup();
      if (wasDragging) {
        writeStoredGroupOrder(orderedNodeGroupNamesRef.current);
        window.setTimeout(() => {
          didTabDragRef.current = false;
        }, 0);
      }
    };

    tabDragCleanupRef.current = cleanup;
    window.addEventListener("pointermove", onMove, { passive: false });
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
    window.addEventListener("keydown", onKeyDown);
  };

  const handleGroupTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, groupName: string) => {
    if (!e.altKey || (e.key !== "ArrowLeft" && e.key !== "ArrowRight")) return;
    if (orderedNodeGroupNames.length < 2) return;
    e.preventDefault();
    const delta: -1 | 1 = e.key === "ArrowLeft" ? -1 : 1;
    const next = moveGroupByOffset(orderedNodeGroupNames, groupName, delta);
    if (next !== orderedNodeGroupNames) {
      orderedNodeGroupNamesRef.current = next;
      setGroupOrder(next);
      writeStoredGroupOrder(next);
    }
  };

  const handleUpdateSubscriptionWithOrder = async (
    sub: SubscriptionGroup,
    refreshNow?: boolean,
  ) => {
    const prev = subscriptions.find((s) => s.id === sub.id);
    await onUpdateSubscription(sub, refreshNow, false);
    if (prev && prev.name !== sub.name) {
      setGroupOrder((cur) => {
        const next = renameInGroupOrder(cur, prev.name, sub.name);
        writeStoredGroupOrder(next);
        return next;
      });
      if (activeGroup === prev.name) {
        setActiveGroup(sub.name);
      }
    }
  };

  useEffect(() => {
    if (activeGroup !== "ALL" && !groups.includes(activeGroup)) {
      setActiveGroup("ALL");
    }
  }, [activeGroup, groups]);

  const visibleEntries = useMemo(
    () => filterAndSortNodesAndChains(nodes, chains, activeGroup, query, sortMode),
    [nodes, chains, activeGroup, query, sortMode],
  );

  const regionNames = dict.routing.regions as Record<string, string>;
  const groupingResult = useMemo(
    () =>
      groupEntriesByDimension(visibleEntries, subGroupMode, customGroupRule, {
        regionNames,
        otherLabel: dict.nodes.groupOther,
        chainsLabel: dict.nodes.groupChains,
      }),
    [visibleEntries, subGroupMode, customGroupRule, regionNames, dict.nodes.groupOther, dict.nodes.groupChains],
  );

  const isGrouped = subGroupMode !== "none" && groupingResult.sections.length > 0;

  const flatRows = useMemo<VirtualRowItem[]>(() => {
    if (!isGrouped) {
      return visibleEntries.map((entry) => ({ kind: "entry", entry }));
    }
    const out: VirtualRowItem[] = [];
    for (const sec of groupingResult.sections) {
      out.push({ kind: "section", section: sec });
      if (!collapsedSections.has(sec.key)) {
        for (const entry of sec.entries) {
          out.push({ kind: "entry", entry });
        }
      }
    }
    return out;
  }, [collapsedSections, groupingResult.sections, isGrouped, visibleEntries]);

  const visibleNodeIds = useMemo(
    () =>
      visibleEntries
        .filter((e): e is { kind: "node"; node: NodeIR } => e.kind === "node")
        .map((e) => e.node.id),
    [visibleEntries],
  );

  const visibleChainIds = useMemo(
    () =>
      visibleEntries
        .filter((e): e is { kind: "chain"; chain: ProxyChain } => e.kind === "chain")
        .map((e) => e.chain.id),
    [visibleEntries],
  );

  const ruleUsageMap = useMemo(() => {
    const map = new Map<string, string[]>();
    const pushTag = (key: string, label: string) => {
      const arr = map.get(key) ?? [];
      if (!arr.includes(label)) {
        arr.push(label);
        map.set(key, arr);
      }
    };
    const labels = {
      direct: dict.routing.optDirect,
      reject: dict.routing.optReject,
      noNode: dict.nav.noNodeSelected,
    };
    const presets = dict.routing.presetTitles as Record<string, string>;
    for (const r of rules) {
      if (!r.enabled || r.target === "direct" || r.target === "reject" || r.target === "main") {
        continue;
      }
      const res = resolveTargetExit(r.target, nodes, mainNodeId, labels, chains, outboundGroups);
      const title = presets[r.id] ?? r.title;
      if (res.kind === "chain" && res.chain) {
        pushTag(`chain:${res.chain.id}`, title);
      } else if (res.kind === "group") {
        // OutboundGroup rules belong to the machine group rather than any single fallback node.
      } else if (res.node) {
        pushTag(res.node.id, title);
      }
    }
    for (const a of appRules) {
      if (!a.enabled) continue;
      if (a.target.startsWith("chain:")) {
        pushTag(a.target, `${dict.nodes.appRefPrefix}: ${a.name}`);
      } else if (a.target.startsWith("node:")) {
        pushTag(a.target.slice("node:".length), `${dict.nodes.appRefPrefix}: ${a.name}`);
      } else if (nodeById.has(a.target)) {
        pushTag(a.target, `${dict.nodes.appRefPrefix}: ${a.name}`);
      }
    }
    for (const p of extraPorts) {
      if (!p.enabled) continue;
      if (p.target.startsWith("chain:")) {
        pushTag(p.target, `${dict.nodes.portRefPrefix}: :${p.port}`);
      } else {
        const clean = p.target.replace(/^node:/, "");
        if (nodeById.has(clean)) {
          pushTag(clean, `${dict.nodes.portRefPrefix}: :${p.port}`);
        }
      }
    }
    for (const c of chains) {
      const refLabel = `${dict.nodes.chainRefPrefix}: ${c.name}`;
      for (const hopId of c.hops) {
        pushTag(hopId, refLabel);
      }
    }
    return map;
  }, [rules, appRules, extraPorts, nodes, chains, outboundGroups, mainNodeId, nodeById, dict]);

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const virtualizer = useVirtualizer({
    count: flatRows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: (index) => (flatRows[index]?.kind === "section" ? 36 : 44),
    overscan: 12,
  });

  useEffect(() => {
    virtualizer.measure();
  }, [flatRows, virtualizer]);

  const cycleSort = () => {
    setSortMode((prev) =>
      prev === "default" ? "delay" : prev === "delay" ? "name" : "default",
    );
  };

  const sortLabel =
    sortMode === "delay"
      ? dict.nodes.sortDelay
      : sortMode === "name"
        ? dict.nodes.sortName
        : dict.nodes.sortDefault;

  const openImportModal = (tab: "paste" | "manual" | "sub" = "paste") => {
    setEditingNode(null);
    setImportTab(tab);
    setImportFeedback(null);
    setShowImport(true);
  };

  const openEditNodeModal = (node: NodeIR) => {
    setEditingNode(node);
    setImportTab("manual");
    setImportFeedback(null);
    setShowImport(true);
  };

  const handleConfirmImport = async () => {
    setImportFeedback(null);
    setImporting(true);
    try {
      if (importTab === "paste") {
        if (!importPayload.trim()) {
          setImportFeedback(dict.nodes.importZeroError);
          return;
        }
        const summary = await onImportPayload(
          importPayload,
          importGroup.trim() || dict.nodes.groupNamePlaceholder,
        );
        if (summary.nodes.length === 0) {
          const detail = summary.warnings?.[0];
          setImportFeedback(
            detail ? `${dict.nodes.importZeroError} (${detail})` : dict.nodes.importZeroError,
          );
          return;
        }
        setImportPayload("");
        setImportGroup("");
        setShowImport(false);
      } else if (importTab === "sub") {
        const cleanUrl = subUrl.trim();
        if (!/^https?:\/\//i.test(cleanUrl)) {
          setImportFeedback(dict.nodes.subErrUrl);
          return;
        }
        await onImportSubscription(
          subName.trim() || dict.nodes.subNamePlaceholder,
          cleanUrl,
          subHours,
          subUa.trim() || undefined,
        );
        setSubName("");
        setSubUrl("");
        setSubHours(24);
        setSubUa("");
        setShowImport(false);
      }
    } catch (err) {
      setImportFeedback(String(err));
    } finally {
      setImporting(false);
    }
  };

  const handleSaveManualNode = async (node: NodeIR) => {
    setImporting(true);
    try {
      await onSaveNode(node);
      setEditingNode(null);
      setShowImport(false);
    } finally {
      setImporting(false);
    }
  };

  const handleSubRefresh = async (id: string) => {
    setRefreshingSubId(id);
    setStalePreviewError(null);
    setCommitPreviewError(null);
    try {
      const preview = await onPreviewSubscriptionRefresh(id);
      setActivePreview(preview);
      setFailedSubIds((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    } catch {
      setFailedSubIds((prev) => new Set(prev).add(id));
    } finally {
      setRefreshingSubId(null);
    }
  };

  const handleClosePreview = () => {
    const token = activePreview?.previewToken;
    setActivePreview(null);
    setStalePreviewError(null);
    setCommitPreviewError(null);
    if (token) {
      void onCancelSubscriptionPreview(token);
    }
  };

  const handleConfirmPreview = async () => {
    if (!activePreview) return;
    setCommittingPreview(true);
    setStalePreviewError(null);
    setCommitPreviewError(null);
    try {
      await onCommitSubscriptionRefresh(activePreview.subscriptionId, activePreview.previewToken);
      setActivePreview(null);
    } catch (err) {
      const msg = String(err);
      if (msg.includes("STALE_PREVIEW")) {
        setStalePreviewError(msg.replace(/^Error:\s*/i, "").replace(/^STALE_PREVIEW:\s*/i, ""));
      } else {
        setCommitPreviewError(msg);
      }
    } finally {
      setCommittingPreview(false);
    }
  };

  const handleRecalculatePreview = async () => {
    if (!activePreview) return;
    const subId = activePreview.subscriptionId;
    const oldToken = activePreview.previewToken;
    setRecalculatingPreview(true);
    setStalePreviewError(null);
    setCommitPreviewError(null);
    try {
      await onCancelSubscriptionPreview(oldToken);
      const next = await onPreviewSubscriptionRefresh(subId);
      setActivePreview(next);
    } catch (err) {
      setCommitPreviewError(String(err));
    } finally {
      setRecalculatingPreview(false);
    }
  };

  const handleResolveLegacyInPreview = async (claimUnowned: boolean) => {
    if (!activePreview) return;
    const subId = activePreview.subscriptionId;
    setResolvingLegacy(true);
    setStalePreviewError(null);
    setCommitPreviewError(null);
    try {
      await onResolveLegacySubscriptionOwnership(subId, claimUnowned);
      const next = await onPreviewSubscriptionRefresh(subId);
      setActivePreview(next);
    } catch (err) {
      setCommitPreviewError(String(err));
    } finally {
      setResolvingLegacy(false);
    }
  };

  const handleSubUndo = async (id: string) => {
    setUndoingSubId(id);
    try {
      await onUndoSubscriptionRefresh(id);
    } finally {
      setUndoingSubId(null);
    }
  };

  const toggleSectionCollapsed = (key: string) => {
    setCollapsedSections((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const allSectionsCollapsed =
    isGrouped &&
    groupingResult.sections.length > 0 &&
    groupingResult.sections.every((s) => collapsedSections.has(s.key));

  const toggleExpandCollapseAll = () => {
    if (allSectionsCollapsed) {
      setCollapsedSections(new Set());
    } else {
      setCollapsedSections(new Set(groupingResult.sections.map((s) => s.key)));
    }
  };

  const progressTotal = testProgress?.total ?? visibleNodeIds.length;
  const progressDone = testProgress?.completed ?? 0;
  const progressPct =
    progressTotal > 0 ? Math.min(100, Math.round((progressDone / progressTotal) * 100)) : 0;
  const isStartingPhase = testingLatency && testProgress?.phase === "starting";
  const modeTag =
    testProgress?.stripHandshake === false
      ? dict.nodes.testingColdTag
      : dict.nodes.testingUnifiedTag;
  const latestNode = useMemo(() => {
    const id = testProgress?.latest?.nodeId;
    if (!id) return null;
    return nodes.find((n) => n.id === id) ?? null;
  }, [testProgress?.latest?.nodeId, nodes]);
  const latestDelayMs = testProgress?.latest?.delayMs ?? null;
  const isAnyTesting = testingLatency || testingChainId !== null;
  const hasAnyItems = nodes.length > 0 || chains.length > 0;

  return (
    <section className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Unified Single-Row 40px Page Header */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-4 py-2.5 lg:px-5">
        <h1 className="text-[18px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
          {dict.nodes.title}
        </h1>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            disabled={isAnyTesting || visibleEntries.length === 0}
            onClick={() => onRunRealDelayTest(visibleNodeIds, visibleChainIds)}
            className={!hasAnyItems ? "ui-btn-secondary h-8" : "ui-btn-primary h-8"}
          >
            <Gauge
              className={`h-3.5 w-3.5 ${!hasAnyItems ? "text-[var(--text-secondary)]" : ""}`}
              strokeWidth={1.5}
            />
            {dict.nodes.realDelay}
          </button>

          {onCheckExitIp && (
            <button
              type="button"
              onClick={() => onCheckExitIp("active")}
              className="ui-btn-secondary h-8"
              title={dict.exitIp.btnCheckMain}
            >
              <Globe className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
              <span>{dict.exitIp.btnCheck}</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => setShowSubs(true)}
            className="ui-btn-secondary h-8"
          >
            <Link2 className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
            <span>{dict.nodes.subsBtn}</span>
            {subscriptions.length > 0 && (
              <span className="font-mono text-[11.5px] text-[var(--text-secondary)] num-tabular">
                {subscriptions.length}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => openImportModal("manual")}
            className="ui-btn-secondary h-8"
          >
            <SlidersHorizontal
              className="h-3.5 w-3.5 text-[var(--text-secondary)]"
              strokeWidth={1.5}
            />
            <span className="hidden sm:inline">{dict.nodes.manualAddQuick}</span>
          </button>

          <button
            type="button"
            onClick={() => openImportModal("paste")}
            className={!hasAnyItems ? "ui-btn-primary h-8" : "ui-btn-secondary h-8"}
          >
            <Plus
              className={`h-3.5 w-3.5 ${!hasAnyItems ? "" : "text-[var(--text-secondary)]"}`}
              strokeWidth={1.5}
            />
            {dict.nodes.importBtn}
          </button>
        </div>
      </div>

      {/* Group Tabs + Search + Generalized Sub-Grouping + Sort Bar */}
      {hasAnyItems && (
        <div className="shrink-0 space-y-2 border-b border-[var(--border-hairline)] px-4 py-2 lg:px-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-1.5" role="tablist">
              {groups.map((g) => {
                const active = activeGroup === g;
                const isChainsGroup = g === CHAINS_GROUP_ID;
                const isReorderable =
                  g !== "ALL" && !isChainsGroup && orderedNodeGroupNames.length > 1;
                const isDraggingThis = activeTabDrag?.group === g;
                const count =
                  g === "ALL"
                    ? nodes.length + chains.length
                    : isChainsGroup
                      ? chains.length
                      : nodes.filter((n) => n.group === g).length;
                const label =
                  g === "ALL"
                    ? dict.nodes.groupAll
                    : isChainsGroup
                      ? dict.nodes.groupChains
                      : g;
                return (
                  <button
                    key={g}
                    ref={(el) => {
                      if (g === "ALL" || isChainsGroup) return;
                      if (el) groupTabRefs.current.set(g, el);
                      else groupTabRefs.current.delete(g);
                    }}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    data-group-tab={g}
                    title={isReorderable ? dict.nodes.dragGroupTabHint : undefined}
                    onPointerDown={
                      isReorderable
                        ? (e) => handleGroupTabPointerDown(e, g, count, active)
                        : undefined
                    }
                    onKeyDown={
                      isReorderable ? (e) => handleGroupTabKeyDown(e, g) : undefined
                    }
                    onClick={() => {
                      if (didTabDragRef.current) return;
                      setActiveGroup(g);
                    }}
                    className={`group inline-flex select-none items-center gap-1.5 rounded-[9px] px-2.5 py-1 text-[12px] font-medium transition-colors ${
                      isDraggingThis
                        ? "border border-dashed border-[var(--accent-focus)] bg-[var(--bg-subtle)] text-transparent opacity-55 cursor-grabbing"
                        : active
                          ? `bg-[var(--accent-primary)] text-[var(--accent-primary-fg)] ${isReorderable ? "cursor-grab active:cursor-grabbing" : "cursor-pointer"}`
                          : `border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] ${isReorderable ? "cursor-grab active:cursor-grabbing" : "cursor-pointer"}`
                    }`}
                  >
                    {isReorderable && (
                      <GripVertical
                        className={`-ml-1 h-3 w-3 shrink-0 transition-opacity ${
                          isDraggingThis
                            ? "opacity-0"
                            : active
                              ? "opacity-45 group-hover:opacity-85"
                              : "opacity-35 group-hover:opacity-75"
                        }`}
                        strokeWidth={1.6}
                      />
                    )}
                    {isChainsGroup && (
                      <Waypoints
                        className="h-3 w-3 shrink-0"
                        style={{ color: active ? "currentColor" : "var(--accent-focus)" }}
                        strokeWidth={1.6}
                      />
                    )}
                    <span>{label}</span>
                    <span className="font-mono text-[11.5px] opacity-75 num-tabular">
                      {count}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]"
                  strokeWidth={1.5}
                />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={dict.nodes.searchPlaceholder}
                  className="ui-input h-8 w-40 pr-3 pl-8 text-[12px] xl:w-52"
                />
              </div>

              {/* Generalized Intra-Subscription / Group Dimension Selector */}
              <div className="inline-flex h-8 items-center gap-1 rounded-[8px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 text-[11.5px]">
                <Layers className="h-3 w-3 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.6} />
                <select
                  aria-label={dict.nodes.groupByLabel}
                  value={subGroupMode}
                  onChange={(e) =>
                    handleChangeSubGroupMode(e.target.value as NodeSubGroupMode)
                  }
                  className="bg-transparent text-[11.5px] font-medium text-[var(--text-primary)] outline-none cursor-pointer"
                >
                  <option value="none">{dict.nodes.groupByNone}</option>
                  <option value="machine">{dict.nodes.groupByMachine}</option>
                  <option value="server">{dict.nodes.groupByServer}</option>
                  <option value="region">{dict.nodes.groupByRegion}</option>
                  <option value="protocol">{dict.nodes.groupByProtocol}</option>
                  <option value="custom">{dict.nodes.groupByCustom}</option>
                </select>
              </div>

              {isGrouped && (
                <button
                  type="button"
                  onClick={toggleExpandCollapseAll}
                  title={
                    allSectionsCollapsed
                      ? dict.nodes.groupExpandAll
                      : dict.nodes.groupCollapseAll
                  }
                  aria-label={
                    allSectionsCollapsed
                      ? dict.nodes.groupExpandAll
                      : dict.nodes.groupCollapseAll
                  }
                  className="ui-btn-secondary h-8 w-8 p-0"
                >
                  {allSectionsCollapsed ? (
                    <ChevronsUpDown className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                  ) : (
                    <ChevronsDownUp className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                  )}
                </button>
              )}

              <button
                type="button"
                onClick={cycleSort}
                className="ui-btn-secondary h-8 shrink-0 px-2.5 font-mono text-[11.5px] text-[var(--text-secondary)]"
              >
                <ArrowUpDown className="h-3 w-3 text-[var(--text-secondary)]" strokeWidth={1.5} />
                {sortLabel}
              </button>
            </div>
          </div>

          {/* Inline Custom Grouping Rule Input when Custom Mode Active */}
          {subGroupMode === "custom" && (
            <div className="flex flex-wrap items-center gap-2 rounded-[9px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-1.5 text-[11.5px]">
              <span className="shrink-0 font-medium text-[var(--text-secondary)]">
                {dict.nodes.groupRuleHint}:
              </span>
              <input
                type="text"
                value={customGroupRule}
                onChange={(e) => handleChangeCustomGroupRule(e.target.value)}
                placeholder={dict.nodes.groupRulePh}
                aria-invalid={Boolean(groupingResult.ruleError)}
                className="ui-input h-7 min-w-[220px] flex-1 px-2.5 font-mono text-[11.5px]"
              />
              {groupingResult.ruleError && (
                <span
                  className="inline-flex items-center gap-1 text-[11px]"
                  style={{ color: "var(--danger-text)" }}
                >
                  <AlertCircle className="h-3 w-3 shrink-0" strokeWidth={1.6} />
                  <span>{groupingResult.ruleError}</span>
                </span>
              )}
            </div>
          )}
        </div>
      )}

      {/* Offline-First Core Setup Banner */}
      {!coreInfo.installed && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2 text-[12px] lg:px-5">
          <span className="text-[var(--text-secondary)]">{dict.nodes.coreBannerText}</span>
          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={() => void onImportCoreBinary()}
              className="ui-btn-primary h-7 text-[11.5px]"
            >
              <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.5} />
              {dict.nodes.coreBannerImportBtn}
            </button>
            <button
              type="button"
              disabled={downloadingCore}
              onClick={() => void onDownloadCore()}
              className="ui-btn-secondary h-7 text-[11.5px]"
            >
              <Download className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
              {downloadingCore
                ? coreDownloadPercent != null
                  ? `${dict.nodes.coreBannerDownloading} ${coreDownloadPercent}%`
                  : dict.nodes.coreBannerDownloading
                : dict.nodes.coreBannerBtn}
            </button>
          </div>
        </div>
      )}

      {/* Precision Telemetry Progress HUD */}
      {testingLatency && (
        <div className="telemetry-panel shrink-0 space-y-2 border-b border-[var(--border-hairline)] px-4 py-3 text-[12px] lg:px-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <span
                className="h-2 w-2 shrink-0 rounded-full animate-pulse"
                style={{ backgroundColor: "var(--success-dot)" }}
              />
              <span className="font-medium text-[var(--text-primary)]">
                {isStartingPhase ? dict.nodes.testingStarting : dict.nodes.testingReal}
              </span>
              <span className="rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11.5px] font-semibold tracking-wider text-[var(--text-primary)]">
                {modeTag}
              </span>
            </div>
            <div className="flex items-center gap-3 font-mono text-[11px] num-tabular">
              <span style={{ color: "var(--success-text)" }}>
                {dict.nodes.testingPassed} {testProgress?.passed ?? 0}
              </span>
              <span className="text-[var(--text-secondary)]">
                {dict.nodes.testingFailed} {testProgress?.failed ?? 0}
              </span>
              {testAvgMs != null && (
                <span className="text-[var(--text-secondary)]">
                  {dict.nodes.testingAvg} {testAvgMs} ms
                </span>
              )}
              <span className="font-semibold text-[var(--text-primary)]">
                {isStartingPhase ? "--%" : `${progressPct}%`}
              </span>
            </div>
          </div>

          <div className="telemetry-track">
            {isStartingPhase ? (
              <div className="telemetry-radar" />
            ) : (
              <div className="telemetry-fill" style={{ width: `${Math.max(3, progressPct)}%` }}>
                {progressPct > 0 && progressPct < 100 && <span className="telemetry-tip" />}
              </div>
            )}
            <div className="telemetry-ticks" />
          </div>

          <div className="flex items-center justify-between gap-3 font-mono text-[11px] num-tabular">
            <div className="flex min-w-0 items-center gap-2 text-[var(--text-secondary)]">
              {latestNode ? (
                <>
                  <NodeLabel
                    remark={latestNode.remark}
                    region={latestNode.region}
                    size="xs"
                    className="text-[var(--text-primary)]"
                  />
                  <span
                    className="shrink-0 font-medium"
                    style={{
                      color:
                        latestDelayMs != null && latestDelayMs > 0
                          ? delayColorVar(latestDelayMs)
                          : "var(--danger-text)",
                    }}
                  >
                    {latestDelayMs != null && latestDelayMs > 0
                      ? `${latestDelayMs} ms`
                      : "-1ms"}
                  </span>
                </>
              ) : (
                <span className="text-[var(--text-secondary)]">
                  {isStartingPhase ? dict.nodes.testingStarting : `${progressDone} / ${progressTotal}`}
                </span>
              )}
            </div>
            <span className="shrink-0 text-[var(--text-secondary)]">
              {progressDone} / {progressTotal}
            </span>
          </div>
        </div>
      )}

      {/* Empty State OR @container Virtualized Table (Flat or Grouped) */}
      {visibleEntries.length === 0 ? (
        hasAnyItems ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-2.5 p-8 text-center">
            <div className="flex h-11 w-11 items-center justify-center rounded-[14px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
              <Search className="h-5 w-5" strokeWidth={1.5} />
            </div>
            <div className="text-[14px] font-semibold text-[var(--text-primary)]">
              {dict.nodes.noMatchTitle}
            </div>
            {query.trim() && (
              <button
                type="button"
                onClick={() => setQuery("")}
                className="ui-btn-secondary mt-1 h-8 px-3 text-[12px]"
              >
                {dict.nodes.clearSearch}
              </button>
            )}
          </div>
        ) : (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
            <BrandLogo variant="color" className="h-14 w-14" />
            <div className="text-[15px] font-semibold text-[var(--text-primary)]">
              {dict.nodes.emptyTitle}
            </div>
            <p className="max-w-md text-[12.5px] text-[var(--text-secondary)]">
              {dict.nodes.emptyDesc}
            </p>
            <div className="mt-2 flex flex-wrap items-center justify-center gap-2">
              <button
                type="button"
                onClick={() => openImportModal("paste")}
                className="ui-btn-primary h-9 px-4"
              >
                <Plus className="h-3.5 w-3.5" strokeWidth={1.6} />
                {dict.nodes.emptyImportBtn}
              </button>
              <button
                type="button"
                onClick={() => openImportModal("manual")}
                className="ui-btn-secondary h-9 px-4"
              >
                <SlidersHorizontal className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
                {dict.nodes.manualAddQuick}
              </button>
            </div>
            {nodes.length === 0 && (
              <button
                type="button"
                title={dict.nodes.sampleTooltip}
                onClick={() =>
                  void onImportPayload(SAMPLE_SHARE_URIS, dict.nodes.demoGroupName)
                }
                className="ui-btn-ghost h-8 text-[12px] text-[var(--text-secondary)]"
              >
                {dict.nodes.importSample}
              </button>
            )}
          </div>
        )
      ) : (
        <div className="nodes-table-container flex min-h-0 flex-1 flex-col overflow-hidden">
          {/* Header */}
          <div className="nodes-grid shrink-0 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)] px-4 py-2 text-center text-[11.5px] font-medium text-[var(--text-secondary)] lg:px-5">
            <div className="text-center">{dict.nodes.colName}</div>
            <div className="nodes-col-proto text-center">{dict.nodes.colProto}</div>
            <div className="nodes-col-server text-center">{dict.nodes.colServer}</div>
            <div className="nodes-col-rules text-center">{dict.nodes.colRules}</div>
            <div className="text-center">{dict.nodes.colReal}</div>
            <div className="nodes-col-actions text-center">{dict.nodes.colAction}</div>
          </div>

          {/* Virtualized Rows */}
          <div
            ref={scrollRef}
            tabIndex={0}
            role="region"
            aria-label={dict.nodes.tableAriaLabel}
            onScroll={() => {
              if (hoveredTags) setHoveredTags(null);
              if (contextMenu) setContextMenu(null);
            }}
            className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden outline-none"
          >
            <div
              style={{
                height: `${virtualizer.getTotalSize()}px`,
                width: "100%",
                position: "relative",
              }}
            >
              {virtualizer.getVirtualItems().map((vRow) => {
                const rowItem = flatRows[vRow.index];
                if (!rowItem) return null;

                if (rowItem.kind === "section") {
                  const sec = rowItem.section;
                  const collapsed = collapsedSections.has(sec.key);
                  return (
                    <div
                      key={`sec:${sec.key}`}
                      style={{
                        position: "absolute",
                        top: 0,
                        left: 0,
                        width: "100%",
                        height: `${vRow.size}px`,
                        transform: `translateY(${vRow.start}px)`,
                      }}
                      className="flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 text-[12px] lg:px-5"
                    >
                      <button
                        type="button"
                        onClick={() => toggleSectionCollapsed(sec.key)}
                        aria-expanded={!collapsed}
                        className="flex min-w-0 flex-1 items-center gap-2 text-left cursor-pointer"
                      >
                        {collapsed ? (
                          <ChevronRight className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.7} />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.7} />
                        )}
                        {sec.regionCode && <RegionFlag code={sec.regionCode} size="xs" />}
                        <span className="truncate font-semibold text-[var(--text-primary)]">
                          {sec.label}
                        </span>
                        {sec.meta && sec.meta !== sec.label && (
                          <span className="hidden truncate font-mono text-[11px] text-[var(--text-secondary)] sm:inline">
                            {sec.meta}
                          </span>
                        )}
                        <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.2 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                          {sec.entries.length}
                        </span>
                      </button>

                      <div className="flex shrink-0 items-center gap-2">
                        {sec.bestDelayMs != null && (
                          <span
                            className="font-mono text-[11px] font-medium num-tabular"
                            style={{ color: delayColorVar(sec.bestDelayMs) }}
                          >
                            {formatLatency(sec.bestDelayMs)}
                          </span>
                        )}
                        <button
                          type="button"
                          disabled={isAnyTesting}
                          onClick={(e) => {
                            e.stopPropagation();
                            onRunRealDelayTest(sec.nodeIds, sec.chainIds);
                          }}
                          className="ui-btn-ghost h-6 px-2 text-[11px] text-[var(--text-secondary)]"
                        >
                          <Gauge className="h-3 w-3" strokeWidth={1.6} />
                          {dict.nodes.groupTestSection}
                        </button>
                      </div>
                    </div>
                  );
                }

                const entry = rowItem.entry;

                if (entry.kind === "chain") {
                  const chain = entry.chain;
                  const targetId = `chain:${chain.id}`;
                  const isMain = targetId === mainNodeId;
                  const isContextTarget =
                    contextMenu?.entry.kind === "chain" &&
                    contextMenu.entry.chain.id === chain.id;
                  const tags = ruleUsageMap.get(targetId) ?? [];
                  const displayMs = chain.realDelayMs ?? null;
                  const isTestingThisChain = testingChainId === chain.id;
                  const summary = summarizeChainHops(chain, nodeById);
                  const hopBadge = `${chain.hops.length}H`;

                  return (
                    <div
                      key={targetId}
                      tabIndex={0}
                      onDoubleClick={() => onSelectMainNode(targetId)}
                      onContextMenu={(e) => openEntryContextMenu(e, entry)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") onSelectMainNode(targetId);
                      }}
                      style={{
                        position: "absolute",
                        top: 0,
                        left: 0,
                        width: "100%",
                        height: `${vRow.size}px`,
                        transform: `translateY(${vRow.start}px)`,
                        backgroundColor: isMain
                          ? "var(--accent-soft)"
                          : isContextTarget
                            ? "var(--bg-hover)"
                            : undefined,
                      }}
                      className={`group nodes-grid relative border-b border-[var(--border-hairline)] px-4 text-[12.5px] transition-colors cursor-pointer lg:px-5 ${
                        isMain || isContextTarget ? "" : "hover:bg-[var(--bg-hover)]"
                      }`}
                    >
                      <div className="flex min-w-0 flex-col justify-center overflow-hidden">
                        <div className="flex min-w-0 items-center gap-2">
                          <span
                            className="h-1.5 w-1.5 shrink-0 rounded-full"
                            style={{
                              backgroundColor: isMain
                                ? "var(--accent-focus)"
                                : "var(--border-strong)",
                            }}
                          />
                          <Waypoints
                            className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                            strokeWidth={1.6}
                          />
                          <span
                            className="min-w-0 flex-1 truncate font-medium text-[var(--text-primary)]"
                            title={chain.name}
                          >
                            {chain.name}
                          </span>
                          {summary.missingCount > 0 && (
                            <span
                              title={dict.chains.warnMissingHop}
                              className="inline-flex shrink-0 items-center gap-1 rounded-[6px] border px-1.5 py-0.5 text-[11px] font-medium"
                              style={{
                                borderColor: "var(--danger-border)",
                                backgroundColor: "var(--danger-bg)",
                                color: "var(--danger-text-on-bg)",
                              }}
                            >
                              <AlertTriangle className="h-3 w-3 shrink-0" strokeWidth={1.6} />
                              <span className="hidden sm:inline">{dict.nodes.chainMissingHop}</span>
                            </span>
                          )}
                          <span
                            title={dict.nodes.groupChains}
                            className="hidden shrink-0 max-w-[96px] truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11.5px] text-[var(--text-secondary)] xl:inline-block"
                          >
                            {dict.nodes.groupChains}
                          </span>
                        </div>

                        <div className="nodes-subline-meta items-center gap-1.5 pl-3.5 text-[11.5px] text-[var(--text-secondary)]">
                          <span className="nodes-subline-proto rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1 font-mono text-[11.5px] text-[var(--text-secondary)]">
                            {hopBadge}
                          </span>
                          <span className="truncate font-mono" title={summary.fullPath}>
                            {summary.compactPath}
                          </span>
                        </div>
                      </div>

                      <div className="nodes-col-proto">
                        <span className="inline-flex items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11.5px] font-medium text-[var(--text-primary)] num-tabular">
                          <Waypoints
                            className="h-2.5 w-2.5 shrink-0 text-[var(--accent-focus)]"
                            strokeWidth={1.7}
                          />
                          {hopBadge}
                        </span>
                      </div>

                      <div className="nodes-col-server min-w-0" title={summary.fullPath}>
                        <div className="flex min-w-0 items-center gap-1 text-[11.5px] text-[var(--text-secondary)]">
                          {summary.entryRegion && (
                            <RegionFlag code={summary.entryRegion} size="xs" />
                          )}
                          {summary.entryRegion && summary.exitRegion && (
                            <ArrowRight
                              className="h-2.5 w-2.5 shrink-0 text-[var(--text-tertiary)]"
                              strokeWidth={1.7}
                            />
                          )}
                          {summary.exitRegion && (
                            <RegionFlag code={summary.exitRegion} size="xs" />
                          )}
                          <span className="min-w-0 truncate font-mono">
                            {summary.shortPath}
                          </span>
                        </div>
                      </div>

                      <div className="nodes-col-rules min-w-0">
                        {tags.length > 0 ? (
                          <div
                            className="flex items-center gap-1"
                            onMouseEnter={(e) => {
                              const r = e.currentTarget.getBoundingClientRect();
                              const placeBelow = r.top < 150;
                              setHoveredTags({
                                tags,
                                x: Math.max(
                                  140,
                                  Math.min(r.left + r.width / 2, window.innerWidth - 140),
                                ),
                                y: placeBelow ? r.bottom + 6 : r.top - 6,
                                placeBelow,
                              });
                            }}
                            onMouseLeave={() => setHoveredTags(null)}
                          >
                            <span
                              title={tags.join(", ")}
                              className="max-w-[82px] truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11.5px] text-[var(--text-secondary)]"
                            >
                              {compactRuleTag(tags[0])}
                            </span>
                            {tags.length > 1 && (
                              <span className="shrink-0 rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11.5px] font-medium num-tabular text-[var(--text-primary)]">
                                +{tags.length - 1}
                              </span>
                            )}
                          </div>
                        ) : (
                          <span
                            className={`text-[11.5px] ${
                              isMain
                                ? "text-[var(--text-secondary)]"
                                : "text-[var(--text-tertiary)]"
                            }`}
                          >
                            --
                          </span>
                        )}
                      </div>

                      <div
                        className="relative flex items-center justify-end gap-1.5 font-mono text-[12px] font-medium num-tabular"
                        title={
                          displayMs != null
                            ? `${dict.nodes.colReal}: ${formatLatency(displayMs)}`
                            : undefined
                        }
                      >
                        {isTestingThisChain ? (
                          <span className="inline-flex items-center gap-1.5 text-[11.5px] text-[var(--accent-focus)]">
                            <span
                              className="h-1.5 w-1.5 rounded-full animate-pulse"
                              style={{ backgroundColor: "var(--accent-focus)" }}
                            />
                            <span>{dict.chains.testing}</span>
                          </span>
                        ) : (
                          <>
                            <SignalBars ms={displayMs} />
                            <span style={{ color: delayColorVar(displayMs) }}>
                              {formatLatency(displayMs)}
                            </span>
                          </>
                        )}

                        <div className="nodes-col-actions-overlay row-actions absolute inset-y-0 right-0 items-center gap-1 bg-[var(--bg-surface)] pl-2">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectMainNode(targetId);
                            }}
                            className={`rounded-[7px] px-2 py-0.5 text-[11px] font-medium cursor-pointer ${
                              isMain
                                ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                                : "border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)]"
                            }`}
                          >
                            {isMain ? dict.nodes.actActive : dict.nodes.actUse}
                          </button>
                          <button
                            type="button"
                            aria-label={dict.nodes.actMoreMenu}
                            title={dict.nodes.actMoreMenu}
                            onClick={(e) => {
                              e.stopPropagation();
                              const rect = e.currentTarget.getBoundingClientRect();
                              openEntryContextMenuAt(rect.right - 220, rect.bottom + 4, entry);
                            }}
                            className="ui-btn-ghost h-6 w-6 p-0"
                          >
                            <MoreHorizontal className="h-3.5 w-3.5" strokeWidth={1.6} />
                          </button>
                        </div>
                      </div>

                      <div className="nodes-col-actions">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectMainNode(targetId);
                          }}
                          className={`rounded-[7px] px-2 py-1 text-[11.5px] font-medium transition-opacity cursor-pointer ${
                            isMain
                              ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                              : "row-actions border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]"
                          }`}
                        >
                          {isMain ? dict.nodes.actActive : dict.nodes.actUse}
                        </button>
                        <button
                          type="button"
                          aria-label={dict.nodes.actMoreMenu}
                          title={dict.nodes.actMoreMenu}
                          onClick={(e) => {
                            e.stopPropagation();
                            const rect = e.currentTarget.getBoundingClientRect();
                            openEntryContextMenuAt(rect.right - 220, rect.bottom + 4, entry);
                          }}
                          className="row-actions ui-btn-ghost h-7 w-7 p-0 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                        >
                          <MoreHorizontal className="h-3.5 w-3.5" strokeWidth={1.6} />
                        </button>
                        <button
                          type="button"
                          aria-label={dict.nodes.actDelete}
                          title={dict.nodes.actDelete}
                          onClick={(e) => {
                            e.stopPropagation();
                            onDeleteChain(chain.id);
                          }}
                          className="row-actions ui-btn-danger-ghost h-7 w-7 p-0"
                        >
                          <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                        </button>
                      </div>
                    </div>
                  );
                }

                const n = entry.node;
                const isMain = n.id === mainNodeId;
                const isContextTarget =
                  contextMenu?.entry.kind === "node" && contextMenu.entry.node.id === n.id;
                const tags = ruleUsageMap.get(n.id) ?? [];
                const displayMs = n.realDelayMs ?? null;
                const addrText = `${n.server}:${n.port}`;

                return (
                  <div
                    key={n.id}
                    tabIndex={0}
                    onDoubleClick={() => onSelectMainNode(n.id)}
                    onContextMenu={(e) => openEntryContextMenu(e, entry)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") onSelectMainNode(n.id);
                    }}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start}px)`,
                      backgroundColor: isMain
                        ? "var(--accent-soft)"
                        : isContextTarget
                          ? "var(--bg-hover)"
                          : undefined,
                    }}
                    className={`group nodes-grid relative border-b border-[var(--border-hairline)] px-4 text-[12.5px] transition-colors cursor-pointer lg:px-5 ${
                      isMain || isContextTarget ? "" : "hover:bg-[var(--bg-hover)]"
                    }`}
                  >
                    <div className="flex min-w-0 flex-col justify-center overflow-hidden">
                      <div className="flex min-w-0 items-center gap-2">
                        <span
                          className="h-1.5 w-1.5 shrink-0 rounded-full"
                          style={{
                            backgroundColor: isMain
                              ? "var(--accent-focus)"
                              : "var(--border-strong)",
                          }}
                        />
                        <div className="min-w-0 flex-1" title={n.remark}>
                          <NodeLabel
                            remark={n.remark}
                            region={n.region}
                            size="md"
                            className="font-medium text-[var(--text-primary)]"
                          />
                        </div>
                        <span
                          title={n.group}
                          className="hidden shrink-0 max-w-[96px] truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11.5px] text-[var(--text-secondary)] xl:inline-block"
                        >
                          {n.group}
                        </span>
                      </div>

                      <div className="nodes-subline-meta items-center gap-1.5 pl-3.5 text-[11.5px] text-[var(--text-secondary)]">
                        <span className="nodes-subline-proto rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1 font-mono text-[11.5px] text-[var(--text-secondary)]">
                          {PROTO_BADGES[n.protocol]}
                        </span>
                        <span className="truncate font-mono" title={addrText}>
                          {middleTruncate(addrText, 28)}
                        </span>
                      </div>
                    </div>

                    <div className="nodes-col-proto">
                      <span className="inline-block rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11.5px] font-medium text-[var(--text-primary)]">
                        {PROTO_BADGES[n.protocol]}
                      </span>
                    </div>

                    <div
                      className="nodes-col-server truncate font-mono text-[11.5px] text-[var(--text-secondary)]"
                      title={addrText}
                    >
                      {middleTruncate(addrText, 24)}
                    </div>

                    <div className="nodes-col-rules min-w-0">
                      {tags.length > 0 ? (
                        <div
                          className="flex items-center gap-1"
                          onMouseEnter={(e) => {
                            const r = e.currentTarget.getBoundingClientRect();
                            const placeBelow = r.top < 150;
                            setHoveredTags({
                              tags,
                              x: Math.max(
                                140,
                                Math.min(r.left + r.width / 2, window.innerWidth - 140),
                              ),
                              y: placeBelow ? r.bottom + 6 : r.top - 6,
                              placeBelow,
                            });
                          }}
                          onMouseLeave={() => setHoveredTags(null)}
                        >
                          <span
                            title={tags.join(", ")}
                            className="max-w-[82px] truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11.5px] text-[var(--text-secondary)]"
                          >
                            {compactRuleTag(tags[0])}
                          </span>
                          {tags.length > 1 && (
                            <span className="shrink-0 rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[11.5px] font-medium num-tabular text-[var(--text-primary)]">
                              +{tags.length - 1}
                            </span>
                          )}
                        </div>
                      ) : (
                        <span
                          className={`text-[11.5px] ${
                            isMain ? "text-[var(--text-secondary)]" : "text-[var(--text-tertiary)]"
                          }`}
                        >
                          --
                        </span>
                      )}
                    </div>

                    <div
                      className="relative flex items-center justify-end gap-1.5 font-mono text-[12px] font-medium num-tabular"
                      title={
                        displayMs != null
                          ? `${dict.nodes.colReal}: ${formatLatency(displayMs)}`
                          : undefined
                      }
                    >
                      <SignalBars ms={displayMs} />
                      <span style={{ color: delayColorVar(displayMs) }}>
                        {formatLatency(displayMs)}
                      </span>

                      <div className="nodes-col-actions-overlay row-actions absolute inset-y-0 right-0 items-center gap-1 bg-[var(--bg-surface)] pl-2">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectMainNode(n.id);
                          }}
                          className={`rounded-[7px] px-2 py-0.5 text-[11px] font-medium cursor-pointer ${
                            isMain
                              ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                              : "border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)]"
                          }`}
                        >
                          {isMain ? dict.nodes.actActive : dict.nodes.actUse}
                        </button>
                        <button
                          type="button"
                          aria-label={dict.nodes.actMoreMenu}
                          title={dict.nodes.actMoreMenu}
                          onClick={(e) => {
                            e.stopPropagation();
                            const rect = e.currentTarget.getBoundingClientRect();
                            openEntryContextMenuAt(rect.right - 220, rect.bottom + 4, entry);
                          }}
                          className="ui-btn-ghost h-6 w-6 p-0"
                        >
                          <MoreHorizontal className="h-3.5 w-3.5" strokeWidth={1.6} />
                        </button>
                      </div>
                    </div>

                    <div className="nodes-col-actions">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectMainNode(n.id);
                        }}
                        className={`rounded-[7px] px-2 py-1 text-[11.5px] font-medium transition-opacity cursor-pointer ${
                          isMain
                            ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                            : "row-actions border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]"
                        }`}
                      >
                        {isMain ? dict.nodes.actActive : dict.nodes.actUse}
                      </button>
                      <button
                        type="button"
                        aria-label={dict.nodes.actMoreMenu}
                        title={dict.nodes.actMoreMenu}
                        onClick={(e) => {
                          e.stopPropagation();
                          const rect = e.currentTarget.getBoundingClientRect();
                          openEntryContextMenuAt(rect.right - 220, rect.bottom + 4, entry);
                        }}
                        className="row-actions ui-btn-ghost h-7 w-7 p-0 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      >
                        <MoreHorizontal className="h-3.5 w-3.5" strokeWidth={1.6} />
                      </button>
                      <button
                        type="button"
                        aria-label={dict.nodes.actDelete}
                        onClick={(e) => {
                          e.stopPropagation();
                          onDeleteNode(n.id);
                        }}
                        className="row-actions ui-btn-danger-ghost h-7 w-7 p-0"
                      >
                        <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Floating Hover Popover for Overflowing Rule Tags */}
      {hoveredTags && (
        <div
          className="ui-popover pointer-events-none fixed z-50 w-max max-w-[260px] p-2.5"
          style={{
            left: `${hoveredTags.x}px`,
            top: `${hoveredTags.y}px`,
            transform: hoveredTags.placeBelow
              ? "translate(-50%, 0)"
              : "translate(-50%, -100%)",
          }}
        >
          <div className="mb-1.5 flex items-center justify-between gap-3 border-b border-[var(--border-hairline)] pb-1 text-[11px] font-medium text-[var(--text-secondary)]">
            <span>{dict.nodes.assignedRulesTitle}</span>
            <span className="font-mono num-tabular text-[var(--text-secondary)]">
              {hoveredTags.tags.length}
            </span>
          </div>
          <div className="flex flex-wrap gap-1">
            {hoveredTags.tags.map((tag) => (
              <span
                key={tag}
                className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-primary)]"
              >
                {tag}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Desktop Row Context Menu (Unified for Nodes & Proxy Chains) */}
      {contextMenu && (
        <div
          ref={contextMenuRef}
          role="menu"
          className="ui-popover fixed z-50 min-w-[224px] max-w-[268px] space-y-0.5 p-1.5 text-[12px]"
          style={{ left: `${contextMenu.x}px`, top: `${contextMenu.y}px` }}
          onContextMenu={(e) => e.preventDefault()}
        >
          {contextMenu.entry.kind === "chain" ? (
            (() => {
              const chain = contextMenu.entry.chain;
              const targetId = `chain:${chain.id}`;
              const isMain = targetId === mainNodeId;
              const summary = summarizeChainHops(chain, nodeById);
              const assignedCount = (ruleUsageMap.get(targetId) ?? []).length;
              return (
                <>
                  <div className="mb-1 flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-2 pb-1.5">
                    <span
                      className="truncate font-medium text-[var(--text-primary)]"
                      title={chain.name}
                    >
                      {chain.name}
                    </span>
                    <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                      {chain.hops.length}H
                    </span>
                  </div>

                  <button
                    type="button"
                    role="menuitem"
                    disabled={isMain}
                    onClick={() => {
                      onSelectMainNode(targetId);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-55 cursor-pointer disabled:cursor-default"
                  >
                    <Check
                      className="h-3.5 w-3.5 shrink-0"
                      style={{
                        color: isMain ? "var(--accent-focus)" : "var(--text-secondary)",
                      }}
                      strokeWidth={1.6}
                    />
                    <span>{isMain ? dict.nodes.ctxIsMain : dict.nodes.ctxUseMain}</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setAssignTarget(contextMenu.entry);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center justify-between gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <span className="flex items-center gap-2">
                      <Split
                        className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                        strokeWidth={1.6}
                      />
                      <span>{dict.nodes.ctxAssignRouting}</span>
                    </span>
                    {assignedCount > 0 && (
                      <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.2 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                        {assignedCount}
                      </span>
                    )}
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    disabled={isAnyTesting}
                    onClick={() => {
                      onTestChainDelay(chain.id);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    <Gauge
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.ctxRealDelay}</span>
                  </button>

                  {onCheckExitIp && (
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        onCheckExitIp(`chain:${chain.id}`, chain.name);
                        setContextMenu(null);
                      }}
                      className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                    >
                      <Globe
                        className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                        strokeWidth={1.5}
                      />
                      <span>{dict.exitIp.btnCheck}</span>
                    </button>
                  )}

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      onEditChain(chain.id);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <Pencil
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.ctxEditChain}</span>
                  </button>

                  <div className="my-1 border-t border-[var(--border-hairline)]" />

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      onCopyText(summary.fullPath);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <Copy
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.ctxCopyPath}</span>
                  </button>

                  <div className="my-1 border-t border-[var(--border-hairline)]" />

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      onDeleteChain(chain.id);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--danger-bg-hover)] hover:text-[var(--danger-text-on-bg)] cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
                    <span>{dict.nodes.ctxDeleteChain}</span>
                  </button>
                </>
              );
            })()
          ) : (
            (() => {
              const node = contextMenu.entry.node;
              const isMain = node.id === mainNodeId;
              const shareUri = buildNodeShareUri(node);
              const assignedCount = (ruleUsageMap.get(node.id) ?? []).length;
              return (
                <>
                  <div className="mb-1 flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-2 pb-1.5">
                    <span
                      className="truncate font-medium text-[var(--text-primary)]"
                      title={node.remark}
                    >
                      {node.remark}
                    </span>
                    <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                      {PROTO_BADGES[node.protocol]}
                    </span>
                  </div>

                  <button
                    type="button"
                    role="menuitem"
                    disabled={isMain}
                    onClick={() => {
                      onSelectMainNode(node.id);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-55 cursor-pointer disabled:cursor-default"
                  >
                    <Check
                      className="h-3.5 w-3.5 shrink-0"
                      style={{
                        color: isMain ? "var(--accent-focus)" : "var(--text-secondary)",
                      }}
                      strokeWidth={1.6}
                    />
                    <span>{isMain ? dict.nodes.ctxIsMain : dict.nodes.ctxUseMain}</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setAssignTarget(contextMenu.entry);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center justify-between gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <span className="flex items-center gap-2">
                      <Split
                        className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                        strokeWidth={1.6}
                      />
                      <span>{dict.nodes.ctxAssignRouting}</span>
                    </span>
                    {assignedCount > 0 && (
                      <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.2 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                        {assignedCount}
                      </span>
                    )}
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      openEditNodeModal(node);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <SlidersHorizontal
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.ctxEditNode}</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    disabled={isAnyTesting}
                    onClick={() => {
                      onRunRealDelayTest([node.id], []);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    <Gauge
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.ctxRealDelay}</span>
                  </button>

                  {onCheckExitIp && (
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        onCheckExitIp(`node:${node.id}`, node.remark);
                        setContextMenu(null);
                      }}
                      className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                    >
                      <Globe
                        className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                        strokeWidth={1.5}
                      />
                      <span>{dict.exitIp.btnCheck}</span>
                    </button>
                  )}

                  <div className="my-1 border-t border-[var(--border-hairline)]" />

                  {shareUri && (
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        onCopyText(shareUri);
                        setContextMenu(null);
                      }}
                      className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                    >
                      <Link2
                        className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                        strokeWidth={1.5}
                      />
                      <span>{dict.nodes.ctxCopyUri}</span>
                    </button>
                  )}

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      onCopyText(`${node.server}:${node.port}`);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <Copy
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.ctxCopyAddr}</span>
                  </button>

                  <div className="my-1 border-t border-[var(--border-hairline)]" />

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      onDeleteNode(node.id);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--danger-bg-hover)] hover:text-[var(--danger-text-on-bg)] cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
                    <span>{dict.nodes.ctxDelete}</span>
                  </button>
                </>
              );
            })()
          )}
        </div>
      )}

      {/* Draggable Import / Manual Add / Edit Node Modal */}
      <DraggableDialog
        open={showImport}
        onClose={() => {
          setShowImport(false);
          setEditingNode(null);
          setImportFeedback(null);
        }}
        title={editingNode ? dict.nodes.editNodeTitle : dict.nodes.importTitle}
        closeLabel={dict.nodes.cancel}
        dragHandleLabel={dict.nodes.dragWindowHint}
        resetPositionLabel={dict.nodes.resetWindowPos}
        storageKey="bypax-import-dialog-pos-v1"
        widthClass="w-[min(600px,calc(100vw-24px))]"
      >
        <div className="space-y-3.5 p-5">
          {!editingNode && (
            <div className="inline-flex flex-wrap rounded-[9px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-0.5 text-[12px]">
              <button
                type="button"
                onClick={() => {
                  setImportTab("paste");
                  setImportFeedback(null);
                }}
                className={`rounded-[7px] px-3 py-1 font-medium cursor-pointer ${
                  importTab === "paste"
                    ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]"
                    : "text-[var(--text-secondary)]"
                }`}
              >
                {dict.nodes.tabPaste}
              </button>
              <button
                type="button"
                onClick={() => {
                  setImportTab("manual");
                  setImportFeedback(null);
                }}
                className={`rounded-[7px] px-3 py-1 font-medium cursor-pointer ${
                  importTab === "manual"
                    ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]"
                    : "text-[var(--text-secondary)]"
                }`}
              >
                {dict.nodes.tabManual}
              </button>
              <button
                type="button"
                onClick={() => {
                  setImportTab("sub");
                  setImportFeedback(null);
                }}
                className={`rounded-[7px] px-3 py-1 font-medium cursor-pointer ${
                  importTab === "sub"
                    ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]"
                    : "text-[var(--text-secondary)]"
                }`}
              >
                {dict.nodes.tabSub}
              </button>
            </div>
          )}

          {editingNode || importTab === "manual" ? (
            <NodeParamForm
              key={editingNode?.id ?? "new"}
              dict={dict}
              initialNode={editingNode}
              existingGroups={nodeGroupNames}
              saving={importing}
              onSubmit={handleSaveManualNode}
              onCancel={() => {
                setShowImport(false);
                setEditingNode(null);
              }}
            />
          ) : importTab === "paste" ? (
            <div className="space-y-3">
              <div className="space-y-1">
                <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                  {dict.nodes.groupNameLabel}
                </label>
                <input
                  type="text"
                  value={importGroup}
                  onChange={(e) => setImportGroup(e.target.value)}
                  placeholder={dict.nodes.groupNamePlaceholder}
                  className="ui-input h-8 w-full px-3 text-[12.5px]"
                />
              </div>
              <textarea
                rows={5}
                value={importPayload}
                onChange={(e) => {
                  setImportPayload(e.target.value);
                  if (importFeedback) setImportFeedback(null);
                }}
                placeholder={dict.nodes.payloadPlaceholder}
                aria-invalid={Boolean(importFeedback)}
                className="ui-input w-full p-3 font-mono text-[11.5px]"
              />

              {importFeedback && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-[9px] border px-3 py-2 text-[11.5px]"
                  style={{
                    borderColor: "var(--danger-border)",
                    backgroundColor: "var(--danger-bg)",
                    color: "var(--danger-text-on-bg)",
                  }}
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
                  <span>{importFeedback}</span>
                </div>
              )}

              <div className="flex items-center justify-between pt-1">
                <button
                  type="button"
                  title={dict.nodes.sampleTooltip}
                  onClick={() => {
                    setImportPayload(SAMPLE_SHARE_URIS);
                    if (!importGroup.trim()) {
                      setImportGroup(dict.nodes.demoGroupName);
                    }
                    setImportFeedback(null);
                  }}
                  className="text-[12px] text-[var(--text-secondary)] underline hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {dict.nodes.fillSample}
                </button>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setShowImport(false)}
                    className="ui-btn-secondary"
                  >
                    {dict.nodes.cancel}
                  </button>
                  <button
                    type="button"
                    disabled={importing}
                    onClick={() => void handleConfirmImport()}
                    className="ui-btn-primary"
                  >
                    {dict.nodes.confirmImport}
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                <div className="space-y-1 sm:col-span-2">
                  <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                    {dict.nodes.subNameLabel}
                  </label>
                  <input
                    type="text"
                    value={subName}
                    onChange={(e) => setSubName(e.target.value)}
                    placeholder={dict.nodes.subNamePlaceholder}
                    className="ui-input h-8 w-full px-3 text-[12.5px]"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                    {dict.nodes.subAutoUpdateLabel}
                  </label>
                  <select
                    value={subHours}
                    onChange={(e) => setSubHours(Number(e.target.value))}
                    className="ui-select h-8 w-full px-2 text-[12px]"
                  >
                    {SUB_AUTO_UPDATE_HOURS.map((h) => (
                      <option key={h} value={h}>
                        {h === 0
                          ? dict.nodes.subAutoManual
                          : h >= 24 && h % 24 === 0
                            ? dict.nodes.subAutoEveryDays.replace("{days}", String(h / 24))
                            : dict.nodes.subAutoEveryHours.replace("{hours}", String(h))}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="space-y-1">
                <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                  {dict.nodes.subUrlLabel}
                </label>
                <input
                  type="url"
                  value={subUrl}
                  onChange={(e) => {
                    setSubUrl(e.target.value);
                    if (importFeedback) setImportFeedback(null);
                  }}
                  placeholder={dict.nodes.subUrlPlaceholder}
                  className="ui-input h-8 w-full px-3 font-mono text-[12px]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[12px] font-medium text-[var(--text-secondary)]">
                  {dict.nodes.subUaLabel}
                </label>
                <input
                  type="text"
                  value={subUa}
                  onChange={(e) => setSubUa(e.target.value)}
                  placeholder={dict.nodes.subUaPh}
                  className="ui-input h-8 w-full px-3 font-mono text-[11.5px]"
                />
              </div>

              {importFeedback && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-[9px] border px-3 py-2 text-[11.5px]"
                  style={{
                    borderColor: "var(--danger-border)",
                    backgroundColor: "var(--danger-bg)",
                    color: "var(--danger-text-on-bg)",
                  }}
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
                  <span>{importFeedback}</span>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setShowImport(false)}
                  className="ui-btn-secondary"
                >
                  {dict.nodes.cancel}
                </button>
                <button
                  type="button"
                  disabled={importing}
                  onClick={() => void handleConfirmImport()}
                  className="ui-btn-primary"
                >
                  {dict.nodes.confirmSync}
                </button>
              </div>
            </div>
          )}
        </div>
      </DraggableDialog>

      {/* Free-Drag Floating Subscriptions Manager */}
      <SubscriptionsDialog
        open={showSubs}
        dict={dict}
        subscriptions={subscriptions}
        subscriptionUndos={subscriptionUndos}
        refreshingSubId={refreshingSubId}
        undoingSubId={undoingSubId}
        failedSubIds={failedSubIds}
        onClose={() => setShowSubs(false)}
        onRefresh={handleSubRefresh}
        onUndo={handleSubUndo}
        onImport={onImportSubscription}
        onUpdate={handleUpdateSubscriptionWithOrder}
        onDelete={(id, deleteNodes) => onDeleteSubscription(id, deleteNodes)}
      />

      {/* Subscription Diff Preview Modal */}
      <SubscriptionPreviewModal
        preview={activePreview}
        dict={dict}
        committing={committingPreview}
        recalculating={recalculatingPreview}
        resolvingLegacy={resolvingLegacy}
        staleError={stalePreviewError}
        commitError={commitPreviewError}
        onClose={handleClosePreview}
        onConfirm={handleConfirmPreview}
        onRecalculate={handleRecalculatePreview}
        onResolveLegacy={handleResolveLegacyInPreview}
      />

      {/* Floating Drag Ghost Pill for Group Tab Reordering */}
      {activeTabDrag && (
        <div
          aria-hidden="true"
          className={`pointer-events-none fixed z-50 inline-flex select-none items-center gap-1.5 rounded-[9px] px-2.5 py-1 text-[12px] font-medium shadow-lg ring-2 ring-[var(--accent-focus)]/40 ${
            activeTabDrag.active
              ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
              : "border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)]"
          }`}
          style={{
            left: activeTabDrag.clientX - activeTabDrag.offsetX,
            top: activeTabDrag.clientY - activeTabDrag.offsetY,
            minWidth: activeTabDrag.width,
            height: activeTabDrag.height,
            transform: "scale(1.03)",
          }}
        >
          <GripVertical className="-ml-1 h-3 w-3 shrink-0 opacity-75" strokeWidth={1.6} />
          <span>{activeTabDrag.group}</span>
          <span className="font-mono text-[11.5px] opacity-75 num-tabular">
            {activeTabDrag.count}
          </span>
        </div>
      )}

      {/* Right-Click Multi-Select Routing Assignment Modal */}
      <NodeRoutingAssignModal
        open={Boolean(assignTarget)}
        dict={dict}
        target={assignTarget}
        nodes={nodes}
        chains={chains}
        groups={outboundGroups}
        rules={rules}
        appRules={appRules}
        extraPorts={extraPorts}
        mainNodeId={mainNodeId}
        dnsRemoteDetour={dnsRemoteDetour}
        onApply={onBatchAssignRouting}
        onClose={() => setAssignTarget(null)}
      />
    </section>
  );
}
