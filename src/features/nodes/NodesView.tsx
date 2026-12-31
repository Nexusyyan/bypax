import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  ChevronsDownUp,
  ChevronsUpDown,
  Columns3,
  Copy,
  Download,
  FolderOpen,
  Gauge,
  Globe,
  GripVertical,
  Layers,
  Link2,
  ListChecks,
  Loader2,
  MoreHorizontal,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Settings2,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  Split,
  Trash2,
  Waypoints,
  X,
  Zap,
} from "lucide-react";
import { BrandLogo } from "../../components/BrandLogo";
import { DraggableDialog } from "../../components/DraggableDialog";
import { NodeLabel, normalizeIsoCode, parseFlagText, RegionFlag } from "../../components/RegionFlag";
import { SignalBars } from "../../components/SignalBars";
import type { Dict } from "../../i18n";
import type {
  AppProxyRule,
  BatchAssignRoutingPayload,
  CoreInfo,
  ExitIpInfo,
  ImportSummary,
  InboundPort,
  LatencyProgressEvent,
  LiveGroupStatus,
  NodeIR,
  NodeSubGroupMode,
  OutboundGroup,
  OutboundGroupKind,
  ProxyChain,
  RouteMode,
  SimpleRoutingRule,
  SubscriptionCommitResult,
  SubscriptionGroup,
  SubscriptionRefreshPreview,
  SubscriptionUndoInfo,
  SubscriptionUndoResult,
  XraySidecarInfo,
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
  GROUPS_GROUP_ID,
  buildLiveMemberDelayMap,
  chainRequiresXraySidecar,
  computeMainExitReferences,
  delayColorVar,
  filterAndSortNodesAndChains,
  formatLatency,
  formatRelativeCheckedAt,
  nodeRequiresXraySidecar,
  nodeXrayMicroTags,
  PROTO_BADGES,
  resolveEffectiveChainDelay,
  resolveEffectiveMainTargetId,
  resolveEffectiveNodeDelay,
  resolveTargetExit,
  SAMPLE_SHARE_URIS,
  summarizeChainHops,
  type NodeSortMode,
  type NodesListEntry,
  type SortDirection,
} from "../../utils/nodes";
import {
  autoGroupTag,
  cleanGroupMemberId,
  resolveOutboundGroupSummary,
} from "../../utils/outboundGroups";
import {
  buildNodesGridTemplate,
  clampFixedWidthsToBudget,
  clearStoredColumnWidths,
  computeAutoFitAllWidths,
  computeAutoFitColumnWidth,
  DEFAULT_NODES_COLUMN_WIDTHS,
  FIXED_COLUMN_ORDER,
  readStoredColumnWidths,
  writeStoredColumnWidths,
  type AutoFitContext,
  type FixedNodesColumn,
  type NodesColumnWidths,
} from "../../utils/tableColumnFit";
import { NodeParamForm } from "./NodeParamForm";
import { NodeRoutingAssignModal } from "./NodeRoutingAssignModal";
import {
  OutboundGroupEditorModal,
  buildMachineQuickFillBuckets,
  type MachineQuickFillBucket,
} from "./OutboundGroupEditorModal";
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
  routeMode?: RouteMode;
  isRouter?: boolean;
  coreInfo: CoreInfo;
  xrayInfo: XraySidecarInfo;
  nodes: NodeIR[];
  chains: ProxyChain[];
  outboundGroups?: OutboundGroup[];
  groupStates?: LiveGroupStatus[];
  coreRunning?: boolean;
  subscriptions: SubscriptionGroup[];
  subscriptionUndos: SubscriptionUndoInfo[];
  rules: SimpleRoutingRule[];
  appRules: AppProxyRule[];
  extraPorts: InboundPort[];
  mainNodeId?: string | null;
  dnsRemoteDetour: string;
  exitIpCheckEnabled: boolean;
  probingExitTargetId: string | null;
  testingLatency: boolean;
  testingChainId: string | null;
  speedTestRunning?: boolean;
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
  onSaveGroup?: (group: OutboundGroup) => Promise<void>;
  onDeleteGroup?: (id: string) => Promise<void>;
  onSelectGroupMember?: (groupId: string, member: string) => Promise<void>;
  onProbeGroupNow?: (groupId: string) => Promise<void>;
  onProbeSingleExitIp: (targetId: string) => Promise<void>;
  onOpenCoreView: () => void;
  onOpenExitIpSettings: () => void;
  onCopyText: (text: string) => void;
  onRunRealDelayTest: (nodeIds: string[], chainIds?: string[]) => void;
  onRunSpeedTest: (targetIds: string[]) => void;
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
}

type VirtualRowItem =
  | { kind: "section"; section: NodeSubGroupSection }
  | { kind: "entry"; entry: NodesListEntry };

function compactRuleTag(title: string): string {
  return title.replace(/\s*\((?:Geosite|GeoIP)\)\s*$/i, "").trim();
}

function formatSpeedMini(mbps: number): string {
  return mbps >= 10 ? `${Math.round(mbps)}M` : `${mbps.toFixed(1)}M`;
}

function formatSpeedTooltipValue(mbps: number | null | undefined): string {
  if (mbps == null || !Number.isFinite(mbps)) return "--";
  return `${mbps.toFixed(1)} Mbps (${(mbps / 8).toFixed(1)} MB/s)`;
}

function formatExitProviderLabel(provider: string, customLabel: string): string {
  switch (provider) {
    case "ipwho_is":
      return "ipwho.is";
    case "ipapi_is":
      return "ipapi.is";
    case "ipinfo_io":
      return "ipinfo.io";
    case "ip_api_com":
      return "ip-api.com";
    case "cloudflare":
      return "Cloudflare Trace";
    case "custom":
      return customLabel;
    default:
      return provider || "ipwho.is";
  }
}

export function NodesView({
  dict,
  routeMode = "rule",
  isRouter = false,
  coreInfo,
  xrayInfo,
  nodes,
  chains,
  outboundGroups = [],
  groupStates = [],
  coreRunning = false,
  subscriptions,
  subscriptionUndos,
  rules,
  appRules,
  extraPorts,
  mainNodeId,
  dnsRemoteDetour,
  exitIpCheckEnabled,
  probingExitTargetId,
  testingLatency,
  testingChainId,
  speedTestRunning = false,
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
  onSaveGroup,
  onDeleteGroup,
  onSelectGroupMember,
  onProbeGroupNow,
  onProbeSingleExitIp,
  onOpenCoreView,
  onOpenExitIpSettings,
  onCopyText,
  onRunRealDelayTest,
  onRunSpeedTest,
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
}: NodesViewProps) {
  const [activeGroup, setActiveGroup] = useState<string>("ALL");
  const [query, setQuery] = useState<string>("");
  const [sortMode, setSortMode] = useState<NodeSortMode>("default");
  const [sortDirection, setSortDirection] = useState<SortDirection>("asc");
  const [xrayBannerDismissed, setXrayBannerDismissed] = useState(false);
  const [batchSpeedMode, setBatchSpeedMode] = useState(false);
  const [selectedSpeedIds, setSelectedSpeedIds] = useState<string[]>([]);
  const [testMenuOpen, setTestMenuOpen] = useState(false);
  const testMenuTriggerId = useId();
  const testMenuId = useId();
  const testMenuContainerRef = useRef<HTMLDivElement | null>(null);
  const testMenuTriggerRef = useRef<HTMLButtonElement | null>(null);
  const testMenuListRef = useRef<HTMLDivElement | null>(null);
  const testMenuEnterOnOpenRef = useRef(false);

  // Resizable & auto-fit table column widths state
  const [colWidths, setColWidths] = useState<NodesColumnWidths>(readStoredColumnWidths);
  const [resizingCol, setResizingCol] = useState<FixedNodesColumn | "name" | null>(null);
  const [tableContainerWidth, setTableContainerWidth] = useState<number>(1080);
  const [scrollbarWidth, setScrollbarWidth] = useState<number>(0);
  const tableContainerRef = useRef<HTMLDivElement | null>(null);
  const colWidthsRef = useRef<NodesColumnWidths>(colWidths);
  colWidthsRef.current = colWidths;

  // Header context menu & Subscription tab context menu & Exit IP details popover state
  const [headerMenu, setHeaderMenu] = useState<{
    col: FixedNodesColumn | "name";
    x: number;
    y: number;
  } | null>(null);
  const headerMenuRef = useRef<HTMLDivElement | null>(null);

  const [subTabMenu, setSubTabMenu] = useState<{
    sub: SubscriptionGroup;
    x: number;
    y: number;
  } | null>(null);
  const subTabMenuRef = useRef<HTMLDivElement | null>(null);

  const [exitPopover, setExitPopover] = useState<{
    targetId: string;
    remarkIso: string | null;
    x: number;
    y: number;
    placeAbove: boolean;
  } | null>(null);
  const exitPopoverRef = useRef<HTMLDivElement | null>(null);

  // Focused subscription edit modal state
  const [focusedSubId, setFocusedSubId] = useState<string | null>(null);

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

  // Policy group create/edit modal & inline member switcher popover state
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<OutboundGroup | null>(null);
  const [seedGroupMachine, setSeedGroupMachine] = useState<MachineQuickFillBucket | null>(null);
  const [probingGroupId, setProbingGroupId] = useState<string | null>(null);
  const [switchingGroupKey, setSwitchingGroupKey] = useState<string | null>(null);
  const [groupMembersPopover, setGroupMembersPopover] = useState<{
    groupId: string;
    x: number;
    y: number;
    placeAbove: boolean;
  } | null>(null);
  const groupMembersPopoverRef = useRef<HTMLDivElement | null>(null);

  const openCreateGroupModal = (seedMachine?: MachineQuickFillBucket) => {
    setEditingGroup(null);
    setSeedGroupMachine(seedMachine ?? null);
    setGroupModalOpen(true);
  };

  const openEditGroupModal = (group: OutboundGroup) => {
    setEditingGroup(group);
    setSeedGroupMachine(null);
    setGroupModalOpen(true);
  };

  const handleProbeGroup = useCallback(
    async (groupId: string) => {
      if (!onProbeGroupNow) return;
      setProbingGroupId(groupId);
      try {
        await onProbeGroupNow(groupId);
      } finally {
        setProbingGroupId((cur) => (cur === groupId ? null : cur));
      }
    },
    [onProbeGroupNow],
  );

  const openGroupMembersPopover = (
    e: React.MouseEvent<HTMLElement>,
    groupId: string,
  ) => {
    e.stopPropagation();
    if (groupMembersPopover?.groupId === groupId) {
      setGroupMembersPopover(null);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const pad = 12;
    const popW = Math.min(520, Math.max(360, window.innerWidth - pad * 2));
    const popH = Math.min(460, Math.max(260, window.innerHeight - pad * 2));
    const x = Math.max(
      pad,
      Math.min(rect.left + rect.width / 2 - popW / 2, window.innerWidth - popW - pad),
    );
    const spaceBelow = window.innerHeight - rect.bottom - pad;
    const spaceAbove = rect.top - pad;
    const placeAbove = spaceBelow < popH && spaceAbove > spaceBelow;
    const y = placeAbove
      ? Math.max(pad + 120, rect.top - 6)
      : Math.min(window.innerHeight - pad - 120, rect.bottom + 6);
    setContextMenu(null);
    setHeaderMenu(null);
    setSubTabMenu(null);
    setExitPopover(null);
    setGroupMembersPopover({ groupId, x, y, placeAbove });
  };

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
        setHeaderMenu(null);
        setSubTabMenu(null);
        setExitPopover(null);
        setGroupMembersPopover(null);
      }
    };
    const onPointer = (e: MouseEvent) => {
      const target = e.target as Node;
      if (contextMenu && contextMenuRef.current && !contextMenuRef.current.contains(target)) {
        setContextMenu(null);
      }
      if (headerMenu && headerMenuRef.current && !headerMenuRef.current.contains(target)) {
        setHeaderMenu(null);
      }
      if (subTabMenu && subTabMenuRef.current && !subTabMenuRef.current.contains(target)) {
        setSubTabMenu(null);
      }
      if (exitPopover && exitPopoverRef.current && !exitPopoverRef.current.contains(target)) {
        setExitPopover(null);
      }
      if (
        groupMembersPopover &&
        groupMembersPopoverRef.current &&
        !groupMembersPopoverRef.current.contains(target)
      ) {
        setGroupMembersPopover(null);
      }
    };
    const onWindowBlurOrResize = () => {
      setContextMenu(null);
      setHeaderMenu(null);
      setSubTabMenu(null);
      setExitPopover(null);
      setGroupMembersPopover(null);
    };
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
  }, [contextMenu, headerMenu, subTabMenu, exitPopover, groupMembersPopover]);

  const openEntryContextMenuAt = (clientX: number, clientY: number, entry: NodesListEntry) => {
    const menuWidth = 236;
    const menuHeight = entry.kind === "group" ? 344 : entry.kind === "chain" ? 304 : 332;
    const pad = 10;
    const x = Math.max(pad, Math.min(clientX, window.innerWidth - menuWidth - pad));
    const y = Math.max(pad, Math.min(clientY, window.innerHeight - menuHeight - pad));
    setHoveredTags(null);
    setHeaderMenu(null);
    setSubTabMenu(null);
    setExitPopover(null);
    setGroupMembersPopover(null);
    setContextMenu({ entry, x, y });
  };

  const openEntryContextMenu = (e: React.MouseEvent, entry: NodesListEntry) => {
    e.preventDefault();
    e.stopPropagation();
    openEntryContextMenuAt(e.clientX, e.clientY, entry);
  };

  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const chainById = useMemo(() => new Map(chains.map((c) => [c.id, c])), [chains]);
  const groupStateById = useMemo(
    () => new Map(groupStates.map((s) => [s.groupId, s])),
    [groupStates],
  );
  const liveMemberDelayByTag = useMemo(
    () => buildLiveMemberDelayMap(groupStates, coreRunning),
    [coreRunning, groupStates],
  );
  const groupKindShortLabels = useMemo<Record<OutboundGroupKind, string>>(
    () => ({
      fallback: dict.nodes.groupKindShortFallback,
      urltest: dict.nodes.groupKindShortUrltest,
      auto_selector: dict.nodes.groupKindShortAutoSelector,
      selector: dict.nodes.groupKindShortSelector,
    }),
    [dict.nodes],
  );
  const groupKindFullLabels = useMemo<Record<OutboundGroupKind, string>>(
    () => ({
      fallback: dict.routing.groupKindFallback,
      urltest: dict.routing.groupKindUrltest,
      auto_selector: dict.routing.groupKindAutoSelector,
      selector: dict.routing.groupKindSelector,
    }),
    [dict.routing],
  );
  const machineQuickFillBuckets = useMemo(
    () => buildMachineQuickFillBuckets(nodes, dict),
    [nodes, dict],
  );
  const anyGroupFailedOver = useMemo(
    () => coreRunning && groupStates.some((s) => s.failedOver),
    [coreRunning, groupStates],
  );

  const subByName = useMemo(() => {
    const map = new Map<string, SubscriptionGroup>();
    for (const s of subscriptions) {
      if (!map.has(s.name)) map.set(s.name, s);
    }
    return map;
  }, [subscriptions]);

  // Always include EVERY subscription in the group tab strip (even 0-node or failed-sync ones)
  const nodeGroupNames = useMemo(() => {
    const names = new Set<string>();
    for (const s of subscriptions) {
      if (s.name) names.add(s.name);
    }
    for (const n of nodes) {
      if (n.group) names.add(n.group);
    }
    return Array.from(names);
  }, [nodes, subscriptions]);

  // Persisted drag-to-reorder state for subscription/group tabs on the Nodes bar
  const [groupOrder, setGroupOrder] = useState<string[]>(readStoredGroupOrder);
  const [activeTabDrag, setActiveTabDrag] = useState<TabDragVisual | null>(null);
  const groupTabRefs = useRef<Map<string, HTMLElement>>(new Map());
  const didTabDragRef = useRef(false);
  const tabDragCleanupRef = useRef<(() => void) | null>(null);

  const orderedNodeGroupNames = useMemo(
    () => applyGroupOrder(nodeGroupNames, groupOrder),
    [nodeGroupNames, groupOrder],
  );
  const orderedNodeGroupNamesRef = useRef<string[]>(orderedNodeGroupNames);
  orderedNodeGroupNamesRef.current = orderedNodeGroupNames;

  const groups = useMemo(() => {
    const list: string[] = ["ALL"];
    if (outboundGroups.length > 0 || Boolean(onSaveGroup)) {
      list.push(GROUPS_GROUP_ID);
    }
    if (chains.length > 0) {
      list.push(CHAINS_GROUP_ID);
    }
    list.push(...orderedNodeGroupNames);
    return list;
  }, [orderedNodeGroupNames, chains.length, outboundGroups.length, onSaveGroup]);

  useEffect(() => {
    return () => {
      tabDragCleanupRef.current?.();
      tabDragCleanupRef.current = null;
    };
  }, []);

  const handleGroupTabPointerDown = (
    e: React.PointerEvent<HTMLElement>,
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

  const handleGroupTabKeyDown = (e: React.KeyboardEvent<HTMLElement>, groupName: string) => {
    if (e.key === "Enter" || e.key === " ") {
      if ((e.target as HTMLElement).tagName !== "BUTTON") {
        e.preventDefault();
        setActiveGroup(groupName);
      }
      return;
    }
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
    () =>
      filterAndSortNodesAndChains(
        nodes,
        chains,
        activeGroup,
        query,
        sortMode,
        sortDirection,
        outboundGroups,
        groupStateById,
        coreRunning,
      ),
    [
      nodes,
      chains,
      activeGroup,
      query,
      sortMode,
      sortDirection,
      outboundGroups,
      groupStateById,
      coreRunning,
    ],
  );

  const regionNames = dict.routing.regions as Record<string, string>;
  const groupingResult = useMemo(
    () =>
      groupEntriesByDimension(visibleEntries, subGroupMode, customGroupRule, {
        regionNames,
        otherLabel: dict.nodes.groupOther,
        chainsLabel: dict.nodes.groupChains,
        groupsLabel: dict.nodes.groupPolicyGroups,
        liveMemberDelayByTag,
      }),
    [
      visibleEntries,
      subGroupMode,
      customGroupRule,
      regionNames,
      dict.nodes.groupOther,
      dict.nodes.groupChains,
      dict.nodes.groupPolicyGroups,
      liveMemberDelayByTag,
    ],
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

  const visibleGroupIds = useMemo(
    () =>
      visibleEntries
        .filter((e): e is { kind: "group"; group: OutboundGroup } => e.kind === "group")
        .map((e) => e.group.id),
    [visibleEntries],
  );

  const visibleSpeedTargetIds = useMemo(
    () =>
      visibleEntries.map((e) =>
        e.kind === "group"
          ? `group:${e.group.id}`
          : e.kind === "chain"
            ? `chain:${e.chain.id}`
            : e.node.id,
      ),
    [visibleEntries],
  );

  const selectedSpeedSet = useMemo(() => new Set(selectedSpeedIds), [selectedSpeedIds]);

  const toggleSpeedTarget = useCallback((id: string) => {
    setSelectedSpeedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  }, []);

  const closeTestMenu = useCallback((restoreFocus = false) => {
    setTestMenuOpen(false);
    if (restoreFocus) {
      window.requestAnimationFrame(() => {
        testMenuTriggerRef.current?.focus();
      });
    }
  }, []);

  const openTestMenu = useCallback((enterFirstItem: boolean) => {
    testMenuEnterOnOpenRef.current = enterFirstItem;
    setTestMenuOpen(true);
  }, []);

  useEffect(() => {
    if (!testMenuOpen) return;
    if (testMenuEnterOnOpenRef.current) {
      testMenuEnterOnOpenRef.current = false;
      window.requestAnimationFrame(() => {
        const first = testMenuListRef.current?.querySelector<HTMLButtonElement>(
          'button[role="menuitem"]:not(:disabled)',
        );
        first?.focus();
      });
    }
    const onPointerDown = (e: PointerEvent) => {
      if (
        testMenuContainerRef.current &&
        !testMenuContainerRef.current.contains(e.target as Node)
      ) {
        setTestMenuOpen(false);
      }
    };
    const onFocusIn = (e: FocusEvent) => {
      if (
        testMenuContainerRef.current &&
        !testMenuContainerRef.current.contains(e.target as Node)
      ) {
        setTestMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeTestMenu(true);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("focusin", onFocusIn);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("focusin", onFocusIn);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [testMenuOpen, closeTestMenu]);

  const handleTestMenuKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (e.key === "Tab") {
        setTestMenuOpen(false);
        return;
      }
      if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
      const items = Array.from(
        testMenuListRef.current?.querySelectorAll<HTMLButtonElement>(
          'button[role="menuitem"]:not(:disabled)',
        ) ?? [],
      );
      if (items.length === 0) return;
      e.preventDefault();
      const curIdx = items.indexOf(document.activeElement as HTMLButtonElement);
      let nextIdx = 0;
      if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = items.length - 1;
      else if (e.key === "ArrowDown") nextIdx = curIdx < 0 ? 0 : (curIdx + 1) % items.length;
      else if (e.key === "ArrowUp")
        nextIdx = curIdx < 0 ? items.length - 1 : (curIdx - 1 + items.length) % items.length;
      items[nextIdx]?.focus({ preventScroll: true });
    },
    [],
  );

  const runSelectedLatencyTest = useCallback(() => {
    if (selectedSpeedIds.length === 0) return;
    const nodeIds: string[] = [];
    const chainIds: string[] = [];
    const groupIds: string[] = [];
    for (const id of selectedSpeedIds) {
      if (id.startsWith("group:")) groupIds.push(id.slice("group:".length));
      else if (id.startsWith("chain:")) chainIds.push(id.slice("chain:".length));
      else nodeIds.push(id);
    }
    setBatchSpeedMode(false);
    setSelectedSpeedIds([]);
    if (nodeIds.length > 0 || chainIds.length > 0) {
      onRunRealDelayTest(nodeIds, chainIds);
    }
    if (groupIds.length > 0 && onProbeGroupNow) {
      void (async () => {
        for (const gid of groupIds) {
          await handleProbeGroup(gid);
        }
      })();
    }
  }, [handleProbeGroup, onProbeGroupNow, onRunRealDelayTest, selectedSpeedIds]);

  const runSelectedBandwidthTest = useCallback(() => {
    if (selectedSpeedIds.length === 0) return;
    const targets = [...selectedSpeedIds];
    setBatchSpeedMode(false);
    setSelectedSpeedIds([]);
    onRunSpeedTest(targets);
  }, [onRunSpeedTest, selectedSpeedIds]);

  const effectiveMainTargetId = useMemo(
    () => resolveEffectiveMainTargetId(mainNodeId, nodes, chains, outboundGroups),
    [mainNodeId, nodes, chains, outboundGroups],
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
      if (res.kind === "group" && res.group) {
        pushTag(`group:${res.group.id}`, title);
      } else if (res.kind === "chain" && res.chain) {
        pushTag(`chain:${res.chain.id}`, title);
      } else if (res.node) {
        pushTag(res.node.id, title);
      }
    }
    for (const a of appRules) {
      if (!a.enabled) continue;
      if (a.target.startsWith("group:")) {
        pushTag(a.target, `${dict.nodes.appRefPrefix}: ${a.name}`);
      } else if (a.target.startsWith("chain:")) {
        pushTag(a.target, `${dict.nodes.appRefPrefix}: ${a.name}`);
      } else if (a.target.startsWith("node:")) {
        pushTag(a.target.slice("node:".length), `${dict.nodes.appRefPrefix}: ${a.name}`);
      } else if (nodeById.has(a.target)) {
        pushTag(a.target, `${dict.nodes.appRefPrefix}: ${a.name}`);
      }
    }
    for (const p of extraPorts) {
      if (!p.enabled) continue;
      if (p.target.startsWith("group:") || p.target.startsWith("chain:")) {
        pushTag(p.target, `${dict.nodes.portRefPrefix}: :${p.port}`);
      } else {
        const clean = p.target.replace(/^node:/, "");
        if (nodeById.has(clean)) {
          pushTag(clean, `${dict.nodes.portRefPrefix}: :${p.port}`);
        }
      }
    }
    for (const c of chains) {
      const refLabel = `${dict.nodes.chainRefPrefix}: ${parseFlagText(c.name).cleanText}`;
      for (const hopId of c.hops) {
        pushTag(hopId, refLabel);
      }
    }
    for (const g of outboundGroups) {
      const refLabel = `${dict.nodes.groupRefPrefix}: ${parseFlagText(g.name, g.region).cleanText}`;
      for (const rawMember of g.members) {
        const clean = cleanGroupMemberId(rawMember);
        pushTag(clean, refLabel);
      }
    }
    // Direct Remote DNS detour attribution
    if (
      dnsRemoteDetour &&
      dnsRemoteDetour !== "main" &&
      dnsRemoteDetour !== "direct" &&
      !dnsRemoteDetour.startsWith("auto:")
    ) {
      if (dnsRemoteDetour.startsWith("group:") || dnsRemoteDetour.startsWith("chain:")) {
        pushTag(dnsRemoteDetour, dict.nodes.dnsRefTag);
      } else {
        const clean = dnsRemoteDetour.replace(/^node:/, "");
        if (nodeById.has(clean)) {
          pushTag(clean, dict.nodes.dnsRefTag);
        }
      }
    }
    // Main Exit references (default fallback + explicit follow/main rules/apps/ports/DNS)
    if (effectiveMainTargetId) {
      const mainRefs = computeMainExitReferences({
        mainNodeId,
        routeMode,
        nodes,
        chains,
        groups: outboundGroups,
        rules,
        appRules,
        extraPorts,
        dnsRemoteDetour,
        isRouter,
        presetTitles: presets,
        labels: {
          defaultFallback: dict.nav.mainRefsDefaultFallback,
          globalTakeover: dict.nav.mainRefsGlobalMode,
          appRefPrefix: dict.nodes.appRefPrefix,
          portRefPrefix: dict.nodes.portRefPrefix,
          dnsRefLabel: dict.nodes.dnsRefTag,
        },
      });
      for (const ref of mainRefs) {
        pushTag(effectiveMainTargetId, ref.label);
      }
    }
    return map;
  }, [
    rules,
    appRules,
    extraPorts,
    nodes,
    chains,
    outboundGroups,
    mainNodeId,
    effectiveMainTargetId,
    routeMode,
    dnsRemoteDetour,
    isRouter,
    nodeById,
    dict,
  ]);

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

  // Observe table container width (zero-overflow budget) & scroll viewport gutter (pixel-exact alignment)
  useEffect(() => {
    const containerEl = tableContainerRef.current;
    const scrollEl = scrollRef.current;
    const syncMeasurements = () => {
      if (containerEl) {
        const w = Math.floor(containerEl.clientWidth);
        if (w > 0) setTableContainerWidth(w);
      }
      if (scrollEl) {
        const gutter = Math.max(0, Math.round(scrollEl.offsetWidth - scrollEl.clientWidth));
        setScrollbarWidth(gutter);
      } else {
        setScrollbarWidth(0);
      }
    };
    syncMeasurements();

    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(syncMeasurements);
    if (containerEl) observer.observe(containerEl);
    if (scrollEl) observer.observe(scrollEl);
    return () => observer.disconnect();
  }, [flatRows.length, visibleEntries.length]);

  const effectiveColWidths = useMemo(
    () =>
      clampFixedWidthsToBudget(colWidths, tableContainerWidth, {
        paddingX: tableContainerWidth >= 1024 ? 40 : 32,
        scrollbarWidth,
      }),
    [colWidths, tableContainerWidth, scrollbarWidth],
  );

  const nodesGridColsValue = useMemo(
    () =>
      buildNodesGridTemplate(effectiveColWidths, tableContainerWidth, {
        paddingX: tableContainerWidth >= 1024 ? 40 : 32,
        scrollbarWidth,
      }),
    [effectiveColWidths, tableContainerWidth, scrollbarWidth],
  );

  const hasCustomColWidths = useMemo(
    () =>
      FIXED_COLUMN_ORDER.some((col) => colWidths[col] !== DEFAULT_NODES_COLUMN_WIDTHS[col]),
    [colWidths],
  );

  const autoFitContext = useMemo<AutoFitContext>(
    () => ({
      headers: {
        proto: dict.nodes.colProto,
        server: dict.nodes.colServer,
        rules: dict.nodes.colRules,
        exit: dict.nodes.colExit,
        delay: dict.nodes.colReal,
        actions: dict.nodes.colAction,
      },
      nodeById,
      chainById,
      groupStateById,
      coreRunning,
      groupKindLabels: groupKindShortLabels,
      ruleUsageMap,
      xrayInstalled: xrayInfo.installed,
      needsXrayLabel: dict.nodes.needsXrayChip,
      activeBtnLabel: dict.nodes.actActive,
      useBtnLabel: dict.nodes.actUse,
    }),
    [
      dict.nodes,
      nodeById,
      chainById,
      groupStateById,
      coreRunning,
      groupKindShortLabels,
      ruleUsageMap,
      xrayInfo.installed,
    ],
  );

  const handleAutoFitSingleColumn = useCallback(
    (col: FixedNodesColumn) => {
      const measured = computeAutoFitColumnWidth(col, visibleEntries, autoFitContext);
      const next = clampFixedWidthsToBudget(
        { ...colWidthsRef.current, [col]: measured },
        tableContainerWidth,
        {
          paddingX: tableContainerWidth >= 1024 ? 40 : 32,
          scrollbarWidth,
          priorityCol: col,
        },
      );
      setColWidths(next);
      writeStoredColumnWidths(next);
    },
    [autoFitContext, scrollbarWidth, tableContainerWidth, visibleEntries],
  );

  const handleAutoFitAllColumns = useCallback(() => {
    const next = computeAutoFitAllWidths(visibleEntries, autoFitContext, tableContainerWidth, {
      paddingX: tableContainerWidth >= 1024 ? 40 : 32,
      scrollbarWidth,
    });
    setColWidths(next);
    writeStoredColumnWidths(next);
  }, [autoFitContext, scrollbarWidth, tableContainerWidth, visibleEntries]);

  const handleResetColumnWidths = useCallback(() => {
    const defaults = { ...DEFAULT_NODES_COLUMN_WIDTHS };
    setColWidths(defaults);
    clearStoredColumnWidths();
  }, []);

  const startColumnResize = (
    e: React.PointerEvent<HTMLDivElement>,
    col: FixedNodesColumn | "name",
  ) => {
    if (e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation();

    const startX = e.clientX;
    const startWidths = { ...effectiveColWidths };
    const pointerId = e.pointerId;
    const prevCursor = document.body.style.cursor;
    const prevSelect = document.body.style.userSelect;
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
    setResizingCol(col);

    const onMove = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      const dx = ev.clientX - startX;
      const padX = tableContainerWidth >= 1024 ? 40 : 32;
      if (col === "name") {
        const nextProto = startWidths.proto - dx;
        const clamped = clampFixedWidthsToBudget(
          { ...startWidths, proto: nextProto },
          tableContainerWidth,
          { paddingX: padX, scrollbarWidth, priorityCol: "proto" },
        );
        setColWidths(clamped);
      } else {
        const nextWidth = startWidths[col] + dx;
        const clamped = clampFixedWidthsToBudget(
          { ...startWidths, [col]: nextWidth },
          tableContainerWidth,
          { paddingX: padX, scrollbarWidth, priorityCol: col },
        );
        setColWidths(clamped);
      }
    };

    const onUp = (ev: PointerEvent) => {
      if (ev.pointerId !== pointerId) return;
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      document.body.style.cursor = prevCursor;
      document.body.style.userSelect = prevSelect;
      setResizingCol(null);
      writeStoredColumnWidths(colWidthsRef.current);
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
  };

  const openHeaderContextMenu = (e: React.MouseEvent, col: FixedNodesColumn | "name") => {
    e.preventDefault();
    e.stopPropagation();
    const menuWidth = 224;
    const menuHeight = 132;
    const pad = 10;
    const x = Math.max(pad, Math.min(e.clientX, window.innerWidth - menuWidth - pad));
    const y = Math.max(pad, Math.min(e.clientY, window.innerHeight - menuHeight - pad));
    setContextMenu(null);
    setSubTabMenu(null);
    setExitPopover(null);
    setHeaderMenu({ col, x, y });
  };

  const openExitDetailsPopover = (
    e: React.MouseEvent<HTMLElement>,
    targetId: string,
    remarkIso: string | null,
  ) => {
    e.stopPropagation();
    if (exitPopover?.targetId === targetId) {
      setExitPopover(null);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const pad = 12;
    const popW = Math.min(344, window.innerWidth - pad * 2);
    const popH = 280;
    const x = Math.max(pad, Math.min(rect.left + rect.width / 2 - popW / 2, window.innerWidth - popW - pad));
    const placeAbove = rect.bottom + popH + pad > window.innerHeight && rect.top - popH - pad > 0;
    const y = placeAbove ? rect.top - 6 : rect.bottom + 6;
    setContextMenu(null);
    setHeaderMenu(null);
    setSubTabMenu(null);
    setExitPopover({ targetId, remarkIso, x, y, placeAbove });
  };

  const cycleSort = () => {
    setSortDirection("asc");
    setSortMode((prev) =>
      prev === "default" ? "delay" : prev === "delay" ? "name" : "default",
    );
  };

  const toggleHeaderSort = (col: "name" | "delay") => {
    if (sortMode === col) {
      if (sortDirection === "asc") {
        setSortDirection("desc");
      } else {
        setSortMode("default");
        setSortDirection("asc");
      }
    } else {
      setSortMode(col);
      setSortDirection("asc");
    }
  };

  const hasXrayNodes = useMemo(
    () => nodes.some((n) => nodeRequiresXraySidecar(n)),
    [nodes],
  );

  const activeExitPopoverTarget = useMemo<{
    targetId: string;
    name: string;
    exitIp: ExitIpInfo;
  } | null>(() => {
    if (!exitPopover) return null;
    if (exitPopover.targetId.startsWith("group:")) {
      const groupId = exitPopover.targetId.slice("group:".length);
      const grp = outboundGroups.find((g) => g.id === groupId);
      if (!grp) return null;
      const summary = resolveOutboundGroupSummary(
        grp,
        groupStateById.get(grp.id),
        nodeById,
        chainById,
        coreRunning,
      );
      if (!summary.exitIp) return null;
      const cleanGrpName = parseFlagText(grp.name, grp.region).cleanText;
      const label = summary.activeMember
        ? `${cleanGrpName} \u00b7 ${summary.activeMember.info.label}`
        : cleanGrpName;
      return { targetId: exitPopover.targetId, name: label, exitIp: summary.exitIp };
    }
    if (exitPopover.targetId.startsWith("chain:")) {
      const chainId = exitPopover.targetId.slice("chain:".length);
      const chain = chains.find((c) => c.id === chainId);
      if (!chain?.exitIp) return null;
      return {
        targetId: exitPopover.targetId,
        name: parseFlagText(chain.name).cleanText,
        exitIp: chain.exitIp,
      };
    }
    const node = nodeById.get(exitPopover.targetId);
    if (!node?.exitIp) return null;
    return {
      targetId: node.id,
      name: parseFlagText(node.remark, node.region).cleanText,
      exitIp: node.exitIp,
    };
  }, [chains, chainById, coreRunning, exitPopover, groupStateById, nodeById, outboundGroups]);

  const openSubEditCard = (subId: string) => {
    setFocusedSubId(subId);
    setShowSubs(true);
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
  const isAnyTesting = testingLatency || testingChainId !== null || probingGroupId !== null;
  const hasAnyItems = nodes.length > 0 || chains.length > 0 || outboundGroups.length > 0;
  const showToolbarStrip = hasAnyItems || subscriptions.length > 0 || Boolean(onSaveGroup);

  const runVisibleLatencyTests = () => {
    if (visibleNodeIds.length > 0 || visibleChainIds.length > 0) {
      onRunRealDelayTest(visibleNodeIds, visibleChainIds);
    }
    if (visibleGroupIds.length > 0 && onProbeGroupNow) {
      void (async () => {
        for (const gid of visibleGroupIds) {
          await handleProbeGroup(gid);
        }
      })();
    }
  };

  return (
    <section className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Unified Single-Row 40px Page Header -- Strictly 2 Buttons */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-4 py-2.5 lg:px-5">
        <h1 className="text-[18px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
          {dict.nodes.title}
        </h1>

        <div className="flex flex-wrap items-center gap-1.5">
          {/* Unified Speed & Latency Split Button (1-click Real-Delay + Dropdown for Bandwidth / Batch / Direct) */}
          <div ref={testMenuContainerRef} className="relative inline-flex shrink-0 items-stretch">
            <button
              type="button"
              disabled={
                isAnyTesting ||
                (batchSpeedMode && selectedSpeedIds.length > 0
                  ? false
                  : visibleEntries.length === 0)
              }
              onClick={() => {
                if (batchSpeedMode && selectedSpeedIds.length > 0) {
                  runSelectedLatencyTest();
                } else {
                  runVisibleLatencyTests();
                }
              }}
              className={`${
                !hasAnyItems ? "ui-btn-secondary" : "ui-btn-primary"
              } h-8 rounded-r-none border-r-0 pr-2.5`}
            >
              <Gauge
                className={`h-3.5 w-3.5 ${!hasAnyItems ? "text-[var(--text-secondary)]" : ""}`}
                strokeWidth={1.5}
              />
              <span>
                {batchSpeedMode && selectedSpeedIds.length > 0
                  ? dict.nodes.testSelectedLatencyBtn.replace(
                      "{count}",
                      String(selectedSpeedIds.length),
                    )
                  : dict.nodes.realDelay}
              </span>
            </button>
            <button
              ref={testMenuTriggerRef}
              id={testMenuTriggerId}
              type="button"
              aria-haspopup="menu"
              aria-expanded={testMenuOpen}
              aria-controls={testMenuOpen ? testMenuId : undefined}
              aria-label={dict.nodes.testMenuAria}
              title={dict.nodes.testMenuAria}
              onClick={() => {
                if (testMenuOpen) closeTestMenu(false);
                else openTestMenu(false);
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  if (!testMenuOpen) {
                    openTestMenu(true);
                  } else {
                    const first = testMenuListRef.current?.querySelector<HTMLButtonElement>(
                      'button[role="menuitem"]:not(:disabled)',
                    );
                    first?.focus();
                  }
                } else if ((e.key === "Enter" || e.key === " ") && !testMenuOpen) {
                  e.preventDefault();
                  openTestMenu(true);
                }
              }}
              className={`${
                !hasAnyItems ? "ui-btn-secondary" : "ui-btn-primary"
              } relative h-8 w-7 rounded-l-none px-0`}
              style={{
                boxShadow: !hasAnyItems
                  ? undefined
                  : "inset 1px 0 0 color-mix(in srgb, currentColor 22%, transparent)",
              }}
            >
              <ChevronDown
                className={`h-3.5 w-3.5 transition-transform ${testMenuOpen ? "rotate-180" : ""}`}
                strokeWidth={1.7}
              />
            </button>

            {testMenuOpen && (
              <div
                ref={testMenuListRef}
                id={testMenuId}
                role="menu"
                aria-labelledby={testMenuTriggerId}
                onKeyDown={handleTestMenuKeyDown}
                className="ui-popover absolute top-[calc(100%+6px)] right-0 z-40 w-[296px] p-1.5 text-[12px]"
              >
                <button
                  type="button"
                  role="menuitem"
                  disabled={isAnyTesting || visibleEntries.length === 0}
                  onClick={() => {
                    closeTestMenu(false);
                    runVisibleLatencyTests();
                  }}
                  className="flex w-full items-start gap-2.5 rounded-[9px] px-2.5 py-2 text-left transition-colors hover:bg-[var(--bg-hover)] focus-visible:bg-[var(--bg-hover)] disabled:opacity-45 cursor-pointer disabled:cursor-not-allowed"
                >
                  <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center text-[var(--text-secondary)]">
                    <Gauge className="h-3.5 w-3.5" strokeWidth={1.6} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center justify-between gap-2">
                      <span className="truncate font-medium text-[var(--text-primary)]">
                        {dict.nodes.testMenuLatencyTitle}
                      </span>
                      <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                        {visibleEntries.length}
                      </span>
                    </span>
                    <span className="mt-0.5 block text-[11px] leading-snug text-[var(--text-secondary)]">
                      {dict.nodes.testMenuLatencyDesc}
                    </span>
                  </span>
                </button>

                <button
                  type="button"
                  role="menuitem"
                  disabled={speedTestRunning || !hasAnyItems}
                  onClick={() => {
                    closeTestMenu(false);
                    onRunSpeedTest([mainNodeId || "active"]);
                  }}
                  className="flex w-full items-start gap-2.5 rounded-[9px] px-2.5 py-2 text-left transition-colors hover:bg-[var(--bg-hover)] focus-visible:bg-[var(--bg-hover)] disabled:opacity-45 cursor-pointer disabled:cursor-not-allowed"
                >
                  <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center text-[var(--accent-focus)]">
                    <Zap className="h-3.5 w-3.5" strokeWidth={1.6} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium text-[var(--text-primary)]">
                      {dict.nodes.testMenuMainSpeedTitle}
                    </span>
                    <span className="mt-0.5 block text-[11px] leading-snug text-[var(--text-secondary)]">
                      {dict.nodes.testMenuMainSpeedDesc}
                    </span>
                  </span>
                </button>

                <button
                  type="button"
                  role="menuitem"
                  disabled={visibleEntries.length === 0}
                  onClick={() => {
                    closeTestMenu(false);
                    setBatchSpeedMode((prev) => {
                      if (prev) setSelectedSpeedIds([]);
                      return !prev;
                    });
                  }}
                  className="flex w-full items-start gap-2.5 rounded-[9px] px-2.5 py-2 text-left transition-colors hover:bg-[var(--bg-hover)] focus-visible:bg-[var(--bg-hover)] disabled:opacity-45 cursor-pointer disabled:cursor-not-allowed"
                >
                  <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center text-[var(--text-secondary)]">
                    <ListChecks className="h-3.5 w-3.5" strokeWidth={1.6} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center justify-between gap-2">
                      <span className="truncate font-medium text-[var(--text-primary)]">
                        {dict.nodes.testMenuBatchTitle}
                      </span>
                      {batchSpeedMode && (
                        <span className="shrink-0 rounded-[5px] border border-[var(--accent-focus)] bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--accent-focus)]">
                          {dict.nodes.testMenuBatchActive}
                        </span>
                      )}
                    </span>
                    <span className="mt-0.5 block text-[11px] leading-snug text-[var(--text-secondary)]">
                      {dict.nodes.testMenuBatchDesc}
                    </span>
                  </span>
                </button>

                <hr aria-hidden="true" className="my-1 border-[var(--border-hairline)]" />

                <button
                  type="button"
                  role="menuitem"
                  disabled={speedTestRunning}
                  onClick={() => {
                    closeTestMenu(false);
                    onRunSpeedTest(["direct"]);
                  }}
                  className="flex w-full items-start gap-2.5 rounded-[9px] px-2.5 py-2 text-left transition-colors hover:bg-[var(--bg-hover)] focus-visible:bg-[var(--bg-hover)] disabled:opacity-45 cursor-pointer disabled:cursor-not-allowed"
                >
                  <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center text-[var(--text-secondary)]">
                    <Globe className="h-3.5 w-3.5" strokeWidth={1.6} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium text-[var(--text-primary)]">
                      {dict.nodes.testMenuDirectTitle}
                    </span>
                    <span className="mt-0.5 block text-[11px] leading-snug text-[var(--text-secondary)]">
                      {dict.nodes.testMenuDirectDesc}
                    </span>
                  </span>
                </button>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => openImportModal("paste")}
            className={!hasAnyItems ? "ui-btn-primary h-8" : "ui-btn-secondary h-8"}
          >
            <Plus
              className={`h-3.5 w-3.5 ${!hasAnyItems ? "" : "text-[var(--text-secondary)]"}`}
              strokeWidth={1.6}
            />
            {dict.nodes.importBtn}
          </button>
        </div>
      </div>

      {/* Group Tabs (with Inline Subscription Micro-Controls) + Search + Grouping + Sort + Column Fit */}
      {showToolbarStrip && (
        <div className="shrink-0 space-y-2 border-b border-[var(--border-hairline)] px-4 py-2 lg:px-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-1.5" role="tablist">
              {groups.map((g) => {
                const active = activeGroup === g;
                const isGroupsTab = g === GROUPS_GROUP_ID;
                const isChainsGroup = g === CHAINS_GROUP_ID;
                const linkedSub =
                  g !== "ALL" && !isChainsGroup && !isGroupsTab ? subByName.get(g) ?? null : null;
                const isSubRefreshing = Boolean(linkedSub && refreshingSubId === linkedSub.id);
                const isSubFailed = Boolean(linkedSub && failedSubIds.has(linkedSub.id));
                const isReorderable =
                  g !== "ALL" &&
                  !isChainsGroup &&
                  !isGroupsTab &&
                  orderedNodeGroupNames.length > 1;
                const isDraggingThis = activeTabDrag?.group === g;
                const count =
                  g === "ALL"
                    ? nodes.length + chains.length + outboundGroups.length
                    : isGroupsTab
                      ? outboundGroups.length
                      : isChainsGroup
                        ? chains.length
                        : nodes.filter((n) => n.group === g).length;
                const label =
                  g === "ALL"
                    ? dict.nodes.groupAll
                    : isGroupsTab
                      ? dict.nodes.groupPolicyGroups
                      : isChainsGroup
                        ? dict.nodes.groupChains
                        : g;

                if (isGroupsTab) {
                  return (
                    <div
                      key={g}
                      role="tab"
                      tabIndex={0}
                      aria-selected={active}
                      data-group-tab={g}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          if ((e.target as HTMLElement).tagName !== "BUTTON") {
                            e.preventDefault();
                            setActiveGroup(g);
                          }
                        }
                      }}
                      onClick={() => setActiveGroup(g)}
                      className={`group inline-flex select-none whitespace-nowrap items-center gap-1.5 rounded-[9px] px-2.5 py-1 text-[12px] font-medium transition-colors cursor-pointer ${
                        active
                          ? "border border-transparent bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                          : "border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <Layers
                        className="h-3 w-3 shrink-0"
                        style={{ color: active ? "currentColor" : "var(--accent-focus)" }}
                        strokeWidth={1.6}
                      />
                      <span className="shrink-0 whitespace-nowrap">{label}</span>
                      <span className="shrink-0 font-mono text-[11.5px] opacity-75 num-tabular">
                        {count}
                      </span>
                      {anyGroupFailedOver && (
                        <span
                          aria-hidden="true"
                          title={dict.routing.groupStatusFailedOver}
                          className="h-1.5 w-1.5 shrink-0 rounded-full"
                          style={{ backgroundColor: "var(--warning-dot)" }}
                        />
                      )}
                      {onSaveGroup && (
                        <button
                          type="button"
                          aria-label={dict.nodes.groupAddBtn}
                          title={dict.nodes.groupAddBtn}
                          onClick={(e) => {
                            e.stopPropagation();
                            openCreateGroupModal();
                          }}
                          className={`-mr-1 flex h-5 w-5 shrink-0 items-center justify-center rounded-[5px] transition-colors cursor-pointer ${
                            active
                              ? "hover:bg-[var(--bg-surface)]/15"
                              : "text-[var(--text-secondary)] hover:bg-[var(--bg-surface)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          <Plus className="h-3 w-3" strokeWidth={1.8} />
                        </button>
                      )}
                    </div>
                  );
                }

                if (linkedSub) {
                  return (
                    <div
                      key={g}
                      ref={(el) => {
                        if (el) groupTabRefs.current.set(g, el);
                        else groupTabRefs.current.delete(g);
                      }}
                      role="tab"
                      tabIndex={0}
                      aria-selected={active}
                      data-group-tab={g}
                      title={isReorderable ? dict.nodes.dragGroupTabHint : linkedSub.url}
                      onPointerDown={
                        isReorderable
                          ? (e) => {
                              if ((e.target as HTMLElement).closest("button")) return;
                              handleGroupTabPointerDown(e, g, count, active);
                            }
                          : undefined
                      }
                      onKeyDown={(e) => handleGroupTabKeyDown(e, g)}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        const pad = 10;
                        const x = Math.max(pad, Math.min(e.clientX, window.innerWidth - 210 - pad));
                        const y = Math.max(pad, Math.min(e.clientY, window.innerHeight - 130 - pad));
                        setContextMenu(null);
                        setHeaderMenu(null);
                        setExitPopover(null);
                        setSubTabMenu({ sub: linkedSub, x, y });
                      }}
                      onClick={() => {
                        if (didTabDragRef.current) return;
                        setActiveGroup(g);
                      }}
                      className={`group inline-flex select-none whitespace-nowrap items-center gap-1 rounded-[9px] px-2.5 py-1 text-[12px] font-medium transition-colors ${
                        isDraggingThis
                          ? "border border-dashed border-[var(--accent-focus)] bg-[var(--bg-subtle)] text-transparent opacity-55 cursor-grabbing"
                          : active
                            ? `border border-transparent bg-[var(--accent-primary)] text-[var(--accent-primary-fg)] ${isReorderable ? "cursor-grab active:cursor-grabbing" : "cursor-pointer"}`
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
                      <Link2
                        className="h-3 w-3 shrink-0 opacity-75"
                        strokeWidth={1.6}
                        aria-hidden="true"
                      />
                      <span className="shrink-0 whitespace-nowrap">{label}</span>
                      <span className="shrink-0 font-mono text-[11.5px] opacity-75 num-tabular">
                        {count}
                      </span>
                      {isSubFailed && (
                        <span
                          aria-hidden="true"
                          className="h-1.5 w-1.5 shrink-0 rounded-full"
                          style={{ backgroundColor: "var(--danger-dot)" }}
                        />
                      )}
                      <span
                        className={`sub-tab-actions ${
                          active || isSubRefreshing ? "sub-tab-actions-open" : ""
                        }`}
                      >
                        <button
                          type="button"
                          disabled={isSubRefreshing}
                          aria-label={dict.nodes.subTabRefreshTooltip}
                          title={dict.nodes.subTabRefreshTooltip}
                          onPointerDown={(e) => e.stopPropagation()}
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleSubRefresh(linkedSub.id);
                          }}
                          className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-[5px] transition-colors cursor-pointer disabled:opacity-50 ${
                            active
                              ? "hover:bg-[var(--bg-surface)]/15"
                              : "hover:bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          <RefreshCw
                            className={`h-3 w-3 ${isSubRefreshing ? "animate-spin" : ""}`}
                            strokeWidth={1.7}
                          />
                        </button>
                        <button
                          type="button"
                          aria-label={dict.nodes.subTabEditTooltip}
                          title={dict.nodes.subTabEditTooltip}
                          onPointerDown={(e) => e.stopPropagation()}
                          onClick={(e) => {
                            e.stopPropagation();
                            openSubEditCard(linkedSub.id);
                          }}
                          className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-[5px] transition-colors cursor-pointer ${
                            active
                              ? "hover:bg-[var(--bg-surface)]/15"
                              : "hover:bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          <SlidersHorizontal className="h-3 w-3" strokeWidth={1.7} />
                        </button>
                      </span>
                    </div>
                  );
                }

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
                    className={`group inline-flex select-none whitespace-nowrap items-center gap-1.5 rounded-[9px] px-2.5 py-1 text-[12px] font-medium transition-colors ${
                      isDraggingThis
                        ? "border border-dashed border-[var(--accent-focus)] bg-[var(--bg-subtle)] text-transparent opacity-55 cursor-grabbing"
                        : active
                          ? `border border-transparent bg-[var(--accent-primary)] text-[var(--accent-primary-fg)] ${isReorderable ? "cursor-grab active:cursor-grabbing" : "cursor-pointer"}`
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
                    <span className="shrink-0 whitespace-nowrap">{label}</span>
                    <span className="shrink-0 font-mono text-[11.5px] opacity-75 num-tabular">
                      {count}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {/* Responsive Search Input -- Zero Placeholder Clipping */}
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
                  className={`ui-input h-8 w-[220px] sm:w-[244px] xl:w-[268px] pl-8 text-[12px] ${
                    query ? "pr-7" : "pr-3"
                  }`}
                />
                {query && (
                  <button
                    type="button"
                    aria-label={dict.nodes.clearSearchAria}
                    onClick={() => setQuery("")}
                    className="absolute top-1/2 right-1.5 flex h-5 w-5 -translate-y-1/2 items-center justify-center rounded-full text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    <X className="h-3 w-3" strokeWidth={1.7} />
                  </button>
                )}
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

              {/* Compact Auto-Fit Best Column Width + Reset Controls */}
              <button
                type="button"
                onClick={handleAutoFitAllColumns}
                title={dict.nodes.autoFitColumns}
                aria-label={dict.nodes.autoFitColumns}
                className="ui-btn-secondary h-8 shrink-0 px-2 text-[11.5px] text-[var(--text-secondary)]"
              >
                <Columns3 className="h-3.5 w-3.5" strokeWidth={1.5} />
                <span className="hidden xl:inline">{dict.nodes.autoFitColumns}</span>
              </button>

              {hasCustomColWidths && (
                <button
                  type="button"
                  onClick={handleResetColumnWidths}
                  title={dict.nodes.resetColumnWidths}
                  aria-label={dict.nodes.resetColumnWidths}
                  className="ui-btn-ghost h-8 w-8 shrink-0 p-0 text-[var(--text-secondary)]"
                >
                  <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.5} />
                </button>
              )}
            </div>
          </div>

          {/* Unified Inline Batch Selection Bar (supports both Real-Delay Latency and Serial Bandwidth) */}
          {batchSpeedMode && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-[9px] border border-[var(--border-strong)] bg-[var(--bg-subtle)] px-3 py-1.5 text-[11.5px]">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 font-medium text-[var(--text-primary)] num-tabular">
                  <ListChecks className="h-3.5 w-3.5 text-[var(--accent-focus)]" strokeWidth={1.6} />
                  {dict.nodes.batchSpeedSelected.replace(
                    "{count}",
                    String(selectedSpeedIds.length),
                  )}
                </span>
                <button
                  type="button"
                  onClick={() => setSelectedSpeedIds(visibleSpeedTargetIds)}
                  disabled={visibleSpeedTargetIds.length === 0}
                  className="ui-btn-ghost h-6 px-2 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                >
                  {dict.nodes.batchSpeedSelectAll}
                </button>
                {selectedSpeedIds.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setSelectedSpeedIds([])}
                    className="ui-btn-ghost h-6 px-2 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    {dict.nodes.batchSpeedClear}
                  </button>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  disabled={selectedSpeedIds.length === 0 || isAnyTesting}
                  onClick={runSelectedLatencyTest}
                  className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
                >
                  <Gauge className="h-3 w-3 text-[var(--text-secondary)]" strokeWidth={1.6} />
                  {dict.nodes.batchLatencyRunBtn.replace(
                    "{count}",
                    String(selectedSpeedIds.length),
                  )}
                </button>
                <button
                  type="button"
                  disabled={selectedSpeedIds.length === 0 || speedTestRunning}
                  onClick={runSelectedBandwidthTest}
                  className="ui-btn-primary h-7 px-2.5 text-[11.5px]"
                >
                  <Zap className="h-3 w-3" strokeWidth={1.7} />
                  {dict.nodes.batchSpeedRunBtn.replace(
                    "{count}",
                    String(selectedSpeedIds.length),
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setBatchSpeedMode(false);
                    setSelectedSpeedIds([]);
                  }}
                  className="ui-btn-ghost h-7 px-2 text-[11.5px]"
                >
                  {dict.nodes.batchSpeedExit}
                </button>
              </div>
            </div>
          )}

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

      {/* Quiet Dismissible Xray Outbound Plugin Guidance Banner */}
      {!xrayInfo.installed && hasXrayNodes && !xrayBannerDismissed && (
        <div
          className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b px-4 py-2 text-[12px] lg:px-5"
          style={{
            borderColor: "var(--warning-border)",
            backgroundColor: "var(--warning-bg)",
            color: "var(--warning-text)",
          }}
        >
          <span className="inline-flex min-w-0 items-center gap-2">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
            <span className="truncate">{dict.nodes.xrayMissingBanner}</span>
          </span>
          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={onOpenCoreView}
              className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
            >
              {dict.nodes.xrayMissingInstallBtn}
            </button>
            <button
              type="button"
              aria-label={dict.recovery.dismiss}
              onClick={() => setXrayBannerDismissed(true)}
              className="flex h-6 w-6 items-center justify-center rounded-[6px] hover:opacity-75 cursor-pointer"
            >
              <X className="h-3.5 w-3.5" strokeWidth={1.6} />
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
              {exitIpCheckEnabled && (
                <span className="inline-flex items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--accent-soft)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--accent-focus)]">
                  <Globe className="h-3 w-3" strokeWidth={1.6} />
                  {dict.nodes.testingWithExitIp}
                </span>
              )}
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
        activeGroup === GROUPS_GROUP_ID && !query.trim() ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
            <div className="flex h-11 w-11 items-center justify-center rounded-[14px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--accent-focus)]">
              <Layers className="h-5 w-5" strokeWidth={1.6} />
            </div>
            <div className="text-[14px] font-semibold text-[var(--text-primary)]">
              {dict.routing.groupsEmptyTitle}
            </div>
            <p className="max-w-lg text-[12px] leading-relaxed text-[var(--text-secondary)]">
              {dict.routing.groupsEmptyDesc}
            </p>
            {onSaveGroup && (
              <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
                <button
                  type="button"
                  onClick={() => openCreateGroupModal()}
                  className="ui-btn-primary h-8.5 px-3.5"
                >
                  <Plus className="h-3.5 w-3.5" strokeWidth={1.7} />
                  {dict.nodes.groupAddBtn}
                </button>
              </div>
            )}
            {onSaveGroup && machineQuickFillBuckets.length > 0 && (
              <div className="mt-2 flex flex-wrap items-center justify-center gap-1.5">
                <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-secondary)]">
                  <Sparkles className="h-3 w-3 text-[var(--accent-focus)]" strokeWidth={1.6} />
                  {dict.routing.groupQuickMachineLabel}:
                </span>
                {machineQuickFillBuckets.slice(0, 6).map((bucket) => (
                  <button
                    key={bucket.key}
                    type="button"
                    onClick={() => openCreateGroupModal(bucket)}
                    className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-[11.5px] font-medium text-[var(--text-primary)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    {bucket.region && bucket.region !== "OTHER" && (
                      <RegionFlag code={bucket.region} size="xs" />
                    )}
                    <span>{bucket.label}</span>
                    <span className="font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                      {bucket.nodes.length}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        ) : hasAnyItems ? (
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
        <div
          ref={tableContainerRef}
          style={{ ["--nodes-grid-cols" as string]: nodesGridColsValue }}
          className="nodes-table-container flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          {/* Header (scrollbar-gutter synced for pixel-exact right-edge alignment) */}
          <div
            className="shrink-0 border-b border-[var(--border-hairline)] bg-[var(--bg-canvas)]"
            style={{ paddingRight: `${scrollbarWidth}px` }}
          >
            <div
              role="row"
              className="nodes-grid px-4 py-2 text-[11.5px] font-medium text-[var(--text-secondary)] select-none lg:px-5"
            >
              {/* Col 1: Node Name (Left-aligned, Clickable Sort) */}
              <div
                role="columnheader"
                aria-sort={
                  sortMode === "name"
                    ? sortDirection === "asc"
                      ? "ascending"
                      : "descending"
                    : undefined
                }
                onContextMenu={(e) => openHeaderContextMenu(e, "name")}
                className="relative flex min-w-0 items-center pr-1"
              >
                <button
                  type="button"
                  onClick={() => toggleHeaderSort("name")}
                  className="inline-flex min-w-0 items-center gap-1 rounded-[5px] py-0.5 text-left transition-colors hover:text-[var(--text-primary)] cursor-pointer"
                >
                  <span className="truncate">{dict.nodes.colName}</span>
                  {sortMode === "name" &&
                    (sortDirection === "asc" ? (
                      <ChevronUp
                        aria-hidden="true"
                        className="h-3 w-3 shrink-0 text-[var(--accent-focus)]"
                        strokeWidth={1.8}
                      />
                    ) : (
                      <ChevronDown
                        aria-hidden="true"
                        className="h-3 w-3 shrink-0 text-[var(--accent-focus)]"
                        strokeWidth={1.8}
                      />
                    ))}
                </button>
                <div
                  role="separator"
                  aria-orientation="vertical"
                  title={dict.nodes.resizeColumnHint}
                  data-resizing={resizingCol === "name" ? "true" : undefined}
                  onPointerDown={(e) => startColumnResize(e, "name")}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    handleAutoFitSingleColumn("proto");
                  }}
                  className="nodes-col-resizer"
                />
              </div>

              {/* Col 2: Protocol (Left-aligned) */}
              <div
                role="columnheader"
                onContextMenu={(e) => openHeaderContextMenu(e, "proto")}
                className="nodes-col-proto relative flex min-w-0 items-center pr-1"
              >
                <span className="truncate">{dict.nodes.colProto}</span>
                <div
                  role="separator"
                  aria-orientation="vertical"
                  title={dict.nodes.resizeColumnHint}
                  data-resizing={resizingCol === "proto" ? "true" : undefined}
                  onPointerDown={(e) => startColumnResize(e, "proto")}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    handleAutoFitSingleColumn("proto");
                  }}
                  className="nodes-col-resizer"
                />
              </div>

              {/* Col 3: Address (Left-aligned) */}
              <div
                role="columnheader"
                onContextMenu={(e) => openHeaderContextMenu(e, "server")}
                className="nodes-col-server relative flex min-w-0 items-center pr-1"
              >
                <span className="truncate">{dict.nodes.colServer}</span>
                <div
                  role="separator"
                  aria-orientation="vertical"
                  title={dict.nodes.resizeColumnHint}
                  data-resizing={resizingCol === "server" ? "true" : undefined}
                  onPointerDown={(e) => startColumnResize(e, "server")}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    handleAutoFitSingleColumn("server");
                  }}
                  className="nodes-col-resizer"
                />
              </div>

              {/* Col 4: Rule Refs (Left-aligned) */}
              <div
                role="columnheader"
                onContextMenu={(e) => openHeaderContextMenu(e, "rules")}
                className="nodes-col-rules relative flex min-w-0 items-center pr-1"
              >
                <span className="truncate">{dict.nodes.colRules}</span>
                <div
                  role="separator"
                  aria-orientation="vertical"
                  title={dict.nodes.resizeColumnHint}
                  data-resizing={resizingCol === "rules" ? "true" : undefined}
                  onPointerDown={(e) => startColumnResize(e, "rules")}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    handleAutoFitSingleColumn("rules");
                  }}
                  className="nodes-col-resizer"
                />
              </div>

              {/* Col 5: Verified Exit Region (Left-aligned) */}
              <div
                role="columnheader"
                onContextMenu={(e) => openHeaderContextMenu(e, "exit")}
                className="nodes-col-exit relative flex min-w-0 items-center pr-1"
              >
                <span className="truncate">{dict.nodes.colExit}</span>
                <div
                  role="separator"
                  aria-orientation="vertical"
                  title={dict.nodes.resizeColumnHint}
                  data-resizing={resizingCol === "exit" ? "true" : undefined}
                  onPointerDown={(e) => startColumnResize(e, "exit")}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    handleAutoFitSingleColumn("exit");
                  }}
                  className="nodes-col-resizer"
                />
              </div>

              {/* Col 6: Latency (Right-aligned, Clickable Sort) */}
              <div
                role="columnheader"
                aria-sort={
                  sortMode === "delay"
                    ? sortDirection === "asc"
                      ? "ascending"
                      : "descending"
                    : undefined
                }
                onContextMenu={(e) => openHeaderContextMenu(e, "delay")}
                className="relative flex min-w-0 items-center justify-end"
              >
                <button
                  type="button"
                  onClick={() => toggleHeaderSort("delay")}
                  className="inline-flex min-w-0 items-center justify-end gap-1 rounded-[5px] py-0.5 text-right transition-colors hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {sortMode === "delay" &&
                    (sortDirection === "asc" ? (
                      <ChevronUp
                        aria-hidden="true"
                        className="h-3 w-3 shrink-0 text-[var(--accent-focus)]"
                        strokeWidth={1.8}
                      />
                    ) : (
                      <ChevronDown
                        aria-hidden="true"
                        className="h-3 w-3 shrink-0 text-[var(--accent-focus)]"
                        strokeWidth={1.8}
                      />
                    ))}
                  <span className="truncate">{dict.nodes.colReal}</span>
                </button>
                <div
                  role="separator"
                  aria-orientation="vertical"
                  title={dict.nodes.resizeColumnHint}
                  data-resizing={resizingCol === "delay" ? "true" : undefined}
                  onPointerDown={(e) => startColumnResize(e, "delay")}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    handleAutoFitSingleColumn("delay");
                  }}
                  className="nodes-col-resizer"
                />
              </div>

              {/* Col 7: Actions (Right-aligned) */}
              <div
                role="columnheader"
                onContextMenu={(e) => openHeaderContextMenu(e, "actions")}
                className="nodes-col-actions relative justify-end text-right"
              >
                <span className="truncate">{dict.nodes.colAction}</span>
              </div>
            </div>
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
              if (headerMenu) setHeaderMenu(null);
              if (subTabMenu) setSubTabMenu(null);
              if (exitPopover) setExitPopover(null);
              if (groupMembersPopover) setGroupMembersPopover(null);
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
                            if (sec.nodeIds.length > 0 || sec.chainIds.length > 0) {
                              onRunRealDelayTest(sec.nodeIds, sec.chainIds);
                            }
                            if (sec.groupIds && sec.groupIds.length > 0 && onProbeGroupNow) {
                              void (async () => {
                                for (const gid of sec.groupIds!) {
                                  await handleProbeGroup(gid);
                                }
                              })();
                            }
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

                if (entry.kind === "group") {
                  const grp = entry.group;
                  const targetId = `group:${grp.id}`;
                  const isMain = targetId === mainNodeId;
                  const isContextTarget =
                    contextMenu?.entry.kind === "group" &&
                    contextMenu.entry.group.id === grp.id;
                  const tags = ruleUsageMap.get(targetId) ?? [];
                  const live = groupStateById.get(grp.id) ?? null;
                  const summary = resolveOutboundGroupSummary(
                    grp,
                    live,
                    nodeById,
                    chainById,
                    coreRunning,
                  );
                  const displayMs = summary.displayDelayMs;
                  const isProbingThis = probingGroupId === grp.id;
                  const kindShort = groupKindShortLabels[grp.kind];
                  const kindFull = groupKindFullLabels[grp.kind];
                  const grpExit = summary.exitIp;
                  const grpRemarkIso = normalizeIsoCode(
                    grp.region ?? summary.activeMember?.info.region ?? null,
                  );
                  const grpVerifiedIso = normalizeIsoCode(grpExit?.countryCode);
                  const grpExitMismatch = Boolean(
                    grpRemarkIso && grpVerifiedIso && grpRemarkIso !== grpVerifiedIso,
                  );
                  const isProbingGrpExit = probingExitTargetId === targetId;
                  const isSpeedSelected = batchSpeedMode && selectedSpeedSet.has(targetId);
                  const grpSpeed = summary.speedTest;
                  const activeLabel =
                    summary.activeMember?.info.label ??
                    dict.gateway.groupMembersCount.replace("{count}", String(grp.members.length));

                  return (
                    <div
                      key={targetId}
                      tabIndex={0}
                      onClick={() => {
                        if (batchSpeedMode) toggleSpeedTarget(targetId);
                      }}
                      onDoubleClick={() => {
                        if (!batchSpeedMode) onSelectMainNode(targetId);
                      }}
                      onContextMenu={(e) => openEntryContextMenu(e, entry)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          if (batchSpeedMode) toggleSpeedTarget(targetId);
                          else onSelectMainNode(targetId);
                        }
                      }}
                      style={{
                        position: "absolute",
                        top: 0,
                        left: 0,
                        width: "100%",
                        height: `${vRow.size}px`,
                        transform: `translateY(${vRow.start}px)`,
                        backgroundColor:
                          isSpeedSelected || isMain
                            ? "var(--accent-soft)"
                            : isContextTarget
                              ? "var(--bg-hover)"
                              : undefined,
                      }}
                      className={`group nodes-grid relative border-b border-[var(--border-hairline)] px-4 text-[12.5px] transition-colors cursor-pointer lg:px-5 ${
                        isSpeedSelected || isMain || isContextTarget ? "" : "hover:bg-[var(--bg-hover)]"
                      }`}
                    >
                      {/* Col 1: Group Name & Status */}
                      <div className="flex min-w-0 flex-col justify-center overflow-hidden">
                        <div className="flex min-w-0 items-center gap-2">
                          {batchSpeedMode ? (
                            <span
                              role="checkbox"
                              aria-checked={isSpeedSelected}
                              className={`flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-[4px] border transition-colors ${
                                isSpeedSelected
                                  ? "border-[var(--accent-focus)] bg-[var(--accent-focus)] text-white"
                                  : "border-[var(--border-strong)] bg-[var(--bg-surface)]"
                              }`}
                            >
                              {isSpeedSelected && <Check className="h-2.5 w-2.5" strokeWidth={2.5} />}
                            </span>
                          ) : (
                            <span
                              className="h-1.5 w-1.5 shrink-0 rounded-full"
                              style={{
                                backgroundColor: summary.failedOver
                                  ? "var(--warning-dot)"
                                  : isMain
                                    ? "var(--accent-focus)"
                                    : "var(--border-strong)",
                              }}
                            />
                          )}
                          {grp.region && grp.region !== "OTHER" ? (
                            <>
                              <RegionFlag code={grp.region} size="xs" />
                              <span
                                className="min-w-0 flex-1 truncate font-medium text-[var(--text-primary)]"
                                title={parseFlagText(grp.name, grp.region).cleanText}
                              >
                                {parseFlagText(grp.name, grp.region).cleanText}
                              </span>
                            </>
                          ) : (
                            <>
                              <Layers
                                className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                                strokeWidth={1.6}
                              />
                              <div
                                className="min-w-0 flex-1"
                                title={parseFlagText(grp.name).cleanText}
                              >
                                <NodeLabel
                                  remark={grp.name}
                                  size="xs"
                                  className="font-medium text-[var(--text-primary)]"
                                />
                              </div>
                            </>
                          )}
                          {summary.failedOver && (
                            <span
                              title={dict.routing.groupStatusFailedOver}
                              className="inline-flex shrink-0 items-center gap-1 rounded-[5px] border px-1.5 py-0.2 text-[10.5px] font-medium"
                              style={{
                                borderColor: "var(--warning-border)",
                                backgroundColor: "var(--warning-bg)",
                                color: "var(--warning-text)",
                              }}
                            >
                              <ShieldAlert className="h-3 w-3 shrink-0" strokeWidth={1.7} />
                              <span className="hidden sm:inline">
                                {dict.routing.groupStatusFailedOver}
                              </span>
                            </span>
                          )}
                          {summary.missingCount > 0 && (
                            <span
                              title={dict.nodes.groupMissingMember}
                              className="inline-flex shrink-0 items-center gap-1 rounded-[6px] border px-1.5 py-0.5 text-[11px] font-medium"
                              style={{
                                borderColor: "var(--danger-border)",
                                backgroundColor: "var(--danger-bg)",
                                color: "var(--danger-text-on-bg)",
                              }}
                            >
                              <AlertTriangle className="h-3 w-3 shrink-0" strokeWidth={1.6} />
                              <span className="hidden sm:inline">
                                {dict.nodes.groupMissingMember}
                              </span>
                            </span>
                          )}
                          <span
                            title={dict.nodes.groupPolicyGroups}
                            className="hidden shrink-0 max-w-[96px] truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11.5px] text-[var(--text-secondary)] xl:inline-block"
                          >
                            {dict.nodes.groupPolicyGroups}
                          </span>
                        </div>

                        <div className="nodes-subline-meta items-center gap-1.5 pl-3.5 text-[11.5px] text-[var(--text-secondary)]">
                          <span className="nodes-subline-proto rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1 font-mono text-[11.5px] text-[var(--text-secondary)]">
                            {kindShort} {grp.members.length}
                          </span>
                          <span className="truncate font-mono" title={activeLabel}>
                            {activeLabel}
                          </span>
                        </div>
                      </div>

                      {/* Col 2: Strategy Kind + Member Count */}
                      <div className="nodes-col-proto flex min-w-0 items-center gap-1 overflow-hidden">
                        <span
                          title={`${kindFull} (${grp.members.length})`}
                          className="inline-flex shrink-0 items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11.5px] font-medium text-[var(--text-primary)] num-tabular"
                        >
                          <Layers
                            className="h-2.5 w-2.5 shrink-0 text-[var(--accent-focus)]"
                            strokeWidth={1.7}
                          />
                          <span>
                            {kindShort} {grp.members.length}
                          </span>
                        </span>
                      </div>

                      {/* Col 3: Active Member & Click-to-Switch Trigger */}
                      <div className="nodes-col-server min-w-0">
                        <button
                          type="button"
                          onClick={(e) => openGroupMembersPopover(e, grp.id)}
                          title={`${dict.nodes.groupSwitchMemberHint}: ${activeLabel}`}
                          className="inline-flex max-w-full items-center gap-1.5 rounded-[6px] px-1.5 py-0.5 text-left text-[11.5px] text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)] cursor-pointer"
                        >
                          <span
                            className="h-1.5 w-1.5 shrink-0 rounded-full"
                            style={{
                              backgroundColor: summary.failedOver
                                ? "var(--warning-dot)"
                                : summary.isLiveActive
                                  ? "var(--success-dot)"
                                  : "var(--text-tertiary)",
                            }}
                          />
                          <span className="min-w-0 truncate font-mono text-[var(--text-primary)]">
                            {activeLabel}
                          </span>
                          {summary.measuredCount > 0 && (
                            <span className="shrink-0 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                              {summary.healthyCount}/{grp.members.length}
                            </span>
                          )}
                          <ChevronDown
                            className="h-3 w-3 shrink-0 text-[var(--text-tertiary)]"
                            strokeWidth={1.7}
                          />
                        </button>
                      </div>

                      {/* Col 4: Rule References */}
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

                      {/* Col 5: Active Member Verified Exit IP */}
                      <div className="nodes-col-exit flex min-w-0 items-center">
                        {grpExit ? (
                          <button
                            type="button"
                            onClick={(e) => openExitDetailsPopover(e, targetId, grpRemarkIso)}
                            title={
                              grpExitMismatch && grpRemarkIso && grpVerifiedIso
                                ? dict.nodes.exitMismatchWarn
                                    .replace("{remark}", grpRemarkIso)
                                    .replace("{actual}", grpVerifiedIso)
                                : `${grpExit.ip}${grpExit.city ? ` (${grpExit.city})` : ""}`
                            }
                            className="relative inline-flex max-w-full items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[var(--text-primary)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] cursor-pointer"
                          >
                            {isProbingGrpExit ? (
                              <Loader2
                                className="h-3 w-3 shrink-0 animate-spin text-[var(--accent-focus)]"
                                strokeWidth={1.8}
                              />
                            ) : (
                              <RegionFlag
                                code={grpVerifiedIso ?? grpExit.countryCode ?? "UN"}
                                size="xs"
                              />
                            )}
                            <span className="truncate">{grpVerifiedIso ?? "--"}</span>
                            {grpExitMismatch && (
                              <span
                                aria-hidden="true"
                                className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full ring-1 ring-[var(--bg-surface)]"
                                style={{ backgroundColor: "var(--warning-dot)" }}
                              />
                            )}
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={isProbingGrpExit || grp.members.length === 0}
                            onClick={(e) => {
                              e.stopPropagation();
                              void onProbeSingleExitIp(targetId);
                            }}
                            title={dict.nodes.exitProbeBtn}
                            aria-label={dict.nodes.exitProbeBtn}
                            className={`group/exit inline-flex h-6 items-center gap-1 rounded-[6px] px-1.5 text-[11.5px] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)] cursor-pointer disabled:cursor-wait ${
                              isMain
                                ? "text-[var(--text-secondary)]"
                                : "text-[var(--text-tertiary)]"
                            }`}
                          >
                            {isProbingGrpExit ? (
                              <Loader2
                                className="h-3 w-3 animate-spin text-[var(--accent-focus)]"
                                strokeWidth={1.8}
                              />
                            ) : (
                              <>
                                <span>--</span>
                                <Globe
                                  className="h-3 w-3 opacity-0 transition-opacity group-hover:opacity-75 group-hover/exit:opacity-100"
                                  strokeWidth={1.6}
                                />
                              </>
                            )}
                          </button>
                        )}
                      </div>

                      {/* Col 6: Live / Best Delay + Speed */}
                      <div
                        className="relative flex items-center justify-end gap-1.5 font-mono text-[12px] font-medium num-tabular"
                        title={
                          displayMs != null
                            ? `${dict.nodes.colReal}: ${formatLatency(displayMs)}`
                            : undefined
                        }
                      >
                        {isProbingThis ? (
                          <span className="inline-flex items-center gap-1.5 text-[11.5px] text-[var(--accent-focus)]">
                            <span
                              className="h-1.5 w-1.5 rounded-full animate-pulse"
                              style={{ backgroundColor: "var(--accent-focus)" }}
                            />
                            <span>{dict.chains.testing}</span>
                          </span>
                        ) : (
                          <div className="flex flex-col items-end justify-center leading-tight">
                            <span className="inline-flex items-center gap-1.5">
                              <SignalBars ms={displayMs} />
                              <span style={{ color: delayColorVar(displayMs) }}>
                                {formatLatency(displayMs)}
                              </span>
                            </span>
                            {grpSpeed?.downMbps != null && (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onRunSpeedTest([targetId]);
                                }}
                                title={dict.nodes.lastSpeedTooltip
                                  .replace("{down}", formatSpeedTooltipValue(grpSpeed.downMbps))
                                  .replace("{up}", formatSpeedTooltipValue(grpSpeed.upMbps))}
                                className="font-mono text-[10px] leading-[13px] font-medium num-tabular text-[var(--accent-focus)] transition-opacity hover:opacity-80 cursor-pointer"
                              >
                                {`\u2193${formatSpeedMini(grpSpeed.downMbps)}`}
                              </button>
                            )}
                          </div>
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

                      {/* Col 7: Actions */}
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
                        {onDeleteGroup && (
                          <button
                            type="button"
                            aria-label={dict.nodes.ctxDeleteGroup}
                            title={dict.nodes.ctxDeleteGroup}
                            onClick={(e) => {
                              e.stopPropagation();
                              void onDeleteGroup(grp.id);
                            }}
                            className="row-actions ui-btn-danger-ghost h-7 w-7 p-0"
                          >
                            <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                          </button>
                        )}
                      </div>
                    </div>
                  );
                }

                if (entry.kind === "chain") {
                  const chain = entry.chain;
                  const targetId = `chain:${chain.id}`;
                  const isMain = targetId === mainNodeId;
                  const isContextTarget =
                    contextMenu?.entry.kind === "chain" &&
                    contextMenu.entry.chain.id === chain.id;
                  const tags = ruleUsageMap.get(targetId) ?? [];
                  const displayMs = resolveEffectiveChainDelay(chain, liveMemberDelayByTag);
                  const isTestingThisChain = testingChainId === chain.id;
                  const summary = summarizeChainHops(chain, nodeById);
                  const hopBadge = `${chain.hops.length}H`;
                  const chainNeedsXray = chainRequiresXraySidecar(chain, nodeById);
                  const chainExit = chain.exitIp;
                  const chainRemarkIso = normalizeIsoCode(summary.exitRegion);
                  const chainVerifiedIso = normalizeIsoCode(chainExit?.countryCode);
                  const chainExitMismatch = Boolean(
                    chainRemarkIso && chainVerifiedIso && chainRemarkIso !== chainVerifiedIso,
                  );
                  const isProbingChainExit = probingExitTargetId === targetId;
                  const isSpeedSelected = batchSpeedMode && selectedSpeedSet.has(targetId);
                  const chainSpeed = chain.speedTest;

                  return (
                    <div
                      key={targetId}
                      tabIndex={0}
                      onClick={() => {
                        if (batchSpeedMode) toggleSpeedTarget(targetId);
                      }}
                      onDoubleClick={() => {
                        if (!batchSpeedMode) onSelectMainNode(targetId);
                      }}
                      onContextMenu={(e) => openEntryContextMenu(e, entry)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          if (batchSpeedMode) toggleSpeedTarget(targetId);
                          else onSelectMainNode(targetId);
                        }
                      }}
                      style={{
                        position: "absolute",
                        top: 0,
                        left: 0,
                        width: "100%",
                        height: `${vRow.size}px`,
                        transform: `translateY(${vRow.start}px)`,
                        backgroundColor:
                          isSpeedSelected || isMain
                            ? "var(--accent-soft)"
                            : isContextTarget
                              ? "var(--bg-hover)"
                              : undefined,
                      }}
                      className={`group nodes-grid relative border-b border-[var(--border-hairline)] px-4 text-[12.5px] transition-colors cursor-pointer lg:px-5 ${
                        isSpeedSelected || isMain || isContextTarget ? "" : "hover:bg-[var(--bg-hover)]"
                      }`}
                    >
                      <div className="flex min-w-0 flex-col justify-center overflow-hidden">
                        <div className="flex min-w-0 items-center gap-2">
                          {batchSpeedMode ? (
                            <span
                              role="checkbox"
                              aria-checked={isSpeedSelected}
                              className={`flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-[4px] border transition-colors ${
                                isSpeedSelected
                                  ? "border-[var(--accent-focus)] bg-[var(--accent-focus)] text-white"
                                  : "border-[var(--border-strong)] bg-[var(--bg-surface)]"
                              }`}
                            >
                              {isSpeedSelected && <Check className="h-2.5 w-2.5" strokeWidth={2.5} />}
                            </span>
                          ) : (
                            <span
                              className="h-1.5 w-1.5 shrink-0 rounded-full"
                              style={{
                                backgroundColor: isMain
                                  ? "var(--accent-focus)"
                                  : "var(--border-strong)",
                              }}
                            />
                          )}
                          <Waypoints
                            className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                            strokeWidth={1.6}
                          />
                          <div
                            className="min-w-0 flex-1"
                            title={parseFlagText(chain.name).cleanText}
                          >
                            <NodeLabel
                              remark={chain.name}
                              size="md"
                              className="font-medium text-[var(--text-primary)]"
                            />
                          </div>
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

                      <div className="nodes-col-proto flex min-w-0 items-center gap-1 overflow-hidden">
                        <span className="inline-flex shrink-0 items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11.5px] font-medium text-[var(--text-primary)] num-tabular">
                          <Waypoints
                            className="h-2.5 w-2.5 shrink-0 text-[var(--accent-focus)]"
                            strokeWidth={1.7}
                          />
                          {hopBadge}
                        </span>
                        {chainNeedsXray &&
                          (!xrayInfo.installed ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onOpenCoreView();
                              }}
                              title={dict.chains.warnXrayMissing}
                              className="inline-flex shrink-0 items-center whitespace-nowrap rounded-[5px] border px-1.5 py-0.5 text-[10px] font-medium cursor-pointer"
                              style={{
                                borderColor: "var(--warning-border)",
                                backgroundColor: "var(--warning-bg)",
                                color: "var(--warning-text)",
                              }}
                            >
                              {dict.nodes.needsXrayChip}
                            </button>
                          ) : (
                            <span
                              title={dict.chains.xrayBridgeBadge}
                              className="inline-flex shrink-0 items-center rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]"
                            >
                              XRAY
                            </span>
                          ))}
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

                      {/* Col 5: Verified Exit Region */}
                      <div className="nodes-col-exit flex min-w-0 items-center">
                        {chainExit ? (
                          <button
                            type="button"
                            onClick={(e) => openExitDetailsPopover(e, targetId, chainRemarkIso)}
                            title={
                              chainExitMismatch && chainRemarkIso && chainVerifiedIso
                                ? dict.nodes.exitMismatchWarn
                                    .replace("{remark}", chainRemarkIso)
                                    .replace("{actual}", chainVerifiedIso)
                                : `${chainExit.ip}${chainExit.city ? ` (${chainExit.city})` : ""}`
                            }
                            className="relative inline-flex max-w-full items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[var(--text-primary)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] cursor-pointer"
                          >
                            {isProbingChainExit ? (
                              <Loader2
                                className="h-3 w-3 shrink-0 animate-spin text-[var(--accent-focus)]"
                                strokeWidth={1.8}
                              />
                            ) : (
                              <RegionFlag
                                code={chainVerifiedIso ?? chainExit.countryCode ?? "UN"}
                                size="xs"
                              />
                            )}
                            <span className="truncate">{chainVerifiedIso ?? "--"}</span>
                            {chainExitMismatch && (
                              <span
                                aria-hidden="true"
                                className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full ring-1 ring-[var(--bg-surface)]"
                                style={{ backgroundColor: "var(--warning-dot)" }}
                              />
                            )}
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={isProbingChainExit}
                            onClick={(e) => {
                              e.stopPropagation();
                              void onProbeSingleExitIp(targetId);
                            }}
                            title={dict.nodes.exitProbeBtn}
                            aria-label={dict.nodes.exitProbeBtn}
                            className={`group/exit inline-flex h-6 items-center gap-1 rounded-[6px] px-1.5 text-[11.5px] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)] cursor-pointer disabled:cursor-wait ${
                              isMain
                                ? "text-[var(--text-secondary)]"
                                : "text-[var(--text-tertiary)]"
                            }`}
                          >
                            {isProbingChainExit ? (
                              <Loader2
                                className="h-3 w-3 animate-spin text-[var(--accent-focus)]"
                                strokeWidth={1.8}
                              />
                            ) : (
                              <>
                                <span>--</span>
                                <Globe
                                  className="h-3 w-3 opacity-0 transition-opacity group-hover:opacity-75 group-hover/exit:opacity-100"
                                  strokeWidth={1.6}
                                />
                              </>
                            )}
                          </button>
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
                          <div className="flex flex-col items-end justify-center leading-tight">
                            <span className="inline-flex items-center gap-1.5">
                              <SignalBars ms={displayMs} />
                              <span style={{ color: delayColorVar(displayMs) }}>
                                {formatLatency(displayMs)}
                              </span>
                            </span>
                            {chainSpeed?.downMbps != null && (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onRunSpeedTest([targetId]);
                                }}
                                title={dict.nodes.lastSpeedTooltip
                                  .replace("{down}", formatSpeedTooltipValue(chainSpeed.downMbps))
                                  .replace("{up}", formatSpeedTooltipValue(chainSpeed.upMbps))}
                                className="font-mono text-[10px] leading-[13px] font-medium num-tabular text-[var(--accent-focus)] transition-opacity hover:opacity-80 cursor-pointer"
                              >
                                {`\u2193${formatSpeedMini(chainSpeed.downMbps)}`}
                              </button>
                            )}
                          </div>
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
                const displayMs = resolveEffectiveNodeDelay(n, liveMemberDelayByTag);
                const addrText = `${n.server}:${n.port}`;
                const nodeNeedsXray = nodeRequiresXraySidecar(n);
                const xrayMicroTags = nodeXrayMicroTags(n);
                const nodeExit = n.exitIp;
                const remarkIso = parseFlagText(n.remark, n.region).isoCode;
                const verifiedIso = normalizeIsoCode(nodeExit?.countryCode);
                const hasExitMismatch = Boolean(
                  remarkIso && verifiedIso && remarkIso !== verifiedIso,
                );
                const isProbingNodeExit = probingExitTargetId === n.id;
                const isSpeedSelected = batchSpeedMode && selectedSpeedSet.has(n.id);
                const nodeSpeed = n.speedTest;

                return (
                  <div
                    key={n.id}
                    tabIndex={0}
                    onClick={() => {
                      if (batchSpeedMode) toggleSpeedTarget(n.id);
                    }}
                    onDoubleClick={() => {
                      if (!batchSpeedMode) onSelectMainNode(n.id);
                    }}
                    onContextMenu={(e) => openEntryContextMenu(e, entry)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        if (batchSpeedMode) toggleSpeedTarget(n.id);
                        else onSelectMainNode(n.id);
                      }
                    }}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start}px)`,
                      backgroundColor:
                        isSpeedSelected || isMain
                          ? "var(--accent-soft)"
                          : isContextTarget
                            ? "var(--bg-hover)"
                            : undefined,
                    }}
                    className={`group nodes-grid relative border-b border-[var(--border-hairline)] px-4 text-[12.5px] transition-colors cursor-pointer lg:px-5 ${
                      isSpeedSelected || isMain || isContextTarget ? "" : "hover:bg-[var(--bg-hover)]"
                    }`}
                  >
                    <div className="flex min-w-0 flex-col justify-center overflow-hidden">
                      <div className="flex min-w-0 items-center gap-2">
                        {batchSpeedMode ? (
                          <span
                            role="checkbox"
                            aria-checked={isSpeedSelected}
                            className={`flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-[4px] border transition-colors ${
                              isSpeedSelected
                                ? "border-[var(--accent-focus)] bg-[var(--accent-focus)] text-white"
                                : "border-[var(--border-strong)] bg-[var(--bg-surface)]"
                            }`}
                          >
                            {isSpeedSelected && <Check className="h-2.5 w-2.5" strokeWidth={2.5} />}
                          </span>
                        ) : (
                          <span
                            className="h-1.5 w-1.5 shrink-0 rounded-full"
                            style={{
                              backgroundColor: isMain
                                ? "var(--accent-focus)"
                                : "var(--border-strong)",
                            }}
                          />
                        )}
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
                          {addrText}
                        </span>
                      </div>
                    </div>

                    <div className="nodes-col-proto flex min-w-0 items-center gap-1 overflow-hidden">
                      <span className="inline-block shrink-0 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11.5px] font-medium text-[var(--text-primary)]">
                        {PROTO_BADGES[n.protocol]}
                      </span>
                      {nodeNeedsXray && !xrayInfo.installed ? (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onOpenCoreView();
                          }}
                          title={dict.nodes.xrayMissingBanner}
                          className="inline-flex shrink-0 items-center whitespace-nowrap rounded-[5px] border px-1.5 py-0.5 text-[10px] font-medium cursor-pointer"
                          style={{
                            borderColor: "var(--warning-border)",
                            backgroundColor: "var(--warning-bg)",
                            color: "var(--warning-text)",
                          }}
                        >
                          {dict.nodes.needsXrayChip}
                        </button>
                      ) : xrayMicroTags.length > 0 ? (
                        xrayMicroTags.slice(0, 2).map((tag) => (
                          <span
                            key={tag}
                            title={xrayMicroTags.join(" / ")}
                            className="inline-flex shrink-0 items-center whitespace-nowrap rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]"
                          >
                            {tag}
                          </span>
                        ))
                      ) : null}
                    </div>

                    <div
                      className="nodes-col-server min-w-0 truncate font-mono text-[11.5px] text-[var(--text-secondary)]"
                      title={addrText}
                    >
                      {addrText}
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

                    {/* Col 5: Verified Exit Region */}
                    <div className="nodes-col-exit flex min-w-0 items-center">
                      {nodeExit ? (
                        <button
                          type="button"
                          onClick={(e) => openExitDetailsPopover(e, n.id, remarkIso)}
                          title={
                            hasExitMismatch && remarkIso && verifiedIso
                              ? dict.nodes.exitMismatchWarn
                                  .replace("{remark}", remarkIso)
                                  .replace("{actual}", verifiedIso)
                              : `${nodeExit.ip}${nodeExit.city ? ` (${nodeExit.city})` : ""}`
                          }
                          className="relative inline-flex max-w-full items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[var(--text-primary)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] cursor-pointer"
                        >
                          {isProbingNodeExit ? (
                            <Loader2
                              className="h-3 w-3 shrink-0 animate-spin text-[var(--accent-focus)]"
                              strokeWidth={1.8}
                            />
                          ) : (
                            <RegionFlag
                              code={verifiedIso ?? nodeExit.countryCode ?? "UN"}
                              size="xs"
                            />
                          )}
                          <span className="truncate">{verifiedIso ?? "--"}</span>
                          {hasExitMismatch && (
                            <span
                              aria-hidden="true"
                              className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full ring-1 ring-[var(--bg-surface)]"
                              style={{ backgroundColor: "var(--warning-dot)" }}
                            />
                          )}
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={isProbingNodeExit}
                          onClick={(e) => {
                            e.stopPropagation();
                            void onProbeSingleExitIp(n.id);
                          }}
                          title={dict.nodes.exitProbeBtn}
                          aria-label={dict.nodes.exitProbeBtn}
                          className={`group/exit inline-flex h-6 items-center gap-1 rounded-[6px] px-1.5 text-[11.5px] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)] cursor-pointer disabled:cursor-wait ${
                            isMain ? "text-[var(--text-secondary)]" : "text-[var(--text-tertiary)]"
                          }`}
                        >
                          {isProbingNodeExit ? (
                            <Loader2
                              className="h-3 w-3 animate-spin text-[var(--accent-focus)]"
                              strokeWidth={1.8}
                            />
                          ) : (
                            <>
                              <span>--</span>
                              <Globe
                                className="h-3 w-3 opacity-0 transition-opacity group-hover:opacity-75 group-hover/exit:opacity-100"
                                strokeWidth={1.6}
                              />
                            </>
                          )}
                        </button>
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
                      <div className="flex flex-col items-end justify-center leading-tight">
                        <span className="inline-flex items-center gap-1.5">
                          <SignalBars ms={displayMs} />
                          <span style={{ color: delayColorVar(displayMs) }}>
                            {formatLatency(displayMs)}
                          </span>
                        </span>
                        {nodeSpeed?.downMbps != null && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onRunSpeedTest([n.id]);
                            }}
                            title={dict.nodes.lastSpeedTooltip
                              .replace("{down}", formatSpeedTooltipValue(nodeSpeed.downMbps))
                              .replace("{up}", formatSpeedTooltipValue(nodeSpeed.upMbps))}
                            className="font-mono text-[10px] leading-[13px] font-medium num-tabular text-[var(--accent-focus)] transition-opacity hover:opacity-80 cursor-pointer"
                          >
                            {`\u2193${formatSpeedMini(nodeSpeed.downMbps)}`}
                          </button>
                        )}
                      </div>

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
          className="ui-popover pointer-events-none fixed z-50 w-max max-w-[380px] p-2.5"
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

      {/* Desktop Row Context Menu (Unified for Policy Groups, Proxy Chains & Nodes) */}
      {contextMenu && (
        <div
          ref={contextMenuRef}
          role="menu"
          className="ui-popover fixed z-50 min-w-[224px] max-w-[268px] space-y-0.5 p-1.5 text-[12px]"
          style={{ left: `${contextMenu.x}px`, top: `${contextMenu.y}px` }}
          onContextMenu={(e) => e.preventDefault()}
        >
          {contextMenu.entry.kind === "group" ? (
            (() => {
              const grp = contextMenu.entry.group;
              const targetId = `group:${grp.id}`;
              const isMain = targetId === mainNodeId;
              const assignedCount = (ruleUsageMap.get(targetId) ?? []).length;
              return (
                <>
                  <div className="mb-1 flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-2 pb-1.5">
                    <span
                      className="truncate font-medium text-[var(--text-primary)]"
                      title={grp.name}
                    >
                      {grp.name}
                    </span>
                    <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                      {groupKindShortLabels[grp.kind]} {grp.members.length}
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
                    onClick={() => {
                      const pad = 12;
                      const popW = 336;
                      const popH = 340;
                      const x = Math.max(
                        pad,
                        Math.min(contextMenu.x, window.innerWidth - popW - pad),
                      );
                      const placeAbove =
                        contextMenu.y + popH + pad > window.innerHeight &&
                        contextMenu.y - popH - pad > 0;
                      setContextMenu(null);
                      setGroupMembersPopover({
                        groupId: grp.id,
                        x,
                        y: contextMenu.y,
                        placeAbove,
                      });
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <Layers
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.ctxSwitchMember}</span>
                  </button>

                  {onProbeGroupNow && (
                    <button
                      type="button"
                      role="menuitem"
                      disabled={probingGroupId === grp.id || grp.members.length === 0}
                      onClick={() => {
                        setContextMenu(null);
                        void handleProbeGroup(grp.id);
                      }}
                      className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                    >
                      <Activity
                        className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                        strokeWidth={1.5}
                      />
                      <span>{dict.nodes.ctxProbeGroup}</span>
                    </button>
                  )}

                  <button
                    type="button"
                    role="menuitem"
                    disabled={speedTestRunning || grp.members.length === 0}
                    onClick={() => {
                      onRunSpeedTest([targetId]);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    <Zap
                      className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                      strokeWidth={1.6}
                    />
                    <span>{dict.nodes.ctxSpeedTest}</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    disabled={probingExitTargetId === targetId || grp.members.length === 0}
                    onClick={() => {
                      void onProbeSingleExitIp(targetId);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    <Globe
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.exitProbeBtn}</span>
                  </button>

                  {onSaveGroup && (
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setContextMenu(null);
                        openEditGroupModal(grp);
                      }}
                      className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                    >
                      <Pencil
                        className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                        strokeWidth={1.5}
                      />
                      <span>{dict.nodes.ctxEditGroup}</span>
                    </button>
                  )}

                  {onDeleteGroup && (
                    <>
                      <div className="my-1 border-t border-[var(--border-hairline)]" />
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setContextMenu(null);
                          void onDeleteGroup(grp.id);
                        }}
                        className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--danger-bg-hover)] hover:text-[var(--danger-text-on-bg)] cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
                        <span>{dict.nodes.ctxDeleteGroup}</span>
                      </button>
                    </>
                  )}
                </>
              );
            })()
          ) : contextMenu.entry.kind === "chain" ? (
            (() => {
              const chain = contextMenu.entry.chain;
              const targetId = `chain:${chain.id}`;
              const isMain = targetId === mainNodeId;
              const summary = summarizeChainHops(chain, nodeById);
              const assignedCount = (ruleUsageMap.get(targetId) ?? []).length;
              return (
                <>
                  <div className="mb-1 flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-2 pb-1.5">
                    <div
                      className="min-w-0 flex-1"
                      title={parseFlagText(chain.name).cleanText}
                    >
                      <NodeLabel
                        remark={chain.name}
                        size="sm"
                        className="font-medium text-[var(--text-primary)]"
                      />
                    </div>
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

                  <button
                    type="button"
                    role="menuitem"
                    disabled={speedTestRunning}
                    onClick={() => {
                      onRunSpeedTest([targetId]);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    <Zap
                      className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                      strokeWidth={1.6}
                    />
                    <span>{dict.nodes.ctxSpeedTest}</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    disabled={probingExitTargetId === targetId}
                    onClick={() => {
                      void onProbeSingleExitIp(targetId);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    <Globe
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.exitProbeBtn}</span>
                  </button>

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

                  <button
                    type="button"
                    role="menuitem"
                    disabled={speedTestRunning}
                    onClick={() => {
                      onRunSpeedTest([node.id]);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    <Zap
                      className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                      strokeWidth={1.6}
                    />
                    <span>{dict.nodes.ctxSpeedTest}</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    disabled={probingExitTargetId === node.id}
                    onClick={() => {
                      void onProbeSingleExitIp(node.id);
                      setContextMenu(null);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
                  >
                    <Globe
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.nodes.exitProbeBtn}</span>
                  </button>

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
        initialSubId={focusedSubId}
        dict={dict}
        subscriptions={subscriptions}
        subscriptionUndos={subscriptionUndos}
        refreshingSubId={refreshingSubId}
        undoingSubId={undoingSubId}
        failedSubIds={failedSubIds}
        onClose={() => {
          setShowSubs(false);
          setFocusedSubId(null);
        }}
        onRefresh={handleSubRefresh}
        onUndo={handleSubUndo}
        onImport={onImportSubscription}
        onUpdate={handleUpdateSubscriptionWithOrder}
        onDelete={(id, deleteNodes) => onDeleteSubscription(id, deleteNodes)}
      />

      {/* Verified Exit IP Details Popover */}
      {exitPopover &&
        activeExitPopoverTarget &&
        (() => {
          const exitIp = activeExitPopoverTarget.exitIp;
          const verifiedIso = normalizeIsoCode(exitIp.countryCode);
          const hasMismatch = Boolean(
            exitPopover.remarkIso && verifiedIso && exitPopover.remarkIso !== verifiedIso,
          );
          const locationParts = [exitIp.country, exitIp.region, exitIp.city].filter(
            (part, idx, arr) => Boolean(part) && arr.indexOf(part) === idx,
          );
          const locationText =
            locationParts.length > 0 ? locationParts.join(" \u00b7 ") : dict.nodes.exitUnknownLocation;
          const ipFamily = exitIp.ip.includes(":") ? "IPv6" : "IPv4";
          const ispText =
            exitIp.isp && exitIp.org && exitIp.org !== exitIp.isp
              ? `${exitIp.isp} (${exitIp.org})`
              : exitIp.isp || exitIp.org || "--";
          const checkedAgo = formatRelativeCheckedAt(exitIp.checkedAt, {
            justNow: dict.nodes.exitJustNow,
            minutesAgo: dict.nodes.exitMinutesAgo,
            hoursAgo: dict.nodes.exitHoursAgo,
            daysAgo: dict.nodes.exitDaysAgo,
          });
          const isProbingThis = probingExitTargetId === exitPopover.targetId;

          return (
            <div
              ref={exitPopoverRef}
              role="dialog"
              aria-label={dict.nodes.exitPopoverTitle}
              className="ui-popover fixed z-50 w-[min(344px,calc(100vw-24px))] space-y-3 p-3.5 text-[12px]"
              style={{
                left: `${exitPopover.x}px`,
                top: `${exitPopover.y}px`,
                transform: exitPopover.placeAbove ? "translateY(-100%)" : undefined,
              }}
              onClick={(e) => e.stopPropagation()}
            >
              {/* Header: Flag + Location + Close */}
              <div className="flex items-start justify-between gap-2 border-b border-[var(--border-hairline)] pb-2.5">
                <div className="flex min-w-0 items-center gap-2">
                  <RegionFlag code={verifiedIso ?? exitIp.countryCode ?? "UN"} size="md" />
                  <div className="min-w-0">
                    <div className="break-words font-semibold leading-snug text-[var(--text-primary)]" title={locationText}>
                      {locationText}
                    </div>
                    <div
                      className="break-words text-[11px] leading-snug text-[var(--text-secondary)]"
                      title={activeExitPopoverTarget.name}
                    >
                      {activeExitPopoverTarget.name}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  aria-label={dict.nodes.cancel}
                  onClick={() => setExitPopover(null)}
                  className="ui-btn-ghost h-6 w-6 shrink-0 p-0 text-[var(--text-secondary)]"
                >
                  <X className="h-3.5 w-3.5" strokeWidth={1.6} />
                </button>
              </div>

              {/* Remark vs Verified Exit Mismatch Callout */}
              {hasMismatch && exitPopover.remarkIso && verifiedIso && (
                <div
                  className="flex items-start gap-2 rounded-[8px] border px-2.5 py-2 text-[11.5px]"
                  style={{
                    borderColor: "var(--warning-border)",
                    backgroundColor: "var(--warning-bg)",
                    color: "var(--warning-text)",
                  }}
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
                  <span>
                    {dict.nodes.exitMismatchWarn
                      .replace("{remark}", exitPopover.remarkIso)
                      .replace("{actual}", verifiedIso)}
                  </span>
                </div>
              )}

              {/* Details Grid */}
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-[11px] text-[var(--text-secondary)]">
                    {dict.nodes.exitIpLabel}
                  </span>
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="truncate font-mono text-[12px] font-medium text-[var(--text-primary)] num-tabular">
                      {exitIp.ip}
                    </span>
                    <span className="shrink-0 rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1 py-0.2 font-mono text-[10px] text-[var(--text-secondary)]">
                      {ipFamily}
                    </span>
                    <button
                      type="button"
                      onClick={() => onCopyText(exitIp.ip)}
                      aria-label={dict.nodes.exitIpLabel}
                      title={dict.nodes.exitIpLabel}
                      className="ui-btn-ghost h-5 w-5 shrink-0 p-0 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    >
                      <Copy className="h-3 w-3" strokeWidth={1.6} />
                    </button>
                  </div>
                </div>

                <div className="flex items-start justify-between gap-2">
                  <span className="shrink-0 text-[11px] text-[var(--text-secondary)]">
                    {dict.nodes.exitIspLabel}
                  </span>
                  <span
                    className="min-w-0 truncate text-right text-[11.5px] text-[var(--text-primary)]"
                    title={ispText}
                  >
                    {ispText}
                  </span>
                </div>

                {exitIp.asn && (
                  <div className="flex items-center justify-between gap-2">
                    <span className="shrink-0 text-[11px] text-[var(--text-secondary)]">
                      {dict.nodes.exitAsnLabel}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-[11.5px] text-[var(--text-primary)] num-tabular">
                        {exitIp.asn}
                      </span>
                      {exitIp.ipType &&
                        exitIp.ipType.trim().toLowerCase() !== ipFamily.toLowerCase() && (
                          <span className="rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1 py-0.2 text-[10px] text-[var(--text-secondary)]">
                            {exitIp.ipType}
                          </span>
                        )}
                    </div>
                  </div>
                )}

                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-[11px] text-[var(--text-secondary)]">
                    {dict.nodes.exitProviderLabel}
                  </span>
                  <span className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                    {formatExitProviderLabel(exitIp.provider, dict.settings.exitIpProviderCustom)}
                    {checkedAgo ? ` \u00b7 ${checkedAgo}` : ""}
                  </span>
                </div>
              </div>

              {/* Footer Actions */}
              <div className="flex items-center justify-between gap-2 border-t border-[var(--border-hairline)] pt-2.5">
                <button
                  type="button"
                  disabled={isProbingThis}
                  onClick={() => void onProbeSingleExitIp(exitPopover.targetId)}
                  className="ui-btn-secondary h-7 flex-1 justify-center text-[11.5px]"
                >
                  <RefreshCw
                    className={`h-3 w-3 ${isProbingThis ? "animate-spin text-[var(--accent-focus)]" : ""}`}
                    strokeWidth={1.6}
                  />
                  {isProbingThis ? dict.nodes.exitProbing : dict.nodes.exitRecheckBtn}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setExitPopover(null);
                    onOpenExitIpSettings();
                  }}
                  className="ui-btn-ghost h-7 px-2.5 text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                >
                  <Settings2 className="h-3 w-3" strokeWidth={1.6} />
                  {dict.nodes.exitChangeApiBtn}
                </button>
              </div>
            </div>
          );
        })()}

      {/* Table Header Right-Click Context Menu (Auto-Fit Column Widths) */}
      {headerMenu && (
        <div
          ref={headerMenuRef}
          role="menu"
          className="ui-popover fixed z-50 min-w-[216px] space-y-0.5 p-1.5 text-[12px]"
          style={{ left: `${headerMenu.x}px`, top: `${headerMenu.y}px` }}
          onContextMenu={(e) => e.preventDefault()}
        >
          {headerMenu.col !== "name" && (
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                if (headerMenu.col !== "name") {
                  handleAutoFitSingleColumn(headerMenu.col);
                }
                setHeaderMenu(null);
              }}
              className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
            >
              <Columns3 className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.5} />
              <span>{dict.nodes.autoFitThisColumn}</span>
            </button>
          )}
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              handleAutoFitAllColumns();
              setHeaderMenu(null);
            }}
            className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
          >
            <Columns3 className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]" strokeWidth={1.5} />
            <span>{dict.nodes.autoFitAllColumns}</span>
          </button>
          <div className="my-1 border-t border-[var(--border-hairline)]" />
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              handleResetColumnWidths();
              setHeaderMenu(null);
            }}
            className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            <span>{dict.nodes.resetColumnWidths}</span>
          </button>
        </div>
      )}

      {/* Subscription Tab Right-Click Context Menu */}
      {subTabMenu && (
        <div
          ref={subTabMenuRef}
          role="menu"
          className="ui-popover fixed z-50 min-w-[208px] space-y-0.5 p-1.5 text-[12px]"
          style={{ left: `${subTabMenu.x}px`, top: `${subTabMenu.y}px` }}
          onContextMenu={(e) => e.preventDefault()}
        >
          <div className="mb-1 flex items-center gap-1.5 border-b border-[var(--border-hairline)] px-2 pb-1.5">
            <Link2 className="h-3 w-3 shrink-0 text-[var(--accent-focus)]" strokeWidth={1.7} />
            <span
              className="truncate font-medium text-[var(--text-primary)]"
              title={subTabMenu.sub.name}
            >
              {subTabMenu.sub.name}
            </span>
          </div>
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              openSubEditCard(subTabMenu.sub.id);
              setSubTabMenu(null);
            }}
            className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
          >
            <SlidersHorizontal
              className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
              strokeWidth={1.5}
            />
            <span>{dict.nodes.subTabCtxEdit}</span>
          </button>
          <button
            type="button"
            role="menuitem"
            disabled={refreshingSubId === subTabMenu.sub.id}
            onClick={() => {
              void handleSubRefresh(subTabMenu.sub.id);
              setSubTabMenu(null);
            }}
            className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw
              className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
              strokeWidth={1.5}
            />
            <span>{dict.nodes.subTabCtxRefresh}</span>
          </button>
          <div className="my-1 border-t border-[var(--border-hairline)]" />
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              void onDeleteSubscription(subTabMenu.sub.id, true);
              setSubTabMenu(null);
            }}
            className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--danger-bg-hover)] hover:text-[var(--danger-text-on-bg)] cursor-pointer"
          >
            <Trash2 className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            <span>{dict.nodes.subTabCtxDelete}</span>
          </button>
        </div>
      )}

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
          className={`pointer-events-none fixed z-50 inline-flex select-none whitespace-nowrap items-center gap-1.5 rounded-[9px] px-2.5 py-1 text-[12px] font-medium shadow-lg ring-2 ring-[var(--accent-focus)]/40 ${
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
          <span className="shrink-0 whitespace-nowrap">{activeTabDrag.group}</span>
          <span className="shrink-0 font-mono text-[11.5px] opacity-75 num-tabular">
            {activeTabDrag.count}
          </span>
        </div>
      )}

      {/* Floating Policy Group Member Quick-Switcher Popover */}
      {groupMembersPopover &&
        (() => {
          const grp = outboundGroups.find((g) => g.id === groupMembersPopover.groupId);
          if (!grp) return null;
          const live = groupStateById.get(grp.id) ?? null;
          const summary = resolveOutboundGroupSummary(
            grp,
            live,
            nodeById,
            chainById,
            coreRunning,
          );
          const autoTag = autoGroupTag(grp.id);
          const canSelect =
            coreRunning &&
            Boolean(onSelectGroupMember) &&
            (grp.kind === "fallback" || grp.kind === "selector" || grp.kind === "auto_selector");
          return (
            <div
              ref={groupMembersPopoverRef}
              role="dialog"
              aria-label={dict.nodes.groupMembersTitle}
              className="ui-popover fixed z-50 w-[min(520px,calc(100vw-24px))] space-y-2.5 p-3 text-[12px]"
              style={{
                left: `${groupMembersPopover.x}px`,
                top: `${groupMembersPopover.y}px`,
                transform: groupMembersPopover.placeAbove ? "translateY(-100%)" : undefined,
              }}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center justify-between gap-2 border-b border-[var(--border-hairline)] pb-2">
                <div className="flex min-w-0 items-center gap-1.5">
                  {grp.region && grp.region !== "OTHER" ? (
                    <RegionFlag code={grp.region} size="xs" />
                  ) : (
                    <Layers
                      className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                      strokeWidth={1.6}
                    />
                  )}
                  <span className="truncate font-semibold text-[var(--text-primary)]" title={grp.name}>
                    {grp.name}
                  </span>
                  <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.2 text-[10.5px] font-medium text-[var(--text-secondary)]">
                    {groupKindFullLabels[grp.kind]}
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-0.5">
                  {onProbeGroupNow && grp.members.length > 0 && (
                    <button
                      type="button"
                      disabled={probingGroupId === grp.id}
                      onClick={() => void handleProbeGroup(grp.id)}
                      title={dict.routing.groupProbeNow}
                      aria-label={dict.routing.groupProbeNow}
                      className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)]"
                    >
                      <Activity
                        className={`h-3.5 w-3.5 ${
                          probingGroupId === grp.id ? "animate-pulse text-[var(--accent-focus)]" : ""
                        }`}
                        strokeWidth={1.6}
                      />
                    </button>
                  )}
                  {onSaveGroup && (
                    <button
                      type="button"
                      onClick={() => {
                        setGroupMembersPopover(null);
                        openEditGroupModal(grp);
                      }}
                      title={dict.nodes.ctxEditGroup}
                      aria-label={dict.nodes.ctxEditGroup}
                      className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)]"
                    >
                      <Pencil className="h-3.5 w-3.5" strokeWidth={1.5} />
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setGroupMembersPopover(null)}
                    aria-label={dict.nodes.cancel}
                    className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)]"
                  >
                    <X className="h-3.5 w-3.5" strokeWidth={1.6} />
                  </button>
                </div>
              </div>

              <div className="max-h-[min(380px,calc(100dvh-160px))] space-y-1 overflow-y-auto overscroll-contain pr-0.5">
                {grp.kind === "auto_selector" && canSelect && onSelectGroupMember && (
                  <button
                    type="button"
                    disabled={switchingGroupKey !== null}
                    onClick={async () => {
                      const key = `${grp.id}:${autoTag}`;
                      setSwitchingGroupKey(key);
                      try {
                        await onSelectGroupMember(grp.id, autoTag);
                      } finally {
                        setSwitchingGroupKey(null);
                      }
                    }}
                    className={`flex w-full items-center justify-between gap-2 rounded-[8px] border px-2.5 py-1.5 text-left text-[11.5px] font-medium transition-colors cursor-pointer ${
                      live?.activeMember === autoTag
                        ? "border-[var(--accent-primary)] bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                        : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
                    }`}
                  >
                    <span>{dict.routing.groupAutoOption}</span>
                    {live?.activeMember === autoTag && <Check className="h-3.5 w-3.5" strokeWidth={2} />}
                  </button>
                )}

                {summary.members.map((m, idx) => {
                  const isFailed = m.isUnhealthy || (m.effectiveDelay != null && m.effectiveDelay < 0);
                  const key = `${grp.id}:${m.outboundTag}`;
                  return (
                    <button
                      key={`${m.raw}-${idx}`}
                      type="button"
                      disabled={!canSelect || switchingGroupKey !== null}
                      title={`${m.info.label} | ${m.info.proto} | ${formatLatency(m.effectiveDelay)}`}
                      onClick={async () => {
                        if (!canSelect || !onSelectGroupMember) return;
                        setSwitchingGroupKey(key);
                        try {
                          await onSelectGroupMember(grp.id, m.outboundTag);
                        } finally {
                          setSwitchingGroupKey(null);
                        }
                      }}
                      className={`flex w-full items-center justify-between gap-3 rounded-[8px] border px-2.5 py-1.5 text-left text-[11.5px] transition-colors ${
                        canSelect ? "cursor-pointer" : "cursor-default"
                      } ${
                        m.isActive
                          ? "border-[var(--accent-focus)] bg-[var(--accent-soft)] font-medium text-[var(--text-primary)]"
                          : m.isUnhealthy
                            ? "border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-text-on-bg)] opacity-85"
                            : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
                      }`}
                    >
                      <span className="flex min-w-0 flex-1 items-center gap-1.5">
                        {grp.kind === "fallback" && (
                          <span className="w-5 shrink-0 font-mono text-[10px] text-[var(--text-secondary)] num-tabular">
                            #{idx + 1}
                          </span>
                        )}
                        <span
                          className="h-1.5 w-1.5 shrink-0 rounded-full"
                          style={{
                            backgroundColor: isFailed
                              ? "var(--danger-dot)"
                              : m.isActive
                                ? "var(--success-dot)"
                                : m.effectiveDelay != null && m.effectiveDelay > 0
                                  ? delayColorVar(m.effectiveDelay)
                                  : "var(--text-tertiary)",
                          }}
                        />
                        {m.info.isChain ? (
                          <>
                            <Waypoints
                              className="h-3 w-3 shrink-0 text-[var(--accent-focus)]"
                              strokeWidth={1.6}
                            />
                            {m.info.region && <RegionFlag code={m.info.region} size="xs" />}
                          </>
                        ) : m.info.region ? (
                          <RegionFlag code={m.info.region} size="xs" />
                        ) : null}
                        <span
                          className={`min-w-0 break-words leading-snug ${m.isUnhealthy ? "line-through" : ""}`}
                        >
                          {m.info.label}
                        </span>
                      </span>
                      <span className="flex shrink-0 items-center gap-1.5 font-mono text-[10.5px] num-tabular">
                        <span className="min-w-[44px] text-right text-[var(--text-secondary)]">
                          {m.info.proto}
                        </span>
                        <span
                          className="min-w-[46px] text-right font-medium"
                          style={{
                            color: m.isUnhealthy
                              ? "var(--danger-text-on-bg)"
                              : delayColorVar(m.effectiveDelay),
                          }}
                        >
                          {formatLatency(m.effectiveDelay)}
                        </span>
                        <span className="inline-flex w-3.5 shrink-0 items-center justify-center">
                          {m.isActive && (
                            <Check className="h-3 w-3 text-[var(--accent-focus)]" strokeWidth={2} />
                          )}
                        </span>
                      </span>
                    </button>
                  );
                })}
              </div>

              <div className="flex items-center justify-between gap-2 border-t border-[var(--border-hairline)] pt-2 text-[11px] text-[var(--text-secondary)]">
                <span className="truncate">
                  {!coreRunning
                    ? dict.nodes.groupCoreStoppedHint
                    : grp.kind !== "selector"
                      ? dict.routing.groupIntervalMeta.replace(
                          "{interval}",
                          grp.interval || (grp.kind === "fallback" ? "30s" : "3m"),
                        )
                      : groupKindFullLabels[grp.kind]}
                </span>
                {summary.measuredCount > 0 && (
                  <span className="shrink-0 font-mono num-tabular">
                    {dict.routing.groupHealthSummary
                      .replace("{healthy}", String(summary.healthyCount))
                      .replace("{total}", String(grp.members.length))}
                  </span>
                )}
              </div>
            </div>
          );
        })()}

      {/* Policy Group Create / Edit Modal */}
      {onSaveGroup && (
        <OutboundGroupEditorModal
          open={groupModalOpen}
          dict={dict}
          nodes={nodes}
          chains={chains}
          groups={outboundGroups}
          groupStates={groupStates}
          coreRunning={coreRunning}
          editingGroup={editingGroup}
          seedMachine={seedGroupMachine}
          onSaveGroup={onSaveGroup}
          onClose={() => setGroupModalOpen(false)}
        />
      )}

      {/* Right-Click Multi-Select Routing Assignment Modal */}
      <NodeRoutingAssignModal
        open={Boolean(assignTarget)}
        dict={dict}
        target={assignTarget}
        nodes={nodes}
        chains={chains}
        groups={outboundGroups}
        groupStates={groupStates}
        coreRunning={coreRunning}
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
