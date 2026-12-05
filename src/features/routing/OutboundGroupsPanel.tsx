import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  Layers,
  Pencil,
  Plus,
  Search,
  Server,
  ShieldAlert,
  Sparkles,
  Star,
  Trash2,
  Waypoints,
  X,
} from "lucide-react";
import { RegionFlag, parseFlagText } from "../../components/RegionFlag";
import type { Dict } from "../../i18n";
import type {
  LiveGroupStatus,
  NodeIR,
  OutboundGroup,
  OutboundGroupKind,
  ProxyChain,
  SimpleRoutingRule,
} from "../../types";
import { groupEntriesByDimension } from "../../utils/nodeGrouping";
import {
  delayColorVar,
  formatLatency,
  PROTO_BADGES,
  type NodesListEntry,
} from "../../utils/nodes";

interface OutboundGroupsPanelProps {
  dict: Dict;
  nodes: NodeIR[];
  chains: ProxyChain[];
  groups: OutboundGroup[];
  groupStates: LiveGroupStatus[];
  rules: SimpleRoutingRule[];
  mainNodeId?: string | null;
  coreRunning: boolean;
  onSaveGroup: (group: OutboundGroup) => Promise<void>;
  onDeleteGroup: (id: string) => Promise<void>;
  onSelectGroupMember: (groupId: string, member: string) => Promise<void>;
  onProbeGroupNow: (groupId: string) => Promise<void>;
  onSelectMainNode: (id: string) => void;
}

const FALLBACK_INTERVALS = ["15s", "30s", "1m", "3m"];
const URLTEST_INTERVALS = ["1m", "3m", "5m", "10m"];

function failoverProtocolRank(node: NodeIR): number {
  const transport = (node.transport?.transportType ?? "").trim().toLowerCase();
  const isWsOrCdn =
    transport === "ws" ||
    transport === "httpupgrade" ||
    transport === "grpc" ||
    /\bcf[-_\s]?|ws80|wss\b/i.test(node.remark);
  if (isWsOrCdn) return 60;
  switch (node.protocol) {
    case "hysteria2":
      return 10;
    case "tuic":
      return 20;
    case "anytls":
      return 30;
    case "vless":
      return node.tls?.realityPublicKey ? 35 : 40;
    case "trojan":
      return 42;
    case "shadowsocks":
      return 45;
    case "vmess":
      return 50;
    case "wireguard":
      return 55;
    default:
      return 70;
  }
}

function cleanMemberId(raw: string): string {
  const t = raw.trim();
  return t.startsWith("node:") ? t.slice("node:".length) : t;
}

function memberToOutboundTag(raw: string): string {
  const t = raw.trim();
  if (t.startsWith("chain:")) {
    const clean = t
      .slice("chain:".length)
      .replace(/[^a-zA-Z0-9_-]/g, "-")
      .replace(/^-+|-+$/g, "");
    return clean ? `chain-${clean}` : "chain-default";
  }
  if (t.startsWith("group:")) {
    const clean = t
      .slice("group:".length)
      .replace(/[^a-zA-Z0-9_-]/g, "-")
      .replace(/^-+|-+$/g, "");
    return clean.startsWith("grp-") ? clean : clean ? `grp-${clean}` : "grp-default";
  }
  return cleanMemberId(t);
}

function autoGroupTag(groupId: string): string {
  const clean = groupId
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, "-")
    .replace(/^-+|-+$/g, "");
  const base = clean.startsWith("grp-") ? clean : clean ? `grp-${clean}` : "grp-default";
  return `auto-${base}`;
}

export function OutboundGroupsPanel({
  dict,
  nodes,
  chains,
  groups,
  groupStates,
  rules,
  mainNodeId,
  coreRunning,
  onSaveGroup,
  onDeleteGroup,
  onSelectGroupMember,
  onProbeGroupNow,
  onSelectMainNode,
}: OutboundGroupsPanelProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [nameDraft, setNameDraft] = useState("");
  const [kindDraft, setKindDraft] = useState<OutboundGroupKind>("fallback");
  const [intervalDraft, setIntervalDraft] = useState("30s");
  const [toleranceDraft, setToleranceDraft] = useState("50");
  const [autoFailbackDraft, setAutoFailbackDraft] = useState(true);
  const [regionDraft, setRegionDraft] = useState<string | null>(null);
  const [machineDraft, setMachineDraft] = useState<string | null>(null);
  const [membersDraft, setMembersDraft] = useState<string[]>([]);
  const [pickerQuery, setPickerQuery] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [probingGroupId, setProbingGroupId] = useState<string | null>(null);
  const [switchingKey, setSwitchingKey] = useState<string | null>(null);

  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const chainMap = useMemo(() => new Map(chains.map((c) => [c.id, c])), [chains]);
  const stateMap = useMemo(
    () => new Map(groupStates.map((s) => [s.groupId, s])),
    [groupStates],
  );

  // Detect multi-protocol machines (2+ nodes) for 1-click failover quick-fill.
  const machineBuckets = useMemo(() => {
    const entries: NodesListEntry[] = nodes.map((node) => ({ kind: "node", node }));
    const grouped = groupEntriesByDimension(entries, "machine", "", {
      regionNames: dict.routing.regions as Record<string, string>,
      otherLabel: dict.nodes.groupOther,
      chainsLabel: dict.nodes.groupChains,
    });
    return grouped.sections
      .filter((sec) => sec.nodeIds.length >= 2)
      .map((sec) => {
        const sortedNodes = sec.nodeIds
          .map((id) => nodeMap.get(id))
          .filter((n): n is NodeIR => Boolean(n))
          .sort((a, b) => {
            const rankDiff = failoverProtocolRank(a) - failoverProtocolRank(b);
            if (rankDiff !== 0) return rankDiff;
            return a.remark.localeCompare(b.remark);
          });
        return {
          key: sec.key,
          label: sec.label,
          region: sec.regionCode ?? sortedNodes[0]?.region ?? null,
          nodes: sortedNodes,
        };
      });
  }, [dict.nodes.groupChains, dict.nodes.groupOther, dict.routing.regions, nodes, nodeMap]);

  const ruleRefCountMap = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of rules) {
      if (r.target.startsWith("group:")) {
        const gid = r.target.slice("group:".length);
        counts.set(gid, (counts.get(gid) ?? 0) + 1);
      }
    }
    return counts;
  }, [rules]);

  useEffect(() => {
    if (!modalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setModalOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [modalOpen]);

  const openCreateModal = (seedMachine?: (typeof machineBuckets)[number]) => {
    setEditingId(null);
    setKindDraft("fallback");
    setIntervalDraft("30s");
    setToleranceDraft("50");
    setAutoFailbackDraft(true);
    setPickerQuery("");
    setFormError(null);
    if (seedMachine) {
      setNameDraft(`${seedMachine.label} ${dict.routing.groupKindFallback}`);
      setRegionDraft(seedMachine.region);
      setMachineDraft(seedMachine.label);
      setMembersDraft(seedMachine.nodes.map((n) => n.id));
    } else {
      setNameDraft("");
      setRegionDraft(null);
      setMachineDraft(null);
      setMembersDraft([]);
    }
    setModalOpen(true);
  };

  const openEditModal = (group: OutboundGroup) => {
    setEditingId(group.id);
    setNameDraft(group.name);
    setKindDraft(group.kind);
    setIntervalDraft(
      group.interval || (group.kind === "fallback" ? "30s" : "3m"),
    );
    setToleranceDraft(String(group.tolerance ?? 50));
    setAutoFailbackDraft(group.autoFailback !== false);
    setRegionDraft(group.region ?? null);
    setMachineDraft(group.machineId ?? null);
    setMembersDraft(group.members.map(cleanMemberId));
    setPickerQuery("");
    setFormError(null);
    setModalOpen(true);
  };

  const applyMachineQuickFill = (bucket: (typeof machineBuckets)[number]) => {
    setMembersDraft(bucket.nodes.map((n) => n.id));
    setRegionDraft(bucket.region);
    setMachineDraft(bucket.label);
    if (!nameDraft.trim()) {
      setNameDraft(`${bucket.label} ${dict.routing.groupKindFallback}`);
    }
    setFormError(null);
  };

  const toggleMember = (memberId: string) => {
    setMembersDraft((prev) =>
      prev.includes(memberId)
        ? prev.filter((x) => x !== memberId)
        : [...prev, memberId],
    );
    setFormError(null);
  };

  const moveMember = (index: number, delta: -1 | 1) => {
    setMembersDraft((prev) => {
      const target = index + delta;
      if (target < 0 || target >= prev.length) return prev;
      const next = prev.slice();
      const [item] = next.splice(index, 1);
      next.splice(target, 0, item);
      return next;
    });
  };

  const handleSave = async () => {
    const cleanName = nameDraft.trim();
    if (!cleanName) {
      setFormError(dict.routing.groupErrEmptyName);
      return;
    }
    if (membersDraft.length === 0) {
      setFormError(dict.routing.groupErrEmptyMembers);
      return;
    }

    const firstNode = membersDraft
      .map((m) => nodeMap.get(cleanMemberId(m)))
      .find((n): n is NodeIR => Boolean(n));
    const resolvedRegion =
      regionDraft || (firstNode && firstNode.region !== "OTHER" ? firstNode.region : null);
    const tolNum = Number.parseInt(toleranceDraft, 10);
    const safeTol = Number.isFinite(tolNum) ? Math.min(2000, Math.max(10, tolNum)) : 50;

    const existing = editingId ? groups.find((g) => g.id === editingId) ?? null : null;
    const slug = cleanName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 28);
    const id = existing
      ? existing.id
      : `${slug || "group"}-${Date.now().toString(36).slice(-4)}`;

    const payload: OutboundGroup = {
      id,
      name: cleanName,
      kind: kindDraft,
      members: membersDraft,
      defaultMember: kindDraft === "fallback" ? membersDraft[0] : existing?.defaultMember ?? null,
      machineId: machineDraft ?? existing?.machineId ?? null,
      lane: existing?.lane ?? null,
      region: resolvedRegion,
      urltestUrl: existing?.urltestUrl ?? null,
      interval: kindDraft === "selector" ? null : intervalDraft,
      tolerance:
        kindDraft === "urltest" || kindDraft === "auto_selector" ? safeTol : null,
      autoFailback: kindDraft === "fallback" ? autoFailbackDraft : true,
      managedBy: existing?.managedBy ?? null,
    };

    setSaving(true);
    try {
      await onSaveGroup(payload);
      setModalOpen(false);
    } finally {
      setSaving(false);
    }
  };

  const describeMember = (raw: string) => {
    const clean = cleanMemberId(raw);
    if (clean.startsWith("chain:")) {
      const c = chainMap.get(clean.slice("chain:".length));
      return {
        label: c?.name ?? clean,
        proto: c ? `${c.hops.length}H` : "CHAIN",
        region: null as string | null,
        delay: c?.realDelayMs ?? null,
        isChain: true,
      };
    }
    const n = nodeMap.get(clean);
    if (!n) {
      return {
        label: clean,
        proto: "NODE",
        region: null as string | null,
        delay: null as number | null,
        isChain: false,
      };
    }
    const parsed = parseFlagText(n.remark, n.region);
    return {
      label: parsed.cleanText,
      proto: PROTO_BADGES[n.protocol] ?? n.protocol.toUpperCase(),
      region: parsed.isoCode ?? (n.region !== "OTHER" ? n.region : null),
      delay: n.realDelayMs ?? null,
      isChain: false,
    };
  };

  const kindLabel = (kind: OutboundGroupKind): string => {
    switch (kind) {
      case "fallback":
        return dict.routing.groupKindFallback;
      case "urltest":
        return dict.routing.groupKindUrltest;
      case "auto_selector":
        return dict.routing.groupKindAutoSelector;
      case "selector":
        return dict.routing.groupKindSelector;
    }
  };

  const filteredPickerNodes = useMemo(() => {
    const q = pickerQuery.trim().toLowerCase();
    if (!q) return nodes;
    return nodes.filter(
      (n) =>
        n.remark.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q) ||
        n.group.toLowerCase().includes(q) ||
        n.region.toLowerCase().includes(q),
    );
  }, [nodes, pickerQuery]);

  const filteredPickerChains = useMemo(() => {
    const q = pickerQuery.trim().toLowerCase();
    if (!q) return chains;
    return chains.filter((c) => c.name.toLowerCase().includes(q));
  }, [chains, pickerQuery]);

  const strategyCards: Array<{
    kind: OutboundGroupKind;
    title: string;
    desc: string;
  }> = [
    {
      kind: "fallback",
      title: dict.routing.groupKindFallback,
      desc: dict.routing.groupKindFallbackDesc,
    },
    {
      kind: "urltest",
      title: dict.routing.groupKindUrltest,
      desc: dict.routing.groupKindUrltestDesc,
    },
    {
      kind: "auto_selector",
      title: dict.routing.groupKindAutoSelector,
      desc: dict.routing.groupKindAutoSelectorDesc,
    },
    {
      kind: "selector",
      title: dict.routing.groupKindSelector,
      desc: dict.routing.groupKindSelectorDesc,
    },
  ];

  return (
    <div className="ui-card w-full overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2.5">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Layers className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]" strokeWidth={1.6} />
            <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">
              {dict.routing.groupsTitle}
            </span>
            <span className="rounded-full border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10.5px] num-tabular text-[var(--text-secondary)]">
              {groups.length}
            </span>
          </div>
          <div className="mt-0.5 text-[11.5px] text-[var(--text-secondary)]">
            {dict.routing.groupsSubtitle}
          </div>
        </div>
        <button
          type="button"
          onClick={() => openCreateModal()}
          className="ui-btn-secondary h-7.5 shrink-0 px-2.5 text-[12px]"
        >
          <Plus className="h-3.5 w-3.5" strokeWidth={1.7} />
          {dict.routing.groupsAddBtn}
        </button>
      </div>

      {groups.length === 0 ? (
        <div className="space-y-3 px-4 py-4">
          <div className="space-y-1 text-center">
            <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
              {dict.routing.groupsEmptyTitle}
            </div>
            <div className="mx-auto max-w-2xl text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
              {dict.routing.groupsEmptyDesc}
            </div>
          </div>

          {machineBuckets.length > 0 && (
            <div className="flex flex-wrap items-center justify-center gap-1.5 pt-0.5">
              <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-secondary)]">
                <Sparkles className="h-3 w-3 text-[var(--accent-focus)]" strokeWidth={1.6} />
                {dict.routing.groupQuickMachineLabel}:
              </span>
              {machineBuckets.slice(0, 6).map((bucket) => (
                <button
                  key={bucket.key}
                  type="button"
                  onClick={() => openCreateModal(bucket)}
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
      ) : (
        <div className={`grid grid-cols-1 gap-2.5 p-3.5 ${groups.length > 1 ? "lg:grid-cols-2" : ""}`}>
          {groups.map((group) => {
            const live = stateMap.get(group.id) ?? null;
            const autoTag = autoGroupTag(group.id);
            const activeTag =
              live?.activeMember === autoTag
                ? live.autoWinner ?? live.activeMember
                : live?.activeMember ?? null;
            const unhealthySet = new Set(live?.unhealthyMembers ?? []);
            const isMain = mainNodeId === `group:${group.id}`;
            const refCount = ruleRefCountMap.get(group.id) ?? 0;
            const isProbing = probingGroupId === group.id;
            const canSelectMember =
              coreRunning &&
              (group.kind === "fallback" ||
                group.kind === "selector" ||
                group.kind === "auto_selector");
            const activeDesc = activeTag ? describeMember(activeTag) : null;

            return (
              <div
                key={group.id}
                className="flex flex-col justify-between gap-2.5 rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3"
              >
                {/* Header */}
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {group.region && group.region !== "OTHER" ? (
                        <RegionFlag code={group.region} size="xs" />
                      ) : (
                        <Layers
                          className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                          strokeWidth={1.6}
                        />
                      )}
                      <span
                        className="truncate text-[13px] font-semibold text-[var(--text-primary)]"
                        title={group.name}
                      >
                        {group.name}
                      </span>
                      <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--text-secondary)]">
                        {kindLabel(group.kind)}
                      </span>
                      {live?.failedOver && (
                        <span
                          className="inline-flex items-center gap-1 rounded-[5px] border px-1.5 py-0.5 text-[10.5px] font-medium"
                          style={{
                            borderColor: "var(--warning-border)",
                            backgroundColor: "var(--warning-bg)",
                            color: "var(--warning-text)",
                          }}
                        >
                          <ShieldAlert className="h-3 w-3" strokeWidth={1.7} />
                          {dict.routing.groupStatusFailedOver}
                        </span>
                      )}
                    </div>

                    {/* Live active status line */}
                    <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-[var(--text-secondary)]">
                      {coreRunning && activeDesc ? (
                        <span className="inline-flex min-w-0 items-center gap-1.5">
                          <span
                            className="h-1.5 w-1.5 shrink-0 rounded-full"
                            style={{
                              backgroundColor: live?.failedOver
                                ? "var(--warning-dot)"
                                : "var(--success-dot)",
                            }}
                          />
                          <span className="shrink-0">
                            {live?.failedOver
                              ? dict.routing.groupStatusFailedOverTo
                              : dict.routing.groupStatusActiveNow}
                          </span>
                          <span className="truncate font-medium text-[var(--text-primary)]">
                            {activeDesc.label}
                          </span>
                          {live?.delayMs != null && live.delayMs > 0 && (
                            <span
                              className="shrink-0 font-mono text-[11px] font-medium num-tabular"
                              style={{ color: delayColorVar(live.delayMs) }}
                            >
                              {formatLatency(live.delayMs)}
                            </span>
                          )}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5">
                          <span className="h-1.5 w-1.5 rounded-full bg-[var(--text-tertiary)]" />
                          <span>{dict.routing.groupStatusStandby}</span>
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Quick Actions */}
                  <div className="flex shrink-0 items-center gap-0.5">
                    {coreRunning && group.kind === "fallback" && (
                      <button
                        type="button"
                        disabled={isProbing}
                        onClick={async () => {
                          setProbingGroupId(group.id);
                          try {
                            await onProbeGroupNow(group.id);
                          } finally {
                            setProbingGroupId(null);
                          }
                        }}
                        title={dict.routing.groupProbeNow}
                        aria-label={dict.routing.groupProbeNow}
                        className="ui-btn-ghost h-7 w-7 p-0 text-[var(--text-secondary)]"
                      >
                        <Activity
                          className={`h-3.5 w-3.5 ${isProbing ? "animate-pulse text-[var(--accent-focus)]" : ""}`}
                          strokeWidth={1.6}
                        />
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => onSelectMainNode(`group:${group.id}`)}
                      title={isMain ? dict.routing.groupIsMain : dict.routing.groupSetMain}
                      className={`inline-flex h-7 items-center gap-1 rounded-[7px] px-2 text-[11px] font-medium transition-colors cursor-pointer ${
                        isMain
                          ? "border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--accent-focus)]"
                          : "text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      {isMain ? (
                        <Check className="h-3 w-3" strokeWidth={2} />
                      ) : (
                        <Star className="h-3 w-3" strokeWidth={1.6} />
                      )}
                      <span>{isMain ? dict.routing.groupIsMain : dict.routing.groupSetMain}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => openEditModal(group)}
                      aria-label={dict.routing.groupModalEditTitle}
                      title={dict.routing.groupModalEditTitle}
                      className="ui-btn-ghost h-7 w-7 p-0"
                    >
                      <Pencil className="h-3.5 w-3.5" strokeWidth={1.5} />
                    </button>
                    <button
                      type="button"
                      onClick={() => void onDeleteGroup(group.id)}
                      aria-label={dict.nodes.actDelete}
                      title={dict.nodes.actDelete}
                      className="ui-btn-danger-ghost h-7 w-7 p-0"
                    >
                      <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                    </button>
                  </div>
                </div>

                {/* Member priority chain pills */}
                <div className="flex flex-wrap items-center gap-1">
                  {group.kind === "auto_selector" && coreRunning && (
                    <button
                      type="button"
                      disabled={switchingKey !== null}
                      onClick={async () => {
                        const key = `${group.id}:${autoTag}`;
                        setSwitchingKey(key);
                        try {
                          await onSelectGroupMember(group.id, autoTag);
                        } finally {
                          setSwitchingKey(null);
                        }
                      }}
                      className={`inline-flex items-center gap-1 rounded-[6px] border px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer ${
                        live?.activeMember === autoTag
                          ? "border-[var(--accent-primary)] bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                          : "border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      {dict.routing.groupAutoOption}
                    </button>
                  )}
                  {group.members.map((rawMember, idx) => {
                    const mTag = memberToOutboundTag(rawMember);
                    const info = describeMember(rawMember);
                    const isActiveMember =
                      coreRunning &&
                      (live?.activeMember === mTag ||
                        (live?.activeMember === autoTag && live?.autoWinner === mTag));
                    const isUnhealthy = unhealthySet.has(mTag);
                    const key = `${group.id}:${mTag}`;
                    return (
                      <button
                        key={`${rawMember}-${idx}`}
                        type="button"
                        disabled={!canSelectMember || switchingKey !== null}
                        onClick={async () => {
                          if (!canSelectMember) return;
                          setSwitchingKey(key);
                          try {
                            await onSelectGroupMember(group.id, mTag);
                          } finally {
                            setSwitchingKey(null);
                          }
                        }}
                        title={`${info.label} (${info.proto})`}
                        className={`inline-flex max-w-full items-center gap-1 rounded-[6px] border px-1.5 py-0.5 text-[11px] transition-colors ${
                          canSelectMember ? "cursor-pointer" : "cursor-default"
                        } ${
                          isActiveMember
                            ? "border-[var(--accent-focus)] bg-[var(--bg-surface)] font-medium text-[var(--text-primary)] shadow-[var(--shadow-sm)]"
                            : isUnhealthy
                              ? "border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-text-on-bg)] line-through opacity-85"
                              : "border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
                        }`}
                      >
                        {group.kind === "fallback" && (
                          <span className="font-mono text-[10px] opacity-70 num-tabular">
                            #{idx + 1}
                          </span>
                        )}
                        <span
                          className="h-1.5 w-1.5 shrink-0 rounded-full"
                          style={{
                            backgroundColor: isUnhealthy
                              ? "var(--danger-dot)"
                              : isActiveMember
                                ? "var(--success-dot)"
                                : "var(--text-tertiary)",
                          }}
                        />
                        <span className="max-w-[140px] truncate">{info.label}</span>
                        <span className="shrink-0 font-mono text-[10px] opacity-75">
                          {info.proto}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {/* Footer meta */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-hairline)] pt-2 text-[11px] text-[var(--text-secondary)]">
                  <div className="flex flex-wrap items-center gap-2">
                    <span>
                      {refCount > 0
                        ? dict.routing.groupReferencedBy.replace("{count}", String(refCount))
                        : dict.routing.groupUnreferenced}
                    </span>
                    {group.kind !== "selector" && (
                      <span className="font-mono num-tabular">
                        {dict.routing.groupIntervalMeta.replace(
                          "{interval}",
                          group.interval || (group.kind === "fallback" ? "30s" : "3m"),
                        )}
                      </span>
                    )}
                    {group.kind === "fallback" && group.autoFailback !== false && (
                      <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10.5px]">
                        {dict.routing.groupAutoFailbackOn}
                      </span>
                    )}
                  </div>
                  <span className="font-mono text-[10.5px] num-tabular">
                    {dict.gateway.groupMembersCount.replace(
                      "{count}",
                      String(group.members.length),
                    )}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Create / Edit Outbound Policy Group Modal */}
      {modalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ backgroundColor: "var(--backdrop-scrim)" }}
          onClick={() => setModalOpen(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={
              editingId
                ? dict.routing.groupModalEditTitle
                : dict.routing.groupModalAddTitle
            }
            className="ui-modal flex max-h-[86vh] w-full max-w-[600px] flex-col overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-5 py-3.5">
              <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                {editingId
                  ? dict.routing.groupModalEditTitle
                  : dict.routing.groupModalAddTitle}
              </h3>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="ui-btn-ghost h-7 w-7 p-0"
              >
                <X className="h-4 w-4" strokeWidth={1.6} />
              </button>
            </div>

            <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5 text-[12px]">
              {/* Group Name */}
              <div className="space-y-1">
                <label className="block font-medium text-[var(--text-primary)]">
                  {dict.routing.groupFieldName}
                </label>
                <input
                  type="text"
                  value={nameDraft}
                  onChange={(e) => {
                    setNameDraft(e.target.value);
                    setFormError(null);
                  }}
                  placeholder={dict.routing.groupFieldNamePh}
                  className="ui-input h-8.5 w-full px-3"
                />
              </div>

              {/* Strategy Picker (2x2 clean cards) */}
              <div className="space-y-1.5">
                <label className="block font-medium text-[var(--text-primary)]">
                  {dict.routing.groupFieldKind}
                </label>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {strategyCards.map((card) => {
                    const selected = kindDraft === card.kind;
                    return (
                      <button
                        key={card.kind}
                        type="button"
                        onClick={() => {
                          setKindDraft(card.kind);
                          if (card.kind === "fallback" && !FALLBACK_INTERVALS.includes(intervalDraft)) {
                            setIntervalDraft("30s");
                          } else if (
                            (card.kind === "urltest" || card.kind === "auto_selector") &&
                            !URLTEST_INTERVALS.includes(intervalDraft)
                          ) {
                            setIntervalDraft("3m");
                          }
                        }}
                        className={`flex flex-col items-start gap-1 rounded-[10px] border p-2.5 text-left transition-colors cursor-pointer ${
                          selected
                            ? "border-[var(--accent-primary)] bg-[var(--bg-selected)]"
                            : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] hover:border-[var(--border-strong)]"
                        }`}
                      >
                        <div className="flex w-full items-center justify-between gap-2">
                          <span className="font-semibold text-[var(--text-primary)]">
                            {card.title}
                          </span>
                          {selected && (
                            <Check
                              className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                              strokeWidth={2}
                            />
                          )}
                        </div>
                        <span className="text-[11px] leading-snug text-[var(--text-secondary)]">
                          {card.desc}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Probe / Failback Controls */}
              {kindDraft !== "selector" && (
                <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-1">
                      <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                        {dict.routing.groupFieldInterval}
                      </label>
                      <div className="flex flex-wrap gap-1">
                        {(kindDraft === "fallback" ? FALLBACK_INTERVALS : URLTEST_INTERVALS).map(
                          (iv) => (
                            <button
                              key={iv}
                              type="button"
                              onClick={() => setIntervalDraft(iv)}
                              className={`rounded-[6px] px-2.5 py-1 font-mono text-[11px] font-medium transition-colors cursor-pointer ${
                                intervalDraft === iv
                                  ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                                  : "border border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                              }`}
                            >
                              {iv}
                            </button>
                          ),
                        )}
                      </div>
                    </div>

                    {(kindDraft === "urltest" || kindDraft === "auto_selector") && (
                      <div className="space-y-1">
                        <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                          {dict.routing.groupFieldTolerance}
                        </label>
                        <input
                          type="text"
                          inputMode="numeric"
                          value={toleranceDraft}
                          onChange={(e) =>
                            setToleranceDraft(e.target.value.replace(/[^0-9]/g, "").slice(0, 4))
                          }
                          className="ui-input h-7.5 w-24 bg-[var(--bg-surface)] px-2.5 font-mono text-[11.5px] num-tabular"
                        />
                      </div>
                    )}
                  </div>

                  {kindDraft === "fallback" && (
                    <div className="flex items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-2.5">
                      <div className="min-w-0">
                        <div className="text-[12px] font-medium text-[var(--text-primary)]">
                          {dict.routing.groupFieldAutoFailback}
                        </div>
                        <div className="text-[11px] text-[var(--text-secondary)]">
                          {dict.routing.groupFieldAutoFailbackDesc}
                        </div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={autoFailbackDraft}
                        aria-label={dict.routing.groupFieldAutoFailback}
                        onClick={() => setAutoFailbackDraft((v) => !v)}
                        className="ui-switch shrink-0"
                      >
                        <span className="ui-switch-knob" />
                      </button>
                    </div>
                  )}
                </div>
              )}

              {/* Quick Fill by Machine */}
              {machineBuckets.length > 0 && (
                <div className="space-y-1.5">
                  <div className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text-secondary)]">
                    <Server className="h-3.5 w-3.5" strokeWidth={1.6} />
                    <span>{dict.routing.groupQuickMachineLabel}</span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {machineBuckets.map((bucket) => (
                      <button
                        key={bucket.key}
                        type="button"
                        onClick={() => applyMachineQuickFill(bucket)}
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
                </div>
              )}

              {/* Ordered Selected Members */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-[var(--text-primary)]">
                    {dict.routing.groupSelectedMembers.replace(
                      "{count}",
                      String(membersDraft.length),
                    )}
                  </span>
                  {membersDraft.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setMembersDraft([])}
                      className="text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                    >
                      {dict.nodes.assignClearAll}
                    </button>
                  )}
                </div>
                {membersDraft.length === 0 ? (
                  <div className="rounded-[10px] border border-dashed border-[var(--border-strong)] bg-[var(--bg-subtle)] px-3 py-3 text-center text-[11.5px] text-[var(--text-secondary)]">
                    {dict.routing.groupSelectedEmpty}
                  </div>
                ) : (
                  <div className="max-h-44 divide-y divide-[var(--border-hairline)] overflow-y-auto rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)]">
                    {membersDraft.map((mid, idx) => {
                      const info = describeMember(mid);
                      return (
                        <div
                          key={`${mid}-${idx}`}
                          className="flex items-center justify-between gap-2 px-2.5 py-1.5"
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className={`inline-flex h-5 min-w-[26px] shrink-0 items-center justify-center rounded-[5px] px-1 font-mono text-[10.5px] font-semibold num-tabular ${
                                kindDraft === "fallback" && idx === 0
                                  ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                                  : "border border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--text-secondary)]"
                              }`}
                            >
                              #{idx + 1}
                            </span>
                            {kindDraft === "fallback" && (
                              <span className="shrink-0 text-[10.5px] font-medium text-[var(--text-secondary)]">
                                {idx === 0
                                  ? dict.routing.groupBadgePrimary
                                  : dict.routing.groupBadgeBackup}
                              </span>
                            )}
                            {info.isChain ? (
                              <Waypoints
                                className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                                strokeWidth={1.6}
                              />
                            ) : info.region ? (
                              <RegionFlag code={info.region} size="xs" />
                            ) : null}
                            <span className="truncate font-medium text-[var(--text-primary)]">
                              {info.label}
                            </span>
                            <span className="shrink-0 rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]">
                              {info.proto}
                            </span>
                          </div>
                          <div className="flex shrink-0 items-center gap-0.5">
                            <button
                              type="button"
                              disabled={idx === 0}
                              onClick={() => moveMember(idx, -1)}
                              aria-label={dict.routing.regressionMoveUp}
                              className="ui-btn-ghost h-6 w-6 p-0 disabled:opacity-30"
                            >
                              <ArrowUp className="h-3 w-3" strokeWidth={1.6} />
                            </button>
                            <button
                              type="button"
                              disabled={idx === membersDraft.length - 1}
                              onClick={() => moveMember(idx, 1)}
                              aria-label={dict.routing.regressionMoveDown}
                              className="ui-btn-ghost h-6 w-6 p-0 disabled:opacity-30"
                            >
                              <ArrowDown className="h-3 w-3" strokeWidth={1.6} />
                            </button>
                            <button
                              type="button"
                              onClick={() => toggleMember(mid)}
                              aria-label={dict.nodes.actDelete}
                              className="ui-btn-danger-ghost h-6 w-6 p-0"
                            >
                              <X className="h-3 w-3" strokeWidth={1.6} />
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Searchable Node & Chain Picker */}
              <div className="space-y-1.5">
                <label className="block font-medium text-[var(--text-primary)]">
                  {dict.routing.groupPickerLabel}
                </label>
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]"
                    strokeWidth={1.6}
                  />
                  <input
                    type="text"
                    value={pickerQuery}
                    onChange={(e) => setPickerQuery(e.target.value)}
                    placeholder={dict.routing.groupPickerSearchPh}
                    className="ui-input h-8 w-full pr-3 pl-8 text-[11.5px]"
                  />
                </div>
                <div className="max-h-48 divide-y divide-[var(--border-hairline)] overflow-y-auto rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)]">
                  {filteredPickerChains.map((c) => {
                    const key = `chain:${c.id}`;
                    const checked = membersDraft.includes(key);
                    return (
                      <label
                        key={key}
                        className="flex items-center justify-between gap-2 px-3 py-1.5 hover:bg-[var(--bg-hover)] cursor-pointer"
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleMember(key)}
                            className="h-3.5 w-3.5 accent-[var(--accent-focus)]"
                          />
                          <Waypoints
                            className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                            strokeWidth={1.6}
                          />
                          <span className="truncate text-[12px] text-[var(--text-primary)]">
                            {c.name}
                          </span>
                        </span>
                        <span className="shrink-0 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                          {c.hops.length}H
                          {c.realDelayMs != null && c.realDelayMs > 0
                            ? ` \u00b7 ${c.realDelayMs} ms`
                            : ""}
                        </span>
                      </label>
                    );
                  })}
                  {filteredPickerNodes.map((n) => {
                    const checked = membersDraft.includes(n.id);
                    const parsed = parseFlagText(n.remark, n.region);
                    return (
                      <label
                        key={n.id}
                        className="flex items-center justify-between gap-2 px-3 py-1.5 hover:bg-[var(--bg-hover)] cursor-pointer"
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleMember(n.id)}
                            className="h-3.5 w-3.5 accent-[var(--accent-focus)]"
                          />
                          {parsed.isoCode && <RegionFlag code={parsed.isoCode} size="xs" />}
                          <span className="truncate text-[12px] text-[var(--text-primary)]">
                            {parsed.cleanText}
                          </span>
                        </span>
                        <span className="shrink-0 font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                          {PROTO_BADGES[n.protocol]}
                          {n.realDelayMs != null && n.realDelayMs > 0
                            ? ` \u00b7 ${n.realDelayMs} ms`
                            : ""}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </div>

              {formError && (
                <div
                  role="alert"
                  className="flex items-center gap-2 rounded-[8px] border px-3 py-2 text-[11.5px]"
                  style={{
                    borderColor: "var(--danger-border)",
                    backgroundColor: "var(--danger-bg)",
                    color: "var(--danger-text-on-bg)",
                  }}
                >
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.7} />
                  <span>{formError}</span>
                </div>
              )}
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-5 py-3">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="ui-btn-secondary h-8"
              >
                {dict.nodes.cancel}
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={() => void handleSave()}
                className="ui-btn-primary h-8"
              >
                {editingId ? dict.routing.btnSave : dict.routing.btnAdd}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
