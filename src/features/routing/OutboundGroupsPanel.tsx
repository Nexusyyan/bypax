import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowDownWideNarrow,
  ArrowUp,
  ArrowUpToLine,
  Check,
  GripVertical,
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
import { DraggableDialog } from "../../components/DraggableDialog";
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
import { reorderList, usePointerReorder } from "../../utils/usePointerReorder";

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
  const [reorderAnnouncement, setReorderAnnouncement] = useState("");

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
      return reorderList(prev, index, target);
    });
  };

  const moveMemberToIndex = (fromIndex: number, toIndex: number) => {
    setMembersDraft((prev) => reorderList(prev, fromIndex, toIndex));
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
        endpoint: null as string | null,
        exitIp: c?.exitIp ?? null,
        speedTest: c?.speedTest ?? null,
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
        endpoint: null as string | null,
        exitIp: null,
        speedTest: null,
        isChain: false,
      };
    }
    const parsed = parseFlagText(n.remark, n.region);
    return {
      label: parsed.cleanText,
      proto: PROTO_BADGES[n.protocol] ?? n.protocol.toUpperCase(),
      region: parsed.isoCode ?? (n.region !== "OTHER" ? n.region : null),
      delay: n.realDelayMs ?? null,
      endpoint: `${n.server}:${n.port}`,
      exitIp: n.exitIp ?? null,
      speedTest: n.speedTest ?? null,
      isChain: false,
    };
  };

  const resolveMemberLatency = (
    rawMember: string,
    live: LiveGroupStatus | null,
    isActiveMember: boolean,
  ) => {
    const mTag = memberToOutboundTag(rawMember);
    const info = describeMember(rawMember);
    const unhealthySet = new Set(live?.unhealthyMembers ?? []);
    const isUnhealthy = coreRunning && unhealthySet.has(mTag);
    const liveDelay = coreRunning
      ? live?.memberDelays?.[mTag] ?? (isActiveMember ? live?.delayMs ?? null : null)
      : null;

    let effectiveDelay: number | null;
    let sourceLabel: string;
    if (isUnhealthy) {
      effectiveDelay = -1;
      sourceLabel = dict.routing.groupLatencyTimeout;
    } else if (liveDelay != null && liveDelay > 0) {
      effectiveDelay = liveDelay;
      sourceLabel = `${formatLatency(liveDelay)} (${dict.routing.groupLatencyLive})`;
    } else if (info.delay != null && info.delay > 0) {
      effectiveDelay = info.delay;
      sourceLabel = `${formatLatency(info.delay)} (${dict.routing.groupLatencyCached})`;
    } else if (info.delay != null && info.delay < 0) {
      effectiveDelay = -1;
      sourceLabel = dict.routing.groupLatencyTimeout;
    } else {
      effectiveDelay = null;
      sourceLabel = dict.routing.groupLatencyUntested;
    }

    const tooltipParts = [`${info.label} (${info.proto})`, sourceLabel];
    if (info.exitIp?.countryCode) {
      const loc = info.exitIp.city
        ? `${info.exitIp.countryCode} ${info.exitIp.city}`
        : info.exitIp.countryCode;
      tooltipParts.push(
        info.exitIp.ip ? `Exit: ${loc} (${info.exitIp.ip})` : `Exit: ${loc}`,
      );
    }
    if (info.speedTest?.downMbps != null && info.speedTest.downMbps > 0) {
      tooltipParts.push(`DL ${Math.round(info.speedTest.downMbps)} Mbps`);
    }
    if (info.endpoint) {
      tooltipParts.push(info.endpoint);
    }

    return {
      mTag,
      info,
      isUnhealthy,
      effectiveDelay,
      tooltip: tooltipParts.join(" \u00b7 "),
    };
  };

  const editingLiveState = editingId ? stateMap.get(editingId) ?? null : null;

  const sortDraftMembersByLatency = () => {
    setMembersDraft((prev) => {
      const rank = (rawMember: string): number => {
        const res = resolveMemberLatency(rawMember, editingLiveState, false);
        if (res.effectiveDelay != null && res.effectiveDelay > 0) {
          return res.effectiveDelay;
        }
        if (res.effectiveDelay === null) return 999_998;
        return 999_999;
      };
      return prev
        .map((id, idx) => ({ id, idx, score: rank(id) }))
        .sort((a, b) => a.score - b.score || a.idx - b.idx)
        .map((x) => x.id);
    });
  };

  const memberRankMap = useMemo(() => {
    const map = new Map<string, number>();
    membersDraft.forEach((id, idx) => map.set(id, idx + 1));
    return map;
  }, [membersDraft]);

  const memberReorder = usePointerReorder({
    count: membersDraft.length,
    disabled: !modalOpen || membersDraft.length <= 1,
    onReorder: moveMemberToIndex,
    onAnnouncement: setReorderAnnouncement,
    getItemLabel: (idx) => {
      const mid = membersDraft[idx];
      return mid ? describeMember(mid).label : `#${idx + 1}`;
    },
  });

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
            const isMain = mainNodeId === `group:${group.id}`;
            const refCount = ruleRefCountMap.get(group.id) ?? 0;
            const isProbing = probingGroupId === group.id;
            const canSelectMember =
              coreRunning &&
              (group.kind === "fallback" ||
                group.kind === "selector" ||
                group.kind === "auto_selector");
            const activeDesc = activeTag ? describeMember(activeTag) : null;
            const resolvedMembers = group.members.map((rawMember) => {
              const mTag = memberToOutboundTag(rawMember);
              const isActiveMember =
                coreRunning &&
                (live?.activeMember === mTag ||
                  (live?.activeMember === autoTag && live?.autoWinner === mTag));
              return {
                rawMember,
                isActiveMember,
                ...resolveMemberLatency(rawMember, live, isActiveMember),
              };
            });
            const healthyCount = resolvedMembers.filter(
              (m) => m.effectiveDelay != null && m.effectiveDelay > 0,
            ).length;
            const measuredCount = resolvedMembers.filter(
              (m) => m.effectiveDelay != null,
            ).length;
            const bestDelay = resolvedMembers.reduce<number | null>((best, m) => {
              if (m.effectiveDelay == null || m.effectiveDelay <= 0) return best;
              return best === null ? m.effectiveDelay : Math.min(best, m.effectiveDelay);
            }, null);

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
                    {group.members.length > 0 && (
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
                  {resolvedMembers.map((entry, idx) => {
                    const { rawMember, mTag, info, isActiveMember, isUnhealthy, effectiveDelay, tooltip } =
                      entry;
                    const isFailed = isUnhealthy || (effectiveDelay != null && effectiveDelay < 0);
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
                        title={tooltip}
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
                            backgroundColor: isFailed
                              ? "var(--danger-dot)"
                              : isActiveMember
                                ? "var(--success-dot)"
                                : effectiveDelay != null && effectiveDelay > 0
                                  ? delayColorVar(effectiveDelay)
                                  : "var(--text-tertiary)",
                          }}
                        />
                        <span className="max-w-[180px] truncate">{info.label}</span>
                        <span className="shrink-0 font-mono text-[10px] opacity-70">
                          {info.proto}
                        </span>
                        <span
                          className="shrink-0 border-l border-[var(--border-hairline)] pl-1 font-mono text-[10.5px] font-medium num-tabular"
                          style={{
                            color: isUnhealthy
                              ? "var(--danger-text-on-bg)"
                              : delayColorVar(effectiveDelay),
                          }}
                        >
                          {formatLatency(effectiveDelay)}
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
                  <div className="flex items-center gap-2 font-mono text-[10.5px] num-tabular">
                    {measuredCount > 0 && (
                      <span className="inline-flex items-center gap-1">
                        <span>
                          {dict.routing.groupHealthSummary
                            .replace("{healthy}", String(healthyCount))
                            .replace("{total}", String(group.members.length))}
                        </span>
                        {bestDelay != null && (
                          <span
                            className="font-medium"
                            style={{ color: delayColorVar(bestDelay) }}
                          >
                            {"\u00b7"} {formatLatency(bestDelay)}
                          </span>
                        )}
                      </span>
                    )}
                    <span>
                      {dict.gateway.groupMembersCount.replace(
                        "{count}",
                        String(group.members.length),
                      )}
                    </span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Create / Edit Outbound Policy Group Modal */}
      <DraggableDialog
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editingId ? dict.routing.groupModalEditTitle : dict.routing.groupModalAddTitle}
        closeLabel={dict.nodes.cancel}
        dragHandleLabel={dict.nodes.dragWindowHint}
        resetPositionLabel={dict.nodes.resetWindowPos}
        widthClass="w-[min(940px,calc(100vw-32px))]"
        heightClass="h-[min(88dvh,800px)]"
        bodyClassName="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto md:overflow-hidden p-4 text-[12px]"
        footer={
          <>
            <span className="font-mono text-[11.5px] text-[var(--text-secondary)] num-tabular">
              {dict.gateway.groupMembersCount.replace("{count}", String(membersDraft.length))}
            </span>
            <div className="flex items-center gap-2">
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
          </>
        }
      >
        <div className="visually-hidden" role="status" aria-live="polite" aria-atomic="true">
          {reorderAnnouncement}
        </div>

        {/* Compact Top Configuration Strip */}
        <div className="shrink-0 space-y-2.5">
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-12">
            {/* Group Name */}
            <div className="space-y-1 md:col-span-4">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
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

            {/* Strategy Picker (compact 4-option row + inline active description) */}
            <div className="space-y-1 md:col-span-8">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                {dict.routing.groupFieldKind}
              </label>
              <div className="grid grid-cols-2 gap-1 sm:grid-cols-4">
                {strategyCards.map((card) => {
                  const selected = kindDraft === card.kind;
                  return (
                    <button
                      key={card.kind}
                      type="button"
                      title={card.desc}
                      onClick={() => {
                        setKindDraft(card.kind);
                        if (
                          card.kind === "fallback" &&
                          !FALLBACK_INTERVALS.includes(intervalDraft)
                        ) {
                          setIntervalDraft("30s");
                        } else if (
                          (card.kind === "urltest" || card.kind === "auto_selector") &&
                          !URLTEST_INTERVALS.includes(intervalDraft)
                        ) {
                          setIntervalDraft("3m");
                        }
                      }}
                      className={`flex h-8.5 items-center justify-center gap-1 rounded-[8px] border px-2 text-[11.5px] font-medium transition-colors cursor-pointer ${
                        selected
                          ? "border-[var(--accent-primary)] bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                          : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <span className="truncate">{card.title}</span>
                    </button>
                  );
                })}
              </div>
              <p className="text-[11px] leading-snug text-[var(--text-secondary)]">
                {strategyCards.find((c) => c.kind === kindDraft)?.desc}
              </p>
            </div>
          </div>

          {/* Inline Probe / Failback Controls */}
          {kindDraft !== "selector" && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[11.5px] font-medium text-[var(--text-primary)]">
                  {dict.routing.groupFieldInterval}
                </span>
                <div className="flex items-center gap-1">
                  {(kindDraft === "fallback" ? FALLBACK_INTERVALS : URLTEST_INTERVALS).map((iv) => (
                    <button
                      key={iv}
                      type="button"
                      onClick={() => setIntervalDraft(iv)}
                      className={`rounded-[6px] px-2 py-0.5 font-mono text-[11px] font-medium transition-colors cursor-pointer ${
                        intervalDraft === iv
                          ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                          : "border border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      {iv}
                    </button>
                  ))}
                </div>
              </div>

              {(kindDraft === "urltest" || kindDraft === "auto_selector") && (
                <div className="flex items-center gap-2">
                  <label className="text-[11.5px] font-medium text-[var(--text-primary)]">
                    {dict.routing.groupFieldTolerance}
                  </label>
                  <input
                    type="text"
                    inputMode="numeric"
                    value={toleranceDraft}
                    onChange={(e) =>
                      setToleranceDraft(e.target.value.replace(/[^0-9]/g, "").slice(0, 4))
                    }
                    className="ui-input h-7 w-20 bg-[var(--bg-surface)] px-2 font-mono text-[11.5px] num-tabular"
                  />
                </div>
              )}

              {kindDraft === "fallback" && (
                <div className="flex items-center gap-2.5">
                  <span
                    className="text-[11.5px] font-medium text-[var(--text-primary)]"
                    title={dict.routing.groupFieldAutoFailbackDesc}
                  >
                    {dict.routing.groupFieldAutoFailback}
                  </span>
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

          {/* Compact Single-Row Scrollable Quick Fill by Machine */}
          {machineBuckets.length > 0 && (
            <div className="flex items-center gap-2">
              <div className="flex shrink-0 items-center gap-1 text-[11px] font-medium text-[var(--text-secondary)]">
                <Server className="h-3.5 w-3.5" strokeWidth={1.6} />
                <span>{dict.routing.groupQuickMachineLabel}</span>
              </div>
              <div className="flex min-w-0 flex-1 items-center gap-1.5 overflow-x-auto pb-0.5">
                {machineBuckets.map((bucket) => (
                  <button
                    key={bucket.key}
                    type="button"
                    onClick={() => applyMachineQuickFill(bucket)}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-[7px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2 py-1 text-[11px] font-medium text-[var(--text-primary)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)] cursor-pointer"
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
        </div>

        {/* Full-Height 2-Column Member Workbench */}
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 md:grid-cols-2">
          {/* Left Column: Ordered Selected Members with Drag-and-Drop Reordering */}
          <div className="flex min-h-[240px] flex-col gap-1.5 md:min-h-0">
            <div className="flex shrink-0 items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-2">
                <span className="font-medium text-[var(--text-primary)] num-tabular">
                  {dict.routing.groupSelectedMembers.replace(
                    "{count}",
                    String(membersDraft.length),
                  )}
                </span>
                {membersDraft.length > 1 && (
                  <span className="hidden text-[11px] text-[var(--text-secondary)] sm:inline">
                    {dict.routing.groupDragHint}
                  </span>
                )}
              </div>
              {membersDraft.length > 0 && (
                <div className="flex shrink-0 items-center gap-2">
                  {membersDraft.length > 1 && (
                    <button
                      type="button"
                      onClick={sortDraftMembersByLatency}
                      className="inline-flex items-center gap-1 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                    >
                      <ArrowDownWideNarrow className="h-3 w-3" strokeWidth={1.6} />
                      <span>{dict.routing.groupSortByLatency}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setMembersDraft([])}
                    className="text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    {dict.nodes.assignClearAll}
                  </button>
                </div>
              )}
            </div>

            {membersDraft.length === 0 ? (
              <div className="flex min-h-0 flex-1 items-center justify-center rounded-[10px] border border-dashed border-[var(--border-strong)] bg-[var(--bg-subtle)] px-4 py-6 text-center text-[11.5px] text-[var(--text-secondary)]">
                {dict.routing.groupSelectedEmpty}
              </div>
            ) : (
              <div
                ref={memberReorder.listRef}
                className="relative min-h-0 flex-1 divide-y divide-[var(--border-hairline)] overflow-y-auto overscroll-contain rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] [scrollbar-gutter:stable]"
              >
                {memberReorder.markerTop !== null && (
                  <div
                    className="ui-drop-marker"
                    style={{ top: `${memberReorder.markerTop}px` }}
                  />
                )}
                {membersDraft.map((mid, idx) => {
                  const res = resolveMemberLatency(mid, editingLiveState, false);
                  const { info, effectiveDelay, isUnhealthy, tooltip } = res;
                  const itemProps = memberReorder.getItemProps(idx);
                  const handleProps = memberReorder.getHandleProps(idx);
                  return (
                    <div
                      key={mid}
                      {...itemProps}
                      title={tooltip}
                      className="ui-reorder-item flex items-center justify-between gap-1.5 px-2 py-1.5 transition-colors hover:bg-[var(--bg-hover)]"
                    >
                      <div className="flex min-w-0 items-center gap-1.5">
                        <button
                          type="button"
                          aria-label={`${info.label} - ${dict.routing.groupDragHint}`}
                          title={dict.routing.groupDragHint}
                          data-dragging={memberReorder.dragIndex === idx ? "true" : "false"}
                          onKeyDown={(e) => {
                            if (e.altKey && e.key === "ArrowUp") {
                              e.preventDefault();
                              moveMember(idx, -1);
                            } else if (e.altKey && e.key === "ArrowDown") {
                              e.preventDefault();
                              moveMember(idx, 1);
                            } else if (e.altKey && e.key === "Home") {
                              e.preventDefault();
                              moveMemberToIndex(idx, 0);
                            } else if (e.altKey && e.key === "End") {
                              e.preventDefault();
                              moveMemberToIndex(idx, membersDraft.length - 1);
                            }
                          }}
                          {...handleProps}
                          className="ui-reorder-handle flex h-6 w-5 shrink-0 items-center justify-center rounded-[5px] text-[var(--text-tertiary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                        >
                          <GripVertical className="h-3.5 w-3.5" strokeWidth={1.6} />
                        </button>
                        <span
                          className={`inline-flex h-5 min-w-[24px] shrink-0 items-center justify-center rounded-[5px] px-1 font-mono text-[10.5px] font-semibold num-tabular ${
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

                      <div className="flex shrink-0 items-center gap-1">
                        <span
                          className="min-w-[44px] text-right font-mono text-[10.5px] font-medium num-tabular"
                          style={{
                            color: isUnhealthy
                              ? "var(--danger-text-on-bg)"
                              : delayColorVar(effectiveDelay),
                          }}
                        >
                          {formatLatency(effectiveDelay)}
                        </span>
                        <div className="flex items-center gap-0.5">
                          <button
                            type="button"
                            disabled={idx === 0}
                            onClick={() => moveMemberToIndex(idx, 0)}
                            aria-label={dict.routing.groupPinTop}
                            title={dict.routing.groupPinTop}
                            className="ui-btn-ghost h-6 w-6 p-0 disabled:opacity-30"
                          >
                            <ArrowUpToLine className="h-3 w-3" strokeWidth={1.6} />
                          </button>
                          <button
                            type="button"
                            disabled={idx === 0}
                            onClick={() => moveMember(idx, -1)}
                            aria-label={dict.routing.regressionMoveUp}
                            title={dict.routing.regressionMoveUp}
                            className="ui-btn-ghost h-6 w-6 p-0 disabled:opacity-30"
                          >
                            <ArrowUp className="h-3 w-3" strokeWidth={1.6} />
                          </button>
                          <button
                            type="button"
                            disabled={idx === membersDraft.length - 1}
                            onClick={() => moveMember(idx, 1)}
                            aria-label={dict.routing.regressionMoveDown}
                            title={dict.routing.regressionMoveDown}
                            className="ui-btn-ghost h-6 w-6 p-0 disabled:opacity-30"
                          >
                            <ArrowDown className="h-3 w-3" strokeWidth={1.6} />
                          </button>
                          <button
                            type="button"
                            onClick={() => toggleMember(mid)}
                            aria-label={dict.nodes.actDelete}
                            title={dict.nodes.actDelete}
                            className="ui-btn-danger-ghost h-6 w-6 p-0"
                          >
                            <X className="h-3 w-3" strokeWidth={1.6} />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Right Column: Full-Height Searchable Node & Chain Picker */}
          <div className="flex min-h-[240px] flex-col gap-1.5 md:min-h-0">
            <div className="flex shrink-0 items-center justify-between gap-2">
              <label className="font-medium text-[var(--text-primary)]">
                {dict.routing.groupPickerLabel}
              </label>
              <span className="font-mono text-[10.5px] text-[var(--text-secondary)] num-tabular">
                {filteredPickerChains.length + filteredPickerNodes.length} /{" "}
                {chains.length + nodes.length}
              </span>
            </div>
            <div className="relative shrink-0">
              <Search
                className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]"
                strokeWidth={1.6}
              />
              <input
                type="text"
                value={pickerQuery}
                onChange={(e) => setPickerQuery(e.target.value)}
                placeholder={dict.routing.groupPickerSearchPh}
                className="ui-input h-8 w-full pr-7 pl-8 text-[11.5px]"
              />
              {pickerQuery && (
                <button
                  type="button"
                  onClick={() => setPickerQuery("")}
                  aria-label={dict.nodes.assignClearAll}
                  className="absolute top-1/2 right-1.5 flex h-5 w-5 -translate-y-1/2 items-center justify-center rounded-[5px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  <X className="h-3 w-3" strokeWidth={1.7} />
                </button>
              )}
            </div>
            <div className="min-h-0 flex-1 divide-y divide-[var(--border-hairline)] overflow-y-auto overscroll-contain rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] [scrollbar-gutter:stable]">
              {filteredPickerChains.length === 0 && filteredPickerNodes.length === 0 ? (
                <div className="px-3 py-8 text-center text-[11.5px] text-[var(--text-secondary)]">
                  {dict.nodes.noMatchTitle}
                </div>
              ) : (
                <>
                  {filteredPickerChains.map((c) => {
                    const key = `chain:${c.id}`;
                    const rank = memberRankMap.get(key);
                    const checked = rank !== undefined;
                    return (
                      <label
                        key={key}
                        className={`flex items-center justify-between gap-2 px-3 py-1.5 transition-colors cursor-pointer ${
                          checked ? "bg-[var(--accent-soft)]" : "hover:bg-[var(--bg-hover)]"
                        }`}
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleMember(key)}
                            className="h-3.5 w-3.5 shrink-0 accent-[var(--accent-focus)]"
                          />
                          <Waypoints
                            className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                            strokeWidth={1.6}
                          />
                          <span className="truncate text-[12px] text-[var(--text-primary)]">
                            {c.name}
                          </span>
                          {rank !== undefined && (
                            <span className="shrink-0 rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 font-mono text-[10px] font-medium text-[var(--accent-focus)] num-tabular">
                              #{rank}
                            </span>
                          )}
                        </span>
                        <span className="flex shrink-0 items-center gap-1.5 font-mono text-[10.5px] num-tabular">
                          <span className="text-[var(--text-secondary)]">{c.hops.length}H</span>
                          <span style={{ color: delayColorVar(c.realDelayMs) }}>
                            {formatLatency(c.realDelayMs)}
                          </span>
                        </span>
                      </label>
                    );
                  })}
                  {filteredPickerNodes.map((n) => {
                    const rank = memberRankMap.get(n.id);
                    const checked = rank !== undefined;
                    const parsed = parseFlagText(n.remark, n.region);
                    return (
                      <label
                        key={n.id}
                        className={`flex items-center justify-between gap-2 px-3 py-1.5 transition-colors cursor-pointer ${
                          checked ? "bg-[var(--accent-soft)]" : "hover:bg-[var(--bg-hover)]"
                        }`}
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleMember(n.id)}
                            className="h-3.5 w-3.5 shrink-0 accent-[var(--accent-focus)]"
                          />
                          {parsed.isoCode && <RegionFlag code={parsed.isoCode} size="xs" />}
                          <span
                            className="truncate text-[12px] text-[var(--text-primary)]"
                            title={parsed.cleanText}
                          >
                            {parsed.cleanText}
                          </span>
                          {rank !== undefined && (
                            <span className="shrink-0 rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 font-mono text-[10px] font-medium text-[var(--accent-focus)] num-tabular">
                              #{rank}
                            </span>
                          )}
                        </span>
                        <span className="flex shrink-0 items-center gap-1.5 font-mono text-[10.5px] num-tabular">
                          <span className="text-[var(--text-secondary)]">
                            {PROTO_BADGES[n.protocol]}
                          </span>
                          <span
                            className="min-w-[44px] text-right font-medium"
                            style={{ color: delayColorVar(n.realDelayMs) }}
                          >
                            {formatLatency(n.realDelayMs)}
                          </span>
                        </span>
                      </label>
                    );
                  })}
                </>
              )}
            </div>
          </div>
        </div>

        {formError && (
          <div
            role="alert"
            className="flex shrink-0 items-center gap-2 rounded-[8px] border px-3 py-2 text-[11.5px]"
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
      </DraggableDialog>
    </div>
  );
}
