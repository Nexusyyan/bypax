import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowDownWideNarrow,
  ArrowUp,
  ArrowUpToLine,
  GripVertical,
  Search,
  Server,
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
} from "../../types";
import { groupEntriesByDimension } from "../../utils/nodeGrouping";
import {
  buildLiveMemberDelayMap,
  delayColorVar,
  formatLatency,
  PROTO_BADGES,
  resolveEffectiveChainDelay,
  resolveEffectiveNodeDelay,
  type NodesListEntry,
} from "../../utils/nodes";
import {
  cleanGroupMemberId,
  describeGroupMember,
  failoverProtocolRank,
  groupMemberToOutboundTag,
} from "../../utils/outboundGroups";
import { reorderList, usePointerReorder } from "../../utils/usePointerReorder";

export interface MachineQuickFillBucket {
  key: string;
  label: string;
  region: string | null;
  nodes: NodeIR[];
}

interface OutboundGroupEditorModalProps {
  open: boolean;
  dict: Dict;
  nodes: NodeIR[];
  chains: ProxyChain[];
  groups: OutboundGroup[];
  groupStates: LiveGroupStatus[];
  coreRunning: boolean;
  editingGroup: OutboundGroup | null;
  seedMachine?: MachineQuickFillBucket | null;
  onSaveGroup: (group: OutboundGroup) => Promise<void>;
  onClose: () => void;
}

const FALLBACK_INTERVALS = ["15s", "30s", "1m", "3m"];
const URLTEST_INTERVALS = ["1m", "3m", "5m", "10m"];

export function buildMachineQuickFillBuckets(
  nodes: NodeIR[],
  dict: Dict,
): MachineQuickFillBucket[] {
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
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
}

export function OutboundGroupEditorModal({
  open,
  dict,
  nodes,
  chains,
  groups,
  groupStates,
  coreRunning,
  editingGroup,
  seedMachine,
  onSaveGroup,
  onClose,
}: OutboundGroupEditorModalProps) {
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
  const [reorderAnnouncement, setReorderAnnouncement] = useState("");

  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const chainMap = useMemo(() => new Map(chains.map((c) => [c.id, c])), [chains]);
  const stateMap = useMemo(
    () => new Map(groupStates.map((s) => [s.groupId, s])),
    [groupStates],
  );
  const liveMemberDelayByTag = useMemo(
    () => buildLiveMemberDelayMap(groupStates, coreRunning),
    [coreRunning, groupStates],
  );
  const machineBuckets = useMemo(
    () => buildMachineQuickFillBuckets(nodes, dict),
    [nodes, dict],
  );

  useEffect(() => {
    if (!open) return;
    setPickerQuery("");
    setFormError(null);
    if (editingGroup) {
      setNameDraft(editingGroup.name);
      setKindDraft(editingGroup.kind);
      setIntervalDraft(
        editingGroup.interval || (editingGroup.kind === "fallback" ? "30s" : "3m"),
      );
      setToleranceDraft(String(editingGroup.tolerance ?? 50));
      setAutoFailbackDraft(editingGroup.autoFailback !== false);
      setRegionDraft(editingGroup.region ?? null);
      setMachineDraft(editingGroup.machineId ?? null);
      setMembersDraft(editingGroup.members.map(cleanGroupMemberId));
    } else if (seedMachine) {
      setNameDraft(`${seedMachine.label} ${dict.routing.groupKindFallback}`);
      setKindDraft("fallback");
      setIntervalDraft("30s");
      setToleranceDraft("50");
      setAutoFailbackDraft(true);
      setRegionDraft(seedMachine.region);
      setMachineDraft(seedMachine.label);
      setMembersDraft(seedMachine.nodes.map((n) => n.id));
    } else {
      setNameDraft("");
      setKindDraft("fallback");
      setIntervalDraft("30s");
      setToleranceDraft("50");
      setAutoFailbackDraft(true);
      setRegionDraft(null);
      setMachineDraft(null);
      setMembersDraft([]);
    }
  }, [open, editingGroup, seedMachine, dict.routing.groupKindFallback]);

  const editingLiveState = editingGroup ? stateMap.get(editingGroup.id) ?? null : null;

  const resolveMemberLatency = (rawMember: string) => {
    const mTag = groupMemberToOutboundTag(rawMember);
    const info = describeGroupMember(rawMember, nodeMap, chainMap);
    const unhealthySet = new Set(editingLiveState?.unhealthyMembers ?? []);
    const isUnhealthy = coreRunning && unhealthySet.has(mTag);
    const liveDelay = coreRunning ? editingLiveState?.memberDelays?.[mTag] ?? null : null;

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

  const applyMachineQuickFill = (bucket: MachineQuickFillBucket) => {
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

  const sortDraftMembersByLatency = () => {
    setMembersDraft((prev) => {
      const rank = (rawMember: string): number => {
        const res = resolveMemberLatency(rawMember);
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
    disabled: !open || membersDraft.length <= 1,
    onReorder: moveMemberToIndex,
    onAnnouncement: setReorderAnnouncement,
    getItemLabel: (idx) => {
      const mid = membersDraft[idx];
      return mid ? describeGroupMember(mid, nodeMap, chainMap).label : `#${idx + 1}`;
    },
  });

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
      .map((m) => nodeMap.get(cleanGroupMemberId(m)))
      .find((n): n is NodeIR => Boolean(n));
    const resolvedRegion =
      regionDraft || (firstNode && firstNode.region !== "OTHER" ? firstNode.region : null);
    const tolNum = Number.parseInt(toleranceDraft, 10);
    const safeTol = Number.isFinite(tolNum) ? Math.min(2000, Math.max(10, tolNum)) : 50;

    const existing = editingGroup
      ? groups.find((g) => g.id === editingGroup.id) ?? editingGroup
      : null;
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
      defaultMember:
        kindDraft === "fallback" ? membersDraft[0] : existing?.defaultMember ?? null,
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
      onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <DraggableDialog
      open={open}
      onClose={onClose}
      title={editingGroup ? dict.routing.groupModalEditTitle : dict.routing.groupModalAddTitle}
      closeLabel={dict.nodes.cancel}
      dragHandleLabel={dict.nodes.dragWindowHint}
      resetPositionLabel={dict.nodes.resetWindowPos}
      widthClass="w-[min(1040px,calc(100vw-32px))]"
      heightClass="h-[min(88dvh,800px)]"
      bodyClassName="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto md:overflow-hidden p-4 text-[12px]"
      footer={
        <>
          <span className="font-mono text-[11.5px] text-[var(--text-secondary)] num-tabular">
            {dict.gateway.groupMembersCount.replace("{count}", String(membersDraft.length))}
          </span>
          <div className="flex items-center gap-2">
            <button type="button" onClick={onClose} className="ui-btn-secondary h-8">
              {dict.nodes.cancel}
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSave()}
              className="ui-btn-primary h-8"
            >
              {editingGroup ? dict.routing.btnSave : dict.routing.btnAdd}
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
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 md:grid-cols-[1.12fr_0.88fr]">
        {/* Left Column: Ordered Selected Members */}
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
                const { info, effectiveDelay, isUnhealthy, tooltip } =
                  resolveMemberLatency(mid);
                const itemProps = memberReorder.getItemProps(idx);
                const handleProps = memberReorder.getHandleProps(idx);
                return (
                  <div
                    key={mid}
                    {...itemProps}
                    title={tooltip}
                    className="ui-reorder-item px-2 py-1.5 transition-colors hover:bg-[var(--bg-hover)]"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 flex-1 items-start gap-1.5">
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
                          className="ui-reorder-handle flex h-5 w-5 shrink-0 items-center justify-center rounded-[5px] text-[var(--text-tertiary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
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
                        <div className="min-w-0 flex-1">
                          <div className="flex items-start gap-1.5">
                            <span className="mt-0.5 inline-flex shrink-0 items-center gap-1">
                              {info.isChain ? (
                                <>
                                  <Waypoints
                                    className="h-3.5 w-3.5 text-[var(--accent-focus)]"
                                    strokeWidth={1.6}
                                  />
                                  {info.region && <RegionFlag code={info.region} size="xs" />}
                                </>
                              ) : info.region ? (
                                <RegionFlag code={info.region} size="xs" />
                              ) : null}
                            </span>
                            <span className="min-w-0 break-words font-medium leading-snug text-[var(--text-primary)]">
                              {info.label}
                            </span>
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px]">
                            {kindDraft === "fallback" && (
                              <span className="font-medium text-[var(--text-secondary)]">
                                {idx === 0
                                  ? dict.routing.groupBadgePrimary
                                  : dict.routing.groupBadgeBackup}
                              </span>
                            )}
                            <span className="rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 py-0.2 font-mono text-[10px] text-[var(--text-secondary)]">
                              {info.proto}
                            </span>
                            <span
                              className="font-mono font-medium num-tabular"
                              style={{
                                color: isUnhealthy
                                  ? "var(--danger-text-on-bg)"
                                  : delayColorVar(effectiveDelay),
                              }}
                            >
                              {formatLatency(effectiveDelay)}
                            </span>
                          </div>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-0.5">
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

        {/* Right Column: Searchable Node & Chain Picker */}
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
                  const parsed = parseFlagText(c.name);
                  const chainDelay = resolveEffectiveChainDelay(c, liveMemberDelayByTag);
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
                        {parsed.isoCode && <RegionFlag code={parsed.isoCode} size="xs" />}
                        <span className="min-w-0 break-words text-[12px] leading-snug text-[var(--text-primary)]">
                          {parsed.cleanText}
                        </span>
                        {rank !== undefined && (
                          <span className="shrink-0 rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 font-mono text-[10px] font-medium text-[var(--accent-focus)] num-tabular">
                            #{rank}
                          </span>
                        )}
                      </span>
                      <span className="flex shrink-0 items-center gap-1.5 font-mono text-[10.5px] num-tabular">
                        <span className="text-[var(--text-secondary)]">{c.hops.length}H</span>
                        <span style={{ color: delayColorVar(chainDelay) }}>
                          {formatLatency(chainDelay)}
                        </span>
                      </span>
                    </label>
                  );
                })}
                {filteredPickerNodes.map((n) => {
                  const rank = memberRankMap.get(n.id);
                  const checked = rank !== undefined;
                  const parsed = parseFlagText(n.remark, n.region);
                  const nodeDelay = resolveEffectiveNodeDelay(n, liveMemberDelayByTag);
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
                          className="min-w-0 break-words text-[12px] leading-snug text-[var(--text-primary)]"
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
                          style={{ color: delayColorVar(nodeDelay) }}
                        >
                          {formatLatency(nodeDelay)}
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
  );
}
