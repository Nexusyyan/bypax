import { useEffect, useMemo, useState } from "react";
import { Check, Globe, Layers, Network, Search, Shield, Waypoints } from "lucide-react";
import { DraggableDialog } from "../../components/DraggableDialog";
import { NodeLabel } from "../../components/RegionFlag";
import type { Dict } from "../../i18n";
import type {
  AppProxyRule,
  BatchAssignRoutingPayload,
  InboundPort,
  NodeIR,
  OutboundGroup,
  ProxyChain,
  SimpleRoutingRule,
} from "../../types";
import { PROTO_BADGES, resolveTargetExit } from "../../utils/nodes";

interface NodeRoutingAssignModalProps {
  open: boolean;
  dict: Dict;
  target:
    | { kind: "node"; node: NodeIR }
    | { kind: "chain"; chain: ProxyChain }
    | null;
  nodes: NodeIR[];
  chains: ProxyChain[];
  groups?: OutboundGroup[];
  rules: SimpleRoutingRule[];
  appRules: AppProxyRule[];
  extraPorts: InboundPort[];
  mainNodeId?: string | null;
  dnsRemoteDetour: string;
  onApply: (payload: BatchAssignRoutingPayload) => Promise<void>;
  onClose: () => void;
}

export function NodeRoutingAssignModal({
  open,
  dict,
  target,
  nodes,
  chains,
  groups = [],
  rules,
  appRules,
  extraPorts,
  mainNodeId,
  dnsRemoteDetour,
  onApply,
  onClose,
}: NodeRoutingAssignModalProps) {
  const [search, setSearch] = useState("");
  const [assignMain, setAssignMain] = useState(false);
  const [assignDns, setAssignDns] = useState(false);
  const [selectedRuleIds, setSelectedRuleIds] = useState<Set<string>>(new Set());
  const [selectedAppIds, setSelectedAppIds] = useState<Set<string>>(new Set());
  const [selectedPortIds, setSelectedPortIds] = useState<Set<string>>(new Set());
  const [saving, setSaving] = useState(false);

  const routingTargetVal = target
    ? target.kind === "chain"
      ? `chain:${target.chain.id}`
      : target.node.id
    : "";
  const appTargetVal = target
    ? target.kind === "chain"
      ? `chain:${target.chain.id}`
      : `node:${target.node.id}`
    : "";

  const initialState = useMemo(() => {
    if (!target) {
      return {
        isMain: false,
        isDns: false,
        ruleIds: new Set<string>(),
        appIds: new Set<string>(),
        portIds: new Set<string>(),
      };
    }
    const normRuleTarget = (t: string) =>
      target.kind === "chain" ? t : t.replace(/^node:/, "");
    return {
      isMain: mainNodeId === routingTargetVal,
      isDns: dnsRemoteDetour === routingTargetVal,
      ruleIds: new Set(
        rules.filter((r) => normRuleTarget(r.target) === routingTargetVal).map((r) => r.id),
      ),
      appIds: new Set(
        appRules
          .filter((a) => a.target === appTargetVal || a.target === routingTargetVal)
          .map((a) => a.id),
      ),
      portIds: new Set(
        extraPorts.filter((p) => normRuleTarget(p.target) === routingTargetVal).map((p) => p.id),
      ),
    };
  }, [appRules, appTargetVal, dnsRemoteDetour, extraPorts, mainNodeId, routingTargetVal, rules, target]);

  useEffect(() => {
    if (!open || !target) return;
    setSearch("");
    setAssignMain(initialState.isMain);
    setAssignDns(initialState.isDns);
    setSelectedRuleIds(new Set(initialState.ruleIds));
    setSelectedAppIds(new Set(initialState.appIds));
    setSelectedPortIds(new Set(initialState.portIds));
  }, [open, target, initialState]);

  const presets = dict.routing.presetTitles as Record<string, string>;
  const targetLabels = useMemo(
    () => ({
      direct: dict.routing.optDirect,
      reject: dict.routing.optReject,
      noNode: dict.nav.noNodeSelected,
    }),
    [dict],
  );

  const formatCurrentTarget = (rawTarget: string): string => {
    if (rawTarget === "main") return dict.routing.optMain;
    if (rawTarget === "follow") return dict.apps.targetFollow;
    if (rawTarget === "direct") return dict.routing.optDirect;
    if (rawTarget === "reject") return dict.routing.optReject;
    if (rawTarget === routingTargetVal || rawTarget === appTargetVal) {
      return dict.nodes.assignCurrentThis;
    }
    if (rawTarget.startsWith("auto:")) {
      const code = rawTarget.slice("auto:".length);
      return code === "ALL" ? dict.routing.optAutoAll : `Auto ${code}`;
    }
    const res = resolveTargetExit(rawTarget, nodes, mainNodeId, targetLabels, chains, groups);
    return res.label;
  };

  const q = search.trim().toLowerCase();
  const filteredRules = useMemo(() => {
    if (!q) return rules;
    return rules.filter((r) => {
      const title = (presets[r.id] ?? r.title).toLowerCase();
      return (
        title.includes(q) ||
        r.titleEn.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q) ||
        (r.ruleSet ?? "").toLowerCase().includes(q)
      );
    });
  }, [presets, q, rules]);

  const filteredAppRules = useMemo(() => {
    if (!q) return appRules;
    return appRules.filter(
      (a) =>
        a.name.toLowerCase().includes(q) ||
        a.processNames.some((p) => p.toLowerCase().includes(q)),
    );
  }, [appRules, q]);

  const filteredPorts = useMemo(() => {
    if (!q) return extraPorts;
    return extraPorts.filter(
      (p) => String(p.port).includes(q) || p.note.toLowerCase().includes(q),
    );
  }, [extraPorts, q]);

  const changeCount = useMemo(() => {
    if (!target) return 0;
    let count = 0;
    if (assignMain && !initialState.isMain) count += 1;
    if (assignDns !== initialState.isDns) count += 1;
    for (const r of rules) {
      const was = initialState.ruleIds.has(r.id);
      const now = selectedRuleIds.has(r.id);
      if (was !== now) count += 1;
    }
    for (const a of appRules) {
      const was = initialState.appIds.has(a.id);
      const now = selectedAppIds.has(a.id);
      if (was !== now) count += 1;
    }
    for (const p of extraPorts) {
      const was = initialState.portIds.has(p.id);
      const now = selectedPortIds.has(p.id);
      if (was !== now) count += 1;
    }
    return count;
  }, [
    appRules,
    assignDns,
    assignMain,
    extraPorts,
    initialState,
    rules,
    selectedAppIds,
    selectedPortIds,
    selectedRuleIds,
    target,
  ]);

  const totalSelected =
    (assignMain ? 1 : 0) +
    (assignDns ? 1 : 0) +
    selectedRuleIds.size +
    selectedAppIds.size +
    selectedPortIds.size;

  const toggleInSet = (
    setter: React.Dispatch<React.SetStateAction<Set<string>>>,
    id: string,
  ) => {
    setter((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleApply = async () => {
    if (!target || changeCount === 0) {
      onClose();
      return;
    }
    setSaving(true);
    try {
      const payload: BatchAssignRoutingPayload = {};
      if (assignMain && !initialState.isMain) {
        payload.mainNodeId = routingTargetVal;
      }
      if (assignDns !== initialState.isDns) {
        payload.dnsRemoteDetour = assignDns ? routingTargetVal : "main";
      }

      const changedRules: SimpleRoutingRule[] = [];
      for (const r of rules) {
        const was = initialState.ruleIds.has(r.id);
        const now = selectedRuleIds.has(r.id);
        if (was !== now) {
          changedRules.push({
            ...r,
            target: now ? routingTargetVal : "main",
            enabled: now ? true : r.enabled,
          });
        }
      }
      if (changedRules.length > 0) payload.routingRules = changedRules;

      const changedApps: AppProxyRule[] = [];
      for (const a of appRules) {
        const was = initialState.appIds.has(a.id);
        const now = selectedAppIds.has(a.id);
        if (was !== now) {
          changedApps.push({
            ...a,
            target: now ? appTargetVal : "follow",
            enabled: now ? true : a.enabled,
          });
        }
      }
      if (changedApps.length > 0) payload.appRules = changedApps;

      const changedPorts: InboundPort[] = [];
      for (const p of extraPorts) {
        const was = initialState.portIds.has(p.id);
        const now = selectedPortIds.has(p.id);
        if (was !== now) {
          changedPorts.push({
            ...p,
            target: now ? routingTargetVal : "main",
          });
        }
      }
      if (changedPorts.length > 0) payload.inboundPorts = changedPorts;

      await onApply(payload);
      onClose();
    } finally {
      setSaving(false);
    }
  };

  if (!target) return null;

  return (
    <DraggableDialog
      open={open}
      onClose={onClose}
      title={dict.nodes.assignRoutingTitle}
      subtitle={dict.nodes.assignRoutingSubtitle}
      closeLabel={dict.nodes.cancel}
      dragHandleLabel={dict.nodes.dragWindowHint}
      resetPositionLabel={dict.nodes.resetWindowPos}
      widthClass="w-[min(580px,calc(100vw-24px))]"
      footer={
        <>
          <span className="font-mono text-[11.5px] text-[var(--text-secondary)] num-tabular">
            {dict.nodes.assignSummary
              .replace("{selected}", String(totalSelected))
              .replace("{changes}", String(changeCount))}
          </span>
          <div className="flex items-center gap-2">
            <button type="button" onClick={onClose} className="ui-btn-secondary">
              {dict.nodes.cancel}
            </button>
            <button
              type="button"
              disabled={saving || changeCount === 0}
              onClick={() => void handleApply()}
              className="ui-btn-primary"
            >
              <Check className="h-3.5 w-3.5" strokeWidth={1.7} />
              {dict.nodes.assignApplyBtn}
            </button>
          </div>
        </>
      }
    >
      <div className="space-y-4 p-4">
        {/* Target Banner */}
        <div className="flex items-center justify-between gap-3 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-2.5">
          <div className="flex min-w-0 items-center gap-2">
            {target.kind === "chain" ? (
              <>
                <Waypoints
                  className="h-4 w-4 shrink-0 text-[var(--accent-focus)]"
                  strokeWidth={1.6}
                />
                <span className="truncate text-[13px] font-semibold text-[var(--text-primary)]">
                  {target.chain.name}
                </span>
              </>
            ) : (
              <NodeLabel
                remark={target.node.remark}
                region={target.node.region}
                size="md"
                className="font-semibold text-[var(--text-primary)]"
              />
            )}
          </div>
          <span className="shrink-0 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2 py-0.5 font-mono text-[11px] font-medium text-[var(--text-secondary)]">
            {target.kind === "chain"
              ? `${target.chain.hops.length}H`
              : PROTO_BADGES[target.node.protocol]}
          </span>
        </div>

        {/* Global Exits */}
        <div className="space-y-1.5">
          <div className="text-[11.5px] font-medium text-[var(--text-secondary)]">
            {dict.nodes.assignSectionGlobal}
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label
              className={`flex items-center justify-between gap-2 rounded-[10px] border px-3 py-2 text-[12px] transition-colors cursor-pointer ${
                assignMain
                  ? "border-[var(--accent-focus)] bg-[var(--accent-soft)]"
                  : "border-[var(--border-hairline)] bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)]"
              }`}
            >
              <span className="flex min-w-0 items-center gap-2">
                <input
                  type="checkbox"
                  checked={assignMain}
                  disabled={initialState.isMain}
                  onChange={(e) => setAssignMain(e.target.checked)}
                  className="h-3.5 w-3.5 shrink-0 accent-[var(--accent-primary)]"
                />
                <Shield className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]" strokeWidth={1.6} />
                <span className="truncate font-medium text-[var(--text-primary)]">
                  {dict.nodes.assignMainExit}
                </span>
              </span>
              {initialState.isMain && (
                <span className="shrink-0 text-[11px] text-[var(--text-secondary)]">
                  {dict.nodes.actActive}
                </span>
              )}
            </label>

            <label
              className={`flex items-center justify-between gap-2 rounded-[10px] border px-3 py-2 text-[12px] transition-colors cursor-pointer ${
                assignDns
                  ? "border-[var(--accent-focus)] bg-[var(--accent-soft)]"
                  : "border-[var(--border-hairline)] bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)]"
              }`}
            >
              <span className="flex min-w-0 items-center gap-2">
                <input
                  type="checkbox"
                  checked={assignDns}
                  onChange={(e) => setAssignDns(e.target.checked)}
                  className="h-3.5 w-3.5 shrink-0 accent-[var(--accent-primary)]"
                />
                <Globe className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.6} />
                <span className="truncate font-medium text-[var(--text-primary)]">
                  {dict.nodes.assignDnsDetour}
                </span>
              </span>
            </label>
          </div>
        </div>

        {/* Search filter for rules / apps / ports */}
        <div className="relative">
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]"
            strokeWidth={1.5}
          />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={dict.nodes.assignSearchPh}
            className="ui-input h-8 w-full pr-3 pl-8 text-[12px]"
          />
        </div>

        {/* Routing Rules Checklist */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text-secondary)]">
              <Layers className="h-3.5 w-3.5" strokeWidth={1.5} />
              {dict.nodes.assignSectionRules} ({selectedRuleIds.size}/{rules.length})
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() =>
                  setSelectedRuleIds(
                    new Set(
                      filteredRules
                        .filter((r) => r.target !== "direct" && r.target !== "reject")
                        .map((r) => r.id),
                    ),
                  )
                }
                className="text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] underline cursor-pointer"
              >
                {dict.nodes.assignSelectProxyRules}
              </button>
              {selectedRuleIds.size > 0 && (
                <button
                  type="button"
                  onClick={() => setSelectedRuleIds(new Set())}
                  className="text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] underline cursor-pointer"
                >
                  {dict.nodes.assignClearAll}
                </button>
              )}
            </div>
          </div>

          <div className="max-h-52 divide-y divide-[var(--border-hairline)] overflow-y-auto rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            {filteredRules.length === 0 ? (
              <div className="px-3 py-4 text-center text-[12px] text-[var(--text-secondary)]">
                {dict.nodes.noMatchTitle}
              </div>
            ) : (
              filteredRules.map((r) => {
                const checked = selectedRuleIds.has(r.id);
                const title = presets[r.id] ?? r.title;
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
                        onChange={() => toggleInSet(setSelectedRuleIds, r.id)}
                        className="h-3.5 w-3.5 shrink-0 accent-[var(--accent-primary)]"
                      />
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-medium text-[var(--text-primary)]">
                            {title}
                          </span>
                          {!r.enabled && (
                            <span className="rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1 text-[10px] text-[var(--text-secondary)]">
                              OFF
                            </span>
                          )}
                        </div>
                        <div className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                          {r.ruleSet ?? r.description}
                        </div>
                      </div>
                    </div>
                    <span className="max-w-[140px] shrink-0 truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)]">
                      {formatCurrentTarget(r.target)}
                    </span>
                  </label>
                );
              })
            )}
          </div>
        </div>

        {/* App Proxy Rules Checklist */}
        {appRules.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-[11.5px] font-medium text-[var(--text-secondary)]">
              {dict.nodes.assignSectionApps} ({selectedAppIds.size}/{appRules.length})
            </div>
            <div className="max-h-40 divide-y divide-[var(--border-hairline)] overflow-y-auto rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
              {filteredAppRules.map((a) => {
                const checked = selectedAppIds.has(a.id);
                return (
                  <label
                    key={a.id}
                    className={`flex items-center justify-between gap-2.5 px-3 py-2 text-[12px] transition-colors cursor-pointer ${
                      checked ? "bg-[var(--accent-soft)]" : "hover:bg-[var(--bg-hover)]"
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleInSet(setSelectedAppIds, a.id)}
                        className="h-3.5 w-3.5 shrink-0 accent-[var(--accent-primary)]"
                      />
                      <div className="min-w-0">
                        <div className="truncate font-medium text-[var(--text-primary)]">
                          {a.name}
                        </div>
                        <div className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                          {a.processNames.slice(0, 3).join(", ")}
                        </div>
                      </div>
                    </div>
                    <span className="max-w-[140px] shrink-0 truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)]">
                      {formatCurrentTarget(a.target)}
                    </span>
                  </label>
                );
              })}
            </div>
          </div>
        )}

        {/* Dedicated Inbound Ports Checklist */}
        {extraPorts.length > 0 && (
          <div className="space-y-1.5">
            <div className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text-secondary)]">
              <Network className="h-3.5 w-3.5" strokeWidth={1.5} />
              {dict.nodes.assignSectionPorts} ({selectedPortIds.size}/{extraPorts.length})
            </div>
            <div className="max-h-32 divide-y divide-[var(--border-hairline)] overflow-y-auto rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
              {filteredPorts.map((p) => {
                const checked = selectedPortIds.has(p.id);
                return (
                  <label
                    key={p.id}
                    className={`flex items-center justify-between gap-2.5 px-3 py-2 text-[12px] transition-colors cursor-pointer ${
                      checked ? "bg-[var(--accent-soft)]" : "hover:bg-[var(--bg-hover)]"
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleInSet(setSelectedPortIds, p.id)}
                        className="h-3.5 w-3.5 shrink-0 accent-[var(--accent-primary)]"
                      />
                      <span className="font-mono font-medium text-[var(--text-primary)] num-tabular">
                        :{p.port}
                      </span>
                      <span className="truncate text-[var(--text-secondary)]">{p.note}</span>
                    </div>
                    <span className="max-w-[140px] shrink-0 truncate rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)]">
                      {formatCurrentTarget(p.target)}
                    </span>
                  </label>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </DraggableDialog>
  );
}
