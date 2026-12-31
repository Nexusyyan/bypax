import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FlaskConical,
  HelpCircle,
  Layers,
  Pencil,
  Play,
  Plus,
  Trash2,
  Waypoints,
  X,
  XCircle,
} from "lucide-react";
import { CustomSelect, type SelectGroup } from "../../components/CustomSelect";
import { RegionFlag, parseFlagText } from "../../components/RegionFlag";
import { SegmentedControl } from "../../components/SegmentedControl";
import type { Dict } from "../../i18n";
import type {
  NodeIR,
  OutboundGroup,
  ProxyChain,
  RouteCaseStatus,
  RouteRegressionCase,
  RouteRegressionCaseResult,
  RouteRegressionRunReport,
} from "../../types";
import { computeAvailableRegions, formatLatency } from "../../utils/nodes";

export interface RouteRegressionDraftSeed {
  name?: string;
  processName?: string;
  exePath?: string;
  targetHost?: string;
  targetPort?: number;
  protocol?: "tcp" | "udp" | "quic";
  expectedTarget?: string;
  nonce: number;
}

interface RouteRegressionPanelProps {
  dict: Dict;
  cases: RouteRegressionCase[];
  lastReport: RouteRegressionRunReport | null;
  running: boolean;
  nodes: NodeIR[];
  chains: ProxyChain[];
  groups?: OutboundGroup[];
  mainNodeId?: string | null;
  compact?: boolean;
  draftSeed?: RouteRegressionDraftSeed | null;
  onSaveCase: (testCase: RouteRegressionCase) => Promise<void>;
  onDeleteCase: (id: string) => Promise<void>;
  onRunAll: () => Promise<void>;
}

function statusLabel(status: RouteCaseStatus | null | undefined, dict: Dict): string {
  switch (status) {
    case "pass":
      return dict.routing.regressionStatusPass;
    case "fail":
      return dict.routing.regressionStatusFail;
    case "unknown":
      return dict.routing.regressionStatusUnknown;
    default:
      return dict.routing.regressionStatusNotRun;
  }
}

function layerLabel(layer: string | null | undefined, dict: Dict): string {
  switch (layer) {
    case "app_proxy":
      return dict.routing.regressionLayerApp;
    case "routing":
      return dict.routing.regressionLayerRouting;
    case "builtin":
      return dict.routing.regressionLayerBuiltin;
    case "mode":
      return dict.routing.regressionLayerMode;
    default:
      return dict.routing.regressionLayerFallback;
  }
}

export function RouteRegressionPanel({
  dict,
  cases,
  lastReport,
  running,
  nodes,
  chains,
  groups: outboundGroups = [],
  mainNodeId,
  compact = false,
  draftSeed,
  onSaveCase,
  onDeleteCase,
  onRunAll,
}: RouteRegressionPanelProps) {
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [processName, setProcessName] = useState("");
  const [exePath, setExePath] = useState("");
  const [targetHost, setTargetHost] = useState("");
  const [targetPort, setTargetPort] = useState("443");
  const [protocol, setProtocol] = useState<"tcp" | "udp" | "quic">("tcp");
  const [expectedTarget, setExpectedTarget] = useState("direct");
  const [saving, setSaving] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  useEffect(() => {
    if (!draftSeed) return;
    setEditingId(null);
    setName(draftSeed.name ?? "");
    setProcessName(draftSeed.processName ?? "");
    setExePath(draftSeed.exePath ?? "");
    setTargetHost(draftSeed.targetHost ?? "");
    setTargetPort(String(draftSeed.targetPort ?? 443));
    setProtocol(draftSeed.protocol ?? "tcp");
    setExpectedTarget(draftSeed.expectedTarget || "direct");
    setFormErr(null);
    setFormOpen(true);
  }, [draftSeed]);

  const availableRegions = useMemo(() => computeAvailableRegions(nodes), [nodes]);
  const regionNames = dict.routing.regions as Record<string, string>;

  const targetGroups = useMemo<SelectGroup[]>(() => {
    const mainNode = nodes.find((n) => n.id === mainNodeId) ?? nodes[0] ?? null;
    const mainMeta = mainNode ? parseFlagText(mainNode.remark, mainNode.region).cleanText : undefined;

    const actionsGroup: SelectGroup = {
      label: dict.routing.optActionsGroup,
      options: [
        { value: "direct", label: dict.routing.optDirect },
        { value: "reject", label: dict.routing.optReject, tone: "danger" },
        { value: "main", label: dict.routing.optMain, meta: mainMeta },
      ],
    };

    const autoGroup: SelectGroup = {
      label: dict.routing.optAutoGroup,
      options: [
        ...availableRegions.map((b) => ({
          value: `auto:${b.code}`,
          label: `${dict.routing.optAutoRegionPrefix} ${regionNames[b.code] ?? b.code}`,
          meta: String(b.count),
          icon: <RegionFlag code={b.code} size="xs" />,
        })),
        {
          value: "auto:ALL",
          label: dict.routing.optAutoAll,
          meta: String(nodes.length),
        },
      ],
    };

    const groups: SelectGroup[] = [actionsGroup, autoGroup];
    if (outboundGroups.length > 0) {
      groups.push({
        label: dict.routing.optGroupsGroup,
        options: outboundGroups.map((g) => ({
          value: `group:${g.id}`,
          label: g.name,
          meta: String(g.members.length),
          icon: g.region ? (
            <RegionFlag code={g.region} size="xs" />
          ) : (
            <Layers
              className="h-3 w-3 shrink-0 text-[var(--accent-focus)]"
              strokeWidth={1.6}
            />
          ),
        })),
      });
    }
    if (chains.length > 0) {
      groups.push({
        label: dict.routing.optChainsGroup,
        options: chains.map((c) => {
          const parsed = parseFlagText(c.name);
          return {
            value: `chain:${c.id}`,
            label: parsed.cleanText,
            meta:
              c.realDelayMs != null
                ? `${c.hops.length}H \u00b7 ${formatLatency(c.realDelayMs)}`
                : `${c.hops.length}H`,
            icon: parsed.isoCode ? (
              <span className="inline-flex shrink-0 items-center gap-1">
                <Waypoints
                  className="h-3 w-3 shrink-0 text-[var(--accent-focus)]"
                  strokeWidth={1.6}
                />
                <RegionFlag code={parsed.isoCode} size="xs" />
              </span>
            ) : (
              <Waypoints
                className="h-3 w-3 shrink-0 text-[var(--accent-focus)]"
                strokeWidth={1.6}
              />
            ),
          };
        }),
      });
    }
    if (nodes.length > 0) {
      groups.push({
        label: dict.routing.optNodesGroup,
        options: nodes.map((n) => {
          const parsed = parseFlagText(n.remark, n.region);
          return {
            value: `node:${n.id}`,
            label: parsed.cleanText,
            meta: n.realDelayMs != null ? formatLatency(n.realDelayMs) : undefined,
            icon: parsed.isoCode ? <RegionFlag code={parsed.isoCode} size="xs" /> : undefined,
          };
        }),
      });
    }
    return groups;
  }, [availableRegions, chains, dict, mainNodeId, nodes, outboundGroups, regionNames]);

  const resultByCaseId = useMemo(() => {
    const map = new Map<string, RouteRegressionCaseResult>();
    if (lastReport) {
      for (const r of lastReport.results) {
        map.set(r.caseId, r);
      }
    }
    return map;
  }, [lastReport]);

  const formatTargetDisplay = (target: string | null | undefined): string => {
    if (!target) return "--";
    if (target === "direct") return dict.routing.optDirect;
    if (target === "reject") return dict.routing.optReject;
    if (target === "main") return dict.routing.optMain;
    if (target === "follow") return dict.apps.targetFollowShort;
    if (target.startsWith("auto:")) {
      const code = target.slice(5).toUpperCase();
      if (code === "ALL") return dict.routing.optAutoAll;
      return `${dict.routing.optAutoRegionPrefix} ${regionNames[code] ?? code}`;
    }
    if (target.startsWith("group:")) {
      const grp = outboundGroups.find((g) => g.id === target.slice(6));
      return grp ? grp.name : target;
    }
    if (target.startsWith("chain:")) {
      const ch = chains.find((c) => c.id === target.slice(6));
      return ch ? ch.name : target;
    }
    const nid = target.startsWith("node:") ? target.slice(5) : target;
    const node = nodes.find((n) => n.id === nid);
    return node ? parseFlagText(node.remark, node.region).cleanText : target;
  };

  const openNewForm = () => {
    setEditingId(null);
    setName("");
    setProcessName("");
    setExePath("");
    setTargetHost("");
    setTargetPort("443");
    setProtocol("tcp");
    setExpectedTarget("direct");
    setFormErr(null);
    setFormOpen(true);
  };

  const openEditForm = (tc: RouteRegressionCase) => {
    setEditingId(tc.id);
    setName(tc.name);
    setProcessName(tc.processName ?? "");
    setExePath(tc.exePath ?? "");
    setTargetHost(tc.targetHost);
    setTargetPort(String(tc.targetPort || 443));
    const p = (tc.protocol || "tcp").toLowerCase();
    setProtocol(p === "udp" || p === "quic" ? p : "tcp");
    const normExpected =
      tc.expectedTarget === "direct" ||
      tc.expectedTarget === "reject" ||
      tc.expectedTarget === "main" ||
      tc.expectedTarget.startsWith("auto:") ||
      tc.expectedTarget.startsWith("group:") ||
      tc.expectedTarget.startsWith("chain:") ||
      tc.expectedTarget.startsWith("node:")
        ? tc.expectedTarget
        : `node:${tc.expectedTarget}`;
    setExpectedTarget(normExpected);
    setFormErr(null);
    setFormOpen(true);
  };

  const handleSubmit = async () => {
    const cleanName = name.trim();
    const cleanHost = targetHost.trim();
    if (!cleanName || !cleanHost) {
      setFormErr(
        !cleanName ? dict.routing.regressionFormName : dict.routing.regressionFormHost,
      );
      return;
    }
    const parsedPort = Number.parseInt(targetPort.trim(), 10);
    const existing = editingId ? cases.find((c) => c.id === editingId) : null;
    setFormErr(null);
    setSaving(true);
    try {
      await onSaveCase({
        id: existing?.id ?? "",
        name: cleanName,
        processName: processName.trim() || null,
        exePath: exePath.trim() || null,
        ancestorName: existing?.ancestorName ?? null,
        targetHost: cleanHost,
        targetPort: Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? parsedPort : 443,
        protocol,
        expectedTarget,
        notes: existing?.notes ?? null,
        createdAt: existing?.createdAt ?? "",
        updatedAt: "",
        lastStatus: existing?.lastStatus ?? null,
        lastActualTarget: existing?.lastActualTarget ?? null,
        lastMatchedRuleId: existing?.lastMatchedRuleId ?? null,
        lastMatchedRuleName: existing?.lastMatchedRuleName ?? null,
        lastRunAt: existing?.lastRunAt ?? null,
      });
      setFormOpen(false);
    } catch (err) {
      setFormErr(String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className={compact ? "space-y-3" : "ui-card w-full overflow-hidden"}>
      {/* Header Bar */}
      <div
        className={`flex flex-wrap items-center justify-between gap-2 ${
          compact
            ? ""
            : "border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2.5"
        }`}
      >
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]">
              <FlaskConical
                className="h-3.5 w-3.5 text-[var(--text-secondary)]"
                strokeWidth={1.6}
              />
              {dict.routing.regressionTitle}
            </span>
            <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10.5px] num-tabular text-[var(--text-secondary)]">
              {cases.length}
            </span>
            {lastReport && lastReport.total > 0 && (
              <div className="flex flex-wrap items-center gap-1 text-[11px] font-mono num-tabular">
                <span
                  className="rounded-[5px] border px-1.5 py-0.5 font-medium"
                  style={{
                    borderColor: "var(--success-border)",
                    backgroundColor: "var(--success-bg)",
                    color: "var(--success-text)",
                  }}
                >
                  {dict.routing.regressionSummaryPass.replace("{count}", String(lastReport.passed))}
                </span>
                {lastReport.failed > 0 && (
                  <span
                    className="rounded-[5px] border px-1.5 py-0.5 font-medium"
                    style={{
                      borderColor: "var(--danger-border)",
                      backgroundColor: "var(--danger-bg)",
                      color: "var(--danger-text-on-bg)",
                    }}
                  >
                    {dict.routing.regressionSummaryFail.replace(
                      "{count}",
                      String(lastReport.failed),
                    )}
                  </span>
                )}
                {lastReport.unknown > 0 && (
                  <span
                    className="rounded-[5px] border px-1.5 py-0.5 font-medium"
                    style={{
                      borderColor: "var(--warning-border)",
                      backgroundColor: "var(--warning-bg)",
                      color: "var(--warning-text)",
                    }}
                  >
                    {dict.routing.regressionSummaryUnknown.replace(
                      "{count}",
                      String(lastReport.unknown),
                    )}
                  </span>
                )}
                {lastReport.changed > 0 && (
                  <span
                    className="rounded-[5px] border border-[var(--border-hairline)] px-1.5 py-0.5 font-medium"
                    style={{
                      backgroundColor: "var(--accent-soft)",
                      color: "var(--accent-focus)",
                    }}
                  >
                    {dict.routing.regressionSummaryChanged.replace(
                      "{count}",
                      String(lastReport.changed),
                    )}
                  </span>
                )}
              </div>
            )}
          </div>
          {!compact && (
            <p className="text-[11.5px] text-[var(--text-secondary)]">
              {dict.routing.regressionSubtitle}
            </p>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            onClick={() => (formOpen ? setFormOpen(false) : openNewForm())}
            className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
          >
            <Plus className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
            {dict.routing.regressionAddCase}
          </button>
          <button
            type="button"
            disabled={running || cases.length === 0}
            onClick={() => void onRunAll()}
            className="ui-btn-primary h-7 px-3 text-[11.5px]"
          >
            <Play className="h-3 w-3" strokeWidth={1.7} />
            {running ? dict.routing.regressionRunning : dict.routing.regressionRunAll}
          </button>
        </div>
      </div>

      {/* Inline Add / Edit Case Form */}
      {formOpen && (
        <div
          className={`space-y-3 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[12px] ${
            compact ? "rounded-[12px] border p-3.5" : "px-4 py-3.5"
          }`}
        >
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <div className="space-y-1">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                {dict.routing.regressionFormName}
              </label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={dict.routing.regressionFormNamePh}
                className="ui-input h-8 w-full px-2.5 text-[12px]"
              />
            </div>
            <div className="space-y-1">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                {dict.routing.regressionFormHost}
              </label>
              <input
                type="text"
                value={targetHost}
                onChange={(e) => setTargetHost(e.target.value)}
                placeholder={dict.routing.regressionFormHostPh}
                className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <div className="space-y-1">
              <label className="block text-[11.5px] font-medium text-[var(--text-secondary)]">
                {dict.routing.regressionFormProcess}
              </label>
              <input
                type="text"
                value={processName}
                onChange={(e) => setProcessName(e.target.value)}
                placeholder={dict.routing.regressionFormProcessPh}
                className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
              />
            </div>
            <div className="space-y-1">
              <label className="block text-[11.5px] font-medium text-[var(--text-secondary)]">
                {dict.routing.regressionFormExePath}
              </label>
              <input
                type="text"
                value={exePath}
                onChange={(e) => setExePath(e.target.value)}
                placeholder={dict.routing.regressionFormExePathPh}
                className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <div className="space-y-1">
              <label className="block text-[11.5px] font-medium text-[var(--text-secondary)]">
                {dict.routing.regressionFormPort}
              </label>
              <input
                type="text"
                inputMode="numeric"
                value={targetPort}
                onChange={(e) => setTargetPort(e.target.value.replace(/[^0-9]/g, "").slice(0, 5))}
                className="ui-input h-8 w-full px-2.5 font-mono text-[12px] num-tabular"
              />
            </div>
            <div className="space-y-1">
              <label className="block text-[11.5px] font-medium text-[var(--text-secondary)]">
                {dict.routing.regressionFormProto}
              </label>
              <SegmentedControl
                value={protocol}
                options={[
                  { value: "tcp", label: "TCP" },
                  { value: "udp", label: "UDP" },
                  { value: "quic", label: "QUIC" },
                ]}
                onChange={setProtocol}
                ariaLabel={dict.routing.regressionFormProto}
                fullWidth
              />
            </div>
            <div className="space-y-1">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                {dict.routing.regressionFormExpected}
              </label>
              <CustomSelect
                value={expectedTarget}
                groups={targetGroups}
                onChange={setExpectedTarget}
                searchPlaceholder={dict.routing.selectSearchPh}
                emptyLabel={dict.routing.selectEmpty}
              />
            </div>
          </div>

          {formErr && (
            <div
              className="flex items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[11.5px]"
              style={{
                borderColor: "var(--danger-border)",
                backgroundColor: "var(--danger-bg)",
                color: "var(--danger-text-on-bg)",
              }}
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
              <span>{formErr}</span>
            </div>
          )}

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setFormOpen(false)}
              className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
            >
              <X className="h-3 w-3" strokeWidth={1.6} />
              {dict.nodes.cancel}
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSubmit()}
              className="ui-btn-primary h-7 px-3 text-[11.5px]"
            >
              {dict.routing.btnSave}
            </button>
          </div>
        </div>
      )}

      {/* Cases List */}
      {cases.length === 0 ? (
        <div
          className={`text-center ${
            compact
              ? "rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-8"
              : "px-4 py-7"
          }`}
        >
          <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
            {dict.routing.regressionEmptyTitle}
          </div>
          <p className="mt-1 text-[11.5px] text-[var(--text-secondary)]">
            {dict.routing.regressionEmptyDesc}
          </p>
        </div>
      ) : (
        <div
          className={
            compact
              ? "divide-y divide-[var(--border-hairline)] overflow-hidden rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-surface)]"
              : "divide-y divide-[var(--border-hairline)]"
          }
        >
          {cases.map((tc) => {
            const run = resultByCaseId.get(tc.id) ?? null;
            const status: RouteCaseStatus = run?.status ?? tc.lastStatus ?? "not_run";
            const changed = run?.changed ?? false;
            const actualTarget = run ? run.actualTarget : tc.lastActualTarget;
            const matchedRuleName = run ? run.matchedRuleName : tc.lastMatchedRuleName;

            const badgeStyle =
              status === "pass"
                ? {
                    borderColor: "var(--success-border)",
                    backgroundColor: "var(--success-bg)",
                    color: "var(--success-text)",
                  }
                : status === "fail"
                  ? {
                      borderColor: "var(--danger-border)",
                      backgroundColor: "var(--danger-bg)",
                      color: "var(--danger-text-on-bg)",
                    }
                  : status === "unknown"
                    ? {
                        borderColor: "var(--warning-border)",
                        backgroundColor: "var(--warning-bg)",
                        color: "var(--warning-text)",
                      }
                    : {
                        borderColor: "var(--border-hairline)",
                        backgroundColor: "var(--bg-subtle)",
                        color: "var(--text-secondary)",
                      };

            return (
              <div key={tc.id} className="space-y-1.5 px-4 py-3 text-[12px]">
                <div className="flex items-start justify-between gap-2.5">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className="inline-flex shrink-0 items-center gap-1 rounded-[6px] border px-1.5 py-0.5 text-[11px] font-medium"
                        style={badgeStyle}
                      >
                        {status === "pass" ? (
                          <CheckCircle2 className="h-3 w-3" strokeWidth={1.8} />
                        ) : status === "fail" ? (
                          <XCircle className="h-3 w-3" strokeWidth={1.8} />
                        ) : status === "unknown" ? (
                          <HelpCircle className="h-3 w-3" strokeWidth={1.8} />
                        ) : null}
                        {statusLabel(status, dict)}
                      </span>
                      {changed && (
                        <span
                          className="inline-flex shrink-0 items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] px-1.5 py-0.5 text-[10.5px] font-medium"
                          style={{
                            backgroundColor: "var(--accent-soft)",
                            color: "var(--accent-focus)",
                          }}
                          title={
                            run?.previousStatus
                              ? `${statusLabel(run.previousStatus, dict)} -> ${statusLabel(status, dict)}`
                              : dict.routing.regressionChangedBadge
                          }
                        >
                          {dict.routing.regressionChangedBadge}
                          {run?.previousStatus && (
                            <span className="font-mono text-[10px]">
                              ({statusLabel(run.previousStatus, dict)} {"->"} {statusLabel(status, dict)})
                            </span>
                          )}
                        </span>
                      )}
                      <span
                        className="truncate font-semibold text-[var(--text-primary)]"
                        title={tc.name}
                      >
                        {tc.name}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-[var(--text-secondary)]">
                      {tc.processName && (
                        <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[var(--text-primary)]">
                          {tc.processName}
                        </span>
                      )}
                      <span className="truncate num-tabular">
                        {tc.targetHost}:{tc.targetPort || 443}
                      </span>
                      <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1 py-0.5 uppercase text-[10px]">
                        {tc.protocol || "tcp"}
                      </span>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1">
                    <button
                      type="button"
                      onClick={() => openEditForm(tc)}
                      aria-label={dict.apps.actEdit}
                      title={dict.apps.actEdit}
                      className="ui-btn-ghost h-7 w-7 p-0"
                    >
                      <Pencil className="h-3.5 w-3.5" strokeWidth={1.5} />
                    </button>
                    <button
                      type="button"
                      onClick={() => void onDeleteCase(tc.id)}
                      aria-label={dict.apps.actDelete}
                      title={dict.apps.actDelete}
                      className="ui-btn-danger-ghost h-7 w-7 p-0"
                    >
                      <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                    </button>
                  </div>
                </div>

                {/* Expected vs Actual + Matched Rule */}
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1.5 text-[11.5px]">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                    <span className="text-[var(--text-secondary)]">
                      {dict.routing.regressionExpectedLabel}:
                    </span>
                    <span className="font-medium text-[var(--text-primary)]">
                      {formatTargetDisplay(tc.expectedTarget)}
                    </span>
                    <ArrowRight
                      className="h-3 w-3 shrink-0 text-[var(--text-tertiary)]"
                      strokeWidth={1.6}
                    />
                    <span className="text-[var(--text-secondary)]">
                      {dict.routing.regressionActualLabel}:
                    </span>
                    <span
                      className="font-semibold"
                      style={{
                        color:
                          status === "fail"
                            ? "var(--danger-text)"
                            : status === "unknown"
                              ? "var(--warning-text)"
                              : status === "pass"
                                ? "var(--success-text)"
                                : "var(--text-secondary)",
                      }}
                    >
                      {status === "unknown"
                        ? dict.routing.regressionStatusUnknown
                        : actualTarget
                          ? formatTargetDisplay(actualTarget)
                          : "--"}
                    </span>
                  </div>

                  {matchedRuleName && (
                    <div className="flex min-w-0 items-center gap-1.5">
                      {run && (
                        <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--text-secondary)]">
                          {layerLabel(run.matchedLayer, dict)}
                        </span>
                      )}
                      <span
                        className="truncate font-mono text-[11px] text-[var(--text-secondary)]"
                        title={run ? `${matchedRuleName} (${run.matchedBy})` : matchedRuleName}
                      >
                        {matchedRuleName}
                      </span>
                    </div>
                  )}
                </div>

                {run?.unknownReason && (
                  <div
                    className="rounded-[8px] border px-2.5 py-1.5 text-[11px]"
                    style={{
                      borderColor: "var(--warning-border)",
                      backgroundColor: "var(--warning-bg)",
                      color: "var(--warning-text)",
                    }}
                  >
                    {run.unknownReason}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
