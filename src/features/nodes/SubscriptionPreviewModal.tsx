import { useMemo, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  Check,
  GitCompare,
  Link2,
  RefreshCw,
} from "lucide-react";
import { DraggableDialog } from "../../components/DraggableDialog";
import { NodeLabel } from "../../components/RegionFlag";
import type { Dict } from "../../i18n";
import type { SubscriptionRefreshPreview } from "../../types";
import { PROTO_BADGES } from "../../utils/nodes";

type PreviewTab = "all" | "added" | "removed" | "changed";

interface SubscriptionPreviewModalProps {
  preview: SubscriptionRefreshPreview | null;
  dict: Dict;
  committing: boolean;
  recalculating: boolean;
  resolvingLegacy: boolean;
  staleError: string | null;
  commitError: string | null;
  onClose: () => void;
  onConfirm: () => Promise<void>;
  onRecalculate: () => Promise<void>;
  onResolveLegacy: (claimUnowned: boolean) => Promise<void>;
}

function refKindLabel(kind: string, dict: Dict): string {
  switch (kind) {
    case "main_exit":
      return dict.nodes.subPreviewRefKindMain;
    case "routing_rule":
      return dict.nodes.subPreviewRefKindRouting;
    case "app_rule":
      return dict.nodes.subPreviewRefKindApp;
    case "proxy_chain":
      return dict.nodes.subPreviewRefKindChain;
    case "inbound_port":
      return dict.nodes.subPreviewRefKindPort;
    case "dns_detour":
      return dict.nodes.subPreviewRefKindDns;
    default:
      return kind;
  }
}

export function SubscriptionPreviewModal({
  preview,
  dict,
  committing,
  recalculating,
  resolvingLegacy,
  staleError,
  commitError,
  onClose,
  onConfirm,
  onRecalculate,
  onResolveLegacy,
}: SubscriptionPreviewModalProps) {
  const [tab, setTab] = useState<PreviewTab>("all");

  const totalDiffCount = useMemo(() => {
    if (!preview) return 0;
    return preview.added.length + preview.removed.length + preview.changed.length;
  }, [preview]);

  if (!preview) return null;

  const showAdded = tab === "all" || tab === "added";
  const showRemoved = tab === "all" || tab === "removed";
  const showChanged = tab === "all" || tab === "changed";
  const canApply =
    !committing &&
    !recalculating &&
    !resolvingLegacy &&
    !staleError &&
    !preview.requiresLegacyDisambiguation;

  return (
    <DraggableDialog
      open={Boolean(preview)}
      onClose={onClose}
      title={`${dict.nodes.subPreviewTitle} - ${preview.subscriptionName}`}
      subtitle={dict.nodes.subPreviewSubtitle}
      closeLabel={dict.nodes.cancel}
      dragHandleLabel={dict.nodes.dragWindowHint}
      resetPositionLabel={dict.nodes.resetWindowPos}
      storageKey="bypax-sub-preview-pos-v1"
      widthClass="w-[min(800px,calc(100vw-24px))]"
      heightClass="h-[min(86dvh,780px)]"
      bodyClassName="flex min-h-0 flex-1 flex-col overflow-hidden"
      headerActions={
        <button
          type="button"
          disabled={recalculating || committing}
          onClick={() => void onRecalculate()}
          className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
          title={dict.nodes.subPreviewRecalculate}
        >
          <RefreshCw
            className={`h-3 w-3 text-[var(--text-secondary)] ${recalculating ? "animate-spin" : ""}`}
            strokeWidth={1.6}
          />
          <span className="hidden sm:inline">{dict.nodes.subPreviewRecalculate}</span>
        </button>
      }
    >
      {/* Summary Chips Bar */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2.5 text-[11.5px]">
        <div className="flex flex-wrap items-center gap-1.5">
          <span
            className="inline-flex items-center rounded-[6px] border px-2 py-0.5 font-mono font-medium num-tabular"
            style={{
              borderColor: "var(--success-border)",
              backgroundColor: "var(--success-bg)",
              color: "var(--success-text)",
            }}
          >
            {dict.nodes.subPreviewAdded.replace("{count}", String(preview.added.length))}
          </span>
          <span
            className="inline-flex items-center rounded-[6px] border px-2 py-0.5 font-mono font-medium num-tabular"
            style={{
              borderColor: "var(--danger-border)",
              backgroundColor: "var(--danger-bg)",
              color: "var(--danger-text-on-bg)",
            }}
          >
            {dict.nodes.subPreviewRemoved.replace("{count}", String(preview.removed.length))}
          </span>
          <span
            className="inline-flex items-center rounded-[6px] border px-2 py-0.5 font-mono font-medium num-tabular"
            style={{
              borderColor: "var(--warning-border)",
              backgroundColor: "var(--warning-bg)",
              color: "var(--warning-text)",
            }}
          >
            {dict.nodes.subPreviewChanged.replace("{count}", String(preview.changed.length))}
          </span>
          <span className="inline-flex items-center rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2 py-0.5 font-mono num-tabular text-[var(--text-secondary)]">
            {dict.nodes.subPreviewUnchanged.replace("{count}", String(preview.unchangedCount))}
          </span>
        </div>
        <span
          className="font-mono text-[11px] num-tabular text-[var(--text-secondary)]"
          title={preview.baseRevision}
        >
          {preview.baseRevision}
        </span>
      </div>

      {/* Scrollable Body */}
      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto overscroll-contain px-4 py-3.5 text-[12px] [scrollbar-gutter:stable]">
        {/* Stale Preview Error Banner */}
        {staleError && (
          <div
            className="flex flex-wrap items-center justify-between gap-2.5 rounded-[12px] border px-3.5 py-2.5"
            style={{
              borderColor: "var(--warning-border)",
              backgroundColor: "var(--warning-bg)",
              color: "var(--warning-text)",
            }}
          >
            <div className="flex min-w-0 flex-1 items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" strokeWidth={1.7} />
              <div className="min-w-0 space-y-0.5">
                <div className="font-semibold">{dict.nodes.subPreviewStaleTitle}</div>
                <div className="break-words text-[11.5px] opacity-90">{staleError}</div>
              </div>
            </div>
            <button
              type="button"
              disabled={recalculating}
              onClick={() => void onRecalculate()}
              className="ui-btn-primary h-7 shrink-0 px-2.5 text-[11.5px]"
            >
              <RefreshCw
                className={`h-3 w-3 ${recalculating ? "animate-spin" : ""}`}
                strokeWidth={1.7}
              />
              {dict.nodes.subPreviewRecalculate}
            </button>
          </div>
        )}

        {/* General Commit Error Banner */}
        {commitError && !staleError && (
          <div
            className="flex items-start gap-2 rounded-[10px] border px-3 py-2 text-[11.5px]"
            style={{
              borderColor: "var(--danger-border)",
              backgroundColor: "var(--danger-bg)",
              color: "var(--danger-text-on-bg)",
            }}
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" strokeWidth={1.7} />
            <span className="break-words">{commitError}</span>
          </div>
        )}

        {/* Legacy Same-Name Disambiguation Banner */}
        {preview.requiresLegacyDisambiguation && preview.legacyAmbiguity && (
          <div
            className="space-y-2.5 rounded-[12px] border px-3.5 py-3"
            style={{
              borderColor: "var(--warning-border)",
              backgroundColor: "var(--warning-bg)",
              color: "var(--warning-text)",
            }}
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" strokeWidth={1.7} />
              <div className="min-w-0 space-y-1">
                <div className="font-semibold">{dict.nodes.subPreviewLegacyTitle}</div>
                <p className="text-[11.5px] leading-relaxed">
                  {dict.nodes.subPreviewLegacyDesc
                    .replace("{count}", String(preview.legacyAmbiguity.unownedNodeCount))
                    .replace("{group}", preview.legacyAmbiguity.groupName)}
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 pl-6">
              <button
                type="button"
                disabled={resolvingLegacy}
                onClick={() => void onResolveLegacy(true)}
                className="ui-btn-primary h-7 px-2.5 text-[11.5px]"
              >
                {dict.nodes.subPreviewLegacyClaim}
              </button>
              <button
                type="button"
                disabled={resolvingLegacy}
                onClick={() => void onResolveLegacy(false)}
                className="ui-btn-secondary h-7 px-2.5 text-[11.5px]"
              >
                {dict.nodes.subPreviewLegacyManual}
              </button>
            </div>
          </div>
        )}

        {/* Affected References Panel */}
        {preview.affectedReferences.length > 0 && (
          <div className="rounded-[12px] border border-[var(--border-strong)] bg-[var(--bg-subtle)] p-3">
            <div className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text-primary)]">
              <Link2 className="h-3.5 w-3.5 text-[var(--accent-focus)]" strokeWidth={1.7} />
              <span>
                {dict.nodes.subPreviewRefsTitle.replace(
                  "{count}",
                  String(preview.affectedReferences.length),
                )}
              </span>
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-secondary)]">
              {dict.nodes.subPreviewRefsHint}
            </p>
            <div className="mt-2 divide-y divide-[var(--border-hairline)] overflow-hidden rounded-[9px] border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
              {preview.affectedReferences.map((ref, idx) => {
                const isRemoved = ref.impact === "removed";
                return (
                  <div
                    key={`${ref.kind}-${ref.targetId}-${ref.nodeId}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[11.5px]"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--text-secondary)]">
                        {refKindLabel(ref.kind, dict)}
                      </span>
                      <span
                        className="truncate font-medium text-[var(--text-primary)]"
                        title={ref.targetName}
                      >
                        {ref.targetName}
                      </span>
                      <ArrowRight
                        className="h-3 w-3 shrink-0 text-[var(--text-tertiary)]"
                        strokeWidth={1.6}
                      />
                      <span
                        className="truncate font-mono text-[11px] text-[var(--text-secondary)]"
                        title={ref.nodeRemark}
                      >
                        {ref.nodeRemark}
                      </span>
                    </div>
                    <span
                      className="shrink-0 rounded-[6px] border px-1.5 py-0.5 text-[10.5px] font-medium"
                      style={
                        isRemoved
                          ? {
                              borderColor: "var(--danger-border)",
                              backgroundColor: "var(--danger-bg)",
                              color: "var(--danger-text-on-bg)",
                            }
                          : {
                              borderColor: "var(--warning-border)",
                              backgroundColor: "var(--warning-bg)",
                              color: "var(--warning-text)",
                            }
                      }
                    >
                      {isRemoved
                        ? dict.nodes.subPreviewImpactRemoved
                        : dict.nodes.subPreviewImpactChanged}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Filter Tabs */}
        <div className="flex flex-wrap items-center gap-1">
          {(
            [
              { id: "all", label: dict.nodes.subPreviewTabAll.replace("{count}", String(totalDiffCount)) },
              { id: "removed", label: dict.nodes.subPreviewTabRemoved.replace("{count}", String(preview.removed.length)) },
              { id: "changed", label: dict.nodes.subPreviewTabChanged.replace("{count}", String(preview.changed.length)) },
              { id: "added", label: dict.nodes.subPreviewTabAdded.replace("{count}", String(preview.added.length)) },
            ] as const
          ).map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`h-7 rounded-[8px] border px-2.5 text-[11.5px] font-medium transition-colors cursor-pointer ${
                  active
                    ? "border-[var(--accent-primary)] bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                    : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        {/* Diff Items */}
        {totalDiffCount === 0 ? (
          <div className="flex flex-col items-center justify-center gap-1.5 rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-8 text-center">
            <Check
              className="h-5 w-5"
              style={{ color: "var(--success-text)" }}
              strokeWidth={1.8}
            />
            <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
              {dict.nodes.subPreviewNoChanges.replace("{count}", String(preview.unchangedCount))}
            </div>
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-hairline)] overflow-hidden rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            {showRemoved &&
              preview.removed.map((node) => (
                <div
                  key={`rem-${node.id}`}
                  className="flex items-center justify-between gap-3 px-3.5 py-2.5"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <span
                      className="shrink-0 rounded-[5px] border px-1.5 py-0.5 text-[10.5px] font-medium"
                      style={{
                        borderColor: "var(--danger-border)",
                        backgroundColor: "var(--danger-bg)",
                        color: "var(--danger-text-on-bg)",
                      }}
                    >
                      {dict.nodes.subPreviewTagRemoved}
                    </span>
                    <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                      {PROTO_BADGES[node.protocol] ?? node.protocol.toUpperCase()}
                    </span>
                    <div className="min-w-0 truncate font-medium text-[var(--text-primary)] line-through opacity-80">
                      <NodeLabel remark={node.remark} region={node.region} size="xs" />
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
                    {node.server}:{node.port}
                  </span>
                </div>
              ))}

            {showChanged &&
              preview.changed.map((ch) => (
                <div key={`chg-${ch.nodeId}`} className="space-y-1.5 px-3.5 py-2.5">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-2">
                      <span
                        className="shrink-0 rounded-[5px] border px-1.5 py-0.5 text-[10.5px] font-medium"
                        style={{
                          borderColor: "var(--warning-border)",
                          backgroundColor: "var(--warning-bg)",
                          color: "var(--warning-text)",
                        }}
                      >
                        {dict.nodes.subPreviewTagChanged}
                      </span>
                      <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                        {PROTO_BADGES[ch.after.protocol] ?? ch.after.protocol.toUpperCase()}
                      </span>
                      <div className="min-w-0 truncate font-medium text-[var(--text-primary)]">
                        <NodeLabel remark={ch.after.remark} region={ch.after.region} size="xs" />
                      </div>
                    </div>
                    <span className="shrink-0 font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
                      {ch.after.server}:{ch.after.port}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5 pl-14">
                    {ch.changes.map((diff, idx) => (
                      <span
                        key={`${ch.nodeId}-${diff.field}-${idx}`}
                        className="inline-flex max-w-full items-center gap-1 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-[10.5px]"
                      >
                        <GitCompare className="h-2.5 w-2.5 shrink-0 text-[var(--text-tertiary)]" />
                        <span className="font-semibold text-[var(--text-secondary)]">
                          {diff.field}:
                        </span>
                        <span className="truncate text-[var(--text-tertiary)] line-through">
                          {diff.before}
                        </span>
                        <ArrowRight className="h-2.5 w-2.5 shrink-0 text-[var(--text-tertiary)]" />
                        <span className="truncate text-[var(--text-primary)]">{diff.after}</span>
                      </span>
                    ))}
                  </div>
                </div>
              ))}

            {showAdded &&
              preview.added.map((node) => (
                <div
                  key={`add-${node.id}`}
                  className="flex items-center justify-between gap-3 px-3.5 py-2.5"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <span
                      className="shrink-0 rounded-[5px] border px-1.5 py-0.5 text-[10.5px] font-medium"
                      style={{
                        borderColor: "var(--success-border)",
                        backgroundColor: "var(--success-bg)",
                        color: "var(--success-text)",
                      }}
                    >
                      {dict.nodes.subPreviewTagAdded}
                    </span>
                    <span className="shrink-0 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                      {PROTO_BADGES[node.protocol] ?? node.protocol.toUpperCase()}
                    </span>
                    <div className="min-w-0 truncate font-medium text-[var(--text-primary)]">
                      <NodeLabel remark={node.remark} region={node.region} size="xs" />
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
                    {node.server}:{node.port}
                  </span>
                </div>
              ))}
          </div>
        )}
      </div>

      {/* Footer */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-3 text-[11.5px]">
        <span className="text-[var(--text-secondary)]">{dict.nodes.subPreviewUndoNote}</span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={committing}
            onClick={onClose}
            className="ui-btn-secondary h-8 px-3 text-[12px]"
          >
            {dict.nodes.cancel}
          </button>
          <button
            type="button"
            disabled={!canApply}
            onClick={() => void onConfirm()}
            className="ui-btn-primary h-8 px-3.5 text-[12px]"
          >
            {committing ? dict.nodes.subPreviewApplying : dict.nodes.subPreviewApply}
          </button>
        </div>
      </div>
    </DraggableDialog>
  );
}
