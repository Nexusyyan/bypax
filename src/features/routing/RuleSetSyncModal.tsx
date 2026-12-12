import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Check,
  Code2,
  Copy,
  Database,
  HardDrive,
  Layers,
  Loader2,
  RefreshCw,
  Waypoints,
  X,
} from "lucide-react";
import type { Dict } from "../../i18n";
import type {
  RuleSetSyncItemSnapshot,
  RuleSetSyncSessionState,
} from "../../types";
import { formatBytes } from "../../utils/nodes";

interface RuleSetSyncModalProps {
  open: boolean;
  session: RuleSetSyncSessionState | null;
  cancelling: boolean;
  onClose: () => void;
  onCancel: () => Promise<void>;
  onRetryFailed: (tags: string[]) => Promise<void>;
  onResyncAll: () => Promise<void>;
  onCopyText: (text: string) => void;
  dict: Dict;
}

type StepKey = "collect" | "channel" | "download" | "verify" | "reload";

const STEP_ORDER: StepKey[] = ["collect", "channel", "download", "verify", "reload"];

function formatStepDuration(ms: number | null | undefined): string {
  if (ms == null) return "";
  if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

function formatStatusSeconds(ms: number): string {
  return `${(Math.max(0, ms) / 1000).toFixed(1)}s`;
}

function formatLogOffset(ms: number): string {
  return `+${(Math.max(0, ms) / 1000).toFixed(3)}s`;
}

function isTerminalPhase(phase?: string): boolean {
  return phase === "done" || phase === "cancelled" || phase === "error";
}

function phaseIndex(phase: string): number {
  const idx = STEP_ORDER.indexOf(phase as StepKey);
  if (idx >= 0) return idx;
  if (phase === "done") return STEP_ORDER.length;
  return -1;
}

function computeProgressPercent(session: RuleSetSyncSessionState | null): number {
  if (!session) return 4;
  switch (session.phase) {
    case "collect":
      return 8;
    case "channel":
      return 16;
    case "download": {
      if (session.total <= 0) return 55;
      const ratio = Math.min(1, session.completed / session.total);
      return Math.round(18 + ratio * 64);
    }
    case "verify":
      return 90;
    case "reload":
      return 96;
    case "done":
      return 100;
    case "cancelled":
    case "error": {
      if (session.total <= 0) return 100;
      return Math.max(12, Math.round((session.completed / session.total) * 100));
    }
    default:
      return 10;
  }
}

function buildDiagnosticReport(session: RuleSetSyncSessionState): string {
  const lines: string[] = [
    `Bypax Rule-Set Sync Diagnostic`,
    `Run ID: ${session.runId}`,
    `Phase: ${session.phase}`,
    `Elapsed: ${formatStatusSeconds(session.elapsedMs)} (${session.elapsedMs} ms)`,
    `Channel: ${session.activeChannel}${session.activeMirror ? ` (mirror: ${session.activeMirror})` : ""}`,
    `Cache Dir: ${session.cacheDir || "--"}`,
    `Summary: ${session.succeeded} updated, ${session.fallbackCount} fallback, ${session.failedCount} failed / ${session.total} total (${formatBytes(session.totalBytes)})`,
    "",
    "Items:",
  ];
  for (const item of session.items) {
    const parts = [
      `  - ${item.tag}: ${item.state}`,
      item.bytes > 0 ? formatBytes(item.bytes) : "0 B",
      item.srsVersion ? `SRS v${item.srsVersion}` : null,
      item.mirror ? `${item.mirror}${item.via ? ` via ${item.via}` : ""}` : null,
      item.elapsedMs != null ? `${item.elapsedMs} ms` : null,
      item.error ? `err=${item.error}` : null,
    ].filter(Boolean);
    lines.push(parts.join(" | "));
  }
  lines.push("", "Live Sync Log:");
  for (const entry of session.logs) {
    lines.push(`  ${formatLogOffset(entry.offsetMs)} [${entry.level.toUpperCase()}] ${entry.message}`);
  }
  return lines.join("\n");
}

function itemTooltip(item: RuleSetSyncItemSnapshot, dict: Dict): string {
  const stateLabel =
    item.state === "updated"
      ? dict.routing.syncItemUpdated
      : item.state === "downloading"
        ? dict.routing.syncItemDownloading
        : item.state === "verifying"
          ? dict.routing.syncItemVerifying
          : item.state === "fallback"
            ? dict.routing.syncItemFallback
            : item.state === "failed"
              ? dict.routing.syncItemFailed
              : item.state === "cancelled"
                ? dict.routing.syncItemCancelled
                : dict.routing.syncItemPending;
  const parts = [
    `${item.tag} (${stateLabel})`,
    item.bytes > 0 ? formatBytes(item.bytes) : null,
    item.srsVersion ? `SRS v${item.srsVersion}` : null,
    item.mirror ? `${item.mirror}${item.via ? ` / ${item.via}` : ""}` : null,
    item.elapsedMs != null ? formatStepDuration(item.elapsedMs) : null,
    item.error ? item.error : null,
  ].filter(Boolean);
  return parts.join(" \u00b7 ");
}

export function RuleSetSyncModal({
  open,
  session,
  cancelling,
  onClose,
  onCancel,
  onRetryFailed,
  onResyncAll,
  onCopyText,
  dict,
}: RuleSetSyncModalProps) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const logViewportRef = useRef<HTMLDivElement | null>(null);
  const autoScrollPinnedRef = useRef(true);
  const [copiedLog, setCopiedLog] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const running = Boolean(session && !isTerminalPhase(session.phase));

  // Keep native <dialog> synchronized with React `open` prop via showModal() / close().
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      if (!dialog.open) {
        try {
          dialog.showModal();
        } catch {
          // ignore if already open
        }
      }
    } else if (dialog.open) {
      dialog.close();
    }
  }, [open]);

  // Listen to native close event and implement Safari/WKWebView light-dismiss fallback.
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    const handleClose = () => {
      dialog.returnValue = "";
      onClose();
    };
    dialog.addEventListener("close", handleClose);

    const hasNativeClosedBy =
      typeof HTMLDialogElement !== "undefined" && "closedBy" in HTMLDialogElement.prototype;
    let cleanupFallback: (() => void) | undefined;

    if (!hasNativeClosedBy) {
      const isOutside = (e: PointerEvent) => {
        const rect = dialog.getBoundingClientRect();
        return (
          e.clientX < rect.left ||
          e.clientX > rect.right ||
          e.clientY < rect.top ||
          e.clientY > rect.bottom
        );
      };
      let pressedOutside = false;
      const onPointerDown = (e: PointerEvent) => {
        pressedOutside = isOutside(e);
      };
      const onPointerUp = (e: PointerEvent) => {
        if (pressedOutside && isOutside(e) && dialog.open) {
          dialog.close();
        }
        pressedOutside = false;
      };
      dialog.addEventListener("pointerdown", onPointerDown);
      dialog.addEventListener("pointerup", onPointerUp);
      cleanupFallback = () => {
        dialog.removeEventListener("pointerdown", onPointerDown);
        dialog.removeEventListener("pointerup", onPointerUp);
      };
    }

    return () => {
      dialog.removeEventListener("close", handleClose);
      if (cleanupFallback) cleanupFallback();
    };
  }, [onClose]);

  // Smooth live elapsed clock while sync is running.
  useEffect(() => {
    if (!open || !running) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 100);
    return () => window.clearInterval(timer);
  }, [open, running]);

  // Auto-scroll log list when pinned near bottom.
  const logCount = session?.logs.length ?? 0;
  useEffect(() => {
    if (!open) return;
    const el = logViewportRef.current;
    if (!el || !autoScrollPinnedRef.current) return;
    el.scrollTop = el.scrollHeight;
  }, [open, logCount]);

  useEffect(() => {
    if (open) {
      autoScrollPinnedRef.current = true;
      setCopiedLog(false);
    }
  }, [open, session?.runId]);

  const liveElapsedMs = useMemo(() => {
    if (!session) return 0;
    if (running) {
      return Math.max(session.elapsedMs, nowMs - session.startedAtClientMs);
    }
    return session.elapsedMs;
  }, [nowMs, running, session]);

  const activeStepLiveMs = useMemo(() => {
    if (!session || !running) return null;
    return Math.max(0, nowMs - session.phaseStartedAtClientMs);
  }, [nowMs, running, session]);

  const retryableTags = useMemo(() => {
    if (!session) return [];
    return session.items
      .filter((item) => item.state === "failed" || item.state === "fallback")
      .map((item) => item.tag);
  }, [session]);

  const progressPct = computeProgressPercent(session);

  const statusTone: "running" | "ok" | "warn" | "err" | "cancelled" = (() => {
    if (!session) return "running";
    if (!isTerminalPhase(session.phase)) return "running";
    if (session.phase === "cancelled") return "cancelled";
    if (session.phase === "error" || session.failedCount > 0) return "err";
    if (session.fallbackCount > 0) return "warn";
    return "ok";
  })();

  const statusBadgeText = (() => {
    const timeStr = formatStatusSeconds(liveElapsedMs);
    if (statusTone === "running") {
      return dict.routing.syncStatusRunning.replace("{elapsed}", timeStr);
    }
    if (statusTone === "ok") {
      return dict.routing.syncStatusDone.replace("{elapsed}", timeStr);
    }
    if (statusTone === "warn") {
      return dict.routing.syncStatusPartial.replace("{elapsed}", timeStr);
    }
    if (statusTone === "cancelled") {
      return dict.routing.syncStatusCancelled.replace("{elapsed}", timeStr);
    }
    return dict.routing.syncStatusFailed.replace("{elapsed}", timeStr);
  })();

  const statusPillStyle = (() => {
    if (statusTone === "ok") {
      return {
        borderColor: "var(--success-border)",
        backgroundColor: "var(--success-bg)",
        color: "var(--success-text)",
        dotColor: "var(--success-dot)",
      };
    }
    if (statusTone === "warn") {
      return {
        borderColor: "var(--warning-border)",
        backgroundColor: "var(--warning-bg)",
        color: "var(--warning-text)",
        dotColor: "var(--warning-dot)",
      };
    }
    if (statusTone === "err") {
      return {
        borderColor: "var(--danger-border)",
        backgroundColor: "var(--danger-bg)",
        color: "var(--danger-text-on-bg)",
        dotColor: "var(--danger-dot)",
      };
    }
    if (statusTone === "cancelled") {
      return {
        borderColor: "var(--border-strong)",
        backgroundColor: "var(--bg-subtle)",
        color: "var(--text-secondary)",
        dotColor: "var(--text-tertiary)",
      };
    }
    return {
      borderColor: "var(--border-strong)",
      backgroundColor: "var(--accent-soft)",
      color: "var(--accent-focus)",
      dotColor: "var(--accent-focus)",
    };
  })();

  const progressBarColor =
    statusTone === "ok"
      ? "var(--success-dot)"
      : statusTone === "warn"
        ? "var(--warning-dot)"
        : statusTone === "err"
          ? "var(--danger-dot)"
          : statusTone === "cancelled"
            ? "var(--text-tertiary)"
            : "var(--accent-focus)";

  const subtitleText = (() => {
    if (!session) return dict.routing.syncPhaseCollect;
    if (running) {
      if (session.currentTag) {
        return dict.routing.syncSubtitleActive
          .replace("{tag}", session.currentTag)
          .replace("{done}", String(Math.min(session.total, session.completed + 1)))
          .replace("{total}", String(session.total));
      }
      if (session.phase === "verify") return dict.routing.syncSubtitleVerifying;
      if (session.phase === "reload") return dict.routing.syncSubtitleReloading;
      return dict.routing.syncSubtitlePreparing;
    }
    if (session.phase === "error" && session.errorMessage) {
      return session.errorMessage;
    }
    if (session.total === 0) {
      return dict.routing.syncSubtitleEmpty;
    }
    return dict.routing.syncSubtitleSummary
      .replace("{ok}", String(session.succeeded))
      .replace("{total}", String(session.total))
      .replace("{size}", formatBytes(session.totalBytes));
  })();

  const channelSummary = (() => {
    const raw = session?.activeChannel ?? "direct";
    const isProxy = raw.startsWith("proxy:");
    const port = isProxy ? raw.slice("proxy:".length).split(" ")[0] : "";
    const fullBase = isProxy
      ? dict.routing.syncChannelProxy.replace("{port}", port)
      : dict.routing.syncChannelDirect;
    const mirrorShort = session?.activeMirror
      ? session.activeMirror.replace(/\s*\([^)]*\)\s*/g, "").trim()
      : "";
    const compactBase = isProxy ? `:${port}` : dict.routing.syncChannelDirect;
    const display = mirrorShort
      ? isProxy
        ? `${compactBase} \u00b7 ${mirrorShort}`
        : mirrorShort
      : fullBase;
    const tooltip = session?.activeMirror
      ? `${fullBase} \u00b7 ${session.activeMirror}`
      : fullBase;
    return { display, tooltip };
  })();

  const stepLabels: Record<StepKey, string> = {
    collect: dict.routing.syncStepCollect,
    channel: dict.routing.syncStepChannel,
    download: dict.routing.syncStepDownload,
    verify: dict.routing.syncStepVerify,
    reload: dict.routing.syncStepReload,
  };

  const currentPhaseOrder = session ? phaseIndex(session.phase) : 0;

  const terminalAnnouncement =
    session && isTerminalPhase(session.phase) ? `${statusBadgeText}. ${subtitleText}` : "";

  const handleCopyDiagnostic = () => {
    if (!session) return;
    onCopyText(buildDiagnosticReport(session));
    setCopiedLog(true);
    window.setTimeout(() => setCopiedLog(false), 1600);
  };

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      {...({ closedby: "any" } as Record<string, string>)}
      className="ui-native-dialog w-[min(640px,calc(100vw-24px))]"
    >
      <div className="visually-hidden" role="status" aria-live="polite" aria-atomic="true">
        {terminalAnnouncement}
      </div>

      {/* Header */}
      <div className="flex shrink-0 items-center justify-between gap-3 px-5 py-4">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
            <Database className="h-4 w-4" strokeWidth={1.6} aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1
                id={titleId}
                className="truncate text-[15px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]"
              >
                {dict.routing.syncModalTitle}
              </h1>
              <span className="shrink-0 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] font-medium text-[var(--text-secondary)]">
                {dict.routing.syncModalBadge}
              </span>
            </div>
            <p
              className="mt-0.5 truncate font-mono text-[11.5px] text-[var(--text-secondary)] num-tabular"
              title={subtitleText}
            >
              {subtitleText}
            </p>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <span
            className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[11.5px] font-medium num-tabular"
            style={{
              borderColor: statusPillStyle.borderColor,
              backgroundColor: statusPillStyle.backgroundColor,
              color: statusPillStyle.color,
            }}
          >
            <span
              className={`h-1.5 w-1.5 shrink-0 rounded-full ${running ? "animate-pulse" : ""}`}
              style={{ backgroundColor: statusPillStyle.dotColor }}
              aria-hidden="true"
            />
            {statusBadgeText}
          </span>
          <button
            type="button"
            onClick={onClose}
            aria-label={dict.routing.syncModalClose}
            title={dict.routing.syncModalClose}
            className="ui-btn-ghost h-7 w-7 p-0"
          >
            <X className="h-4 w-4" strokeWidth={1.6} aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Slim Flush Linear Progress Bar */}
      <div
        role="progressbar"
        aria-label={dict.routing.syncModalTitle}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={progressPct}
        className="h-[3px] w-full shrink-0 overflow-hidden bg-[var(--border-hairline)]"
      >
        <div
          className="h-full transition-[width] duration-200 ease-out"
          style={{
            width: `${progressPct}%`,
            backgroundColor: progressBarColor,
          }}
        />
      </div>

      {/* Scrollable Body */}
      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 py-4">
        {/* 5-Step Horizontal Progress Stepper */}
        <ol
          role="list"
          className="grid grid-cols-5 items-start"
          aria-label={dict.routing.syncStepsAria}
        >
          {STEP_ORDER.map((stepKey, idx) => {
            const recordedMs = session?.stepDurationsMs?.[stepKey];
            const isActive = Boolean(session && running && session.phase === stepKey);
            const isCompleted =
              recordedMs != null ||
              (session?.phase === "done" && idx < STEP_ORDER.length) ||
              (currentPhaseOrder > idx && session?.phase !== "cancelled" && session?.phase !== "error");
            const firstUncompletedIdx = STEP_ORDER.findIndex(
              (k) => session?.stepDurationsMs?.[k] == null,
            );
            const isCancelledStep =
              session?.phase === "cancelled" &&
              !isCompleted &&
              idx === (firstUncompletedIdx >= 0 ? firstUncompletedIdx : 0);
            const isWarnCompleted =
              stepKey === "download" &&
              isCompleted &&
              (session?.fallbackCount ?? 0) > 0 &&
              (session?.failedCount ?? 0) === 0;
            const isErrorStep =
              (stepKey === "download" && isCompleted && (session?.failedCount ?? 0) > 0) ||
              (session?.phase === "error" && !isCompleted && idx === (firstUncompletedIdx >= 0 ? firstUncompletedIdx : 0));
            const prevStepKey = idx > 0 ? STEP_ORDER[idx - 1] : null;
            const prevCompleted =
              prevStepKey != null &&
              (session?.stepDurationsMs?.[prevStepKey] != null ||
                session?.phase === "done" ||
                (currentPhaseOrder > idx - 1 &&
                  session?.phase !== "cancelled" &&
                  session?.phase !== "error"));
            const leftConnected = idx > 0 && prevCompleted && (isCompleted || isActive || isCancelledStep || isErrorStep);
            const rightConnected = idx < STEP_ORDER.length - 1 && isCompleted;

            const durationLabel = isActive
              ? formatStepDuration(activeStepLiveMs)
              : isCompleted && recordedMs != null
                ? formatStepDuration(recordedMs)
                : "";

            return (
              <li key={stepKey} className="flex min-w-0 flex-col items-center text-center">
                <div className="flex w-full items-center">
                  <div
                    className="h-[1.5px] flex-1 transition-colors"
                    style={{
                      backgroundColor:
                        idx === 0
                          ? "transparent"
                          : leftConnected
                            ? isCancelledStep
                              ? "var(--border-strong)"
                              : "var(--success-dot)"
                            : "var(--border-hairline)",
                    }}
                  />
                  <div
                    className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border font-mono text-[11px] font-medium num-tabular transition-colors"
                    style={
                      isErrorStep
                        ? {
                            borderColor: "var(--danger-border)",
                            backgroundColor: "var(--danger-bg)",
                            color: "var(--danger-text-on-bg)",
                          }
                        : isCancelledStep
                          ? {
                              borderColor: "var(--warning-border)",
                              backgroundColor: "var(--warning-bg)",
                              color: "var(--warning-text)",
                            }
                          : isWarnCompleted
                            ? {
                                borderColor: "var(--warning-border)",
                                backgroundColor: "var(--warning-bg)",
                                color: "var(--warning-text)",
                              }
                            : isCompleted
                              ? {
                                  borderColor: "var(--success-border)",
                                  backgroundColor: "var(--success-bg)",
                                  color: "var(--success-text)",
                                }
                              : isActive
                                ? {
                                    borderColor: "var(--accent-focus)",
                                    backgroundColor: "var(--accent-soft)",
                                    color: "var(--accent-focus)",
                                  }
                                : {
                                    borderColor: "var(--border-strong)",
                                    backgroundColor: "var(--bg-subtle)",
                                    color: "var(--text-tertiary)",
                                  }
                    }
                  >
                    {isErrorStep ? (
                      <AlertCircle className="h-3.5 w-3.5" strokeWidth={1.8} aria-hidden="true" />
                    ) : isCancelledStep ? (
                      <X className="h-3.5 w-3.5" strokeWidth={2} aria-hidden="true" />
                    ) : isWarnCompleted ? (
                      <AlertTriangle className="h-3.5 w-3.5" strokeWidth={1.8} aria-hidden="true" />
                    ) : isCompleted ? (
                      <Check className="h-3.5 w-3.5" strokeWidth={2.2} aria-hidden="true" />
                    ) : isActive ? (
                      <Activity
                        className="h-3.5 w-3.5 animate-pulse"
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : (
                      <span>{idx + 1}</span>
                    )}
                  </div>
                  <div
                    className="h-[1.5px] flex-1 transition-colors"
                    style={{
                      backgroundColor:
                        idx === STEP_ORDER.length - 1
                          ? "transparent"
                          : rightConnected
                            ? "var(--success-dot)"
                            : "var(--border-hairline)",
                    }}
                  />
                </div>

                <span
                  className={`mt-2 w-full truncate px-1 text-[11.5px] font-medium ${
                    isActive || isCompleted || isCancelledStep
                      ? "text-[var(--text-primary)]"
                      : "text-[var(--text-secondary)]"
                  }`}
                >
                  {stepLabels[stepKey]}
                </span>
                <span className="mt-0.5 h-3.5 font-mono text-[10.5px] leading-none text-[var(--text-tertiary)] num-tabular">
                  {durationLabel || "\u00a0"}
                </span>
              </li>
            );
          })}
        </ol>

        {/* Metadata Chips Row */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex max-w-full items-center gap-1.5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)]">
            <Waypoints className="h-3.5 w-3.5 shrink-0 text-[var(--text-tertiary)]" strokeWidth={1.5} aria-hidden="true" />
            <span className="shrink-0">{dict.routing.syncMetaChannel}:</span>
            <span
              className="truncate font-mono font-medium text-[var(--text-primary)]"
              title={channelSummary.tooltip}
            >
              {channelSummary.display}
            </span>
          </div>

          <div className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)]">
            <Layers className="h-3.5 w-3.5 shrink-0 text-[var(--text-tertiary)]" strokeWidth={1.5} aria-hidden="true" />
            <span className="shrink-0">{dict.routing.syncMetaProgress}:</span>
            <span className="font-mono font-medium text-[var(--text-primary)] num-tabular">
              {session ? `${session.completed} / ${session.total}` : "0 / 0"}
            </span>
          </div>

          <div className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)]">
            <HardDrive className="h-3.5 w-3.5 shrink-0 text-[var(--text-tertiary)]" strokeWidth={1.5} aria-hidden="true" />
            <span className="shrink-0">{dict.routing.syncMetaVolume}:</span>
            <span className="font-mono font-medium text-[var(--text-primary)] num-tabular">
              {formatBytes(session?.totalBytes ?? 0)}
            </span>
          </div>
        </div>

        {/* Per-RuleSet Live Status Chips */}
        {session && session.items.length > 0 && (
          <div className="flex max-h-[82px] flex-wrap gap-1.5 overflow-y-auto pr-0.5">
            {session.items.map((item) => {
              const activeItem = item.state === "downloading" || item.state === "verifying";
              const chipStyle =
                item.state === "updated"
                  ? {
                      borderColor: "var(--success-border)",
                      backgroundColor: "var(--success-bg)",
                      color: "var(--success-text)",
                    }
                  : item.state === "fallback"
                    ? {
                        borderColor: "var(--warning-border)",
                        backgroundColor: "var(--warning-bg)",
                        color: "var(--warning-text)",
                      }
                    : item.state === "failed"
                      ? {
                          borderColor: "var(--danger-border)",
                          backgroundColor: "var(--danger-bg)",
                          color: "var(--danger-text-on-bg)",
                        }
                      : activeItem
                        ? {
                            borderColor: "var(--accent-focus)",
                            backgroundColor: "var(--accent-soft)",
                            color: "var(--accent-focus)",
                          }
                        : {
                            borderColor: "var(--border-hairline)",
                            backgroundColor: "var(--bg-subtle)",
                            color: "var(--text-secondary)",
                          };
              return (
                <span
                  key={item.tag}
                  title={itemTooltip(item, dict)}
                  className="inline-flex items-center gap-1.5 rounded-[6px] border px-2 py-0.5 font-mono text-[11px] num-tabular"
                  style={chipStyle}
                >
                  {activeItem ? (
                    <Loader2 className="h-3 w-3 shrink-0 animate-spin" strokeWidth={1.8} aria-hidden="true" />
                  ) : (
                    <span
                      className="h-1.5 w-1.5 shrink-0 rounded-full"
                      style={{
                        backgroundColor:
                          item.state === "updated"
                            ? "var(--success-dot)"
                            : item.state === "fallback"
                              ? "var(--warning-dot)"
                              : item.state === "failed"
                                ? "var(--danger-dot)"
                                : "var(--text-tertiary)",
                      }}
                      aria-hidden="true"
                    />
                  )}
                  <span className="truncate max-w-[168px]">{item.tag}</span>
                  {item.state === "updated" && item.bytes > 0 && (
                    <span className="opacity-80">{formatBytes(item.bytes)}</span>
                  )}
                  {item.state === "fallback" && (
                    <span className="opacity-85">{dict.routing.syncItemFallback}</span>
                  )}
                  {item.state === "failed" && (
                    <span className="opacity-90">{dict.routing.syncItemFailed}</span>
                  )}
                </span>
              );
            })}
          </div>
        )}

        {/* Real-Time Sync Log Console */}
        <div className="overflow-hidden rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)]">
          <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-3.5 py-2">
            <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-[var(--text-primary)]">
              <Code2 className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} aria-hidden="true" />
              {dict.routing.syncLogTitle}
            </span>
            <span className="font-mono text-[11px] text-[var(--text-secondary)] num-tabular">
              {dict.routing.syncLogEvents.replace("{count}", String(logCount))}
            </span>
          </div>

          <div
            ref={logViewportRef}
            onScroll={(e) => {
              const el = e.currentTarget;
              const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
              autoScrollPinnedRef.current = atBottom;
            }}
            className="h-[184px] overflow-y-auto px-3.5 py-2.5 font-mono text-[11.5px] leading-[1.6] select-text"
          >
            {session && session.logs.length > 0 ? (
              <ul role="list" className="space-y-1">
                {session.logs.map((entry, idx) => {
                  const dotColor =
                    entry.level === "ok"
                      ? "var(--success-dot)"
                      : entry.level === "warn"
                        ? "var(--warning-dot)"
                        : entry.level === "error"
                          ? "var(--danger-dot)"
                          : "var(--text-tertiary)";
                  const textColor =
                    entry.level === "error"
                      ? "var(--danger-text-on-bg)"
                      : entry.level === "warn"
                        ? "var(--warning-text)"
                        : entry.level === "ok"
                          ? "var(--text-primary)"
                          : "var(--text-secondary)";
                  return (
                    <li key={`${entry.offsetMs}-${idx}`} className="flex items-start gap-2.5">
                      <span className="w-[58px] shrink-0 text-right text-[var(--text-tertiary)] num-tabular">
                        {formatLogOffset(entry.offsetMs)}
                      </span>
                      <span
                        className="mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full"
                        style={{ backgroundColor: dotColor }}
                        aria-hidden="true"
                      />
                      <span
                        className="min-w-0 flex-1 break-words"
                        style={{ color: textColor }}
                      >
                        {entry.message}
                      </span>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <div className="flex h-full items-center justify-center text-[11.5px] text-[var(--text-tertiary)]">
                {dict.routing.syncLogWaiting}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Footer Action Bar */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-5 py-3">
        <div>
          {running ? (
            <button
              type="button"
              disabled={cancelling}
              onClick={() => void onCancel()}
              className="ui-btn-danger-subtle h-8"
            >
              {cancelling ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <X className="h-3.5 w-3.5" strokeWidth={1.6} aria-hidden="true" />
              )}
              {cancelling ? dict.routing.syncCancelling : dict.routing.syncCancelBtn}
            </button>
          ) : (
            <button
              type="button"
              onClick={onClose}
              className="ui-btn-secondary h-8"
            >
              {dict.routing.syncModalClose}
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!session || session.logs.length === 0}
            onClick={handleCopyDiagnostic}
            className="ui-btn-secondary h-8"
          >
            {copiedLog ? (
              <Check
                className="h-3.5 w-3.5"
                style={{ color: "var(--success-text)" }}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            ) : (
              <Copy
                className="h-3.5 w-3.5 text-[var(--text-secondary)]"
                strokeWidth={1.5}
                aria-hidden="true"
              />
            )}
            {copiedLog ? dict.routing.syncCopiedLog : dict.routing.syncCopyLogBtn}
          </button>

          {!running && retryableTags.length > 0 && (
            <button
              type="button"
              onClick={() => void onRetryFailed(retryableTags)}
              className="ui-btn-primary h-8"
            >
              <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.6} aria-hidden="true" />
              {dict.routing.syncRetryFailedBtn.replace("{count}", String(retryableTags.length))}
            </button>
          )}

          {!running && retryableTags.length === 0 && (
            <button
              type="button"
              onClick={() => void onResyncAll()}
              className="ui-btn-primary h-8"
            >
              <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.6} aria-hidden="true" />
              {dict.routing.syncResyncBtn}
            </button>
          )}
        </div>
      </div>
    </dialog>
  );
}
