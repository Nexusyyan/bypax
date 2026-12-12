import { useEffect, useId, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Gauge,
  Globe,
  HardDrive,
  Loader2,
  RefreshCw,
  Server,
  X,
} from "lucide-react";
import type { Dict } from "../i18n";
import type {
  SpeedTestPresetId,
  SpeedTestSamplePoint,
  SpeedTestSessionState,
} from "../types";
import { formatBytes } from "../utils/nodes";
import { RegionFlag } from "./RegionFlag";

interface SpeedTestModalProps {
  open: boolean;
  session: SpeedTestSessionState | null;
  cancelling: boolean;
  onClose: () => void;
  onCancel: () => Promise<void>;
  onRerun: (
    targetIds: string[],
    options?: { preset?: SpeedTestPresetId; downloadOnly?: boolean },
  ) => Promise<void>;
  onTestDirect: (preset: SpeedTestPresetId) => Promise<void>;
  onCopyText: (text: string) => void;
  dict: Dict;
}

type StepKey = "prepare" | "ping" | "download" | "upload" | "done";
const STEP_ORDER: StepKey[] = ["prepare", "ping", "download", "upload", "done"];

function isTerminalPhase(phase?: string): boolean {
  return phase === "done" || phase === "cancelled" || phase === "error";
}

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

function formatMbps(v: number | null | undefined): string {
  if (v == null || !Number.isFinite(v)) return "--";
  return v >= 100 ? v.toFixed(1) : v.toFixed(1);
}

function formatMBs(mbps: number | null | undefined): string {
  if (mbps == null || !Number.isFinite(mbps)) return "--";
  return `${(mbps / 8).toFixed(1)} MB/s`;
}

function phaseIndex(phase: string): number {
  const idx = STEP_ORDER.indexOf(phase as StepKey);
  if (idx >= 0) return idx;
  return -1;
}

function computeProgressPercent(session: SpeedTestSessionState | null): number {
  if (!session) return 5;
  const phaseFrac = (() => {
    switch (session.phase) {
      case "prepare":
        return 0.1;
      case "ping":
        return 0.22;
      case "download": {
        const dlSamples = session.samples.filter((s) => s.phase === "download").length;
        return 0.28 + Math.min(0.32, dlSamples * 0.025);
      }
      case "upload": {
        const upSamples = session.samples.filter((s) => s.phase === "upload").length;
        return 0.65 + Math.min(0.3, upSamples * 0.03);
      }
      case "done":
        return 1;
      default:
        return 0.5;
    }
  })();
  if (session.queueTotal > 1) {
    if (session.phase === "done") return 100;
    const base = session.queueIndex / session.queueTotal;
    return Math.max(6, Math.min(99, Math.round((base + phaseFrac / session.queueTotal) * 100)));
  }
  return Math.max(5, Math.min(100, Math.round(phaseFrac * 100)));
}

function buildDiagnosticReport(session: SpeedTestSessionState): string {
  const lines: string[] = [
    "Bypax Bandwidth Speed Test Report",
    `Run ID: ${session.runId}`,
    `Provider: ${session.provider}${session.colo ? ` (${session.colo})` : ""}`,
    `Preset: ${session.preset} | Streams: ${session.threads}${session.downloadOnly ? " | Download-Only" : ""}`,
    `Elapsed: ${formatStatusSeconds(session.elapsedMs)}`,
    "",
  ];
  if (session.queue.length > 1) {
    lines.push("Batch Results:");
    for (const q of session.queue) {
      const down = q.downMbps != null ? `${q.downMbps.toFixed(1)} Mbps (${(q.downMbps / 8).toFixed(1)} MB/s)` : "--";
      const up = q.upMbps != null ? `${q.upMbps.toFixed(1)} Mbps (${(q.upMbps / 8).toFixed(1)} MB/s)` : q.uploadSkipped ? "skipped" : "--";
      const ping = q.pingMs != null ? `${q.pingMs} ms` : "--";
      lines.push(`  - ${q.label} [${q.state}]: Down ${down} | Up ${up} | Ping ${ping}${q.error ? ` | err=${q.error}` : ""}`);
    }
  } else {
    lines.push(
      `Target: ${session.targetLabel}${session.targetProtocol ? ` (${session.targetProtocol})` : ""}`,
      `Download: ${session.avgDownMbps != null ? `${session.avgDownMbps.toFixed(1)} Mbps (${(session.avgDownMbps / 8).toFixed(1)} MB/s), peak ${formatMbps(session.peakDownMbps)} Mbps` : "--"}`,
      `Upload: ${session.avgUpMbps != null ? `${session.avgUpMbps.toFixed(1)} Mbps (${(session.avgUpMbps / 8).toFixed(1)} MB/s), peak ${formatMbps(session.peakUpMbps)} Mbps` : session.uploadSkipped ? `skipped (${session.uploadSkipReason ?? "download-only"})` : "--"}`,
      `Ping: ${session.pingMs != null ? `${session.pingMs} ms` : "--"} | Jitter: ${session.jitterMs != null ? `${session.jitterMs.toFixed(1)} ms` : "--"}`,
      `Traffic: Down ${formatBytes(session.downBytes)} / Up ${formatBytes(session.upBytes)}`,
    );
  }
  if (session.logs.length > 0) {
    lines.push("", "Live Log:");
    for (const entry of session.logs) {
      lines.push(`  ${formatLogOffset(entry.offsetMs)} [${entry.level.toUpperCase()}] ${entry.message}`);
    }
  }
  return lines.join("\n");
}

function buildPolylinePath(
  points: SpeedTestSamplePoint[],
  height: number,
  maxMbps: number,
  xOffsetStart: number,
  xSpan: number,
): { line: string; area: string; lastPoint: { x: number; y: number } | null } {
  if (points.length === 0) {
    return { line: "", area: "", lastPoint: null };
  }
  const padTop = 8;
  const padBottom = 6;
  const usableH = Math.max(10, height - padTop - padBottom);
  const denom = Math.max(1, points.length - 1);
  const coords = points.map((pt, idx) => {
    const x =
      points.length === 1
        ? xOffsetStart + xSpan * 0.5
        : xOffsetStart + (idx / denom) * xSpan;
    const clamped = Math.max(0, Math.min(maxMbps, pt.mbps));
    const y = padTop + usableH - (clamped / maxMbps) * usableH;
    return { x, y };
  });
  const line = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
  const baselineY = height - padBottom;
  const first = coords[0];
  const last = coords[coords.length - 1];
  const area = `${line} L${last.x.toFixed(1)},${baselineY.toFixed(1)} L${first.x.toFixed(1)},${baselineY.toFixed(1)} Z`;
  return { line, area, lastPoint: last };
}

export function SpeedTestModal({
  open,
  session,
  cancelling,
  onClose,
  onCancel,
  onRerun,
  onTestDirect,
  onCopyText,
  dict,
}: SpeedTestModalProps) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const logViewportRef = useRef<HTMLDivElement | null>(null);
  const [copiedReport, setCopiedReport] = useState(false);
  const [logsExpanded, setLogsExpanded] = useState(false);
  const [selectedPreset, setSelectedPreset] = useState<SpeedTestPresetId>("standard");
  const [nowMs, setNowMs] = useState(() => Date.now());

  const running = Boolean(session && !isTerminalPhase(session.phase));
  const isBatch = (session?.queueTotal ?? 1) > 1;

  useEffect(() => {
    const p = session?.preset;
    if (p === "fast" || p === "standard" || p === "deep") {
      setSelectedPreset(p);
    }
  }, [session?.preset]);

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

  useEffect(() => {
    if (!open || !running) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 100);
    return () => window.clearInterval(timer);
  }, [open, running]);

  useEffect(() => {
    if (open) {
      setCopiedReport(false);
      setLogsExpanded(false);
    }
  }, [open, session?.runId]);

  const logCount = session?.logs.length ?? 0;
  useEffect(() => {
    if (!open || !logsExpanded) return;
    const el = logViewportRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [open, logsExpanded, logCount]);

  const liveElapsedMs = useMemo(() => {
    if (!session) return 0;
    return running ? Math.max(session.elapsedMs, nowMs - session.startedAtClientMs) : session.elapsedMs;
  }, [nowMs, running, session]);

  const activeStepLiveMs = useMemo(() => {
    if (!session || !running) return null;
    return Math.max(0, nowMs - session.phaseStartedAtClientMs);
  }, [nowMs, running, session]);

  const statusTone: "running" | "ok" | "warn" | "err" | "cancelled" = (() => {
    if (!session) return "running";
    if (!isTerminalPhase(session.phase)) return "running";
    if (session.phase === "cancelled") return "cancelled";
    if (session.phase === "error") return "err";
    const anyFailed = session.queue.some((q) => q.state === "failed");
    if (anyFailed || session.uploadSkipped) return "warn";
    return "ok";
  })();

  const statusBadgeText = (() => {
    const t = formatStatusSeconds(liveElapsedMs);
    if (!session || running) {
      if (session?.phase === "download") return dict.speedTest.statusDownloading.replace("{elapsed}", t);
      if (session?.phase === "upload") return dict.speedTest.statusUploading.replace("{elapsed}", t);
      if (session?.phase === "ping") return dict.speedTest.statusPinging.replace("{elapsed}", t);
      return dict.speedTest.statusPreparing.replace("{elapsed}", t);
    }
    if (session.phase === "cancelled") return dict.speedTest.statusCancelled.replace("{elapsed}", t);
    if (session.phase === "error") return dict.speedTest.statusFailed.replace("{elapsed}", t);
    return dict.speedTest.statusDone.replace("{elapsed}", t);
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

  const progressPct = computeProgressPercent(session);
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

  // Chart calculations (split horizontal axis: download left half, upload right half when both exist)
  const chartData = useMemo(() => {
    const all = session?.samples ?? [];
    const dl = all.filter((s) => s.phase === "download");
    const up = all.filter((s) => s.phase === "upload");
    const rawMax = Math.max(
      10,
      ...all.map((s) => s.mbps),
      session?.peakDownMbps ?? 0,
      session?.peakUpMbps ?? 0,
    );
    const niceMax =
      rawMax <= 25
        ? Math.ceil(rawMax / 5) * 5
        : rawMax <= 100
          ? Math.ceil(rawMax / 20) * 20
          : Math.ceil(rawMax / 50) * 50;
    const width = 560;
    const height = 84;
    const hasUploadWindow = up.length > 0 || (!session?.uploadSkipped && session?.phase === "upload");
    const dlSpan = hasUploadWindow ? width * 0.49 : width - 12;
    const upStart = width * 0.51;
    const upSpan = width * 0.49 - 6;
    const dlPath = buildPolylinePath(dl, height, niceMax, 6, dlSpan);
    const upPath = buildPolylinePath(up, height, niceMax, upStart, upSpan);
    return { width, height, niceMax, dlPath, upPath, hasSamples: all.length > 0 };
  }, [session?.peakDownMbps, session?.peakUpMbps, session?.phase, session?.samples, session?.uploadSkipped]);

  const providerLabel = (() => {
    const p = (session?.provider ?? "cloudflare").toLowerCase();
    if (p === "cachefly") return "CacheFly CDN";
    if (p === "custom") return dict.speedTest.providerCustom;
    return "Cloudflare";
  })();

  const providerChipValue = (() => {
    const coloShort = session?.colo ? session.colo.split(" ")[0] : "";
    return coloShort ? `${providerLabel} \u00b7 ${coloShort}` : providerLabel;
  })();

  const providerChipTitle = session?.colo
    ? `${providerLabel} \u00b7 ${session.colo}`
    : providerLabel;

  const presetLabel =
    selectedPreset === "fast"
      ? dict.speedTest.presetFast
      : selectedPreset === "deep"
        ? dict.speedTest.presetDeep
        : dict.speedTest.presetStandard;

  const headerTitle = isBatch
    ? dict.speedTest.batchTitle
        .replace("{done}", String(Math.min(session?.queueTotal ?? 0, (session?.queueIndex ?? 0) + 1)))
        .replace("{total}", String(session?.queueTotal ?? 0))
    : session?.targetId === "direct"
      ? dict.speedTest.directTargetTitle
      : session?.targetLabel || dict.speedTest.modalTitle;

  const headerSubtitle = (() => {
    if (!session) return dict.speedTest.statusPreparing.replace("{elapsed}", "0.0s");
    if (session.phase === "error" && session.errorMessage) return session.errorMessage;
    if (isBatch) {
      return running
        ? dict.speedTest.batchRunningSub.replace("{name}", session.targetLabel)
        : dict.speedTest.batchDoneSub
            .replace("{ok}", String(session.queue.filter((q) => q.state === "done").length))
            .replace("{total}", String(session.queueTotal));
    }
    return providerChipTitle;
  })();

  const stepLabels: Record<StepKey, string> = {
    prepare: dict.speedTest.stepPrepare,
    ping: dict.speedTest.stepPing,
    download: dict.speedTest.stepDownload,
    upload: dict.speedTest.stepUpload,
    done: dict.speedTest.stepDone,
  };

  const currentOrder = session ? phaseIndex(session.phase) : 0;
  const terminalAnnouncement =
    session && isTerminalPhase(session.phase)
      ? `${statusBadgeText}. ${dict.speedTest.kpiDownload} ${formatMbps(session.avgDownMbps)} Mbps, ${dict.speedTest.kpiUpload} ${formatMbps(session.avgUpMbps)} Mbps.`
      : "";

  const displayDownMbps =
    session?.phase === "download" && running
      ? session.liveDownMbps ?? session.avgDownMbps
      : session?.avgDownMbps;
  const displayUpMbps =
    session?.phase === "upload" && running
      ? session.liveUpMbps ?? session.avgUpMbps
      : session?.avgUpMbps;

  const handleCopyReport = () => {
    if (!session) return;
    onCopyText(buildDiagnosticReport(session));
    setCopiedReport(true);
    window.setTimeout(() => setCopiedReport(false), 1600);
  };

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      {...({ closedby: "any" } as Record<string, string>)}
      className="ui-native-dialog w-[min(640px,calc(100vw-24px))] max-h-[calc(100dvh-32px)]"
    >
      <div className="visually-hidden" role="status" aria-live="polite" aria-atomic="true">
        {terminalAnnouncement}
      </div>

      {/* Header */}
      <div className="flex shrink-0 items-center justify-between gap-3 px-5 py-3.5">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
            {!isBatch && session?.targetRegion ? (
              <RegionFlag code={session.targetRegion} size="md" />
            ) : !isBatch && session?.targetId === "direct" ? (
              <Globe className="h-4 w-4" strokeWidth={1.6} aria-hidden="true" />
            ) : (
              <Gauge className="h-4 w-4" strokeWidth={1.6} aria-hidden="true" />
            )}
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1
                id={titleId}
                className="truncate text-[15px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]"
              >
                {headerTitle}
              </h1>
              {!isBatch && session?.targetProtocol && (
                <span className="shrink-0 rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] font-medium text-[var(--text-secondary)]">
                  {session.targetProtocol}
                </span>
              )}
            </div>
            <p
              className="mt-0.5 truncate font-mono text-[11.5px] text-[var(--text-secondary)] num-tabular"
              title={headerSubtitle}
            >
              {headerSubtitle}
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
            aria-label={dict.speedTest.closeBtn}
            title={dict.speedTest.closeBtn}
            className="ui-btn-ghost h-7 w-7 p-0"
          >
            <X className="h-4 w-4" strokeWidth={1.6} aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Slim Flush Linear Progress Bar */}
      <div
        role="progressbar"
        aria-label={dict.speedTest.modalTitle}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={progressPct}
        className="h-[3px] w-full shrink-0 overflow-hidden bg-[var(--border-hairline)]"
      >
        <div
          className="h-full transition-[width] duration-200 ease-out"
          style={{ width: `${progressPct}%`, backgroundColor: progressBarColor }}
        />
      </div>

      {/* Scrollable Body */}
      <div className="min-h-0 flex-1 space-y-3.5 overflow-y-auto px-5 py-4">
        {/* 5-Step Seamless Horizontal Stepper */}
        <ol
          role="list"
          className="grid grid-cols-5 items-start"
          aria-label={dict.speedTest.stepsAria}
        >
          {STEP_ORDER.map((stepKey, idx) => {
            const recordedMs =
              stepKey === "done"
                ? session?.phase === "done"
                  ? session.elapsedMs
                  : null
                : session?.stepDurationsMs?.[stepKey];
            const isActive = Boolean(session && running && session.phase === stepKey);
            const isCompleted =
              (stepKey === "done" && session?.phase === "done") ||
              (stepKey !== "done" && recordedMs != null) ||
              (currentOrder > idx && session?.phase !== "cancelled" && session?.phase !== "error");
            const firstUncompletedIdx = STEP_ORDER.findIndex((k) =>
              k === "done"
                ? session?.phase !== "done"
                : session?.stepDurationsMs?.[k] == null,
            );
            const isCancelledStep =
              session?.phase === "cancelled" &&
              !isCompleted &&
              idx === (firstUncompletedIdx >= 0 ? firstUncompletedIdx : 0);
            const isErrorStep =
              session?.phase === "error" &&
              !isCompleted &&
              idx === (firstUncompletedIdx >= 0 ? firstUncompletedIdx : 0);
            const isUploadWarn =
              stepKey === "upload" && isCompleted && Boolean(session?.uploadSkipped);
            const prevStepKey = idx > 0 ? STEP_ORDER[idx - 1] : null;
            const prevCompleted =
              prevStepKey != null &&
              (prevStepKey === "done"
                ? session?.phase === "done"
                : session?.stepDurationsMs?.[prevStepKey] != null ||
                  (currentOrder > idx - 1 &&
                    session?.phase !== "cancelled" &&
                    session?.phase !== "error"));
            const leftConnected =
              idx > 0 && prevCompleted && (isCompleted || isActive || isCancelledStep || isErrorStep);
            const rightConnected = idx < STEP_ORDER.length - 1 && isCompleted;

            const durationLabel =
              stepKey === "done"
                ? session?.phase === "done"
                  ? formatStepDuration(session.elapsedMs)
                  : ""
                : isActive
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
                              borderColor: "var(--border-strong)",
                              backgroundColor: "var(--bg-subtle)",
                              color: "var(--text-secondary)",
                            }
                          : isUploadWarn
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
                    ) : isUploadWarn ? (
                      <AlertTriangle className="h-3.5 w-3.5" strokeWidth={1.8} aria-hidden="true" />
                    ) : isCompleted ? (
                      <Check className="h-3.5 w-3.5" strokeWidth={2.2} aria-hidden="true" />
                    ) : isActive ? (
                      <Activity className="h-3.5 w-3.5 animate-pulse" strokeWidth={1.8} aria-hidden="true" />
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
                  className={`mt-1.5 w-full truncate px-1 text-[11.5px] font-medium ${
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

        {/* 3 Hero KPI Cards (Primary Mbps + Secondary MB/s) */}
        <div className="grid grid-cols-3 gap-2.5">
          {/* Download KPI */}
          <div
            className="rounded-[12px] border px-3.5 py-2.5 transition-colors"
            style={{
              borderColor:
                running && session?.phase === "download"
                  ? "var(--success-border)"
                  : "var(--border-hairline)",
              backgroundColor:
                running && session?.phase === "download"
                  ? "var(--success-bg)"
                  : "var(--bg-subtle)",
            }}
          >
            <div className="flex items-center justify-between text-[11.5px] font-medium text-[var(--text-secondary)]">
              <span className="inline-flex items-center gap-1">
                <ArrowDown
                  className="h-3.5 w-3.5"
                  style={{ color: "var(--success-text)" }}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
                {dict.speedTest.kpiDownload}
              </span>
              {session?.peakDownMbps != null && (
                <span className="font-mono text-[10.5px] text-[var(--text-tertiary)] num-tabular">
                  {dict.speedTest.peakPrefix} {formatMbps(session.peakDownMbps)}
                </span>
              )}
            </div>
            <div className="mt-1 flex items-baseline gap-1 font-mono num-tabular">
              <span className="text-[21px] font-semibold tracking-[-0.02em] text-[var(--text-primary)]">
                {formatMbps(displayDownMbps)}
              </span>
              <span className="text-[11.5px] font-medium text-[var(--text-secondary)]">Mbps</span>
            </div>
            <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-secondary)] num-tabular">
              {formatMBs(displayDownMbps)}
            </div>
          </div>

          {/* Upload KPI */}
          <div
            className="rounded-[12px] border px-3.5 py-2.5 transition-colors"
            style={{
              borderColor:
                running && session?.phase === "upload"
                  ? "var(--accent-focus)"
                  : "var(--border-hairline)",
              backgroundColor:
                running && session?.phase === "upload"
                  ? "var(--accent-soft)"
                  : "var(--bg-subtle)",
            }}
          >
            <div className="flex items-center justify-between text-[11.5px] font-medium text-[var(--text-secondary)]">
              <span className="inline-flex items-center gap-1">
                <ArrowUp
                  className="h-3.5 w-3.5 text-[var(--accent-focus)]"
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
                {dict.speedTest.kpiUpload}
              </span>
              {session?.peakUpMbps != null && !session.uploadSkipped && (
                <span className="font-mono text-[10.5px] text-[var(--text-tertiary)] num-tabular">
                  {dict.speedTest.peakPrefix} {formatMbps(session.peakUpMbps)}
                </span>
              )}
            </div>
            <div className="mt-1 flex items-baseline gap-1 font-mono num-tabular">
              <span className="text-[21px] font-semibold tracking-[-0.02em] text-[var(--text-primary)]">
                {session?.uploadSkipped ? "--" : formatMbps(displayUpMbps)}
              </span>
              {!session?.uploadSkipped && (
                <span className="text-[11.5px] font-medium text-[var(--text-secondary)]">Mbps</span>
              )}
            </div>
            <div
              className="mt-0.5 truncate font-mono text-[11px] num-tabular"
              style={{
                color: session?.uploadSkipped ? "var(--warning-text)" : "var(--text-secondary)",
              }}
              title={session?.uploadSkipReason ?? undefined}
            >
              {session?.uploadSkipped
                ? dict.speedTest.uploadSkippedShort
                : formatMBs(displayUpMbps)}
            </div>
          </div>

          {/* Ping & Jitter KPI */}
          <div className="rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3.5 py-2.5">
            <div className="flex items-center gap-1 text-[11.5px] font-medium text-[var(--text-secondary)]">
              <Activity className="h-3.5 w-3.5 text-[var(--text-tertiary)]" strokeWidth={1.7} aria-hidden="true" />
              {dict.speedTest.kpiPing}
            </div>
            <div className="mt-1 flex items-baseline gap-1 font-mono num-tabular">
              <span className="text-[21px] font-semibold tracking-[-0.02em] text-[var(--text-primary)]">
                {session?.pingMs != null ? String(session.pingMs) : "--"}
              </span>
              <span className="text-[11.5px] font-medium text-[var(--text-secondary)]">ms</span>
            </div>
            <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-secondary)] num-tabular">
              {session?.jitterMs != null
                ? dict.speedTest.jitterValue.replace("{ms}", session.jitterMs.toFixed(1))
                : dict.speedTest.jitterWaiting}
            </div>
          </div>
        </div>

        {/* Live SVG Throughput Waveform Chart */}
        <div className="rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3.5 py-2.5">
          <div className="mb-1.5 flex items-center justify-between text-[11px]">
            <div className="flex items-center gap-3 text-[var(--text-secondary)]">
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ backgroundColor: "var(--success-dot)" }}
                  aria-hidden="true"
                />
                {dict.speedTest.kpiDownload}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ backgroundColor: "var(--accent-focus)" }}
                  aria-hidden="true"
                />
                {dict.speedTest.kpiUpload}
              </span>
            </div>
            <span className="font-mono text-[10.5px] text-[var(--text-tertiary)] num-tabular">
              0 - {chartData.niceMax} Mbps
            </span>
          </div>

          <div className="relative h-[84px] w-full">
            {chartData.hasSamples ? (
              <svg
                viewBox={`0 0 ${chartData.width} ${chartData.height}`}
                preserveAspectRatio="none"
                aria-hidden="true"
                className="h-full w-full overflow-visible"
              >
                {[0.25, 0.5, 0.75].map((ratio) => {
                  const y = 8 + (chartData.height - 14) * ratio;
                  return (
                    <line
                      key={ratio}
                      x1="0"
                      y1={y}
                      x2={chartData.width}
                      y2={y}
                      stroke="var(--border-hairline)"
                      strokeDasharray="3 3"
                      strokeWidth="1"
                    />
                  );
                })}
                {chartData.dlPath.area && (
                  <path
                    d={chartData.dlPath.area}
                    fill="var(--success-dot)"
                    fillOpacity="0.14"
                  />
                )}
                {chartData.dlPath.line && (
                  <path
                    d={chartData.dlPath.line}
                    fill="none"
                    stroke="var(--success-dot)"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                )}
                {chartData.dlPath.lastPoint && running && session?.phase === "download" && (
                  <circle
                    cx={chartData.dlPath.lastPoint.x}
                    cy={chartData.dlPath.lastPoint.y}
                    r="3.5"
                    fill="var(--success-dot)"
                  />
                )}
                {chartData.upPath.area && (
                  <path
                    d={chartData.upPath.area}
                    fill="var(--accent-focus)"
                    fillOpacity="0.14"
                  />
                )}
                {chartData.upPath.line && (
                  <path
                    d={chartData.upPath.line}
                    fill="none"
                    stroke="var(--accent-focus)"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                )}
                {chartData.upPath.lastPoint && running && session?.phase === "upload" && (
                  <circle
                    cx={chartData.upPath.lastPoint.x}
                    cy={chartData.upPath.lastPoint.y}
                    r="3.5"
                    fill="var(--accent-focus)"
                  />
                )}
              </svg>
            ) : (
              <div className="flex h-full items-center justify-center font-mono text-[11px] text-[var(--text-tertiary)]">
                {running ? dict.speedTest.chartWaiting : dict.speedTest.chartEmpty}
              </div>
            )}
          </div>
        </div>

        {/* Single-Row Metadata Chips */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex max-w-full items-center gap-1.5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)]">
            <Server className="h-3.5 w-3.5 shrink-0 text-[var(--text-tertiary)]" strokeWidth={1.5} aria-hidden="true" />
            <span className="shrink-0">{dict.speedTest.metaServer}:</span>
            <span
              className="truncate font-mono font-medium text-[var(--text-primary)]"
              title={providerChipTitle}
            >
              {providerChipValue}
            </span>
          </div>

          <div className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)]">
            <Gauge className="h-3.5 w-3.5 shrink-0 text-[var(--text-tertiary)]" strokeWidth={1.5} aria-hidden="true" />
            <span className="shrink-0">{dict.speedTest.metaProfile}:</span>
            <span className="font-mono font-medium text-[var(--text-primary)] num-tabular">
              {presetLabel} {"\u00b7"} {session?.threads ?? 4}T
            </span>
          </div>

          <div className="inline-flex items-center gap-1.5 rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)]">
            <HardDrive className="h-3.5 w-3.5 shrink-0 text-[var(--text-tertiary)]" strokeWidth={1.5} aria-hidden="true" />
            <span className="shrink-0">{dict.speedTest.metaQuota}:</span>
            <span className="font-mono font-medium text-[var(--text-primary)] num-tabular">
              {formatBytes(session?.downBytes ?? 0)} / {formatBytes(session?.upBytes ?? 0)}
            </span>
          </div>
        </div>

        {/* Serial Batch Queue Results List (shown when testing > 1 target) */}
        {isBatch && session && (
          <div className="overflow-hidden rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-surface)]">
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3.5 py-2 text-[11.5px]">
              <span className="font-medium text-[var(--text-primary)]">
                {dict.speedTest.queueTitle
                  .replace("{done}", String(session.queue.filter((q) => q.state === "done").length))
                  .replace("{total}", String(session.queueTotal))}
              </span>
              <span className="text-[11px] text-[var(--text-secondary)]">
                {dict.speedTest.queueSerialHint}
              </span>
            </div>
            <div className="max-h-[138px] divide-y divide-[var(--border-hairline)] overflow-y-auto">
              {session.queue.map((item, idx) => {
                const isCurrent = running && idx === session.queueIndex;
                return (
                  <div
                    key={`${item.targetId}-${idx}`}
                    className="flex items-center justify-between gap-2 px-3.5 py-2 text-[11.5px]"
                    style={isCurrent ? { backgroundColor: "var(--accent-soft)" } : undefined}
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      {item.state === "running" ? (
                        <Loader2
                          className="h-3.5 w-3.5 shrink-0 animate-spin text-[var(--accent-focus)]"
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      ) : (
                        <span
                          className="h-2 w-2 shrink-0 rounded-full"
                          style={{
                            backgroundColor:
                              item.state === "done"
                                ? "var(--success-dot)"
                                : item.state === "failed"
                                  ? "var(--danger-dot)"
                                  : item.state === "cancelled"
                                    ? "var(--warning-dot)"
                                    : "var(--text-tertiary)",
                          }}
                          aria-hidden="true"
                        />
                      )}
                      {item.region && <RegionFlag code={item.region} size="xs" />}
                      <span
                        className="truncate font-medium text-[var(--text-primary)]"
                        title={item.error ?? item.label}
                      >
                        {item.label}
                      </span>
                    </div>

                    <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] num-tabular">
                      {item.state === "failed" ? (
                        <span
                          className="max-w-[200px] truncate"
                          style={{ color: "var(--danger-text-on-bg)" }}
                          title={item.error ?? undefined}
                        >
                          {item.error || dict.speedTest.itemFailed}
                        </span>
                      ) : (
                        <>
                          <span style={{ color: item.downMbps != null ? "var(--success-text)" : "var(--text-tertiary)" }}>
                            {"\u2193"} {formatMbps(item.downMbps)} Mbps
                          </span>
                          <span style={{ color: item.upMbps != null ? "var(--accent-focus)" : "var(--text-tertiary)" }}>
                            {"\u2191"} {item.uploadSkipped ? "--" : `${formatMbps(item.upMbps)} Mbps`}
                          </span>
                          <span className="w-[46px] text-right text-[var(--text-secondary)]">
                            {item.pingMs != null ? `${item.pingMs} ms` : "--"}
                          </span>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Collapsible Live Event Log Drawer */}
        <div className="overflow-hidden rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)]">
          <button
            type="button"
            aria-expanded={logsExpanded}
            onClick={() => setLogsExpanded((v) => !v)}
            className="flex w-full items-center justify-between px-3.5 py-2 text-left transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
          >
            <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-[var(--text-primary)]">
              {logsExpanded ? (
                <ChevronDown className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} aria-hidden="true" />
              )}
              <Code2 className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} aria-hidden="true" />
              {dict.speedTest.logTitle}
            </span>
            <span className="font-mono text-[11px] text-[var(--text-secondary)] num-tabular">
              {dict.speedTest.logEvents.replace("{count}", String(logCount))}
            </span>
          </button>

          {logsExpanded && (
            <div
              ref={logViewportRef}
              className="h-[132px] overflow-y-auto border-t border-[var(--border-hairline)] px-3.5 py-2 font-mono text-[11.5px] leading-[1.6] select-text"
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
                        <span className="w-[56px] shrink-0 text-right text-[var(--text-tertiary)] num-tabular">
                          {formatLogOffset(entry.offsetMs)}
                        </span>
                        <span
                          className="mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full"
                          style={{ backgroundColor: dotColor }}
                          aria-hidden="true"
                        />
                        <span className="min-w-0 flex-1 break-words" style={{ color: textColor }}>
                          {entry.message}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <div className="flex h-full items-center justify-center text-[11.5px] text-[var(--text-tertiary)]">
                  {dict.speedTest.logWaiting}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Footer Action Bar */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-5 py-3">
        <div className="flex items-center gap-2">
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
              {cancelling ? dict.speedTest.cancellingBtn : dict.speedTest.cancelBtn}
            </button>
          ) : (
            <button
              type="button"
              onClick={onClose}
              className="ui-btn-secondary h-8"
            >
              {dict.speedTest.closeBtn}
            </button>
          )}

          {!running && (
            <div className="inline-flex rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] p-0.5 text-[11px]">
              {(["fast", "standard", "deep"] as SpeedTestPresetId[]).map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => setSelectedPreset(p)}
                  className={`rounded-[6px] px-2 py-0.5 font-medium transition-colors cursor-pointer ${
                    selectedPreset === p
                      ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {p === "fast"
                    ? dict.speedTest.presetFast
                    : p === "deep"
                      ? dict.speedTest.presetDeep
                      : dict.speedTest.presetStandard}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {!running && !isBatch && session?.targetId !== "direct" && (
            <button
              type="button"
              onClick={() => void onTestDirect(selectedPreset)}
              className="ui-btn-secondary h-8"
            >
              <Globe className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} aria-hidden="true" />
              {dict.speedTest.directCompareBtn}
            </button>
          )}

          <button
            type="button"
            disabled={!session}
            onClick={handleCopyReport}
            className="ui-btn-secondary h-8"
          >
            {copiedReport ? (
              <Check
                className="h-3.5 w-3.5"
                style={{ color: "var(--success-text)" }}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            ) : (
              <Copy className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} aria-hidden="true" />
            )}
            {copiedReport ? dict.speedTest.copiedBtn : dict.speedTest.copyReportBtn}
          </button>

          {!running && session && (
            <button
              type="button"
              onClick={() =>
                void onRerun(session.targetIds, {
                  preset: selectedPreset,
                  downloadOnly: session.downloadOnly,
                })
              }
              className="ui-btn-primary h-8"
            >
              <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.6} aria-hidden="true" />
              {dict.speedTest.rerunBtn}
            </button>
          )}
        </div>
      </div>
    </dialog>
  );
}
