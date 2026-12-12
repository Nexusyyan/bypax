import { useEffect, useMemo, useRef, useState } from "react";
import {
  CheckCircle2,
  Copy,
  Download,
  FolderOpen,
  MoreHorizontal,
  Play,
  RefreshCw,
  RotateCw,
  ShieldAlert,
  Square,
  Trash2,
} from "lucide-react";
import { CustomSelect, type SelectGroup } from "../../components/CustomSelect";
import type { Dict } from "../../i18n";
import type {
  AppSettings,
  CompileOutput,
  CoreDownloadProgressEvent,
  CoreInfo,
  CoreUpdateCheckReport,
  PreflightReport,
  XraySidecarInfo,
} from "../../types";
import { formatBytes } from "../../utils/nodes";

interface CoreViewProps {
  dict: Dict;
  coreInfo: CoreInfo;
  xrayInfo: XraySidecarInfo;
  settings: AppSettings;
  compiled: CompileOutput;
  preflight: PreflightReport | null;
  coreBusy: boolean;
  downloadingCore: boolean;
  coreDownloadProgress: CoreDownloadProgressEvent | null;
  coreUpdateReport: CoreUpdateCheckReport | null;
  checkingCoreUpdate: boolean;
  downloadingXray: boolean;
  xrayDownloadProgress: CoreDownloadProgressEvent | null;
  xrayUpdateReport: CoreUpdateCheckReport | null;
  checkingXrayUpdate: boolean;
  onUpdateSettings: (next: AppSettings) => void;
  onRunPreflight: (simulateBad: boolean) => Promise<void>;
  onCheckCoreUpdate: () => Promise<void>;
  onDownloadCore: () => Promise<void>;
  onImportCoreBinary: () => Promise<void>;
  onToggleCore: () => Promise<void>;
  onRestartCore: () => Promise<void>;
  onOpenLogsDir: () => void;
  onCheckXrayUpdate: () => Promise<void>;
  onDownloadXray: () => Promise<void>;
  onImportXrayBinary: () => Promise<void>;
  onUninstallXrayBinary: () => Promise<void>;
  onCopyJson: (text: string) => void;
}

export function CoreView({
  dict,
  coreInfo,
  xrayInfo,
  settings,
  compiled,
  preflight,
  coreBusy,
  downloadingCore,
  coreDownloadProgress,
  coreUpdateReport,
  checkingCoreUpdate,
  downloadingXray,
  xrayDownloadProgress,
  xrayUpdateReport,
  checkingXrayUpdate,
  onUpdateSettings,
  onRunPreflight,
  onCheckCoreUpdate,
  onDownloadCore,
  onImportCoreBinary,
  onToggleCore,
  onRestartCore,
  onOpenLogsDir,
  onCheckXrayUpdate,
  onDownloadXray,
  onImportXrayBinary,
  onUninstallXrayBinary,
  onCopyJson,
}: CoreViewProps) {
  const [viewMode, setViewMode] = useState<"visual" | "json">("visual");
  const [jsonTab, setJsonTab] = useState<"primary" | "xray">("primary");
  const [primaryMenuOpen, setPrimaryMenuOpen] = useState(false);
  const [xrayMenuOpen, setXrayMenuOpen] = useState(false);
  const primaryMenuRef = useRef<HTMLDivElement | null>(null);
  const xrayMenuRef = useRef<HTMLDivElement | null>(null);

  const [sniffTimeoutDraft, setSniffTimeoutDraft] = useState(settings.sniffTimeout);
  const [tunIfaceDraft, setTunIfaceDraft] = useState(settings.tunInterfaceName);
  const [tunMtuDraft, setTunMtuDraft] = useState(String(settings.tunMtu));
  const [tunAddrDraft, setTunAddrDraft] = useState(settings.tunInet4Address);
  const [intervalDraft, setIntervalDraft] = useState(settings.urltestInterval);
  const [toleranceDraft, setToleranceDraft] = useState(String(settings.urltestTolerance));

  useEffect(() => setSniffTimeoutDraft(settings.sniffTimeout), [settings.sniffTimeout]);
  useEffect(() => setTunIfaceDraft(settings.tunInterfaceName), [settings.tunInterfaceName]);
  useEffect(() => setTunMtuDraft(String(settings.tunMtu)), [settings.tunMtu]);
  useEffect(() => setTunAddrDraft(settings.tunInet4Address), [settings.tunInet4Address]);
  useEffect(() => setIntervalDraft(settings.urltestInterval), [settings.urltestInterval]);
  useEffect(() => setToleranceDraft(String(settings.urltestTolerance)), [settings.urltestTolerance]);

  const hasXrayConfig = Boolean(compiled.xrayConfig);

  useEffect(() => {
    if (!hasXrayConfig && jsonTab === "xray") {
      setJsonTab("primary");
    }
  }, [hasXrayConfig, jsonTab]);

  useEffect(() => {
    if (!primaryMenuOpen && !xrayMenuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (primaryMenuOpen && primaryMenuRef.current && !primaryMenuRef.current.contains(target)) {
        setPrimaryMenuOpen(false);
      }
      if (xrayMenuOpen && xrayMenuRef.current && !xrayMenuRef.current.contains(target)) {
        setXrayMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setPrimaryMenuOpen(false);
        setXrayMenuOpen(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [primaryMenuOpen, xrayMenuOpen]);

  const commit = (patch: Partial<AppSettings>) => {
    onUpdateSettings({ ...settings, ...patch });
  };

  const prettyPrimaryJson = useMemo(
    () => JSON.stringify(compiled.config, null, 2),
    [compiled.config],
  );
  const prettyXrayJson = useMemo(
    () => (compiled.xrayConfig ? JSON.stringify(compiled.xrayConfig, null, 2) : ""),
    [compiled.xrayConfig],
  );
  const activeJsonText =
    jsonTab === "xray" && hasXrayConfig ? prettyXrayJson : prettyPrimaryJson;

  const logLevelGroups: SelectGroup[] = useMemo(
    () => [
      {
        label: dict.core.logLevelLabel,
        options: [
          { value: "trace", label: "trace" },
          { value: "debug", label: "debug" },
          { value: "info", label: "info" },
          { value: "warn", label: "warn" },
          { value: "error", label: "error" },
        ],
      },
    ],
    [dict],
  );

  const tunStackGroups: SelectGroup[] = useMemo(
    () => [
      {
        label: dict.core.tunStackLabel,
        options: [
          { value: "mixed", label: "mixed" },
          { value: "system", label: "system" },
          { value: "gvisor", label: "gvisor" },
        ],
      },
    ],
    [dict],
  );

  const formatDownloadPhase = (phase?: string) => {
    if (phase === "checking") return dict.core.phaseChecking;
    if (phase === "downloading") return dict.core.phaseDownloading;
    if (phase === "verifying") return dict.core.phaseVerifying;
    if (phase === "extracting") return dict.core.phaseExtracting;
    if (phase === "restarting") return dict.core.phaseRestarting;
    return dict.core.downloading;
  };

  const corePhaseLabel = formatDownloadPhase(coreDownloadProgress?.phase);
  const xrayPhaseLabel = formatDownloadPhase(xrayDownloadProgress?.phase);
  const showPrimaryDownloadBtn =
    !coreInfo.installed || Boolean(coreUpdateReport?.updateAvailable) || downloadingCore;
  const showXrayDownloadBtn =
    !xrayInfo.installed || Boolean(xrayUpdateReport?.updateAvailable) || downloadingXray;

  return (
    <section className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Unified Single-Row 40px Page Header */}
      <div className="flex shrink-0 items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-4 py-2.5 lg:px-5">
        <h1 className="text-[18px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
          {dict.core.title}
        </h1>
        <span className="font-mono text-[11.5px] text-[var(--text-secondary)]">
          {dict.core.schemaBadge}
        </span>
      </div>

      {/* Primary Proxy Core Binary Banner (State-Driven Actions + Overflow Menu) */}
      <div className="shrink-0 space-y-2.5 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-3 lg:px-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                {dict.core.binaryTitle}
              </span>
              <span
                className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2 py-0.5 font-mono text-[11px]"
                style={{
                  color: coreInfo.installed
                    ? "var(--success-text)"
                    : "var(--warning-text)",
                }}
              >
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{
                    backgroundColor: coreInfo.installed
                      ? "var(--success-dot)"
                      : "var(--warning-dot)",
                  }}
                />
                {coreInfo.installed
                  ? `${dict.core.binaryInstalled} (${coreInfo.version ?? "v1.14+"})`
                  : dict.core.binaryMissing}
              </span>
              {coreUpdateReport && (
                <span
                  className="inline-flex items-center rounded-full border px-2 py-0.5 font-mono text-[11.5px] num-tabular"
                  style={
                    coreUpdateReport.updateAvailable
                      ? {
                          borderColor: "var(--success-border)",
                          backgroundColor: "var(--success-bg)",
                          color: "var(--success-text)",
                        }
                      : {
                          borderColor: "var(--border-hairline)",
                          backgroundColor: "var(--bg-surface)",
                          color: "var(--text-secondary)",
                        }
                  }
                >
                  {coreUpdateReport.updateAvailable
                    ? dict.core.coreUpdateFound.replace("{tag}", coreUpdateReport.latestTag)
                    : dict.core.coreUpToDate.replace("{tag}", coreUpdateReport.latestTag)}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-0.5 font-mono text-[11px] text-[var(--text-secondary)]">
              <span className="truncate">
                {dict.core.pathLabel}: {coreInfo.binaryPath}
              </span>
              {coreInfo.sha256 && (
                <span>
                  {dict.core.shaLabel}: {coreInfo.sha256.slice(0, 16)}...
                </span>
              )}
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            {coreInfo.installed && (
              <button
                type="button"
                disabled={checkingCoreUpdate || downloadingCore}
                onClick={() => void onCheckCoreUpdate()}
                className="ui-btn-secondary h-8"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 text-[var(--text-secondary)] ${
                    checkingCoreUpdate ? "animate-spin" : ""
                  }`}
                  strokeWidth={1.5}
                />
                {checkingCoreUpdate ? dict.core.checkingUpdate : dict.core.checkUpdate}
              </button>
            )}
            {showPrimaryDownloadBtn && (
              <button
                type="button"
                disabled={downloadingCore}
                onClick={() => void onDownloadCore()}
                className={
                  coreUpdateReport?.updateAvailable || !coreInfo.installed
                    ? "ui-btn-primary h-8"
                    : "ui-btn-secondary h-8"
                }
              >
                <Download
                  className={`h-3.5 w-3.5 ${
                    coreUpdateReport?.updateAvailable || !coreInfo.installed
                      ? ""
                      : "text-[var(--text-secondary)]"
                  }`}
                  strokeWidth={1.5}
                />
                {downloadingCore
                  ? coreDownloadProgress?.percent != null
                    ? `${dict.core.downloading} ${coreDownloadProgress.percent}%`
                    : dict.core.downloading
                  : coreUpdateReport?.updateAvailable
                    ? dict.core.updateCoreTo.replace("{tag}", coreUpdateReport.latestTag)
                    : dict.core.downloadOfficial}
              </button>
            )}

            <div ref={primaryMenuRef} className="relative">
              <button
                type="button"
                aria-label={dict.core.moreActions}
                title={dict.core.moreActions}
                aria-haspopup="menu"
                aria-expanded={primaryMenuOpen}
                onClick={() => {
                  setXrayMenuOpen(false);
                  setPrimaryMenuOpen((v) => !v);
                }}
                className="ui-btn-secondary h-8 w-8 p-0 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <MoreHorizontal className="h-4 w-4" strokeWidth={1.6} />
              </button>

              {primaryMenuOpen && (
                <div
                  role="menu"
                  className="ui-popover absolute top-full right-0 z-40 mt-1.5 min-w-[208px] space-y-0.5 p-1.5 text-[12px]"
                >
                  {coreInfo.installed && (
                    <button
                      type="button"
                      role="menuitem"
                      disabled={downloadingCore}
                      onClick={() => {
                        setPrimaryMenuOpen(false);
                        void onDownloadCore();
                      }}
                      className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer"
                    >
                      <Download
                        className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                        strokeWidth={1.5}
                      />
                      <span>{dict.core.redownloadOfficial}</span>
                    </button>
                  )}

                  <button
                    type="button"
                    role="menuitem"
                    disabled={downloadingCore}
                    onClick={() => {
                      setPrimaryMenuOpen(false);
                      void onImportCoreBinary();
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer"
                  >
                    <FolderOpen
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.core.importBinary}</span>
                  </button>

                  {coreInfo.running && (
                    <button
                      type="button"
                      role="menuitem"
                      disabled={coreBusy || downloadingCore || !coreInfo.installed}
                      onClick={() => {
                        setPrimaryMenuOpen(false);
                        void onRestartCore();
                      }}
                      className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer"
                    >
                      <RotateCw
                        className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                        strokeWidth={1.5}
                      />
                      <span>{dict.core.restartCore}</span>
                    </button>
                  )}

                  <button
                    type="button"
                    role="menuitem"
                    disabled={coreBusy || downloadingCore || !coreInfo.installed}
                    onClick={() => {
                      setPrimaryMenuOpen(false);
                      void onToggleCore();
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer"
                  >
                    {coreInfo.running ? (
                      <Square
                        className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                        strokeWidth={1.5}
                      />
                    ) : (
                      <Play
                        className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                        strokeWidth={1.5}
                      />
                    )}
                    <span>{coreInfo.running ? dict.nav.stopCore : dict.nav.startCore}</span>
                  </button>

                  <div className="my-1 border-t border-[var(--border-hairline)]" />

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setPrimaryMenuOpen(false);
                      onOpenLogsDir();
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <FolderOpen
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.core.openCoreDir}</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setPrimaryMenuOpen(false);
                      onCopyJson(coreInfo.binaryPath);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <Copy
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.core.copyBinaryPath}</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>

        {downloadingCore && coreDownloadProgress && (
          <div className="space-y-1.5 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
              <span className="font-medium text-[var(--text-primary)]">
                {corePhaseLabel}
                {coreDownloadProgress.targetVersion
                  ? ` (${coreDownloadProgress.targetVersion})`
                  : ""}
              </span>
              <span className="font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
                {coreDownloadProgress.downloadedBytes > 0
                  ? `${formatBytes(coreDownloadProgress.downloadedBytes)}${
                      coreDownloadProgress.totalBytes
                        ? ` / ${formatBytes(coreDownloadProgress.totalBytes)}`
                        : ""
                    }`
                  : ""}
                {coreDownloadProgress.via ? ` (${coreDownloadProgress.via})` : ""}
                {coreDownloadProgress.percent != null
                  ? ` ${coreDownloadProgress.percent}%`
                  : ""}
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-track)]">
              <div
                className="h-full rounded-full transition-all duration-150"
                style={{
                  width: `${Math.max(5, coreDownloadProgress.percent ?? 15)}%`,
                  backgroundColor: "var(--success-dot)",
                }}
              />
            </div>
          </div>
        )}
      </div>

      {/* Optional Xray Outbound Plugin Card (Matching 2-Button Rhythm + Overflow Menu) */}
      <div className="shrink-0 space-y-2 border-b border-[var(--border-hairline)] bg-[var(--bg-surface)] px-4 py-2.5 lg:px-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[12.5px] font-semibold text-[var(--text-primary)]">
                {dict.core.xrayTitle}
              </span>
              <span
                className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-[11px]"
                style={{
                  color: xrayInfo.installed
                    ? "var(--success-text)"
                    : compiled.xrayMissing
                      ? "var(--warning-text)"
                      : "var(--text-secondary)",
                }}
              >
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{
                    backgroundColor: xrayInfo.installed
                      ? "var(--success-dot)"
                      : compiled.xrayMissing
                        ? "var(--warning-dot)"
                        : "var(--text-tertiary)",
                  }}
                />
                {xrayInfo.installed
                  ? `${dict.core.xrayInstalled}${xrayInfo.version ? ` (${xrayInfo.version})` : ""}`
                  : dict.core.xrayNotInstalled}
              </span>
              {xrayInfo.running && xrayInfo.activeBridges > 0 && (
                <span className="inline-flex items-center rounded-full border border-[var(--border-hairline)] bg-[var(--accent-soft)] px-2 py-0.5 font-mono text-[11px] font-medium text-[var(--accent-focus)] num-tabular">
                  {dict.core.xrayActiveBridges.replace(
                    "{count}",
                    String(xrayInfo.activeBridges),
                  )}
                </span>
              )}
              {xrayUpdateReport && (
                <span
                  className="inline-flex items-center rounded-full border px-2 py-0.5 font-mono text-[11px] num-tabular"
                  style={
                    xrayUpdateReport.updateAvailable
                      ? {
                          borderColor: "var(--success-border)",
                          backgroundColor: "var(--success-bg)",
                          color: "var(--success-text)",
                        }
                      : {
                          borderColor: "var(--border-hairline)",
                          backgroundColor: "var(--bg-subtle)",
                          color: "var(--text-secondary)",
                        }
                  }
                >
                  {xrayUpdateReport.updateAvailable
                    ? dict.core.xrayUpdateFound.replace("{tag}", xrayUpdateReport.latestTag)
                    : dict.core.xrayUpToDate.replace("{tag}", xrayUpdateReport.latestTag)}
                </span>
              )}
            </div>

            <div className="text-[11.5px] text-[var(--text-secondary)]">
              {dict.core.xrayDesc}
            </div>

            {xrayInfo.installed && (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-0.5 font-mono text-[11px] text-[var(--text-secondary)]">
                <span className="truncate">
                  {dict.core.pathLabel}: {xrayInfo.binaryPath}
                </span>
                {xrayInfo.sha256 && (
                  <span>
                    {dict.core.shaLabel}: {xrayInfo.sha256.slice(0, 16)}...
                  </span>
                )}
              </div>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            {xrayInfo.installed && (
              <button
                type="button"
                disabled={checkingXrayUpdate || downloadingXray}
                onClick={() => void onCheckXrayUpdate()}
                className="ui-btn-secondary h-8"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 text-[var(--text-secondary)] ${
                    checkingXrayUpdate ? "animate-spin" : ""
                  }`}
                  strokeWidth={1.5}
                />
                {checkingXrayUpdate ? dict.core.checkingUpdate : dict.core.checkUpdate}
              </button>
            )}
            {showXrayDownloadBtn && (
              <button
                type="button"
                disabled={downloadingXray}
                onClick={() => void onDownloadXray()}
                className={
                  xrayUpdateReport?.updateAvailable || (compiled.xrayMissing && !xrayInfo.installed)
                    ? "ui-btn-primary h-8"
                    : "ui-btn-secondary h-8"
                }
              >
                <Download
                  className={`h-3.5 w-3.5 ${
                    xrayUpdateReport?.updateAvailable || (compiled.xrayMissing && !xrayInfo.installed)
                      ? ""
                      : "text-[var(--text-secondary)]"
                  }`}
                  strokeWidth={1.5}
                />
                {downloadingXray
                  ? xrayDownloadProgress?.percent != null
                    ? `${dict.core.downloading} ${xrayDownloadProgress.percent}%`
                    : dict.core.downloading
                  : xrayUpdateReport?.updateAvailable
                    ? dict.core.xrayUpdateTo.replace("{tag}", xrayUpdateReport.latestTag)
                    : dict.core.xrayDownloadOfficial}
              </button>
            )}

            <div ref={xrayMenuRef} className="relative">
              <button
                type="button"
                aria-label={dict.core.moreActions}
                title={dict.core.moreActions}
                aria-haspopup="menu"
                aria-expanded={xrayMenuOpen}
                onClick={() => {
                  setPrimaryMenuOpen(false);
                  setXrayMenuOpen((v) => !v);
                }}
                className="ui-btn-secondary h-8 w-8 p-0 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              >
                <MoreHorizontal className="h-4 w-4" strokeWidth={1.6} />
              </button>

              {xrayMenuOpen && (
                <div
                  role="menu"
                  className="ui-popover absolute top-full right-0 z-40 mt-1.5 min-w-[200px] space-y-0.5 p-1.5 text-[12px]"
                >
                  {xrayInfo.installed && (
                    <button
                      type="button"
                      role="menuitem"
                      disabled={downloadingXray}
                      onClick={() => {
                        setXrayMenuOpen(false);
                        void onDownloadXray();
                      }}
                      className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer"
                    >
                      <Download
                        className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                        strokeWidth={1.5}
                      />
                      <span>{dict.core.xrayRedownloadOfficial}</span>
                    </button>
                  )}

                  <button
                    type="button"
                    role="menuitem"
                    disabled={downloadingXray}
                    onClick={() => {
                      setXrayMenuOpen(false);
                      void onImportXrayBinary();
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] disabled:opacity-50 cursor-pointer"
                  >
                    <FolderOpen
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.core.xrayImportBinary}</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setXrayMenuOpen(false);
                      onCopyJson(xrayInfo.binaryPath);
                    }}
                    className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
                  >
                    <Copy
                      className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]"
                      strokeWidth={1.5}
                    />
                    <span>{dict.core.copyBinaryPath}</span>
                  </button>

                  {xrayInfo.installed && (
                    <>
                      <div className="my-1 border-t border-[var(--border-hairline)]" />
                      <button
                        type="button"
                        role="menuitem"
                        disabled={downloadingXray}
                        onClick={() => {
                          setXrayMenuOpen(false);
                          void onUninstallXrayBinary();
                        }}
                        className="flex w-full items-center gap-2 whitespace-nowrap rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--danger-bg-hover)] hover:text-[var(--danger-text-on-bg)] disabled:opacity-50 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
                        <span>{dict.core.xrayUninstall}</span>
                      </button>
                    </>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>

        {downloadingXray && xrayDownloadProgress && (
          <div className="space-y-1.5 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
              <span className="font-medium text-[var(--text-primary)]">
                {xrayPhaseLabel}
                {xrayDownloadProgress.targetVersion
                  ? ` (${xrayDownloadProgress.targetVersion})`
                  : ""}
              </span>
              <span className="font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
                {xrayDownloadProgress.downloadedBytes > 0
                  ? `${formatBytes(xrayDownloadProgress.downloadedBytes)}${
                      xrayDownloadProgress.totalBytes
                        ? ` / ${formatBytes(xrayDownloadProgress.totalBytes)}`
                        : ""
                    }`
                  : ""}
                {xrayDownloadProgress.via ? ` (${xrayDownloadProgress.via})` : ""}
                {xrayDownloadProgress.percent != null
                  ? ` ${xrayDownloadProgress.percent}%`
                  : ""}
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-track)]">
              <div
                className="h-full rounded-full transition-all duration-150"
                style={{
                  width: `${Math.max(5, xrayDownloadProgress.percent ?? 15)}%`,
                  backgroundColor: "var(--success-dot)",
                }}
              />
            </div>
          </div>
        )}
      </div>

      {/* Config Header + Visual/JSON Switcher + Actions */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2.5 border-b border-[var(--border-hairline)] px-4 py-2.5 lg:px-5">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-0.5 text-[12px]">
            <button
              type="button"
              onClick={() => setViewMode("visual")}
              className={`rounded-[6px] px-3 py-1 font-medium cursor-pointer ${
                viewMode === "visual"
                  ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              {dict.core.tabVisual}
            </button>
            <button
              type="button"
              onClick={() => setViewMode("json")}
              className={`rounded-[6px] px-3 py-1 font-medium cursor-pointer ${
                viewMode === "json"
                  ? "bg-[var(--accent-primary)] text-[var(--accent-primary-fg)]"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              }`}
            >
              {dict.core.tabJson}
            </button>
          </div>

          {viewMode === "json" && hasXrayConfig && (
            <div className="inline-flex rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-0.5 text-[11.5px]">
              <button
                type="button"
                onClick={() => setJsonTab("primary")}
                className={`rounded-[6px] px-2.5 py-1 font-medium cursor-pointer ${
                  jsonTab === "primary"
                    ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {dict.core.jsonPrimaryTab}
              </button>
              <button
                type="button"
                onClick={() => setJsonTab("xray")}
                className={`rounded-[6px] px-2.5 py-1 font-medium cursor-pointer ${
                  jsonTab === "xray"
                    ? "bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                {dict.core.jsonXrayTab}
              </button>
            </div>
          )}

          <span className="rounded-full border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
            {dict.core.treeShake}: {compiled.totalNodes} -&gt; {compiled.reachableNodes}{" "}
            {dict.core.nodesActive}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void onRunPreflight(false)}
            className="ui-btn-primary h-8"
          >
            <CheckCircle2 className="h-3.5 w-3.5" strokeWidth={1.5} />
            {dict.core.runPreflight}
          </button>
          <button
            type="button"
            onClick={() => void onRunPreflight(true)}
            className="ui-btn-danger-subtle h-8"
          >
            <ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.5} />
            {dict.core.testBadBlock}
          </button>
          <button
            type="button"
            onClick={() => onCopyJson(activeJsonText)}
            className="ui-btn-secondary h-8"
          >
            <Copy className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
            {dict.core.copyJson}
          </button>
        </div>
      </div>

      {/* Preflight Status Strip */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-5 py-2 text-[11.5px]">
        <div className="flex items-center gap-2">
          <span
            className="h-2 w-2 shrink-0 rounded-full"
            style={{
              backgroundColor:
                preflight == null
                  ? "var(--text-tertiary)"
                  : preflight.ok
                    ? "var(--success-dot)"
                    : "var(--danger-dot)",
            }}
          />
          <span className="font-mono text-[var(--text-primary)]">
            {preflight == null
              ? dict.core.preflightIdle
              : preflight.ok
                ? dict.core.preflightPass
                : `${dict.core.preflightFail}${preflight.stderr ? ` (${preflight.stderr.split("\n")[0]})` : ""}`}
          </span>
        </div>
        <span className="font-mono text-[var(--text-secondary)]">{dict.core.schemaBadge}</span>
      </div>

      {/* Body: Visual Config Editor OR Compiled JSON */}
      {viewMode === "visual" ? (
        <div className="min-h-0 flex-1 overflow-auto">
          <div className="w-full space-y-5 px-4 py-4 lg:px-5">
            {/* Logging & Route Engine */}
            <div className="ui-card divide-y divide-[var(--border-hairline)] overflow-hidden">
              <div className="bg-[var(--bg-subtle)] px-4 py-2 text-[11.5px] font-medium text-[var(--text-secondary)]">
                {dict.core.secLogRoute}
              </div>

              <div className="flex items-center justify-between gap-4 px-4 py-3">
                <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  {dict.core.logLevelLabel}
                </div>
                <CustomSelect
                  value={settings.logLevel}
                  groups={logLevelGroups}
                  onChange={(val) => commit({ logLevel: val })}
                  className="w-36"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3">
                <div>
                  <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                    {dict.core.sniffLabel}
                  </div>
                  <div className="text-[11.5px] text-[var(--text-secondary)]">
                    {dict.core.sniffDesc}
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  {settings.sniffEnabled && (
                    <div className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)]">
                      <span>{dict.core.sniffTimeoutLabel}</span>
                      <input
                        type="text"
                        value={sniffTimeoutDraft}
                        onChange={(e) => setSniffTimeoutDraft(e.target.value)}
                        onBlur={() => {
                          const v = sniffTimeoutDraft.trim();
                          if (v && v !== settings.sniffTimeout) commit({ sniffTimeout: v });
                          else if (!v) setSniffTimeoutDraft(settings.sniffTimeout);
                        }}
                        className="ui-input h-7 w-20 px-2 font-mono text-[11.5px]"
                      />
                    </div>
                  )}
                  <button
                    type="button"
                    role="switch"
                    aria-checked={settings.sniffEnabled}
                    aria-label={dict.core.sniffLabel}
                    onClick={() => commit({ sniffEnabled: !settings.sniffEnabled })}
                    className="ui-switch shrink-0"
                  >
                    <span className="ui-switch-knob" />
                  </button>
                </div>
              </div>

              {(
                [
                  ["findProcess", dict.core.findProcessLabel, dict.core.findProcessDesc],
                  [
                    "autoDetectInterface",
                    dict.core.autoDetectLabel,
                    dict.core.autoDetectDesc,
                  ],
                ] as const
              ).map(([field, label, desc]) => {
                const checked = settings[field];
                return (
                  <div key={field} className="flex items-center justify-between gap-4 px-4 py-3">
                    <div>
                      <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                        {label}
                      </div>
                      <div className="text-[11.5px] text-[var(--text-secondary)]">{desc}</div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={checked}
                      aria-label={label}
                      onClick={() => commit({ [field]: !checked })}
                      className="ui-switch shrink-0"
                    >
                      <span className="ui-switch-knob" />
                    </button>
                  </div>
                );
              })}
            </div>

            {/* TUN Interface Parameters */}
            <div className="ui-card divide-y divide-[var(--border-hairline)] overflow-hidden">
              <div className="bg-[var(--bg-subtle)] px-4 py-2 text-[11.5px] font-medium text-[var(--text-secondary)]">
                {dict.core.secTun}
              </div>

              <div className="grid grid-cols-1 gap-4 px-4 py-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                    {dict.core.tunIfaceLabel}
                  </label>
                  <input
                    type="text"
                    value={tunIfaceDraft}
                    onChange={(e) => setTunIfaceDraft(e.target.value)}
                    onBlur={() => {
                      const v = tunIfaceDraft.trim();
                      if (v && v !== settings.tunInterfaceName) {
                        commit({ tunInterfaceName: v });
                      } else if (!v) {
                        setTunIfaceDraft(settings.tunInterfaceName);
                      }
                    }}
                    className="ui-input h-8 w-full px-3 font-mono text-[12px]"
                  />
                </div>

                <div className="space-y-1">
                  <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                    {dict.core.tunStackLabel}
                  </label>
                  <CustomSelect
                    value={settings.tunStack}
                    groups={tunStackGroups}
                    onChange={(val) => commit({ tunStack: val })}
                    className="w-full"
                  />
                </div>

                <div className="space-y-1">
                  <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                    {dict.core.tunMtuLabel}
                  </label>
                  <input
                    type="text"
                    inputMode="numeric"
                    value={tunMtuDraft}
                    onChange={(e) =>
                      setTunMtuDraft(e.target.value.replace(/[^0-9]/g, "").slice(0, 5))
                    }
                    onBlur={() => {
                      const n = Number.parseInt(tunMtuDraft, 10);
                      if (Number.isFinite(n) && n >= 1280 && n <= 65535) {
                        if (n !== settings.tunMtu) commit({ tunMtu: n });
                      } else {
                        setTunMtuDraft(String(settings.tunMtu));
                      }
                    }}
                    className="ui-input h-8 w-full px-3 font-mono text-[12px] num-tabular"
                  />
                </div>

                <div className="space-y-1">
                  <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                    {dict.core.tunAddrLabel}
                  </label>
                  <input
                    type="text"
                    value={tunAddrDraft}
                    onChange={(e) => setTunAddrDraft(e.target.value)}
                    onBlur={() => {
                      const v = tunAddrDraft.trim();
                      if (v && v !== settings.tunInet4Address) {
                        commit({ tunInet4Address: v });
                      } else if (!v) {
                        setTunAddrDraft(settings.tunInet4Address);
                      }
                    }}
                    className="ui-input h-8 w-full px-3 font-mono text-[12px]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 px-4 py-3 sm:grid-cols-2">
                {(
                  [
                    ["tunAutoRoute", dict.core.tunAutoRouteLabel],
                    ["tunStrictRoute", dict.core.tunStrictRouteLabel],
                  ] as const
                ).map(([field, label]) => {
                  const checked = settings[field];
                  return (
                    <div key={field} className="flex items-center justify-between gap-3">
                      <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                        {label}
                      </span>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={checked}
                        aria-label={label}
                        onClick={() => commit({ [field]: !checked })}
                        className="ui-switch shrink-0"
                      >
                        <span className="ui-switch-knob" />
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Auto-Select (URLTest) & Cache File */}
            <div className="ui-card divide-y divide-[var(--border-hairline)] overflow-hidden">
              <div className="bg-[var(--bg-subtle)] px-4 py-2 text-[11.5px] font-medium text-[var(--text-secondary)]">
                {dict.core.secAutoCache}
              </div>

              <div className="grid grid-cols-1 gap-4 px-4 py-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                    {dict.core.urltestIntervalLabel}
                  </label>
                  <input
                    type="text"
                    value={intervalDraft}
                    onChange={(e) => setIntervalDraft(e.target.value)}
                    onBlur={() => {
                      const v = intervalDraft.trim();
                      if (v && v !== settings.urltestInterval) {
                        commit({ urltestInterval: v });
                      } else if (!v) {
                        setIntervalDraft(settings.urltestInterval);
                      }
                    }}
                    className="ui-input h-8 w-full px-3 font-mono text-[12px]"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-[12px] font-medium text-[var(--text-primary)]">
                    {dict.core.urltestToleranceLabel}
                  </label>
                  <input
                    type="text"
                    inputMode="numeric"
                    value={toleranceDraft}
                    onChange={(e) =>
                      setToleranceDraft(e.target.value.replace(/[^0-9]/g, "").slice(0, 4))
                    }
                    onBlur={() => {
                      const n = Number.parseInt(toleranceDraft, 10);
                      if (Number.isFinite(n) && n >= 10 && n <= 2000) {
                        if (n !== settings.urltestTolerance) commit({ urltestTolerance: n });
                      } else {
                        setToleranceDraft(String(settings.urltestTolerance));
                      }
                    }}
                    className="ui-input h-8 w-full px-3 font-mono text-[12px] num-tabular"
                  />
                </div>
              </div>

              {(
                [
                  ["cacheFileEnabled", dict.core.cacheEnabledLabel, dict.core.cacheEnabledDesc],
                  ["cacheStoreFakeip", dict.core.cacheFakeipLabel, dict.core.cacheFakeipDesc],
                ] as const
              ).map(([field, label, desc]) => {
                const checked = settings[field];
                return (
                  <div key={field} className="flex items-center justify-between gap-4 px-4 py-3">
                    <div>
                      <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                        {label}
                      </div>
                      <div className="text-[11.5px] text-[var(--text-secondary)]">{desc}</div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={checked}
                      aria-label={label}
                      onClick={() => commit({ [field]: !checked })}
                      className="ui-switch shrink-0"
                    >
                      <span className="ui-switch-knob" />
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      ) : (
        <div className="min-h-0 flex-1 overflow-auto bg-[var(--bg-subtle)] p-5">
          <pre className="select-text whitespace-pre font-mono text-[12px] leading-relaxed text-[var(--text-primary)]">
            {activeJsonText}
          </pre>
        </div>
      )}
    </section>
  );
}
