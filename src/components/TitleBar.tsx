import { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowDown,
  ArrowUp,
  ArrowUpCircle,
  ChevronDown,
  ChevronRight,
  Copy,
  Globe,
  Languages,
  Loader2,
  LogOut,
  Maximize2,
  Minimize2,
  Minus,
  Monitor,
  Moon,
  Network,
  Power,
  RotateCw,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  X,
} from "lucide-react";
import { api } from "../api/client";
import type { Dict } from "../i18n";
import type {
  AppUpdateCheckReport,
  AppUpdateState,
  CaptureMode,
  CoreInfo,
  GatewayStatusDto,
  Locale,
  PlatformKind,
  RouteMode,
  RuntimeKind,
  ThemeMode,
} from "../types";
import {
  useLiveTraffic,
} from "../utils/liveTrafficStore";
import { formatSpeed } from "../utils/nodes";
import { AuthPopover } from "./AuthPopover";
import { BrandLogo } from "./BrandLogo";
import { SegmentedControl } from "./SegmentedControl";

interface TitleBarProps {
  dict: Dict;
  platform: PlatformKind | string;
  runtimeKind?: RuntimeKind | string;
  gatewayStatus?: GatewayStatusDto | null;
  locale: Locale;
  theme: ThemeMode;
  coreInfo: CoreInfo;
  coreBusy: boolean;
  mixedPort: number;
  routeMode: RouteMode;
  sysProxyEnabled: boolean;
  captureMode: CaptureMode;
  captureSwitching: boolean;
  captureError: string | null;
  enabledAppCount: number;
  hasRecoveryFault: boolean;
  takeoverSummary: string;
  takeoverOpenNonce?: number;
  authPromptTarget: CaptureMode | null;
  authBusyLabel: string | null;
  appUpdateReport: AppUpdateCheckReport | null;
  appUpdateState: AppUpdateState;
  onSelectMode: (mode: RouteMode) => void;
  onToggleSysProxy: () => void;
  onSelectCapture: (mode: CaptureMode) => void;
  onSelectLocalOnly: () => void;
  onToggleProxyPower: () => void;
  onCopyProxyAddress: () => void;
  onAuthOnce: () => void;
  onAuthInstall: () => void;
  onAuthCancel: () => void;
  onOpenCore: () => void;
  onOpenApps: () => void;
  onOpenGateway?: () => void;
  onLogoutWeb?: () => void;
  onSeeCaptureError: () => void;
  onDismissCaptureError: () => void;
  onOpenUpdates: () => void;
  onRestartToUpdate: () => void;
  onToggleLocale: () => void;
  onCycleTheme: () => void;
}

type WidthTier = "wide" | "medium" | "compact";

function computeTier(): WidthTier {
  if (typeof window === "undefined") return "wide";
  if (window.innerWidth >= 1280) return "wide";
  if (window.innerWidth >= 1100) return "medium";
  return "compact";
}

function ThroughputReadout({
  downloadLabel,
  uploadLabel,
}: {
  downloadLabel: string;
  uploadLabel: string;
}) {
  const traffic = useLiveTraffic();
  return (
    <div className="mr-2 hidden items-center gap-2 whitespace-nowrap font-mono text-[11.5px] num-tabular text-[var(--text-secondary)] sm:flex">
      <span
        className="inline-flex w-[84px] shrink-0 items-center justify-end gap-0.5"
        title={downloadLabel}
      >
        <ArrowDown
          className="h-3 w-3 shrink-0"
          style={{ color: "var(--success-text)" }}
          strokeWidth={1.6}
        />
        <span className="truncate">{formatSpeed(traffic.downBytesPerSec)}</span>
      </span>
      <span
        className="inline-flex w-[84px] shrink-0 items-center justify-end gap-0.5"
        title={uploadLabel}
      >
        <ArrowUp
          className="h-3 w-3 shrink-0 text-[var(--text-secondary)]"
          strokeWidth={1.6}
        />
        <span className="truncate">{formatSpeed(traffic.upBytesPerSec)}</span>
      </span>
    </div>
  );
}

export function TitleBar({
  dict,
  platform,
  runtimeKind = "desktop",
  gatewayStatus = null,
  locale,
  theme,
  coreInfo,
  coreBusy,
  mixedPort,
  routeMode,
  sysProxyEnabled,
  captureMode,
  captureSwitching,
  captureError,
  enabledAppCount,
  hasRecoveryFault,
  takeoverSummary,
  takeoverOpenNonce = 0,
  authPromptTarget,
  authBusyLabel,
  appUpdateReport,
  appUpdateState,
  onSelectMode,
  onToggleSysProxy,
  onSelectCapture,
  onSelectLocalOnly,
  onToggleProxyPower,
  onCopyProxyAddress,
  onAuthOnce,
  onAuthInstall,
  onAuthCancel,
  onOpenCore,
  onOpenApps,
  onOpenGateway,
  onLogoutWeb,
  onSeeCaptureError,
  onDismissCaptureError,
  onOpenUpdates,
  onRestartToUpdate,
  onToggleLocale,
  onCycleTheme,
}: TitleBarProps) {
  const [maximized, setMaximized] = useState(false);
  const [tier, setTier] = useState<WidthTier>(computeTier);
  const [takeoverOpen, setTakeoverOpen] = useState(false);
  const [appearanceOpen, setAppearanceOpen] = useState(false);

  const takeoverRef = useRef<HTMLDivElement | null>(null);
  const appearanceRef = useRef<HTMLDivElement | null>(null);
  const lastNonceRef = useRef(takeoverOpenNonce);
  const isRouter = runtimeKind === "router";
  const isMac = platform === "macos" && !isRouter && !api.isWeb();
  const showWindowControls = !isMac && !isRouter && !api.isWeb();

  // Allow Sidebar takeover summary click to toggle the unified Takeover Popover
  useEffect(() => {
    if (takeoverOpenNonce !== lastNonceRef.current) {
      lastNonceRef.current = takeoverOpenNonce;
      if (!isRouter) {
        setTakeoverOpen((v) => !v);
      }
    }
  }, [takeoverOpenNonce, isRouter]);

  // Keep AuthPopover non-overlapping with the Takeover Popover
  useEffect(() => {
    if (authPromptTarget) {
      setTakeoverOpen(false);
    }
  }, [authPromptTarget]);

  useEffect(() => {
    const syncMax = () => {
      api.windowControls.isMaximized().then(setMaximized).catch(() => {});
    };
    const syncTier = () => setTier(computeTier());
    syncMax();
    syncTier();

    window.addEventListener("resize", syncTier);
    let unlisten: (() => void) | undefined;
    void api.windowControls.onResized(syncMax).then((fn) => {
      unlisten = fn;
    });
    return () => {
      window.removeEventListener("resize", syncTier);
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    const onPointer = (e: MouseEvent) => {
      const target = e.target as Node;
      if (takeoverOpen && takeoverRef.current && !takeoverRef.current.contains(target)) {
        setTakeoverOpen(false);
      }
      if (appearanceOpen && appearanceRef.current && !appearanceRef.current.contains(target)) {
        setAppearanceOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setTakeoverOpen(false);
        setAppearanceOpen(false);
      }
    };
    window.addEventListener("mousedown", onPointer);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onPointer);
      window.removeEventListener("keydown", onKey);
    };
  }, [takeoverOpen, appearanceOpen]);

  const modeOptions = [
    { value: "rule" as RouteMode, label: dict.titlebar.modeRule },
    { value: "global" as RouteMode, label: dict.titlebar.modeGlobal },
    { value: "direct" as RouteMode, label: dict.titlebar.modeDirect },
  ];

  const isRunning = coreInfo.running;
  const isLocalOnly = isRunning && !sysProxyEnabled && captureMode === "off";
  const appsNeedsHint =
    hasRecoveryFault || (isRunning && captureMode === "apps" && enabledAppCount === 0);

  const pillLabel = !isRunning
    ? dict.takeover.pillDisconnected
    : captureMode === "tun"
      ? dict.takeover.pillTun
      : sysProxyEnabled && captureMode === "apps"
        ? dict.takeover.pillSysAndApps.replace("{count}", String(enabledAppCount))
        : captureMode === "apps"
          ? dict.takeover.pillApps.replace("{count}", String(enabledAppCount))
          : sysProxyEnabled
            ? dict.takeover.pillSysProxy
            : dict.takeover.pillLocalOnly.replace("{port}", String(mixedPort));

  const pillDotColor = !isRunning
    ? null
    : appsNeedsHint
      ? "var(--warning-dot)"
      : "var(--success-dot)";

  return (
    <header
      data-tauri-drag-region
      className={`relative z-30 flex h-11 shrink-0 items-center justify-between gap-2 bg-[var(--bg-chrome)] select-none min-[1160px]:grid min-[1160px]:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] ${
        isMac ? "pr-3 pl-[82px]" : showWindowControls ? "pr-0 pl-3" : "px-3"
      }`}
    >
      {/* Left: Brand Mark (non-macOS or Router Web) + Router Badge + Core Missing Pill + Update Pill */}
      <div
        data-tauri-drag-region
        className="flex min-w-0 items-center gap-2 min-[1160px]:w-full min-[1160px]:justify-self-start"
      >
        {!isMac && (
          <>
            <span className="flex h-[26px] w-[26px] shrink-0 items-center justify-center rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]">
              <BrandLogo variant="monochrome" className="h-[18px] w-[18px]" />
            </span>

            {(tier === "wide" || (isRouter && tier !== "compact")) && (
              <span
                data-tauri-drag-region
                className="text-[13px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]"
              >
                {dict.appTitle}
              </span>
            )}

            {isRouter && tier !== "compact" && (
              <span className="rounded-full border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2 py-0.5 font-mono text-[10.5px] font-medium text-[var(--text-secondary)]">
                {dict.titlebar.routerBadge}
              </span>
            )}
          </>
        )}

        {!coreInfo.installed && (
          <button
            type="button"
            onClick={onOpenCore}
            title={`${dict.core.binaryTitle}: ${dict.titlebar.coreMissing}`}
            className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-2 text-[11.5px] font-medium text-[var(--text-secondary)] shadow-[var(--shadow-sm)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <span
              className="h-2 w-2 shrink-0 rounded-full"
              style={{ backgroundColor: "var(--warning-dot)" }}
            />
            {tier !== "compact" && <span>{dict.titlebar.coreMissing}</span>}
          </button>
        )}

        {appUpdateState.stage === "ready_to_restart" ? (
          <button
            type="button"
            onClick={onRestartToUpdate}
            className="inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-[11.5px] font-medium transition-colors cursor-pointer"
            style={{
              borderColor: "var(--success-border)",
              backgroundColor: "var(--success-bg)",
              color: "var(--success-text)",
            }}
          >
            <RotateCw className="h-3 w-3 shrink-0" strokeWidth={1.6} />
            <span className="truncate">{dict.titlebar.restartToUpdate}</span>
          </button>
        ) : appUpdateState.stage === "downloading" ||
          appUpdateState.stage === "verifying" ||
          appUpdateState.stage === "extracting" ? (
          <button
            type="button"
            onClick={onOpenUpdates}
            className="inline-flex h-7 items-center gap-1.5 rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 text-[11.5px] font-mono num-tabular text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
          >
            <span
              className="h-1.5 w-1.5 rounded-full animate-pulse"
              style={{ backgroundColor: "var(--success-dot)" }}
            />
            <span>
              {dict.titlebar.updateDownloading.replace(
                "{pct}",
                String(appUpdateState.percent ?? 0),
              )}
            </span>
          </button>
        ) : appUpdateReport?.updateAvailable && tier === "wide" ? (
          <button
            type="button"
            onClick={onOpenUpdates}
            className="inline-flex h-7 items-center gap-1.5 rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 text-[11.5px] font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
          >
            <ArrowUpCircle
              className="h-3.5 w-3.5 shrink-0"
              style={{ color: "var(--accent-focus)" }}
              strokeWidth={1.6}
            />
            <span className="font-mono num-tabular">
              {dict.titlebar.updateAvailable.replace("{tag}", appUpdateReport.latestTag)}
            </span>
          </button>
        ) : null}
      </div>

      {/* Center: Strictly 2 Calm Controls -- Mode Segmented + Unified Takeover Pill (or Gateway Pill in Router Mode) */}
      <div className="flex shrink-0 items-center gap-2 min-[1160px]:justify-self-center">
        <SegmentedControl
          value={routeMode}
          options={modeOptions}
          onChange={onSelectMode}
          ariaLabel={dict.nav.routing}
          surface="chrome"
        />

        {isRouter ? (
          tier !== "compact" && (
            <button
              type="button"
              onClick={onOpenGateway}
              className="inline-flex h-[30px] items-center gap-1.5 rounded-[9px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 text-[11.5px] font-medium text-[var(--text-primary)] shadow-[var(--shadow-sm)] transition-colors hover:bg-[var(--bg-subtle)] cursor-pointer"
            >
              <Network className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
              <span
                className="h-1.5 w-1.5 rounded-full"
                style={{
                  backgroundColor:
                    gatewayStatus?.transparentMode === "redirect_tproxy" &&
                    gatewayStatus?.firewallManaged
                      ? "var(--success-dot)"
                      : "var(--warning-dot)",
                }}
              />
              <span>
                {gatewayStatus?.transparentMode === "redirect_tproxy" &&
                gatewayStatus?.firewallManaged
                  ? dict.titlebar.gatewayTransparent
                  : dict.titlebar.gatewayShadow}
              </span>
              {gatewayStatus && (
                <span className="font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
                  {"\u00b7"} {gatewayStatus.exportedPortCount}P
                </span>
              )}
            </button>
          )
        ) : (
          <>
            <div className="h-4 w-px bg-[var(--border-hairline)]" />

            <div ref={takeoverRef} className="relative">
              <button
                type="button"
                aria-expanded={takeoverOpen}
                aria-label={`${dict.takeover.panelTitle}: ${pillLabel}`}
                title={takeoverSummary}
                onClick={() => setTakeoverOpen((v) => !v)}
                className="inline-flex h-[30px] items-center gap-2 rounded-[9px] border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 text-[12px] font-medium text-[var(--text-primary)] shadow-[var(--shadow-sm)] transition-colors hover:bg-[var(--bg-subtle)] cursor-pointer"
              >
                {captureSwitching || coreBusy ? (
                  <Loader2
                    className="h-3 w-3 shrink-0 animate-spin text-[var(--accent-focus)]"
                    strokeWidth={2}
                  />
                ) : pillDotColor ? (
                  <span
                    aria-hidden="true"
                    className="h-2 w-2 shrink-0 rounded-full"
                    style={{ backgroundColor: pillDotColor }}
                  />
                ) : (
                  <span
                    aria-hidden="true"
                    className="h-2 w-2 shrink-0 rounded-full border-[1.5px] border-[var(--text-secondary)]"
                  />
                )}
                <span className="max-w-[168px] truncate num-tabular">{pillLabel}</span>
                <ChevronDown
                  className={`h-3 w-3 shrink-0 text-[var(--text-secondary)] transition-transform ${
                    takeoverOpen ? "rotate-180" : ""
                  }`}
                  strokeWidth={1.6}
                />
              </button>

              {/* Plain-Language Traffic Takeover Popover (w-[344px]) */}
              {takeoverOpen && !authPromptTarget && (
                <div
                  role="dialog"
                  aria-label={dict.takeover.panelTitle}
                  onMouseDown={(e) => e.stopPropagation()}
                  className="ui-popover absolute top-full left-1/2 z-50 mt-2 w-[344px] max-w-[calc(100vw-24px)] -translate-x-1/2 space-y-3 p-3.5 text-left"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                        {dict.takeover.panelTitle}
                      </div>
                      <div
                        className="mt-0.5 truncate text-[11.5px] text-[var(--text-secondary)]"
                        title={takeoverSummary}
                      >
                        {takeoverSummary}
                      </div>
                    </div>
                  </div>

                  {/* Group A: Lightweight On-Demand (Recommended) */}
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-medium text-[var(--text-secondary)]">
                      {dict.takeover.secLightweight}
                    </div>
                    <div className="divide-y divide-[var(--border-hairline)] rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)]">
                      {/* System Proxy Row */}
                      <div className="flex items-center justify-between gap-3 px-3 py-2.5">
                        <div className="min-w-0">
                          <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                            {dict.takeover.sysProxy}
                          </div>
                          <div className="mt-0.5 text-[11px] leading-snug text-[var(--text-secondary)]">
                            {dict.takeover.sysProxyPlainDesc}
                          </div>
                        </div>
                        <button
                          type="button"
                          role="switch"
                          disabled={captureSwitching || coreBusy}
                          aria-checked={sysProxyEnabled}
                          aria-label={dict.takeover.sysProxy}
                          onClick={onToggleSysProxy}
                          className="ui-switch shrink-0"
                        >
                          <span className="ui-switch-knob" />
                        </button>
                      </div>

                      {/* App Proxy Row */}
                      <div className="flex items-center justify-between gap-3 px-3 py-2.5">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                              {dict.takeover.appsTitle}
                            </span>
                            <button
                              type="button"
                              onClick={() => {
                                setTakeoverOpen(false);
                                onOpenApps();
                              }}
                              className="inline-flex items-center gap-0.5 rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] cursor-pointer num-tabular"
                            >
                              <span>
                                {dict.takeover.appsCountLink.replace(
                                  "{count}",
                                  String(enabledAppCount),
                                )}
                              </span>
                              <ChevronRight className="h-2.5 w-2.5" strokeWidth={1.7} />
                            </button>
                          </div>
                          <div className="mt-0.5 text-[11px] leading-snug text-[var(--text-secondary)]">
                            {dict.takeover.appsPlainDesc}
                          </div>
                        </div>
                        <button
                          type="button"
                          role="switch"
                          disabled={captureSwitching || coreBusy}
                          aria-checked={captureMode === "apps"}
                          aria-label={dict.takeover.appsTitle}
                          onClick={() => onSelectCapture(captureMode === "apps" ? "off" : "apps")}
                          className="ui-switch shrink-0"
                        >
                          <span className="ui-switch-knob" />
                        </button>
                      </div>
                    </div>
                  </div>

                  {/* Group B: TUN All-Traffic Takeover */}
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-medium text-[var(--text-secondary)]">
                      {dict.takeover.secTun}
                    </div>
                    <div className="flex items-center justify-between gap-3 rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-2.5">
                      <div className="min-w-0">
                        <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                          {dict.takeover.tunTitle}
                        </div>
                        <div className="mt-0.5 text-[11px] leading-snug text-[var(--text-secondary)]">
                          {dict.takeover.tunPlainDesc}
                        </div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        disabled={captureSwitching || coreBusy}
                        aria-checked={captureMode === "tun"}
                        aria-label={dict.takeover.tunTitle}
                        onClick={() => onSelectCapture(captureMode === "tun" ? "off" : "tun")}
                        className="ui-switch shrink-0"
                      >
                        <span className="ui-switch-knob" />
                      </button>
                    </div>
                  </div>

                  {/* Group C: Local Port Only */}
                  <div className="flex items-center justify-between gap-2 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-3 py-2">
                    <div className="min-w-0">
                      <div className="font-mono text-[12px] font-medium num-tabular text-[var(--text-primary)]">
                        {dict.takeover.localOnlyTitle.replace("{port}", String(mixedPort))}
                      </div>
                      <div className="mt-0.5 text-[11px] leading-snug text-[var(--text-secondary)]">
                        {dict.takeover.localOnlyDesc}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <button
                        type="button"
                        onClick={onCopyProxyAddress}
                        title={`http://127.0.0.1:${mixedPort}`}
                        aria-label={dict.takeover.copyAddr}
                        className="ui-btn-ghost h-7 px-2 text-[11px]"
                      >
                        <Copy className="h-3 w-3" strokeWidth={1.6} />
                      </button>
                      {isLocalOnly ? (
                        <span
                          className="rounded-[6px] border px-2 py-0.5 text-[11px] font-medium"
                          style={{
                            borderColor: "var(--success-border)",
                            backgroundColor: "var(--success-bg)",
                            color: "var(--success-text)",
                          }}
                        >
                          {dict.takeover.localOnlyActive}
                        </span>
                      ) : (
                        <button
                          type="button"
                          disabled={captureSwitching || coreBusy}
                          onClick={onSelectLocalOnly}
                          className="ui-btn-secondary h-7 px-2 text-[11px]"
                        >
                          {dict.takeover.localOnlySelect}
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Footer: NetGuard status + Master Connect / Disconnect */}
                  <div className="flex items-center justify-between gap-2 border-t border-[var(--border-hairline)] pt-2.5">
                    <span className="inline-flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)]">
                      <ShieldCheck className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
                      <span>{dict.nav.netguard}:</span>
                      <span
                        className="font-medium"
                        style={{
                          color: coreInfo.netguardArmed
                            ? "var(--success-text)"
                            : "var(--text-secondary)",
                        }}
                      >
                        {coreInfo.netguardArmed ? dict.nav.netguardArmed : dict.nav.netguardReady}
                      </span>
                    </span>

                    <button
                      type="button"
                      disabled={coreBusy || captureSwitching}
                      onClick={() => {
                        onToggleProxyPower();
                        setTakeoverOpen(false);
                      }}
                      className={`${isRunning ? "ui-btn-secondary" : "ui-btn-primary"} h-7 px-2.5 text-[11.5px]`}
                    >
                      <Power className="h-3 w-3" strokeWidth={1.7} />
                      {isRunning ? dict.nav.disconnectProxy : dict.nav.connectProxy}
                    </button>
                  </div>
                </div>
              )}

              {authPromptTarget && (
                <AuthPopover
                  dict={dict}
                  platform={platform}
                  targetMode={authPromptTarget}
                  busyLabel={authBusyLabel}
                  onSelectOnce={onAuthOnce}
                  onSelectInstall={onAuthInstall}
                  onCancel={onAuthCancel}
                  align="center"
                />
              )}

              {captureError && !authPromptTarget && !takeoverOpen && (
                <div
                  role="alert"
                  onMouseDown={(e) => e.stopPropagation()}
                  className="ui-popover absolute top-full right-0 z-50 mt-2 flex max-w-[360px] items-center gap-2 px-3 py-2 text-[11.5px]"
                  style={{
                    borderColor: "var(--danger-border)",
                    backgroundColor: "var(--danger-bg)",
                    color: "var(--danger-text-on-bg)",
                  }}
                >
                  <AlertCircle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
                  <span className="min-w-0 flex-1 truncate" title={captureError}>
                    {captureError}
                  </span>
                  <button
                    type="button"
                    onClick={onSeeCaptureError}
                    className="shrink-0 font-semibold underline hover:opacity-80 cursor-pointer"
                  >
                    {dict.capture.seeWhy}
                  </button>
                  <button
                    type="button"
                    onClick={onDismissCaptureError}
                    aria-label={dict.recovery.dismiss}
                    className="shrink-0 rounded p-0.5 hover:opacity-75 cursor-pointer"
                  >
                    <X className="h-3 w-3" strokeWidth={1.7} />
                  </button>
                </div>
              )}
            </div>
          </>
        )}
      </div>

      {/* Right: Throughput (Fixed-Width Tabular Slots) + Locale/Theme (or merged Appearance) + Web Logout + Native Window Controls */}
      <div className="flex shrink-0 items-center gap-0.5 min-[1160px]:justify-self-end">
        <ThroughputReadout
          downloadLabel={dict.monitor.downloadShort}
          uploadLabel={dict.monitor.uploadShort}
        />

        {tier === "wide" ? (
          <>
            <button
              type="button"
              onClick={onToggleLocale}
              title={dict.titlebar.switchLang}
              className="ui-btn-ghost h-7 px-2 text-[11.5px] text-[var(--text-secondary)]"
            >
              <Languages className="h-3.5 w-3.5" strokeWidth={1.5} />
              <span className="font-mono num-tabular">{locale === "zh-CN" ? "ZH" : "EN"}</span>
            </button>

            <button
              type="button"
              onClick={onCycleTheme}
              title={dict.titlebar.switchTheme}
              aria-label={dict.titlebar.switchTheme}
              className="ui-btn-ghost h-7 w-7 rounded-full p-0 text-[var(--text-secondary)]"
            >
              {theme === "dark" ? (
                <Moon className="h-3.5 w-3.5" strokeWidth={1.5} />
              ) : theme === "light" ? (
                <Sun className="h-3.5 w-3.5" strokeWidth={1.5} />
              ) : (
                <Monitor className="h-3.5 w-3.5" strokeWidth={1.5} />
              )}
            </button>
          </>
        ) : (
          <div ref={appearanceRef} className="relative">
            <button
              type="button"
              onClick={() => setAppearanceOpen((v) => !v)}
              title={dict.titlebar.appearance}
              aria-label={dict.titlebar.appearance}
              aria-expanded={appearanceOpen}
              className="ui-btn-ghost h-7 w-7 rounded-[8px] p-0 text-[var(--text-secondary)]"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
            {appearanceOpen && (
              <div className="ui-popover absolute top-full right-0 z-50 mt-1.5 min-w-[232px] w-max max-w-[calc(100vw-24px)] space-y-1 p-1.5 text-[12px]">
                <button
                  type="button"
                  onClick={() => {
                    onToggleLocale();
                    setAppearanceOpen(false);
                  }}
                  className="flex w-full items-center justify-between gap-4 rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                >
                  <span className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap">
                    <Globe className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.5} />
                    <span>{dict.titlebar.switchLang}</span>
                  </span>
                  <span className="shrink-0 whitespace-nowrap font-mono text-[11px] text-[var(--text-secondary)]">
                    {locale === "zh-CN" ? "ZH" : "EN"}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onCycleTheme();
                    setAppearanceOpen(false);
                  }}
                  className="flex w-full items-center justify-between gap-4 rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                >
                  <span className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap">
                    {theme === "dark" ? (
                      <Moon className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.5} />
                    ) : theme === "light" ? (
                      <Sun className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.5} />
                    ) : (
                      <Monitor className="h-3.5 w-3.5 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.5} />
                    )}
                    <span>{dict.titlebar.switchTheme}</span>
                  </span>
                  <span className="shrink-0 whitespace-nowrap font-mono text-[11px] text-[var(--text-secondary)]">
                    {theme === "dark"
                      ? dict.settings.themeDark
                      : theme === "light"
                        ? dict.settings.themeLight
                        : dict.settings.themeSystem}
                  </span>
                </button>
              </div>
            )}
          </div>
        )}

        {api.isWeb() && onLogoutWeb && (
          <button
            type="button"
            onClick={onLogoutWeb}
            title={dict.titlebar.signOut}
            aria-label={dict.titlebar.signOut}
            className="ui-btn-ghost ml-0.5 h-7 w-7 rounded-full p-0 text-[var(--text-secondary)]"
          >
            <LogOut className="h-3.5 w-3.5" strokeWidth={1.5} />
          </button>
        )}

        {showWindowControls && (
          <>
            <div className="mx-1 h-3.5 w-px bg-[var(--border-hairline)]" />
            <button
              type="button"
              onClick={() => api.windowControls.minimize()}
              aria-label={dict.titlebar.minimize}
              className="inline-flex h-11 w-[46px] items-center justify-center text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <Minus className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
            <button
              type="button"
              onClick={async () => {
                await api.windowControls.toggleMaximize();
                setMaximized(await api.windowControls.isMaximized());
              }}
              aria-label={dict.titlebar.maximize}
              className="inline-flex h-11 w-[46px] items-center justify-center text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              {maximized ? (
                <Minimize2 className="h-3.5 w-3.5" strokeWidth={1.5} />
              ) : (
                <Maximize2 className="h-3.5 w-3.5" strokeWidth={1.5} />
              )}
            </button>
            <button
              type="button"
              onClick={() => api.windowControls.close()}
              aria-label={dict.titlebar.close}
              className="win-close-btn inline-flex h-11 w-[46px] items-center justify-center text-[var(--text-secondary)] transition-colors cursor-pointer"
            >
              <X className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
          </>
        )}
      </div>
    </header>
  );
}
