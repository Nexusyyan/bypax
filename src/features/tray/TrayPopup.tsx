import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  AppWindow,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronRight,
  Copy,
  ExternalLink,
  Layers,
  Power,
  ShieldCheck,
  Waypoints,
} from "lucide-react";
import { api } from "../../api/client";
import { BrandLogo } from "../../components/BrandLogo";
import { NodeLabel, parseFlagText } from "../../components/RegionFlag";
import { SegmentedControl } from "../../components/SegmentedControl";
import { SignalBars } from "../../components/SignalBars";
import {
  detectInitialLocale,
  getDict,
  LOCALE_STORAGE_KEY,
  THEME_STORAGE_KEY,
} from "../../i18n";
import type {
  AppProxyStatusDto,
  CaptureMode,
  DriverProbeDto,
  Locale,
  PrivilegedServiceStatus,
  RouteMode,
  ThemeMode,
  TrafficSample,
  TrayMainTargetDto,
} from "../../types";
import {
  buildTakeoverSummary,
  delayColorVar,
  formatLatency,
  formatSpeed,
  PROTO_BADGES,
  resolveActiveRecoveryFault,
} from "../../utils/nodes";

function applyTrayTheme(theme: ThemeMode) {
  const dark =
    theme === "dark" ||
    (theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  const root = document.documentElement;
  root.classList.add("tray-window");
  root.classList.toggle("dark", dark);
  root.style.removeProperty("background-color");
  root.style.colorScheme = dark ? "dark" : "light";
}

export function TrayPopup() {
  const [locale, setLocale] = useState<Locale>(detectInitialLocale);
  const [coreInstalled, setCoreInstalled] = useState(false);
  const [coreRunning, setCoreRunning] = useState(false);
  const [routeMode, setRouteMode] = useState<RouteMode>("rule");
  const [sysProxy, setSysProxy] = useState(false);
  const [mixedPort, setMixedPort] = useState(10808);
  const [enabledAppCount, setEnabledAppCount] = useState(0);
  const [mainTarget, setMainTarget] = useState<TrayMainTargetDto | null>(null);
  const [captureMode, setCaptureMode] = useState<CaptureMode>("off");
  const [serviceStatus, setServiceStatus] = useState<PrivilegedServiceStatus | null>(null);
  const [driverStatus, setDriverStatus] = useState<DriverProbeDto | null>(null);
  const [appProxyStatus, setAppProxyStatus] = useState<AppProxyStatusDto | null>(null);
  const [switchingCapture, setSwitchingCapture] = useState(false);
  const [pendingCapture, setPendingCapture] = useState<CaptureMode | null>(null);
  const [captureErr, setCaptureErr] = useState<string | null>(null);
  const [traffic, setTraffic] = useState<TrafficSample>({
    upBytesPerSec: 0,
    downBytesPerSec: 0,
    memoryBytes: 0,
    activeConnections: 0,
  });
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [windowVisible, setWindowVisible] = useState<boolean>(() =>
    typeof document === "undefined" ? true : !document.hidden,
  );
  const visibleRef = useRef<boolean>(windowVisible);
  visibleRef.current = windowVisible;
  const staleWhileHiddenRef = useRef<boolean>(false);

  const dict = useMemo(() => getDict(locale), [locale]);

  const refreshAll = useCallback(async () => {
    try {
      const data = await api.getTraySnapshot();
      setCoreInstalled(data.coreInstalled);
      setCoreRunning(data.coreRunning);
      setRouteMode(data.routeMode);
      setSysProxy(data.systemProxyEnabled);
      setMixedPort(data.mixedPort);
      setEnabledAppCount(data.enabledAppCount);
      setMainTarget(data.mainTarget ?? null);
      setCaptureMode(data.captureMode);
      setServiceStatus(data.serviceStatus ?? null);
      setDriverStatus(data.driverStatus ?? null);
      setAppProxyStatus(data.appProxyStatus ?? null);
      setTraffic(data.traffic);
      if (api.isDesktop()) {
        const nextLoc: Locale = data.locale === "en" ? "en" : "zh-CN";
        setLocale(nextLoc);
        applyTrayTheme((data.theme as ThemeMode) || "system");
      }
      staleWhileHiddenRef.current = false;
      setLoaded(true);
    } catch {
      // ignore transient startup read
    }
  }, []);

  useEffect(() => {
    const previewLoading =
      !api.isDesktop() &&
      new URLSearchParams(window.location.search).get("boot") === "loading";
    const syncThemeFromEnv = () => {
      const urlTheme = new URLSearchParams(window.location.search).get("theme");
      if (urlTheme === "light" || urlTheme === "dark") {
        applyTrayTheme(urlTheme);
        return;
      }
      try {
        const saved = window.localStorage.getItem(THEME_STORAGE_KEY) as ThemeMode | null;
        applyTrayTheme(saved ?? "system");
      } catch {
        applyTrayTheme("system");
      }
    };
    syncThemeFromEnv();
    if (!previewLoading) {
      void refreshAll();
    }

    const onStorage = (e: StorageEvent) => {
      if (e.key === THEME_STORAGE_KEY && e.newValue) {
        applyTrayTheme(e.newValue as ThemeMode);
      }
      if (e.key === LOCALE_STORAGE_KEY && (e.newValue === "en" || e.newValue === "zh-CN")) {
        setLocale(e.newValue);
      }
    };
    window.addEventListener("storage", onStorage);

    const onDocVisibility = () => {
      const next = !document.hidden;
      setWindowVisible(next);
      if (next && staleWhileHiddenRef.current) {
        void refreshAll();
      }
    };
    document.addEventListener("visibilitychange", onDocVisibility);

    let active = true;
    let unlistenSync: (() => void) | undefined;
    let unlistenOpened: (() => void) | undefined;
    let unlistenVis: (() => void) | undefined;

    void api.onStateSync(() => {
      if (visibleRef.current) {
        void refreshAll();
      } else {
        staleWhileHiddenRef.current = true;
      }
    }).then((fn) => {
      if (!active) fn();
      else unlistenSync = fn;
    });

    void api.onTrayOpened(() => {
      setWindowVisible(true);
      void refreshAll();
    }).then((fn) => {
      if (!active) fn();
      else unlistenOpened = fn;
    });

    void api.onWindowVisibility((vis) => {
      setWindowVisible(vis);
      if (vis && staleWhileHiddenRef.current) {
        void refreshAll();
      }
    }).then((fn) => {
      if (!active) fn();
      else unlistenVis = fn;
    });

    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") void api.hideTrayPopup();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      active = false;
      if (unlistenSync) unlistenSync();
      if (unlistenOpened) unlistenOpened();
      if (unlistenVis) unlistenVis();
      document.removeEventListener("visibilitychange", onDocVisibility);
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("storage", onStorage);
    };
  }, [refreshAll]);

  // Strict zero-idle-polling gate: poll lightweight traffic ONLY while the tray popover is visible.
  useEffect(() => {
    if (!windowVisible || !loaded) return;
    let alive = true;
    const loadTraffic = async () => {
      if (!alive || !visibleRef.current) return;
      try {
        const snap = await api.getLiveTraffic();
        if (!alive) return;
        setTraffic(snap.traffic);
        setCoreRunning(snap.coreRunning);
      } catch {
        // ignore
      }
    };
    const timer = window.setInterval(() => void loadTraffic(), 2000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [windowVisible, loaded]);

  const running = coreRunning;
  const delay = mainTarget?.delayMs ?? null;

  const activeFaultKind = useMemo(
    () =>
      resolveActiveRecoveryFault({
        captureMode,
        serviceStatus,
        appProxyStatus,
        driverStatus,
      }),
    [captureMode, serviceStatus, appProxyStatus, driverStatus],
  );

  const trayFaultText =
    activeFaultKind === "legacy_conflict"
      ? dict.tray.warnConflict
      : activeFaultKind === "hvci_blocked"
        ? dict.tray.warnHvci
        : activeFaultKind === "driver_missing" || activeFaultKind === "signature_failed"
          ? dict.tray.warnDriver
          : activeFaultKind === "pipe_timeout"
            ? dict.tray.warnService
            : null;

  const takeoverSummary = useMemo(
    () =>
      buildTakeoverSummary(routeMode, sysProxy, captureMode, enabledAppCount, {
        modeRule: dict.summary.rule,
        modeGlobal: dict.summary.global,
        modeDirect: dict.summary.direct,
        sysProxy: dict.summary.sysProxy,
        apps: dict.summary.apps,
        appsOne: dict.summary.appsOne,
        noApps: dict.summary.noApps,
        tun: dict.summary.tun,
        none: dict.summary.none,
      }),
    [routeMode, sysProxy, captureMode, enabledAppCount, dict],
  );

  const handleToggleProxyPower = async () => {
    if (busy || !coreInstalled) return;
    setBusy(true);
    setCaptureErr(null);
    try {
      if (running) {
        const info = await api.disconnectProxy();
        setCoreRunning(info.running);
        setCaptureMode("off");
        setSysProxy(false);
        await refreshAll();
      } else {
        const res = await api.connectProxy();
        setCoreRunning(res.coreInfo.running);
        setSysProxy(res.settings.systemProxyEnabled);
        setCaptureMode(res.captureMode);
        if (res.needsAuthFor) {
          await api.showMainWindow();
        } else {
          await refreshAll();
        }
      }
    } catch (err) {
      setCaptureErr(String(err));
      await refreshAll();
    } finally {
      setBusy(false);
    }
  };

  const handleMode = async (m: RouteMode) => {
    setRouteMode(m);
    try {
      await api.setRouteMode(m);
    } catch {
      // ignore
    }
  };

  const handleSysProxy = async () => {
    const next = !sysProxy;
    setCaptureErr(null);
    try {
      const info = await api.toggleSystemProxy(next);
      setCoreRunning(info.running);
      setSysProxy(next);
    } catch (err) {
      const msg = String(err);
      if (msg.includes("NO_NODES_CONFIGURED")) {
        setCaptureErr(dict.toast.noNodesSysProxy);
      } else if (msg.includes("CORE_NOT_INSTALLED")) {
        setCaptureErr(dict.toast.coreMissingAction);
      } else {
        setCaptureErr(msg);
      }
    }
  };

  const handleCapture = async (next: CaptureMode) => {
    setCaptureErr(null);
    if (next !== "off" && (!serviceStatus?.connected || serviceStatus.mode === "off")) {
      await api.showMainWindow();
      return;
    }
    setSwitchingCapture(true);
    setPendingCapture(next);
    try {
      const res = await api.setCaptureMode(next);
      setCaptureMode(res.captureMode);
      setCoreRunning(res.coreInfo.running);
      setServiceStatus(res.serviceStatus);
      if (res.captureMode === "tun") {
        setSysProxy(false);
      }
    } catch (err) {
      setCaptureErr(String(err));
    } finally {
      setSwitchingCapture(false);
      setPendingCapture(null);
    }
  };

  const handleCopyProxy = () => {
    const url = `http://127.0.0.1:${mixedPort}`;
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(url).catch(() => {});
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  const isDesktop = api.isDesktop();

  // Gate A A3: Root Tray Popover uses --bg-surface and inner cards use --bg-subtle.
  const card = !loaded ? (
    <div
      role="status"
      aria-live="polite"
      aria-busy="true"
      className={`flex flex-col items-center justify-center overflow-hidden bg-[var(--bg-surface)] p-6 text-center select-none ${
        isDesktop
          ? "h-screen w-screen border border-[var(--border-strong)]"
          : "h-[456px] w-[304px] rounded-[16px] border border-[var(--border-strong)] shadow-[var(--shadow-card-lg)]"
      }`}
    >
      <BrandLogo variant="color" className="h-[52px] w-[52px]" />
      <div className="mt-3 text-[14px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
        {dict.appTitle}
      </div>
      <p className="mt-1 text-[12px] text-[var(--text-secondary)]">
        {dict.bootstrap.trayLoading}
      </p>
      <div className="boot-track mt-4 w-[136px]" aria-hidden="true">
        <div className="boot-indeterminate" />
      </div>
    </div>
  ) : (
    <div
      className={`flex flex-col justify-between overflow-hidden bg-[var(--bg-surface)] p-3 select-none ${
        isDesktop
          ? "h-screen w-screen border border-[var(--border-strong)]"
          : "h-[456px] w-[304px] rounded-[16px] border border-[var(--border-strong)] shadow-[var(--shadow-card-lg)]"
      }`}
    >
      <div className="space-y-2.5">
        {/* 1. Header: Monochrome Mark + Bypax + One-line Summary + Core Toggle */}
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-primary)]">
              <BrandLogo variant="monochrome" className="h-[18px] w-[18px]" />
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[13px] font-semibold leading-tight text-[var(--text-primary)]">
                <span>{dict.appTitle}</span>
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{
                    backgroundColor: activeFaultKind
                      ? "var(--warning-dot)"
                      : running
                        ? "var(--success-dot)"
                        : "var(--text-secondary)",
                  }}
                />
              </div>
              <div
                className="truncate text-[11px] text-[var(--text-secondary)]"
                title={takeoverSummary}
              >
                {takeoverSummary}
              </div>
            </div>
          </div>

          <button
            type="button"
            disabled={busy || !coreInstalled}
            onClick={() => void handleToggleProxyPower()}
            className={`${
              running ? "ui-btn-secondary" : "ui-btn-primary"
            } h-7 shrink-0 px-2.5 text-[11.5px]`}
          >
            <Power className="h-3 w-3" strokeWidth={1.7} />
            {running ? dict.nav.disconnectProxy : dict.nav.connectProxy}
          </button>
        </div>

        {/* 2. Main Exit Card (--bg-subtle) */}
        <div className="space-y-2 rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-2.5">
          <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
            <span>{dict.tray.currentNode}</span>
            <span className="font-mono num-tabular text-[var(--text-secondary)]">
              :{mixedPort}
            </span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <div
              className="min-w-0 flex-1 text-[12.5px] font-medium text-[var(--text-primary)]"
              title={
                mainTarget
                  ? parseFlagText(mainTarget.label, mainTarget.region).cleanText
                  : dict.tray.noNode
              }
            >
              {mainTarget?.kind === "chain" ? (
                <span className="flex min-w-0 items-center gap-1.5">
                  <Waypoints
                    className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                    strokeWidth={1.6}
                  />
                  <NodeLabel
                    remark={mainTarget.label}
                    region={mainTarget.region}
                    size="sm"
                    className="min-w-0 flex-1"
                  />
                </span>
              ) : mainTarget?.kind === "group" ? (
                <span className="flex min-w-0 items-center gap-1.5">
                  <Layers
                    className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                    strokeWidth={1.6}
                  />
                  <NodeLabel
                    remark={mainTarget.label}
                    region={mainTarget.region}
                    size="sm"
                    className="min-w-0 flex-1"
                  />
                </span>
              ) : mainTarget ? (
                <NodeLabel remark={mainTarget.label} region={mainTarget.region} size="sm" />
              ) : (
                <span className="text-[var(--text-secondary)]">{dict.tray.noNode}</span>
              )}
            </div>
            {mainTarget && (
              <span className="inline-flex shrink-0 items-center gap-1.5">
                <SignalBars ms={delay} />
                <span
                  className="font-mono text-[11px] font-medium num-tabular"
                  style={{ color: delayColorVar(delay) }}
                >
                  {formatLatency(delay)}
                </span>
              </span>
            )}
          </div>

          <div className="flex items-center justify-between border-t border-[var(--border-hairline)] pt-2 font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
            <span className="inline-flex items-center gap-1">
              <ArrowDown
                className="h-3 w-3"
                style={{ color: "var(--success-text)" }}
                strokeWidth={1.6}
              />
              {formatSpeed(traffic.downBytesPerSec)}
            </span>
            <span className="inline-flex items-center gap-1">
              <ArrowUp className="h-3 w-3 text-[var(--text-secondary)]" strokeWidth={1.6} />
              {formatSpeed(traffic.upBytesPerSec)}
            </span>
            {mainTarget && (
              <span className="rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[11.5px] text-[var(--text-secondary)]">
                {mainTarget.kind === "chain"
                  ? `${mainTarget.hops ?? 0}H`
                  : mainTarget.kind === "group"
                    ? "GRP"
                    : mainTarget.protocol
                      ? PROTO_BADGES[mainTarget.protocol]
                      : ""}
              </span>
            )}
          </div>
        </div>

        {/* 3. Mode Segmented */}
        <SegmentedControl
          value={routeMode}
          options={[
            { value: "rule" as RouteMode, label: dict.tray.modeRule },
            { value: "global" as RouteMode, label: dict.tray.modeGlobal },
            { value: "direct" as RouteMode, label: dict.tray.modeDirect },
          ]}
          onChange={(m) => void handleMode(m)}
          ariaLabel={dict.nav.routing}
          fullWidth
        />

        {/* 4. Takeover Block: System Proxy + Capture 3-Way Segmented */}
        <div className="space-y-2 rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-2.5">
          <div className="flex items-center justify-between text-[12px]">
            <span className="font-medium text-[var(--text-primary)]">
              {dict.tray.sysProxy}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={sysProxy}
              aria-label={dict.tray.sysProxy}
              onClick={() => void handleSysProxy()}
              className="ui-switch"
            >
              <span className="ui-switch-knob" />
            </button>
          </div>

          <div className="space-y-1 border-t border-[var(--border-hairline)] pt-2">
            <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
              <span>{dict.capture.label}</span>
              {captureErr && (
                <span
                  className="max-w-[170px] truncate"
                  style={{ color: "var(--danger-text)" }}
                  title={captureErr}
                >
                  {captureErr}
                </span>
              )}
            </div>
            <SegmentedControl
              value={captureMode}
              options={[
                { value: "off" as CaptureMode, label: dict.capture.off },
                {
                  value: "apps" as CaptureMode,
                  label: dict.capture.apps,
                  dotColor:
                    activeFaultKind || (captureMode === "apps" && enabledAppCount === 0)
                      ? "var(--warning-dot)"
                      : undefined,
                },
                { value: "tun" as CaptureMode, label: dict.capture.tun },
              ]}
              onChange={(m) => void handleCapture(m)}
              ariaLabel={dict.capture.label}
              surface="chrome"
              fullWidth
              switching={switchingCapture}
              switchingTarget={pendingCapture}
            />
          </div>
        </div>

        {/* 5. Fault Warning Banner (B7) OR Active Apps Quick-Link Row */}
        {trayFaultText ? (
          <button
            type="button"
            onClick={() => void api.showMainWindow()}
            title={trayFaultText}
            className="flex w-full items-center justify-between gap-1.5 rounded-[10px] border px-2.5 py-1.5 text-left text-[11.5px] font-medium transition-opacity hover:opacity-90 cursor-pointer"
            style={{
              borderColor: "var(--warning-border)",
              backgroundColor: "var(--warning-bg)",
              color: "var(--warning-text)",
            }}
          >
            <span className="flex min-w-0 items-center gap-1.5">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.7} />
              <span className="truncate">{trayFaultText}</span>
            </span>
            <ChevronRight className="h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
          </button>
        ) : captureMode === "apps" ? (
          <button
            type="button"
            onClick={() => void api.showMainWindow()}
            className="flex w-full items-center justify-between rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-1.5 text-[12px] text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
          >
            <span className="inline-flex items-center gap-2">
              <AppWindow className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
              <span>
                {enabledAppCount === 1
                  ? dict.tray.appsActiveLinkOne
                  : enabledAppCount > 0
                    ? dict.tray.appsActiveLink.replace("{count}", String(enabledAppCount))
                    : dict.tray.appsNoneLink}
              </span>
            </span>
            <ChevronRight className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
          </button>
        ) : null}
      </div>

      {/* 6. Footer Action Menu */}
      <div className="space-y-0.5 border-t border-[var(--border-hairline)] pt-2 text-[12px]">
        <button
          type="button"
          onClick={() => void api.showMainWindow()}
          className="flex w-full items-center justify-between rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
        >
          <span className="inline-flex items-center gap-2">
            <ExternalLink className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
            {dict.tray.openMain}
          </span>
        </button>

        <button
          type="button"
          onClick={handleCopyProxy}
          className="flex w-full items-center justify-between rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
        >
          <span className="inline-flex items-center gap-2">
            {copied ? (
              <Check
                className="h-3.5 w-3.5"
                style={{ color: "var(--success-text)" }}
                strokeWidth={1.6}
              />
            ) : (
              <Copy className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
            )}
            {copied ? dict.tray.copied : dict.tray.copyProxy}
          </span>
          <span className="font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
            :{mixedPort}
          </span>
        </button>

        <button
          type="button"
          onClick={async () => {
            await api.restoreNetguardNow().catch(() => {});
            await refreshAll();
          }}
          className="flex w-full items-center gap-2 rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)] cursor-pointer"
        >
          <ShieldCheck className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.5} />
          {dict.tray.restoreNetguard}
        </button>

        <button
          type="button"
          onClick={() => void api.quitApp()}
          className="flex w-full items-center gap-2 rounded-[8px] px-2.5 py-1.5 text-[var(--text-primary)] transition-colors hover:bg-[var(--danger-bg-hover)] hover:text-[var(--danger-text-on-bg)] cursor-pointer"
        >
          <Power className="h-3.5 w-3.5" strokeWidth={1.5} />
          {dict.tray.quit}
        </button>
      </div>
    </div>
  );

  if (isDesktop) return card;

  return (
    <div className="flex h-screen w-screen items-center justify-center bg-[var(--bg-chrome)] p-4">
      {card}
    </div>
  );
}
