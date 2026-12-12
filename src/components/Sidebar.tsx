import { useEffect, useState } from "react";
import {
  Activity,
  AppWindow,
  Code2,
  GitBranch,
  Globe,
  Layers,
  Network,
  Server,
  Settings,
  Waypoints,
  Zap,
} from "lucide-react";
import type { Dict } from "../i18n";
import type {
  CoreInfo,
  LiveGroupStatus,
  NavTab,
  NodeIR,
  OutboundGroup,
  ProxyChain,
  RuntimeKind,
} from "../types";
import { useActiveConnectionCount } from "../utils/liveTrafficStore";
import { delayColorVar, formatLatency, PROTO_BADGES } from "../utils/nodes";
import { NodeLabel } from "./RegionFlag";
import { SignalBars } from "./SignalBars";

interface SidebarProps {
  dict: Dict;
  runtimeKind?: RuntimeKind | string;
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  nodeCount: number;
  chainCount: number;
  exportedPortCount?: number;
  transparentActive?: boolean;
  enabledAppCount: number;
  hasRecoveryFault: boolean;
  activeRuleCount: number;
  dnsFakeIp: boolean;
  hasAppUpdate: boolean;
  mainNode: NodeIR | null;
  mainChain: ProxyChain | null;
  mainGroup?: OutboundGroup | null;
  mainGroupState?: LiveGroupStatus | null;
  mainGroupActiveLabel?: string | null;
  mainNodeTesting: boolean;
  onRetestMainNode: () => void;
  onSpeedTestMain?: () => void;
  onCheckExitIp?: (target: string, label?: string) => void;
  mixedPort: number;
  coreInfo: CoreInfo;
  onCopyProxyAddress: () => void;
}

type SidebarMode = "full" | "compact" | "rail";

function computeSidebarMode(): SidebarMode {
  if (typeof window === "undefined") return "full";
  if (window.innerWidth >= 1200) return "full";
  if (window.innerWidth >= 1000) return "compact";
  return "rail";
}

function LiveConnectionCountBadge() {
  const count = useActiveConnectionCount();
  return (
    <span className="font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
      {count}
    </span>
  );
}

interface NavItemDef {
  id: NavTab;
  label: string;
  icon: typeof Server;
  badge?: string;
  liveConnectionBadge?: boolean;
  dotColor?: string;
}

export function Sidebar({
  dict,
  runtimeKind = "desktop",
  activeTab,
  onSelectTab,
  nodeCount,
  chainCount,
  exportedPortCount = 0,
  transparentActive = false,
  enabledAppCount,
  hasRecoveryFault,
  activeRuleCount,
  dnsFakeIp,
  hasAppUpdate,
  mainNode,
  mainChain,
  mainGroup = null,
  mainGroupState = null,
  mainGroupActiveLabel = null,
  mainNodeTesting,
  onRetestMainNode,
  onSpeedTestMain,
  onCheckExitIp,
  mixedPort,
  coreInfo,
  onCopyProxyAddress,
}: SidebarProps) {
  const [mode, setMode] = useState<SidebarMode>(computeSidebarMode);
  const isRouter = runtimeKind === "router";

  useEffect(() => {
    const onResize = () => setMode(computeSidebarMode());
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const primaryGroup: NavItemDef[] = isRouter
    ? [
        {
          id: "gateway",
          label: dict.nav.gateway,
          icon: Network,
          badge: String(exportedPortCount),
          dotColor: transparentActive ? "var(--success-dot)" : undefined,
        },
        { id: "nodes", label: dict.nav.nodes, icon: Server, badge: String(nodeCount) },
        { id: "chains", label: dict.nav.chains, icon: Waypoints, badge: String(chainCount) },
        {
          id: "routing",
          label: dict.nav.routing,
          icon: GitBranch,
          badge: String(activeRuleCount),
        },
        {
          id: "dns",
          label: dict.nav.dns,
          icon: Globe,
          badge: dnsFakeIp ? "FakeIP" : undefined,
        },
      ]
    : [
        { id: "nodes", label: dict.nav.nodes, icon: Server, badge: String(nodeCount) },
        { id: "chains", label: dict.nav.chains, icon: Waypoints, badge: String(chainCount) },
        {
          id: "apps",
          label: dict.nav.apps,
          icon: AppWindow,
          badge: String(enabledAppCount),
          dotColor: hasRecoveryFault ? "var(--warning-dot)" : undefined,
        },
        {
          id: "routing",
          label: dict.nav.routing,
          icon: GitBranch,
          badge: String(activeRuleCount),
        },
        {
          id: "dns",
          label: dict.nav.dns,
          icon: Globe,
          badge: dnsFakeIp ? "FakeIP" : undefined,
        },
      ];

  const navGroups: NavItemDef[][] = [
    primaryGroup,
    [
      {
        id: "monitor",
        label: dict.nav.monitor,
        icon: Activity,
        liveConnectionBadge: true,
      },
    ],
    [
      {
        id: "core",
        label: dict.nav.core,
        icon: Code2,
        dotColor: coreInfo.installed
          ? coreInfo.running
            ? "var(--success-dot)"
            : "var(--warning-dot)"
          : "var(--text-secondary)",
      },
      {
        id: "settings",
        label: dict.nav.settings,
        icon: Settings,
        dotColor: !isRouter && hasAppUpdate ? "var(--accent-focus)" : undefined,
      },
    ],
  ];

  const hasActiveExit = Boolean(mainGroup || mainChain || mainNode);
  const activeExitName = mainGroup
    ? mainGroup.name
    : mainChain
      ? mainChain.name
      : mainNode
        ? mainNode.remark
        : "";
  const delay = mainGroup
    ? mainGroupState?.delayMs ?? null
    : mainChain
      ? mainChain.realDelayMs ?? null
      : mainNode
        ? mainNode.realDelayMs ?? null
        : null;
  const beaconColorVar = mainNodeTesting
    ? "var(--accent-focus)"
    : delay != null
      ? delayColorVar(delay)
      : coreInfo.running
        ? "var(--danger-dot)"
        : "var(--text-tertiary)";
  const retestTitle = mainNodeTesting
    ? dict.nav.retestingMainDelay
    : dict.nav.retestMainDelay;
  const isRail = mode === "rail";
  const widthClass =
    mode === "full" ? "w-[212px]" : mode === "compact" ? "w-[188px]" : "w-[64px]";

  return (
    <aside
      className={`flex ${widthClass} shrink-0 flex-col justify-between gap-3 bg-[var(--bg-sidebar)] px-2.5 py-2.5 select-none`}
    >
      <nav aria-label="Main navigation" className="space-y-3">
        {navGroups.map((group, gi) => (
          <div
            key={gi}
            className={
              gi > 0
                ? "space-y-1 border-t border-[var(--border-hairline)] pt-3"
                : "space-y-1"
            }
          >
            {group.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  title={isRail ? `${item.label}${item.badge ? ` (${item.badge})` : ""}` : undefined}
                  aria-label={item.label}
                  aria-current={active ? "page" : undefined}
                  onClick={() => onSelectTab(item.id)}
                  className={`relative flex w-full items-center rounded-[10px] text-[12.5px] transition-colors cursor-pointer ${
                    isRail ? "justify-center px-0 py-2.5" : "justify-between px-3 py-2"
                  } ${
                    active
                      ? "border border-[var(--border-hairline)] bg-[var(--bg-surface)] font-medium text-[var(--text-primary)] shadow-[var(--shadow-card)]"
                      : "border border-transparent font-normal text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-2.5">
                    <Icon
                      className="h-4 w-4 shrink-0"
                      style={{
                        color: active ? "var(--text-primary)" : "var(--text-secondary)",
                      }}
                      strokeWidth={1.5}
                    />
                    {!isRail && <span className="truncate">{item.label}</span>}
                  </span>

                  {!isRail &&
                    (item.badge !== undefined ||
                      item.liveConnectionBadge ||
                      item.dotColor !== undefined) && (
                      <span className="flex shrink-0 items-center gap-1.5">
                        {item.dotColor && (
                          <span
                            aria-hidden="true"
                            className="h-1.5 w-1.5 rounded-full"
                            style={{ backgroundColor: item.dotColor }}
                          />
                        )}
                        {item.liveConnectionBadge ? (
                          <LiveConnectionCountBadge />
                        ) : (
                          item.badge !== undefined && (
                            <span className="font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
                              {item.badge}
                            </span>
                          )
                        )}
                      </span>
                    )}

                  {isRail && item.dotColor && (
                    <span
                      aria-hidden="true"
                      className="absolute top-1.5 right-2 h-1.5 w-1.5 rounded-full"
                      style={{ backgroundColor: item.dotColor }}
                    />
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      {/* Compact Main Exit Card (takeover/power/NetGuard live in TitleBar) */}
      {isRail ? (
        <div className="flex flex-col items-center gap-2 border-t border-[var(--border-hairline)] pt-2.5">
          {hasActiveExit ? (
            <button
              type="button"
              disabled={mainNodeTesting}
              onClick={onRetestMainNode}
              title={
                delay != null
                  ? `${activeExitName} (${formatLatency(delay)}) - ${retestTitle}`
                  : `${activeExitName} - ${retestTitle}`
              }
              aria-label={retestTitle}
              className="flex h-7 w-7 items-center justify-center rounded-full transition-colors hover:bg-[var(--bg-hover)] cursor-pointer disabled:cursor-wait"
            >
              <span
                aria-hidden="true"
                className={`signal-beacon ${mainNodeTesting ? "signal-beacon-probing" : ""}`}
                style={{ ["--beacon-color" as string]: beaconColorVar }}
              >
                <span className="signal-beacon-ring" />
                <span className="signal-beacon-core" />
              </span>
            </button>
          ) : (
            <span
              title={dict.nav.noNodeSelected}
              className="h-2.5 w-2.5 rounded-full"
              style={{
                backgroundColor: hasRecoveryFault
                  ? "var(--warning-dot)"
                  : coreInfo.running
                    ? "var(--success-dot)"
                    : "var(--text-secondary)",
              }}
            />
          )}
          {hasActiveExit && onSpeedTestMain && (
            <button
              type="button"
              onClick={onSpeedTestMain}
              title={dict.nav.speedTestMainBtn}
              aria-label={dict.nav.speedTestMainBtn}
              className="ui-btn-ghost h-7 w-7 p-0 text-[var(--text-secondary)] hover:text-[var(--accent-focus)]"
            >
              <Zap className="h-3.5 w-3.5" strokeWidth={1.6} />
            </button>
          )}
          {isRouter && onCheckExitIp && (
            <button
              type="button"
              onClick={() => onCheckExitIp("active", activeExitName || undefined)}
              title={dict.exitIp.btnCheckMain}
              aria-label={dict.exitIp.btnCheckMain}
              className="ui-btn-ghost h-7 w-7 p-0 text-[var(--text-secondary)] hover:text-[var(--accent-focus)]"
            >
              <Globe className="h-3.5 w-3.5" strokeWidth={1.6} />
            </button>
          )}
        </div>
      ) : (
        <div className="ui-card space-y-2 p-3">
          <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
            <span className="inline-flex items-center gap-1.5 font-medium">
              <span
                className="h-1.5 w-1.5 rounded-full"
                style={{
                  backgroundColor: mainGroupState?.failedOver
                    ? "var(--warning-dot)"
                    : "var(--accent-focus)",
                }}
              />
              {dict.nav.mainNodeLabel}
            </span>
            <div className="flex items-center gap-1">
              {hasActiveExit && onSpeedTestMain && (
                <button
                  type="button"
                  onClick={onSpeedTestMain}
                  title={dict.nav.speedTestMainBtn}
                  aria-label={dict.nav.speedTestMainBtn}
                  className="ui-btn-ghost h-5 w-5 p-0 text-[var(--text-secondary)] hover:text-[var(--accent-focus)]"
                >
                  <Zap className="h-3 w-3" strokeWidth={1.6} />
                </button>
              )}
              {isRouter && onCheckExitIp && (
                <button
                  type="button"
                  onClick={() => onCheckExitIp("active", activeExitName || undefined)}
                  title={dict.exitIp.btnCheckMain}
                  aria-label={dict.exitIp.btnCheckMain}
                  className="ui-btn-ghost h-5 w-5 p-0 text-[var(--text-secondary)] hover:text-[var(--accent-focus)]"
                >
                  <Globe className="h-3 w-3" strokeWidth={1.6} />
                </button>
              )}
              <button
                type="button"
                onClick={onCopyProxyAddress}
                title={dict.nav.copyLocalPort}
                className="rounded-[5px] px-1 py-0.5 font-mono num-tabular text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                :{mixedPort}
              </button>
            </div>
          </div>

          <div
            className="flex min-w-0 text-[12.5px] font-semibold text-[var(--text-primary)]"
            title={hasActiveExit ? activeExitName : dict.nav.noNodeSelected}
          >
            {mainGroup ? (
              <span className="flex min-w-0 items-center gap-1.5">
                <Layers
                  className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                  strokeWidth={1.6}
                />
                <span className="truncate">{mainGroup.name}</span>
              </span>
            ) : mainChain ? (
              <span className="flex min-w-0 items-center gap-1.5">
                <Waypoints
                  className="h-3.5 w-3.5 shrink-0 text-[var(--accent-focus)]"
                  strokeWidth={1.6}
                />
                <span className="truncate">{mainChain.name}</span>
              </span>
            ) : mainNode ? (
              <NodeLabel
                remark={mainNode.remark}
                region={mainNode.region}
                size="sm"
                className="w-full"
              />
            ) : (
              <span className="truncate text-[var(--text-secondary)]">
                {dict.nav.noNodeSelected}
              </span>
            )}
          </div>

          {mainGroup && mainGroupActiveLabel && (
            <div
              className="truncate text-[11px] text-[var(--text-secondary)]"
              title={mainGroupActiveLabel}
            >
              {mainGroupActiveLabel}
            </div>
          )}

          {hasActiveExit && (
            <div className="flex items-center justify-between text-[11px]">
              <span className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[var(--text-secondary)]">
                {mainGroup
                  ? `${mainGroup.kind === "fallback" ? "FB" : "GRP"} ${mainGroup.members.length}`
                  : mainChain
                    ? `${mainChain.hops.length}H`
                    : mainNode
                      ? PROTO_BADGES[mainNode.protocol]
                      : ""}
              </span>
              <button
                type="button"
                disabled={mainNodeTesting}
                onClick={onRetestMainNode}
                title={retestTitle}
                aria-label={retestTitle}
                className="-mr-1.5 inline-flex items-center gap-1.5 rounded-[7px] px-1.5 py-0.5 transition-colors hover:bg-[var(--bg-hover)] active:scale-[0.97] cursor-pointer disabled:cursor-wait"
              >
                <span
                  aria-hidden="true"
                  className={`signal-beacon ${mainNodeTesting ? "signal-beacon-probing" : ""}`}
                  style={{ ["--beacon-color" as string]: beaconColorVar }}
                >
                  <span className="signal-beacon-ring" />
                  <span className="signal-beacon-core" />
                </span>
                <SignalBars ms={delay} />
                <span
                  className="font-mono font-medium num-tabular"
                  style={{
                    color: mainNodeTesting
                      ? "var(--text-secondary)"
                      : delayColorVar(delay),
                  }}
                >
                  {mainNodeTesting ? "..." : formatLatency(delay)}
                </span>
              </button>
            </div>
          )}
        </div>
      )}
    </aside>
  );
}
