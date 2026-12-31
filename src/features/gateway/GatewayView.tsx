import { useMemo, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpToLine,
  Check,
  Cloud,
  Copy,
  Globe,
  GripVertical,
  Layers,
  Link2,
  Lock,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { CustomSelect, type SelectGroup } from "../../components/CustomSelect";
import { RegionFlag, parseFlagText } from "../../components/RegionFlag";
import { SegmentedControl } from "../../components/SegmentedControl";
import type { Dict } from "../../i18n";
import type {
  AppSettings,
  CoreInfo,
  GatewayStatusDto,
  InboundPort,
  LiveGroupStatus,
  Locale,
  NodeIR,
  OutboundGroup,
  OutboundGroupKind,
  ProxyChain,
} from "../../types";
import {
  formatBytes,
  formatLatency,
  PROTO_BADGES,
  delayColorVar,
} from "../../utils/nodes";
import { reorderList, usePointerReorder } from "../../utils/usePointerReorder";

interface GatewayViewProps {
  dict: Dict;
  locale: Locale;
  coreInfo: CoreInfo;
  settings: AppSettings;
  gatewayStatus: GatewayStatusDto | null;
  nodes: NodeIR[];
  chains: ProxyChain[];
  groups: OutboundGroup[];
  extraPorts: InboundPort[];
  syncingGeo: boolean;
  onSyncGeo: () => Promise<void>;
  onUpdateSettings: (next: AppSettings) => void;
  onSavePort: (port: InboundPort) => Promise<void>;
  onDeletePort: (id: string) => Promise<void>;
  onSaveGroup: (group: OutboundGroup) => Promise<void>;
  onDeleteGroup: (id: string) => Promise<void>;
  onSelectGroupMember: (groupId: string, member: string) => Promise<void>;
  onSelectMainNode: (id: string) => Promise<void>;
  onCopySubscriptionUrl: (format: string) => Promise<void>;
  onCopyText: (text: string) => void;
  onCheckExitIp?: (target: string, label?: string) => void;
}

interface MachineRow {
  machineId: string;
  region: string;
  directPort: InboundPort | null;
  cdnPort: InboundPort | null;
  directGroup: OutboundGroup | null;
  cdnGroup: OutboundGroup | null;
}

function formatCompactCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function defaultRouterSettings(settings: AppSettings) {
  return (
    settings.router ?? {
      enabled: true,
      transparentMode: "redirect_tproxy",
      redirectPort: 5331,
      tproxyPort: 5332,
      dnsInPort: 5333,
      ipv6Enabled: true,
      proxyRouterSelf: true,
      listenInterfaces: ["br-lan", "wt0"],
      routingMark: 100,
      tproxyMark: 101,
      routeTable: 100,
      wanDirectCidrs: [],
      directDomainSuffixes: [],
      adblockEnabled: true,
      persistConnectionHistory: false,
      exportHost: "",
      portAuthEnabled: true,
      portAuthUsername: null,
      portAuthPassword: null,
      webPort: 8880,
    }
  );
}

function buildPortProxyUri(port: InboundPort, settings: AppSettings): string {
  const router = defaultRouterSettings(settings);
  const host = router.exportHost || "router.local";
  const proto = port.protocol === "http" ? "http" : "socks5";
  const user =
    port.username?.trim() ||
    (router.portAuthEnabled ? router.portAuthUsername?.trim() ?? "" : "");
  const pass =
    port.password?.trim() ||
    (router.portAuthEnabled ? router.portAuthPassword?.trim() ?? "" : "");
  const auth =
    user && pass ? `${encodeURIComponent(user)}:${encodeURIComponent(pass)}@` : "";
  const label = encodeURIComponent(port.note || `Port ${port.port}`);
  return `${proto}://${auth}${host}:${port.port}#${label}`;
}

export function GatewayView({
  dict,
  locale,
  coreInfo,
  settings,
  gatewayStatus,
  nodes,
  chains,
  groups,
  extraPorts,
  syncingGeo,
  onSyncGeo,
  onUpdateSettings,
  onSavePort,
  onDeletePort,
  onSaveGroup,
  onDeleteGroup,
  onSelectGroupMember,
  onSelectMainNode,
  onCopySubscriptionUrl,
  onCopyText,
  onCheckExitIp,
}: GatewayViewProps) {
  const [subFormat, setSubFormat] = useState<"base64" | "uri" | "singbox">("base64");
  const [subCopied, setSubCopied] = useState(false);
  const [copiedPortId, setCopiedPortId] = useState<string | null>(null);

  // Port modal state
  const [portModalOpen, setPortModalOpen] = useState(false);
  const [editingPortId, setEditingPortId] = useState<string | null>(null);
  const [portNumDraft, setPortNumDraft] = useState("10810");
  const [portListenDraft, setPortListenDraft] = useState("0.0.0.0");
  const [portProtoDraft, setPortProtoDraft] = useState("mixed");
  const [portNoteDraft, setPortNoteDraft] = useState("");
  const [portTargetDraft, setPortTargetDraft] = useState("direct");
  const [portMachineDraft, setPortMachineDraft] = useState("");
  const [portLaneDraft, setPortLaneDraft] = useState<"direct" | "cdn" | "standalone">(
    "direct",
  );
  const [portBypassModeDraft, setPortBypassModeDraft] = useState(true);
  const [portExportDraft, setPortExportDraft] = useState(true);
  const [portUserDraft, setPortUserDraft] = useState("");
  const [portPassDraft, setPortPassDraft] = useState("");

  // Group modal state
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [groupNameDraft, setGroupNameDraft] = useState("");
  const [groupKindDraft, setGroupKindDraft] = useState<OutboundGroupKind>("auto_selector");
  const [groupMachineDraft, setGroupMachineDraft] = useState("");
  const [groupLaneDraft, setGroupLaneDraft] = useState<"direct" | "cdn" | "standalone">(
    "direct",
  );
  const [groupRegionDraft, setGroupRegionDraft] = useState("");
  const [groupMembersDraft, setGroupMembersDraft] = useState<string[]>([]);
  const [groupMemberQuery, setGroupMemberQuery] = useState("");
  const [gwReorderAnnouncement, setGwReorderAnnouncement] = useState("");

  const gwMemberReorder = usePointerReorder({
    count: groupMembersDraft.length,
    disabled: !groupModalOpen || groupMembersDraft.length <= 1,
    onReorder: (from, to) => setGroupMembersDraft((prev) => reorderList(prev, from, to)),
    onAnnouncement: setGwReorderAnnouncement,
    getItemLabel: (idx) => {
      const mid = groupMembersDraft[idx];
      return (mid && nodes.find((n) => n.id === mid)?.remark) || `#${idx + 1}`;
    },
  });

  const router = defaultRouterSettings(settings);
  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const groupById = useMemo(() => new Map(groups.map((g) => [g.id, g])), [groups]);
  const liveByGroupId = useMemo(() => {
    const map = new Map<string, LiveGroupStatus>();
    for (const s of gatewayStatus?.groupStates ?? []) {
      map.set(s.groupId, s);
    }
    return map;
  }, [gatewayStatus?.groupStates]);

  const { machineRows, standalonePorts } = useMemo(() => {
    const rowsMap = new Map<string, MachineRow>();
    const standalone: InboundPort[] = [];

    const ensureRow = (machineId: string): MachineRow => {
      const key = machineId.trim();
      let row = rowsMap.get(key);
      if (!row) {
        row = {
          machineId: key,
          region: "",
          directPort: null,
          cdnPort: null,
          directGroup: null,
          cdnGroup: null,
        };
        rowsMap.set(key, row);
      }
      return row;
    };

    for (const g of groups) {
      if (!g.machineId) continue;
      const row = ensureRow(g.machineId);
      if (!row.region && g.region) row.region = g.region;
      if (g.lane === "cdn") row.cdnGroup = g;
      else if (g.lane === "direct") row.directGroup = g;
    }

    const sortedPorts = extraPorts.slice().sort((a, b) => a.port - b.port);
    for (const p of sortedPorts) {
      const mId = p.machineId?.trim();
      if (!mId || p.lane === "standalone") {
        standalone.push(p);
        continue;
      }
      const row = ensureRow(mId);
      const linkedGroup = p.target.startsWith("group:")
        ? groupById.get(p.target.slice("group:".length)) ?? null
        : null;
      if (!row.region && linkedGroup?.region) {
        row.region = linkedGroup.region;
      }
      if (!row.region && linkedGroup && linkedGroup.members.length > 0) {
        const firstNode = nodeById.get(linkedGroup.members[0]);
        if (firstNode?.region && firstNode.region !== "OTHER") {
          row.region = firstNode.region;
        }
      }
      if (p.lane === "cdn") {
        row.cdnPort = p;
        if (linkedGroup) row.cdnGroup = linkedGroup;
      } else {
        row.directPort = p;
        if (linkedGroup) row.directGroup = linkedGroup;
      }
    }

    const rows = Array.from(rowsMap.values()).sort((a, b) => {
      const pa = a.directPort?.port ?? a.cdnPort?.port ?? 99999;
      const pb = b.directPort?.port ?? b.cdnPort?.port ?? 99999;
      return pa - pb || a.machineId.localeCompare(b.machineId);
    });
    return { machineRows: rows, standalonePorts: standalone };
  }, [extraPorts, groups, groupById, nodeById]);

  const exportedPortCount = useMemo(
    () =>
      extraPorts.filter((p) => p.enabled && p.exportToClients !== false && p.port > 0).length,
    [extraPorts],
  );

  const portTargetGroups = useMemo((): SelectGroup[] => {
    const out: SelectGroup[] = [
      {
        label: dict.routing.optActionsGroup,
        options: [
          { value: "direct", label: dict.routing.optDirect },
          { value: "main", label: dict.routing.optMain },
        ],
      },
    ];
    if (groups.length > 0) {
      out.push({
        label: dict.routing.optGroupsGroup,
        options: groups.map((g) => ({
          value: `group:${g.id}`,
          label: g.name,
          meta: `${g.members.length}`,
          icon: g.region ? <RegionFlag code={g.region} size="xs" /> : undefined,
        })),
      });
    }
    if (chains.length > 0) {
      out.push({
        label: dict.routing.optChainsGroup,
        options: chains.map((c) => {
          const parsed = parseFlagText(c.name);
          return {
            value: `chain:${c.id}`,
            label: parsed.cleanText,
            meta: `${c.hops.length}H`,
            icon: parsed.isoCode ? <RegionFlag code={parsed.isoCode} size="xs" /> : undefined,
          };
        }),
      });
    }
    if (nodes.length > 0) {
      out.push({
        label: dict.routing.optNodesGroup,
        options: nodes.map((n) => {
          const parsed = parseFlagText(n.remark, n.region);
          return {
            value: n.id,
            label: parsed.cleanText,
            meta: PROTO_BADGES[n.protocol],
            icon: parsed.isoCode ? <RegionFlag code={parsed.isoCode} size="xs" /> : undefined,
          };
        }),
      });
    }
    return out;
  }, [dict, groups, chains, nodes]);

  const mainExitGroups = useMemo((): SelectGroup[] => {
    const out: SelectGroup[] = [];
    if (groups.length > 0) {
      out.push({
        label: dict.routing.optGroupsGroup,
        options: groups.map((g) => ({
          value: `group:${g.id}`,
          label: g.name,
          meta: `${g.members.length}`,
          icon: g.region ? <RegionFlag code={g.region} size="xs" /> : undefined,
        })),
      });
    }
    if (chains.length > 0) {
      out.push({
        label: dict.routing.optChainsGroup,
        options: chains.map((c) => {
          const parsed = parseFlagText(c.name);
          return {
            value: `chain:${c.id}`,
            label: parsed.cleanText,
            meta: `${c.hops.length}H`,
            icon: parsed.isoCode ? <RegionFlag code={parsed.isoCode} size="xs" /> : undefined,
          };
        }),
      });
    }
    out.push({
      label: dict.routing.optActionsGroup,
      options: [{ value: "direct", label: dict.routing.optDirect }],
    });
    if (nodes.length > 0) {
      out.push({
        label: dict.routing.optNodesGroup,
        options: nodes.map((n) => {
          const parsed = parseFlagText(n.remark, n.region);
          return {
            value: n.id,
            label: parsed.cleanText,
            meta: PROTO_BADGES[n.protocol],
            icon: parsed.isoCode ? <RegionFlag code={parsed.isoCode} size="xs" /> : undefined,
          };
        }),
      });
    }
    return out;
  }, [dict, groups, chains, nodes]);

  const commitRouterPatch = (patch: Partial<NonNullable<AppSettings["router"]>>) => {
    onUpdateSettings({
      ...settings,
      router: { ...router, ...patch },
    });
  };

  const handleCopySub = async () => {
    await onCopySubscriptionUrl(subFormat);
    setSubCopied(true);
    window.setTimeout(() => setSubCopied(false), 1800);
  };

  const handleCopySinglePort = (port: InboundPort) => {
    onCopyText(buildPortProxyUri(port, settings));
    setCopiedPortId(port.id);
    window.setTimeout(() => {
      setCopiedPortId((cur) => (cur === port.id ? null : cur));
    }, 1500);
  };

  const openNewPortModal = (
    prefill?: { machineId?: string; lane?: "direct" | "cdn" | "standalone"; suggestedPort?: number },
  ) => {
    const used = new Set(extraPorts.map((p) => p.port));
    const basePort =
      prefill?.suggestedPort ??
      (prefill?.lane === "cdn" ? 10820 : prefill?.lane === "standalone" ? 10809 : 10810);
    let candidate = basePort;
    while (used.has(candidate) && candidate < 65000) candidate += 1;

    setEditingPortId(null);
    setPortNumDraft(String(candidate));
    setPortListenDraft("0.0.0.0");
    setPortProtoDraft("mixed");
    setPortNoteDraft(
      prefill?.machineId
        ? `${prefill.machineId} ${prefill.lane === "cdn" ? "CDN" : "Direct"}`
        : "",
    );
    setPortTargetDraft(groups[0] ? `group:${groups[0].id}` : "direct");
    setPortMachineDraft(prefill?.machineId ?? "");
    setPortLaneDraft(prefill?.lane ?? "direct");
    setPortBypassModeDraft(true);
    setPortExportDraft(true);
    setPortUserDraft("");
    setPortPassDraft("");
    setPortModalOpen(true);
  };

  const openEditPortModal = (port: InboundPort) => {
    setEditingPortId(port.id);
    setPortNumDraft(String(port.port));
    setPortListenDraft(port.listenAddr || "0.0.0.0");
    setPortProtoDraft(port.protocol || "mixed");
    setPortNoteDraft(locale === "en" ? port.noteEn || port.note : port.note);
    setPortTargetDraft(port.target);
    setPortMachineDraft(port.machineId ?? "");
    setPortLaneDraft(
      port.lane === "cdn"
        ? "cdn"
        : port.lane === "direct"
          ? "direct"
          : "standalone",
    );
    setPortBypassModeDraft(port.bypassRouteMode !== false);
    setPortExportDraft(port.exportToClients !== false);
    setPortUserDraft(port.username ?? "");
    setPortPassDraft(port.password ?? "");
    setPortModalOpen(true);
  };

  const handleSavePortModal = async () => {
    const portNum = Number.parseInt(portNumDraft, 10);
    if (!Number.isFinite(portNum) || portNum < 1024 || portNum > 65535) return;
    const cleanNote = portNoteDraft.trim() || `Port ${portNum}`;
    const existing = editingPortId ? extraPorts.find((p) => p.id === editingPortId) : null;
    const machineId = portMachineDraft.trim() || null;
    await onSavePort({
      id: existing ? existing.id : `p-${portNum}-${Date.now().toString(36).slice(-4)}`,
      port: portNum,
      note: cleanNote,
      noteEn: cleanNote,
      target: portTargetDraft,
      enabled: existing ? existing.enabled : true,
      allowLan: true,
      listenAddr: portListenDraft.trim() || "0.0.0.0",
      protocol: portProtoDraft || "mixed",
      username: portUserDraft.trim() || null,
      password: portPassDraft.trim() || null,
      bypassRouteMode: portBypassModeDraft,
      exportToClients: portExportDraft,
      machineId,
      lane: machineId ? portLaneDraft : "standalone",
      managedBy: existing?.managedBy ?? null,
    });
    setPortModalOpen(false);
  };

  const openNewGroupModal = (prefill?: { machineId?: string; lane?: "direct" | "cdn" }) => {
    setEditingGroupId(null);
    setGroupNameDraft(
      prefill?.machineId
        ? `${prefill.machineId} ${prefill.lane === "cdn" ? "CDN" : "Direct"}`
        : "",
    );
    setGroupKindDraft(prefill?.lane === "cdn" ? "selector" : "auto_selector");
    setGroupMachineDraft(prefill?.machineId ?? "");
    setGroupLaneDraft(prefill?.lane ?? "direct");
    setGroupRegionDraft("");
    setGroupMembersDraft([]);
    setGroupMemberQuery("");
    setGroupModalOpen(true);
  };

  const openEditGroupModal = (g: OutboundGroup) => {
    setEditingGroupId(g.id);
    setGroupNameDraft(g.name);
    setGroupKindDraft(g.kind);
    setGroupMachineDraft(g.machineId ?? "");
    setGroupLaneDraft(
      g.lane === "cdn" ? "cdn" : g.lane === "direct" ? "direct" : "standalone",
    );
    setGroupRegionDraft(g.region ?? "");
    setGroupMembersDraft([...g.members]);
    setGroupMemberQuery("");
    setGroupModalOpen(true);
  };

  const handleSaveGroupModal = async () => {
    const cleanName = groupNameDraft.trim();
    if (!cleanName || groupMembersDraft.length === 0) return;
    const existing = editingGroupId ? groups.find((g) => g.id === editingGroupId) : null;
    const slug = cleanName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 24);
    await onSaveGroup({
      id: existing ? existing.id : `g-${slug || "grp"}-${Date.now().toString(36).slice(-4)}`,
      name: cleanName,
      kind: groupKindDraft,
      members: groupMembersDraft,
      defaultMember: existing?.defaultMember ?? null,
      machineId: groupMachineDraft.trim() || null,
      lane: groupMachineDraft.trim() ? groupLaneDraft : null,
      region: groupRegionDraft.trim().toUpperCase() || null,
      urltestUrl: existing?.urltestUrl ?? null,
      interval: existing?.interval ?? "3m",
      tolerance: existing?.tolerance ?? 50,
      managedBy: existing?.managedBy ?? null,
    });
    setGroupModalOpen(false);
  };

  const filteredModalNodes = useMemo(() => {
    const q = groupMemberQuery.trim().toLowerCase();
    if (!q) return nodes;
    return nodes.filter(
      (n) =>
        n.remark.toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q) ||
        n.protocol.toLowerCase().includes(q) ||
        n.region.toLowerCase().includes(q),
    );
  }, [nodes, groupMemberQuery]);

  const stats = gatewayStatus?.bypassStats;
  const transparentActive =
    router.transparentMode === "redirect_tproxy" && (gatewayStatus?.firewallManaged ?? true);

  const renderLaneCell = (
    row: MachineRow,
    lane: "direct" | "cdn",
    port: InboundPort | null,
    group: OutboundGroup | null,
  ) => {
    if (!port) {
      return (
        <div className="flex items-center justify-between gap-2 rounded-[9px] border border-dashed border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-2">
          <span className="inline-flex items-center gap-1.5 text-[11.5px] text-[var(--text-tertiary)]">
            {lane === "cdn" ? (
              <>
                <Cloud className="h-3.5 w-3.5" strokeWidth={1.5} />
                {dict.gateway.directOnlyBadge}
              </>
            ) : (
              <>
                <Server className="h-3.5 w-3.5" strokeWidth={1.5} />
                --
              </>
            )}
          </span>
          <button
            type="button"
            onClick={() =>
              openNewPortModal({
                machineId: row.machineId,
                lane,
                suggestedPort:
                  lane === "cdn" && row.directPort
                    ? row.directPort.port + 10
                    : undefined,
              })
            }
            className="ui-btn-ghost h-6 px-2 text-[11px] text-[var(--text-secondary)]"
          >
            <Plus className="h-3 w-3" strokeWidth={1.6} />
            {lane === "cdn" ? dict.gateway.addCdnLane : dict.gateway.addDirect}
          </button>
        </div>
      );
    }

    const live = group ? liveByGroupId.get(group.id) ?? null : null;
    const autoTag = group ? `auto-grp-${group.id}` : "";
    const winnerNode = live?.autoWinner
      ? nodeById.get(live.autoWinner) ?? null
      : live?.activeMember
        ? nodeById.get(live.activeMember) ?? null
        : null;
    const delayMs = live?.delayMs ?? winnerNode?.realDelayMs ?? null;
    const isCopied = copiedPortId === port.id;

    return (
      <div
        className={`flex flex-col gap-1.5 rounded-[9px] border px-3 py-2 transition-colors ${
          port.enabled
            ? "border-[var(--border-hairline)] bg-[var(--bg-surface)]"
            : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] opacity-65"
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <span className="rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11.5px] font-semibold num-tabular text-[var(--text-primary)]">
              :{port.port}
            </span>
            {delayMs != null && delayMs > 0 && (
              <span
                className="font-mono text-[11px] num-tabular"
                style={{ color: delayColorVar(delayMs) }}
              >
                {formatLatency(delayMs)}
              </span>
            )}
            {winnerNode && (
              <span className="truncate rounded bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]">
                {PROTO_BADGES[winnerNode.protocol]}
              </span>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-1">
            {onCheckExitIp && (
              <button
                type="button"
                disabled={!coreInfo.running || !port.enabled}
                onClick={() => onCheckExitIp(`port:${port.port}`, `:${port.port} ${port.note}`)}
                title={dict.exitIp.btnCheck}
                aria-label={`${dict.exitIp.btnCheck} :${port.port}`}
                className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)] hover:text-[var(--accent-focus)] disabled:opacity-40"
              >
                <Globe className="h-3 w-3" strokeWidth={1.6} />
              </button>
            )}
            <button
              type="button"
              onClick={() => handleCopySinglePort(port)}
              title={dict.gateway.copyPortUri}
              aria-label={dict.gateway.copyPortUri}
              className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)]"
            >
              {isCopied ? (
                <Check className="h-3 w-3" style={{ color: "var(--success-text)" }} strokeWidth={1.7} />
              ) : (
                <Copy className="h-3 w-3" strokeWidth={1.5} />
              )}
            </button>
            <button
              type="button"
              onClick={() => openEditPortModal(port)}
              title={dict.gateway.editPort}
              aria-label={dict.gateway.editPort}
              className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)]"
            >
              <Pencil className="h-3 w-3" strokeWidth={1.5} />
            </button>
            <button
              type="button"
              role="switch"
              aria-checked={port.enabled}
              aria-label={`${port.note} :${port.port}`}
              onClick={() => void onSavePort({ ...port, enabled: !port.enabled })}
              className="ui-switch scale-90"
            >
              <span className="ui-switch-knob" />
            </button>
          </div>
        </div>

        {group && group.members.length > 0 && (
          <div className="flex items-center justify-between gap-2">
            {group.kind === "auto_selector" || group.kind === "selector" ? (
              <select
                aria-label={group.name}
                value={live?.activeMember || (group.kind === "auto_selector" ? autoTag : group.members[0])}
                onChange={(e) => void onSelectGroupMember(group.id, e.target.value)}
                disabled={!coreInfo.running}
                className="ui-input h-6 min-w-0 flex-1 truncate px-2 text-[11px]"
              >
                {group.kind === "auto_selector" && (
                  <option value={autoTag}>
                    {dict.gateway.laneAutoLabel}
                    {winnerNode ? ` (${PROTO_BADGES[winnerNode.protocol]})` : ""}
                  </option>
                )}
                {group.members.map((mid) => {
                  const mNode = nodeById.get(mid);
                  const label = mNode
                    ? `${PROTO_BADGES[mNode.protocol]} ${mNode.remark}`
                    : mid;
                  return (
                    <option key={mid} value={mid}>
                      {label}
                    </option>
                  );
                })}
              </select>
            ) : (
              <span className="truncate text-[11px] text-[var(--text-secondary)]">
                {group.name}
              </span>
            )}
          </div>
        )}
      </div>
    );
  };

  return (
    <section className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Unified Single-Row 40px Page Header */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] px-4 py-2.5 lg:px-5">
        <div className="flex min-w-0 items-center gap-2.5">
          <h1 className="text-[18px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
            {dict.gateway.title}
          </h1>
          <span
            className="inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium"
            style={
              coreInfo.running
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
            <span
              className="h-1.5 w-1.5 rounded-full"
              style={{
                backgroundColor: coreInfo.running
                  ? "var(--success-dot)"
                  : "var(--text-tertiary)",
              }}
            />
            {coreInfo.running
              ? gatewayStatus?.firewallManaged === false
                ? dict.gateway.statusShadow
                : dict.gateway.statusRunning
              : dict.gateway.statusStopped}
          </span>
        </div>

        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-1.5">
          {onCheckExitIp && (
            <button
              type="button"
              onClick={() => onCheckExitIp("active")}
              className="ui-btn-secondary h-8 text-[12px]"
              title={dict.exitIp.btnCheckMain}
            >
              <Globe className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
              {dict.exitIp.btnCheck}
            </button>
          )}
          <button
            type="button"
            disabled={syncingGeo}
            onClick={() => void onSyncGeo()}
            className="ui-btn-secondary h-8 text-[12px]"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 text-[var(--text-secondary)] ${syncingGeo ? "animate-spin" : ""}`}
              strokeWidth={1.6}
            />
            {syncingGeo ? dict.gateway.syncingGeo : dict.gateway.syncGeo}
          </button>
          <button
            type="button"
            onClick={() => openNewGroupModal()}
            className="ui-btn-secondary h-8 text-[12px]"
          >
            <Layers className="h-3.5 w-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
            {dict.gateway.newGroup}
          </button>
          <button
            type="button"
            onClick={() => openNewPortModal()}
            className="ui-btn-primary h-8 text-[12px]"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={1.7} />
            {dict.gateway.newPort}
          </button>
        </div>
      </div>

      {/* Main Scrollable Content */}
      <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden">
        <div className="@container w-full space-y-4 px-4 py-4 lg:px-5">
          {/* Section 1: Transparent Gateway & Subscription Hero */}
          <div className="grid grid-cols-1 gap-4 @3xl:grid-cols-12">
            {/* Transparent Gateway Status Card */}
            <div className="ui-card flex flex-col justify-between gap-3 p-4 @3xl:col-span-7">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2 text-[13.5px] font-semibold text-[var(--text-primary)]">
                    <Network className="h-4 w-4 text-[var(--accent-focus)]" strokeWidth={1.6} />
                    {dict.gateway.transparentTitle}
                  </div>
                  <p className="text-[11.5px] text-[var(--text-secondary)]">
                    {dict.gateway.transparentDesc}
                  </p>
                </div>

                <SegmentedControl
                  value={router.transparentMode === "redirect_tproxy" ? "redirect_tproxy" : "off"}
                  options={[
                    { value: "redirect_tproxy", label: dict.gateway.modeRedirectTproxy },
                    { value: "off", label: dict.gateway.modeOff },
                  ]}
                  onChange={(mode) => commitRouterPatch({ transparentMode: mode })}
                  ariaLabel={dict.gateway.transparentTitle}
                />
              </div>

              <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
                <button
                  type="button"
                  onClick={() => commitRouterPatch({ ipv6Enabled: !router.ipv6Enabled })}
                  className={`inline-flex h-6 items-center gap-1.5 rounded-full border px-2.5 font-medium transition-colors cursor-pointer ${
                    router.ipv6Enabled
                      ? "border-[var(--border-strong)] bg-[var(--bg-selected)] text-[var(--text-primary)]"
                      : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                  }`}
                >
                  <Globe className="h-3 w-3" strokeWidth={1.6} />
                  {dict.gateway.badgeIpv6}
                </button>

                <button
                  type="button"
                  onClick={() => commitRouterPatch({ adblockEnabled: !router.adblockEnabled })}
                  className={`inline-flex h-6 items-center gap-1.5 rounded-full border px-2.5 font-medium transition-colors cursor-pointer ${
                    router.adblockEnabled
                      ? "border-[var(--border-strong)] bg-[var(--bg-selected)] text-[var(--text-primary)]"
                      : "border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]"
                  }`}
                >
                  <Shield className="h-3 w-3" strokeWidth={1.6} />
                  {dict.gateway.badgeAdblock}
                </button>

                <span
                  className="inline-flex h-6 items-center gap-1.5 rounded-full border px-2.5 font-medium"
                  style={
                    transparentActive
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
                  <span
                    className="h-1.5 w-1.5 rounded-full"
                    style={{
                      backgroundColor: transparentActive
                        ? "var(--success-dot)"
                        : "var(--text-tertiary)",
                    }}
                  />
                  {transparentActive
                    ? dict.gateway.badgeFirewallOn
                    : dict.gateway.badgeFirewallOff}
                </span>

                <span className="ml-auto font-mono text-[11px] text-[var(--text-secondary)]">
                  {dict.gateway.interfacesLabel}{" "}
                  <span className="text-[var(--text-primary)]">
                    {router.listenInterfaces.join(", ")}
                  </span>
                </span>
              </div>

              {/* Transparent Proxy Default Main Exit Selector */}
              <div className="flex flex-col gap-2 rounded-[9px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-2 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex shrink-0 items-center gap-1.5 text-[12px] font-medium text-[var(--text-secondary)]">
                  <Server className="h-3.5 w-3.5 text-[var(--text-tertiary)]" strokeWidth={1.6} />
                  <span>{dict.gateway.mainExitLabel}</span>
                </div>
                <div className="w-full min-w-0 sm:max-w-[290px]">
                  <CustomSelect
                    value={settings.mainNodeId ?? "direct"}
                    onChange={(val) => void onSelectMainNode(val)}
                    groups={mainExitGroups}
                    placeholder={dict.gateway.mainExitPlaceholder}
                    size="sm"
                  />
                </div>
              </div>

              {/* Kernel Bypass Stats Strip */}
              <div className="grid grid-cols-2 gap-2 border-t border-[var(--border-hairline)] pt-3 sm:grid-cols-4">
                <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-2">
                  <div className="text-[10.5px] text-[var(--text-secondary)]">
                    {dict.gateway.statCnV4}
                  </div>
                  <div className="mt-0.5 font-mono text-[13px] font-semibold num-tabular text-[var(--text-primary)]">
                    {formatBytes(stats?.chinaV4Bytes ?? 0)}
                  </div>
                  <div className="font-mono text-[10px] num-tabular text-[var(--text-tertiary)]">
                    {dict.gateway.cidrsCount.replace("{count}", String(stats?.chinaV4Cidrs ?? 0))}
                  </div>
                </div>

                <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-2">
                  <div className="text-[10.5px] text-[var(--text-secondary)]">
                    {dict.gateway.statCnV6}
                  </div>
                  <div className="mt-0.5 font-mono text-[13px] font-semibold num-tabular text-[var(--text-primary)]">
                    {formatBytes(stats?.chinaV6Bytes ?? 0)}
                  </div>
                  <div className="font-mono text-[10px] num-tabular text-[var(--text-tertiary)]">
                    {dict.gateway.cidrsCount.replace("{count}", String(stats?.chinaV6Cidrs ?? 0))}
                  </div>
                </div>

                <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-2">
                  <div className="text-[10.5px] text-[var(--text-secondary)]">
                    {dict.gateway.statProxied}
                  </div>
                  <div className="mt-0.5 font-mono text-[13px] font-semibold num-tabular text-[var(--text-primary)]">
                    {formatBytes((stats?.proxiedTcpBytes ?? 0) + (stats?.proxiedUdpBytes ?? 0))}
                  </div>
                  <div className="font-mono text-[10px] num-tabular text-[var(--text-tertiary)]">
                    {dict.gateway.packetsCount.replace(
                      "{count}",
                      formatCompactCount(
                        (stats?.proxiedTcpPackets ?? 0) + (stats?.proxiedUdpPackets ?? 0),
                      ),
                    )}
                  </div>
                </div>

                <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-2">
                  <div className="text-[10.5px] text-[var(--text-secondary)]">
                    {dict.gateway.statWanDrops}
                  </div>
                  <div className="mt-0.5 font-mono text-[13px] font-semibold num-tabular text-[var(--text-primary)]">
                    {formatCompactCount(stats?.wanDroppedPackets ?? 0)}
                  </div>
                  <div className="inline-flex items-center gap-1 font-mono text-[10px] text-[var(--text-tertiary)]">
                    <ShieldAlert className="h-2.5 w-2.5" strokeWidth={1.6} />
                    WAN
                  </div>
                </div>
              </div>
            </div>

            {/* Client Subscription Sync Card */}
            <div className="ui-card flex flex-col justify-between gap-3 p-4 @3xl:col-span-5">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2 text-[13.5px] font-semibold text-[var(--text-primary)]">
                    <Link2 className="h-4 w-4 shrink-0 text-[var(--accent-focus)]" strokeWidth={1.6} />
                    <span className="truncate">{dict.gateway.subCardTitle}</span>
                  </div>
                  <span
                    className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-[10.5px] font-medium"
                    style={
                      router.portAuthEnabled
                        ? {
                            borderColor: "var(--success-border)",
                            backgroundColor: "var(--success-bg)",
                            color: "var(--success-text)",
                          }
                        : {
                            borderColor: "var(--warning-border)",
                            backgroundColor: "var(--warning-bg)",
                            color: "var(--warning-text)",
                          }
                    }
                  >
                    <Lock className="h-2.5 w-2.5 shrink-0" strokeWidth={1.6} />
                    {router.portAuthEnabled ? dict.gateway.authOn : dict.gateway.authOff}
                  </span>
                </div>
                <p className="text-[11.5px] text-[var(--text-secondary)]">
                  {dict.gateway.subCardDesc.replace("{count}", String(exportedPortCount))}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1.5">
                  <div className="text-[10.5px] text-[var(--text-secondary)]">
                    {dict.gateway.subEndpointLabel}
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[12px] font-semibold num-tabular text-[var(--text-primary)]">
                    {router.exportHost}:{router.webPort}
                  </div>
                </div>
                <div className="rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1.5">
                  <div className="text-[10.5px] text-[var(--text-secondary)]">
                    {dict.gateway.exportedBadge}
                  </div>
                  <div className="mt-0.5 font-mono text-[12px] font-semibold num-tabular text-[var(--text-primary)]">
                    {exportedPortCount} / {extraPorts.length}
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                <SegmentedControl
                  value={subFormat}
                  options={[
                    { value: "base64" as const, label: dict.gateway.subFormatBase64 },
                    { value: "uri" as const, label: dict.gateway.subFormatUri },
                    { value: "singbox" as const, label: dict.gateway.subFormatSingbox },
                  ]}
                  onChange={setSubFormat}
                  fullWidth
                  ariaLabel={dict.gateway.subCardTitle}
                />

                <div className="flex flex-wrap items-center gap-2 sm:flex-nowrap">
                  <div className="min-w-0 flex-1 truncate rounded-[8px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1.5 font-mono text-[11px] text-[var(--text-secondary)]">
                    http://{router.exportHost}:{router.webPort}/api/v1/export/subscription?format={subFormat}
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleCopySub()}
                    className="ui-btn-primary h-8 shrink-0 px-3 text-[12px]"
                  >
                    {subCopied ? (
                      <>
                        <Check className="h-3.5 w-3.5" strokeWidth={1.8} />
                        {dict.gateway.copied}
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" strokeWidth={1.6} />
                        {dict.gateway.copySubUrl}
                      </>
                    )}
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Section 2: Machine x Lane Port Matrix */}
          <div className="ui-card overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2.5">
              <div className="min-w-0">
                <div className="text-[12.5px] font-semibold text-[var(--text-primary)]">
                  {dict.gateway.matrixTitle}
                </div>
                <div className="text-[11px] text-[var(--text-secondary)]">
                  {dict.gateway.matrixSubtitle}
                </div>
              </div>
              <span className="font-mono text-[11px] num-tabular text-[var(--text-secondary)]">
                {machineRows.length} VPS / {extraPorts.filter((p) => p.enabled).length} ports
              </span>
            </div>

            {machineRows.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-2 px-6 py-10 text-center">
                <Network className="h-6 w-6 text-[var(--text-tertiary)]" strokeWidth={1.5} />
                <div className="text-[13px] font-medium text-[var(--text-primary)]">
                  {dict.gateway.emptyMatrixTitle}
                </div>
                <p className="max-w-md text-[11.5px] text-[var(--text-secondary)]">
                  {dict.gateway.emptyMatrixDesc}
                </p>
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-hairline)]">
                {/* Desktop Column Header */}
                <div className="hidden grid-cols-12 gap-3 bg-[var(--bg-subtle)]/50 px-4 py-2 text-center text-[11px] font-medium text-[var(--text-secondary)] @2xl:grid">
                  <div className="col-span-3 text-center">{dict.gateway.colMachine}</div>
                  <div className="col-span-5 text-center">{dict.gateway.colDirectLane}</div>
                  <div className="col-span-4 text-center">{dict.gateway.colCdnLane}</div>
                </div>

                {machineRows.map((row) => (
                  <div
                    key={row.machineId}
                    className="grid grid-cols-1 items-center gap-2.5 px-4 py-3 transition-colors hover:bg-[var(--bg-hover)]/40 @2xl:grid-cols-12 @2xl:gap-3"
                  >
                    <div className="flex min-w-0 items-center gap-2.5 @2xl:col-span-3">
                      {row.region ? (
                        <RegionFlag code={row.region} size="sm" />
                      ) : (
                        <Server
                          className="h-4 w-4 shrink-0 text-[var(--text-secondary)]"
                          strokeWidth={1.5}
                        />
                      )}
                      <div className="min-w-0">
                        <div className="truncate font-mono text-[12.5px] font-semibold text-[var(--text-primary)]">
                          {row.machineId}
                        </div>
                        <div className="truncate text-[11px] text-[var(--text-secondary)]">
                          {row.directGroup?.name || row.cdnGroup?.name || row.region || "VPS"}
                        </div>
                      </div>
                    </div>

                    <div className="@2xl:col-span-5">
                      {renderLaneCell(row, "direct", row.directPort, row.directGroup)}
                    </div>

                    <div className="@2xl:col-span-4">
                      {renderLaneCell(row, "cdn", row.cdnPort, row.cdnGroup)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Section 3: Standalone Ports & Outbound Groups */}
          <div className="grid grid-cols-1 items-start gap-4 @3xl:grid-cols-2">
            {/* Standalone & Special Ports */}
            <div className="ui-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2">
                <span className="text-[12px] font-semibold text-[var(--text-primary)]">
                  {dict.gateway.standaloneTitle}
                </span>
                <button
                  type="button"
                  onClick={() => openNewPortModal({ lane: "standalone" })}
                  className="ui-btn-ghost h-6 px-2 text-[11px]"
                >
                  <Plus className="h-3 w-3" strokeWidth={1.6} />
                  {dict.gateway.newPort}
                </button>
              </div>

              {standalonePorts.length === 0 ? (
                <div className="px-4 py-6 text-center text-[12px] text-[var(--text-secondary)]">
                  {dict.gateway.standaloneEmpty}
                </div>
              ) : (
                <div className="divide-y divide-[var(--border-hairline)]">
                  {standalonePorts.map((port) => {
                    const isCopied = copiedPortId === port.id;
                    return (
                      <div
                        key={port.id}
                        className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5"
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <span className="rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[11.5px] font-semibold num-tabular text-[var(--text-primary)]">
                            :{port.port}
                          </span>
                          <div className="min-w-0">
                            <div className="truncate text-[12.5px] font-medium text-[var(--text-primary)]">
                              {locale === "en" ? port.noteEn || port.note : port.note}
                            </div>
                            <div className="flex flex-wrap items-center gap-1.5 text-[10.5px] text-[var(--text-secondary)]">
                              <span className="font-mono">{port.target}</span>
                              <span>{"\u00b7"}</span>
                              <span>
                                {port.bypassRouteMode !== false
                                  ? dict.gateway.isolatedBadge
                                  : dict.gateway.followModeBadge}
                              </span>
                              {port.exportToClients !== false && (
                                <>
                                  <span>{"\u00b7"}</span>
                                  <span>{dict.gateway.exportedBadge}</span>
                                </>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-1">
                          <button
                            type="button"
                            onClick={() => handleCopySinglePort(port)}
                            title={dict.gateway.copyPortUri}
                            className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)]"
                          >
                            {isCopied ? (
                              <Check className="h-3 w-3" style={{ color: "var(--success-text)" }} strokeWidth={1.7} />
                            ) : (
                              <Copy className="h-3 w-3" strokeWidth={1.5} />
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => openEditPortModal(port)}
                            title={dict.gateway.editPort}
                            className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)]"
                          >
                            <Pencil className="h-3 w-3" strokeWidth={1.5} />
                          </button>
                          <button
                            type="button"
                            onClick={() => void onDeletePort(port.id)}
                            title={dict.gateway.deletePort}
                            className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)] hover:text-[var(--danger-text)]"
                          >
                            <Trash2 className="h-3 w-3" strokeWidth={1.5} />
                          </button>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={port.enabled}
                            aria-label={`${port.note} :${port.port}`}
                            onClick={() => void onSavePort({ ...port, enabled: !port.enabled })}
                            className="ui-switch scale-90"
                          >
                            <span className="ui-switch-knob" />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Outbound Groups */}
            <div className="ui-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2">
                <span className="text-[12px] font-semibold text-[var(--text-primary)]">
                  {dict.gateway.groupsTitle} ({groups.length})
                </span>
                <button
                  type="button"
                  onClick={() => openNewGroupModal()}
                  className="ui-btn-ghost h-6 px-2 text-[11px]"
                >
                  <Plus className="h-3 w-3" strokeWidth={1.6} />
                  {dict.gateway.newGroup}
                </button>
              </div>

              {groups.length === 0 ? (
                <div className="px-4 py-6 text-center text-[12px] text-[var(--text-secondary)]">
                  {dict.gateway.groupsEmpty}
                </div>
              ) : (
                <div className="divide-y divide-[var(--border-hairline)]">
                  {groups.map((g) => {
                    const kindLabel =
                      g.kind === "auto_selector"
                        ? dict.gateway.groupKindAutoSelector
                        : g.kind === "urltest"
                          ? dict.gateway.groupKindUrltest
                          : g.kind === "fallback"
                            ? dict.gateway.groupKindFallback
                            : dict.gateway.groupKindSelector;
                    const live = liveByGroupId.get(g.id) ?? null;
                    const activeTag = live
                      ? live.activeMember?.startsWith("auto-") && live.autoWinner
                        ? live.autoWinner
                        : live.activeMember ?? null
                      : null;
                    const activeNode = activeTag ? nodeById.get(activeTag) ?? null : null;
                    const bestDelay = g.members.reduce<number | null>((best, mid) => {
                      const d = live?.memberDelays?.[mid] ?? nodeById.get(mid)?.realDelayMs ?? null;
                      if (d == null || d <= 0) return best;
                      return best === null ? d : Math.min(best, d);
                    }, null);
                    const displayDelay =
                      live?.delayMs != null && live.delayMs > 0 ? live.delayMs : bestDelay;
                    return (
                      <div
                        key={g.id}
                        className="flex items-center justify-between gap-2 px-4 py-2.5"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          {g.region && <RegionFlag code={g.region} size="xs" />}
                          <div className="min-w-0">
                            <div className="truncate text-[12.5px] font-medium text-[var(--text-primary)]">
                              {g.name}
                            </div>
                            <div className="flex flex-wrap items-center gap-1.5 text-[10.5px] text-[var(--text-secondary)]">
                              <span>{kindLabel}</span>
                              <span>{"\u00b7"}</span>
                              <span className="font-mono num-tabular">
                                {dict.gateway.groupMembersCount.replace(
                                  "{count}",
                                  String(g.members.length),
                                )}
                              </span>
                              {activeNode && (
                                <>
                                  <span>{"\u00b7"}</span>
                                  <span
                                    className="break-words text-[var(--text-primary)]"
                                    title={activeNode.remark}
                                  >
                                    {activeNode.remark}
                                  </span>
                                </>
                              )}
                              {displayDelay != null && (
                                <span
                                  className="font-mono font-medium num-tabular"
                                  style={{ color: delayColorVar(displayDelay) }}
                                >
                                  {formatLatency(displayDelay)}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-1">
                          <button
                            type="button"
                            onClick={() => openEditGroupModal(g)}
                            className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)]"
                          >
                            <Pencil className="h-3 w-3" strokeWidth={1.5} />
                          </button>
                          <button
                            type="button"
                            onClick={() => void onDeleteGroup(g.id)}
                            className="ui-btn-ghost h-6 w-6 p-0 text-[var(--text-secondary)] hover:text-[var(--danger-text)]"
                          >
                            <Trash2 className="h-3 w-3" strokeWidth={1.5} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Port Editor Modal */}
      {portModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ backgroundColor: "var(--backdrop-scrim)" }}
          onClick={() => setPortModalOpen(false)}
        >
          <div
            className="ui-modal flex max-h-[90vh] w-full max-w-[480px] flex-col overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-3">
              <h2 className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                {editingPortId ? dict.gateway.modalPortEditTitle : dict.gateway.modalPortAddTitle}
              </h2>
              <button
                type="button"
                onClick={() => setPortModalOpen(false)}
                className="ui-btn-ghost h-7 w-7 p-0 text-[var(--text-secondary)]"
              >
                <X className="h-4 w-4" strokeWidth={1.6} />
              </button>
            </div>

            <div className="space-y-3 overflow-y-auto p-4 text-[12px]">
              <div className="grid grid-cols-3 gap-2.5">
                <div className="space-y-1">
                  <label className="block font-medium text-[var(--text-primary)]">
                    {dict.gateway.fieldPort}
                  </label>
                  <input
                    type="text"
                    inputMode="numeric"
                    value={portNumDraft}
                    onChange={(e) =>
                      setPortNumDraft(e.target.value.replace(/[^0-9]/g, "").slice(0, 5))
                    }
                    className="ui-input h-8 w-full px-2.5 font-mono num-tabular"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-[var(--text-primary)]">
                    {dict.gateway.fieldListenAddr}
                  </label>
                  <input
                    type="text"
                    value={portListenDraft}
                    onChange={(e) => setPortListenDraft(e.target.value)}
                    className="ui-input h-8 w-full px-2.5 font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-[var(--text-primary)]">
                    {dict.gateway.fieldProtocol}
                  </label>
                  <select
                    value={portProtoDraft}
                    onChange={(e) => setPortProtoDraft(e.target.value)}
                    className="ui-input h-8 w-full px-2"
                  >
                    <option value="mixed">mixed</option>
                    <option value="socks">socks</option>
                    <option value="http">http</option>
                  </select>
                </div>
              </div>

              <div className="space-y-1">
                <label className="block font-medium text-[var(--text-primary)]">
                  {dict.gateway.fieldNote}
                </label>
                <input
                  type="text"
                  value={portNoteDraft}
                  onChange={(e) => setPortNoteDraft(e.target.value)}
                  placeholder={dict.gateway.fieldNotePh}
                  className="ui-input h-8 w-full px-2.5"
                />
              </div>

              <div className="space-y-1">
                <label className="block font-medium text-[var(--text-primary)]">
                  {dict.gateway.fieldTarget}
                </label>
                <CustomSelect
                  value={portTargetDraft}
                  groups={portTargetGroups}
                  onChange={setPortTargetDraft}
                  searchPlaceholder={dict.routing.selectSearchPh}
                  emptyLabel={dict.routing.selectEmpty}
                />
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <div className="space-y-1">
                  <label className="block font-medium text-[var(--text-primary)]">
                    {dict.gateway.fieldMachineId}
                  </label>
                  <input
                    type="text"
                    value={portMachineDraft}
                    onChange={(e) => setPortMachineDraft(e.target.value)}
                    placeholder={dict.gateway.fieldMachineIdPh}
                    className="ui-input h-8 w-full px-2.5 font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-[var(--text-primary)]">
                    {dict.gateway.fieldLane}
                  </label>
                  <select
                    value={portLaneDraft}
                    onChange={(e) =>
                      setPortLaneDraft(e.target.value as "direct" | "cdn" | "standalone")
                    }
                    className="ui-input h-8 w-full px-2"
                  >
                    <option value="direct">{dict.gateway.laneDirect}</option>
                    <option value="cdn">{dict.gateway.laneCdn}</option>
                    <option value="standalone">{dict.gateway.laneStandalone}</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <div className="space-y-1">
                  <label className="block font-medium text-[var(--text-primary)]">
                    {dict.gateway.fieldPortUser}
                  </label>
                  <input
                    type="text"
                    value={portUserDraft}
                    onChange={(e) => setPortUserDraft(e.target.value)}
                    placeholder={dict.gateway.fieldPortAuthPlaceholder}
                    className="ui-input h-8 w-full px-2.5 font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-[var(--text-primary)]">
                    {dict.gateway.fieldPortPass}
                  </label>
                  <input
                    type="password"
                    value={portPassDraft}
                    onChange={(e) => setPortPassDraft(e.target.value)}
                    placeholder={dict.gateway.fieldPortAuthPlaceholder}
                    className="ui-input h-8 w-full px-2.5 font-mono"
                  />
                </div>
              </div>

              <div className="space-y-2 rounded-[9px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">
                      {dict.gateway.fieldBypassRouteMode}
                    </div>
                    <div className="text-[11px] text-[var(--text-secondary)]">
                      {dict.gateway.fieldBypassRouteModeDesc}
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={portBypassModeDraft}
                    onClick={() => setPortBypassModeDraft((v) => !v)}
                    className="ui-switch"
                  >
                    <span className="ui-switch-knob" />
                  </button>
                </div>

                <div className="flex items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-2">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">
                      {dict.gateway.fieldExportToClients}
                    </div>
                    <div className="text-[11px] text-[var(--text-secondary)]">
                      {dict.gateway.fieldExportToClientsDesc}
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={portExportDraft}
                    onClick={() => setPortExportDraft((v) => !v)}
                    className="ui-switch"
                  >
                    <span className="ui-switch-knob" />
                  </button>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2.5">
              {editingPortId && (
                <button
                  type="button"
                  onClick={() => {
                    void onDeletePort(editingPortId);
                    setPortModalOpen(false);
                  }}
                  className="ui-btn-ghost mr-auto h-8 text-[12px]"
                  style={{ color: "var(--danger-text)" }}
                >
                  <Trash2 className="h-3.5 w-3.5" strokeWidth={1.6} />
                  {dict.gateway.deletePort}
                </button>
              )}
              <button
                type="button"
                onClick={() => setPortModalOpen(false)}
                className="ui-btn-secondary h-8 text-[12px]"
              >
                {dict.gateway.cancel}
              </button>
              <button
                type="button"
                onClick={() => void handleSavePortModal()}
                className="ui-btn-primary h-8 text-[12px]"
              >
                {dict.gateway.save}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Outbound Group Editor Modal */}
      {groupModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ backgroundColor: "var(--backdrop-scrim)" }}
          onClick={() => setGroupModalOpen(false)}
        >
          <div
            className="ui-modal flex h-[min(84dvh,720px)] w-full max-w-[980px] flex-col overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="visually-hidden" role="status" aria-live="polite" aria-atomic="true">
              {gwReorderAnnouncement}
            </div>
            <div className="flex shrink-0 items-center justify-between border-b border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-3">
              <h2 className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                {editingGroupId
                  ? dict.gateway.modalGroupEditTitle
                  : dict.gateway.modalGroupAddTitle}
              </h2>
              <button
                type="button"
                onClick={() => setGroupModalOpen(false)}
                className="ui-btn-ghost h-7 w-7 p-0 text-[var(--text-secondary)]"
              >
                <X className="h-4 w-4" strokeWidth={1.6} />
              </button>
            </div>

            <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto md:overflow-hidden p-4 text-[12px]">
              <div className="shrink-0 space-y-2.5">
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <div className="space-y-1">
                    <label className="block font-medium text-[var(--text-primary)]">
                      {dict.gateway.fieldGroupName}
                    </label>
                    <input
                      type="text"
                      value={groupNameDraft}
                      onChange={(e) => setGroupNameDraft(e.target.value)}
                      placeholder={dict.gateway.fieldGroupNamePh}
                      className="ui-input h-8 w-full px-2.5"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block font-medium text-[var(--text-primary)]">
                      {dict.gateway.fieldGroupKind}
                    </label>
                    <select
                      value={groupKindDraft}
                      onChange={(e) => setGroupKindDraft(e.target.value as OutboundGroupKind)}
                      className="ui-input h-8 w-full px-2"
                    >
                      <option value="auto_selector">{dict.gateway.groupKindAutoSelector}</option>
                      <option value="fallback">{dict.gateway.groupKindFallback}</option>
                      <option value="selector">{dict.gateway.groupKindSelector}</option>
                      <option value="urltest">{dict.gateway.groupKindUrltest}</option>
                    </select>
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2.5">
                  <div className="space-y-1">
                    <label className="block font-medium text-[var(--text-primary)]">
                      {dict.gateway.fieldMachineId}
                    </label>
                    <input
                      type="text"
                      value={groupMachineDraft}
                      onChange={(e) => setGroupMachineDraft(e.target.value)}
                      placeholder={dict.gateway.fieldMachineIdPh}
                      className="ui-input h-8 w-full px-2.5 font-mono"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block font-medium text-[var(--text-primary)]">
                      {dict.gateway.fieldLane}
                    </label>
                    <select
                      value={groupLaneDraft}
                      onChange={(e) =>
                        setGroupLaneDraft(e.target.value as "direct" | "cdn" | "standalone")
                      }
                      className="ui-input h-8 w-full px-2"
                    >
                      <option value="direct">{dict.gateway.laneDirect}</option>
                      <option value="cdn">{dict.gateway.laneCdn}</option>
                      <option value="standalone">{dict.gateway.laneStandalone}</option>
                    </select>
                  </div>
                  <div className="space-y-1">
                    <label className="block font-medium text-[var(--text-primary)]">
                      {dict.gateway.fieldRegion}
                    </label>
                    <input
                      type="text"
                      value={groupRegionDraft}
                      onChange={(e) => setGroupRegionDraft(e.target.value.toUpperCase().slice(0, 4))}
                      placeholder={dict.gateway.fieldRegionPh}
                      className="ui-input h-8 w-full px-2.5 font-mono uppercase"
                    />
                  </div>
                </div>
              </div>

              <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 md:grid-cols-[1.12fr_0.88fr]">
                {/* Left: Ordered Selected Members with Drag-and-Drop */}
                <div className="flex min-h-[200px] flex-col gap-1.5 md:min-h-0">
                  <div className="flex shrink-0 items-center justify-between gap-2">
                    <span className="font-medium text-[var(--text-primary)] num-tabular">
                      {dict.routing.groupSelectedMembers.replace(
                        "{count}",
                        String(groupMembersDraft.length),
                      )}
                    </span>
                    {groupMembersDraft.length > 0 && (
                      <button
                        type="button"
                        onClick={() => setGroupMembersDraft([])}
                        className="text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                      >
                        {dict.nodes.assignClearAll}
                      </button>
                    )}
                  </div>
                  {groupMembersDraft.length === 0 ? (
                    <div className="flex min-h-0 flex-1 items-center justify-center rounded-[10px] border border-dashed border-[var(--border-strong)] bg-[var(--bg-subtle)] px-3 py-6 text-center text-[11.5px] text-[var(--text-secondary)]">
                      {dict.routing.groupSelectedEmpty}
                    </div>
                  ) : (
                    <div
                      ref={gwMemberReorder.listRef}
                      className="relative min-h-0 flex-1 divide-y divide-[var(--border-hairline)] overflow-y-auto overscroll-contain rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] [scrollbar-gutter:stable]"
                    >
                      {gwMemberReorder.markerTop !== null && (
                        <div
                          className="ui-drop-marker"
                          style={{ top: `${gwMemberReorder.markerTop}px` }}
                        />
                      )}
                      {groupMembersDraft.map((mid, idx) => {
                        const node = nodeById.get(mid);
                        const liveDelay = editingGroupId
                          ? liveByGroupId.get(editingGroupId)?.memberDelays?.[mid] ?? null
                          : null;
                        const delay = liveDelay ?? node?.realDelayMs ?? null;
                        const itemProps = gwMemberReorder.getItemProps(idx);
                        const handleProps = gwMemberReorder.getHandleProps(idx);
                        return (
                          <div
                            key={mid}
                            {...itemProps}
                            title={node?.remark ?? mid}
                            className="ui-reorder-item px-2 py-1.5 hover:bg-[var(--bg-hover)]"
                          >
                            <div className="flex items-start justify-between gap-2">
                              <div className="flex min-w-0 flex-1 items-start gap-1.5">
                                <button
                                  type="button"
                                  aria-label={`${node?.remark ?? mid} - ${dict.routing.groupDragHint}`}
                                  title={dict.routing.groupDragHint}
                                  data-dragging={gwMemberReorder.dragIndex === idx ? "true" : "false"}
                                  onKeyDown={(e) => {
                                    if (e.altKey && e.key === "ArrowUp" && idx > 0) {
                                      e.preventDefault();
                                      setGroupMembersDraft((prev) => reorderList(prev, idx, idx - 1));
                                    } else if (
                                      e.altKey &&
                                      e.key === "ArrowDown" &&
                                      idx < groupMembersDraft.length - 1
                                    ) {
                                      e.preventDefault();
                                      setGroupMembersDraft((prev) => reorderList(prev, idx, idx + 1));
                                    }
                                  }}
                                  {...handleProps}
                                  className="ui-reorder-handle flex h-5 w-5 shrink-0 items-center justify-center rounded-[5px] text-[var(--text-tertiary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                                >
                                  <GripVertical className="h-3.5 w-3.5" strokeWidth={1.6} />
                                </button>
                                <span className="inline-flex h-5 min-w-[24px] shrink-0 items-center justify-center rounded-[5px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 font-mono text-[10px] font-medium text-[var(--text-secondary)] num-tabular">
                                  #{idx + 1}
                                </span>
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-start gap-1.5">
                                    {node?.region && node.region !== "OTHER" && (
                                      <span className="mt-0.5 shrink-0">
                                        <RegionFlag code={node.region} size="xs" />
                                      </span>
                                    )}
                                    <span className="min-w-0 break-words font-medium leading-snug text-[var(--text-primary)]">
                                      {node?.remark ?? mid}
                                    </span>
                                  </div>
                                  <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10.5px] num-tabular">
                                    {node && (
                                      <span className="rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 py-0.2 text-[10px] text-[var(--text-secondary)]">
                                        {PROTO_BADGES[node.protocol]}
                                      </span>
                                    )}
                                    <span
                                      className="font-medium"
                                      style={{ color: delayColorVar(delay) }}
                                    >
                                      {formatLatency(delay)}
                                    </span>
                                  </div>
                                </div>
                              </div>
                              <div className="flex shrink-0 items-center gap-0.5">
                                <button
                                  type="button"
                                  disabled={idx === 0}
                                  onClick={() =>
                                    setGroupMembersDraft((prev) => reorderList(prev, idx, 0))
                                  }
                                  title={dict.routing.groupPinTop}
                                  className="ui-btn-ghost h-6 w-6 p-0 disabled:opacity-30"
                                >
                                  <ArrowUpToLine className="h-3 w-3" strokeWidth={1.6} />
                                </button>
                                <button
                                  type="button"
                                  disabled={idx === 0}
                                  onClick={() =>
                                    setGroupMembersDraft((prev) => reorderList(prev, idx, idx - 1))
                                  }
                                  title={dict.routing.regressionMoveUp}
                                  className="ui-btn-ghost h-6 w-6 p-0 disabled:opacity-30"
                                >
                                  <ArrowUp className="h-3 w-3" strokeWidth={1.6} />
                                </button>
                                <button
                                  type="button"
                                  disabled={idx === groupMembersDraft.length - 1}
                                  onClick={() =>
                                    setGroupMembersDraft((prev) => reorderList(prev, idx, idx + 1))
                                  }
                                  title={dict.routing.regressionMoveDown}
                                  className="ui-btn-ghost h-6 w-6 p-0 disabled:opacity-30"
                                >
                                  <ArrowDown className="h-3 w-3" strokeWidth={1.6} />
                                </button>
                                <button
                                  type="button"
                                  onClick={() =>
                                    setGroupMembersDraft((prev) => prev.filter((x) => x !== mid))
                                  }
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

                {/* Right: Searchable Node Picker */}
                <div className="flex min-h-[200px] flex-col gap-1.5 md:min-h-0">
                  <div className="flex shrink-0 items-center justify-between">
                    <label className="font-medium text-[var(--text-primary)]">
                      {dict.gateway.fieldMembers} ({filteredModalNodes.length}/{nodes.length})
                    </label>
                  </div>
                  <div className="relative shrink-0">
                    <Search
                      className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]"
                      strokeWidth={1.6}
                    />
                    <input
                      type="text"
                      value={groupMemberQuery}
                      onChange={(e) => setGroupMemberQuery(e.target.value)}
                      placeholder={dict.gateway.fieldMembersSearchPh}
                      className="ui-input h-8 w-full pr-7 pl-8 text-[11.5px]"
                    />
                    {groupMemberQuery && (
                      <button
                        type="button"
                        onClick={() => setGroupMemberQuery("")}
                        aria-label={dict.nodes.assignClearAll}
                        className="absolute top-1/2 right-1.5 flex h-5 w-5 -translate-y-1/2 items-center justify-center rounded-[5px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] cursor-pointer"
                      >
                        <X className="h-3 w-3" strokeWidth={1.7} />
                      </button>
                    )}
                  </div>
                  <div className="min-h-0 flex-1 divide-y divide-[var(--border-hairline)] overflow-y-auto overscroll-contain rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] [scrollbar-gutter:stable]">
                    {filteredModalNodes.map((n) => {
                      const rankIdx = groupMembersDraft.indexOf(n.id);
                      const checked = rankIdx >= 0;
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
                              onChange={() =>
                                setGroupMembersDraft((prev) =>
                                  prev.includes(n.id)
                                    ? prev.filter((x) => x !== n.id)
                                    : [...prev, n.id],
                                )
                              }
                              className="h-3.5 w-3.5 shrink-0 accent-[var(--accent-focus)]"
                            />
                            {n.region && n.region !== "OTHER" && (
                              <RegionFlag code={n.region} size="xs" />
                            )}
                            <span
                              className="min-w-0 break-words text-[12px] leading-snug text-[var(--text-primary)]"
                              title={n.remark}
                            >
                              {n.remark}
                            </span>
                            {checked && (
                              <span className="shrink-0 rounded-[4px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] px-1 font-mono text-[10px] font-medium text-[var(--accent-focus)] num-tabular">
                                #{rankIdx + 1}
                              </span>
                            )}
                          </span>
                          <span className="flex shrink-0 items-center gap-1.5 font-mono text-[10.5px] num-tabular">
                            <span className="text-[var(--text-secondary)]">
                              {PROTO_BADGES[n.protocol]}
                            </span>
                            <span
                              className="min-w-[42px] text-right font-medium"
                              style={{ color: delayColorVar(n.realDelayMs) }}
                            >
                              {formatLatency(n.realDelayMs)}
                            </span>
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              </div>
            </div>

            <div className="flex shrink-0 items-center justify-end gap-2 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-2.5">
              <button
                type="button"
                onClick={() => setGroupModalOpen(false)}
                className="ui-btn-secondary h-8 text-[12px]"
              >
                {dict.gateway.cancel}
              </button>
              <button
                type="button"
                disabled={!groupNameDraft.trim() || groupMembersDraft.length === 0}
                onClick={() => void handleSaveGroupModal()}
                className="ui-btn-primary h-8 text-[12px] disabled:opacity-50"
              >
                {dict.gateway.save}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
