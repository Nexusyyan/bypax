import type {
  ExitIpInfo,
  LiveGroupStatus,
  NodeIR,
  OutboundGroup,
  OutboundGroupKind,
  ProxyChain,
  SpeedTestInfo,
} from "../types";
import { parseFlagText } from "../components/RegionFlag";
import { chainIdToOutboundTag, PROTO_BADGES } from "./nodes";

export function cleanGroupMemberId(raw: string): string {
  const t = raw.trim();
  return t.startsWith("node:") ? t.slice("node:".length) : t;
}

export function groupMemberToOutboundTag(raw: string): string {
  const t = raw.trim();
  if (t.startsWith("chain:")) {
    const clean = t
      .slice("chain:".length)
      .replace(/[^a-zA-Z0-9_-]/g, "-")
      .replace(/^-+|-+$/g, "");
    return clean ? `chain-${clean}` : "chain-default";
  }
  if (t.startsWith("group:")) {
    const clean = t
      .slice("group:".length)
      .replace(/[^a-zA-Z0-9_-]/g, "-")
      .replace(/^-+|-+$/g, "");
    return clean.startsWith("grp-") ? clean : clean ? `grp-${clean}` : "grp-default";
  }
  return cleanGroupMemberId(t);
}

export function autoGroupTag(groupId: string): string {
  const clean = groupId
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, "-")
    .replace(/^-+|-+$/g, "");
  const base = clean.startsWith("grp-") ? clean : clean ? `grp-${clean}` : "grp-default";
  return `auto-${base}`;
}

export function failoverProtocolRank(node: NodeIR): number {
  const transport = (node.transport?.transportType ?? "").trim().toLowerCase();
  const isWsOrCdn =
    transport === "ws" ||
    transport === "httpupgrade" ||
    transport === "grpc" ||
    /\bcf[-_\s]?|ws80|wss\b/i.test(node.remark);
  if (isWsOrCdn) return 60;
  switch (node.protocol) {
    case "hysteria2":
      return 10;
    case "tuic":
      return 20;
    case "anytls":
      return 30;
    case "vless":
      return node.tls?.realityPublicKey ? 35 : 40;
    case "trojan":
      return 42;
    case "shadowsocks":
      return 45;
    case "vmess":
      return 50;
    case "wireguard":
      return 55;
    default:
      return 70;
  }
}

export function shortGroupKindBadge(kind: OutboundGroupKind): string {
  switch (kind) {
    case "fallback":
      return "FB";
    case "urltest":
      return "AUTO";
    case "auto_selector":
      return "A+S";
    case "selector":
      return "SEL";
  }
}

export interface DescribedGroupMember {
  raw: string;
  clean: string;
  outboundTag: string;
  label: string;
  proto: string;
  region: string | null;
  delay: number | null;
  endpoint: string | null;
  exitIp: ExitIpInfo | null;
  speedTest: SpeedTestInfo | null;
  isChain: boolean;
  missing: boolean;
}

export function describeGroupMember(
  raw: string,
  nodeById: Map<string, NodeIR>,
  chainById: Map<string, ProxyChain>,
): DescribedGroupMember {
  const clean = cleanGroupMemberId(raw);
  const outboundTag = groupMemberToOutboundTag(raw);
  if (clean.startsWith("chain:")) {
    const cid = clean.slice("chain:".length);
    const c = chainById.get(cid);
    const lastHop = c?.hops.length ? nodeById.get(c.hops[c.hops.length - 1]) : undefined;
    const fallbackRegion = lastHop && lastHop.region !== "OTHER" ? lastHop.region : null;
    const parsed = c ? parseFlagText(c.name, fallbackRegion) : null;
    return {
      raw,
      clean,
      outboundTag,
      label: parsed ? parsed.cleanText : clean,
      proto: c ? `${c.hops.length}H` : "CHAIN",
      region: parsed?.isoCode ?? fallbackRegion,
      delay: c?.realDelayMs ?? null,
      endpoint: null,
      exitIp: c?.exitIp ?? null,
      speedTest: c?.speedTest ?? null,
      isChain: true,
      missing: !c,
    };
  }
  const n = nodeById.get(clean);
  if (!n) {
    return {
      raw,
      clean,
      outboundTag,
      label: clean,
      proto: "NODE",
      region: null,
      delay: null,
      endpoint: null,
      exitIp: null,
      speedTest: null,
      isChain: false,
      missing: true,
    };
  }
  const parsed = parseFlagText(n.remark, n.region);
  return {
    raw,
    clean,
    outboundTag,
    label: parsed.cleanText,
    proto: PROTO_BADGES[n.protocol] ?? n.protocol.toUpperCase(),
    region: parsed.isoCode ?? (n.region !== "OTHER" ? n.region : null),
    delay: n.realDelayMs ?? null,
    endpoint: `${n.server}:${n.port}`,
    exitIp: n.exitIp ?? null,
    speedTest: n.speedTest ?? null,
    isChain: false,
    missing: false,
  };
}

export interface ResolvedGroupMemberEntry {
  raw: string;
  outboundTag: string;
  info: DescribedGroupMember;
  isActive: boolean;
  isUnhealthy: boolean;
  effectiveDelay: number | null;
}

export interface ResolvedOutboundGroupSummary {
  activeMember: ResolvedGroupMemberEntry | null;
  displayDelayMs: number | null;
  bestDelayMs: number | null;
  exitIp: ExitIpInfo | null;
  speedTest: SpeedTestInfo | null;
  healthyCount: number;
  measuredCount: number;
  missingCount: number;
  failedOver: boolean;
  isLiveActive: boolean;
  members: ResolvedGroupMemberEntry[];
}

export function resolveOutboundGroupSummary(
  group: OutboundGroup,
  live: LiveGroupStatus | null | undefined,
  nodeById: Map<string, NodeIR>,
  chainById: Map<string, ProxyChain>,
  coreRunning: boolean,
): ResolvedOutboundGroupSummary {
  const autoTag = autoGroupTag(group.id);
  const unhealthySet = new Set(coreRunning ? (live?.unhealthyMembers ?? []) : []);
  const liveActiveTag = coreRunning
    ? live?.activeMember === autoTag
      ? live.autoWinner ?? live.activeMember
      : live?.activeMember ?? null
    : null;

  const members: ResolvedGroupMemberEntry[] = group.members.map((raw) => {
    const info = describeGroupMember(raw, nodeById, chainById);
    const isActive =
      coreRunning &&
      liveActiveTag !== null &&
      (liveActiveTag === info.outboundTag || liveActiveTag === info.clean);
    const isUnhealthy = coreRunning && unhealthySet.has(info.outboundTag);
    const liveDelay = coreRunning
      ? live?.memberDelays?.[info.outboundTag] ?? (isActive ? live?.delayMs ?? null : null)
      : null;

    let effectiveDelay: number | null;
    if (isUnhealthy) {
      effectiveDelay = -1;
    } else if (liveDelay != null && liveDelay > 0) {
      effectiveDelay = liveDelay;
    } else if (info.delay != null && info.delay > 0) {
      effectiveDelay = info.delay;
    } else if (info.delay != null && info.delay < 0) {
      effectiveDelay = -1;
    } else {
      effectiveDelay = null;
    }

    return {
      raw,
      outboundTag: info.outboundTag,
      info,
      isActive,
      isUnhealthy,
      effectiveDelay,
    };
  });

  const liveMatched = members.find((m) => m.isActive) ?? null;
  const defaultRaw = group.defaultMember ? cleanGroupMemberId(group.defaultMember) : null;
  const defaultMatched =
    (defaultRaw ? members.find((m) => m.info.clean === defaultRaw) : null) ??
    members[0] ??
    null;
  const activeMember = liveMatched ?? defaultMatched;

  let healthyCount = 0;
  let measuredCount = 0;
  let missingCount = 0;
  let bestDelayMs: number | null = null;
  for (const m of members) {
    if (m.info.missing) missingCount += 1;
    if (m.effectiveDelay != null) {
      measuredCount += 1;
      if (m.effectiveDelay > 0) {
        healthyCount += 1;
        bestDelayMs =
          bestDelayMs === null ? m.effectiveDelay : Math.min(bestDelayMs, m.effectiveDelay);
      }
    }
  }

  let displayDelayMs: number | null = null;
  if (coreRunning && live?.delayMs != null && live.delayMs > 0) {
    displayDelayMs = live.delayMs;
  } else if (activeMember?.effectiveDelay != null && activeMember.effectiveDelay > 0) {
    displayDelayMs = activeMember.effectiveDelay;
  } else if (bestDelayMs != null) {
    displayDelayMs = bestDelayMs;
  } else if (measuredCount > 0 && healthyCount === 0) {
    displayDelayMs = -1;
  }

  return {
    activeMember,
    displayDelayMs,
    bestDelayMs,
    exitIp: activeMember?.info.exitIp ?? null,
    speedTest: activeMember?.info.speedTest ?? null,
    healthyCount,
    measuredCount,
    missingCount,
    failedOver: Boolean(coreRunning && live?.failedOver),
    isLiveActive: Boolean(coreRunning && liveMatched),
    members,
  };
}

export interface GroupActiveMemberDisplay {
  label: string;
  region: string | null;
}

export function resolveGroupActiveMemberDisplay(
  live: LiveGroupStatus | null | undefined,
  nodes: NodeIR[],
  chains: ProxyChain[],
): GroupActiveMemberDisplay | null {
  if (!live) return null;
  const rawTag =
    live.activeMember && live.activeMember.startsWith("auto-") && live.autoWinner
      ? live.autoWinner
      : live.activeMember;
  if (!rawTag) return null;

  const cleanTag = cleanGroupMemberId(rawTag);
  const matchedNode = nodes.find((n) => n.id === rawTag || n.id === cleanTag);
  if (matchedNode) {
    return {
      label: matchedNode.remark,
      region: matchedNode.region !== "OTHER" ? matchedNode.region : null,
    };
  }

  const matchedChain = chains.find(
    (c) =>
      chainIdToOutboundTag(c.id) === rawTag ||
      `chain:${c.id}` === rawTag ||
      `chain-${c.id}` === rawTag ||
      c.id === rawTag ||
      c.id === cleanTag,
  );
  if (matchedChain) {
    const lastHopId = matchedChain.hops[matchedChain.hops.length - 1];
    const lastHop = lastHopId ? nodes.find((n) => n.id === lastHopId) : undefined;
    return {
      label: matchedChain.name,
      region: lastHop && lastHop.region !== "OTHER" ? lastHop.region : null,
    };
  }

  return { label: rawTag, region: null };
}
