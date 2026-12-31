import type { NodeIR, NodeSubGroupMode } from "../types";
import {
  latencySortKey,
  PROTO_BADGES,
  resolveEffectiveChainDelay,
  resolveEffectiveNodeDelay,
  type NodesListEntry,
} from "./nodes";

export interface NodeSubGroupSection {
  key: string;
  label: string;
  meta?: string;
  regionCode?: string | null;
  entries: NodesListEntry[];
  nodeIds: string[];
  chainIds: string[];
  groupIds?: string[];
  bestDelayMs: number | null;
}

export interface GroupingResult {
  sections: NodeSubGroupSection[];
  ruleError: string | null;
}

/**
 * Applies a persisted user-defined group tab order to the current list of node group names.
 * Existing groups present in `savedOrder` appear first in saved order, followed by any newly
 * discovered groups in their natural order.
 */
export function applyGroupOrder(groupNames: string[], savedOrder: string[]): string[] {
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const raw of groupNames) {
    if (seen.has(raw)) continue;
    seen.add(raw);
    unique.push(raw);
  }
  if (savedOrder.length === 0) return unique;

  const ordered: string[] = [];
  const placed = new Set<string>();
  for (const name of savedOrder) {
    if (seen.has(name) && !placed.has(name)) {
      placed.add(name);
      ordered.push(name);
    }
  }
  for (const name of unique) {
    if (!placed.has(name)) {
      placed.add(name);
      ordered.push(name);
    }
  }
  return ordered;
}

/**
 * Moves `draggedName` to `targetIndex` within `groups` (clamped to valid bounds).
 */
export function reorderGroupList(
  groups: string[],
  draggedName: string,
  targetIndex: number,
): string[] {
  const fromIndex = groups.indexOf(draggedName);
  if (fromIndex < 0 || groups.length < 2) return groups;
  const clampedTarget = Math.max(0, Math.min(groups.length - 1, targetIndex));
  if (fromIndex === clampedTarget) return groups;
  const next = groups.slice();
  const [moved] = next.splice(fromIndex, 1);
  next.splice(clampedTarget, 0, moved);
  return next;
}

/**
 * Moves a group tab one step left (-1) or right (+1) for keyboard accessibility.
 */
export function moveGroupByOffset(groups: string[], name: string, delta: -1 | 1): string[] {
  const idx = groups.indexOf(name);
  if (idx < 0) return groups;
  return reorderGroupList(groups, name, idx + delta);
}

/**
 * Preserves a group's tab slot when its subscription/group name is renamed.
 */
export function renameInGroupOrder(
  savedOrder: string[],
  oldName: string,
  newName: string,
): string[] {
  if (!oldName || !newName || oldName === newName) return savedOrder;
  const idx = savedOrder.indexOf(oldName);
  if (idx < 0) return savedOrder;
  const next = savedOrder.slice();
  const existingNewIdx = next.indexOf(newName);
  if (existingNewIdx >= 0) {
    next.splice(idx, 1);
    return next;
  }
  next[idx] = newName;
  return next;
}

const FLAG_PAIR_RE = /[\u{1F1E6}-\u{1F1FF}]{2}/gu;

const PROTOCOL_TRANSPORT_TOKENS = new Set([
  "vless",
  "vmess",
  "trojan",
  "ss",
  "shadowsocks",
  "hy2",
  "hy",
  "hysteria",
  "hysteria2",
  "tuic",
  "anytls",
  "wg",
  "wireguard",
  "http",
  "https",
  "socks",
  "socks5",
  "socks4",
  "socks4a",
  "reality",
  "wss",
  "ws",
  "websocket",
  "grpc",
  "httpupgrade",
  "xhttp",
  "splithttp",
  "ech",
  "tcp",
  "udp",
  "xtls",
  "vision",
  "tls",
  "cdn",
  "cf",
  "direct",
  "edge",
  "relay",
  "iplc",
  "iepl",
  "bgp",
  "ipv4",
  "ipv6",
  "v4",
  "v6",
  "mux",
  "obfs",
  "salamander",
  "streaming",
  "residential",
  "gateway",
  "ultra",
  "low",
  "latency",
  "node",
  "proxy",
  "server",
]);

const REGION_CODE_TOKENS = new Set([
  "AU",
  "US",
  "USA",
  "JP",
  "HK",
  "SG",
  "TW",
  "DE",
  "UK",
  "GB",
  "KR",
  "CA",
  "NL",
  "FR",
  "IN",
  "RU",
  "TR",
  "CH",
  "SE",
  "IT",
  "ES",
  "PL",
  "MY",
  "TH",
  "VN",
  "PH",
  "BR",
  "AE",
  "AR",
  "NZ",
  "MO",
  "CN",
]);

function isIpAddress(host: string): boolean {
  const h = host.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
  if (h.includes(":")) return true;
  return false;
}

function isPortOrPureNumberToken(tok: string): boolean {
  if (/^p?\d{3,5}$/i.test(tok)) return true;
  if (/^\d{1,5}[:\-]\d{1,5}$/.test(tok)) return true;
  return false;
}

function stripProtocolSuffixFromToken(tok: string): string {
  // Handle compound tokens such as "TUIC-8443", "VLESS-REALITY", "HY2-8443", "WSS-443"
  const parts = tok.split(/[-_:]/).filter(Boolean);
  if (parts.length <= 1) return tok;
  const kept = parts.filter((p) => {
    const low = p.toLowerCase();
    if (PROTOCOL_TRANSPORT_TOKENS.has(low)) return false;
    if (isPortOrPureNumberToken(p)) return false;
    return true;
  });
  if (kept.length === 0) return "";
  return kept.join("-");
}

/**
 * Extracts a generalized machine identifier from a node's remark and server host.
 * Works across direct VPS nodes, multi-protocol nodes on one host, and CDN/edge-fronted
 * nodes (e.g. WSS + REALITY + HY2 sharing one machine name even with distinct edge IPs).
 */
export function extractMachineCluster(node: NodeIR): {
  key: string;
  label: string;
  meta: string;
} {
  const hostClean = node.server.trim().toLowerCase();
  const rawRemark = (node.remark || "").trim();

  // If remark is basically just server or server:port, group directly by host
  if (
    !rawRemark ||
    rawRemark.toLowerCase() === hostClean ||
    rawRemark.toLowerCase() === `${hostClean}:${node.port}`
  ) {
    return {
      key: `host:${hostClean}`,
      label: node.server.trim(),
      meta: node.region && node.region !== "OTHER" ? node.region : "",
    };
  }

  // Strip flags and parenthetical/bracketed qualifier tags like "(Edge)", "[CDN]", "(TLS)"
  let cleaned = rawRemark
    .replace(FLAG_PAIR_RE, " ")
    .replace(/\[[^\]]*\]/g, " ")
    .replace(/\([^)]*\)/g, " ")
    .replace(/[|/+]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  // Tokenize by whitespace while keeping hyphenated machine stems like "edge-arm", "tokyo-02"
  const rawTokens = cleaned.split(/\s+/).filter(Boolean);
  const meaningful: string[] = [];

  for (let i = 0; i < rawTokens.length; i += 1) {
    const t = rawTokens[i];
    const low = t.toLowerCase();
    if (PROTOCOL_TRANSPORT_TOKENS.has(low) || isPortOrPureNumberToken(t)) {
      continue;
    }
    const stripped = stripProtocolSuffixFromToken(t);
    if (!stripped) continue;
    if (
      meaningful.length === 0 &&
      i === 0 &&
      REGION_CODE_TOKENS.has(stripped.toUpperCase()) &&
      rawTokens.length > 1
    ) {
      // Skip leading region prefix only if subsequent tokens provide a machine stem
      continue;
    }
    meaningful.push(stripped);
  }

  // If we stripped everything or only have a bare generic index like "01", fall back to server host
  const candidate = meaningful.slice(0, 2).join(" ").trim();
  const isGenericOnly =
    !candidate ||
    /^\d+$/.test(candidate) ||
    /^(?:node|srv|line|ip)[-_\s]*\d+$/i.test(candidate);

  if (isGenericOnly) {
    const label = isIpAddress(hostClean) ? node.server.trim() : hostClean;
    return {
      key: `host:${hostClean}`,
      label,
      meta: node.region && node.region !== "OTHER" ? node.region : "",
    };
  }

  const normalizedKey = candidate.toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff]+/g, "-");
  return {
    key: `machine:${normalizedKey}`,
    label: candidate,
    meta: node.region && node.region !== "OTHER" ? node.region : node.server.trim(),
  };
}

interface CustomRuleMatcher {
  match: (node: NodeIR) => string | null;
  error: string | null;
}

export function compileCustomGroupRule(ruleText: string): CustomRuleMatcher {
  const raw = ruleText.trim();
  if (!raw) {
    return { match: () => null, error: null };
  }

  // Syntax 1: Regex literal `/pattern/flags` (extracts capture group 1 or full match)
  const regexMatch = raw.match(/^\/(.+)\/([gimsuy]*)$/);
  if (regexMatch) {
    try {
      const re = new RegExp(regexMatch[1], regexMatch[2] || "i");
      return {
        error: null,
        match: (node: NodeIR) => {
          const hay = `${node.remark} ${node.server}`;
          const m = hay.match(re);
          if (!m) return null;
          const val = (m[1] ?? m[0] ?? "").trim();
          return val || null;
        },
      };
    } catch (err) {
      return {
        match: () => null,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  // Syntax 2: Bucket rules `Label=kw1,kw2; Label2=kw3` (or line-separated)
  if (raw.includes("=")) {
    const buckets: Array<{ label: string; keywords: string[] }> = [];
    for (const part of raw.split(/[;\n]+/)) {
      const seg = part.trim();
      if (!seg) continue;
      const eqIdx = seg.indexOf("=");
      if (eqIdx <= 0) continue;
      const label = seg.slice(0, eqIdx).trim();
      const keywords = seg
        .slice(eqIdx + 1)
        .split(/[,|]+/)
        .map((k) => k.trim().toLowerCase())
        .filter(Boolean);
      if (label && keywords.length > 0) {
        buckets.push({ label, keywords });
      }
    }
    if (buckets.length === 0) {
      return { match: () => null, error: "Invalid bucket rule syntax" };
    }
    return {
      error: null,
      match: (node: NodeIR) => {
        const hay =
          `${node.remark} ${node.server} ${node.region} ${node.protocol} ${PROTO_BADGES[node.protocol]} ${node.group}`.toLowerCase();
        for (const b of buckets) {
          if (b.keywords.some((kw) => hay.includes(kw))) {
            return b.label;
          }
        }
        return null;
      },
    };
  }

  // Syntax 3: Comma/semicolon keyword list `tokyo, sanjose, frankfurt`
  const keywords = raw
    .split(/[,;\n]+/)
    .map((k) => k.trim())
    .filter(Boolean);
  if (keywords.length === 0) {
    return { match: () => null, error: null };
  }
  return {
    error: null,
    match: (node: NodeIR) => {
      const hay = `${node.remark} ${node.server} ${node.region} ${node.protocol}`.toLowerCase();
      for (const kw of keywords) {
        if (hay.includes(kw.toLowerCase())) {
          return kw;
        }
      }
      return null;
    },
  };
}

export function normalizeSubGroupMode(raw?: string | null): NodeSubGroupMode {
  switch ((raw || "").trim().toLowerCase()) {
    case "machine":
      return "machine";
    case "server":
      return "server";
    case "region":
      return "region";
    case "protocol":
      return "protocol";
    case "custom":
      return "custom";
    default:
      return "none";
  }
}

export function groupEntriesByDimension(
  entries: NodesListEntry[],
  mode: NodeSubGroupMode,
  customRule: string,
  options: {
    regionNames: Record<string, string>;
    otherLabel: string;
    chainsLabel: string;
    groupsLabel?: string;
    liveMemberDelayByTag?: ReadonlyMap<string, number>;
  },
): GroupingResult {
  if (mode === "none" || entries.length === 0) {
    return { sections: [], ruleError: null };
  }

  const customMatcher = mode === "custom" ? compileCustomGroupRule(customRule) : null;
  const map = new Map<string, NodeSubGroupSection>();
  const order: string[] = [];

  const ensureSection = (
    key: string,
    label: string,
    meta?: string,
    regionCode?: string | null,
  ): NodeSubGroupSection => {
    const existing = map.get(key);
    if (existing) return existing;
    const sec: NodeSubGroupSection = {
      key,
      label,
      meta,
      regionCode: regionCode ?? null,
      entries: [],
      nodeIds: [],
      chainIds: [],
      groupIds: [],
      bestDelayMs: null,
    };
    map.set(key, sec);
    order.push(key);
    return sec;
  };

  for (const entry of entries) {
    if (entry.kind === "group") {
      const sec = ensureSection("groups", options.groupsLabel ?? "Policy Groups");
      sec.entries.push(entry);
      sec.groupIds = sec.groupIds ?? [];
      sec.groupIds.push(entry.group.id);
      continue;
    }
    if (entry.kind === "chain") {
      const sec = ensureSection("chains", options.chainsLabel);
      sec.entries.push(entry);
      sec.chainIds.push(entry.chain.id);
      const ms = resolveEffectiveChainDelay(entry.chain, options.liveMemberDelayByTag);
      if (ms != null && ms > 0 && (sec.bestDelayMs == null || ms < sec.bestDelayMs)) {
        sec.bestDelayMs = ms;
      }
      continue;
    }

    const node = entry.node;
    let key = "";
    let label = "";
    let meta: string | undefined;
    let regionCode: string | null = null;

    if (mode === "machine") {
      const m = extractMachineCluster(node);
      key = m.key;
      label = m.label;
      meta = m.meta || undefined;
      regionCode = node.region && node.region !== "OTHER" ? node.region : null;
    } else if (mode === "server") {
      const host = node.server.trim().toLowerCase();
      key = `srv:${host}`;
      label = node.server.trim();
      meta = node.region && node.region !== "OTHER" ? node.region : undefined;
      regionCode = node.region && node.region !== "OTHER" ? node.region : null;
    } else if (mode === "region") {
      const code = (node.region || "OTHER").toUpperCase();
      key = `reg:${code}`;
      label = code === "OTHER" ? options.otherLabel : (options.regionNames[code] ?? code);
      meta = code === "OTHER" ? undefined : code;
      regionCode = code === "OTHER" ? null : code;
    } else if (mode === "protocol") {
      key = `proto:${node.protocol}`;
      label = PROTO_BADGES[node.protocol];
    } else if (mode === "custom") {
      const matched = customMatcher?.match(node) ?? null;
      if (matched) {
        key = `custom:${matched.toLowerCase()}`;
        label = matched;
      } else {
        key = "custom:__other__";
        label = options.otherLabel;
      }
    }

    const sec = ensureSection(key, label, meta, regionCode);
    sec.entries.push(entry);
    sec.nodeIds.push(node.id);
    const ms = resolveEffectiveNodeDelay(node, options.liveMemberDelayByTag);
    if (ms != null && ms > 0 && (sec.bestDelayMs == null || ms < sec.bestDelayMs)) {
      sec.bestDelayMs = ms;
    }
  }

  // Keep policy groups and chains sections first if present, other section last
  const sections = order
    .map((k) => map.get(k)!)
    .sort((a, b) => {
      if (a.key === "groups") return -1;
      if (b.key === "groups") return 1;
      if (a.key === "chains") return -1;
      if (b.key === "chains") return 1;
      if (a.key === "custom:__other__" || a.key === "reg:OTHER") return 1;
      if (b.key === "custom:__other__" || b.key === "reg:OTHER") return -1;
      const countDiff = b.entries.length - a.entries.length;
      if (mode === "machine" || mode === "server") {
        if (countDiff !== 0) return countDiff;
      }
      return latencySortKey(a.bestDelayMs) - latencySortKey(b.bestDelayMs);
    });

  return {
    sections,
    ruleError: customMatcher?.error ?? null,
  };
}

/**
 * Generates a portable share URI for a NodeIR (used when copying manually created nodes).
 */
export function buildNodeShareUri(node: NodeIR): string | null {
  if (node.rawUri && node.rawUri.trim()) {
    return node.rawUri.trim();
  }
  const host = node.server.includes(":") && !node.server.startsWith("[")
    ? `[${node.server}]`
    : node.server;
  const frag = node.remark ? `#${encodeURIComponent(node.remark)}` : "";
  const auth =
    node.username || node.password
      ? `${encodeURIComponent(node.username ?? "")}:${encodeURIComponent(node.password ?? "")}@`
      : "";

  switch (node.protocol) {
    case "http": {
      const scheme = node.tls?.enabled ? "https" : "http";
      const path = node.httpPath && node.httpPath !== "/" ? node.httpPath : "";
      const params = new URLSearchParams();
      if (node.tls?.enabled) {
        if (node.tls.serverName && node.tls.serverName !== node.server) {
          params.set("sni", node.tls.serverName);
        }
        if (node.tls.insecure) params.set("skip-cert-verify", "1");
      }
      const q = params.toString();
      return `${scheme}://${auth}${host}:${node.port}${path}${q ? `?${q}` : ""}${frag}`;
    }
    case "socks": {
      const ver = node.socksVersion === "4" ? "socks4" : node.socksVersion === "4a" ? "socks4a" : "socks5";
      return `${ver}://${auth}${host}:${node.port}${frag}`;
    }
    case "vless": {
      const params = new URLSearchParams();
      if (node.vlessEncryption && node.vlessEncryption.trim() && node.vlessEncryption.trim().toLowerCase() !== "none") {
        params.set("encryption", node.vlessEncryption.trim());
      }
      if (node.flow) params.set("flow", node.flow);
      if (node.tls?.realityPublicKey) {
        params.set("security", "reality");
        params.set("pbk", node.tls.realityPublicKey);
        if (node.tls.realityShortId) params.set("sid", node.tls.realityShortId);
        if (node.tls.realitySpiderX) params.set("spx", node.tls.realitySpiderX);
      } else if (node.tls?.enabled) {
        params.set("security", "tls");
      }
      if (node.tls?.serverName) params.set("sni", node.tls.serverName);
      if (node.tls?.fingerprint) params.set("fp", node.tls.fingerprint);
      if (node.tls?.alpn?.length) params.set("alpn", node.tls.alpn.join(","));
      if (node.tls?.echConfigList) params.set("ech", node.tls.echConfigList);
      if (node.tls?.pinnedPeerCertSha256) params.set("pcs", node.tls.pinnedPeerCertSha256);
      if (node.tls?.verifyPeerCertByName) params.set("vcn", node.tls.verifyPeerCertByName);
      if (node.tls?.insecure) params.set("insecure", "1");
      if (node.transport?.transportType) {
        params.set("type", node.transport.transportType);
        if (node.transport.path) params.set("path", node.transport.path);
        if (node.transport.host) params.set("host", node.transport.host);
        if (node.transport.serviceName) params.set("serviceName", node.transport.serviceName);
        if (node.transport.mode) params.set("mode", node.transport.mode);
        if (node.transport.extra) params.set("extra", node.transport.extra);
      }
      const q = params.toString();
      return `vless://${encodeURIComponent(node.uuid ?? "")}@${host}:${node.port}${q ? `?${q}` : ""}${frag}`;
    }
    case "trojan": {
      const params = new URLSearchParams();
      if (node.tls?.serverName) params.set("sni", node.tls.serverName);
      if (node.tls?.fingerprint) params.set("fp", node.tls.fingerprint);
      if (node.tls?.alpn?.length) params.set("alpn", node.tls.alpn.join(","));
      if (node.tls?.echConfigList) params.set("ech", node.tls.echConfigList);
      if (node.tls?.pinnedPeerCertSha256) params.set("pcs", node.tls.pinnedPeerCertSha256);
      if (node.tls?.verifyPeerCertByName) params.set("vcn", node.tls.verifyPeerCertByName);
      if (node.tls?.insecure) params.set("insecure", "1");
      if (node.transport?.transportType) {
        params.set("type", node.transport.transportType);
        if (node.transport.path) params.set("path", node.transport.path);
        if (node.transport.host) params.set("host", node.transport.host);
        if (node.transport.serviceName) params.set("serviceName", node.transport.serviceName);
        if (node.transport.mode) params.set("mode", node.transport.mode);
        if (node.transport.extra) params.set("extra", node.transport.extra);
      }
      const q = params.toString();
      return `trojan://${encodeURIComponent(node.password ?? "")}@${host}:${node.port}${q ? `?${q}` : ""}${frag}`;
    }
    case "shadowsocks": {
      const cred = btoa(`${node.method ?? "aes-256-gcm"}:${node.password ?? ""}`);
      return `ss://${cred}@${host}:${node.port}${frag}`;
    }
    case "hysteria2": {
      const params = new URLSearchParams();
      if (node.tls?.serverName) params.set("sni", node.tls.serverName);
      if (node.tls?.insecure) params.set("insecure", "1");
      if (node.obfsType) params.set("obfs", node.obfsType);
      if (node.obfsPassword) params.set("obfs-password", node.obfsPassword);
      if (node.upMbps) params.set("upmbps", String(node.upMbps));
      if (node.downMbps) params.set("downmbps", String(node.downMbps));
      if (node.serverPorts && node.serverPorts.length > 0) {
        params.set("mport", node.serverPorts.join(","));
      }
      if (node.hopInterval) params.set("hop-interval", node.hopInterval);
      const q = params.toString();
      return `hysteria2://${encodeURIComponent(node.password ?? "")}@${host}:${node.port}${q ? `?${q}` : ""}${frag}`;
    }
    case "tuic": {
      const params = new URLSearchParams();
      if (node.congestionControl) params.set("congestion_control", node.congestionControl);
      if (node.tls?.serverName) params.set("sni", node.tls.serverName);
      if (node.tls?.insecure) params.set("insecure", "1");
      if (node.tls?.alpn?.length) params.set("alpn", node.tls.alpn.join(","));
      const q = params.toString();
      return `tuic://${encodeURIComponent(node.uuid ?? "")}:${encodeURIComponent(node.password ?? "")}@${host}:${node.port}${q ? `?${q}` : ""}${frag}`;
    }
    case "anytls": {
      const params = new URLSearchParams();
      if (node.tls?.serverName) params.set("sni", node.tls.serverName);
      if (node.tls?.insecure) params.set("insecure", "1");
      const q = params.toString();
      return `anytls://${encodeURIComponent(node.password ?? "")}@${host}:${node.port}${q ? `?${q}` : ""}${frag}`;
    }
    case "wireguard": {
      const params = new URLSearchParams();
      if (node.wgPeerPublicKey) params.set("publickey", node.wgPeerPublicKey);
      if (node.wgPresharedKey) params.set("presharedkey", node.wgPresharedKey);
      if (node.wgLocalAddress.length) params.set("address", node.wgLocalAddress.join(","));
      if (node.wgMtu) params.set("mtu", String(node.wgMtu));
      const q = params.toString();
      return `wireguard://${encodeURIComponent(node.wgPrivateKey ?? "")}@${host}:${node.port}${q ? `?${q}` : ""}${frag}`;
    }
    case "vmess": {
      const obj = {
        v: "2",
        ps: node.remark,
        add: node.server,
        port: String(node.port),
        id: node.uuid ?? "",
        aid: String(node.alterId ?? 0),
        scy: node.security ?? "auto",
        net: node.transport?.transportType ?? "tcp",
        host: node.transport?.host ?? "",
        path: node.transport?.path ?? "",
        tls: node.tls?.enabled ? "tls" : "",
        sni: node.tls?.serverName ?? "",
      };
      return `vmess://${btoa(JSON.stringify(obj))}`;
    }
    default:
      return null;
  }
}
