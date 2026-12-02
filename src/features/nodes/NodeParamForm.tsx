import { useMemo, useState } from "react";
import { AlertCircle } from "lucide-react";
import type { Dict } from "../../i18n";
import type { NodeIR, Protocol, TlsConfig, TransportConfig } from "../../types";

interface NodeParamFormProps {
  dict: Dict;
  initialNode?: NodeIR | null;
  existingGroups: string[];
  saving: boolean;
  onSubmit: (node: NodeIR) => Promise<void>;
  onCancel: () => void;
}

const ALL_PROTOCOLS: Array<{ value: Protocol; label: string; defaultPort: number }> = [
  { value: "http", label: "HTTP / HTTPS", defaultPort: 8080 },
  { value: "socks", label: "SOCKS5 / SOCKS4", defaultPort: 1080 },
  { value: "vless", label: "VLESS", defaultPort: 443 },
  { value: "vmess", label: "VMess", defaultPort: 443 },
  { value: "trojan", label: "Trojan", defaultPort: 443 },
  { value: "shadowsocks", label: "Shadowsocks", defaultPort: 8388 },
  { value: "hysteria2", label: "Hysteria2", defaultPort: 443 },
  { value: "tuic", label: "TUIC v5", defaultPort: 443 },
  { value: "anytls", label: "AnyTLS", defaultPort: 443 },
  { value: "wireguard", label: "WireGuard", defaultPort: 51820 },
];

const SS_METHODS = [
  "aes-256-gcm",
  "aes-128-gcm",
  "chacha20-ietf-poly1305",
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305",
];

function defaultPortForProtocol(proto: Protocol): number {
  return ALL_PROTOCOLS.find((p) => p.value === proto)?.defaultPort ?? 443;
}

function protocolSupportsTls(proto: Protocol): boolean {
  return proto !== "shadowsocks" && proto !== "socks" && proto !== "wireguard";
}

function protocolRequiresTls(proto: Protocol): boolean {
  return proto === "trojan" || proto === "hysteria2" || proto === "tuic" || proto === "anytls";
}

function protocolSupportsTransport(proto: Protocol): boolean {
  return proto === "vless" || proto === "vmess" || proto === "trojan";
}

export function NodeParamForm({
  dict,
  initialNode,
  existingGroups,
  saving,
  onSubmit,
  onCancel,
}: NodeParamFormProps) {
  const isEditing = Boolean(initialNode);
  const [protocol, setProtocol] = useState<Protocol>(initialNode?.protocol ?? "http");
  const [remark, setRemark] = useState(initialNode?.remark ?? "");
  const [group, setGroup] = useState(initialNode?.group ?? dict.nodes.manualDefaultGroup);
  const [server, setServer] = useState(initialNode?.server ?? "");
  const [port, setPort] = useState(String(initialNode?.port ?? 8080));
  const [region, setRegion] = useState(initialNode?.region && initialNode.region !== "OTHER" ? initialNode.region : "");

  // Auth / protocol fields
  const [username, setUsername] = useState(initialNode?.username ?? "");
  const [password, setPassword] = useState(initialNode?.password ?? "");
  const [uuid, setUuid] = useState(initialNode?.uuid ?? "");
  const [socksVersion, setSocksVersion] = useState(initialNode?.socksVersion ?? "5");
  const [httpPath, setHttpPath] = useState(initialNode?.httpPath ?? "");
  const [method, setMethod] = useState(initialNode?.method ?? "aes-256-gcm");
  const [flow, setFlow] = useState(initialNode?.flow ?? "");
  const [vlessEncryption, setVlessEncryption] = useState(initialNode?.vlessEncryption ?? "");
  const [security, setSecurity] = useState(initialNode?.security ?? "auto");
  const [alterId, setAlterId] = useState(String(initialNode?.alterId ?? 0));
  const [congestionControl, setCongestionControl] = useState(initialNode?.congestionControl ?? "bbr");
  const [obfsType, setObfsType] = useState(initialNode?.obfsType ?? "");
  const [obfsPassword, setObfsPassword] = useState(initialNode?.obfsPassword ?? "");
  const [upMbps, setUpMbps] = useState(initialNode?.upMbps ? String(initialNode.upMbps) : "");
  const [downMbps, setDownMbps] = useState(initialNode?.downMbps ? String(initialNode.downMbps) : "");
  const [serverPorts, setServerPorts] = useState((initialNode?.serverPorts ?? []).join(", "));
  const [hopInterval, setHopInterval] = useState(initialNode?.hopInterval ?? "");

  // WireGuard fields
  const [wgPrivateKey, setWgPrivateKey] = useState(initialNode?.wgPrivateKey ?? "");
  const [wgPeerPublicKey, setWgPeerPublicKey] = useState(initialNode?.wgPeerPublicKey ?? "");
  const [wgPresharedKey, setWgPresharedKey] = useState(initialNode?.wgPresharedKey ?? "");
  const [wgLocalAddress, setWgLocalAddress] = useState(
    initialNode?.wgLocalAddress?.length ? initialNode.wgLocalAddress.join(", ") : "10.0.0.2/32",
  );
  const [wgMtu, setWgMtu] = useState(initialNode?.wgMtu ? String(initialNode.wgMtu) : "1280");

  // TLS fields
  const [tlsEnabled, setTlsEnabled] = useState(
    initialNode ? Boolean(initialNode.tls?.enabled) : false,
  );
  const [sni, setSni] = useState(initialNode?.tls?.serverName ?? "");
  const [insecure, setInsecure] = useState(Boolean(initialNode?.tls?.insecure));
  const [alpn, setAlpn] = useState((initialNode?.tls?.alpn ?? []).join(", "));
  const [fingerprint, setFingerprint] = useState(initialNode?.tls?.fingerprint ?? "");
  const [realityPbk, setRealityPbk] = useState(initialNode?.tls?.realityPublicKey ?? "");
  const [realitySid, setRealitySid] = useState(initialNode?.tls?.realityShortId ?? "");
  const [realitySpiderX, setRealitySpiderX] = useState(initialNode?.tls?.realitySpiderX ?? "");
  const [echConfigList, setEchConfigList] = useState(initialNode?.tls?.echConfigList ?? "");
  const [pinnedCertSha256, setPinnedCertSha256] = useState(
    initialNode?.tls?.pinnedPeerCertSha256 ?? "",
  );
  const [verifyPeerCertByName, setVerifyPeerCertByName] = useState(
    initialNode?.tls?.verifyPeerCertByName ?? "",
  );

  // Transport fields
  const rawInitTransport = (initialNode?.transport?.transportType ?? "tcp").toLowerCase();
  const [transportType, setTransportType] = useState(
    rawInitTransport === "splithttp" ? "xhttp" : rawInitTransport,
  );
  const [transportPath, setTransportPath] = useState(initialNode?.transport?.path ?? "/");
  const [transportHost, setTransportHost] = useState(initialNode?.transport?.host ?? "");
  const [serviceName, setServiceName] = useState(initialNode?.transport?.serviceName ?? "");
  const [xhttpMode, setXhttpMode] = useState(initialNode?.transport?.mode ?? "auto");
  const [xhttpExtra, setXhttpExtra] = useState(initialNode?.transport?.extra ?? "");

  // Validation after interaction (never red on pristine initial mount)
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [submitted, setSubmitted] = useState(false);

  const markTouched = (field: string) => {
    setTouched((prev) => (prev[field] ? prev : { ...prev, [field]: true }));
  };

  const handleProtocolChange = (next: Protocol) => {
    const prevDefault = String(defaultPortForProtocol(protocol));
    setProtocol(next);
    if (!isEditing && (port.trim() === "" || port.trim() === prevDefault)) {
      setPort(String(defaultPortForProtocol(next)));
    }
    if (!isEditing) {
      setTlsEnabled(protocolRequiresTls(next));
    }
  };

  const errors = useMemo(() => {
    const map: Record<string, string> = {};
    if (!server.trim()) {
      map.server = dict.nodes.manualErrServer;
    }
    const pNum = Number.parseInt(port.trim(), 10);
    const hasHy2Ports = protocol === "hysteria2" && serverPorts.trim().length > 0;
    if (!hasHy2Ports && (!Number.isFinite(pNum) || pNum < 1 || pNum > 65535)) {
      map.port = dict.nodes.manualErrPort;
    }
    if ((protocol === "vless" || protocol === "vmess" || protocol === "tuic") && !uuid.trim()) {
      map.uuid = dict.nodes.manualErrUuid;
    }
    if (
      (protocol === "trojan" ||
        protocol === "shadowsocks" ||
        protocol === "hysteria2" ||
        protocol === "anytls") &&
      !password.trim()
    ) {
      map.password = dict.nodes.manualErrPassword;
    }
    if (protocol === "wireguard") {
      if (!wgPrivateKey.trim()) map.wgPrivateKey = dict.nodes.manualErrWgKey;
      if (!wgPeerPublicKey.trim()) map.wgPeerPublicKey = dict.nodes.manualErrWgKey;
    }
    if (protocolSupportsTransport(protocol) && transportType === "xhttp" && xhttpExtra.trim()) {
      try {
        const parsed = JSON.parse(xhttpExtra.trim()) as unknown;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          map.xhttpExtra = dict.nodes.manualXhttpExtraErr;
        }
      } catch {
        map.xhttpExtra = dict.nodes.manualXhttpExtraErr;
      }
    }
    return map;
  }, [
    dict.nodes,
    password,
    port,
    protocol,
    server,
    serverPorts,
    transportType,
    uuid,
    wgPeerPublicKey,
    wgPrivateKey,
    xhttpExtra,
  ]);

  const showError = (field: string) => Boolean((submitted || touched[field]) && errors[field]);

  const handleFormSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitted(true);
    if (Object.keys(errors).length > 0) return;

    const cleanServer = server.trim().replace(/^\[|\]$/g, "");
    const parsedPort = Number.parseInt(port.trim(), 10);
    const effectivePort = Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : 443;
    const cleanRemark = remark.trim() || `${cleanServer}:${effectivePort}`;
    const cleanGroup = group.trim() || dict.nodes.manualDefaultGroup;

    let tls: TlsConfig | undefined;
    if (
      protocolSupportsTls(protocol) &&
      (tlsEnabled || protocolRequiresTls(protocol) || realityPbk.trim() || echConfigList.trim())
    ) {
      const alpnList = alpn
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      tls = {
        enabled: true,
        serverName: sni.trim() || cleanServer,
        insecure,
        alpn: alpnList,
        fingerprint: fingerprint.trim() || undefined,
        realityPublicKey: realityPbk.trim() || undefined,
        realityShortId: realitySid.trim() || undefined,
        realitySpiderX: realitySpiderX.trim() || null,
        echConfigList: echConfigList.trim() || null,
        pinnedPeerCertSha256: pinnedCertSha256.trim() || null,
        verifyPeerCertByName: verifyPeerCertByName.trim() || null,
      };
    }

    let transport: TransportConfig | undefined;
    if (protocolSupportsTransport(protocol) && transportType !== "tcp") {
      const headers: Record<string, string> = {};
      if (transportType === "ws" && transportHost.trim()) {
        headers.Host = transportHost.trim();
      }
      let canonicalExtra: string | null = null;
      if (transportType === "xhttp" && xhttpExtra.trim()) {
        try {
          canonicalExtra = JSON.stringify(JSON.parse(xhttpExtra.trim()));
        } catch {
          canonicalExtra = xhttpExtra.trim();
        }
      }
      transport = {
        transportType,
        path: transportType === "grpc" ? undefined : transportPath.trim() || "/",
        host: transportHost.trim() || undefined,
        serviceName: transportType === "grpc" ? serviceName.trim() || undefined : undefined,
        mode: transportType === "xhttp" ? xhttpMode.trim() || "auto" : null,
        extra: canonicalExtra,
        headers,
      };
    }

    const parsedServerPorts =
      protocol === "hysteria2"
        ? serverPorts
            .split(/[,;]+/)
            .map((s) => s.trim().replace("-", ":"))
            .filter(Boolean)
        : [];
    const parsedUp = upMbps.trim() ? Number.parseInt(upMbps.trim(), 10) : undefined;
    const parsedDown = downMbps.trim() ? Number.parseInt(downMbps.trim(), 10) : undefined;
    const parsedMtu = wgMtu.trim() ? Number.parseInt(wgMtu.trim(), 10) : undefined;
    const parsedAlter = alterId.trim() ? Number.parseInt(alterId.trim(), 10) : 0;

    const payload: NodeIR = {
      id: initialNode?.id ?? "",
      protocol,
      remark: cleanRemark,
      server: cleanServer,
      port: effectivePort,
      group: cleanGroup,
      subscriptionId: initialNode?.subscriptionId ?? undefined,
      region: region.trim().toUpperCase() || "OTHER",
      uuid: uuid.trim() || undefined,
      username: username.trim() || undefined,
      password: password.trim() || undefined,
      socksVersion: protocol === "socks" ? socksVersion : undefined,
      httpPath: protocol === "http" && httpPath.trim() && httpPath.trim() !== "/" ? httpPath.trim() : undefined,
      httpHeaders: initialNode?.httpHeaders,
      method: protocol === "shadowsocks" ? method : undefined,
      flow: protocol === "vless" ? flow.trim() || undefined : undefined,
      vlessEncryption:
        protocol === "vless" &&
        vlessEncryption.trim() &&
        vlessEncryption.trim().toLowerCase() !== "none"
          ? vlessEncryption.trim()
          : null,
      alterId: protocol === "vmess" && Number.isFinite(parsedAlter) ? parsedAlter : undefined,
      security: protocol === "vmess" ? security : undefined,
      congestionControl: protocol === "tuic" ? congestionControl : undefined,
      upMbps: protocol === "hysteria2" && parsedUp && parsedUp > 0 ? parsedUp : undefined,
      downMbps: protocol === "hysteria2" && parsedDown && parsedDown > 0 ? parsedDown : undefined,
      obfsType: protocol === "hysteria2" ? obfsType.trim() || undefined : undefined,
      obfsPassword:
        protocol === "hysteria2" && obfsType.trim() ? obfsPassword.trim() || undefined : undefined,
      serverPorts: parsedServerPorts.length > 0 ? parsedServerPorts : undefined,
      hopInterval: protocol === "hysteria2" ? hopInterval.trim() || undefined : undefined,
      wgPrivateKey: protocol === "wireguard" ? wgPrivateKey.trim() || undefined : undefined,
      wgPeerPublicKey: protocol === "wireguard" ? wgPeerPublicKey.trim() || undefined : undefined,
      wgPresharedKey: protocol === "wireguard" ? wgPresharedKey.trim() || undefined : undefined,
      wgLocalAddress:
        protocol === "wireguard"
          ? wgLocalAddress
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : [],
      wgMtu: protocol === "wireguard" && parsedMtu && parsedMtu > 0 ? parsedMtu : undefined,
      wgReserved: initialNode?.wgReserved,
      tls,
      transport,
      detour: initialNode?.detour,
      realDelayMs: initialNode?.realDelayMs ?? null,
      exitIp: initialNode?.exitIp ?? null,
      rawUri: undefined,
      createdAt: initialNode?.createdAt ?? "",
    };

    await onSubmit(payload);
  };

  const renderFieldError = (field: string) =>
    showError(field) ? (
      <p
        id={`err-${field}`}
        className="mt-1 flex items-center gap-1 text-[11px]"
        style={{ color: "var(--danger-text)" }}
      >
        <AlertCircle className="h-3 w-3 shrink-0" strokeWidth={1.6} />
        <span>{errors[field]}</span>
      </p>
    ) : null;

  return (
    <form onSubmit={(e) => void handleFormSubmit(e)} noValidate className="space-y-3.5">
      {/* Row 1: Protocol + Group + Region */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div className="space-y-1">
          <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
            {dict.nodes.manualProto}
          </label>
          <select
            value={protocol}
            onChange={(e) => handleProtocolChange(e.target.value as Protocol)}
            className="ui-select h-8 w-full px-2.5 text-[12px]"
          >
            {ALL_PROTOCOLS.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1">
          <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
            {dict.nodes.groupNameLabel}
          </label>
          <input
            type="text"
            list="bypax-node-groups-datalist"
            value={group}
            onChange={(e) => setGroup(e.target.value)}
            placeholder={dict.nodes.manualDefaultGroup}
            className="ui-input h-8 w-full px-2.5 text-[12px]"
          />
          <datalist id="bypax-node-groups-datalist">
            {existingGroups.map((g) => (
              <option key={g} value={g} />
            ))}
          </datalist>
        </div>

        <div className="space-y-1">
          <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
            {dict.nodes.manualRegion}
          </label>
          <input
            type="text"
            maxLength={6}
            value={region}
            onChange={(e) => setRegion(e.target.value.toUpperCase())}
            placeholder={dict.nodes.manualRegionPh}
            className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
          />
        </div>
      </div>

      {/* Row 2: Remark + Server + Port */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
        <div className="space-y-1 sm:col-span-4">
          <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
            {dict.nodes.manualRemark}
          </label>
          <input
            type="text"
            value={remark}
            onChange={(e) => setRemark(e.target.value)}
            placeholder={dict.nodes.manualRemarkPh}
            className="ui-input h-8 w-full px-2.5 text-[12px]"
          />
        </div>

        <div className="space-y-1 sm:col-span-5">
          <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
            {dict.nodes.manualServer} <span style={{ color: "var(--danger-text)" }}>*</span>
          </label>
          <input
            type="text"
            required
            value={server}
            onChange={(e) => setServer(e.target.value)}
            onBlur={() => markTouched("server")}
            aria-invalid={showError("server")}
            aria-describedby={showError("server") ? "err-server" : undefined}
            placeholder="proxy.example.com / 198.51.100.10"
            className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
          />
          {renderFieldError("server")}
        </div>

        <div className="space-y-1 sm:col-span-3">
          <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
            {dict.nodes.manualPort} <span style={{ color: "var(--danger-text)" }}>*</span>
          </label>
          <input
            type="number"
            min={1}
            max={65535}
            required
            value={port}
            onChange={(e) => setPort(e.target.value)}
            onBlur={() => markTouched("port")}
            aria-invalid={showError("port")}
            aria-describedby={showError("port") ? "err-port" : undefined}
            className="ui-input h-8 w-full px-2.5 font-mono text-[12px] num-tabular"
          />
          {renderFieldError("port")}
        </div>
      </div>

      {/* Protocol-specific credentials & parameters */}
      {(protocol === "http" || protocol === "socks") && (
        <div className="grid grid-cols-1 gap-2.5 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              {dict.nodes.manualUsername}
            </label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder={dict.nodes.manualOptional}
              className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              {dict.nodes.manualPassword}
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={dict.nodes.manualOptional}
              className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
            />
          </div>
          {protocol === "http" && (
            <div className="space-y-1 sm:col-span-2">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                {dict.nodes.manualHttpPath}
              </label>
              <input
                type="text"
                value={httpPath}
                onChange={(e) => setHttpPath(e.target.value)}
                placeholder="/ (optional)"
                className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
              />
            </div>
          )}
          {protocol === "socks" && (
            <div className="space-y-1 sm:col-span-2">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                {dict.nodes.manualSocksVer}
              </label>
              <select
                value={socksVersion}
                onChange={(e) => setSocksVersion(e.target.value)}
                className="ui-select h-8 w-full px-2.5 font-mono text-[12px]"
              >
                <option value="5">SOCKS5</option>
                <option value="4a">SOCKS4a</option>
                <option value="4">SOCKS4</option>
              </select>
            </div>
          )}
        </div>
      )}

      {(protocol === "vless" || protocol === "vmess" || protocol === "tuic") && (
        <div className="grid grid-cols-1 gap-2.5 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 sm:grid-cols-2">
          <div className="space-y-1 sm:col-span-2">
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              UUID <span style={{ color: "var(--danger-text)" }}>*</span>
            </label>
            <input
              type="text"
              required
              value={uuid}
              onChange={(e) => setUuid(e.target.value)}
              onBlur={() => markTouched("uuid")}
              aria-invalid={showError("uuid")}
              aria-describedby={showError("uuid") ? "err-uuid" : undefined}
              placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
            />
            {renderFieldError("uuid")}
          </div>

          {protocol === "vless" && (
            <>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  Flow
                </label>
                <input
                  type="text"
                  value={flow}
                  onChange={(e) => setFlow(e.target.value)}
                  placeholder="xtls-rprx-vision (optional)"
                  className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  {dict.nodes.manualVlessEnc}
                </label>
                <input
                  type="text"
                  value={vlessEncryption}
                  onChange={(e) => setVlessEncryption(e.target.value)}
                  placeholder="none (optional)"
                  className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
                />
              </div>
            </>
          )}

          {protocol === "vmess" && (
            <>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  {dict.nodes.manualSecurity}
                </label>
                <select
                  value={security}
                  onChange={(e) => setSecurity(e.target.value)}
                  className="ui-select h-8 w-full px-2.5 font-mono text-[12px]"
                >
                  <option value="auto">auto</option>
                  <option value="aes-128-gcm">aes-128-gcm</option>
                  <option value="chacha20-poly1305">chacha20-poly1305</option>
                  <option value="none">none</option>
                </select>
              </div>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  Alter ID
                </label>
                <input
                  type="number"
                  min={0}
                  max={65535}
                  value={alterId}
                  onChange={(e) => setAlterId(e.target.value)}
                  className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
                />
              </div>
            </>
          )}

          {protocol === "tuic" && (
            <>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  {dict.nodes.manualPassword}
                </label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  {dict.nodes.manualCongestion}
                </label>
                <select
                  value={congestionControl}
                  onChange={(e) => setCongestionControl(e.target.value)}
                  className="ui-select h-8 w-full px-2.5 font-mono text-[12px]"
                >
                  <option value="bbr">bbr</option>
                  <option value="cubic">cubic</option>
                  <option value="new_reno">new_reno</option>
                </select>
              </div>
            </>
          )}
        </div>
      )}

      {(protocol === "trojan" ||
        protocol === "shadowsocks" ||
        protocol === "hysteria2" ||
        protocol === "anytls") && (
        <div className="grid grid-cols-1 gap-2.5 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 sm:grid-cols-2">
          {protocol === "shadowsocks" && (
            <div className="space-y-1">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                {dict.nodes.manualMethod}
              </label>
              <select
                value={method}
                onChange={(e) => setMethod(e.target.value)}
                className="ui-select h-8 w-full px-2.5 font-mono text-[12px]"
              >
                {SS_METHODS.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className={`space-y-1 ${protocol === "shadowsocks" ? "" : "sm:col-span-2"}`}>
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              {dict.nodes.manualPassword} <span style={{ color: "var(--danger-text)" }}>*</span>
            </label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onBlur={() => markTouched("password")}
              aria-invalid={showError("password")}
              aria-describedby={showError("password") ? "err-password" : undefined}
              className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
            />
            {renderFieldError("password")}
          </div>

          {protocol === "hysteria2" && (
            <>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  Obfs
                </label>
                <select
                  value={obfsType}
                  onChange={(e) => setObfsType(e.target.value)}
                  className="ui-select h-8 w-full px-2.5 font-mono text-[12px]"
                >
                  <option value="">none</option>
                  <option value="salamander">salamander</option>
                </select>
              </div>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  Obfs Password
                </label>
                <input
                  type="text"
                  disabled={!obfsType}
                  value={obfsPassword}
                  onChange={(e) => setObfsPassword(e.target.value)}
                  className="ui-input h-8 w-full px-2.5 font-mono text-[12px] disabled:opacity-50"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  Up / Down Mbps
                </label>
                <div className="grid grid-cols-2 gap-1.5">
                  <input
                    type="number"
                    min={1}
                    value={upMbps}
                    onChange={(e) => setUpMbps(e.target.value)}
                    placeholder="Up"
                    className="ui-input h-8 w-full px-2 font-mono text-[12px]"
                  />
                  <input
                    type="number"
                    min={1}
                    value={downMbps}
                    onChange={(e) => setDownMbps(e.target.value)}
                    placeholder="Down"
                    className="ui-input h-8 w-full px-2 font-mono text-[12px]"
                  />
                </div>
              </div>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  Port Hopping / Interval
                </label>
                <div className="grid grid-cols-2 gap-1.5">
                  <input
                    type="text"
                    value={serverPorts}
                    onChange={(e) => setServerPorts(e.target.value)}
                    placeholder="20000:30000"
                    className="ui-input h-8 w-full px-2 font-mono text-[11.5px]"
                  />
                  <input
                    type="text"
                    value={hopInterval}
                    onChange={(e) => setHopInterval(e.target.value)}
                    placeholder="30s"
                    className="ui-input h-8 w-full px-2 font-mono text-[11.5px]"
                  />
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {protocol === "wireguard" && (
        <div className="grid grid-cols-1 gap-2.5 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 sm:grid-cols-2">
          <div className="space-y-1 sm:col-span-2">
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              Private Key <span style={{ color: "var(--danger-text)" }}>*</span>
            </label>
            <input
              type="password"
              required
              value={wgPrivateKey}
              onChange={(e) => setWgPrivateKey(e.target.value)}
              onBlur={() => markTouched("wgPrivateKey")}
              aria-invalid={showError("wgPrivateKey")}
              className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
            />
            {renderFieldError("wgPrivateKey")}
          </div>
          <div className="space-y-1 sm:col-span-2">
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              Peer Public Key <span style={{ color: "var(--danger-text)" }}>*</span>
            </label>
            <input
              type="text"
              required
              value={wgPeerPublicKey}
              onChange={(e) => setWgPeerPublicKey(e.target.value)}
              onBlur={() => markTouched("wgPeerPublicKey")}
              aria-invalid={showError("wgPeerPublicKey")}
              className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
            />
            {renderFieldError("wgPeerPublicKey")}
          </div>
          <div className="space-y-1">
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              Local Address
            </label>
            <input
              type="text"
              value={wgLocalAddress}
              onChange={(e) => setWgLocalAddress(e.target.value)}
              placeholder="10.0.0.2/32"
              className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
            />
          </div>
          <div className="space-y-1">
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              Preshared Key / MTU
            </label>
            <div className="grid grid-cols-3 gap-1.5">
              <input
                type="password"
                value={wgPresharedKey}
                onChange={(e) => setWgPresharedKey(e.target.value)}
                placeholder="PSK"
                className="ui-input col-span-2 h-8 px-2 font-mono text-[12px]"
              />
              <input
                type="number"
                value={wgMtu}
                onChange={(e) => setWgMtu(e.target.value)}
                placeholder="1280"
                className="ui-input h-8 px-2 font-mono text-[12px]"
              />
            </div>
          </div>
        </div>
      )}

      {/* Transport (VLESS / VMess / Trojan) */}
      {protocolSupportsTransport(protocol) && (
        <div className="grid grid-cols-1 gap-2.5 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3 sm:grid-cols-3">
          <div className="space-y-1">
            <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
              {dict.nodes.manualTransport}
            </label>
            <select
              value={transportType}
              onChange={(e) => setTransportType(e.target.value)}
              className="ui-select h-8 w-full px-2.5 font-mono text-[12px]"
            >
              <option value="tcp">TCP</option>
              <option value="ws">WebSocket (ws)</option>
              <option value="grpc">gRPC</option>
              <option value="httpupgrade">HTTPUpgrade</option>
              <option value="xhttp">XHTTP (SplitHTTP)</option>
            </select>
          </div>
          {transportType !== "tcp" && transportType !== "grpc" && (
            <>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  Path
                </label>
                <input
                  type="text"
                  value={transportPath}
                  onChange={(e) => setTransportPath(e.target.value)}
                  placeholder={transportType === "xhttp" ? "/xhttp" : "/ws"}
                  className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  Host
                </label>
                <input
                  type="text"
                  value={transportHost}
                  onChange={(e) => setTransportHost(e.target.value)}
                  placeholder="cdn.example.com"
                  className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
                />
              </div>
            </>
          )}
          {transportType === "xhttp" && (
            <>
              <div className="space-y-1">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  {dict.nodes.manualXhttpMode}
                </label>
                <select
                  value={xhttpMode}
                  onChange={(e) => setXhttpMode(e.target.value)}
                  className="ui-select h-8 w-full px-2.5 font-mono text-[12px]"
                >
                  <option value="auto">auto</option>
                  <option value="packet-up">packet-up</option>
                  <option value="stream-up">stream-up</option>
                  <option value="stream-one">stream-one</option>
                </select>
              </div>
              <div className="space-y-1 sm:col-span-2">
                <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                  {dict.nodes.manualXhttpExtra}
                </label>
                <input
                  type="text"
                  value={xhttpExtra}
                  onChange={(e) => setXhttpExtra(e.target.value)}
                  onBlur={() => markTouched("xhttpExtra")}
                  aria-invalid={showError("xhttpExtra")}
                  aria-describedby={showError("xhttpExtra") ? "err-xhttpExtra" : undefined}
                  placeholder='{"noGRPCHeader":true}'
                  className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                />
                {renderFieldError("xhttpExtra")}
              </div>
            </>
          )}
          {transportType === "grpc" && (
            <div className="space-y-1 sm:col-span-2">
              <label className="block text-[11.5px] font-medium text-[var(--text-primary)]">
                Service Name
              </label>
              <input
                type="text"
                value={serviceName}
                onChange={(e) => setServiceName(e.target.value)}
                placeholder="grpc-svc"
                className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
              />
            </div>
          )}
        </div>
      )}

      {/* TLS / REALITY section */}
      {protocolSupportsTls(protocol) && (
        <div className="space-y-2.5 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-3">
          <div className="flex items-center justify-between gap-2">
            <label className="flex items-center gap-2 text-[12px] font-medium text-[var(--text-primary)] cursor-pointer">
              <input
                type="checkbox"
                checked={tlsEnabled || protocolRequiresTls(protocol)}
                disabled={protocolRequiresTls(protocol)}
                onChange={(e) => setTlsEnabled(e.target.checked)}
                className="h-3.5 w-3.5 accent-[var(--accent-primary)]"
              />
              <span>
                {protocol === "http" ? dict.nodes.manualEnableHttps : dict.nodes.manualEnableTls}
              </span>
            </label>
            {(tlsEnabled || protocolRequiresTls(protocol)) && (
              <label className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={insecure}
                  onChange={(e) => setInsecure(e.target.checked)}
                  className="h-3.5 w-3.5 accent-[var(--accent-primary)]"
                />
                <span>{dict.nodes.manualInsecure}</span>
              </label>
            )}
          </div>

          {(tlsEnabled || protocolRequiresTls(protocol)) && (
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                  SNI
                </label>
                <input
                  type="text"
                  value={sni}
                  onChange={(e) => setSni(e.target.value)}
                  placeholder={server || "example.com"}
                  className="ui-input h-8 w-full px-2.5 font-mono text-[12px]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                  ALPN / uTLS Fingerprint
                </label>
                <div className="grid grid-cols-2 gap-1.5">
                  <input
                    type="text"
                    value={alpn}
                    onChange={(e) => setAlpn(e.target.value)}
                    placeholder="h2,http/1.1"
                    className="ui-input h-8 px-2 font-mono text-[11.5px]"
                  />
                  <input
                    type="text"
                    value={fingerprint}
                    onChange={(e) => setFingerprint(e.target.value)}
                    placeholder="chrome"
                    className="ui-input h-8 px-2 font-mono text-[11.5px]"
                  />
                </div>
              </div>
              {protocol === "vless" && (
                <>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                      REALITY Public Key (pbk)
                    </label>
                    <input
                      type="text"
                      value={realityPbk}
                      onChange={(e) => setRealityPbk(e.target.value)}
                      placeholder={dict.nodes.manualOptional}
                      className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                      REALITY Short ID (sid)
                    </label>
                    <input
                      type="text"
                      value={realitySid}
                      onChange={(e) => setRealitySid(e.target.value)}
                      placeholder={dict.nodes.manualOptional}
                      className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                    />
                  </div>
                  <div className="space-y-1 sm:col-span-2">
                    <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                      {dict.nodes.manualSpiderX}
                    </label>
                    <input
                      type="text"
                      value={realitySpiderX}
                      onChange={(e) => setRealitySpiderX(e.target.value)}
                      placeholder="/ (optional)"
                      className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                    />
                  </div>
                </>
              )}
              <div className="space-y-1 sm:col-span-2">
                <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                  {dict.nodes.manualEchConfig}
                </label>
                <input
                  type="text"
                  value={echConfigList}
                  onChange={(e) => setEchConfigList(e.target.value)}
                  placeholder="cloudflare-ech.com+https://1.1.1.1/dns-query"
                  className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                  {dict.nodes.manualCertPin}
                </label>
                <input
                  type="text"
                  value={pinnedCertSha256}
                  onChange={(e) => setPinnedCertSha256(e.target.value)}
                  placeholder={dict.nodes.manualOptional}
                  className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-[var(--text-secondary)]">
                  {dict.nodes.manualVerifyCertName}
                </label>
                <input
                  type="text"
                  value={verifyPeerCertByName}
                  onChange={(e) => setVerifyPeerCertByName(e.target.value)}
                  placeholder={dict.nodes.manualOptional}
                  className="ui-input h-8 w-full px-2.5 font-mono text-[11.5px]"
                />
              </div>
            </div>
          )}
        </div>
      )}

      {(transportType === "xhttp" ||
        echConfigList.trim().length > 0 ||
        (protocol === "vless" &&
          vlessEncryption.trim().length > 0 &&
          vlessEncryption.trim().toLowerCase() !== "none")) && (
        <div className="flex items-center gap-2 rounded-[9px] border border-[var(--border-hairline)] bg-[var(--accent-soft)] px-3 py-1.5 text-[11.5px] font-medium text-[var(--accent-focus)]">
          <span>{dict.nodes.manualXrayBadgeHint}</span>
        </div>
      )}

      <div className="flex items-center justify-end gap-2 pt-1">
        <button type="button" onClick={onCancel} className="ui-btn-secondary">
          {dict.nodes.cancel}
        </button>
        <button type="submit" disabled={saving} className="ui-btn-primary">
          {isEditing ? dict.nodes.manualSaveEdit : dict.nodes.manualSubmit}
        </button>
      </div>
    </form>
  );
}
