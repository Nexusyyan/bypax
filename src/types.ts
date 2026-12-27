export type Protocol =
  | "vless"
  | "vmess"
  | "trojan"
  | "shadowsocks"
  | "hysteria2"
  | "tuic"
  | "anytls"
  | "wireguard"
  | "http"
  | "socks";

export type RouteMode = "rule" | "global" | "direct";
export type CaptureMode = "off" | "apps" | "tun";
export type ServiceMode = "off" | "auto" | "service" | "elevated_worker";
export type DomainOverrideAction = "proxy" | "direct" | "reject";
export type PlatformKind = "windows" | "macos" | "linux";
export type RuntimeKind = "desktop" | "router";
export type NavTab =
  | "gateway"
  | "nodes"
  | "chains"
  | "apps"
  | "routing"
  | "dns"
  | "monitor"
  | "core"
  | "settings";
export type OutboundGroupKind = "selector" | "urltest" | "auto_selector" | "fallback";
export type Locale = "zh-CN" | "en";
export type ThemeMode = "system" | "light" | "dark";
export type NodeSubGroupMode = "none" | "machine" | "server" | "region" | "protocol" | "custom";

export interface TlsConfig {
  enabled: boolean;
  serverName?: string;
  insecure: boolean;
  alpn: string[];
  fingerprint?: string;
  realityPublicKey?: string;
  realityShortId?: string;
  realitySpiderX?: string | null;
  echConfigList?: string | null;
  pinnedPeerCertSha256?: string | null;
  verifyPeerCertByName?: string | null;
}

export interface TransportConfig {
  transportType: string;
  path?: string;
  host?: string;
  serviceName?: string;
  mode?: string | null;
  extra?: string | null;
  headers: Record<string, string>;
}

export interface ExitIpInfo {
  ip: string;
  countryCode?: string | null;
  country?: string | null;
  region?: string | null;
  city?: string | null;
  isp?: string | null;
  asn?: string | null;
  org?: string | null;
  ipType?: string | null;
  provider: string;
  checkedAt: number;
}

export interface SpeedTestInfo {
  downMbps?: number | null;
  upMbps?: number | null;
  peakDownMbps?: number | null;
  peakUpMbps?: number | null;
  pingMs?: number | null;
  jitterMs?: number | null;
  downBytes: number;
  upBytes: number;
  provider: string;
  colo?: string | null;
  uploadSkipped?: boolean;
  testedAt: number;
}

export type SpeedTestProviderId = "auto" | "cloudflare" | "cachefly" | "custom";
export type SpeedTestPresetId = "fast" | "standard" | "deep";
export type SpeedTestPhase =
  | "prepare"
  | "ping"
  | "download"
  | "upload"
  | "done"
  | "cancelled"
  | "error";

export interface SpeedTestStepDurations {
  prepare?: number | null;
  ping?: number | null;
  download?: number | null;
  upload?: number | null;
}

export interface SpeedTestSamplePoint {
  offsetMs: number;
  phase: "download" | "upload" | string;
  mbps: number;
}

export interface SpeedTestQueueItem {
  targetId: string;
  label: string;
  region?: string | null;
  protocol?: string | null;
  state: "pending" | "running" | "done" | "failed" | "cancelled" | string;
  downMbps?: number | null;
  upMbps?: number | null;
  peakDownMbps?: number | null;
  peakUpMbps?: number | null;
  pingMs?: number | null;
  jitterMs?: number | null;
  downBytes: number;
  upBytes: number;
  provider?: string | null;
  colo?: string | null;
  uploadSkipped?: boolean;
  uploadSkipReason?: string | null;
  elapsedMs?: number | null;
  error?: string | null;
}

export interface SpeedTestLogEntry {
  offsetMs: number;
  level: "info" | "ok" | "warn" | "error" | string;
  message: string;
}

export interface SpeedTestProgressEvent {
  runId: string;
  phase: SpeedTestPhase | string;
  elapsedMs: number;
  stepDurationsMs: SpeedTestStepDurations;
  targetId: string;
  targetLabel: string;
  targetRegion?: string | null;
  targetProtocol?: string | null;
  provider: string;
  preset: string;
  threads: number;
  colo?: string | null;
  pingMs?: number | null;
  jitterMs?: number | null;
  liveDownMbps?: number | null;
  avgDownMbps?: number | null;
  peakDownMbps?: number | null;
  liveUpMbps?: number | null;
  avgUpMbps?: number | null;
  peakUpMbps?: number | null;
  downBytes: number;
  upBytes: number;
  uploadSkipped: boolean;
  uploadSkipReason?: string | null;
  samples: SpeedTestSamplePoint[];
  queueIndex: number;
  queueTotal: number;
  queue: SpeedTestQueueItem[];
  latestLog?: SpeedTestLogEntry | null;
  error?: string | null;
}

export interface SpeedTestSessionState {
  runId: string;
  targetIds: string[];
  startedAtClientMs: number;
  phase: SpeedTestPhase | string;
  phaseStartedAtClientMs: number;
  elapsedMs: number;
  stepDurationsMs: SpeedTestStepDurations;
  targetId: string;
  targetLabel: string;
  targetRegion?: string | null;
  targetProtocol?: string | null;
  provider: string;
  preset: SpeedTestPresetId | string;
  threads: number;
  downloadOnly: boolean;
  colo?: string | null;
  pingMs?: number | null;
  jitterMs?: number | null;
  liveDownMbps?: number | null;
  avgDownMbps?: number | null;
  peakDownMbps?: number | null;
  liveUpMbps?: number | null;
  avgUpMbps?: number | null;
  peakUpMbps?: number | null;
  downBytes: number;
  upBytes: number;
  uploadSkipped: boolean;
  uploadSkipReason?: string | null;
  samples: SpeedTestSamplePoint[];
  queueIndex: number;
  queueTotal: number;
  queue: SpeedTestQueueItem[];
  logs: SpeedTestLogEntry[];
  errorMessage?: string | null;
}

export interface SpeedTestRunResult {
  runId: string;
  cancelled: boolean;
  elapsedMs: number;
  results: SpeedTestQueueItem[];
}

export interface NodeIR {
  id: string;
  protocol: Protocol;
  remark: string;
  server: string;
  port: number;
  group: string;
  subscriptionId?: string | null;
  region: string;
  uuid?: string;
  username?: string;
  password?: string;
  socksVersion?: string;
  httpPath?: string;
  httpHeaders?: Record<string, string>;
  method?: string;
  flow?: string;
  vlessEncryption?: string | null;
  alterId?: number;
  security?: string;
  congestionControl?: string;
  upMbps?: number;
  downMbps?: number;
  obfsType?: string;
  obfsPassword?: string;
  serverPorts?: string[];
  hopInterval?: string;
  wgPrivateKey?: string;
  wgPeerPublicKey?: string;
  wgPresharedKey?: string;
  wgLocalAddress: string[];
  wgMtu?: number;
  wgReserved?: number[];
  tls?: TlsConfig;
  transport?: TransportConfig;
  detour?: string;
  realDelayMs?: number | null;
  exitIp?: ExitIpInfo | null;
  speedTest?: SpeedTestInfo | null;
  rawUri?: string;
  managedBy?: string | null;
  createdAt: string;
}

export interface OutboundGroup {
  id: string;
  name: string;
  kind: OutboundGroupKind;
  members: string[];
  defaultMember?: string | null;
  machineId?: string | null;
  lane?: string | null;
  region?: string | null;
  urltestUrl?: string | null;
  interval?: string | null;
  tolerance?: number | null;
  autoFailback?: boolean;
  managedBy?: string | null;
}

export interface GroupMutationResult {
  groups: OutboundGroup[];
  compiled: CompileOutput;
}

export interface ProxyChain {
  id: string;
  name: string;
  hops: string[];
  enabled: boolean;
  realDelayMs?: number | null;
  exitIp?: ExitIpInfo | null;
  speedTest?: SpeedTestInfo | null;
  description?: string | null;
  createdAt: string;
}

export interface MissingChainWarning {
  chainId: string;
  chainName: string;
  missingHopIds: string[];
}

export interface ChainMutationResult {
  chains: ProxyChain[];
  compiled: CompileOutput;
}

export interface SubscriptionGroup {
  id: string;
  name: string;
  url: string;
  autoUpdateHours: number;
  lastUpdated?: string | null;
  nodeCount: number;
  groupBy?: NodeSubGroupMode | string | null;
  groupRule?: string | null;
  userAgent?: string | null;
}

export interface SubscriptionNodeSummary {
  id: string;
  remark: string;
  protocol: Protocol;
  server: string;
  port: number;
  region: string;
}

export interface SubscriptionFieldDiff {
  field: string;
  before: string;
  after: string;
}

export interface SubscriptionNodeChange {
  nodeId: string;
  before: SubscriptionNodeSummary;
  after: SubscriptionNodeSummary;
  changes: SubscriptionFieldDiff[];
}

export interface SubscriptionAffectedReference {
  kind: "main_exit" | "routing_rule" | "app_rule" | "proxy_chain" | "inbound_port" | "dns_detour" | string;
  targetId: string;
  targetName: string;
  nodeId: string;
  nodeRemark: string;
  impact: "removed" | "changed" | string;
}

export interface LegacySubscriptionCandidate {
  id: string;
  name: string;
  url: string;
  nodeCount: number;
}

export interface LegacySubscriptionAmbiguity {
  groupName: string;
  unownedNodeCount: number;
  candidates: LegacySubscriptionCandidate[];
}

export interface SubscriptionRefreshPreview {
  previewToken: string;
  subscriptionId: string;
  subscriptionName: string;
  baseRevision: string;
  fetchedVia?: string | null;
  totalIncoming: number;
  unchangedCount: number;
  added: SubscriptionNodeSummary[];
  removed: SubscriptionNodeSummary[];
  changed: SubscriptionNodeChange[];
  affectedReferences: SubscriptionAffectedReference[];
  requiresLegacyDisambiguation: boolean;
  legacyAmbiguity?: LegacySubscriptionAmbiguity | null;
  warnings: string[];
}

export interface SubscriptionUndoInfo {
  subscriptionId: string;
  savedAt: string;
  previousNodeCount: number;
}

export interface SubscriptionCommitResult {
  subscription: SubscriptionGroup;
  undoInfo: SubscriptionUndoInfo;
  appliedNodes: number;
}

export interface SubscriptionUndoResult {
  subscription: SubscriptionGroup;
  restoredNodes: number;
  restoredMainNodeId?: string | null;
}

export type RouteCaseStatus = "pass" | "fail" | "unknown" | "not_run";

export interface RouteRegressionCase {
  id: string;
  name: string;
  processName?: string | null;
  exePath?: string | null;
  ancestorName?: string | null;
  targetHost: string;
  targetPort: number;
  protocol: string;
  expectedTarget: string;
  notes?: string | null;
  createdAt: string;
  updatedAt: string;
  lastStatus?: RouteCaseStatus | null;
  lastActualTarget?: string | null;
  lastMatchedRuleId?: string | null;
  lastMatchedRuleName?: string | null;
  lastRunAt?: string | null;
}

export interface RouteRegressionCaseResult {
  caseId: string;
  caseName: string;
  status: RouteCaseStatus;
  changed: boolean;
  previousStatus?: RouteCaseStatus | null;
  previousActualTarget?: string | null;
  previousMatchedRuleName?: string | null;
  expectedTarget: string;
  expectedLabel: string;
  actualTarget?: string | null;
  actualLabel: string;
  matchedLayer: string;
  matchedRuleId?: string | null;
  matchedRuleName?: string | null;
  matchedBy: string;
  unknownReason?: string | null;
  traceSteps: string[];
}

export interface RouteRegressionRunReport {
  ranAt: string;
  total: number;
  passed: number;
  failed: number;
  unknown: number;
  changed: number;
  results: RouteRegressionCaseResult[];
}

export interface BatchAssignRoutingPayload {
  mainNodeId?: string;
  dnsRemoteDetour?: string;
  routingRules?: SimpleRoutingRule[];
  appRules?: AppProxyRule[];
  inboundPorts?: InboundPort[];
}

export interface InboundPort {
  id: string;
  port: number;
  note: string;
  noteEn: string;
  target: string;
  enabled: boolean;
  allowLan: boolean;
  listenAddr?: string | null;
  protocol?: string;
  username?: string | null;
  password?: string | null;
  bypassRouteMode?: boolean;
  exportToClients?: boolean;
  machineId?: string | null;
  lane?: string | null;
  managedBy?: string | null;
}

export interface SimpleRoutingRule {
  id: string;
  title: string;
  titleEn: string;
  description: string;
  patterns: string[];
  domainKeywords?: string[];
  ipCidrs?: string[];
  processNames: string[];
  protocols?: string[];
  ruleSet?: string | null;
  target: string;
  enabled: boolean;
  priority: number;
}

export interface RulePresetSpec {
  id: string;
  category: string;
  title: string;
  titleEn: string;
  description: string;
  patterns: string[];
  processNames: string[];
  ruleSet?: string | null;
  defaultTarget: string;
  defaultPriority: number;
}

export interface RuleSetStatus {
  tag: string;
  cachedLocally: boolean;
  bytes: number;
  fallbackMode: boolean;
}

export type RuleSetSyncPhase =
  | "collect"
  | "channel"
  | "download"
  | "verify"
  | "reload"
  | "done"
  | "cancelled"
  | "error";

export type RuleSetSyncItemState =
  | "pending"
  | "downloading"
  | "verifying"
  | "updated"
  | "fallback"
  | "failed"
  | "cancelled";

export interface RuleSetSyncStepDurations {
  collect?: number | null;
  channel?: number | null;
  download?: number | null;
  verify?: number | null;
  reload?: number | null;
}

export interface RuleSetSyncItemSnapshot {
  tag: string;
  state: RuleSetSyncItemState | string;
  bytes: number;
  previousBytes: number;
  srsVersion?: number | null;
  mirror?: string | null;
  via?: string | null;
  elapsedMs?: number | null;
  attempts: number;
  error?: string | null;
}

export interface RuleSetSyncLogEntry {
  offsetMs: number;
  level: "info" | "ok" | "warn" | "error" | string;
  tag?: string | null;
  message: string;
}

export interface RuleSetSyncProgressEvent {
  runId: string;
  phase: RuleSetSyncPhase | string;
  elapsedMs: number;
  stepDurationsMs: RuleSetSyncStepDurations;
  total: number;
  completed: number;
  succeeded: number;
  fallbackCount: number;
  failedCount: number;
  totalBytes: number;
  currentTag?: string | null;
  activeChannel: string;
  activeMirror?: string | null;
  cacheDir: string;
  coreRunning: boolean;
  reloaded?: boolean | null;
  items: RuleSetSyncItemSnapshot[];
  latestLog?: RuleSetSyncLogEntry | null;
}

export interface RuleSetSyncSessionState {
  runId: string;
  startedAtClientMs: number;
  phase: RuleSetSyncPhase | string;
  phaseStartedAtClientMs: number;
  elapsedMs: number;
  stepDurationsMs: RuleSetSyncStepDurations;
  total: number;
  completed: number;
  succeeded: number;
  fallbackCount: number;
  failedCount: number;
  totalBytes: number;
  currentTag?: string | null;
  activeChannel: string;
  activeMirror?: string | null;
  cacheDir: string;
  coreRunning: boolean;
  reloaded?: boolean | null;
  items: RuleSetSyncItemSnapshot[];
  logs: RuleSetSyncLogEntry[];
  errorMessage?: string | null;
}

export interface SyncRuleSetsResult {
  statuses: RuleSetStatus[];
  compiled: CompileOutput;
  runId?: string;
  cancelled?: boolean;
  total?: number;
  succeeded?: number;
  fallbackCount?: number;
  failedCount?: number;
  totalBytes?: number;
  elapsedMs?: number;
  reloaded?: boolean;
}

export interface ApplyStrategyResult {
  rules: SimpleRoutingRule[];
  ruleSets: RuleSetStatus[];
  compiled: CompileOutput;
}

export interface RouteTestResult {
  input: string;
  normalizedHost: string;
  isIp: boolean;
  isPrivateIp: boolean;
  routeMode: RouteMode;
  matchedRuleId?: string | null;
  matchedRuleTitle?: string | null;
  matchedBy: string;
  target: string;
  resolvedExitKind: string;
  resolvedExitLabel: string;
  resolvedNodeId?: string | null;
  resolvedNodeRegion?: string | null;
  dnsServer: string;
  dnsReason: string;
}

export interface DnsRuleItem {
  id: string;
  title: string;
  domains: string[];
  ruleSet?: string | null;
  server: string;
  enabled: boolean;
}

export interface DnsHostEntry {
  domain: string;
  ips: string[];
}

export interface DomainOverride {
  pattern: string;
  action: DomainOverrideAction;
}

export interface AppProxyRule {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  presetId?: string | null;
  processNames: string[];
  pathPrefixes: string[];
  pathContains: string[];
  macBundlePaths: string[];
  ignoredExternalChildren: string[];
  includeChildren: boolean;
  domains: DomainOverride[];
  dstCidrs: string[];
  dstPorts: number[];
  protocols: string[];
  target: string;
}

export interface MissingAppTargetWarning {
  ruleId: string;
  ruleName: string;
  originalTarget: string;
  fallbackTarget: string;
}

export interface AppPresetStatus {
  id: string;
  name: string;
  category: string;
  description: string;
  processNames: string[];
  pathContains: string[];
  macBundlePaths: string[];
  includeChildren: boolean;
  installed: boolean;
  runningCount: number;
  detectedPaths: string[];
  enabled: boolean;
  ruleId?: string | null;
  target: string;
}

export interface AppRuleTestQuery {
  processName?: string;
  exePath?: string;
  host?: string;
  dstIp?: string;
  dstPort?: number;
  protocol?: string;
}

export interface AppRuleTestTrace {
  step1ProcessMatch: string;
  step2DomainOverride: string;
  step3FinalExit: string;
  matchedRuleId?: string | null;
  matchedRuleName?: string | null;
  matchedViaAncestor?: string | null;
  matchedDomainPattern?: string | null;
  domainOverrideAction?: string | null;
  finalAction: string;
  finalTarget: string;
  resolvedLabel: string;
  bypassedToRouting: boolean;
}

export interface ProcessInfoDto {
  pid: number;
  parentPid: number;
  name: string;
  exePath?: string | null;
  ancestorChain: string[];
  matchedRuleId?: string | null;
  matchedRuleName?: string | null;
}

export interface InstalledAppItem {
  name: string;
  path: string;
  processName: string;
  bundlePath?: string | null;
}

export interface ExternalChildInfo {
  pid: number;
  name: string;
  exePath: string;
}

export interface ExternalChildAlert {
  ruleId: string;
  ruleName: string;
  appName: string;
  children: ExternalChildInfo[];
}

export interface PrivilegedServiceStatus {
  platform: PlatformKind | string;
  mode: ServiceMode | string;
  installed: boolean;
  running: boolean;
  connected: boolean;
  elevated: boolean;
  state: string;
  servicePid?: number | null;
  appProxyRunning: boolean;
  tunRunning: boolean;
  error?: string | null;
  errorKind?: string | null;
  legacyServices?: string[];
  conflictDetail?: string | null;
}

export interface DriverProbeDto {
  platform: string;
  elevated: boolean;
  dllLoaded: boolean;
  dllPath?: string | null;
  driverOpened: boolean;
  driverVersion?: string | null;
  error?: string | null;
  errorKind?: string | null;
}

export interface AppProxyLocalConnectionDto {
  id: string;
  pid?: number | null;
  processName: string;
  ancestorApp?: string | null;
  ancestorChain: string[];
  destination: string;
  ruleName: string;
  localAction: "local_direct" | "local_reject" | string;
  uploadBytes: number;
  downloadBytes: number;
  startedAt: string;
  active: boolean;
}

export interface AppProxyLocalStatsDto {
  localDirectBytesTx: number;
  localDirectBytesRx: number;
  localDirectConnections: number;
  localRejectConnections: number;
  proxiedConnections: number;
  activeProxiedConnections: number;
  localConnections: AppProxyLocalConnectionDto[];
}

export interface AppProxyStatusDto {
  running: boolean;
  mode: "windivert_zero_tun" | "macos_utun_path" | "inactive" | string;
  activeRules: number;
  exemptPids: number[];
  lastError?: string | null;
  errorKind?: string | null;
  stats: AppProxyLocalStatsDto;
}

export interface CliIntegrationInfo {
  ready: boolean;
  cliPath?: string | null;
  mcpConfigJson: string;
  cliExamples: string[];
}

export interface SetCaptureModeResult {
  captureMode: CaptureMode;
  coreInfo: CoreInfo;
  serviceStatus: PrivilegedServiceStatus;
  appProxyStatus: AppProxyStatusDto;
  compiled: CompileOutput;
}

export interface AppRulesMutationResult {
  rules: AppProxyRule[];
  compiled: CompileOutput;
  reloaded: boolean;
}

export type ServiceActionKind =
  | "install"
  | "uninstall"
  | "start"
  | "stop"
  | "restart"
  | "start_worker"
  | "stop_worker"
  | "cleanup_legacy";

export interface RouterSettings {
  enabled: boolean;
  transparentMode: string;
  redirectPort: number;
  tproxyPort: number;
  dnsInPort: number;
  ipv6Enabled: boolean;
  proxyRouterSelf: boolean;
  listenInterfaces: string[];
  routingMark: number;
  tproxyMark: number;
  routeTable: number;
  wanDirectCidrs: string[];
  directDomainSuffixes: string[];
  directSrcPorts?: number[];
  adblockEnabled: boolean;
  persistConnectionHistory: boolean;
  exportHost: string;
  portAuthEnabled: boolean;
  portAuthUsername?: string | null;
  portAuthPassword?: string | null;
  webPort: number;
}

export interface GatewayBypassStats {
  tableActive: boolean;
  chinaV4Packets: number;
  chinaV4Bytes: number;
  chinaV6Packets: number;
  chinaV6Bytes: number;
  proxiedTcpPackets: number;
  proxiedTcpBytes: number;
  proxiedUdpPackets: number;
  proxiedUdpBytes: number;
  wanDroppedPackets: number;
  chinaV4Cidrs: number;
  chinaV6Cidrs: number;
}

export interface LiveGroupStatus {
  groupId: string;
  outboundTag: string;
  activeMember?: string | null;
  autoWinner?: string | null;
  delayMs?: number | null;
  failedOver?: boolean;
  unhealthyMembers?: string[];
  memberDelays?: Record<string, number>;
  lastCheckedAt?: number | null;
}

export interface GatewayStatusDto {
  coreRunning: boolean;
  coreVersion?: string | null;
  transparentMode: string;
  firewallManaged: boolean;
  ipv6Enabled: boolean;
  adblockEnabled: boolean;
  listenInterfaces: string[];
  exportHost: string;
  webPort: number;
  subscriptionUrl: string;
  exportedPortCount: number;
  bypassStats: GatewayBypassStats;
  groupStates: LiveGroupStatus[];
  lastConfigHash?: string | null;
  lastError?: string | null;
}

export interface GeoSyncReport {
  chinaV4Count: number;
  chinaV6Count: number;
  ruleSets: RuleSetStatus[];
  errors: string[];
}

export interface SubscriptionExportUrlDto {
  url: string;
  format: string;
}

export type IdleMemoryReclaimMode = "aggressive" | "balanced" | "close_only" | "off";

export interface AppSettings {
  locale: string;
  theme: string;
  routeMode: RouteMode;
  mainNodeId?: string | null;
  mixedPort: number;
  controlPort: number;
  allowLan: boolean;
  systemProxyEnabled: boolean;
  tunEnabled: boolean;
  autoStartCore: boolean;
  launchAtLogin: boolean;
  minimizeToTray: boolean;
  idleMemoryReclaim?: IdleMemoryReclaimMode;
  autoCheckUpdates: boolean;
  dnsLocalServer: string;
  dnsRemoteServer: string;
  dnsBootstrapServer: string;
  dnsRemoteDetour: string;
  dnsStrategy: string;
  dnsFakeIp: boolean;
  dnsFakeIpInet4: string;
  dnsFakeIpInet6: string;
  dnsDisableCache: boolean;
  dnsDisableExpire: boolean;
  dnsReverseMapping: boolean;
  dnsCacheCapacity: number;
  dnsClientSubnet?: string | null;
  dnsCustomRules: DnsRuleItem[];
  dnsHosts: DnsHostEntry[];
  logLevel: string;
  sniffEnabled: boolean;
  sniffTimeout: string;
  findProcess: boolean;
  autoDetectInterface: boolean;
  tunInterfaceName: string;
  tunStack: string;
  tunMtu: number;
  tunInet4Address: string;
  tunAutoRoute: boolean;
  tunStrictRoute: boolean;
  urltestInterval: string;
  urltestTolerance: number;
  cacheFileEnabled: boolean;
  cacheStoreFakeip: boolean;
  latencyStripHandshake: boolean;
  latencyTestUrl: string;
  customJsonOverride?: string | null;
  appProxyEnabled: boolean;
  appProxyPort: number;
  appProxyBypassLan: boolean;
  appProxyBlockQuicWhenNeeded: boolean;
  appProxyWindivertDir?: string | null;
  serviceMode: ServiceMode | string;
  tunRouteExcludeCidrs: string[];
  exitIpCheckEnabled: boolean;
  exitIpProvider: string;
  exitIpCustomUrl?: string | null;
  exitIpCustomAuth?: string | null;
  speedTestProvider?: SpeedTestProviderId | string;
  speedTestPreset?: SpeedTestPresetId | string;
  speedTestThreads?: number;
  speedTestDownloadUrl?: string | null;
  speedTestUploadUrl?: string | null;
  lastTakeoverSysProxy?: boolean | null;
  lastTakeoverCaptureMode?: string | null;
  router?: RouterSettings;
}

export interface CoreInfo {
  installed: boolean;
  running: boolean;
  version?: string | null;
  binaryPath: string;
  sha256?: string | null;
  portableMode: boolean;
  dataDir: string;
  netguardArmed: boolean;
  netguardRecoveredFromCrash: boolean;
}

export interface XraySidecarInfo {
  installed: boolean;
  running: boolean;
  version?: string | null;
  binaryPath: string;
  sha256?: string | null;
  activeBridges: number;
}

export interface ConnectProxyResult {
  coreInfo: CoreInfo;
  settings: AppSettings;
  captureMode: CaptureMode;
  preflight: PreflightReport;
  needsAuthFor?: CaptureMode | null;
}

export interface CompileOutput {
  config: Record<string, unknown>;
  totalNodes: number;
  reachableNodes: number;
  reachableNodeIds: string[];
  synthesizedGroups: string[];
  controlSecret: string;
  missingAppRuleTargets?: MissingAppTargetWarning[];
  missingChainWarnings?: MissingChainWarning[];
  xrayConfig?: Record<string, unknown> | null;
  xrayRequired?: boolean;
  xrayMissing?: boolean;
  xrayBridgedNodeIds?: string[];
  xrayProbePorts?: number[];
  skippedXrayAutoNodes?: number;
}

export interface PreflightReport {
  ok: boolean;
  exitCode: number;
  stdout: string;
  stderr: string;
  deprecatedWarnings: string[];
}

export interface LatencyResult {
  nodeId: string;
  kind: string;
  delayMs?: number | null;
  error?: string | null;
  exitIp?: ExitIpInfo | null;
}

export interface LatencyProgressEvent {
  kind: "real";
  phase: "starting" | "testing" | "done";
  completed: number;
  total: number;
  passed: number;
  failed: number;
  stripHandshake?: boolean;
  latest?: LatencyResult | null;
}

export interface LogEntry {
  timestamp: string;
  level: string;
  message: string;
}

export type ConnectionSourceKind =
  | "sys_proxy"
  | "app_proxy"
  | "tun"
  | "dedicated_port";

export interface ConnectionItem {
  id: string;
  process: string;
  destination: string;
  inbound: string;
  rule: string;
  chain: string[];
  uploadBytes: number;
  downloadBytes: number;
  start: string;
  sourcePort?: number | null;
  sourceKind?: ConnectionSourceKind | string;
  ancestorApp?: string | null;
  ancestorChain?: string[];
  pid?: number | null;
  appRuleName?: string | null;
  originExpired?: boolean;
  localAction?: "local_direct" | "local_reject" | string | null;
}

export interface ConnectionHistoryRecord {
  id: string;
  process: string;
  destination: string;
  host: string;
  platform: string;
  inbound: string;
  rule: string;
  chain: string[];
  uploadBytes: number;
  downloadBytes: number;
  startedAt: string;
  closedAt: string;
}

export interface ConnectionHistoryPage {
  items: ConnectionHistoryRecord[];
  total: number;
  page: number;
  pageSize: number;
}

export interface PlatformTrafficStat {
  platform: string;
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  connectionCount: number;
  activeCount: number;
  topDomains: string[];
}

export interface PlatformTrafficPayload {
  items: PlatformTrafficStat[];
  totalUpload: number;
  totalDownload: number;
  totalConnections: number;
}

export interface TrafficSample {
  upBytesPerSec: number;
  downBytesPerSec: number;
  memoryBytes: number;
  activeConnections: number;
}

export type AppUpdateStage =
  | "idle"
  | "checking"
  | "downloading"
  | "verifying"
  | "extracting"
  | "ready_to_restart"
  | "restarting"
  | "failed";

export interface AppUpdateCheckReport {
  currentVersion: string;
  latestVersion: string;
  latestTag: string;
  updateAvailable: boolean;
  noReleaseYet: boolean;
  releaseName: string;
  releaseUrl: string;
  publishedAt?: string | null;
  releaseNotes?: string | null;
  selectedAssetName?: string | null;
  selectedAssetUrl?: string | null;
  selectedAssetSize?: number | null;
  selectedAssetKind?: string | null;
  checksumsUrl?: string | null;
  installMode: string;
  inAppUpdateSupported: boolean;
  checkedVia: string;
  checkedAtMs: number;
}

export interface AppUpdateState {
  stage: AppUpdateStage;
  targetVersion?: string | null;
  targetTag?: string | null;
  assetName?: string | null;
  assetKind?: string | null;
  downloadedBytes: number;
  totalBytes?: number | null;
  percent?: number | null;
  via?: string | null;
  stagedDir?: string | null;
  stagedExePath?: string | null;
  stagedAppBundlePath?: string | null;
  stagedCoreExePath?: string | null;
  sha256?: string | null;
  error?: string | null;
}

export interface UpdateApplyResult {
  success: boolean;
  fromVersion: string;
  toVersion: string;
  toTag: string;
  error?: string | null;
  appliedAt: string;
}

export interface CoreUpdateCheckReport {
  installedVersion?: string | null;
  latestVersion: string;
  latestTag: string;
  updateAvailable: boolean;
  assetName: string;
  downloadUrl: string;
  assetSize?: number | null;
  checkedVia: string;
}

export interface CoreDownloadProgressEvent {
  phase:
    | "checking"
    | "downloading"
    | "verifying"
    | "extracting"
    | "restarting"
    | "done";
  downloadedBytes: number;
  totalBytes?: number | null;
  percent?: number | null;
  targetVersion?: string | null;
  via?: string | null;
}

export interface BootstrapPayload {
  appVersion: string;
  platform?: PlatformKind | string;
  runtimeKind?: RuntimeKind | string;
  captureMode?: CaptureMode;
  coreInfo: CoreInfo;
  xrayInfo?: XraySidecarInfo;
  settings: AppSettings;
  nodes: NodeIR[];
  chains: ProxyChain[];
  groups?: OutboundGroup[];
  groupStates?: LiveGroupStatus[];
  subscriptions: SubscriptionGroup[];
  subscriptionUndos?: SubscriptionUndoInfo[];
  rules: SimpleRoutingRule[];
  routeRegressionCases?: RouteRegressionCase[];
  extraPorts: InboundPort[];
  ruleSets: RuleSetStatus[];
  compiled: CompileOutput;
  logs: LogEntry[];
  gatewayStatus?: GatewayStatusDto | null;
  appUpdateState: AppUpdateState;
  lastUpdateResult?: UpdateApplyResult | null;
  appRules?: AppProxyRule[];
  appPresets?: AppPresetStatus[];
  serviceStatus?: PrivilegedServiceStatus;
  driverStatus?: DriverProbeDto;
  appProxyStatus?: AppProxyStatusDto;
  externalChildren?: ExternalChildAlert[];
  cliInfo?: CliIntegrationInfo;
}

export interface LiveMonitorPayload {
  coreRunning: boolean;
  connections: ConnectionItem[];
  traffic: TrafficSample;
  logs: LogEntry[];
  appProxyStatus?: AppProxyStatusDto | null;
  localDirectBytes?: number;
  localRejectCount?: number;
  groupStates?: LiveGroupStatus[];
}

export interface LiveTrafficPayload {
  coreRunning: boolean;
  traffic: TrafficSample;
}

export interface TrayMainTargetDto {
  kind: "node" | "chain" | "group" | string;
  label: string;
  region?: string | null;
  protocol?: Protocol | null;
  hops?: number | null;
  delayMs?: number | null;
}

export interface TraySnapshotPayload {
  locale: string;
  theme: string;
  coreInstalled: boolean;
  coreRunning: boolean;
  routeMode: RouteMode;
  systemProxyEnabled: boolean;
  mixedPort: number;
  captureMode: CaptureMode;
  enabledAppCount: number;
  mainTarget?: TrayMainTargetDto | null;
  serviceStatus: PrivilegedServiceStatus;
  driverStatus: DriverProbeDto;
  appProxyStatus?: AppProxyStatusDto | null;
  traffic: TrafficSample;
}

export interface ImportSummary {
  nodes: NodeIR[];
  skipped: number;
  warnings?: string[];
}

export interface SelectNodeResult {
  hotSwitched: boolean;
  mainNodeId: string;
  compiled: CompileOutput;
}

export interface InstanceConflictEvent {
  runningPath: string;
  attemptedCwd: string;
}

export interface ToastMessage {
  id: string;
  text: string;
  tone: "ok" | "warn" | "err" | "neutral";
}

export type ExitIpProviderId = "auto" | "ip.sb" | "ipwho.is" | "ipinfo.io" | "cloudflare";

export interface ExitIpReport {
  target: string;
  targetLabel: string;
  ip: string;
  ipVersion: string;
  country?: string | null;
  countryCode?: string | null;
  region?: string | null;
  city?: string | null;
  isp?: string | null;
  asn?: string | null;
  organization?: string | null;
  timezone?: string | null;
  provider: string;
  providerUrl: string;
  latencyMs: number;
  checkedAt: string;
}
