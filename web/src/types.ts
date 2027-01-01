export type RouteMode = 'rule' | 'global' | 'direct';

export type CacheClearTarget = 'all' | 'dns' | 'rulesets' | 'fakeip';

export type DnsRecordType =
  | 'A'
  | 'AAAA'
  | 'HTTPS'
  | 'SVCB'
  | 'CNAME'
  | 'TXT'
  | 'MX'
  | 'SRV'
  | 'NS'
  | 'PTR'
  | 'SOA'
  | 'CAA';

export type StreamState = 'connecting' | 'live' | 'unauthorized' | 'offline';

export type ThemePreference = 'system' | 'obsidian' | 'daylight' | 'amber';

export type ResolvedTheme = 'obsidian' | 'daylight' | 'amber';

export type OnsetKind = 'mode' | 'node' | 'reload';

export interface OnsetMarker {
  ts: number;
  label: string;
  kind: OnsetKind;
}

export type LatencyTier = 'fast' | 'good' | 'mid' | 'slow' | 'down' | 'unprobed';

export type ComponentHealthState = 'running' | 'disabled' | 'degraded' | string;

export interface ComponentHealth {
  state: ComponentHealthState;
  healthy: boolean;
  count: number;
  detail?: string;
}

export interface RuntimeComponents {
  listeners: ComponentHealth;
  dns: ComponentHealth;
  tun: ComponentHealth;
  endpoints?: ComponentHealth;
}

export interface HealthResponse {
  status: 'ok' | 'degraded' | string;
  instance: string;
  restart_required?: boolean;
  restart_reasons?: string[];
  components?: RuntimeComponents;
  endpoints?: EndpointStatusItem[];
}

export interface ProtocolCapability {
  type: string;
  roles: ('inbound' | 'outbound' | 'endpoint' | 'service' | 'transport')[];
  module?: string;
  state: 'builtin' | 'present' | 'missing' | 'loaded' | 'failed' | 'unknown';
}

export interface CapabilitiesResponse {
  instance: string;
  control_generation: string;
  protocols: ProtocolCapability[];
}

export interface StatusResponse {
  instance: string;
  state: string;
  workers: number;
  listeners: number;
  control_generation: string;
  active_sessions: number;
  upload_bytes_total: string;
  download_bytes_total: string;
  uptime_ms?: number;
  restart_required?: boolean;
  restart_reasons?: string[];
  components?: RuntimeComponents;
  endpoints?: EndpointStatusItem[];
}

export interface ModeResponse {
  mode: RouteMode | string;
  outbound: string;
  outbound_display_name?: string;
}

export type OutboundCategoryFilter = 'all' | 'proxy' | 'endpoint';

export type EndpointRole = 'client' | 'server';

export interface EndpointSnapshot {
  instance: string;
  control_generation: string;
  endpoints: EndpointStatusItem[];
}

export interface EndpointStatusItem {
  network_revision?: number;
  selected_exit?: string;
  exits?: string[];
  actions?: string[];
  pending?: boolean;
  name: string;
  display_name?: string;
  type: string;
  state: string;
  role?: EndpointRole;
  system?: boolean;
  interface_name?: string;
  latency_ms?: number;
  peers?: number;
  addresses?: string[];
  detail?: string;
  needs_login?: boolean;
  auth_url?: string;
}

export interface OutboundMember {
  name: string;
  display_name?: string;
  state: string;
  type?: string;
  protocol?: string;
  kind?: 'outbound' | 'endpoint' | string;
  version?: number;
  system?: boolean;
  interface_name?: string;
  latency_ms?: number;
  ewma_ms?: number;
  last_status?: number;
  breaker_open?: boolean;
}

export interface OutboundGroup {
  name: string;
  display_name?: string;
  mode: string;
  selected: string;
  selected_display_name?: string;
  selected_udp?: string;
  selected_udp_display_name?: string;
  override: boolean;
  members: OutboundMember[];
}

export interface GroupsResponse {
  groups: OutboundGroup[];
  endpoints?: EndpointStatusItem[];
}

export interface OutboundProbeRequest {
  url?: string;
  timeout_ms?: number;
  mode?: 'http' | 'http-reuse' | 'h2-ping';
}

export interface OutboundProbeResult {
  id?: number;
  outbound: string;
  resolved_outbound: string;
  state: 'up' | 'down' | 'pending' | string;
  latency_ms?: number | null;
  status_code?: number;
  url: string;
}

export interface ConnectionItem {
  id: string;
  listener: number;
  protocol: string;
  path: string;
  destination_port: number;
  upload_bytes: string;
  download_bytes: string;
  duration_ms: number;
  can_close: boolean;
  inbound?: string;
  source?: string;
  target?: string;
  outbound?: string;
  outbound_display_name?: string;
  route_mode?: string;
  route_rule?: string;
  process_path?: string;
  source_uid?: number;
}

export interface ConnectionsResponse {
  connections: ConnectionItem[];
}

export interface RuleItem {
  index: number;
  type: string;
  action: string;
  target: string;
  target_display_name?: string;
  summary: string;
}

export interface RulesResponse {
  rules: RuleItem[];
}

export interface DnsAnswer {
  name: string;
  type: string;
  ttl: number;
  data: string;
}

export interface DnsQueryResponse {
  name: string;
  type: string;
  rcode: number;
  rcode_name: string;
  ttl: number;
  elapsed_ms: number;
  answers: DnsAnswer[];
  state?: string;
}

export interface LogEntry {
  seq: number;
  timestamp_ns: number;
  level: string;
  domain: string;
  event: number;
  session: number;
  message: string;
}

export interface LogsResponse {
  latest_seq: number;
  evicted: number;
  entries: LogEntry[];
}

export interface DiagnosticsResponse {
  instance: string;
  control_generation: string;
  authorized_requests: number;
  unauthorized_requests: number;
  expired_requests: number;
  reply_failed: number;
  listeners: number;
  active_connections: number;
}

export interface ControlEventItem {
  id: number;
  event: string;
  control_generation: number;
  operation?: number;
}

export interface EventsResponse {
  instance: string;
  next: number;
  latest: number;
  gap: boolean;
  events: ControlEventItem[];
}

export interface FakeIpFlushResponse {
  flushed: number;
  fakeip: boolean;
}

export interface CacheClearResponse {
  target: string;
  cleared: boolean;
  detail: string;
}

export interface ReloadResponse {
  state: 'pending' | 'succeeded' | 'failed' | 'restart_required' | string;
  operation_id?: number;
  restart_required?: boolean;
  restart_reasons?: string[];
  detail?: string;
  error?: { code?: string; message?: string };
}

export interface OperationResponse {
  id: number;
  action: string;
  state: 'pending' | 'succeeded' | 'failed' | 'restart_required' | string;
  control_generation: string;
  restart_required: boolean;
  restart_reasons: string[];
  reason?: string;
}

export interface NetworkChangeResponse {
  accepted: boolean;
  detail: string;
}

export interface SsmapiUserItem {
  username: string;
  enabled: boolean;
  uplinkBytes: number;
  downlinkBytes: number;
  uplinkPackets?: number;
  downlinkPackets?: number;
  byteQuota: number;
  tcpSessions: number;
  udpSessions: number;
}

export interface SsmapiStatsResponse {
  userCount: number;
  uplinkBytes: number;
  downlinkBytes: number;
  uplinkPackets?: number;
  downlinkPackets?: number;
  tcpSessions?: number;
  udpSessions?: number;
}

export interface RateSample {
  up: number;
  down: number;
  ts: number;
}
