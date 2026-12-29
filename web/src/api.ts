import { ManagedStream } from './sse.ts';
import type {
  CacheClearResponse,
  CacheClearTarget,
  ConnectionItem,
  ConnectionsResponse,
  DiagnosticsResponse,
  DnsQueryResponse,
  EventsResponse,
  FakeIpFlushResponse,
  GroupsResponse,
  HealthResponse,
  LatencyTier,
  LogEntry,
  LogsResponse,
  ModeResponse,
  NetworkChangeResponse,
  OperationResponse,
  OutboundProbeRequest,
  OutboundProbeResult,
  ReloadResponse,
  RouteMode,
  RulesResponse,
  SsmapiStatsResponse,
  SsmapiUserItem,
  StatusResponse,
  StreamState,
} from './types.ts';

export type * from './types.ts';
export * from './display-name.ts';
export * from './format-labels.ts';
export * from './protocols.ts';

const TOKEN_STORAGE_KEY = 'nexus_control_bearer_token';
const authBus = new EventTarget();

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code = 'http-error') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export function getBearerToken(): string {
  if (typeof window === 'undefined') return '';
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? '';
  } catch {
    return '';
  }
}

export function setBearerToken(token: string): void {
  if (typeof window !== 'undefined') {
    try {
      const trimmed = token.trim();
      if (trimmed) window.sessionStorage.setItem(TOKEN_STORAGE_KEY, trimmed);
      else window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    } catch {
      // Ignore storage restriction in private frames
    }
  }
  authBus.dispatchEvent(new CustomEvent('token-changed'));
}

export function notifyUnauthorized(): void {
  authBus.dispatchEvent(new CustomEvent('unauthorized'));
}

export function onAuthEvent(type: 'token-changed' | 'unauthorized', cb: () => void): () => void {
  authBus.addEventListener(type, cb);
  return () => authBus.removeEventListener(type, cb);
}

export function formatBytes(raw: number | string): string {
  const n = typeof raw === 'string' ? Number(raw) : raw;
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function formatRate(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0ms';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const sec = Math.floor(ms / 1000);
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (min < 60) return `${min}m ${remSec}s`;
  const hr = Math.floor(min / 60);
  return `${hr}h ${min % 60}m`;
}

export function formatTimestampNs(ns: number): string {
  if (!Number.isFinite(ns) || ns <= 0) return '--:--:--';
  const ms = ns > 1e14 ? Math.floor(ns / 1e6) : ns > 1e11 ? ns : ns * 1000;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '--:--:--';
  const pad = (v: number) => String(v).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function getLatencyTier(ms: number | null | undefined, state?: string): LatencyTier {
  const st = (state ?? '').toLowerCase();
  if (ms === undefined || ms === null || ms <= 0) {
    if (st === 'down' || st === 'timeout' || st === 'unreachable' || st === 'error' || st === 'failed' || st === 'disconnected') {
      return 'down';
    }
    return 'unprobed';
  }
  if (ms < 80) return 'fast';
  if (ms < 180) return 'good';
  if (ms < 350) return 'mid';
  return 'slow';
}

function encodeQuery(pairs: Array<[string, string]>): string {
  return pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
}

const dnsStatusNames = ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED', 'YXDOMAIN', 'YXRRSET', 'NXRRSET', 'NOTAUTH', 'NOTZONE', 'DSOTYPENI'];

export function buildDnsQueryUrl(params: { name: string; type?: string; server?: string }): string {
  const pairs: Array<[string, string]> = [['name', params.name.trim()]];
  if (params.type) pairs.push(['type', params.type.trim().toUpperCase()]);
  if (params.server?.trim()) pairs.push(['server', params.server.trim()]);
  return `/v1/dns/query?${encodeQuery(pairs)}`;
}

type LogQuery = { level?: string; domain?: string; search?: string; since?: number; limit?: number; tail?: boolean };

export function buildLogsQuery(params: LogQuery, stream = false): string {
  const pairs: Array<[string, string]> = [];
  if (stream) pairs.push(['stream', '1']);
  if (params.level && params.level !== 'all') pairs.push(['level', params.level]);
  if (params.domain && params.domain !== 'all') pairs.push(['domain', params.domain]);
  if (params.search?.trim()) pairs.push(['search', params.search.trim()]);
  if (params.since !== undefined && params.since > 0) pairs.push(['since', String(params.since)]);
  else if (!stream && params.tail) pairs.push(['tail', '1']);
  if (!stream) pairs.push(['limit', String(params.limit ?? 250)]);
  return `/v1/logs?${encodeQuery(pairs)}`;
}

async function requestRaw(
  path: string,
  init: RequestInit = {},
  opts?: { token?: string; suppressUnauthorized?: boolean },
): Promise<Response> {
  const headers = new Headers(init.headers ?? {});
  const token = opts?.token !== undefined ? opts.token.trim() : getBearerToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const resp = await fetch(path, { ...init, headers, cache: 'no-store' });
  init.signal?.throwIfAborted();
  if (resp.status === 401 && !opts?.suppressUnauthorized && token === getBearerToken()) notifyUnauthorized();
  return resp;
}

function parseApiError(resp: Response, text: string): ApiError {
  let detail = text.trim() || `HTTP ${resp.status}`;
  let code = `http-${resp.status}`;
  try {
    const err = JSON.parse(text) as { error?: { code?: string; message?: string } | string };
    if (typeof err?.error === 'string') {
      detail = err.error;
    } else if (err?.error?.message) {
      code = err.error.code ?? code;
      detail = err.error.code ? `${err.error.code}: ${err.error.message}` : err.error.message;
    }
  } catch {
    // keep raw text
  }
  return new ApiError(detail, resp.status, code);
}

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const resp = await requestRaw(path, init);
  const text = await resp.text();
  init.signal?.throwIfAborted();
  if (!resp.ok) throw parseApiError(resp, text);
  return text ? (JSON.parse(text) as T) : ({} as T);
}

async function requestHealth(tokenOverride?: string, signal?: AbortSignal): Promise<HealthResponse> {
  const resp = await requestRaw(
    '/v1/health',
    { signal },
    tokenOverride !== undefined ? { token: tokenOverride, suppressUnauthorized: true } : undefined,
  );
  const text = await resp.text();
  if (resp.ok) return text ? (JSON.parse(text) as HealthResponse) : ({ status: 'ok', instance: '' });
  if (resp.status === 503 && text) {
    try {
      const parsed = JSON.parse(text) as Partial<HealthResponse>;
      if (typeof parsed.status === 'string' && typeof parsed.instance === 'string') {
        return parsed as HealthResponse;
      }
    } catch {
      // fall through to ApiError
    }
  }
  throw parseApiError(resp, text);
}

async function requestReload(): Promise<ReloadResponse> {
  const resp = await requestRaw('/v1/reload', { method: 'POST', body: '{}' });
  const text = await resp.text();
  if (resp.ok) return text ? (JSON.parse(text) as ReloadResponse) : { state: 'pending' };
  if (resp.status === 409 && text) {
    try {
      const parsed = JSON.parse(text) as Partial<ReloadResponse>;
      if (parsed.restart_required === true) {
        return {
          state: typeof parsed.state === 'string' && parsed.state ? parsed.state : 'restart_required',
          operation_id: typeof parsed.operation_id === 'number' ? parsed.operation_id : undefined,
          restart_required: true,
          restart_reasons: Array.isArray(parsed.restart_reasons) ? parsed.restart_reasons : [],
          detail: parsed.detail ?? parsed.error?.message ?? '',
          error: parsed.error,
        };
      }
    } catch {
      // fall through to ApiError
    }
  }
  throw parseApiError(resp, text);
}

export async function followOperation(
  id: string | number, action: 'probe' | 'reload',
  opts: { signal?: AbortSignal; maxPolls?: number; pollDelayMs?: number; update?: (op: OperationResponse) => void } = {},
): Promise<OperationResponse | undefined> {
  const { signal, maxPolls = 60, pollDelayMs = 500 } = opts;
  if (!/^[1-9][0-9]*$/.test(String(id))) throw new ApiError('Invalid operation ID', 502);
  for (let i = 0; i < maxPolls; i++) {
    signal?.throwIfAborted();
    if (i) await new Promise<void>((resolve, reject) => {
      const cancel = () => { clearTimeout(timer); reject(signal?.reason); };
      const timer = setTimeout(() => { signal?.removeEventListener('abort', cancel); resolve(); }, pollDelayMs);
      signal?.addEventListener('abort', cancel, { once: true });
    });
    const op = await requestJson<OperationResponse>('/v1/operations/' + id, { signal });
    if (String(op.id) !== String(id) || op.action !== action) throw new ApiError('Unexpected operation', 502);
    opts.update?.(op);
    if (op.state !== 'pending') return op;
  }
}

export const nexusApi = {
  health: requestHealth,
  status: (signal?: AbortSignal) => requestJson<StatusResponse>('/v1/status', { signal }),
  mode: (signal?: AbortSignal) => requestJson<ModeResponse>('/v1/mode', { signal }),
  setMode: (mode: RouteMode, outbound?: string) =>
    requestJson<ModeResponse>('/v1/mode', {
      method: 'PUT',
      body: JSON.stringify(outbound ? { mode, outbound } : { mode }),
    }),
  groups: (signal?: AbortSignal) => requestJson<GroupsResponse>('/v1/groups', { signal }),
  selectGroup: (tag: string, member: string, signal?: AbortSignal) =>
    requestJson<{ group: string; selected: string; result: string }>(
      `/v1/groups/${encodeURIComponent(tag)}`,
      { method: 'PUT', body: JSON.stringify({ member }), signal },
    ),
  probeGroup: async (tag: string, signal?: AbortSignal) => {
    const accepted = await requestJson<{ operation_id: number }>(`/v1/groups/${encodeURIComponent(tag)}/probe`, {
      signal,
      method: 'POST',
      body: '{}',
    });
    const result = await followOperation(accepted.operation_id, 'probe', { signal });
    if (result?.state !== 'succeeded') throw new ApiError(result?.reason || 'Probe unconfirmed', 502);
    return result;
  },
  probeOutbound: (tag: string, opts: OutboundProbeRequest = {}, signal?: AbortSignal) =>
    requestJson<OutboundProbeResult>(`/v1/outbounds/${encodeURIComponent(tag)}/probe`, {
      signal,
      method: 'POST',
      body: JSON.stringify(opts),
    }),
  rules: (signal?: AbortSignal) => requestJson<RulesResponse>('/v1/rules', { signal }),
  dnsQuery: (params: { name: string; type?: string; server?: string }, signal?: AbortSignal) =>
    requestJson<Omit<DnsQueryResponse, 'rcode_name' | 'ttl'>>(buildDnsQueryUrl(params), signal ? { signal } : {})
      .then(result => ({
        ...result,
        rcode_name: dnsStatusNames[result.rcode] ?? `RCODE ${result.rcode}`,
        ttl: result.answers.reduce((min, answer) => Math.min(min, answer.ttl), result.answers[0]?.ttl ?? 0),
      })),
  flushFakeIp: () =>
    requestJson<FakeIpFlushResponse>('/v1/cache/fakeip/flush', { method: 'POST', body: '{}' }),
  clearCache: (target: CacheClearTarget = 'all') =>
    requestJson<CacheClearResponse>('/v1/state/clear-cache', {
      method: 'POST',
      body: JSON.stringify({ target }),
    }),
  connections: (signal?: AbortSignal) => requestJson<ConnectionsResponse>('/v1/connections', { signal }),
  connectionDetail: (id: string, signal?: AbortSignal) =>
    requestJson<ConnectionItem>(`/v1/connections/${encodeURIComponent(id)}`, { signal }),
  closeConnection: (id: string, signal?: AbortSignal) =>
    requestJson<{ id: string; closed: boolean }>(`/v1/connections/${encodeURIComponent(id)}`, {
      signal,
      method: 'DELETE',
    }),
  closeBatch: (ids: readonly string[], signal?: AbortSignal) =>
    requestJson<{ closed: number; failed: string[]; expired: string[] }>('/v1/connections/close', {
      method: 'POST', body: JSON.stringify({ ids }), signal,
    }),
  closeAllConnections: (signal?: AbortSignal) =>
    requestJson<{ closed: number }>('/v1/connections', { method: 'DELETE', signal }),
  logs: (params: LogQuery, signal?: AbortSignal) =>
    requestJson<LogsResponse>(buildLogsQuery(params, false), { signal }),
  setLogLevel: (level: string, domain = 'global', signal?: AbortSignal) =>
    requestJson<{ domain: string; level: string }>('/v1/log-level', {
      method: 'POST',
      signal,
      body: JSON.stringify({ domain, level }),
    }),
  diagnostics: (signal?: AbortSignal) => requestJson<DiagnosticsResponse>('/v1/diagnostics', { signal }),
  events: (cursor = 0, signal?: AbortSignal) => requestJson<EventsResponse>(`/v1/events?cursor=${Math.max(0, cursor)}`, { signal }),
  reload: () => requestReload(),
  networkChange: (signal?: AbortSignal) =>
    requestJson<NetworkChangeResponse>('/v1/network-change', { signal, method: 'POST', body: '{}' }),
  metricsText: async (signal?: AbortSignal): Promise<string> => {
    const resp = await requestRaw('/metrics', { signal });
    const text = await resp.text();
    if (!resp.ok) throw new ApiError(text.trim() || `HTTP ${resp.status}`, resp.status);
    return text;
  },
  ssmapiUsers: (signal?: AbortSignal) => requestJson<{ users: SsmapiUserItem[] }>('/ssmapi/users', { signal }),
  ssmapiStats: (signal?: AbortSignal) => requestJson<SsmapiStatsResponse>('/ssmapi/stats', { signal }),
};

export function createStatusStream(
  onData: (status: StatusResponse) => void,
  onState: (state: StreamState) => void,
  onError?: (err: string) => void,
  intervalMs = 1500,
): ManagedStream<StatusResponse> {
  return new ManagedStream<StatusResponse>({
    buildUrl: () => `/v1/status?stream=1&interval_ms=${intervalMs}`,
    getToken: getBearerToken,
    parseFrame: (frame) => {
      if (frame.event !== 'status' && frame.event !== 'message') return null;
      try {
        return JSON.parse(frame.data) as StatusResponse;
      } catch {
        return null;
      }
    },
    onData,
    onState,
    onError,
    onUnauthorized: notifyUnauthorized,
    pollFallback: async (signal) => {
      const status = await nexusApi.status(signal);
      if (!signal.aborted) onData(status);
    },
    pollIntervalMs: Math.max(2000, intervalMs),
  });
}

export function createConnectionsStream(
  onData: (items: ConnectionItem[]) => void,
  onState: (state: StreamState) => void,
  onError?: (err: string) => void,
  intervalMs = 2000,
): ManagedStream<ConnectionItem[]> {
  return new ManagedStream<ConnectionItem[]>({
    buildUrl: () => `/v1/connections?stream=1&interval_ms=${intervalMs}`,
    getToken: getBearerToken,
    parseFrame: (frame) => {
      if (frame.event !== 'connections' && frame.event !== 'message') return null;
      try {
        const parsed = JSON.parse(frame.data) as ConnectionsResponse;
        return parsed.connections ?? [];
      } catch {
        return null;
      }
    },
    onData,
    onState,
    onError,
    onUnauthorized: notifyUnauthorized,
    pollFallback: async (signal) => {
      const resp = await nexusApi.connections(signal);
      if (!signal.aborted) onData(resp.connections ?? []);
    },
    pollIntervalMs: Math.max(2500, intervalMs),
  });
}

export function createLogsStream(
  getFilters: () => { level?: string; domain?: string; search?: string; since?: number },
  onEntry: (entry: LogEntry) => void,
  onPollBatch: (resp: LogsResponse) => void,
  onState: (state: StreamState) => void,
  onError?: (err: string) => void,
): ManagedStream<LogEntry> {
  return new ManagedStream<LogEntry>({
    buildUrl: () => buildLogsQuery(getFilters(), true),
    getToken: getBearerToken,
    parseFrame: (frame) => {
      if (frame.event !== 'log' && frame.event !== 'message') return null;
      try {
        return JSON.parse(frame.data) as LogEntry;
      } catch {
        return null;
      }
    },
    onData: onEntry,
    onState,
    onError,
    onUnauthorized: notifyUnauthorized,
    pollFallback: async (signal) => {
      const batch = await nexusApi.logs({ ...getFilters(), limit: 250 }, signal);
      if (!signal.aborted) onPollBatch(batch);
    },
    pollIntervalMs: 2000,
  });
}
