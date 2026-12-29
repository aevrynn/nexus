import type { ConnectionItem, EndpointSnapshot, LogEntry, StatusResponse, StreamState } from './types.ts';

export type WsChannel = 'logs' | 'connections' | 'metrics' | 'endpoints';

export interface WsLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onclose: ((ev: { code?: number; reason?: string }) => void) | null;
}

export interface ControlWsOptions {
  buildUrl?: () => string;
  getToken: () => string;
  getSubscribe: () => { channels: WsChannel[]; since?: number; interval_ms?: number };
  onMetrics?: (status: StatusResponse) => void;
  onConnections?: (items: ConnectionItem[]) => void;
  onEndpoints?: (snapshot: EndpointSnapshot) => void;
  onLog?: (entry: LogEntry) => void;
  onState: (state: StreamState) => void;
  onError?: (err: string, code?: string) => void;
  onUnauthorized?: () => void;
  onRecovered?: () => void;
  createSocket?: (url: string) => WsLike;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  pingIntervalMs?: number;
  handshakeTimeoutMs?: number;
}

const WS_OPEN = 1;
const WS_CLOSE_UNAUTHORIZED = 4401;

export function buildControlWsUrl(loc?: { protocol: string; host: string }): string {
  const target = loc ?? (typeof window !== 'undefined' ? window.location : null);
  if (!target || !target.host) return 'ws://127.0.0.1:9090/v1/ws';
  return `${target.protocol === 'https:' ? 'wss:' : 'ws:'}//${target.host}/v1/ws`;
}

export class ControlWsClient {
  private readonly opts: ControlWsOptions;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly pingIntervalMs: number;
  private socket: WsLike | null = null;
  private running = false;
  private authenticated = false;
  private connGen = 0;
  private backoffMs: number;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private watchdog: ReturnType<typeof setTimeout> | null = null;
  private received = false;
  private subscribedChannels = new Set<WsChannel>();
  private state: StreamState = 'connecting';

  constructor(opts: ControlWsOptions) {
    this.opts = opts;
    this.baseBackoffMs = opts.baseBackoffMs ?? 1000;
    this.maxBackoffMs = opts.maxBackoffMs ?? 15000;
    this.pingIntervalMs = opts.pingIntervalMs ?? 20000;
    this.backoffMs = this.baseBackoffMs;
  }

  get isLive(): boolean {
    return this.running && this.authenticated && this.socket?.readyState === WS_OPEN;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.backoffMs = this.baseBackoffMs;
    this.setState('connecting');
    this.connect();
  }

  restart(): void {
    this.stop();
    this.start();
  }

  stop(): void {
    this.running = false;
    this.authenticated = false;
    this.connGen++;
    this.subscribedChannels.clear();
    this.clearTimers();
    this.closeSocket('client stop');
  }

  syncSubscriptions(): void {
    if (!this.isLive) return;
    const desired = this.opts.getSubscribe();
    const desiredSet = new Set<WsChannel>(desired.channels);
    const removed = [...this.subscribedChannels].filter((c) => !desiredSet.has(c));
    if (removed.length > 0 && !this.sendJson({ type: 'unsubscribe', channels: removed })) return;
    if (desired.channels.length > 0) {
      if (!this.sendJson({
        type: 'subscribe',
        channels: desired.channels,
        since: desired.since ?? 0,
        interval_ms: desired.interval_ms ?? 1000,
      })) return;
    }
    this.subscribedChannels = desiredSet;
  }

  private setState(next: StreamState): void {
    if (this.state === next) return;
    this.state = next;
    this.opts.onState(next);
  }

  private clearTimers(): void {
    if (this.reconnectTimer !== null) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
    if (this.watchdog !== null) { clearTimeout(this.watchdog); this.watchdog = null; }
  }

  private closeSocket(reason: string): void {
    const sock = this.socket;
    this.socket = null;
    if (!sock) return;
    sock.onopen = sock.onmessage = sock.onerror = sock.onclose = null;
    try { sock.close(1000, reason); } catch { /* ignore */ }
  }

  private watchTraffic(gen: number, awaitingReply = false): void {
    if (this.pingIntervalMs <= 0) return;
    this.watchdog = setTimeout(() => {
      if (!this.running || gen !== this.connGen) return;
      // Any data frame confirms liveness. Only send an application ping during silence.
      if (!this.received && awaitingReply) { this.disconnected(gen); return; }
      const ping = !this.received;
      this.received = false;
      if (ping && !this.sendJson({ type: 'ping' })) return;
      this.watchTraffic(gen, ping);
    }, this.pingIntervalMs);
  }

  private sendJson(payload: Record<string, unknown>): boolean {
    if (!this.socket || this.socket.readyState !== WS_OPEN) {
      this.disconnected(this.connGen);
      return false;
    }
    try { this.socket.send(JSON.stringify(payload)); return true; }
    catch { this.disconnected(this.connGen); return false; }
  }

  private disconnected(gen: number): void {
    if (!this.running || gen !== this.connGen || !this.socket) return;
    this.connGen++;
    this.authenticated = false;
    this.subscribedChannels.clear();
    this.clearTimers();
    this.closeSocket('transport lost');
    this.setState('offline');
    this.scheduleReconnect();
  }

  private handleUnauthorized(): void {
    this.authenticated = false;
    this.connGen++;
    this.clearTimers();
    this.closeSocket('unauthorized');
    this.setState('unauthorized');
    this.opts.onUnauthorized?.();
  }

  private scheduleReconnect(): void {
    if (!this.running || this.state === 'unauthorized' || this.reconnectTimer !== null) return;
    const delay = this.backoffMs;
    this.backoffMs = Math.min(this.maxBackoffMs, this.backoffMs * 2);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.running) this.connect();
    }, delay);
  }

  private markLive(gen: number): void {
    if (!this.running || gen !== this.connGen) return;
    if (this.authenticated) return;
    this.authenticated = true;
    this.clearTimers();
    this.received = false;
    this.watchTraffic(gen);
    this.setState('live');
    this.opts.onRecovered?.();
  }

  private syncIfChannelsChanged(): void {
    const desired = this.opts.getSubscribe().channels;
    if (
      desired.length !== this.subscribedChannels.size ||
      desired.some((c) => !this.subscribedChannels.has(c))
    ) {
      this.syncSubscriptions();
    }
  }

  private handleMessage(raw: unknown, gen: number): void {
    if (!this.running || gen !== this.connGen || typeof raw !== 'string') return;
    let msg: Record<string, unknown>;
    try { msg = JSON.parse(raw) as Record<string, unknown>; } catch { return; }
    if (!msg || typeof msg !== 'object') return;
    const kind = typeof msg.type === 'string' ? msg.type : '';
    if (kind === 'pong' || kind === 'metrics' || kind === 'connections' || kind === 'endpoints' || kind === 'log') {
      this.received = true;
      this.backoffMs = this.baseBackoffMs;
    }
    if (kind === 'auth_ok') {
      this.markLive(gen);
      this.subscribedChannels.clear();
      this.syncSubscriptions();
    } else if (kind === 'subscribed') {
      if (!this.authenticated) {
        this.markLive(gen);
        this.syncIfChannelsChanged();
      }
    } else if (kind === 'metrics' && msg.data && typeof msg.data === 'object') {
      if (!this.authenticated) { this.markLive(gen); this.syncIfChannelsChanged(); }
      this.opts.onMetrics?.(msg.data as StatusResponse);
    } else if (kind === 'connections' && msg.data && typeof msg.data === 'object') {
      if (!this.authenticated) { this.markLive(gen); this.syncIfChannelsChanged(); }
      const payload = msg.data as { connections?: ConnectionItem[] };
      if (this.subscribedChannels.has('connections')) this.opts.onConnections?.(Array.isArray(payload.connections) ? payload.connections : []);
    } else if (kind === 'endpoints' && msg.data && typeof msg.data === 'object') {
      if (!this.authenticated) { this.markLive(gen); this.syncIfChannelsChanged(); }
      const snapshot = msg.data as EndpointSnapshot;
      if (this.subscribedChannels.has('endpoints') && typeof snapshot.instance === 'string' &&
          typeof snapshot.control_generation === 'string' && Array.isArray(snapshot.endpoints)) {
        this.opts.onEndpoints?.(snapshot);
      }
    } else if (kind === 'log' && msg.data && typeof msg.data === 'object') {
      if (!this.authenticated) { this.markLive(gen); this.syncIfChannelsChanged(); }
      if (this.subscribedChannels.has('logs')) this.opts.onLog?.(msg.data as LogEntry);
    } else if (kind === 'error') {
      const code = typeof msg.code === 'string' ? msg.code : undefined;
      const text = typeof msg.message === 'string' ? msg.message : 'WebSocket error';
      if (code === 'unauthorized') this.handleUnauthorized();
      else this.opts.onError?.(text, code);
    }
  }

  private connect(): void {
    if (!this.running) return;
    const factory =
      this.opts.createSocket ??
      (typeof WebSocket !== 'undefined' ? (u: string) => new WebSocket(u) as unknown as WsLike : null);
    if (!factory) { this.setState('offline'); return; }

    const gen = ++this.connGen;
    this.authenticated = false;
    let sock: WsLike;
    try {
      sock = factory((this.opts.buildUrl ?? buildControlWsUrl)());
    } catch {
      this.setState('offline');
      this.scheduleReconnect();
      return;
    }
    this.socket = sock;
    this.watchdog = setTimeout(() => this.disconnected(gen), this.opts.handshakeTimeoutMs ?? 10_000);

    sock.onopen = () => {
      if (!this.running || gen !== this.connGen) return;
      const token = this.opts.getToken().trim();
      if (token) {
        this.sendJson({ type: 'auth', token });
      } else {
        const desired = this.opts.getSubscribe();
        this.subscribedChannels = new Set(desired.channels);
        this.sendJson({
          type: 'subscribe',
          channels: desired.channels,
          since: desired.since ?? 0,
          interval_ms: desired.interval_ms ?? 1000,
        });
      }
    };
    sock.onmessage = (ev) => this.handleMessage(ev?.data, gen);
    // The close code distinguishes rejected credentials from a lost link.
    sock.onerror = () => {};
    sock.onclose = (ev) => {
      if (gen !== this.connGen) return;
      if (ev?.code === WS_CLOSE_UNAUTHORIZED) this.handleUnauthorized();
      else this.disconnected(gen);
    };
  }
}
