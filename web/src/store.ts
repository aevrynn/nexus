import { DashboardEvents } from './dashboard-events.ts';
import {
  createStatusStream,
  formatErrorMessage,
  getBearerToken,
  nexusApi,
  notifyUnauthorized,
  onAuthEvent,
} from './api.ts';
import { RuntimeHealthTracker, runReloadWithPoll, type ReloadOutcome } from './runtime-state.ts';
import type { ManagedStream } from './sse.ts';
import {
  applyThemeToDocument,
  loadThemePreference,
  resolveSystemTheme,
  saveThemePreference,
} from './theme-dom.ts';
import type {
  ConnectionItem,
  EndpointStatusItem,
  GroupsResponse,
  HealthResponse,
  LogEntry,
  ModeResponse,
  OnsetKind,
  OnsetMarker,
  OperationResponse,
  OutboundGroup,
  RateSample,
  ReloadResponse,
  ResolvedTheme,
  RouteMode,
  RuleItem,
  RuntimeComponents,
  StatusResponse,
  StreamState,
  ThemePreference,
} from './types.ts';
import { ControlWsClient, type WsChannel } from './ws.ts';

export type { ReloadOutcome } from './runtime-state.ts';

const MAX_HISTORY = 45;
const MAX_ONSETS = 12;

export class AppStore extends DashboardEvents {
  status: StatusResponse | null = null;
  mode: ModeResponse | null = null;
  pendingMode: RouteMode | null = null;
  private modeRevision = 0;
  private refreshRevision = 0;
  streamState: StreamState = 'connecting';
  streamTransport: 'ws' | 'sse' = 'ws';
  streamError = '';
  authRequired = false;
  upRate = 0;
  downRate = 0;
  connectedSince = 0;
  history: RateSample[] = [];
  onsetMarkers: OnsetMarker[] = [];
  themePref: ThemePreference = 'system';
  resolvedTheme: ResolvedTheme = 'obsidian';
  latestConnections: ConnectionItem[] = [];
  latestGroups: OutboundGroup[] = [];
  latestEndpoints: EndpointStatusItem[] = [];
  latestRules: RuleItem[] = [];

  private runtimeHealth = new RuntimeHealthTracker();
  private wsClient: ControlWsClient | null = null;
  private sseFallback: ManagedStream<StatusResponse> | null = null;
  private channelRefs: Record<'connections' | 'logs', number> = { connections: 0, logs: 0 };
  private logSince = 0;
  private lastUp = 0;
  private lastDown = 0;
  private lastTs = 0;
  private lastInstance = '';
  private lastControlGen = '';
  private hiddenPaused = false;
  private mediaQuery: MediaQueryList | null = null;
  private unsubAuth: (() => void)[] = [];
  private started = false;

  constructor() {
    super();
    this.themePref = loadThemePreference();
    this.resolvedTheme = resolveSystemTheme(this.themePref);
  }

  get displayStreamState(): StreamState {
    if (this.authRequired) return 'unauthorized';
    if (!this.status && (this.streamState === 'live' || this.streamState === 'polling')) return 'connecting';
    return this.streamState;
  }

  get connected(): boolean {
    const state = this.displayStreamState;
    return state === 'live' || state === 'polling';
  }

  get components(): RuntimeComponents | null { return this.runtimeHealth.components; }
  get restartRequired(): boolean { return this.runtimeHealth.restartRequired; }
  get restartReasons(): string[] { return this.runtimeHealth.restartReasons; }
  get wsLive(): boolean { return this.wsClient?.isLive ?? false; }
  get shouldUseSseFallback(): boolean {
    return this.streamTransport === 'sse' && !this.wsLive && !this.authRequired && !this.hiddenPaused;
  }

  start(): void {
    if (this.started) return;
    this.started = true;
    this.applyThemeDom();

    if (typeof window !== 'undefined' && window.matchMedia) {
      this.mediaQuery = window.matchMedia('(prefers-color-scheme: light)');
      this.mediaQuery.addEventListener('change', this.handleMediaChange);
    }
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', this.handleVisibilityChange);
      document.defaultView?.addEventListener('online', this.handleOnline);
    }

    this.unsubAuth.push(
      onAuthEvent('unauthorized', () => {
        this.authRequired = true;
        this.invalidateSession();
        this.streamState = 'unauthorized';
        this.wsClient?.stop();
        this.sseFallback?.stop();
        this.emit('transport-change');
        this.emit('change');
        this.emit('auth-required');
      }),
      onAuthEvent('token-changed', () => {
        this.invalidateSession();
        this.streamState = 'connecting';
        this.authRequired = false;
        this.streamTransport = 'ws';
        this.streamError = '';
        this.sseFallback?.stop();
        if (!this.hiddenPaused) this.wsClient?.restart();
        void this.refreshMode();
        this.emit('transport-change');
        this.emit('change');
        this.emit('refresh');
      }),
    );

    this.wsClient = new ControlWsClient({
      getToken: getBearerToken,
      getSubscribe: () => ({
        channels: this.activeWsChannels(),
        since: this.logSince,
        interval_ms: 1500,
      }),
      onMetrics: (s) => this.ingestStatus(s),
      onConnections: (items) => {
        this.latestConnections = items;
        this.dispatchEvent(new CustomEvent('ws-connections', { detail: items }));
      },
      onLog: (entry) => {
        if (entry.seq > this.logSince) this.logSince = entry.seq;
        this.dispatchEvent(new CustomEvent('ws-log', { detail: entry }));
      },
      onState: (st) => {
        if (st === 'live' || st === 'unauthorized' || (st === 'connecting' && this.streamTransport === 'ws')) {
          this.streamState = st;
          if (st === 'live') {
            this.streamTransport = 'ws';
            this.authRequired = false;
            this.streamError = '';
          }
          this.emit('change');
        }
      },
      onError: (err) => {
        this.streamError = err;
        this.emit('change');
      },
      onUnauthorized: notifyUnauthorized,
      onFallback: () => this.activateSseFallback(),
      onRecovered: () => {
        this.stopSseFallback();
        void this.refreshMode();
      },
    });
    this.hiddenPaused = typeof document !== 'undefined' && document.visibilityState === 'hidden';
    if (!this.hiddenPaused) this.wsClient.start();
    void this.refreshMode();
  }

  stop(): void {
    if (!this.started) return;
    this.started = false;
    this.invalidateSession();
    this.hiddenPaused = false;
    this.wsClient?.stop();
    this.wsClient = null;
    this.sseFallback?.stop();
    this.sseFallback = null;
    this.mediaQuery?.removeEventListener('change', this.handleMediaChange);
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this.handleVisibilityChange);
      document.defaultView?.removeEventListener('online', this.handleOnline);
    }
    for (const fn of this.unsubAuth) fn();
    this.unsubAuth = [];
  }

  acquireChannel(channel: 'connections' | 'logs', since?: number): () => void {
    if (channel === 'logs' && since !== undefined && since >= 0) {
      this.logSince = since;
    }
    this.channelRefs[channel]++;
    this.wsClient?.syncSubscriptions();
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.channelRefs[channel] = Math.max(0, this.channelRefs[channel] - 1);
      this.wsClient?.syncSubscriptions();
    };
  }

  setLogCursor(since: number): void {
    if (since > this.logSince) {
      this.logSince = since;
      if (this.channelRefs.logs > 0) this.wsClient?.syncSubscriptions();
    }
  }

  onWsConnections(cb: (items: ConnectionItem[]) => void): () => void {
    const handler = (ev: Event) => cb((ev as CustomEvent<ConnectionItem[]>).detail);
    this.addEventListener('ws-connections', handler);
    return () => this.removeEventListener('ws-connections', handler);
  }

  setGroupsCache(groups: OutboundGroup[]): void { this.latestGroups = groups; this.emit('change'); }
  setRulesCache(rules: RuleItem[]): void { this.latestRules = rules; this.emit('change'); }

  recordOnset(label: string, kind: OnsetKind, ts = Date.now()): void {
    const clean = label.trim().slice(0, 18) || kind;
    const minTs = this.history.length > 0 ? this.history[0].ts : 0;
    const next = [...this.onsetMarkers, { ts, label: clean, kind }].filter(
      (m) => minTs === 0 || m.ts >= minTs,
    );
    this.onsetMarkers = next.slice(-MAX_ONSETS);
    this.emit('change');
  }

  pruneOnsets(): void {
    if (this.onsetMarkers.length === 0 || this.history.length === 0) return;
    const minTs = this.history[0].ts;
    this.onsetMarkers = this.onsetMarkers.filter((m) => m.ts >= minTs).slice(-MAX_ONSETS);
  }

  private resetRates(): void {
    this.lastTs = this.upRate = this.downRate = 0;
    this.history = [];
    this.onsetMarkers = [];
  }

  private invalidateSession(): void {
    this.refreshRevision++;
    this.modeRevision++;
    this.pendingMode = null;
    this.status = this.mode = null;
    this.connectedSince = 0;
    this.lastControlGen = this.lastInstance = '';
    this.clearInstanceData();
  }

  private clearInstanceData(): void {
    this.runtimeHealth = new RuntimeHealthTracker();
    this.logSince = 0;
    this.latestGroups = [];
    this.latestEndpoints = [];
    this.latestConnections = [];
    this.latestRules = [];
    this.resetRates();
    this.emit('session-reset');
  }

  async refreshNow(): Promise<void> {
    const revision = ++this.refreshRevision;
    const modeRevision = this.modeRevision;
    const previousStatus = this.status;
    try {
      const [s, m] = await Promise.all([nexusApi.status(), nexusApi.mode().catch(() => null)]);
      if (revision !== this.refreshRevision) return;
      const freshMode = modeRevision === this.modeRevision && !this.pendingMode ? m : null;
      if (this.status === previousStatus) {
        this.ingestStatus(s, false, freshMode);
      } else if (freshMode) {
        this.mode = freshMode;
        this.emit('change');
      }
    } catch (err) {
      if (revision !== this.refreshRevision) return;
      if (this.status === previousStatus) {
        this.streamError = formatErrorMessage(err);
        this.emit('change');
      }
    }
    this.emit('refresh');
  }

  async refreshMode(): Promise<void> {
    if (this.pendingMode || this.authRequired) return;
    const revision = ++this.modeRevision;
    try {
      const mode = await nexusApi.mode();
      if (revision !== this.modeRevision) return;
      this.mode = mode;
      this.emit('change');
    } catch {
      // mode endpoint optional or unauthorized
    }
  }

  async changeMode(mode: RouteMode): Promise<boolean> {
    if (!this.connected || this.pendingMode || this.mode?.mode === mode) return false;
    const revision = ++this.modeRevision;
    this.pendingMode = mode;
    this.emit('change');
    try {
      const result = await nexusApi.setMode(mode);
      if (revision !== this.modeRevision) return false;
      this.mode = result;
      return true;
    } finally {
      if (revision === this.modeRevision) {
        this.pendingMode = null;
        this.modeRevision++;
        this.emit('change');
      }
    }
  }

  cacheOverview(snapshot: GroupsResponse, rules?: RuleItem[]): void {
    this.latestGroups = snapshot.groups ?? [];
    // The core omits endpoints when the list is empty.
    this.latestEndpoints = snapshot.endpoints ?? [];
    if (rules) this.latestRules = rules;
    this.emit('change');
  }
  ingestHealth(h: HealthResponse): void { this.runtimeHealth.ingestHealth(h); this.emit('change'); }
  applyReloadResponse(res: ReloadResponse): void { this.runtimeHealth.applyReload(res, this.status); this.emit('change'); }
  applyOperation(op: OperationResponse): void { this.runtimeHealth.applyOperation(op); this.emit('change'); }
  triggerReload(opts?: { maxPolls?: number; pollDelayMs?: number }): Promise<ReloadOutcome> {
    return runReloadWithPoll(this.runtimeHealth, this.status, () => this.emit('change'), opts);
  }

  setTheme(pref: ThemePreference): void {
    this.themePref = pref;
    saveThemePreference(pref);
    this.resolvedTheme = resolveSystemTheme(this.themePref);
    this.applyThemeDom();
    this.emit('change');
  }

  private activeWsChannels(): WsChannel[] {
    const list: WsChannel[] = ['metrics'];
    if (this.channelRefs.connections > 0) list.push('connections');
    if (this.channelRefs.logs > 0) list.push('logs');
    return list;
  }

  private activateSseFallback(): void {
    if (!this.started || this.authRequired || this.hiddenPaused) return;
    if (this.streamTransport === 'ws') this.streamState = 'connecting';
    this.streamTransport = 'sse';
    if (!this.sseFallback) {
      this.sseFallback = createStatusStream(
        (s) => this.ingestStatus(s),
        (st) => {
          if (this.wsLive) return;
          this.streamState = st;
          if (st === 'offline' || st === 'unauthorized') {
            this.connectedSince = 0;
            this.status = null;
            this.resetRates();
          }
          if (st === 'live' || st === 'polling') {
            this.authRequired = false;
            this.streamError = '';
          }
          this.emit('change');
        },
        (err) => {
          if (this.wsLive) return;
          this.streamError = err;
          this.emit('change');
        },
        1500,
      );
    }
    this.sseFallback.start();
    this.emit('transport-change');
    this.emit('change');
  }

  private stopSseFallback(): void {
    this.streamTransport = 'ws';
    this.sseFallback?.stop();
    this.emit('transport-change');
    this.emit('change');
  }

  private ingestStatus(s: StatusResponse, fromStream = true, freshMode: ModeResponse | null = null): void {
    const now = Date.now();
    const instanceChanged = Boolean(this.lastInstance && s.instance && s.instance !== this.lastInstance);
    const genChanged = Boolean(
      this.lastControlGen && s.control_generation && s.control_generation !== this.lastControlGen,
    );
    if (s.instance) this.lastInstance = s.instance;
    if (s.control_generation) this.lastControlGen = s.control_generation;
    if (instanceChanged) {
      this.connectedSince = now;
      this.clearInstanceData();
      this.mode = null;
      this.modeRevision++;
      this.pendingMode = null;
    }

    if (freshMode) this.mode = freshMode;
    const up = Number(s.upload_bytes_total || 0);
    const down = Number(s.download_bytes_total || 0);
    if (this.lastTs > 0 && now > this.lastTs) {
      const dt = (now - this.lastTs) / 1000;
      const dUp = up >= this.lastUp ? up - this.lastUp : 0;
      const dDown = down >= this.lastDown ? down - this.lastDown : 0;
      this.upRate = Math.max(0, dUp / dt);
      this.downRate = Math.max(0, dDown / dt);
      this.history = [
        ...this.history.slice(-(MAX_HISTORY - 1)),
        { up: this.upRate, down: this.downRate, ts: now },
      ];
    } else if (this.history.length === 0) {
      this.history = [{ up: 0, down: 0, ts: now }];
    }
    this.pruneOnsets();
    this.lastUp = up;
    this.lastDown = down;
    this.lastTs = now;
    if (this.connectedSince === 0) this.connectedSince = now;
    this.status = s;
    if (Array.isArray(s.endpoints)) {
      this.latestEndpoints = s.endpoints;
    }
    this.runtimeHealth.ingestStatus(s);
    this.authRequired = false;
    this.streamError = '';
    this.emit('change');
    if (fromStream && (instanceChanged || genChanged)) {
      void this.refreshMode();
      this.emit('refresh');
    }
  }

  private handleOnline = (): void => {
    if (!this.started || this.authRequired || this.hiddenPaused || this.wsLive) return;
    this.resetRates();
    this.sseFallback?.stop();
    this.streamTransport = 'ws';
    this.wsClient?.restart();
    void this.refreshNow();
    this.emit('transport-change');
  };

  private handleVisibilityChange = (): void => {
    if (!this.started || typeof document === 'undefined') return;
    if (document.visibilityState === 'hidden') {
      if (this.hiddenPaused) return;
      this.hiddenPaused = true;
      this.resetRates();
      this.wsClient?.stop();
      this.sseFallback?.stop();
      this.emit('transport-change');
      return;
    }
    if (!this.hiddenPaused) return;
    this.hiddenPaused = false;
    if (this.authRequired) this.emit('transport-change');
    else this.handleOnline();
  };

  private handleMediaChange = (): void => {
    if (this.themePref === 'system') {
      this.resolvedTheme = resolveSystemTheme(this.themePref);
      this.applyThemeDom();
      this.emit('change');
    }
  };

  applyThemeDom(): void {
    applyThemeToDocument(this.resolvedTheme);
  }
}

export const appStore = new AppStore();
