import assert from 'node:assert/strict';
import test from 'node:test';
import { ManagedStream } from '../src/sse.ts';
import { AppStore } from '../src/store.ts';
import { buildControlWsUrl, ControlWsClient, type WsChannel, type WsLike } from '../src/ws.ts';

class MockWebSocket implements WsLike {
  readyState = 0;
  readonly sent: string[] = [];
  closedWith: { code?: number; reason?: string } | null = null;
  onopen: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  onclose: ((ev: { code?: number; reason?: string }) => void) | null = null;

  send(data: string): void {
    this.sent.push(data);
  }

  close(code?: number, reason?: string): void {
    this.readyState = 3;
    this.closedWith = { code, reason };
  }

  triggerOpen(): void {
    this.readyState = 1;
    this.onopen?.({});
  }

  triggerMessage(payload: unknown): void {
    this.onmessage?.({ data: JSON.stringify(payload) });
  }

  triggerClose(code = 1006, reason = ''): void {
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }
}

test('buildControlWsUrl produces ws(s) /v1/ws without token or secret query params', () => {
  const httpUrl = buildControlWsUrl({ protocol: 'http:', host: '127.0.0.1:9090' });
  const httpsUrl = buildControlWsUrl({ protocol: 'https:', host: 'console.example:8443' });
  assert.equal(httpUrl, 'ws://127.0.0.1:9090/v1/ws');
  assert.equal(httpsUrl, 'wss://console.example:8443/v1/ws');
  for (const u of [httpUrl, httpsUrl]) {
    assert.equal(u.includes('token='), false);
    assert.equal(u.includes('secret='), false);
    assert.equal(u.includes('?'), false);
  }
});

test('ControlWsClient performs first-frame auth -> auth_ok -> subscribe and dispatches multiplexed channels', () => {
  const seenUrls: string[] = [];
  let sock: MockWebSocket | null = null;
  const states: string[] = [];
  const metricsEvents: unknown[] = [];
  const connEvents: unknown[] = [];
  const logEvents: unknown[] = [];
  let channels: WsChannel[] = ['metrics', 'connections', 'logs'];
  let recovered = 0;

  const client = new ControlWsClient({
    buildUrl: () => buildControlWsUrl({ protocol: 'http:', host: '127.0.0.1:9090' }),
    getToken: () => 'secret-ws-token',
    getSubscribe: () => ({ channels, since: 12, interval_ms: 1000 }),
    onMetrics: (m) => metricsEvents.push(m),
    onConnections: (c) => connEvents.push(c),
    onLog: (l) => logEvents.push(l),
    onState: (s) => states.push(s),
    onRecovered: () => recovered++,
    createSocket: (url) => {
      seenUrls.push(url);
      sock = new MockWebSocket();
      return sock;
    },
    pingIntervalMs: 0,
  });

  client.start();
  assert.equal(seenUrls[0], 'ws://127.0.0.1:9090/v1/ws');
  assert.ok(sock);

  // Open with token -> ONLY first-frame auth sent (must wait for auth_ok before subscribe).
  sock.triggerOpen();
  assert.equal(sock.sent.length, 1);
  assert.deepEqual(JSON.parse(sock.sent[0]), { type: 'auth', token: 'secret-ws-token' });
  assert.equal(client.isLive, false);

  // Server replies auth_ok -> client immediately subscribes and marks live.
  sock.triggerMessage({ type: 'auth_ok' });
  assert.equal(client.isLive, true);
  assert.equal(recovered, 1);
  assert.equal(sock.sent.length, 2);
  assert.deepEqual(JSON.parse(sock.sent[1]), {
    type: 'subscribe',
    channels: ['metrics', 'connections', 'logs'],
    since: 12,
    interval_ms: 1000,
  });

  // Multiplexed channel dispatch
  sock.triggerMessage({ type: 'metrics', data: { instance: 'nx', state: 'running', workers: 2 } });
  sock.triggerMessage({ type: 'connections', data: { connections: [{ id: '9', protocol: 'tcp' }] } });
  sock.triggerMessage({ type: 'log', data: { seq: 13, level: 'info', domain: 'route', message: 'ok' } });

  assert.equal(metricsEvents.length, 1);
  assert.equal(connEvents.length, 1);
  assert.equal(logEvents.length, 1);

  // Dynamic unsubscribe when leaving pages
  channels = ['metrics'];
  client.syncSubscriptions();
  assert.deepEqual(JSON.parse(sock.sent[2]), { type: 'unsubscribe', channels: ['connections', 'logs'] });
  assert.deepEqual(JSON.parse(sock.sent[3]), {
    type: 'subscribe',
    channels: ['metrics'],
    since: 12,
    interval_ms: 1000,
  });

  client.stop();
  assert.equal(client.isLive, false);
  assert.ok(states.includes('live'));
});

test('ControlWsClient handles 4401 auth rejection and triggers graceful SSE fallback on disconnect', () => {
  let sock: MockWebSocket | null = null;
  let unauthCount = 0;
  let fallbackCount = 0;
  const states: string[] = [];

  const client = new ControlWsClient({
    buildUrl: () => 'ws://127.0.0.1:9090/v1/ws',
    getToken: () => 'bad-token',
    getSubscribe: () => ({ channels: ['metrics'], since: 0, interval_ms: 1000 }),
    onState: (s) => states.push(s),
    onUnauthorized: () => unauthCount++,
    onFallback: () => fallbackCount++,
    createSocket: () => {
      sock = new MockWebSocket();
      return sock;
    },
    baseBackoffMs: 5000,
    pingIntervalMs: 0,
  });

  // Case 1: Close 4401 triggers unauthorized without SSE fallback
  client.start();
  sock!.triggerOpen();
  sock!.triggerClose(4401, 'unauthorized');
  assert.equal(unauthCount, 1);
  assert.equal(fallbackCount, 0);
  assert.equal(states[states.length - 1], 'unauthorized');

  // Case 2: Restart and fail upgrade (1006) -> invokes SSE fallback
  client.restart();
  sock!.triggerClose(1006, 'upgrade rejected');
  assert.equal(fallbackCount, 1);
  client.stop();
});

test('ControlWsClient empty-token mode resyncs channels acquired between onopen and subscribed ack', () => {
  let sock: MockWebSocket | null = null;
  let channels: WsChannel[] = ['metrics'];

  const client = new ControlWsClient({
    buildUrl: () => 'ws://127.0.0.1:9090/v1/ws',
    getToken: () => '',
    getSubscribe: () => ({ channels, since: 5, interval_ms: 1000 }),
    onState: () => {},
    createSocket: () => {
      sock = new MockWebSocket();
      return sock;
    },
    pingIntervalMs: 0,
  });

  client.start();
  sock!.triggerOpen();
  assert.equal(sock!.sent.length, 1);
  assert.deepEqual(JSON.parse(sock!.sent[0]), {
    type: 'subscribe',
    channels: ['metrics'],
    since: 5,
    interval_ms: 1000,
  });

  // Channel added before server replies with subscribed ack
  channels = ['metrics', 'connections'];
  sock!.triggerMessage({ type: 'subscribed', channels: ['metrics'] });
  assert.equal(client.isLive, true);
  assert.equal(sock!.sent.length, 2);
  assert.deepEqual(JSON.parse(sock!.sent[1]), {
    type: 'subscribe',
    channels: ['metrics', 'connections'],
    since: 5,
    interval_ms: 1000,
  });
  client.stop();
});

test('AppStore emits transport-change on WS live and 4401 and gates SSE fallback cleanly', () => {
  const origWs = globalThis.WebSocket;
  const origFetch = globalThis.fetch;
  const sockets: MockWebSocket[] = [];

  globalThis.WebSocket = class {
    constructor() {
      const m = new MockWebSocket();
      sockets.push(m);
      return m as unknown as WebSocket;
    }
  } as unknown as typeof WebSocket;
  globalThis.fetch = (async () =>
    new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } })) as typeof fetch;

  const store = new AppStore();
  let transportEvents = 0;
  store.subscribe(() => transportEvents++, 'transport-change');

  try {
    store.start();
    // Connecting phase: MUST NOT trigger SSE fallback
    assert.equal(store.shouldUseSseFallback, false);
    assert.equal(sockets.length, 1);

    // WS opens + subscribed -> emits transport-change even though streamTransport started as 'ws'
    sockets[0].triggerOpen();
    sockets[0].triggerMessage({ type: 'subscribed', channels: ['metrics'] });
    assert.equal(store.wsLive, true);
    assert.equal(store.shouldUseSseFallback, false);
    assert.equal(transportEvents, 1);
    assert.equal(store.displayStreamState, 'connecting');
    assert.equal(store.connected, false);

    sockets[0].triggerMessage({
      type: 'metrics',
      data: { instance: 'a', restart_required: true, components: {}, endpoints: [{ name: 'test' }] },
    });
    assert.equal(store.connected, true);
    assert.equal(store.restartRequired, true);
    assert.equal(store.latestEndpoints.length, 1);
    assert.equal(store.history.length, 1);

    // Close 4401 -> emits transport-change, marks authRequired, and MUST NOT enable SSE fallback
    sockets[0].triggerClose(4401, 'unauthorized');
    assert.equal(store.authRequired, true);
    assert.equal(store.connected, false);
    assert.equal(store.status, null);
    assert.equal(store.components, null);
    assert.equal(store.restartRequired, false);
    assert.deepEqual(store.history, []);
    assert.deepEqual(store.latestEndpoints, []);
    assert.equal(store.shouldUseSseFallback, false);
    assert.equal(transportEvents, 2);
  } finally {
    store.stop();
    globalThis.WebSocket = origWs;
    globalThis.fetch = origFetch;
  }
});

test('manual refresh preserves newer stream data and resets counters on instance changes', async (ctx) => {
  const store = new AppStore();
  const socket = new MockWebSocket();
  const slow = Promise.withResolvers<Response>();
  let requests = 0;
  let refreshes = 0;
  ctx.mock.method(globalThis, 'fetch', async (url: string) => {
    if (url === '/v1/mode') return Response.json({ mode: 'rule' });
    if (++requests === 1) return slow.promise;
    return Response.json({ instance: 'b', upload_bytes_total: 99999 });
  });
  ctx.mock.method(globalThis, 'WebSocket', function () { return socket; });
  store.subscribe(() => refreshes++, 'refresh');
  store.start();
  ctx.after(() => store.stop());
  socket.triggerOpen();
  socket.triggerMessage({ type: 'subscribed', channels: ['metrics'] });
  const refresh = store.refreshNow();
  socket.triggerMessage({ type: 'metrics', data: { instance: 'a', upload_bytes_total: 200 } });
  slow.resolve(Response.json({ instance: 'a', upload_bytes_total: 100 }));
  await refresh;
  assert.equal(store.status?.upload_bytes_total, 200);
  assert.equal(refreshes, 1);
  store.recordOnset('Rule', 'mode');
  assert.equal(store.onsetMarkers.length, 1);
  await store.refreshNow();
  assert.equal(refreshes, 2);
  assert.equal(store.status?.instance, 'b');
  assert.equal(store.upRate, 0);
  assert.equal(store.history.length, 1);
  assert.deepEqual(store.onsetMarkers, []);
});

test('lost websocket handshake and missing pong recover once, ignoring the previous socket', (ctx) => {
  ctx.mock.timers.enable({ apis: ['setTimeout'] });
  const sockets: MockWebSocket[] = [];
  const counts = { delivered: 0, lost: 0 };
  const client = new ControlWsClient({
    getToken: () => '', getSubscribe: () => ({ channels: ['metrics'] }),
    createSocket: () => { const s = new MockWebSocket(); sockets.push(s); return s; },
    onState: () => {}, onFallback: () => counts.lost++, onMetrics: () => counts.delivered++,
    handshakeTimeoutMs: 100, pingIntervalMs: 50, baseBackoffMs: 1000,
  });
  ctx.after(() => client.stop());
  client.start();
  const stale = sockets[0].onmessage!;
  ctx.mock.timers.tick(100);
  assert.equal(counts.lost, 1);
  assert.equal(sockets[0].readyState, 3);
  stale({ data: JSON.stringify({ type: 'metrics', data: {} }) });
  assert.equal(counts.delivered, 0);
  ctx.mock.timers.tick(1000);
  const next = sockets[1];
  next.triggerOpen();
  next.triggerMessage(null);
  next.triggerMessage({ type: 'subscribed' });
  next.triggerMessage({ type: 'metrics', data: {} });
  ctx.mock.timers.tick(50);
  assert.equal(next.sent.length, 1); // Active traffic needs no ping.
  ctx.mock.timers.tick(50);
  assert.equal(JSON.parse(next.sent.at(-1)!).type, 'ping');
  next.triggerMessage({ type: 'pong' });
  ctx.mock.timers.tick(50);
  assert.equal(client.isLive, true);
  ctx.mock.timers.tick(50);
  ctx.mock.timers.tick(50);
  assert.equal(counts.lost, 2);
  assert.equal(client.isLive, false);
  client.stop();
  ctx.mock.timers.tick(20_000);
  assert.equal(sockets.length, 2);
});

test('a write error triggers fallback without waiting for a close event', (ctx) => {
  const socket = new MockWebSocket();
  const seen: string[] = [];
  const client = new ControlWsClient({
    createSocket: () => socket,
    getToken: () => '', getSubscribe: () => ({ channels: ['metrics'] }),
    onState: () => {}, onFallback: () => seen.push('sse'),
  });
  ctx.after(() => client.stop());
  client.start();
  const lateClose = socket.onclose!;
  socket.send = () => { throw new Error('network lost'); };
  socket.triggerOpen();
  lateClose({ code: 1006 });
  assert.deepEqual(seen, ['sse']);
});

test('SSE watchdog aborts a stalled connection and stops its fallback on teardown', async (ctx) => {
  ctx.mock.timers.enable({ apis: ['setTimeout'] });
  const pending = Promise.withResolvers<Response>();
  const requests: AbortSignal[] = [];
  ctx.mock.method(globalThis, 'fetch', (_path: string, init: RequestInit) => {
    requests.push(init.signal!);
    return pending.promise;
  });
  const polls: AbortSignal[] = [];
  const stream = new ManagedStream<string>({
    buildUrl: () => '/events', getToken: () => '', parseFrame: frame => frame.data,
    onData: () => assert.fail('stale event'), onState: () => {}, idleTimeoutMs: 10,
    pollFallback: async (signal) => { polls.push(signal); },
  });
  stream.start();
  ctx.mock.timers.tick(10);
  assert.equal(requests[0].aborted, true);
  assert.equal(polls.length, 1);
  stream.stop();
  assert.equal(polls[0].aborted, true);
  pending.resolve(new Response(null, { status: 401 }));
  await pending.promise;
  ctx.mock.timers.tick(15_000);
  assert.equal(requests.length, 1);
  assert.equal(polls.length, 1);
});

test('visibility, page cache and network changes replace a stale socket exactly once', (ctx) => {
  const original = globalThis.document;
  const view = new EventTarget();
  const doc = Object.assign(new EventTarget(), {
    defaultView: view, visibilityState: 'visible',
    documentElement: { dataset: {}, style: {} }, querySelector: () => null,
  });
  globalThis.document = doc as unknown as Document;
  const sockets: MockWebSocket[] = [];
  const signals: AbortSignal[] = [];
  ctx.mock.method(globalThis, 'WebSocket', function () {
    const socket = new MockWebSocket();
    sockets.push(socket);
    return socket;
  });
  ctx.mock.method(globalThis, 'fetch', async (_path: string, init: RequestInit) => {
    signals.push(init.signal!);
    return Response.json({});
  });
  const store = new AppStore();
  ctx.after(() => {
    store.stop();
    if (original) globalThis.document = original;
    else Reflect.deleteProperty(globalThis, 'document');
  });
  store.start();
  const first = sockets[0];
  first.triggerOpen();
  first.triggerMessage({ type: 'metrics', data: { instance: 'a' } });
  const late = first.onmessage!;
  assert.equal(store.connected, true);
  doc.visibilityState = 'hidden';
  doc.dispatchEvent(new Event('visibilitychange'));
  view.dispatchEvent(new Event('pagehide'));
  view.dispatchEvent(new Event('online'));
  assert.equal(first.readyState, 3);
  assert.equal(store.connected, false);
  assert.equal(sockets.length, 1);
  assert.ok(signals.every(signal => signal.aborted));
  doc.visibilityState = 'visible';
  view.dispatchEvent(new Event('pageshow'));
  doc.dispatchEvent(new Event('visibilitychange'));
  assert.equal(sockets.length, 2);
  sockets[1].triggerOpen();
  sockets[1].triggerMessage({ type: 'metrics', data: { instance: 'b' } });
  late({ data: JSON.stringify({ type: 'metrics', data: { instance: 'a' } }) });
  assert.equal(store.status?.instance, 'b');
  view.dispatchEvent(new Event('online'));
  assert.equal(sockets.length, 3);
  store.stop();
  view.dispatchEvent(new Event('online'));
  assert.equal(sockets.length, 3);
});
