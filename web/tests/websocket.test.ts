import assert from 'node:assert/strict';
import test from 'node:test';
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
