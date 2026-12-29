import { probeMembers } from '../src/pages/probe-task.ts';
import { effectiveRuleAction } from '../src/display-name.ts';
import { closableIds, disconnectSelection, transportOf } from '../src/pages/connection-actions.ts';
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildDnsQueryUrl,
  buildLogsQuery,
  nexusApi,
  formatBytes,
  formatDuration,
  getLatencyTier,
  followOperation,
} from '../src/api.ts';
import { getLocale, setLocale, t, toggleLocale } from '../src/i18n.ts';
import { AppStore } from '../src/store.ts';

test('endpoint snapshots use a plain HTTP GET and retain generation precision', async (ctx) => {
  const snapshot = { instance: 'nx', control_generation: '18446744073709551615', endpoints: [] };
  ctx.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    assert.equal(path, '/v1/endpoints');
    assert.equal(init.method ?? 'GET', 'GET');
    return Response.json(snapshot);
  });
  assert.deepEqual(await nexusApi.endpoints(), snapshot);
});

test('buildDnsQueryUrl and buildLogsQuery encode query parameters cleanly without tokens', () => {
  const dnsUrl = buildDnsQueryUrl({ name: 'example.com', type: 'https', server: 'cf-doh' });
  assert.equal(dnsUrl, '/v1/dns/query?name=example.com&type=HTTPS&server=cf-doh');
  assert.equal(dnsUrl.includes('token='), false);

  const logsUrl = buildLogsQuery({ level: 'warn', domain: 'route', search: 'foo bar', since: 42 });
  assert.equal(logsUrl, '/v1/logs?level=warn&domain=route&search=foo%20bar&since=42&limit=250');
  assert.equal(logsUrl.includes('+'), false);
  assert.equal(logsUrl.includes('token='), false);
  assert.equal(buildLogsQuery({ tail: true }), '/v1/logs?tail=1&limit=250');
  assert.equal(buildLogsQuery({ tail: true, since: 10 }), '/v1/logs?since=10&limit=250');
});

test('formatters and 5-tier latency classification match design thresholds', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1536), '1.5 KiB');
  assert.equal(formatBytes('1048576'), '1.00 MiB');
  assert.equal(formatDuration(450), '450ms');
  assert.equal(formatDuration(65000), '1m 5s');

  assert.equal(getLatencyTier(45, 'up'), 'fast');
  assert.equal(getLatencyTier(120, 'up'), 'good');
  assert.equal(getLatencyTier(260, 'up'), 'mid');
  assert.equal(getLatencyTier(500, 'up'), 'slow');
  assert.equal(getLatencyTier(null, 'down'), 'down');
  assert.equal(getLatencyTier(undefined, 'not-probed'), 'unprobed');
});

test('i18n toggles locales and interpolates parameters cleanly', () => {
  setLocale('en');
  assert.equal(getLocale(), 'en');
  assert.equal(t('overview.flushedFakeip', { count: 7 }), 'FakeIP flushed (7)');

  toggleLocale();
  assert.equal(getLocale(), 'zh');
  assert.equal(t('overview.flushedFakeip', { count: 7 }), '已清空 FakeIP (7)');
  setLocale('en');
});

test('mode changes serialize writes, ignore older reads and recover from failed writes', async (ctx) => {
  const store = new AppStore();
  const stale = Promise.withResolvers<Response>();
  const write = Promise.withResolvers<Response>();
  let writes = 0;
  let reads = 0;
  ctx.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    if (url === '/v1/status') return Response.json({ instance: 'a' });
    if (init.method === 'PUT') {
      if (++writes === 1) return write.promise;
      return new Response('mode rejected', { status: 400 });
    }
    return ++reads === 1 ? Response.json({ mode: 'rule' }) : stale.promise;
  });
  await store.refreshNow();
  assert.equal(await store.changeMode('global'), false);
  store.streamState = 'live';
  assert.equal(await store.changeMode('rule'), false);
  const read = store.refreshNow();
  const pending = store.changeMode('global');
  assert.equal(store.pendingMode, 'global');
  assert.equal(store.mode?.mode, 'rule');
  assert.equal(await store.changeMode('direct'), false);
  assert.equal(writes, 1);
  write.resolve(Response.json({ mode: 'global' }));
  assert.equal(await pending, true);
  stale.resolve(Response.json({ mode: 'rule' }));
  await read;
  assert.equal(store.mode?.mode, 'global');
  await assert.rejects(store.changeMode('direct'), /mode rejected/);
  assert.equal(store.pendingMode, null);
  assert.equal(store.mode?.mode, 'global');
});

test('transport filters recognize core protocol names, including datagrams carried over streams', () => {
  for (const protocol of ['tcp/tls', 'tun-tcp', 'socks5', 'http-connect', 'vless']) {
    assert.equal(transportOf({ protocol, path: 'tunnel' }), 'tcp');
  }
  for (const protocol of ['UDP', 'UDP/QUIC', 'socks5-udp', 'tun-udp', 'xudp', 'ss2022-uot']) {
    assert.equal(transportOf({ protocol, path: 'direct' }), 'udp');
  }
  assert.equal(transportOf({ protocol: 'unknown', path: 'datagrams' }), 'udp');
});

test('only a matching probe operation can confirm a queued round', async (ctx) => {
  let calls = 0;
  ctx.mock.method(globalThis, 'fetch', async () =>
    Response.json({ id: ++calls > 2 ? 9 : 7, state: calls === 1 ? 'pending' : 'succeeded', action: 'probe' }));
  const result = await followOperation(7, 'probe', { pollDelayMs: 0 });
  assert.equal(result?.state, 'succeeded');
  await assert.rejects(followOperation(7, 'probe'), /Unexpected operation/);
  await assert.rejects(followOperation(7, 'probe', { signal: AbortSignal.abort() }));
  assert.equal(calls, 3);
});

test('filtered disconnect keeps the confirmation snapshot and distinguishes failures from expired rows', async (ctx) => {
  const rows = ['10', '20', '20', '30', '40'].map((id) => ({ id, can_close: id !== '10' }));
  const snapshot = closableIds(rows);
  rows.push({ id: '50', can_close: true });
  const requests: string[] = [];
  ctx.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(init.method, 'POST');
    requests.push(url);
    assert.deepEqual(JSON.parse(String(init.body)), { ids: ['20', '30', '40'] });
    return Response.json({ closed: 1, failed: ['40'], expired: ['30'] });
  });
  const result = await disconnectSelection(snapshot, new AbortController().signal);
  assert.deepEqual(requests, ['/v1/connections/close']);
  assert.deepEqual(result, { closed: 1, failed: 1 });
});

test('disconnect batches stop draining queued IDs after a session reset', async (ctx) => {
  const controller = new AbortController();
  const gate = Promise.withResolvers<void>();
  let calls = 0;
  ctx.mock.method(globalThis, 'fetch', async () => {
    calls++;
    await gate.promise;
    return Response.json({ closed: true });
  });
  const pending = disconnectSelection(Array.from({ length: 512 }, (_, i) => String(i + 1)), controller.signal);
  assert.equal(calls, 1);
  controller.abort();
  gate.resolve();
  await pending;
  assert.equal(calls, 1);
});

test('routing badges and filters classify terminal actions regardless of their encoding', () => {
  for (const target of ['direct', 'bypass', 'DIRECT']) {
    assert.equal(effectiveRuleAction({ action: 'route', target }), 'direct');
  }
  assert.equal(effectiveRuleAction({ action: 'route', target: 'block' }), 'reject');
  assert.equal(effectiveRuleAction({ action: 'reject', target: '' }), 'reject');
  assert.equal(effectiveRuleAction({ action: 'route', target: 'proxy' }), 'route');
  assert.equal(effectiveRuleAction({ action: 'resolve', target: 'direct' }), 'resolve');
});

test('probe cancellation discards a late result and stops the queue', async () => {
  const task = new AbortController();
  const steps: string[] = [];
  await assert.rejects(probeMembers(['a', 'b'], task.signal,
    (name, position) => steps.push(name + position), async () => {
      task.abort();
      return { state: 'up', outbound: 'a', latency_ms: 5 };
    }));
  assert.deepEqual(steps, ['a1/2']);
});
