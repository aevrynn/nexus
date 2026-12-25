import { listPage } from '../src/components/list-page.ts';
import { buildOutboundView } from '../src/pages/outbound-filters.ts';
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  L3_ENDPOINT_TYPES,
  classifyEndpoint,
  classifyMemberProtocol,
  classifyProtocolKind,
  collectDetectedEndpoints,
  countMembersByCategory,
  endpointLabel,
  filterMembersByCategory,
  formatNodeState,
  formatRouteMode,
  getLatencyTier,
  isL3EndpointType,
  matchesMemberFilter,
  type EndpointStatusItem,
  type OutboundGroup,
  type OutboundMember,
} from '../src/api.ts';
import {
  formatComponentDetail,
  formatRestartReason,
  normalizeRuntimeComponents,
} from '../src/components/runtime-health.ts';
import { EN } from '../src/i18n-en.ts';
import { ZH } from '../src/i18n-zh.ts';
import { AppStore } from '../src/store.ts';

test('all 7 L3 endpoint types classify cleanly with proper badges and server flags', () => {
  assert.deepEqual([...L3_ENDPOINT_TYPES], [
    'wireguard',
    'tailscale',
    'openvpn-client',
    'openvpn-server',
    'openconnect',
    'masque-client',
    'masque-server',
  ]);

  const expected: Record<string, { badge: string; isServer: boolean }> = {
    wireguard: { badge: 'WG', isServer: false },
    tailscale: { badge: 'TS', isServer: false },
    'openvpn-client': { badge: 'OVPN', isServer: false },
    'openvpn-server': { badge: 'OVPN-S', isServer: true },
    openconnect: { badge: 'OC', isServer: false },
    'masque-client': { badge: 'MASQUE', isServer: false },
    'masque-server': { badge: 'MASQUE-S', isServer: true },
  };

  for (const kind of L3_ENDPOINT_TYPES) {
    assert.equal(isL3EndpointType(kind), true);
    const info = classifyProtocolKind(kind);
    assert.ok(info, `missing protocol metadata for ${kind}`);
    assert.equal(info.isL3Endpoint, true);
    assert.equal(info.category, 'endpoint');
    assert.equal(info.badge, expected[kind].badge);
    assert.equal(info.isServer, expected[kind].isServer);
  }
});

test('new proxy protocols snell v6, shadowtls, and tor classify cleanly without false positives', () => {
  const snellV6 = classifyMemberProtocol({ name: 'jp-01', type: 'snell', version: 6 });
  assert.equal(snellV6?.badge, 'SNELL v6');
  assert.equal(snellV6?.isL3Endpoint, false);

  const snellV6Tag = classifyMemberProtocol({ name: 'ob_snell_v6_tokyo' });
  assert.equal(snellV6Tag?.badge, 'SNELL v6');
  assert.equal(snellV6Tag?.version, 6);

  const snellV4 = classifyMemberProtocol({ name: 'hk-01', type: 'snell', version: 4 });
  assert.equal(snellV4?.badge, 'SNELL v4');
  assert.equal(snellV4?.version, 4);

  // Removed Snell v5 must not classify as v5.
  assert.equal(classifyMemberProtocol({ name: 'node-x', type: 'snell-v5' }), null);
  assert.equal(classifyMemberProtocol({ name: 'node-x', type: 'snell5' }), null);
  const snellUnknownVer = classifyMemberProtocol({ name: 'legacy-snell', type: 'snell', version: 5 });
  assert.equal(snellUnknownVer?.badge, 'SNELL');
  assert.equal(snellUnknownVer?.version, undefined);

  const shadowtls = classifyMemberProtocol({ name: 'st-01', type: 'shadowtls' });
  assert.equal(shadowtls?.badge, 'STLS');
  assert.equal(shadowtls?.isL3Endpoint, false);

  const tor = classifyMemberProtocol({ name: 'onion-exit', type: 'tor' });
  assert.equal(tor?.badge, 'TOR');
  assert.equal(tor?.isL3Endpoint, false);

  // Strict token-boundary guards: words containing "tor", "ts", or "ss" must not misclassify.
  assert.equal(classifyMemberProtocol({ name: 'selector-main', display_name: 'Toronto Assets' }), null);
  assert.equal(classifyMemberProtocol({ name: 'vector-node', display_name: 'Monitor Pool' }), null);
});

test('category filtering, counts, and member search work across proxies and L3 endpoints', () => {
  const members: OutboundMember[] = [
    { name: 'jp-vless', display_name: 'Tokyo VLESS', state: 'up', type: 'vless', latency_ms: 42 },
    { name: 'sg-snell6', display_name: 'SG Snell v6', state: 'up', type: 'snell', version: 6, latency_ms: 68 },
    { name: 'us-stls', display_name: 'US ShadowTLS', state: 'up', type: 'shadowtls', latency_ms: 112 },
    { name: 'tor-exit', display_name: 'Tor Onion', state: 'up', type: 'tor', latency_ms: 210 },
    { name: 'wg-home', display_name: 'Home WireGuard', state: 'up', type: 'wireguard', latency_ms: 18 },
    { name: 'ts-corp', display_name: 'Corp Tailscale', state: 'up', type: 'tailscale', latency_ms: 35 },
    { name: 'ovpn-eu', display_name: 'EU OpenVPN', state: 'up', type: 'openvpn-client', latency_ms: 95 },
    { name: 'oc-office', display_name: 'Office VPN', state: 'up', type: 'openconnect', latency_ms: 55 },
    { name: 'cf-warp', display_name: 'Cloudflare MASQUE', state: 'up', type: 'masque-client', latency_ms: 29 },
  ];

  assert.deepEqual(countMembersByCategory(members), { all: 9, proxy: 4, endpoint: 5 });
  assert.equal(filterMembersByCategory(members, 'all').length, 9);
  assert.equal(filterMembersByCategory(members, 'proxy').length, 4);
  assert.equal(filterMembersByCategory(members, 'endpoint').length, 5);

  assert.equal(matchesMemberFilter(members[1], 'up', 'snell v6'), true);
  assert.equal(matchesMemberFilter(members[2], 'up', 'stls'), true);
  assert.equal(matchesMemberFilter(members[3], 'up', 'tor'), true);
  assert.equal(matchesMemberFilter(members[5], 'up', 'endpoint'), true);
  assert.equal(matchesMemberFilter(members[0], 'up', 'endpoint'), false);
});

test('collectDetectedEndpoints merges explicit server/client endpoints with group L3 members', () => {
  const groups: OutboundGroup[] = [
    {
      name: 'proxy',
      mode: 'selector',
      selected: 'wg-home',
      override: false,
      members: [
        { name: 'wg-home', display_name: 'Home WG', state: 'up', type: 'wireguard', latency_ms: 22 },
        { name: 'jp-hy2', display_name: 'Tokyo Hy2', state: 'up', type: 'hysteria2', latency_ms: 48 },
        { name: 'ts-exit', display_name: 'Tailscale Exit', state: 'up', type: 'tailscale' },
      ],
    },
  ];
  const explicit: EndpointStatusItem[] = [
    { name: 'ovpn-srv', display_name: 'Office OpenVPN Server', type: 'openvpn-server', state: 'running', peers: 4 },
    { name: 'masque-srv', display_name: 'Edge MASQUE Server', type: 'masque-server', state: 'running', system: true, interface_name: 'msq0' },
  ];

  const merged = collectDetectedEndpoints(groups, explicit);
  assert.equal(merged.length, 4);
  assert.equal(endpointLabel(merged[0]), 'Office OpenVPN Server');
  assert.equal(classifyEndpoint(merged[0]).isServer, true);
  assert.equal(classifyEndpoint(merged[1]).badge, 'MASQUE-S');
  assert.equal(classifyEndpoint(merged[2]).badge, 'WG');
  assert.equal(classifyEndpoint(merged[3]).badge, 'TS');
});

test('AppStore caches endpoints and runtime-health maps optional endpoints component & restart reasons', () => {
  const store = new AppStore();
  store.cacheOverview({ groups: [], endpoints: [
    { name: 'wg0', type: 'wireguard', state: 'up', system: true, interface_name: 'wg0' },
  ] });
  assert.equal(store.latestEndpoints.length, 1);
  assert.equal(store.latestEndpoints[0].interface_name, 'wg0');
  store.cacheOverview({ groups: [] });
  assert.deepEqual(store.latestEndpoints, []);

  const comps = normalizeRuntimeComponents({
    listeners: { state: 'running', healthy: true, count: 2 },
    dns: { state: 'running', healthy: true, count: 1 },
    tun: { state: 'disabled', healthy: true, count: 0 },
    endpoints: { state: 'degraded', healthy: false, count: 1, detail: 'openvpn-failed' },
  });
  assert.equal(comps.length, 4);
  assert.equal(comps[3].key, 'endpoints');
  assert.equal(comps[3].degraded, true);

  assert.equal(formatComponentDetail('openvpn-failed', (k) => EN[k]), EN['health.detail.openvpnFailed']);
  assert.equal(formatComponentDetail('tailscale-failed', (k) => ZH[k]), ZH['health.detail.tailscaleFailed']);
  assert.equal(formatComponentDetail('tailscale-needs_login', (k) => EN[k]), EN['health.detail.tailscaleNeedsLogin']);
  assert.equal(formatComponentDetail('tailscale-needs_login', (k) => ZH[k]), ZH['health.detail.tailscaleNeedsLogin']);
  assert.equal(formatComponentDetail('openvpn-server-failed', (k) => EN[k]), EN['health.detail.openvpnServerFailed']);
  assert.equal(formatComponentDetail('wireguard-degraded', (k) => EN[k]), `WireGuard · ${EN['health.state.degraded']}`);
  assert.equal(formatNodeState('needs_login', false, (k) => EN[k]), EN['state.needsLogin']);
  assert.equal(formatNodeState('needs_login', false, (k) => ZH[k]), ZH['state.needsLogin']);
  assert.equal(formatRestartReason('endpoints', (k) => EN[k]), EN['restart.reason.endpoints']);
  assert.equal(formatRestartReason('certificate-provider', (k) => ZH[k]), ZH['restart.reason.certProvider']);
});

test('connection route_mode engines and endpoint disconnected/stopped states format accurately', () => {
  assert.equal(formatRouteMode('ordered', (k) => EN[k]), EN['route.engine.ordered']);
  assert.equal(formatRouteMode('indexed', (k) => ZH[k]), ZH['route.engine.indexed']);
  assert.equal(formatNodeState('disconnected', false, (k) => EN[k]), EN['state.disconnected']);
  assert.equal(formatNodeState('stopped', false, (k) => ZH[k]), ZH['state.stopped']);
  assert.equal(getLatencyTier(null, 'disconnected'), 'down');
  assert.equal(getLatencyTier(null, 'stopped'), 'unprobed');
});

test('large groups page only the rendered cards and search the entire group', () => {
  const members = Array.from({ length: 10_003 }, (_, i) => ({
    name: `proxy-${i}`, kind: 'proxy', state: 'up', latency_ms: 10_003 - i,
  })) as OutboundMember[];
  const groups = [{ name: 'edge', members }] as OutboundGroup[];
  const view = (search: string) => buildOutboundView(groups, [], 'edge', '__endpoints__', 'all', search, 'latency', new Map());
  const sorted = view('');
  const page = listPage(sorted.members, 1, 24);
  assert.equal(page.items.length, 24);
  assert.equal(page.count, members.length);
  assert.equal(page.items[0].name, 'proxy-9978');
  assert.equal(members[0].name, 'proxy-0');
  const last = listPage(sorted.members, 999, 24);
  assert.equal(last.items.at(-1)?.name, 'proxy-0');
  const filtered = view('proxy-9999');
  assert.equal(filtered.categoryCounts?.all, members.length);
  assert.equal(filtered.members.length, 1);
  assert.equal(listPage(filtered.members, 999, 24).index, 0);
  assert.equal(listPage([], 999, 24).index, 0);
});
