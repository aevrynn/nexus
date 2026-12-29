import assert from 'node:assert/strict';
import test from 'node:test';
import {
  ApiError,
  connectionOutboundLabel,
  displayNameOrTag,
  formatCacheCleared,
  formatControlEvent,
  formatErrorMessage,
  formatGroupMode,
  formatLogDomain,
  formatNodeState,
  formatRuleAction,
  formatRuleType,
  formatTargetLabel,
  groupLabel,
  groupSelectedLabel,
  matchesConnectionFilter,
  matchesMemberFilter,
  matchesRuleFilter,
  memberLabel,
  modeOutboundLabel,
  nexusApi,
  ruleTargetLabel,
} from '../src/api.ts';
import { setLocale } from '../src/i18n.ts';
import {
  filterPaletteItems,
  previewRuleMatch,
  type PaletteCommand,
} from '../src/components/palette-logic.ts';
import { resolveTransitExit } from '../src/components/telemetry-math.ts';
import { EN, type I18nKey } from '../src/i18n-en.ts';
import { ZH } from '../src/i18n-zh.ts';
import type { ConnectionItem, ModeResponse, OutboundGroup, RuleItem } from '../src/types.ts';
import { ControlWsClient, type WsLike } from '../src/ws.ts';

test('display-name helpers prefer display_name, mask internal ob_/grp_ IDs, and preserve readable legacy tags', () => {
  setLocale('en');
  assert.equal(displayNameOrTag('Tokyo Prime', 'ob_1a2b3c4d5e6f'), 'Tokyo Prime');
  assert.equal(displayNameOrTag('   ', 'ob_1a2b3c4d5e6f'), 'Outbound');
  assert.equal(displayNameOrTag(undefined, 'grp_001122334455'), 'Group');
  assert.equal(displayNameOrTag(undefined, 'direct'), 'direct');

  setLocale('zh');
  assert.equal(displayNameOrTag('', 'ob_1a2b3c4d5e6f'), '出站');
  assert.equal(displayNameOrTag('', 'grp_001122334455'), '策略组');
  setLocale('en');

  const grpWithNames: OutboundGroup = {
    name: 'grp_001122334455',
    display_name: 'Primary Proxy',
    mode: 'selector',
    selected: 'ob_aabbccddeeff',
    selected_display_name: 'HK Edge 01',
    override: false,
    members: [
      { name: 'ob_aabbccddeeff', display_name: 'HK Edge 01', state: 'up', latency_ms: 32 },
      { name: 'ob_112233445566', display_name: 'JP Tokyo 02', state: 'up', latency_ms: 68 },
    ],
  };
  assert.equal(groupLabel(grpWithNames), 'Primary Proxy');
  assert.equal(groupSelectedLabel(grpWithNames), 'HK Edge 01');
  assert.equal(memberLabel(grpWithNames.members[1]), 'JP Tokyo 02');

  // Optimistic local switch (selected updated, selected_display_name omitted) resolves via member display_name.
  const optimistic: OutboundGroup = {
    ...grpWithNames,
    selected: 'ob_112233445566',
    selected_display_name: undefined,
  };
  assert.equal(groupSelectedLabel(optimistic), 'JP Tokyo 02');

  // Canonical proxy/Proxy group renders as Default / 默认 while preserving non-canonical legacy tags.
  const grpLegacy: OutboundGroup = {
    name: 'proxy',
    mode: 'selector',
    selected: 'hk-01',
    override: false,
    members: [{ name: 'hk-01', state: 'up' }],
  };
  assert.equal(groupLabel(grpLegacy), 'Default');
  assert.equal(groupLabel({ name: 'grp_001122334455', display_name: 'Proxy' }), 'Default');
  assert.equal(groupLabel({ name: 'streaming', display_name: undefined }), 'streaming');
  assert.equal(formatTargetLabel('proxy'), 'Default');
  assert.equal(modeOutboundLabel({ mode: 'global', outbound: 'proxy' }, []), 'Default');
  setLocale('zh');
  assert.equal(groupLabel(grpLegacy), '默认');
  assert.equal(groupLabel({ name: 'Proxy', display_name: 'Proxy' }), '默认');
  assert.equal(formatTargetLabel('proxy'), '默认');
  assert.equal(modeOutboundLabel({ mode: 'global', outbound: 'proxy' }, []), '默认');
  setLocale('en');
  assert.equal(groupSelectedLabel(grpLegacy), 'hk-01');
  assert.equal(memberLabel(grpLegacy.members[0]), 'hk-01');

  const modeExplicit: ModeResponse = {
    mode: 'global',
    outbound: 'ob_998877665544',
    outbound_display_name: 'SG Direct Relay',
  };
  assert.equal(modeOutboundLabel(modeExplicit, [grpWithNames]), 'SG Direct Relay');
  assert.equal(
    modeOutboundLabel({ mode: 'global', outbound: 'grp_001122334455' }, [grpWithNames]),
    'Primary Proxy',
  );
  assert.equal(
    modeOutboundLabel({ mode: 'global', outbound: 'ob_112233445566' }, [grpWithNames]),
    'JP Tokyo 02',
  );
  assert.equal(modeOutboundLabel({ mode: 'global', outbound: 'raw-tag' }, []), 'raw-tag');

  const connNamed: ConnectionItem = {
    id: '10',
    listener: 1,
    protocol: 'tcp',
    path: 'proxy',
    destination_port: 443,
    upload_bytes: '100',
    download_bytes: '200',
    duration_ms: 500,
    can_close: true,
    outbound: 'ob_aabbccddeeff',
    outbound_display_name: 'HK Edge 01',
  };
  assert.equal(connectionOutboundLabel(connNamed), 'HK Edge 01');
  assert.equal(connectionOutboundLabel({ ...connNamed, outbound_display_name: undefined }), 'Outbound');
  assert.equal(
    connectionOutboundLabel({ ...connNamed, outbound_display_name: undefined, outbound: undefined }),
    'proxy',
  );

  const ruleNamed: RuleItem = {
    index: 1,
    type: 'domain_suffix',
    action: 'route',
    target: 'grp_001122334455',
    target_display_name: 'Primary Proxy',
    summary: 'example.com',
  };
  assert.equal(ruleTargetLabel(ruleNamed), 'Primary Proxy');
  assert.equal(ruleTargetLabel({ ...ruleNamed, target_display_name: undefined }), 'Group');
});

test('search and palette filters match BOTH display_name and immutable tag while keeping immutable tags for API calls', () => {
  const groups: OutboundGroup[] = [
    {
      name: 'grp_001122334455',
      display_name: '香港策略组',
      mode: 'selector',
      selected: 'ob_aabbccddeeff',
      selected_display_name: '香港 01',
      override: false,
      members: [
        { name: 'ob_aabbccddeeff', display_name: '香港 01', state: 'up', latency_ms: 28 },
        { name: 'ob_112233445566', display_name: 'Tokyo Edge', state: 'up', latency_ms: 61 },
      ],
    },
  ];
  const cmds: PaletteCommand[] = [{ id: 'mode:rule', label: 'Mode: Rule', keywords: 'rule', pinned: true }];

  // Member filter matches display_name, immutable tag, and state
  assert.equal(matchesMemberFilter(groups[0].members[0], 'up', '香港'), true);
  assert.equal(matchesMemberFilter(groups[0].members[0], 'up', 'ob_aabb'), true);
  assert.equal(matchesMemberFilter(groups[0].members[0], 'up', 'tokyo'), false);

  // Palette filter matches display_name AND tag, keeping immutable tags on item.group / item.member.name
  const byDisplay = filterPaletteItems('tokyo', groups, cmds);
  assert.equal(byDisplay.length, 1);
  assert.equal(byDisplay[0].kind, 'node');
  if (byDisplay[0].kind === 'node') {
    assert.equal(byDisplay[0].group, 'grp_001122334455');
    assert.equal(byDisplay[0].groupLabel, '香港策略组');
    assert.equal(byDisplay[0].member.name, 'ob_112233445566');
    assert.equal(memberLabel(byDisplay[0].member), 'Tokyo Edge');
  }

  const byTag = filterPaletteItems('ob_aabbcc', groups, cmds);
  assert.equal(byTag.length, 1);
  assert.equal(byTag[0].kind, 'node');
  if (byTag[0].kind === 'node') {
    assert.equal(byTag[0].member.name, 'ob_aabbccddeeff');
  }

  // Connection filter matches outbound_display_name and outbound tag
  const conn: ConnectionItem = {
    id: '42',
    listener: 1,
    protocol: 'tcp',
    path: 'proxy',
    destination_port: 443,
    upload_bytes: '0',
    download_bytes: '0',
    duration_ms: 10,
    can_close: true,
    target: 'example.com:443',
    outbound: 'ob_112233445566',
    outbound_display_name: 'Tokyo Edge',
  };
  assert.equal(matchesConnectionFilter(conn, 'tokyo edge'), true);
  assert.equal(matchesConnectionFilter(conn, 'ob_112233445566'), true);
  assert.equal(matchesConnectionFilter(conn, 'singapore'), false);

  // Rule filter matches target_display_name and target tag
  const rule: RuleItem = {
    index: 3,
    type: 'domain_suffix',
    action: 'route',
    target: 'grp_001122334455',
    target_display_name: '香港策略组',
    summary: 'github.com',
  };
  assert.equal(matchesRuleFilter(rule, '香港策略'), true);
  assert.equal(matchesRuleFilter(rule, 'grp_001122334455'), true);
  assert.equal(matchesRuleFilter(rule, 'direct'), false);
});

test('resolveTransitExit and previewRuleMatch render display_name cleanly without raw internal IDs', () => {
  const groups: OutboundGroup[] = [
    {
      name: 'grp_001122334455',
      display_name: 'Main Proxy',
      mode: 'selector',
      selected: 'ob_aabbccddeeff',
      selected_display_name: 'HK Edge 01',
      override: false,
      members: [
        { name: 'ob_aabbccddeeff', display_name: 'HK Edge 01', state: 'up', latency_ms: 35 },
        { name: 'ob_112233445566', display_name: 'JP Tokyo', state: 'up', latency_ms: 72 },
      ],
    },
  ];
  const labels = { direct: 'Direct', global: 'Global', noGroup: 'Direct', fallbackSub: 'Groups' };

  const ruleExit = resolveTransitExit({ mode: 'rule', outbound: '' }, groups, labels);
  assert.equal(ruleExit.label, 'HK Edge 01');
  assert.equal(ruleExit.subtitle, 'Main Proxy');

  const globalGrp = resolveTransitExit(
    { mode: 'global', outbound: 'grp_001122334455', outbound_display_name: 'Main Proxy' },
    groups,
    labels,
  );
  assert.equal(globalGrp.label, 'HK Edge 01');
  assert.equal(globalGrp.subtitle, 'Main Proxy');

  const globalLeaf = resolveTransitExit(
    { mode: 'global', outbound: 'ob_998877665544', outbound_display_name: 'US West' },
    groups,
    labels,
  );
  assert.equal(globalLeaf.label, 'US West');
  assert.equal(globalLeaf.subtitle, 'Global');

  const rules: RuleItem[] = [
    {
      index: 1,
      type: 'domain_suffix',
      action: 'route',
      target: 'grp_001122334455',
      target_display_name: 'Main Proxy',
      summary: 'github.com',
    },
  ];
  assert.equal(previewRuleMatch('api.github.com', rules, 'rule').target, 'Main Proxy');
  assert.equal(
    previewRuleMatch('api.github.com', rules, 'global', 'ob_998877665544', 'US West').target,
    'US West',
  );
});

test('nexusApi uses /v1/groups directly, sends immutable tags on PUT, and streams outbound_display_name', async () => {
  const origFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string; body: string }> = [];
  let groups404 = false;

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    const body = typeof init?.body === 'string' ? init.body : '';
    calls.push({ url, method, body });

    if (url === '/v1/groups' && groups404) {
      return new Response('{"error":{"code":"not-found","message":"not found"}}', { status: 404 });
    }
    if (url === '/v1/groups') {
      return new Response(
        JSON.stringify({
          groups: [
            {
              name: 'grp_001122334455',
              display_name: 'Main Proxy',
              mode: 'selector',
              selected: 'ob_aabbccddeeff',
              selected_display_name: 'HK Edge 01',
              override: false,
              members: [{ name: 'ob_aabbccddeeff', display_name: 'HK Edge 01', state: 'up' }],
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.startsWith('/v1/groups/') && method === 'PUT') {
      return new Response(JSON.stringify({ group: 'grp_001122334455', selected: 'ob_aabbccddeeff', result: 'ok' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url === '/v1/mode' && method === 'PUT') {
      return new Response(
        JSON.stringify({
          mode: 'global',
          outbound: 'grp_001122334455',
          outbound_display_name: 'Main Proxy',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response('{"connections":[]}', { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;

  try {
    const g1 = await nexusApi.groups();
    assert.equal(calls[0].url, '/v1/groups');
    assert.equal(g1.groups[0].display_name, 'Main Proxy');
    assert.equal(g1.groups[0].selected_display_name, 'HK Edge 01');

    groups404 = true;
    await assert.rejects(() => nexusApi.groups(), { status: 404 });
    assert.equal(calls.length, 2);
    assert.equal(calls[1].url, '/v1/groups');

    await nexusApi.selectGroup('grp_001122334455', 'ob_aabbccddeeff');
    assert.equal(calls[2].url, '/v1/groups/grp_001122334455');
    assert.equal(calls[2].method, 'PUT');
    assert.deepEqual(JSON.parse(calls[2].body), { member: 'ob_aabbccddeeff' });

    const modeRes = await nexusApi.setMode('global', 'grp_001122334455');
    assert.equal(calls[3].url, '/v1/mode');
    assert.deepEqual(JSON.parse(calls[3].body), { mode: 'global', outbound: 'grp_001122334455' });
    assert.equal(modeRes.outbound_display_name, 'Main Proxy');

    // WS stream preserves outbound_display_name
    let sock: WsLike | null = null;
    const wsReceived: ConnectionItem[][] = [];
    const ws = new ControlWsClient({
      buildUrl: () => 'ws://127.0.0.1:9090/v1/ws',
      getToken: () => '',
      getSubscribe: () => ({ channels: ['connections'], since: 0, interval_ms: 1000 }),
      onConnections: (items) => wsReceived.push(items),
      onState: () => {},
      createSocket: () => {
        sock = {
          readyState: 1,
          send: () => {},
          close: () => {},
          onopen: null,
          onmessage: null,
          onerror: null,
          onclose: null,
        };
        return sock;
      },
      pingIntervalMs: 0,
    });
    ws.start();
    sock!.onopen?.({});
    sock!.onmessage?.({
      data: JSON.stringify({
        type: 'connections',
        data: {
          connections: [
            {
              id: '2',
              listener: 1,
              protocol: 'tcp',
              path: 'proxy',
              destination_port: 443,
              upload_bytes: '0',
              download_bytes: '0',
              duration_ms: 1,
              can_close: true,
              outbound: 'ob_112233445566',
              outbound_display_name: 'Tokyo Edge',
            },
          ],
        },
      }),
    });
    ws.stop();
    assert.equal(wsReceived[0]?.[0]?.outbound_display_name, 'Tokyo Edge');
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('EN and ZH dictionaries strictly enforce 2-4 word tool-style copy and KDL-unaware UX', () => {
  const enKeys = Object.keys(EN) as I18nKey[];
  const zhKeys = Object.keys(ZH) as I18nKey[];
  assert.deepEqual([...enKeys].sort(), [...zhKeys].sort());

  const forbidden =
    /\.\.\.|\/v1\/|\b(?:kdl|sqlite|wal|beve|custom_kdl|full_template|routing_profiles?|policy_group|ws|ewma|l3|bearer|401|degraded)\b|\b(?:ob|grp)_[0-9a-f]{6,}\b|\b(?:select a|enable this|if you want|click .* to|please )\b|这里是用来|请点击|请配置|请先|请选择|曜石仪表|暖纸日光|精密琥珀|代次|已淘汰|L3 端点|[.。;；]/i;

  for (const k of enKeys) {
    const en = EN[k];
    const zh = ZH[k];
    assert.ok(en.length > 0, `empty EN.${k}`);
    assert.ok(zh.length > 0, `empty ZH.${k}`);
    assert.equal(forbidden.test(en), false, `forbidden copy in EN.${k}: ${en}`);
    assert.equal(forbidden.test(zh), false, `forbidden copy in ZH.${k}: ${zh}`);

    // Count real English words (ignore {placeholder} tokens and punctuation separators)
    const words = en
      .replace(/\{[^}]+\}/g, '')
      .replace(/[·/,:()?!—–…#>]/g, ' ')
      .trim()
      .split(/\s+/)
      .filter((w) => /[A-Za-z0-9]/.test(w));
    assert.ok(words.length <= 4, `EN.${k} exceeds 4 words (${words.length}): "${en}"`);
  }
});

test('format-labels localizes raw backend enums and sanitizes API errors cleanly', () => {
  setLocale('zh');
  assert.equal(formatGroupMode('selector'), '手动');
  assert.equal(formatGroupMode('url-test'), '自动');
  assert.equal(formatGroupMode('fallback'), '故障转移');
  assert.equal(formatGroupMode('load-balance'), '负载均衡');
  assert.equal(formatNodeState('up'), '可用');
  assert.equal(formatNodeState('timeout'), '超时');
  assert.equal(formatNodeState('up', true), '暂不可用');
  assert.equal(formatRuleType('domain_suffix'), '域名后缀');
  assert.equal(formatRuleType('rule_set'), '规则集');
  assert.equal(formatRuleAction('route'), '代理');
  assert.equal(formatRuleAction('direct'), '直连');
  assert.equal(formatRuleAction('reject'), '拦截');
  assert.equal(formatTargetLabel('direct'), '直连');
  assert.equal(formatControlEvent('selector-changed'), '切换出站');
  assert.equal(formatCacheCleared('all'), '已清缓存');
  assert.equal(formatCacheCleared('rulesets'), '已清规则集');
  assert.equal(formatLogDomain('global'), '全部');
  assert.equal(formatLogDomain('tls'), 'TLS');
  assert.equal(formatLogDomain('quic'), 'QUIC');
  assert.equal(formatLogDomain('tun'), 'TUN');
  assert.equal(formatErrorMessage(new ApiError('unauthorized: bad', 401, 'unauthorized')), '需要认证');
  assert.equal(formatErrorMessage(new ApiError('reload-busy: wait', 409, 'reload-busy')), '操作进行中');

  setLocale('en');
  assert.equal(formatGroupMode('selector'), 'Manual');
  assert.equal(formatGroupMode('url-test'), 'Auto');
  assert.equal(formatRuleType('domain_suffix'), 'Domain Suffix');
  assert.equal(formatRuleAction('reject'), 'Reject');
  assert.equal(formatControlEvent('mode-changed'), 'Mode Changed');
  assert.equal(formatErrorMessage(new ApiError('http-503', 503)), 'Service unavailable');
});
