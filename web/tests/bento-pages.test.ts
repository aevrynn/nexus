import { buildConnectionView } from '../src/pages/connection-view.ts';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  filterPaletteItems,
  previewRuleMatch,
  resolveDiagOutbound,
  type PaletteCommand,
} from '../src/components/palette-logic.ts';
import { setLocale } from '../src/i18n.ts';
import {
  connectionDrawerStyles,
  connectionOutboundTone,
} from '../src/pages/connection-drawer.ts';
import { formatLevelPill } from '../src/pages/log-helpers.ts';
import { sharedStyles } from '../src/styles.ts';
import type { OutboundGroup, RuleItem } from '../src/types.ts';

function readWebSrc(rel: string): string {
  return readFileSync(new URL(`../src/${rel}`, import.meta.url), 'utf8');
}

test('connection helpers resolve outbound tone and Bento drawer/KPI styles stay locked', () => {
  assert.equal(connectionOutboundTone('direct'), 'ok');
  assert.equal(connectionOutboundTone('reject'), 'err');
  assert.equal(connectionOutboundTone('ob_123456'), 'accent');

  // Shared concentric Bento KPI / bar / panel primitives (16px outer, 12px inset, 10px controls, 9px chips)
  assert.equal(sharedStyles.cssText.includes('.bento-4'), true);
  assert.equal(sharedStyles.cssText.includes('.kpi-card'), true);
  assert.equal(sharedStyles.cssText.includes('border-radius: 16px'), true);
  assert.equal(sharedStyles.cssText.includes('border-radius: 12px'), true);
  assert.equal(sharedStyles.cssText.includes('border-radius: 10px'), true);
  assert.equal(sharedStyles.cssText.includes('border-radius: 9px'), true);
  assert.equal(sharedStyles.cssText.includes('border-radius: 26px'), false);
  assert.equal(sharedStyles.cssText.includes('border-radius: 24px'), false);
  assert.equal(sharedStyles.cssText.includes('border-radius: 22px'), false);
  assert.equal(sharedStyles.cssText.includes('border-radius: 18px'), false);
  assert.equal(sharedStyles.cssText.includes('border-radius: 999px'), false);

  // Drawer uses 12px tonal inset trace + metadata group, borderless hairline connection rows, and var(--down) blue download semantics.
  assert.equal(connectionDrawerStyles.cssText.includes('.trace-card'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('.drawer-meta'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('border-radius: 12px'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('.conn-row'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('border-bottom: 1px solid var(--hairline)'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('border-radius: 18px'), false);
  assert.equal(connectionDrawerStyles.cssText.includes('border-radius: 16px'), false);
  assert.equal(connectionDrawerStyles.cssText.includes('.rule-pill-track'), false);

  const connsSrc = readWebSrc('pages/connections-page.ts');
  const drawerSrc = readWebSrc('pages/connection-drawer.ts');
  assert.equal(connsSrc.includes('renderConnectionKpis'), true);
  assert.equal(connsSrc.includes('bento-bar'), true);
  assert.equal(connsSrc.includes('bento-panel'), true);
  assert.equal(connsSrc.includes('<table'), false);
  assert.equal(connsSrc.includes("this.paused ? 'warn' : ''"), true);
  assert.equal(drawerSrc.includes('resolveConnectionRuleAction'), false);
  assert.equal(drawerSrc.includes('color:var(--down)'), true);
  assert.equal(drawerSrc.includes('background:var(--down)'), true);
  assert.equal(drawerSrc.includes('color:var(--primary)'), false);
  assert.equal(drawerSrc.includes('background:var(--primary)'), false);
});

test('logs page uses capsule severity pills (ERR/WRN/INF/DBG/TRC), borderless console rows with 2px left semantic accent bar, and ring-buffer footer', () => {
  assert.equal(formatLevelPill('error'), 'ERR');
  assert.equal(formatLevelPill('fatal'), 'ERR');
  assert.equal(formatLevelPill('warn'), 'WRN');
  assert.equal(formatLevelPill('info'), 'INF');
  assert.equal(formatLevelPill('debug'), 'DBG');
  assert.equal(formatLevelPill('trace'), 'TRC');

  const logsSrc = readWebSrc('pages/logs-page.ts') + readWebSrc('pages/log-styles.ts');
  assert.equal(logsSrc.includes('bento-bar'), true);
  assert.equal(logsSrc.includes('bento-panel'), true);
  assert.equal(logsSrc.includes('border-bottom: 1px solid var(--hairline)'), true);
  assert.equal(logsSrc.includes('border-left: 2px solid transparent'), true);
  assert.equal(logsSrc.includes('.log-footer'), true);
  assert.equal(logsSrc.includes('formatLevelPill'), true);
  assert.equal(logsSrc.includes("this.paused ? 'warn' : ''"), true);
  assert.equal(logsSrc.includes('log-copy'), true);
  assert.equal(logsSrc.includes('formatLogPlainLines([e])'), true);
});

test('rules, diagnostics, DNS query card, and auth modal follow concentric 16/12/10 border-first invariants', () => {
  const rulesSrc = readWebSrc('pages/rules-services-page.ts');
  assert.equal(rulesSrc.includes('bento-panel'), true);
  assert.equal(rulesSrc.includes('.rule-card'), true);
  assert.equal(rulesSrc.includes('border-radius: 12px'), true);
  assert.equal(rulesSrc.includes('border: 1px solid var(--hairline)'), true);
  assert.equal(rulesSrc.includes('border-bottom: 1px solid var(--hairline)'), true);
  assert.equal(rulesSrc.includes('var(--primary-soft)'), true);
  assert.equal(rulesSrc.includes('inset 2.5px 0 0 var(--primary)'), true);
  assert.equal(rulesSrc.includes('color:var(--down)'), true);
  assert.equal(rulesSrc.includes('color:var(--primary)'), false);
  assert.equal(rulesSrc.includes('border-left'), false);
  assert.equal(rulesSrc.includes('<table'), false);

  const diagSrc = readWebSrc('pages/diagnostics-page.ts');
  assert.equal(diagSrc.includes('bento-panel'), true);
  assert.equal(diagSrc.includes('.diag-tile'), true);
  assert.equal(diagSrc.includes('border-radius: 12px'), true);
  assert.equal(diagSrc.includes('border-radius: 10px'), true);
  assert.equal(diagSrc.includes('<table'), false);

  const dnsSrc = readWebSrc('pages/dns-query-card.ts');
  assert.equal(dnsSrc.includes('bento-panel'), true);
  assert.equal(dnsSrc.includes('border-radius: 12px'), true);
  assert.equal(dnsSrc.includes('border-radius: 10px'), true);
  assert.equal(dnsSrc.includes('getLatencyTier'), true);
  assert.equal(dnsSrc.includes('<table'), false);

  const authSrc = readWebSrc('auth-modal.ts');
  assert.equal(authSrc.includes('border-radius: 16px'), true);
  assert.equal(authSrc.includes('border-radius: 10px'), true);
  assert.equal(authSrc.includes('border-radius: 26px'), false);
  assert.equal(authSrc.includes('token-input'), true);

  // Outbounds page renders split UDP selection badge when selected_udp differs from TCP selected.
  const outboundsSrc = readWebSrc('pages/outbounds-page.ts');
  assert.equal(outboundsSrc.includes('selected_udp'), true);
  assert.equal(outboundsSrc.includes('UDP:'), true);
  const splitGroup: OutboundGroup = {
    name: 'proxy', mode: 'url-test', selected: 'ob_hk', selected_display_name: 'HK',
    selected_udp: 'ob_jp', selected_udp_display_name: 'JP UDP', override: false, members: [],
  };
  assert.equal(splitGroup.selected_udp_display_name, 'JP UDP');
});

test('command palette renders concentric 16/12/10 radii and normalizes canonical proxy/Proxy groups to Default/默认', () => {
  const paletteSrc = readWebSrc('components/command-palette.ts');
  assert.equal(paletteSrc.includes('border-radius: 16px'), true);
  assert.equal(paletteSrc.includes('border-radius: 12px'), true);
  assert.equal(paletteSrc.includes('border-radius: 10px'), true);
  assert.equal(paletteSrc.includes('border-radius: 26px'), false);
  assert.equal(paletteSrc.includes('group-pill'), true);
  assert.equal(paletteSrc.includes('border-left'), false);
  assert.equal(paletteSrc.includes('.input-row:focus-within { border-bottom-color: var(--primary-border); box-shadow: inset 0 -2px 0 var(--primary); }'), true);

  const groups: OutboundGroup[] = [
    {
      name: 'proxy',
      display_name: 'Proxy',
      mode: 'selector',
      selected: 'hk-01',
      override: false,
      members: [{ name: 'hk-01', display_name: 'HK 01', state: 'up', latency_ms: 48 }],
    },
  ];
  const rules: RuleItem[] = [
    { index: 1, type: 'domain_suffix', action: 'route', target: 'Proxy', summary: 'example.com' },
  ];
  const cmds: PaletteCommand[] = [];

  setLocale('en');
  const enItems = filterPaletteItems('hk', groups, cmds);
  assert.equal(enItems.length, 1);
  assert.equal(enItems[0].kind, 'node');
  if (enItems[0].kind === 'node') {
    assert.equal(enItems[0].groupLabel, 'Default');
  }
  const enDiag = resolveDiagOutbound(previewRuleMatch('api.example.com', rules, 'rule'), groups);
  assert.equal(enDiag?.groupLabel, 'Default');

  setLocale('zh');
  const zhItems = filterPaletteItems('hk', groups, cmds);
  assert.equal(zhItems.length, 1);
  if (zhItems[0].kind === 'node') {
    assert.equal(zhItems[0].groupLabel, '默认');
  }
  const zhDiag = resolveDiagOutbound(previewRuleMatch('api.example.com', rules, 'rule'), groups);
  assert.equal(zhDiag?.groupLabel, '默认');
  setLocale('en');
});

test('GUI polish fixes keep h1 scale, warn button, mobile nav indicator, node full-card click, and hero de-dup locked', () => {
  assert.equal(/h1\s*\{[^}]*font-size:\s*22px/.test(sharedStyles.cssText), true);
  assert.equal(sharedStyles.cssText.includes('button.warn'), true);

  const shellSrc = readWebSrc('shell-styles.ts');
  assert.equal(/@media \(max-width: 860px\)[\s\S]*nav a\.active::before[\s\S]*height:\s*2px/.test(shellSrc), true);

  const overviewCardsSrc = readWebSrc('pages/overview-cards.ts');
  const heroMetaBlock = overviewCardsSrc.slice(
    overviewCardsSrc.indexOf('<div class="hero-meta-col">'),
    overviewCardsSrc.indexOf('</section>', overviewCardsSrc.indexOf('<div class="hero-meta-col">')),
  );
  assert.equal(heroMetaBlock.includes("overview.mode"), false);
  assert.equal(overviewCardsSrc.includes('kv-chevron'), true);

  const nodeCardSrc = readWebSrc('pages/outbound-node-card.ts');
  assert.equal(nodeCardSrc.includes('.node-card.switchable'), true);
  assert.equal(nodeCardSrc.includes('cursor: pointer'), true);
  assert.equal(nodeCardSrc.includes('e.stopPropagation()'), true);
  assert.equal(nodeCardSrc.includes("closest('button.probe-pill')"), true);
  assert.equal(connectionDrawerStyles.cssText.includes('.drawer-scrim'), true);
  assert.equal(readWebSrc('store.ts').includes('visibilitychange'), true);
  assert.equal(readWebSrc('pages/logs-page.ts').includes("'fatal'"), true);
  assert.equal(readWebSrc('pages/logs-page.ts').includes("'off'"), true);
});

test('connection view orders by age across workers and aggregates only matching rows', () => {
  const base = { id: '257', duration_ms: 8000, listener: 1, path: 'direct', protocol: 'tcp',
    target: 'older', destination_port: 443, upload_bytes: '15', download_bytes: '10', can_close: true };
  const rows = [base, { ...base, id: '2', protocol: 'xudp', duration_ms: 500, target: 'edge' }];
  const latest = buildConnectionView(rows, '', 'all', 'newest');
  assert.deepEqual(latest.ids, ['2', '257']);
  assert.equal(rows[0].id, '257');
  const filtered = buildConnectionView(rows, ' EDGE ', 'udp', 'down');
  assert.deepEqual(filtered.ids, ['2']);
  assert.deepEqual([filtered.totalUp, filtered.totalDown, filtered.udpCount, filtered.tcpCount], [15, 10, 1, 0]);
  const empty = buildConnectionView(rows, '', 'socks5', 'bytes');
  assert.deepEqual(empty.specificProtocols, ['socks5', 'xudp']);
  assert.deepEqual(empty.ids, []);
});
