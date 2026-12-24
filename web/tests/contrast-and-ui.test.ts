import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { ApiError, getBearerToken, getLatencyTier, nexusApi, onAuthEvent, setBearerToken } from '../src/api.ts';
import {
  filterPaletteItems, hasFakeIpAnswer, isFakeIpAddress,
  previewRuleMatch, resolveDiagOutbound, type PaletteCommand,
} from '../src/components/palette-logic.ts';
import { runtimeHealthStyles } from '../src/components/runtime-health.ts';
import {
  buildSmoothWavePaths, formatChartAriaSummary, formatUptimeClock, splitRateParts,
} from '../src/components/telemetry-math.ts';
import { throughputChartStyles } from '../src/components/throughput-chart.ts';
import { setLocale, t } from '../src/i18n.ts';
import { EN } from '../src/i18n-en.ts';
import { ZH } from '../src/i18n-zh.ts';
import { mergeLogEntries } from '../src/pages/log-helpers.ts';
import { nodeCardStyles } from '../src/pages/outbound-node-card.ts';
import { shellStyles } from '../src/shell-styles.ts';
import { sharedStyles } from '../src/styles.ts';
import { applyThemeToDocument } from '../src/theme-dom.ts';
import { themeVarsCss } from '../src/theme.ts';
import type { LogEntry, OutboundGroup, ResolvedTheme, RuleItem } from '../src/types.ts';

type Rgb = [number, number, number];
type Rgba = [number, number, number, number];

function parseColor(raw: string): Rgba {
  const s = raw.trim().toLowerCase();
  const hex = /^#([0-9a-f]{6})$/.exec(s);
  if (hex) {
    const n = hex[1];
    return [parseInt(n.slice(0, 2), 16), parseInt(n.slice(2, 4), 16), parseInt(n.slice(4, 6), 16), 1];
  }
  const rgba = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)$/.exec(s);
  if (rgba) return [Number(rgba[1]), Number(rgba[2]), Number(rgba[3]), rgba[4] !== undefined ? Number(rgba[4]) : 1];
  throw new Error(`Unsupported color token: ${raw}`);
}

function blendOver(fg: Rgba, bg: Rgb): Rgb {
  const a = fg[3];
  return [fg[0] * a + bg[0] * (1 - a), fg[1] * a + bg[1] * (1 - a), fg[2] * a + bg[2] * (1 - a)];
}

function relLum(rgb: Rgb): number {
  const lin = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2]);
}

function contrastRatio(c1: Rgb, c2: Rgb): number {
  const l1 = relLum(c1);
  const l2 = relLum(c2);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function extractThemeVars(theme: ResolvedTheme): Record<string, string> {
  const css = themeVarsCss.cssText;
  const raw: Record<string, string> = {};
  const ruleRe = /([^{}]+)\{([^{}]+)\}/g;
  for (const match of css.matchAll(ruleRe)) {
    const selector = match[1].trim();
    const body = match[2];
    const isUniversalHost = /(?:^|,)\s*:host\s*(?:,|$)/.test(selector);
    const applies =
      selector.includes(`[data-theme='${theme}']`) ||
      (isUniversalHost && (theme === 'obsidian' || !selector.includes('[data-theme=')));
    if (!applies) continue;
    for (const decl of body.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)) {
      raw[decl[1]] = decl[2].trim();
    }
  }
  const resolveVal = (v: string, depth = 0): string => {
    if (depth > 6) return v;
    const m = /^var\(\s*(--[a-z0-9-]+)\s*\)$/.exec(v);
    if (!m || !(m[1] in raw)) return v;
    return resolveVal(raw[m[1]], depth + 1);
  };
  const resolved: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    resolved[k] = resolveVal(v);
  }
  return resolved;
}

test('all 3 Sage-Neutral themes lock exact tonal tokens and meet WCAG contrast', () => {
  const expected: Record<ResolvedTheme, Record<string, string>> = {
    daylight: {
      '--page': '#f5f6f5',
      '--card': '#ffffff',
      '--tone': '#f0f2f1',
      '--inset': '#e6e9e8',
      '--hairline': '#e4e7e6',
      '--primary': '#4f6f69',
      '--primary-solid': '#4f6f69',
      '--primary-soft': 'rgba(79, 111, 105, 0.11)',
      '--down': '#2563eb',
      '--upload': '#15803d',
      '--success': '#15803d',
      '--success-soft': '#dcfce7',
      '--warn': '#b45309',
      '--error': '#b91c1c',
      '--text': '#181c1b',
      '--text-secondary': '#4e5855',
      '--text-muted': '#5d6764',
    },
    obsidian: {
      '--page': '#111413',
      '--card': '#181c1b',
      '--tone': '#202524',
      '--inset': '#272d2b',
      '--hairline': '#2a302e',
      '--primary': '#6e9c93',
      '--primary-solid': '#3f6a62',
      '--primary-soft': 'rgba(110, 156, 147, 0.16)',
      '--down': '#60a5fa',
      '--upload': '#34d399',
      '--success': '#34d399',
      '--success-soft': 'rgba(16, 185, 129, 0.14)',
      '--warn': '#fbbf24',
      '--error': '#f87171',
      '--text': '#f2f4f3',
      '--text-secondary': '#a2aea9',
      '--text-muted': '#8a9792',
    },
    amber: {
      '--page': '#141210',
      '--card': '#1c1916',
      '--tone': '#25201b',
      '--inset': '#302a23',
      '--hairline': '#2f2922',
      '--primary': '#f59e0b',
    },
  };

  for (const theme of ['obsidian', 'daylight', 'amber'] as ResolvedTheme[]) {
    const v = extractThemeVars(theme);
    for (const [k, val] of Object.entries(expected[theme])) {
      assert.equal(v[k]?.toLowerCase(), val.toLowerCase(), `${theme}.${k} token mismatch`);
    }

    const rgb = (key: string): Rgb => {
      const c = parseColor(v[key]);
      assert.equal(c[3], 1, `${theme}.${key} expected opaque`);
      return [c[0], c[1], c[2]];
    };

    const page = rgb('--page');
    const card = rgb('--card');
    const tone = rgb('--tone');
    const inset = rgb('--inset');
    const text = rgb('--text');
    const textSec = rgb('--text-secondary');
    const textMuted = rgb('--text-muted');
    const primarySolid = rgb('--primary-solid');
    const primaryFg = rgb('--primary-fg');
    const primaryText = rgb('--primary-text');
    const primarySoft = parseColor(v['--primary-soft']);
    const success = rgb('--success');
    const successSoft = parseColor(v['--success-soft']);
    const warn = rgb('--warn');
    const warnSoft = parseColor(v['--warn-soft']);

    for (const [name, base] of Object.entries({ page, card, tone, inset })) {
      const cr = contrastRatio(text, base);
      assert.ok(cr > 12, `${theme} primary text on ${name} must be > 12:1, got ${cr.toFixed(2)}`);
      const secCr = contrastRatio(textSec, base);
      assert.ok(secCr >= 4.5, `${theme} secondary text on ${name} must be >= 4.5:1, got ${secCr.toFixed(2)}`);
    }

    const down = rgb('--down');
    assert.ok(contrastRatio(textMuted, card) >= 4.5, `${theme} muted on card must be >= 4.5:1`);
    assert.ok(contrastRatio(down, card) >= 4.5 && contrastRatio(down, tone) >= 4.5, `${theme} --down AA failed`);
    assert.ok(contrastRatio(primaryFg, primarySolid) >= 3.5, `${theme} primary CTA contrast failed`);
    assert.ok(
      contrastRatio(primaryText, blendOver(primarySoft, card)) >= 4.5,
      `${theme} primary pill text on card must be >= 4.5:1`,
    );
    assert.ok(
      contrastRatio(success, blendOver(successSoft, card)) >= 4.5,
      `${theme} success pill on card must be >= 4.5:1`,
    );
    assert.ok(contrastRatio(warn, blendOver(warnSoft, card)) >= 4.5, `${theme} warn pill on card must be >= 4.5:1`);
    assert.ok(contrastRatio(rgb('--error'), blendOver(parseColor(v['--error-soft']), card)) >= 4.5, `${theme} error pill AA`);
    assert.ok(contrastRatio(rgb('--lat-slow-fg'), blendOver(parseColor(v['--lat-slow-bg']), card)) >= 4.5, `${theme} slow pill AA`);
    assert.ok(contrastRatio(rgb('--control-border'), card) >= 3.0, `${theme} control-border >= 3.0:1`);
    assert.equal(v['--error-solid']?.toLowerCase(), '#dc2626', `${theme}.--error-solid token mismatch`);
    assert.ok(contrastRatio([255, 255, 255], rgb('--error-solid')) >= 4.5, `${theme} white on --error-solid >= 4.5:1`);
  }
});

test('Nexus 4-tier latency classification, independent waveform scaling, splitRateParts, and uptime clock work accurately', () => {
  // Nexus native 4-tier latency thresholds: <80ms fast, <180ms good, <350ms mid, >=350ms slow, timeout down.
  assert.equal(getLatencyTier(28, 'up'), 'fast');
  assert.equal(getLatencyTier(118, 'up'), 'good');
  assert.equal(getLatencyTier(245, 'up'), 'mid');
  assert.equal(getLatencyTier(388, 'up'), 'slow');
  assert.equal(getLatencyTier(1250, 'up'), 'slow');
  assert.equal(getLatencyTier(null, 'timeout'), 'down');
  assert.equal(getLatencyTier(0, 'down'), 'down');
  assert.equal(getLatencyTier(null, 'unknown'), 'unprobed');

  // Independent RX/TX waveform scaling produces distinct smooth cubic Bezier curves.
  const idle = buildSmoothWavePaths([0, 0, 0]);
  assert.equal(idle.hasSignal, false);
  assert.equal(idle.line, '');

  const rxWave = buildSmoothWavePaths([1024, 512000, 1024000, 768000], 240, 68, 1024);
  const txWave = buildSmoothWavePaths([512, 4096, 8192, 2048], 240, 68, 1024);
  assert.equal(rxWave.hasSignal, true);
  assert.equal(txWave.hasSignal, true);
  assert.ok(rxWave.line.startsWith('M 0.0 ') && rxWave.line.includes(' C '));
  assert.ok(txWave.area.endsWith(' Z'));
  assert.equal(rxWave.peak, 1024000);
  assert.equal(txWave.peak, 8192);

  assert.deepEqual(splitRateParts(0), { value: '0', unit: 'B/s' });
  assert.deepEqual(splitRateParts(1536), { value: '1.5', unit: 'KiB/s' });
  assert.deepEqual(splitRateParts(2 * 1024 * 1024), { value: '2.00', unit: 'MiB/s' });

  assert.equal(formatUptimeClock(500), '');
  assert.equal(formatUptimeClock(65_000), '01:05');
  assert.equal(formatUptimeClock(3_661_000), '1:01:01');
});

test('nexusApi.health(candidate) verifies key without clobbering stored token or firing unauthorized', async () => {
  const origWindow = globalThis.window;
  const origFetch = globalThis.fetch;
  const storage = new Map<string, string>();
  globalThis.window = {
    sessionStorage: {
      getItem: (k: string) => storage.get(k) ?? null,
      setItem: (k: string, val: string) => {
        storage.set(k, val);
      },
      removeItem: (k: string) => {
        storage.delete(k);
      },
    },
  } as unknown as Window & typeof globalThis;

  let unauthEvents = 0;
  const unsub = onAuthEvent('unauthorized', () => unauthEvents++);
  const seenAuthHeaders: string[] = [];

  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const auth = new Headers(init?.headers).get('Authorization') ?? '';
    seenAuthHeaders.push(auth);
    if (auth === 'Bearer valid-secret') {
      return new Response(JSON.stringify({ status: 'ok', instance: 'nx-main' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response('{"error":{"code":"unauthorized","message":"denied"}}', { status: 401 });
  }) as typeof fetch;

  try {
    setBearerToken('valid-secret');
    assert.equal(getBearerToken(), 'valid-secret');

    await assert.rejects(
      () => nexusApi.health('typo-secret'),
      (err: unknown) => err instanceof ApiError && err.status === 401,
    );
    assert.equal(getBearerToken(), 'valid-secret');
    assert.equal(unauthEvents, 0);
    assert.equal(seenAuthHeaders[0], 'Bearer typo-secret');

    const ok = await nexusApi.health('valid-secret');
    assert.equal(ok.instance, 'nx-main');
    assert.equal(seenAuthHeaders[1], 'Bearer valid-secret');
  } finally {
    unsub();
    globalThis.fetch = origFetch;
    globalThis.window = origWindow;
  }
});

test('palette-logic skips non-switchable groups, resolves diag outbound RTT, and detects FakeIP CIDRs', () => {
  const groups: OutboundGroup[] = [
    {
      name: 'grp_fallback01',
      display_name: 'Health Fallback',
      mode: 'fallback',
      selected: 'ob_111111111111',
      override: false,
      members: [{ name: 'ob_111111111111', display_name: 'Backup', state: 'up', latency_ms: 90 }],
    },
    {
      name: 'grp_select01',
      display_name: 'Main Proxy',
      mode: 'selector',
      selected: 'ob_222222222222',
      selected_display_name: 'HK Edge 01',
      override: false,
      members: [
        { name: 'ob_222222222222', display_name: 'HK Edge 01', state: 'up', latency_ms: 34 },
        { name: 'ob_333333333333', display_name: 'JP Edge 02', state: 'up', latency_ms: 62 },
      ],
    },
  ];
  const cmds: PaletteCommand[] = [
    { id: 'mode:rule', label: 'Mode: Rule', keywords: 'rule', pinned: true },
  ];

  const pinned = filterPaletteItems('', groups, cmds);
  const pinnedNodes = pinned.filter((i) => i.kind === 'node');
  assert.equal(pinnedNodes.length, 2);
  assert.equal(pinnedNodes[0].group, 'grp_select01');
  assert.equal(filterPaletteItems('', [groups[0]], cmds).filter((i) => i.kind === 'node').length, 0);

  const rules: RuleItem[] = [
    {
      index: 1,
      type: 'domain_suffix',
      action: 'route',
      target: 'grp_select01',
      target_display_name: 'Main Proxy',
      summary: 'github.com',
    },
    {
      index: 2,
      type: 'domain',
      action: 'reject',
      target: 'block',
      summary: 'ads.example.com',
    },
  ];
  const p1 = previewRuleMatch('api.github.com', rules, 'rule');
  const exit1 = resolveDiagOutbound(p1, groups);
  assert.deepEqual(exit1, {
    groupLabel: 'Main Proxy',
    nodeLabel: 'HK Edge 01',
    rttMs: 34,
    tier: 'fast',
  });

  const p2 = previewRuleMatch('ads.example.com', rules, 'rule');
  assert.equal(resolveDiagOutbound(p2, groups), null);

  assert.equal(isFakeIpAddress('198.18.0.1'), true);
  assert.equal(isFakeIpAddress('198.19.255.254'), true);
  assert.equal(isFakeIpAddress('198.17.255.255'), false);
  assert.equal(isFakeIpAddress('198.20.0.1'), false);
  assert.equal(isFakeIpAddress('1.1.1.1'), false);
  assert.equal(isFakeIpAddress('fc00::1'), true);
  assert.equal(isFakeIpAddress('fd12:3456::1'), true);
  assert.equal(isFakeIpAddress('[fdff::1]'), true);
  assert.equal(isFakeIpAddress('::ffff:198.18.0.12'), true);
  assert.equal(isFakeIpAddress('fe80::1'), false);
  assert.equal(isFakeIpAddress('fbff::1'), false);
  assert.equal(isFakeIpAddress('fc::1'), false);
  assert.equal(isFakeIpAddress('2001:db8::1'), false);

  assert.equal(
    hasFakeIpAnswer({
      answers: [{ name: 'example.com', type: 'A', ttl: 1, data: '198.18.0.42' }],
    }),
    true,
  );
  assert.equal(
    hasFakeIpAnswer({
      answers: [{ name: 'example.com', type: 'A', ttl: 60, data: '93.184.216.34' }],
    }),
    false,
  );
});

test('chart ARIA includes onset labels, paired theme-color metas sync, and log merge deduplicates cleanly', () => {
  setLocale('en');
  assert.equal(formatChartAriaSummary('1.0 KiB/s', [], t), 'Throughput · 1.0 KiB/s · 0');
  assert.equal(
    formatChartAriaSummary('2.5 MiB/s', [{ label: 'HK-01' }, { label: 'Global' }], t),
    'Throughput · 2.5 MiB/s · 2 (HK-01, Global)',
  );

  const darkMeta = { name: 'theme-color', media: '(prefers-color-scheme: dark)', content: '#111413' };
  const lightMeta = { name: 'theme-color', media: '(prefers-color-scheme: light)', content: '#f5f6f5' };
  const fakeDoc = {
    documentElement: { dataset: {} as Record<string, string>, style: { colorScheme: '' } },
    querySelectorAll: (sel: string) =>
      sel === 'meta[name="theme-color"]' ? [darkMeta, lightMeta] : [],
    querySelector: () => darkMeta,
  } as unknown as Document;

  applyThemeToDocument('amber', fakeDoc);
  assert.equal(darkMeta.content, '#141210');
  assert.equal(lightMeta.content, '#141210');
  assert.equal(fakeDoc.documentElement.style.colorScheme, 'dark');

  applyThemeToDocument('daylight', fakeDoc);
  assert.equal(darkMeta.content, '#f5f6f5');
  assert.equal(lightMeta.content, '#f5f6f5');
  assert.equal(fakeDoc.documentElement.style.colorScheme, 'light');

  const mk = (seq: number): LogEntry => ({
    seq,
    timestamp_ns: seq * 1000,
    level: 'info',
    domain: 'route',
    event: 1,
    session: 1,
    message: `m${seq}`,
  });
  const merged = mergeLogEntries([mk(1), mk(4)], [mk(2), mk(3), mk(4)], 3);
  assert.deepEqual(
    merged.map((e) => e.seq),
    [2, 3, 4],
  );
});

test('Responsive overview CSS, layout invariants, and hard prohibitions stay locked', () => {
  assert.equal(runtimeHealthStyles.cssText.includes('opacity: 0.72'), false);
  assert.equal(runtimeHealthStyles.cssText.includes('border-radius: 12px'), true);
  assert.equal(throughputChartStyles.cssText.includes('.rate-badge'), true);
  assert.equal(throughputChartStyles.cssText.includes('border-radius: 16px'), true);
  assert.equal(sharedStyles.cssText.includes('border-radius: 16px'), true);
  assert.equal(sharedStyles.cssText.includes('min-width: 12ch'), true);
  assert.equal(sharedStyles.cssText.includes('.byte-slot'), false);
  assert.equal(sharedStyles.cssText.includes('.nowrap'), true);

  // Seamless sidebar sharing page ground (--page), 12px nav active pill with accent indicator, NO vertical border-right.
  assert.equal(shellStyles.cssText.includes('.skip-link'), true);
  assert.equal(shellStyles.cssText.includes('overflow-y: auto'), true);
  assert.equal(shellStyles.cssText.includes('env(safe-area-inset-right)'), true);
  assert.equal(shellStyles.cssText.includes('border-right'), false);
  assert.equal(shellStyles.cssText.includes('border-radius: 12px'), true);
  assert.equal(shellStyles.cssText.includes('border-radius: 999px'), false);

  // Hard Prohibition: ZERO half-width background latency bars (.lat-meter); crisp 12px border-first node cards + 3px selected stripe.
  assert.equal(nodeCardStyles.cssText.includes('lat-meter'), false);
  assert.equal(nodeCardStyles.cssText.includes('border-radius: 12px'), true);
  assert.equal(nodeCardStyles.cssText.includes('1px solid var(--hairline)'), true);
  assert.equal(nodeCardStyles.cssText.includes('inset 3px 0 0 var(--primary)'), true);
  assert.equal(nodeCardStyles.cssText.includes('.check-badge'), true);

  // Hard Prohibition: ZERO miniature theme swatch drawings; clean 4-segment pill theme bar.
  for (const forbidden of ['.theme-swatches', '.swatch-btn', '.swatch-chip', '.swatch-dot']) {
    assert.equal(shellStyles.cssText.includes(forbidden), false, `shellStyles must not contain ${forbidden}`);
  }
  assert.equal(shellStyles.cssText.includes('.theme-segment'), true);
  assert.equal(shellStyles.cssText.includes('button.theme-seg-btn'), true);

  const mainSrc = readFileSync(new URL('../src/main.ts', import.meta.url), 'utf8');
  assert.equal(/swatch-(?:btn|chip|dot)|theme-swatches/.test(mainSrc), false);
  assert.equal(mainSrc.includes('theme-segment'), true);

  // Responsive column invariants + concentric 16/12/9 radii + ZERO TUN/LAN/Inbound/Memory/SystemProxy pills.
  const overviewPageSrc = readFileSync(new URL('../src/pages/overview-page.ts', import.meta.url), 'utf8');
  const overviewCardsSrc = readFileSync(new URL('../src/pages/overview-cards.ts', import.meta.url), 'utf8');
  const overviewSrc = overviewPageSrc + overviewCardsSrc;
  assert.equal(overviewPageSrc.includes("requestNavigate('/routing')"), true);
  assert.equal(overviewPageSrc.includes("requestNavigate('/diagnostics')"), true);
  assert.equal(overviewPageSrc.includes('nexusApi.rules('), false);
  assert.equal(overviewCardsSrc.includes('rulesCount'), false);
  assert.equal(overviewPageSrc.includes("requestNavigate('/services')"), false);
  for (const key of ['nav.overview', 'nav.outbounds', 'nav.connections', 'nav.rules', 'nav.dns', 'nav.logs', 'nav.diagnostics'] as const) {
    assert.equal(EN[key].includes('&'), false, `EN.${key} must not be a compound nav label`);
    assert.equal(ZH[key].includes('与'), false, `ZH.${key} must not be a compound nav label`);
  }
  assert.equal(overviewCardsSrc.includes('var(--error-solid)'), true);
  assert.equal(overviewCardsSrc.includes('<span class="truncate">${p.heroLabel}</span>'), true);
  assert.equal(overviewCardsSrc.includes('border-radius: 7px'), false);
  assert.match(overviewSrc, /@container .*?\{\s*\.overview-panels \{ grid-template-columns: minmax\(0, 1fr\)/);
  assert.match(overviewPageSrc, /busy: this.busy \|\| !connected \|\| appStore.authRequired/);
  assert.match(overviewPageSrc, /activeSessions: connected \? st\?\.active_sessions : undefined/);
  assert.equal(overviewCardsSrc.includes('hero-cta'), false);
  assert.equal(overviewSrc.includes('border-radius: 16px'), true);
  assert.equal(overviewSrc.includes('border-radius: 12px'), true);
  assert.equal(overviewSrc.includes('border-radius: 9px'), true);
  assert.equal(overviewSrc.includes('renderSessionOverviewCard'), true);
  assert.equal(overviewSrc.includes('renderSpeedCards'), true);
  assert.equal(overviewSrc.includes('renderComponentHealthStrip'), false);
  assert.equal(/局域网|系统代理|入站|内存|\bTUN\b/.test(overviewSrc), false);

  // Outbounds Bento layout preserving Nexus native latency spectrum & P50 readout (no node-card lat-meter).
  const outboundsSrc = readFileSync(new URL('../src/pages/outbounds-page.ts', import.meta.url), 'utf8');
  assert.equal(outboundsSrc.includes('group-tabs-bar'), true);
  assert.equal(outboundsSrc.includes('border-radius: 10px'), true);
  assert.equal(outboundsSrc.includes('.bento-panel {'), false);
  assert.equal(outboundsSrc.includes('latency-spectrum'), true);
  assert.equal(outboundsSrc.includes('lat-meter'), false);

  assert.equal(EN['theme.short.system'], 'Auto');
  assert.equal(EN['theme.short.daylight'], 'Light');
  assert.equal(EN['theme.short.obsidian'], 'Dark');
  assert.equal(EN['theme.short.amber'], 'Amber');
  assert.equal(ZH['theme.short.system'], '自动');
  assert.equal(ZH['theme.short.daylight'], '浅');
  assert.equal(ZH['theme.short.obsidian'], '深');
  assert.equal(ZH['theme.short.amber'], '琥珀');
  assert.equal(EN['outbounds.defaultGroup'], 'Default');
  assert.equal(ZH['outbounds.defaultGroup'], '默认');
});
