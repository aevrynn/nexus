import {
  displayNameOrTag,
  getLatencyTier,
  groupLabel,
  groupSelectedLabel,
  memberLabel,
  ruleTargetLabel,
  type DnsQueryResponse,
  type LatencyTier,
  type OutboundGroup,
  type OutboundMember,
  type RuleItem,
} from '../api.ts';
import { t, type I18nKey } from '../i18n.ts';

function isSwitchableGroup(group: OutboundGroup): boolean {
  return group.mode === 'selector' || group.mode === 'select' || group.mode === 'url-test';
}

export function findProbeableGroup(groups: OutboundGroup[]): OutboundGroup | null {
  return groups.find((g) => g.mode !== 'select' && g.mode !== 'selector') ?? null;
}

export function buildPaletteCommands(
  tr: (key: I18nKey, params?: Record<string, string | number>) => string,
): PaletteCommand[] {
  return [
    { id: 'mode:rule', label: tr('palette.cmd.rule'), keywords: 'rule mode', pinned: true },
    { id: 'mode:global', label: tr('palette.cmd.global'), keywords: 'global mode', pinned: true },
    { id: 'mode:direct', label: tr('palette.cmd.direct'), keywords: 'direct mode', pinned: true },
    { id: 'action:probe', label: tr('palette.cmd.probe'), keywords: 'probe latency test', pinned: true },
    { id: 'action:flush-fakeip', label: tr('palette.cmd.flushFakeip'), keywords: 'flush fakeip cache', pinned: true },
    { id: 'action:flush-dns', label: tr('palette.cmd.flushDns'), keywords: 'flush clear dns cache' },
    { id: 'action:reload', label: tr('palette.cmd.reload'), keywords: 'reload config', pinned: true },
    { id: 'theme:obsidian', label: tr('palette.cmd.theme', { name: tr('theme.obsidian') }), keywords: 'theme dark' },
    { id: 'theme:daylight', label: tr('palette.cmd.theme', { name: tr('theme.daylight') }), keywords: 'theme light' },
    { id: 'theme:amber', label: tr('palette.cmd.theme', { name: tr('theme.amber') }), keywords: 'theme amber' },
    { id: 'theme:system', label: tr('palette.cmd.theme', { name: tr('theme.system') }), keywords: 'theme auto system' },
    { id: 'nav:/', label: tr('palette.cmd.nav', { page: tr('nav.overview') }), keywords: 'nav home overview 首页 1' },
    { id: 'nav:/outbounds', label: tr('palette.cmd.nav', { page: tr('nav.outbounds') }), keywords: 'nav outbounds groups endpoints 2' },
    { id: 'nav:/connections', label: tr('palette.cmd.nav', { page: tr('nav.connections') }), keywords: 'nav connections 3' },
    { id: 'nav:/routing', label: tr('palette.cmd.nav', { page: tr('nav.rules') }), keywords: 'nav routing rules 4' },
    { id: 'nav:/dns', label: tr('palette.cmd.nav', { page: tr('nav.dns') }), keywords: 'nav dns query fakeip 5' },
    { id: 'nav:/logs', label: tr('palette.cmd.nav', { page: tr('nav.logs') }), keywords: 'nav logs 6' },
    { id: 'nav:/diagnostics', label: tr('palette.cmd.nav', { page: tr('nav.diagnostics') }), keywords: 'nav diagnostics auth 7' },
  ];
}

const HOST_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;

export interface PaletteCommand {
  id: string;
  label: string;
  keywords: string;
  pinned?: boolean;
}

export type PaletteItem =
  | { kind: 'command'; id: string; command: PaletteCommand }
  | { kind: 'node'; id: string; group: string; groupLabel: string; member: OutboundMember; active: boolean };

export interface RulePreviewResult {
  ruleIndex: number | null;
  ruleType: string;
  action: string;
  target: string;
  targetTag: string;
  summary: string;
  opaqueHint: boolean;
}

export interface DiagOutboundInfo {
  groupLabel: string;
  nodeLabel: string;
  rttMs?: number;
  tier?: LatencyTier;
}

function isFakeIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    if (n < 0 || n > 255) return false;
    nums.push(n);
  }
  return nums[0] === 198 && (nums[1] === 18 || nums[1] === 19);
}

export function isFakeIpAddress(raw: string): boolean {
  const cleaned = raw.trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (!cleaned) return false;
  if (isFakeIpv4(cleaned)) return true;
  if (!cleaned.includes(':') || !/^[0-9a-f:.]+$/.test(cleaned)) return false;
  const v4Mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(cleaned);
  if (v4Mapped) return isFakeIpv4(v4Mapped[1]);
  if (cleaned.startsWith(':')) return false;
  const firstHex = cleaned.split(':')[0] ?? '';
  if (!/^[0-9a-f]{1,4}$/.test(firstHex)) return false;
  const firstVal = Number.parseInt(firstHex, 16);
  return (firstVal & 0xfe00) === 0xfc00;
}

export function hasFakeIpAnswer(
  res: Pick<DnsQueryResponse, 'answers'> | null | undefined,
): boolean {
  return Boolean(res?.answers?.some((a) => isFakeIpAddress(a.data)));
}

export function resolveDiagOutbound(
  preview: RulePreviewResult,
  groups: readonly OutboundGroup[],
): DiagOutboundInfo | null {
  const action = preview.action.toLowerCase();
  const tag = preview.targetTag.trim();
  const tagLower = tag.toLowerCase();
  if (
    action === 'reject' ||
    action === 'block' ||
    action === 'direct' ||
    tagLower === 'direct' ||
    tagLower === 'bypass' ||
    tagLower === 'reject' ||
    tagLower === 'block'
  ) {
    return null;
  }

  const targetLower = preview.target.trim().toLowerCase();
  const matchedGroup = groups.find(
    (g) =>
      (tag && g.name === tag) ||
      (tagLower && g.name.toLowerCase() === tagLower) ||
      (preview.target &&
        (groupLabel(g) === preview.target ||
          (g.display_name ?? '').trim().toLowerCase() === targetLower)),
  );
  if (matchedGroup) {
    const active = matchedGroup.members.find((m) => m.name === matchedGroup.selected);
    const nodeLabel = groupSelectedLabel(matchedGroup);
    if (!nodeLabel) return null;
    return {
      groupLabel: groupLabel(matchedGroup),
      nodeLabel,
      rttMs: active?.latency_ms,
      tier: active
        ? active.breaker_open
          ? 'down'
          : getLatencyTier(active.latency_ms, active.state)
        : undefined,
    };
  }

  for (const g of groups) {
    const mem = g.members.find(
      (m) => (tag && m.name === tag) || (preview.target && memberLabel(m) === preview.target),
    );
    if (mem) {
      return {
        groupLabel: groupLabel(g),
        nodeLabel: memberLabel(mem),
        rttMs: mem.latency_ms,
        tier: mem.breaker_open ? 'down' : getLatencyTier(mem.latency_ms, mem.state),
      };
    }
  }
  return null;
}

export function normalizeHostQuery(raw: string): string {
  let s = raw.trim();
  if (!s || s.startsWith('>') || /\s/.test(s)) return '';
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  s = s.split('/')[0] ?? '';
  if (s.startsWith('[')) return '';
  const colonIdx = s.lastIndexOf(':');
  if (colonIdx > 0 && /^\d+$/.test(s.slice(colonIdx + 1))) {
    s = s.slice(0, colonIdx);
  }
  s = s.replace(/\.$/, '').toLowerCase();
  return HOST_RE.test(s) ? s : '';
}

function splitMatchers(summary: string): string[] {
  return summary
    .split(/[,\s|]+/)
    .map((tok) => tok.replace(/^[^=]*=/, '').trim().toLowerCase())
    .filter(Boolean);
}

export function extractDomainFromRule(rule: RuleItem): string {
  const type = rule.type.toLowerCase();
  if (type === 'domain' || type === 'domain_suffix' || type === 'domain-suffix' || type === 'host') {
    for (const tok of splitMatchers(rule.summary)) {
      const clean = tok.replace(/^\.+/, '');
      if (HOST_RE.test(clean)) return clean;
    }
  }
  for (const tok of splitMatchers(rule.summary)) {
    const clean = tok.replace(/^\.+/, '');
    if (HOST_RE.test(clean)) return clean;
  }
  return '';
}

export function previewRuleMatch(
  host: string,
  rules: RuleItem[],
  activeMode: string,
  globalOutbound = '',
  globalOutboundDisplayName = '',
): RulePreviewResult {
  const h = host.trim().toLowerCase();
  if (activeMode === 'direct') {
    return {
      ruleIndex: null,
      ruleType: 'mode',
      action: 'direct',
      target: 'direct',
      targetTag: 'direct',
      summary: 'direct',
      opaqueHint: false,
    };
  }
  if (activeMode === 'global') {
    return {
      ruleIndex: null,
      ruleType: 'mode',
      action: 'route',
      target: displayNameOrTag(globalOutboundDisplayName, globalOutbound) || 'global',
      targetTag: globalOutbound || 'global',
      summary: 'global',
      opaqueHint: false,
    };
  }

  let opaqueSeen = false;
  for (const r of rules) {
    const t = r.type.toLowerCase();
    const tokens = splitMatchers(r.summary);
    const target = ruleTargetLabel(r) || r.action;
    if (
      t.includes('rule-set') ||
      t.includes('rule_set') ||
      t.includes('ruleset') ||
      t.includes('geosite') ||
      t.includes('geoip')
    ) {
      opaqueSeen = true;
      continue;
    }
    if (t === 'domain' || t === 'host') {
      if (tokens.some((tok) => tok === h)) {
        return {
          ruleIndex: r.index,
          ruleType: r.type,
          action: r.action,
          target,
          targetTag: r.target,
          summary: r.summary,
          opaqueHint: opaqueSeen,
        };
      }
    } else if (t === 'domain_suffix' || t === 'domain-suffix') {
      if (
        tokens.some((tok) => {
          const suf = tok.replace(/^\.+/, '');
          return suf.length > 0 && (h === suf || h.endsWith(`.${suf}`));
        })
      ) {
        return {
          ruleIndex: r.index,
          ruleType: r.type,
          action: r.action,
          target,
          targetTag: r.target,
          summary: r.summary,
          opaqueHint: opaqueSeen,
        };
      }
    } else if (t === 'domain_keyword' || t === 'domain-keyword') {
      if (tokens.some((tok) => tok.length > 0 && h.includes(tok))) {
        return {
          ruleIndex: r.index,
          ruleType: r.type,
          action: r.action,
          target,
          targetTag: r.target,
          summary: r.summary,
          opaqueHint: opaqueSeen,
        };
      }
    } else if (t === 'final' || t === 'default' || t === 'match' || t === '') {
      return {
        ruleIndex: r.index,
        ruleType: r.type || 'final',
        action: r.action,
        target,
        targetTag: r.target,
        summary: r.summary || 'default',
        opaqueHint: opaqueSeen,
      };
    }
  }

  return {
    ruleIndex: null,
    ruleType: 'default',
    action: 'route',
    target: 'default',
    targetTag: 'default',
    summary: 'default',
    opaqueHint: opaqueSeen,
  };
}

export function filterPaletteItems(
  rawQuery: string,
  groups: OutboundGroup[],
  commands: PaletteCommand[],
): PaletteItem[] {
  const trimmed = rawQuery.trim();
  const cmdOnly = trimmed.startsWith('>');
  const q = (cmdOnly ? trimmed.slice(1) : trimmed).trim().toLowerCase();
  const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
  const matchesAll = (hay: string) => tokens.every((tok) => hay.includes(tok));

  const items: PaletteItem[] = [];

  if (!trimmed) {
    for (const c of commands) {
      if (c.pinned) items.push({ kind: 'command', id: `cmd:${c.id}`, command: c });
    }
    const primary = groups.find(isSwitchableGroup) ?? null;
    if (primary) {
      const gLabel = groupLabel(primary);
      for (const m of primary.members.slice(0, 6)) {
        items.push({
          kind: 'node',
          id: `node:${primary.name}:${m.name}`,
          group: primary.name,
          groupLabel: gLabel,
          member: m,
          active: m.name === primary.selected,
        });
      }
    }
    return items;
  }

  for (const c of commands) {
    const hay = `${c.label} ${c.keywords}`.toLowerCase();
    if (tokens.length === 0 || matchesAll(hay)) {
      items.push({ kind: 'command', id: `cmd:${c.id}`, command: c });
    }
  }

  if (!cmdOnly) {
    for (const g of groups) {
      if (!isSwitchableGroup(g)) continue;
      const gLabel = groupLabel(g);
      for (const m of g.members) {
        const hay = `${gLabel} ${g.name} ${g.display_name ?? ''} ${memberLabel(m)} ${m.name} ${m.state}`.toLowerCase();
        if (matchesAll(hay)) {
          items.push({
            kind: 'node',
            id: `node:${g.name}:${m.name}`,
            group: g.name,
            groupLabel: gLabel,
            member: m,
            active: m.name === g.selected,
          });
        }
      }
    }
  }

  return items.slice(0, 24);
}

export function formatNodeDelay(m: OutboundMember): string {
  if (m.breaker_open) return t('outbounds.breaker');
  if (m.latency_ms !== undefined && m.latency_ms > 0) return `${m.latency_ms} ms`;
  const st = (m.state ?? '').toLowerCase();
  if (st === 'timeout') return t('state.timeout');
  if (st === 'down' || st === 'unreachable' || st === 'error' || st === 'failed') return t('outbounds.down');
  return t('outbounds.unprobed');
}
