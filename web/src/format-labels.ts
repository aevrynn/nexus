import { t, type I18nKey } from './i18n.ts';
import type { CacheClearTarget } from './types.ts';

type Translator = (key: I18nKey, params?: Record<string, string | number>) => string;

const GROUP_MODE_KEYS: Record<string, I18nKey> = {
  selector: 'group.mode.selector',
  select: 'group.mode.selector',
  'url-test': 'group.mode.urlTest',
  urltest: 'group.mode.urlTest',
  fallback: 'group.mode.fallback',
  'load-balance': 'group.mode.loadBalance',
  loadbalance: 'group.mode.loadBalance',
};

const RULE_TYPE_KEYS: Record<string, I18nKey> = {
  domain: 'rules.type.domain',
  host: 'rules.type.domain',
  domain_suffix: 'rules.type.domainSuffix',
  'domain-suffix': 'rules.type.domainSuffix',
  domain_keyword: 'rules.type.domainKeyword',
  'domain-keyword': 'rules.type.domainKeyword',
  domain_regex: 'rules.type.domainRegex',
  'domain-regex': 'rules.type.domainRegex',
  ip_cidr: 'rules.type.ipCidr',
  'ip-cidr': 'rules.type.ipCidr',
  ip_cidr6: 'rules.type.ipCidr',
  'ip-cidr6': 'rules.type.ipCidr',
  source_ip_cidr: 'rules.type.srcIp',
  'source-ip-cidr': 'rules.type.srcIp',
  port: 'rules.type.port',
  port_range: 'rules.type.port',
  'port-range': 'rules.type.port',
  source_port: 'rules.type.srcPort',
  'source-port': 'rules.type.srcPort',
  protocol: 'rules.type.protocol',
  network: 'rules.type.protocol',
  process_name: 'rules.type.process',
  'process-name': 'rules.type.process',
  process_path: 'rules.type.process',
  'process-path': 'rules.type.process',
  inbound: 'rules.type.inbound',
  rule_set: 'rules.type.ruleSet',
  'rule-set': 'rules.type.ruleSet',
  ruleset: 'rules.type.ruleSet',
  geosite: 'rules.type.geosite',
  geoip: 'rules.type.geoip',
  final: 'rules.type.final',
  default: 'rules.type.final',
  match: 'rules.type.final',
};

const RULE_ACTION_KEYS: Record<string, I18nKey> = {
  route: 'rules.action.route',
  direct: 'rules.action.direct',
  bypass: 'rules.action.direct',
  reject: 'rules.action.reject',
  block: 'rules.action.reject',
  sniff: 'rules.action.sniff',
  'hijack-dns': 'rules.action.hijackDns',
  hijack_dns: 'rules.action.hijackDns',
  resolve: 'rules.action.resolve',
};

const CONTROL_EVENT_KEYS: Record<string, I18nKey> = {
  'reload-queued': 'diag.event.reloadQueued',
  'reload-succeeded': 'diag.event.reloadSucceeded',
  'reload-failed': 'diag.event.reloadFailed',
  'selector-changed': 'diag.event.selectorChanged',
  'connection-close-queued': 'diag.event.closeQueued',
  'cache-cleared': 'diag.event.cacheCleared',
  'network-changed': 'diag.event.networkChanged',
  'probe-triggered': 'diag.event.probeTriggered',
  'mode-changed': 'diag.event.modeChanged',
};

const LOG_DOMAIN_KEYS: Record<string, I18nKey> = {
  all: 'common.all',
  global: 'common.all',
  core: 'logs.domain.core',
  net: 'logs.domain.net',
  tls: 'logs.domain.tls',
  quic: 'logs.domain.quic',
  dns: 'logs.domain.dns',
  route: 'logs.domain.route',
  tun: 'logs.domain.tun',
  proxy: 'logs.domain.proxy',
  control: 'logs.domain.control',
  state: 'logs.domain.state',
};

function humanizeFallback(raw: string): string {
  return raw
    .trim()
    .replace(/[_-]+/g, ' ')
    .replace(/\b[a-z]/g, (ch) => ch.toUpperCase());
}

export function formatGroupMode(mode: string | undefined, tr: Translator = t): string {
  const k = (mode ?? '').trim().toLowerCase();
  const key = GROUP_MODE_KEYS[k];
  return key ? tr(key) : k ? humanizeFallback(k) : '-';
}

export function formatNodeState(
  state: string | undefined,
  breakerOpen = false,
  tr: Translator = t,
): string {
  if (breakerOpen) return tr('outbounds.breaker');
  const k = (state ?? '').trim().toLowerCase();
  if (k === 'up' || k === 'ok' || k === 'active') return tr('state.up');
  if (k === 'running') return tr('state.running');
  if (k === 'timeout') return tr('state.timeout');
  if (k === 'pending') return tr('state.pending');
  if (k === 'needs_login' || k === 'needs-login') return tr('state.needsLogin');
  if (k === 'disconnected') return tr('state.disconnected');
  if (k === 'stopped') return tr('state.stopped');
  if (k === 'down' || k === 'unreachable' || k === 'error' || k === 'failed' || k === 'degraded') {
    return tr('state.down');
  }
  return tr('outbounds.unprobed');
}

export function formatRuleType(type: string | undefined, tr: Translator = t): string {
  const k = (type ?? '').trim().toLowerCase();
  if (!k) return '-';
  const key = RULE_TYPE_KEYS[k];
  return key ? tr(key) : humanizeFallback(k);
}

export function formatRuleAction(action: string | undefined, tr: Translator = t): string {
  const k = (action ?? '').trim().toLowerCase();
  if (!k) return '-';
  const key = RULE_ACTION_KEYS[k];
  return key ? tr(key) : humanizeFallback(k);
}

export function formatTargetLabel(label: string | undefined, tr: Translator = t): string {
  const clean = (label ?? '').trim();
  if (!clean) return '';
  const lower = clean.toLowerCase();
  if (lower === 'direct' || lower === 'bypass') return tr('overview.mode.direct');
  if (lower === 'reject' || lower === 'block') return tr('rules.action.reject');
  if (lower === 'default' || lower === 'final') return tr('rules.type.final');
  if (lower === 'proxy') return tr('outbounds.defaultGroup');
  if (lower === 'global') return tr('overview.mode.global');
  return clean;
}

export function formatRouteMode(mode: string | undefined, tr: Translator = t): string {
  const k = (mode ?? '').trim().toLowerCase();
  if (k === 'rule') return tr('overview.mode.rule');
  if (k === 'global') return tr('overview.mode.global');
  if (k === 'direct') return tr('overview.mode.direct');
  if (k === 'ordered') return tr('route.engine.ordered');
  if (k === 'indexed') return tr('route.engine.indexed');
  return k ? humanizeFallback(k) : '-';
}

export function formatControlEvent(event: string | undefined, tr: Translator = t): string {
  const k = (event ?? '').trim().toLowerCase();
  if (!k) return '-';
  const key = CONTROL_EVENT_KEYS[k];
  return key ? tr(key) : humanizeFallback(k);
}

export function formatCacheCleared(target: CacheClearTarget, tr: Translator = t): string {
  if (target === 'all') return tr('dns.clearedAll');
  if (target === 'dns') return tr('overview.clearedDns');
  if (target === 'rulesets') return tr('dns.clearedRules');
  if (target === 'fakeip') return tr('dns.clearedFakeip');
  return tr('dns.cleared');
}

export function formatLogDomain(domain: string | undefined, tr: Translator = t): string {
  const k = (domain ?? '').trim().toLowerCase();
  if (!k) return '-';
  const key = LOG_DOMAIN_KEYS[k];
  return key ? tr(key) : humanizeFallback(k);
}

export function formatErrorMessage(err: unknown, tr: Translator = t): string {
  const status = typeof err === 'object' && err !== null ? (err as { status?: number }).status : undefined;
  const code = typeof err === 'object' && err !== null ? String((err as { code?: string }).code ?? '') : '';
  const low = code.toLowerCase();
  if (status === 401 || low === 'unauthorized') return tr('err.unauthorized');
  if (status === 404 || low === 'not-found') return tr('err.notFound');
  if (low === 'reload-unavailable') return tr('overview.reloadRestartRequired');
  if (low.endsWith('-unavailable') || low === 'unavailable') return tr('err.unavailable');
  if (status === 409 || low === 'reload-busy' || low.includes('busy')) return tr('err.busy');
  if (status === 400 || low.startsWith('invalid')) return tr('err.invalid');
  if (status === 408 || status === 504 || low.includes('timeout')) return tr('err.timeout');
  if (status === 502 || status === 503 || err instanceof TypeError) return tr('err.offline');
  return tr('err.generic');
}

export function paletteShortcutLabel(): string {
  if (typeof navigator !== 'undefined') {
    const plat = `${navigator.platform ?? ''} ${navigator.userAgent ?? ''}`;
    if (/mac|iphone|ipad|ipod/i.test(plat)) return '⌘K';
  }
  return 'Ctrl+K';
}

export async function copyTextSafe(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fall through to execCommand fallback on HTTP LAN origins
    }
  }
  if (typeof document === 'undefined' || !document.body) return false;
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  ta.remove();
  return ok;
}
