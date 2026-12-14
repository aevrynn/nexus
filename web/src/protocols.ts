import type { EndpointStatusItem, OutboundCategoryFilter, OutboundGroup, OutboundMember } from './types.ts';

export const L3_ENDPOINT_TYPES = [
  'wireguard',
  'tailscale',
  'openvpn-client',
  'openvpn-server',
  'openconnect',
  'masque-client',
  'masque-server',
] as const;

export type L3EndpointType = (typeof L3_ENDPOINT_TYPES)[number];
export type ProtocolCategory = 'proxy' | 'endpoint';

export interface ProtocolBadgeInfo {
  kind: string;
  category: ProtocolCategory;
  badge: string;
  label: string;
  isL3Endpoint: boolean;
  isServer: boolean;
  version?: number;
}

const ENDPOINT_META: Record<L3EndpointType, ProtocolBadgeInfo> = {
  wireguard: {
    kind: 'wireguard',
    category: 'endpoint',
    badge: 'WG',
    label: 'WireGuard',
    isL3Endpoint: true,
    isServer: false,
  },
  tailscale: {
    kind: 'tailscale',
    category: 'endpoint',
    badge: 'TS',
    label: 'Tailscale',
    isL3Endpoint: true,
    isServer: false,
  },
  'openvpn-client': {
    kind: 'openvpn-client',
    category: 'endpoint',
    badge: 'OVPN',
    label: 'OpenVPN',
    isL3Endpoint: true,
    isServer: false,
  },
  'openvpn-server': {
    kind: 'openvpn-server',
    category: 'endpoint',
    badge: 'OVPN-S',
    label: 'OpenVPN Server',
    isL3Endpoint: true,
    isServer: true,
  },
  openconnect: {
    kind: 'openconnect',
    category: 'endpoint',
    badge: 'OC',
    label: 'OpenConnect',
    isL3Endpoint: true,
    isServer: false,
  },
  'masque-client': {
    kind: 'masque-client',
    category: 'endpoint',
    badge: 'MASQUE',
    label: 'MASQUE',
    isL3Endpoint: true,
    isServer: false,
  },
  'masque-server': {
    kind: 'masque-server',
    category: 'endpoint',
    badge: 'MASQUE-S',
    label: 'MASQUE Server',
    isL3Endpoint: true,
    isServer: true,
  },
};

const PROXY_META: Record<string, ProtocolBadgeInfo> = {
  vless: { kind: 'vless', category: 'proxy', badge: 'VLESS', label: 'VLESS', isL3Endpoint: false, isServer: false },
  trojan: { kind: 'trojan', category: 'proxy', badge: 'TROJAN', label: 'Trojan', isL3Endpoint: false, isServer: false },
  anytls: { kind: 'anytls', category: 'proxy', badge: 'ANYTLS', label: 'AnyTLS', isL3Endpoint: false, isServer: false },
  shadowsocks: { kind: 'shadowsocks', category: 'proxy', badge: 'SS', label: 'Shadowsocks', isL3Endpoint: false, isServer: false },
  hysteria2: { kind: 'hysteria2', category: 'proxy', badge: 'HY2', label: 'Hysteria2', isL3Endpoint: false, isServer: false },
  tuic: { kind: 'tuic', category: 'proxy', badge: 'TUIC', label: 'TUIC', isL3Endpoint: false, isServer: false },
  naive: { kind: 'naive', category: 'proxy', badge: 'NAIVE', label: 'Naive', isL3Endpoint: false, isServer: false },
  snell: { kind: 'snell', category: 'proxy', badge: 'SNELL', label: 'Snell', isL3Endpoint: false, isServer: false },
  shadowtls: { kind: 'shadowtls', category: 'proxy', badge: 'STLS', label: 'ShadowTLS', isL3Endpoint: false, isServer: false },
  ssh: { kind: 'ssh', category: 'proxy', badge: 'SSH', label: 'SSH', isL3Endpoint: false, isServer: false },
  socks5: { kind: 'socks5', category: 'proxy', badge: 'SOCKS5', label: 'SOCKS5', isL3Endpoint: false, isServer: false },
  http: { kind: 'http', category: 'proxy', badge: 'HTTP', label: 'HTTP', isL3Endpoint: false, isServer: false },
  tor: { kind: 'tor', category: 'proxy', badge: 'TOR', label: 'Tor', isL3Endpoint: false, isServer: false },
  masque: { kind: 'masque', category: 'proxy', badge: 'MASQUE', label: 'MASQUE', isL3Endpoint: false, isServer: false },
  direct: { kind: 'direct', category: 'proxy', badge: 'DIRECT', label: 'Direct', isL3Endpoint: false, isServer: false },
  block: { kind: 'block', category: 'proxy', badge: 'BLOCK', label: 'Block', isL3Endpoint: false, isServer: false },
};

function makeSnellBadge(version?: number): ProtocolBadgeInfo {
  if (version === 6 || version === 4) {
    return {
      kind: 'snell',
      category: 'proxy',
      badge: `SNELL v${version}`,
      label: `Snell v${version}`,
      isL3Endpoint: false,
      isServer: false,
      version,
    };
  }
  return PROXY_META.snell;
}

function normalizeProtocolKey(raw?: string | null): string {
  const k = (raw ?? '').trim().toLowerCase().replace(/_/g, '-');
  if (!k) return '';
  if (k === 'wg') return 'wireguard';
  if (k === 'ts') return 'tailscale';
  if (k === 'ovpn' || k === 'openvpn') return 'openvpn-client';
  if (k === 'ovpn-client') return 'openvpn-client';
  if (k === 'ovpn-server') return 'openvpn-server';
  if (k === 'oc') return 'openconnect';
  if (k === 'ss') return 'shadowsocks';
  if (k === 'hy2') return 'hysteria2';
  if (k === 'stls') return 'shadowtls';
  if (k === 'http-connect' || k === 'https') return 'http';
  if (k === 'socks') return 'socks5';
  return k;
}

export function isL3EndpointType(raw?: string | null): boolean {
  const key = normalizeProtocolKey(raw);
  return Object.prototype.hasOwnProperty.call(ENDPOINT_META, key);
}

export function classifyProtocolKind(rawType?: string | null, version?: number): ProtocolBadgeInfo | null {
  const raw = (rawType ?? '').trim().toLowerCase().replace(/_/g, '-');
  if (!raw) return null;
  if (raw === 'snell-v6' || raw === 'snell6') return makeSnellBadge(6);
  if (raw === 'snell-v4' || raw === 'snell4') return makeSnellBadge(4);
  const key = normalizeProtocolKey(raw);
  if (key === 'snell') return makeSnellBadge(version);
  if (Object.prototype.hasOwnProperty.call(ENDPOINT_META, key)) {
    return ENDPOINT_META[key as L3EndpointType];
  }
  if (Object.prototype.hasOwnProperty.call(PROXY_META, key)) {
    return PROXY_META[key];
  }
  return null;
}

function tokenizeName(input: string): string[] {
  return input
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function inferFromTokens(text: string): ProtocolBadgeInfo | null {
  const lower = text.toLowerCase();
  if (lower.includes('openvpn-server') || lower.includes('openvpn_server') || lower.includes('ovpn-server')) {
    return ENDPOINT_META['openvpn-server'];
  }
  if (lower.includes('openvpn-client') || lower.includes('openvpn_client') || lower.includes('ovpn-client')) {
    return ENDPOINT_META['openvpn-client'];
  }
  if (lower.includes('masque-server') || lower.includes('masque_server')) {
    return ENDPOINT_META['masque-server'];
  }
  if (lower.includes('masque-client') || lower.includes('masque_client')) {
    return ENDPOINT_META['masque-client'];
  }
  if (lower.includes('snell-v6') || lower.includes('snell_v6') || /\bsnell\s*v?6\b/.test(lower)) {
    return makeSnellBadge(6);
  }
  if (lower.includes('snell-v4') || lower.includes('snell_v4') || /\bsnell\s*v?4\b/.test(lower)) {
    return makeSnellBadge(4);
  }
  const tokens = tokenizeName(lower);
  if (tokens.length === 0) return null;
  const set = new Set(tokens);
  if (set.has('wireguard') || set.has('wg')) return ENDPOINT_META.wireguard;
  if (set.has('tailscale') || set.has('ts')) return ENDPOINT_META.tailscale;
  if (set.has('openvpn') || set.has('ovpn')) return ENDPOINT_META['openvpn-client'];
  if (set.has('openconnect') || set.has('anyconnect')) return ENDPOINT_META.openconnect;
  if (set.has('masque')) return ENDPOINT_META['masque-client'];
  if (set.has('shadowtls') || set.has('stls')) return PROXY_META.shadowtls;
  if (set.has('snell')) return makeSnellBadge(set.has('v6') ? 6 : set.has('v4') ? 4 : undefined);
  if (set.has('tor')) return PROXY_META.tor;
  if (set.has('hysteria2') || set.has('hy2')) return PROXY_META.hysteria2;
  if (set.has('anytls')) return PROXY_META.anytls;
  if (set.has('vless')) return PROXY_META.vless;
  if (set.has('trojan')) return PROXY_META.trojan;
  if (set.has('tuic')) return PROXY_META.tuic;
  if (set.has('naive')) return PROXY_META.naive;
  if (set.has('shadowsocks')) return PROXY_META.shadowsocks;
  if (set.has('ssh')) return PROXY_META.ssh;
  return null;
}

export function classifyMemberProtocol(
  member: Pick<OutboundMember, 'name' | 'display_name' | 'type' | 'protocol' | 'kind' | 'version'>,
): ProtocolBadgeInfo | null {
  const explicit = classifyProtocolKind(member.type ?? member.protocol, member.version);
  if (explicit) {
    if (member.kind === 'endpoint' && !explicit.isL3Endpoint) {
      return { ...explicit, category: 'endpoint', isL3Endpoint: true };
    }
    return explicit;
  }
  const byDisplay = member.display_name ? inferFromTokens(member.display_name) : null;
  if (byDisplay) {
    return member.kind === 'endpoint' ? { ...byDisplay, category: 'endpoint', isL3Endpoint: true } : byDisplay;
  }
  const byTag = inferFromTokens(member.name);
  if (byTag) {
    return member.kind === 'endpoint' ? { ...byTag, category: 'endpoint', isL3Endpoint: true } : byTag;
  }
  if (member.kind === 'endpoint') {
    return { kind: 'endpoint', category: 'endpoint', badge: 'EP', label: 'Endpoint', isL3Endpoint: true, isServer: false };
  }
  return null;
}

export function classifyEndpoint(
  ep: Pick<EndpointStatusItem, 'name' | 'display_name' | 'type' | 'role'>,
): ProtocolBadgeInfo {
  const explicit = classifyProtocolKind(ep.type);
  if (explicit) {
    const isServer = ep.role ? ep.role === 'server' : explicit.isServer;
    return { ...explicit, category: 'endpoint', isL3Endpoint: true, isServer };
  }
  const inferred = inferFromTokens(ep.display_name || ep.name);
  if (inferred) {
    const isServer = ep.role ? ep.role === 'server' : inferred.isServer;
    return { ...inferred, category: 'endpoint', isL3Endpoint: true, isServer };
  }
  return {
    kind: ep.type || 'endpoint',
    category: 'endpoint',
    badge: (ep.type || 'EP').toUpperCase().slice(0, 8),
    label: ep.type || 'Endpoint',
    isL3Endpoint: true,
    isServer: ep.role === 'server',
  };
}

export function filterMembersByCategory(
  members: readonly OutboundMember[],
  category: OutboundCategoryFilter,
): OutboundMember[] {
  if (category === 'all') return [...members];
  return members.filter((m) => {
    const info = classifyMemberProtocol(m);
    const isEp = info?.isL3Endpoint === true || m.kind === 'endpoint';
    return category === 'endpoint' ? isEp : !isEp;
  });
}

export function countMembersByCategory(
  members: readonly OutboundMember[],
): { all: number; proxy: number; endpoint: number } {
  let endpoint = 0;
  for (const m of members) {
    const info = classifyMemberProtocol(m);
    if (info?.isL3Endpoint || m.kind === 'endpoint') endpoint++;
  }
  return { all: members.length, proxy: members.length - endpoint, endpoint };
}

export function collectDetectedEndpoints(
  groups: readonly OutboundGroup[],
  explicitEndpoints: readonly EndpointStatusItem[] = [],
): EndpointStatusItem[] {
  const byName = new Map<string, EndpointStatusItem>();
  for (const ep of explicitEndpoints) {
    if (ep?.name) byName.set(ep.name, ep);
  }
  for (const g of groups) {
    for (const m of g.members) {
      if (byName.has(m.name)) continue;
      const info = classifyMemberProtocol(m);
      if (!info?.isL3Endpoint && m.kind !== 'endpoint') continue;
      byName.set(m.name, {
        name: m.name,
        display_name: m.display_name,
        type: info?.kind ?? m.type ?? 'endpoint',
        state: m.state,
        role: info?.isServer ? 'server' : 'client',
        system: m.system,
        interface_name: m.interface_name,
        latency_ms: m.latency_ms,
      });
    }
  }
  return Array.from(byName.values());
}
