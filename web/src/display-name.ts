import { t } from './i18n.ts';
import type {
  ConnectionItem,
  EndpointStatusItem,
  ModeResponse,
  OutboundGroup,
  OutboundMember,
  RuleItem,
} from './types.ts';
import { classifyMemberProtocol } from './protocols.ts';

const INTERNAL_ID_RE = /^(ob|grp)_[0-9a-f]{6,}$/i;

export function displayNameOrTag(
  displayName: string | undefined | null,
  tag: string | undefined | null,
): string {
  const dn = typeof displayName === 'string' ? displayName.trim() : '';
  if (dn) return dn;
  const raw = typeof tag === 'string' ? tag.trim() : '';
  if (!raw) return '';
  const match = INTERNAL_ID_RE.exec(raw);
  if (match) {
    return match[1].toLowerCase() === 'grp'
      ? t('outbounds.groupFallback')
      : t('outbounds.nodeFallback');
  }
  return raw;
}

function isCanonicalProxyGroupName(raw: string | undefined | null): boolean {
  return typeof raw === 'string' && raw.trim().toLowerCase() === 'proxy';
}

export function groupLabel(group: Pick<OutboundGroup, 'name' | 'display_name'>): string {
  const label = displayNameOrTag(group.display_name, group.name);
  return isCanonicalProxyGroupName(label) ? t('outbounds.defaultGroup') : label;
}

export function memberLabel(member: Pick<OutboundMember, 'name' | 'display_name'>): string {
  return displayNameOrTag(member.display_name, member.name);
}

export function endpointLabel(endpoint: Pick<EndpointStatusItem, 'name' | 'display_name'>): string {
  return displayNameOrTag(endpoint.display_name, endpoint.name);
}

export function groupSelectedLabel(
  group: Pick<OutboundGroup, 'selected' | 'selected_display_name' | 'members'>,
): string {
  const explicit = typeof group.selected_display_name === 'string' ? group.selected_display_name.trim() : '';
  if (explicit) return isCanonicalProxyGroupName(explicit) ? t('outbounds.defaultGroup') : explicit;
  if (group.selected) {
    const member = group.members.find((m) => m.name === group.selected);
    if (member) return memberLabel(member);
  }
  const resolved = displayNameOrTag('', group.selected);
  return isCanonicalProxyGroupName(resolved) ? t('outbounds.defaultGroup') : resolved;
}

export function modeOutboundLabel(
  mode: Pick<ModeResponse, 'outbound' | 'outbound_display_name'> | null | undefined,
  groups: readonly OutboundGroup[] = [],
): string {
  if (!mode) return '';
  const explicit = typeof mode.outbound_display_name === 'string' ? mode.outbound_display_name.trim() : '';
  if (explicit) return isCanonicalProxyGroupName(explicit) ? t('outbounds.defaultGroup') : explicit;
  const tag = typeof mode.outbound === 'string' ? mode.outbound.trim() : '';
  if (!tag) return '';
  const asGroup = groups.find((g) => g.name === tag);
  if (asGroup) return groupLabel(asGroup);
  for (const g of groups) {
    const member = g.members.find((m) => m.name === tag);
    if (member) return memberLabel(member);
  }
  const resolved = displayNameOrTag('', tag);
  return isCanonicalProxyGroupName(resolved) ? t('outbounds.defaultGroup') : resolved;
}

export function connectionOutboundLabel(
  conn: Pick<ConnectionItem, 'outbound' | 'outbound_display_name' | 'path'>,
): string {
  return displayNameOrTag(conn.outbound_display_name, conn.outbound || conn.path);
}

/** The core can express a terminal action either directly or as a route target. */
export function effectiveRuleAction(rule: Pick<RuleItem, 'action' | 'target'>): string {
  const action = rule.action.trim().toLowerCase();
  const terminal = action === 'route' ? rule.target.trim().toLowerCase() : action;
  if (terminal === 'direct' || terminal === 'bypass') return 'direct';
  if (terminal === 'reject' || terminal === 'block') return 'reject';
  return action;
}

export function ruleTargetLabel(rule: Pick<RuleItem, 'target' | 'target_display_name'>): string {
  return displayNameOrTag(rule.target_display_name, rule.target);
}

export function matchesMemberFilter(member: OutboundMember, effectiveState: string, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const proto = classifyMemberProtocol(member);
  const protoText = proto
    ? `${proto.kind} ${proto.badge} ${proto.label} ${proto.isL3Endpoint ? 'endpoint' : 'proxy'}`
    : member.type ?? member.protocol ?? '';
  return (
    memberLabel(member).toLowerCase().includes(q) ||
    member.name.toLowerCase().includes(q) ||
    effectiveState.toLowerCase().includes(q) ||
    protoText.toLowerCase().includes(q)
  );
}

export function matchesConnectionFilter(conn: ConnectionItem, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const hay = [
    conn.id,
    conn.inbound ?? '',
    conn.protocol,
    conn.path,
    conn.source ?? '',
    conn.target ?? '',
    conn.outbound_display_name ?? '',
    conn.outbound ?? '',
    conn.route_rule ?? '',
    conn.process_path ?? '',
    String(conn.destination_port),
  ]
    .join(' ')
    .toLowerCase();
  return hay.includes(q);
}

export function matchesRuleFilter(rule: RuleItem, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return `${rule.index} ${rule.type} ${rule.action} ${rule.target_display_name ?? ''} ${rule.target} ${rule.summary}`
    .toLowerCase()
    .includes(q);
}
