import {
  classifyEndpoint, endpointLabel, filterMembersByCategory, matchesMemberFilter, memberLabel,
  type EndpointStatusItem, type OutboundCategoryFilter, type OutboundMember,
} from '../api.ts';

export type SortOrder = 'default' | 'latency' | 'name';

export function sortedMembers(
  members: OutboundMember[], categoryFilter: OutboundCategoryFilter, search: string, sortOrder: SortOrder,
  effectiveState: (m: OutboundMember) => string, effectiveLatency: (m: OutboundMember) => number | null,
): OutboundMember[] {
  const byCat = filterMembersByCategory(members, categoryFilter);
  const filtered = search.trim()
    ? byCat.filter((m) => matchesMemberFilter(m, effectiveState(m), search))
    : byCat;
  if (sortOrder === 'name') {
    return filtered.sort(
      (a, b) => memberLabel(a).localeCompare(memberLabel(b)) || a.name.localeCompare(b.name),
    );
  }
  if (sortOrder === 'latency') {
    const score = (m: OutboundMember): number => {
      if (m.breaker_open) return Number.POSITIVE_INFINITY;
      const ms = effectiveLatency(m);
      return ms !== null && ms > 0 ? ms : Number.POSITIVE_INFINITY;
    };
    return filtered.sort((a, b) => score(a) - score(b));
  }
  return filtered;
}

export function filterEndpoints(items: readonly EndpointStatusItem[], search: string): EndpointStatusItem[] {
  const q = search.trim().toLowerCase();
  if (!q) return [...items];
  return items.filter((ep) => {
    const info = classifyEndpoint(ep);
    return `${endpointLabel(ep)} ${ep.name} ${ep.type} ${info.badge} ${info.label} ${ep.state ?? ''} ${ep.interface_name ?? ''}`
      .toLowerCase()
      .includes(q);
  });
}
