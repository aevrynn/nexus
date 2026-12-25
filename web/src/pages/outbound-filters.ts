import { computeGroupSpectrum } from '../components/telemetry-math.ts';
import {
  collectDetectedEndpoints, countMembersByCategory, type OutboundGroup, type OutboundProbeResult,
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

export function buildOutboundView(
  groups: OutboundGroup[], endpoints: EndpointStatusItem[], activeGroup: string, endpointView: string,
  category: OutboundCategoryFilter, search: string, sort: SortOrder, probes: ReadonlyMap<string, OutboundProbeResult>,
) {
  const allEndpoints = collectDetectedEndpoints(groups, endpoints);
  const viewingEndpoints = activeGroup === endpointView && allEndpoints.length > 0;
  const group = viewingEndpoints ? null : groups.find(g => g.name === activeGroup) ?? groups[0] ?? null;
  const state = (m: OutboundMember) => probes.get(m.name)?.state ?? m.state;
  const latency = (m: OutboundMember) => {
    const live = probes.get(m.name);
    return (live ? live.latency_ms : m.latency_ms) ?? null;
  };
  return {
    allEndpoints, viewingEndpoints, group,
    categoryCounts: group ? countMembersByCategory(group.members) : null,
    activeSpectrum: group ? computeGroupSpectrum(group.members, latency, state) : null,
    members: group ? sortedMembers(group.members, category, search, sort, state, latency) : [],
    filteredEndpoints: viewingEndpoints ? filterEndpoints(allEndpoints, search) : [],
  };
}
