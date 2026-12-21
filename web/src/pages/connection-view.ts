import { matchesConnectionFilter, type ConnectionItem } from '../api.ts';
import { closableIds, transportOf } from './connection-actions.ts';
import { connectionOutboundTone } from './connection-drawer.ts';

export type ConnSort = 'bytes' | 'down' | 'up' | 'duration' | 'newest';

export function buildConnectionView(
  rows: readonly ConnectionItem[], search: string, protocol: string, sort: ConnSort,
) {
  const list: ConnectionItem[] = [];
  const protocols = new Set<string>([protocol]);
  const query = search.trim();
  let totalDown = 0, totalUp = 0, udpCount = 0, directCount = 0, routeCount = 0, maxBytes = 1;
  for (const row of rows) {
    const name = row.protocol.toLowerCase();
    protocols.add(name);
    const transport = transportOf(row);
    if (protocol !== 'all' && transport !== protocol && name !== protocol) continue;
    if (query && !matchesConnectionFilter(row, query)) continue;
    list.push(row);
    const up = Number(row.upload_bytes || 0);
    const down = Number(row.download_bytes || 0);
    totalUp += up;
    totalDown += down;
    maxBytes = Math.max(maxBytes, up + down);
    if (transport === 'udp') udpCount++;
    const tone = connectionOutboundTone(row.outbound || row.path || '');
    if (tone === 'ok') directCount++;
    else if (tone === 'accent') routeCount++;
  }
  // Worker threads allocate IDs in blocks, so a higher ID can be an older connection.
  switch (sort) {
    case 'down': list.sort((a, b) => Number(b.download_bytes) - Number(a.download_bytes)); break;
    case 'up': list.sort((a, b) => Number(b.upload_bytes) - Number(a.upload_bytes)); break;
    case 'duration': list.sort((a, b) => b.duration_ms - a.duration_ms); break;
    case 'newest': list.sort((a, b) => a.duration_ms - b.duration_ms); break;
    case 'bytes': list.sort((a, b) =>
      Number(b.upload_bytes) + Number(b.download_bytes) - Number(a.upload_bytes) - Number(a.download_bytes));
  }
  const specificProtocols = [...protocols].filter(p => p && !['all', 'tcp', 'udp'].includes(p)).sort();
  return { list, specificProtocols, ids: closableIds(list), totalDown, totalUp, udpCount,
    tcpCount: list.length - udpCount, directCount, routeCount, maxBytes };
}
