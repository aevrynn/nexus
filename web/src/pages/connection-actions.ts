import { nexusApi, type ConnectionItem } from '../api.ts';

export function transportOf(row: Pick<ConnectionItem, 'path' | 'protocol'>): 'udp' | 'tcp' {
  const name = row.protocol.toLowerCase();
  return row.path === 'datagrams' || name === 'udp' || name === 'udp/quic' || name === 'quic' ||
    name === 'xudp' || name.endsWith('-udp') || name.endsWith('-uot') ? 'udp' : 'tcp';
}

export function closableIds(rows: readonly Pick<ConnectionItem, 'can_close' | 'id'>[]): string[] {
  return [...new Set(rows.filter((c) => c.can_close).map((c) => c.id))];
}

// Work only on the IDs shown at confirmation time. A live stream may change
// the filter results while the user is reading the prompt.
export async function disconnectSelection(ids: readonly string[], signal: AbortSignal) {
  let closed = 0;
  let failed = 0;
  for (let offset = 0; offset < ids.length && !signal.aborted; offset += 256) {
    const batch = ids.slice(offset, offset + 256);
    try {
      const result = await nexusApi.closeBatch(batch, signal);
      closed += result.closed;
      failed += result.failed.length;
    } catch (error) {
      if (signal.aborted) break;
      if (!offset) throw error;
      failed += ids.length - offset;
      break;
    }
  }
  return { closed, failed };
}
