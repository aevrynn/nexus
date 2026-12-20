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
  let next = 0;
  let closed = 0;
  let failed = 0;
  async function worker() {
    while (!signal.aborted && next < ids.length) {
      const id = ids[next++];
      try {
        const result = await nexusApi.closeConnection(id, signal);
        if (result.closed) closed++;
        else failed++;
      } catch (error) {
        if (signal.aborted) return;
        // A session that expired naturally is already gone.
        if ((error as { status?: number })?.status !== 404) failed++;
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(ids.length, 6) }, worker));
  return { closed, failed };
}
