import type { OutboundProbeResult } from '../api.ts';

export async function probeMembers(
  tags: readonly string[],
  signal: AbortSignal,
  progress: (tag: string, position: string) => void,
  measure: (tag: string, signal: AbortSignal) => Promise<OutboundProbeResult>,
): Promise<Map<string, OutboundProbeResult>> {
  const results = new Map<string, OutboundProbeResult>();
  for (const [i, tag] of tags.entries()) {
    signal.throwIfAborted();
    progress(tag, `${i + 1}/${tags.length}`);
    const result = await measure(tag, signal);
    signal.throwIfAborted();
    results.set(tag, result);
  }
  return results;
}
