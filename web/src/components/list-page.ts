import { html, nothing } from 'lit';
import { t } from '../i18n.ts';

// Keep the full filter and selection scope. Only the rendered slice is bounded.
export function listPage<T>(items: readonly T[], requested: number, size: number) {
  const count = items.length;
  const pages = Math.ceil(count / size);
  const index = Math.max(0, Math.min(requested, pages - 1));
  const start = index * size;
  const end = Math.min(count, start + size);
  return { count, pages, index, start, end, items: items.slice(start, end) };
}

export function pageControls(
  page: ReturnType<typeof listPage>, title: string, select: (index: number) => void,
) {
  if (page.pages <= 1) return nothing;
  return html`
    <nav class="list-pages" aria-label=${title}>
      <button type="button" ?disabled=${page.index === 0} @click=${() => select(page.index - 1)}>
        ${t('connections.previous')}
      </button>
      <span class="mono" aria-live="polite">${page.start + 1}–${page.end} / ${page.count}</span>
      <button type="button" ?disabled=${page.index + 1 >= page.pages} @click=${() => select(page.index + 1)}>
        ${t('connections.next')}
      </button>
    </nav>`;
}
