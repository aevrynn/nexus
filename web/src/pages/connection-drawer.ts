import { css, html } from 'lit';
import {
  connectionOutboundLabel,
  formatBytes,
  formatDuration,
  formatRate,
  formatRouteMode,
  formatTargetLabel,
  type ConnectionItem,
} from '../api.ts';
import { normalizeHostQuery } from '../components/palette-logic.ts';
import { icons } from '../icons.ts';
import { t } from '../i18n.ts';
import { appStore } from '../store.ts';

export function connectionOutboundTone(outbound: string): 'ok' | 'err' | 'accent' {
  const o = outbound.trim().toLowerCase();
  if (o === 'reject' || o === 'block') return 'err';
  if (o === 'direct' || o === 'bypass') return 'ok';
  return 'accent';
}

export const connectionDrawerStyles = css`
  .protocol-row { gap: 5px; }
  .protocol-row .chip { padding-inline: 9px; }
  .protocol-filter { flex: 1; min-width: 90px; max-width: 180px; margin-inline-start: auto; }
  button.disconnect { color: var(--error); border-color: var(--hairline); background: var(--card); }
  button.disconnect:hover:not(:disabled) { background: var(--error-soft); border-color: var(--error); }
  .drawer-scrim {
    position: fixed; inset: 0; z-index: 90; background: var(--scrim);
    display: flex; justify-content: flex-end; align-items: stretch;
  }
  .drawer-card {
    width: min(440px, 100vw); height: 100%; overflow-y: auto; overscroll-behavior: contain;
    background: var(--overlay); border-left: 1px solid var(--hairline);
    padding: 20px; display: flex; flex-direction: column; gap: 14px;
    transition: transform 170ms cubic-bezier(0.23, 1, 0.32, 1), opacity 150ms ease-out;
  }
  @starting-style { .drawer-scrim { opacity: 0; } .drawer-card { transform: translateX(24px); opacity: 0; } }
  .trace-card {
    border-radius: 12px; background: var(--tone); padding: 12px 14px;
    display: flex; flex-direction: column;
  }
  .trace-step {
    position: relative; display: grid; grid-template-columns: 14px 56px minmax(0, 1fr);
    gap: 8px; align-items: center; padding: 5px 0; font-size: 12px;
  }
  .trace-step:not(:last-child)::before {
    content: ''; position: absolute; left: 5px; top: 16px; bottom: -10px;
    width: 1.5px; background: var(--hairline-strong);
  }
  .trace-dot { width: 6px; height: 6px; border-radius: 50%; margin-left: 2.75px; background: var(--primary); }
  .trace-dot.muted { background: var(--text-muted); }
  .trace-dot.ok { background: var(--success); }
  .trace-dot.err { background: var(--error); }
  .drawer-meta {
    display: grid; grid-template-columns: 1fr; gap: 0;
    border-radius: 12px; background: var(--tone);
    padding: 4px 14px; font-size: 12.5px;
  }
  .kv {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    min-width: 0; padding: 8px 0; border-bottom: 1px solid var(--hairline);
  }
  .kv:last-child { border-bottom: none; }
  .kv-label { font-size: 11.5px; color: var(--text-muted); font-weight: 600; flex-shrink: 0; }
  .kv-val { color: var(--text); font-weight: 600; text-align: right; min-width: 0; }
  .conn-pages {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    flex-wrap: wrap; padding: 10px 14px; border-bottom: 1px solid var(--hairline);
    font-size: 12px; color: var(--text-secondary);
  }
  .conn-list { display: flex; flex-direction: column; }
  .conn-row {
    display: flex; align-items: center; justify-content: space-between; gap: 14px;
    padding: 10px 18px; background: transparent;
    border-bottom: 1px solid var(--hairline); cursor: pointer;
    transition: background 120ms ease-out;
  }
  .conn-row:last-child { border-bottom: none; }
  .conn-row.selected {
    background: var(--primary-soft);
    box-shadow: inset 2.5px 0 0 var(--primary);
  }
  .conn-main { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 3px; }
  .conn-top { display: flex; align-items: center; gap: 7px; min-width: 0; }
  .conn-target { font-size: 13px; font-weight: 650; color: var(--text); min-width: 0; }
  .conn-top .badge { max-width: 38%; overflow: hidden; text-overflow: ellipsis; }
  .conn-row.selected .conn-target { color: var(--primary-text); font-weight: 700; }
  .conn-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 11px; color: var(--text-muted); }
  .proto-pill { background: var(--tone); color: var(--text-secondary); }
  .conn-side { display: flex; align-items: center; gap: 12px; flex-shrink: 0; }
  .conn-traffic { display: flex; flex-direction: column; align-items: flex-end; gap: 4px; min-width: 146px; }
  .conn-rates { display: inline-flex; align-items: center; gap: 8px; font-size: 11.5px; font-weight: 600; white-space: nowrap; }
  .traffic-bar { display: flex; height: 2.5px; width: 100%; border-radius: 999px; background: var(--inset); overflow: hidden; }
  .traffic-bar span { height: 100%; flex-shrink: 0; }
  @media (hover: hover) and (pointer: fine) {
    .conn-row:hover:not(.selected) { background: var(--tone); }
  }
  @media (max-width: 780px) {
    .drawer-scrim { align-items: flex-end; }
    .drawer-card {
      width: 100%; height: auto; max-height: 82dvh;
      border-left: none; border-top: 1px solid var(--hairline);
      border-radius: 12px 12px 0 0; padding-bottom: max(20px, env(safe-area-inset-bottom));
    }
    .conn-pages button, button.disconnect.sm { min-height: 44px; min-width: 44px; }
    .conn-meta { overflow-wrap: anywhere; }
    .conn-row { flex-direction: column; align-items: stretch; gap: 10px; }
    .conn-top { flex-wrap: wrap; }
    .conn-top .conn-target { width: 100%; }
    .conn-top .badge { max-width: 100%; overflow-wrap: anywhere; white-space: normal; }
    .conn-rates { flex-wrap: wrap; gap: 4px 8px; }
    .conn-side { justify-content: space-between; }
    .conn-traffic { align-items: flex-start; flex: 1; min-width: 0; }
  }
`;

export function renderConnectionKpis(p: {
  count: number;
  tcpCount: number;
  udpCount: number;
  totalDown: number;
  totalUp: number;
  downRate: number;
  upRate: number;
  routeCount: number;
  directCount: number;
}) {
  return html`
    <section class="bento-4" aria-label=${t('connections.title')}>
      <div class="kpi-card">
        <span class="kpi-label">${t('diag.activeConns')}</span>
        <span class="kpi-value mono">${p.count}</span>
        <span class="kpi-sub mono">TCP ${p.tcpCount} · UDP ${p.udpCount}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">
          <span style="color:var(--down)" aria-hidden="true">↓</span>
          ${t('connections.sort.down')}
        </span>
        <span class="kpi-value mono">${formatBytes(p.totalDown)}</span>
        <span class="kpi-sub mono">${formatRate(p.downRate)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">
          <span style="color:var(--upload)" aria-hidden="true">↑</span>
          ${t('connections.sort.up')}
        </span>
        <span class="kpi-value mono">${formatBytes(p.totalUp)}</span>
        <span class="kpi-sub mono">${formatRate(p.upRate)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">${t('connections.sort.bytes')}</span>
        <span class="kpi-value mono">${formatBytes(p.totalDown + p.totalUp)}</span>
        <span class="kpi-sub truncate">
          ${t('rules.action.route')} ${p.routeCount} · ${t('rules.action.direct')} ${p.directCount}
        </span>
      </div>
    </section>
  `;
}

export function renderConnectionRow(p: {
  conn: ConnectionItem;
  maxBytes: number;
  selected: boolean;
  closing: boolean;
  onInspect: (id: string) => void;
  onClose: (id: string, ev: Event) => void;
}) {
  const c = p.conn;
  const target = c.target || `:${c.destination_port}`;
  const outLabel = formatTargetLabel(connectionOutboundLabel(c));
  const outTone = connectionOutboundTone(c.outbound || c.path);
  const upPct = ((Number(c.upload_bytes || 0) / p.maxBytes) * 100).toFixed(1);
  const downPct = ((Number(c.download_bytes || 0) / p.maxBytes) * 100).toFixed(1);

  return html`
    <div
      role="listitem"
      data-conn-id=${c.id}
      class="conn-row ${p.selected ? 'selected' : ''}"
      aria-selected=${p.selected ? 'true' : 'false'}
      tabindex="0"
      @click=${() => p.onInspect(c.id)}
      @keydown=${(e: KeyboardEvent) => {
        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          p.onInspect(c.id);
        }
      }}
    >
      <div class="conn-main">
        <div class="conn-top">
          <span class="conn-target mono truncate" title=${target}>${target}</span>
          <span class="badge proto-pill mono">${c.protocol.toUpperCase()}</span>
          <span class="badge ${outTone}">${outLabel}</span>
        </div>
        <div class="conn-meta mono">
          <span>#${c.id}</span>
          <span>·</span>
          <span>${c.inbound || '-'}</span>
          ${c.route_rule ? html`<span>·</span><span class="truncate">${c.route_rule}</span>` : ''}
          <span>·</span>
          <span>${formatDuration(c.duration_ms)}</span>
        </div>
      </div>
      <div class="conn-side">
        <div class="conn-traffic">
          <div class="conn-rates mono">
            <span style="color:var(--down)">↓ ${formatBytes(c.download_bytes)}</span>
            <span style="color:var(--upload)">↑ ${formatBytes(c.upload_bytes)}</span>
          </div>
          <div class="traffic-bar" aria-hidden="true">
            <span style="width:${downPct}%;background:var(--down)"></span>
            <span style="width:${upPct}%;background:var(--upload)"></span>
          </div>
        </div>
        ${c.can_close ? html`
          <button type="button" class="disconnect sm" ?disabled=${p.closing}
            aria-label="${t('connections.closeOne')} · ${target}"
            @click=${(e: Event) => p.onClose(c.id, e)}>
            ${t('connections.closeOne')}
          </button>` : ''}
      </div>
    </div>
  `;
}

export function renderConnectionDrawer(
  d: ConnectionItem | null,
  handlers: { closing: boolean; onCloseConn: (id: string, ev: Event) => void; onDismiss: () => void },
) {
  if (!d) return html``;
  const host = normalizeHostQuery(d.target ?? '');
  const outboundRaw = d.outbound || d.path || '';
  const outboundLabel = formatTargetLabel(connectionOutboundLabel(d));
  const outTone = connectionOutboundTone(outboundRaw);

  return html`
    <div class="drawer-scrim" @click=${(e: Event) => e.target === e.currentTarget && handlers.onDismiss()}>
    <section class="drawer-card" tabindex="-1" role="dialog" aria-modal="true" aria-label=${t('connections.detail')}>
      <div class="row between">
        <div class="row" style="min-width:0">
          <strong style="font-size:15.5px">${t('connections.detail')}</strong>
          <span class="badge accent mono">#${d.id}</span>
          <span class="badge mono">${d.protocol.toUpperCase()}</span>
          ${outboundLabel ? html`<span class="badge ${outTone}">${outboundLabel}</span>` : ''}
          <span class="badge">${formatRouteMode(d.route_mode)}</span>
        </div>
        <div class="row">
          ${host
            ? html`<button type="button" class="sm" @click=${() => appStore.requestOpenPalette(host)}>
                ${icons.search()} ${t('connections.inspectDomain')}
              </button>`
            : ''}
          ${d.route_rule
            ? html`<button type="button" class="sm" @click=${() => appStore.requestRuleFilter(d.route_rule!)}>
                ${icons.rules()} ${t('connections.filterRule')}
              </button>`
            : ''}
          ${d.can_close
            ? html`<button type="button" class="danger sm" ?disabled=${handlers.closing} @click=${(e: Event) => handlers.onCloseConn(d.id, e)}>
                ${t('connections.closeOne')}
              </button>`
            : ''}
          <button type="button" class="ghost sm" aria-label=${t('common.close')} @click=${handlers.onDismiss}>
            ${icons.close()}
          </button>
        </div>
      </div>

      <div class="trace-card" aria-label="Route trace">
        <div class="trace-step">
          <span class="trace-dot muted" aria-hidden="true"></span>
          <span class="kv-label">${t('connections.col.inbound')}</span>
          <span class="mono truncate">${d.inbound || '-'}</span>
        </div>
        <div class="trace-step">
          <span class="trace-dot" aria-hidden="true"></span>
          <span class="kv-label">PROTO</span>
          <span class="mono truncate">${d.protocol.toUpperCase()} · ${formatRouteMode(d.route_mode)}</span>
        </div>
        <div class="trace-step">
          <span class="trace-dot" aria-hidden="true"></span>
          <span class="kv-label">${t('connections.col.rule')}</span>
          <span class="mono truncate" title=${d.route_rule || '-'}>${d.route_rule || '-'}</span>
        </div>
        <div class="trace-step">
          <span class="trace-dot ${outTone}" aria-hidden="true"></span>
          <span class="kv-label">${t('connections.col.outbound')}</span>
          <span class="mono truncate" style="font-weight:700;color:var(--primary-text)" title=${outboundLabel || '-'}>${outboundLabel || '-'}</span>
        </div>
      </div>

      <div class="drawer-meta">
        <div class="kv">
          <span class="kv-label">${t('connections.col.target')}</span>
          <span class="kv-val mono truncate" title=${d.target || `:${d.destination_port}`}>
            ${d.target || `:${d.destination_port}`}
          </span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.detail.source')}</span>
          <span class="kv-val mono truncate" title=${d.source || '-'}>${d.source || '-'}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.col.traffic')}</span>
          <span class="kv-val mono">
            <span style="color:var(--down)">↓ ${formatBytes(d.download_bytes)}</span>
            <span class="muted"> / </span>
            <span style="color:var(--upload)">↑ ${formatBytes(d.upload_bytes)}</span>
          </span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.detail.process')}</span>
          <span class="kv-val mono truncate" title=${d.process_path || '-'}>${d.process_path || '-'}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.detail.uidDuration')}</span>
          <span class="kv-val mono">${d.source_uid ?? '-'} · ${formatDuration(d.duration_ms)}</span>
        </div>
      </div>
    </section>
    </div>
  `;
}
