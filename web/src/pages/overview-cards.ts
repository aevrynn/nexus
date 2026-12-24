import { css, html } from 'lit';
import { formatBytes, type LatencyTier, type RouteMode } from '../api.ts';
import { icons } from '../icons.ts';
import { t } from '../i18n.ts';

export const overviewPageStyles = css`
  .overview { container-type: inline-size; display: flex; flex-direction: column; gap: 16px; }
  .overview-head {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
  }
  .overview-title {
    margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; color: var(--text);
  }
  .overview-head-actions { display: flex; align-items: center; gap: 8px; }
  .overview-panels {
    display: grid; grid-template-columns: minmax(290px, 40%) minmax(0, 1fr);
    align-items: stretch; gap: 16px;
  }
  .hero-card {
    display: flex; flex-direction: column; gap: 22px; min-width: 0;
    padding: 24px; border-radius: 16px; border: 1px solid var(--hairline);
    background: linear-gradient(155deg, color-mix(in srgb, var(--primary) 9%, var(--card)), var(--card) 55%);
  }
  .hero-info { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; }
  .hero-meta-col { margin-top: auto; display: grid; gap: 12px; border-top: 1px solid var(--hairline); padding-top: 16px; }
  .hero-status.err .status-dot { background: var(--error-solid); }
  @keyframes nx-spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: no-preference) {
    .spinning svg { animation: nx-spin 800ms linear infinite; }
  }
  .hero-status {
    display: inline-flex; align-items: center; gap: 7px;
    font-size: inherit; font-weight: 650; color: var(--text);
  }
  .hero-status.err { color: var(--error); }
  .hero-status.warn { color: var(--warn); }
  .status-dot {
    width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; background: var(--success);
  }
  .hero-status.warn .status-dot { background: var(--warn); }
  button.hero-exit-btn {
    width: 100%; min-height: 44px; min-width: 0; justify-content: space-between;
    border: none; background: transparent; text-align: left;
    padding: 2px 4px; margin: -2px -4px; border-radius: 6px;
    font-size: clamp(21px, 3.3cqi, 29px); font-weight: 700; letter-spacing: -0.025em; line-height: 1.25; color: var(--text);
  }
  button.hero-exit-btn .truncate {
    display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2;
    white-space: normal; overflow-wrap: anywhere;
  }
  button.hero-exit-btn [aria-hidden] { color: var(--text-muted); font-size: 20px; }
  .hero-sub {
    font-size: 12px; color: var(--text-muted);
  }
  .meta-row {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    font-size: 12.5px; line-height: 1.4;
  }
  .meta-label { color: var(--text-muted); }
  .meta-val { font-weight: 700; color: var(--text); font-variant-numeric: tabular-nums; }
  button.meta-val-btn {
    border: 1px solid var(--primary-border); background: var(--primary-soft);
    min-height: 34px; gap: 5px; padding: 4px 10px; border-radius: 10px;
    font: inherit; font-weight: 600; color: var(--primary-text); font-variant-numeric: tabular-nums;
  }
  button.meta-val-btn svg { width: 15px; height: 15px; }
  .probe-result { display: inline-flex; flex-wrap: wrap; justify-content: flex-end; align-items: center; gap: 6px 10px; }
  .mode-track {
    position: relative; isolation: isolate; width: 100%;
    display: grid; grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 3px; padding: 3px; border-radius: 12px;
    border: 1px solid var(--hairline); background: var(--tone);
  }
  button.mode-pill {
    min-height: 44px; padding: 6px 4px; border-radius: 9px; border: none;
    background: transparent; color: var(--text-secondary); font-size: 13px; font-weight: 500;
  }
  .mode-track::before {
    content: ''; position: absolute; inset: 3px auto 3px 3px; z-index: -1;
    width: calc((100% - 12px) / 3); border-radius: 9px; background: var(--primary-solid);
    opacity: 0;
  }
  .mode-track[data-mode="rule"]::before { opacity: 1; }
  .mode-track[data-mode="global"]::before { opacity: 1; transform: translateX(calc(100% + 3px)); }
  .mode-track[data-mode="direct"]::before { opacity: 1; transform: translateX(calc(200% + 6px)); }
  @media (prefers-reduced-motion: no-preference) {
    .mode-track::before { transition: transform 180ms ease-out; }
  }
  button.mode-pill.active { color: var(--primary-fg); font-weight: 700; }
  @media (forced-colors: active) {
    button.mode-pill.active { outline: 2px solid Highlight; outline-offset: -3px; }
  }
  .session-card {
    grid-column: 1 / -1; display: grid; align-items: center;
    grid-template-columns: minmax(0, 1fr) auto; gap: 14px 24px;
    padding: 14px 20px; border-radius: 16px;
    border: 1px solid var(--hairline); background: var(--card); min-width: 0;
  }
  .kv-list {
    display: grid; grid-template-columns: 1fr 1.5fr; align-items: center; gap: 16px;
  }
  .kv-row,
  button.kv-row-btn {
    width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 10px;
    min-height: 30px; padding: 3px 6px; border-radius: 9px; border: none; background: transparent;
    font-size: 12.5px; color: var(--text); text-align: left;
  }
  .session-bytes { flex-wrap: wrap; justify-content: flex-end; gap: 4px 10px; }
  .session-bytes span { white-space: nowrap; }
  .kv-label { color: var(--text-secondary); font-weight: 400; }
  .kv-value {
    display: inline-flex; align-items: center; gap: 5px;
    font-weight: 700; color: var(--text); font-variant-numeric: tabular-nums;
  }
  .kv-chevron { color: var(--text-muted); font-weight: 600; }
  button.action-nav-row {
    width: 100%; min-height: 40px; padding: 8px 12px; border-radius: 10px;
    border: 1px solid var(--hairline); background: var(--tone); color: var(--text);
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    font-size: 12.5px; font-weight: 600;
  }
  .action-nav-left { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
  .action-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; background: var(--warn); }
  .session-actions { display: flex; gap: 8px; grid-column: -2 / -1; }
  .session-actions:only-child { grid-column: 1 / -1; }
  .action-nav-right {
    display: inline-flex; align-items: center; gap: 6px;
    font-size: 11.5px; font-weight: 600; color: var(--text-secondary);
  }
  @container (max-width: 759px) {
    .overview-panels { grid-template-columns: minmax(0, 1fr); gap: 16px; }
    .hero-card, .session-card { padding: 16px; gap: 14px; }
    .session-card { grid-template-columns: minmax(0, 1fr); }
    .kv-list { grid-template-columns: minmax(0, 1fr); gap: 4px; }
    .overview-head-actions button { min-height: 40px; }
  }
  @container (max-width: 430px) {
    .overview-head { flex-wrap: wrap; gap: 8px; }
    .overview-title { font-size: 20px; }
    .overview-head-actions button { padding-inline: 9px; }
    .kv-row { flex-wrap: wrap; }
    .overview-head-actions { flex-wrap: wrap; }
  }
  @media (hover: hover) and (pointer: fine) {
    button.hero-exit-btn:hover, button.meta-val-btn:hover, button.kv-row-btn:hover { background: var(--tone); }
    button.kv-row-btn:hover .kv-chevron { color: var(--text-secondary); }
    button.mode-pill:hover:not(:disabled):not(.active) { background: var(--inset); color: var(--text); }
    button.mode-pill.active:hover:not(:disabled) { background: transparent; }
    button.action-nav-row:hover { background: var(--inset); border-color: var(--hairline-strong); }
  }
  @media (pointer: coarse) {
    button.kv-row-btn, button.meta-val-btn, button.action-nav-row { min-height: 44px; }
  }
`;

export function renderHeroCard(p: {
  connected: boolean;
  heroLabel: string;
  subtitle: string;
  mode?: string;
  uptimeText: string;
  rttMs?: number;
  exitTier: LatencyTier;
  canProbeHero: boolean;
  probing: boolean;
  busy: boolean;
  onProbe: () => void;
  onSelectMode: (mode: RouteMode) => void;
  onOpenOutbounds: () => void;
}) {
  const measured = p.rttMs != null && p.rttMs > 0 && p.exitTier !== 'down';
  return html`
    <section class="hero-card" aria-label=${t('overview.title')}>
      <div class="hero-info">
        <span class="meta-label">${t('nav.outbounds')}</span>
        <button
          type="button"
          class="hero-exit-btn"
          ?disabled=${!p.connected}
          title=${p.heroLabel}
          @click=${p.onOpenOutbounds}
        >
          <span class="truncate">${p.heroLabel}</span>
          ${p.connected ? html`<span aria-hidden="true">›</span>` : ''}
        </button>
        ${p.subtitle ? html`<span class="hero-sub truncate">${p.subtitle}</span>` : ''}
      </div>

      <div class="mode-track" data-mode=${p.mode ?? ''} role="group" aria-label=${t('overview.mode')}>
        ${(['rule', 'global', 'direct'] as const).map(
          (m) => html`
            <button
              type="button"
              class="mode-pill ${p.mode === m ? 'active' : ''}"
              aria-pressed=${p.mode === m ? 'true' : 'false'}
              ?disabled=${p.busy}
              @click=${() => p.onSelectMode(m)}
            >
              ${t(`overview.mode.${m}`)}
            </button>
          `,
        )}
      </div>

      ${measured || p.canProbeHero || p.uptimeText ? html`
        <div class="hero-meta-col">
          ${measured || p.canProbeHero ? html`
            <div class="meta-row">
              <span class="meta-label">${t('outbounds.sort.latency')}</span>
              <span class="probe-result">
                ${measured
                  ? html`<span class="meta-val tabular lat-${p.exitTier}">${p.rttMs} ms</span>`
                  : p.canProbeHero && p.exitTier === 'down'
                    ? html`<span class="lat-down">${t('overview.unreachable')}</span>`
                    : ''}
                ${p.canProbeHero
                  ? html`<button type="button" class="meta-val-btn"
                      aria-busy=${p.probing ? 'true' : 'false'}
                      ?disabled=${p.busy || p.probing} @click=${p.onProbe}>
                      ${icons.bolt()}${p.probing ? t('overview.testing') : t('overview.probeLatency')}
                    </button>`
                  : ''}
              </span>
            </div>
          ` : ''}
          ${p.uptimeText ? html`
            <div class="meta-row">
              <span class="meta-label">${t('overview.uptime')}</span>
              <span class="meta-val mono tabular">${p.uptimeText}</span>
            </div>
          ` : ''}
        </div>
      ` : ''}
    </section>
  `;
}

export function renderSessionOverviewCard(p: {
  connected: boolean;
  activeSessions?: number;
  totalUp?: string | number;
  totalDown?: string | number;
  diagDegraded?: boolean;
  onOpenConnections: () => void;
  onOpenRules: () => void;
  onOpenDiagnostics: () => void;
}) {
  return html`
    <section class="session-card" aria-label=${t('overview.session')}>
      ${p.connected ? html`
        <div class="kv-list">
          <button type="button" class="kv-row-btn" @click=${p.onOpenConnections}>
            <span class="kv-label">${t('nav.connections')}</span>
            <span class="kv-value mono tabular">
              ${p.activeSessions ?? '—'}<span class="kv-chevron" aria-hidden="true">›</span>
            </span>
          </button>
          <div class="kv-row">
            <span class="kv-label">${t('overview.sessionTotal')}</span>
            <span class="kv-value mono tabular session-bytes">
              <span>↑ ${p.totalUp == null ? '—' : formatBytes(p.totalUp)}</span>
              <span>↓ ${p.totalDown == null ? '—' : formatBytes(p.totalDown)}</span>
            </span>
          </div>
        </div>
      ` : ''}
      <div class="session-actions">
        <button type="button" class="action-nav-row" @click=${p.onOpenRules}>
          ${t('nav.rules')}<span class="action-nav-right" aria-hidden="true">›</span>
        </button>
        <button type="button" class="action-nav-row" @click=${p.onOpenDiagnostics}>
          <span class="action-nav-left">
            ${p.diagDegraded ? html`<span class="action-dot" aria-hidden="true"></span>` : ''}
            ${t('nav.diagnostics')}
          </span>
          <span class="action-nav-right">${p.diagDegraded ? t('overview.heroDegraded') : ''} ›</span>
        </button>
      </div>
    </section>
  `;
}
