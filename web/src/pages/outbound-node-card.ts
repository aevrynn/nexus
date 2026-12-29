import { listPage, pageControls } from '../components/list-page.ts';
import { repeat } from 'lit/directives/repeat.js';
import { css, html } from 'lit';
import {
  classifyEndpoint,
  classifyMemberProtocol,
  endpointLabel,
  formatNodeState,
  getLatencyTier,
  memberLabel,
  type EndpointStatusItem,
  type OutboundCategoryFilter,
  type OutboundMember,
  type OutboundProbeResult,
} from '../api.ts';
import { icons } from '../icons.ts';
import { t } from '../i18n.ts';

export const nodeCardStyles = css`
  .node-card {
    position: relative;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 12px;
    min-height: 84px;
    padding: 12px 16px;
    border-radius: 12px;
    background: var(--tone);
    border: 1px solid var(--hairline);
    transition:
      border-color 140ms ease-out,
      background 140ms ease-out,
      transform 120ms cubic-bezier(0.23, 1, 0.32, 1);
  }
  .node-card:focus-within {
    outline: 2px solid var(--primary-text);
    outline-offset: 2px;
  }
  .node-card.switchable {
    cursor: pointer;
  }
  .node-card.selected {
    border-color: var(--primary-border);
    background: var(--primary-soft);
    box-shadow: inset 3px 0 0 var(--primary);
  }
  .node-select-btn {
    width: 100%;
    min-width: 0;
    border: none;
    background: transparent;
    border-radius: 8px;
    padding: 0;
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    text-align: left;
    justify-content: space-between;
    gap: 8px;
  }
  .node-select-btn .node-title {
    display: -webkit-box;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    min-width: 0;
    overflow: hidden;
    overflow-wrap: anywhere;
    white-space: normal;
  }
  .node-card.selected .node-select-btn {
    color: var(--primary-text);
    font-weight: 700;
  }
  .node-select-btn:disabled {
    opacity: 1;
    cursor: default;
  }
  .check-badge {
    width: 18px;
    height: 18px;
    border-radius: 50%;
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: var(--primary-solid);
    color: var(--primary-fg);
  }
  .node-foot {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-width: 0;
  }
  .node-meta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex: 1;
  }
  .proto-tag {
    font-size: 10.5px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 9px;
    background: var(--card);
    border: 1px solid var(--hairline);
    color: var(--text-secondary);
    letter-spacing: 0.02em;
    white-space: nowrap;
  }
  .proto-tag.l3 {
    background: var(--primary-soft);
    border-color: transparent;
    color: var(--primary-text);
  }
  .node-delay {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 12px;
    font-weight: 700;
    white-space: nowrap;
  }
  .sig-bars {
    display: inline-flex;
    align-items: flex-end;
    gap: 1.5px;
    height: 11px;
  }
  .sig-bars i {
    display: block;
    width: 2.5px;
    border-radius: 1px;
    background: var(--hairline-strong);
    opacity: 0.4;
  }
  .sig-bars i.on {
    background: currentColor;
    opacity: 1;
  }
  button.probe-pill {
    padding: 4px 8px;
    min-height: 26px;
    border-radius: 9px;
    background: var(--card);
    border: 1px solid var(--hairline);
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 600;
  }
  @media (pointer: coarse) { button.probe-pill { min-height: 44px; min-width: 44px; } }
  .endpoint-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
    margin-top: 14px;
  }
  .endpoint-card {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 10px;
    padding: 14px;
    border-radius: 12px;
    background: var(--tone);
    border: 1px solid var(--hairline);
  }
  @media (max-width: 1024px) {
    .endpoint-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  @media (max-width: 640px) {
    .endpoint-grid {
      grid-template-columns: 1fr;
    }
  }
  @media (hover: hover) and (pointer: fine) {
    .node-card.switchable:not(.selected):hover {
      background: var(--inset);
      border-color: var(--hairline-strong);
    }
    .node-card.switchable:not(.selected):hover .node-select-btn {
      color: var(--primary-text);
    }
    .node-select-btn:hover:not(:disabled) {
      background: transparent;
      color: var(--primary-text);
    }
    button.probe-pill:hover:not(:disabled) {
      background: var(--primary-soft);
      color: var(--primary-text);
    }
  }
`;

export function renderOutboundNodeCard(p: {
  member: OutboundMember;
  liveProbe?: OutboundProbeResult;
  selected: boolean;
  canSwitch: boolean;
  busy: boolean;
  probing: boolean;
  onSelect: () => void;
  onProbe: () => void;
}) {
  const m = p.member;
  const label = memberLabel(m);
  const proto = classifyMemberProtocol(m);
  const ms = p.liveProbe ? p.liveProbe.latency_ms ?? null : m.latency_ms ?? null;
  const st = p.liveProbe?.state ?? m.state;
  const stLower = (st ?? '').toLowerCase();
  const tier = m.breaker_open ? 'down' : getLatencyTier(ms, st);
  const delayText = m.breaker_open
    ? t('outbounds.breaker')
    : ms !== null && ms > 0
      ? `${ms} ms`
      : stLower === 'timeout'
        ? t('state.timeout')
        : stLower === 'disconnected'
          ? t('state.disconnected')
          : stLower === 'stopped'
            ? t('state.stopped')
            : stLower === 'down' || stLower === 'unreachable' || stLower === 'error' || stLower === 'failed'
              ? t('outbounds.down')
              : t('outbounds.unprobed');

  return html`
    <div
      class="node-card ${p.selected ? 'selected' : ''} ${p.canSwitch ? 'switchable' : ''}"
      @click=${(e: Event) => {
        if (!p.canSwitch || p.busy) return;
        if ((e.target as HTMLElement | null)?.closest('button.probe-pill')) return;
        p.onSelect();
      }}
    >
      <button
        type="button"
        class="node-select-btn"
        title=${label}
        aria-pressed=${p.selected ? 'true' : 'false'}
        ?disabled=${!p.canSwitch || p.busy}
        @click=${(e: Event) => {
          e.stopPropagation();
          if (p.canSwitch && !p.busy) p.onSelect();
        }}
      >
        <span class="node-title">${label}</span>
        ${p.selected ? html`<span class="check-badge" aria-hidden="true">${icons.check(10)}</span>` : ''}
      </button>
      <div class="node-foot">
        <span class="node-meta">
          ${proto
            ? html`<span class="proto-tag mono ${proto.isL3Endpoint ? 'l3' : ''}" title=${proto.label}>
                ${proto.badge}
              </span>`
            : ''}
        </span>
        <div class="row nowrap" style="gap:6px">
          <span class="node-delay lat-${tier} mono tabular">
            ${!m.breaker_open && ms !== null && ms > 0
              ? html`<span class="sig-bars" aria-hidden="true">
                  <i class="on" style="height:3.5px"></i>
                  <i class=${ms < 350 ? 'on' : ''} style="height:6px"></i>
                  <i class=${ms < 180 ? 'on' : ''} style="height:8.5px"></i>
                  <i class=${ms < 80 ? 'on' : ''} style="height:11px"></i>
                </span>`
              : ''}
            ${delayText}
          </span>
          <button
            type="button"
            class="probe-pill"
            aria-label="${t('outbounds.probeNode')}: ${label}"
            title=${t('outbounds.probeNode')}
            ?disabled=${p.probing}
            @click=${(e: Event) => {
              e.stopPropagation();
              p.onProbe();
            }}
          >
            ${icons.bolt()} ${p.probing ? t('outbounds.probing') : ''}
          </button>
        </div>
      </div>
    </div>
  `;
}

function renderEndpointCard(p: {
  endpoint: EndpointStatusItem;
  actions?: (ep: EndpointStatusItem) => unknown;
  liveProbe?: OutboundProbeResult;
  probing: boolean;
  onProbe?: () => void;
}) {
  const ep = p.endpoint;
  const info = classifyEndpoint(ep);
  const label = endpointLabel(ep);
  const st = (p.liveProbe?.state ?? ep.state ?? 'unknown').toLowerCase();
  const isNeedsLogin = ep.needs_login === true || st === 'needs_login';
  const isUp = !isNeedsLogin && (st === 'up' || st === 'running' || st === 'active' || st === 'ok');
  const isDown =
    !isNeedsLogin &&
    (st === 'down' || st === 'timeout' || st === 'error' || st === 'failed' || st === 'degraded' || st === 'disconnected');
  const isStopped = !isNeedsLogin && st === 'stopped';
  const safeAuthUrl =
    typeof ep.auth_url === 'string' && /^https?:\/\//i.test(ep.auth_url.trim()) ? ep.auth_url.trim() : '';
  const ms =
    p.liveProbe && p.liveProbe.latency_ms !== undefined && p.liveProbe.latency_ms !== null
      ? p.liveProbe.latency_ms
      : (ep.latency_ms ?? null);
  const tier =
    isNeedsLogin
      ? 'mid'
      : ms !== null && ms > 0
        ? getLatencyTier(ms, st)
        : isUp
          ? 'fast'
          : isDown
            ? 'down'
            : 'unprobed';
  const modeLabel =
    ep.system === true
      ? t('outbounds.endpoint.system')
      : ep.system === false
        ? t('outbounds.endpoint.userspace')
        : '';

  return html`
    <div class="endpoint-card">
      <div class="row between nowrap" style="gap:8px">
        <strong class="truncate" title=${label}>${label}</strong>
        <span class="proto-tag l3 mono" title=${info.label}>${info.badge}</span>
      </div>
      <div class="row" style="gap:6px">
        <span
          class="badge lat-${tier}"
          title=${formatNodeState(isNeedsLogin ? 'needs_login' : st)}
          aria-label=${isNeedsLogin ? formatNodeState('needs_login') : ms !== null ? `${ms} ms` : formatNodeState(st)}
        >
          <span class="dot" aria-hidden="true"></span>
          ${isNeedsLogin
            ? t('state.needsLogin')
            : ms !== null
              ? `${ms} ms`
              : isUp
                ? t('state.up')
                : (isDown || isStopped)
                  ? formatNodeState(st)
                  : t('outbounds.unprobed')}
        </span>
        <span class="badge">
          ${info.isServer ? t('outbounds.endpoint.server') : t('outbounds.endpoint.client')}
        </span>
        ${modeLabel ? html`<span class="badge">${modeLabel}</span>` : ''}
      </div>
      ${p.actions?.(ep)}
      ${safeAuthUrl
        ? html`
            <div class="row between nowrap" style="gap:6px">
              <a
                class="probe-pill"
                href=${safeAuthUrl}
                target="_blank"
                rel="noopener noreferrer"
                title=${safeAuthUrl}
              >
                ${t('outbounds.endpoint.login')}
              </a>
              <button
                type="button"
                class="probe-pill"
                @click=${() => void navigator.clipboard?.writeText(safeAuthUrl)}
                title=${safeAuthUrl}
              >
                ${t('outbounds.endpoint.copyAuthUrl')}
              </button>
            </div>
          `
        : ''}
      <div class="row between nowrap">
        <span
          class="muted tabular truncate"
          style="font-size:11.5px"
          title=${`${ep.interface_name ?? info.label}${ep.addresses?.length ? ` · ${ep.addresses.join(', ')}` : ''}${typeof ep.peers === 'number' ? ` · ${t('outbounds.endpoint.peers', { count: ep.peers })}` : ''}${ep.detail ? ` · ${ep.detail}` : ''}`}
        >
          ${ep.interface_name ? html`<span class="mono">${ep.interface_name}</span>` : info.label}
          ${ep.addresses?.length ? html` · <span class="mono">${ep.addresses[0]}</span>` : ''}
          ${typeof ep.peers === 'number' ? ` · ${t('outbounds.endpoint.peers', { count: ep.peers })}` : ''}
          ${ep.detail ? ` · ${ep.detail}` : ''}
        </span>
        ${!info.isServer && p.onProbe
          ? html`
              <button
                type="button"
                class="probe-pill"
                aria-label="${t('outbounds.probeNode')}: ${label}"
                ?disabled=${p.probing}
                @click=${() => p.onProbe?.()}
              >
                ${icons.bolt()} ${p.probing ? t('outbounds.probing') : t('outbounds.probeNode')}
              </button>
            `
          : ''}
      </div>
    </div>
  `;
}

export function renderEndpointsPane(p: {
  total: number;
  endpoints: readonly EndpointStatusItem[];
  actions?: (ep: EndpointStatusItem) => unknown;
  page: number;
  onPage: (index: number) => void;
  search: string;
  liveProbes: ReadonlyMap<string, OutboundProbeResult>;
  probingNodes: ReadonlySet<string>;
  onSearch: (value: string) => void;
  onProbe: (ep: EndpointStatusItem) => void;
}) {
  const page = listPage(p.endpoints, p.page, 24);
  return html`
    <div class="card">
      <div class="row between" style="gap:10px">
        <div class="row">
          <strong style="font-size:16px">${t('outbounds.endpoints')}</strong>
          <span class="badge accent">${p.total}</span>
        </div>
      </div>
      <div class="row" style="margin-top:12px">
        <input
          data-search-input
          type="search"
          aria-label=${t('outbounds.search')}
          autocomplete="off"
          spellcheck="false"
          autocapitalize="none"
          autocorrect="off"
          style="flex:1; min-width:180px"
          placeholder=${t('outbounds.search')}
          .value=${p.search}
          @input=${(e: Event) => p.onSearch((e.target as HTMLInputElement).value)}
        />
      </div>
      ${p.endpoints.length === 0
        ? html`<div class="empty-state"><span>${t('outbounds.endpoint.empty')}</span></div>`
        : html`
            ${pageControls(page, t('outbounds.endpoints'), p.onPage)}
            <div class="endpoint-grid">
              ${repeat(page.items, (ep) => ep.name, (ep) =>
                renderEndpointCard({
                  endpoint: ep,
                  actions: p.actions,
                  liveProbe: p.liveProbes.get(ep.name),
                  probing: p.probingNodes.has(ep.name),
                  onProbe: () => p.onProbe(ep),
                }),
              )}
            </div>
          `}
    </div>
  `;
}

export function renderCategoryChips(p: {
  counts: { all: number; proxy: number; endpoint: number } | null;
  active: OutboundCategoryFilter;
  onSelect: (cat: OutboundCategoryFilter) => void;
}) {
  if (!p.counts || p.counts.endpoint <= 0) return html``;
  return html`
    <div class="row" style="margin-top:10px">
      ${(['all', 'proxy', 'endpoint'] as OutboundCategoryFilter[]).map(
        (cat) => html`
          <button
            type="button"
            class="chip ${p.active === cat ? 'active' : ''}"
            aria-pressed=${p.active === cat ? 'true' : 'false'}
            @click=${() => p.onSelect(cat)}
          >
            ${t(`outbounds.filter.${cat}`)}
            <span class="muted tabular">${p.counts![cat]}</span>
          </button>
        `,
      )}
    </div>
  `;
}
