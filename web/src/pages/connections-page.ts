import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { repeat } from 'lit/directives/repeat.js';
import {
  createConnectionsStream,
  formatErrorMessage,
  matchesConnectionFilter,
  nexusApi,
  type ConnectionItem,
} from '../api.ts';
import { closableIds, disconnectSelection, transportOf } from './connection-actions.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import type { ManagedStream } from '../sse.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';
import {
  connectionDrawerStyles,
  connectionOutboundTone,
  renderConnectionDrawer,
  renderConnectionKpis,
  renderConnectionRow,
} from './connection-drawer.ts';

type ConnSort = 'bytes' | 'down' | 'up' | 'duration' | 'newest';

@customElement('nexus-connections-page')
export class NexusConnectionsPage extends LitElement {
  static styles = [sharedStyles, connectionDrawerStyles];

  @state() private connections: ConnectionItem[] = [];
  @state() private detail: ConnectionItem | null = null;
  @state() private search = '';
  @state() private protoFilter = 'all';
  @state() private sortBy: ConnSort = 'bytes';
  @state() private paused = false;
  @state() private page = 0;
  @state() private confirmation: 'all' | string[] | null = null;
  @state() private closing = false;
  private actions = new AbortController();
  private inspection?: AbortController;
  private refreshRequest?: AbortController;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'err' = 'ok';

  private stream: ManagedStream<ConnectionItem[]> | null = null;
  private drawerOriginId = '';
  private unsubs: (() => void)[] = [];

  connectedCallback(): void {
    super.connectedCallback();
    if (appStore.latestConnections.length > 0) {
      this.connections = appStore.latestConnections;
    }
    this.unsubs.push(
      appStore.acquireChannel('connections'),
      appStore.onWsConnections((items) => {
        if (!this.paused) this.applyConnections(items);
      }),
      appStore.subscribe(() => this.syncTransport(), 'transport-change'),
      appStore.subscribe(() => this.resetSession(), 'session-reset'),
      appStore.subscribe(() => this.requestUpdate(), 'change'),
      appStore.subscribe(() => void this.refreshOnce(), 'refresh'),
      onLocaleChange(() => this.requestUpdate()),
    );
    window.addEventListener('keydown', this.handleWindowKeydown);
    this.syncTransport();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.resetSession();
    window.removeEventListener('keydown', this.handleWindowKeydown);
    this.stream?.stop();
    this.stream = null;
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  private resetSession(): void {
    this.actions.abort();
    this.actions = new AbortController();
    this.refreshRequest?.abort();
    this.dismissDetail();
    this.confirmation = null;
    this.closing = false;
    this.paused = false;
    this.connections = [];
    this.page = 0;
    this.toast = '';
  }

  private handleWindowKeydown = (ev: KeyboardEvent): void => {
    if (ev.key !== 'Escape' || ev.defaultPrevented) return;
    if (this.drawerOriginId) {
      ev.preventDefault();
      this.dismissDetail(true);
    } else if (this.confirmation) {
      ev.preventDefault();
      this.confirmation = null;
    }
  };

  private applyConnections(items: ConnectionItem[]): void {
    this.refreshRequest?.abort();
    this.connections = items;
    if (this.detail) {
      const live = items.find((c) => c.id === this.detail!.id);
      this.detail = live ? { ...this.detail, ...live } : { ...this.detail, can_close: false };
    }
  }

  private dismissDetail(restoreFocus = false): void {
    this.inspection?.abort();
    this.inspection = undefined;
    const originId = this.drawerOriginId;
    this.detail = null;
    this.drawerOriginId = '';
    if (restoreFocus && originId) {
      void this.updateComplete.then(() => {
        const rows = this.shadowRoot?.querySelectorAll<HTMLElement>('[data-conn-id]');
        const match = rows ? Array.from(rows).find((r) => r.dataset.connId === originId) : null;
        match?.focus();
      });
    }
  }

  private syncTransport(): void {
    if (!appStore.shouldUseSseFallback) {
      this.stream?.stop();
      this.stream = null;
      return;
    }
    if (!this.stream) {
      this.startStream();
    }
  }

  private startStream(): void {
    this.stream?.stop();
    this.stream = createConnectionsStream(
      (items) => {
        if (!this.paused) this.applyConnections(items);
      },
      () => {},
      () => {},
      2000,
    );
    this.stream.start();
  }

  private async refreshOnce(): Promise<void> {
    this.refreshRequest?.abort();
    if (!this.isConnected || appStore.authRequired) return;
    const { signal } = this.refreshRequest = new AbortController();
    try {
      const resp = await nexusApi.connections(signal);
      if (signal.aborted) return;
      this.refreshRequest = undefined;
      this.applyConnections(resp.connections ?? []);
    } catch (err) {
      if (signal.aborted) return;
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }
  }

  private togglePause(): void {
    this.paused = !this.paused;
    this.refreshRequest?.abort();
    if (!this.paused) void this.refreshOnce();
  }

  private async inspect(id: string): Promise<void> {
    this.dismissDetail();
    this.confirmation = null;
    this.drawerOriginId = id;
    const { signal } = this.inspection = new AbortController();
    try {
      const detail = await nexusApi.connectionDetail(id, signal);
      if (signal.aborted) return;
      const live = this.connections.find((c) => c.id === id);
      this.detail = { ...detail, can_close: detail.can_close && !!live?.can_close };
      await this.updateComplete;
      if (!signal.aborted) this.shadowRoot?.querySelector<HTMLElement>('.drawer-card')?.focus();
    } catch (err) {
      if (signal.aborted) return;
      this.dismissDetail();
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }
  }

  private async disconnect(target: 'all' | string[]): Promise<void> {
    if (this.closing || appStore.authRequired) return;
    const { signal } = this.actions;
    this.confirmation = null;
    this.closing = true;
    try {
      const result = target === 'all'
        ? { ...(await nexusApi.closeAllConnections(signal)), failed: 0 }
        : await disconnectSelection(target, signal);
      if (signal.aborted) return;
      if (!result.failed && (target === 'all' || target.includes(this.drawerOriginId))) this.dismissDetail(true);
      this.toast = result.failed
        ? t('connections.partial', { count: result.closed, failed: result.failed })
        : t('connections.closedCount', { count: result.closed });
      this.toastKind = result.failed ? 'err' : 'ok';
      await this.refreshOnce();
    } catch (err) {
      if (signal.aborted) return;
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    } finally {
      if (!signal.aborted) this.closing = false;
    }
  }

  private closeOne(id: string, ev: Event): void {
    ev.stopPropagation();
    if (this.connections.some((c) => c.id === id && c.can_close)) void this.disconnect([id]);
  }

  private filteredList(): ConnectionItem[] {
    const list = this.connections.filter((c) => {
      if (this.protoFilter !== 'all' && transportOf(c) !== this.protoFilter &&
          c.protocol.toLowerCase() !== this.protoFilter) return false;
      return matchesConnectionFilter(c, this.search);
    });

    const num = (v: string) => Number(v || 0);
    return list.sort((a, b) => {
      if (this.sortBy === 'down') return num(b.download_bytes) - num(a.download_bytes);
      if (this.sortBy === 'up') return num(b.upload_bytes) - num(a.upload_bytes);
      if (this.sortBy === 'duration') return b.duration_ms - a.duration_ms;
      if (this.sortBy === 'newest') return b.id.length - a.id.length || b.id.localeCompare(a.id);
      return (
        num(b.upload_bytes) + num(b.download_bytes) - (num(a.upload_bytes) + num(a.download_bytes))
      );
    });
  }

  render() {
    const list = this.filteredList();
    const size = 64;
    const pages = Math.ceil(list.length / size);
    const page = Math.max(0, Math.min(this.page, pages - 1));
    const start = page * size;
    let totalDown = 0;
    let totalUp = 0;
    let tcpCount = 0;
    let udpCount = 0;
    let directCount = 0;
    let routeCount = 0;
    let maxBytes = 1;
    for (const c of list) {
      const up = Number(c.upload_bytes || 0);
      const down = Number(c.download_bytes || 0);
      totalUp += up;
      totalDown += down;
      if (up + down > maxBytes) maxBytes = up + down;
      if (transportOf(c) === 'udp') udpCount++;
      else tcpCount++;
      const tone = connectionOutboundTone(c.outbound || c.path || '');
      if (tone === 'ok') directCount++;
      else if (tone === 'accent') routeCount++;
    }

    const protocols = new Set(this.connections.map((c) => c.protocol.toLowerCase()));
    protocols.add(this.protoFilter);
    const specificProtocols = [...protocols].filter((p) => p && !['all', 'tcp', 'udp'].includes(p)).sort();
    const hasFilter = this.search.trim().length > 0 || this.protoFilter !== 'all';
    const ids = closableIds(list);
    const confirmation = this.confirmation;
    const allCount = hasFilter ? 0 : ids.length;

    return html`
      <div class="page">
        <div class="page-head">
          <div class="row">
            <h1>${t('connections.title')}</h1>
            <span class="badge tabular">${list.length} / ${this.connections.length}</span>
          </div>
          <div class="row">
            <button
              type="button"
              class="sm ${this.paused ? 'warn' : ''}"
              aria-pressed=${this.paused ? 'true' : 'false'}
              @click=${() => this.togglePause()}
            >
              ${this.paused ? icons.play() : icons.pause()}
              ${this.paused ? t('common.resume') : t('common.pause')}
            </button>
            <button type="button" class="sm" @click=${() => void this.refreshOnce()}>
              ${icons.refresh()} ${t('common.refresh')}
            </button>
            ${confirmation
              ? html`
                  <button type="button" class="danger sm" ?disabled=${confirmation === 'all' && !allCount}
                    @click=${() => void this.disconnect(confirmation)}>
                    ${confirmation === 'all' ? t('connections.confirmAll', { count: allCount })
                      : t('connections.confirmFiltered', { count: confirmation.length })}
                  </button>
                  <button type="button" class="sm" @click=${() => (this.confirmation = null)}>
                    ${t('common.cancel')}
                  </button>`
              : html`
                  <button type="button" class="disconnect sm" ?disabled=${this.closing || !ids.length}
                    @click=${() => (this.confirmation = hasFilter ? ids : 'all')}>
                    ${icons.trash()}
                    ${this.closing ? t('connections.closing') : hasFilter
                      ? t('connections.closeFiltered', { count: ids.length }) : t('connections.closeAll')}
                  </button>`}
          </div>
        </div>

        ${renderConnectionKpis({
          count: list.length,
          tcpCount,
          udpCount,
          totalDown,
          totalUp,
          downRate: appStore.downRate,
          upRate: appStore.upRate,
          routeCount,
          directCount,
        })}

        ${this.toast
          ? html`
              <div class="toast ${this.toastKind}" role="status" aria-live="polite">
                <span>${this.toast}</span>
                <button
                  type="button"
                  class="ghost sm"
                  aria-label=${t('common.dismiss')}
                  @click=${() => (this.toast = '')}
                >
                  ${icons.close()}
                </button>
              </div>
            `
          : ''}

        <div class="bento-bar col" style="gap:10px">
          <div class="row">
            <input
              data-search-input
              type="search"
              aria-label=${t('connections.search')}
              autocomplete="off"
              spellcheck="false"
              autocapitalize="none"
              autocorrect="off"
              style="flex:1; min-width:110px"
              placeholder=${t('connections.search')}
              .value=${this.search}
              @input=${(e: Event) => { this.confirmation = null; this.page = 0; this.search = (e.target as HTMLInputElement).value; }}
            />
            <select
              aria-label=${t('connections.sortLabel')}
              .value=${this.sortBy}
              @change=${(e: Event) => (this.sortBy = (e.target as HTMLSelectElement).value as ConnSort)}
            >
              <option value="bytes">${t('connections.sort.bytes')}</option>
              <option value="down">${t('connections.sort.down')}</option>
              <option value="up">${t('connections.sort.up')}</option>
              <option value="duration">${t('connections.sort.duration')}</option>
              <option value="newest">${t('connections.sort.newest')}</option>
            </select>
          </div>
          <div class="row protocol-row">
            <button
              type="button"
              class="chip ${this.protoFilter === 'all' ? 'active' : ''}"
              aria-pressed=${this.protoFilter === 'all' ? 'true' : 'false'}
              @click=${() => { this.confirmation = null; this.page = 0; this.protoFilter = 'all'; }}
            >
              ${t('common.all')}
            </button>
            ${['tcp', 'udp'].map(
              (p) => html`
                <button
                  type="button"
                  class="chip ${this.protoFilter === p ? 'active' : ''}"
                  aria-pressed=${this.protoFilter === p ? 'true' : 'false'}
                  @click=${() => { this.confirmation = null; this.page = 0; this.protoFilter = p; }}
                >
                  ${p.toUpperCase()}
                </button>
              `,
            )}
            ${specificProtocols.length ? html`
              <select class="protocol-filter" aria-label=${t('connections.protocol')}
                .value=${specificProtocols.includes(this.protoFilter) ? this.protoFilter : ''}
                @change=${(e: Event) => {
                  this.confirmation = null;
                  this.protoFilter = (e.target as HTMLSelectElement).value || 'all';
                }}>
                <option value="">${t('connections.protocol')}</option>
                ${specificProtocols.map((p) => html`<option value=${p}>${p.toUpperCase()}</option>`)}
              </select>` : ''}
          </div>
        </div>

        ${renderConnectionDrawer(this.detail, {
          closing: this.closing,
          onCloseConn: (id, ev) => void this.closeOne(id, ev),
          onDismiss: () => this.dismissDetail(true),
        })}

        <section class="bento-panel" style="padding:0;overflow:hidden">
          ${list.length === 0
            ? html`
                <div class="empty-state">
                  <span>${t('connections.empty')}</span>
                  ${hasFilter
                    ? html`<button type="button" class="sm" @click=${() => { this.confirmation = null; this.page = 0; this.search = ''; this.protoFilter = 'all'; }}>${t('common.clearFilters')}</button>`
                    : html`<button type="button" class="sm" @click=${() => void this.refreshOnce()}>${icons.refresh()} ${t('common.refresh')}</button>`}
                </div>
              `
            : html`
                ${pages > 1 ? html`
                  <nav class="conn-pages" aria-label=${t('connections.title')}>
                    <button type="button" ?disabled=${page === 0} @click=${() => (this.page = page - 1)}>
                      ${t('connections.previous')}
                    </button>
                    <span class="mono" aria-live="polite">${start + 1}–${Math.min(start + size, list.length)} / ${list.length}</span>
                    <button type="button" ?disabled=${page + 1 >= pages} @click=${() => (this.page = page + 1)}>
                      ${t('connections.next')}
                    </button>
                  </nav>` : ''}
                <div class="conn-list" role="list" aria-label=${t('connections.title')}>
                  ${repeat(
                    list.slice(start, start + size),
                    (c) => c.id,
                    (c) =>
                      renderConnectionRow({
                        conn: c,
                        maxBytes,
                        closing: this.closing,
                        selected: this.detail?.id === c.id,
                        onInspect: (id) => void this.inspect(id),
                        onClose: (id, ev) => void this.closeOne(id, ev),
                      }),
                  )}
                </div>
              `}
        </section>
      </div>
    `;
  }
}
