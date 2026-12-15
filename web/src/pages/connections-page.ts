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
  @state() private confirmMode: 'none' | 'all' | 'filtered' = 'none';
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
      appStore.subscribe(() => this.requestUpdate(), 'change'),
      appStore.subscribe(() => void this.refreshOnce(), 'refresh'),
      onLocaleChange(() => this.requestUpdate()),
    );
    window.addEventListener('keydown', this.handleWindowKeydown);
    this.syncTransport();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    window.removeEventListener('keydown', this.handleWindowKeydown);
    this.stream?.stop();
    this.stream = null;
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  private handleWindowKeydown = (ev: KeyboardEvent): void => {
    if (ev.key !== 'Escape' || ev.defaultPrevented) return;
    if (this.detail) {
      ev.preventDefault();
      this.dismissDetail(true);
    } else if (this.confirmMode !== 'none') {
      ev.preventDefault();
      this.confirmMode = 'none';
    }
  };

  private applyConnections(items: ConnectionItem[]): void {
    this.connections = items;
    if (this.detail) {
      const live = items.find((c) => c.id === this.detail!.id);
      if (live) this.detail = { ...this.detail, ...live };
    }
  }

  private dismissDetail(restoreFocus = false): void {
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
    try {
      const resp = await nexusApi.connections();
      this.applyConnections(resp.connections ?? []);
    } catch (err) {
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }
  }

  private togglePause(): void {
    this.paused = !this.paused;
    if (!this.paused) void this.refreshOnce();
  }

  private async inspect(id: string): Promise<void> {
    this.drawerOriginId = id;
    try {
      this.detail = await nexusApi.connectionDetail(id);
    } catch (err) {
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }
  }

  private async closeOne(id: string, ev: Event): Promise<void> {
    ev.stopPropagation();
    try {
      await nexusApi.closeConnection(id);
      if (this.detail?.id === id) this.detail = null;
      await this.refreshOnce();
    } catch (err) {
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }
  }

  private async closeAll(): Promise<void> {
    this.confirmMode = 'none';
    try {
      const res = await nexusApi.closeAllConnections();
      this.detail = null;
      this.toast = t('connections.closedCount', { count: res.closed ?? 0 });
      this.toastKind = 'ok';
      await this.refreshOnce();
    } catch (err) {
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }
  }

  private async closeFiltered(list: ConnectionItem[]): Promise<void> {
    this.confirmMode = 'none';
    const closable = list.filter((c) => c.can_close);
    let closed = 0;
    const queue = [...closable];
    const workers = Array.from({ length: Math.min(6, queue.length) }, async () => {
      while (queue.length > 0) {
        const c = queue.shift()!;
        try {
          await nexusApi.closeConnection(c.id);
          closed++;
        } catch {
          // ignore already closed
        }
      }
    });
    await Promise.all(workers);
    this.detail = null;
    this.toast = t('connections.closedCount', { count: closed });
    this.toastKind = 'ok';
    await this.refreshOnce();
  }

  private filteredList(): ConnectionItem[] {
    const list = this.connections.filter((c) => {
      if (this.protoFilter !== 'all' && c.protocol.toLowerCase() !== this.protoFilter) return false;
      return matchesConnectionFilter(c, this.search);
    });

    const num = (v: string) => Number(v || 0);
    return list.sort((a, b) => {
      if (this.sortBy === 'down') return num(b.download_bytes) - num(a.download_bytes);
      if (this.sortBy === 'up') return num(b.upload_bytes) - num(a.upload_bytes);
      if (this.sortBy === 'duration') return b.duration_ms - a.duration_ms;
      if (this.sortBy === 'newest') return Number(b.id) - Number(a.id);
      return (
        num(b.upload_bytes) + num(b.download_bytes) - (num(a.upload_bytes) + num(a.download_bytes))
      );
    });
  }

  render() {
    const list = this.filteredList();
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
      const proto = c.protocol.toLowerCase();
      if (proto === 'tcp') tcpCount++;
      else if (proto === 'udp') udpCount++;
      const tone = connectionOutboundTone(c.outbound || c.path || '');
      if (tone === 'ok') directCount++;
      else if (tone === 'accent') routeCount++;
    }

    const protos = Array.from(
      new Set(['tcp', 'udp', ...this.connections.map((c) => c.protocol.toLowerCase())]),
    );
    const hasFilter = this.search.trim().length > 0 || this.protoFilter !== 'all';
    const closableCount = list.filter((c) => c.can_close).length;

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
            ${this.confirmMode === 'all'
              ? html`
                  <button type="button" class="danger sm" @click=${() => void this.closeAll()}>
                    ${t('connections.confirmAll', { count: this.connections.length })}
                  </button>
                  <button type="button" class="sm" @click=${() => (this.confirmMode = 'none')}>
                    ${t('common.cancel')}
                  </button>
                `
              : this.confirmMode === 'filtered'
                ? html`
                    <button type="button" class="danger sm" @click=${() => void this.closeFiltered(list)}>
                      ${t('connections.confirmFiltered', { count: closableCount })}
                    </button>
                    <button type="button" class="sm" @click=${() => (this.confirmMode = 'none')}>
                      ${t('common.cancel')}
                    </button>
                  `
                : html`
                    ${hasFilter && closableCount > 0
                      ? html`
                          <button type="button" class="danger sm" @click=${() => (this.confirmMode = 'filtered')}>
                            ${t('connections.closeFiltered', { count: closableCount })}
                          </button>
                        `
                      : ''}
                    <button
                      type="button"
                      class="danger sm"
                      ?disabled=${this.connections.length === 0}
                      @click=${() => (this.confirmMode = 'all')}
                    >
                      ${icons.trash()} ${t('connections.closeAll')}
                    </button>
                  `}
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
              style="flex:1; min-width:200px"
              placeholder=${t('connections.search')}
              .value=${this.search}
              @input=${(e: Event) => (this.search = (e.target as HTMLInputElement).value)}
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
          <div class="row">
            <button
              type="button"
              class="chip ${this.protoFilter === 'all' ? 'active' : ''}"
              aria-pressed=${this.protoFilter === 'all' ? 'true' : 'false'}
              @click=${() => (this.protoFilter = 'all')}
            >
              ${t('common.all')}
            </button>
            ${protos.map(
              (p) => html`
                <button
                  type="button"
                  class="chip ${this.protoFilter === p ? 'active' : ''}"
                  aria-pressed=${this.protoFilter === p ? 'true' : 'false'}
                  @click=${() => (this.protoFilter = p)}
                >
                  ${p.toUpperCase()}
                </button>
              `,
            )}
          </div>
        </div>

        ${renderConnectionDrawer(this.detail, {
          onCloseConn: (id, ev) => void this.closeOne(id, ev),
          onDismiss: () => this.dismissDetail(true),
        })}

        <section class="bento-panel" style="padding:0;overflow:hidden">
          ${list.length === 0
            ? html`
                <div class="empty-state">
                  <span>${t('connections.empty')}</span>
                  ${hasFilter
                    ? html`<button type="button" class="sm" @click=${() => { this.search = ''; this.protoFilter = 'all'; }}>${t('common.clearFilters')}</button>`
                    : html`<button type="button" class="sm" @click=${() => void this.refreshOnce()}>${icons.refresh()} ${t('common.refresh')}</button>`}
                </div>
              `
            : html`
                <div class="conn-list" role="list" aria-label=${t('connections.title')}>
                  ${repeat(
                    list,
                    (c) => c.id,
                    (c) =>
                      renderConnectionRow({
                        conn: c,
                        maxBytes,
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
