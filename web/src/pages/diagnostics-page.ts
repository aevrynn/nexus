import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  copyTextSafe,
  formatControlEvent,
  formatErrorMessage,
  nexusApi,
  type ControlEventItem,
  type ProtocolCapability,
  type DiagnosticsResponse,
  type HealthResponse,
} from '../api.ts';
import {
  renderComponentHealthStrip,
  runtimeHealthStyles,
} from '../components/runtime-health.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';

@customElement('nexus-diagnostics-page')
export class NexusDiagnosticsPage extends LitElement {
  static styles = [
    sharedStyles,
    runtimeHealthStyles,
    css`
      .diag-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(min(125px, 100%), 1fr));
        gap: 10px;
      }
      .diag-tile:first-child { grid-column: span 2; }
      @media (max-width: 480px) {
        .diag-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        .diag-val { overflow-wrap: anywhere; }
        .page-head .row:last-child { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); width: 100%; }
      }
      .diag-tile {
        display: flex;
        flex-direction: column;
        gap: 4px;
        padding: 12px 14px;
        border-radius: 12px;
        background: var(--tone);
        border: 1px solid var(--hairline);
        min-width: 0;
      }
      .diag-label {
        font-size: 11.5px;
        font-weight: 600;
        color: var(--text-muted);
      }
      .diag-val {
        font-size: 16px;
        font-weight: 800;
        color: var(--text);
        font-variant-numeric: tabular-nums;
      }
      .diag-list {
        display: flex;
        flex-direction: column;
        gap: 6px;
        max-height: 360px;
        overflow-y: auto;
        overscroll-behavior: contain;
      }
      .diag-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        padding: 9px 12px;
        border-radius: 10px;
        background: var(--tone);
        border: 1px solid var(--hairline);
      }
      .protocols summary { cursor: pointer; font-weight: 600; }
      .protocols summary:focus-visible { outline: 2px solid currentColor; outline-offset: 3px; }
      .protocols .diag-list { margin-top: 10px; gap: 0; }
      .protocol {
        display: grid;
        grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto;
        align-items: center;
        gap: 8px;
        padding: 9px 0;
        border-bottom: 1px solid var(--hairline);
        overflow-wrap: anywhere;
      }
      .protocol small { color: var(--text-secondary); }
      .protocol [data-state="failed"] { color: var(--error); }
      .protocol [data-state="missing"] { color: var(--warn); }
      .protocol [data-state="loaded"] { color: var(--success); }
      @media (max-width: 480px) {
        .protocol { grid-template-columns: minmax(0, 1fr) auto; row-gap: 2px; }
        .protocol small { grid-row: 2; }
        .protocol [data-state] { grid-column: 2; grid-row: 1 / 3; }
      }
      .metrics-pre {
        margin: 0;
        padding: 14px 16px;
        border-radius: 12px;
        background: var(--tone);
        border: 1px solid var(--hairline);
        max-height: 300px;
        overflow: auto;
        overscroll-behavior: contain;
        white-space: pre-wrap;
        word-break: break-all;
        font-size: 11.5px;
        line-height: 1.5;
      }
    `,
  ];

  @state() private diag: DiagnosticsResponse | null = null;
  @state() private health: HealthResponse | null = null;
  @state() private protocols: ProtocolCapability[] = [];
  @state() private events: ControlEventItem[] = [];
  @state() private metricsText = '';
  @state() private metricsEnabled = false;
  @state() private showRawMetrics = false;
  @state() private copied = false;
  @state() private busy = false;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'err' = 'ok';

  private request?: AbortController;
  private copyTimer?: ReturnType<typeof setTimeout>;
  private unsubs: (() => void)[] = [];

  connectedCallback(): void {
    super.connectedCallback();
    this.unsubs.push(
      appStore.subscribe(() => void this.refresh(), 'refresh'),
      appStore.subscribe(() => this.resetSession(), 'session-reset'),
      onLocaleChange(() => this.requestUpdate()),
    );
    void this.refresh();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.resetSession();
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  private resetSession(): void {
    this.request?.abort();
    clearTimeout(this.copyTimer);
    this.copied = this.showRawMetrics = this.metricsEnabled = this.busy = false;
    this.toast = this.metricsText = '';
    this.events = [];
    this.protocols = [];
    this.diag = this.health = null;
  }

  private async refresh(notifyNetwork = false): Promise<void> {
    if (!this.isConnected || appStore.authRequired) return;
    this.request?.abort();
    const { signal } = this.request = new AbortController();
    this.busy = true;
    this.toast = '';
    try {
      if (notifyNetwork) await nexusApi.networkChange(signal);
      if (signal.aborted) return;
      const [diag, health, events, metrics, caps] = await Promise.all([
        nexusApi.diagnostics(signal),
        nexusApi.health(undefined, signal),
        this.recentEvents(signal),
        nexusApi.metricsText(signal).catch(() => null),
        nexusApi.capabilities(signal).catch(() => null),
      ]);
      if (signal.aborted) return;
      this.diag = diag;
      this.protocols = caps && caps.instance === diag.instance && caps.control_generation === diag.control_generation
        ? caps.protocols : [];
      this.health = health;
      appStore.ingestHealth(health);
      this.events = events;
      this.metricsText = metrics ?? '';
      this.metricsEnabled = metrics !== null;
      if (notifyNetwork) {
        this.toast = t('diag.networkNotified');
        this.toastKind = 'ok';
      }
    } catch (err) {
      if (signal.aborted) return;
      this.resetSession();
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    } finally {
      if (!signal.aborted) this.busy = false;
    }
  }

  private async recentEvents(signal: AbortSignal): Promise<ControlEventItem[]> {
    const first = await nexusApi.events(0, signal).catch(() => null);
    if (!first || signal.aborted) return [];
    const batch = first.latest > first.next
      ? await nexusApi.events(Math.max(0, first.latest - 30), signal).catch(() => first)
      : first;
    return batch.events.slice(-30).reverse();
  }

  private async copyJsonReport(): Promise<void> {
    const signal = this.request?.signal;
    if (!signal || signal.aborted || !this.diag || this.busy) return;
    const report = {
      captured_at: new Date().toISOString(),
      theme: appStore.resolvedTheme,
      stream_state: appStore.streamState,
      health: this.health,
      status: appStore.status,
      mode: appStore.mode,
      diagnostics: this.diag,
      recent_events: this.events,
      metrics_sample: this.metricsEnabled ? this.parsedMetricLines() : [],
    };
    const success = await copyTextSafe(JSON.stringify(report, null, 2));
    if (signal.aborted) return;
    clearTimeout(this.copyTimer);
    if (success) {
      this.copied = true;
      this.copyTimer = setTimeout(() => (this.copied = false), 1600);
    } else {
      this.toast = t('common.copyFailed');
      this.toastKind = 'err';
    }
  }

  private parsedMetricLines(): Array<{ name: string; value: string }> {
    return this.metricsText
      .split('\n')
      .filter((l) => l && !l.startsWith('#'))
      .slice(0, 24)
      .map((line) => {
        const sp = line.lastIndexOf(' ');
        return sp > 0
          ? { name: line.slice(0, sp), value: line.slice(sp + 1) }
          : { name: line, value: '' };
      });
  }

  render() {
    const metricLines = this.metricsEnabled ? this.parsedMetricLines() : [];
    const components = this.health?.components ?? appStore.components;
    const healthOk = this.health?.status === 'ok';

    return html`
      <div class="page">
        <div class="page-head">
          <div class="row">
            <h1>${t('diag.title')}</h1>
            ${this.health
              ? html`<span class="badge ${healthOk ? 'ok' : 'err'}">
                  <span class="dot" aria-hidden="true"></span>
                  ${healthOk ? t('overview.heroRunning') : t('overview.heroDegraded')}
                </span>`
              : ''}
          </div>
          <div class="row">
            <button type="button" class="sm" @click=${() => appStore.requestOpenAuth()}>
              ${icons.lock()} ${t('auth.openConfig')}
            </button>
            <button type="button" class="sm" ?disabled=${this.busy} @click=${() => void this.refresh(true)}>
              ${icons.bolt()} ${t('diag.networkChange')}
            </button>
            <button type="button" class="sm" ?disabled=${this.busy || !this.diag} @click=${() => void this.copyJsonReport()}>
              ${icons.copy()} ${this.copied ? t('common.copied') : t('diag.copySnapshot')}
            </button>
            <button type="button" class="primary sm" ?disabled=${this.busy} @click=${() => void this.refresh()}>
              ${icons.refresh()} ${t('common.refresh')}
            </button>
          </div>
        </div>

        ${renderComponentHealthStrip(components)}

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

        ${this.diag
          ? html`
              <section class="bento-panel col" style="gap:12px" aria-label=${t('diag.summaryTitle')}>
                <h2>${t('diag.summaryTitle')}</h2>
                <div class="diag-grid" aria-busy=${this.busy}>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.instance')}</span>
                    <span class="diag-val mono truncate" title=${this.diag.instance}>${this.diag.instance}</span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.listeners')}</span>
                    <span class="diag-val mono">${this.diag.listeners}</span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.activeConns')}</span>
                    <span class="diag-val mono">${this.diag.active_connections}</span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.authorized')}</span>
                    <span class="diag-val mono" style="color:var(--success)">${this.diag.authorized_requests}</span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.unauthorized')}</span>
                    <span
                      class="diag-val mono"
                      style="color:${this.diag.unauthorized_requests > 0 ? 'var(--error)' : 'var(--text)'}"
                    >
                      ${this.diag.unauthorized_requests}
                    </span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.timeouts')}</span>
                    <span
                      class="diag-val mono"
                      style="color:${this.diag.expired_requests > 0 ? 'var(--warn)' : 'var(--text)'}"
                    >
                      ${this.diag.expired_requests}
                    </span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.replyFailed')}</span>
                    <span
                      class="diag-val mono"
                      style="color:${this.diag.reply_failed > 0 ? 'var(--error)' : 'var(--text)'}"
                    >
                      ${this.diag.reply_failed}
                    </span>
                  </div>
                </div>
                ${this.protocols.length ? html`
                  <details class="protocols">
                    <summary>${t('diag.protocols')}</summary>
                    <div class="diag-list" role="list">
                      ${this.protocols.map(p => html`
                        <div class="protocol" role="listitem">
                          <span class="mono">${p.type}</span>
                          <small>${p.roles.map(role => t(`diag.role.${role}`)).join(' · ')}</small>
                          <span data-state=${p.state}>${t(`diag.state.${p.state}`)}</span>
                        </div>
                      `)}
                    </div>
                  </details>
                ` : ''}
              </section>
            `
          : ''}

        <div class="bento-2">
          <section class="bento-panel col" style="gap:12px" aria-label=${t('diag.events')}>
            <div class="row between">
              <h2>${t('diag.events')}</h2>
              <span class="badge tabular">${this.events.length}</span>
            </div>
            ${this.events.length === 0
              ? html`
                  <div class="empty-state">
                    <span>${t('diag.noEvents')}</span>
                    <button type="button" class="sm" ?disabled=${this.busy} @click=${() => void this.refresh()}>
                      ${icons.refresh()} ${t('common.refresh')}
                    </button>
                  </div>
                `
              : html`
                  <div class="diag-list" role="list">
                    ${this.events.map(
                      (ev) => html`
                        <div class="diag-row" role="listitem">
                          <span class="mono muted tabular">#${ev.id}</span>
                          <span class="badge accent">${formatControlEvent(ev.event)}</span>
                        </div>
                      `,
                    )}
                  </div>
                `}
          </section>

          <section class="bento-panel col" style="gap:12px" aria-label=${t('diag.metrics')}>
            <div class="row between">
              <h2>${t('diag.metrics')}</h2>
              ${this.metricsEnabled
                ? html`
                    <button type="button" class="sm" aria-pressed=${this.showRawMetrics} @click=${() => (this.showRawMetrics = !this.showRawMetrics)}>
                      ${this.showRawMetrics ? t('diag.summary') : t('diag.raw')}
                    </button>
                  `
                : ''}
            </div>
            ${!this.metricsEnabled
              ? html`<div class="empty-state">${t('diag.metricsOff')}</div>`
              : this.showRawMetrics
                ? html`<pre class="metrics-pre mono">${this.metricsText}</pre>`
                : html`
                    <div class="diag-list" role="list">
                      ${metricLines.map(
                        (m) => html`
                          <div class="diag-row" role="listitem">
                            <span class="mono muted" style="word-break:break-all">${m.name}</span>
                            <span class="mono tabular" style="font-weight:700;flex-shrink:0">${m.value}</span>
                          </div>
                        `,
                      )}
                    </div>
                  `}
          </section>
        </div>
      </div>
    `;
  }
}
