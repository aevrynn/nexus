import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  formatErrorMessage,
  formatNodeState,
  getLatencyTier,
  groupLabel,
  nexusApi,
  type OutboundGroup,
  type RouteMode,
} from '../api.ts';
import { hasDegradedComponent, runtimeHealthStyles } from '../components/runtime-health.ts';
import { formatUptimeClock, resolveTransitExit } from '../components/telemetry-math.ts';
import { renderSpeedCards, throughputChartStyles } from '../components/throughput-chart.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';
import {
  overviewPageStyles,
  renderHeroCard,
  renderSessionOverviewCard,
} from './overview-cards.ts';

function isProbeableGroup(group: OutboundGroup | null): boolean {
  return group !== null && group.mode !== 'select' && group.mode !== 'selector';
}

@customElement('nexus-overview-page')
export class NexusOverviewPage extends LitElement {
  static styles = [sharedStyles, runtimeHealthStyles, throughputChartStyles, overviewPageStyles];

  @state() private groups: OutboundGroup[] = [];
  @state() private busy = false;
  @state() private reloading = false;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'warn' | 'err' = 'ok';

  private unsubs: (() => void)[] = [];
  private metaRequest?: AbortController;
  @state() private probing = false;
  private probeRequest?: AbortController;

  connectedCallback(): void {
    super.connectedCallback();
    this.groups = appStore.latestGroups;
    this.unsubs.push(
      appStore.subscribe(() => {
        if (!appStore.connected || appStore.pendingMode || appStore.mode?.mode === 'direct') this.cancelProbe();
        this.groups = appStore.latestGroups;
        this.requestUpdate();
      }, 'change'),
      appStore.subscribe(() => void this.refreshMeta(), 'refresh'),
      appStore.subscribe(() => {
        this.metaRequest?.abort();
        this.cancelProbe();
        this.toast = '';
      }, 'session-reset'),
      onLocaleChange(() => this.requestUpdate()),
    );
    void this.refreshMeta();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.metaRequest?.abort();
    this.cancelProbe();
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  private cancelProbe(): void {
    this.probeRequest?.abort();
    this.probeRequest = undefined;
    this.probing = false;
  }

  private showToast(msg: string, kind: 'ok' | 'warn' | 'err' = 'ok'): void {
    this.toast = msg;
    this.toastKind = kind;
  }

  private async refreshMeta(): Promise<void> {
    this.metaRequest?.abort();
    if (!this.isConnected || appStore.authRequired) return;
    const request = this.metaRequest = new AbortController();
    try {
      const [gRes, rRes] = await Promise.all([
        nexusApi.groups(request.signal),
        nexusApi.rules(request.signal).catch(() => null),
      ]);
      if (request.signal.aborted || appStore.authRequired) return;
      appStore.cacheOverview(gRes, rRes?.rules);
    } catch {
      // handled by store banner if unauthorized
    }
  }

  private async handleRefresh(): Promise<void> {
    this.busy = true;
    try {
      await appStore.refreshNow();
    } finally {
      this.busy = false;
    }
  }

  private async setMode(mode: RouteMode): Promise<void> {
    if (this.busy || !appStore.connected || appStore.authRequired || appStore.pendingMode) return;
    try {
      if (!await appStore.changeMode(mode)) return;
      appStore.recordOnset(t(`overview.mode.${mode}`), 'mode');
      this.showToast(t('overview.modeUpdated', { mode: t(`overview.mode.${mode}`) }), 'ok');
    } catch (err) {
      this.showToast(formatErrorMessage(err), 'err');
    }
  }

  private async doReload(): Promise<void> {
    if (appStore.authRequired) {
      appStore.requestOpenAuth();
      return;
    }
    if (!appStore.connected || this.busy) return;
    this.busy = true;
    this.reloading = true;
    try {
      const outcome = await appStore.triggerReload();
      appStore.recordOnset(t('chart.reloadLabel'), 'reload');
      if (outcome.restart_required) {
        this.showToast(t('overview.reloadRestartRequired'), 'warn');
      } else if (outcome.state === 'succeeded') {
        this.showToast(t('overview.reloadSucceeded'), 'ok');
      } else if (outcome.state === 'failed') {
        this.showToast(t('overview.reloadFailed'), 'err');
      } else {
        this.showToast(t('overview.reloaded'), 'ok');
      }
      await appStore.refreshNow();
    } catch (err) {
      this.showToast(formatErrorMessage(err), 'err');
    } finally {
      this.busy = false;
      this.reloading = false;
    }
  }

  private async probeExit(memberTag: string | undefined, label: string, group: OutboundGroup | null): Promise<void> {
    if (this.busy || this.probing || !appStore.connected || appStore.pendingMode) return;
    this.cancelProbe();
    const { signal } = this.probeRequest = new AbortController();
    this.probing = true;
    try {
      if (memberTag) {
        const res = await nexusApi.probeOutbound(memberTag, {}, signal);
        if (signal.aborted) return;
        const rtt = res.latency_ms != null ? ` (${res.latency_ms} ms)` : '';
        this.showToast(
          t('outbounds.nodeProbed', { node: label, state: formatNodeState(res.state), rtt }),
          res.state === 'up' ? 'ok' : 'err',
        );
        await this.refreshMeta();
      } else if (group && isProbeableGroup(group)) {
        await nexusApi.probeGroup(group.name, signal);
        if (signal.aborted) return;
        this.showToast(t('outbounds.groupProbed', { group: groupLabel(group) }), 'ok');
        await this.refreshMeta();
      }
    } catch (err) {
      if (!signal.aborted) this.showToast(formatErrorMessage(err), 'err');
    } finally {
      if (!signal.aborted) this.probing = false;
    }
  }

  render() {
    const st = appStore.status;
    const connected = appStore.connected;
    const mode = connected ? appStore.mode?.mode : undefined;
    const stream = appStore.displayStreamState;
    const degraded = connected && hasDegradedComponent(appStore.components);
    const statusCls = degraded ? 'warn' : connected ? 'ok' : stream === 'connecting' ? 'warn' : 'err';
    const uptimeMs =
      st?.uptime_ms && st.uptime_ms > 0
        ? st.uptime_ms
        : connected && appStore.connectedSince > 0
          ? Date.now() - appStore.connectedSince
          : 0;
    const uptimeText = connected ? formatUptimeClock(uptimeMs) : '';
    const statusLabel = degraded
      ? t('overview.heroDegraded')
      : connected
        ? t('overview.online')
        : stream === 'offline' ? t('overview.offline') : t(`stream.${stream}`);

    const exit = resolveTransitExit(appStore.mode, this.groups, {
      direct: t('overview.mode.direct'),
      global: t('overview.mode.global'),
      noGroup: t('transit.noGroup'),
      fallbackSub: t('outbounds.title'),
    });
    const heroLabel = connected ? exit.label : t('overview.unknownExit');
    const heroSubtitle =
      mode === 'direct'
        ? t('overview.heroDirect')
        : exit.protocolLabel
          ? exit.protocolLabel
          : this.groups.length > 1 && !exit.isDefaultGroup
            ? exit.subtitle
            : '';
    const probeGroup = this.groups.find((group) => group.name === exit.groupTag) ?? null;

    return html`
      <div class="overview">
        <div class="overview-head">
          <h1 class="overview-title">
            <span class="hero-status ${statusCls}" role="status" aria-live="polite">
              <span class="status-dot" aria-hidden="true"></span>${statusLabel}
            </span>
          </h1>
          <div class="overview-head-actions">
            ${connected || appStore.authRequired ? html`<button type="button" class="sm ${this.reloading ? 'spinning' : ''}" ?disabled=${this.busy}
              @click=${() => void this.doReload()}>
              ${appStore.authRequired ? icons.lock() : icons.refresh()}
              ${appStore.authRequired ? t('overview.authorize') : t('overview.reload')}
            </button>` : ''}
            ${!appStore.authRequired ? html`<button type="button" class="sm" ?disabled=${this.busy}
              @click=${() => void this.handleRefresh()}>
              ${connected ? t('common.refresh') : t('overview.reconnect')}
            </button>` : ''}
          </div>
        </div>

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

        <div class="overview-panels">
          ${renderHeroCard({
            connected,
            heroLabel,
            subtitle: connected ? heroSubtitle : '',
            probing: this.probing,
            mode,
            uptimeText,
            rttMs: connected && mode !== 'direct' ? exit.rttMs : undefined,
            exitTier: exit.breakerOpen ? 'down' : getLatencyTier(exit.rttMs, exit.state),
            canProbeHero:
              connected && mode !== 'direct' && (Boolean(exit.memberTag) || isProbeableGroup(probeGroup)),
            busy: this.busy || !connected || appStore.authRequired || !!appStore.pendingMode,
            onProbe: () => void this.probeExit(exit.memberTag, exit.label, probeGroup),
            onSelectMode: (m) => void this.setMode(m),
            onOpenOutbounds: () => appStore.requestNavigate('/outbounds'),
          })}

          ${renderSpeedCards({
            connected,
            history: appStore.history,
            onsetMarkers: appStore.onsetMarkers,
            downRate: appStore.downRate,
            upRate: appStore.upRate,
          })}

          ${renderSessionOverviewCard({
            activeSessions: connected ? st?.active_sessions : undefined,
            totalUp: connected ? st?.upload_bytes_total : undefined,
            totalDown: connected ? st?.download_bytes_total : undefined,
            rulesCount: connected ? appStore.latestRules.length : undefined,
            groupsCount: connected ? this.groups.length : undefined,
            diagDegraded: degraded || appStore.restartRequired,
            onOpenConnections: () => appStore.requestNavigate('/connections'),
            onOpenRules: () => appStore.requestNavigate('/routing'),
            onOpenOutbounds: () => appStore.requestNavigate('/outbounds'),
            onOpenDiagnostics: () => appStore.requestNavigate('/diagnostics'),
          })}
        </div>
      </div>
    `;
  }
}
