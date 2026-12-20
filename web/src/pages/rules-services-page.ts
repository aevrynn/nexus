import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  effectiveRuleAction,
  formatBytes,
  formatErrorMessage,
  formatRuleAction,
  formatRuleType,
  formatTargetLabel,
  matchesRuleFilter,
  nexusApi,
  ruleTargetLabel,
  type RuleItem,
  type SsmapiStatsResponse,
  type SsmapiUserItem,
} from '../api.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';
import { extractDomainFromRule } from '../components/palette-logic.ts';

@customElement('nexus-rules-services-page')
export class NexusRulesServicesPage extends LitElement {
  static styles = [
    sharedStyles,
    css`
      .rule-list {
        display: flex;
        flex-direction: column;
        border: 1px solid var(--hairline);
        border-radius: 12px;
        overflow: hidden;
      }
      .rule-card {
        position: relative;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        padding: 9px 14px;
        background: transparent;
        border-bottom: 1px solid var(--hairline);
        transition: background 120ms ease-out;
      }
      .rule-card:last-child {
        border-bottom: none;
      }

      .rule-card:focus-within { box-shadow: inset 0 0 0 2px var(--primary); }
      button.dns-action { color: var(--primary-text); padding: 4px 6px; }
      button.dns-action::after { content: ""; position: absolute; inset: 0; }
      .rule-badges .badge { max-width: 100%; overflow-wrap: anywhere; }

      .rule-card.rule-hit {
        background: var(--primary-soft);
        box-shadow: inset 2.5px 0 0 var(--primary);
      }
      .rule-main {
        flex: 1;
        min-width: 0;
        display: flex;
        align-items: center;
        gap: 8px;
      }
      .rule-idx {
        min-width: 34px;
        font-size: 11.5px;
        color: var(--text-muted);
        flex-shrink: 0;
      }
      .rule-type-pill {
        background: var(--card);
        color: var(--text-secondary);
        flex-shrink: 0;
      }
      .rule-summary {
        flex: 1;
        min-width: 0;
        word-break: break-word;
        color: var(--text);
        font-weight: 600;
      }
      .rule-card.rule-hit .rule-summary {
        color: var(--primary-text);
      }
      .rule-badges {
        display: inline-flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: flex-end;
        gap: 6px;
        max-width: 48%;
      }
      .service-list {
        display: flex;
        flex-direction: column;
        gap: 8px;
      }
      .user-card {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        padding: 12px 14px;
        border-radius: 12px;
        background: var(--tone);
        border: 1px solid var(--hairline);
      }
      @media (hover: hover) and (pointer: fine) {
        .rule-card.clickable:hover:not(.rule-hit) {
          background: var(--inset);
          border-color: var(--hairline-strong);
        }
      }
      @media (max-width: 720px) {
        .rule-card {
          flex-direction: column;
          align-items: stretch;
          gap: 8px;
        }
        .rule-main { flex-wrap: wrap; }
        .rule-summary { order: 1; flex-basis: 100%; }
        .dns-action { margin-left: auto; }
        .rule-badges {
          max-width: 100%;
          justify-content: flex-start;
        }
      }
    `,
  ];

  @state() private rules: RuleItem[] = [];
  @state() private search = '';
  @state() private actionFilter = 'all';
  @state() private selectedRuleIndex = -1;
  @state() private ssmUsers: SsmapiUserItem[] = [];
  @state() private ssmStats: SsmapiStatsResponse | null = null;
  @state() private ssmAvailable = false;
  @state() private error = '';
  @state() private loading = false;

  private request?: AbortController;
  private unsubs: (() => void)[] = [];

  connectedCallback(): void {
    super.connectedCallback();
    this.unsubs.push(
      appStore.subscribe(() => void this.refresh(), 'refresh'),
      appStore.subscribe(() => this.resetSession(), 'session-reset'),
      appStore.subscribe(() => this.consumeRuleFilter(), 'change'),
      onLocaleChange(() => this.requestUpdate()),
    );
    this.consumeRuleFilter();
    void this.refresh();
  }

  private consumeRuleFilter(): void {
    const f = appStore.consumePendingRuleFilter();
    if (f) {
      this.search = f;
      this.actionFilter = 'all';
    }
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.resetSession();
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  private resetSession(): void {
    this.request?.abort();
    this.rules = [];
    this.ssmAvailable = false;
    this.ssmUsers = [];
    this.ssmStats = null;
    this.loading = false;
    this.error = '';
    this.selectedRuleIndex = -1;
  }

  private async refresh(): Promise<void> {
    this.request?.abort();
    if (appStore.authRequired || !this.isConnected) return;
    const { signal } = this.request = new AbortController();
    this.loading = true;
    void this.refreshMetering(signal);
    try {
      const rulesRes = await nexusApi.rules(signal);
      if (signal.aborted) return;
      this.rules = rulesRes.rules ?? [];
      if (!this.rules.some((r) => effectiveRuleAction(r) === this.actionFilter)) this.actionFilter = 'all';
      appStore.setRulesCache(this.rules);
      this.error = '';
    } catch (err) {
      if (!signal.aborted) this.error = formatErrorMessage(err);
    } finally {
      if (!signal.aborted) this.loading = false;
    }
  }

  private async refreshMetering(signal: AbortSignal): Promise<void> {
    try {
      const [usersRes, statsRes] = await Promise.all([
        nexusApi.ssmapiUsers(signal),
        nexusApi.ssmapiStats(signal),
      ]);
      if (signal.aborted) return;
      this.ssmUsers = usersRes.users ?? [];
      this.ssmStats = statsRes;
      this.ssmAvailable = true;
    } catch {
      if (signal.aborted) return;
      this.ssmUsers = [];
      this.ssmStats = null;
      this.ssmAvailable = false;
    }
  }

  private actionBadge(action: string): string {
    const a = action.toLowerCase();
    if (a === 'route') return 'accent';
    if (a === 'bypass' || a === 'direct') return 'ok';
    if (a === 'reject' || a === 'block') return 'err';
    if (a === 'sniff' || a === 'hijack-dns' || a === 'resolve') return 'accent';
    return 'warn';
  }

  private targetBadge(raw: string): string {
    const tLower = raw.trim().toLowerCase();
    if (tLower === 'direct' || tLower === 'bypass') return 'ok';
    if (tLower === 'reject' || tLower === 'block') return 'err';
    return 'accent';
  }

  private filteredRules(): RuleItem[] {
    return this.rules.filter((r) => {
      if (this.actionFilter !== 'all' && effectiveRuleAction(r) !== this.actionFilter) return false;
      return matchesRuleFilter(r, this.search);
    });
  }

  private handleRuleClick(rule: RuleItem, domain: string): void {
    this.selectedRuleIndex = rule.index;
    appStore.requestDnsQuery(domain);
  }

  render() {
    const list = this.filteredRules();
    const counts = new Map<string, number>();
    for (const rule of this.rules) {
      const action = effectiveRuleAction(rule);
      counts.set(action, (counts.get(action) ?? 0) + 1);
    }
    const actions = [...counts.keys()];
    const hasFilter = this.search.trim().length > 0 || this.actionFilter !== 'all';

    return html`
      <div class="page">
        <div class="page-head">
          <h1>${t('rules.title')}</h1>
          <button type="button" class="sm" ?disabled=${this.loading} @click=${() => void this.refresh()}>
            ${icons.refresh()} ${t('common.refresh')}
          </button>
        </div>

        ${this.error
          ? html`
              <div class="toast err" role="status" aria-live="polite">
                <span>${this.error}</span>
                <button
                  type="button"
                  class="ghost sm"
                  aria-label=${t('common.dismiss')}
                  @click=${() => (this.error = '')}
                >
                  ${icons.close()}
                </button>
              </div>
            `
          : ''}

        <section class="bento-panel col" style="gap:14px" aria-label=${t('rules.tableTitle')}>
          <div class="row between">
            <div class="row">
              <h2>${t('rules.tableTitle')}</h2>
              <span class="badge tabular">${list.length} / ${this.rules.length}</span>
            </div>
            <div class="row">
              <span class="badge accent">${t('rules.dist.route', { count: counts.get('route') ?? 0 })}</span>
              <span class="badge ok">${t('rules.dist.direct', { count: counts.get('direct') ?? 0 })}</span>
              <span class="badge err">${t('rules.dist.reject', { count: counts.get('reject') ?? 0 })}</span>
            </div>
          </div>

          <div class="row">
            <input
              data-search-input
              type="search"
              aria-label=${t('rules.search')}
              autocomplete="off"
              spellcheck="false"
              autocapitalize="none"
              autocorrect="off"
              style="flex:1; min-width:min(220px, 100%)"
              placeholder=${t('rules.search')}
              .value=${this.search}
              @input=${(e: Event) => (this.search = (e.target as HTMLInputElement).value)}
            />
          </div>

          ${actions.length > 0
            ? html`
                <div class="row">
                  <button
                    type="button"
                    class="chip ${this.actionFilter === 'all' ? 'active' : ''}"
                    aria-pressed=${this.actionFilter === 'all' ? 'true' : 'false'}
                    @click=${() => (this.actionFilter = 'all')}
                  >
                    ${t('common.all')}
                  </button>
                  ${actions.map(
                    (a) => html`
                      <button
                        type="button"
                        class="chip ${this.actionFilter === a ? 'active' : ''}"
                        aria-pressed=${this.actionFilter === a ? 'true' : 'false'}
                        @click=${() => (this.actionFilter = a)}
                      >
                        ${formatRuleAction(a)}
                      </button>
                    `,
                  )}
                </div>
              `
            : ''}

          ${list.length === 0
            ? html`
                <div class="empty-state">
                  <span>${t('rules.empty')}</span>
                  ${hasFilter
                    ? html`<button type="button" class="sm" @click=${() => { this.search = ''; this.actionFilter = 'all'; }}>${t('common.clearFilters')}</button>`
                    : html`<button type="button" class="sm" ?disabled=${this.loading} @click=${() => void this.refresh()}>${icons.refresh()} ${t('common.refresh')}</button>`}
                </div>
              `
            : html`
                <div class="rule-list" role="list">
                  ${list.map((r) => {
                    const domain = extractDomainFromRule(r);
                    const action = effectiveRuleAction(r);
                    const targetText = action === 'direct' || action === 'reject' ? '' : formatTargetLabel(ruleTargetLabel(r));
                    const hit = this.selectedRuleIndex === r.index;
                    return html`
                      <div
                        role="listitem"
                        class="rule-card ${domain ? 'clickable' : ''} ${hit ? 'rule-hit' : ''}"
                      >
                        <div class="rule-main">
                          <span class="rule-idx mono tabular">#${r.index}</span>
                          <span class="badge rule-type-pill">${formatRuleType(r.type)}</span>
                          <span class="rule-summary mono">${r.summary || '-'}</span>
                          ${domain ? html`
                            <button type="button" class="ghost sm dns-action"
                              aria-label="${t('dns.query')} · ${domain}" title=${domain}
                              @click=${() => this.handleRuleClick(r, domain)}>DNS ↗</button>` : ''}
                        </div>
                        <div class="rule-badges">
                          <span class="badge ${this.actionBadge(action)}">${formatRuleAction(action)}</span>
                          ${targetText
                            ? html`<span class="badge ${this.targetBadge(r.target)}">${targetText}</span>`
                            : ''}
                        </div>
                      </div>
                    `;
                  })}
                </div>
              `}
        </section>

        ${this.ssmAvailable
          ? html`
              <section class="bento-panel col" style="gap:12px" aria-label=${t('rules.ssmapi')}>
                <div class="row between">
                  <h2>${t('rules.ssmapi')}</h2>
                  <span class="badge ok">
                    ${this.ssmStats?.userCount ?? this.ssmUsers.length} ${t('rules.users')}
                  </span>
                </div>
                <div class="tonal-inset row mono muted" style="gap:10px">
                  <span style="color:var(--upload)">↑ ${formatBytes(this.ssmStats?.uplinkBytes ?? 0)}</span>
                  <span>·</span>
                  <span style="color:var(--down)">↓ ${formatBytes(this.ssmStats?.downlinkBytes ?? 0)}</span>
                  <span>·</span>
                  <span>TCP ${this.ssmStats?.tcpSessions ?? 0} / UDP ${this.ssmStats?.udpSessions ?? 0}</span>
                </div>
                <div class="service-list" role="list">
                  ${this.ssmUsers.slice(0, 12).map(
                    (u) => html`
                      <div class="user-card" role="listitem">
                        <div class="row">
                          <strong class="mono">${u.username}</strong>
                          <span class="badge ${u.enabled ? 'ok' : 'err'}">
                            ${u.enabled ? t('common.on') : t('common.off')}
                          </span>
                        </div>
                        <span class="mono muted">
                          ↑ ${formatBytes(u.uplinkBytes)} / ↓ ${formatBytes(u.downlinkBytes)}
                        </span>
                      </div>
                    `,
                  )}
                </div>
              </section>
            `
          : ''}
      </div>
    `;
  }
}
