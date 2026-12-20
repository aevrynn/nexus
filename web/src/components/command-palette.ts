import { LitElement, html, css, nothing } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import {
  formatErrorMessage,
  formatNodeState,
  formatRuleAction,
  formatTargetLabel,
  getLatencyTier,
  groupLabel,
  memberLabel,
  modeOutboundLabel,
  nexusApi,
  type DnsQueryResponse,
  type OutboundGroup,
  type RouteMode,
  type RuleItem,
  type ThemePreference,
} from '../api.ts';
import { captureDeepActiveElement, restoreFocusSafe, trapShadowFocus } from '../focus-utils.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';
import {
  buildPaletteCommands,
  filterPaletteItems,
  formatNodeDelay,
  findProbeableGroup,
  hasFakeIpAnswer,
  normalizeHostQuery,
  previewRuleMatch,
  resolveDiagOutbound,
  type PaletteItem,
} from './palette-logic.ts';

@customElement('nexus-command-palette')
export class NexusCommandPalette extends LitElement {
  static styles = [
    sharedStyles,
    css`
      .backdrop { position: fixed; inset: 0; background: var(--scrim); display: flex; align-items: flex-start; justify-content: center; padding: min(11dvh, 78px) 14px 16px; z-index: 120; overscroll-behavior: contain; transition: opacity 150ms ease-out; }
      .panel { width: min(588px, 100%); max-height: 78dvh; background: var(--overlay); border: 1px solid var(--hairline); border-radius: 16px; display: flex; flex-direction: column; overflow: hidden; transition: opacity 170ms cubic-bezier(0.23, 1, 0.32, 1), transform 170ms cubic-bezier(0.23, 1, 0.32, 1); }
      @starting-style { .backdrop { opacity: 0; } .panel { opacity: 0; transform: scale(0.97); } }
      .input-row { display: flex; align-items: center; gap: 10px; padding: 13px 16px; border-bottom: 1px solid var(--hairline); color: var(--text-muted); transition: border-color 140ms ease-out; }
      .input-row:focus-within { border-bottom-color: var(--primary-border); box-shadow: inset 0 -2px 0 var(--primary); }
      .input-row input { flex: 1; min-width: 0; border: none; background: transparent; border-radius: 0; padding: 4px 2px; font-size: 14px; color: var(--text); }
      .input-row input:focus-visible { outline: none; }
      .diag-card { margin: 12px 14px 4px; padding: 12px 14px; border-radius: 12px; background: var(--tone); border: 1px solid var(--hairline); display: flex; flex-direction: column; gap: 7px; }
      .diag-line { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 12.5px; }
      .list { overflow-y: auto; overscroll-behavior: contain; padding: 10px 12px 12px; display: flex; flex-direction: column; gap: 4px; }
      .item { width: 100%; border: 1px solid transparent; background: transparent; color: var(--text); border-radius: 10px; padding: 9px 12px; display: flex; align-items: center; justify-content: space-between; gap: 10px; text-align: left; font-size: 13px; font-weight: 600; transition: background 120ms ease-out, border-color 120ms ease-out; }
      .item:active:not(:disabled) { transform: none; }
      .item.active { background: var(--primary-soft); border-color: var(--primary-border); color: var(--primary-text); }
      .item-main { display: inline-flex; align-items: center; gap: 8px; min-width: 0; flex: 1; }
      .group-pill { background: var(--tone); color: var(--text-secondary); flex-shrink: 0; }
      .diag-card .group-pill, .item.active .group-pill { background: var(--card); }
      .item.active .group-pill { color: var(--primary-text); }
      .active-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--success); flex-shrink: 0; }
      @media (hover: hover) and (pointer: fine) { .item:hover:not(.active) { background: var(--tone); } }
      @media (pointer: coarse) { .input-row input { font-size: 16px; min-height: 44px; } .item { min-height: 44px; } }
    `,
  ];

  @property({ type: Boolean }) open = false;
  @property({ type: String }) initialQuery = '';

  @state() private query = '';
  @state() private activeIndex = 0;
  @state() private groups: OutboundGroup[] = [];
  @state() private rules: RuleItem[] = [];
  @state() private dnsLoading = false;
  @state() private dnsResult: DnsQueryResponse | null = null;
  @state() private dnsError = '';
  @state() private flushingFakeIp = false;
  @state() private statusMsg = '';
  @state() private statusKind: 'ok' | 'err' = 'err';

  private prevFocus: HTMLElement | null = null;
  private dnsTimer: ReturnType<typeof setTimeout> | null = null;
  private dataRequest?: AbortController;
  private unsubSession?: () => void;
  private dnsAbort: AbortController | null = null;
  private dnsSeq = 0;
  private unsubLocale: (() => void) | null = null;

  connectedCallback(): void {
    super.connectedCallback();
    this.unsubSession = appStore.subscribe(() => {
      this.dataRequest?.abort();
      this.groups = [];
      this.rules = [];
      if (this.open) this.close();
    }, 'session-reset');
    this.unsubLocale = onLocaleChange(() => this.requestUpdate());
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.dataRequest?.abort();
    this.unsubSession?.();
    this.cancelDns();
    this.unsubLocale?.();
    this.unsubLocale = null;
  }

  protected updated(changed: Map<string, unknown>): void {
    if (!changed.has('open')) return;
    if (this.open) {
      this.prevFocus = captureDeepActiveElement();
      this.query = this.initialQuery;
      this.activeIndex = 0;
      this.statusMsg = '';
      this.statusKind = 'err';
      this.groups = appStore.latestGroups;
      this.rules = appStore.latestRules;
      void this.ensureData();
      this.scheduleDnsCheck();
      void this.updateComplete.then(() => {
        const inp = this.shadowRoot?.querySelector<HTMLInputElement>('#nx-pal-input');
        inp?.focus();
        inp?.select();
      });
    } else {
      this.cancelDns();
      this.dataRequest?.abort();
      restoreFocusSafe(this.prevFocus);
      this.prevFocus = null;
    }
  }

  private async ensureData(): Promise<void> {
    this.dataRequest?.abort();
    if (appStore.authRequired) return;
    const { signal } = this.dataRequest = new AbortController();
    const [groups, rules] = await Promise.all([
      this.groups.length ? null : nexusApi.groups(signal).catch(() => null),
      this.rules.length ? null : nexusApi.rules(signal).catch(() => null),
    ]);
    if (signal.aborted) return;
    if (groups?.groups && !appStore.latestGroups.length) appStore.cacheOverview(groups);
    if (rules?.rules && !appStore.latestRules.length) appStore.setRulesCache(rules.rules);
    this.groups = appStore.latestGroups;
    this.rules = appStore.latestRules;
  }

  private cancelDns(): void {
    if (this.dnsTimer !== null) {
      clearTimeout(this.dnsTimer);
      this.dnsTimer = null;
    }
    this.dnsAbort?.abort();
    this.dnsAbort = null;
    this.dnsLoading = false;
  }

  private scheduleDnsCheck(delayMs = 200): void {
    this.cancelDns();
    const host = normalizeHostQuery(this.query);
    if (!host) {
      this.dnsResult = null;
      this.dnsError = '';
      return;
    }
    const seq = ++this.dnsSeq;
    this.dnsLoading = true;
    this.dnsError = '';
    this.dnsTimer = setTimeout(() => {
      this.dnsTimer = null;
      const ctrl = new AbortController();
      this.dnsAbort = ctrl;
      void nexusApi
        .dnsQuery({ name: host, type: 'A' }, ctrl.signal)
        .then((res) => {
          if (seq !== this.dnsSeq || !this.open) return;
          this.dnsResult = res;
          this.dnsLoading = false;
        })
        .catch((err) => {
          if (seq !== this.dnsSeq || !this.open) return;
          if (err instanceof DOMException && err.name === 'AbortError') return;
          this.dnsResult = null;
          this.dnsError = t('palette.dnsFailed');
          this.dnsLoading = false;
        });
    }, delayMs);
  }

  private async flushFakeIpInline(): Promise<void> {
    if (this.flushingFakeIp) return;
    this.flushingFakeIp = true;
    try {
      const res = await nexusApi.flushFakeIp();
      this.statusMsg = t('overview.flushedFakeip', { count: res.flushed });
      this.statusKind = 'ok';
      this.scheduleDnsCheck(0);
    } catch (err) {
      this.statusMsg = formatErrorMessage(err);
      this.statusKind = 'err';
    } finally {
      this.flushingFakeIp = false;
    }
  }

  private close(): void {
    this.dispatchEvent(new CustomEvent('close', { bubbles: true, composed: true }));
  }

  private async executeItem(item: PaletteItem): Promise<void> {
    if (item.kind === 'node') {
      try {
        await nexusApi.selectGroup(item.group, item.member.name);
        const label = memberLabel(item.member);
        appStore.recordOnset(label, 'node');
        this.groups = this.groups.map((g) =>
          g.name === item.group
            ? { ...g, selected: item.member.name, selected_display_name: item.member.display_name }
            : g,
        );
        appStore.setGroupsCache(this.groups);
        appStore.notifyToast(label, 'ok');
        void appStore.refreshNow();
        this.close();
      } catch (err) {
        this.statusMsg = formatErrorMessage(err);
        this.statusKind = 'err';
      }
      return;
    }
    const id = item.command.id;
    try {
      if (id.startsWith('mode:')) {
        const m = id.slice(5) as RouteMode;
        if (!appStore.connected) {
          this.statusMsg = t('err.offline');
          this.statusKind = 'err';
          return;
        }
        if (!await appStore.changeMode(m)) { this.close(); return; }
        appStore.recordOnset(t(`overview.mode.${m}`), 'mode');
        appStore.notifyToast(t('overview.modeUpdated', { mode: t(`overview.mode.${m}`) }), 'ok');
      } else if (id === 'action:probe') {
        const target = findProbeableGroup(this.groups);
        if (target) {
          await nexusApi.probeGroup(target.name);
          appStore.notifyToast(t('outbounds.groupProbed', { group: groupLabel(target) }), 'ok');
        } else {
          const g0 = this.groups[0];
          const mem = g0?.members.find((m) => m.name === g0.selected);
          if (!mem) { this.statusMsg = t('palette.noProbeGroup'); this.statusKind = 'err'; return; }
          const res = await nexusApi.probeOutbound(mem.name);
          const rtt = res.latency_ms !== undefined && res.latency_ms !== null ? ` (${res.latency_ms} ms)` : '';
          appStore.notifyToast(
            t('outbounds.nodeProbed', { node: memberLabel(mem), state: formatNodeState(res.state), rtt }),
            res.state === 'up' ? 'ok' : 'err',
          );
        }
      } else if (id === 'action:flush-fakeip') {
        const res = await nexusApi.flushFakeIp();
        appStore.notifyToast(t('overview.flushedFakeip', { count: res.flushed }), 'ok');
      } else if (id === 'action:flush-dns') {
        await nexusApi.clearCache('dns');
        appStore.notifyToast(t('overview.clearedDns'), 'ok');
      } else if (id === 'action:reload') {
        const o = await appStore.triggerReload();
        appStore.recordOnset(t('chart.reloadLabel'), 'reload');
        const msg = o.restart_required ? t('overview.reloadRestartRequired')
          : o.state === 'succeeded' ? t('overview.reloadSucceeded')
          : o.state === 'failed' ? t('overview.reloadFailed') : t('overview.reloaded');
        appStore.notifyToast(msg, o.restart_required ? 'warn' : o.state === 'failed' ? 'err' : 'ok');
        void appStore.refreshNow();
      } else if (id.startsWith('theme:')) {
        appStore.setTheme(id.slice(6) as ThemePreference);
      } else if (id.startsWith('nav:')) {
        appStore.requestNavigate(id.slice(4));
      }
      this.close();
    } catch (err) {
      this.statusMsg = formatErrorMessage(err);
      this.statusKind = 'err';
    }
  }

  private scrollActiveIntoView(): void {
    void this.updateComplete.then(() => {
      this.shadowRoot?.querySelector('.item.active')?.scrollIntoView({ block: 'nearest' });
    });
  }

  private handleKeydown(ev: KeyboardEvent, items: PaletteItem[], host: string): void {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      this.close();
      return;
    }
    if (ev.key === 'Tab') {
      trapShadowFocus(
        this.shadowRoot,
        ev,
        'input:not(:disabled), button:not(:disabled):not([role="option"])',
      );
      return;
    }
    const onInput = this.shadowRoot?.activeElement?.id === 'nx-pal-input';
    if (!onInput) return;

    if (ev.key === 'ArrowDown' && items.length > 0) {
      ev.preventDefault();
      this.activeIndex = (this.activeIndex + 1) % items.length;
      this.scrollActiveIntoView();
    } else if (ev.key === 'ArrowUp' && items.length > 0) {
      ev.preventDefault();
      this.activeIndex = (this.activeIndex - 1 + items.length) % items.length;
      this.scrollActiveIntoView();
    } else if (ev.key === 'Enter') {
      ev.preventDefault();
      const sel = items[this.activeIndex];
      if (sel) void this.executeItem(sel);
      else if (host) {
        appStore.requestDnsQuery(host);
        this.close();
      }
    }
  }

  render() {
    if (!this.open) return html``;
    const items = filterPaletteItems(this.query, this.groups, buildPaletteCommands(t));
    if (this.activeIndex >= items.length) this.activeIndex = Math.max(0, items.length - 1);
    const activeId = items[this.activeIndex]?.id ?? '';
    const host = normalizeHostQuery(this.query);
    const globalLabel = modeOutboundLabel(appStore.mode, this.groups);
    const preview = host
      ? previewRuleMatch(host, this.rules, appStore.mode?.mode ?? 'rule', appStore.mode?.outbound ?? '', globalLabel)
      : null;
    const resolvedExit = preview ? resolveDiagOutbound(preview, this.groups) : null;
    const firstAns = this.dnsResult?.answers?.[0];
    const isFakeIp = hasFakeIpAnswer(this.dnsResult);

    return html`
      <div class="backdrop" @click=${(e: Event) => e.target === e.currentTarget && this.close()}>
        <div
          class="panel"
          role="dialog"
          aria-modal="true"
          aria-label=${t('palette.trigger')}
          @keydown=${(e: KeyboardEvent) => this.handleKeydown(e, items, host)}
        >
          <div class="input-row">
            ${icons.search()}
            <input
              id="nx-pal-input"
              type="text"
              role="combobox"
              aria-expanded="true"
              aria-autocomplete="list"
              aria-controls="nx-pal-list"
              aria-activedescendant=${activeId || nothing}
              aria-label=${t('palette.inputLabel')}
              autocomplete="off"
              spellcheck="false"
              autocapitalize="none"
              autocorrect="off"
              placeholder=${t('palette.placeholder')}
              .value=${this.query}
              @input=${(e: Event) => {
                this.query = (e.target as HTMLInputElement).value;
                this.activeIndex = 0;
                this.scheduleDnsCheck();
              }}
            />
            <button type="button" class="ghost sm" aria-label=${t('common.close')} @click=${() => this.close()}>
              ${icons.close()}
            </button>
          </div>

          ${host && preview
            ? html`
                <div class="diag-card" aria-live="polite">
                  <div class="row between">
                    <span class="muted" style="font-size:11.5px;font-weight:600">
                      ${t('palette.section.diag')}
                    </span>
                    <div class="row" style="gap:6px">
                      ${isFakeIp
                        ? html`
                            <button
                              type="button"
                              class="sm"
                              ?disabled=${this.flushingFakeIp}
                              @click=${() => void this.flushFakeIpInline()}
                            >
                              ${t('dns.flushFakeip')}
                            </button>
                          `
                        : ''}
                      <button type="button" class="sm" @click=${() => { appStore.requestDnsQuery(host); this.close(); }}>
                        ${t('palette.openDns')}
                      </button>
                    </div>
                  </div>
                  <div class="diag-line">
                    <strong class="mono">${host}</strong>
                    <span class="muted" aria-hidden="true">→</span>
                    <span class="badge accent">
                      ${formatRuleAction(preview.action)} · ${formatTargetLabel(preview.target)}
                    </span>
                    ${resolvedExit
                      ? html`
                          <span class="muted" aria-hidden="true">→</span>
                          <span class="badge group-pill">${formatTargetLabel(resolvedExit.groupLabel)}</span>
                          <span class="mono">${resolvedExit.nodeLabel}</span>
                          ${resolvedExit.rttMs !== undefined
                            ? html`<span class="badge lat-${resolvedExit.tier ?? getLatencyTier(resolvedExit.rttMs)} mono tabular">${resolvedExit.rttMs} ms</span>`
                            : ''}
                        `
                      : ''}
                    <span class="muted" aria-hidden="true">→</span>
                    ${this.dnsLoading
                      ? html`<span class="muted">${t('palette.dnsPending')}</span>`
                      : this.dnsResult
                        ? html`
                            <span class="badge ${this.dnsResult.rcode === 0 ? 'ok' : 'warn'}">${this.dnsResult.rcode_name}</span>
                            ${isFakeIp ? html`<span class="badge warn">${t('palette.fakeip')}</span>` : ''}
                            <span class="mono">${firstAns ? firstAns.data : t('dns.noAnswers')}</span>
                            <span class="badge lat-${getLatencyTier(this.dnsResult.elapsed_ms, 'up')} mono tabular">${this.dnsResult.elapsed_ms} ms</span>
                            <span class="muted mono tabular">TTL ${this.dnsResult.ttl}s</span>
                          `
                        : html`<span class="muted">${this.dnsError}</span>`}
                  </div>
                  ${preview.opaqueHint ? html`<div class="muted" style="font-size:11px">${t('palette.ruleOpaque')}</div>` : ''}
                </div>
              `
            : ''}

          ${this.statusMsg
            ? html`<div class="toast ${this.statusKind}" role="alert" aria-live="polite" style="margin:6px 10px 0">${this.statusMsg}</div>`
            : ''}

          <div id="nx-pal-list" class="list" role="listbox" aria-label=${t('palette.resultsLabel')}>
            ${items.length === 0
              ? html`<div class="empty-state" style="padding:18px 12px">${t('palette.empty')}</div>`
              : items.map((item, idx) => {
                  const isAct = idx === this.activeIndex;
                  if (item.kind === 'command') {
                    return html`
                      <button
                        type="button"
                        id=${item.id}
                        role="option"
                        tabindex="-1"
                        aria-selected=${isAct ? 'true' : 'false'}
                        class="item ${isAct ? 'active' : ''}"
                        @mouseenter=${() => (this.activeIndex = idx)}
                        @click=${() => void this.executeItem(item)}
                      >
                        <span class="item-main truncate" title=${item.command.label}>${item.command.label}</span>
                      </button>
                    `;
                  }
                  const label = memberLabel(item.member);
                  const gLabel = formatTargetLabel(item.groupLabel);
                  const tier = item.member.breaker_open ? 'down' : getLatencyTier(item.member.latency_ms, item.member.state);
                  return html`
                    <button
                      type="button"
                      id=${item.id}
                      role="option"
                      tabindex="-1"
                      aria-selected=${isAct ? 'true' : 'false'}
                      class="item ${isAct ? 'active' : ''}"
                      @mouseenter=${() => (this.activeIndex = idx)}
                      @click=${() => void this.executeItem(item)}
                    >
                      <span class="item-main">
                        ${this.groups.length > 1 && gLabel
                          ? html`<span class="badge group-pill" title=${gLabel}>${gLabel}</span>`
                          : ''}
                        <span class="truncate" title=${label}>${label}</span>
                        ${item.active
                          ? html`<span
                              class="active-dot"
                              aria-label=${t('outbounds.selected')}
                              title=${t('outbounds.selected')}
                            ></span>`
                          : ''}
                      </span>
                      <span class="badge lat-${tier} mono tabular">${formatNodeDelay(item.member)}</span>
                    </button>
                  `;
                })}
          </div>
        </div>
      </div>
    `;
  }
}
