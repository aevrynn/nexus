import { probeMembers } from './probe-task.ts';
import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { repeat } from 'lit/directives/repeat.js';
import {
  collectDetectedEndpoints,
  countMembersByCategory,
  displayNameOrTag,
  endpointLabel,
  formatErrorMessage,
  formatGroupMode,
  formatNodeState,
  groupLabel,
  groupSelectedLabel,
  memberLabel,
  nexusApi,
  type EndpointStatusItem,
  type OutboundCategoryFilter,
  type OutboundGroup,
  type OutboundMember,
  type OutboundProbeResult,
} from '../api.ts';
import {
  latencySpectrumStyles,
  renderLatencySpectrum,
} from '../components/latency-spectrum.ts';
import { computeGroupSpectrum } from '../components/telemetry-math.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';
import {
  nodeCardStyles,
  renderCategoryChips,
  renderEndpointsPane,
  renderOutboundNodeCard,
} from './outbound-node-card.ts';

import { filterEndpoints, sortedMembers, type SortOrder } from './outbound-filters.ts';

const ENDPOINTS_VIEW = '__endpoints__';

@customElement('nexus-outbounds-page')
export class NexusOutboundsPage extends LitElement {
  static styles = [
    sharedStyles,
    latencySpectrumStyles,
    nodeCardStyles,
    css`
      .group-tabs-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
      button.group-pill {
        border: 1px solid var(--hairline); background: var(--card); color: var(--text-secondary);
        padding: 7px 14px; border-radius: 10px; font-size: 13px; font-weight: 600;
      }
      button.group-pill.active {
        background: var(--primary-soft); border-color: var(--primary-border);
        color: var(--primary-text); font-weight: 700;
      }
      .pill-count { font-size: 11.5px; opacity: 0.78; }
      .exit-label { max-width: 100%; overflow-wrap: anywhere; }
      .node-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-top: 16px; }
      @media (max-width: 1024px) { .node-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
      @media (max-width: 640px) { .node-grid { grid-template-columns: 1fr; } }
      @media (hover: hover) and (pointer: fine) {
        button.group-pill:hover:not(:disabled):not(.active) { background: var(--tone); color: var(--text); }
        button.group-pill.active:hover:not(:disabled) { background: var(--primary-soft); }
      }
    `,
  ];

  @state() private groups: OutboundGroup[] = [];
  @state() private explicitEndpoints: EndpointStatusItem[] = [];
  @state() private activeGroup = '';
  @state() private search = '';
  @state() private categoryFilter: OutboundCategoryFilter = 'all';
  @state() private sortOrder: SortOrder = 'default';
  @state() private busy = false;
  @state() private probingNodes = new Set<string>();
  @state() private liveProbes = new Map<string, OutboundProbeResult>();
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'err' = 'ok';

  private unsubs: (() => void)[] = [];
  private probe?: AbortController;
  @state() private progress = '';
  private actions = new AbortController();
  private refreshRequest?: AbortController;

  connectedCallback(): void {
    super.connectedCallback();
    window.addEventListener('offline', this.networkChanged);
    window.addEventListener('online', this.networkChanged);
    this.unsubs.push(
      appStore.subscribe(() => void this.refresh(), 'refresh'),
      appStore.subscribe(() => this.resetSession(), 'session-reset'),
      onLocaleChange(() => this.requestUpdate()),
    );
    void this.refresh();
  }

  private resetSession(): void {
    this.refreshRequest?.abort();
    this.cancelProbe();
    this.actions.abort();
    this.actions = new AbortController();
    this.groups = [];
    this.explicitEndpoints = [];
    this.liveProbes = new Map();
    this.probingNodes = new Set();
    this.busy = false;
    this.toast = '';
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    window.removeEventListener('offline', this.networkChanged);
    window.removeEventListener('online', this.networkChanged);
    this.resetSession();
    this.unsubs.forEach((u) => u());
    this.unsubs = [];
  }

  private async refresh(): Promise<void> {
    this.refreshRequest?.abort();
    if (!this.isConnected || appStore.authRequired) return;
    const { signal } = this.refreshRequest = new AbortController();
    try {
      const resp = await nexusApi.groups(signal);
      if (signal.aborted) return;
      this.groups = resp.groups ?? [];
      this.explicitEndpoints = resp.endpoints ?? [];
      appStore.cacheOverview(resp);
      const allEndpoints = collectDetectedEndpoints(this.groups, this.explicitEndpoints);
      const validSelection =
        (this.activeGroup === ENDPOINTS_VIEW && allEndpoints.length > 0) ||
        this.groups.some((g) => g.name === this.activeGroup);
      if (!validSelection) {
        this.activeGroup =
          this.groups.length > 0 ? this.groups[0].name : allEndpoints.length > 0 ? ENDPOINTS_VIEW : '';
      }
    } catch (err) {
      if (signal.aborted) return;
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }
  }

  private async selectMember(group: string, member: string): Promise<void> {
    if (this.busy || appStore.authRequired) return;
    const current = this.groups.find((g) => g.name === group);
    if (!current || (current.selected === member && (current.mode !== 'url-test' || current.override))) return;
    this.refreshRequest?.abort();
    const { signal } = this.actions;
    const prev = this.groups;
    const targetMember = prev.find((g) => g.name === group)?.members.find((m) => m.name === member);
    this.groups = prev.map((g) => {
      if (g.name !== group) return g;
      if (member === '--auto') return { ...g, override: false };
      return {
        ...g,
        selected: member,
        selected_display_name: targetMember?.display_name,
        override: g.mode === 'url-test' ? true : g.override,
      };
    });
    this.busy = true;
    try {
      await nexusApi.selectGroup(group, member, signal);
      if (signal.aborted) return;
      const onsetLabel =
        member === '--auto'
          ? t('outbounds.auto')
          : targetMember
            ? memberLabel(targetMember)
            : displayNameOrTag('', member);
      appStore.recordOnset(onsetLabel, 'node');
      await this.refresh();
    } catch (err) {
      if (signal.aborted) return;
      this.groups = prev;
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    } finally {
      if (!signal.aborted) this.busy = false;
    }
  }

  private networkChanged = () => {
    this.cancelProbe();
    this.refreshRequest?.abort();
    this.liveProbes = new Map();
    this.toast = '';
    if (navigator.onLine) void this.refresh();
  };

  private cancelProbe(): void {
    this.probe?.abort();
    this.probe = undefined;
    this.probingNodes = new Set();
    this.progress = '';
  }

  private async runProbe(label: string, tags: string[], group?: OutboundGroup): Promise<void> {
    if (this.probe || this.busy || appStore.authRequired) return;
    const { signal } = this.probe = new AbortController();
    this.progress = label;
    this.toast = '';
    try {
      const probes = new Map(this.liveProbes);
      if (!tags.length && group) {
        await nexusApi.probeGroup(group.name, signal);
        signal.throwIfAborted();
        for (const member of group.members) probes.delete(member.name);
        void this.refresh();
      } else {
        const results = await probeMembers(tags, signal, (tag, position) => {
          this.probingNodes = new Set([tag]);
          this.progress = `${label} · ${position}`;
        }, (tag, signal) => nexusApi.probeOutbound(tag, {}, signal));
        signal.throwIfAborted();
        for (const [tag, result] of results) probes.set(tag, result);
      }
      this.liveProbes = probes;
      const res = !group && probes.get(tags[0]);
      this.toast = res ? t('outbounds.nodeProbed', {
        node: label, state: formatNodeState(res.state), rtt: res.latency_ms == null ? '' : ` (${res.latency_ms} ms)`,
      }) : t('outbounds.groupProbed', { group: label });
      this.toastKind = res && res.state !== 'up' ? 'err' : 'ok';
    } catch (err) {
      if (signal.aborted) return;
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    } finally {
      if (!signal.aborted) this.cancelProbe();
    }
  }

  private effectiveLatency(m: OutboundMember): number | null {
    const live = this.liveProbes.get(m.name);
    return live ? live.latency_ms ?? null : m.latency_ms ?? null;
  }
  private effectiveState(m: OutboundMember): string { return this.liveProbes.get(m.name)?.state ?? m.state; }
  private handleTabKeydown(e: KeyboardEvent, active: string, hasEndpoints: boolean): void {
    const tabs = [...this.groups.map((g) => g.name), ...(hasEndpoints ? [ENDPOINTS_VIEW] : [])];
    if (tabs.length < 2) return;
    const cur = Math.max(0, tabs.indexOf(active));
    const next = e.key === 'ArrowRight' ? (cur + 1) % tabs.length
      : e.key === 'ArrowLeft' ? (cur - 1 + tabs.length) % tabs.length
      : e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : -1;
    if (next < 0) return;
    e.preventDefault();
    this.activeGroup = tabs[next];
    (e.currentTarget as HTMLElement).querySelectorAll<HTMLButtonElement>('[role="tab"]')[next]?.focus();
  }

  render() {
    const allEndpoints = collectDetectedEndpoints(this.groups, this.explicitEndpoints);
    const viewingEndpoints = this.activeGroup === ENDPOINTS_VIEW && allEndpoints.length > 0;
    const group = viewingEndpoints
      ? null
      : (this.groups.find((g) => g.name === this.activeGroup) ?? this.groups[0] ?? null);
    const categoryCounts = group ? countMembersByCategory(group.members) : null;
    const activeSpectrum = group
      ? computeGroupSpectrum(group.members, (m) => this.effectiveLatency(m), (m) => this.effectiveState(m))
      : null;
    const members = group ? sortedMembers(
      group.members, this.categoryFilter, this.search, this.sortOrder,
      (m) => this.effectiveState(m), (m) => this.effectiveLatency(m),
    ) : [];
    const filteredEndpoints = viewingEndpoints ? filterEndpoints(allEndpoints, this.search) : [];
    const canProbeGroup =
      group !== null && group.mode !== 'select' && group.mode !== 'selector';
    const canSwitch =
      group !== null &&
      (group.mode === 'selector' || group.mode === 'select' || group.mode === 'url-test');
    const udpTag = group?.selected_udp;
    const split = group && udpTag && udpTag !== group.selected;
    const udpLabel = split ? groupSelectedLabel({
      selected: udpTag, selected_display_name: group.selected_udp_display_name, members: group.members,
    }) : '';
    const showTabs = this.groups.length > 1 || allEndpoints.length > 0;

    return html`
      <div class="page">
        <div class="page-head">
          <h1>${t('outbounds.title')}</h1>
          <button type="button" class="sm" @click=${() => void this.refresh()} ?disabled=${this.busy}>
            ${icons.refresh()} ${t('common.refresh')}
          </button>
        </div>

        ${this.progress ? html`<div class="toast" role="status">
          <span>${t('state.pending')} · ${this.progress}</span>
          <button type="button" class="sm" @click=${this.cancelProbe}>${t('common.cancel')}</button>
        </div>` : ''}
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

        ${this.groups.length === 0 && allEndpoints.length === 0
          ? html`
              <div class="card empty-state">
                <span>${t('outbounds.empty')}</span>
                <button type="button" class="sm" ?disabled=${this.busy} @click=${() => void this.refresh()}>
                  ${icons.refresh()} ${t('common.refresh')}
                </button>
              </div>
            `
          : html`
              ${showTabs
                ? html`
                    <div
                      class="group-tabs-bar"
                      role="tablist"
                      aria-label=${t('outbounds.groups')}
                      @keydown=${(e: KeyboardEvent) =>
                        this.handleTabKeydown(e, viewingEndpoints ? ENDPOINTS_VIEW : (group?.name ?? ''), allEndpoints.length > 0)}
                    >
                      ${this.groups.map((g) => {
                        const active = !viewingEndpoints && g.name === group?.name;
                        const label = groupLabel(g);
                        return html`
                          <button
                            type="button"
                            role="tab"
                            class="group-pill ${active ? 'active' : ''}"
                            aria-selected=${active ? 'true' : 'false'}
                            @click=${() => {
                              this.activeGroup = g.name;
                            }}
                          >
                            <span>${label}</span>
                            <span class="pill-count tabular">${g.members.length}</span>
                          </button>
                        `;
                      })}
                      ${allEndpoints.length > 0
                        ? html`
                            <button
                              type="button"
                              role="tab"
                              class="group-pill ${viewingEndpoints ? 'active' : ''}"
                              aria-selected=${viewingEndpoints ? 'true' : 'false'}
                              @click=${() => {
                                this.activeGroup = ENDPOINTS_VIEW;
                              }}
                            >
                              <span>${t('outbounds.endpoints')}</span>
                              <span class="pill-count tabular">${allEndpoints.length}</span>
                            </button>
                          `
                        : ''}
                    </div>
                  `
                : ''}

              ${viewingEndpoints
                ? renderEndpointsPane({
                    total: allEndpoints.length,
                    endpoints: filteredEndpoints,
                    search: this.search,
                    liveProbes: this.liveProbes,
                    probingNodes: this.probingNodes,
                    onSearch: (val) => {
                      this.search = val;
                    },
                    onProbe: (ep) => void this.runProbe(endpointLabel(ep), [ep.name]),
                  })
                : group
                  ? html`
                      <section class="bento-panel">
                        <div class="row between" style="gap:10px">
                          <div class="row" style="min-width:0">
                            <strong class="truncate" style="font-size:16px" title=${groupLabel(group)}>${groupLabel(group)}</strong>
                            <span class="badge">${formatGroupMode(group.mode)}</span>
                            ${groupSelectedLabel(group)
                              ? html`<span class="badge ok exit-label"><span class="dot" aria-hidden="true"></span>${split ? 'TCP: ' : ''}${groupSelectedLabel(group)}</span>`
                              : ''}
                            ${split ? html`<span class="badge exit-label">UDP: ${udpLabel}</span>` : ''}
                            ${group.override
                              ? html`<span class="badge warn">${t('outbounds.override')}</span>`
                              : ''}
                          </div>
                          <div class="row">
                            ${group.override
                              ? html`
                                  <button
                                    type="button"
                                    class="sm"
                                    ?disabled=${this.busy}
                                    @click=${() => void this.selectMember(group.name, '--auto')}
                                  >
                                    ${t('outbounds.resetAuto')}
                                  </button>
                                `
                              : ''}
                            ${canProbeGroup || members.length > 0
                              ? html`
                                  <button
                                    type="button"
                                    class="primary sm"
                                    ?disabled=${this.busy || !!this.probe}
                                    @click=${() => void this.runProbe(groupLabel(group), canProbeGroup ? [] : members.slice(0, 24).map(m => m.name), group)}
                                  >
                                    ${icons.bolt()} ${canProbeGroup ? t('outbounds.probeGroup') : t('outbounds.probeVisible', { count: Math.min(24, members.length) })}
                                  </button>
                                `
                              : ''}
                          </div>
                        </div>

                        <div class="row" style="margin-top:14px">
                          <input
                            data-search-input
                            type="search"
                            aria-label=${t('outbounds.search')}
                            autocomplete="off"
                            spellcheck="false"
                            autocapitalize="none"
                            autocorrect="off"
                            style="flex:1; min-width:115px"
                            placeholder=${t('outbounds.search')}
                            .value=${this.search}
                            @input=${(e: Event) => (this.search = (e.target as HTMLInputElement).value)}
                          />
                          <select
                            aria-label=${t('outbounds.sortLabel')}
                            .value=${this.sortOrder}
                            @change=${(e: Event) =>
                              (this.sortOrder = (e.target as HTMLSelectElement).value as SortOrder)}
                          >
                            <option value="default">${t('outbounds.sort.default')}</option>
                            <option value="latency">${t('outbounds.sort.latency')}</option>
                            <option value="name">${t('outbounds.sort.name')}</option>
                          </select>
                        </div>

                        ${activeSpectrum
                          ? html`<div style="margin-top:12px">
                              ${renderLatencySpectrum(activeSpectrum, { showP50: true })}
                            </div>`
                          : ''}

                        ${renderCategoryChips({
                          counts: categoryCounts,
                          active: this.categoryFilter,
                          onSelect: (cat) => {
                            this.categoryFilter = cat;
                          },
                        })}

                        ${members.length === 0
                          ? html`
                              <div class="empty-state">
                                <span>${t('outbounds.noMatch')}</span>
                                ${this.search.trim() || this.categoryFilter !== 'all'
                                  ? html`<button type="button" class="sm" @click=${() => { this.search = ''; this.categoryFilter = 'all'; }}>${t('common.clearFilters')}</button>`
                                  : html`<button type="button" class="sm" @click=${() => void this.refresh()}>${icons.refresh()} ${t('common.refresh')}</button>`}
                              </div>
                            `
                          : html`
                              <div class="node-grid">
                                ${repeat(
                                  members,
                                  (m) => m.name,
                                  (m) =>
                                    renderOutboundNodeCard({
                                      member: m,
                                      liveProbe: this.liveProbes.get(m.name),
                                      selected: m.name === group.selected,
                                      canSwitch: canSwitch && (group.selected !== m.name ||
                                        (group.mode === 'url-test' && !group.override)),
                                      busy: this.busy || !!this.probe,
                                      probing: this.probingNodes.has(m.name),
                                      onSelect: () => void this.selectMember(group.name, m.name),
                                      onProbe: () => void this.runProbe(memberLabel(m), [m.name]),
                                    }),
                                )}
                              </div>
                            `}
                      </section>
                    `
                  : ''}
            `}
      </div>
    `;
  }
}
