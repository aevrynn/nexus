import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { repeat } from 'lit/directives/repeat.js';
import {
  copyTextSafe,
  createLogsStream,
  formatErrorMessage,
  formatLogDomain,
  formatTimestampNs,
  nexusApi,
  type LogEntry,
} from '../api.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import type { ManagedStream } from '../sse.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';
import {
  LOG_DOMAINS,
  LOG_LEVELS,
  countLogSeverities,
  downloadLogSnapshot,
  formatLevelPill,
  formatLogPlainLines,
  levelBadgeClass,
  matchesLogFilters,
  mergeLogEntries,
} from './log-helpers.ts';

const MAX_ENTRIES = 600;
const CORE_LEVELS = ['off', 'fatal', 'error', 'warn', 'info', 'debug', 'trace'] as const;

@customElement('nexus-logs-page')
export class NexusLogsPage extends LitElement {
  static styles = [
    sharedStyles,
    css`
      .log-wrap { position: relative; }
      .log-box {
        max-height: 64dvh; min-height: 280px; overflow-y: auto; overscroll-behavior: contain;
        display: flex; flex-direction: column;
      }
      .log-row {
        display: grid; grid-template-columns: 50px 64px 44px 72px minmax(0, 1fr) auto; gap: 8px;
        align-items: center; padding: 6px 14px;
        border-bottom: 1px solid var(--hairline); border-left: 2px solid transparent;
        line-height: 1.45; font-size: 12px;
        content-visibility: auto; contain-intrinsic-size: auto 33px;
        transition: background 120ms ease-out;
      }
      .log-row:last-child { border-bottom: none; }
      .log-row.sev-err { border-left-color: var(--error); background: var(--error-soft); }
      .log-row.sev-warn { border-left-color: var(--warn); background: var(--warn-soft); }
      .log-row.sev-info { border-left-color: var(--primary); }
      .sev-pill { justify-content: center; min-width: 40px; padding: 2px 6px; letter-spacing: 0.03em; }
      .log-domain { font-size: 11px; font-weight: 700; color: var(--text-muted); }
      .log-copy { padding: 3px 6px; border-radius: 6px; color: var(--text-muted); flex-shrink: 0; opacity: 0.35; }
      .log-copy.ok { color: var(--success); opacity: 1; }
      .log-footer {
        display: flex; align-items: center; justify-content: space-between; gap: 10px;
        padding: 8px 14px; border-top: 1px solid var(--hairline);
        background: var(--tone); font-size: 11.5px; color: var(--text-muted);
      }
      .jump-pill { position: absolute; right: 12px; bottom: 12px; z-index: 5; transition: none; }
      @media (hover: hover) and (pointer: fine) {
        .log-row:hover { background: var(--tone); }
        .log-row:hover .log-copy { opacity: 1; }
        .log-row:hover .log-copy:not(.ok) { color: var(--text-secondary); }
      }
      .msg { color: var(--text); word-break: break-word; }
      .log-row.sev-err .msg { color: var(--error); }
      @media (max-width: 720px) { .log-row { grid-template-columns: 46px 44px minmax(0, 1fr) auto; } .hide-sm { display: none; } }
    `,
  ];

  @state() private entries: LogEntry[] = [];
  @state() private latestSeq = 0;
  @state() private level = 'all';
  @state() private domain = 'all';
  @state() private search = '';
  @state() private coreLevels: Record<string, string> = {};
  @state() private paused = false;
  @state() private autoScroll = true;
  @state() private pendingCount = 0;
  @state() private copiedTarget: 'all' | number | null = null;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'err' = 'ok';

  private stream: ManagedStream<LogEntry> | null = null;
  private releaseLogsChannel: (() => void) | null = null;
  private pendingEntries: LogEntry[] = [];
  private seenSeq = new Set<number>();
  private reloadToken = 0;
  private unsubs: (() => void)[] = [];
  private searchTimer: ReturnType<typeof setTimeout> | null = null;
  private copyTimer: ReturnType<typeof setTimeout> | null = null;

  connectedCallback(): void {
    super.connectedCallback();
    this.unsubs.push(
      appStore.onWsLog((entry) => {
        if (
          !this.paused &&
          entry.seq > this.latestSeq &&
          matchesLogFilters(entry, this.level, this.domain, this.search)
        ) {
          this.appendEntry(entry);
        }
      }),
      appStore.subscribe(() => this.syncTransport(), 'transport-change'),
      appStore.subscribe(() => void this.reloadStream(), 'refresh'),
      onLocaleChange(() => this.requestUpdate()),
    );
    void this.reloadStream();
  }

  private stopStream(): void {
    this.stream?.stop();
    this.stream = null;
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.reloadToken++;
    this.stopStream();
    this.releaseLogsChannel?.();
    this.releaseLogsChannel = null;
    if (this.searchTimer !== null) { clearTimeout(this.searchTimer); this.searchTimer = null; }
    if (this.copyTimer !== null) { clearTimeout(this.copyTimer); this.copyTimer = null; }
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  private getFilterParams() {
    return {
      level: this.level === 'all' ? undefined : this.level,
      domain: this.domain === 'all' ? undefined : this.domain,
      search: this.search.trim() || undefined,
      since: this.latestSeq > 0 ? this.latestSeq : undefined,
    };
  }

  private syncTransport(): void {
    if (!appStore.shouldUseSseFallback) { this.stopStream(); return; }
    if (!this.stream && this.isConnected) this.startFallbackSse(this.reloadToken);
  }

  private startFallbackSse(token: number): void {
    this.stopStream();
    this.stream = createLogsStream(
      () => this.getFilterParams(),
      (entry) => { if (!this.paused && token === this.reloadToken) this.appendEntry(entry); },
      (resp) => { if (!this.paused && token === this.reloadToken) this.applySnapshot(resp.entries ?? [], resp.latest_seq ?? 0); },
      () => {}, () => {},
    );
    this.stream.start();
  }

  private async reloadStream(): Promise<void> {
    const token = ++this.reloadToken;
    this.stopStream();

    try {
      const snap = await nexusApi.logs({
        level: this.level === 'all' ? undefined : this.level,
        domain: this.domain === 'all' ? undefined : this.domain,
        search: this.search.trim() || undefined,
        limit: 250,
      });
      if (!this.isConnected || token !== this.reloadToken) return;
      this.replaceSnapshot(snap.entries ?? [], snap.latest_seq ?? 0);
      appStore.setLogCursor(this.latestSeq);
    } catch (err) {
      if (!this.isConnected || token !== this.reloadToken) return;
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }

    if (!this.isConnected || token !== this.reloadToken) return;
    if (!this.releaseLogsChannel) {
      this.releaseLogsChannel = appStore.acquireChannel('logs', this.latestSeq);
    }
    this.syncTransport();
  }

  private pruneSeenSeq(kept: LogEntry[], extra: LogEntry[] = []): void {
    if (this.seenSeq.size <= MAX_ENTRIES + extra.length) return;
    const next = new Set<number>();
    for (const e of kept) next.add(e.seq);
    for (const e of extra) next.add(e.seq);
    this.seenSeq = next;
  }

  private replaceSnapshot(items: LogEntry[], latest: number): void {
    let maxSeq = latest;
    for (const item of items) if (item.seq > maxSeq) maxSeq = item.seq;
    const kept = mergeLogEntries([], items, MAX_ENTRIES);
    this.pendingEntries = [];
    this.pendingCount = 0;
    this.seenSeq = new Set(kept.map((e) => e.seq));
    this.latestSeq = maxSeq;
    this.entries = kept;
    this.scrollToBottom();
  }

  private applySnapshot(items: LogEntry[], latest: number): void {
    this.latestSeq = Math.max(this.latestSeq, latest);
    const fresh: LogEntry[] = [];
    for (const item of items) {
      if (this.seenSeq.has(item.seq)) continue;
      this.seenSeq.add(item.seq);
      if (item.seq > this.latestSeq) this.latestSeq = item.seq;
      fresh.push(item);
    }
    if (fresh.length === 0) return;
    if (!this.autoScroll) {
      this.pendingEntries = mergeLogEntries(this.pendingEntries, fresh, MAX_ENTRIES);
      this.pendingCount = this.pendingEntries.length;
      this.pruneSeenSeq(this.entries, this.pendingEntries);
      return;
    }
    const kept = mergeLogEntries(this.entries, fresh, MAX_ENTRIES);
    this.pruneSeenSeq(kept);
    this.entries = kept;
    this.scrollToBottom();
  }

  private appendFast(list: LogEntry[], entry: LogEntry): LogEntry[] {
    if (list.length === 0 || entry.seq > list[list.length - 1].seq) {
      return list.length >= MAX_ENTRIES ? [...list.slice(list.length - MAX_ENTRIES + 1), entry] : [...list, entry];
    }
    return mergeLogEntries(list, [entry], MAX_ENTRIES);
  }

  private appendEntry(entry: LogEntry): void {
    if (this.seenSeq.has(entry.seq)) return;
    this.seenSeq.add(entry.seq);
    if (entry.seq > this.latestSeq) this.latestSeq = entry.seq;
    if (!this.autoScroll) {
      this.pendingEntries = this.appendFast(this.pendingEntries, entry);
      this.pendingCount = this.pendingEntries.length;
      this.pruneSeenSeq(this.entries, this.pendingEntries);
      return;
    }
    const next = this.appendFast(this.entries, entry);
    if (this.entries.length >= MAX_ENTRIES && next[next.length - 1] === entry) this.seenSeq.delete(this.entries[0].seq);
    else this.pruneSeenSeq(next);
    this.entries = next;
    this.scrollToBottom();
  }

  private flushPendingAndScroll(): void {
    this.autoScroll = true;
    if (this.pendingEntries.length > 0) {
      const kept = mergeLogEntries(this.entries, this.pendingEntries, MAX_ENTRIES);
      this.pendingEntries = [];
      this.pendingCount = 0;
      this.seenSeq = new Set(kept.map((e) => e.seq));
      this.entries = kept;
    }
    this.scrollToBottom();
  }

  private scrollToBottom(): void {
    if (!this.autoScroll) return;
    void this.updateComplete.then(() => {
      const el = this.shadowRoot?.querySelector('.log-box');
      if (el) el.scrollTop = el.scrollHeight;
    });
  }

  private scheduleReload(): void {
    if (this.searchTimer !== null) clearTimeout(this.searchTimer);
    this.searchTimer = setTimeout(() => {
      this.searchTimer = null;
      void this.reloadStream();
    }, 280);
  }

  private async updateCoreLevel(newLevel: string): Promise<void> {
    if (!newLevel) return;
    const targetDomain = this.domain === 'all' ? 'global' : this.domain;
    const prev = this.coreLevels[targetDomain] ?? '';
    this.coreLevels = { ...this.coreLevels, [targetDomain]: newLevel };
    try {
      const res = await nexusApi.setLogLevel(newLevel, targetDomain);
      const applied = res.level || newLevel;
      this.coreLevels = { ...this.coreLevels, [targetDomain]: applied };
      this.toast = t('logs.levelApplied', {
        domain: formatLogDomain(targetDomain),
        level: applied.toUpperCase(),
      });
      this.toastKind = 'ok';
    } catch (err) {
      this.coreLevels = { ...this.coreLevels, [targetDomain]: prev };
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }
  }

  private async copyText(text: string, target: 'all' | number): Promise<void> {
    if (await copyTextSafe(text)) {
      this.copiedTarget = target;
      if (this.copyTimer !== null) clearTimeout(this.copyTimer);
      this.copyTimer = setTimeout(() => { this.copiedTarget = null; this.copyTimer = null; }, 1400);
    } else {
      this.toast = t('common.copyFailed');
      this.toastKind = 'err';
    }
  }

  render() {
    const hasFilter = this.level !== 'all' || this.domain !== 'all' || this.search.trim().length > 0;
    const sev = countLogSeverities(this.entries);
    const targetDomain = this.domain === 'all' ? 'global' : this.domain;
    const activeCoreLevel = this.coreLevels[targetDomain] ?? '';

    const chipCount = (lvl: string): number | null => {
      if (lvl === 'info') return sev.info;
      if (lvl === 'warn') return sev.warn;
      if (lvl === 'error') return sev.error;
      return null;
    };

    return html`
      <div class="page">
        <div class="page-head">
          <div class="row">
            <h1>${t('logs.title')}</h1>
            <span class="badge tabular">${this.entries.length + this.pendingCount}</span>
          </div>
          <div class="row">
            <button
              type="button"
              class="sm ${this.paused ? 'warn' : ''}"
              aria-pressed=${this.paused ? 'true' : 'false'}
              @click=${() => { this.paused = !this.paused; if (!this.paused) void this.reloadStream(); }}
            >
              ${this.paused ? icons.play() : icons.pause()}
              ${this.paused ? t('common.resume') : t('common.pause')}
            </button>
            <button
              type="button"
              class="chip ${this.autoScroll ? 'active' : ''}"
              aria-pressed=${this.autoScroll ? 'true' : 'false'}
              @click=${() => { if (this.autoScroll) this.autoScroll = false; else this.flushPendingAndScroll(); }}
            >
              ${t('logs.autoscroll')}
            </button>
            <button
              type="button"
              class="sm"
              ?disabled=${this.entries.length === 0}
              @click=${() => void this.copyText(formatLogPlainLines(this.entries), 'all')}
            >
              ${icons.copy()} ${this.copiedTarget === 'all' ? t('common.copied') : t('common.copy')}
            </button>
            <button type="button" class="sm" ?disabled=${this.entries.length === 0} @click=${() => downloadLogSnapshot(this.entries)}>
              ${icons.download()} ${t('common.export')}
            </button>
            <button type="button" class="primary sm" @click=${() => void this.reloadStream()}>
              ${icons.refresh()} ${t('common.refresh')}
            </button>
          </div>
        </div>

        ${this.toast
          ? html`
              <div class="toast ${this.toastKind}" role="status" aria-live="polite">
                <span>${this.toast}</span>
                <button type="button" class="ghost sm" aria-label=${t('common.dismiss')} @click=${() => (this.toast = '')}>${icons.close()}</button>
              </div>
            `
          : ''}

        <div class="bento-bar col" style="gap:10px">
          <div class="row">
            <input
              data-search-input
              type="search"
              aria-label=${t('logs.search')}
              autocomplete="off"
              spellcheck="false"
              autocapitalize="none"
              autocorrect="off"
              style="flex:1; min-width:200px"
              placeholder=${t('logs.search')}
              .value=${this.search}
              @input=${(e: Event) => {
                this.search = (e.target as HTMLInputElement).value;
                this.scheduleReload();
              }}
              @keydown=${(e: KeyboardEvent) => e.key === 'Enter' && void this.reloadStream()}
            />
            <select
              aria-label=${t('logs.domainLabel')}
              .value=${this.domain}
              @change=${(e: Event) => {
                this.domain = (e.target as HTMLSelectElement).value;
                void this.reloadStream();
              }}
            >
              ${LOG_DOMAINS.map((d) => html`<option value=${d}>${t('logs.domainPrefix', { domain: formatLogDomain(d) })}</option>`)}
            </select>
            <select
              aria-label=${t('logs.coreLevelLabel')}
              .value=${activeCoreLevel}
              @change=${(e: Event) => void this.updateCoreLevel((e.target as HTMLSelectElement).value)}
            >
              <option value="" ?selected=${!activeCoreLevel} disabled>${t('logs.coreLevel')}</option>
              ${CORE_LEVELS.map((lvl) => html`<option value=${lvl} ?selected=${activeCoreLevel === lvl}>${t('logs.coreLevel')}: ${lvl.toUpperCase()}</option>`)}
            </select>
          </div>

          <div class="row">
            ${LOG_LEVELS.map((lvl) => {
              const cnt = chipCount(lvl);
              return html`
                <button
                  type="button"
                  class="chip ${this.level === lvl ? 'active' : ''}"
                  aria-pressed=${this.level === lvl ? 'true' : 'false'}
                  @click=${() => { this.level = lvl; void this.reloadStream(); }}
                >
                  ${lvl === 'all' ? t('common.all') : lvl.toUpperCase()}
                  ${cnt !== null && cnt > 0 ? html`<span class="muted tabular">${cnt}</span>` : ''}
                </button>
              `;
            })}
          </div>
        </div>

        <section class="bento-panel" style="padding:0;overflow:hidden">
          <div class="log-wrap">
            <div
              class="log-box mono"
              role="log"
              aria-live="off"
              @scroll=${(ev: Event) => {
                const el = ev.currentTarget as HTMLElement;
                const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= 36;
                if (!atBottom && this.autoScroll) this.autoScroll = false;
                else if (atBottom && !this.autoScroll) this.flushPendingAndScroll();
              }}
            >
              ${this.entries.length === 0
                ? html`
                    <div class="empty-state">
                      <span>${t('logs.empty')}</span>
                      ${hasFilter
                        ? html`<button type="button" class="sm" @click=${() => { this.level = 'all'; this.domain = 'all'; this.search = ''; void this.reloadStream(); }}>${t('common.clearFilters')}</button>`
                        : html`<button type="button" class="sm" @click=${() => void this.reloadStream()}>${icons.refresh()} ${t('common.refresh')}</button>`}
                    </div>
                  `
                : repeat(
                    this.entries,
                    (e) => e.seq,
                    (e) => {
                      const l = e.level.toLowerCase();
                      const sc = l === 'error' || l === 'fatal' ? 'sev-err' : l === 'warn' || l === 'warning' ? 'sev-warn' : l === 'info' ? 'sev-info' : '';
                      const copied = this.copiedTarget === e.seq;
                      return html`
                        <div class="log-row ${sc}">
                          <span class="muted tabular">#${e.seq}</span>
                          <span class="muted hide-sm tabular">${formatTimestampNs(e.timestamp_ns)}</span>
                          <span class="badge sev-pill ${levelBadgeClass(e.level)}" title=${e.level.toUpperCase()}>${formatLevelPill(e.level)}</span>
                          <span class="log-domain hide-sm truncate" title=${formatLogDomain(e.domain)}>[${formatLogDomain(e.domain)}]</span>
                          <span class="msg">${e.message}</span>
                          <button type="button" class="ghost log-copy ${copied ? 'ok' : ''}"
                            aria-label=${copied ? t('common.copied') : `${t('common.copy')} #${e.seq}`}
                            title=${copied ? t('common.copied') : t('common.copy')}
                            @click=${() => void this.copyText(formatLogPlainLines([e]), e.seq)}
                          >${copied ? icons.check(13) : icons.copy()}</button>
                        </div>
                      `;
                    },
                  )}
            </div>
            ${!this.autoScroll
              ? html`<button type="button" class="primary sm jump-pill" @click=${() => this.flushPendingAndScroll()}>${t('logs.jumpLatest')}${this.pendingCount > 0 ? ` (+${this.pendingCount})` : ''}</button>`
              : ''}
          </div>
          <div class="log-footer mono">
            <span class="row" style="gap:6px">
              <span class="dot" style="background:${this.paused ? 'var(--warn)' : 'var(--success)'}" aria-hidden="true"></span>
              <span>${this.paused ? t('common.pause') : t('logs.autoscroll')}</span>
            </span>
            <span class="tabular">${this.entries.length + this.pendingCount} / ${MAX_ENTRIES}</span>
          </div>
        </section>
      </div>
    `;
  }
}
