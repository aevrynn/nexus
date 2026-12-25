import type { LogEntry } from './types.ts';

type StoreEvent =
  | 'change'
  | 'refresh'
  | 'session-reset'
  | 'auth-required'
  | 'transport-change'
  | 'navigate'
  | 'open-palette'
  | 'open-auth'
  | 'toast';

export class DashboardEvents extends EventTarget {
  protected observePage(pause: () => void, resume: () => void, online: () => void): () => void {
    if (typeof document === 'undefined') return () => {};
    const changed = () => document.visibilityState === 'hidden' ? pause() : resume();
    const view = document.defaultView;
    document.addEventListener('visibilitychange', changed);
    view?.addEventListener('online', online);
    view?.addEventListener('pagehide', pause);
    view?.addEventListener('pageshow', changed);
    return () => {
      document.removeEventListener('visibilitychange', changed);
      view?.removeEventListener('online', online);
      view?.removeEventListener('pagehide', pause);
      view?.removeEventListener('pageshow', changed);
    };
  }

  pendingDnsDomain = '';
  pendingRuleFilter = '';

  onWsLog(cb: (entry: LogEntry) => void): () => void {
    const handler = (ev: Event) => cb((ev as CustomEvent<LogEntry>).detail);
    this.addEventListener('ws-log', handler);
    return () => this.removeEventListener('ws-log', handler);
  }

  requestNavigate(path: string): void { this.dispatchEvent(new CustomEvent('navigate', { detail: path })); }
  requestOpenPalette(prefill = ''): void { this.dispatchEvent(new CustomEvent('open-palette', { detail: prefill })); }
  requestOpenAuth(): void { this.dispatchEvent(new CustomEvent('open-auth')); }
  notifyToast(message: string, kind: 'ok' | 'warn' | 'err' = 'ok'): void {
    this.dispatchEvent(new CustomEvent('toast', { detail: { message, kind } }));
  }

  requestDnsQuery(domain: string): void {
    this.pendingDnsDomain = domain.trim();
    this.emit('change');
    this.requestNavigate('/dns');
  }
  consumePendingDnsDomain(): string { const v = this.pendingDnsDomain; this.pendingDnsDomain = ''; return v; }

  requestRuleFilter(rule: string): void {
    this.pendingRuleFilter = rule.trim();
    this.emit('change');
    this.requestNavigate('/routing');
  }
  consumePendingRuleFilter(): string { const v = this.pendingRuleFilter; this.pendingRuleFilter = ''; return v; }

  subscribe(cb: () => void, event: StoreEvent = 'change'): () => void {
    this.addEventListener(event, cb);
    return () => this.removeEventListener(event, cb);
  }

  onNavigate(cb: (path: string) => void): () => void {
    const handler = (ev: Event) => cb((ev as CustomEvent<string>).detail);
    this.addEventListener('navigate', handler);
    return () => this.removeEventListener('navigate', handler);
  }

  onOpenPalette(cb: (prefill: string) => void): () => void {
    const handler = (ev: Event) => cb((ev as CustomEvent<string>).detail);
    this.addEventListener('open-palette', handler);
    return () => this.removeEventListener('open-palette', handler);
  }

  onOpenAuth(cb: () => void): () => void {
    this.addEventListener('open-auth', cb);
    return () => this.removeEventListener('open-auth', cb);
  }

  onToast(cb: (detail: { message: string; kind: 'ok' | 'warn' | 'err' }) => void): () => void {
    const handler = (ev: Event) =>
      cb((ev as CustomEvent<{ message: string; kind: 'ok' | 'warn' | 'err' }>).detail);
    this.addEventListener('toast', handler);
    return () => this.removeEventListener('toast', handler);
  }

  protected emit(name: StoreEvent): void {
    this.dispatchEvent(new CustomEvent(name));
  }
}
