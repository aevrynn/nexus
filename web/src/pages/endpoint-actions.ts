import { html, type ReactiveController, type ReactiveControllerHost } from 'lit';
import { formatErrorMessage, getBearerToken, nexusApi,
  type EndpointSnapshot, type EndpointStatusItem } from '../api.ts';
import { appStore } from '../store.ts';
import { t, type I18nKey } from '../i18n.ts';

const labels = {
  reconnect: 'endpoint.reconnect', login: 'endpoint.login', logout: 'endpoint.logout',
  cancel: 'common.cancel', 'close-idle': 'endpoint.closeIdle',
} as const satisfies Record<string, I18nKey>;

export class EndpointActions implements ReactiveController {
  private release?: () => void;
  private snapshot?: EndpointSnapshot;
  private request?: AbortController;

  constructor(private host: ReactiveControllerHost,
    private update: (rows: EndpointStatusItem[]) => void, private error: (message: string) => void) {
    host.addController(this);
  }

  hostDisconnected() { this.stop(); }

  watch(active: boolean) {
    if (!active) { this.stop(); return; }
    if (this.release) return;
    this.release = appStore.watchEndpoints(snapshot => {
      this.snapshot = snapshot;
      this.update(snapshot.endpoints);
    });
  }

  stop() {
    this.release?.();
    this.release = undefined;
    this.snapshot = undefined;
    this.request?.abort();
    this.request = undefined;
  }

  private async submit(ep: EndpointStatusItem, action: string, target?: string) {
    const snap = this.snapshot;
    if (!snap || !snap.endpoints.includes(ep) || this.request) return;
    if (action === 'logout' && !window.confirm(t('endpoint.confirmLogout', { name: ep.name }))) return;
    const request = this.request = new AbortController();
    this.host.requestUpdate();
    try {
      await nexusApi.endpointAction({
        name: ep.name, instance: snap.instance, control_generation: snap.control_generation,
        network_revision: ep.network_revision ?? 0, action, target,
      }, request.signal);
      if (this.request !== request || this.snapshot !== snap) return;
      const fresh = await nexusApi.endpoints(request.signal);
      if (this.request === request && this.snapshot === snap) {
        this.snapshot = fresh;
        this.update(fresh.endpoints);
      }
    } catch (err) {
      if (!request.signal.aborted) this.error(formatErrorMessage(err));
    } finally {
      if (this.request === request) {
        this.request = undefined;
        this.host.requestUpdate();
      }
    }
  }

  render(ep: EndpointStatusItem) {
    if (!ep.actions?.length || !this.snapshot?.endpoints.includes(ep) || !getBearerToken()) return null;
    const actions = ep.actions;
    const disabled = !!this.request;
    const choices = ep.exits ?? [];
    return html`<div class="row" style="gap:6px;flex-wrap:wrap">
      ${!ep.pending && choices.length && actions.includes('select-exit') ? html`
        <select aria-label=${t('endpoint.exit')} style="max-width:100%" ?disabled=${disabled}
          @change=${(event: Event) => {
            const select = event.currentTarget as HTMLSelectElement;
            const target = select.value;
            select.value = ep.selected_exit ?? '';
            if (target && target !== ep.selected_exit) void this.submit(ep, 'select-exit', target);
          }}>
          ${!ep.selected_exit ? html`<option disabled selected value="">${t('endpoint.exit')}</option>` : null}
          ${choices.map(id => html`<option .value=${id} ?selected=${ep.selected_exit === id}>${id}</option>`)}
        </select>` : null}
      ${!ep.pending && ep.selected_exit && actions.includes('ping') ? html`
        <button class="probe-pill" ?disabled=${disabled} @click=${() => this.submit(ep, 'ping', ep.selected_exit)}>
          ${t('endpoint.ping')}</button>` : null}
      ${(Object.keys(labels) as (keyof typeof labels)[]).map(action => {
        if (!actions.includes(action) || (action === 'cancel') !== !!ep.pending) return null;
        if (action === 'logout' && ep.needs_login) return null;
        if (action === 'login' && !ep.needs_login && ep.state === 'running') return null;
        return html`<button class="probe-pill" ?disabled=${disabled}
          @click=${() => this.submit(ep, action)}>${t(labels[action])}</button>`;
      })}
    </div>`;
  }
}
