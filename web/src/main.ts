import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import '@elelcode/lit-router';
import { Router, routerLink, type RouteDefinition, type RouterChangeDetail } from '@elelcode/lit-router';
import { formatRate, paletteShortcutLabel, type ThemePreference } from './api.ts';
import './auth-modal.ts';
import './components/command-palette.ts';
import { renderRestartBanner, runtimeHealthStyles } from './components/runtime-health.ts';
import { icons } from './icons.ts';
import { getLocale, onLocaleChange, t, toggleLocale, type I18nKey } from './i18n.ts';
import { shellStyles } from './shell-styles.ts';
import { appStore } from './store.ts';
import { sharedStyles, themeVarsCss } from './styles.ts';
import './pages/overview-page.ts';
import './pages/outbounds-page.ts';
import './pages/connections-page.ts';
import './pages/rules-services-page.ts';
import './pages/dns-page.ts';
import './pages/logs-page.ts';
import './pages/diagnostics-page.ts';

interface NavSpec {
  path: string;
  key: string;
  labelKey: I18nKey;
  icon: () => ReturnType<typeof icons.overview>;
}

const NAV_ITEMS: NavSpec[] = [
  { path: '/', key: '1', labelKey: 'nav.overview', icon: icons.overview },
  { path: '/outbounds', key: '2', labelKey: 'nav.outbounds', icon: icons.outbounds },
  { path: '/connections', key: '3', labelKey: 'nav.connections', icon: icons.connections },
  { path: '/routing', key: '4', labelKey: 'nav.rules', icon: icons.rules },
  { path: '/dns', key: '5', labelKey: 'nav.dns', icon: icons.globe },
  { path: '/logs', key: '6', labelKey: 'nav.logs', icon: icons.logs },
  { path: '/diagnostics', key: '7', labelKey: 'nav.diagnostics', icon: icons.diagnostics },
];

const THEME_OPTIONS: ReadonlyArray<{
  pref: ThemePreference;
  shortKey: I18nKey;
  labelKey: I18nKey;
}> = [
  { pref: 'system', shortKey: 'theme.short.system', labelKey: 'theme.system' },
  { pref: 'daylight', shortKey: 'theme.short.daylight', labelKey: 'theme.daylight' },
  { pref: 'obsidian', shortKey: 'theme.short.obsidian', labelKey: 'theme.obsidian' },
  { pref: 'amber', shortKey: 'theme.short.amber', labelKey: 'theme.amber' },
];

function normalizeRoutePath(pathname: string): string {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  if (clean === '/services' || clean === '/rules') return '/routing';
  return NAV_ITEMS.some((item) => item.path === clean) ? clean : '/';
}

const ROUTES: RouteDefinition[] = [
  { id: 'overview', path: '', component: 'nexus-overview-page', title: () => `${t('nav.overview')} · Nexus` },
  { id: 'outbounds', path: 'outbounds', component: 'nexus-outbounds-page', title: () => `${t('nav.outbounds')} · Nexus` },
  { id: 'connections', path: 'connections', component: 'nexus-connections-page', title: () => `${t('nav.connections')} · Nexus` },
  { id: 'routing', path: 'routing', component: 'nexus-rules-services-page', title: () => `${t('nav.rules')} · Nexus` },
  { id: 'dns', path: 'dns', component: 'nexus-dns-page', title: () => `${t('nav.dns')} · Nexus` },
  { id: 'logs', path: 'logs', component: 'nexus-logs-page', title: () => `${t('nav.logs')} · Nexus` },
  { id: 'diagnostics', path: 'diagnostics', component: 'nexus-diagnostics-page', title: () => `${t('nav.diagnostics')} · Nexus` },
  { path: 'services', guard: () => ({ to: '/routing', replace: true }) },
  { path: 'rules', guard: () => ({ to: '/routing', replace: true }) },
  { path: '*', guard: () => ({ to: '/', replace: true }) },
];

@customElement('nexus-app')
export class NexusApp extends LitElement {
  static styles = [themeVarsCss, sharedStyles, runtimeHealthStyles, shellStyles];

  private readonly router = new Router({ routes: ROUTES, autoStart: false });

  @state() private routePath = normalizeRoutePath(window.location.pathname);
  @state() private authModalOpen = false;
  @state() private paletteOpen = false;
  @state() private paletteQuery = '';
  @state() private globalToast = '';
  @state() private globalToastKind: 'ok' | 'warn' | 'err' = 'ok';

  private unsubs: (() => void)[] = [];
  private toastTimer: ReturnType<typeof setTimeout> | null = null;

  connectedCallback(): void {
    super.connectedCallback();
    appStore.start();
    this.syncHostTheme();
    this.router.addEventListener('route-change', this.handleRouteChange);
    this.router.start();
    this.routePath = normalizeRoutePath(this.router.current.pathname);
    this.syncTitle();
    this.unsubs.push(
      appStore.subscribe(() => {
        this.syncHostTheme();
        this.requestUpdate();
      }, 'change'),
      appStore.subscribe(() => this.requestUpdate(), 'auth-required'),
      appStore.onNavigate((path) => this.navigate(path)),
      appStore.onOpenPalette((q) => {
        this.paletteQuery = q;
        this.paletteOpen = true;
      }),
      appStore.onOpenAuth(() => {
        this.authModalOpen = true;
      }),
      appStore.onToast(({ message, kind }) => {
        this.globalToast = message;
        this.globalToastKind = kind;
        if (this.toastTimer !== null) clearTimeout(this.toastTimer);
        this.toastTimer = setTimeout(() => {
          this.globalToast = '';
          this.toastTimer = null;
        }, 3800);
      }),
      onLocaleChange(() => {
        this.syncTitle();
        this.requestUpdate();
      }),
    );
    window.addEventListener('keydown', this.handleKeydown);
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    if (this.toastTimer !== null) {
      clearTimeout(this.toastTimer);
      this.toastTimer = null;
    }
    window.removeEventListener('keydown', this.handleKeydown);
    this.router.removeEventListener('route-change', this.handleRouteChange);
    this.router.stop();
    for (const u of this.unsubs) u();
    this.unsubs = [];
    appStore.stop();
  }

  private syncHostTheme(): void {
    this.setAttribute('data-theme', appStore.resolvedTheme);
  }

  private syncTitle(): void {
    const cur = NAV_ITEMS.find((n) => n.path === this.routePath) ?? NAV_ITEMS[0];
    document.title = `${t(cur.labelKey)} · Nexus`;
  }

  protected updated(changed: Map<string, unknown>): void {
    if (!changed.has('routePath')) return;
    const nav = this.shadowRoot?.querySelector('nav');
    const link = nav?.querySelector<HTMLElement>('a.active');
    if (!nav || !link || nav.scrollWidth <= nav.clientWidth) return;
    const bounds = nav.getBoundingClientRect();
    const active = link.getBoundingClientRect();
    if (active.left < bounds.left || active.right > bounds.right) {
      nav.scrollLeft += active.left - bounds.left - (bounds.width - active.width) / 2;
    }
  }

  private handleRouteChange = (ev: CustomEvent<RouterChangeDetail>): void => {
    this.routePath = normalizeRoutePath(ev.detail.pathname);
    this.syncTitle();
  };

  private navigate(path: string): void {
    const target = normalizeRoutePath(path);
    if (target !== this.routePath) {
      this.router.push(target);
    }
  }

  private cycleTheme(): void {
    const idx = THEME_OPTIONS.findIndex((o) => o.pref === appStore.themePref);
    const next = THEME_OPTIONS[(idx + 1) % THEME_OPTIONS.length];
    appStore.setTheme(next.pref);
  }

  private isTypingTarget(ev: KeyboardEvent): boolean {
    for (const node of ev.composedPath()) {
      if (node instanceof HTMLElement) {
        const tag = node.tagName;
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || node.isContentEditable) {
          return true;
        }
      }
    }
    return false;
  }

  private focusActiveSearch(): void {
    const view = this.shadowRoot?.querySelector('router-view');
    const page = view?.shadowRoot?.querySelector<HTMLElement>('.viewport > *');
    const input = page?.shadowRoot?.querySelector<HTMLInputElement>('[data-search-input]');
    if (input) {
      input.focus();
      input.select();
    }
  }

  private handleKeydown = (ev: KeyboardEvent): void => {
    if (this.authModalOpen) {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        this.authModalOpen = false;
      }
      return;
    }
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
      ev.preventDefault();
      this.paletteQuery = '';
      this.paletteOpen = !this.paletteOpen;
      return;
    }
    if (this.paletteOpen) {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        this.paletteOpen = false;
        this.paletteQuery = '';
      }
      return;
    }
    if (ev.metaKey || ev.ctrlKey || ev.altKey || this.isTypingTarget(ev)) return;

    const match = NAV_ITEMS.find((n) => n.key === ev.key);
    if (match) {
      ev.preventDefault();
      this.navigate(match.path);
      return;
    }
    if (ev.key === '/') {
      ev.preventDefault();
      this.focusActiveSearch();
      return;
    }
    if (ev.key === 'r' || ev.key === 'R') {
      ev.preventDefault();
      void appStore.refreshNow();
    }
  };

  render() {
    const st = appStore.displayStreamState;
    const connected = appStore.connected;
    const badgeCls = connected ? 'ok' : st === 'connecting' ? 'warn' : 'err';
    const streamLabel = t(`stream.${st}`);
    const locale = getLocale();
    const activeThemeOpt =
      THEME_OPTIONS.find((o) => o.pref === appStore.themePref) ?? THEME_OPTIONS[0];

    return html`
      <a
        class="skip-link"
        href="#main"
        data-router-ignore
        @click=${(e: MouseEvent) => {
          e.preventDefault();
          this.shadowRoot?.querySelector<HTMLElement>('#main')?.focus();
        }}
      >
        ${t('nav.skipToMain')}
      </a>
      <div class="shell">
        <aside>
          <div class="brand-row">
            <div class="brand">
              <span class="brand-mark" aria-hidden="true">${icons.brand(28)}</span>
              <span class="brand-text" translate="no">NEXUS</span>
            </div>
            <div class="row" style="gap:6px">
              <span class="badge ${badgeCls}" role="status" aria-live="polite" title=${streamLabel}>
                <span
                  class="dot"
                  aria-hidden="true"
                  style=${connected ? 'background:var(--nx-signal)' : ''}
                ></span>
                ${streamLabel}
              </span>
              <div class="mob-controls">
                <button
                  type="button"
                  class="sm mob-btn"
                  aria-label=${t('palette.trigger')}
                  @click=${() => {
                    this.paletteQuery = '';
                    this.paletteOpen = true;
                  }}
                >
                  ${icons.search()}
                </button>
                <button
                  type="button"
                  class="sm mob-btn"
                  aria-label="${t('theme.label')}: ${t(activeThemeOpt.labelKey)}"
                  title="${t('theme.label')}: ${t(activeThemeOpt.labelKey)}"
                  @click=${() => this.cycleTheme()}
                >
                  ${t(activeThemeOpt.shortKey)}
                </button>
                <button
                  type="button"
                  class="sm mob-btn"
                  aria-label=${t('nav.switchLang')}
                  title=${t('nav.switchLang')}
                  @click=${() => toggleLocale()}
                >
                  ${locale === 'zh' ? '中' : 'EN'}
                </button>
                <button
                  type="button"
                  class="sm mob-btn ${appStore.authRequired ? 'danger' : ''}"
                  aria-label=${t('auth.openConfig')}
                  @click=${() => (this.authModalOpen = true)}
                >
                  ${icons.lock()}
                </button>
              </div>
            </div>
          </div>

          <button
            type="button"
            class="palette-btn"
            aria-label=${t('palette.trigger')}
            @click=${() => {
              this.paletteQuery = '';
              this.paletteOpen = true;
            }}
          >
            <span class="row" style="gap:6px">${icons.search()} ${t('palette.trigger')}</span>
            <span class="mono" style="font-size:11px">${paletteShortcutLabel()}</span>
          </button>

          <nav aria-label=${t('nav.mainLabel')}>
            ${NAV_ITEMS.map(
              (item) => html`
                <a
                  ${routerLink(this.router, item.path, {
                    exact: item.path === '/',
                    activeClass: 'active',
                    ariaCurrent: 'page',
                  })}
                  title="${t(item.labelKey)} (${item.key})"
                >
                  ${item.icon()}<span>${t(item.labelKey)}</span>
                </a>
              `,
            )}
          </nav>

          <div class="sidebar-foot">
            ${appStore.connected && this.routePath !== '/' && this.routePath !== '/connections'
              ? html`
                  <div class="mini-rates mono">
                    <span class="mini-rate-row" style="color:var(--nx-down)">
                      <span aria-hidden="true">↓</span>
                      <span class="rate-slot">${formatRate(appStore.downRate)}</span>
                    </span>
                    <span class="mini-rate-row" style="color:var(--nx-up)">
                      <span aria-hidden="true">↑</span>
                      <span class="rate-slot">${formatRate(appStore.upRate)}</span>
                    </span>
                  </div>
                `
              : ''}

            <div class="theme-segment" role="group" aria-label=${t('theme.label')}>
              ${THEME_OPTIONS.map(
                (opt) => html`
                  <button
                    type="button"
                    class="theme-seg-btn ${appStore.themePref === opt.pref ? 'active' : ''}"
                    aria-pressed=${appStore.themePref === opt.pref ? 'true' : 'false'}
                    aria-label=${t(opt.labelKey)}
                    title=${t(opt.labelKey)}
                    @click=${() => appStore.setTheme(opt.pref)}
                  >
                    ${t(opt.shortKey)}
                  </button>
                `,
              )}
            </div>

            <div class="controls-row">
              <button
                type="button"
                class="sm"
                aria-label=${t('nav.switchLang')}
                title=${t('nav.switchLang')}
                @click=${() => toggleLocale()}
              >
                ${icons.globe()} ${locale === 'zh' ? '中文' : 'EN'}
              </button>
              <button
                type="button"
                class="sm ${appStore.authRequired ? 'danger' : ''}"
                @click=${() => (this.authModalOpen = true)}
              >
                ${icons.lock()} ${t('auth.configure')}
              </button>
            </div>
          </div>
        </aside>

        <main id="main" tabindex="-1">
          ${appStore.authRequired
            ? html`
                <div class="auth-banner" role="alert">
                  <span>${t('auth.banner')}</span>
                  <button type="button" class="primary sm" @click=${() => (this.authModalOpen = true)}>
                    ${icons.lock()} ${t('auth.openConfig')}
                  </button>
                </div>
              `
            : ''}
          ${appStore.restartRequired
            ? html`<div style="margin-bottom:14px">${renderRestartBanner(appStore.restartRequired, appStore.restartReasons)}</div>`
            : ''}
          ${this.globalToast
            ? html`
                <div class="toast ${this.globalToastKind}" role="status" aria-live="polite" style="margin-bottom:14px">
                  <span>${this.globalToast}</span>
                  <button
                    type="button"
                    class="ghost sm"
                    aria-label=${t('common.dismiss')}
                    @click=${() => (this.globalToast = '')}
                  >
                    ${icons.close()}
                  </button>
                </div>
              `
            : ''}
          <router-view .router=${this.router}></router-view>
        </main>
      </div>

      <nexus-auth-modal
        .open=${this.authModalOpen}
        @close=${() => (this.authModalOpen = false)}
      ></nexus-auth-modal>

      <nexus-command-palette
        .open=${this.paletteOpen}
        .initialQuery=${this.paletteQuery}
        @close=${() => {
          this.paletteOpen = false;
          this.paletteQuery = '';
        }}
      ></nexus-command-palette>
    `;
  }
}
