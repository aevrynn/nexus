import { css } from 'lit';
export { themeVarsCss } from './theme.ts';

export const sharedStyles = css`
  *, *::before, *::after { box-sizing: border-box; }
  :host {
    display: block; color: var(--text); caret-color: var(--primary);
    scrollbar-width: thin; scrollbar-color: var(--hairline-strong) transparent;
  }
  ::selection { background: var(--primary-soft); color: var(--text); }
  .list-pages {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    flex-wrap: wrap; padding: 10px 14px; border-bottom: 1px solid var(--hairline);
    font-size: 12px; color: var(--text-secondary);
  }
  @media (max-width: 640px) { .list-pages button { min-height: 44px; min-width: 44px; } }
  .page { display: flex; flex-direction: column; gap: 16px; }
  .page-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
  .bento-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
  .bento-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
  @media (max-width: 900px) {
    .bento-2 { grid-template-columns: 1fr; }
    .bento-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  .card { background: var(--card); border: 1px solid var(--hairline); border-radius: 16px; padding: 18px 20px; }
  .bento-panel { background: var(--card); border: 1px solid var(--hairline); border-radius: 16px; padding: 20px 22px; }
  .bento-bar { background: var(--card); border: 1px solid var(--hairline); border-radius: 16px; padding: 14px 16px; }
  .kpi-card {
    background: var(--card); border: 1px solid var(--hairline); border-radius: 16px;
    padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0;
  }
  .kpi-label {
    font-size: 12px; font-weight: 700; color: var(--text-secondary);
    display: inline-flex; align-items: center; gap: 6px;
  }
  .kpi-value {
    font-size: 22px; font-weight: 800; letter-spacing: -0.025em; line-height: 1.15;
    color: var(--text); font-variant-numeric: tabular-nums;
  }
  .kpi-sub { font-size: 11.5px; color: var(--text-muted); font-variant-numeric: tabular-nums; }
  .tonal-inset { background: var(--tone); border: 1px solid var(--hairline); border-radius: 12px; padding: 14px 16px; }
  @media (max-width: 640px) {
    .bento-panel { padding: 16px 18px; }
    .kpi-card { padding: 14px 15px; }
    .kpi-value { font-size: 19px; }
  }
  .row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .between { justify-content: space-between; }
  .nowrap { flex-wrap: nowrap; }
  .col { display: flex; flex-direction: column; gap: 10px; }
  h1 {
    margin: 0;
    font-size: 22px;
    font-weight: 800;
    letter-spacing: -0.02em;
    text-wrap: balance;
    scroll-margin-top: 16px;
  }
  h2,
  h3 {
    margin: 0;
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-secondary);
    scroll-margin-top: 16px;
  }
  .tabular {
    font-variant-numeric: tabular-nums;
  }
  .rate-slot {
    display: inline-block;
    min-width: 12ch;
    text-align: right;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  .muted {
    color: var(--text-muted);
    font-size: 12.5px;
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace;
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }
  .truncate {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  button,
  a,
  .chip,
  .badge {
    -webkit-tap-highlight-color: transparent;
    touch-action: manipulation;
    user-select: none;
  }
  button {
    appearance: none;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    border: 1px solid var(--control-border);
    background: var(--tone);
    color: var(--text);
    border-radius: 10px;
    padding: 8px 14px;
    font-size: 12.5px;
    font-weight: 600;
    line-height: 1.2;
    cursor: pointer;
    transition:
      background 140ms ease-out,
      border-color 140ms ease-out,
      color 140ms ease-out,
      transform 120ms cubic-bezier(0.23, 1, 0.32, 1);
    font-family: inherit;
  }
  button:active:not(:disabled),
  .chip:active {
    transform: scale(0.97);
  }
  button:focus-visible,
  a:focus-visible,
  input:focus-visible,
  select:focus-visible,
  [tabindex]:focus-visible {
    outline: 2px solid var(--primary);
    outline-offset: 2px;
  }
  button.primary {
    background: var(--primary-solid);
    border-color: transparent;
    color: var(--primary-fg);
  }
  button.danger {
    color: #ffffff;
    border-color: transparent;
    background: var(--error-solid);
  }
  button.warn {
    color: var(--warn);
    border-color: var(--warn-border);
    background: var(--warn-soft);
  }
  button.ghost {
    background: transparent;
    border-color: transparent;
    color: var(--text-secondary);
  }
  button.sm {
    padding: 6px 12px;
    font-size: 12px;
    border-radius: 10px;
  }
  button:disabled {
    opacity: 0.48;
    cursor: not-allowed;
  }
  input,
  select {
    border: 1px solid var(--control-border);
    background: var(--tone);
    color: var(--text);
    border-radius: 10px;
    padding: 8px 14px;
    font-size: 13px;
    font-family: inherit;
    transition:
      border-color 140ms ease-out,
      background 140ms ease-out;
  }
  option {
    background: var(--card);
    color: var(--text);
  }
  input::placeholder {
    color: var(--text-muted);
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 6px 12px;
    border-radius: 9px;
    font-size: 12px;
    font-weight: 600;
    border: 1px solid var(--control-border);
    background: var(--tone);
    color: var(--text-secondary);
    cursor: pointer;
    transition:
      background 140ms ease-out,
      border-color 140ms ease-out,
      color 140ms ease-out,
      transform 120ms cubic-bezier(0.23, 1, 0.32, 1);
  }
  .chip.active {
    background: var(--primary-soft);
    border-color: var(--primary-border);
    color: var(--primary-text);
    font-weight: 700;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: 9px;
    font-size: 11px;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
    background: var(--tone);
    border: 1px solid transparent;
    color: var(--text-secondary);
    white-space: nowrap;
  }
  .badge.ok,
  .badge.lat-fast {
    color: var(--nx-lat-fast-fg);
    background: var(--nx-lat-fast-bg);
  }
  .badge.lat-good {
    color: var(--nx-lat-good-fg);
    background: var(--nx-lat-good-bg);
  }
  .badge.warn,
  .badge.lat-mid {
    color: var(--nx-lat-mid-fg);
    background: var(--nx-lat-mid-bg);
  }
  .badge.lat-slow {
    color: var(--nx-lat-slow-fg);
    background: var(--nx-lat-slow-bg);
  }
  .badge.err,
  .badge.lat-down {
    color: var(--nx-lat-down-fg);
    background: var(--nx-lat-down-bg);
  }
  .badge.lat-unprobed {
    color: var(--nx-lat-unprobed-fg);
    background: var(--nx-lat-unprobed-bg);
  }
  .badge.accent {
    color: var(--primary-text);
    background: var(--primary-soft);
  }
  .lat-fast {
    color: var(--nx-lat-fast-fg);
  }
  .lat-good {
    color: var(--nx-lat-good-fg);
  }
  .lat-mid {
    color: var(--nx-lat-mid-fg);
  }
  .lat-slow {
    color: var(--nx-lat-slow-fg);
  }
  .lat-down {
    color: var(--nx-lat-down-fg);
  }
  .lat-unprobed {
    color: var(--nx-lat-unprobed-fg);
  }
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: currentColor;
    display: inline-block;
    flex-shrink: 0;
  }
  .toast {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 14px;
    border-radius: 12px;
    font-size: 13px;
    font-weight: 600;
    border: 1px solid var(--hairline);
    background: var(--card);
  }
  .toast.ok {
    border-color: var(--success-border);
    background: var(--success-soft);
    color: var(--success);
  }
  .toast.warn {
    border-color: var(--warn-border);
    background: var(--warn-soft);
    color: var(--warn);
  }
  .toast.err {
    border-color: var(--error-border);
    background: var(--error-soft);
    color: var(--error);
  }
  .empty-state {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 10px;
    text-align: center;
    padding: 28px 16px;
    color: var(--text-muted);
    font-size: 13px;
  }
  @media (hover: hover) and (pointer: fine) {
    button:hover:not(:disabled) {
      background: var(--inset);
    }
    button.primary:hover:not(:disabled) {
      background: var(--primary-hover);
    }
    button.danger:hover:not(:disabled) {
      background: #b91c1c;
    }
    button.warn:hover:not(:disabled) {
      background: var(--warn-soft);
      border-color: var(--warn);
    }
    button.ghost:hover:not(:disabled) {
      background: var(--tone);
      color: var(--text);
    }
    .chip:hover:not(.active) {
      background: var(--inset);
      color: var(--text);
    }
  }
  @media (pointer: coarse) {
    input,
    select {
      font-size: 16px;
      min-height: 44px;
    }
    button,
    .chip {
      min-height: 44px;
    }
    button.ghost.sm,
    button[aria-label] {
      min-width: 44px;
      min-height: 44px;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    *,
    *::before,
    *::after {
      animation-duration: 0.01ms !important;
      animation-iteration-count: 1 !important;
      transition-duration: 0.01ms !important;
      scroll-behavior: auto !important;
    }
  }
`;
