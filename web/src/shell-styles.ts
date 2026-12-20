import { css } from 'lit';

export const shellStyles = css`
  :host {
    display: block;
    min-height: 100dvh;
    background: var(--page);
    color: var(--text);
    font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  }
  .skip-link {
    position: fixed;
    top: -100px;
    left: 12px;
    z-index: 200;
    padding: 8px 14px;
    border-radius: 10px;
    background: var(--primary-solid);
    color: var(--primary-fg);
    font-size: 13px;
    font-weight: 600;
    text-decoration: none;
  }
  .skip-link:focus-visible {
    top: max(12px, env(safe-area-inset-top));
  }
  .shell {
    display: grid;
    grid-template-columns: 232px minmax(0, 1fr);
    min-height: 100dvh;
  }
  aside {
    min-width: 0;
    background: var(--page);
    padding: max(20px, env(safe-area-inset-top)) 14px max(16px, env(safe-area-inset-bottom))
      max(14px, env(safe-area-inset-left));
    display: flex;
    flex-direction: column;
    gap: 12px;
    position: sticky;
    top: 0;
    height: 100dvh;
    overflow-y: auto;
    overscroll-behavior: contain;
  }
  .brand-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 2px 6px;
    gap: 6px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }
  .brand-mark {
    width: 28px;
    height: 28px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .brand-text {
    font-size: 15.5px;
    font-weight: 800;
    letter-spacing: 0.06em;
  }
  .palette-btn {
    width: 100%;
    justify-content: space-between;
    padding: 8px 13px;
    border-radius: 10px;
    background: var(--card);
    border: 1px solid var(--hairline);
    color: var(--text-muted);
    font-size: 12px;
    font-weight: 600;
  }
  .mob-controls {
    display: none;
    align-items: center;
    gap: 4px;
  }
  .mob-btn {
    padding: 5px 9px;
    font-size: 11.5px;
    border-radius: 10px;
  }
  nav {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  nav a {
    position: relative;
    display: flex;
    align-items: center;
    gap: 10px;
    text-decoration: none;
    color: var(--text-secondary);
    padding: 9px 14px;
    border-radius: 12px;
    font-size: 13.5px;
    font-weight: 500;
    transition:
      background 140ms ease-out,
      color 140ms ease-out,
      transform 120ms cubic-bezier(0.23, 1, 0.32, 1);
  }
  nav a.active {
    background: var(--primary-soft);
    color: var(--primary-text);
    font-weight: 700;
  }
  nav a.active::before {
    content: '';
    position: absolute;
    left: 0;
    top: 50%;
    transform: translateY(-50%);
    width: 3px;
    height: 18px;
    border-radius: 2px;
    background: var(--primary);
  }
  .sidebar-foot {
    margin-top: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding-top: 12px;
    border-top: 1px solid var(--hairline);
  }
  .mini-rates {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 10px 12px;
    border-radius: 12px;
    background: var(--card);
    border: 1px solid var(--hairline);
    font-size: 11.5px;
  }
  .mini-rate-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .theme-segment {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 3px;
    background: var(--tone);
    border: 1px solid var(--hairline);
    border-radius: 12px;
    padding: 3px;
  }
  button.theme-seg-btn {
    min-width: 0;
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-secondary);
    border-radius: 9px;
    padding: 5px 2px;
    font-size: 11px;
    font-weight: 600;
    min-height: 28px;
    white-space: nowrap;
  }
  button.theme-seg-btn.active {
    background: var(--card);
    color: var(--text);
    border-color: var(--hairline);
  }
  .controls-row {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 6px;
  }
  .controls-row button {
    padding: 7px 8px;
    font-size: 11.5px;
    border-radius: 10px;
    background: var(--card);
    border: 1px solid var(--hairline);
  }
  main {
    padding: 20px max(24px, env(safe-area-inset-right)) max(28px, env(safe-area-inset-bottom)) 16px;
    max-width: 1220px;
    width: 100%;
    margin: 0 auto;
    min-width: 0;
  }
  main:focus:not(:focus-visible) {
    outline: none;
  }
  .auth-banner {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 16px;
    padding: 12px 16px;
    border-radius: 12px;
    background: var(--warn-soft);
    border: 1px solid var(--warn-border);
    color: var(--warn);
    font-size: 13px;
    font-weight: 600;
  }
  @media (hover: hover) and (pointer: fine) {
    .palette-btn:hover:not(:disabled) {
      background: var(--tone);
      color: var(--text);
    }
    nav a:hover:not(.active) {
      background: var(--tone);
      color: var(--text);
    }
    button.theme-seg-btn:hover:not(:disabled):not(.active) {
      background: var(--inset);
      color: var(--text);
    }
    button.theme-seg-btn.active:hover:not(:disabled) {
      background: var(--card);
    }
    .controls-row button:hover:not(:disabled) {
      background: var(--tone);
    }
  }
  @media (pointer: coarse) {
    nav a,
    button.theme-seg-btn,
    .mob-btn {
      min-height: 44px;
    }
    .mob-btn,
    button.theme-seg-btn {
      min-width: 44px;
    }
  }
  @media (max-width: 860px) {
    .shell {
      grid-template-columns: minmax(0, 1fr);
      grid-template-rows: auto 1fr;
    }
    aside {
      position: sticky;
      top: 0;
      height: auto;
      overflow-y: visible;
      z-index: 30;
      border-bottom: 1px solid var(--hairline);
      padding: max(8px, env(safe-area-inset-top)) max(12px, env(safe-area-inset-right)) 8px
        max(12px, env(safe-area-inset-left));
      gap: 8px;
    }
    .brand-row {
      padding: 0 2px;
    }
    .brand-row .row {
      justify-content: flex-end;
    }
    .mob-controls button.mob-btn {
      padding-inline: 7px;
    }
    .palette-btn,
    .sidebar-foot {
      display: none;
    }
    .mob-controls {
      display: inline-flex;
    }
    nav {
      flex-direction: row;
      overflow-x: auto;
      overscroll-behavior: contain;
      scrollbar-width: none;
    }
    nav::-webkit-scrollbar {
      display: none;
    }
    nav a {
      flex-shrink: 0;
      padding: 7px 13px;
      white-space: nowrap;
      font-size: 13px;
    }
    nav a.active::before {
      left: 50%;
      top: auto;
      bottom: 2px;
      transform: translateX(-50%);
      width: 20px;
      height: 2px;
      border-radius: 1px;
    }
    main {
      padding: 14px max(14px, env(safe-area-inset-right))
        max(22px, env(safe-area-inset-bottom)) max(14px, env(safe-area-inset-left));
    }
  }
  @media (max-width: 455px) {
    .brand-text { display: none; }
  }
  @media (max-width: 365px) {
    .brand-row .badge { max-width: 7em; overflow-wrap: anywhere; }
    .mob-controls { gap: 2px; }
    .mob-controls button.mob-btn { padding-inline: 5px; }
  }
`;
