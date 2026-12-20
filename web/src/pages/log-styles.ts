import { css } from 'lit';

export const logStyles = css`
  .filters { display: flex; flex-wrap: wrap; gap: 8px; }
  .filters input { flex: 2 1 220px; min-width: 0; }
  .filters select { flex: 1 1 125px; min-width: 0; text-overflow: ellipsis; }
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
  .log-copy { padding: 3px 6px; border-radius: 6px; color: var(--text-muted); flex-shrink: 0; opacity: 0.75; }
  .log-copy.ok { color: var(--success); opacity: 1; }
  .log-footer {
    flex-wrap: wrap;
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
  .msg { color: var(--text); overflow-wrap: anywhere; min-width: 0; }
  .log-row.sev-err .msg { color: var(--error); }
  @media (max-width: 720px) { .log-row { grid-template-columns: 46px 44px minmax(0, 1fr) auto; } .hide-sm { display: none; } }
`;
