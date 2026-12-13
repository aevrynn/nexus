# Nexus Web Console

Lightweight control-plane dashboard built with **pnpm + TypeScript 7 + Vite 8 + Lit + `@elelcode/lit-router`** (Navigation API + URLPattern + View Transitions API).
Static build artifacts (`web/dist/`) can be embedded directly into the Nexus Core binary (enabled explicitly via `dashboard-root="embedded"`) or served from a custom directory via `control dashboard-root="/abs/path"` with zero runtime Node dependency.

## Features

- **Multiplexed RFC 6455 WebSocket + SSE fallback**: prefers single-connection `/v1/ws` (`metrics`, `connections`, `logs`) with browser first-frame auth (`{"type":"auth","token":"..."}`, never `?token=` in URL), and transparently falls back to `fetch` `ReadableStream` SSE (`/v1/status?stream=1`, `/v1/connections?stream=1`, `/v1/logs?stream=1`) + polling.
- **Sage-Neutral `1+2` border-first design system** (`~76.4 KiB <= 80 KiB` embedded gzip bundle including `@elelcode/lit-router`) with redesigned inline SVG brand icon & favicon, persisted Auto / Daylight / Obsidian / Amber themes, WCAG AA `--error-solid` & contrast tokens, concentric radii (`16/12/10/9`), per-row log copy, and bilingual **EN / 中文** switching.
- **Full control-plane coverage**: route mode switching (`PUT /v1/mode`), single-outbound and group probes (`POST /v1/outbounds/{tag}/probe`, `POST /v1/groups/{tag}/probe`), live searchable routing rules (`GET /v1/rules`), interactive live DNS query (`GET /v1/dns/query`), FakeIP/DNS/ruleset cache flushing (`POST /v1/cache/fakeip/flush`, `POST /v1/state/clear-cache`), hot reload & restart-required tracking (`POST /v1/reload`, `GET /v1/operations/{id}`), per-component runtime health (`GET /v1/health`, `GET /v1/status`), live log level control (`POST /v1/log-level`), OpenMetrics telemetry (`/metrics`), and `ssmapi` metering.
- **Keyboard shortcuts**: `Ctrl+K` / `Cmd+K` command palette, `1`–`7` switch pages, `/` focuses page search, `R` refreshes active view.

## Development & Build

```bash
cd web
pnpm install
pnpm run typecheck
pnpm test
pnpm run build   # Outputs static assets to web/dist/
pnpm dev         # Local dev server proxying /v1, /metrics, /ssmapi -> http://127.0.0.1:9090
```

## Syncing Embedded Core Assets

After rebuilding `web/dist/`, refresh the built-in Core dashboard bundle with:

```bash
# From web/:
pnpm run build:embedded
# Or from repo root after pnpm run build:
python3 scripts/embed-web-dashboard.py
```

## Serving from Nexus Control Plane

Web UI hosting is **explicitly opted in** via `dashboard-root`:

- Omitting `dashboard-root` exposes `/v1/*` (and `/metrics`/`/ssmapi` when enabled) only — requests to `/` return normal `404 Not Found` JSON (or `401 Unauthorized` when bearer auth is required).
- Setting `dashboard-root="embedded"` serves the built-in `#embed` Web Console (requires the `control-http` build feature; builds without it, such as `control-http-json`, fail closed at startup). Pre-compressed embedded assets (such as the JavaScript bundle) are served with `Content-Encoding: gzip` and `Vary: Accept-Encoding` (compatible with all modern browsers and `curl --compressed`, with zero runtime `zlib` dependency in Core); requests whose `Accept-Encoding` header explicitly excludes `gzip` (e.g. `identity` or `gzip;q=0`) receive `406 Not Acceptable`.
- Setting `dashboard-root="/path/to/web/dist"` serves an external static directory instead.

```kdl
# Serve built-in embedded Web Console explicitly:
control http-listen="127.0.0.1:9090" bearer-token-file="/path/to/token" dashboard-root="embedded" metrics=#true
# Or serve an external static build directory:
# control http-listen="127.0.0.1:9090" bearer-token-file="/path/to/token" dashboard-root="/path/to/web/dist" metrics=#true
```

Bearer tokens are sent strictly via the `Authorization: Bearer` HTTP header and stored only in the current tab's `sessionStorage` (never passed in URL query strings).
