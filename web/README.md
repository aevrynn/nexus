# Nexus Web Console

Lightweight control-plane dashboard built with **pnpm + TypeScript 7 + Vite 8 + Lit + `@elelcode/lit-router`** (Navigation API + URLPattern + View Transitions API).
The management CLI bundles the console. Run `nxc dashboard export <new-directory>` to unpack it. The control plane serves static files without a Node.js runtime.

## Features

- **Multiplexed RFC 6455 WebSocket** shares one `/v1/ws` connection across `metrics`, `connections`, `logs` and `endpoints`. The browser sends credentials in the first frame, reconnects with exponential backoff and restores active subscriptions. Ordinary HTTP GETs provide snapshots.
- The overview adapts to the available panel width. It separates service authorization and reload from outbound selection, route mode, traffic and diagnostics. See the [client workflow](../docs/design-principles/client-experience.md).
- **Full control-plane coverage**: route mode switching (`PUT /v1/mode`), single-outbound and group probes (`POST /v1/outbounds/{tag}/probe`, `POST /v1/groups/{tag}/probe`), live searchable routing rules (`GET /v1/rules`), interactive live DNS query (`GET /v1/dns/query`), FakeIP/DNS/ruleset cache flushing (`POST /v1/cache/fakeip/flush`, `POST /v1/state/clear-cache`), hot reload & restart-required tracking (`POST /v1/reload`, `GET /v1/operations/{id}`), per-component runtime health (`GET /v1/health`, `GET /v1/status`), live log level control (`POST /v1/log-level`), OpenMetrics telemetry (`/metrics`), and [optional SS-2022 metering](#optional-ss-2022-metering).
- **Keyboard shortcuts**: `Ctrl+K` / `Cmd+K` command palette, `1`–`7` switch pages, `/` focuses page search, `R` refreshes active view.

## Development & Build

CI and releases use Node.js 26.15.1 LTS and pnpm 12.31.0. The shared [Web build action](../.github/actions/build-web/action.yml) checks the lockfile and embedded assets.

```bash
cd web
pnpm install
pnpm run typecheck
pnpm test
pnpm run build   # Outputs static assets to web/dist/
pnpm dev         # Local dev server proxying /v1, /metrics, /ssmapi -> http://127.0.0.1:9090
```

## Packaging the console in `nxc`

Refresh the assets in `src/app/tools/` before building the management CLI.

```bash
# From web/:
pnpm run build:embedded
# Or from repo root after pnpm run build:
python3 scripts/embed-web-dashboard.py
```

## Serving from Nexus Control Plane

Create a new directory under a trusted, existing parent. The command refuses to overwrite an existing path. For updates, export to a new location and switch `dashboard-root` to that directory.

```bash
nxc dashboard export /srv/nexus-ui
```

```kdl
control http-listen="127.0.0.1:9090" bearer-token-file="/path/to/token" dashboard-root="/srv/nexus-ui" metrics=#true
```

Use an `nxd` build with `control-http`. Give the service read access to the files and search access to the directories. You can also point `dashboard-root` directly at `web/dist/`. Static files are publicly readable over the control listener. Keep tokens and configuration outside that directory. Omitting `dashboard-root` disables static hosting and leaves the API available.

The console keeps bearer tokens in the current tab’s `sessionStorage`. HTTP requests use the `Authorization: Bearer` header and WebSockets use an initial `auth` frame. Neither places credentials in URLs.

## Optional SS-2022 metering

The console reads `GET /ssmapi/users` and `GET /ssmapi/stats`. The metering panel stays hidden if either request fails. On Linux, add the following to your SS-2022 configuration alongside the existing `control` listener. Merge the library declaration into any existing `libraries` block.

```kdl
libraries {
    library "panel" builtin="ssmapi"
}
services {
    listener-users cache-path="/var/lib/nexus/listener-users-v2.json"
    panel "accounts" {
        control-http "/ssmapi" users=#true
    }
}
```

The host handles authentication and stores the user directory. Keep the cache outside `dashboard-root`. If other clients need `/server/v1`, use `control-http "/server/v1" "/ssmapi" users=#true` to share the same accounts. See the [mount rules](../docs/configuration/services.md#12-listener-users-与-ssmapi) and [cache migration steps](../docs/reference/control-api-streams.md#升级旧缓存) before upgrading. Back up the old cache and carry over each user's remaining allowance. A quota of zero grants unlimited traffic.
