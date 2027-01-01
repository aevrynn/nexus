# Workspace, host configuration and runtime inputs

Nexus separates user-portable proxy configuration from platform-specific host runtime bindings so Desktop, Mobile, and headless CLI deployments can share one library format without mutating user profiles in place.

The desktop GUI calls the [configuration library](../../src/app/provider/) directly. Linux packages ship `nxd` for `run`, `check` and `version`, and an optional `nxc` for management commands and `version`. The examples below use Linux executable names. Use `nxd` in place of `nxc` on macOS, Windows and combined development builds. See the [forwarding boundary](../decisions/0009-forwarding-core.md).

## 1. Portable settings and host bindings

| Layer | Responsibility | Portability | Logical / Materialized Unit |
|---|---|---|---|
| **1. Nodes & Subscriptions** | Individual outbound proxy definitions and subscription metadata | 100% portable | SQLite `outbounds` / `subscriptions` (or standalone `nodes/<id>.kdl`), `secrets/<id>.secret` (`0600`) |
| **2. Routing Presets** | Traffic matching rules, rule-set references, default outbound | 100% portable | SQLite `routing_schemes` & `workspace_meta` (`rule_sets`) (or standalone `routings/<id>.kdl`) |
| **3. DNS Presets** | Upstream DNS servers, DNS rules, FakeIP / cache policy | 100% portable | SQLite `workspace_meta` (`dns`) (or standalone `dns/<id>.kdl`) |
| **4. Custom Profiles** | Complete hand-authored full KDL configurations | 100% portable | SQLite `raw_configs` (or read-only `custom/<id>.kdl`) |
| **Host Layer** | Platform inbounds (`mixed`/`socks5`/`http`/`tun`), `state`, `control` (`socket` / `http-listen`), `log`, `workers`, `memory-watchdog`, `shutdown-grace-ms`, `sessions-per-listener`, `tcp-splice-pipes`, `ntp` | Host-specific | Ephemeral `runtime/` fragments or `runtime/host-override.kdl` |

Key architectural invariants:
- A `node_list` refresh replaces the feed's outbounds and reconciles references. A `full_config` refresh also updates the feed's imported graph or raw KDL. Host settings remain local.
- Custom profiles under `custom/<id>.kdl` are never mutated on disk to inject `device-fd`, control sockets, or runtime outbound modes.
- Live `rule` / `global` / `direct` outbound-mode switching uses the Control API (`mode` command) rather than rewriting KDL files.
- The [provider package](../../src/app/provider/) handles share URIs, `.ovpn` profiles and third-party subscription feeds. It produces native KDL for the [configuration parser](../../src/app/config/). `nxc convert-config` exposes this conversion for scripts.

## 2. Core CLI Primitives

### 2.1 Directory Composition (`--config-dir` / `-C`)
`nxd run` and `nxd check` load all non-hidden `*.kdl` files from a directory in lexicographical order and validate that top-level singletons and named inbound/outbound tags are not duplicated across fragments.

An optional `--config-dir` deployment can split its runtime inputs into these files. GUI clients can also stage a single composed KDL file.
- `00-host.kdl` — `workers`, `state`, `control` (`socket` / `http-listen`), `log`, process singletons (`memory-watchdog`, `shutdown-grace-ms`, `sessions-per-listener`, `tcp-splice-pipes`, `ntp`)
- `10-inbounds.kdl` — host-managed listeners (`mixed`/`socks5`/`http` and/or platform `tun`)
- `20-dns.kdl` — selected DNS preset
- `30-outbounds.kdl` — `direct`, `block`, active subscription/group nodes, and `outbounds { selector "proxy" { ... } }` with `selected "<active_node_id>"`
- `40-routing.kdl` — selected Routing preset

### 2.2 AST Host Override (`--host-override <file>`)
Custom profiles (and optionally `--config-dir` trees) compose with a host-generated `host-override.kdl` via `cli::read_config_source(path, is_directory, host_override_path)` using the KDL 2.0 AST (`glaze::read_kdl` / `glaze::write_kdl`):

```kdl
host-override {
    strip-tun #true
    strip-inbounds #false
}
state { directory "/var/lib/nexus"; }
control socket="/run/nexus/control.sock"
inbounds {
    tun "android-tun" {
        device-fd 3
        mtu 1500
    }
}
```

Merge semantics (strictly AST-level, zero regex rewriting):
1. **`host-override { ... }` directives** (stripped from the merged output):
   - `strip-tun #true`: removes all TUN inbounds from the base document's `inbounds { ... }` block.
   - `strip-inbounds #true`: removes all base inbounds from `inbounds { ... }`.
   - Unknown directives or non-boolean arguments fail validation.
2. **Top-level singletons**: `workers`, `state`, `control`, `log`, `certificate`, `memory-watchdog`, `shutdown-grace-ms`, `sessions-per-listener`, `tcp-splice-pipes`, and `ntp` in `host-override.kdl` replace matching base singletons in place or append when absent.
3. **Inbound merging**:
   - Any TUN inbound in `host-override.kdl` automatically strips pre-existing base TUN inbounds before insertion (regardless of `host-override { strip-tun ... }` directive order).
   - An override inbound whose name matches a base inbound replaces it in place; otherwise it appends into the base `inbounds { ... }` container (creating `inbounds { ... }` if absent).
   - Empty `inbounds { }` blocks left after stripping are removed cleanly.
4. `nxd run` accepts `--host-override` before or after `--config` or `--config-dir`. When the service rereads its configuration it also reapplies the configured override.

### 2.3 Validation & Staged Effective KDL (`nxd check --print-merged`)
```sh
nxd check [--config|-c <file> | --config-dir|-C <dir>] [--host-override <file>] [--print-merged]
```
The runtime merges host overrides, validates native KDL, loads rule files and compiles routes for each applicable inbound. Both `run` and `check` reject provider manifests. Expand `proxy-providers` and group `use` with [`nxc provider sync` or `watch`](../reference/cli.md#4-节点提供源-provider) first. On Linux, `--reload` checks the fingerprint of the published configuration against the input the service reads. Apply any override during publication so that both inputs match.

- A successful check prints `configuration valid` by default.
- With `--print-merged`: writes ONLY the validated merged KDL to `stdout` on exit `0` (enabling privileged TUN helpers with pinned runtime directories to stage `00-effective.kdl` without re-prompting for elevation; `desktop/src/tun_helper_kdl_stage.cpp` enforces a strict KDL staging sandbox rejecting privileged blocks at top/nested depth, raw/multi-line strings, line continuations, type annotations, `\r`/`\v`/`\f` newline/nesting bypasses, and secret/filesystem path directives outside pinned `secrets_dir`/`workdir`).

### 2.4 Structured Node Import (`nxc convert-config --emit-nodes-json`)
```sh
nxc convert-config --emit-nodes-json \
  [--from <format>] \
  [--secrets-dir <dir>] [--include <re>] [--exclude <re>] [--tag-prefix <p>] \
  [-o <output>] <input|->
```
Parses share URIs, base64 lists, or external subscription documents through `provider::parse_subscription` + `provider::apply_filter` + `provider::emit_outbound_kdl`, writes credentials atomically with mode `0600` inside `--secrets-dir` when specified, emits warnings exclusively to `stderr`, and writes strict RFC 8259 JSON to `stdout`:

```json
{
  "nodes": [
    {
      "tag": "hk-edge-1",
      "protocol": "vless",
      "host": "198.51.100.10",
      "port": 443,
      "secret_file": "/path/to/secrets/hk-edge-1-uuid.secret",
      "secret_files": ["/path/to/secrets/hk-edge-1-uuid.secret"],
      "kdl": "outbound \"hk-edge-1\" type=\"vless\" {\n  server host=\"198.51.100.10\" port=443\n...\n}\n"
    }
  ]
}
```

Each node's `kdl` is dedented to a standalone top-level `outbound` (or `endpoint`, for L3 protocols such as `wireguard`/`tailscale`/`openvpn-client`/`openconnect`/`masque-client`) block ready to save directly into `nodes/<id>.kdl`. Multi-secret protocols (`tuic`, `wireguard`, `openvpn-client`, `hysteria2` with salamander) populate all written `0600` credential paths in `secret_files` (with `secret_file` retaining the first path), and any node that fails validation removes partially written secrets before returning.

## 3. Unified Client SQLite 3 (WAL) Storage Schema (`v2`, `nexus-client.db`)

Each client uses a local SQLite database (`nexus-client.db`, WAL, `PRAGMA user_version = 2`) for workspace entities, telemetry, traffic history and non-secret host preferences. GUI clients can pass JSON directly to native functions for composition and sync. Those calls do not require temporary `workspace.json` or `host.json` files.

### 3.1 Connection PRAGMAs
Every client opens `nexus-client.db` (mode `0600` on POSIX) with:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
PRAGMA mmap_size = 0;
PRAGMA cache_size = -2000;
```
When hiding to tray or backgrounding, clients execute `PRAGMA shrink_memory; PRAGMA wal_checkpoint(PASSIVE);` alongside OS heap reclamation (`malloc_trim(0)` on Linux glibc, `_heapmin()` + `SetProcessWorkingSetSize` on Windows, `malloc_zone_pressure_relief` on macOS).

### 3.2 Workspace v2 Tables (Normalized Entity Tables + Vertical Split)
1. **`subscriptions`** — `(id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, url TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, sort_order INTEGER NOT NULL DEFAULT 0, payload_json TEXT NOT NULL, updated_at INTEGER NOT NULL DEFAULT 0)`
2. **`outbounds`** & **`outbound_payloads`** — leaf physical dialers (`protocol` or `custom_kdl`) with indexed metadata (`subscription_id`, `protocol`, `pinned`, `sort_order`) and vertical-split `payload_json` automatically pruned via `ON DELETE CASCADE`.
3. **`groups`** — outbound policy groups (`selector`, `url-test`, `fallback`, `load-balance`) with static members, subscription regex filters, probe parameters, and `selected_target`.
4. **`routing_schemes`** — named ordered rule tables (`as-is` / `ip-if-non-match` / `ip-on-demand`), orthogonal to Core's runtime `Rule | Global | Direct` mode.
5. **`raw_configs`** — complete hand-authored or subscription-provided raw KDL documents isolated under `Settings → Advanced`.
6. **`workspace_meta`** — `(key TEXT PRIMARY KEY, value_json TEXT NOT NULL)` storing `schema_version = 2`, `active_config_mode`, `active_routing_scheme_id`, `dns`, `rule_sets` (reusable local/remote rule-set assets referenced by routing schemes and DNS rules), `revision`, and `updated_at_ms`.
7. **`node_telemetry`**, **`traffic_ledger`**, and **`host_kv`** — strictly host-local tables for latency measurements, hourly byte counters, and non-secret host settings (10 tables total across all three clients); **NEVER** serialized into portable `workspace.json` or synced across devices.

### 3.3 Credential Isolation Invariant
- WebDAV passwords, E2EE sync passphrases, and local proxy passwords **MUST NEVER** be stored in SQLite (`host_kv` or any table) or in portable `workspace.json`.
- Desktop stores credentials separately from the database. Android protects saved passwords and sync passphrases with Android Keystore and serializes workspace changes with `withWorkspaceLock`. Apple uses Keychain and cleans up temporary secret files after export or restore.

## 4. Shared workspace compiler (`v2`)

Clients keep portable workspace data and host settings separate. The `workspace.json` and `host.json` names below describe the two JSON inputs. A client can serialize its current state in memory and pass it directly to the compiler. A CLI caller can supply files. The compiler resolves detours and group references, prepares managed secrets, generates routing and DNS policy, and parses the resulting KDL.

### 4.1 Client entry points

| Caller | In-process configuration path | Forwarding path |
| --- | --- | --- |
| Slint desktop (`nxui`) | [C++ workspace calls](../../desktop/src/gui/workspace_recompose.cpp) to `app-provider` | [Service supervisor](../../desktop/src/core_supervisor.cpp) checks and launches the bundled `nxd` runtime, or [attaches to a local `nxd` service](../../desktop/src/control_config.cpp) without taking ownership of its process. |
| Android | [WorkspaceNative](../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/workspace/WorkspaceNative.kt) passes UTF-8 bytes through [JNI](../../mcpp/android-client/jni.cpp) to `libnexus_workspace.so`. | `NexusVpnService` starts `libnxd.so` as a separate executable with 15 APK-bundled `libnxd-*.so` modules. |
| macOS SwiftUI | [Swift bindings](../../apple/Sources/NexusCoreBridge/EmbeddedCoreCAPIHooks.swift) resolve the workspace C API. The release app bundles `Contents/Frameworks/libnexus_workspace.dylib`. | `Contents/Helpers/nxd` or the installed privileged service handles forwarding. |
| iOS | The host calls workspace symbols in the embedded framework. | The packet tunnel extension runs the embedded forwarding runtime. |

Slint and Android also call [app-policy](../../src/app/policy/) to explain a route from a draft or an isolated snapshot. The binding returns the action, selected outbound, DNS decision and zero-based rule index. CLI flags, formatting and assertions stay in [rule_explain.cpp](../../src/app/tools/rule_explain.cpp).

Workspace operations do not start a management command when the native library is missing. In-process KDL validation checks the generated document. The runtime still needs to load referenced resources and prepare the active configuration.

- **Optional CLI for scripts**
  ```sh
  nxc workspace compose \
    --workspace <workspace.json> --host <host.json> --secrets-dir <dir> \
    [--emit-kdl <out.kdl>] [--json-result]
  ```
  With `--json-result`, the command writes UTF-8 JSON to `stdout`. A successful result can look like this.
  ```json
  {"ok":true,"active_tag":"proxy","selector_tag":"proxy","selector_members":["HK-Edge","JP-Edge"],"warnings":[],"errors":[],"secret_files":["/path/to/secrets/vless-uuid-....secret"],"kdl":"..."}
  ```
  For raw KDL, scripts can use `nxc workspace compose --host-override --raw-kdl <file.kdl> --host <host.json> [--secrets-dir <dir>] [--workspace <workspace.json>] [--untrusted] [--override-dns]`. Clients call the corresponding library function.
- **[Workspace C API](../../include/nexus/core_c_api.h)** implemented in [workspace_c_api.cpp](../../src/app/client/workspace_c_api.cpp)
  ```c
  int nexus_core_compose_workspace(
      const char* workspace_json, const char* host_json,
      const char* secrets_dir, const char* active_profile_id,
      char* out_buf, size_t out_cap, size_t* out_len,
      char* err_buf, size_t err_cap);
  ```
  The compose, raw override and refresh functions return `-4` when the caller needs a larger buffer. `*out_len` excludes the terminating NUL. Allocate at least `*out_len + 1` bytes. A successful call returns `0`, invalid arguments return `-1`, and composition or validation failures return `-2`.

### 4.2 Layer 1 (`workspace.json`, `schema_version: 2`) & Layer 3 (`host.json`, `schema_version: 2`)
- **`workspace.json`** (100% portable; zero host ports, OS proxy settings, per-app split-tunnel host flags, or telemetry):
  - `outbounds[]`: physical leaf dialers (`protocol` or `custom_kdl`) with optional leaf-to-leaf `detour_target` chaining (cycle-checked).
  - `groups[]` combines `static_members[]` and subscription `filters[]` for each policy group (`selector`, `url-test`, `fallback`, `load-balance`). Array position defines group order. SQLite stores that position in its `groups.sort_order` column. Only individual outbounds carry a `sort_order` field in workspace JSON.
  - `subscriptions[]` stores `node_list` or `full_config` feeds, filters and the optional `default_detour_target`. The `usage` object holds upload, download, total bytes, expiry and profile title. Refresh runs on request. A feed's suggested update interval, portal URL and support URL are ignored. Remote rule sets keep their own `update_interval_ms`.
  - `routing_schemes[]`: named ordered rule tables with `scope` (`both`/`routing_only`/`dns_only`), `target` (`direct`/`block`/<outbound_id>/<group_id>), domain/IP/rule-set/port/network/protocol predicates, platform-scoped `desktop_process[]` and `android_packages[]`, and `tls_fragment`.
  - `dns`: `simple` (auto-derived bootstrap/direct/remote servers, FakeIP IPv4/IPv6 pools, `block_aaaa`, `block_svcb_https`, underscore `strategy`, `ProtectDomainList` loop prevention, routing-to-DNS split coupling) or `raw_kdl`.
  - `rule_sets[]`: local or remote rule-set registry (emitted only when referenced).
  - `raw_configs[]`: full manual or subscription KDL documents (`Settings → Advanced`), sandboxed when `untrusted: true` and excluded from portable share bundles.
- **`host.json`** (`schema_version: 2`, host-only, never synced; unknown UI-only keys ignored by Core):
  - Common: `platform` (`desktop-linux`, `desktop-windows`, `desktop-macos`, `android`, `ios`), `log_level`, `log_file`, `workers` (default `1`, integer `>= 1`, clamped to host parallelism `H` at parse time with startup warning), `workers_spec` (optional `"auto"`, `"max"`, `"max-<K>"`, `"auto-<K>"`), `workers_max` (optional integer `>= 1`), `state_dir`, `cache_dir`, `control_socket`, `control_http_listen`, `control_bearer_file`, `ca_file`, `dns_listen`, `auto_detect_interface`, `find_process`, `max_emitted_outbounds` (default `2048`, `0` = unbounded; iOS NetworkExtension uses a lower safety default when unset).
  - `inbounds[]` (required, non-empty canonical array of `mixed` / `socks5` / `http` / `tun` entries with explicit listen address, optional `0600` password auth, MTU, CIDRs, `auto_route`, `strict_route`, `route_exclude`, `udp_mapping`, and `udp_filtering`).
  - `desktop`: physical bind options (`bind_interface`, `inet4_bind_address`, `inet6_bind_address`).
  - `android`: `protect_socket_path` (propagated to `direct`, non-detoured physical outbounds, and explicit `detour="direct"` on direct encrypted DNS) and `dns_listen`.

### 4.3 Compiler Guarantees
1. **Fail-Closed Detour & DAG Validation**: missing/deleted/cyclic `detour_target` hops, group-targeted detours, and malformed `raw_configs` fail compilation cleanly with zero newly created secret files left behind.
2. **Zero-Compromise TLS**: never emits `verify #false`; supports system CA store, `host.ca_file`, per-node `0600` `ca_pem`, `cert_sha256` pins, Reality base64url/hex public keys, and QUIC ECH; skips/rejects unsupported obsolete ciphers and protocols with explicit diagnostics.
3. **Canonical `proxy` Group & Live Switch**: emits the canonical `proxy` selector and user-defined groups so Desktop and Mobile clients can switch nodes live via `PUT /v1/groups/{tag}` without restarting TUN.
4. **Platform Isolation**: `desktop_process` predicates are emitted only on `desktop-*` hosts; `android_packages` predicates are emitted only on `android` hosts.
5. **In-memory verification** uses `config::parse_kdl`. A rejected draft does not replace the active runtime configuration.

## 5. Platform Host Settings Isolation

- The Slint desktop stores listener ports, LAN access, TUN settings and runtime mode locally. The supervisor stages and checks the generated KDL under the desktop data directory.
- Android keeps VPN mode, app exclusions, MTU and local ports in host settings. [AndroidStoragePaths](../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/model/AndroidStoragePaths.kt) places runtime KDL under `filesDir/nexus-app/data/runtime/` and short IPC socket paths under `noBackupFilesDir`.

## 6. Cross-Device E2EE Sync, Portable Share & UDP Probes

Command names in this section identify the scripting interface. GUI clients use the native calls described above.

### 6.1 Portable `nexus://share/v1/` Bundle
- **Format**: `nexus://share/v1/<base64url-unpadded-json>` carrying a strict `schema_version: 2` bundle: `{"schema_version":2,"kind":"bundle","outbounds":[...],"groups":[...],"root_ids":["ob_1"]}`.
- `nxc workspace export-share` transitively collects selected `outbounds[]` and `groups[]`, remaps IDs to portable identifiers, rewrites non-empty subscription filters to `"self"`, strips `subscription_id`, and rejects `raw_configs` (both direct and transitive).
- `nxc workspace import-share` enforces `schema_version == 2`, decoded size `<= 256 KiB`, valid UTF-8, zero `raw_configs`, zero DAG/detour cycles, rejects privileged endpoint fields (`ts_state_dir`, `endpoint_system`, `endpoint_interface_name`), allocates fresh collision-free IDs, binds `"self"` to optional `--subscription-id`, and writes `--out-workspace` atomically with mode `0600`.

### 6.2 E2EE Sync Envelope (`nexus-sync-v1` / `nexus-workspace-v2.enc`)

All clients use a single encrypted payload. It contains `sync_bundle_version: 1`, a `workspace` with explicit `schema_version: 2`, and a `bundled_secrets` map that may be empty. The writer omits declared protocol defaults. Opening a snapshot restores a compact workspace and verifies that the revision and timestamp match the envelope. Export older unwrapped snapshots with the previous client before upgrading.
- **Cryptography**: BoringSSL RFC 7914 `EVP_PBE_scrypt` (`N=32768, r=8, p=1`, maxmem `64 MiB`, 32-byte key) + `XChaCha20-Poly1305` (24-byte random nonce), persisted solely under canonical remote blob `nexus-workspace-v2.enc`.
- **AAD**: `"nexus-sync-v1|" + kdf + "|" + N + "|" + r + "|" + p + "|" + aead + "|" + salt_b64 + "|" + nonce_b64 + "|" + revision + "|" + updated_at_ms`.
- Sync encodes a Workspace v2 snapshot and managed secrets. Host settings, telemetry and WebDAV credentials remain local. The CLI accepts `--passphrase-file` or `--passphrase-env` and rejects a raw `--passphrase` argument. The Android bridge passes UTF-8 bytes directly to JNI and clears the temporary passphrase array in a `finally` block.

### 6.3 UDP Protocol Probe Suite (`nxc tools udp-probe`)

Android calls the [UDP probe implementation](../../src/app/diagnostics/udp_probe.cpp) through JNI. The command-line entry uses the same protocol checks.

```sh
nxc tools udp-probe --kind <ntp|dns|stun> [--target <host:port|ip:port>] [--socks5 <host:port>] [--timeout-ms 3000] [--attempts 2] [--json]
```
Supports direct UDP (hostname or IP `--target`) and RFC 1928 SOCKS5 `UDP ASSOCIATE` (`0x03`, which requires a numeric IP `--target` `<ip:port>` and rejects hostname `--target`s) with strict protocol verifiers for NTP (48B mode-3 -> mode-4), DNS (random TXID A query -> matching TXID, `QR=1`, `RCODE=0`, `ANCOUNT>0`), and STUN (RFC 5389 Binding Request -> `0x0101` + matching magic/TXID + mapped `ip:port`).

### 6.4 Workspace C API (`include/nexus/core_c_api.h`)
- `nexus_core_compose_workspace`, `nexus_core_compose_raw_kdl_override`, `nexus_core_workspace_refresh_subscription`, `nexus_core_workspace_export_share`, `nexus_core_workspace_import_share`, `nexus_core_workspace_seal_sync_v2`, and `nexus_core_workspace_open_sync_v2` (bundling/restoring managed secret files referenced by `custom_kdl` when `secrets_dir` is provided) all follow the `-4` buffer-sizing convention (`0` success, `-2` structured error JSON, `-1` null args).
