# Workspace, host configuration and runtime inputs

Nexus separates user-portable proxy configuration from platform-specific host runtime bindings so Desktop, Mobile, and headless CLI deployments can share one library format without mutating user profiles in place.

The desktop GUI calls the [configuration library](../../src/app/provider/) directly. The commands below document current releases. The [forwarding boundary](../decisions/0009-forwarding-core.md) moves workspace composition and subscription import into the client and makes native KDL the deployment input for `nxd`.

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
- The [provider package](../../src/app/provider/) handles share URIs, `.ovpn` profiles and third-party subscription feeds. It produces native KDL for the [configuration parser](../../src/app/config/).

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
The runtime merges host overrides, validates native KDL, loads rule files and compiles routes for each applicable inbound. Supply explicit native outbounds, endpoints and group members. Run the same check against every candidate configuration before asking the service to load it.

- A successful check prints `configuration valid` by default.
- With `--print-merged`: writes ONLY the validated merged KDL to `stdout` on exit `0` (enabling privileged TUN helpers with pinned runtime directories to stage `00-effective.kdl` without re-prompting for elevation; `desktop/src/tun_helper_kdl_stage.cpp` enforces a strict KDL staging sandbox rejecting privileged blocks at top/nested depth, raw/multi-line strings, line continuations, type annotations, `\r`/`\v`/`\f` newline/nesting bypasses, and secret/filesystem path directives outside pinned `secrets_dir`/`workdir`).

### 2.4 Structured Node Import

The client library parses subscription payloads and emits structured nodes or KDL fragments. The desktop uses `provider::visit_converted_nodes`, and Android calls `provider::convert_config_to_nodes_json` through JNI. The result can contain credentials and should be treated as sensitive. Managed credential files are published atomically with mode `0600`.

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

Clients keep portable workspace data and host settings separate. The `workspace.json` and `host.json` names below describe the two JSON inputs. A client can serialize its current state in memory and pass it directly to the compiler. The compiler resolves detours and group references, prepares managed secrets, generates routing and DNS policy, and parses the resulting KDL.

### 4.1 Client entry points

| Caller | In-process configuration path | Forwarding path |
| --- | --- | --- |
| Slint desktop (`nxui`) | [C++ workspace calls](../../desktop/src/gui/workspace_recompose.cpp) to `app-provider` | [Service supervisor](../../desktop/src/core_supervisor.cpp) checks and launches the bundled `nxd` runtime, or [attaches to a local `nxd` service](../../desktop/src/control_config.cpp) without taking ownership of its process. |
| Android | [WorkspaceNative](../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/workspace/WorkspaceNative.kt) passes UTF-8 bytes through [JNI](../../mcpp/android-client/jni.cpp) to `libnexus_workspace.so`. | `NexusVpnService` starts `libnxd.so` as a separate executable with APK-bundled `libnxd-*.so` modules. |
| macOS SwiftUI | [Swift bindings](../../apple/Sources/NexusCoreBridge/EmbeddedCoreCAPIHooks.swift) resolve the workspace C API. The release app bundles `Contents/Frameworks/libnexus_workspace.dylib`. | `Contents/Helpers/nxd` or the installed privileged service handles forwarding. |
| iOS | The app imports native KDL and calls the runtime C API to validate the file. | The packet tunnel extension runs the embedded forwarding runtime. |

Slint and Android also call [app-policy](../../src/app/policy/) to explain a route from a draft or an isolated snapshot. The binding returns the action, selected outbound, DNS decision and zero-based rule index. CLI flags, formatting and assertions stay in [rule_explain.cpp](../../src/app/tools/rule_explain.cpp).

Workspace operations do not start a management command when the native library is missing. In-process KDL validation checks the generated document. The runtime still needs to load referenced resources and prepare the active configuration.

- **[Workspace C API](../../include/nexus/workspace_c_api.h)** implemented in [workspace_c_api.cpp](../../src/app/client/workspace_c_api.cpp)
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

## 6. Cross-Device E2EE Sync & Portable Share

### 6.1 Portable `nexus://share/v1/` Bundle
- **Format**: `nexus://share/v1/<base64url-unpadded-json>` carrying a strict `schema_version: 2` bundle: `{"schema_version":2,"kind":"bundle","outbounds":[...],"groups":[...],"root_ids":["ob_1"]}`.
- Workspace export transitively collects selected `outbounds[]` and `groups[]`, remaps IDs to portable identifiers, rewrites non-empty subscription filters to `"self"`, strips `subscription_id`, and rejects `raw_configs` (both direct and transitive).
- Workspace import enforces `schema_version == 2`, decoded size `<= 256 KiB`, valid UTF-8, zero `raw_configs`, zero DAG/detour cycles, rejects privileged endpoint fields (`ts_state_dir`, `endpoint_system`, `endpoint_interface_name`), allocates fresh collision-free IDs, and binds `"self"` to an optional client subscription ID.

### 6.2 E2EE Sync Envelope (`nexus-sync-v1` / `nexus-workspace-v2.enc`)

All clients use a single encrypted payload. It contains `sync_bundle_version: 1`, a `workspace` with explicit `schema_version: 2`, and a `bundled_secrets` map that may be empty. The writer omits declared protocol defaults. Opening a snapshot restores a compact workspace and verifies that the revision and timestamp match the envelope. Export older unwrapped snapshots with the previous client before upgrading.
- **Cryptography**: BoringSSL RFC 7914 `EVP_PBE_scrypt` (`N=32768, r=8, p=1`, maxmem `64 MiB`, 32-byte key) + `XChaCha20-Poly1305` (24-byte random nonce), persisted solely under canonical remote blob `nexus-workspace-v2.enc`.
- **AAD**: `"nexus-sync-v1|" + kdf + "|" + N + "|" + r + "|" + p + "|" + aead + "|" + salt_b64 + "|" + nonce_b64 + "|" + revision + "|" + updated_at_ms`.
- Sync encodes a Workspace v2 snapshot and managed secrets. Host settings, telemetry and WebDAV credentials remain local. The Android bridge passes UTF-8 bytes directly to JNI and clears the temporary passphrase array in a `finally` block.

### 6.4 Workspace C API (`include/nexus/workspace_c_api.h`)
- `nexus_core_compose_workspace`, `nexus_core_compose_raw_kdl_override`, `nexus_core_workspace_refresh_subscription`, `nexus_core_workspace_export_share`, `nexus_core_workspace_import_share`, `nexus_core_workspace_seal_sync_v2`, and `nexus_core_workspace_open_sync_v2` (bundling/restoring managed secret files referenced by `custom_kdl` when `secrets_dir` is provided) all follow the `-4` buffer-sizing convention (`0` success, `-2` structured error JSON, `-1` null args).

## 7. 客户端配置导入限制

Shadowsocks URI 使用 `ss://<userinfo>@<host>:<port>`。可单独对用户信息进行 URL-safe Base64 编码，服务器和端口保留在 `@` 后。整条订阅仍可使用 Base64 封装，不再解析单条 URI 将用户信息、主机和端口整体编码的旧格式。

gRPC 分享链接可省略 `mode` 或使用 `mode=gun`。服务名区分大小写，最多 255 个 ASCII 字母、数字、点、下划线或连字符。分享链接与 Clash 的 `grpc-opts.grpc-service-name` 也可填写完整的 `/服务名/Tun` 路径，例如 `/edge/Tun` 会导入为 `edge`。Clash 省略服务名时采用 `GunService`。sing-box JSON 的 `transport.service_name` 按字面服务名处理，不能含斜杠。

Clash 的 `ping-interval` 按秒转换为 `idle-timeout-ms`。sing-box 的 `idle_timeout`、`ping_timeout` 和 `permit_without_stream` 会保留。转换器会报告 `mode=multi`、`multiMode=true`、互相冲突的服务名或路径、无法保留的自定义方法，以及 Clash 显式指定的自定义 User-Agent 或非零连接池参数。混合订阅中的其他有效节点仍可导入。分享链接出错时，诊断用行号定位，避免输出链接中的凭据。

**sing-box JSON 迁移**

- Snell 出站需要数字 `version`（4 或 6）和非空的 `psk`。可提供 `userkey` 和布尔值 `reuse`。不要用 `password`、`user` 或 `user_key` 代替。v4 用 `obfs_mode` 选择 `none`、`http` 或 `tls`，后两种可指定 `obfs_host`。v6 用 `mode` 选择 `default`、`unshaped` 或 `unsafe-raw`。转换时拒绝混用两种版本的选项。Clash 和分享链接中的 Snell v5 客户端按 v4 出站处理。
- Snell 的 `network` 可填字符串或数组。默认允许 TCP 和 UDP，`"tcp"` 会生成 `udp #false`。仅 UDP 的出站无法转换。订阅刷新和工作区编辑会保留用户密钥、连接复用及 UDP 设置。
- Hysteria 2 支持 Salamander 混淆。转换器会报告无法表示的混淆方式和启用的 Mimic 设置。混合订阅可以跳过这些节点并继续导入其余节点。请核对警告和最终选中的出站。
- WireGuard 使用顶层 `endpoints`。字符串出站名选择第一个对端。使用 `{"tag":"wg","peer":"east"}` 选取带 `tag` 的额外对端。导入器只为实际引用的额外对端生成目标，拒绝重复标签、旧 `allowed_ips` 和无法拆分的共享监听端口或系统接口。需要保留来源前缀限制时直接使用[原生 WireGuard 配置](../configuration/endpoints.md)。
- Naive 使用 `quic: true` 开启 HTTP/3。需要设置接收窗口时同时提供 `stream_receive_window` 和 `connection_receive_window`，范围为 64 KiB 到 64 MiB，流窗口不大于连接窗口。可使用整数字节数或带单位的字符串，如 `"128KB"`、`"2MB"`。移除 `network` 和 `quic_session_receive_window`。
- 省略 `route.final` 或留空时，完整导入和转换采用首个声明的出站。首个出站被过滤或无法转换时会报错。仅包含 `direct` 和 `block` 的配置也可转换。默认出站指向 `block` 时，转换器在路由末尾添加无条件拦截规则。
- 远程规则集使用 `http_client` 或 `route.default_http_client`。移除 `download_detour`。
- `dns.final` 对应 Nexus 的 `dns { final "…" }`，决定一般查询的默认服务器。`route.default_domain_resolver` 对应 `dns { default "…" }`，决定拨号时的默认解析器，单独设置的 `domain_resolver` 优先。声明多台 DNS 服务器且代理通过域名直接拨号时，需要指定其中一个拨号解析器。使用域名地址的 DNS 服务器自身也需要指定 `domain_resolver`，防止意外使用本机解析。未命名的 DNS 服务器按原始下标引用，从 `"0"` 开始。解析器名称按原始标签精确匹配，重复或未定义的引用会报错。
- 导入器校验 `dns.rules` 的字段冲突并提示手动迁移。要按反向域名中的地址匹配，可在 [DNS 规则](../configuration/dns-and-routing.md)中使用 `ip-match-ptr=#true` 和对应的地址条件。
- 导入 sing-box JSON 时，支持 TCP 分片的出站可将 `tls.fragment` 设为 `"segment"`（TCP 分段）或 `"record"`（TLS 记录分片）。路由规则的 `tls_fragment` 仅支持 `"record"`。两个字段都可省略或设为空字符串来关闭分片。导入器拒绝旧布尔值、`tls.record_fragment`、`tls_record_fragment`、`"disorder"` 和自定义分片回退延迟。Nexus 原生 KDL 的分片配置保持不变。

通过客户端选择 `.ovpn` 文件可生成原生 `openvpn-client` 端点。客户端为内联证书和凭据创建受限文件，并在生成的 KDL 中引用这些文件。
