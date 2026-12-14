# Changelog

All notable changes to Nexus are documented in this file.

## [0.1.0] - Unreleased (Release Candidate)

### Core Architecture & Performance
- **C++26 Modular Zero-Overhead Architecture**: Clean 5-layer layout (`src/base/` → proxy-protocol-free Layer 2 `net-core`/`dns`/`rules`/`tun` → zero-horizontal-coupling `protocols` → `relay` → `app`), built with `mcpp 2026.12.13.2` + Clang `llvm@23.1.6` (`llvm@23.1.3` on macOS/iOS) + static `libc++` + zero-patch `capy 0.2.24` (`run_sync`/`sync_context`/`immediate`) + `corosio 0.3.25` (native `thread_local` fast paths, hardened local endpoints, `io_uring` limits, payload-preserving `timeout`, cross-platform `signal_set`) + `BoringSSL 0.1.11` (P-384 `nistz` assembly).
- **Dual Linux I/O Engine & Zero-Alloc Hot Paths**:
  - Native `io_uring` + `epoll` dual backend with runtime `NEXUS_IO_BACKEND=auto|io_uring|epoll` fallback, Linux `splice(2)` + per-worker pipe pool, UDP GSO/GRO batch I/O, and static 32-byte `LowerOps` dispatch tables (16-byte non-owning handle pair in `UnifiedStreamSocket`; zero virtual inheritance, zero Pimpl `Impl`, zero OS `#if` in core logic).
  - Flexibility-preserving zero-allocation hot paths across `L3Mux`, OpenConnect DTLS/CSTP framing, UDP datagram framing, and XHTTP `packet-up` dynamic ring reassembly; unified reclaimable `platform::ThreadLocalBytePool<Size, MaxCached>`; hot-path containers converged on open-addressing `containers::FlatHashMap` / `FlatIdMap`.
  - Event-driven VPN & native Corosio async scheduling (`coro::AsyncLoop` / `async_wait_until` + `corosio::signal_set`), replacing busy-poll loops in WireGuard / Tailscale-Mesh (`104 → 5.0 wakes/s`, `0.0 ms CPU` active idle), background timers, and cross-platform rule-watch signal handling.
- **Unbounded-by-Default Runtime & `sing-box` Parity**:
  - Removed artificial hardcoded entity and runtime container caps across KDL configs, QUIC listeners, XUDP, SS-2022/Hysteria 2 UDP sessions, AnyTLS/gRPC streams, WireGuard peers, and `net::UdpAuthorization`, while aligning defaults with `sing-box` (`sessions-per-listener = 0`, REALITY `max-time-difference-seconds = 0` + Base64URL/Hex private keys, permissive VLESS Vision inbound, Hysteria 2 default `congestion-control "bbr"`, and full upstream DNS TTL preservation).
  - **Data-Plane Performance Pass**: Optimized VLESS Vision plain-copy fast path, UDP wake/allocation paths, Hysteria 2 / XUDP / TUIC session lookups, and DNS cache expiry min-heap; expanded `SessionQuota` and SS-2022 `ReplayTable` to 32 cache-line-aligned shards (`kShards = 32`).
- **Unbounded SBO Protocol Sniffing**: Inline small-buffer-optimized TLS ClientHello and QUIC Initial reassembly with configurable caps (defaults aligned with upstream limits; `0` removes upper cap).

### Protocols, Anti-Censorship & Post-Quantum Security
- **Post-Quantum TLS & VLESS**:
  - Default hybrid post-quantum `X25519MLKEM768` key exchange across modern uTLS browser fingerprints (`Chrome 159`, `Edge 159`, `Firefox 162`, `Safari 26.3` / `safari-27`, `iOS 26.3` / `ios-27`, `Android 17` Conscrypt with ML-DSA-44/65/87 + ECDSA-first TLS 1.2 order, exact BoringSSL/Conscrypt/Apple interleaved PKCS#1 signature order, and BoringSSL-parity HRR `cookie` placement).
  - **REALITY `ML-DSA-65`** post-quantum server signature verification (`mldsa65-verify` / `pqv`).
  - **VLESS Encryption** (`mlkem768x25519plus`, `0rtt`/`1rtt`, native/xorpub/random padding, supporting zero-TLS transport).
- **Orthogonal `FinalMask` Pipeline**:
  - TCP masks (`http` request/response header disguise, `raw` prefix/delimiter, `fragment` including `tlshello` record split) wired into VLESS, Trojan, and AnyTLS.
  - UDP masks (`salamander`, `dtls`, `srtp`, `utp`, `wechat-video`, `wireguard`, `dns`, `noise`) wired into TUIC v5 via zero-overhead `FinalMaskDatagramPort<Port>` preserving UDP GSO `output_batch` when empty.
- **QUIC Active Connection Migration & Full L3 Endpoint Matrix**:
  - `ngtcp2` active connection migration with GSO multi-path deferral across Hysteria 2, TUIC v5, MASQUE, Naive H3, and XHTTP H3, plus mobile `network-change` FFI hooks.
  - Proxies: VLESS (Vision/REALITY/XUDP/XHTTP/gRPC/WS/HTTPUpgrade), Trojan, AnyTLS, Shadowsocks-2022 (`ssmapi`), Hysteria 2, TUIC v5, NaiveProxy (H2/H3), Snell (outbound v4/v6, inbound v5/v6), ShadowTLS v3, SSHv2, SOCKS5, HTTP CONNECT, Tor, Reverse Tunnel, L3 Bridge.
  - Top-level L3 `endpoints` (userspace + `system #true` OS TUN on Linux/macOS/Windows): WireGuard, Tailscale (userspace & system-mode detour, interactive `needs_login`/`auth_url`, multi-Home DERP jitter suppression via EWMA/min-delta/dwell, standalone `derp-server`), OpenVPN (`client`/`server` + `.ovpn` import), OpenConnect (CSTP/DTLS 1.2), and MASQUE (`CONNECT-IP` / `CONNECT-UDP` with strict `parse_masque_spki_der` SPKI validation).
- **DNS, Routing & Upstream Kernel Parity (2026-12-14 Baseline)**:
  - 13 `dns.servers` types (`local`, `hosts`, `udp`, `tcp`, `tls`/DoT, `https`/DoH H1/H2, `quic`/DoQ, `https3`/DoH/3, `dhcp`, `mdns`, `tailscale`, `openvpn`, `openconnect`), plus built-in `FakeIP` engine (atomic WAL & crash rollback) and `predefined` DNS rule actions.
  - **RFC 9345 Firefox TLS Delegated Credentials**: Full server verification (`delegationUsage` OID, `<= 7d` validity, RFC 9345 §4 leaf signature, DC SPKI `CertificateVerify`).
  - **Linux Auto-Redirect & `strict_route` Hardening**: Prioritizes port 53 TCP/UDP DNS hijack ahead of `route_exclude_address`/`route_address` filters (`sing-tun@4a3549f4` parity) while keeping loopback/link-local/UID/local-destination guards intact; emits `FR_ACT_UNREACHABLE` netlink rule for disabled IPv4/IPv6 families when `strict-route #true`; bounded Linux `/proc` process lookup caching and ephemeral DIRECT UDP source-port collision avoidance.
  - **Android `d.sock` Local DNS Bridge**: Async Corosio UDS wire client (`type="local" bridge-socket="..."`) matching `AndroidDnsBridge.kt` `DnsBridgeCodec`, automatically wired by Workspace v2 on Android.
  - **Hysteria2 URI Parity**: Supports IPv6 port-hopping authorities (`[2001:db8::1]:443,5000-6000`), bracketed IPv6 default port `443`, and literal-plus-preserving percent-decoded userinfo.
  - ACME certificate automation with both `ES256` (P-256) and `ES384` (P-384) JWS/CSR rotation; Apple NetworkExtension `sleep()`/`wake()` and Android Doze wake recovery hooks.

### Cross-Platform GUI Clients (V2 Sage-Neutral Daylight & Night Mist Dark)
- **Unified V2 Design System** across **Desktop (Slint 1.19.1)**, **Web (Lit + `@elelcode/lit-router` Navigation API + Vite 8, C++26 `#embed`)**, **Apple (SwiftUI macOS/iOS)**, and **Android (Jetpack Compose)**:
  - Border-first layered Sage-Neutral (`#F5F6F5 / #FFFFFF / #F0F2F1 / #4F6F69`) and Night Mist Dark (`#111413 / #181C1B / #202524 / #6E9C93`) surfaces with WCAG 2.1 AA contrast.
  - Borderless scannable Connections table rows + 4-step vertical trace inspector (`Inbound → Protocol → Rule → Outbound`), high-density borderless structured Logs console with 2px left semantic accent bar & ring-buffer status footer, and 4-bar latency signal indicators on Outbound cards.
  - Unified `/v1/ws` multiplexed WebSocket telemetry across Desktop, Android, and Apple (retaining Web Dashboard SSE fallback for WS-stripping reverse proxies).
- **Workspace v2 & Node Editors**: Full URI / Clash YAML / sing-box JSON / Workspace v2 import, export, and structured GUI editing including Tailscale interactive auth, Snell v6, REALITY `ML-DSA-65`, `VLESS Encryption`, and `FinalMask`.

### Verification, Quality Gates & Codebase Hygiene
- **Cross-Platform CI (9/9 Green)**: Repo Audits, Web Dashboard, Android APK & Unit Tests, Windows x64 Clang-MSVC Core + Desktop Bridge, Apple Swift 6 strict concurrency + macOS arm64 Core, Linux static `musl` + `mimalloc` + `io_uring`/`epoll` (with `quic_active_migration.py`), Linux Desktop GUI + dual `.deb`/`.rpm`, Arch split packages (`nexus` + `nexus-desktop`), and `Linux Quality Gates` (custom `nexus-tidy` 8/8 AST plugin + full-workspace `libFuzzer` ASan/UBSan/LSan); shared `.github/actions/setup-mcpp` composite action across CI and Release workflows.
- **Untrusted-Input Security Fuzzing & Soak**: Full-workspace `libFuzzer` harnesses (`tests/fuzz/`) plus deterministic corpus & mutation suites (`tests/parser_corpus_fuzz_unit.cpp`, `tests/protocol/utls_h3_corpus_fuzz.cpp`, `tests/protocol/pq_finalmask_fuzz.cpp`, `tests/corpus_cli_replay.py`) and dual-backend (`io_uring` + `epoll`) 15s hot-reload zero-FD-leak soak (`tests/soak_handover_stability_e2e.py`).
- **Release Benchmarks & Interop**: Refreshed `2026-12-14` Nexus-only release baseline (`93.00 / 117.69 Gbps` Direct, `3.97 MiB RssAnon`, `0.39 ms` P50, `33.49 / 56.62 Gbps` VLESS+TLS 1.3, `11.65 Gbps` XHTTP `stream-one`, `7.65 Gbps` XHTTP `packet-up`, `5.0 wakes/s` WireGuard idle) in `docs/operations/benchmarks.md`, two-process PQ/FinalMask E2E (`tests/vless_pq_finalmask_e2e.py`), and live cross-implementation interop (`tests/interop_singbox_xray.py`).
- **Security, Stability & Audit Hardening Pass**: Audited and hardened cryptographic/protocol bounds, relay/net/app lifecycle and privilege boundaries, cross-platform Desktop/Apple/Android client sandboxing and secret storage, documentation parity, and unit/E2E test reliability (always-active `require()` assertions, PID-isolated temp paths, restored TLS trust fixtures, and `sing-box` parity tests).
- **Codebase Hygiene & Deduplication**: Pruned `> 110k` LOC of legacy ad-hoc scripts, driverless fixtures, dead hooks, and 37 redundant disabled stubs; extracted shared `quic::Http3StreamTable`, `quic_inbound_detail::RetrySessionFactory`, `vless_out_detail::dial_vless_transport`, `platform::ThreadLocalBytePool`, `mux_outbound_pool`, `crypto.spki`, and shared endpoint KDL parsers.
