# Changelog

All notable changes to Nexus are documented in this file.

## Unreleased

### Protocol modules and packaging

- Move the bundled implementations to `plugins/proxy`, `plugins/vpn` and `plugins/service`. Edit `plugins/plugins.toml` and run `python3 scripts/generate-protocol-manifest.py` to update the build, packaging and discovery tables.
- Organize host runtime, relay and TLS sources by responsibility. Existing C++ module names and installed module paths remain available.
- Implement the host and all 18 Linux protocol plugins as C++26 named modules. Each independently built library exports only `nexus_protocol` and receives host services through the public C ABI. The host validates the selected roles and tables before activating a configuration. A rejected reload keeps the current instance running.
- Ship the same `nxd` and modules in Linux desktop and service packages. The Linux `nxd` includes the management commands formerly provided by `nxc`. Linux glibc builds use `-O3` and Full LTO in one pass.
- Ship the same 18 protocol modules on Linux, Android and Windows. All shipped cores include portable inbound, outbound, endpoint and service roles. Android loads plugins from the app's native library directory.
- Enable the iOS TUN inbound in the embedded profile. Read and write packets through the public Network Extension packet flow API and refresh interface state on network changes.
- Require mcpp 2026.12.31.1 or newer. Apply platform and external plugin flags only to the affected sources.

### Plugin API and configuration

- Share immutable option blocks between configuration copies. All configuration factories use `nx_options_v1`, including scalar options supplied as anonymous nodes. Mesh configuration fingerprints can serialize their options on demand.
- Import sing-box Snell outbounds with version 4 or 6, `psk`, optional `userkey`, `reuse` and `network`. Preserve TCP-only operation across workspace edits. Report unsupported Hysteria 2 obfuscation and Mimic settings during import.
- Rebuild plugins against ABI v4. Supply the full root descriptor, a stable name and an explicit dependency list. Each optional extension has its own version and size. The loader caches libraries and named protocols and rejects dependency cycles.
- Add stream admission and setup roles for TLS, WebSocket, HTTPUpgrade and gRPC. Trojan uses both public roles, and Tor uses the setup role. Password digests are available only during preparation. Request codec helpers now require a separate header.
- Use a library alias or `alias.protocol` for an inbound, outbound, endpoint or service. List declarations under `libraries` as `- "alias" path="/absolute/library"` or `- "alias" module="id"`. A module ID selects a bundled or registered descriptor. Place protocol-specific settings under `options`.
- Add writable stream blocks, cancellable handshakes, pooled TCP streams, asynchronous UDP, batched endpoint sends, worker timers, bootstrap DNS, host TLS, reusable AEAD contexts, HKDF-SHA256 and memory cleansing.
- Add QUIC listeners, client sessions, TLS exporters, HTTP/3 authentication headers, stream and datagram I/O, congestion control and session reuse. Fix listeners rejecting a peer limit of eight active connection IDs.
- Support shared endpoint identities, concurrent exit views, cancellable peer probes, endpoint actions and idle connection cleanup. Use `/v1/ws` for events. The SSE routes have been removed. HTTP snapshots and mutation routes remain available.

### Connections

- Keep replies from a Linux userspace TUN out of the same strict routing table during forwarding. Clean up the associated interface rules even after the device disappears.
- Honor OpenVPN control retransmission deadlines per frame and refresh VLESS tickets that expire during device sleep.
- Reuse buffer slots across TCP and UDP operations. Retain active leases across pool growth and reject invalid release batches as a whole.
- Preserve the inbound protocol when reporting multiplexed streams and attribute encrypted DNS timeouts to the active dial stage.
- Honor HTTP/3 tunnel read, write and half-close deadlines during direct transfers. Recheck private files before reusing a mesh endpoint during reload.
- Support multi-step login and client certificates with ocserv over HTTPS and CSTP.
- Use `user-file` and `obfs-mode` for Snell. The obsolete `userkey-file` and `obfs` aliases have been removed.
- Interpret OpenVPN `tls-auth` key directions as local to each peer. If both Nexus peers used the same numeric direction, switch the server to the complementary value before upgrading.
- Share transport workers and stream adapters. Reuse receive buffers and avoid rebuilding fixed peer addresses on each connection.
- Wait asynchronously for socket protection before the first packet and before switching a QUIC connection to a new port. Reject nonzero acknowledgements and cancel pending requests on shutdown.
- Honor source binding and socket protection in HTTP/3 fetches and encrypted DNS diagnostics. Drain pending diagnostic operations when a command completes.

## [0.1.0] - 2026-12-28

### Release and upgrade notes

- Linux packages keep their names. Use `nxd` for forwarding, `nxc` for management and `nxui` for the desktop app. The bundled client is `nxp`. Move systemd overrides and enablement to `nxd.service` as described in [packaging](packaging/README.md).
- Use browser family names in KDL. Version labels describe the current handshake baseline. Versioned subscription values are normalized on import.
- Use PGO for the forwarding cores. Build the Linux management tool and the GUI separately with the Release profile.
- Use BBR for DNS over QUIC connections, matching the existing DNS over HTTP/3 pool.
- Share QUIC scheduling and XUDP frame processing across transports. Scope destination overrides to each routing decision and share worker resources across sessions.

### December 29 changes
- Linux packages dynamically link glibc 2.39 or later. The ARM64 Android forwarding process uses the NDK and links against Bionic. Both use the system allocator.
- Load trusted protocol plugins for inbound streams, outbound streams and userspace IP endpoints on desktops. Mobile builds keep their built-in protocols.
- Protocol ABI v3 adds batched IP reception for userspace endpoints. Rebuild plugins against the new header. OpenVPN server TUN reads are submitted in batches without waiting for a full batch.
- Load Linux Snell v4/v5/v6, SSH, ShadowTLS, OpenConnect and OpenVPN client/server modules on demand. Keep the matching shared libraries with the host. Endpoint system interfaces are opt-in and empty route hints no longer install default routes.
- Select a named WireGuard peer or a Tailscale exit node directly in outbound references. Concurrent userspace exits share one Tailscale identity.
- Run certificate issuance with `nxc acme watch`. The service reads renewed credentials without restarting.
- Export the dashboard with `nxc dashboard export` and serve its directory through `dashboard-root`. Use `nxc control <socket> probe-batch` to test multiple outbounds.
- DNS query responses now include numeric response codes and per-answer TTLs. Clients derive labels and the minimum TTL.

### December 28 changes
- Run workspace composition, import, share and sync in the GUI through C++, JNI or Swift bindings. Desktop clients can attach to a running local service and detach without stopping it.
- Strip management commands from bundled client runtimes. The optional `runtime-only` feature keeps server protocol support independent of command selection. The full CLI still supports automation.
- Share route evaluation across the CLI, desktop and Android. Preserve outbound names containing spaces, respect direct and global routing modes, and avoid requiring address resolution for a known route.
- Run the Android DNS bridge with cancellable requests and bounded concurrency. Keep the JNI configuration library separate from the VPN executable.
- Add `http-reuse` to group and manual delay probes. Measure a second HEAD on the same connection when possible, with one deadline for both requests. Share immutable probe settings across group members.
- Let a more urgent DNS query open a separate tunnel during a slow handshake. Count timed-out tunnels by connection stage independently of the number of affected queries.
- Match A and AAAA routing policy consistently across TCP and UDP, including nested mapped rules. Preserve DNS server and search domain lists beyond 64 entries.
- Reuse gRPC, XHTTP and multiplexed connections without rescanning the pool on every release. Avoid copying unfragmented UDP payloads and scanning idle DNS tickets.
- Share JSON writers between complete workspace exports and compact shares. Keep explicit false, zero and empty overrides. Validate each workspace and share in one parse.
- Match PTR query addresses against inline DNS predicates and rule sets with `ip-match-ptr`. Use BBR for DoH3 and HTTP/3 downloads.
- Remove `role` and `schema-version` from the KDL configuration. Start rule files with the predicates, omitting both `schema-version` and `kind` headers. Rebuild BEVE and NXMM files with BEVE tails from source.
- Use `to` for DNS and routing targets and `rcode` for DNS response codes. Specify each rule source by its path, URL or inline predicates.
- Reject inactive transport and endpoint options. Use a single inbound TLS parser, canonical resolver names and explicit TCP keepalive settings. Support OpenVPN timeouts through 86400 seconds.
- Remove unused subscription settings, redundant group ordering and duplicate desktop list fields. Android requires the system keystore for stored host credentials.
- Use one compact sync bundle with or without managed files. Export existing unwrapped snapshots with the previous binary before upgrading. Remove the redundant source schema field from sync results.
- Require Shadowsocks URIs to keep the server and port outside the encoded user info.
- Build the current sing-box testing branch in parallel with Nexus. Record the exact commit used for interoperability checks.
- Import tagged WireGuard peer references, Naive receive windows and TLS fragmentation methods from sing-box. Reject obsolete fields and unresolved references. Keep the implicit first outbound, DNS final server and default dial resolver. Support direct-only and block-only configurations.
- Remove per-rule DNS strategy overrides. Use the global strategy, a route resolve action, or query-type rules as appropriate.
- Update ngtcp2 to 1.27.1, Glaze KDL to 0.1.7 and the CI build tool to mcpp 2026.12.27.3.

### December 27 candidate update
- Keep the Linux TUN running across brief systemd-resolved restarts. Recheck the interface before restoring missing DNS settings, preserve external edits and report DNS failures separately from strict routing changes.
- Process bursts of route notifications between packet batches. Ignore unrelated routes in a blocked address family while checking for loss of a mirrored route's preferred source.
- Keep the QUIC hostname available to TUN routing after the handshake, including when one UDP socket contacts multiple destinations. Support the default VLESS XUDP transport for TUN and FakeIP traffic.
- Share a proxy tunnel across concurrent UDP DNS queries. Retry truncated replies over TCP through the same outbound.
- Keep successful DNS answers when the other address family has a temporary failure. Handle large replies and address lists within DNS wire limits.
- Retry pending provider changes after a failed reload, even if the server returns HTTP 304. Revalidate unchanged remote rules without reading and hashing their bodies again.
- Let active multiplexed streams finish when a peer sends GOAWAY. Release inactive UDP sessions and discard old network state on interface changes.
- Preserve source-address predicates in nested mapped rules. Refresh Tailscale DNS settings without interrupting active connections.
- Share TLS connection setup across transports and reuse the same multiplexing loops with and without padding. Release large stream buffers when traffic subsides.
- Resume blocked UDP replies when the send slot becomes available. Reuse XUDP read and reply loops and keep reply authorization scoped to the active session.
- Parse Tailscale control objects once, retaining duplicate and unknown field checks. Share DNS rule dependencies across views when checking for cycles.
- Use one `-Oz` release profile with full LTO. Train the core, compression libraries, liburing and mimalloc together. Use the upstream BLAKE3 SSE2 backend on x86-64 and NEON on ARM64.
- Pin mcpp 2026.12.27.2 in CI.

### December 26 candidate update
- Run Linux strict TUN routing in the main process. Packaged systemd services verify and clean up policy state after abnormal exits. Maintain connections across same-path default route metric changes.
- Load TUN route sets even when routing uses only a final outbound. Reject incomplete route expansions and support large Netlink route dumps.
- Share mapped rule sets across DNS and guarded traffic rules. Reuse outbound indexes during configuration checks and avoid copying full inbound configurations.
- Refresh BoringSSL to `f24cd3cd5e`, Vite to 8.4.6 and pnpm to 12.31.0.
- Enable Clang's trivial ABI for eligible `std::unique_ptr` arguments and return values in libc++ builds. Rebuild C++ modules and consumers together. The public C ABI is unchanged.
- Migrate the desktop bridge, window management and platform helpers to C++ modules. Keep the public C interface available to native clients.
- Render only visible outbound cards in the desktop app. Keep search, selection and scrolling available with large profiles.
- Read stored protocol extensions in field order when possible. Accept partial and reordered workspace data with the same field defaults.
- Reuse desktop workspaces until another SQLite connection commits changes. Keep the last readable state and pause writes if a refresh fails. Preserve all protocol fields in exports and sync.
- Handle macOS helper requests and child exits with kqueue. Use a single deadline for each local socket exchange.
- Explain how to install a build with a core when Android detects a missing executable.
- Use Clang front-end instrumentation for Windows PGO. Keep the KDL document writer in the Glaze module and release temporary Snell leases before suspending.
- Build full and slim Windows and macOS cores in parallel using separate PGO samples. Retry Clang crashes once on Windows and retry failed package transfers on the same runner.
- Check the Slint desktop and TUN helper on Apple Silicon in full CI runs and on platform changes, using the same LLVM version as the macOS core. Update CI and release builds to mcpp 2026.12.26.1.

### December 25 candidate update
- Include OpenMetrics in the bundled client so generated desktop and mobile configurations can start the HTTP control service. The slim client still excludes the embedded dashboard.
- Allocate UDP queue storage on demand, retry complete TUN datagram groups under backpressure and alternate QUIC output classes.
- Apply the direct outbound’s socket settings to both regular and FakeIP UDP flows on TUN. Android now requests socket protection for these flows. The TUN routing mark remains in effect.
- Keep FakeIP UDP replies that arrive in the same processing batch as a send, even when the clock advances between the two.
- Use process and service notifications for TUN teardown. Report embedded core readiness directly to the Apple tunnel provider.
- Apply the desktop routing mode selected before connecting and confirm live changes without overriding the global outbound with the group on screen.
- Restore desktop windows after tray loss, preserve Android VPN consent across rotation and recover dashboard streams after silent disconnects.
- Open the Android outbound editor from a new workspace. Keep direct mode, raw configurations and custom routes available.
- Make the Windows desktop single-instance event restore a minimized window when a second launch arrives. Document the required MSVC v14 x64 runtime for the Windows desktop bundle.
- Keep sensitive Android editor drafts in memory across rotation. Report OpenVPN saves explicitly and localize outbound setup and service errors. The Android bridge now exposes nullable `LaunchProblem` values in `NexusVpnService.lastError`.
- Custom Apple `EmbeddedCoreHooks` now receive a readiness callback in `runArgs`. Remove the `isRunning` hook and rebuild the XCFramework against the updated C header.
- Train mixed DNS, TCP and UDP workloads across network changes. Run independent Linux peer checks in parallel with static core validation.
- Reuse Shadowsocks 2022 UDP buffers and grow replay state on demand. Forward complete datagram frames without copying and assemble partial frames as needed.
- Suppress automatic IPv6 addresses on IPv4-only Linux TUN interfaces before bringing them up.
- Exercise UDP framing, TUN reload and mixed traffic against the static Linux build. See the [paired measurements](docs/operations/benchmarks.md) for throughput and memory results.

### December 24 candidate update
- Reclaim drained TUIC receive buffers after FIN and suspend maintenance for empty XHTTP pools. DNS query coalescing now allocates an owned key only for a new entry.
- Preserve the direct UDP socket across a short authenticated VLESS XUDP reconnect. The new stream checks routing and reply permissions again.
- Filter outbounds by protocol and probe up to 24 visible desktop entries in display order. The desktop sleeps longer between tray updates while hidden.
- Build Linux PGO cores in parallel and check BEVE output against the previous encoder.

### December 23 candidate update
- Keep UDP sessions alive after oversized datagrams and reuse decoded credentials when importing Shadowsocks links.
- Updated mcpp to 2026.12.22.3, mimalloc to 3.7.3 and Vite to 8.4.5. Refreshed the pinned Corosio, BoringSSL and BLAKE3 snapshots.

### December 22 candidate update
- Hysteria 2 and TUIC keep partially sent stream data in place across buffer growth. TUIC can replay rejected 0-RTT streams without copying the outstanding payload. DoQ also uses ngtcp2 retransmission merging.
- HTTP/2 peers advertise their header budget. Diagnostics and OpenMetrics expose QUIC connections terminated for excessive load.
- Traffic accounting follows the selected outbound. Network changes cancel outdated probes across the core and clients. Desktop focuses on the active outbound and live traffic.
- Updated mcpp to 2026.12.22.1, ngtcp2 to 1.27.0, nghttp2 to 1.72.0, nghttp3 to 1.20.0, TypeScript to 7.1.2 and Vite to 8.4.4.
- Linux releases include verified epoll and io_uring loopback reports for three direct routes, Hysteria 2 and TUIC v5.

### Earlier changes
- Updated the native and web dashboards to put connection status and outbound selection first. Connection controls respect the core's close permissions.
- Android keeps drafts open when a save fails and confirms raw configuration deletion. The web dashboard keeps new logs during refresh and cancels superseded searches.
- Added HTTP/2 and HTTP/3 connection rotation with monotonic, lease-safe draining. Added NaiveProxy receive-window validation and per-peer WireGuard MTU validation.
- Added CIDR source-address selection for TCP and UDP sockets. Selection uses the current network snapshot and fails closed when no usable address matches.
- Added `gateway-mac` to DNS rule context propagation and removed the former GUI blueprint documents in favor of the platform-native client workflow.
- Replaced core lock retry sleeps and CLI log-follow polling with non-blocking or asynchronous waits.
- Desktop process supervision uses Linux `pidfd` and macOS `kqueue` exit events. Core validation, workspace commands and WebDAV share one deadline for output and child exit.
- Socket-binding fixtures separate snapshot checks from opt-in live checks. Restricted Linux hosts can still exercise both address families when `SO_MARK` is denied.

### Upstream alignment
- UDP routing recognizes WireGuard handshakes and Tailscale Disco, including peer relay packets. Disco also sets the Tailscale client label.
- DNS reverse mapping now uses A and AAAA answers only. TLS and QUIC sniffing retain visible SNI independently of DNS HTTPS records.
- Darwin TUN direct UDP flows retry wildcard binds that reuse the source port. Mihomo Naive imports honor `protocol: https` and `protocol: quic`.

### Core Architecture & Performance
- **C++26 Modular Zero-Overhead Architecture**: Clean 5-layer layout (`src/base/` → proxy-protocol-free Layer 2 `net-core`/`dns`/`rules`/`tun` → zero-horizontal-coupling `protocols` → `relay` → `app`), built with `mcpp 2026.12.22.1` + Clang `llvm@23.1.6` (`llvm@23.1.3` on macOS/iOS) + static `libc++` + zero-patch `capy 0.2.26` (`run_sync`/`sync_context`/`immediate`) + unpatched `corosio 0.3.27` (independent read, write and error waits on `io_uring`, native `thread_local` fast paths, hardened local endpoints, `io_uring` limits, payload-preserving `timeout`, cross-platform `signal_set`) + `BoringSSL 0.1.13` (P-384 `nistz` assembly).
- **Dual Linux I/O Engine & Zero-Alloc Hot Paths**:
  - Native `io_uring` + `epoll` dual backend with runtime `NEXUS_IO_BACKEND=auto|io_uring|epoll` fallback, Linux `splice(2)` + per-worker pipe pool, UDP GSO/GRO batch I/O, and static 32-byte `LowerOps` dispatch tables (16-byte non-owning handle pair in `UnifiedStreamSocket`; zero virtual inheritance, zero Pimpl `Impl`, zero OS `#if` in core logic).
  - Flexibility-preserving zero-allocation hot paths across `L3Mux`, OpenConnect DTLS/CSTP framing, UDP datagram framing, and XHTTP `packet-up` dynamic ring reassembly; unified reclaimable `platform::ThreadLocalBytePool<Size, MaxCached>`; hot-path containers converged on open-addressing `containers::FlatHashMap` / `FlatIdMap`.
  - Event-driven VPN & native Corosio async scheduling (`coro::AsyncLoop` / `async_wait_until` + `corosio::signal_set`), replacing busy-poll loops in WireGuard / Tailscale-Mesh (`104 → 5.0 wakes/s`, `0.0 ms CPU` active idle), background timers, and cross-platform rule-watch signal handling.
- **Configurable Unbounded Capacity & `sing-box` Default Parity (`sing-box@d1abdf6e6` Deep Audit)**:
  - Removed artificial hardcoded entity and runtime container caps across KDL configs, QUIC listeners, Hysteria 2 & TUIC clients (dynamic unbounded streams/UDP matching server-side), TUN direct UDP flow table, DNS singleflight group, XUDP, SS-2022/Hysteria 2 UDP sessions, AnyTLS/gRPC streams, MASQUE headers/IP lists, WireGuard peers, and `net::UdpAuthorization`, while aligning defaults with `sing-box` (`sessions-per-listener = 0`, REALITY `max-time-difference-seconds = 0` + omitted `short-id` defaulting to all-zero + Base64URL/Hex private keys, permissive VLESS Vision inbound, UDP socket buffers `8 MiB`, SS-2022 UDP replay window `8192`, Hysteria 2 default `congestion-control "bbr"` + `10s` QUIC keepalive + `30s` idle timeout, TUIC `30s` idle timeout, TUN auto platform MTU + `300s` UDP idle + `16384` L3 UDP NAT, URLTest `180s` interval / `50ms` tolerance / `30m` idle / `30s` max probe timeout, DNS `10s` internal timeout + unbounded `optimistic-cache-seconds` + RFC 5180 `2001:2::/48` FakeIP IPv6, and Windows `300s`/`75s` TCP keepalive fallback).
  - **Rounds 1–3 Deep Audit Parity Fixes**: Fixed SOCKS5 `[::]` dual-stack `UDP ASSOCIATE` (v4-mapped local endpoint normalization) and cross-family `SocksUdpRelay`; fixed NaiveProxy `Padding` header interop with `sing-box` and RFC 9110 bodyless `HEAD` decoy responses across H1/H2/H3; extended outbound & direct-relay TLS ClientHello fragmentation across TLS 1.3 `HelloRetryRequest` and 6-byte dummy CCS records; added HTTP forward client-disconnect cancellation (`watch_client_error`) and strict `ServerClientAuthConfig::valid()` pin/mode validation; added systemd polkit rule `50-nexus.rules`, `systemd-resolved` `FlushCaches` on start/stop, and `ProtectKernelTunables=no` for `rp_filter`; hardened macOS `utun` IPv6 (`IN6_IFF_NODAD | IN6_IFF_SECURED`, `/128` peer, explicit interface prefix route, and ownership-checked `RTM_DELETE`); fixed Windows `GetExtended{Tcp,Udp}Table` `ERROR_INSUFFICIENT_BUFFER` retry loop and Linux `/proc` UID-filtered lookup / root cross-UID / `" (deleted)"` stripping; made WireGuard multi-peer RX resilient to transient UDP errors, OpenConnect send `init_only` on step 0 without wrong-password retries, and TUN TCP table reclaim expired/detached slots on demand while checking `table4`/`table6` in `no_tcp`.
  - **Rounds 4–6 Deep Audit Parity Fixes (`sing-box@d1abdf6e6`)**:
    - **DNS, FakeIP & Routing**: Wired `FakeIpPublisher` into `hijack_dns_query` so TUN/Redirect/TProxy/SOCKS5 `hijack-dns` paths issue FakeIPs; fixed dual-stack DNS `AddressAnswers` & `type="hosts"` empty-NOERROR NODATA handling; relaxed EDNS0 upstream validation per RFC 6891 §7 (missing OPT / standard EDNS0 options); removed artificial 30d ceiling on `MessageCache` stale window / `optimistic-cache-seconds` (overflow-safe unbounded); raised FakeIP query limit to RFC 1035 wire max `65535B` with RFC 6891 §6.2.3 `<512 -> 512` UDP payload floor; added IPv6 literal bracketing in DoH/DoH3 `Host`/`:authority`; accepted scoped IPv6 nameservers in `/etc/resolv.conf`; allowed `_` labels in `rules::valid_domain`, lenient skipping in SRS domains, and `:N` open-start SRS port ranges; fixed Linux `/proc` `EACCES`/`EPERM` scan abort and skipped 5s negative-miss caching in `TunUdpOwnerCache`.
    - **Proxy Protocols & Transports**: Fixed `multiplex.only-tcp` `packet_transport()` inner delegation; fixed VLESS Vision direct-splice trigger for oversized (`>8171B`) inner TLS 1.3 records and VLESS response addon skipping; looped SS-2022 client `start_request` write and `receive_response` fixed-header read; allowed non-loopback numeric listen IPs on Trojan & AnyTLS inbounds; enabled Full-Cone responder replies on Linux TProxy UDP; passed initial peer into Trojan UDP outbound handshake; accepted RFC 9110/6455 `Connection: keep-alive, Upgrade` token lists in HTTPUpgrade/WebSocket/DERP and `Sec-WebSocket-Protocol`/`Extensions` in WS client `101` replies.
    - **Services, TLS, kTLS & Endpoints**: Fixed MASQUE CONNECT-IP RFC 9484 §4.7.2 `ADDRESS_REQUEST` (`/32`, `/128` wildcard), client dynamic address request, and server `ROUTE_ADVERTISEMENT` acceptance; added OpenVPN `comp-lzo no`/`compress stub`/`stub-v2` framing, `P_DATA_V1` fallback when `peer-id` is omitted, transient UDP RX error resilience, and `KeyMethod2Server` consumed-length parsing for coalesced `PUSH_REPLY`; fixed kTLS TLS 1.3 RX minimum kernel version (`5.1 -> 6.0`); fixed Linux `cgroupns=private` (`0::/`) OOM watchdog container detection; added torn-tail truncation recovery in FakeIP WAL replay; enabled CNAME following, AliasMode skipping, third-party CDN targets, and non-H3 QUIC ALPN in ECH HTTPS/SVCB discovery; made REALITY SNI matching ASCII case-insensitive; skipped already-`valid` ACME authorizations; added DERP `/derp/probe`, `/derp/latency-check`, and `Sec-WebSocket-Protocol: derp` negotiation.
  - **Architectural Parity Wave (Tracks A–D)**:
    - **Transport, Dialer & Redirects (Track A)**: Implemented true RFC 8305 parallel staggered Happy Eyeballs (`StaggeredRacer`, 300ms stagger keeping slot 0 alive, instant next-slot wake on fast-fail); added single fresh-dial retry on stale reused pooled connections across DoH3, DoQ, AnyTLS, SSH, `sing-mux` (`h2mux`/`smux` v2), and gRPC; enabled cross-origin HTTPS redirect following (`max-redirects = 10` default, stripping `Authorization`/`Cookie`/`Proxy-Authorization` across origins, blocking `http://` downgrades and loops) for remote rule-sets and proxy providers.
    - **Protocol Deep Alignment (Track B)**: Wired full ordered routing into VLESS XUDP inbound (`vless_xudp_routed`), added per-user VLESS Vision `flow` overrides, unlocked REALITY + WS/HTTPUpgrade/gRPC transport combinations, and added REALITY client WebPKI cover-site fallback verification (closing cleanly without sending VLESS bytes); added independent `selected_tcp` / `selected_udp` selection on `url-test` and `fallback` groups; added SSH RSA (`ssh-rsa`/`rsa-sha2-256`/`rsa-sha2-512`), OpenBSD `bcrypt_pbkdf` encrypted OpenSSH private keys (`private-key-passphrase-file`), and randomized OpenSSH client banners (`client-version`); added OpenVPN `P_DATA_V1` data-channel fallback when server omits `peer-id`.
    - **Platform Monitors & Neighbor Tables (Track C)**: Implemented event-driven macOS/iOS (`PF_ROUTE` + dynamic `SCDynamicStore`/GCD) and Windows (`NotifyIpInterfaceChange`/`NotifyUnicastIpAddressChange`/`NotifyRouteChange2` + dynamic `wlanapi` ACM) live network-change monitors, default-route gateway resolution, and ARP/NDP neighbor tables (`sysctl RTF_LLINFO` / `GetIpNetTable2`) with shared `finalize_neighbors_and_gateways()`.
    - **Services Completeness (Track D)**: Added DERP server persistent X25519 key (`config-path`), client admission (`verify-client-key`/`verify-client-endpoint`/`verify-client-url`), built-in async STUN UDP responder (`stun-enabled`/`stun-host`/`stun-port`), and async keepalive/idle-timeout loop; added ACME certificate SAN renewal verification, per-SNI TLS-ALPN-01 challenge map, and async DNS-01 TXT propagation wait; added SSMAPI `/server/v1/` routes, `GET /` server info, `GET /stats?clear=true` atomic counter reset with per-user stats, and `0600` JSON `cache-path` persistence.
  - **Multi-Kernel Parity Wave (`Xray-core@ea4ba94d` & `mihomo@89c812ba`)**:
    - **Xray-core Parity**: Fixed outbound TLS fragment staggering on `UnifiedStreamSocket` + `TCP_NODELAY` + `offsetof(tcp_info, tcpi_unacked)`; aligned XHTTP (`post_bytes = 1,000,000`, case-insensitive port-stripped authority matching, `?x_padding=` referer fallback, base62 padding, `Content-Type: text/event-stream`, stream-bounded H2/H3 `packet-up` without `content-length`); cleaned XUDP `reply_routes` on `Kind::end`; aligned FinalMask (`"www.baidu.com"` 31B default DNS, per-peer UDP noise emitted BEFORE first real packet, TCP header sent before `tlshello` fragment); fixed VLESS Vision cross-chunk `>8 KiB` inner TLS 1.3 record-boundary direct switch & server deadline forwarding; widened VLESS response addon reader to `255B`, bumped REALITY client CalVer to `{26, 11, 9}` with 43-char base64url public-key acceptance and default `X25519MLKEM768` key exchange (matching `XTLS/REALITY` 26.11+ server requirements), and hardened VLESS Encryption (unbounded per-ticket replay set, FIFO ticket eviction, 0-RTT EOF cache invalidation, zero-TLS plaintext HTTPUpgrade inbound/outbound support).
    - **mihomo Parity & Cross-Platform Hardening**: Added HTTP sniffer method fast-reject & FQDN trailing-`.` stripping, `TcpSniffer` sequential mask widening re-evaluation, QUIC coalesced Initial early break, and DNS `override-destination` guard; inherited global `ca_file` into group probes and supported Clash status-code ranges/lists (`*`, `200-399`, `200/204/302`); expanded Clash YAML/URI/Rule-Provider parsing (`fingerprint` pin vs `client-fingerprint`, `ws-opts.v2ray-http-upgrade`, `alpn`/`ech-opts`/`smux`, Snell v6, Hy2 `ports`/units, WireGuard `peers:`, `include-all`/`filter`/`exclude-filter`, float/scientific `subscription-userinfo`, `socks5h://`, `anytls://` `user:pass`+`hpkp`, `rules:` header, inline comments, `DOMAIN-REGEX` comma preservation); suppressed Type 64/65 (`SVCB`/`HTTPS`) queries with NODATA in FakeIP; hardened Windows/macOS/Linux socket binding (Windows FriendlyName `ConvertInterfaceAliasToLuid` + dual-stack UDP `IP_UNICAST_IF`/`IPV6_UNICAST_IF`), process-owner lookup (macOS `KERN_PROCARGS2`, Windows dual-stack UDP & ESTAB TCP, Linux `AF_INET6` UDP & UID fallback, Windows drive/UNC `process-path` & case-folding), DNS (`/etc/resolv.conf` >6 search truncation, Windows gateway/metric sorting), TUN (IPv4-mapped IPv6 UDP replies, deterministic Wintun GUID), and System Proxy (WinINet CIDR-to-glob bypass, IPv6 host bracketing, KDE `XDG_CURRENT_DESKTOP` detection).
  - **Data-Plane Performance Pass**: O(1) QUIC `DatagramPort` expiry min-heap & opt-in selective writable-session tracking, O(1) Hysteria 2 & TUIC intrusive TX-ready stream queues, O(1) SipHash-keyed SS-2022 UDP EIH user routing & `OrderedUdpSender` exact/mux slot lookups, O(log N) TUN UDP custom-idle min-heap, O(1) HTTP/2 `streams_charge` & `h2mux` counters, WebSocket-over-TLS zero-alloc `read_into` + 64-bit XOR, WireGuard cached `EVP_AEAD_CTX`, VLESS Vision plain-copy fast path & 24.8 KiB scratch release, DNS cache expiry min-heap, and 32 cache-line-aligned shards (`kShards = 32`) for `SessionQuota` and SS-2022 `ReplayTable`.
- **SBO Protocol Sniffing with Configurable Caps**: Inline small-buffer-optimized TLS ClientHello and QUIC Initial reassembly with `sing-box`-aligned defaults (`sniff-max-packets = 16`, `sniff-max-bytes = 65535`; `0` removes upper cap).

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

### Cross-Platform GUI Clients
- Reworked Desktop Slint, Web Lit, Apple SwiftUI and Android Compose around a daily connection flow. Wide layouts keep connection control beside live traffic and session details, while narrow layouts preserve the same reading order in one column.
- Kept advanced configuration, routing, DNS, logs and diagnostics in dedicated native screens. Web authorization and service reload are explicit toolbar actions, and disconnected telemetry is not shown as live data.
- Shared Workspace v2 import, export and node editing remain available across clients, with platform-specific controls for Tailscale auth, WireGuard, REALITY, SSH and TUN endpoints.

### Verification, Quality Gates & Codebase Hygiene
- **Cross-Platform CI (9/9 Green)**: Repo Audits, Web Dashboard, Android APK & Unit Tests, Windows x64 Clang-MSVC Core + Desktop Bridge, Apple Swift 6 strict concurrency + macOS arm64 Core, Linux static `musl` + `mimalloc` + `io_uring`/`epoll` (with `quic_active_migration.py`), Linux Desktop GUI + dual `.deb`/`.rpm`, Arch split packages (`nexus` + `nexus-desktop`), and `Linux Quality Gates` (custom `nexus-tidy` 8/8 AST plugin + full-workspace `libFuzzer` ASan/UBSan/LSan); shared `.github/actions/setup-mcpp` composite action across CI and Release workflows.
- **Untrusted-Input Security Fuzzing & Soak**: Full-workspace `libFuzzer` harnesses (`tests/fuzz/`) plus deterministic corpus & mutation suites (`tests/parser_corpus_fuzz_unit.cpp`, `tests/protocol/utls_h3_corpus_fuzz.cpp`, `tests/protocol/pq_finalmask_fuzz.cpp`, `tests/corpus_cli_replay.py`) and dual-backend (`io_uring` + `epoll`) 15s hot-reload zero-FD-leak soak (`tests/soak_handover_stability_e2e.py`).
- **Release Benchmarks & Interop**: Refreshed `2026-12-15` Nexus-only release baseline (`129.53 / 128.45 Gbps` Direct `io_uring`, `129.46 / 131.17 Gbps` `epoll`, `4.00 MiB RssAnon`, `0.32 ms` P50, `42.12 / 48.73 Gbps` VLESS+TLS 1.3, `43.19 / 58.22 Gbps` REALITY `ML-DSA-65`, `15.79 / 18.50 Gbps` XHTTP `stream-one`, `9.29 / 8.20 Gbps` XHTTP `packet-up`, `5.0 wakes/s` WireGuard idle, `89k–96k TCP + 113k–121k UDP` 15s hot-reload soak with `FD delta = 0`) in `docs/operations/benchmarks.md`, two-process PQ/FinalMask E2E (`tests/vless_pq_finalmask_e2e.py`), live `sing-box` interop (`tests/interop_singbox_xray.py`, 7/7), and bidirectional `Xray-core 26.11.9` live interop (`tests/interop_xray.py`, 7/7 covering REALITY `ML-DSA-65`, XHTTP `stream-one`/`packet-up`, and PQ `VLESS Encryption` zero-TLS + HTTPUpgrade).
- **Security, Stability & Full-Source Audit Hardening Pass**:
  - **Platform, State & IPC**: Component-wise `O_NOFOLLOW`/`openat` private directory walk on POSIX (with root/self-owned system symlink allowance for macOS `/var`/`/tmp`), explicit Owner/User SID SDDL DACL (with aligned `TOKEN_USER`/`SID` buffers, zero `swprintf` dependency) & reparse-ancestor checks on Windows state/log/executable files, overlapped `TransactNamedPipe` (`SECURITY_IDENTIFICATION` + server-owner SID + 3s `CancelIoEx`), Windows `SO_EXCLUSIVEADDRUSE`/`IPV6_V6ONLY`, `LOAD_LIBRARY_SEARCH_SYSTEM32`, FakeIP WAL byte-offset race fix & zero-alloc formatting, and `thread_local` Netlink socket caching with monotonic sequence + dirty-dump reset.
  - **Crypto, TLS, Net-Core & Protocols**: Fixed RFC 9345 §4 Delegated Credentials signature input order (`cred || algorithm`), bound SSH host-key verification to negotiated `host_key_alg` (removing SHA-1 `ssh-rsa`), cached `crypto::AeadContext` + streaming Poly1305 in SSH data plane, zero-alloc UDP FinalMask framing + O(1) peer table, ShadowTLS v3 `encode_into` reusable TX buffer & direct-copy RX (safely skipping empty valid application-data records), O(1) DERP server peer indexing, incremental TLS/QUIC sniffer allocation + sparse-offset & regex-emission DoS guards, non-canonical IPv4 SSRF rejection in `CONNECT-UDP`, IPv6 `:authority` bracketing in pooled H2 DoH, kTLS post-`close_notify` rejection, and SS-2022/VLESS-Encryption/WireGuard hardening.
  - **Relay, Control, Provider & 4-GUI Hardening**: Fixed XHTTP H2/H3 `Split` lifecycle leaks & chunked upload memory-budget bypass, H2→H1 chunked double-`END_STREAM` hang, `MuxPool::acquire()` cancellation, VLESS+REALITY+WS ALPN hint, Reverse-Tunnel IPv6 sockets, L3Mux/OpenConnect/Hy2/TUIC/Mesh/XUDP/Fixed-UDP/Detour lifecycle & routing bugs, DERP verify chunked decoding & overflow guard, SSMAPI monotonic revision persistence, Workspace share/raw-KDL sandboxing, Desktop elevated TUN KDL stage parser hardening (blocking multi-line strings, line continuations, type annotations, `\r`/`\v`/`\f` newline/nesting bypasses, and `rulesets`/`protect-path`/`netns` escapes) + fail-closed Control HTTP token + `stage_dir` CWD + WebDAV size-limit abort + `std::deque` O(1) log cache, Apple `realityMldsa65Verify` backup check + wiped tempfiles/non-deadlocking pipe drain & timeout + `@ObservationIgnored` cleanup, Android `workspaceMutex` atomic mutations + `--uri-file` share import, and Web Dashboard hidden-tab SSE pause + O(1) log ring + cross-distro decompressed `--check` in `embed-web-dashboard.py`.
- **Codebase Hygiene, Packaging, CI, Docs & Commit Convention**: Restored `<scope>: <summary>` commit convention with `scripts/check-commit-msg.sh` CI gate; pruned `> 110k` LOC of legacy scripts, dead `TunnelLayerFactory`/`connect_tunnel_chain`, `StaticFdPump`, `process_owner_stub.cpp`, and unused `smux` frame-cap fields; aligned shell completions, `.deb`/`.rpm`/Arch sysusers & helper scripts; expanded `docs/configuration/` into modular field-by-field KDL 2.0 references (`spec.md`, `inbounds.md`, `outbounds.md`, `dns-and-routing.md`, `endpoints.md`, `services.md`, `rule-sets.md`) and aligned all reference, architecture, design-principle, platform, build, and development documentation against current source.
