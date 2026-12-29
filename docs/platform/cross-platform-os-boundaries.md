# Cross-Platform OS Boundary & Portability Matrix

This matrix covers the [workspace bindings](../architecture/config-boundary.md) and the separate platform requirements for running the forwarding service.

## 1. Core Decoupling Summary

- **Zero-libc `platform.ip_address`**: Pure C++26 `constexpr` IPv4/IPv6 parser (`parse_ip_address`), strict RFC 5952 canonical formatter (`format_ipv4`/`format_ipv6`/`format_ip_address`), and `std::byteswap` byte-order helpers (`host_to_net16/32`, `net_to_host16/32`).
- **`<arpa/inet.h>` isolated to OS-specific boundary TUs**: Removed from portable core logic and confined strictly to platform-specific files (`src/relay/tproxy_{udp,reply_cache}_linux.cpp`, `src/net/socket/tcp_fast_open_linux.cpp`, `src/net/packet/tun_network_darwin.cpp`, `src/app/tools/svc_bridge_linux.cpp`, `src/base/platform/process_owner_darwin.cpp`, plus POSIX desktop adapters).
- **Platform defaults & edge-case guards (`src/base/platform/platform_defaults.cppm`)**: Centralizes `TargetPlatform` safe MTU defaults & clamping (`4064` Apple NE `utun` headroom ceiling, `9000` Android VPN `ENOBUFS` ceiling, `1500` Windows Wintun), Linux TUN GSO `< 49152` guard, Darwin `pcblist_n` 8-byte alignment stride (`>=22: 408B / <22: 384B`), Windows pseudo-PID `0`/`4` mapping, Android `uid % 100000` AppID normalization & `/system/bin/app_process*` Zygote filter, Windows `fec0::/10` phantom IPv6 DNS filter, and Winsock2 `IP_UNICAST_IF` (big-endian) vs `IPV6_UNICAST_IF` (host-endian) option encoding.
- **Tri-OS socket & host primitive module routing (`[target.'cfg(...)'.build] sources`)**: Split `src/base/platform/{socket_options.cppm,socket_namespace_{linux,darwin,windows}.cpp,os_fs_{posix,windows}.cpp,udp_batch_{posix,windows}.cppm,udp_batch_{linux,posix,windows}.cpp}`, `src/base/logging/{fd,sink}_{posix,windows}.*`, `src/base/state/{file,lock}_{posix,windows}.*`, `src/app/control_api/http_socket{.cppm,_posix.cpp,_windows.cpp}`, `src/net/dns/local_config_io_{posix,windows}.cpp`, `src/relay/socket_uid_{linux,other}.cpp`, `src/relay/process_owner_linux.cpp`, `src/relay/session_splice_{linux,stub}.cpp`, `src/app/tools/{local_control_{posix,windows}.cppm,control_{posix_common,linux,posix,windows}.cpp,tun_device_runtime_common.cppm,tun_event_wait_{posix,windows}.cppm,tun_event_wait_{linux,posix,other,windows}.cpp}`, and Desktop `desktop/src/{tray_{controller.cppm,controller.cpp,linux_sni.cpp,win32.cpp,stub.cpp},async_worker.cppm}` (non-virtual `NativeTraySession` platform hooks + 48-byte SBO `AsyncWorker`, zero OS `#if`, zero `struct Impl` Pimpl, zero virtual dispatch) so `mcpp` compiles and imports only the target OS module units (eliminating `#if defined(_WIN32)` / header includes inside C++26 module purviews); Darwin (`IP_BOUND_IF`/`IPV6_BOUND_IF`/`SO_NOSIGPIPE`/`TCP_KEEPALIVE`, `F_FULLFSYNC`, `st_mtimespec`/`st_ctimespec` via C++20 `if constexpr (requires)` in `local_config_io_posix.cpp`) and Windows (`IP_UNICAST_IF`/`IPV6_UNICAST_IF`/`SIO_UDP_CONNRESET`, `CreateFileW`/`WriteFile`/`FlushFileBuffers`/`MoveFileExW`/`LockFileEx`, Named Pipe `\\.\pipe\nexus-control` with owner-only SDDL, WinSock2 nonblocking `control_api.http_socket`) paths live cleanly alongside Linux LP64 `static_assert` invariants.
- **Cross-platform OS FS + Logging + State + Control**: Provides `src/base/platform/os_fs{.cppm,_darwin.cpp,_posix.cpp,_unix.cpp,_windows.cpp}` (`sync_native_handle`, `atomic_replace_path`, `is_reparse_or_symlink`, `normalize_windows_pipe_name`), `src/base/logging/{fd,sink}_{posix,windows}.*`, `src/base/state/{file,lock}_{posix,windows}.*`, `src/app/control_api/http_socket{.cppm,_posix.cpp,_windows.cpp}`, and `src/app/tools/control_{posix_common,linux,posix,windows}.cpp`.
- **BoringSSL `crypto::random_bytes` unified for `state`**: Removed `<sys/random.h>` (`getrandom`) from `src/base/state/fakeip_meta.cpp` and `src/base/state/ruleset_index.cpp`.
- **Linux AArch64 ABI alignment**: Fixed `O_NOFOLLOW` (`32768` on `aarch64` vs `131072` on `x86_64`) in `src/base/platform/netlink_abi.cppm`, relaxed 6 LP64 guards, and locked system header constants with `static_assert` in `src/base/platform/socket_namespace_linux.cpp`.
- **Aggregate profile features & canonical target profiles**: `mcpp/{darwin-arm64,windows-x64}/mcpp.toml` consume `features = ["profile-sidecar", "management"]`, `mcpp/android-arm64/mcpp.toml` consumes `features = ["profile-desktop-client", "android-sidecar"]`, and `mcpp/ios-arm64/mcpp.toml` targets the embedded NetworkExtension shared library (`XCFramework`), while Linux full profiles consume `profile-linux` (with runtime `io_uring -> epoll` auto-fallback).

## 2. OS-Specific Boundaries Status

| Subsystem | Files | Linux / POSIX Primitives | Android (`aarch64-linux-android`) | Windows (`x86_64-windows-msvc`) | Apple (`arm64-apple-darwin/ios`) |
| --- | --- | --- | --- | --- | --- |
| **Event Loop** | Corosio 0.3.28 | `epoll` / `io_uring` | `epoll` (locked) | IOCP (`corosio/iocp`) | `kqueue` (`corosio/kqueue`) |
| **Socket Binding & UDP** | `src/base/platform/{socket_options.cppm,socket_namespace_{linux,darwin,windows}.cpp,udp_batch_{posix,windows}.cppm,udp_batch_{linux,posix,windows}.cpp}` | `SO_BINDTODEVICE`, `SO_MARK`, `TCP_USER_TIMEOUT`, `recvmmsg`/`sendmmsg`, GSO | `protect-socket` (`SCM_RIGHTS`) | `IP_UNICAST_IF` (BE) / `IPV6_UNICAST_IF` (HE) + `SIO_UDP_CONNRESET`, Winsock2 batch | `IP_BOUND_IF` / `IPV6_BOUND_IF` + `SO_NOSIGPIPE`, POSIX batch |
| **Process Lookup / Splice** | `src/base/platform/process_owner_{linux,darwin,windows,other}.cpp`, `src/relay/socket_uid_{linux,other}.cpp`, `src/relay/process_owner_linux.cpp`, `src/relay/session_splice_{linux,stub}.cpp` | `SOCK_DIAG`, `/proc`, `splice(2)` | `/proc` + `app_process*` Zygote filter | IP Helper Table (`GetExtendedTcpTable`/`UdpTable` + `QueryFullProcessImageNameW`, PID `0`/`4`) | `sysctlbyname("net.inet.{tcp,udp}.pcblist_n")` (`408B`/`384B` stride) + `proc_pidpath` |
| **Logging I/O** | `src/base/logging/{fd_posix.cppm,fd_windows.cppm,sink_posix.cpp,sink_windows.cpp}` | `writev`, `poll`, `open`, `SIGPIPE` | Native Linux (active) | `WriteFile`, `CreateFileW`, `MoveFileExW` | Native POSIX (`writev`/`poll`, `sigwait`) |
| **State Storage** | `src/base/state/{file_posix.*,file_windows.*,lock_posix.*,lock_windows.*,snapshot.cpp}` | `openat`, `O_NOFOLLOW`, `flock`, `fsync`, `renameat` | Native Linux (active) | `CreateFileW`, `LockFileEx`, `FlushFileBuffers`, `MoveFileExW` | Native POSIX (`openat`/`flock`/`fcntl(F_FULLFSYNC)`) |
| **Control IPC** | `src/app/tools/{local_control_{posix,windows}.cppm,control_{posix_common,linux,posix,windows}.cpp}`, `src/app/control_api/{http_socket.cppm,http_socket_posix.cpp,http_socket_windows.cpp,http_server.cpp}` | `AF_UNIX`, `SO_PEERCRED` | Native Linux (`AF_UNIX` + HTTP `/v1`) | Named Pipe (`\\.\pipe\nexus-control` owner SDDL + client owner SID verify) + WinSock2 HTTP `/v1` | `AF_UNIX` (104B `sun_path` limit, `getpeereid`) + HTTP `/v1` |
| **TUN / Routing** | `src/net/packet/tun_{linux,darwin,windows}.*`, `src/net/packet/tun_network_{darwin,windows}.*`, `src/app/tools/{tun_device_runtime_common.cppm,tun_event_wait_{posix,windows}.cppm,tun_event_wait_{linux,posix,other,windows}.cpp}`, `src/base/platform/{netlink*,nftables*}` | `/dev/net/tun` (GSO `< 49152`), `rtnetlink`, `NETLINK_NETFILTER` | External `VpnService` `device-fd` (MTU `<= 9000`) | Wintun ring (MTU `1500`) + `WintunGetReadWaitEvent` / `capy::BoundWake<corosio::io_context>` (`TunEventWait`) + IP Helper API | `utun` (4-byte PI header strip/prepend) / `NEPacketTunnelProvider` (MTU `<= 4064`, `TunnelSettingsBuilder.swift` excludes `224.0.0.251` mDNS), `PF_ROUTE` (read-only `SCDynamicStore` in `network_state_darwin*.cpp`) |
| **Host DNS** | `src/net/dns/{local_config.cppm,local_config.cpp,local_config_io_{posix,windows}.cpp}`, `src/base/platform/{dbus_wire.cppm,resolved_bus.cpp}` | Pure C++26 raw D-Bus wire over `AF_UNIX` (`systemd-resolved`), `/etc/resolv.conf` | `d.sock` local DNS bridge (`type="local" bridge-socket="..."` -> `DnsResolver.rawQuery`) | `GetAdaptersAddresses` + `hosts` (`local_config_io_windows.cpp`), filters `fec0::/10` | `NEDNSSettings` / `SCDynamicStore` (`st_mtimespec` via `if constexpr` in `local_config_io_posix.cpp`) |
| **Desktop Tray** | `desktop/src/tray_{controller.cppm,controller.cpp,linux_sni.cpp,win32.cpp,stub.cpp}` (`NativeTraySession`, zero OS `#if` / Pimpl / virtual) | D-Bus SNI + `dbusmenu` | N/A | Win32 `Shell_NotifyIconW` | Stub (native SwiftUI `MenuBarExtra` in `apple/`) |

---

## 3. Standardized Cross-Platform Core Binary & Path Matrix

Standalone Core (`nxd` CLI / system service) and GUI clients (`nxui` / `Nexus.app` / mobile apps) **MUST use strictly separate runtime, config, data, cache, log, and IPC namespaces** so both can be installed and run simultaneously on the same host with **zero file, database, socket, or service collision**.

### 3.1 Cross-Platform Summary Matrix

The executable paths below select the forwarding program. Slint clients link the C++ configuration library directly. Android and Apple clients use native bindings. Workspace composition, sharing and sync do not require a separate management CLI.

| Platform & Role | Core Binary / Packaging | Config Dir | Data Dir | Cache Dir | Log Dir | Runtime / IPC | Settings Controls (`Settings → Storage`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Linux — Standalone Core (`nxd`)** | `/usr/bin/nxd`; ships `nxd.service` + `nxd@.service` + `/usr/lib/sysusers.d/nexus.conf` (`User=nexus`) | System: `/etc/nexus`<br>User CLI: `~/.config/nexus` | System: `/var/lib/nexus`<br>User CLI: `~/.local/share/nexus` | System: `/var/cache/nexus`<br>User CLI: `~/.cache/nexus` | System: journald / `/var/log/nexus`<br>User CLI: `~/.local/state/nexus` | System: `/run/nexus`<br>User CLI: `$XDG_RUNTIME_DIR/nexus` | CLI flags / config file (no GUI) |
| **Linux — Desktop GUI (`nxui`)** | Lookup: `core_binary_path` → `NEXUS_CORE_BIN` → `<exe>/../lib/nexus-desktop/nxp` → `/usr/lib/nexus-desktop/nxp` → `/usr/libexec/nexus-desktop/nxp` → `./nxp` → `PATH` (`nxp`). **NO systemd units.** | `$XDG_CONFIG_HOME/nexus-desktop` (`~/.config/nexus-desktop`) | `$XDG_DATA_HOME/nexus-desktop` (`~/.local/share/nexus-desktop`) | `$XDG_CACHE_HOME/nexus-desktop` (`~/.cache/nexus-desktop`) | `$XDG_STATE_HOME/nexus-desktop/logs` (`~/.local/state/nexus-desktop/logs`) | `$XDG_RUNTIME_DIR/nexus-desktop` (`control.sock`, PID, lock) | Inspect paths, Open Folder, Override Core / Data / Log, Reset to Default |
| **Windows — Standalone Core (`nxd.exe`)** | Service / CLI `nxd.exe` | Service: `%ProgramData%\Nexus`<br>CLI: `%APPDATA%\Nexus` | Service: `%ProgramData%\Nexus`<br>CLI: `%APPDATA%\Nexus` | `%ProgramData%\Nexus\cache` / `%LOCALAPPDATA%\Nexus\cache` | `%ProgramData%\Nexus\logs` / `%LOCALAPPDATA%\Nexus\logs` | `\\.\pipe\nexus-control` (owner/admin DACL) | CLI / SCM service config |
| **Windows — Desktop GUI (`nxui.exe`)** | Lookup: `core_binary_path` → `NEXUS_CORE_BIN` → exe-adjacent `nxp.exe` → `PATH` (`nxp.exe`) | `%APPDATA%\NexusDesktop` | `%APPDATA%\NexusDesktop` | `%LOCALAPPDATA%\NexusDesktop\cache` | `%LOCALAPPDATA%\NexusDesktop\logs` | `\\.\pipe\nexus-desktop-control` (owner-only DACL) | Inspect paths, Open Folder, Override Core / Data / Log, Reset to Default |
| **macOS — Standalone Core (`nxd`)** | `/usr/local/bin/nxd` or Homebrew; optional `launchd` daemon | System: `/usr/local/etc/nexus`<br>CLI: `~/.config/nexus` | System: `/usr/local/var/lib/nexus`<br>CLI: `~/.local/share/nexus` | `~/Library/Caches/Nexus` | System: `/usr/local/var/log/nexus`<br>CLI: `~/Library/Logs/Nexus` | `/var/run/nexus/c.sock` (`<104B`) | CLI / `launchd` plist |
| **macOS — GUI App (`Nexus.app`)** | `Contents/Frameworks/libnexus_workspace.dylib` for configuration and `Contents/Helpers/nxp` for forwarding (+ `/Library/Application Support/NexusDesktop/bin/nxp` if TUN daemon installed); non-sandboxed allows override | `~/Library/Application Support/NexusDesktop` (or App Group `group.org.nexus.apple`) | `~/Library/Application Support/NexusDesktop` (or `<AppGroup>/data`) | `~/Library/Caches/NexusDesktop` (or `<AppGroup>/cache`) | `~/Library/Logs/NexusDesktop` (or `<AppGroup>/logs`) | `<AppGroup>/c.sock` or `/var/run/nexus-desktop/c.sock` (`<104B`) | Inspect paths, Reveal in Finder, optional Core/Data/Log override (non-sandboxed), Reset to Default |
| **iOS (`Nexus` + `NEPacketTunnelProvider`)** | Embedded in-process dynamic framework (`NexusCoreC.framework` / `NexusCore.xcframework`, **no external executable**) | `<AppGroup>/data` (`group.org.nexus.apple`) | `<AppGroup>/data` (`nexus-client.db`, runtime, state) | `<AppGroup>/cache` | `<AppGroup>/logs` | `<AppGroup>/c.sock` (`<104B`) | Storage breakdown, Clear Cache, Export/Import backup (**NO Core binary input**) |
| **Android (`Nexus` APK)** | `libnexus_workspace.so` for JNI and `libnxp.so` for the ARM64 forwarding process | `filesDir/nexus-app/data` | `filesDir/nexus-app/data` (`nexus-client.db`, `0600` secrets) | `cacheDir/nexus-app` | `filesDir/nexus-app/logs` | Private short-path UDS (`<108B`, `p.sock`/`c.sock`/`d.sock`/`t.sock`) | Path/storage overview, Clear Cache, Export/Import backup (**NO external binary input**) |

### 3.2 Linux Desktop (`nxui`) vs Standalone Core (`nxd`)

- **Strict Package & Service Separation**:
  - Standalone Core packages (`nexus` `.deb` / `.rpm` / `.pkg.tar.zst`) install `/usr/bin/nxd` and ship `systemd` units (`/usr/lib/systemd/system/nxd.service`, `nxd@.service`, and `/usr/lib/sysusers.d/nexus.conf` for static `User=nexus`/`Group=nexus`) using `/etc/nexus`, `/var/lib/nexus`, `/var/cache/nexus`, and `/run/nexus` (user-invoked CLI uses `~/.config/nexus`, `~/.local/share/nexus`, `~/.cache/nexus`, `~/.local/state/nexus`, `$XDG_RUNTIME_DIR/nexus`).
  - The optional `nexus-tools` package installs `/usr/bin/nxc` for management commands and local IPC.
  - Desktop GUI packages (`nexus-desktop` `.deb` / `.rpm` / `.pkg.tar.zst`) install `/usr/bin/nxui` without systemd service units. They bundle a private `--client-only` core binary at `/usr/lib/nexus-desktop/nxp` (or `/usr/libexec/nexus-desktop/nxp` on libexec-convention distros) and supervise it strictly as a user-session child process (or via the desktop TUN helper when TUN is enabled).
- **Core Binary Resolution Order (`nxui`)**:
  1. Explicit user override (`core_binary_path` in host bootstrap settings).
  2. `NEXUS_CORE_BIN` environment variable.
  3. Bundled private `--client-only` core binary, checked in order:
     - `<exe_dir>/../lib/nexus-desktop/nxp`
     - `/usr/lib/nexus-desktop/nxp`
     - `/usr/libexec/nexus-desktop/nxp`
     - Executable-adjacent `./nxp` (same directory as `nxui`)
  4. System `PATH` lookup (`nxp`).
- **Standard XDG Directories (`nexus-desktop`)**:
  - **Config**: `$XDG_CONFIG_HOME/nexus-desktop` (default `~/.config/nexus-desktop`) — host path bootstrap (`paths.json`) and desktop host preferences.
  - **Data**: `$XDG_DATA_HOME/nexus-desktop` (default `~/.local/share/nexus-desktop`) — `nexus-client.db` (SQLite 3 WAL, `0600`), generated runtime KDL (`runtime/`), `0600` secrets (`secrets/`), selector state (`state/`).
  - **Cache**: `$XDG_CACHE_HOME/nexus-desktop` (default `~/.cache/nexus-desktop`) — remote rule-set cache and ephemeral downloads.
  - **Logs**: `$XDG_STATE_HOME/nexus-desktop/logs` (default `~/.local/state/nexus-desktop/logs`) — rotating core & GUI logs.
  - **Runtime**: `$XDG_RUNTIME_DIR/nexus-desktop` (fallback `/tmp/nexus-desktop-<uid>` verified `0700` owner-owned) — control UDS (`control.sock`), single-instance lock, PID file.
- **Portable Mode**: Enabled when a `portable` marker file exists beside the `nxui` executable (maps `config_dir` and `data_dir` to `<exe_dir>/data`, with `data/cache` and `data/logs`) OR when `NEXUS_DATA_DIR=<dir>` is set (maps `config_dir` and `data_dir` to `<dir>`, `cache_dir` to `<dir>/cache`, and `log_dir` to `<dir>/logs`), while keeping UDS in `$XDG_RUNTIME_DIR/nexus-desktop` (or `/tmp/nexus-desktop-<uid>`) to stay within `sun_path` (`108B`) limits.
- **Settings Controls (`Settings → Storage`)**: Inspect resolved paths (with copy), Open Folder, override **Core path** (`core_binary_path`), **Data dir** (`data_dir`), **Log dir** (`log_dir`), and **Reset to Default**.

### 3.3 Windows Desktop (`nxui.exe`) vs Standalone Core (`nxd.exe`)

- **Namespace Separation**:
  - Standalone Core uses `%ProgramData%\Nexus` (Windows Service) or `%APPDATA%\Nexus` (user CLI) and Named Pipe `\\.\pipe\nexus-control`.
  - Desktop GUI uses `%APPDATA%\NexusDesktop` / `%LOCALAPPDATA%\NexusDesktop` and Named Pipe `\\.\pipe\nexus-desktop-control` (owner-only DACL).
- **Core Binary Resolution Order (`nxui.exe`)**:
  1. Explicit user override (`core_binary_path`), then the `NEXUS_CORE_BIN` environment variable.
  2. Executable-adjacent `nxp.exe` (bundled `--client-only` core in the same folder as `nxui.exe`).
  3. System `PATH` lookup (`nxp.exe`).
- **Standard Known Folders** (resolved via `SHGetKnownFolderPath`):
  - **Config & Data**: `%APPDATA%\NexusDesktop` (`FOLDERID_RoamingAppData\NexusDesktop`) — `nexus-client.db`, generated runtime config, private-ACL `secrets\`, selector state, host bootstrap prefs.
  - **Cache**: `%LOCALAPPDATA%\NexusDesktop\cache` (`FOLDERID_LocalAppData\NexusDesktop\cache`) — rule-set cache & temp downloads.
  - **Logs**: `%LOCALAPPDATA%\NexusDesktop\logs` (`FOLDERID_LocalAppData\NexusDesktop\logs`) — rotating core & GUI logs.
- **Portable Mode**: Enabled when a `data\` directory exists beside `nxui.exe` (or `NEXUS_DATA_DIR` is set), storing config/data in `.\data\`, cache in `.\data\cache\`, and logs in `.\data\logs\`.
- **Privileged TUN Helper (`NexusTunHelper` Service)**: Stages `nexus-tun-helper.exe`, `nxp.exe`, and `wintun.dll` under `%ProgramData%\Nexus\helper` with verified `SYSTEM`/`Administrators` ownership + protected DACL and HKLM-pinned SHA-256 hashes (both `nxp.exe` and `wintun.dll`). On `START`, validates and sandboxes `config.kdl` (rejecting raw strings, privileged service/provider blocks, and out-of-workdir paths) and copies owner-verified `secrets\` files into `SYSTEM`-only `%ProgramData%\Nexus\helper\runtime` (`D:P(A;OICI;GA;;;SY)`), wiping staged runtime files on `STOP`/failure/uninstall.
- **Settings Controls (`Settings → Storage`)**: Inspect resolved paths, Open Folder (Explorer), override **Core path** (`core_binary_path`), **Data dir** (`data_dir`), **Log dir** (`log_dir`), and **Reset to Default**.

### 3.4 macOS (`Nexus.app` + Optional Privileged TUN Daemon)

The signed release bundles `Contents/Frameworks/libnexus_workspace.dylib`. [EmbeddedCoreCAPIHooks](../../apple/Sources/NexusCoreBridge/EmbeddedCoreCAPIHooks.swift) first looks for native symbols already linked into the app and can load the bundled library once. Missing workspace symbols produce an error. The forwarding executable is never a fallback for these calls.

- **Namespace Separation & Security Constraints**:
  - Standalone Core CLI/service uses `/usr/local/etc/nexus/config.kdl`, `/usr/local/var/lib/nexus`, `/usr/local/var/log/nexus/daemon.log`, `~/.config/nexus`, and `/var/run/nexus/c.sock`.
  - `Nexus.app` uses `NexusDesktop` directories (or App Group `group.org.nexus.apple` when sharing with `NEPacketTunnelProvider`) and `/var/run/nexus-desktop/c.sock` for its optional privileged TUN helper daemon.
- **Core Binary Resolution**:
  - Bundled core: `Nexus.app/Contents/Helpers/nxp` (code-signed inside the bundle).
  - Privileged TUN helper daemon (when installed):
    - SwiftUI `Nexus.app`: LaunchDaemon `org.nexus.apple.daemon` (`/Library/Application Support/NexusDesktop/bin/nxp`).
    - Slint `nxui` (optional macOS build): LaunchDaemon `io.nexus.tun-helper` (`/Library/Application Support/Nexus/bin/nxp`, root-owned, SHA-256 verified); on `START`, sandboxes `config.kdl` and stages owner-verified `0600` secret files into root-only `/Library/Application Support/Nexus/runtime` (`0700`/`0600`), zero-wiping and removing staged files on `STOP`/failure/uninstall.
  - **Non-sandboxed builds** (direct / Developer ID distribution) support `core_binary_path` override + **Reset to Default**. **Sandboxed / App Store builds** MUST forbid arbitrary external binary overrides and load only the signed bundled/in-process Core.
- **Standard Directories**:
  - **Data & Config**: `~/Library/Application Support/NexusDesktop` (standalone desktop) or App Group container `group.org.nexus.apple` (`<AppGroup>/data/` when sharing with `NEPacketTunnelProvider`).
  - **Cache**: `~/Library/Caches/NexusDesktop` (or `<AppGroup>/cache/`).
  - **Logs**: `~/Library/Logs/NexusDesktop` (or `<AppGroup>/logs/`).
  - **Runtime / IPC**: Short-path UDS strictly under the Darwin `104B` `sun_path` ceiling (`<AppGroup>/c.sock` or `/var/run/nexus-desktop/c.sock`).
- **Settings Controls (`Settings → Storage`)**: Inspect paths, **Reveal in Finder**, optional Core/Data/Log override (**non-sandboxed builds only**), and **Reset to Default**.

### 3.5 iOS (`Nexus` + `NEPacketTunnelProvider`)

- **In-Process Core & Sandbox Constraint**:
  - The host and the `NEPacketTunnelProvider` extension embed `NexusCoreC.framework` from `NexusCore.xcframework`. The host calls configuration functions directly. The extension runs the tunnel through the embedded runtime API.
  - **Hard UI Invariant**: iOS Settings **MUST NOT** expose a Core binary path input or arbitrary directory override.
- **Standard Directories** (App Group shared container `group.org.nexus.apple`):
  - `<AppGroup>/data/` — `nexus-client.db` (WAL), generated runtime config, selector state (credentials remain strictly in Apple Keychain).
  - `<AppGroup>/cache/` — rule-set cache & temporary downloads.
  - `<AppGroup>/logs/` — bounded rotating logs.
  - `<AppGroup>/c.sock` — short-path UDS (`<104B`).
- **Settings Controls (`Settings → Storage`)**: Storage breakdown (Data / Cache / Logs), **Clear Cache**, and **Export / Import Backup**.

### 3.6 Android (`Nexus` APK)

- **Native components in the ARM64 APK**
  - The app loads `libnexus_workspace.so` through JNI. [mcpp/android-client](../../mcpp/android-client/mcpp.toml) builds it with Android NDK 30 for API 29 or newer. It handles workspace composition, import, sharing, sync and UDP probes.
  - The forwarding service starts `libnxp.so`, the packaged `nxp` executable built with the Android NDK for `aarch64-linux-android`. It links dynamically against Bionic and uses the system allocator. `useLegacyPackaging = true` extracts the binary into `applicationInfo.nativeLibraryDir` so `ProcessBuilder` can launch it. The APK includes `nxp.sha256` for verification. TUN packets stay in the forwarding process.
  - **Hard UI Invariant**: Android Settings **MUST NOT** expose arbitrary external Core binary path inputs or arbitrary filesystem directory overrides.
- **Standard Directories** (naturally sandbox-isolated per app UID):
  - **Data**: `filesDir/nexus-app/data` — `nexus-client.db` (SQLite 3 WAL), generated runtime config, `0600` secret files (with sync/remote credentials backed by Android Keystore), selector state. Excluded from OS cloud auto-backup (`data_extraction_rules` / `full_backup_content`).
  - **Logs**: `filesDir/nexus-app/logs` — rotating core & client logs (excluded from backup).
  - **Cache**: `cacheDir/nexus-app` — rule-set cache & temporary downloads (OS-reclaimable).
  - **Runtime / IPC**: Private short-path UDS (`<108B`) for `VpnService.protect` (`SCM_RIGHTS`) and control IPC.
- **Settings Controls (`Settings → Storage`)**: Path & storage breakdown overview, **Clear Cache**, and **Export / Import Backup** (Storage Access Framework).

---

## 4. Canonical Settings Storage Keys & Path Invariants

### 4.1 Canonical Storage Keys

Path overrides are **strictly host-local** and MUST NEVER be serialized into portable `Workspace v2` JSON, `nexus://share/` links, or WebDAV E2EE sync envelopes. Because `data_dir` determines where `nexus-client.db` resides, these keys persist in the non-relocated host bootstrap config (e.g., `<bootstrap-config-dir>/paths.json` or portable root) read *before* opening SQLite:

| Key | Type | Platforms Allowed | Semantics |
| --- | --- | --- | --- |
| `core_binary_path` | `string` (empty = auto) | Linux, Windows, macOS (non-sandboxed) | Overrides Core executable lookup order. **Forbidden on iOS, Android, and sandboxed macOS.** |
| `data_dir` | `string` (empty = default) | Linux, Windows, macOS (non-sandboxed) | Overrides directory holding `nexus-client.db`, `runtime/`, `secrets/`, `state/`. |
| `config_dir` | `string` (empty = default) | Linux, Windows, macOS (non-sandboxed) | Overrides secondary host config directory (bootstrap pointer remains discoverable). |
| `cache_dir` | `string` (empty = default) | Linux, Windows, macOS (non-sandboxed) | Overrides rule-set and download cache directory. |
| `log_dir` | `string` (empty = default) | Linux, Windows, macOS (non-sandboxed) | Overrides rotating log output directory. |

### 4.2 Hard Invariants

1. **Fail-Closed Path Validation**:
   - `core_binary_path` MUST point to an existing regular executable file (reject directories, broken symlinks, non-executable files, and world-writable binaries/parent dirs whenever privileged TUN mode is active).
   - Directory overrides (`data_dir`, `config_dir`, `cache_dir`, `log_dir`) MUST be absolute canonicalized paths containing no NUL bytes, pointing to writable user-owned locations, and MUST reject hazardous overlaps (specifically `cache_dir == data_dir` or `cache_dir` containing `data_dir`, so **Clear Cache** can never delete `nexus-client.db` or `secrets/`).
2. **Safe Migration & Fallback Without Silent Data Loss**:
   - Changing `data_dir` MUST checkpoint WAL (`PRAGMA wal_checkpoint(TRUNCATE)`) and close `nexus-client.db` cleanly before switching:
     - If the target directory is empty, prompt **Move Data** vs **Start Empty** and verify atomic copy integrity before updating the bootstrap key.
     - If the target directory already contains `nexus-client.db`, prompt **Use Existing** vs **Cancel** — never overwrite silently.
   - If a previously configured override directory is missing or unreadable at startup (e.g. unmounted drive), surface an explicit warning banner with **Retry** / **Reset to Default** actions rather than silently creating a blank database that could later overwrite synced data.
3. **`0600` Secret File Permissions & Symlink Defense**:
   - All credential files (`secrets/`), bearer token files, and `nexus-client.db` (+ `-wal` / `-shm`) MUST be created atomically with owner-only permissions (`0600` files inside `0700` `secrets/` on POSIX; owner-only DACL on Windows; Keychain / Keystore on Apple / Android).
   - File operations on secrets and state MUST refuse symlinks and reparse points (`O_NOFOLLOW` / `is_reparse_or_symlink`).
4. **Reset to Default**:
   - Clears `core_binary_path`, `data_dir`, `config_dir`, `cache_dir`, and `log_dir` back to `""`, restoring canonical OS defaults (applying the same safe DB presence check if an active database resides at a custom `data_dir`).
5. **UI Isolation Boundary**:
   - Keep path inspection, folder actions and overrides in Settings → Storage. See the [client workflow](../design-principles/client-experience.md).

### 4.3 Runtime directories and launch options

Clients pass host paths to the configuration library. It emits native KDL settings for state, cache, logs and control sockets. A separately managed forwarding process can then load the resulting configuration using the same launch options as a standalone service. Embedded hosts use the runtime C API.

- **Core CLI Flags** (used by Desktop/CLI process supervision and validation):
  - `-D` / `--directory <dir>`: sets Core's working directory (e.g., `<data_dir>` or standalone instance root).
  - `-c` / `--config <file.kdl>` or `-C` / `--config-dir <dir>`: selects the composed runtime KDL file or config fragment directory (`<data_dir>/runtime/`).
  - `--host-override <file.kdl>`: applies host-managed `state`, `control`, `log`, `inbounds`, and `certificate` singletons via KDL AST merge when running a `Raw Config` (`Settings → Advanced`) without mutating the user's source file.
- **Core KDL Directory Fields** (emitted by GUI `HostConfig` during Workspace v2 composition or `--host-override` generation):
  - `state { directory "<data_dir>/state"; cache-directory "<cache_dir>"; }` — unifies FakeIP (`<data_dir>/state/fakeip/`), default selector persistence, and persistent caches (`<cache_dir>/dns/`, `<cache_dir>/rulesets/`, `<cache_dir>/nxmm/`).
  - `control` — binds `<runtime_dir>/control.sock` on Linux (`\\.\pipe\nexus-desktop-control` on Windows; `<AppGroup>/c.sock` or `/var/run/nexus-desktop/c.sock` on Apple to respect the `104B` `sun_path` limit) and sets `selector-state-directory` (e.g. `<data_dir>/state/selectors`) when overriding the default `state.directory` selector path.
  - `log { sink "file" path="<log_dir>/core.log"; }` — routes rotating Core logs directly into the platform-standard or user-overridden log directory.
  - **Secrets (`0600`)**: emitted under `<data_dir>/secrets/` (inside a `0700` owner-only directory; owner-only DACL on Windows) and referenced via content-hashed secret paths in generated runtime KDL.

```kdl
// Example host-generated directory bindings (identical Core primitives for GUI & standalone CLI)
state {
    directory "<data_dir>/state"
    cache-directory "<cache_dir>"
}
control socket="<runtime_dir>/control.sock" selector-state-directory="<data_dir>/state/selectors"
log {
    sink "file" path="<log_dir>/core.log"
}
```
