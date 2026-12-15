# C++ Modules 组织

全仓采用无前缀 C++26 命名模块与领域命名空间（`containers`、`functional`、`utility`、`encoding`、`platform`、`crypto`、`tls`、`quic`、`dns`、`rules`、`relay` 等），第三方模块封装直接导出同名模块与命名空间（`capy`、`corosio`、`glaze`、`boringssl`、`blake3`、`nghttp2`、`ngtcp2`、`nghttp3`，以及由索引生成的 `proxy.v4`）。核心采用 Clang（`llvm@23.1.6`，macOS/iOS 固定 `llvm@23.1.3`）+ C++26 + 静态 `libc++`（Linux 桌面端对齐预编译 Slint SDK 使用 `libstdc++`）。

## 命名与无前缀约定

- **项目自有模块与命名空间**：统一采用领域短名，不使用 `nexus.` / `nexus::` 前缀，例如 `containers.inplace_vector`（`containers::`）、`functional`（`functional::`）、`utility`（`utility::`）、`encoding.base64`（`encoding::`）、`logging`（`logging::`）、`state.*`（`state::`）与 `platform.*`（`platform::`）。
- **第三方模块封装与测试模块**：`3rdparty/modules/` 统一导出裸库模块名与命名空间（`capy`、`corosio`、`glaze`、`boringssl`、`blake3`、`nghttp2`、`ngtcp2`、`nghttp3`）；`tests/` 下测试辅助模块统一使用 `test.*` 与 `test::`。
- **内部工作区包与自有索引标识**：根工作区包与终端分发名为 `nexus`，内部各源码与测试子包（`src/*`、`tests/*`、`3rdparty/mcpp-corosio`）直接以职责名作为 mcpp 包名；自有 `3rdparty/mcpp-index` 通过 `[workspace.indices] default = { path = "3rdparty/mcpp-index" }` 重定向默认索引，全部 17 个第三方源码/SDK 配方均采用无前缀短名（`pkgs/<首字母>/<name>.lua`，无 `nexus.` 前缀，每个需补丁的包仅保留单份 `mcpp-exact.patch` 与单处依赖声明）。

## 核心模块与包层次

| 包目录 / 模块组 | 职责 |
| --- | --- |
| `3rdparty/modules/`（`blake3`、`boringssl`、`capy`、`corosio`、`glaze`、`nghttp2`、`ngtcp2`、`nghttp3`）与索引生成的 `proxy.v4` | 封装并导出各第三方库的所需 C++/C ABI 接口；`corosio` 支持 Linux `uring`/`epoll`、Darwin `kqueue` 与 Windows `iocp` |
| `src/base/containers/`（`containers.*`） | 固定容量 `inplace_vector`（含 `erase`/`erase_if`）、`ring_queue`、`swiss_group`、`flat_hash_map`（含 `FlatHashMap` / `FlatStringMap`）、`flat_hash_set`、`flat_id_map`、`lru_slab` 与 `cache_index` |
| `src/base/functional/`（`functional`） | 基于 `proxy.v4` 的 `function_ref`、`move_only_function` 与 `copyable_function` |
| `src/base/utility/`（`utility`） | `atomic_shared_ptr`、`scope_exit`、跨平台常量栅栏清零 `secure_zero` 与 `tls_fingerprint` |
| `src/base/encoding/`（`encoding.*`） | `base64`（含 `decode_base64_pem`）、`base64_key`（SS-2022 密钥解码）、`endian`、`hex` 与 `json` |
| `src/base/platform/`（`platform.*`） | OS 文件、IP 地址、进程归属、Unix Socket、网络选择、Netlink/resolved 与平台后端 |
| `src/base/crypto/`（`crypto`、`crypto.spki`） | BoringSSL `libcrypto` AEAD / ECDH / HKDF / ML-KEM-768 / ML-DSA-65 原语包装与共享 X.509 SPKI DER 校验 |
| `src/net/rules/`（`policy`） | 独立规则语义模型、KDL/BEVE/SRS 解码、`NXMM` 零拷贝 mmap 规则集、DNS 策略与 `rulefile` 原子 I/O（零代理/应用依赖） |
| `src/net/core/`（`net-core`） | 独立 C++26 协程异步网络框架：Coro/Socket、TLS 1.3/1.2（+ uTLS/ECH/mTLS/kTLS）、HTTP/1.1 & HTTP/2、QUIC & 独立 HTTP/3（`http3-client`、`http3-client-profile`、RFC 9297/9298 `http3-datagram` 与 `connect-udp` 模板解析）、WebSocket/gRPC/HTTPUpgrade/XHTTP/Mux、`FinalMask` 正交 TCP/UDP 流量遮罩（`finalmask`）、SBO 协议嗅探与 Logging/Memory/State（100% 零代理/应用依赖） |
| `src/net/dns/`（`dns`）与 `src/net/dns-shared/`（`dns-group-core`） | 100% 零代理依赖的独立异步 DNS 引擎（DoU/DoT/DoH/DoQ/DoH3/DHCP/mDNS/FakeIP/乐观缓存/单飞去重/共享视图） |
| `src/net/tun/`（`tun`） | 独立零宏跨平台系统 TUN 与用户态 L3/L4 TCP/UDP/ICMP 协议栈（零代理/应用依赖） |
| `src/protocols/`（`protocols`） | Layer 3 代理、VPN 与运维协议状态机（SOCKS5、UoT、VLESS/REALITY(+ML-DSA-65)/Vision/XUDP/VLESS Encryption、SS-2022、Trojan、AnyTLS、Hy2、TUIC、MASQUE、WireGuard、Tailscale、OpenVPN、OpenConnect、SSH、Naive、Snell、ShadowTLS、ACME、NTP） |
| `src/relay/`（`relay-runtime`） | 零虚派发异步转发内核、入站监听、会话接管、7 类 L3 Endpoints 运行时与代际热重载 |
| `src/app/config/`（`app-config`） | Nexus KDL 2.0 主配置解析与强类型校验（单向依赖 `policy`、`net-core` 与 `base/*`） |
| `src/app/provider/`（`app-provider`） | 外部订阅格式转换（URI / Clash YAML / sing-box JSON / OVPN）与 Workspace v2 合成/E2EE 同步 |
| 根包 `nexus`（`src/app/tools/`、`src/app/control_api/`） | CLI（`nexus`）、嵌入式 Thin C ABI（`include/nexus/core_c_api.h`）与可选 HTTP/UDS 控制面 |

## 可独立复用的框架子包边界

通过 `mcpp` 源码级模块组合（C++26 命名模块 + 全程序 LTO / PGO 内联），上述解耦带来**零运行时性能损耗**（零虚派发、零额外 ABI 边界、零堆分配增加），同时形成 4 组可直接对外复用的纯基础/网络框架子包：

- **`src/base/*`**（`containers` / `functional` / `utility` / `encoding` / `crypto` / `platform`）：纯 `import std;` 现代 C++26 叶子基础库。
- **`src/net/core/`**（`net-core`）：独立异步网络框架（可脱离代理业务单独构建，例如 `mcpp build -p net-core --features tls,http2,quic-tls,http3-client,finalmask,quic-sniff,websocket,grpc-tls,h2mux`），并通过 `mcpp 2026.12.13.2+` 的 `[defines.<MACRO>]` 暴露 `NEXUS_SNIFF_INLINE_BYTES`、`NEXUS_STREAM_RELAY_LARGE_BYTES`、`NEXUS_STREAM_RELAY_POOL_CAP` 等带范围校验的编译期调优参数（`scope = "private"`，零宏泄漏；`mcpp why defines` 可查溯源）。
- **`src/net/tun/`**（`tun`）与 **`src/net/dns/`**（`dns`）：100% 零代理依赖的跨平台用户态包栈与全功能异步 DNS 引擎（含 `https3-query` 与泛型 `fakeip`，由 `tests/net-core-consumer/` 与 `tests/mcpp_sidecar_isolation.py` 持续门禁校验）。
- **`src/net/rules/`**（`policy`）：可独立复用的高性能规则编译与 `NXMM` mmap 匹配引擎（例如 `mcpp build -p policy --features srs`）。

## 模块解耦原则

1. 项目自有 C++ 接口通过命名模块导出，内部实现拆分为模块实现单元或私有分片（`module :private;`），保持依赖图严格无环。
2. 第三方头文件和宏仅进入对应封装模块的 Global Module Fragment，不向外泄露给业务消费者。
3. 业务可失败操作优先返回 `std::expected`，正常缺失优先返回 `std::optional`；构建期通过原生 `mcpp --locked` 与 `tests/mcpp_sidecar_isolation.py` 核验依赖裁剪、Layer 2 零代理污染以及 Layer 3 协议间零横向依赖（MASQUE、NaiveProxy、XHTTP、Hysteria2 等仅垂直依赖 `net-core`，互不引用）。
