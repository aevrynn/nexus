# Nexus

Nexus 是采用 **C++26 Modules**（Clang `llvm@23.1.6`、`libc++` 静态链接）打造的现代通用代理平台（同时支持 `client` 与 `server`），由**独立无数据库高性能内核（`nexus`）**与**轻量多端原生客户端**组成：内置自研 TLS 1.2/1.3 与后量子 uTLS 指纹引擎、自研用户态 TUN TCP/IP 协议栈、有序路由与 DNS/FakeIP 引擎、Linux `io_uring` / `epoll` 自动回退事件后端，以及本地 IPC 与 HTTP/WS 控制面。

---

## 核心特性与架构亮点

### 1. 独立代理内核（Standalone Core · `nexus`）

- **单二进制、零数据库、低内存与无硬编码上限能力**：面向服务器、软路由、容器与高级 CLI 用户的独立代理核心，统一使用 KDL 2.0 主配置（`schema-version 1`）与无数据库崩溃安全状态存储；移除配置实体与运行期容器（QUIC、XUDP、SS-2022/Hy2 UDP、AnyTLS、gRPC、WireGuard 多 peer）的人为硬编码数量上限，默认值统一与 `sing-box` 对齐（如 `sessions-per-listener = 0`、REALITY `max-time-difference = 0`、Hysteria 2 `bbr`、保留上游 DNS TTL、嗅探默认上限对齐上游且支持 `0` 解除）；严格遵循五层无环模块架构（`src/base/` → 零代理依赖 `net-core`/`dns`/`policy`/`tun` → 协议家族零横向耦合 `protocols` → `relay-runtime` → `app`）。
- **现代异步数据面与零分配热路径**：基于零补丁 [capy 0.2.25](https://github.com/cppalliance/capy) 以及 [corosio 0.3.26](https://github.com/cppalliance/corosio) 与 [ngcpp/proxy 4.1.0](https://github.com/ngcpp/proxy)；Linux 默认按 `NEXUS_IO_BACKEND=auto` 在启动期探测 `io_uring` 并在不可用时无缝回退 `epoll`，叠加 `splice(2)`、Linux kTLS、UDP GSO/GRO 批处理、Vision 明文快路径、DNS 最小堆过期淘汰、线程本地可回收缓冲池及全事件驱动 `AsyncLoop` / `signal_set`（零忙轮询、零虚继承、核心源码零 OS `#if`）。
- **现代代理与抗封锁矩阵**：Direct / Block、SOCKS5 / Mixed、HTTP CONNECT（H1/H2/H3）、NaiveProxy（H2/H3 + padding）、SSHv2、Shadowsocks 2022（TCP / 原生 UDP / UoT v2 + `ssmapi`）、VLESS（TLS / REALITY + `ML-DSA-65` / VLESS Encryption `mlkem768x25519plus` / Vision / WS / HTTPUpgrade / gRPC / XHTTP / XUDP / `packetaddr`）、Trojan、AnyTLS、Hysteria 2（Brutal/BBR + 端口跳跃）、TUIC v5、正交 `FinalMask`（TCP/UDP 流量遮罩，接入 VLESS/Trojan/AnyTLS/TUIC）、Snell（出站 v4/v6、入站 v5/v6）、ShadowTLS v3、反向穿透、`bridge` 与外接 Tor 桥接；自研 uTLS 浏览器指纹默认启用后量子 `X25519MLKEM768` 并支持带有效期校验的叶证书 / SPKI SHA-256 pin-only 验签与 RFC 9345 Delegated Credentials；多路复用仅支持 `smux-v2` / `h2mux`（彻底移除 VMess、SOCKS4/4a、`smux-v1` 与经典 SS AEAD）。
- **7 类顶层 L3 `endpoints` 与主动连接迁移**：统一支持用户态与跨平台 `system #true` OS TUN——WireGuard / WARP（事件驱动 `on-demand`）、Tailscale（支持 Userspace/System Detour、交互式登录 `auth_url`、多 Home DERP 抖动抑制与独立 `derp-server`）、OpenVPN（客户端/服务端 + `.ovpn` 导入）、OpenConnect（CSTP / DTLS 1.2）及 MASQUE（`CONNECT-IP` / `CONNECT-UDP`）；QUIC 协议族（Hysteria 2 / TUIC v5 / MASQUE / Naive H3 / XHTTP H3）支持 `ngtcp2` 主动连接迁移（在途换绑零丢包）。
- **DNS、有序路由与热重载**：13 类 `dns.servers` 上游后端（`local`、`hosts`、`udp`、`tcp`、`tls`/DoT、`https`/DoH、`quic`/DoQ、`https3`/DoH3、`dhcp`、`mdns`、`tailscale`、`openvpn`、`openconnect`），并内置 `FakeIP` 引擎、`predefined` 规则动作、并发双栈 A/AAAA、乐观缓存与零 I/O `reverse-mapping`；KDL/BEVE/NXMM 规则集与 SRS 导入；可配置上限的 SBO 流式嗅探（默认对齐 `sing-box`，支持 `0` 解除上限）；非 TUN 1ms 路由/DNS 原子切换、统一 `ListenerReload` 换代与结构化 `restart_required` / `restart_reasons[]` 重启边界诊断契约。
- **Linux 服务打包边界**：独立内核包（`nexus`）附带官方 `nexus.service`、`nexus@.service`（原生双行 `ExecReload=` 与静态 `User=nexus`/`Group=nexus`）及 `/usr/lib/sysusers.d/nexus.conf`（`nexus-sysusers.conf`，见 [Linux Systemd 部署指南](docs/operations/linux-service.md)）。

> **本机实机压测基线**（Linux x86-64，Release `-Oz + ThinLTO`，`workers 4` / `io_uring`，2026-12-15）：
> Direct 单流 **129.53 Gbps** / 8 流 **128.45 Gbps**（P50 **0.32 ms**，排空匿名内存 **4.00 MiB RssAnon**）；Shadowsocks 2022 单流 **39.53 Gbps** / 8 流 **58.06 Gbps**；VLESS+TLS 1.3 单流 **42.12 Gbps** / 8 流 **48.73 Gbps**；VLESS REALITY + `ML-DSA-65` 单流 **43.19 Gbps** / 8 流 **58.22 Gbps**；VLESS+XHTTP `stream-one` **15.79 Gbps** / `packet-up` **9.29 Gbps**；WireGuard 激活空载仅 **5.0 次/秒** 唤醒（**0.0 ms CPU**）；`io_uring` 与 `epoll` 双后端 15s 热重载 Soak（各 32 次在线换代）`FD delta = 0`。完整 15 组实机数据见 [内核性能基准记录](docs/operations/benchmarks.md)。

### 2. 原生多端客户端（Native Multi-Platform Clients）

严格分离**核心数据面**与**端侧交互外壳**，独立内核与 GUI 客户端可独立部署，也可在同一台设备上完全隔离并存（详见 [跨平台 OS 边界矩阵](docs/platform/cross-platform-os-boundaries.md)）。四端统一遵循日常连接优先的交互流程，同时按平台使用原生控件和主题。Workspace v2（SQLite 3 WAL）由各端共享，经回环 HTTP `/v1/*` + `/v1/ws` 及本地 IPC 操控核心：

| 客户端 | 技术栈 | 隔离与打包说明 | 文档 |
| --- | --- | --- | --- |
| **Desktop GUI（Linux / Windows，macOS 见下方 Apple）** | Slint v1.19.1 + C++26 `import std;` | 进程名 `nexus-desktop`，配置/状态/IPC 隔离于 `nexus-desktop` / `NexusDesktop` 目录，Linux 发行包**不包含** systemd 单元；`desktop/` 亦支持 macOS 构建及 `nexus-tun-helper` | [desktop/README.md](desktop/README.md) |
| **Android** | Kotlin + Jetpack Compose Material3 | 零 JNI，基于 `VpnService` + 私有短路径 UDS `SCM_RIGHTS`（含 `d.sock` 本地 DNS 桥接）与 `aarch64-linux-musl` 子进程 | [android/README.md](android/README.md) |
| **Apple（macOS / iOS）** | Swift 6 + SwiftUI + `NEPacketTunnelProvider` | App Group 沙箱隔离、Keychain 凭证管理、`sleep`/`wake` 恢复与 `NexusCoreBridge` 原生桥接 | [apple/README.md](apple/README.md) |
| **GUI 使用流程** | 原生响应式客户端 | 日常连接优先，专业配置与诊断入口独立保留 | [docs/design-principles/client-experience.md](docs/design-principles/client-experience.md) |
| **Web Dashboard** | Vite 8 + Lit + `@elelcode/lit-router` | 编译为预压缩静态资产并经 C++26 `#embed` 内置于 `nexus`（`dashboard-root="embedded"`），默认 `/v1/ws` 辅以反代场景 SSE 兜底 | [web/README.md](web/README.md) |

---

## 快速开始

```bash
# 1. 查看版本、编译特性与当前自动探测生效的 I/O 后端
./nexus version --json

# 2. 离线校验 KDL 2.0 配置（支持 -c 单文件或 -C 目录加载）
./nexus check -c docs/configuration/examples/socks5.kdl

# 3. 启动独立代理内核（Linux 可通过 NEXUS_IO_BACKEND=auto|io_uring|epoll 显式切换后端）
./nexus run -c docs/configuration/examples/socks5.kdl

# 4. 通过本地 IPC 查询状态或在线热重载
./nexus control /run/nexus/control.sock status
./nexus control /run/nexus/control.sock reload

# 5. 构建并运行 Desktop 桥接单测（追加 NEXUS_DESKTOP_BUILD_UI=ON 或 --ui 可一并构建 GUI）
NEXUS_CORE_BIN=./nexus ./scripts/build-desktop.sh
```

---

## 质量门禁与跨平台验证

- **9/9 跨平台 CI 全绿**（`Nexus Cross-Platform CI`）：Repo Audits、Web Dashboard（Lit + Vite 8）、Android `arm64-v8a` APK 与单测、Windows x64 Clang-MSVC Core + Desktop Bridge、Apple Swift 6 严格并发 `NexusCoreBridge` + macOS `arm64` Core、Linux 静态 `musl + mimalloc + io_uring/epoll` Core（含 `quic_active_migration.py`）、Linux Desktop Slint GUI + 双 `.deb`/`.rpm`、Arch 拆分包（`nexus` + `nexus-desktop`），以及 `Linux Quality Gates`（自研 `nexus-tidy` 8/8 AST 架构与编译器护栏插件 + 全工作区 `libFuzzer` ASan/UBSan/LSan 语料压测）。
- **代码洁净度硬门禁**：全部手写源文件 `<= 500` 行（`./scripts/check-source-lines.sh`）；`src/` 与 `desktop/src/` 零 OS `#if`、零 Pimpl `Impl`、零虚继承；Layer 2 零代理依赖与 Layer 3 零协议横向耦合由 `tests/mcpp_sidecar_isolation.py` 持续守护。

---

## 独立内核权威参考文档

面向独立内核部署、自动化运维与自定义控制面客户端集成的 4 份权威参考：

| 参考文档 | 覆盖内容 |
| --- | --- |
| **[KDL 2.0 主配置总纲](docs/configuration/spec.md)** · **[入站](docs/configuration/inbounds.md)** · **[出站与传输](docs/configuration/outbounds.md)** · **[DNS 与路由](docs/configuration/dns-and-routing.md)** · **[顶层 `endpoints`](docs/configuration/endpoints.md)** · **[服务与基础设施](docs/configuration/services.md)** | 主配置 `schema-version 1` 逐字段全量详表：全部顶层块、9 条自动脱糖、18 类入站与 TUN、15 类叶出站与 4 类策略组、WS/gRPC/XHTTP/FinalMask/Mux、13 类 DNS/FakeIP/路由、7 类 L3 端点、8 类运维服务与热重载重启边界矩阵 |
| **[CLI 参考](docs/reference/cli.md)** | 全局 `-D`、全部 13 个子命令（`run` / `check` / `version` / `rule` / `provider` / `workspace` v2 / `convert-config` / `control` / `state` / `generate` / `service` / `system-proxy` / `tools`）、`NEXUS_IO_BACKEND` 等环境变量、信号与退出码 |
| **[HTTP 控制面与 `/metrics` 参考](docs/reference/control-api.md)** · **[流式观测与扩展](docs/reference/control-api-streams.md)** | 常量时间 Bearer 鉴权、`Host`/CORS 安全护栏、全部 `/v1/*` 端点（含 `/v1/groups`、`/v1/endpoints`、`/v1/health` 组件状态与 `POST /v1/reload` `202 Accepted` + `restart_required` 契约）、`/v1/ws` 多路复用 WebSocket、`/metrics` OpenMetrics、`/ssmapi/*` 与嵌入式控制台 |
| **[本地 IPC (`NEXUS/1`) 参考](docs/reference/ipc.md)** | Unix Domain Socket / Windows Named Pipe `NEXUS/1` 线规、24 条 IPC 命令、OS 凭据安全模型（Linux `SO_PEERCRED` / macOS `getpeereid` / Windows Owner DACL + 客户端属主 SID 校验）、`read-uid` 只读权限矩阵与多端连接拓扑 |

---

## 设计规范、构建打包与贡献指南

完整文档索引见 **[docs/README.md](docs/README.md)**：

- [各端连接、配置与诊断](docs/design-principles/client-experience.md)
- **跨平台路径与运维部署**：[跨平台 OS 边界矩阵](docs/platform/cross-platform-os-boundaries.md) · [发行打包与运维](packaging/README.md) · [Linux Systemd 部署指南](docs/operations/linux-service.md) · [配置示例](docs/configuration/examples/README.md)
- **源码构建、架构与上游对照**：[mcpp 工作区构建](docs/build/mcpp-workspace.md) · [总体架构](docs/architecture/overview.md) · [源码目录规划](docs/architecture/source-tree.md) · [多内核上游对照](docs/planning/upstream-parity-watch.md) · [代理内核支持矩阵](docs/planning/proxy-kernel-support-matrix.md)
- **开发与提交规范**：[Git 提交信息规范](docs/development/commit-convention.md) · [C++ 编码规范](docs/development/cpp-guidelines.md) · [文件行数规范](docs/development/file-sizes.md) · [上游问题与补丁边界](docs/development/upstream-issues.md)
