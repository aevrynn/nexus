# Nexus

Nexus 是采用 **C++26 Modules**（Clang `llvm@23.1.6`、`libc++` 静态链接）打造的现代通用代理平台（同时支持 `client` 与 `server`），由**独立无数据库高性能内核（`nexus`）**与**轻量多端原生客户端**组成：内置自研 TLS 1.2/1.3 与 uTLS 指纹、自研用户态 TUN TCP/IP 协议栈、有序路由与 DNS/FakeIP 引擎、Linux `io_uring` / `epoll` 自动回退事件后端，以及本地 IPC 与 HTTP 控制面。

---

## 独立内核 vs 原生多端客户端

Nexus 严格分离**核心数据面**与**端侧交互外壳**，独立内核与 GUI 客户端可独立部署，也可在同一台设备上安全并存（路径与运行态完全隔离，详见 [跨平台 OS 边界矩阵](docs/platform/cross-platform-os-boundaries.md)）：

### 1. 独立代理内核（Standalone Core · `nexus`）

- **单二进制、零数据库、低内存**：面向服务器、软路由、容器与高级 CLI 用户的独立代理核心，统一使用 KDL 2.0 主配置（`schema-version 1`）与无数据库崩溃安全状态存储。
- **异步 I/O 与快速路径**：基于 [corosio](https://github.com/cppalliance/corosio) 与 [ngcpp/proxy](https://github.com/ngcpp/proxy)；Linux 启用 `io-uring` 构建时默认按 `NEXUS_IO_BACKEND=auto` 在启动期自动探测 `io_uring`，不可用时（如 Docker 默认 seccomp 或旧内核）无缝回退至 `epoll`，并支持 `splice(2)` 与 Linux kTLS 快速路径。
- **协议与隧道矩阵**：Direct / Block、SOCKS5 / Mixed、HTTP CONNECT（H1/H2/H3）、NaiveProxy（H2/H3 + padding）、SSHv2 隧道、Shadowsocks 2022（TCP / 原生 UDP / UoT v2 + `ssmapi`）、VLESS（TLS / REALITY + `ML-DSA-65` / VLESS Encryption `mlkem768x25519plus` / Vision / WS / HTTPUpgrade / gRPC / XHTTP / XUDP / `packetaddr`）、Trojan、AnyTLS、Hysteria 2、TUIC v5、正交 `FinalMask`（TCP/UDP 流量遮罩，接入 VLESS/Trojan/AnyTLS/TUIC）、MASQUE（`CONNECT-UDP` / `CONNECT-IP`）、WireGuard / WARP（含 `on-demand`）、Tailscale（多 Home DERP 抖动抑制 + 独立 DERP 中继）、Snell（出站 v4/v6、入站 v5/v6）、ShadowTLS v3、OpenVPN、OpenConnect、反向穿透、`bridge` 与外接 Tor 桥接；自研 TLS 浏览器指纹默认启用后量子 `X25519MLKEM768` 并支持带有效期校验的叶证书 / SPKI SHA-256 pin-only 验签；多路复用仅支持现代 `smux-v2` / `h2mux`（已彻底移除过时的 VMess、SOCKS4/4a、`smux-v1` 与经典 SS AEAD）。
- **DNS、规则与热重载**：UDP/TCP/DoT/DoH/DoQ/DoH3/`dhcp`/`mdns`、并发双栈 A/AAAA 解析、FakeIP（含 TUN FakeIP UDP 代理与未设 IPv6 池时的合成 AAAA `NOERROR/NODATA`）、乐观缓存与零 I/O `reverse-mapping`；KDL/BEVE/NXMM 规则集与 SRS 导入；非 TUN 1ms 路由/DNS 原子切换、统一 `ListenerReload` 换代与结构化 `restart_required` 重启边界。
- **Linux 服务打包边界**：独立内核包（`nexus`）附带官方 `nexus.service` 与 `nexus@.service` systemd 单元模板（见 [Linux Systemd 部署指南](docs/operations/linux-service.md)）。

> 本机压测基线（Linux x86-64，`workers 4` / `io_uring`，2026-12-14）：Direct 单流 **93.00 Gbps** / 多流 **117.69 Gbps**（排空匿名内存 **3.97 MiB RssAnon**，P50 **0.39 ms**）；VLESS+TLS 1.3 单流 **33.49 Gbps** / 多流 **56.62 Gbps**；VLESS REALITY + `ML-DSA-65` 单流 **33.29 Gbps** / 多流 **46.07 Gbps**；WireGuard 激活空载仅 **5.0 次/秒** 唤醒（**0.0 ms CPU**）；Hysteria 2 & TUIC v5 均支持 `ngtcp2` 主动连接迁移（流中热切换零丢包），完整实机记录见 [内核性能基准记录](docs/operations/benchmarks.md)。

### 2. 原生多端客户端（Native Multi-Platform Clients）

各端外壳仅负责 UI、本地配置工作区（Workspace v2 / SQLite 3 WAL）与 OS 系统代理/VPN 桥接，通过回环 HTTP `/v1/*` + `/v1/ws` 与本地 IPC 操控核心：

| 客户端 | 技术栈 | 隔离与打包说明 | 文档 |
| --- | --- | --- | --- |
| **Desktop GUI（Linux / Windows）** | Slint v1.19.1 + C++26 `import std;` | 进程名 `nexus-desktop`，配置/状态/IPC 隔离于 `nexus-desktop` / `NexusDesktop` 目录，Linux 发行包**不包含** systemd 单元 | [desktop/README.md](desktop/README.md) |
| **Android** | Kotlin + Jetpack Compose Material3 | 零 JNI，基于 `VpnService` + 私有短路径 UDS `SCM_RIGHTS` 与 `aarch64-linux-musl` 子进程 | [android/README.md](android/README.md) |
| **Apple（macOS / iOS）** | Swift 6 + SwiftUI + `NEPacketTunnelProvider` | App Group 沙箱隔离、Keychain 凭证管理与 `NexusCoreBridge` 原生桥接 | [apple/README.md](apple/README.md) |
| **Web Dashboard** | Vite + Lit | 编译为预压缩静态资产并经 C++26 `#embed` 内置于 `nexus`（`dashboard-root="embedded"`） | [web/README.md](web/README.md) |

---

## 快速开始

```bash
# 1. 查看版本、编译特性与当前自动探测生效的 I/O 后端
./nexus version --json

# 2. 离线校验 KDL 2.0 配置（支持 -c 单文件或 -C 目录加载）
./nexus check -c docs/configuration/examples/socks5.kdl

# 3. 启动独立代理内核（Linux 可通过 NEXUS_IO_BACKEND=auto|io_uring|epoll 显式切换后端）
./nexus run -c docs/configuration/examples/socks5.kdl

# 4. 通过本地 IPC 查询状态或热重载
./nexus control /run/nexus/control.sock status
./nexus control /run/nexus/control.sock reload

# 5. 构建并运行 Desktop 桥接单测（追加 NEXUS_DESKTOP_BUILD_UI=ON 或 --ui 可一并构建 GUI）
NEXUS_CORE_BIN=./nexus ./scripts/build-desktop.sh
```

---

## 独立内核权威参考文档

面向独立内核部署、自动化运维与自定义控制面客户端集成的 4 份权威参考：

| 参考文档 | 覆盖内容 |
| --- | --- |
| **[KDL 2.0 配置参考](docs/configuration/spec.md)** · **[顶层 `endpoints` 参考](docs/configuration/endpoints.md)** | 完整顶层块、18 种入站、15 种叶出站、4 种策略组（含 `display-name`）、7 类顶层 L3 端点、`routing`（含 `global-outbound`）、DNS/FakeIP、TUN、状态/日志/控制面/服务与热重载重启边界矩阵 |
| **[CLI 参考](docs/reference/cli.md)** | 全局 `-D`、全部 13 个子命令（`run` / `check` / `version` / `rule` / `provider` / `workspace` v2 / `convert-config` / `control` / `state` / `generate` / `service` / `system-proxy` / `tools`）、`NEXUS_IO_BACKEND` 等环境变量、信号与退出码 |
| **[HTTP 控制面与 `/metrics` 参考](docs/reference/control-api.md)** | 常量时间 Bearer 鉴权、CORS、全部 `/v1/*` 端点（含 `/v1/groups`、`/v1/health` 组件状态与 `POST /v1/reload` `409 restart_required` 契约）、`/v1/ws` 多路复用 WebSocket、`/metrics` OpenMetrics、`/ssmapi/*` 与嵌入式控制台 |
| **[本地 IPC (`NEXUS/1`) 参考](docs/reference/ipc.md)** | Unix Domain Socket / Windows Named Pipe `NEXUS/1` 线规、24 条 IPC 命令、OS 凭据安全模型（Linux `SO_PEERCRED` / macOS `csops` / Windows Owner DACL）、`read-uid` 只读权限矩阵与多端连接拓扑 |

---

## 设计规范、构建打包与贡献指南

完整文档索引见 **[docs/README.md](docs/README.md)**：

- **GUI 工程边界与界面蓝图**：[GUI 工程边界与硬性红线](docs/design-principles/gui-design-system.md) · [跨平台 GUI 界面与空间设计蓝图](docs/design-principles/gui-interface-blueprint.md)
- **跨平台路径与运维部署**：[跨平台 OS 边界矩阵](docs/platform/cross-platform-os-boundaries.md) · [发行打包与运维](packaging/README.md) · [Linux Systemd 部署指南](docs/operations/linux-service.md) · [配置示例](docs/configuration/examples/README.md)
- **源码构建与架构设计**：[mcpp 工作区构建](docs/build/mcpp-workspace.md) · [总体架构](docs/architecture/overview.md) · [控制面架构](docs/architecture/control-api.md) · [代理内核支持矩阵](docs/planning/proxy-kernel-support-matrix.md)
- **开发与提交规范**：[Git 提交信息规范](docs/development/commit-convention.md) · [C++ 编码规范](docs/development/cpp-guidelines.md) · [文件行数规范](docs/development/file-sizes.md)
