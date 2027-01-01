# Nexus 文档

从[本地 SOCKS5 示例](../README.md#在本机启动)开始，或直接查看[独立内核支持范围](planning/proxy-kernel-support-matrix.md)。Linux 独立内核用 `nxd version --json` 核对特性与 I/O 后端，管理命令见 [`nxc` 参考](reference/cli.md)。桌面应用 `nxui` 随包提供转发内核 `nxd`。

## 配置和运行

| 要做的事 | 参考 |
| --- | --- |
| 选择客户端 | [桌面](../desktop/README.md) · [Android](../android/README.md) · [Apple](../apple/README.md) · [Web 控制台](../web/README.md) |
| 编写和检查配置 | [完整示例](configuration/examples/README.md) · [主配置与热重载](configuration/spec.md) · [命令行](reference/cli.md) |
| 接入和转发 | [入站与 TUN](configuration/inbounds.md) · [出站、传输与策略组](configuration/outbounds.md) · [三层端点](configuration/endpoints.md) |
| 选路与解析 | [DNS、FakeIP 与路由](configuration/dns-and-routing.md) · [规则集与格式转换](configuration/rule-sets.md) |
| 配置服务 | [服务、日志与状态](configuration/services.md) · [Linux 服务部署](operations/linux-service.md) · [安装、升级和回退](../packaging/README.md#安装升级和回退) |
| 接入控制面 | [HTTP API](reference/control-api.md) · [事件流、WebSocket 与指标](reference/control-api-streams.md) · [本地 IPC](reference/ipc.md) |
| 开发插件 | [插件声明](../plugins/plugins.toml) · [随包协议模块](../packaging/README.md#随包协议模块) · [协议插件 API](reference/protocol-plugins.md) · [插件与宿主边界](decisions/0010-protocol-plugin-boundary.md) · [模块迁移与验证](planning/plugin-roadmap.md) |

## 构建和验证

| 任务 | 参考 |
| --- | --- |
| 本地构建与打包 | [mcpp 工作区、特性和 PGO](build/mcpp-workspace.md) · [平台安装包](../packaging/README.md) |
| 调整依赖 | [第三方模块与版本来源](build/third-party-modules.md) · [补丁与编译器问题](development/upstream-issues.md) · [上游内核对照](planning/upstream-parity-watch.md) |
| 修改代码 | [源码分层](architecture/source-tree.md) · [模块与可选功能](architecture/modules.md) · [C++ 规范](development/cpp-guidelines.md) · [文件行数](development/file-sizes.md) · [提交规范](development/commit-convention.md) |
| 测试与发布 | [回归与发布检查](planning/validation.md) · [性能基准与复现](operations/benchmarks.md) · [QUIC 与 PGO](operations/quic-benchmarks.md) · [历史基线](operations/benchmark-history.md) · [变更记录](../CHANGELOG.md) |

## 内核实现

| 主题 | 参考 |
| --- | --- |
| 组件和生命周期 | [转发内核与工具边界](decisions/0009-forwarding-core.md) · [总体架构](architecture/overview.md) · [组件模型](architecture/component-model.md) · [并发](architecture/concurrency.md) · [性能与资源](architecture/performance.md) |
| 配置与控制 | [配置边界](architecture/config-boundary.md) · [控制面](architecture/control-api.md) · [日志](architecture/logging.md) · [缓存与持久状态](architecture/state-and-cache.md) |
| 路由与解析 | [路由匹配](architecture/routing-engine.md) · [路由元数据](architecture/routing-metadata.md) · [规则集编码](architecture/rule-set-format.md) · [DNS](architecture/dns.md) · [FakeIP](architecture/dns-fakeip-engine.md) |
| 数据路径 | [TUN 与 TCP/IP](architecture/tun.md) · [端点系统态 TUN](architecture/endpoint-system-tun.md) · [Socket 绑定](development/socket-binding.md) · [TCP Fast Open](development/tcp-fast-open.md) |
| 代理与隧道 | [协议边界](architecture/protocols.md) · [SOCKS5 与 Mixed](architecture/protocols/socks5-mixed.md) · [VLESS、Trojan 与 Shadowsocks](architecture/protocols/vless-trojan-ss.md) · [REALITY](architecture/protocols/reality.md) · [Hysteria 2](architecture/protocols/hysteria2.md) · [WireGuard 与 Tailscale](architecture/protocols/wireguard.md) |
| HTTP | [协议栈](architecture/http.md) · [代理协议](architecture/http-proxy-spec.md) · [具名客户端](architecture/http-clients.md) |
| TLS 与 QUIC | [TLS](architecture/tls.md) · [uTLS](architecture/utls-engine.md) · [TLS 恢复](architecture/tls-resumption.md) · [QUIC 恢复](architecture/quic-resumption.md) · [BoringSSL](architecture/boringssl-libcrypto.md) · [kTLS](architecture/ktls.md) |
| 平台集成 | [平台抽象](platform/abstraction.md) · [系统路径和进程边界](platform/cross-platform-os-boundaries.md) · [TUN 防环回](platform/tun-routing-and-loopback.md) · [Linux 网络](platform/linux/networking.md) · [Android 免 Root](platform/android/non-root-integration-guide.md) |

## 设计原则与决策

修改公共行为前，可按领域查阅[核心架构](design-principles/core-architecture.md)、[性能与堆分配边界](design-principles/performance-and-datapath.md#消除堆分配的边界)、[协议与策略组](design-principles/protocols-and-groups.md)、[路由与状态](design-principles/routing-dns-and-state.md)、[平台运维](design-principles/platform-and-operations.md)和[客户端交互](design-principles/client-experience.md)。

架构决策记录保留当时的选择和理由。

- [0001 平台基线](decisions/0001-platform-baseline.md) · [0002 网络栈与 TLS](decisions/0002-self-developed-network-stack.md)
- [0003 错误处理](decisions/0003-cpp-error-handling.md) · [0004 现代 C++](decisions/0004-modern-cpp.md)
- [0005 HTTP 栈](decisions/0005-http-stack.md) · [0006 规则集格式](decisions/0006-rule-set-formats.md)
- [0007 BoringSSL 与 kTLS](decisions/0007-boringssl-libcrypto-and-ktls.md) · [0008 协议选择](decisions/0008-protocol-priorities-and-vmess-deprecation.md)
- [0009 转发内核与管理工具的职责边界](decisions/0009-forwarding-core.md) · [0010 协议插件与宿主能力](decisions/0010-protocol-plugin-boundary.md)
