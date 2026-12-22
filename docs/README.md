# Nexus 文档总导航

本目录保存 Nexus 独立内核的权威参考文档、工程设计原则、核心架构规范、跨平台路径与集成方案、构建开发规范、技术决策（ADR）与验证基线。

---

## 1. 独立内核权威参考文档

| 文档 | 内容 |
| --- | --- |
| **[KDL 2.0 主配置总纲](configuration/spec.md)** · **[`inbounds` 详表](configuration/inbounds.md)** · **[`outbounds` 与传输](configuration/outbounds.md)** · **[`dns` 与 `routing`](configuration/dns-and-routing.md)** · **[顶层 `endpoints`](configuration/endpoints.md)** · **[`services` 与基础设施](configuration/services.md)** | 主配置 `schema-version 1` 逐字段全量参考：顶层块、9 条自动脱糖规则、18 类入站与 TUN、15 类叶出站与 4 类策略组、全部传输层/TLS/FinalMask/Mux、13 类 DNS/FakeIP/路由、7 类 L3 端点、8 类运维服务、跨块 DAG 约束与热重载重启边界矩阵 |
| **[CLI 参考](reference/cli.md)** | 全局 `-D`、13 个顶层子命令（`run`/`check`/`version`/`rule`/`provider`/`workspace`/`convert-config`/`control`/`state`/`generate`/`service`/`system-proxy`/`tools`）、`.ovpn` 导入、`NEXUS_IO_BACKEND` 等环境变量、信号与退出码 |
| **[HTTP 控制面参考](reference/control-api.md)** · **[流式观测、指标与扩展参考](reference/control-api-streams.md)** | Bearer 鉴权、`Host`/CORS 安全护栏、全部 `/v1/*` REST/SSE 端点（含 `/v1/endpoints`、组件级 `/v1/health` 与 `POST /v1/reload` `202 Accepted` + `restart_required` 契约）、连接/日志流、`/v1/ws` 多路复用 WebSocket、OpenMetrics `/metrics`、`/ssmapi/*` 与嵌入式 Web 控制台 |
| **[本地 IPC (`NEXUS/1`) 参考](reference/ipc.md)** | Unix Domain Socket / Windows Named Pipe `NEXUS/1` 线规、24 条命令、Linux `SO_PEERCRED` / macOS `getpeereid` / Windows Owner DACL 安全模型、`read-uid` 只读矩阵与多端拓扑 |
| [KDL 与 BEVE 规则集说明](configuration/rule-sets.md) · [配置示例目录](configuration/examples/README.md) | 谓词规则集 `schema-version 2`（9 种外部格式 + `inline`、40+ 谓词）、SRS 导入、离线转换及成对配置示例 |

---

## 2. 项目定位、客户端规范与当前状态

| 文档 | 内容 |
| --- | --- |
| [运行时与多端维护记录](planning/runtime-client-batches.md) · [验证清单](planning/validation.md) | 分批变更、上游问题对照、回归数据及待验证的设备场景 |
| [总体架构与项目定位](architecture/overview.md) | 平台目标、`client`/`server` 角色定义、核心分层与技术约束 |
| [代理内核支持矩阵](planning/proxy-kernel-support-matrix.md) · **[多内核上游对照](planning/upstream-parity-watch.md)** | 已接入协议、入口边界与主流内核（sing-box / Xray-core / mihomo / Tailscale / Hysteria2）持续对照策略 |
| [依赖与选型](technology/dependencies.md) | 核心依赖职责、BoringSSL `libcrypto` 底座与边界约束 |

---

## 3. 工程设计原则

| 文档 | 内容 |
| --- | --- |
| [核心架构原则](design-principles/core-architecture.md) | 类型注册分离、分阶段生命周期、协议与转发解耦、窄平台 Facade |
| [性能与数据面原则](design-principles/performance-and-datapath.md) | 转发公平性、加速与回退、[消除堆分配的边界](design-principles/performance-and-datapath.md#消除堆分配的边界)、内存回收、UDP 批处理与基准纪律 |
| [路由、DNS 与状态原则](design-principles/routing-dns-and-state.md) | 首命中与三态逻辑、多维 DNS 缓存键与乐观刷新、原子落盘与 FakeIP 段预留 |
| [协议与出站策略组原则](design-principles/protocols-and-groups.md) | 协议线规边界、HTTP 连接池租约、EWMA/断路器/滞后选路状态机 |
| [多平台集成与运维原则](design-principles/platform-and-operations.md) | Linux nftables/systemd、Android 免 Root VPN、macOS 验签、Windows 代理/防火墙与 OpenWrt |
| [各端连接、配置与诊断](design-principles/client-experience.md) | 日常连接、出口切换、异常恢复及各平台布局 |

---

## 4. 核心架构与协议设计

| 分类 | 文档 | 内容 |
| --- | --- | --- |
| 总体 | [总体架构](architecture/overview.md) · [组件模型](architecture/component-model.md) | 分层、数据路径、注册、生命周期与装配 |
| 总体 | [C++ Modules](architecture/modules.md) · [源码目录规划](architecture/source-tree.md) · [端点系统态 TUN](architecture/endpoint-system-tun.md) | 五层 `src/` 布局、模块边界与 7 类端点跨平台 OS TUN 架构 |
| 总体 | [并发与多线程](architecture/concurrency.md) · [性能与资源设计](architecture/performance.md) | worker 所有权、批处理、加速通道与资源预算 |
| 协议 | [入站、出站与协议解耦](architecture/protocols.md) | 协议家族、承载组合、数据面契约与编译裁剪 |
| 协议 | [SOCKS5 / Mixed](architecture/protocols/socks5-mixed.md) · [VLESS / Trojan / SS-2022](architecture/protocols/vless-trojan-ss.md) · [REALITY](architecture/protocols/reality.md) | 经典与现代代理协议边界、流控与抗重放 |
| 协议 | [WireGuard / WARP](architecture/protocols/wireguard.md) · [Hysteria 2 / QUIC](architecture/protocols/hysteria2.md) | 数据报隧道与 QUIC 承载 |
| TLS/HTTP | [自研 TLS](architecture/tls.md) · [uTLS 指纹引擎](architecture/utls-engine.md) · [TLS/QUIC 恢复](architecture/tls-resumption.md) · [QUIC 1-RTT](architecture/quic-resumption.md) | 握手引擎、单真源浏览器指纹与离线审计、PSK 与 ECH |
| TLS/HTTP | [BoringSSL libcrypto](architecture/boringssl-libcrypto.md) · [Linux kTLS](architecture/ktls.md) | 密码原语底座与内核 TLS 零拷贝卸载 |
| TLS/HTTP | [HTTP/HTTPS/H2](architecture/http.md) · [具名 HTTP 客户端](architecture/http-clients.md) · [HTTP 代理线规](architecture/http-proxy-spec.md) | 自研 HTTP/1.1、`nghttp2`/`nghttp3` 与 MASQUE |
| 网络栈 | [自研 TUN 栈](architecture/tun.md) | 设备接入、用户态 TCP/IP/UDP 与资源配额 |
| 路由/DNS | [路由匹配与热重载](architecture/routing-engine.md) · [路由元数据与嗅探](architecture/routing-metadata.md) | 有序规则、索引、借用周期、嗅探与反查 |
| 路由/DNS | [DNS 与乐观缓存](architecture/dns.md) · [Fake-IP 与嗅探](architecture/dns-fakeip-engine.md) | 解析视图、TTL、负缓存、乐观刷新与双向映射 |
| 存储/运维 | [缓存与持久状态](architecture/state-and-cache.md) · [四支柱配置边界](architecture/config-boundary.md) | Core 无数据库持久化（KDL/BEVE/原子快照/WAL）与客户端 SQLite 3 WAL 配置边界 |
| 存储/运维 | [规则集二进制格式](architecture/rule-set-format.md) | BEVE `NXRULES` 封装、`NXMM` 只读索引边界与逻辑结构 |
| 存储/运维 | [控制面架构与安全边界](architecture/control-api.md) · [日志系统](architecture/logging.md) | 双通道信任边界、流量计数契约与异步日志 |

---

## 5. 多平台架构、运维与客户端工程

| 文档 | 内容 |
| --- | --- |
| [客户端连接、配置与诊断](design-principles/client-experience.md) | 四端日常连接流程、专业配置入口和异步状态反馈 |
| [跨平台 OS 边界矩阵](platform/cross-platform-os-boundaries.md) | Linux / Android / Windows / Apple OS 原语、路径隔离边界与移植对照 |
| [平台抽象与宿主集成](platform/abstraction.md) · [跨平台 TUN 防环回](platform/tun-routing-and-loopback.md) | 窄平台能力、句柄所有权与路由防环策略 |
| [Linux 网络集成](platform/linux/networking.md) · [Linux 服务运维](operations/linux-service.md) · [内核性能基准记录](operations/benchmarks.md) · [发行打包与补全](../packaging/README.md) | nftables、策略路由、systemd 单元（仅独立 Core）、Nexus 自身实机基准基线、OpenWrt `procd` 与 Shell 补全 |
| [Android 免 Root 指南](platform/android/non-root-integration-guide.md) | `VpnService`、`DnsResolver`、UDS `SCM_RIGHTS` 与 `aarch64-linux-musl` 适配 |

---

## 6. 构建、开发与提交规范

| 分类 | 文档 | 内容 |
| --- | --- | --- |
| 构建 | [mcpp 工作区](build/mcpp-workspace.md) · [第三方模块封装](build/third-party-modules.md) · [QUIC 依赖](build/quic-dependencies.md) | 构建入口、离线锁与第三方模块边界 |
| 协作 | **[Git 提交信息规范](development/commit-convention.md)** | `<scope>: <summary>` 规范（禁用 `type(scope)`）、前缀表与示例 |
| 开发 | [C++ 编码规范](development/cpp-guidelines.md) · [文件行数规范](development/file-sizes.md) · [模块与特性策略](development/module-feature-policy.md) | 错误处理约定、基础容器选型、300/500 行规范与模块边界 |
| 开发 | [Socket 绑定](development/socket-binding.md) · [TCP Fast Open](development/tcp-fast-open.md) · [上游问题跟踪](development/upstream-issues.md) | 底层网络细节与工具链/上游补丁边界 |

---

## 7. 架构决策记录（ADR）

| 编号 | 决策文档 | 核心结论 |
| --- | --- | --- |
| 0001 | [初始技术基线](decisions/0001-platform-baseline.md) | 平台定位、C++ Modules、KDL 2.0 与异步栈基线 |
| 0002 | [自研网络栈与 TLS](decisions/0002-self-developed-network-stack.md) | 自研 TUN TCP/IP 栈与自研 TLS/指纹引擎 |
| 0003 | [C++ 错误处理](decisions/0003-cpp-error-handling.md) | 尽量无异常，优先 `std::expected` / `std::optional` |
| 0004 | [现代 C++ 能力](decisions/0004-modern-cpp.md) | Clang `llvm@23.1.6` + C++26 Modules、显式 `this`、concepts、尾置返回与零 `-freflection` |
| 0005 | [HTTP 实现方向](decisions/0005-http-stack.md) | 自研 HTTP/1.1 + 无 I/O `nghttp2`/`nghttp3` |
| 0006 | [规则集格式与互转](decisions/0006-rule-set-formats.md) | KDL 2.0 与 BEVE 可逆语义转换 |
| 0007 | [BoringSSL 底座与 kTLS](decisions/0007-boringssl-libcrypto-and-ktls.md) | 静态 `libcrypto` 密码底座（无第三方 `libssl`）与 kTLS 卸载 |
| 0008 | [协议优先级与旧协议排除](decisions/0008-protocol-priorities-and-vmess-deprecation.md) | 聚焦现代安全协议，明确排除 VMess 与经典 SS AEAD |

---

## 8. 验证基线

| 文档 | 内容 |
| --- | --- |
| [验证体系与验收准则](planning/validation.md) | 网络/TLS、DNS/状态、Linux 集成验收准则与双后端性能验证方法 |
