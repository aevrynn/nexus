# 总体架构

本文阐述 Nexus 核心引擎的分层职责、数据路径与生命周期契约。核心工程原则见[核心架构原则](../design-principles/core-architecture.md)与[性能与数据面原则](../design-principles/performance-and-datapath.md)。

Nexus 内核负责接入、选路、拨号、转发和释放流量。配置的来源、分发与展示由客户端或工具负责。下面描述当前实现，目标分工和拆分顺序见[转发内核与管理工具](../decisions/0009-forwarding-core.md)。

## 分层与职责

| 层 | 职责 |
| --- | --- |
| 应用装配与控制面 | 解析并校验 KDL 2.0 主配置，按配置装配入站、出站、端点与服务，管理启动、热重载、停止与本地 IPC / HTTP 控制面 |
| 配置与规则集 | 经 `glaze-kdl` 解码 KDL 2.0 主配置与 KDL/BEVE/SRS/`NXMM` 规则集，输出强类型不可变配置与编译路由程序 |
| 会话与公共转发 | 统一管理会话配额、双向流/数据报转发、半关闭、背压、超时、取消、条件化 `splice(2)` 与流量计数 |
| 协议家族 | 共享无 I/O 编解码，分别实现入站接入与出站拨号适配（SOCKS5、HTTP、VLESS/REALITY+`ML-DSA-65`/VLESS Encryption/Vision、SS-2022、Trojan、AnyTLS、Hysteria 2、TUIC、FinalMask、MASQUE、WireGuard、Tailscale、OpenVPN、OpenConnect、Naive、Snell、ShadowTLS、SSH 等） |
| 路由引擎 | 基于 `rules::RouteProgram` 按序求值目标/来源/进程/协议/嗅探与 DNS 元数据，选择出口或动作 |
| DNS 与 FakeIP | 多视图解析、上游传输（`local`/UDP/TCP/DoT/DoH/DoQ/DoH3/mDNS/DHCP/resolved）、共享乐观缓存、反向域名映射与 FakeIP 分配池 |
| 缓存与状态 | Core 侧无数据库持久化（原子快照、BEVE 与 FakeIP WAL）；客户端侧 SQLite 3 WAL 工作区与四支柱配置边界 |
| 抽象接口 | 通过 `ngcpp/proxy`（`proxy.v5`）、静态函数表（如 `UnifiedStreamSocket` 的 `LowerOps`）与命名 concept 表达窄组件能力契约，禁用自有虚接口继承 |
| 运行时与传输 | 基于 Corosio/Capy 协程与多 worker 事件循环（Linux 默认 `io_uring -> epoll` 自动回退，macOS `kqueue`，Windows `iocp`） |
| 平台与宿主 | 窄接口隔离 socket 选项、TUN 设备、策略路由、nftables、`systemd-resolved` 与跨平台保护通道 |
| TUN 与 TCP/IP | 自研双栈 IPv4/IPv6 包层、用户态 TCP 状态机、UDP 映射桥接与 `TunHost` |
| TLS 与指纹 | 自研 TLS 1.3/1.2 状态机、uTLS 浏览器指纹编排、REALITY、会话恢复与 Linux kTLS 卸载；密码底座统一为静态 BoringSSL `libcrypto` |

配置层仅输出类型化配置数据与依赖图，不直接打开监听器或修改宿主网络。协议核心与底层传输解耦，同一协议可组合不同传输与平台后端；[平台层](../platform/abstraction.md)隔离 OS/宿主 API，协议核心不直接调用平台后端。

## 概念数据路径

```mermaid
flowchart LR
    A[入站连接] --> B[协议握手与目标提取]
    B --> C[有序路由与出口选择]
    C --> D[出站拨号 / 隧道建立]
    D --> E[双向转发与计数]
```

`client` 与 `server` 共享同一套处理阶段与基础设施。“入站”和“出站”描述会话方向职责，“client”和“server”描述部署角色，两者不绑定为固定协议对。

对于 TUN 等 L3 入口，数据包先经过包校验与路由预判，再分派至 L3 包转发路径或自研用户态 TCP/IP 状态机形成流/数据报会话，详见[自研 TUN 栈](tun.md)。TLS 在需要加密的流或 QUIC 路径中作为独立协议层接入，详见[自研 TLS 与指纹](tls.md)。

## 接口、生命周期与子系统索引

- **组件与生命周期**：采用“配置解析与校验 → 依赖图与能力检查 → 分阶段装配与准备 → 启用接入 → 停止接入/取消排空 → 逆序回收”的生命周期模型，详见[组件模型](component-model.md)与[并发与多线程架构](concurrency.md)。
- **模块与源码边界**：全仓采用无前缀 C++26 命名模块，单向依赖叶子包与第三方封装模块，详见[C++ Modules 组织](modules.md)与[源码目录规划](source-tree.md)。
- **性能与数据面**：公共转发、公平性、批处理、条件化 `splice(2)`、规则索引编译与资源预算见[性能与资源设计](performance.md)。
- **DNS 与持久状态**：解析视图、回环防护、乐观缓存与 FakeIP 见[DNS 设计](dns.md)与[Fake-IP 专题](dns-fakeip-engine.md)；Core 无数据库四层持久化与客户端存储边界见[缓存与持久状态](state-and-cache.md)与[四支柱配置边界](config-boundary.md)。
- **HTTP 与规则集**：自研 HTTP/1.1、HTTPS 及无 I/O `nghttp2`/`nghttp3` 边界见[HTTP 栈](http.md)；KDL/BEVE/SRS/`NXMM` 规则集格式与双向转换见[规则集格式](rule-set-format.md)与[规则集说明](../configuration/rule-sets.md)。
