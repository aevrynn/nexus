# 入站、出站与协议解耦

本文说明 Nexus 代理协议的分层解耦模型、数据面能力契约与注册装配边界，各协议特性开关与支持详情见[支持矩阵](../planning/proxy-kernel-support-matrix.md)与[协议与策略组原则](../design-principles/protocols-and-groups.md)。

主力协议详细规范见：
* [Reality 协议深度规范](protocols/reality.md)
* [VLESS / Trojan / Shadowsocks-2022 规范](protocols/vless-trojan-ss.md)
* [自研 HTTP 代理线规](http-proxy-spec.md)
* [SOCKS5 与 Mixed](protocols/socks5-mixed.md)
* [WireGuard 与 WARP](protocols/wireguard.md)
* [Hysteria 2 与 QUIC](protocols/hysteria2.md)

HTTP/1.1 及其 HTTPS 组合由 Nexus 自研，HTTP/2 与 HTTP/3 分别基于无 I/O 的 `nghttp2` 与 `ngtcp2`/`nghttp3` 核心，见[HTTP 分层](http.md)。

## 协议家族覆盖与边界

[随包声明](../../plugins/plugins.toml)生成[平台清单](../../packaging/protocol-modules.list)和[类型目录](../../src/app/runtime/protocol_catalog.inc)。前者列出各发行包的库，后者记录根包特性、KDL 类型、角色和选择器。插件通过公共 C ABI 提供编解码和协议状态管理，宿主负责通用传输和运行时适配。配置继续使用原协议名。查询 [`GET /v1/capabilities`](../reference/control-api.md#get-v1capabilities) 可以区分内置能力、已安装文件和实际加载状态。

全部现代代理协议（SOCKS5/Mixed、HTTP CONNECT H1/H2/H3、Shadowsocks 2022、VLESS + REALITY(`ML-DSA-65`)/VLESS Encryption(`mlkem768x25519plus`)/Vision/XHTTP/gRPC/WS/HTTPUpgrade、Trojan、AnyTLS、Hysteria 2、TUIC v5、正交 `FinalMask`、NaiveProxy、Snell、ShadowTLS v3、SSH）与 7 类顶层 L3 端点（WireGuard、Tailscale、OpenVPN、OpenConnect、MASQUE）均已接入双后端生产构建；过时协议（VMess、SOCKS4/4a、经典 SS AEAD、`smux-v1`）按[决策 0008](../decisions/0008-protocol-priorities-and-vmess-deprecation.md)明确排除，完整明细见[支持矩阵](../planning/proxy-kernel-support-matrix.md)。

Trojan 的 `trojan` feature 提供 TLS 1.2/1.3 上的 TCP/UDP 客户端和服务端、密码文件认证、DNS/流量上下文与混合 detour，双后端已完成双向互通、分片/合包、空包、TLS 身份拒绝、半关闭与队满恢复验证。

[AnyTLS](../../plugins/proxy/anytls/) 支持密码文件认证、TLS、连接预热与复用、入站多逻辑流、有序子流路由和 UoT v2。FIN 关闭整个逻辑流。插件在首条流使用内联槽，需要同时服务更多流时才分配[流表](../../plugins/proxy/anytls/plugin_streams.cppm)。[宿主连接池](../../src/relay/mux/multiplex_pool.cppm)管理工作线程、承载、会话寿命和切网代次。客户端元数据默认留空。

## 分离的职责

| 对象 | 负责 | 依赖边界 |
| --- | --- | --- |
| 协议核心 | 报文编解码、握手状态、认证结果与协议错误 | 基础类型、缓冲、所需密码能力；不查全局路由、不修改宿主网络 |
| 入站适配 | 接入生命周期、服务端握手、用户与目标提取、交给路由 | 监听/接入能力、协议核心、窄路由提交接口 |
| 出站适配 | 根据目标建立代理会话、客户端握手、返回传输能力 | 协议核心、注入的连接器、节点解析与身份配置 |
| 承载与连接器 | 建立流/数据报/复用子流，连接和安全层组合 | Corosio 运行时、TLS、平台 socket 策略等指定能力 |
| 路由与会话 | 选择出口、验证能力、公共转发、取消及统计 | 抽象能力，不依赖每种具体协议 |
| 平台后端 | 设备、socket 选项、宿主网络与系统事件 | OS/宿主 API；不识别代理认证报文或决定业务出口 |

`client`/`server` 是部署角色，`inbound`/`outbound` 是会话职责。SOCKS 入站可以经 HTTP CONNECT 出站，也可以经 direct 或其他加密协议出站；组合成立与否由实际提供的流/数据报能力判断，无需两端协议相同。

## 单个协议的组织

每个协议按职责组织为独立模块家族（codec、client、server 保持清晰边界），仅在确有独立编译裁剪或导出需求时拆分为命名子模块，不为单个文件强造多余模块。

协议核心共享端点编码、版本、消息结构和必要密码逻辑，`client`/`server` 保持各自独立的状态机、凭据与错误应答，不强行合并为单一万能握手函数。可复用 codec 仅导出必要类型。

入站和出站的公开配置可不同；同一协议的端口、认证、版本、UDP 或 TLS 前提由各自校验器检查。协议局部配置在对应配置模块中以显式静态表解码与校验（遵循零 `-freflection` 约定），通用 KDL 读取器不反向 import 所有协议实现。

核心可表达“需要读取/写出、已认证、已获取目标、完成/失败”等状态，具体异步驱动由角色适配负责。适合直接协程实现的协议也保留相同依赖边界；不强制每个协议都引入复杂通用状态机框架。

## 数据面能力契约

建议分别建模字节流连接、固定目标数据报会话、逐包携带目标的数据报关联、L3 包端口及长期隧道 endpoint。由 concept 表达静态组合条件，运行时选择使用 `ngcpp/proxy`（`5.0.0-alpha.1`）的窄 facade 或热路径静态函数表（如 `UnifiedStreamSocket` 的 32 字节静态 `LowerOps` 表；流连接统一经 `connect_until` / `connect_domain`，数据报/UoT/XUDP 统一经 `packet_transport()` / `connect_packets()`，并修正固定 UDP 入站与 H3 `CONNECT-UDP` 的 UoT 请求封帧），不要求全部对象支持一个巨型接口。

数据报接口必须说明边界、来源/目标、最大负载、截断、顺序、可靠性及返回路径。UDP 经流封装需要明确编码与会话策略，不能直接把包写成连续字节；只有字节流能力的出口不能声称承接任意 L3 包。

握手结果与公共转发的交接应显式携带：

- 规范化目标、原始目标、身份与观察结果的来源。
- 已预读的业务数据及所有权，避免握手缓冲中首包丢失。
- 成功/失败应答所需操作、发送和 flush 时机，以及能否在目标尚未连通时提前确认。
- 连接已确认、可提前写入或仍需确认的状态；TLS/协议 early data 的重放限制不能被连接优化隐去。
- 半关闭、取消、deadline、会话寿命及必要的协议封装器。

普通转发器管理公平性、背压、计数和终止。协议的分帧与加密状态由插件持有。复用连接的父会话持有承载和共享预算，各逻辑子流独立路由、计数和关闭。[Mux 与 H2Mux 连接池](../../src/relay/mux/mux_outbound_pool.cppm)在后台回收协程和全部承载退出后才完成排空。出站工厂按需提供 `reap_context`、`pinned_egress` 和工作线程缓存。Snell 的混淆方式由插件的 `obfs-mode` 配置。见[性能设计](performance.md)。

## 组合与依赖图

```mermaid
flowchart LR
    A[监听器或宿主接入] --> B[承载与安全层]
    B --> C[入站协议适配]
    C --> D[规范化请求与路由]
    D --> E[出站协议适配]
    E --> F[连接器与承载]
    F --> G[平台 socket 或下一跳出口]
```

图示表达运行请求方向，C++ import 依赖由契约反转：路由依赖出站 facade，由 app 注入具体实现，不能 import 具体 SOCKS/HTTP 协议。承载层也不能反向 import 使用它的代理协议。

TLS、WebSocket、HTTP/2、QUIC、复用不是任意顺序叠加的通用积木。每个有效组合声明前提、承载能力、握手顺序、消息边界、ALPN、认证及关闭语义；QUIC 原生流/数据报不简单当作“TCP 加 TLS”装饰器。模块允许扩展不等于首期实现全部组合。

出站明确区分业务目标、代理服务器目标和下一跳。detour 注入下层连接器，节点 hostname 通过指定 bootstrap/DNS 视图解析；不要让出站重新调用顶层路由而产生自循环。启动前检查出口链、DNS 引导和 endpoint 依赖图；运行时仍携带链路身份与深度限制，见[DNS 设计](dns.md)。

策略模块的启动期依赖图接受使用者到依赖的多条边，拒绝越界和循环，并返回依赖优先的顺序。配置已联合校验 DNS 引导和 SS/VLESS/Trojan detour，服务器 API 可在停止后原子替换出站依赖集。detour 在下层字节流或数据报通道上复用既有协议握手，整条链共用一次绝对期限；节点解析不重新执行业务路由，TUIC、MASQUE 与 OpenVPN 出站拨号按解析顺序遍历全部候选端点，Hysteria 2 停机静默检查同时覆盖物理与分层 worker。候选重试、失败隔离与完整覆盖见 [支持矩阵](../planning/proxy-kernel-support-matrix.md) 与 [配置规范](../configuration/spec.md)。

selector/健康策略输出当前目标出口的受控引用或快照，和实际协议出口分开；选择操作不创建新协议类型。设备/长期隧道若同时接收与发送，由一个 endpoint owner 管理状态，暴露相应能力，避免入出两实例各自启动同一设备。

## 注册、裁剪与生命周期

[生成器](../../scripts/generate-protocol-manifest.py)检查随包类型重名、保留名冲突和同库选择器重复。配置绑定时，[加载器](../../src/protocols/module_loader.cppm)按模块名、可选选择器及所需角色解析描述符，并核对实际能力和依赖。一个库可提供多个类型。静态目录的枚举不执行插件，已绑定的会话通过操作表收发数据。

候选构造先解析/校验配置和引用，再检查编译能力、平台可用性与组合条件；不在配置读取阶段打开监听或安装路由。缺失组件分别诊断未知类型、方向不支持、未编译、平台不支持、权限不足及参数冲突，不能用可选空对象静默退化。

依赖通过明确的构造上下文注入，按组件需要拆分 resolver、connector、route sink、logger、budget 等能力。避免可供任意查找/修改所有对象的全局服务容器，避免 callbacks 捕获生命周期更短的 registry/config。

入站先准备、依赖就绪后接入；出站可以按需连接但先验证依赖。停止时先停止接入和新子流，再排空/取消会话，最后关闭共享承载、endpoint 和平台租约。池与会话不能跨身份或配置代次误复用，具体规则与[组件生命周期](component-model.md)一致。

动态加载和嵌入注册共用[公开 C 接口](../reference/protocol-plugins.md)。C++ 模块和代理对象留在各自编译边界内。随包库和本地可信插件的职责见[决策 0010](../decisions/0010-protocol-plugin-boundary.md)，每个模块的实际迁移进度见[执行计划](../planning/plugin-roadmap.md)。

## 验收要求

使用内存流、假监听/连接器与固定报文，验证同一协议核心可驱动两端；验证异协议组合、首包、应答时机、认证失败、半关闭、取消、逐包目标与资源回收。协议私有类型不得通过路由接口泄漏。

构建最小协议集合和完整候选集合，确认裁剪后未链接被排除实现与依赖；增加一种协议时应主要新增本家族、配置适配与装配声明，无需修改路由分发。增加一种承载或替换平台后端时，已有协议核心无需修改。

每个协议按方向/版本/传输/平台维护回归与互操作测试覆盖，不以模块编译通过代替线上兼容；可直接运行的成对配置参考[配置示例目录](../configuration/examples/README.md)。
