# 0009 转发内核与客户端的职责边界

## 决策

`nxd` 是可以独立部署的转发宿主。它接受原生 KDL、规则集、可信插件和凭据文件，负责校验、绑定、启动、切网、重载、排空与退出。应用候选配置失败时，已生效的规则和会话继续工作。规则集自动刷新、按需端点和自动选路在转发进程内运行，各自沿用宿主的调度和拨号策略。

`nxd` 的必要入口是 `run`、`check`、版本与能力查询，以及供运维和客户端调用的运行时控制。宿主负责状态、计数、日志订阅、选路切换和重载。原生配置校验会解析规则和插件依赖、检查外部资源。图形客户端用同一入口确认服务端实际接受了本次发布。

Linux、Android、Windows 和 Apple 采用相同的转发能力边界。平台只提供各自的 TUN、套接字保护、路由、权限和服务包装。无界面的部署可以从本地配置独立运行。GUI 停止、订阅离线或签发工具故障时，服务继续使用上一份已确认的配置和凭据。[转发组件与插件边界](0010-protocol-plugin-boundary.md)

## 生产代码归属

| 能力 | 归属与迁移决定 |
| --- | --- |
| TCP、UDP、QUIC、H2/H3、HTTP 请求和逻辑流、L3、IP listener、MUX、XHTTP/gRPC 承载、TUN | 宿主维护通用执行器、连接池、流控、背压、嗅探、计数、路由和代次。插件消费共享传输能力，在其中实现协议握手、鉴权、封帧与会话语义。 |
| MASQUE 服务端 | 由 MASQUE 插件拥有 CONNECT-UDP / CONNECT-IP 的参数、准入、Capsule、租约语义和会话关闭。宿主按角色挂接通用 H3 监听和 IP 端口，继续拥有端口、证书、TUN、系统路由及恢复。具体迁移见 [ADR 0010](0010-protocol-plugin-boundary.md#masque-服务端的迁移)。 |
| Workspace v2 | 由客户端配置库持有工作区、订阅、分享、设备设置和同步。移除转发产物中的工作区命令、导出符号和 `app-provider` 依赖。桌面继续直接调用 C++，Android 继续使用 JNI。Apple 的 App 目标链接独立配置组件，转发框架及 Network Extension 只引入运行接口。 |
| 订阅与第三方配置转换 | 删除 `nxd convert-config`、`nxd provider sync/watch` 及其专有输入语法。采用 sing-box 内核的职责范围，转发入口消费已经生成的原生配置。GUI 可以按产品需求保留选定的节点分享链接、OpenVPN 导入或 sing-box JSON 导入，逐项支持能准确表达的能力，并明确拒绝不兼容字段。 |
| ACME | 移除签发、续期、账户与挑战实现，以及 `nxd acme` 和随包 `nxd-acme.service`。自动续期交给可独立部署的签发器，按部署选择 DNS-01、独立监听或外部入口代理。宿主加载并校验证书与私钥，原子发布新凭据。失败继续使用上一份可用凭据。 |
| 系统代理 | 删除 `nxd system-proxy` 及运行时 C 接口里的系统代理入口。客户端用原生平台适配管理系统代理，记录自身修改过的设置并在失败或断开时恢复。TUN、VPN 路由与 DNS 的接管和恢复由运行宿主负责。 |
| STUN 与 UDP 探测 | 移除 `nxd tools stun`、RFC 5780 NAT 分类和 `nxd tools udp-probe`。GUI 已使用的 UDP 诊断可留在客户端诊断库，复用 SOCKS5 数据报接入。转发继续保留协议嗅探、路由与自动选路所需的能力。Tailscale、NetBird、DERP 使用的 STUN/ICE 由相应插件与 SDK 提供。 |

控制 API 的只读数据、选路、热重载和故障诊断继续由内核实时提供。离线规则编译、密钥生成、Dashboard 资源与服务安装分别按调用方厘清。需要运行时流量的诊断通过现有代理或控制接口完成，客户端的独立诊断库负责发起请求和呈现结果。

## 发布配置与凭据

GUI 把配置库生成的原生 KDL、规则和凭据写入候选代次，调用 `nxd check` 并提交重载。运行时报告新代次已生效后，客户端才回收上一代的文件和凭据。订阅刷新、转换和发布都发生在运行入口之外。运行入口对管理清单和未知字段返回清晰错误。用户可以继续手写原生 KDL。导入结果保持显式信任边界，未受信任的订阅无法启用任意插件路径、系统设备、外部凭据文件或写盘权限。[原生配置输入](../architecture/config-boundary.md#2-core-cli-primitives)

外部续期器先写好一对可读的证书和密钥，再通过版本目录、等价的原子发布机制或受控重载交给宿主。收尾时列出旧续期单元、挑战端口和配置字段的迁移方式。Mesh 服务自身的凭据与注册身份单独核对。若保留 Tailscale 的运行时证书提供能力，通过通用凭据接口供监听器消费，ACME 签发链、专用 DNS-01 控制命令和缓存写入按实际调用方清理。

## 当前接缝

当前发行仍通过 `profile-distribution` 启用 `management`，并借此链接 `app-provider`。独立配置库已供桌面、Android 和 macOS 使用。iOS 的运行库锚点还直接引用工作区符号。迁移应先让客户端显式依赖配置组件，再删除运行库导出及 CLI 参数。[构建图](../../mcpp.toml) · [桌面配置组合](../../desktop/src/workspace_composer.cpp) · [Android JNI](../../mcpp/android-client/mcpp.toml) · [Apple 运行库锚点](../../mcpp/ios-arm64/c_api_anchor.cpp)

与 sing-box `testing` 的 `6ce13cc0689d78a035b90d350103a7a5ac3f592c` 对照了入口。其 CLI 提供原生配置的 `run`、`check`、`format`、`merge` 及规则管理，未提供通用订阅转换入口。上游还提供 ACME 和系统代理选项，Nexus 按客户端和独立运维组件的职责调整这两项。[固定提交的 CLI](https://github.com/SagerNet/sing-box/tree/6ce13cc0689d78a035b90d350103a7a5ac3f592c/cmd/sing-box) · [固定提交的配置类型](https://github.com/SagerNet/sing-box/tree/6ce13cc0689d78a035b90d350103a7a5ac3f592c/option)

## 验收

- 仅安装转发组件、所选插件与本地配置资源即可运行。校验、启动、选路、切网、重载和退出覆盖各发行平台。切网及进程退出后按现有契约恢复系统路由与 DNS。
- GUI 自己完成保留的导入、编排和诊断。它只通过原生文件、运行控制和状态接口与 `nxd` 协作。配置或导入失败时保留上次发布。
- 四端核对实际链接输入和导出，确认转发产物移除了工作区、订阅转换、ACME 签发和诊断命令。Android APK 和 Apple 扩展同时检查配置组件的实际归属。
- 发布检查同时记录主程序、装载必需库、单个插件依赖闭包、完整插件集合与 GUI 配置库。使用同档位的 Bloaty 和链接 map 对照。功能移入客户端后的体积单独列账。[执行顺序](../planning/plugin-roadmap.md#收敛-nxd-与协议适配)
