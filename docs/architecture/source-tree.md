# 源码目录与包边界

宿主各包通过 `mcpp.toml` 和所选特性声明编译依赖，随包模块在 `plugins/plugins.toml` 中声明。运行时数据流见[总体架构](overview.md)，接口设计见[模块与可选功能](modules.md)。

## 内核源码

### 基础设施

[`src/base/`](../../src/base/) 下有六个独立包。

| 包 | 职责 |
| --- | --- |
| [containers](../../src/base/containers/) | 内联向量、环形队列、哈希表、缓存索引和 LRU 容器 |
| [functional](../../src/base/functional/) | `function_ref`、`move_only_function` 和 `copyable_function` |
| [utility](../../src/base/utility/) | 共享指针、作用域清理、敏感数据清零与 TLS 指纹辅助类型 |
| [encoding](../../src/base/encoding/) | Base64、字节序、十六进制和 JSON 编解码 |
| [crypto](../../src/base/crypto/) | BoringSSL `libcrypto` 原语及证书公钥处理 |
| [platform](../../src/base/platform/) | IP 地址、文件、进程归属、套接字、网络接口与平台后端 |

同层的 `coro/`、`logging/`、`memory/` 和 `state/` 分别提供协程循环、日志、内存与持久状态实现。

### 网络和规则

[`src/net/`](../../src/net/) 的网络、TUN、规则和基础 DNS 包可以独立于代理协议与应用运行时构建。

| 清单 | 包和职责 |
| --- | --- |
| [core](../../src/net/core/mcpp.toml) | `net-core` 组合套接字、TLS、HTTP、QUIC、传输与嗅探。多个协议共用的 HTTP/3 与数据报能力放在这里。 |
| [rules](../../src/net/rules/mcpp.toml) | `policy` 编译和求值路由规则，处理 KDL、BEVE、SRS 和 NXMM。文件操作在 `rulefile/`。 |
| [tun](../../src/net/tun/mcpp.toml) | `tun` 管理系统 TUN 和用户态包栈，组合 `packet/`、`tcp/` 和 `udp/`。 |
| [dns](../../src/net/dns/mcpp.toml)、[dns-shared](../../src/net/dns-shared/mcpp.toml) | `dns` 负责异步解析和 FakeIP，`dns-group-core` 供 DNS 分组共享。 |
| [udp-shared](../../src/net/udp-shared/mcpp.toml)、[udp-runtime](../../src/net/udp-runtime/mcpp.toml) | `dns-group-udp` 组织共享 UDP 能力，`ss-udp-runtime` 管理原生 UDP 监听、路由、DNS 与会话缓存。报文编解码由插件提供。 |

[TLS](../../src/net/tls/) 按职责拆分。握手共用逻辑在 `handshake/`，两端流程在 `client/` 和 `server/`。`certificate/` 负责证书与信任，`fingerprint/` 负责浏览器指纹。记录处理、流读写和会话恢复分别在 `record/`、`io/` 和 `resumption/`。TLS 1.2 与内核 TLS 的专用代码在 `tls12/` 和 `ktls/`。

### 宿主协议与随包插件

[宿主协议包](../../src/protocols/mcpp.toml)提供[加载器](../../src/protocols/module_loader.cppm)、静态注册、描述符校验和共享密钥服务。SOCKS5 的握手和 UDP 封装仍在迁移中。旧 SNTP 实现只在显式启用 `ntp` 时编入。[剩余适配的边界](../decisions/0010-protocol-plugin-boundary.md#剩余适配的边界)

[随包插件](../../plugins/)和宿主各自使用 C++26 命名模块。两者通过 [公开 C ABI](../../include/nexus/) 交互。动态入口 `nexus_protocol` 和静态入口返回相同格式的描述符。宿主按配置需要绑定角色。控制面通过[静态目录](../../src/app/runtime/protocol_catalog.cppm)枚举能力，无需执行插件。

| 插件目录 | 协议 |
| --- | --- |
| [proxy](../../plugins/proxy/) | AnyTLS、Hysteria 2、Naive、Shadowsocks 2022、ShadowTLS、Snell、SOCKS5 出站、SSH、Trojan、TUIC、VLESS |
| [vpn](../../plugins/vpn/) | MASQUE、NetBird、OpenConnect、OpenVPN、Tailscale、WireGuard |
| [service](../../plugins/service/) | DERP、反向隧道、SSMAPI、Tor |
| [transport](../../plugins/transport/) | FinalMask、gRPC、H2Mux、HTTP Upgrade、REALITY、SMUX、WebSocket、XHTTP |

每个插件目录以 `plugin.cppm` 为入口，辅助单元使用 `plugin_*`。[发行声明](../../plugins/plugins.toml)集中记录编译特性、平台、编译依赖、类型、角色与选择器。一个库可以有多个类型，跨库运行时依赖由描述符声明。维护步骤见[随包协议模块](../build/mcpp-workspace.md#随包协议模块)。

### 转发与端点

[relay-runtime](../../src/relay/mcpp.toml) 组合配置、网络与规则包，驱动入站、出站和会话。

| 位置 | 职责 |
| --- | --- |
| [server](../../src/relay/server/)、[listener](../../src/relay/listener/)、[session](../../src/relay/session/) | 工作线程、监听准入、连接生命周期、流量和配额 |
| [plugin](../../src/relay/plugin/)、[outbound](../../src/relay/outbound/)、[transport](../../src/relay/transport/) | 对接插件操作表，装配出站工厂和底层承载 |
| [routing](../../src/relay/routing/)、[dns](../../src/relay/dns/)、[udp](../../src/relay/udp/) | 路由选择、DNS 和数据报转发 |
| [http](../../src/relay/http/)、[http3_datagrams](../../src/relay/http3_datagrams/)、[mux](../../src/relay/mux/)、[quic](../../src/relay/quic/)、[http_channel](../../src/relay/http_channel/) | HTTP、复用、QUIC、公共 HTTP 通道与连接池 |
| [endpoints](../../src/relay/endpoints/)、[l3](../../src/relay/l3/)、[platform](../../src/relay/platform/) | IP 端口、VPN DNS、三层隧道与平台适配 |

### 应用与宿主

| 位置 | 职责 |
| --- | --- |
| [app-config](../../src/app/config/) | 解析 KDL 主配置，校验字段、引用和编译特性 |
| [app-provider](../../src/app/provider/) | 客户端配置库使用的订阅转换、工作区合成、分享与同步 |
| [client](../../src/app/client/) | [工作区 C 接口](../../src/app/client/workspace_c_api.cpp)。macOS 配置库见 [apple-client](../../mcpp/apple-client/)，Android 的 JNI 入口见 [android-client](../../mcpp/android-client/jni.cpp) |
| [app-policy](../../src/app/policy/) | 本地规则加载、DNS 策略、全局出站选择与离线路由解释。GUI 使用结构化结果，CLI 提供输出格式和断言 |
| [diagnostics](../../src/app/diagnostics/) | 可由客户端与命令行复用的诊断逻辑 |
| [cli](../../src/app/cli/) | [nxd 入口](../../src/app/cli/main.cpp)、配置检查和管理命令分派 |
| [runtime](../../src/app/runtime/) | [运行时装配](../../src/app/runtime/proxy_run.cppm)、[运行时 C 接口](../../src/app/runtime/core_c_api.cpp)、监听、出站、路由、DNS、服务和平台集成。公共头文件见 [core_c_api.h](../../include/nexus/core_c_api.h) |
| [control](../../src/app/runtime/control/)、[control_api](../../src/app/control_api/) | 本地 IPC、控制操作、HTTP API、事件流、指标和 Web 控制台 |
| [endpoints](../../src/app/runtime/endpoints/)、[tun](../../src/app/runtime/tun/) | 端点和系统 TUN 装配、设备管理及平台桥接 |
| [mesh](../../src/app/runtime/mesh/) | [Mesh 宿主](../../include/nexus/protocol_mesh.h)复用[通用 IP 端口](../../src/relay/endpoints/plugin_ip_network.cppm)，管理通道、身份文件、出口视图和 DNS 与证书元数据。系统态另接入[通用 TUN](../../src/app/runtime/endpoints/endpoint_tun_config.cppm)。控制协议、DERP 客户端、MagicDNS 和路由选择在 [Tailscale 插件](../../plugins/vpn/tailscale/)中 |
| [tools](../../src/app/tools/) | 规则工具、系统服务管理、状态工具、[远程规则获取](../../src/app/tools/fetch/)与内嵌控制台资源 |

## 其他目录

| 位置 | 用途 |
| --- | --- |
| [根清单](../../mcpp.toml)、[mcpp](../../mcpp/) | 工作区、独立内核和核心库目标、各平台构建入口、PGO 插件及嵌入式消费者 |
| [3rdparty](../../3rdparty/) | [依赖配方、补丁和模块封装](../build/third-party-modules.md) |
| [desktop](../../desktop/README.md)、[android](../../android/README.md)、[apple](../../apple/README.md)、[web](../../web/README.md) | Slint 桌面应用 `nxui`、Jetpack Compose 与 SwiftUI 客户端和 Web 控制台 |
| [tests](../../tests/)、[tools/nexus-tidy](../../tools/nexus-tidy/) | 单元与集成测试、模糊测试、工作区隔离检查和静态分析插件 |
| [scripts](../../scripts/)、[packaging](../../packaging/README.md) | 构建与验证脚本、安装包和系统服务资源 |

## 增加源码时

1. 在所属职责目录里维护包。`src/` 内的包互不嵌套，包间通过清单声明依赖并导入命名模块，保持依赖图无环。
2. 平台实现按 `*_linux.cpp`、`*_darwin.cpp`、`*_windows.cpp`、`*_posix.cpp` 或 `*_stub.cpp` 拆分，在目标平台的清单条件下选择。业务与协议代码调用平台接口。
3. 运行[行数检查](../../scripts/check-source-lines.sh)和[依赖隔离检查](../../tests/mcpp_sidecar_isolation.py)，按[验证清单](../planning/validation.md)选择受影响的功能和平台。
