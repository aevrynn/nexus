# 源码目录与包边界

从下表按职责找实现。各层按目录组织，具体编译依赖由包内 `mcpp.toml` 和所选特性决定。运行时数据流见[总体架构](overview.md)，接口设计见[模块与可选功能](modules.md)。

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
| [udp-shared](../../src/net/udp-shared/mcpp.toml)、[udp-runtime](../../src/net/udp-runtime/mcpp.toml) | `dns-group-udp` 和 `ss-udp-runtime` 分别组织共享 UDP 能力与 Shadowsocks 2022 UDP 运行时。 |

### 协议

[protocols 清单](../../src/protocols/mcpp.toml)按特性选择协议实现。同一协议族的状态机与编解码放在一起，共用的传输能力经网络层复用。

- [proxy](../../src/protocols/proxy/) 包含 SOCKS5、Shadowsocks、VLESS、Trojan、Hysteria 2 和 TUIC 等代理协议。
- [vpn](../../src/protocols/vpn/) 包含 WireGuard、Tailscale、OpenVPN、OpenConnect 和 MASQUE。
- [service](../../src/protocols/service/) 包含 ACME 和 NTP。

### 转发与端点

[relay-runtime](../../src/relay/mcpp.toml) 组合应用配置、协议、网络与规则包，管理监听、拨号、会话、流量和转发。[endpoints](../../src/relay/endpoints/) 负责三层隧道转发、VPN DNS 和系统 TUN 桥接。Tailscale 的宿主装配另见 [tailscale_endpoint.cpp](../../src/app/tools/tailscale_endpoint.cpp)。

### 应用与宿主

| 位置 | 职责 |
| --- | --- |
| [app-config](../../src/app/config/) | 解析 KDL 主配置，校验字段、引用和编译特性 |
| [app-provider](../../src/app/provider/) | GUI 和管理命令共用的订阅转换、工作区合成、分享与同步 |
| [client](../../src/app/client/) | [工作区 C 接口](../../src/app/client/workspace_c_api.cpp)。macOS 配置库见 [apple-client](../../mcpp/apple-client/)，Android 的 JNI 入口见 [android-client](../../mcpp/android-client/jni.cpp) |
| [app-policy](../../src/app/policy/) | 本地规则加载、DNS 策略、全局出站选择与离线路由解释。GUI 使用结构化结果，CLI 提供输出格式和断言 |
| [diagnostics](../../src/app/diagnostics/) | 可由客户端与命令行复用的诊断逻辑 |
| [control_api](../../src/app/control_api/) | 本地 IPC、HTTP API、事件流、指标与嵌入式 Web 控制台 |
| [tools](../../src/app/tools/) | [`nxd` 和 `nxp` 的运行入口](../../src/app/tools/main.cpp)、[`nxc` 管理入口](../../src/app/tools/tools_main.cpp)、[管理命令](../../src/app/tools/management.cpp)、[运行时装配](../../src/app/tools/proxy_run.cppm)、[运行时 C 接口](../../src/app/tools/core_c_api.cpp)及平台集成。公共头文件见 [core_c_api.h](../../include/nexus/core_c_api.h)。 |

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
