# Nexus 源码结构与五层包边界规范

本文定义 Nexus 仓库的五层 `src/` 目录架构、mcpp 工作区子包划分、C++26 无前缀命名模块依赖边界与跨平台源拆分规范。

---

## 一、仓库顶层结构

```text
nexus/
├── mcpp.toml                  # 根工作区与主二进制/核心库包（nexus）
├── include/nexus/core_c_api.h # Thin C ABI 头文件（Apple Extension / 嵌入式宿主）
├── 3rdparty/                  # 第三方无前缀 C++26 模块（modules/）、补丁与本地包索引
├── src/                       # 五层核心内核工作区（零嵌套同级子包目录）
│   ├── base/                  # Layer 1：基础库、容器、密码与平台抽象（6 个叶子包）
│   ├── net/                   # Layer 2：纯通用异步网络框架（net-core）、规则（policy）、TUN（tun）、DNS（dns）与共享分组
│   ├── protocols/             # Layer 3：按家族组织的代理/VPN/服务协议状态机（protocols 包）
│   ├── relay/                 # Layer 4：统一转发内核与 L3 Endpoints 运行时（relay-runtime 包）
│   └── app/                   # Layer 5：配置（app-config）、订阅/Workspace（app-provider）、控制面与 CLI/C ABI
├── tools/nexus-tidy/          # 自定义 clang-tidy AST 架构与编译器护栏插件（libnexus-tidy.so）
├── tests/                     # 单元/夹具/E2E/libFuzzer 验证套件与 mcpp 隔离测试
├── mcpp/                      # 目标平台视图、共享 PGO 构建插件（pgo-plugin/）与嵌入式消费者包
├── scripts/                   # 行数门禁、代码生成、Web 嵌入与多端打包脚本
├── desktop/                   # Linux/macOS/Windows Slint C++26 桌面端（零虚派发 / 零 Pimpl / 零 OS 宏）
├── android/                   # Android App 与 Kotlin CoreBridge
├── apple/                     # macOS/iOS Swift 6 Package 与 MenuBar/Tunnel App
├── web/                       # Web 控制台前端工程
└── docs/                      # 权威架构、配置、多平台与规划文档
```

---

## 二、`src/` 五层目录与工作区子包

### Layer 1 · `src/base/`（基础设施与平台原语）
- **独立 mcpp 叶子包**：
  - `src/base/containers/`（`containers`）：`inplace_vector`、`ring_queue`、`swiss_group`、`flat_hash_map`（`FlatHashMap` / `FlatStringMap`）、`flat_hash_set`、`flat_id_map`、`lru_slab`、`cache_index`、`containers::erase`。
  - `src/base/functional/`（`functional`）：`function_ref`、`move_only_function`、`copyable_function`。
  - `src/base/utility/`（`utility`）：`atomic_shared_ptr`、`scope_exit`、`secure_zero`、`tls_fingerprint`。
  - `src/base/encoding/`（`encoding`）：`base64`、`base64_key`、`endian`、`hex`、`json`。
  - `src/base/crypto/`（`crypto`）：BoringSSL `libcrypto` 原语封装。
  - `src/base/platform/`（`platform`）：`ip_address`、`os_fs`、`process_owner`、`byte_pool`（`ThreadLocalBytePool`）、`socket_fast_io`、`unix_socket`、`netlink_*`、`resolved_bus` 与 OS 进程/控制台/网络原语。
- **核心附属目录**：`src/base/coro/`（`coro::AsyncLoop`、`async_wait_until`、`quitter`）、`src/base/logging/`、`src/base/memory/`、`src/base/state/`。

### Layer 2 · `src/net/`（零代理依赖的可复用 C++26 网络、包栈与规则框架）
全部子包均为 `src/net/` 下的同级目录（严禁互相嵌套），可独立于代理协议、KDL 应用配置与转发运行时单独构建与复用：
- **`src/net/core/`（`net-core`）**：纯 C++26 协程异步网络框架，100% 零代理/VPN/应用层依赖。编排 `../socket/`、`../tls/`（自研 TLS 1.3/1.2 + uTLS + ECH + mTLS + kTLS）、`../http/`、`../http2/`、`../quic/`（QUIC + 独立 HTTP/3 客户端 `http3-client`/`http3-client-profile` + 共享 `http3-stream-table` + RFC 9297/9298 `http3-datagram` 会话/边界/目标解析 + BBR + 共享端口 + Retry）、`../transport/`（`websocket`/`grpc`/`httpupgrade`/`xhttp`/`mux`/`finalmask` 正交 TCP/UDP 遮罩）、`../sniff/`（SBO 零堆分配流式嗅探），以及 `../../base/{coro,logging,memory,state}` 运行时基础原语与 `3rdparty/modules/{capy,corosio,boringssl,glaze,nghttp2,ngtcp2,nghttp3,blake3}.cppm` 封装。
- **`src/net/rules/`（`policy`）**：纯规则编译、`RouteProgram` 求值、`NXMM` 只读零拷贝 mmap 规则集、SRS 解码、DNS 策略与 `../rulefile/` 原子文件 I/O 引擎；仅依赖 `src/base/*` 与 `glaze-kdl`（可选 `zlib`）。
- **`src/net/tun/`（`tun`）**：零业务宏跨平台系统 TUN 与用户态 L3/L4 包栈，编排 `../packet`、`../tcp`、`../udp`，含 `EndpointSystemTunDevice`（`endpoint_tun*.cpp`）。
- **`src/net/dns/`（`dns`）** 与 **`src/net/dns-shared/`（`dns-group-core`）**：100% 零代理依赖的异步 DNS 引擎（DoU/DoT/DoH/DoQ/DoH3/DHCP/mDNS/泛型 FakeIP/乐观缓存/单飞去重/共享视图），仅单向依赖 `net-core`、`policy` 与 `src/base/*`（由 `tests/net-core-consumer/` 独立消费者与 `tests/mcpp_sidecar_isolation.py` 门禁守护）。
- **`src/net/udp-shared/`（`dns-group-udp`）** 与 **`src/net/udp-runtime/`（`ss-udp-runtime`）**：保持兄弟关系，承担 SS-2022 UDP 运行时与共享 DNS 协调。

### Layer 3 · `src/protocols/`（协议状态机，按家族内聚）
由 `src/protocols/mcpp.toml`（`protocols` 包）按特性按需裁剪编译，协议家族间**零横向依赖**（共用 QUIC/HTTP3/RFC 9297/9298 能力均垂直下沉至 `net-core`），单向依赖 `net-core`、`policy` 与 `src/base/*`（仅 `vless-client` 通过 `[feature-deps.vless-client]` 按需引入 `app-config`）：
- **`src/protocols/proxy/`**：`socks5/`、`shadowsocks/`、`uot/`、`trojan/`、`anytls/`、`shadowtls/`、`naive/`、`snell/`、`ssh/`、`hysteria2/`、`tuic/`，以及 `vless/`（其私有子协议内聚于 `vless/reality/`、`vless/encryption/`、`vless/vision/`、`vless/xudp/`）。
- **`src/protocols/vpn/`**：`wireguard/`、`tailscale/`（含跨平台 `NetlinkWorker`）、`openvpn/`、`openconnect/`、`masque/`。
- **`src/protocols/service/`**：`acme/`、`ntp/`。

### Layer 4 · `src/relay/`（转发内核与 L3 Endpoints）
- 保持于 `src/relay/`（独立 `relay-runtime` mcpp 包，单向依赖 `tun`、`dns`、`policy`、`net-core`、`protocols`、`app-config`、`platform` 与 `base/*`）。
- `src/relay/endpoints/` 统一承载 6 类 L3 端点转发运行时（`wireguard`、`openvpn-client`、`openvpn-server`、`openconnect`、`masque-client`、`masque-server`）、`mesh_outbound`、`vpn_dns_registry` 与系统态 TUN 原生包桥接契约；Tailscale 控制面与系统/用户态运行时位于 `src/app/tools/tailscale_*` 与 `src/protocols/vpn/tailscale/`。

### Layer 5 · `src/app/`（应用配置、订阅转换、控制面与宿主入口）
- **`src/app/config/`（`app-config` 包）**：主配置 KDL 2.0 解析与严格校验（`schema-version 1`），仅单向依赖 `policy`、`net-core`、`glaze-kdl` 与 `base/*`。
- **`src/app/provider/`（`app-provider` 包）**：外部订阅转换（URI / Clash YAML / `sing-box` JSON / `.ovpn`）与四端 Workspace v2 合成及端到端加密同步，单向依赖 `app-config`、`policy`、`protocols` 与 `base/*`。
- **`src/app/control_api/`** 与 **`src/app/tools/`**（根包 `nexus`）：本地 `NEXUS/1` IPC、`/v1/*` HTTP REST/SSE/WebSocket 控制面、OpenMetrics `/metrics`、嵌入式 Web 控制台资源、CLI 子命令、C ABI 导出（`core_c_api.cpp`）、多后端运行时编排（`proxy_run.cppm`）、跨平台 TUN 运行态与统一 `EndpointSystemTunRuntime`。

---

## 三、模块解耦与跨平台约束

1. **严格单向无环无嵌套 DAG**：`base/*` → `policy` → `net-core` → `dns` / `app-config`（`tun` 独立仅依赖 `base/*`）→ `protocols`（按特性引入 `tun` / `app-config`）→ `relay-runtime` / `app-provider` → `nexus`；`src/` 下全部子包平铺于各自职责目录，零包嵌套，且 `policy`、`tun`、`net-core` 与基础 `dns` 不含任何代理协议或应用层反向依赖（由 `tls-tests`、`http2-tests`、`dns-tests`、`tun-tests`、`nexus-net-core-consumer` 直接独立依赖并持续回归守卫）。
2. **禁止 `nexus.`/`thirdparty.` 历史模块前缀与内部直含**：所有包间交互通过 `mcpp.toml` 声明的命名模块接口完成，禁止相对路径跨包直采实现源码。
3. **跨平台文件分拆（零业务层 `#ifdef _WIN32`）**：OS 差异统一通过 `[target.'cfg(...)'.build]` 在对应 `mcpp.toml` 中按 `*_linux.cpp` / `*_darwin.cpp` / `*_windows.cpp` / `*_posix.cpp` / `*_stub.cpp` 分拆编译；业务逻辑与协议代码只调用窄平台/TUN 模块接口，禁止散落条件宏或原语头文件。
4. **构建与行数门禁**：任何源文件严格遵守 `./scripts/check-source-lines.sh`（硬上限 `500` 行）；所有 `mcpp.toml` 路径与构建锁定由静态校验、`mcpp --locked` 与 `tests/mcpp_sidecar_isolation.py` 守卫。
