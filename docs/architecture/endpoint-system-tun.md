# 7 类顶层 `endpoints` 跨平台系统态 TUN（`system #true`）架构规范

本文定义主配置顶层 7 类 `endpoints`（`wireguard`、`tailscale`、`openvpn-client`、`openvpn-server`、`openconnect`、`masque-client`、`masque-server`）在 Linux、macOS 与 Windows 上创建并接管操作系统原生 TUN 网卡（`system #true`）的统一抽象、防环回策略与热重载边界。

---

## 1. 全端点跨平台支持矩阵

全部 7 类端点在支持对应构建特性的前提下（默认 `profile-sidecar` 继承 `profile-embedded` 的主流协议双端能力并启用 `wireguard-outbound` 与 `masque-ip-endpoint`；开启全部 7 类还需启用 `tailscale-outbound`、`openvpn`、`openconnect`、`masque-ip-server` 等特性）均支持用户态 L3 栈（`system #false`，默认）与系统态 OS TUN（`system #true`）：

| Endpoint 类型 | Linux (`LinuxTun` + Netlink) | macOS (`DarwinTun` `utun`) | Windows (`WindowsTun` Wintun + IP Helper) | Android (`aarch64-linux-android`) / iOS |
| --- | --- | --- | --- | --- |
| `wireguard` | 支持 | 支持 | 支持 | 显式失败（Android 侧车及 iOS 均由系统 VPN 宿主托管） |
| `tailscale` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `openvpn-client` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `openvpn-server` | 支持 | 支持 | 支持 | 显式失败（仅宿主服务端） |
| `openconnect` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `masque-client` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `masque-server` | 支持 | 支持 | 支持 | 显式失败（仅宿主服务端） |

---

## 2. 核心抽象：`EndpointSystemTunDevice`（`packet.endpoint_tun`）

由 `src/net/tun/mcpp.toml` 编排，模块接口（`endpoint_tun.cppm`、`endpoint_tun_loopback.cppm`）与分平台实现（`endpoint_tun_{plan,linux_net,linux_nonet,darwin,windows,stub}.cpp`）均位于 `src/net/packet/`，按 `[target.'cfg(...)'.build]` 条件编译，零业务层宏污染：

```text
RawIpNetworkSpec ─▶ EndpointTunConfig ─▶ RoutePlan (地址/包含路由/排除路由)
                      │
         ┌────────────┼────────────┐
         ▼            ▼            ▼
    Linux Backend  Darwin Backend  Windows Backend
   LinuxTun+Netlink utun+RouteCmd  Wintun+IpHelper
         │            │            │
         └────────────┴────────────┘
                      ▼
             EndpointTunPort（统一异步就绪 + 批量收发 + 动态重配）
```

WireGuard、OpenConnect 和 OpenVPN 客户端只上报地址、MTU、路由建议和外层对端。宿主在握手或重连时根据新快照重建路由计划，逐包收发无需重复解析配置。省略 `system` 时使用用户态设备，与 sing-box testing 的默认值一致。仅启用系统接口不会自动添加默认路由。Nexus 仍会应用显式的 `/0` 和 OpenVPN 的 `redirect-gateway`，使用 `route-no-pull` 时忽略推送路由。

### 接口与不变量

1. **零休眠 OS 就绪与唤醒（`wait_readable` + `wake`）**：
   - Linux：`eventfd(EFD_NONBLOCK | EFD_CLOEXEC)` + `poll({tun_fd, wake_fd})`；
   - macOS：非阻塞自管道 + `poll({utun_fd, wake_fd})`；
   - Windows：手动重置 Win32 `Event` + `WaitForMultipleObjects({wintun_read_event, wake_event})`；
   - 严禁在等待/排空路径使用 `sleep_for`。
2. **批量零分配收发**：每次唤醒最多连续非阻塞读取 `32` 个三层 IP 包，复用预分配包缓冲，避免按包堆分配；`write_packet` 直接注入内核/驱动。
3. **原子动态重配置（`reconfigure(EndpointTunConfig)`）**：
   - 响应 `openvpn-client` 的 `PUSH_REPLY`、`openconnect` 的 CSTP 协商下发、`tailscale` 的 `MapResponse` / Exit Node 变更及 `masque-client` 的 `CONNECT-IP` 地址租约更新；
   - Linux 通过 `TunNetworkLease::replace` 原子切换，macOS/Windows 执行新配置应用失败回滚，绝不破坏宿主原有默认路由。
4. **RAII 确定性撤销**：`close()` 与析构严格先 `wake()` 并等待收发循环完全排空退出，随后反向撤销本实例添加的所有路由、地址与网卡句柄。
5. **非特权闭环测试替身**：同模块提供 `LoopbackEndpointTunDevice`，供所有单元测试在无特权下完整验证路由规划、`PUSH_REPLY` 重配与双向 IP 转发。

---

## 3. 配置约束与防环回路由规则

1. **命名与唯一性校验（`src/app/config/`）**：
   - 省略 `interface-name` 时赋予协议级默认值（`wg0`、`ts0`、`ovpn0`、`ovpns0`、`oc0`、`masque0`、`masques0`；macOS `utun` 由内核分配并回写真实接口名）；
   - 同份配置中所有 `system #true` 端点及路由式 `tun` 入站禁止出现重复的非空 `interface-name`。
2. **外层载体与 `detour` 自动排除（防自环）**：
   - 自动将当前已解析的隧道外层对端 IP（WireGuard peer、OpenVPN remote、OpenConnect gateway、MASQUE authority/server、Tailscale control/DERP）及非 L3 `detour` 下一跳主机的 `/32` 或 `/128` 纳入 `exclude_routes`，同时尊重用户显式 `route-exclude` 列表；
   - `masque-client system #true` 不允许经 L3 隧道端点（`wireguard` / `tailscale` / `openvpn-client` / `openconnect` / `masque-client`）再做无效 L3 嵌套 `detour`。
3. **DNS 协同**：`openvpn-client`、`openconnect` 与 `tailscale` 的系统态运行时仍将对端推送 DNS 与搜索域同步发布至 `VpnDnsRegistry`（附带 `config_generation` 与 `executor_id`）。

---

## 4. 运行时装配、热重载边界与控制面观测

1. **运行时托管**
   - [EndpointSystemTunRuntime](../../src/app/runtime/endpoints/endpoint_system_tun.cpp) 托管系统态客户端端点，包括 `wireguard`、`tailscale`、`openvpn-client` 和 `openconnect`。
   - [MasqueTunHost](../../src/app/runtime/masque/masque_tun.cppm) 和 [MASQUE 服务端设备](../../src/app/runtime/masque/masque_ip_server.cpp)使用 `EndpointSystemTunDevice`。MASQUE 与 OpenVPN 出站拨号按候选地址顺序尝试，MASQUE 还可复用连接池。
   - `openvpn-server system #true` 由[通用 IP 监听器](../../src/app/runtime/endpoints/ip_listener_cli.cppm)装配。[TUN 桥接](../../src/app/runtime/endpoints/ip_listener_tun.cpp)每批最多读取 32 包，读空即提交。宿主的 [IpListenerHost::submit_tun](../../src/relay/endpoints/ip_listener_tx.cpp) 通过插件接口按目标 IP 查找租约。
   - Tailscale 的宿主线程 [NetlinkWorker](../../src/app/runtime/tailscale/tailscale_tun.cppm) 也通过 `EndpointSystemTunDevice` 访问设备，平台实现负责等待和唤醒。
2. **统一重载兼容性契约（`system_endpoints_reload_compatible`）**：
   - 配置中任何 `system #true` 端点（7 类任一）或 `masque-server` 发生新增、删除、重排、参数变更、下级 `detour` 链变更或相关密钥轮换（`system_endpoint_secrets_fingerprint`），热重载不破坏旧运行时并明确标记 `restart_required: true` 与 `restart_reasons[]`（HTTP `POST /v1/reload` 返回 `202 Accepted` 附带重启原因，`/v1/health` 与 `/v1/status` 同步可见）；
   - 纯 `system #false` 端点（含用户态 `openvpn-server`）维持安全热重载与双槽轮换能力。
3. **控制面可观测性（`/v1/endpoints` 与 `/v1/health`）**：
   - 每一行独立反映其自身 `system`（`true`/`false`）、`interface_name`、运行态与独立健康状态（单个实例故障不影响同类型健康实例的指标报告）。

实机验收与回归核查见[验证体系与实机基线](../planning/validation.md)。
