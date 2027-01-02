# 端点系统 TUN 与 Mesh 宿主

顶层 `endpoints` 默认为用户态（`system #false`）。启用 `system #true` 后，宿主为端点创建原生 TUN，负责路由安装、防环回、切网与撤销。协议插件维护控制会话、对端选择和报文处理。

## 1. 系统 TUN 支持范围

下表列出启用对应角色后可用的系统设备后端。随包协议由[平台清单](../../packaging/protocol-modules.list)和[构建特性](../build/mcpp-workspace.md#3-发布-profile-与跨平台构建入口)共同决定。Linux 全协议包同时选择 `tailscale` 和 `mesh-system-tun`。Android ARM64 仅选择 Tailscale 的用户态路径，VPN 模式沿用 [`VpnService` 的 TUN](../platform/android/non-root-integration-guide.md)，不会为 Mesh 另开系统网卡。

| Endpoint 类型 | Linux (`LinuxTun` + Netlink) | macOS (`DarwinTun` `utun`) | Windows (`WindowsTun` Wintun + IP Helper) | Android (`aarch64-linux-android`) / iOS |
| --- | --- | --- | --- | --- |
| `wireguard` | 支持 | 支持 | 支持 | 显式失败（Android 侧车及 iOS 均由系统 VPN 宿主托管） |
| `tailscale` | 支持 | 未随包启用 | 未随包启用 | Android 仅用户态，iOS 未启用 |
| `openvpn-client` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `openvpn-server` | 支持 | 支持 | 支持 | 显式失败（仅宿主服务端） |
| `openconnect` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `masque-client` | 支持 | 支持 | 支持 | 显式失败（由系统 VPN 宿主托管） |
| `masque-server` | 支持 | 支持 | 支持 | 显式失败（仅宿主服务端） |

---

## 2. 系统设备与地址租约

[TUN 包](../../src/net/tun/mcpp.toml)按平台选择 [`EndpointSystemTunDevice`](../../src/net/packet/endpoint_tun.cppm) 的后端。WireGuard、OpenConnect、OpenVPN 客户端和 Mesh 端点共享[网络租约校验](../../src/relay/endpoints/plugin_ip_network.cppm)和[设备配置转换](../../src/app/runtime/endpoints/endpoint_tun_config.cppm)。宿主从插件交付的 `nx_ip_network` 读取地址、MTU、路由建议和外层对端，检查完整快照后再更新设备。

```text
RawIpNetworkSpec ─▶ EndpointTunConfig ─▶ TunRoutePlan (地址/包含路由/排除路由)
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

宿主在握手或重连时根据新快照重建路由计划，逐包收发无需重复解析配置。省略 `system` 时使用用户态设备，与 sing-box testing 的默认值一致。仅启用系统接口不会自动添加默认路由。Nexus 仍会应用显式的 `/0` 和 OpenVPN 的 `redirect-gateway`，使用 `route-no-pull` 时忽略推送路由。

### Mesh 扩展

- [用户态宿主](../../src/app/runtime/mesh/mesh_device.cppm)和[通用 IP 驱动](../../src/relay/endpoints/plugin_ip_driver.cppm)使用同一组 `nx_ip_host_v1` 回调，按工作线程代次和租约修订号拒绝旧数据。[Mesh 扩展](../../include/nexus/protocol_mesh.h)提供身份、可信通道、HTTP、名称和证书服务。多个出口视图共享一个物理端点，按出口批量发送，暂存本批未发送的包。
- [系统态链路](../../src/app/runtime/mesh/mesh_system_link.cppm)叠加可选排除路由和局域网绕过规则。[设备线程](../../src/app/runtime/mesh/mesh_tun.cppm)负责串行应用、撤销和底层可达性探测。切网先排空旧通道和设备操作，再重新绑定底层套接字。用户态路径不创建设备线程。
- 每次应用成功后，设备名、路由和实际排除项形成[同一份只读快照](../../src/app/runtime/mesh/mesh_registry.cpp)。宿主按最长前缀判断路径。物理对端必须走底层网络，隧道 DNS 必须走隧道。后端无法确认可选排除项时，受影响的地址暂不用于这两类请求。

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
   - 省略 `interface-name` 时使用协议默认值（`wg0`、`ts0`、`ovpn0`、`ovpns0`、`oc0`、`masque0`、`masques0`）。[Mesh 配置](../../src/app/config/endpoints_mesh.cpp)为 `type="tailscale"` 保留 `ts0`，第三方 `type="plugin"` 配合 `transport "mesh"` 默认使用 `nx0`。macOS `utun` 由内核分配并回写真实接口名。
   - 同份配置中所有 `system #true` 端点及路由式 `tun` 入站禁止出现重复的非空 `interface-name`。
2. **外层载体与 `detour` 自动排除（防自环）**：
   - 自动将当前已解析的隧道外层对端 IP（WireGuard peer、OpenVPN remote、OpenConnect gateway、MASQUE authority/server、Tailscale control/DERP）及非 L3 `detour` 下一跳主机的 `/32` 或 `/128` 纳入 `exclude_routes`，同时尊重用户显式 `route-exclude` 列表；
   - `masque-client system #true` 不允许经 L3 隧道端点（`wireguard` / `tailscale` / `openvpn-client` / `openconnect` / `masque-client`）再做无效 L3 嵌套 `detour`。
3. **DNS 协同**。OpenVPN 客户端和 OpenConnect 将对端推送的 DNS 与搜索域发布到 [VPN DNS 注册表](../../src/relay/endpoints/vpn_dns_registry.cppm)。Mesh 通过插件的 `query` 和 `metadata` 提供名称服务。系统态的[转发计划](../../src/app/runtime/mesh/mesh_outbound.cpp)在同一份设备快照上筛选所有上游并确定接口名。

---

## 4. 运行时装配、热重载边界与控制面观测

1. **运行时托管**
   - [EndpointSystemTunRuntime](../../src/app/runtime/endpoints/endpoint_system_tun.cpp) 托管系统态客户端端点，包括 `wireguard`、`tailscale`、`openvpn-client` 和 `openconnect`。
   - [HTTP/3 客户端 TUN](../../src/app/runtime/tun/http3_tun.cppm) 和 [HTTP/3 服务端设备](../../src/app/runtime/listeners/http3_listener_ip.cpp)使用 `EndpointSystemTunDevice`。HTTP/3 客户端与 OpenVPN 出站拨号按候选地址顺序尝试，HTTP/3 出站还可复用连接池。
   - `openvpn-server system #true` 由[通用 IP 监听器](../../src/app/runtime/endpoints/ip_listener_cli.cppm)装配。[TUN 桥接](../../src/app/runtime/endpoints/ip_listener_tun.cpp)每批最多读取 32 包，读空即提交。宿主的 [IpListenerHost::submit_tun](../../src/relay/endpoints/ip_listener_tx.cpp) 通过插件接口按目标 IP 查找租约。
2. **统一重载兼容性契约（`system_endpoints_reload_compatible`）**：
   - 配置中任何 `system #true` 端点（7 类任一）或 `masque-server` 发生新增、删除、重排、参数变更、下级 `detour` 链变更或相关密钥轮换（`system_endpoint_secrets_fingerprint`），热重载不破坏旧运行时并明确标记 `restart_required: true` 与 `restart_reasons[]`（HTTP `POST /v1/reload` 返回 `202 Accepted` 附带重启原因，`/v1/health` 与 `/v1/status` 同步可见）；
   - 纯 `system #false` 端点（含用户态 `openvpn-server`）维持安全热重载与双槽轮换能力。
3. **控制面可观测性（`/v1/endpoints` 与 `/v1/health`）**：
   - 每一行独立反映其自身 `system`（`true`/`false`）、`interface_name`、运行态与独立健康状态（单个实例故障不影响同类型健康实例的指标报告）。

实机验收与回归核查见[验证体系与实机基线](../planning/validation.md)。

## 5. 端点能力扩展设计

本节定义下一阶段的目标契约。当前可用接口以 SDK 为准。先完成通用宿主能力、配置校验和实现优化，再让 WireGuard、Tailscale 和 NetBird 依次消费。宿主负责代次、网络保护、资源所有权和策略，插件负责注册、信令、认证、对端选择及协议报文。[实施计划](../planning/plugin-roadmap.md#端点能力下一阶段)

### UDP 对端状态和切网

`nx_ip_udp_v2.peers_changed` 以配置中的固定索引标识目标，报告可用地址或地址族为零的暂不可用状态。首次通知在处理报文前交付。之后仅在状态变化时通知。宿主在同一工作代次维护解析、绑定、保护和退避状态。多对端用户的 DNS 和部分重试在独立任务中运行，已就绪的地址继续收发。旧版 UDP 子表由新版本替换，根表版本保持不变。

套接字和物理路径按现有绑定策略管理。切网先禁止旧代次提交，取消并排空旧 I/O，然后重建底层路径。更新对端地址前验证可达性及防环回规则，旧结果不可覆盖新代次。路由与 DNS 租约使用原有修订契约，失败对端的前缀由所属插件决定保留为不可达或撤销。发送完成仍按已提交前缀通知，数据报热路径保持批量、地址族分组和无额外的逐包查表。

### 引用驱动的按需启停

宿主按物理身份计算引用。当前选用的策略组成员、运行中的流、DNS、证书、监听或对外发布的路由、出口服务和管理操作都可能保活。多个出口视图共享同一计数与工作实例。仅显式启用按需的用户态端点可休眠，系统态设备和入站服务持续运行。

启动由第一个使用者触发，重用已有配置与持久身份。并发请求合并到同一轮启动，各请求保留自身截止时间。最后一项引用释放后，在空闲期限到达时停止准入、排空任务并撤销工作代次的租约。宿主持有配置和身份锁，恢复时创建新工作代次。保留同一 worker 及其会话状态的暂停机制待出现对应需求时再设计。

### Mesh 通道与能力描述

管理、信令和中继的流通道可按插件声明的角色覆盖宿主配置的默认 detour。各角色共用端点的引导解析器，直连 UDP 走宿主保护的底层。宿主提供已验证的 TLS、双向 HTTP/2、保留消息边界的 WebSocket，以及在直连 UDP 上复用现有引擎的 QUIC。通道在所有者执行器运行，宿主验证配置依赖和防回环。协议帧、路径选择、认证和回退策略由插件实现。

持久身份和协议私有注册记录由宿主在每实例状态范围内锁定与原子更新。每个模块可持有一个至多 64 KiB 的注册记录，记录格式由该插件解释。读取只在装配时进行，写入交给宿主 I/O worker。每个实例至多一笔提交在途，释放身份锁前完成已接受的写入。预检期间禁止写入和登录。证书与 DNS-01 由同一组可选操作提供，显式证书配置在绑定时验证该能力。

Mesh 的基础控制状态可以区分启动中、在线、暂不可用和休眠。只读路径快照在控制面按需获取，保留工作代次，区分直连、对端中继与基础设施中继。插件可选择提供已有观测数据，避免为快照发起探测或在热路径构建文本。
