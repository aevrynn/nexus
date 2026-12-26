# TUN 接管、出站防环回与故障恢复

本文阐述跨平台 TUN 系统流量接管、7 类 `endpoints` `system #true` 设备接管、代理自身出站防环回、DNS 接管边界与异常退出恢复机制。TUN 设备、用户态 TCP/IP 协议栈与系统网络接管分层解耦，详见[自研 TUN 栈](../architecture/tun.md)、[端点系统态 TUN 架构](../architecture/endpoint-system-tun.md)、[平台抽象](abstraction.md)与[跨平台 OS 边界矩阵](cross-platform-os-boundaries.md)。默认故障策略为故障时优先恢复宿主原有网络（fail-open）；显式启用 kill switch 时持续阻断而不自动放行直连。

## 1. 前置约束与接管启动顺序

所有由 Nexus 自身发出的物理出站连接（`direct`、VLESS / REALITY、SS-2022、Trojan、AnyTLS、Hysteria 2、TUIC、MASQUE、WireGuard、节点与 DNS bootstrap、健康检查及规则拉取）都必须绕开自身接管，绝不形成自环回：

1. 启动前完成节点与 DNS bootstrap 的依赖图环检测。
2. 每条物理 socket 在连接或发包前显式应用平台绕行策略（Linux `SO_MARK` / `SO_BINDTODEVICE` / `netns`、Android `protect-path`、`IP_UNICAST_IF` 或宿主 VPN 排除）；设置失败直接报错中止，绝不走未保护路径。
3. **标准启动序列**：获取单实例锁并快照宿主网络 → 建立 TUN 设备与转发运行时 → 建立并验证物理绕行路径 → 配置 DNS 接管与绕行 → 安装路由/防火墙接管规则 → 验证链路可用并对外宣布就绪。任一步失败立即按逆序回滚本次创建的对象，绝不清空整张宿主路由表或无关防火墙规则。

## 2. Linux：标记、策略路由与 `auto-redirect`

Linux 的 `strict-route` 默认使用 `socket-mark 0x6e780001`，策略规则从优先级 `10000` 开始。接管表、绕行表和按前缀分流的路由表分别使用 `60000`、`60001`、`60002`。启动前检查冲突，已占用的表和规则保持原样。IPv4 与 IPv6 分别安装以下规则。

| 优先级顺序 | 规则与目的 |
| --- | --- |
| 保留系统 `local` 表 | 保持内核对本机地址的处理（priority 0） |
| 较高优先级绕行 | `fwmark M/MASK lookup nexus_bypass`：将已标记的 Nexus 自身出站导向物理网卡/上游路由 |
| 绕行兜底防环回 | 紧随其后配置同 mark 的 `unreachable` 规则，防止绕行表无路由时落入 TUN 接管表形成自环 |
| 流量接管 | 对目标未标记流量 `lookup nexus_tun` 导入 TUN（或经 `auto-redirect` nftables 透明重定向 TCP/UDP 与优先劫持 DNS 53） |

- 物理出站套接字通过 `SO_MARK` 设置对应 mark；`nftables` 链在 `output` / `prerouting` 钩子显式排除 Nexus mark、回环、TUN 返回流、MPTCP 子流（配置 `exclude-mptcp` 时）及用户排除段。
- 通过 `rtnetlink` 监听路由和接口。唯一默认路由在同一出口和网关上先添加新 metric、再删除旧值时，保留现有连接。路径改变或事件丢失导致无法确认策略时，服务退出并由 systemd 重新启动。

## 3. Windows、Apple 与 Android 边界

- **Windows（Wintun）**：通过 Wintun 提供 L3 包设备，读包唤醒经 `TunEventWait`（`WintunGetReadWaitEvent` + `capy::BoundWake<corosio::io_context>`）即时驱动事件循环，并与其他平台共用 `cli.tun_device_runtime_common` 路由规划与失败回滚辅助；结合 IP Helper 管理接口与路由，物理出站使用 `IP_UNICAST_IF` / IPv6 对应接口绑定或特定 `/32`·`/128` 物理路由绕行（Windows 路由按最长前缀优先匹配，仅调 metric 无法绕过更具体前缀）。
- **macOS / iOS（Network Extension）**：Apple 客户端通过 `NEPacketTunnelProvider` 与 `NEPacketTunnelNetworkSettings` 声明隧道地址、included/excluded routes 与 DNS，由 `NexusCoreBridge` 嵌入核心运行并响应 `NetworkPathWatcher` 路径变化；若在独立 CLI 场景使用原生 `utun`，须显式配合独立路由与清理策略。
- **Android（免 Root `VpnService`）**：由 `NexusVpnService` 创建 TUN 并通过 UDS `SCM_RIGHTS` / `device-fd` 交付给无特权侧车进程，所有物理出站与直连加密 DNS 统一经 `protect-path` 回调 `VpnService.protect()` 防环回，详见[Android 免 Root 指南](android/non-root-integration-guide.md)。

## 4. DNS 接管范围与恢复边界

- Linux 支持通过 `systemd-resolved` D-Bus（`tun-host-dns`，含设置 `SetLinkDNSOverTLS("no")` 避免系统绕过本地解析器）或 `auto-redirect` 劫持端口 53，同时严格排除 Nexus 自身与 bootstrap 查询；退出时仅在链路配置仍归本实例所有时精确撤回。
- 接管系统 DNS 或 UDP/TCP 53 不自动劫持应用内建 DoH/DoT/DoQ 或硬编码直连路径，相关流量须按显式路由规则放行或阻断。

## 5. `SIGKILL` 异常终止与残留恢复

`SIGKILL` 不会触发进程内析构。为保证宿主网络可恢复：
- Linux 路由式 TUN 由主进程直接维护设备、Netlink 路由与规则、nftables 表和 resolved 链路状态。服务异常退出时由 systemd 启动一次清理，详见 [TUN 生命周期](../architecture/tun.md#系统集成)。
- 若遇到整机断电或监督进程同样被强杀，下次启动前须先核对并清理带本实例标识的残留网络对象；无法确认所有权时拒绝覆写并输出精确诊断，绝不执行全表清空。

验证方法见[验证体系与实机基线](../planning/validation.md#3-linux-系统集成验证)。
