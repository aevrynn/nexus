# Linux 网络集成设计

本文说明 Nexus Linux 宿主网络集成（TUN、rtnetlink、nftables `auto-redirect`、策略路由与 `systemd-resolved` D-Bus）的实现架构与恢复边界，核心原则见[多平台集成与运维原则](../../design-principles/platform-and-operations.md)。

## 能力边界

Linux 平台适配层（`src/base/platform/` 中的 `netlink_abi.cppm`、`netlink_codec.cppm`、`netlink_socket.cppm`、`nftables.cpp`、`nftables_encode.cpp`、`dbus_wire.cppm`、`resolved_bus.cpp` 与 `src/net/packet/` TUN 模块）全部以纯 C++26 直连内核 Netlink 与 `AF_UNIX` D-Bus 线协议实现，零第三方 Netlink/D-Bus 运行时库，且不将 Linux 系统调用渗入通用协议状态机。

通用能力、原生/宿主提供者与句柄生命周期遵循[平台抽象](../abstraction.md)。普通 L4 代理、TUN 接入与 `auto-redirect` 透明分流按需启用，互不强制依赖权限。

## 透明分流（nftables + 策略路由 + TPROXY）

```mermaid
flowchart LR
    A[本机 output / 转发 prerouting] --> E[实例排除、link-local 与 UID/网段绕行]
    E --> K[直接内核绕行]
    E --> R[nftables redirect / TPROXY 与 fwmark 位掩码]
    R --> T[策略路由 FRA_FWMASK / 透明接入]
    T --> N[自研 TUN 栈或 TPROXY / Redirect 入站]
```

- **实例隔离与位掩码保留**：按实例管理独立 nftables 表、链和集合，IPv4/IPv6 独立建链；`nftables_encode.cpp` 通过 `"bitwise"` 表达式（`NFTA_BITWISE_{SREG,DREG,LEN,MASK,XOR}`）以非零掩码读写 `fwmark`（并与 `tun_default_policy.cppm` 中的 `FRA_FWMASK` 对齐），保留宿主或其他服务占用的外部 mark 位，绝不粗暴覆盖全字。
- **防环回与规则顺序**：本机代理出口 mark、TUN 返回路径、回环与 link-local 地址、代理服务器外层地址、本机目标保护及 `include-uid`/`exclude-uid` 守卫前置在 53 端口 TCP/UDP DNS 劫持之前，避免自环与误接管；而 `route-exclude` / `route-address` 目标网段过滤置于 53 端口 DNS 劫持之后（与 `sing-tun` 对齐），确保指向排除网段的 53 端口 DNS 查询仍先由本地透明 DNS 劫持接管。
- **结构化 Netlink 批提交**：全部 nftables 与 rtnetlink 对象通过二进制 Netlink 批次提交与 ACK/扩展错误校验完成，不拼接 shell 命令。

## 配置变更与恢复

- **分阶段提交与补偿回收**：启动按“探测 → 计算路由/nftables 计划 → 打开 TUN 与透明监听 → 提交规则 → 就绪发布”执行；任意步骤失败按逆序撤销本实例已创建的对象。
- **多实例隔离**：多实例部署须协调各自的 TUN 接口名、nftables 表名、`fwmark` 位域、策略路由表/priority 与监听端口，不可仅靠 systemd `%i` 目录隔离。
- 正常停止会撤销实例的 nftables 表、策略路由、地址与网卡句柄。进程被强杀后，内核随 Netlink 套接字关闭删除带 `NFT_TABLE_F_OWNER` 的表。随包的 systemd 单元使用 [`ExecStopPost` 恢复策略路由与接口设置](../../architecture/tun.md#系统集成)。

## DNS 与网络变化

- 通过纯 C++26 `dbus_wire.cppm` + `resolved_bus.cpp` 与 `systemd-resolved` 交互，仅更新本实例所拥有 TUN 链路的 DNS/路由域配置（如 `SetLinkDNSEx`、`SetLinkDomains`、`SetLinkDNSOverTLS("no")`），并在关闭或切网时撤销，不覆盖宿主其他接口配置。
- 监听 rtnetlink 接口/地址/路由变更事件，在断网恢复或切换出口时取消过期在途 DNS 查询、重置连接池并重新绑定出口。

## Linux 数据面优化

- 数据面已落地 Linux `io_uring`（可按 `NEXUS_IO_BACKEND=epoll` 回退）、TCP `splice(2)` 零拷贝管道池（`SplicePipePool`）、UDP `recvmmsg`/`sendmmsg` 批量收发与 GSO/GRO（`UDP_SEGMENT` / `UDP_GRO`，TUN 端使用 `IFF_VNET_HDR`），以及可选 kTLS 与 TCP Fast Open。
- 所有加速路径受连接与内存预算约束，不自动修改宿主全局 `sysctl`。

验收见[验证体系与实机基线](../../planning/validation.md#3-linux-系统集成验证)，工程要点见[多平台集成与运维原则](../../design-principles/platform-and-operations.md)。
