# 多平台系统集成与运维工程原则

本文汇总 Nexus 在 Linux 宿主集成、Android 免 Root VPN、Windows/Linux 桌面端、macOS/iOS 原生端及路由器部署中的关键工程经验与避坑清单。

## 1. Linux 宿主网络与服务集成

- **专属 `inet` nftables 表与防环回**：通过内核原生二进制 Netlink 批提交原子安装/撤回专属 `inet` 表，采用 `NFT_EXPR_BITWISE` 非零掩码保留宿主外部 `fwmark` 位，保持回环、link-local、UID 与本机目标优先放行，并将 53 端口 TCP/UDP DNS 劫持置于 `route_exclude_address` / `route_address` 网段排除之前（避免排除私网段时误绕过局域网 DNS）；协调 `FRA_FWMASK` 策略路由表与出站标记，彻底避免代理自身流量回环进入 TUN。
- **动态地址变更与残留回收**：监听 rtnetlink 接口/地址/路由变更事件动态清理过期 DNS 池与连接；异常 `SIGKILL` 后由启动探测识别并仅清理本实例标识对象，绝不清空宿主全局 ruleset。
- **systemd 服务体验**：区分单实例与 `%i` 模板实例，隔离 `StateDirectory`；`SIGHUP` 热重载前先执行配置校验，失败保留旧实例继续服务；明确区分“使用系统 `systemd-resolved`”与“替代 `systemd-resolved`”两种运行角色。

## 2. Android 免 Root 系统集成

- Android 应用进程承载 Compose UI、`NexusVpnService` 和通过 JNI 加载的 `libnexus_workspace.so`。转发程序 `libnxd.so` 由 Android NDK 构建，动态链接 Bionic，以独立进程运行并使用 `epoll`。TUN 描述符交接后，数据包直接由转发进程读写。
- **私有 UDS 与 FD 泄漏防护**：`protect` 与控制 socket 置于 `noBackupFilesDir` 且路径远小于 108 字节，禁用 Abstract Namespace；Kotlin 侧收到 `SCM_RIGHTS` FD 并完成 `VpnService.protect(fd)` 后**必须立即关闭本进程副本**，防止 `RLIMIT_NOFILE` 耗尽。
- VPN 声明的 DNS 地址需要落在 TUN 路由内。`AndroidDnsBridge` 在当前物理网络上调用 `DnsResolver.rawQuery`，`DefaultNetworkMonitor` 记录 Private DNS 的状态和服务器名。
- **切网、Doze 唤醒与路由兼容**：仅监听 `NET_CAPABILITY_NOT_VPN` 物理网，去抖推送 `network-change`，并在退出 Android Doze 休眠时主动触发 `network-change` 清理半开 socket 与过期 DNS 池；断网时向 `setUnderlyingNetworks` 传空数组而非 `null`；Android 13+ 用原生 `excludeRoute`，Android 12 及以下先做用户态 CIDR 减法；分应用路由优先使用内核 `addDisallowedApplication` 零开销通道。
- **安全 MTU 与多用户进程归一化**：Android VpnService MTU 上限钳制在 `9000` 以规避部分厂商内核在超大 MTU 下的 `ENOBUFS` 丢包；进程归属路由对多用户/工作资料 UID 执行 `uid % 100000` AppID 归一化，并过滤 `/system/bin/app_process*`（Zygote）可执行路径噪声。
- APK 使用 `useLegacyPackaging = true`，让系统将 `libnxd.so` 和 18 个 `libnxd-*.so` 协议模块解压到同一目录。服务启动前按 `assets/nxd.sha256` 核对这些文件。`CoreProcessSupervisor` 监控转发进程，服务在当前进程意外退出时释放 VPN 并报告错误。`WorkspaceCoordinator.withWorkspaceLock` 串行处理工作区变更和同步。

## 3. macOS / iOS 原生安全与网络扩展

- **特权 Daemon 纵深防御（macOS 阶段 A）**：
  - GUI 永不以 root 运行；受保护内核副本经 SHA-256 校验安装至 root 私有目录；
  - 控制 IPC 仅暴露窄动词，**严禁接受任意可执行文件路径**；
  - UDS 服务端通过 `getpeereid` 校验对端 UID，并遵守 Darwin 的 104 字节 `sun_path` 上限。Apple 宿主在进程内调用工作区 C 接口，macOS 发布包内的 `libnexus_workspace.dylib` 与转发助手 `nxd` 分别签名。导出和还原时的临时密钥由 `KeychainBackupRestore.swift` 清理。
  - 防 TOCTOU：配置文件核对属主与 `config_sha256`，热重载内容经控制器内联下发；提供不碰宿主机路由/DNS 的无副作用 `utun` 自测探针。
- **NetworkExtension 与 XNU 内核边界（阶段 B）**：基于 `NWPathMonitor` 监控物理网口并过滤自身 `utunX` 防自触发环路；`NexusPacketTunnelProvider` 重写 `sleep()`（休眠前 `clearCache()`）与 `wake()`（同 SSID 唤醒主动触发 `network-change` 与内存水位检查）；`utun` 默认并钳制安全 MTU 为 **`4064`**（`4096 - UTUN_IF_HEADROOM_SIZE`），避免突破 4 KiB 页头引发吞吐断崖；路由排除私网及 `224.0.0.251/32`、`ff02::fb/128` 保持 AirDrop/Bonjour/mDNS 畅通；出站套接字绑定使用 `IP_BOUND_IF`/`IPV6_BOUND_IF` 与 `SO_NOSIGPIPE`，XNU `pcblist_n` 进程反查遵循 8 字节对齐步长（Darwin `>= 22`: `408B`，`< 22`: `384B`）；iOS 扩展严格遵循 `< 50 MiB` 内存红线并使用 App Group Keychain 保管控制面凭据。

## 4. Windows 与跨平台桌面客户端实践

- **Winsock2 套接字与系统 DNS 陷阱防护**：共享 UDP 套接字必须关闭 `SIO_UDP_CONNRESET`，防止对端返回 ICMP Port Unreachable 导致后续无关联 `recvfrom` 触发 `WSAECONNRESET` 误杀；出站网卡绑定区分 `IP_UNICAST_IF`（网络字节序大端）与 `IPV6_UNICAST_IF`（主机字节序）；系统 DNS 采集必须剔除已废弃的站点本地伪 IPv6 DNS（`fec0::/10`）；进程反查对伪 PID `0`（`:System Idle Process`）与 `4`（`:System`）做显式映射。
- **回环防火墙放行**：部分 Windows 环境会拦截未放行程序在 `127.0.0.1` 上的监听端口；按可执行文件绝对路径幂等添加防火墙规则（优先原生 COM `INetFwPolicy2`，若涉及命令行须剥离 `\\?\` 前缀并读取 `stdout` 报错）。
- **系统代理原子快照与优雅降级**：开启前完整快照 `ProxyEnable` / `ProxyServer` / `ProxyOverride`，同步清理残留 PAC 标志，退出时精确还原；无桌面环境（如无 `gsettings`）时优雅降级，不阻断代理核心启动。
- **单实例唤醒、文件 DACL 校验与提权沙箱**：Windows 用命名 Mutex、Linux/macOS 用 `$XDG_RUNTIME_DIR` UDS 实现单实例互斥与二次启动唤醒前台；程序创建的私有状态和托管密钥使用基于进程 `TokenOwner`/`TokenUser` SID 的受保护 DACL 并拒绝重解析点，桌面端启动内核前校验可执行文件 DACL 禁止 `Everyone`/`Users` 写入（`desktop/src/os_platform_windows.cpp`），提权 TUN 助手对 `config.kdl` 执行严格沙箱暂存（`desktop/src/tun_helper_kdl_stage.cpp`）；记录 UAC 取消状态避免反复弹窗，诊断模式禁止修改宿主机防火墙与系统代理；验证收进托盘后事件循环空闲 CPU 趋近于 0%。

## 5. 路由器与嵌入式打包

- [OpenWrt 打包模板](../../packaging/openwrt/Makefile)要求自行提供与设备架构和 libc 匹配的 `nxd`。Linux 发布包要求 glibc 2.39 或更高版本，无法直接安装在使用 musl 的设备上。
- OpenWrt 将 [`nxd.init`](../../packaging/openwrt/nxd.init) 安装为 `/etc/init.d/nxd`。由 `procd` 启动 `/usr/bin/nxd`，支持崩溃重启和 `SIGTERM` 停机。配置文件为 `/etc/nexus/config.kdl`，临时状态存放在 `/tmp/nexus`，适用于只读 SquashFS 根分区。
