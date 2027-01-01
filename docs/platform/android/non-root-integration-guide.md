# Nexus Android 免 Root 系统交互与工程落地指南

Nexus 支持 Android 10 及以上版本（最低 API 29），APK 面向 `arm64-v8a`。本指南区分进程内工作区调用、VPN 转发进程和平台提供的网络接口。构建与单测命令见 [Android README](../../../android/README.md)。

---

## 1. 总体进程与通信拓扑

```mermaid
flowchart LR
    subgraph APP["Android 应用进程 (org.nexus.android)"]
        Compose["Kotlin 2.x + Jetpack Compose UI"]
        CFG["WorkspaceNative / JNI<br/>libnexus_workspace.so"]
        KDL["运行目录中的 KDL 与凭据引用"]
        VPN["NexusVpnService (进程内 VpnService)"]
        MON["DefaultNetworkMonitor<br/>(ConnectivityManager)"]
        DNSB["AndroidDnsBridge<br/>(DnsResolver API 29+)"]
        PROT["ProtectSocketServer<br/>(p.sock, SCM_RIGHTS)"]
        OWN["ConnectionOwnerResolver<br/>(getConnectionOwnerUid)"]
        CTRL["NexusControlClient<br/>(c.sock, NEXUS/1 & HTTP)"]
    end

    subgraph NATIVE["独立原生子进程 (jniLibs/arm64-v8a/libnxd.so)"]
        TUN["LinuxTun::attach(device-fd)<br/>+ 自研 TCP/IP/UDP 栈"]
        CORE["epoll + 协议/路由/FakeIP/state/logging"]
        SOCK["出站物理 Socket"]
    end

    Compose <-->|"工作区与宿主参数 / 结构化结果"| CFG
    Compose -->|"发布配置"| KDL
    KDL -->|"启动或重载"| CORE
    Compose <-->|"本地状态流 / 协程协调"| VPN
    VPN -->|"t.sock 传递 TUN 描述符"| TUN
    SOCK -->|"仅建连一次 SCM_RIGHTS (p.sock)"| PROT
    PROT -->|"VpnService.protect(fd)"| VPN
    CORE <-->|"本地 DNS 查询 (d.sock)"| DNSB
    CORE <-->|"回环 HTTP 或 c.sock"| CTRL
    Compose -->|"查询连接归属"| OWN
    MON -->|"setUnderlyingNetworks + network-change"| VPN
    MON -->|"当前物理网络"| DNSB
```

### 数据路径和进程边界

1. **按套接字保护**。启动时通过 `t.sock` 交接 TUN 描述符。直连 UDP 和 FakeIP 解析后的直连 UDP 都继承出站绑定配置。内核创建物理套接字时通过 `p.sock` 请求保护，同一套接字后续收发的数据包直接经过原生进程和系统内核。
2. **进程隔离**。Compose UI 和 `NexusVpnService` 在应用进程运行。`CoreProcessSupervisor` 监控独立的原生子进程，意外退出时由服务记录错误并释放 VPN。
3. **配置与转发**。应用通过 [WorkspaceNative](../../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/workspace/WorkspaceNative.kt) 和 [JNI 入口](../../../mcpp/android-client/jni.cpp) 调用 `libnexus_workspace.so`。工作区和宿主数据通过 UTF-8 字节数组传入，配置结果在应用进程内返回。应用将运行用的 KDL 写入私有目录，再由 `NexusVpnService` 启动独立的 `libnxd.so`。工作区操作不借助管理 CLI，JNI 不参与逐包转发。
4. **Tailscale 端点**。ARM64 转发程序通过 [Mesh 宿主](../../../src/app/runtime/mesh/)使用随包的 `libnxd-tailscale.so` 和它声明的 `libnxd-wireguard.so`。端点运行在用户态。VPN 模式复用 `VpnService` 的 TUN，底层 UDP 套接字在端点开始收发前完成保护。仅代理模式通过本地代理入口访问端点。Android 构建不接受 Mesh 的 `system #true`。身份目录和出口节点设置见 [Android 客户端说明](../../../android/README.md#tailscale-端点和出口节点)。

---

## 2. DNS 与 Android 系统交互

VPN 为系统应用设置隧道内的 DNS 地址。Nexus 的 `local` 上游需要通过底层物理网络解析，避免把查询再次送入 VPN。

### 2.1 入站 DNS
[NexusVpnService](../../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/vpn/NexusVpnService.kt) 为 IPv4 隧道配置 `172.19.0.1/30`，使用 `172.19.0.2` 作为 DNS 地址。开启 IPv6 时还会配置 `fdfe:dcba:9876::1/126` 和 `fdfe:dcba:9876::2`。排除局域网或自定义前缀时，服务保留通往这些 DNS 地址的路由。

### 2.2 本地物理网解析
[AndroidDnsBridge](../../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/dns/AndroidDnsBridge.kt) 接受 `d.sock` 上的请求，使用 `DnsResolver.rawQuery` 在当前物理网络解析。没有可用物理网络时返回 `STATUS_NO_NETWORK`。

请求头按大端编码，依次为 4 字节请求 ID、4 字节超时时间和 2 字节报文长度。请求报文为 12 至 4096 字节。响应头依次为 4 字节请求 ID、1 字节状态、4 字节错误码、2 字节报文长度。原始 DNS 报文跟在各自的头部之后。

DNS 桥最多并行处理 16 个客户端，另有 64 个排队位置。每个连接按请求顺序收发。系统查询通过可取消协程等待回调，请求中的超时值限定在 200 至 15,000 毫秒。超时会取消系统请求并返回 `STATUS_TIMEOUT`。服务关闭时取消待处理查询并关闭活动和排队的套接字，迟到的回调不会再次发送应答。

工作区合成器将 `android.dns_bridge_socket_path` 写入本地 DNS 服务器的 `bridge-socket` 属性。DoH、DoT、DoQ 和 HTTP/3 上游由转发程序处理。

### 2.3 Android Private DNS
`DefaultNetworkMonitor` 从 `LinkProperties` 读取 Private DNS 状态和服务器名。系统使用指定的加密 DNS 时，普通 53 端口规则可能看不到相应域名查询。排查 DNS 分流前应先核对系统 Private DNS 和应用自身的加密 DNS 设置。

### 2.4 系统 DNS 缓存与 FakeIP 协同
应用和系统可能保留 VPN 切换前的 DNS 应答。过期的 FakeIP 地址能否还原取决于当前地址池和仍有效的映射。`range-reserve` 与 `per-mapping` 的崩溃恢复行为见[状态与缓存](../../architecture/state-and-cache.md)。

---

## 3. VPN 接口与路由

VPN 模式下，`NexusVpnService` 配置 `VpnService.Builder`。仅代理模式下，服务不建立 TUN。

| 设置 | 适用范围 | 当前行为 |
| --- | --- | --- |
| 本机应用 | API 29+ | `excludeSelfFromVpn` 控制是否排除自身。转发程序为出站套接字请求 `protect`。 |
| TUN 描述符 | API 29+ | `establish()` 返回的描述符由服务持有，通过 `TunFdSocketServer` 交给转发进程。 |
| 路由排除 | API 29+ | API 33 起使用 `excludeRoute`，较早版本通过 `CidrRouteCalculator` 计算允许的子网。 |
| IPv6 | API 29+ | `enableIpv6` 控制 IPv6 地址、DNS 和路由。配置排除项时，仍保留必要的 DNS 和 IPv6 FakeIP 路由。 |
| MTU | API 29+ | 服务将 `tunMtu` 限定在 1280 至 9000 之间。 |
| 计费标记 | API 29+ | VPN 声明 `setMetered(false)`。物理网络的计费状态单独记录。 |
| 底层网络 | API 29+ | 网络发生变化时调用 `setUnderlyingNetworks`，断网时传入空数组。 |
| 系统 HTTP 代理 | API 29+ | 启用 `appendHttpProxy` 且有合适的本地入站时，调用 `setHttpProxy`。 |
| 分应用路由 | API 29+ | 按宿主设置选择 `addAllowedApplication` 或 `addDisallowedApplication`。 |

---

## 4. 网络切换（Wi-Fi ↔ 5G）与防回环机制

[DefaultNetworkMonitor](../../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/net/DefaultNetworkMonitor.kt) 只关注具有 `INTERNET` 和 `NOT_VPN` 能力的网络。Android 12 起使用 `registerBestMatchingNetworkCallback`，较早系统通过 `registerNetworkCallback` 接收候选网络。

网络回调收集接口、MTU、DNS、搜索域、计费和 Private DNS 状态。变化经过 180 毫秒的可取消协程延迟后发布。如果网络从 A 切到 B，再在发布前回到 A，待发送的 B 通知会被取消。

服务更新底层网络并递增网络代次。[控制客户端](../../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/ipc/NexusControlClient.kt) 在 HTTP 可用时先请求 `POST /v1/network-change`，否则通过 `c.sock` 发送 `network-change`。退出 Doze 时也会通知转发程序。

---

## 5. 分应用路由和连接归属

[AndroidHostConfig.computePerAppPlan](../../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/workspace/AndroidHostConfig.kt) 根据包含或排除模式、用户设置和系统登录页应用计算包名列表。建立 VPN 时，系统根据这份列表决定哪些应用进入隧道。

连接详情页通过 [MainTunnelCoordinator](../../../android/app/src/main/kotlin/org/nexus/android/ui/MainTunnelCoordinator.kt) 在后台查询归属。源和目标地址均为数值 IP 时，`ConnectionOwnerResolver` 调用 `getConnectionOwnerUid` 并缓存 UID 对应的包名。一个 UID 可能对应多个包，查询失败时界面保留连接信息。

---

## 6. 应用与转发进程之间的 UDS 通信

### 6.1 路径与权限
- 统一放在 `context.noBackupFilesDir`（如 `/data/user/0/<pkg>/no_backup/`）：
  - 不被 Android Auto Backup 误备份；
  - 受应用私有目录 `0700` 与 SELinux `app_data_file` 保护，其他 App 无法访问；
  - 严格控制短文件名（`p.sock` `protect`、`c.sock` 控制、`d.sock` `AndroidDnsBridge`、`t.sock` `TunFdSocketServer` / `NEXUS_TUN_FD_SOCK`），确保总路径长度远小于 `sockaddr_un.sun_path` 的 **108 字节上限**（`protect-path` 在 [socket_protect.cpp](../../../src/base/platform/socket_protect.cpp) 校验 `< 108`，`bridge-socket` 在 `src/app/config/dns.cpp` 校验 `< 104`）。
- **严禁使用 Abstract Namespace（`@...`）**：避免同机其他 App 探测连接以及 Android 10+ SELinux 限制。
- 每次启动前先删除残留旧 `.sock` 文件再 `bind()`。

### 6.2 保护套接字的握手

1. `UdsServerSocket.bind` 使用 `LocalSocketAddress.Namespace.FILESYSTEM` 绑定私有路径，将文件权限设为 `0600`，再用该描述符创建 `LocalServerSocket`。
2. `ProtectSocketServer` 核对连接的 UID，读取一个请求字节，通过 `ancillaryFileDescriptors` 取得 `SCM_RIGHTS` 传入的套接字。它为每个描述符创建临时副本，调用 `VpnService.protect(fd)`，并在清理时关闭副本和接收到的描述符。
3. 全部成功后，服务回写一个 `0x00` 字节。保护失败时直接关闭连接。内核只接受一个 `0x00` 字节。非零响应、提前断开和超时都会终止这次建连或首发。
4. 内核异步等待确认，最多 250 毫秒，拨号剩余时间更短时以拨号截止时间为准。UDP 首包和 QUIC 迁移都先等待确认。同一套接字后续发包直接复用保护结果。

Linux CI 用 `tests/tun_mobile_e2e.py` 通过文件描述符模拟移动端交接。它覆盖双栈直连和 FakeIP、拒绝保护、源地址绑定、TUN 路由标记、并发首包、停机和连续回包。`tests/udp_protect_e2e.py` 覆盖 HTTP/3、DoQ 和 DoH3，`tests/quic_active_migration.py` 检查迁移中迟到的确认。系统 VPN 授权、真实 `protect` 调用和跨网络切换仍需在 Android 上验证。

---

## 7. 授权、运行状态与配置草稿

- **系统授权**。Android 13 及以上版本首次连接时可申请通知权限。拒绝通知后仍可进入 VPN 授权。旋转屏幕时仅保存待执行的启动或重启动作及必要的路由参数。系统弹窗返回后重新解析运行路径，VPN 授权被拒绝时不启动服务。
- **服务生命周期**。`NexusVpnService` 以前台服务运行，启动、重启和停止请求串行处理。系统发起启动但找不到配置时，服务自行退出。用户发起启动时，缺少配置会显示可重试的错误。撤销授权会触发 `onRevoke()`，由后台生命周期队列停止子进程并释放 TUN 和本地套接字。
- **异常退出**。`CoreProcessSupervisor` 在独立线程等待子进程退出。服务忽略上一次连接迟到的退出通知。当前连接意外退出时，服务记录退出码，关闭隧道并保留错误状态。用户可在检查配置后重新连接。
- **电量管理**。`ScreenStateMonitor` 监听屏幕、电池节省模式和 Doze 变化。进入暂停状态时减少通知速率查询并收缩数据库缓存。系统快捷开关同步显示状态。
- **编辑草稿**。出站、OpenVPN、原始 KDL 和同步凭据等编辑内容通过 Compose `retain` 跨旋转保存在应用内存中。进程被回收后，未保存的草稿丢失。文件、粘贴和共享导入的 OpenVPN 内容按 UTF-8 字节数限制在 1 MiB。界面根据保存结果决定是否关闭导入窗口，错误提示可随界面语言切换。

---

## 8. 原生组件的构建与打包

APK 中的 JNI 配置库、转发程序和协议模块都以 `.so` 结尾。它们由不同进程加载。

| 文件 | 构建入口 | 使用方式 |
| --- | --- | --- |
| `libnexus_workspace.so` | [mcpp/android-client](../../../mcpp/android-client/mcpp.toml)，`aarch64-linux-android`，NDK `30.0.16248370`，API 29 | `:core-bridge:buildAndroidWorkspace` 将生成目录接入 `jniLibs`。Kotlin 通过 `System.loadLibrary("nexus_workspace")` 加载共享库。 |
| `libnxd.so` | [mcpp/android-arm64](../../../mcpp/android-arm64/mcpp.toml) 使用 NDK 30、API 29 构建 `nxd`。它是动态链接 Bionic 的 ARM64 PIE，使用 epoll | 服务通过 `ProcessBuilder` 从 `applicationInfo.nativeLibraryDir` 启动 |
| 19 个 `libnxd-*.so` | [模块脚本](../../../scripts/build-protocol-modules.py)按[分发清单](../../../packaging/protocol-modules.list)选择标为 `android` 的插件，用 NDK 的 `clang++` 独立编译 C++26 命名模块 | 转发程序从自身目录按需加载，通过公共 C ABI 调用 `nexus_protocol`。配置不能指定外部库 |

[主机单测](../../../android/build.gradle.kts)单独构建 `x86_64-linux-gnu` 版本的配置库，设置 `java.library.path` 供 JVM 加载。主机产物不进入 APK。

协议插件和转发程序使用相同的 NDK、ARM64 架构和 API 29 基线。插件独立编译 `std.cppm`，静态链接 libc++，使用 `-Oz` 和 Full LTO，保留 16 KiB 加载段对齐。宿主的 PGO 训练和最终打包使用同一批插件。插件只能使用[源码清单](../../../plugins/plugins.list)中声明的编译依赖和公开 SDK，构建和部署细节见[随包协议模块](../../build/mcpp-workspace.md#随包协议模块)。

[构建脚本](../../../scripts/build-android-core.sh)默认输出 `dist-android-core/nxd-arm64` 和同目录的协议模块。`-PnexusCoreBin` 或 `NEXUS_CORE_BIN` 指向该程序。[Gradle 的 `:app:syncNexusCore`](../../../android/app/build.gradle.kts) 复制程序和模块，为转发程序和 19 个模块生成 `assets/nxd.sha256`。`useLegacyPackaging = true` 让系统解压原生组件。

启动失败时，先检查 APK 中的 `lib/arm64-v8a/` 和摘要清单。[启动校验](../../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/core/CoreArtifactVerifier.kt)核对程序和模块。若只有工作区加载失败，检查 JNI 配置库及其导出。
