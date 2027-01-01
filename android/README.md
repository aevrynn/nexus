# Nexus Android 客户端工程（Kotlin 2.x + Jetpack Compose Material 3）

Android 10 及以上的 ARM64 客户端使用 Kotlin 与 Compose。工作区在应用进程内处理，VPN 和代理转发由服务托管的独立进程完成。详见[系统集成指南](../docs/platform/android/non-root-integration-guide.md)。

## 模块划分

- `:core-bridge` 提供系统桥接和配置库接口。
  - [WorkspaceNative](core-bridge/src/main/kotlin/org/nexus/android/bridge/workspace/WorkspaceNative.kt) 通过 JNI 加载 `libnexus_workspace.so`。工作区合成、订阅刷新、OpenVPN 导入、分享、同步编解码、规则诊断和 UDP 探测直接调用原生库。规则诊断从隔离快照读取配置，直接返回匹配结果，出站名可含空格和非 ASCII 字符。缺少库时返回组件错误，不会尝试启动管理 CLI。
  - `CidrRouteCalculator`：API ≤32 CIDR 前缀减法与私有网段预设、API 33+ `IpPrefix` 排除辅助
  - `DefaultNetworkMonitor`：非 VPN 底层物理网监控、`LinkProperties` DNS/搜索域与 Private DNS 严格模式检测
  - `UdsServerSocket` 和 `ProtectSocketServer` 在 `noBackupFilesDir` 下使用私有 UDS，校验对端 UID，通过 `SCM_RIGHTS` 传递文件描述符并关闭本进程的副本。
  - `AndroidDnsBridge` 将本地 DNS 查询交给当前物理网络的 `DnsResolver.rawQuery`。
  - `ConnectionOwnerResolver`：API 29+ `ConnectivityManager.getConnectionOwnerUid` + UID→包名 LRU 缓存
  - `NexusControlClient` / `NexusWsClient`：AF_UNIX `NEXUS/1` 控制与本地 HTTP `/v1/` + `/metrics`、多路复用 `/v1/ws` WebSocket 客户端
  - `CoreProcessSupervisor` 从 `nativeLibraryDir/libnxd.so` 启动 `nxd`，读取日志、监控退出并回收转发进程。协议模块位于同一目录，按需加载。
  - `NexusClientDatabase` 使用 SQLite WAL（版本 2）保存工作区、订阅、出站、策略组、路由、遥测和流量账本。
  - `WorkspaceSyncBridge` 调用原生分享和同步接口，`WebDavSyncClient` 传输加密快照。
  - `CoreArtifactVerifier` 在每次启动前读取 APK 签名保护的 `assets/nxd.sha256`，逐个核对 `libnxd.so` 和 `libnxd-<name>.so` 的 ELF 头与 SHA-256。缺失、重复、额外模块、符号链接和摘要不符都会阻止启动。
  - `NexusVpnService` 负责 VPN 授权后的 TUN 建立、描述符交接和网络变化通知。撤销授权或转发进程意外退出时，服务释放 VPN。
- `:app` 提供 Compose UI、工作区操作、分应用设置、连接诊断、快捷开关和开机启动。

## 本机凭据

WebDAV 密码、同步口令和入站密码使用 AndroidKeyStore 中的密钥加密后保存。密钥不可用时保存会失败，文件和数据库中的上一次配置保持原样。旧的明文凭据文件不再读取。如果此前使用明文文件，请在客户端重新填写凭据。

## Tailscale 端点和出口节点

在工作区新建 Tailscale 出站，或导入 sing-box 的 Tailscale 端点，然后在策略组或路由规则中选用它。控制服务器留空时使用 Tailscale 官方服务，自建 Headscale 建议填写 HTTPS 地址。首次加入网络可填写授权密钥。需要交互登录时，在概览页核对授权域名，再点“登录并授权”打开浏览器。应用仅打开 HTTPS 授权链接。需要通过出口节点访问互联网时，在“出口设备”填写节点名或 IP。导入的[出口引用](../docs/configuration/outbounds.md)复用父端点身份。

- Android 只使用用户态端点。VPN 模式沿用现有 `VpnService` 的 TUN、分应用规则和套接字保护，仅代理模式通过本地代理入口访问。两种模式都通过 Android DNS 桥接解析本地名称。
- 工作区包含此类端点时，默认局域网绕过规则为 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48` 保留 VPN 路由。IPv6 需在主机设置中开启。手动排除的网段和自定义直连规则仍然有效。如需访问其他私有子网，请同时核对“接受路由”、VPN 绕过设置及分流规则。首次加入或删除最后一个端点时，如应用提示需要重连，请重建 VPN。
- 使用工作区的结构化出站时，应用按出站 ID 和控制服务器在 `filesDir/nexus-app/data/state/` 下分配独立的 `0700` 目录，供配置重载和设备重启后复用。开启“临时设备”时本次身份只在进程内使用。应用生成的目录和节点私钥不写入工作区、分享链接或同步快照。原始 KDL 和自定义片段需自行指定应用可写的持久化目录。变更已占用目录对应的节点配置时，按提示重新连接，避免两个节点同时写入身份。**手动填写的授权密钥可能包含在明文分享链接或工作区导出文件中。** 请按凭据保管。

## 构建与预览

CI 使用 Linux x86_64、JDK 27、Android SDK 37.1 和 `mcpp`。从仓库根目录执行下列命令。Gradle 调用 [构建脚本](../scripts/build-android-workspace.sh)，`mcpp` 按 [android-client 清单](../mcpp/android-client/mcpp.toml) 选择 NDK `30.0.16248370`，最低 API 29。第一次构建需要下载依赖。

```bash
cd android
./gradlew :core-bridge:testDebugUnitTest :app:testDebugUnitTest :app:testDebugScreenshotTestDefaultTestSuite :app:assembleDebug
```

截图比对失败时，在 `app/build/reports/tests/testDebugScreenshotTestDefaultTestSuite/index.html` 查看差异。CI 也会将对比结果上传到 `nexus-android-test-reports`。确认界面变化符合预期后，在 `android/` 运行 `./gradlew :app:updateDebugScreenshotTestDefaultTestSuite` 更新基准，再运行 `./gradlew :app:testDebugScreenshotTestDefaultTestSuite` 验证。

JVM 单测通过 `:buildHostWorkspace` 加载 Linux x86_64 主机库。APK 通过 `:core-bridge:buildAndroidWorkspace` 打包 ARM64 JNI 库。仅运行上述测试和调试构建无需指定转发程序。

要验证 VPN 或打包 Release，在 `android/` 下将 `NEXUS_CORE_BIN` 或 `-PnexusCoreBin` 指向 Android ARM64 的 `nxd-arm64` 绝对路径。将[协议清单](../packaging/protocol-modules.list)中标有 `android` 的全部 `libnxd-<name>.so` 放在同一目录。`:app:syncNexusCore` 只复制清单指定的模块，并生成摘要文件。切回无内核的调试构建时，任务会清空上轮生成的转发程序、模块和摘要。

```bash
bash ../scripts/build-android-core.sh ../dist-android-core/nxd-arm64
export NEXUS_CORE_BIN="$PWD/../dist-android-core/nxd-arm64"
./gradlew :app:assembleRelease
```


### 转发内核与 PGO

[内核清单](../mcpp/android-arm64/mcpp.toml)和 JNI 使用相同的 NDK 与 API 29 基线。转发进程使用 `profile-sidecar`，启用 OpenVPN、OpenConnect 和 Tailscale，通过 `epoll` 处理 I/O。[协议模块](../docs/build/mcpp-workspace.md#随包协议模块)用 NDK 的 `clang++` 单独编译为 C++26 动态库，静态链接 libc++。每个库通过公开 C ABI 与转发进程交互。Android 只加载随 APK 签名分发的模块。Gradle 逐个检查 ARM64 ELF 类型、16 KiB 加载段对齐和动态依赖，仅允许系统的 `libc.so`、`libm.so`、`libdl.so`。只有转发程序使用 `/system/bin/linker64` 解释器。CI 调试包也包含转发程序和模块。

发布时，[训练脚本](../scripts/build-android-pgo.sh)在 Linux x86_64 上使用 QEMU 用户模式执行插桩后的 Android ARM64 程序。脚本校验官方 API 29 ARM64 镜像的 SHA-256，再从中读取 Bionic 和加载器，训练结束后删除临时文件。Linux 原生 `nxd` 仅充当回环协议对端。合并的配置数据仅来自 Android 转发程序，第二阶段使用相同 NDK 和 Full LTO，并复用第一阶段按[平台清单](../packaging/protocol-modules.list)生成的发布版协议模块。该过程可验证转发和动态链接，设备上的 VPN 授权与 TUN 交接需单独验证。

本机复现需要 `qemu-user`、`e2fsprogs`、`binutils`、`curl`、`openssl`、Python 3 和同一源码构建的 Linux `nxd`。在仓库根目录运行以下命令。

```bash
bash scripts/build-android-pgo.sh target/linux-glibc/nxd dist-android-core/nxd-arm64
```
