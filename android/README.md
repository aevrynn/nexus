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
  - `CoreProcessSupervisor` 校验并启动 `nativeLibraryDir/libnxp.so`，读取日志、监控退出并回收转发进程。该文件是客户端内核 `nxp` 的 `aarch64-linux-android` PIE 可执行程序，动态链接 Bionic。
  - `NexusClientDatabase` 使用 SQLite WAL（版本 2）保存工作区、订阅、出站、策略组、路由、遥测和流量账本。
  - `WorkspaceSyncBridge` 调用原生分享和同步接口，`WebDavSyncClient` 传输加密快照。
  - `CoreArtifactVerifier` 检查转发程序的 ELF 架构和 SHA-256 摘要。
  - `NexusVpnService` 负责 VPN 授权后的 TUN 建立、描述符交接和网络变化通知。撤销授权或转发进程意外退出时，服务释放 VPN。
- `:app` 提供 Compose UI、工作区操作、分应用设置、连接诊断、快捷开关和开机启动。

## 本机凭据

WebDAV 密码、同步口令和入站密码使用 AndroidKeyStore 中的密钥加密后保存。密钥不可用时保存会失败，文件和数据库中的上一次配置保持原样。旧的明文凭据文件不再读取。如果此前使用明文文件，请在客户端重新填写凭据。

## 构建与预览

CI 使用 Linux x86_64、JDK 27、Android SDK 37.1 和 `mcpp`。从仓库根目录执行下列命令。Gradle 调用 [构建脚本](../scripts/build-android-workspace.sh)，`mcpp` 按 [android-client 清单](../mcpp/android-client/mcpp.toml) 选择 NDK `30.0.16248370`，最低 API 29。第一次构建需要下载依赖。

```bash
cd android
./gradlew :core-bridge:testDebugUnitTest :app:testDebugUnitTest :app:testDebugScreenshotTestDefaultTestSuite :app:assembleDebug
```

截图比对失败时，在 `app/build/reports/tests/testDebugScreenshotTestDefaultTestSuite/index.html` 查看差异。CI 也会将对比结果上传到 `nexus-android-test-reports`。确认界面变化符合预期后，在 `android/` 运行 `./gradlew :app:updateDebugScreenshotTestDefaultTestSuite` 更新基准，再运行 `./gradlew :app:testDebugScreenshotTestDefaultTestSuite` 验证。

JVM 单测通过 `:buildHostWorkspace` 加载 Linux x86_64 主机库。APK 通过 `:core-bridge:buildAndroidWorkspace` 打包 ARM64 JNI 库。仅运行上述测试和调试构建无需指定转发程序。

要验证 VPN 或打包完整客户端，在 `android/` 下将 `NEXUS_CORE_BIN` 指向单独构建的 Android ARM64 程序。下面沿用发布工作流的文件名。打包时 `:app:syncNexusCore` 会检查 ELF 架构和 Android 动态加载器，在构建目录中复制为 `libnxp.so` 并生成 `nxp.sha256`。也可用 `-PnexusCoreBin` 指定绝对路径。

```bash
bash ../scripts/build-android-core.sh ../dist-android-core/nxp-arm64
export NEXUS_CORE_BIN="$PWD/../dist-android-core/nxp-arm64"
./gradlew :app:assembleRelease
```


### 转发内核与 PGO

[内核清单](../mcpp/android-arm64/mcpp.toml)和 JNI 使用相同的 NDK 与 API 29 基线。转发进程使用系统分配器和 `epoll`，内置 Snell、OpenConnect，禁止加载外部协议插件。构建脚本会检查 `/system/bin/linker64`、动态库依赖和 16 KiB 段对齐。CI 调试包也包含转发程序。

发布时，[训练脚本](../scripts/build-android-pgo.sh)在 Linux x86_64 上使用 QEMU 用户模式执行插桩后的 Android ARM64 程序。脚本校验官方 API 29 ARM64 镜像的 SHA-256，再从中读取 Bionic 和加载器，训练结束后删除临时文件。Linux 原生 `nxd` 仅充当回环协议对端。合并的配置数据仅来自 Android 客户端，第二阶段使用相同 NDK 和 Full LTO。该过程可验证转发和动态链接，设备上的 VPN 授权与 TUN 交接需单独验证。

本机复现需要 `qemu-user`、`e2fsprogs`、`binutils`、`curl`、`openssl`、Python 3 和同一源码构建的 Linux `nxd`。在仓库根目录运行以下命令。

```bash
bash scripts/build-android-pgo.sh target/linux-glibc/nxd dist-android-core/nxp-arm64
```
