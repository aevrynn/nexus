# Nexus Android 客户端工程（Kotlin 2.x + Jetpack Compose Material 3）

本目录是 Nexus 的免 Root Android 客户端工程，遵循 Gradle 官方控制三件套（`gradlew` Wrapper + `*.gradle.kts` Kotlin DSL + `gradle/libs.versions.toml` Version Catalog），详细系统交互设计见 [non-root-integration-guide.md](../docs/platform/android/non-root-integration-guide.md)。

## 模块划分

- `:core-bridge`：免 Root 系统桥接层（纯 Kotlin 2.x，零 JNI）：
  - `CidrRouteCalculator`：API ≤32 CIDR 前缀减法与私有网段预设、API 33+ `IpPrefix` 排除辅助
  - `DefaultNetworkMonitor`：非 VPN 底层物理网监控、`LinkProperties` DNS/搜索域与 Private DNS 严格模式检测
  - `UdsServerSocket` / `bridge.vpn.ProtectSocketServer`：`noBackupFilesDir` 文件系统 UDS（`< 108B` 校验、零 JNI `SCM_RIGHTS` + `SO_PEERCRED` 同 UID 校验、强制关闭 FD 防泄漏）
  - `AndroidDnsBridge`：Android 10+ `DnsResolver.getInstance().rawQuery(underlyingNetwork, ...)` 原始 DNS wire 透传桥
  - `ConnectionOwnerResolver`：API 29+ `ConnectivityManager.getConnectionOwnerUid` + UID→包名 LRU 缓存
  - `NexusControlClient` / `NexusWsClient`：AF_UNIX `NEXUS/1` 控制与本地 HTTP `/v1/` + `/metrics`、多路复用 `/v1/ws` WebSocket 客户端
  - `CoreProcessSupervisor`：`nativeLibraryDir/libnexus.so` 原生子进程托管、配置预校验、滚动日志缓冲与指数退避重启
  - `NexusClientDatabase`（SQLite 3 WAL Schema v2，零第三方依赖）：统一持久化 `subscriptions`、`outbounds` + `outbound_payloads`（垂直拆分 `ON DELETE CASCADE`）、`groups`、`routing_schemes`、`raw_configs`、`workspace_meta`、`node_telemetry`、`traffic_ledger` 与 `host_kv`；`0600` 权限锁定并支持 `shrinkMemory()` 低内存回收
  - `SecretFileIO` / `ShareLinkParser` / `WorkspaceSyncBridge` / `WebDavSyncClient`：`0600` 凭据与同步密钥隔离（WebDAV 密码与 E2EE 同步口令绝不落入 SQLite 或 `workspace.json`）、`nexus://share/v1/` 便携分享与 E2EE WebDAV 同步
  - `CoreArtifactVerifier`：内核 ELF64 / SHA-256 校验与离线规则集扫描
  - `NexusVpnService`：进程内 `VpnService` + 独立隔离原生子进程（`libnexus.so`）、`specialUse` 前台服务、`onRevoke()` 优雅退场与省电/低内存策略
- `:app`：Material 3 Adaptive Jetpack Compose UI（`NexusTheme` 四套主题预设 `SYSTEM` / `PAPER` / `OBSIDIAN` / `STUDIO_AMBER`、WCAG AA 对比度、`>= 48dp` 触控热区、减弱动态效果、Edge-to-Edge 与 IME 避让、重绘自适应与 Android 13+ 单色桌面图标 `ic_launcher_{background,foreground,monochrome}.xml` 及 `NexusPrismMark`，涵盖 `OverviewScreen` / `ProxiesScreen` / `GroupsScreen` / `RoutingScreen` / `TrafficScreen` / `ConnectionsScreen` / `SplitTunnelScreen` / `ConfigScreen` / `LogsScreen` 与设置页 TUN/入站平滑跳转）、`TileService` 下拉快捷开关与 `BootReceiver`。

## 本机凭据

WebDAV 密码、同步口令和入站密码使用 AndroidKeyStore 中的密钥加密后保存。密钥不可用时保存会失败，文件和数据库中的上一次配置保持原样。旧的明文凭据文件不再读取。如果此前使用明文文件，请在客户端重新填写凭据。

## 构建与预览

配置 JDK 27 和 Android SDK 后，在项目根目录运行以下命令。首次运行需要联网下载依赖，缓存齐全后可加 `--offline`。

```bash
cd android
./gradlew :core-bridge:testDebugUnitTest :app:testDebugUnitTest :app:testDebugScreenshotTestDefaultTestSuite :app:assembleDebug
android preview render :app -- --offline
```

截图比对失败时，在 `app/build/reports/tests/testDebugScreenshotTestDefaultTestSuite/index.html` 查看差异。CI 也会将对比结果上传到 `nexus-android-test-reports`。确认界面变化符合预期后，在 `android/` 运行 `./gradlew :app:updateDebugScreenshotTestDefaultTestSuite` 更新基准，再运行 `./gradlew :app:testDebugScreenshotTestDefaultTestSuite` 验证。

同步交叉编译好的 `aarch64-linux-musl` 静态内核并打包 Release APK：

```bash
./gradlew :app:syncNexusCore -PnexusCoreBin="$PWD/../target/android-arm64/nexus"
./gradlew :app:assembleRelease
```
