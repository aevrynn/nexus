# Nexus Apple 外壳工程（Swift 6 + SwiftUI · macOS / iOS）

Nexus 的 Apple 客户端支持 macOS 14 及 iOS 17 以上系统。SwiftUI 管理界面和本地状态，配置库通过 C ABI 生成 KDL。转发服务可以独立运行，也可由网络扩展嵌入。详见[平台边界](../docs/platform/cross-platform-os-boundaries.md)和[缓存与持久状态](../docs/architecture/state-and-cache.md)。

## 模块结构

- `NexusCoreBridge`（跨 macOS / iOS 共享，Swift 6 严格并发）：
  - **统一 SQLite 3 (WAL) 本地客户端存储**（直连系统 `libsqlite3` / `import SQLite3`，零外部依赖）：
    - `NexusClientDatabase`、`NexusClientDatabaseModels`、`NexusClientDatabaseSQLite`：实现跨平台 Schema v2（`PRAGMA user_version = 2`、WAL + `BEGIN DEFERRED` 快照读、垂直拆分 `outbounds` + `outbound_payloads` 级联删除 `ON DELETE CASCADE`、`groups`、`subscriptions`、`routing_schemes`、`raw_configs`、`workspace_meta`（`sync_revision` / `active_routing_scheme_id`）、`node_telemetry`、`traffic_ledger`、`host_kv`），默认强制 `0600` 文件与 `-wal`/`-shm` 权限，提供 `shrinkMemory()`（`PRAGMA shrink_memory; PRAGMA wal_checkpoint(PASSIVE);`）与版本不兼容拒绝保护；
    - `WorkspaceStore`、`HostConfigStore`、`TelemetryStore`：基于 `NexusClientDatabase` 的 Swift 6 `actor` 持久化封装，支持单飞初始化与并发去重；Core 保持完全无数据库依赖（DB-free），仅在组合与同步时交换标准 JSON/KDL 负载。
  - **Keychain 凭据隔离**：
    - `KeychainTokenStore` & `WebDavKeychainCredentials`：App Group 共享 Keychain 独占保存控制面 Bearer Token、WebDAV 密码与 E2EE 同步口令，绝不写入 SQLite 或可移植 Workspace JSON。
  - **Workspace / 订阅 / 组合 / E2EE 同步**：
    - `WorkspaceComposerBridge` 是 Swift actor，按需加载配置库，直接调用工作区合成、原始 KDL 覆盖、订阅刷新、分享和加密同步接口。每个操作都按实际导出的符号判断可用性。共享库缺失或不匹配时，客户端显示错误，保留上次发布的配置。
    - `SubscriptionInfoParser` 提取标题、流量和到期时间。配置库统一解析订阅正文并匹配出站 ID。手动导入单条链接和本地 OpenVPN 文件分别使用 `ShareLinkParser` 和 `OvpnImportParser`。
    - `WebDavSyncClient` 使用 ETag 与条件请求传输加密信封。客户端只在确认应用配置后清理旧凭据文件。
  - **运行时控制、WebSocket 实时流与隧道桥接**：
    - `EmbeddedCoreBridge` 使用独立线程管理嵌入式转发服务的启动、就绪、重载和停止。
    - `ControlSocketClient`：原生 POSIX `AF_UNIX` 客户端，实现 `NEXUS/1` 协议并严格校验 macOS **104 字节** `sun_path` 上限；
    - `HttpControlClient`、`HttpControlClientExtras` & `HttpControlWebSocket`：Swift 6 `actor` 封装 HTTP `/v1/*`（Bearer 鉴权、`GET /v1/rules`、`GET /v1/dns/query`、`POST /v1/cache/fakeip/flush`、`POST /v1/state/clear-cache`、`POST /v1/outbounds/{tag}/probe`、`POST /v1/log-level`、`GET/PUT /v1/mode`、策略组切换/`--auto`、活跃连接）、OpenMetrics `/metrics` 解析与基于原生 `URLSessionWebSocketTask` 的多路复用控制面 WebSocket（`GET /v1/ws`，仅 `Authorization: Bearer` 请求头鉴权，零 URL token）；
    - `NetworkPathWatcher`：基于 `Network.framework` `NWPathMonitor` 监控真实物理网口（过滤自身 `utunX`）、计费/受限状态并推送 `network-change`；
    - `TunnelSettingsBuilder` & `NexusPacketTunnelProvider`：生成 `NEPacketTunnelNetworkSettings`（双栈地址、排除私网与 `224.0.0.251/32` mDNS/AirDrop 保护、`NEDNSSettings` `matchDomains = [""]`、可选 `NEProxySettings` HTTP/HTTPS 代理）并承载 `< 50 MiB` 内存纪律下的扩展生命周期；
    - `DaemonManager` & `LoginItemManager`：封装阶段 A（`SMAppService.daemon` 持久授权 / 按次 AppleScript 提权，策略持久化于 SQLite `host_kv`，零 `UserDefaults`）与开机自启（`SMAppService.mainApp`），并声明 `AppleTunnelBackend.networkExtension` 模式以衔接 Xcode 阶段 B System Extension。
- `NexusSharedUI`（跨 macOS / iOS 共享原生极简 SwiftUI 组件）：
  - `NexusThemeEnvironment` & `NexusThemeComponents`（四档外观主题：跟随系统 / 浅色 / 深色 / 琥珀，WCAG AA 对比度、`NexusBrandMark` 品牌标识、原生分段主题选择器、4 档语义延迟胶囊、Signal Emerald 状态指示与 `ActionErrorBanner`）、`CommandPaletteView`（`⌘K` 全局命令与内联域名诊断面板）、`LatencySpectrumBar`（策略组 4 段语义延迟光谱条与 `TrafficShareMicroBar` 流量占比微条）、`OverviewHeaderControls`、`OverviewMetricsCard`（`DualSeriesAreaSparkline` 双轨平滑曲线波形与基线网格）、`OverviewSessionCard`（`OverviewColumns` 连接操作与实时信息分栏布局、`< 840pt` 自动堆叠与设置页 TUN/入站跳转）& `OverviewNoticesStack`（连接主控区域）、`ProxiesGroupsView`、`WorkspaceView`、`NodeEndpointEditorSheet` & `NodeEndpointFormSections`（全协议代理节点与 5 类客户端 L3 端点手动编辑及 `.ovpn` 文件/文本导入）、`RulesDnsView`、`ConnectionsView` & `ConnectionDetailCard` 与 `LogsPane`（iOS `>= 44pt` 触控热区与逐行日志复制）。
- `NexusMenuBarApp`（macOS 菜单栏常驻应用 + iOS/iPadOS 自适应主壳）：
  - `NexusAppModel`、`NexusAppModelActions`、`NexusAppModelWorkspaceActions`、`NexusAppModelNodeActions` & `NexusAppModelPalette`（`@MainActor @Observable` 统一状态、应用容器静默目录管理、主题偏好 `host_kv` 持久化与多路复用 WS 生命周期）、`MenuBarPopoverView`（极简原生菜单栏面板：状态与开关、模式分段切换、当前节点选择与主窗口/退出入口）、`DashboardView`（`NavigationSplitView` + `⌘K` 命令面板 / `⌘F` 页内查找 / `⌘R` / `⌘1..8`）、`SettingsView`（原生分段主题切换/本地代理/开机自启/TUN/钥匙串访问密钥/存储、基于 `ScrollViewReader` 的 TUN/入站锚点跳转与折叠高级区）与 `NexusApp`。

## 在 macOS 上运行单测、构建与打包

macOS 发行包将独立配置库放在 `Nexus.app/Contents/Frameworks/libnexus_workspace.dylib`，把转发程序放在 `Contents/Helpers/nxp`。工作区操作无需启动命令行进程。更改设置中的核心路径只影响转发程序。已链接 `NexusCoreC.framework` 的构建也可以直接使用其工作区符号。

在仓库根目录执行以下命令。将 `NEXUS_BIN` 指向 macOS arm64 完整内核 `nxd`，`NEXUS_CLIENT_BIN` 指向客户端内核 `nxp`。单元测试可使用注入的 Swift 回调，实际工作区操作需要随应用打包的配置库或已链接的框架。

```bash
(cd apple && swift test --parallel && swift build -c release)
bash scripts/build-macos-workspace.sh target/apple
APP_BIN="$(cd apple && swift build -c release --show-bin-path)/NexusMenuBarApp"
bash scripts/package-macos-release.sh \
  --workspace-lib target/apple/libnexus_workspace.dylib \
  --app-bin "$APP_BIN" --client-bin "${NEXUS_CLIENT_BIN:?请指定 nxp 路径}" \
  "${NEXUS_BIN:?请指定 nxd 路径}" 0.1.0 arm64 target/apple
```

> 正式分发 `NEPacketTunnelProvider` System Extension（阶段 B）需在 Xcode 工程中配置 App Group、`com.apple.developer.networking.networkextension` entitlement 与 Developer ID / App Store 签名。

## iOS 设备工程

在 macOS 上安装 XcodeGen，先在仓库根目录执行 `bash scripts/build-apple-xcframework.sh`。确认 `apple/Frameworks/NexusCore.xcframework` 包含 iOS arm64 切片，再执行以下命令。

```bash
cd apple/iOS
xcodegen generate
xcodebuild -project Nexus.xcodeproj -scheme Nexus -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
```

用 Xcode 打开生成的工程，设置两个目标的开发团队和相同的 `NEXUS_BUNDLE_ID` 前缀。为宿主与扩展启用同一个 `group.$(NEXUS_BUNDLE_ID)` App Group 和 Packet Tunnel 权限。签名后在设备上导入独立的 UTF-8 KDL 文件，授权 VPN，检查双栈连接、切网、休眠恢复与断开后的系统路由。iOS 宿主在目标目录暂存配置，调用内核校验成功后再替换正在使用的文件。无签名 CI 编译宿主与扩展，并检查扩展是否嵌入应用。此检查使用 Swift 桥接层，不包含真机 XCFramework 链接、系统授权或 VPN 通信验证。

macOS 打包可设置 `NEXUS_MACOS_SIGN_IDENTITY` 为钥匙串内的 Developer ID Application 身份，设置 `NEXUS_NOTARY_PROFILE` 为已有的 notarytool 凭据名称。脚本依次签名内嵌组件、应用与 DMG，提交公证并校验票据后再计算校验和。未配置身份时仅限本机临时签名。
