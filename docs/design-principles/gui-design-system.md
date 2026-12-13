# GUI 工程边界与硬性红线

本文定义 Nexus 四端图形客户端（Desktop Slint、Android Compose、Apple SwiftUI、Web Lit）的**产品边界、文案纪律、渲染/内存硬红线与平台隔离契约**；具体的空间骨架、一屏布局、交互人体工学与视觉 Token 蓝图见姊妹文档[《跨平台 GUI 界面与空间设计蓝图》](gui-interface-blueprint.md)。

## 1. 产品边界：裸核 CLI vs GUI 客户端

- **应用私有目录隔离**：GUI 客户端在严格独立于裸核 `nexus` 的平台命名空间内自管理工作区数据库（`nexus-client.db`）、运行产物与受保护凭据（POSIX `0600` / Windows DACL / Android Keystore / Apple Keychain），完整路径矩阵见[跨平台 OS 边界矩阵](../platform/cross-platform-os-boundaries.md#3-standardized-cross-platform-core-binary--path-matrix)。日常视图严禁暴露内部路径；路径查看/覆盖仅收口于「设置 → 存储」，移动沙盒端严禁暴露外部核心二进制路径。
- **单一真源与单一控制面**：所有配置编辑统一写入 `Workspace v2` 经由 Core 编译器校验下发（见[四支柱配置边界](../architecture/config-boundary.md)），禁止旁路文本拼接；运行态控制走本机回环 HTTP + SSE / `/v1/ws`（请求头 Bearer 或 WS 首帧鉴权，严禁 URL query 传令牌或落日志）。
- **KDL 无感与原始配置隔离**：日常视图（概览、出站、入站、路由、DNS、连接、日志）严禁裸露 `KDL`、`Raw Config`、`custom_kdl`、`SQLite`、`WAL`、`BEVE`、`/v1/*` 及内部 ID（`ob_xxx`、`grp_xxx`）；原始配置仅存于「设置 → 高级」，仅激活时显示顶部退出条。
- **术语硬边界**：
  - `TUN` 统一称作 **`TUN`**，严禁称作 `VPN`、`VPN 隧道`、`虚拟网卡`、`系统隧道`（协议本身名 `OpenVPN` 除外）。
  - 统一使用 Nexus `Workspace v2` / 内核标准实体词：**出站（`Outbounds`，取代 Clash 化“节点/代理”主术语）**、**入站（`Inbounds`）**、**端点（`Endpoints`，7 类顶层 L3 隧道）**、**策略组（`Groups`）**、**订阅（`Subscriptions`，严禁称作分组）**、**路由方案（`Routing Schemes`）**、**模式（`规则 | 全局 | 直连`）**、**规则集（`Rule-Sets`）**、**前置出站（`Detour`）**、**原始配置（`Raw Config`）**。
  - 一级导航标签全员保持简洁齐平（中文 2 字或 3 字母缩写如 `DNS`，英文单词），严禁出现 `DNS 与入站`、`规则与 DNS` 等视觉突兀的复合长标签。
  - 严禁堆砌硬编码第三方网站测速矩阵（如 Cloudflare / Google / GitHub / YouTube）或生造黑话。

## 2. 极简文案与交互纪律

- **一字一职、零说教**：每个文字元素只做一件事；禁止教学句子、营销口号、重复已由图标/颜色/位置表达的状态词（如在已有延迟数字的节点上重复写“可用/波动”）、或在同屏相邻区域重复展示同一组数值。
- **严禁首页/设置噪音（用户硬禁令）**：
  1. **严禁出现多余的 `Proxy` 占位标签**：默认策略组不作为冗余标签/胶囊/副标题重复展示在首页或节点卡片上（仅在用户存在多个自定义策略组时才显示切换项，且绝不在单节点行下重复组名）。
  2. **严禁在首页展示订阅名与流量配额**（如 `Tokyo-Core 80/200 GB`）：订阅信息与配额条严格收口在「出站 → 订阅」子页。
  3. **严禁在首页放置「局域网」开关**（以及低频入站明细卡、内存读数）：`局域网`、端口监听与高级网络项属于设置/入站页，不得污染首页。
  4. **严禁绘制主题微型预览图（Theme Swatch Previews）**：主题切换统一使用干净的原生分段控件或下拉选择（`跟随系统 | 浅色 | 深色 | 琥珀`），禁止画迷你窗口/色卡插画。
  5. **严禁在首页放置被动/纯展示型「系统代理」「TUN」「入站」状态胶囊**：首页不得堆砌无意义的只读状态徽标；同时必须提供清晰的 **`TUN 模式` 与 `Mixed / HTTP / SOCKS5` 详细调整入口按钮与完整参数面板**（协议独立开关、监听地址复制与默认端口重置、MTU 平台安全预设、路由接管/排除网段、独立 UDP 映射与回包过滤、局域网开关，并严格遵守各平台 MTU 上限与凭据隔离红线）。
- **视觉克制与品牌一致性**：四端统一采用重绘后的 **Sage-Neutral Monolith N-Bridge** 品牌图标与托盘/启动器徽标，单屏聚焦核心操作，减少不必要的嵌套圆角框、无意义分隔符与装饰性徽标；优先采用各平台原生组件与排版体系，完整支持浅/深色、WCAG 2.1 AA 对比度（正文 `>= 4.5:1`，边界 `>= 3.0:1`，危险/停用主按钮统一采用 AA 实色红如 Web `--error-solid: #dc2626` 与 Android M3 `scheme.error`/`onError`）、`200%` 字号缩放、触控热区（Android `>= 48dp` / iOS `>= 44pt`）与系统 `Reduced Motion`。
- **稳态交互**：增量刷新不复位列表滚动位置与焦点；节点/模式切换乐观反馈并在失败时精确回滚；高频数值使用 `tabular-nums` 防抖动。

## 3. 渲染性能与内存红线

- **严禁 `animate drop-shadow-blur`**：禁止逐帧动画化模糊半径（防止 Skia 离屏模糊纹理缓存暴涨），卡片/列表行/按钮不使用高开销重阴影与常驻 60fps `animation-tick()`；窗口隐藏至托盘或后台时暂停高频采样。
- **平台硬约束**：
  - **Desktop（Slint v1.19.1 + C++26）**：保持硬件加速与统一 Release 优化（`-Oz` + LTO，即 `opt = "z"`）；`desktop/src/` 严禁 OS `#if`、`struct/class Impl` 与自有虚函数分发（采用 48 字节 SBO `AsyncWorker` 与非虚 `NativeTraySession` 平台钩子）。
  - **Apple（Swift 6 + SwiftUI）**：最低目标 macOS 14 / iOS 17；严禁 `UserDefaults` / `@AppStorage`（偏好落盘本地 `host_kv`）与滥用 `.compositingGroup()`。
  - **Android（Compose M3 Adaptive）**：全链路 Edge-to-Edge 与 IME Insets，避免在 1Hz 渲染/组合热路径中产生堆分配。
  - **Web（Lit 3 + `@elelcode/lit-router`）**：内置产物总大小严格 **`<= 80 KiB gzip`**（当前约 `76.4 KiB`），严格 CSP（`script-src 'self'; object-src 'none'; frame-ancestors 'none'`）。
- **真实私有内存采集与空闲回收**：Linux 读 `smaps_rollup`（`Private_Dirty + SwapPss`）、Windows 读 `PrivateUsage`、Apple 读 `ri_phys_footprint`；退至托盘/后台时执行 SQLite `PRAGMA shrink_memory; PRAGMA wal_checkpoint(PASSIVE);` 并归还空闲堆页。

## 4. 四端统一运行能力基线

- 四端日志筛选器统一覆盖 Core 全部 **10 个日志域**（`core`、`net`、`tls`、`quic`、`dns`、`route`、`tun`、`proxy`、`control`、`state`）。
- 四端共享中英双语切换与命令检索/域名诊断能力，单文件严格 `<= 500` 行。
