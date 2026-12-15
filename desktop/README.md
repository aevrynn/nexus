# Nexus Desktop 外壳（Slint v1.19.1 · C++26 Modules + `mcpp` + SQLite 3 WAL）

本目录是 Nexus 面向 **Linux / Windows（并支持 macOS 构建及 `nexus-tun-helper`；macOS 正式发行 GUI 见 `apple/` 下的 SwiftUI `Nexus.app`）**的原生轻量 GUI 外壳工程，统一采用 **`mcpp` + 仓内 Slint `build.mcpp` 插件（`desktop/slint-plugin/`）+ `llvm@23.1.6` + C++26 `import std;` 标准模块**构建（Linux 对齐桌面发行生态采用 `libstdc++`，macOS/Windows 采用对应平台标准库），并内置公共领域 **SQLite 3 (WAL)** 统一客户端存储，通过本机 HTTP `/v1` + 多路复用 RFC 6455 WebSocket `/v1/ws` 控制面（`127.0.0.1` + 0600 Bearer Token 请求头）与 `nexus` 核心进程通信。

## 设计原则

- **全栈统一 `mcpp` + C++26 Modules (`llvm@23.1.6`)**：
  - 桥接库 `nexus-desktop-bridge` 采用纯 C++26 标准模块与按 OS 路由的平台实现单元（见 `desktop/mcpp.toml`），全量保持**零 OS `#if`、零 Pimpl、零虚函数分发**（48 字节 SBO `AsyncTask` + `AsyncWorker` + 非虚 `NativeTraySession` 平台钩子），链接独立子包 `nexus-sqlite3`（`desktop/sqlite3/`，直接编译 vendored SQLite `3.55.0` `3rdparty/vendor/sqlite3/sqlite3.c`）；
  - 仓内可复用 Slint 构建插件 `desktop/slint-plugin/`（`host-module` `nexus.mplugin.slint`）在 `desktop/build.mcpp` 中声明 `mcpp::action`（`role = source` + `--depfile` + `16` 个并行 `.cpp` 编译单元 + `mcpp::deploy` 自动部署 `libslint_cpp` + `$ORIGIN` / `@executable_path` RPATH + Windows `windows` 子系统）；
  - 官方预编译 `libslint_cpp` 仅导出纯 `extern "C"` Rust FFI 符号（零 C++ mangled 符号），因此 `llvm@23.1.6` 在各平台均可直接链接零 ABI 冲突；
  - Linux (`x86_64`/`aarch64`) 与 macOS (`arm64`) 通过 `3rdparty/mcpp-index/pkgs/s/slint-cpp-sdk.lua` 原生 SHA-256 校验自动拉取并缓存官方 Slint 1.19.1 C++ SDK；Windows 或离线环境支持通过 `NEXUS_SLINT_DIR` / `SLINT_DIR` 或 `~/.local/opt/slint-cpp-1.19.1` 覆盖。
- **统一 SQLite 3 (WAL) 存储与零凭据落库**：工作区节点（`outbounds` + `outbound_payloads` 垂直分表）、订阅、路由方案、规则集、节点遥测、小时流量账本与本机选项统一持久化在私有 SQLite 数据库中（Schema v2），经由 `nexus workspace compose` 单一真源编译下发；WebDAV 密码与 E2EE 同步口令仅隔离存于 `0600` 凭据文件，绝不写入数据库或便携备份；
- **零 C#/.NET、零 Electron 常驻与低内存回收**：窗口收进托盘、静默启动与启动 2.5s 稳定时执行 `PRAGMA shrink_memory` / `wal_checkpoint(PASSIVE)` 与平台堆内存回收；
- **并行编译与静谧灰绿界面**：Slint 界面使用 `compilation_units = 16` 分片并行编译并保持统一 Release 优化（`-Oz` + LTO + 自动剥离），采用边框优先分层、同心圆角、一屏 `1+2` 静谧灰绿控制台、独立 Host 托管页（拆分 `DNS` / `本地入站` / `TUN 模式` / `同步与检测`）、统一重绘品牌图标与托盘徽章（`desktop/ui/icons/nexus-prism.svg` / `packaging/desktop/nexus-desktop.svg`），以及 WCAG AA 对比度与键盘焦点环（详见 [跨平台 GUI 界面与空间设计蓝图](../docs/design-principles/gui-interface-blueprint.md)）；
- **许可合规**：界面“关于”页内置 `AboutSlint` 署名，桌面分发兼容 GPLv3 及 Slint 免费 **Royalty-Free Desktop License**；
- **提权 TUN 助手与运行时凭据沙箱（`nexus-tun-helper`）**：macOS（LaunchDaemon `io.nexus.tun-helper`）与 Windows（`NexusTunHelper` 系统服务）在启动提权 TUN 前会先校验已钉住的二进制 SHA-256（含 Windows `wintun.dll`、可执行文件 DACL 禁 `Everyone`/`Users` 写权限与 `SYSTEM`/`Administrators` 目录属主校验）以及调用者属主，随后对 `config.kdl` 执行严格沙箱校验（拒绝原始字符串、多行字符串、`\` 续行、类型注解、非 ASCII 裸 token、未知转义、`\r`/`\v`/`\f` 注释与换行逃逸、特权服务/提供源块以及 `rulesets`/`protect-path`/`netns` 等越界路径）并将 `workdir/secrets` 内的凭据文件安全复制到仅限 `root`/`SYSTEM` 访问的隔离运行时暂存目录（macOS `/Library/Application Support/Nexus/runtime` `0700/0600`；Windows `%ProgramData%\Nexus\helper\runtime` `D:P(A;OICI;GA;;;SY)`），停机、失败或卸载时立即清零擦除。
- **架构规范**：详见 [配置边界与统一 SQLite 存储](../docs/architecture/config-boundary.md) 与 [多平台集成与运维原则](../docs/design-principles/platform-and-operations.md)。

## 构建与自测（`mcpp`）

```bash
# 1. 无 Slint SDK 即可离线编测 C++26 桥接库与全部 13 组单测（可选接入实机 nexus 核心）
NEXUS_CORE_BIN=/path/to/nexus ./scripts/build-desktop.sh
# 或直接调用 mcpp：
(cd desktop && NEXUS_DISABLE_NATIVE_TRAY=1 mcpp --locked test --strict)

# 2. 自动 SHA-256 拉取官方 Slint 1.19.1 SDK 并构建完整桌面端（Linux x86_64/arm64, macOS arm64）
NEXUS_DESKTOP_BUILD_UI=ON ./scripts/build-desktop.sh
# 或直接调用 mcpp：
(cd desktop && mcpp --locked build --profile release --strict --features gui nexus-desktop)

# 3. 使用本地/Windows 预装 Slint 1.19.1 SDK（零网络下载）
(cd desktop && NEXUS_SLINT_DIR=/path/to/slint-cpp-1.19.1 \
  mcpp --offline --locked build --profile release --strict --features gui-local nexus-desktop)
# Windows / macOS 还可一并构建特权 TUN 助手（在 desktop 目录执行）：
# cd desktop
# set NEXUS_SLINT_DIR=C:\slint-cpp-1.19.1   (Windows)
# mcpp --locked build --profile release --strict --features gui,tun-helper nexus-desktop nexus-tun-helper

# 运行时推荐启用 Skia 后端以获得最佳 CJK 中文字体与抗锯齿体验
SLINT_BACKEND=winit-skia target/desktop-build/nexus-desktop
```
