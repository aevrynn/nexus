# Nexus Desktop

Linux 和 Windows 客户端使用 Slint 1.19.1。macOS 也可以编译这套界面和 `nexus-tun-helper`，正式发行的 `Nexus.app` 使用 [SwiftUI](../apple/)。

## 模块与构建

- [desktop.bridge](src/bridge.cppm) 汇总核心进程管理、控制接口、工作区和系统集成。桥接库和测试可以独立编译，无需 Slint SDK。平台实现由 [mcpp.toml](mcpp.toml) 按目标系统选择。
- [desktop.window](src/gui/window.cppm) 组织窗口逻辑。`:models`、`:workspace` 和 `:controls` 是模块内部的分区。只有 [desktop.slint](src/gui/slint.cppm) 直接包含 Slint 生成的 `app_window.h`，其余窗口代码通过模块使用界面类型。
- [Slint 构建插件](slint-plugin/) 生成 16 个并行编译单元并部署 `libslint_cpp`。桌面发布版使用 `-Oz` 和 Full LTO，GUI 不启用 PGO。Linux x86_64、Linux arm64 和 macOS arm64 可自动下载并校验 SDK，Windows 和离线环境可用 `NEXUS_SLINT_DIR` 或 `SLINT_DIR` 指定本地 SDK。
- 构建使用 `mcpp` 和 C++26。Linux 与 Windows 使用 `llvm@23.1.6`，Apple Silicon 使用与内核一致的 `llvm@23.1.3`。全量 CI 编译三个桌面平台的界面与 Windows、macOS 的 TUN 助手。改动 macOS 平台文件、共享 POSIX 实现或桌面构建清单时，常规 CI 也会编译 macOS 桌面端并验证子进程和本地套接字生命周期。

## 运行与数据

客户端通过回环地址上的 HTTP `/v1` 和 WebSocket `/v1/ws` 与核心通信，使用 Bearer Token 验证请求。桌面端在工作线程上读取、解析剪贴板内容，提交导入时再核对当前工作区的出站 ID。Linux 读取剪贴板需要 Wayland 下的 `wl-paste` 或 X11 下的 `xclip`、`xsel`，复制到 Wayland 剪贴板需要 `wl-copy`。

工作区、订阅、路由、规则集、出站遥测、小时流量账本和本机选项保存在私有 SQLite 数据库中。WebDAV 密码与同步口令保存在权限受限的独立凭据文件中，不写入数据库或便携备份。

[配置合成](src/gui/workspace_recompose.cpp)、订阅导入、[分享与同步](src/gui/workspace_sync_flow.cpp)直接调用 [app-provider](../src/app/provider/) 的 C++ 接口，无需另装 CLI。随包模式下，桌面端在启动或切换配置前调用 `nxd check` 检查完整配置和外部资源。在线重载等待 `nxd` 的控制接口报告应用结果，再更新界面状态。[配置校验](src/core_supervisor.cpp) · [重载结果](src/gui/control_operation.cpp)

切换页面时，桌面端检查 SQLite 的 `data_version`。其他连接提交修改后才重新读取工作区，本进程内的编辑直接更新当前数据。读取失败时保留上次成功的内容，暂停写入工作区。修复数据库后重新打开出站页即可重试。新保存的本地出站会省略全部为默认值的协议扩展。导出和同步使用共享工作区格式。

出站组保留一份成员数据，筛选和排序只调整索引。列表按可见范围创建卡片，默认按配置顺序显示，同组置顶项优先。按延迟排序时，有有效测量值的成员排在未测或超时项前，同延迟时按显示名称排序。

宽窗口左侧切换出站和路由模式，右侧显示实时流量、活跃连接和本地入站。收窄内容区时切换为单列。详见[客户端使用流程](../docs/design-principles/client-experience.md)。

界面“关于”页保留 Slint 的 `AboutSlint` 署名。

- **提权 TUN 助手与运行时凭据沙箱（`nexus-tun-helper`）**：macOS（LaunchDaemon `io.nexus.tun-helper`）与 Windows（`NexusTunHelper` 系统服务）在启动提权 TUN 前会先校验已钉住的二进制 SHA-256（含 Windows `wintun.dll`、可执行文件 DACL 禁 `Everyone`/`Users` 写权限与 `SYSTEM`/`Administrators` 目录属主校验）以及调用者属主，随后对 `config.kdl` 执行严格沙箱校验（拒绝原始字符串、多行字符串、`\` 续行、类型注解、非 ASCII 裸 token、未知转义、`\r`/`\v`/`\f` 注释与换行逃逸、特权服务/提供源块以及 `rulesets`/`protect-path`/`netns` 等越界路径）并将 `workdir/secrets` 内的凭据文件安全复制到仅限 `root`/`SYSTEM` 访问的隔离运行时暂存目录（macOS `/Library/Application Support/Nexus/runtime` `0700/0600`；Windows `%ProgramData%\Nexus\helper\runtime` `D:P(A;OICI;GA;;;SY)`），停机、失败或卸载时立即清零擦除。
- **架构规范**：详见 [配置边界与统一 SQLite 存储](../docs/architecture/config-boundary.md) 与 [多平台集成与运维原则](../docs/design-principles/platform-and-operations.md)。

## 连接已有服务

默认由 `nxui` 启动随包的 `nxd`。关闭到托盘时连接继续，退出应用时回收桌面端启动的进程。

桌面包与独立服务复用各平台的内核和[公共 C ABI 协议模块](../packaging/README.md#随包协议模块)。Linux 软件包将 `nxui` 安装到 `/usr/bin/`，将 `nxd` 和 18 个 `nxd-*.so` 安装到 `/usr/lib/nexus-desktop/`。Windows 需将 `nxui.exe`、`nxd.exe` 和 12 个 `nxd-*.dll` 保留在同一目录。自定义内核路径时，请保留所需的模块。

若已使用系统服务（Linux 上为 `nxd.service`），在设置的存储路径中填写“服务”，例如 `/etc/nexus/config.kdl`，应用后重启客户端。也可以在桌面端的 `paths.json` 中设置 `service_config_path`。清空该项并重启即可恢复随包模式。

- 指定独立服务的单个 KDL 文件。桌面端只解析顶层 `control`，使用回环地址上的 HTTP 接口，并读取其中引用的 `bearer-token-file`。桌面账号需要对相应文件有读取权限。连接前通过 `GET /v1/status` 核对运行状态。
- 连接后可查看流量、日志和连接，切换服务的出站与模式。显式重载由服务读取自己的配置。TUN、启动、停止与重启由系统服务管理器负责。断开管理或退出客户端时服务继续转发。
- 服务配置与本地工作区分别保存。离线诊断使用本地工作区快照，返回规则索引、出站、动作及 DNS 决策。编辑工作区不会覆盖服务配置。连接失败时保留本地数据，可在首页重试，无需启动第二个内核。

## 大型工作区实测

同一台 i9-13900H 上交替启动 Linux x86_64 CI 产物。每次用新目录和同一份保留完整协议字段的 SQLite 工作区，不启动内核。使用 Sway 1.12、1280 × 760、缩放 1、Slint 1.19.1 `winit-software`。首页耗时包含托盘注册和首次绘制。出站页从点击计时到选中标记可见，包含输入、合成和画面检测。

### 1 万条出站的启动时间

每组 16 对，交替启动顺序。应用与合成器分别使用 CPU 4、8 和 6、10，每两对交换位置。耗时为各自中位数，变化率先逐对计算再取中位数。主线程 CPU 从 `/proc/<pid>/schedstat` 读取，排队等待不计入 CPU 时间。

| 对照版本 | 桌面改动 | 启动到首页（ms） | 变化 | 更快 | 首页主线程（ms） | 变化 | 出站页（ms） |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [`3ed06f93`](https://github.com/aevrynn/nexus/actions/runs/51892972637) → [`228f8335`](https://github.com/aevrynn/nexus/actions/runs/51905745060) | 仅传参优化 | 359.50 → 372.60 | +3.28% | 1/16 | 247.21 → 258.40 | +4.42% | 44.05 → 44.30 |
| [`228f8335`](https://github.com/aevrynn/nexus/actions/runs/51905745060) → [`4472ecc0`](https://github.com/aevrynn/nexus/actions/runs/51910537269) | 协议字段读取 | 379.20 → 310.20 | -18.37% | 16/16 | 262.72 → 194.32 | -26.84% | 44.55 → 44.70 |
| [`3ed06f93`](https://github.com/aevrynn/nexus/actions/runs/51892972637) → [`4472ecc0`](https://github.com/aevrynn/nexus/actions/runs/51910537269) | 合并两项 | 360.20 → 309.50 | -15.36% | 15/16 | 248.26 → 194.26 | -22.47% | 44.00 → 44.45 |

在本组测试中，单独开启 [`unique_ptr` 调用约定优化](../docs/operations/benchmarks.md#unique_ptr-传参复测)后，桌面启动变慢。随后按写入顺序读取协议扩展字段，减少重复查找。遇到乱序或缺失字段时仍按键读取，重复键仍保留第一次出现的位置和最后一个值。

### 常规调度下的交互

以下各组与 [`4472ecc0`](https://github.com/aevrynn/nexus/actions/runs/51910537269) 对照，各测 6 对。`6f3fa9e0` 在列表按需渲染之前，`87612d97` 已只渲染可见卡片，`3ed06f93` 已优化工作区加载。累计 CPU 为启动到选中标记出现时的进程 CPU 时间，RSS 在同一时点采样。

| 对照版本 | 出站数 | 启动到首页（ms） | 打开出站页（ms） | 累计 CPU（秒） | RSS（MiB） |
| --- | ---: | ---: | ---: | ---: | ---: |
| [`6f3fa9e0`](https://github.com/aevrynn/nexus/actions/runs/51794908642) | 1,000 | 208.45 → 186.05 | 155.60 → 43.80 | 0.210 → 0.060 | 95.48 → 63.40 |
| [`6f3fa9e0`](https://github.com/aevrynn/nexus/actions/runs/51794908642) | 10,000 | 1343.85 → 337.10 | 2627.40 → 51.45 | 3.805 → 0.225 | 443.86 → 90.06 |
| [`87612d97`](https://github.com/aevrynn/nexus/actions/runs/51889983126) | 1,000 | 213.55 → 195.80 | 75.55 → 43.10 | 0.115 → 0.070 | 62.47 → 63.88 |
| [`87612d97`](https://github.com/aevrynn/nexus/actions/runs/51889983126) | 10,000 | 522.60 → 343.35 | 389.85 → 44.40 | 0.755 → 0.220 | 115.97 → 90.00 |
| [`3ed06f93`](https://github.com/aevrynn/nexus/actions/runs/51892972637) | 1,000 | 192.85 → 178.80 | 43.95 → 43.80 | 0.065 → 0.060 | 62.43 → 63.33 |
| [`3ed06f93`](https://github.com/aevrynn/nexus/actions/runs/51892972637) | 10,000 | 383.20 → 328.65 | 44.70 → 44.65 | 0.270 → 0.225 | 88.76 → 90.13 |

1 万条出站时，相对 `3ed06f93` 的 RSS 逐对变化中位数在常规调度下为 +1.45%，分别绑核时为 -0.01%。两组均在选中标记出现时采样。

与 `6f3fa9e0` 相比，桌面可执行文件由 16,539,032 增至 17,115,032 字节（+3.48%），Slint 库未变。以上测量未覆盖显卡加速和真实网络连接。

## 构建与自测（`mcpp`）

```bash
# 1. 无 Slint SDK 即可离线编测 C++26 桥接库与 mcpp.toml 中登记的全部测试（可选接入实际的 nxd 和随包模块）
NEXUS_CORE_BIN=/path/to/nxd ./scripts/build-desktop.sh
# 或直接调用 mcpp：
(cd desktop && NEXUS_DISABLE_NATIVE_TRAY=1 mcpp --locked test --strict)

# 2. 自动 SHA-256 拉取官方 Slint 1.19.1 SDK 并构建完整桌面端（Linux x86_64/arm64, macOS arm64）
NEXUS_DESKTOP_BUILD_UI=ON ./scripts/build-desktop.sh
# 或直接调用 mcpp：
(cd desktop && mcpp --locked build --profile release --strict --features gui nxui)

# 3. 使用本地/Windows 预装 Slint 1.19.1 SDK（零网络下载）
(cd desktop && NEXUS_SLINT_DIR=/path/to/slint-cpp-1.19.1 \
  mcpp --offline --locked build --profile release --strict --features gui-local nxui)
# Windows / macOS 还可一并构建特权 TUN 助手（在 desktop 目录执行）：
# cd desktop
# set NEXUS_SLINT_DIR=C:\slint-cpp-1.19.1   (Windows)
# mcpp --locked build --profile release --strict --features gui,tun-helper nxui nexus-tun-helper

# 运行时推荐启用 Skia 后端以获得最佳 CJK 中文字体与抗锯齿体验
SLINT_BACKEND=winit-skia target/desktop-build/nxui
```
