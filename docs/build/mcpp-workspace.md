# mcpp 工作区与构建参考

Nexus 使用 `mcpp`（`>= 2026.12.29.1`）多包工作区统一组织全部 C++26 Modules、跨平台构建视图、原生 `build.mcpp` 构建插件、两阶段 LLVM PGO 流水线、特性裁剪与离线锁定依赖。包边界与可选 API 约定见[模块与可选功能](../architecture/modules.md)，源码目录结构见[源码目录规划](../architecture/source-tree.md)。

## 1. 工具链、统一优化档位与两阶段 LLVM PGO

- 核心使用 Clang 和 C++26 Modules（`import std;`）。默认工具链为 `llvm@23.1.6`，macOS 和 iOS 固定 `llvm@23.1.3`。根工作区及 Linux、Android 入口保留 `-fstack-protector-strong`。Windows 使用 MSVC 标准库，并在核心入口设置 `-fno-modules-reduced-bmi`。Linux 桌面端的 C++ 模块使用 libc++，预编译 Slint SDK 内部的 libstdc++ 依赖通过 C 接口隔离。
- 启用 libc++ 调用约定优化的入口通过 `dialect_cxxflags` 统一设置 `-D_LIBCPP_ABI_ENABLE_UNIQUE_PTR_TRIVIAL_ABI`。Clang 可以用寄存器传递符合条件的 `std::unique_ptr`，按值传参时析构责任可能转移到被调方。这个选项改变 C++ 调用约定，保留原有所有权和堆分配行为。切换选项时需一起重建 `std` 模块、依赖和所有 C++ 调用方。共享 C++ ABI 的库和调用方需要一致的选项。Android JNI 库和转发程序通过 NDK 工具链分别构建。公开 C 接口不受影响。

### 优化档位

[根清单](../../mcpp.toml)为核心子包和 `3rdparty/mcpp-corosio` 统一选择优化档位。各平台的独立入口在 [`mcpp/`](../../mcpp) 下声明可用档位。Clang 发布构建使用 `-Oz` 和 Full LTO（`-flto`）。发布时只对独立内核 `nxd` 和客户端内核 `nxp` 运行两阶段 PGO。`nxc` 管理工具和 `nxui` 桌面应用分别使用普通 Release 构建。直接执行 `mcpp build --profile release` 不会启动训练。

| 档位 | 编译与链接 | 用途 |
| --- | --- | --- |
| `release` | `-Oz`、LTO、去除调试符号 | 唯一发布档位 |
| `o3` | `-O3`、Full LTO、去除调试符号，不使用 PGO | Linux glibc 本地候选档位 |
| `pgo-gen` | `-Oz`、关闭 LTO、保留符号 | 采样用的中间构建 |
| `dev` | `-O0`、开启调试信息 | 根工作区开发。`bmi_cutoff = "ignore-locations"` 可避免仅源码位置变化引起的下游重编 |
| `ci` | `-O0` | 根工作区保留行号。`darwin-arm64` 和 `windows-x64` 入口关闭调试信息 |
| `asan` | `-O1`、ASan、UBSan | 检查内存错误和未定义行为 |
| `fuzz`、`fuzz-ci` | libFuzzer、ASan、UBSan | 前者使用 `-O1` 和完整调试信息，后者使用 `-O0` 和行号 |

`pgo-gen` 显式设置 `ndebug = true` 与 `trim_paths = true`，与 `release` 的默认值一致。两阶段的内核和随包编译的 C/C++ 依赖都使用 `-Oz` 和 `NDEBUG`。开发和测试档保留断言。

PGO 插件按包传入编译参数。通过 `embed = true` 将第三方源码交给使用该插件的包编译，保留依赖的专用宏和编译参数。多个模块使用的依赖只编译一次。`policy` 为 SRS 和 TLS 证书压缩提供 zlib，`platform` 为缓冲环和 Corosio 提供 liburing。纯头文件库跳过索引中的占位源。汇编、标准库模块预编译和工具链提供的预编译库不参与源码插桩。

Linux 的 LTO 链接还启用 LLVM `MergeFunctions`。LLVM 在生成机器码前合并等价函数，保留需要独立地址的入口，链接器随后执行 `--icf=safe`。Linux 包从根清单继承这些选项。对比体积时，保持目标架构、功能集、优化档位、剥离方式和 PGO 状态一致，核对实际链接命令和最终 ELF。

[Unix 构建脚本](../../scripts/build-core-pgo.sh)和 [Windows 构建脚本](../../scripts/build-core-pgo.ps1)将 PGO 分成两步。

1. 训练时自动选择 `pgo-gen` 并设置 `NEXUS_PGO_GENERATE`。回环训练生成 `.profraw`，由 `llvm-profdata` 合并为 `.profdata`。
2. 最终构建自动选择 `release`，通过 `NEXUS_PGO_USE` 读取合并后的剖面并启用 LTO。

### PGO 训练与核验

[发布工作流](../../.github/workflows/release.yml)分别构建 `nxd` 和 `nxp` 的插桩程序。两者来自同一轮工作流的同一架构，经 `NEXUS_PGO_STAGE1_DIR` 传给第二阶段。两种内核并行训练和优化，客户端使用插桩完整版作回环服务端，只合并自己的采样数据。每个平台单独打包。macOS 默认暂停构建，只有手动指定 `apple_runner` 时才执行插桩、优化和打包。

Windows 用 Clang 前端采集分支执行次数（`-fprofile-instr-generate` / `-fprofile-instr-use`），避免协程拆分后 IR 控制流和训练时不一致。Linux、Android、macOS 继续使用 IR 插桩。Windows 构建遇到 Clang 崩溃时保留本次编译已完成的目标文件，改用单个编译进程重试一次。单独在本地构建精简客户端时可用 `NEXUS_PGO_SERVER` 指定同版本完整版的绝对路径，省略时仅执行本地 SOCKS5 和 HTTP 阶段。

[训练脚本](../../scripts/pgo-train-loopback.py)等待监听就绪，覆盖 DNS、规则、SOCKS5、HTTP、三种 Shadowsocks 2022 配置、VLESS、Trojan、Hysteria 2 与 TUIC。混合阶段保留一条 TCP 长连接，并发运行 DNS、规则查询、TCP 短连接、批量传输和 UDP。启用 `control-http` 时在两轮之间发送网络变化通知，检查原 TCP 连接可继续收发。隧道阶段并发运行 TCP 和 48 至 1160 字节的 UDP 负载，再执行 8 MiB 单向下载。TLS 场景使用临时证书并启用验证。

每个后端的完整训练检查 16 个目标进程，配对的精简客户端检查 9 个。Linux x86-64 发布任务通过 `NEXUS_PGO_DUAL_BACKEND=1` 分别运行 epoll 和 io_uring，核验实际后端及两组阶段名后合并。Android 保持 epoll。输出目录不得混入旧采样。每个目标进程退出后检查自己的 `.profraw`，辅助命令与外部服务端的采样单独隔离。[合并工具](../../scripts/pgo_profiles.py)拒绝损坏、空白或没有命中函数的剖面，记录合并摘要和按符号名称匹配的函数数。编译器内联和符号命名会影响计数，各组可能重叠。判断性能变化仍需对比同类发布内核。

[构建产物上传](../../.github/actions/upload-build/action.yml)失败时，当前任务用原文件重试一次。重试仍失败或必需文件缺失，任务会报错。已压缩的安装包使用 ZIP 存储模式，避免重复压缩。等待该轮工作流结束后，`gh run rerun <运行编号> --failed` 可只重跑失败任务及其依赖方。

仅验证 Linux x86-64 的发布优化时，可运行 `gh workflow run release.yml --ref main -f linux_pgo_only=true`。此模式生成 `nxd` 和 `nxp` 两种 PGO 内核、普通 Release 管理工具 `nxc` 以及 Arch 服务包和工具包，跳过其他平台、桌面打包及发布操作。需要双后端基准报告时追加 `-f linux_pgo_benchmarks=true`。完整发布仍生成基准报告。从 `release-assets-linux-arch` 下载 `.pkg.tar.zst` 即可。工作流会安装两个包，将 `/usr/bin/nxd` 与 PGO 内核逐字节比对，并将 `/usr/bin/nxc` 与独立构建的 Release 工具逐字节比对。

Windows 发布任务在上传前解压两个 ZIP，核对独立内核 `nxd.exe` 和客户端内核 `nxp.exe` 的构建特性，并用两者检查 SOCKS5 和 mixed 示例配置。桌面测试通过 Windows UI Automation 确认 `Ctrl+2` 打开出站、`Ctrl+1` 返回首页。窗口最小化和关闭到托盘后，分别再次启动程序，确认原进程恢复窗口并重新测试快捷键，最后用 `Ctrl+Q` 退出。

要复测已成功构建的 Windows 包，把 `RUN_ID` 换成发布工作流的运行编号。该命令读取保留期内的 `release-assets-windows`，只运行 Windows 测试，不重新构建或更新发布草稿。

```sh
gh workflow run release.yml --ref main -f verify_windows_run=RUN_ID
```

## 2. 原生 `build.mcpp` 插件、工具链阶段与 `mcpp pack`

Nexus 通过原生 `build.mcpp` 插件注入 PGO 标志、生成 GUI 源码和打包发行文件。`mcpp/pgo-plugin` 使用 C++23，其余主机插件和核心包使用 C++26。

| 组件 | 路径与模块名 | 职责 |
| --- | --- | --- |
| PGO 构建插件 | `mcpp/pgo-plugin/` 中的 `nexus.mplugin.pgo`（`host-module = true`） | 根工程、核心子包与 `3rdparty/mcpp-corosio` 共用。插件跟踪 `NEXUS_PGO_GENERATE` 和 `NEXUS_PGO_USE`，禁止同时设置，按目标平台注入[插桩或优化参数](#1-工具链统一优化档位与两阶段-llvm-pgo)。 |
| Slint UI 构建插件 | `desktop/slint-plugin/` -> `nexus.mplugin.slint`（`host-module = true`） | 由 `desktop/build.mcpp` 调用；解析自有索引 `slint-cpp-sdk`（`=1.19.1`）或本地 `NEXUS_SLINT_DIR`/`SLINT_DIR`，监听 `ui/**/*.slint` 与 `ui/icons/*.svg`，以 `--embed-resources=embed-files` 将界面编译为 16 个并行单元并自动配置动态库部署、rpath 与 Windows GUI subsystem |
| Linux 发行入口 | [mcpp/linux-glibc/](../../mcpp/linux-glibc/) | 清单针对 x86_64 和 AArch64 选择 `glibc@system`。`build.mcpp` 将 PGO 参数传给链接器。 |
| 原生 `mcpp pack` 与具名 runner | 根 `mcpp.toml`（`[pack]`）与根 `build.mcpp` | 声明 `[pack] include = ["docs/**", "packaging/**"]` 与 `descriptions = ["pkg-config", "cps"]`（库打包自动输出 `.pc` 与 CPS 0.15.0 描述文件）；Linux 目标上通过 `mcpp::provides_pack_format` 注册 `deb`、`rpm`、`arch` 三种原生打包格式（`mcpp::pack_program("nxd")`），将 `${mcpp.stage_dir}/bin/nxd` 交由 `scripts/package-linux-{deb,rpm,arch}.sh` 生成 `.deb`、`.rpm` 与 `.pkg.tar.zst`。同时注册 `smoke`、`ldd`、`check-lines` 具名 runner、`NEXUS_CHECK_LINES=1` 可选行限检查 |

- **库级可赋值编译期宏（`[defines.<MACRO>]`）**：`net-core`、`protocols`、`relay-runtime` 与 `nexus-sqlite3` 将关键缓冲池与 SBO 容量声明为带类型与上下界约束的 `scope = "private"` 编译期宏（直接烘焙入 C++26 模块 BMI，零下游宏污染、零运行时开销、零源码 OS `#if`），并通过 `[target.'cfg(os = "ios")'.defines.<MACRO>]` 为 iOS Network Extension（50 MiB 内存红线）自动收紧默认上限；下游消费者可在依赖边以 `defines = { MACRO = value }` 安全覆写，由 `mcpp why defines` 与 `tests/mcpp_sidecar_isolation.py` 持续校验：
  - `net-core`：`NEXUS_SNIFF_INLINE_BYTES`（默认 `2048u`，iOS `1024u`）、`NEXUS_STREAM_RELAY_LARGE_BYTES`（默认 `131072u`，iOS `32768u`）、`NEXUS_STREAM_RELAY_POOL_CAP`（默认 `4u`，iOS `2u`）
  - `protocols`：`NEXUS_SS2022_POOL_BUF_BYTES`（默认 `131072u`，iOS `32768u`）、`NEXUS_SS2022_POOL_CAP`（默认 `16u`，iOS `4u`）
  - `relay-runtime`：`NEXUS_RELAY_DIRECT_BUF_BYTES`（默认 `131072u`，iOS `32768u`）、`NEXUS_RELAY_DIRECT_POOL_CAP`（默认 `32u`，iOS `4u`）
  - `desktop/sqlite3`：`SQLITE_THREADSAFE`（默认 `1`）、`SQLITE_DEFAULT_WAL_SYNCHRONOUS`（默认 `1`）
- **工作区资源预算、锁上限与并行构型**：根 `mcpp.toml` 及各独立入口清单配置 `[build] lock_wait = "5m"`（CI 同步设置 `MCPP_LOCK_WAIT=5m`）限定锁等待上限；根清单额外声明 `target_budget = "24GiB"` 与 `memory_threshold = "2GiB"`，工作区成员自动启用 `plan-locks: selection` 以支持跨成员并行构建与测试，使用 `[target.'cfg(...)'.build] sources` 执行跨平台源码路由，以 `[target.'cfg(not(os = "linux"))'.test]` 裁剪 Linux 专属单测，并通过 `module :private;` 隔离高频模块实现细节。

## 3. 发布 Profile 与跨平台构建入口

### 聚合特性 Profile

| Profile | 定位与覆盖 |
| --- | --- |
| `profile-embedded` | 精简现代客户端（面向移动端扩展 / 低内存路由器） |
| `profile-sidecar` | macOS 与 Windows 的通用代理配置，也是 Linux 服务配置的基础 |
| `management` | 启用订阅清单、转换与诊断相关依赖。根工作区默认启用它、`dns-fakeip` 和 `io-uring`，开发时可使用组合命令行 `nxd` |
| `runtime-only` | 只注册启动、检查和版本命令，并从源文件列表排除管理命令。协议支持由所选 profile 决定 |
| `split-tools` | 提供独立目标 `nxd`、`nxc`。可单独选择 `nxc`，也可在非 PGO 构建中同时选择两个目标 |
| `profile-desktop-client` | Windows、macOS、Linux 和 Android 客户端共享。包含 `runtime-only`、JSON 控制 API 与 OpenMetrics，省去管理命令、服务端入站、后台守护服务与 Web 静态托管 |
| `profile-client-only` | Linux 精简客户端，在共享配置上启用 kTLS |
| `profile-linux` | Linux 旗舰全功能配置（唯一 Linux 聚合 Profile，编译启用 `io_uring`，运行期自动探测 `io_uring -> epoll` 回退，支持 `NEXUS_IO_BACKEND=auto\|io_uring\|epoll` 覆写） |

各单项协议与子系统特性（`crypto`、`tls`、`ktls`、`vless`、`ss2022`、`trojan`、`anytls`、`http2`、`http2-client`、`hy2-cli`、`tuic`、`masque-*`、`wireguard-*`、`tailscale-*`、`tun-inbound`、`dns-fakeip`、`srs`、`control-http`、`metrics-openmetrics` 等；测试夹具开关 `test-bins` 独立定义于 `tests/fixtures/mcpp.toml`）均可独立按需组合，完整支持范围见[代理内核支持矩阵](../planning/proxy-kernel-support-matrix.md)与[QUIC 依赖边界](third-party-modules.md#quic-依赖边界)。

### Linux glibc 构建与发布

在架构与目标一致的 Linux 主机上，从仓库根目录运行 [glibc 构建脚本](../../scripts/build-linux-glibc.sh)。默认输出目录为 `target/linux-glibc/`，`--client-only`、`--tools-only`、`--split-tools` 三个选项互斥。

| 普通 Release 构建命令 | 输出 | 用途 |
| --- | --- | --- |
| `bash scripts/build-linux-glibc.sh` | `nxd` | 全协议服务 |
| `bash scripts/build-linux-glibc.sh --client-only` | `nxp` | 客户端私有内核 |
| `bash scripts/build-linux-glibc.sh --tools-only` | `nxc` | 单独链接管理程序 |
| `bash scripts/build-linux-glibc.sh --split-tools` | `nxd`、`nxc` | 同一次非 PGO 构建生成服务和工具 |

发布时分别构建两个内核、工具和界面。`build-core-pgo.sh` 默认执行两阶段 PGO，只接受内核目标。`--split-tools` 仅用于上表的非 PGO 联合构建。

```sh
bash scripts/build-core-pgo.sh --target linux-glibc
bash scripts/build-core-pgo.sh --target linux-glibc --client-only
bash scripts/build-linux-glibc.sh --tools-only --features io-uring
(cd desktop && mcpp --locked build --profile release --strict --features gui nxui)
```

服务 `nxd` 负责加载原生 KDL、更新远程规则集和处理重载。订阅清单由 `nxc` 或 GUI 展开。桌面程序 `nxui` 直接调用配置库，默认启动随包的 `nxp`。测试分离构建时，设置 `NEXUS_TOOLS_BIN` 指向配套的 `nxc`。使用开发版组合入口 `nxd` 时可省略该变量。

#### 本地比较 Linux 优化档位

从仓库根目录运行以下命令，生成相同功能集的两个无 PGO 版本。基准版也指定独立目录，避免覆盖已有发布产物。

```sh
bash scripts/build-linux-glibc.sh --profile release --features io-uring --out target/linux-glibc/oz/nxd
bash scripts/build-linux-glibc.sh --profile o3 --features io-uring
```

`o3` 默认写入 `target/linux-glibc/o3/`，可用 `--out` 指定程序路径。比较客户端时，两条命令都加 `--client-only`，并将第一条命令的输出文件名改为 `nxp`。各目录中的程序与配套协议模块需一起使用，并分别统计程序体积和整套文件体积。

[Linux 清单](../../mcpp/linux-glibc/mcpp.toml)的 `o3` 对内核、协议模块及同批编译的 C/C++ 依赖统一启用 `-O3`、`NDEBUG` 和 Full LTO。[模块链接脚本](../../scripts/link-protocol-modules.py)复用这些目标文件，宿主与各模块分别以 `--lto-O3` 和 `--lto-CGO3` 完成链接时优化和机器码生成。工具链预编译库与外部插件沿用各自的编译参数。`o3` 不能与 `--pgo`、`--pgo-generate` 或 `--pgo-use` 组合。

### `mcpp/` 独立跨平台构建入口

- `mcpp/desktop-client` 共用 Windows 和 macOS 的精简客户端特性。构建脚本将此入口的 `nxd` 目标输出为 `nxp` 或 `nxp.exe`，macOS 构建显式选择 `--toolchain llvm@23.1.3`。
- `mcpp/linux-glibc/` 在 Ubuntu 24.04 上构建发行包，动态链接 glibc，使用系统分配器。发行包要求 glibc 2.39 或更高版本。在更新的主机上自行构建时，所需的 glibc 版本可能更高。Linux 运行时通过系统动态加载器加载[可信协议插件](../reference/protocol-plugins.md)。默认的 `full` 启用 `profile-linux-base`、`tailscale-outbound` 和 `runtime-only`。直接调用 mcpp 时，用 `--features full,io-uring nxd` 生成服务，`--features split-tools,io-uring nxc` 单独生成工具，`--features split-tools,io-uring nxd nxc` 联合构建两个普通 Release 入口，或 `--features client-only,io-uring nxp` 生成客户端。普通构建脚本 `build-linux-glibc.sh` 默认只启用 epoll，追加 `--features io-uring` 可同时启用 io_uring。发布脚本 `build-core-pgo.sh` 默认启用二者，可用 `--no-io-uring` 关闭 io_uring。
- [mcpp/android-client](../../mcpp/android-client/mcpp.toml) 构建 `libnexus_workspace.so`。Android 目标使用 NDK `30.0.16248370` 和 API 29，Linux x86_64 主机目标供 JVM 单测加载。Gradle 通过 [build-android-workspace.sh](../../scripts/build-android-workspace.sh) 分别构建两种产物。
- [mcpp/android-arm64](../../mcpp/android-arm64/mcpp.toml) 以 `aarch64-linux-android` 为目标，通过 NDK 构建独立的 PIE 转发程序 `nxp`。它动态链接 Bionic，使用系统分配器和 epoll。Gradle 将该程序打包为 `libnxp.so`，同时生成 `nxp.sha256`。
- [mcpp/apple-client](../../mcpp/apple-client/mcpp.toml) 构建独立的 `libnexus_workspace.dylib`。发布时通过 [build-macos-workspace.sh](../../scripts/build-macos-workspace.sh) 生成，交给 [macOS 打包脚本](../../scripts/package-macos-release.sh) 的 `--workspace-lib` 参数。
- `mcpp/ios-arm64`：iOS `arm64` Network Extension 动态核心库（`nexus-core-ios`，`kind = "shared"`，供打包为 `XCFramework`）
- `mcpp/darwin-arm64`：macOS `aarch64-macos` 核心库与独立命令行 `nxd`
- `mcpp/windows-x64`：Windows `x86_64-windows-msvc` 可执行文件（`nxd.exe`，`kind = "bin"`）
- `mcpp/host-consumer`：独立外部消费者嵌入校验入口（验证 `relay.host` 与 `TunHost`）

## 4. 常用构建、打包与测试命令

CI 和发布任务通过 `.github/actions/setup-mcpp` 安装并校验统一的 OpenKal 归档，由启动器选择本机架构。Linux CI 运行 `mcpp --locked test --profile ci --target x86_64-linux-gnu --strict` 和 `python3 tests/mcpp_module_incremental.py`。Android 的转发程序和 JNI 库均使用 NDK 30.0.16248370，最低 API 级别为 29。

Android CI 和发布任务通过 `.github/actions/setup-android` 使用 Azul Zulu OpenJDK 27。Zulu 是标准 OpenJDK 发行版，Gradle、Kotlin 与 Android SDK 保持相同兼容性。工具链固定在 JDK 27 主版本并优先使用 Actions 缓存，避免每个任务访问发行版查询接口造成额外延迟或受临时服务故障影响。更换 JDK 发行版时需同时验证 `core-bridge`、截图测试和 Release APK 签名步骤。

### 日常 CI 与完整验证

| 任务 | 推送与拉取请求 | 每周计划与手动运行 |
| --- | --- | --- |
| Windows 侧车内核 | `ci`，不优化且不生成调试信息 | `pgo-gen`，按体积优化 |
| Linux 插桩构建 | `fuzz-ci`，不优化，保留行号 | `fuzz`，一级优化，完整调试信息 |
| Linux glibc 内核、桌面 GUI 和安装包 | `release` | `release` |

工作流按档位隔离增量缓存。两种插桩档位共用测试目标、运行时限和检查项，审计阶段验证编译与链接插桩选项一致。静态分析与模糊测试并行，使用同一组 `fuzz-tests` 目标。静态分析通过普通 `ci` 档位生成模块和编译数据库，完整扫描所有匹配的源码。两个任务按检查类型和档位隔离缓存，排除已链接的程序和本轮自测的插件。直接运行 `scripts/run-libfuzzer.sh` 默认走 `fuzz`。发布工作流独立于这些日常档位。

推送和拉取请求由[任务选择脚本](../../scripts/ci_changes.py)按改动选择平台。纯文档改动只运行仓库审计。共享源码和未知路径触发全部常规任务。手动、每周任务和无法确定比较基线的构建覆盖默认启用的平台及[Linux 扩展测试](../planning/validation.md#3-linux-系统集成验证)。

桌面界面、快捷键、单实例和 Windows 托盘相关改动会在 `windows-latest` 上构建 Slint 应用，并对本次构建的程序运行[原生窗口测试](../../tests/windows_desktop.ps1)。手动和每周任务也执行这项测试。只改内核时，Windows 任务沿用桥接层和 TUN 助手构建，跳过 Slint 安装。

推送、拉取请求、定时 CI 和标签发布均跳过 macOS 任务。手动触发时 `apple_runner` 默认为 `disabled`。需要恢复 Apple 验证时可显式选择 `xcode-27` 或 `macos-latest`。启用后所有 Apple 任务必须成功才会合并发布产物。

Slint 桌面端 `nxui` 直接链接 `app-provider`，工作区测试可以单独运行。Linux 桌面联调通过随包的 `nxp` 验证服务启动、控制 API 和 `/metrics`。`metrics-openmetrics` 只依赖 `control-http-json`，需要静态 Web 资源时再启用 `control-http`。

Linux 核心单测已包含 `route_mode_control_unit`，直接覆盖网络恢复和策略组测速，无需单独构建夹具。

离线验证要求本地缓存已包含 `mcpp.lock` 锁定的全部依赖归档：

```sh
# 最小基础图构建与模块图校验
MCPP_VERIFY_MODGRAPH=1 mcpp --offline --locked build --target x86_64-linux-gnu --strict

# Linux 全协议服务和独立工具，测试夹具使用开发配置
mcpp --offline --locked build --target x86_64-linux-gnu --features profile-linux,split-tools nxd nxc
mcpp --offline --locked build --target x86_64-linux-gnu -p nexus-fixtures --features profile-linux,test-bins

# 按 CI 的特性和运行列表验证 Linux 网络回归
bash scripts/test-linux-network.sh

# 原生 Linux 发行包打包（deb / rpm / arch）
mcpp --offline --locked pack --profile release --features profile-linux,runtime-only --pkg-format deb

# 校验全部私有 xpkg 配方（含跨平台 xpm ref = "linux"）与构建诊断
for f in 3rdparty/mcpp-index/pkgs/*/*.lua; do mcpp xpkg parse "$f" --all-os; done
mcpp --offline --locked why flags src/app/tools/main.cpp
mcpp --offline --locked why defines --features profile-linux
mcpp clean --stale --dry-run

# 运行核心单元与子包测试
mcpp --offline --locked test --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p protocol-tests --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p dns-tests --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p http2-tests --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p tls-tests --target x86_64-linux-gnu --strict
mcpp --offline --locked test -p tun-tests --target x86_64-linux-gnu --strict
```

## 5. 依赖锁定与精确补丁

第三方源码描述符、归档 SHA-256 与补丁均集中维护于 `3rdparty/mcpp-index/`、`3rdparty/patches/` 与 `mcpp.lock`，跨平台源码配方通过 `xpm` 继承（`macosx = { ref = "linux" }`、`windows = { ref = "linux" }`）消除重复 URL/SHA-256 声明，并由 `mcpp --locked`、`mcpp xpkg parse --all-os` 与 `tests/mcpp_sidecar_isolation.py` 强制校验：

- **BoringSSL `libcrypto`**、**`nghttp2`**、**`ngtcp2`**、**`nghttp3`**、**`BLAKE3`**、**`argon2`**、**`beman-inplace-vector`**、**`zlib`**、**`brotli`**、**`zstd`**、**`liburing`**、**`glaze-kdl`**、**`ngcpp/proxy`**、**`capy`**、**`corosio`** 以及桌面端 **`slint-cpp-sdk`**（`1.19.1` 预构建 SDK）全部经自有 `3rdparty/mcpp-index` 无前缀配方离线构建。仅 BoringSSL、ngtcp2 与 proxy 各保留一份精确补丁，复验要求见[上游问题与补丁边界](../development/upstream-issues.md)。
- 第三方接口统一经 `3rdparty/modules/` 封装为无前缀命名模块导出，见[第三方模块封装](third-party-modules.md)。

## 6. 精简根清单与工作区成员隔离

根 `mcpp.toml` 声明 `nexus-core`、`nexus-cli`、`nexus-tools-cli`、`nxd` 和 `nxc` 目标及核心基础单测。独立集成测试夹具二进制均组织在独立包 `tests/fixtures/mcpp.toml`（`nexus-fixtures`）中，避免膨胀主构建图。

`mcpp build -p nexus-fixtures` 会构建满足特性条件的所有程序。网络 CI 通过 `network-bins` 选择需要的集成测试，`test-bins` 包含这组测试并启用其他夹具。新增网络回归时在[夹具清单](../../tests/fixtures/mcpp.toml)声明实际依赖，再将执行项加入[网络脚本](../../scripts/test-linux-network.sh)。

| 工作区成员 | 职责与测试范围 |
| --- | --- |
| 根包 `nexus` | CLI、HTTP/UDS 控制面、[运行时 C 接口](../../src/app/tools/core_c_api.cpp)和[工作区 C 接口](../../src/app/client/workspace_c_api.cpp) |
| 基础叶子包（`containers` / `functional` / `utility` / `encoding`） | 固定容量容器、SBO 函数包装、安全擦除与编解码 |
| 核心子包（`capy-corosio` / `platform` / `crypto` / `policy` / `net-core` / `dns` / `dns-group-core` / `tun` / `protocols` / `relay-runtime` / `ss-udp-runtime` / `dns-group-udp` / `app-config` / `app-provider`） | 异步协程封装（`3rdparty/mcpp-corosio`）、平台抽象、密码原语、规则/NXMM 引擎、纯异步网络框架、多视图 DNS 与 FakeIP（`src/net/dns-shared`）、用户态 TUN、协议状态机、转发调度与 L3 端点、独立 UDP 运行时（`src/net/udp-runtime` / `src/net/udp-shared`）、KDL 配置与订阅/Workspace 转换 |
| 常规测试包（`nexus-fixtures` / `protocol-tests` / `dns-tests` / `tls-tests` / `http2-tests` / `tun-tests` / `platform-tests` / `fuzz-tests` / `nexus-net-core-consumer`） | 独立单元测试集合（`tests/fixtures/mcpp.toml`）、协议编解码与全工作区 libFuzzer（`tests/fuzz/`）、DNS、TLS 1.3/1.2、HTTP/2、双栈 TUN、平台原语及 Layer 2 独立消费者回归 |

**测试图隔离纪律**：独立单元测试夹具与全工作区 libFuzzer 目标均隔离在专用测试包中，绝不编入生产构建图；增量模块重建由 `python3 tests/mcpp_module_incremental.py` 持续回归。
