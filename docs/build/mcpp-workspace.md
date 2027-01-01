# mcpp 工作区与构建参考

Nexus 使用 `mcpp`（`>= 2026.12.31.1`）多包工作区统一组织全部 C++26 Modules、跨平台构建视图、原生 `build.mcpp` 构建插件、两阶段 LLVM PGO 流水线、特性裁剪与离线锁定依赖。包边界与可选 API 约定见[模块与可选功能](../architecture/modules.md)，源码目录结构见[源码目录规划](../architecture/source-tree.md)。

## 1. 工具链、统一优化档位与两阶段 LLVM PGO

- 核心使用 Clang 和 C++26 Modules（`import std;`）。默认工具链为 `llvm@23.1.6`，macOS 和 iOS 固定 `llvm@23.1.3`。根工作区及 Linux、Android 入口保留 `-fstack-protector-strong`。Windows 使用 MSVC 标准库，并在核心入口设置 `-fno-modules-reduced-bmi`。Linux 桌面端的 C++ 模块使用 libc++，预编译 Slint SDK 内部的 libstdc++ 依赖通过 C 接口隔离。
- 启用 libc++ 调用约定优化的入口通过 `dialect_cxxflags` 统一设置 `-D_LIBCPP_ABI_ENABLE_UNIQUE_PTR_TRIVIAL_ABI`。Clang 可以用寄存器传递符合条件的 `std::unique_ptr`，按值传参时析构责任可能转移到被调方。这个选项改变 C++ 调用约定，保留原有所有权和堆分配行为。切换选项时需一起重建 `std` 模块、依赖和所有 C++ 调用方。共享 C++ ABI 的库和调用方需要一致的选项。Android JNI 库和转发程序通过 NDK 工具链分别构建。公开 C 接口不受影响。
- mcpp 构建协议 24 的 `source_cxxflag` 只给指定源码添加参数。插件加载的目标平台由 `module_loader.cppm` 识别，配置层在 `listen_types.cppm` 中判断是否允许外部路径。静态插件的 `NEXUS_STATIC_PLUGIN` 只传入插件本身。工作区和目标配置统一设置 ABI 与标准库选项。CI 安装版本和归档摘要见 [setup-mcpp](../../.github/actions/setup-mcpp/action.yml)。

### 优化档位

[根清单](../../mcpp.toml)为核心子包和 `3rdparty/mcpp-corosio` 统一选择优化档位。各平台的独立入口在 [`mcpp/`](../../mcpp) 下声明可用档位。Linux glibc 的内核、管理工具、官方协议模块及随包编译的 C/C++ 依赖使用 `-O3`、Full LTO 和 `NDEBUG`。Linux 桌面界面和其他平台保留各自的优化档位。Windows、macOS 和 Android 的转发程序在发布时使用两阶段 PGO。Windows 和 Android 在训练阶段使用独立编译的发布版协议动态库。第二阶段重建宿主，沿用同一批动态库。直接执行 `mcpp build --profile release` 不会启动训练。

| 档位 | 编译与链接 | 用途 |
| --- | --- | --- |
| `release` | `-O3`、Full LTO、去除调试符号 | Linux glibc 发行入口，CI 和发布均单阶段构建 |
| `release` | `-Oz`、Full LTO、去除调试符号 | 根工作区和其他平台的独立入口 |
| `pgo-gen` | `-Oz`、关闭 LTO、保留符号 | 采样用的中间构建 |
| `dev` | `-O0`、开启调试信息 | 根工作区开发。`bmi_cutoff = "ignore-locations"` 可避免仅源码位置变化引起的下游重编 |
| `ci` | `-O0` | 根工作区保留行号。`darwin-arm64` 和 `windows-x64` 入口关闭调试信息 |
| `asan` | `-O1`、ASan、UBSan | 检查内存错误和未定义行为 |
| `fuzz`、`fuzz-ci` | libFuzzer、ASan、UBSan | 前者使用 `-O1` 和完整调试信息，后者使用 `-O0` 和行号 |

`pgo-gen` 显式设置 `ndebug = true` 与 `trim_paths = true`，与 `release` 的默认值一致。两阶段的内核和随包编译的 C/C++ 依赖都使用 `-Oz` 和 `NDEBUG`。开发和测试档保留断言。

PGO 插件按包传入编译参数。通过 `embed = true` 将第三方源码交给使用该插件的包编译，保留依赖的专用宏和编译参数。多个模块使用的依赖只编译一次。`policy` 为 SRS 和 TLS 证书压缩提供 zlib，`platform` 为缓冲环和 Corosio 提供 liburing。纯头文件库跳过索引中的占位源。汇编、标准库模块预编译和工具链提供的预编译库不参与源码插桩。

Linux 的 LTO 链接还启用 LLVM `MergeFunctions`。LLVM 在生成机器码前合并等价函数，保留需要独立地址的入口，链接器随后执行 `--icf=safe`。Linux 包从根清单继承这些选项。对比体积时，保持目标架构、功能集、优化档位、剥离方式和 PGO 状态一致，核对实际链接命令和最终 ELF。

[macOS 构建脚本](../../scripts/build-core-pgo.sh)和 [Windows 构建脚本](../../scripts/build-core-pgo.ps1)将 PGO 分成两步。

1. 训练时自动选择 `pgo-gen` 并设置 `NEXUS_PGO_GENERATE`。回环训练生成 `.profraw`，由 `llvm-profdata` 合并为 `.profdata`。
2. 最终构建自动选择 `release`，通过 `NEXUS_PGO_USE` 读取合并后的剖面并启用 LTO。

### PGO 训练与核验

[发布工作流](../../.github/workflows/release.yml)在 Windows 和启用的 macOS 任务中各构建一份插桩程序，训练后由独立包和 GUI 复用同一份 `nxd`。macOS 默认暂停构建。

Windows 用 Clang 前端采集分支执行次数（`-fprofile-instr-generate` / `-fprofile-instr-use`），避免协程拆分后 IR 控制流和训练时不一致。Android 和 macOS 使用 IR 插桩。Windows 构建遇到 Clang 崩溃时保留本次编译已完成的目标文件，改用单个编译进程重试一次。

[训练脚本](../../scripts/pgo-train-loopback.py)等待监听就绪，覆盖 DNS、规则、SOCKS5、HTTP、三种 Shadowsocks 2022 配置、VLESS、Trojan、Hysteria 2 与 TUIC。混合阶段保留一条 TCP 长连接，并发运行 DNS、规则查询、TCP 短连接、批量传输和 UDP。启用 `control-http` 时在两轮之间发送网络变化通知，检查原 TCP 连接可继续收发。隧道阶段并发运行 TCP 和 48 至 1160 字节的 UDP 负载，再执行 8 MiB 单向下载。TLS 场景使用临时证书并启用验证。

同一程序兼作两端时，每个后端检查 16 个目标进程。[Android 训练](../../scripts/build-android-pgo.sh)在 Bionic 下使用 epoll，检查 9 个目标进程。协议对端使用本轮 Linux Release 的 `nxd` 和配套模块。输出目录不得混入旧采样。每个目标进程退出后检查自己的 `.profraw`，辅助命令与外部服务端的采样单独隔离。[合并工具](../../scripts/pgo_profiles.py)拒绝损坏、空白或没有命中函数的剖面，记录合并摘要和按符号名称匹配的函数数。编译器内联和符号命名会影响计数，各组可能重叠。判断性能变化仍需对比同类发布内核。

[构建产物上传](../../.github/actions/upload-build/action.yml)失败时，当前任务用原文件重试一次。重试仍失败或必需文件缺失，任务会报错。已压缩的安装包使用 ZIP 存储模式，避免重复压缩。等待该轮工作流结束后，`gh run rerun <运行编号> --failed` 可只重跑失败任务及其依赖方。

仅验证 Linux x86-64 发布构建时，可运行 `gh workflow run release.yml --ref main -f linux_only=true`。此模式生成 `nxd`、配套协议模块、管理工具 `nxc` 以及 Arch 服务包和工具包，跳过其他平台、桌面打包及发布操作。需要双后端基准报告时追加 `-f linux_benchmarks=true`。完整发布仍生成基准报告。从 `release-assets-linux-arch` 下载 `.pkg.tar.zst`。工作流会安装这两个包，将服务、工具和模块与本次构建输出逐字节比对。

Windows 发布任务在上传前解压两个 ZIP，[核对两份 `nxd.exe` 和 12 个协议 DLL](../../tests/windows_protocol_modules.py) 的内容、加载状态、缺库和错库报错。桌面测试通过 Windows UI Automation 确认 `Ctrl+2` 打开出站、`Ctrl+1` 返回首页。窗口最小化和关闭到托盘后，分别再次启动程序，确认原进程恢复窗口并重新测试快捷键，最后用 `Ctrl+Q` 退出。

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
| Linux 发行入口 | [mcpp/linux-glibc/](../../mcpp/linux-glibc/) | 清单针对 x86_64 和 AArch64 选择 `glibc@system`。发行档位使用 `-O3` 和 Full LTO。 |
| 原生 `mcpp pack` 与具名 runner | 根 `mcpp.toml` 与 [build.mcpp](../../build.mcpp) | Linux 的 `deb`、`rpm`、`arch` 打包任务先调用 `build-linux-glibc.sh --features io-uring`，将 `nxd` 和同目录的协议模块交给平台打包脚本。根工程另提供 `smoke`、`ldd` 和 `check-lines`。 |

- **库级编译期宏**。每个包在 `[defines.<MACRO>]` 声明类型、上下界和 `scope = "private"`。消费者可通过依赖项的 `defines = { MACRO = value }` 覆盖默认值，使用 `mcpp why defines` 查看结果。iOS Network Extension 通过 `[target.'cfg(os = "ios")'.defines.<MACRO>]` 降低默认缓冲池容量。
  - `net-core`：`NEXUS_SNIFF_INLINE_BYTES`（默认 `2048u`，iOS `1024u`）、`NEXUS_STREAM_RELAY_LARGE_BYTES`（默认 `131072u`，iOS `32768u`）、`NEXUS_STREAM_RELAY_POOL_CAP`（默认 `4u`，iOS `2u`）
  - `relay-runtime`：`NEXUS_RELAY_DIRECT_BUF_BYTES`（默认 `131072u`，iOS `32768u`）、`NEXUS_RELAY_DIRECT_POOL_CAP`（默认 `32u`，iOS `4u`）
  - `desktop/sqlite3`：`SQLITE_THREADSAFE`（默认 `1`）、`SQLITE_DEFAULT_WAL_SYNCHRONOUS`（默认 `1`）
- **工作区资源预算、锁上限与并行构型**：根 `mcpp.toml` 及各独立入口清单配置 `[build] lock_wait = "5m"`（CI 同步设置 `MCPP_LOCK_WAIT=5m`）限定锁等待上限；根清单额外声明 `target_budget = "24GiB"` 与 `memory_threshold = "2GiB"`，工作区成员自动启用 `plan-locks: selection` 以支持跨成员并行构建与测试，使用 `[target.'cfg(...)'.build] sources` 执行跨平台源码路由，以 `[target.'cfg(not(os = "linux"))'.test]` 裁剪 Linux 专属单测，并通过 `module :private;` 隔离高频模块实现细节。

## 3. 发布 Profile 与跨平台构建入口

### 聚合特性 Profile

| Profile | 定位与覆盖 |
| --- | --- |
| `profile-embedded` | 精简现代客户端（面向移动端扩展 / 低内存路由器） |
| `profile-sidecar` | macOS、Windows 和 Android 的通用代理配置，也是 Linux 服务配置的基础 |
| `management` | 启用订阅清单、转换与诊断相关依赖。根工作区默认启用它、`dns-fakeip` 和 `io-uring`，开发时可使用组合命令行 `nxd` |
| `runtime-only` | 只注册启动、检查和版本命令，并从源文件列表排除管理命令。协议支持由所选 profile 决定 |
| `split-tools` | 提供独立目标 `nxd`、`nxc`。可单独选择 `nxc`，也可在非 PGO 构建中同时选择两个目标 |
| `protocol-modules` | 让宿主按需加载随包的协议动态库。Linux、Windows 和 Android 的发行构建启用该特性，构建脚本另行生成各平台的模块 |
| `profile-linux` | 在 `profile-linux-base` 上启用 `io-uring`，支持运行时回退到 epoll。Linux 发行入口另选 `tailscale` 和 `mesh-system-tun` |
| `mesh-endpoint` | 在 `ip-port`、`tls` 和 `http2-client` 上提供[用户态 Mesh 宿主](../../src/app/runtime/mesh/)，可供实现 IP 和 Mesh 两张表的插件使用 |
| `mesh-system-tun` | 在 `mesh-endpoint` 上启用 `endpoint-system-tun` 和 Mesh 的系统设备、路由与切网处理 |
| `tailscale` | 选择随包 Tailscale 端点、`mesh-endpoint` 和 WireGuard 依赖。系统态需另选 `mesh-system-tun` |
| `control-http-service` | 在 `control-http-json` 上提供控制面插件挂载、严格 JSON 投影及可选的监听用户目录缓存 |
| `ssmapi` | 选择 [SSMAPI 服务插件](../../plugins/service/ssmapi/)和 `control-http-service`，由 `libraries` 选择实例并显式挂载 |

各单项协议与子系统特性（`crypto`、`tls`、`ktls`、`vless`、`ss2022`、`trojan`、`anytls`、`http2`、`http2-client`、`hy2-cli`、`tuic`、`masque-*`、`wireguard-*`、`tailscale`、`tun-inbound`、`dns-fakeip`、`srs`、`control-http`、`metrics-openmetrics` 等；测试夹具开关 `test-bins` 独立定义于 `tests/fixtures/mcpp.toml`）均可独立按需组合，完整支持范围见[代理内核支持矩阵](../planning/proxy-kernel-support-matrix.md)与[QUIC 依赖边界](third-party-modules.md#quic-依赖边界)。

### Linux glibc 构建与发布

在架构与目标一致的 Linux 主机上，从仓库根目录运行 [glibc 构建脚本](../../scripts/build-linux-glibc.sh)。默认输出目录为 `target/linux-glibc/`，`--tools-only` 与 `--split-tools` 互斥。

| 普通 Release 构建命令 | 输出 | 用途 |
| --- | --- | --- |
| `bash scripts/build-linux-glibc.sh` | `nxd` 和 18 个 `nxd-*.so` | 全协议服务 |
| `bash scripts/build-linux-glibc.sh --tools-only` | `nxc` 和 18 个模块 | 独立使用管理工具，支持通过具名出站抓取和更新订阅 |
| `bash scripts/build-linux-glibc.sh --split-tools` | `nxd`、18 个模块和 `nxc` | 一次生成服务和工具，共用同一份模块 |

CI 和发布工作流使用 `--split-tools`，桌面包与服务包复用同一份内核和协议模块。手动触发发布工作流时，`linux_only` 只构建 Linux 产物及独立 Arch 包，`linux_benchmarks` 可额外生成基准报告。

```sh
bash scripts/build-linux-glibc.sh --split-tools --features io-uring
(cd desktop && mcpp --locked build --profile release --strict --features gui nxui)
```

服务 `nxd` 负责加载原生 KDL、更新远程规则集和处理重载。订阅清单由 `nxc` 或 GUI 展开。桌面程序 `nxui` 直接调用配置库，默认启动随包的 `nxd`。测试分离构建时，设置 `NEXUS_TOOLS_BIN` 指向配套的 `nxc`。使用开发版组合入口 `nxd` 时可省略该变量。

### 随包协议模块

在 [plugins/plugins.toml](../../plugins/plugins.toml) 维护随包模块。`feature` 对应[宿主协议包](../../src/protocols/mcpp.toml)中的静态特性，每个类型的角色由[根包](../../mcpp.toml)的特性控制。一个库可提供多个类型。指定 `selector` 时由库返回具名描述符，省略时使用根描述符。`implicit` 标记只出现在能力目录、没有原生配置短名的角色。Tor 出站由 Tor 服务创建，SSMAPI 服务通过 `libraries` 别名调用。

改动声明后在仓库根目录执行 `python3 scripts/generate-protocol-manifest.py`，把生成结果与声明一起提交。加 `--check` 可只检查差异。生成器同步[静态注册](../../src/protocols/module_adapters.inc)、[类型目录](../../src/app/runtime/protocol_catalog.inc)、[配置类型](../../src/app/config/protocol_types.inc)和 [SDK 表单](../../tools/plugin-sdk/editor.js)的保留名。常规构建直接读取已生成的文件。

[平台清单](../../packaging/protocol-modules.list)记录模块标识和分发平台。[源码清单](../../plugins/plugins.list)每行依次给出相对于 `plugins/` 的源码目录、静态特性名和可选的编译依赖。每个协议目录中的 `plugin.cppm` 声明 `export module plugin.<id>;`。内部模块放在 `plugin_*.cppm`，实现单元放在 `plugin_*.cpp`，私有片段可放在同目录的 `.inc` 文件中。宿主通过[公共 C ABI](../reference/protocol-plugins.md)使用模块。跨协议的运行时依赖由描述符声明。

启用 `protocol-modules` 时，宿主构建图排除各协议目录的插件源码。[模块构建脚本](../../scripts/build-protocol-modules.py)另用 Clang 和 lld 将 C++26 命名模块编译成独立动态库。每个库只导出 `nexus_protocol`。脚本在全新的临时目录中编译一次标准库模块，按声明编译共享的 SDK 模块，并为每个插件建立单独的模块查找目录。宿主的 BMI、目标文件和 C++ 符号都不参与插件构建。构建成功后按文件替换输出，已加载的库在进程重启后更新。

关闭 `protocol-modules` 时，[静态构建入口](../../src/protocols/build.mcpp)按特性选择同一批源码，仅为选中的插件单元定义 `NEXUS_STATIC_PLUGIN`。`NX_PLUGIN_ENTRY(id)` 在此模式生成 `nx_builtin_<id>`，不同插件可同时链接到一个程序中。未启用的协议不参与静态注册。`plugin-keys` 单独控制宿主的密钥服务，`app-provider` 负责离线导入 .ovpn，`net-core/reality-client` 和 `net-core/reality` 提供可复用的 TLS 承载。

| 平台 | 宿主 | 程序旁的模块 | 动态库工具链与优化 |
| --- | --- | --- | --- |
| Linux | `nxd`、`nxc` | 18 个 `nxd-*.so` | LLVM 23.1.6，静态 libc++、libc++abi 和 libunwind，`-O3`、Full LTO |
| Windows | `nxd.exe` | 12 个 `nxd-*.dll` | LLVM 23.1.6，MSVC 的 `std.ixx` 和静态运行库，`-Oz`、Full LTO |
| Android ARM64 | APK 中的 `libnxd.so` | 15 个 `libnxd-*.so` | NDK 30 的 `clang++` 和静态 libc++，API 29，`-Oz`、Full LTO |

仅运行 `mcpp build` 不会生成动态库。制作分发包时使用下列平台脚本，把模块和程序一并交给打包工具。可用 `python3 scripts/build-protocol-modules.py --platform linux --list` 查看文件清单，平台可换成 `windows` 或 `android`。

#### 单独编译插件

以下示例使用 Python 3.11 及以上版本，在 Linux 上编译一个插件。`LLVM` 指向包含 `bin/clang++`、`share/libc++/v1/std.cppm` 和静态运行库的 LLVM 安装目录。`SDK` 指向含 [include/nexus/](../../include/nexus/) 的源码根目录或发行 SDK 根目录。`PLUGINS` 指向[插件源码根目录](../../plugins/)。只复制所选插件时保留分类目录，例如 `proxy/trojan/`。

```sh
python3 scripts/build-protocol-modules.py --platform linux --clang "$LLVM/bin/clang++" \
  --include "$SDK/include" --source-root "$PLUGINS" --module trojan --out-dir target/modules
```

`--module` 可重复使用，省略时构建指定平台的全部模块。`--manifest` 可指定另一份源码清单，默认先找源码根下的 `plugins.list`，再找仓库中的 `plugins/plugins.list`。`--std-module` 可指定同一工具链的标准库模块源码。Windows 在 VS x64 开发者命令行下运行。并行任务数可通过 `MCPP_JOBS` 设置。

DERP 和 Tailscale 共同使用 SDK 源码 `plugin.sdk.box`、`plugin.sdk.stun`。SSH、OpenVPN 和 SSMAPI 共用 `plugin.sdk.bytes`。SSH 通过宿主密钥表使用签名和加密服务。Snell 和 Tailscale 分别声明 `argon2` 和 `beman-inplace-vector`。平台脚本沿用 mcpp 已按锁文件解析的依赖源码。独立编译时可用 `--dependency 名称=源码根目录` 分别传入，路径下应直接包含 `include/`。[工具链脚本](../../scripts/protocol_toolchain.py)按[本地索引](../../3rdparty/mcpp-index/pkgs/)中的源码清单、宏和平台选项为 Snell 编译私有的 Argon2 静态库。

核对体积时分别记录宿主、必装基础库、单协议的传递依赖和全部模块。安装位置见[随包协议模块](../../packaging/README.md#随包协议模块)，验收进度见[迁移计划](../planning/plugin-roadmap.md)。

### `mcpp/` 独立跨平台构建入口

- [mcpp/linux-glibc](../../mcpp/linux-glibc/mcpp.toml) 在 Ubuntu 24.04 上构建，发行包动态链接 glibc 2.39 或更新版本。自行构建可能提高 glibc 最低版本。`server` 组合 `profile-linux-base`、`tailscale` 和 `mesh-system-tun`。`full` 另加 `runtime-only`。构建脚本为服务启用 `protocol-modules`。默认使用 epoll，传入 `--features io-uring` 可同时启用 io_uring。CI 和发布工作流都启用两种后端。
- [mcpp/android-client](../../mcpp/android-client/mcpp.toml) 构建 `libnexus_workspace.so`。Android 目标使用 NDK `30.0.16248370` 和 API 29，Linux x86_64 主机目标供 JVM 单测加载。Gradle 通过 [build-android-workspace.sh](../../scripts/build-android-workspace.sh) 分别构建两种产物。
- [mcpp/android-arm64](../../mcpp/android-arm64/mcpp.toml) 基于 `profile-sidecar`，增加 OpenVPN、OpenConnect、`tailscale`、`runtime-only`、`android-sidecar` 和 `protocol-modules`。Tailscale 仅走用户态路径，VPN 模式沿用 `VpnService` 的 TUN。[构建脚本](../../scripts/build-android-core.sh)默认输出 `dist-android-core/nxd-arm64` 及同目录的 15 个模块。转发程序是动态链接 Bionic 的 PIE，使用系统分配器和 epoll。Gradle 将程序命名为 `libnxd.so`，连同模块生成 `assets/nxd.sha256`。
- [mcpp/apple-client](../../mcpp/apple-client/mcpp.toml) 构建独立的 `libnexus_workspace.dylib`。发布时通过 [build-macos-workspace.sh](../../scripts/build-macos-workspace.sh) 生成，交给 [macOS 打包脚本](../../scripts/package-macos-release.sh) 的 `--workspace-lib` 参数。
- [mcpp/ios-arm64](../../mcpp/ios-arm64/mcpp.toml) 在 `profile-embedded` 上显式启用 `management` 和 `tun-inbound`，生成供 XCFramework 使用的 `nexus-core-ios`。Network Extension 通过公开的数据包桥读写 TUN，系统接管地址和路由。Swift 的 NWPathMonitor 通知宿主刷新接口快照，桌面服务管理和系统代理修改在 iOS 返回不支持。
- `mcpp/darwin-arm64`：macOS `aarch64-macos` 核心库与独立命令行 `nxd`
- [mcpp/windows-x64](../../mcpp/windows-x64/mcpp.toml) 使用 `profile-sidecar`、`management` 和 `protocol-modules`。[Windows 脚本](../../scripts/build-core-pgo.ps1)部署 `nxd.exe` 和同目录的 12 个 DLL。
- `mcpp/host-consumer`：独立外部消费者嵌入校验入口（验证 `relay.host` 与 `TunHost`）

## 4. 常用构建、打包与测试命令

CI 和发布任务通过 `.github/actions/setup-mcpp` 安装并校验统一的 OpenKal 归档，由启动器选择本机架构。Linux CI 运行 `mcpp --locked test --profile ci --target x86_64-linux-gnu --strict` 和 `python3 tests/mcpp_module_incremental.py`。Android 的转发程序、协议模块和 JNI 库均使用 NDK 30.0.16248370，最低 API 级别为 29。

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

Slint 桌面端 `nxui` 直接链接 `app-provider`，工作区测试可以单独运行。Linux 桌面联调通过随包的 `nxd` 验证服务启动、控制 API 和 `/metrics`。`metrics-openmetrics` 只依赖 `control-http-json`，需要静态 Web 资源时再启用 `control-http`。

Linux 核心单测已包含 `route_mode_control_unit`，直接覆盖网络恢复和策略组测速，无需单独构建夹具。

离线验证要求本地缓存已包含 `mcpp.lock` 锁定的全部依赖归档：

```sh
# 默认工作区构建与模块图校验
MCPP_VERIFY_MODGRAPH=1 mcpp --offline --locked build --target x86_64-linux-gnu --strict

# 根工作区开发构建，协议直接链接到程序。发行构建请用 build-linux-glibc.sh
mcpp --offline --locked build --target x86_64-linux-gnu --features profile-linux,split-tools nxd nxc
mcpp --offline --locked build --target x86_64-linux-gnu -p nexus-fixtures --features profile-linux,test-bins

# 按 CI 的特性和运行列表验证 Linux 网络回归
bash scripts/test-linux-network.sh

# 原生 Linux 发行包打包（deb / rpm / arch），内部另起发行构建
mcpp --locked pack --profile release --features profile-linux,runtime-only --pkg-format deb

# 校验全部私有 xpkg 配方（含跨平台 xpm ref = "linux"）与构建诊断
for f in 3rdparty/mcpp-index/pkgs/*/*.lua; do mcpp xpkg parse "$f" --all-os; done
mcpp --offline --locked why flags src/app/cli/main.cpp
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
| 根包 `nexus` | CLI、HTTP/UDS 控制面、[运行时 C 接口](../../src/app/runtime/core_c_api.cpp)和[工作区 C 接口](../../src/app/client/workspace_c_api.cpp) |
| 基础叶子包（`containers` / `functional` / `utility` / `encoding`） | 固定容量容器、SBO 函数包装、安全擦除与编解码 |
| 核心子包（`capy-corosio` / `platform` / `crypto` / `policy` / `net-core` / `dns` / `dns-group-core` / `tun` / `protocols` / `relay-runtime` / `ss-udp-runtime` / `dns-group-udp` / `app-config` / `app-provider`） | 异步协程封装（`3rdparty/mcpp-corosio`）、平台抽象、密码原语、规则/NXMM 引擎、纯异步网络框架、多视图 DNS 与 FakeIP（`src/net/dns-shared`）、用户态 TUN、协议状态机、转发调度与 L3 端点、独立 UDP 运行时（`src/net/udp-runtime` / `src/net/udp-shared`）、KDL 配置与订阅/Workspace 转换 |
| 常规测试包（`nexus-fixtures` / `protocol-tests` / `dns-tests` / `tls-tests` / `http2-tests` / `tun-tests` / `platform-tests` / `fuzz-tests` / `nexus-net-core-consumer`） | 独立单元测试集合（`tests/fixtures/mcpp.toml`）、协议编解码与全工作区 libFuzzer（`tests/fuzz/`）、DNS、TLS 1.3/1.2、HTTP/2、双栈 TUN、平台原语及 Layer 2 独立消费者回归 |

**测试图隔离纪律**：独立单元测试夹具与全工作区 libFuzzer 目标均隔离在专用测试包中，绝不编入生产构建图；增量模块重建由 `python3 tests/mcpp_module_incremental.py` 持续回归。
