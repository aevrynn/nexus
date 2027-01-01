# 发行打包与系统集成

Linux、macOS 与 Windows 的独立内核和桌面客户端可以分别安装。两者使用各自的可执行文件、数据目录、IPC 端点和服务单元。具体位置见[各平台路径](../docs/platform/cross-platform-os-boundaries.md)。

## 安装、升级和回退

1. 从同一次发布下载适合系统和架构的安装包、`SOURCE_COMMIT` 和 `SHA256SUMS`。核对打包提交与文件的 SHA-256。Linux 桌面选择 `nexus-desktop`，常驻服务选择 `nexus`，终端管理工具选择 `nexus-tools`。Windows 请解压完整的桌面包，保留同目录的运行库。Android 覆盖安装需使用签名一致的 arm64 APK。Apple 的安装条件见[平台说明](../apple/README.md)。
2. 升级前导出工作区，备份配置、规则和数据目录。断开连接，停止独立服务，确认系统代理已恢复，再替换对应的软件包。
3. 独立内核用 `nxd check -c config.kdl` 检查配置。启动后核对实际出站、DNS 和网络切换。需要回退时，先停用新版本，再恢复配套的旧版本及备份，避免旧程序改写新版本保存的状态。
4. 卸载前关闭开机启动、撤销持久授权并断开隧道。卸载后检查代理、路由和 DNS，按需保留用户数据。

### 从旧命令和服务名迁移

Linux 软件包名、`nexus` 系统用户、`/etc/nexus`、`/var/lib/nexus`、`/var/cache/nexus` 和 `/run/nexus` 保持不变。升级前记下正在运行和已启用的服务实例，备份本地单元及 drop-in。使用 systemd 的主机可运行 `systemctl list-unit-files 'nexus*.service'` 和 `systemctl list-units --all 'nexus*.service'` 核对。对需要迁移的旧单元，先停服，按原启用状态取消开机启动，再升级软件包。

升级后，把单实例的本地覆盖迁到 `nxd.service.d/`，模板和实例覆盖分别迁到 `nxd@.service.d/`、`nxd@实例名.service.d/`。检查覆盖文件、调用脚本和定时任务中的命令路径。独立服务使用 `/usr/bin/nxd`，管理命令使用 `/usr/bin/nxc`。执行 `systemctl daemon-reload` 重新读取单元，用 `nxd check -c /etc/nexus/config.kdl` 检查单实例配置，多实例使用对应的 `/etc/nexus/实例名.kdl`。确认后手动启动原先运行的单元，并只为原先启用的单元恢复开机启动。软件包不会自动启动或停止 systemd 服务。

OpenWrt 将启动脚本切换到 `/etc/init.d/nxd`，按原设置恢复开机启动。Windows 的安装脚本默认注册并启动 `nxd` 服务，卸载时会先停服。旧版默认服务可在升级前用旧目录中的 `.\install-service.ps1 uninstall -Name nexus` 移除。自定义服务名可继续通过 `-Name` 指定。

## 1. Linux 内核与管理工具

Linux 发布版的 `nxd` 和 `nxc` 动态链接 glibc，运行环境要求 **glibc 2.39 或更新版本**（Ubuntu 24.04 基线）。可用 `getconf GNU_LIBC_VERSION` 核对。两个程序使用 glibc 的分配器和内置 C++ 运行库。服务端支持全部协议和入站。启动时默认自动选择 `io_uring`，在旧内核或受限容器中回退到 `epoll`。也可以用 `NEXUS_IO_BACKEND=epoll` 显式选择后端。

- 默认构建全协议 `nxd`。服务入口提供 `run`、`check`、`version`，并保留 systemd 停机清理所需的 `--cleanup-tun`。`nxc` 由 `build-linux-glibc.sh --tools-only` 单独生成。也可向同一脚本传入 `--split-tools` 一次构建 `nxd` 和 `nxc`。
- `nxc` 提供 `acme`、`dashboard`、`rule`、`control`、`state`、`generate`、`tools`、`convert-config`、`workspace`、`provider`、`system-proxy`、`service` 和 `version`。例如，用 `nxc generate uuid` 生成 UUID，用 `nxc control /run/nexus/control.sock status` 查询已配置的本地控制端点。
- Linux 发行与 CI 的内核、模块和管理工具使用 `-O3` 与 Full LTO，跳过 PGO。构建时通过 `--features io-uring` 加入 io_uring，保留 epoll 回退。
- 发行包通过 `readelf`（binutils）检查架构、glibc 加载器、动态依赖、PIE、Full RELRO、栈保护与不可执行栈。CI 拒绝引用高于 `GLIBC_2.39` 的符号。本机打包时，若系统较新且程序引用了新符号，软件包会相应提高 glibc 依赖版本。需要 `libgcc_s.so.1` 时，打包脚本会加入对应的运行库依赖。

```bash
# Linux 全协议服务与可选管理工具
bash scripts/build-linux-glibc.sh --features io-uring --out target/linux-glibc/nxd
bash scripts/build-linux-glibc.sh --tools-only --features io-uring --out target/linux-glibc/nxc

# 跨平台 macOS arm64 / Windows x64 2-stage LLVM PGO 构建（均保持 -Oz + LTO + PGO）
bash scripts/build-core-pgo.sh --target darwin-arm64 --out target/darwin-arm64/nxd
pwsh -File scripts/build-core-pgo.ps1 -Out target/windows-x64/nxd.exe
```

---

### 随包协议模块

[模块清单](protocol-modules.list)每行先写模块标识，后面列出分发平台。模块和平台在[随包声明](../plugins/plugins.toml)中维护，修改后从仓库根目录运行 `python3 scripts/generate-protocol-manifest.py`。[构建脚本](../scripts/build-protocol-modules.py)按[源码清单](../plugins/plugins.list)将各协议的 C++26 命名模块独立编译为动态库。每个库只导出 `nexus_protocol`，通过[公共 C ABI](../docs/reference/protocol-plugins.md)与宿主交换角色描述、会话事件和缓冲区。具体工具链和依赖选择见[单独编译插件](../docs/build/mcpp-workspace.md#单独编译插件)。

| 平台 | 随包文件 | 位置 |
| --- | --- | --- |
| Linux 独立内核 | `nxd` 和 18 个 `nxd-*.so` | 软件包安装到 `/usr/bin/nxd` 与 `/usr/lib/nexus/`。压缩包放在 `bin/` |
| Linux 管理工具 | `nxc` 和 18 个模块 | 软件包安装到 `/usr/bin/nxc` 与 `/usr/lib/nexus-tools/`。管理工具压缩包放在 `bin/` |
| Linux 桌面 | 同一份 `nxd` 和 18 个模块 | 软件包放在 `/usr/lib/nexus-desktop/`，压缩包放在 `lib/nexus-desktop/` |
| Windows 独立内核与桌面 | `nxd.exe` 和 12 个 `nxd-*.dll` | 各 ZIP 的根目录 |
| Android ARM64 | `libnxd.so` 和 15 个 `libnxd-*.so` | APK 安装后的 `applicationInfo.nativeLibraryDir` |

内核按需加载模块。在 KDL 中可直接使用已注册的协议名。Linux 随包的 [SSMAPI 管理服务](../docs/configuration/services.md#12-listener-users-与-ssmapi)需在 `libraries` 声明别名。替换文件后重启内核。升级和回退时建议恢复相应发行包的完整文件，并核对校验和。请保护可执行文件及其模块目录的写权限。`nxc` 可以单独安装。

Linux、Windows 和 macOS 的独立内核压缩包在 `include/nexus/` 提供插件 SDK。它包含 `core_c_api.h`、`protocol_*.h`、`protocol_*.hpp` 和 C++26 模块源码 `box.cppm`、`stun.cppm`、`bytes.cppm`。使用 SDK 时把 `include/` 加入头文件路径，按需用目标工具链编译命名模块。单独的 [SDK 归档](../scripts/package-plugin-sdk.py)还提供安装与编辑工具。Apple XCFramework 在各平台的 `Headers/` 提供同一组源码，Swift 使用的 Clang 模块只包含 C 头。

[Linux 构建脚本](../scripts/build-linux-glibc.sh)将模块输出到程序旁。`--split-tools` 只编译一次模块。打包时从 `--core-bin` 和 `--tools-bin` 所指程序各自的目录读取清单中标为 `linux` 的全部模块。单独打工具包使用 `--only tools --tools-bin <路径>`。[打包检查](../scripts/package-linux-files.sh)用 `readelf` 核对 ELF 架构、动态依赖和符号表，拒绝额外导出及对宿主私有符号的依赖。软件包的 glibc 版本要求取程序和模块所需版本的最大值，最低为 2.39。

手动部署时，若程序位于 `<前缀>/bin/`，加载器依次查找 `<前缀>/lib/nexus/`、`<前缀>/lib64/nexus/` 和程序所在目录。`nxc` 将前两个目录中的 `nexus` 换为 `nexus-tools`。找到文件后若加载失败，先检查该文件的架构、权限和 ABI。其他目录中的程序只使用同目录模块。

## 2. Linux 软件包（`.deb` / `.rpm` / `.pkg.tar.zst`）

三种格式采用相同的安装布局。系统服务只需安装 `nexus`。管理工具可单独安装，使用离线转换、生成等命令时无须启动服务。

| 软件包 | 安装路径与内容 | Systemd 服务单元 | 是否拥有 `/usr/bin/nxd` |
| --- | --- | --- | --- |
| **`nexus`**（独立内核） | `/usr/bin/nxd`、`/usr/lib/nexus/` 内的协议模块、`/usr/include/nexus/` 内的插件 SDK、`/usr/lib/sysusers.d/nexus.conf`（静态 `User=nexus`）、`/usr/share/polkit-1/rules.d/50-nexus.rules`（`systemd-resolved` 授权）、Bash/Zsh/Fish 补全、文档 | **包含** `/usr/lib/systemd/system/nxd.service` 与 `nxd@.service` | **是** |
| **`nexus-tools`**（可选管理工具） | `/usr/bin/nxc`、`/usr/lib/nexus-tools/` 内的协议模块、对应的 Bash/Zsh/Fish 补全、`/usr/share/doc/nexus-tools/` | 可选的 `/usr/lib/systemd/system/nxc-acme.service` | 否 |
| **`nexus-desktop`**（桌面 GUI） | `/usr/bin/nxui`、`/usr/lib/nexus-desktop/nxd`（私有转发内核）与同目录协议模块、可选 `/usr/lib/nexus-desktop/libslint_cpp.so`、`/usr/share/applications/nexus-desktop.desktop`、`/usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg`、文档 | **严格不包含** | **否** |

Linux 的[桌面入口](desktop/nexus-desktop.desktop)使用 `nexus-desktop` 图标。Linux 和 macOS 打包共用[桌面源图](../desktop/ui/icons/nexus-prism.svg)，安装时命名为 `nexus-desktop.svg`。

以下脚本默认打包服务和桌面，`--only core` 选择服务，`--only desktop` 选择桌面。提供 `--tools-bin` 时会额外生成独立的 `nexus-tools` 包，省略时跳过工具包。例如，以下调用只生成服务包和工具包。

```bash
bash scripts/package-linux-deb.sh --only core \
  --core-bin target/linux-glibc/nxd \
  --tools-bin target/linux-glibc/nxc \
  --version 0.1.0 --arch amd64 --out-dir dist/deb
```

打包桌面时必须显式提供 `--core-bin`。打包脚本校验各包文件清单及路径冲突，并为本次生成的软件包写入 `SHA256SUMS`。Linux 服务和工具的补全由 [install-linux.sh](completions/install-linux.sh) 从完整命令定义分别生成。开发版一体化入口 `nxd` 可直接使用仓库内的完整补全。

### 2.1 Debian / Ubuntu（`.deb`）

[Debian 打包脚本](../scripts/package-linux-deb.sh)通过 [build_deb.py](deb/build_deb.py) 优先调用 `dpkg-deb`，缺少该命令时使用标准 Debian 2.0 `ar`、`control.tar.gz` 和 `data.tar.xz` 格式打包。

```bash
bash scripts/package-linux-deb.sh \
  --core-bin target/linux-glibc/nxd \
  --tools-bin target/linux-glibc/nxc \
  --desktop-bin target/desktop-build/nxui \
  --version 0.1.0 --arch amd64 --out-dir dist/deb
```

### 2.2 Fedora / RHEL / openSUSE（`.rpm`）

[RPM 打包脚本](../scripts/package-linux-rpm.sh)使用 [nexus.spec](rpm/nexus.spec) 和 `rpmbuild` 生成软件包，使用 `rpm -qlp` 读取各包的文件清单。

```bash
bash scripts/package-linux-rpm.sh \
  --core-bin target/linux-glibc/nxd \
  --tools-bin target/linux-glibc/nxc \
  --desktop-bin target/desktop-build/nxui \
  --version 0.1.0 --arch x86_64 --out-dir dist/rpm
```

### 2.3 Arch Linux（`.pkg.tar.zst` 拆分包）

运行系统服务时只需安装独立内核包。校验后执行 `run0 pacman -U ./nexus-0.1.0-1-x86_64.pkg.tar.zst`，按实际版本替换文件名。配置权限、TUN 预检、服务切换及回退见 [Arch Linux 本机迁移与回退](../docs/operations/linux-service.md#4-arch-linux-本机迁移与回退)。

[Arch 打包脚本](../scripts/package-linux-arch.sh)将预编译产物传给 [PKGBUILD](arch/PKGBUILD)，对应 `NEXUS_PREBUILT_BIN`、`NEXUS_TOOLS_BIN` 和 `NEXUS_DESKTOP_BIN`。直接使用 `makepkg` 从源码构建服务时，默认调用 `build-linux-glibc.sh --split-tools` 同时生成两个入口，桌面包复用同一份 `nxd`。源码与预编译打包都包含对应的协议模块，`makepkg --nocheck` 也会在安装阶段检查模块。

```bash
bash scripts/package-linux-arch.sh \
  --core-bin target/linux-glibc/nxd \
  --tools-bin target/linux-glibc/nxc \
  --desktop-bin target/desktop-build/nxui \
  --version 0.1.0 --out-dir dist/arch
```

---

## 3. Linux `systemd` 单元与 OpenWrt `procd`

- **systemd**：[systemd/nxd.service](systemd/nxd.service)（读取 `/etc/nexus/config.kdl`）、[systemd/nxd@.service](systemd/nxd@.service)（多实例隔离 `/etc/nexus/%i.kdl` 与 `StateDirectory`/`CacheDirectory`/`RuntimeDirectory`）、[systemd/nexus-sysusers.conf](systemd/nexus-sysusers.conf)（安装至 `/usr/lib/sysusers.d/nexus.conf` 自动创建静态 `nexus` 系统用户）及 [systemd/nexus.rules](systemd/nexus.rules)（安装至 `/usr/share/polkit-1/rules.d/50-nexus.rules` 授予 `nexus` 用户调用 `systemd-resolved` D-Bus 的权限）。启用 `User=nexus`、`Group=nexus`、`CAP_NET_BIND_SERVICE`、`CAP_NET_ADMIN`、`ProtectSystem=strict`、`ProtectKernelTunables=no`（保障 `strict-route`/`auto-redirect` 调整 `rp_filter`）、`ProtectKernelLogs=yes` 与原生 `ExecStartPre`/`ExecReload` 配置预检。仅由 `nexus` 独立内核包与 Linux Core 压缩包分发。
- **OpenWrt**：[openwrt/nxd.init](openwrt/nxd.init)（安装至 `/etc/init.d/nxd`，`USE_PROCD=1`、`respawn 3600 5 5`、易失状态隔离至 `/tmp/nexus`）与 [openwrt/Makefile](openwrt/Makefile)（兼容 `.apk`/`.ipk`）。压缩包中的 `openwrt/` 目录已包含 `Makefile`、`nxd.init` 和 `protocol-modules.list`，可单独复制。使用仓库模板时也需一并复制清单。在模板目录提供适配目标系统和架构的 `nxd` 以及清单中标为 `linux` 的全部 `nxd-*.so`。使用 musl 的设备无法直接运行压缩包内的 glibc 二进制。
- [压缩包脚本](../scripts/package-linux-release.sh) 按传入的二进制分别产出 `nexus-<ver>-linux-<arch>.tar.gz`、`nexus-tools-<ver>-linux-<arch>.tar.gz` 和 `nexus-desktop-<ver>-linux-<arch>.tar.gz`，每个压缩包都有单独的 `.sha256` 文件。只传 `--tools-bin` 可单独打包工具。

---

### 可选的证书自动续期

`nexus-tools` 软件包和工具压缩包提供 [nxc-acme.service](systemd/nxc-acme.service)。单元默认关闭，使用 `nexus` 包创建的系统账号和 `/var/lib/nexus` 状态目录，执行 `nxc acme watch -c /etc/nexus/config.kdl`。手动部署压缩包时需先创建对应账号并安装单元。

配置 ACME 或 Tailscale 证书后，用 `systemctl enable --now nxc-acme.service` 启用自动续期。单元不会启动 `nxd`。Tailscale 证书需要运行中的端点和本地控制套接字。建议将 `state-dir` 放在 `/var/lib/nexus` 下。未指定状态目录的 Tailscale 端点会在控制套接字旁缓存证书，默认的 `/run/nexus` 随服务停止而清空。自定义状态目录需让 `nexus` 账号可写，并通过 `systemctl edit nxc-acme.service` 在 `[Service]` 下为已有目录追加 `ReadWritePaths=`。HTTP-01 和 TLS-ALPN-01 独立验证需预留监听端口。

签发失败由 `nxc` 重试，异常退出后 systemd 等待 60 秒重启。用 `journalctl -u nxc-acme.service` 查看日志。修改续期配置后执行 `systemctl restart nxc-acme.service`。如已启用，移除工具包前执行 `systemctl disable --now nxc-acme.service`。仅需单次续期时可在同一账号下独立运行 `nxc acme renew -c /etc/nexus/config.kdl`，避免与常驻任务同时写入。

### Web 控制台

用 `nxc dashboard export /var/lib/nexus/dashboard` 将页面导出到尚不存在的目录。确保 `nexus` 账号可读取该目录和文件，在 HTTP 控制端点设置 `dashboard-root="/var/lib/nexus/dashboard"`。更新页面时导出到新目录，再切换配置。

## 4. macOS、Windows、Android 与 Web 发行打包

- **macOS（`arm64`）**：[scripts/package-macos-release.sh](../scripts/package-macos-release.sh) 产出独立 CLI 压缩包 `nexus-<ver>-darwin-arm64.tar.gz`（含 `bin/nxd`、[launchd/org.nexus.core.daemon.plist](launchd/org.nexus.core.daemon.plist)，CLI 服务独占 `org.nexus.core.daemon` / `org.nexus.core.daemon.<name>` 与 Shell 补全）及 `Nexus.app` 应用包（`Contents/MacOS/Nexus` + `Contents/Helpers/nxd` + `Contents/Library/LaunchDaemons/org.nexus.apple.daemon.plist`（含 `BundleProgram` 指向 `Contents/Helpers/nxd`），并在存在 `apple/Frameworks/NexusCore.xcframework` 时自动嵌入 `Contents/Frameworks/NexusCoreC.framework` + ad-hoc 签名，产出 `.app.zip` 与 `.dmg`）。
- **Windows 运行库**。独立内核和桌面端需要 [Microsoft Visual C++ v14 x64 运行库](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist)。提示缺少 `VCRUNTIME140` 或 `MSVCP140` 时，请安装或更新微软提供的 x64 版本。桌面端还需保留压缩包内的 `slint_cpp.dll`。
- **Windows（`amd64`）**：[scripts/package-windows-release.ps1](../scripts/package-windows-release.ps1) 产出独立内核包 `nexus-<ver>-windows-amd64.zip`（含 `nxd.exe` 和 [windows/install-service.ps1](windows/install-service.ps1)）与桌面端包 `nexus-desktop-<ver>-windows-amd64.zip`（含 `nxui.exe`、同目录私有 `nxd.exe`、可选 `nexus-tun-helper.exe` 与 `slint_cpp.dll`）。手动打包时用 `-CoreBinary` 指定 `nxd.exe`，将全部 12 个协议 DLL 放在该程序旁。
- **Android ARM64** 通过 [Gradle](../android/app/build.gradle.kts) 打包转发程序、协议模块和独立的 JNI 配置库。运行前按 `nxd.sha256` 核验转发程序和协议模块。详见[非 Root 集成说明](../docs/platform/android/non-root-integration-guide.md)。
- **Shell 自动补全**：[completions/nxd.bash](completions/nxd.bash)、[completions/_nxd](completions/_nxd)、[completions/nxd.fish](completions/nxd.fish)。
- [跨平台 CI](../.github/workflows/ci-cross-platform.yml) 和[发布工作流](../.github/workflows/release.yml) 仅在手动触发并选择 Apple 运行器后构建 macOS 产物。`v*` 标签发布包含 Linux、Windows、Android 和 Web 产物。发布目录中的 `SOURCE_COMMIT` 标识源码提交，`SHA256SUMS` 覆盖本次归档的各个文件。
