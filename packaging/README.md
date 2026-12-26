# 发行打包与系统集成

Linux、macOS 与 Windows 的独立内核和桌面客户端可以分别安装。两者使用各自的可执行文件、数据目录、IPC 端点和服务单元。具体位置见[各平台路径](../docs/platform/cross-platform-os-boundaries.md)。

## 安装、升级和回退

1. 从同一次发布下载适合系统和架构的安装包、`SOURCE_COMMIT` 和 `SHA256SUMS`。核对打包提交与文件的 SHA-256。Linux 桌面选择 `nexus-desktop`，常驻服务选择 `nexus`。Windows 请解压完整的桌面包，保留同目录的运行库。Android 覆盖安装需使用签名一致的 arm64 APK。Apple 的安装条件见[平台说明](../apple/README.md)。
2. 升级前导出工作区，备份配置、规则和数据目录。断开连接，停止独立服务，确认系统代理已恢复，再替换对应的软件包。
3. 独立内核用 `nexus check -c config.kdl` 检查配置。启动后核对实际出站、DNS 和网络切换。需要回退时，先停用新版本，再恢复配套的旧版本及备份，避免旧程序改写新版本保存的状态。
4. 卸载前关闭开机启动、撤销持久授权并断开隧道。卸载后检查代理、路由和 DNS，按需保留用户数据。

## 1. Linux 单一纯静态内核（`musl + mimalloc + io_uring/epoll + PGO`）

Linux 发行版仅构建单一纯静态 `musl + mimalloc` 内核（零 glibc/liburing 动态库依赖），不再维护动态 glibc 内核或独立 epoll 变体：

- **全量独立内核（`nexus`）**：由 `scripts/build-core-pgo.sh --target linux-musl` 构建（默认开启 `io-uring` 与 2-stage LLVM PGO，可用 `--no-io-uring` / `--no-pgo` 关闭），启动期默认按 `NEXUS_IO_BACKEND=auto` 自动探测内核 `io_uring` 支持，在旧内核或受限容器 seccomp 下无缝回退至 `epoll`（亦可通过 `NEXUS_IO_BACKEND=epoll` 显式切换）。
- **GUI 私有精简内核（`/usr/lib/nexus-desktop/nexus`）**：追加 `--client-only` 构建（同样默认含 `io-uring` + PGO），体积记录见[独立内核体积](../docs/operations/benchmarks.md#独立内核体积)，仅供 `nexus-desktop` 作为用户态子进程托管。
- 全局链接固定校验的 `mimalloc 3.7.3`（`MI_MALLOC_OVERRIDE=1` + `MI_LIBC_MUSL=1`）并将 `musl` 默认线程栈提升至 `2 MiB`（`GNU_STACK` `RW` 不可执行 + Full RELRO）。

```bash
# Linux x86_64 2-stage LLVM PGO 全量静态内核（默认含 io_uring + 运行期 epoll 自动回退）
bash scripts/build-core-pgo.sh --target linux-musl --profile release --out target/linux-musl-mimalloc/nexus

# Linux x86_64 2-stage LLVM PGO 精简 client-only 静态内核（供 nexus-desktop 内置）
bash scripts/build-core-pgo.sh --target linux-musl --profile release --client-only --out target/linux-musl-mimalloc/nexus-client

# 跨平台 macOS arm64 / Windows x64 2-stage LLVM PGO 构建（均保持 -Oz + LTO + PGO）
bash scripts/build-core-pgo.sh --target darwin-arm64 --profile release --out target/darwin-arm64/nexus
pwsh -File scripts/build-core-pgo.ps1 -Profile release -Out target/windows-x64/nexus.exe
```

---

## 2. Linux 双包体系（`.deb` / `.rpm` / `.pkg.tar.zst` · 零文件冲突）

三大发行格式统一拆分为两个完全无重叠的独立软件包：

| 软件包 | 安装路径与内容 | Systemd 服务单元 | 是否拥有 `/usr/bin/nexus` |
| --- | --- | --- | --- |
| **`nexus`**（独立内核） | `/usr/bin/nexus`（全量静态 PGO 内核）、`/usr/include/nexus/core_c_api.h`、`/usr/lib/sysusers.d/nexus.conf`（静态 `User=nexus`）、`/usr/share/polkit-1/rules.d/50-nexus.rules`（`systemd-resolved` 授权）、Bash/Zsh/Fish 补全、文档 | **包含** `/usr/lib/systemd/system/nexus.service` 与 `nexus@.service` | **是** |
| **`nexus-desktop`**（桌面 GUI） | `/usr/bin/nexus-desktop`、`/usr/lib/nexus-desktop/nexus`（私有 `--client-only` 静态 PGO 内核）、可选 `/usr/lib/nexus-desktop/libslint_cpp.so`、`/usr/share/applications/nexus-desktop.desktop`、`/usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg`、文档 | **严格不包含** | **否** |

Linux 的[桌面入口](desktop/nexus-desktop.desktop)使用 `nexus-desktop` 图标。Linux 和 macOS 打包共用[桌面源图](../desktop/ui/icons/nexus-prism.svg)，安装时命名为 `nexus-desktop.svg`。

### 2.1 Debian / Ubuntu（`.deb`）

- 打包脚本：[scripts/package-linux-deb.sh](../scripts/package-linux-deb.sh) + [deb/build_deb.py](deb/build_deb.py)（优先调用 `dpkg-deb`，无 `dpkg-deb` 时自动回退为标准 Debian 2.0 `ar` + `control.tar.gz` + `data.tar.xz` 打包器），自动校验两包文件清单、零重叠与 `nexus-desktop` 零 systemd 约束并输出 `SHA256SUMS`。

```bash
bash scripts/package-linux-deb.sh \
  --core-bin target/linux-musl-mimalloc/nexus \
  --client-bin target/linux-musl-mimalloc/nexus-client \
  --desktop-bin target/desktop-build/nexus-desktop \
  --version 0.1.0 --arch amd64 --out-dir dist/deb
```

### 2.2 Fedora / RHEL / openSUSE（`.rpm`）

- 规范与脚本：[rpm/nexus.spec](rpm/nexus.spec) + [scripts/package-linux-rpm.sh](../scripts/package-linux-rpm.sh)（基于 `rpmbuild` 产出 `nexus-*.rpm` 与 `nexus-desktop-*.rpm`，并以 `rpm -qlp` 校验零重叠与 `nexus-desktop` 零 systemd 约束）。

```bash
bash scripts/package-linux-rpm.sh \
  --core-bin target/linux-musl-mimalloc/nexus \
  --client-bin target/linux-musl-mimalloc/nexus-client \
  --desktop-bin target/desktop-build/nexus-desktop \
  --version 0.1.0 --arch x86_64 --out-dir dist/rpm
```

### 2.3 Arch Linux（`.pkg.tar.zst` 拆分包）

运行系统服务时只需安装独立内核包。校验后执行 `run0 pacman -U ./nexus-0.1.0-1-x86_64.pkg.tar.zst`，按实际版本替换文件名。配置权限、TUN 预检、服务切换及回退见 [Arch Linux 本机迁移与回退](../docs/operations/linux-service.md#4-arch-linux-本机迁移与回退)。

- 规范与脚本：[arch/PKGBUILD](arch/PKGBUILD)（`pkgname=('nexus' 'nexus-desktop')`）+ [scripts/package-linux-arch.sh](../scripts/package-linux-arch.sh)。支持通过 `NEXUS_PREBUILT_BIN`、`NEXUS_CLIENT_BIN`、`NEXUS_DESKTOP_BIN` 直接复用静态 PGO 产物，`check()` 同时兼容纯静态 `musl`（校验无 `PT_INTERP`、`GNU_RELRO`、`GNU_STACK RW >= 2 MiB`）与动态 ELF。

```bash
bash scripts/package-linux-arch.sh \
  --core-bin target/linux-musl-mimalloc/nexus \
  --client-bin target/linux-musl-mimalloc/nexus-client \
  --desktop-bin target/desktop-build/nexus-desktop \
  --version 0.1.0 --out-dir dist/arch
```

---

## 3. Linux `systemd` 单元与 OpenWrt `procd`

- **systemd**：[systemd/nexus.service](systemd/nexus.service)（读取 `/etc/nexus/config.kdl`）、[systemd/nexus@.service](systemd/nexus@.service)（多实例隔离 `/etc/nexus/%i.kdl` 与 `StateDirectory`/`CacheDirectory`/`RuntimeDirectory`）、[systemd/nexus-sysusers.conf](systemd/nexus-sysusers.conf)（安装至 `/usr/lib/sysusers.d/nexus.conf` 自动创建静态 `nexus` 系统用户，确保 `/etc/nexus/` 下 `0600` 凭据文件满足属主校验）及 [systemd/nexus.rules](systemd/nexus.rules)（安装至 `/usr/share/polkit-1/rules.d/50-nexus.rules` 授予 `nexus` 用户调用 `systemd-resolved` D-Bus 的权限）。启用 `User=nexus`、`Group=nexus`、`CAP_NET_BIND_SERVICE`、`CAP_NET_ADMIN`、`ProtectSystem=strict`、`ProtectKernelTunables=no`（保障 `strict-route`/`auto-redirect` 调整 `rp_filter`）、`ProtectKernelLogs=yes` 与原生 `ExecStartPre`/`ExecReload` 配置预检。仅由 `nexus` 独立内核包与 Linux Core 压缩包分发。
- **OpenWrt**：[openwrt/nexus.init](openwrt/nexus.init)（`USE_PROCD=1`、`respawn 3600 5 5`、易失状态隔离至 `/tmp/nexus`）与 [openwrt/Makefile](openwrt/Makefile)（兼容 `.apk`/`.ipk`，推荐搭配静态 `musl` 内核）。
- **压缩包组装**：[scripts/package-linux-release.sh](../scripts/package-linux-release.sh) 可分别产出 `nexus-<ver>-linux-<arch>.tar.gz`（含 systemd）与 `nexus-desktop-<ver>-linux-<arch>.tar.gz`（含 `lib/nexus-desktop/nexus`，无 systemd）。

---

## 4. macOS、Windows、Android 与 Web 发行打包

- **macOS（`arm64`）**：[scripts/package-macos-release.sh](../scripts/package-macos-release.sh) 产出独立 CLI 压缩包 `nexus-<ver>-darwin-arm64.tar.gz`（含 [launchd/org.nexus.core.daemon.plist](launchd/org.nexus.core.daemon.plist)，CLI 服务独占 `org.nexus.core.daemon` / `org.nexus.core.daemon.<name>` 与 Shell 补全）及 `Nexus.app` 应用包（`Contents/MacOS/Nexus` + `Contents/Helpers/nexus` + `Contents/Library/LaunchDaemons/org.nexus.apple.daemon.plist`（含 `BundleProgram` 指向 `Contents/Helpers/nexus`），并在存在 `apple/Frameworks/NexusCore.xcframework` 时自动嵌入 `Contents/Frameworks/NexusCoreC.framework` + ad-hoc 签名，产出 `.app.zip` 与 `.dmg`）。
- **Windows 运行库**。独立内核和桌面端需要 [Microsoft Visual C++ v14 x64 运行库](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist)。提示缺少 `VCRUNTIME140` 或 `MSVCP140` 时，请安装或更新微软提供的 x64 版本。桌面端还需保留压缩包内的 `slint_cpp.dll`。
- **Windows（`amd64`）**：[scripts/package-windows-release.ps1](../scripts/package-windows-release.ps1) 产出独立内核包 `nexus-<ver>-windows-amd64.zip`（含 [windows/install-service.ps1](windows/install-service.ps1)）与桌面端包 `nexus-desktop-<ver>-windows-amd64.zip`（含 `nexus-desktop.exe`、同目录私有 `nexus.exe`、可选 `nexus-tun-helper.exe` 与 `slint_cpp.dll`）。
- **Shell 自动补全**：[completions/nexus.bash](completions/nexus.bash)、[completions/_nexus](completions/_nexus)、[completions/nexus.fish](completions/nexus.fish)。
- **CI 与全平台正式发布**：见 [.github/workflows/ci-cross-platform.yml](../.github/workflows/ci-cross-platform.yml) 与 [.github/workflows/release.yml](../.github/workflows/release.yml)（`v*` 标签或手动触发，统一发布全平台 PGO 内核、全部 GUI 产物、Linux `.deb`/`.rpm`/`.pkg.tar.zst`、Android `arm64-v8a` APK、Web Dashboard 与合并 `SHA256SUMS`）。
