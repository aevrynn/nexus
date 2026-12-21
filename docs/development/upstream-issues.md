# 上游问题与补丁边界

本文跟踪 Nexus 在固定工具链（Clang `llvm@23.1.6`，macOS/iOS 固定 `llvm@23.1.3`；静态 `libc++` + C++26 Modules）下保留的**本地最小补丁**、**编译器已知上游缺陷与自动门禁**，以及**已随上游修复清零的归档项**。

- 上游源码归档 URL 与 SHA-256 见 `3rdparty/mcpp-index/` 及 `mcpp.lock`。
- 代理 / VPN 内核行为对照（`sing-box` / `sing-tun` / `Xray-core` / `mihomo` / `Tailscale` / `Hysteria 2`）见[多内核上游对照台账](../planning/upstream-parity-watch.md)。

---

## 一、现保留本地补丁（3 份）

除下列 3 份精确补丁外，其余全部第三方依赖（含 `capy 0.2.25`、`corosio 0.3.26`、`glaze-kdl`、`nghttp2`、`nghttp3`、`liburing` 等）均**零本地补丁**直用：

| 补丁文件 | 目标依赖与版本 | 修改边界 | 移除条件 |
| --- | --- | --- | --- |
| [boringssl/mcpp-exact.patch](../../3rdparty/patches/boringssl/mcpp-exact.patch) | `BoringSSL libcrypto` `0.1.12` | 在 `crypto/x509/x_pubkey.cc`（`x509_pubkey_changed`）清理不支持的 SPKI 算法错误时保留 `ERR_R_MALLOC_FAILURE`，使调用方可区分本地 OOM 与不支持算法。 | 上游在 `x509_pubkey_changed` 中不再清空分配失败错误码。 |
| [proxy/mcpp-exact.patch](../../3rdparty/patches/proxy/mcpp-exact.patch) | `ngcpp/proxy` `4.1.0` | 仅在 `defined(__clang__) && defined(_MSC_VER)` 下生效：① 对 `reflection_meta` / `inplace_ptr` / `alloc_aware` 的空非 `final` 基类改用 `__declspec(empty_bases)` EBO，规避 `llvm#143245`；② 关闭 `PRO4D_DEBUG` 避免 `&accessor::fn` 跨模块触发 `llvm#167638`。 | Windows Clang 工具链包含 `llvm#143245` 与 `llvm#167638` 两项修复（或上游 `proxy` 原生内置对应兼容）。 |
| [ngtcp2/mcpp-exact.patch](../../3rdparty/patches/ngtcp2/mcpp-exact.patch) | `ngtcp2` `1.26.0` | 项目专属扩展：① 在 `ngtcp2_conn` 内置 Hysteria 2 Brutal 拥塞控制钩子与运行时切换 `nexus_ngtcp2_set_brutal`；② 暴露 `nexus_ngtcp2_restart_pmtud`，支持 `EMSGSIZE` 后重置路径确认 MTU 并重启 PMTUD。 | 长期自持扩展（非上游缺陷）；每次升级 `ngtcp2` 时同步 rebase 并跑通 QUIC / Hy2 回归。 |

---

### mcpp 构建工具

[mcpp #1115](https://github.com/mcpp-community/mcpp/issues/1115) 记录了 Windows 路径查询丢失盘符的问题。`2026.12.20.2` 在 Nexus 的严格构建中仍可复现。[构建脚本](../../scripts/mcpp-windows-ci.py) 只在所有降级诊断都匹配该问题时去掉 `--strict` 重试一次，其他错误直接失败。[2026-12-21 的 Windows 构建](https://github.com/aevrynn/nexus/actions/runs/50748928034/job/156601332715) 分别报告 132 和 7 次盘符丢失。升级后脚本直接执行原命令，严格冷构建和增量构建都通过后可删除包装脚本及对应测试。

Linux 下 `2026.12.20.2` 的 `mcpp test --no-run --archive` 会把测试程序写成 `0644`。CI 只对该版本恢复归档中测试程序的执行权限。升级后验证解包权限和 13 项桌面测试，再删除修复步骤。[mcpp #1113](https://github.com/mcpp-community/mcpp/issues/1113) 报告了同版本打包加载器丢失执行权限的类似现象。

## 二、Clang + MSVC ABI（Windows）编译器上游缺陷跟踪

下表仅记录直接影响 `x86_64-pc-windows-msvc` + C++26 Modules 的 LLVM/Clang 上游缺陷（状态复核日期：**2026-12-14**）：

| 上游 Issue / PR | 当前状态 | 问题根因 | Nexus 侧规避与自动门禁 | 解除条件 |
| --- | --- | --- | --- | --- |
| [llvm/llvm-project#143245](https://github.com/llvm/llvm-project/issues/143245) | `open` | Clang-MSVC 下基类字段使用 `[[msvc::no_unique_address]]` 时布局计算错误。 | [proxy/mcpp-exact.patch](../../3rdparty/patches/proxy/mcpp-exact.patch) 改用 `__declspec(empty_bases)` EBO 继承。 | 升级至修复 `#143245` 的 LLVM 后移除补丁对应段落。 |
| [llvm/llvm-project#167638](https://github.com/llvm/llvm-project/issues/167638)（归属 [#174067](https://github.com/llvm/llvm-project/issues/174067)） | `open` | 跨 C++26 模块的 `available_externally` 内联/成员函数使用 `&Struct::field` / `&Struct::fn` 时，源模块未序列化 `MSInheritanceAttr` 导致 Clang-MSVC 空指针崩溃（`0xC0000005`）。 | ① `.cppm` 中 `std::ranges::*` 投影统一使用 lambda，由 `nexus-tidy` 规则 **`nexus-no-cross-module-member-ptr`** 自动拦截；② `proxy` 补丁关闭 `PRO4D_DEBUG`。 | 升级至修复 `#167638` 的 LLVM 后用三模块复现用例验证并移除规避。 |
| [llvm/llvm-project#226735](https://github.com/llvm/llvm-project/issues/226735) · 修复 PR [#252003](https://github.com/llvm/llvm-project/pull/252003) | `open`（PR 审阅中） | WinEH 协程含嵌套 `try/catch` 时，`CoroSplitPass`（`rewritePHIsForCleanupPad`）生成非支配 `.corodispatch` PHI，在后续 `correlated-propagation` 崩溃。 | 含 `co_await` 的外层 `try` 内禁止嵌套同步 `try/catch`（拆为 `[[gnu::noinline]] noexcept` 辅助函数），由 `nexus-tidy` 规则 **`nexus-no-coro-nested-try`** 自动拦截。 | `#252003` 合并并升级至包含该修复的 LLVM 版本。 |
| [llvm/llvm-project#246162](https://github.com/llvm/llvm-project/issues/246162) · 修复 PR [#248767](https://github.com/llvm/llvm-project/pull/248767) | `closed`（`main` 已合入，待发布） | `-fmodules-reduced-bmi` 在菱形模块导入隐式合成跨模块成员析构函数时缺失 `CXXDestructorDecl*`，触发 `MicrosoftCXXABI::EmitDestructorCall` 空指针崩溃。 | Windows 构建通过 `mcpp/windows-x64/mcpp.toml`、`desktop/mcpp.toml` 与 `scripts/build-core-pgo.ps1` 启用 `-fno-modules-reduced-bmi`。 | 升级至 LLVM 24（或含 `#248767` 回移的 `23.1.8+`）后恢复默认 reduced BMI。 |

---

## 三、已随上游吸收清零的历史补丁与问题

| 上游仓库与追踪单 | 解决版本 / 提交 | 清理结果 |
| --- | --- | --- |
| `cppalliance/capy`：[#562](https://github.com/cppalliance/capy/issues/562) / [#563](https://github.com/cppalliance/capy/pull/563) | `capy 0.2.24`（`a93423ac` 缓冲 CPO 具名化 + `e65fb9b7` `ConstBufferSequence` 约束顺序） | 删除全部 `3rdparty/patches/capy/`，实现 **Capy 零本地补丁**。 |
| `cppalliance/corosio` 的 `io_uring` 并发等待 | `corosio 0.3.26`（[1c39df617a](https://github.com/cppalliance/corosio/commit/1c39df617a)） | 上游 `uring_wait_slots` 为 TCP、UDP、本地流和本地数据报套接字分开管理读、写、错误等待。移除最后一份 Corosio 补丁，双后端回归见 [tests/io.cpp](../../tests/io.cpp)。 |
| `cppalliance/corosio`：[#487](https://github.com/cppalliance/corosio/issues/487) / [#488](https://github.com/cppalliance/corosio/pull/488) | `corosio 0.3.25`（`9ca7f4e0` 原生 `thread_local` 替换 `thread_local_ptr`） | 从 `corosio/mcpp-exact.patch` 删除 `thread_local_ptr` 补丁段。 |
| `cppalliance/corosio`：#455 | `corosio 0.3.24+`（`91f68f0c2a` 0 字节 UDP 发送修复） | 从 `corosio/mcpp-exact.patch` 删除 0 字节 UDP 发送补丁段。 |
| `mcpp-community/mcpp`：[#527](https://github.com/mcpp-community/mcpp/issues/527)、[#1063](https://github.com/mcpp-community/mcpp/issues/1063) | `mcpp 2026.12.13.2` | 解决 `build.mcpp` 宿主模式与 `mcpp.lock` 补丁路径归一化（仓库零本机绝对路径）。 |

---

## 四、依赖与工具链升级复查清单

每次升级第三方依赖或 LLVM 工具链时，按以下清单逐项复验：

1. **检查可删除补丁**：对照上表第一、二节核对目标版本是否已吸收对应修复，能删则删，保持零冗余补丁。
2. **模块与跨 TU 身份回归**：执行 `python3 tests/mcpp_module_incremental.py` 与 `python3 tests/mcpp_sidecar_isolation.py`，验证跨包模块接口变更的增量重建与 Layer 2/3 零耦合。
3. **关键数据面回归**：升级 `corosio` 后验证 `io_uring` / `epoll` 双后端并发 `wait(read)`/`wait(write)` 与 0 字节 datagram；升级 `ngtcp2` 后复跑 `tests/quic_active_migration.py` 与 Hysteria 2 / TUIC 回归。
4. **AST 门禁联动**：升级 LLVM 解除某条 Clang-MSVC 缺陷后，同步评估精简 `tools/nexus-tidy/` 对应编译器护栏规则并更新本文档。
