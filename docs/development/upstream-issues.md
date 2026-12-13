# 上游问题与补丁边界

本文件记录 Nexus 在固定工具链（Clang `llvm@23.1.6`，macOS/iOS 固定 `llvm@23.1.3`；静态 `libc++` + C++26 Modules）下针对第三方依赖保留的精确补丁、背景原因及升级复查要点。具体上游源码版本与校验和以 `3rdparty/mcpp-index/` 及 `mcpp.lock` 为准。

## 现保留上游补丁清单

| 补丁文件 | 目标依赖 | 目的与边界 |
| --- | --- | --- |
| [capy/mcpp-exact.patch](../../3rdparty/patches/capy/mcpp-exact.patch) | Capy `0.2.23` | ① 将缓冲 CPO（`buffer_sequence_begin`、`buffer_sequence_end`、`buffer_size`、`buffer_empty`、`buffer_copy`、`buffers_front`）改为具名函数对象类型与 `inline constexpr`，支持在 C++26 命名模块中导出而不暴露 TU-local 匿名类型；② 在 `ConstBufferSequence` 约束中将 `std::copy_constructible<T>` 置于 `requires(T const& t) { buffer_sequence_begin(t)... }` 之后，避免 Corosio `detail::buffer_param` 受约束转换构造函数在 Clang 23 C++26 下触发自依赖概念递归。 |
| [corosio/mcpp-exact.patch](../../3rdparty/patches/corosio/mcpp-exact.patch) | Corosio `0.3.24` | ① 将 `thread_local_ptr<T>::ptr_` 改为类内 `inline static`，避免跨模块实现单元链接重复定义；② 将 `io_uring` 4 类 socket 的单槽 `wait_op_` 拆分为 `wait_rd_`/`wait_wr_`/`wait_er_`，避免 kTLS 等场景并发 `wait(read)` 与 `wait(write)` 互覆死锁（原 0 字节 UDP 发送补丁已于上游 `91f68f0c2a` / #455 吸收移除）。 |
| [boringssl/mcpp-exact.patch](../../3rdparty/patches/boringssl/mcpp-exact.patch) | BoringSSL `libcrypto`（`0.1.11`） | 在 `x509_pubkey_changed` 清理不支持的 SPKI 算法错误时保留本地内存分配失败错误码（`ERR_R_MALLOC_FAILURE`），确保调用方能够区分不支持算法与本地分配失败。 |
| [proxy/mcpp-exact.patch](../../3rdparty/patches/proxy/mcpp-exact.patch) | ngcpp/proxy `4.1.0` | 在 Clang + MSVC ABI（`defined(__clang__) && defined(_MSC_VER)`）下：① 为 `reflection_meta`、`inplace_ptr` 与 `alloc_aware` 的空非 final 类型改用 `__declspec(empty_bases)` EBO 继承，规避 `llvm/llvm-project#143245` 对基类 `[[msvc::no_unique_address]]` 的布局计算错误；② 在 `proxy_macros.h` 关闭 `PRO4D_DEBUG`（仅用于在未定义 `NDEBUG` 时保留 `&accessor::fn` 调试符号），避免跨 C++26 模块的成员函数指针触发 Clang-MSVC `MSInheritanceAttr` 空指针崩溃（`llvm/llvm-project#167638`，归属 `#174067`）。 |
| [ngtcp2/mcpp-exact.patch](../../3rdparty/patches/ngtcp2/mcpp-exact.patch) | ngtcp2 `1.26.0` | 单份合并精确补丁：① 在 `ngtcp2_conn` 内部集成 Hysteria 2 Brutal 拥塞控制器钩子（丢包观察、cwnd 计算、pacing 节奏与运行时切换 `nexus_ngtcp2_set_brutal`）；② 暴露 `nexus_ngtcp2_restart_pmtud`，支持在本地发送返回 `EMSGSIZE` 后重置路径确认 MTU 并重启 PMTUD 探测。 |

## 升级复查要点

1. **Capy 缓冲 CPO 导出**：升级 Capy 时检查上游是否已具名化上述 CPO（`cppalliance/capy#562` / PR `#563`）并通过独立模块消费者验证跨 TU 身份；未具名化则保持补丁。
2. **Corosio 线程局部符号与 `io_uring` 并发等待**：升级 Corosio 时核对 `thread_local_ptr` 是否采用类内 `inline static`（`cppalliance/corosio#487` / PR `#488`）以及 `uring_types.hpp` 是否已将 `wait_op_` 拆分为读写错三槽；并在 `io_uring` 与 `epoll` 双后端下验证双栈 0 字节 UDP/local datagram 送达与错误传播。
3. **BoringSSL SPKI 解析错误传播**：升级 BoringSSL 时核对 `crypto/x509/x_pubkey.cc` 在不支持的算法路径下是否仍会清除分配错误。
4. **ngtcp2 Brutal 与 PMTUD 钩子**：升级 ngtcp2 时复核 `ngtcp2_conn` 内部拥塞控制与 PMTUD 状态结构变更，并复跑 QUIC / Hysteria 2 互通与 PMTUD 回归测试。
5. **增量模块重建回归**：依赖或模块布局变更后，通过 `python3 tests/mcpp_module_incremental.py` 验证跨包模块接口变更的增量重建与空构建。
6. **Clang + MSVC ABI 跨模块成员指针（`llvm/llvm-project#167638`，归属 `#174067`）**：Clang `23.1.6`（`23.1.7` 仍未修）在 `x86_64-pc-windows-msvc` 下对跨模块 `available_externally` 内联/成员函数中的 `&Struct::field` / `&Struct::fn` 会因源模块未序列化 `MSInheritanceAttr` 触发空指针解引用（`0xC0000005`）；所有 `.cppm` 模块接口中的 `std::ranges::*` 投影统一改用 lambda，升级 LLVM 后可用三模块复现用例复测是否已修复。
7. **Clang + MSVC ABI WinEH 协程嵌套 `try/catch`（`llvm/llvm-project#226735`，已提上游修复 PR `#252003`）**：Clang `23.1.6`/`23.1.7` 在 `x86_64-pc-windows-msvc` 下对包含嵌套 `try/catch` 的协程会在 `CoroSplitPass`（`rewritePHIsForCleanupPad`）生成非支配 `.corodispatch` PHI，并在后续 `correlated-propagation`（`LazyValueInfoImpl::solveBlockValueNonLocal`）崩溃；在升级到包含 `#252003` 的 LLVM 前，涉及 `co_await` 的外层 `try` 中禁止再嵌套内层同步 `try/catch`（由 `nexus-no-coro-nested-try` clang-tidy 规则自动拦截），应抽离为 `[[gnu::noinline]] noexcept` 辅助函数。
8. **Clang + MSVC ABI 精简 BMI 菱形模块析构合成崩溃（`llvm/llvm-project#246162`，`main` PR `#248767` 已修）**：Clang `23.1.6`/`23.1.7` 在 `x86_64-pc-windows-msvc` 下默认启用 `-fmodules-reduced-bmi`（通过 `-fmodule-output`），当菱形模块导入隐式合成跨模块成员析构函数（如 `tuic::PacketView::~PacketView` 销毁 `PacketHeader`）时，缺失的 `CXXDestructorDecl*` 会在 `MicrosoftCXXABI::EmitDestructorCall` 触发空指针崩溃；Windows 构建在升级到包含 `#248767` 的 LLVM 24（或若回移至 `23.1.8`）前，统一通过 `dialect_cxxflags` / `cxxflags` 启用 `-fno-modules-reduced-bmi`。
