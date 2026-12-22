# 第三方依赖的 C++ Modules 封装与导出

所有第三方依赖的模块封装源文件统一存放在 `3rdparty/modules/`，`src/` 仅保存项目自有源码。核心采用 **Clang（`llvm@23.1.6`，macOS/iOS 固定 `llvm@23.1.3`）+ 静态链接 `libc++` + C++26 Modules** 构建，第三方桥接模块统一采用无前缀裸模块名与同名命名空间：`glaze`、`capy`、`corosio`、`boringssl`、`blake3`、`nghttp2`、`ngtcp2`、`nghttp3` 以及上游原生模块 `proxy.v4`。依赖锁定与构建入口见[mcpp 工作区](mcpp-workspace.md)。

## 1. 模块层次与依赖方向

```text
业务模块                                      第三方模块                 mcpp-index 包
config / policy（配置与规则适配） ───────────> glaze     ──> glaze-kdl
functional / relay-runtime       ───────────> proxy.v4  ──> proxy
net / relay / dns                ───────────> capy / corosio
crypto                           ───────────> boringssl ──> boringssl-crypto
shadowsocks / state              ───────────> blake3    ──> blake3
http2（可选）                    ───────────> nghttp2   ──> nghttp2
quic（quic-native / http3-core） ───────────> ngtcp2 / nghttp3
```

箭头仅表示编译依赖方向，不代表业务层需要公开重导出第三方接口：
- 规则语义模型不依赖 `glaze`；HTTP 公共模型不暴露 `nghttp2` 句柄；网络与协议公共接口仅导出 Nexus 自有契约，第三方模块仅在实现层导入。
- 仅当某业务模块有意将下层类型纳入自身公共契约时才使用 `export import ...;`；普通 `import` 不向下游消费者传播符号。

## 2. 各第三方模块导出与消费边界

| 命名模块 | 导出内容 | 消费与隔离边界 |
| --- | --- | --- |
| `glaze` | `read_kdl`、`write_kdl`、`read_beve_at`、`write_beve`、`Context` 等（`GLZ_REFLECTION26 = 0`） | 由 `config` / `policy` 封装 Nexus schema 与校验，不向外泄漏 Glaze 头文件 |
| `proxy.v4` | 上游 `proxy/v4/proxy.ixx` 原生导出 `pro::facade_builder`、`pro::proxy`、`make_proxy_inplace` 等 | 由 `functional` 与运行时内部契约使用；需展开 `PRO_DEF_*` 宏的单元在 global module fragment 包含 `proxy/proxy_macros.h` |
| `capy` / `corosio` | `task`、`when_all` / `when_any`、`async_event`、`async_waker`、`BoundWake`、`IntrusiveWorkNode`、`read` / `write`、`this_coro::environment`、`quitter`、`io_context`、`connect`、`tcp_socket`、`udp_socket`、`socket_option::no_delay` / `linger`、`signal_set`、`delay` / `timeout` 等（覆盖 Linux `uring`/`epoll`、Darwin `kqueue`、Windows `iocp`） | `protocols`、`dns`、`relay-runtime` 均通过命名模块交互，零原始头文件泄漏 |
| `boringssl` | AEAD、摘要/MAC、HKDF、X25519 / ECDHE / RSA-PSS / ECDSA / Ed25519、ML-KEM-768、ML-DSA、RAND、X.509 与 `scrypt` 原语（含栈分配初始化原语 `EVP_AEAD_CTX_init`、`CBB_init_fixed` 与 RAII 栈包装 `ScopedEVP_AEAD_CTX`、`ScopedEVP_MD_CTX`、`ScopedHMAC_CTX`、`ScopedCBB`） | 仅由 `crypto`（及底层适配）导入并封装为 RAII + `std::expected` 接口，绝不向业务公共接口暴露裸句柄 |
| `blake3` | 官方 BLAKE3 增量摘要与 `derive_key` 接口 | 供 `shadowsocks`（SS-2022）与 `state` 完整性校验使用 |
| `nghttp2` | 固定 `libnghttp2 1.72.0` 的 session、callbacks、帧提交及内存收发（`mem_recv2` / `mem_send2`） | 仅在开启 `http2*` 特性时编译，由 `http2` 适配层转换事件与内存预算 |
| `ngtcp2` / `nghttp3` | `scripts/mcpp-quic-modules.py` 按 `3rdparty/quic-boundary.json` 从固定 C 头生成的跨平台无文本包含模块 | 分别由 `quic-native` / `http3-core` 门控，不引入上游示例或第三方 TLS helper，详见[QUIC 依赖边界](quic-dependencies.md) |

## 3. 封装约定与典型结构

### Global Module Fragment 与显式选择性导出

第三方 C/C++ 头文件严格放在 `module;` 后的 global module fragment 中，随后通过 `export namespace <name>` 内的显式 `using` 仅导出所需声明，绝不使用 `export { #include ... }` 或导出整个第三方命名空间：

```cpp
// 3rdparty/modules/glaze.cppm 节选示意
module;
#include <glaze/kdl.hpp>
#include <glaze/beve.hpp>

export module glaze;

export namespace glaze {
    using ::glz::read_kdl;
    using ::glz::write_kdl;
    using ::glz::read_beve_at;
    using ::glz::write_beve;
}
```

对于 C 兼容库（如 `boringssl` 与 `nghttp2`），遵守上游头文件自带的 C linkage 声明，不为含 C++ 片段的头文件盲目外包 `extern "C"`：

```cpp
// 3rdparty/modules/boringssl.cppm 节选示意
module;
#include <openssl/aead.h>

export module boringssl;

export namespace boringssl {
    using ::EVP_AEAD;
    using ::EVP_AEAD_CTX;
    using ::EVP_aead_aes_128_gcm;
    using ::EVP_AEAD_CTX_init;
    using ::EVP_AEAD_CTX_cleanup;
    using ::EVP_AEAD_CTX_seal;
    using ::EVP_AEAD_CTX_open;
    // 以及 RAII 栈包装 ScopedEVP_AEAD_CTX / ScopedEVP_MD_CTX / ScopedHMAC_CTX / ScopedCBB
}
```

### 宏与预处理边界

命名模块导入不会向调用方传播宏定义：
- 需要使用 `PRO_DEF_*` 等上游宏的模块单元，须在自身 global module fragment 中显式包含最小宏头文件；对稳定项目契约，优先在模块内直接定义并导出具名 C++ 类型，使下游消费者零 `#include`。
- 宏常量仅在语义、类型与跨平台配置均明确后转换为 `inline constexpr` C++ 常量导出。

### 静态链接与资源语义

- 模块 BMI 仅携带编译期声明，不替代静态库链接输入；`mcpp.toml` 包依赖负责传递 `libcrypto`、`libnghttp2`、`libngtcp2`、`libnghttp3`、`libblake3` 及系统库链接要求。
- 模块导出不自动赋予底层 C API 资源安全保障：适配层负责 RAII 释放配对、错误码到 `std::expected` 转换、密钥 `cleanse` 以及 `nghttp2_session_mem_send2` 等短生命周期输出缓冲的及时拷贝与背压管理。

## 4. 持续验收纪律

1. **独立模块消费**：所有业务与测试消费者仅经命名模块导入所需表面，并由 `nexus-net-core-consumer` 与各子包单测验证跨 TU 类型身份、CPO 导出与协程帧对齐。
2. **依赖与裁剪审计**：通过 `mcpp --locked` 与 `tests/mcpp_sidecar_isolation.py` 核验特性裁剪（例如未开启 `http2`/`quic` 时不链接对应库；全仓任何构建均不引入第三方 `libssl` 或系统 OpenSSL）。
3. **增量重建回归**：接口或依赖补丁调整后运行 `python3 tests/mcpp_module_incremental.py` 验证模块增量重建与空构建；BMI 绑定具体工具链与编译配置，不跨编译器版本复用。
