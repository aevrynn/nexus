# 第三方依赖与模块封装

## 版本与来源

| 范围 | 核对位置 |
| --- | --- |
| C++ 核心 | [本地索引](../../3rdparty/mcpp-index/pkgs/)中的配方声明归档地址、版本和 SHA-256。[补丁目录](../../3rdparty/patches/)保存精确补丁，[根锁文件](../../mcpp.lock)记录解析结果。 |
| 协议插件 | [随包声明](../../plugins/plugins.toml)记录各库的 SDK 模块和第三方编译依赖。[独立构建脚本](../../scripts/build-protocol-modules.py)读取生成的[源码清单](../../plugins/plugins.list)，通过[工具链脚本](../../scripts/protocol_toolchain.py)使用固定源码和补丁。插件不链接宿主对象。 |
| 桌面 | [桌面锁文件](../../desktop/mcpp.lock)固定 [Slint SDK](../../3rdparty/mcpp-index/pkgs/s/slint-cpp-sdk.lua) 等依赖。[SQLite 源码](../../3rdparty/vendor/sqlite3/README.md)单独维护，仅供桌面桥接层保存工作区。 |
| Web | [包清单](../../web/package.json)声明依赖，[pnpm 锁文件](../../web/pnpm-lock.yaml)固定版本。构建后预压缩静态资源，通过 `#embed` 打包进管理工具 `nxd`，运行时无需 Node.js。 |

升级时固定发布归档或完整提交，核对摘要和[上游补丁状态](../development/upstream-issues.md)，更新受影响的锁文件。工具链和构建步骤见 [mcpp 工作区](mcpp-workspace.md)。

## 模块与职责

[桥接模块](../../3rdparty/modules/)封装第三方接口。仅在下层类型属于公共契约时使用 `export import`。规则语义模型独立于 Glaze，HTTP 公共模型隐藏 nghttp2 句柄。TUN 双栈、TLS 状态机、uTLS、REALITY 与 HTTP/1.1 由 Nexus 实现，设计依据见[网络栈决策](../decisions/0002-self-developed-network-stack.md)和 [BoringSSL 边界](../decisions/0007-boringssl-libcrypto-and-ktls.md)。

| 配方 | 用途和边界 |
| --- | --- |
| [glaze-kdl](../../3rdparty/mcpp-index/pkgs/g/glaze-kdl.lua) | `glaze` 模块提供 KDL 2.0 和 BEVE 读写，关闭 `GLZ_REFLECTION26`。`config` 和 `policy` 负责配置校验和[规则集转换](../configuration/rule-sets.md)。 |
| [proxy](../../3rdparty/mcpp-index/pkgs/p/proxy.lua) | 固定上游 `feature/v5` 的提交 `8b8254c3b90aec0186a76142b9ede613d609663d`。借用回调内联单个分发指针。拥有型回调和多操作转发对象使用紧凑元数据策略，按目标类型共享较大的分发表。 |
| [capy](../../3rdparty/mcpp-index/pkgs/c/capy.lua)、[corosio](../../3rdparty/mcpp-index/pkgs/c/corosio.lua)、[liburing](../../3rdparty/mcpp-index/pkgs/l/liburing.lua) | 协程、取消、异步唤醒和套接字。Linux 支持 `io_uring` 和 `epoll`，Darwin 用 `kqueue`，Windows 用 IOCP。`liburing` 仅在 Linux 静态编译。 |
| [boringssl-crypto](../../3rdparty/mcpp-index/pkgs/b/boringssl-crypto.lua) | 宿主通过 `boringssl` 模块使用 `libcrypto` 原语。SSH 插件通过宿主的 `nx_key_services_v1` 复用这些原语。密钥和第三方库对象在创建它们的模块中释放。 |
| [blake3](../../3rdparty/mcpp-index/pkgs/b/blake3.lua)、[argon2](../../3rdparty/mcpp-index/pkgs/a/argon2.lua) | BLAKE3 使用上游 C 实现，在 x86-64 编入 SSE2 后端，在 ARM64 编入 NEON 后端，用于宿主密钥服务和状态完整性校验。Snell 插件使用带符号前缀的 Argon2 进行口令派生。 |
| [zlib](../../3rdparty/mcpp-index/pkgs/z/zlib.lua)、[brotli](../../3rdparty/mcpp-index/pkgs/b/brotli.lua)、[zstd](../../3rdparty/mcpp-index/pkgs/z/zstd.lua) | 静态压缩库，供证书压缩等功能使用。 |
| [beman-inplace-vector](../../3rdparty/mcpp-index/pkgs/b/beman-inplace-vector.lua) | 提供 `containers::inplace_vector` 所用的固定容量容器。Tailscale 插件单独声明同一份头文件依赖。 |
| [nghttp2](../../3rdparty/mcpp-index/pkgs/n/nghttp2.lua) | `http2` 适配层管理会话、帧事件、流控和内存预算。只编译静态协议核心，不引入工具、示例及附带的事件循环。 |
| [ngtcp2](../../3rdparty/mcpp-index/pkgs/n/ngtcp2.lua)、[nghttp3](../../3rdparty/mcpp-index/pkgs/n/nghttp3.lua) | 分别提供 QUIC 和 HTTP/3 的协议核心，特性开关和生成步骤见下节。 |

## QUIC 依赖边界

`quic-native` 选择 ngtcp2，`http3-core` 选择 nghttp3 和变长整数编码。`quic-crypto` 独立提供 Initial 密钥、AEAD 和头保护。单独启用 `hysteria2-core` 不需要这两个 C 库。各协议的可用组合见[支持矩阵](../planning/proxy-kernel-support-matrix.md)。

1. [源码生成脚本](../../scripts/mcpp-quic-sources.py)固定上游版本与 SHA-256，核对归档和 `lib/CMakeLists.txt` 的核心源码清单，生成 Linux、Darwin、Windows 64 位配方。`config.h` 保持包内可见，nghttp3 内的 sfparse 使用私有符号前缀，避免与 nghttp2 冲突。
2. [模块生成脚本](../../scripts/mcpp-quic-modules.py)按[导出清单](../../3rdparty/quic-boundary.json)从相同版本的 C 头生成 `ngtcp2` 和 `nghttp3` 模块。Nexus 管理 UDP I/O、TLS、密码回调和对象生命周期。
3. [ngtcp2 补丁](../../3rdparty/patches/ngtcp2/mcpp-exact.patch)保留两个入口。`nexus_ngtcp2_restart_pmtud` 在本地 MTU 拒绝后降低路径上限并重启探测，`nexus_ngtcp2_set_brutal` 支持 Hysteria 2 的 Brutal 拥塞控制。

## 封装与链接

- 如需引入第三方头文件，在桥接模块的全局模块片段中包含，按需以 `using` 导出声明。遵循上游 C 链接约定。实际示例见 [Glaze](../../3rdparty/modules/glaze.cppm) 和 [BoringSSL](../../3rdparty/modules/boringssl.cppm)。
- 命名模块不传播预处理宏。`PRO_DEF_*` 等上游宏仅在需要展开它们的单元内可见。转换为 `inline constexpr` 前，核对类型、语义和平台差异。
- `mcpp.toml` 声明静态库和系统库的链接依赖。BMI 仅携带编译期声明。适配层负责 RAII 释放、错误转换、密钥清理和临时缓冲的有效期，例如在下一次调用前消费或复制 `nghttp2_session_mem_send2` 的输出并处理背压。

## 升级验证

1. **独立模块消费**：所有业务与测试消费者仅经命名模块导入所需表面，并由 `nexus-net-core-consumer` 与各子包单测验证跨 TU 类型身份、CPO 导出与协程帧对齐。
2. **依赖与裁剪审计**：通过 `mcpp --locked` 与 `tests/mcpp_sidecar_isolation.py` 核验特性裁剪（例如未开启 `http2`/`quic` 时不链接对应库；全仓任何构建均不引入第三方 `libssl` 或系统 OpenSSL）。
3. **增量重建回归**：接口或依赖补丁调整后运行 `python3 tests/mcpp_module_incremental.py` 验证模块增量重建与空构建；BMI 绑定具体工具链与编译配置，不跨编译器版本复用。
