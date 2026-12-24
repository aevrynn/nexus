# 依赖与技术选型

所有 C++ 第三方依赖均通过 `3rdparty/mcpp-index/`、`3rdparty/patches/` 与 `mcpp.lock` 固定源码归档、SHA-256 校验和及精确补丁，核心统一在 **Clang（`llvm@23.1.6`，macOS/iOS 固定 `llvm@23.1.3`）+ 静态 `libc++` + C++26 Modules** 下离线构建（Linux 桌面端为匹配预编译 Slint SDK 使用 `libstdc++`）。

## 配置与规则集编码：glaze-kdl

- **来源**：[aevrynn/glaze-kdl](https://github.com/aevrynn/glaze-kdl)（本地包版本 `0.1.3`，固定提交 [`10fd59f5`](https://github.com/aevrynn/glaze-kdl/commit/10fd59f5c72a1669660bb1334d3fa4f68f4cddf9)，配方位于 `3rdparty/mcpp-index/pkgs/g/glaze-kdl.lua`）。
- **职责**：提供 KDL 2.0 解析能力与 BEVE 二进制编解码底层接口，支撑主配置解析及 KDL/BEVE 规则集双向语义转换。
- **约束**：固定已验证提交与归档校验和，关闭实验静态反射开关（`GLZ_REFLECTION26 = 0`），不自动替换为上游浮动分支。规则集封装与转换约束见[规则集格式](../architecture/rule-set-format.md)与[规则集转换](../configuration/rule-sets.md)。

## 运行时多态抽象：ngcpp/proxy

- **来源**：[ngcpp/proxy](https://github.com/ngcpp/proxy)（`4.1.0`，recipe：`3rdparty/mcpp-index/pkgs/p/proxy.lua`）。
- **职责**：通过无侵入式 `proxy.v4` facade 表达项目自有动态多态接口，并作为 `functional::move_only_function` / `functional::copyable_function` 的底层支撑。
- **约束**：固定完整 commit SHA 归档，通过命名模块导出，不追随浮动 `HEAD`；明确区分值所有权与借用 facade 的生命周期。

## 协程与异步 I/O：cppalliance/corosio 与 capy

- **来源**：[cppalliance/corosio](https://github.com/cppalliance/corosio)（`0.3.28`，零补丁）与 [cppalliance/capy](https://github.com/cppalliance/capy)（`0.2.26`，零补丁）。
- **职责**：提供跨平台 C++ 协程任务模型（`capy::task`、`capy::run_sync`/`sync_context`/`immediate`）、事件循环、定时器与异步网络原语（Linux 支持静态 `liburing 2.15.0` 的 `io_uring` 与 `epoll` 双后端，运行期默认自动探测 `io_uring -> epoll` 回退）。
- 仅引入 I/O 与协程核心。Corosio 原生支持在同一套接字上并发等待读、写与错误事件，见[上游问题与补丁边界](../development/upstream-issues.md)。

## 密码学原语：BoringSSL libcrypto 与独立辅助原语

- **BoringSSL `libcrypto`**（`0.1.15`，含 P-384 `nistz` 汇编加速，recipe：`3rdparty/mcpp-index/pkgs/b/boringssl-crypto.lua`）：按[决策 0007](../decisions/0007-boringssl-libcrypto-and-ktls.md)，仅构建并静态链接 `crypto` 原语目标，为自研 TLS 1.3 状态机、证书校验、QUIC 加密、REALITY 及各类代理协议提供加解密、摘要、密钥交换与随机数能力；严格不编译、不链接 `libssl` 或任何系统 OpenSSL。
- **独立轻量原语与静态压缩 / `liburing`**（全部位于自有 `3rdparty/mcpp-index/pkgs/`）：
  - `zlib`（`1.4.0`，`3rdparty/mcpp-index/pkgs/z/zlib.lua`）、`brotli`（`1.2.1`，`3rdparty/mcpp-index/pkgs/b/brotli.lua`）与 `zstd`（`1.6.0`，`3rdparty/mcpp-index/pkgs/z/zstd.lua`）：全平台静态源码编译，支撑 SRS 规则集与 RFC 8879 TLS 证书压缩。
  - `liburing`（`2.15.0`，`3rdparty/mcpp-index/pkgs/l/liburing.lua`）：Linux（glibc 与 musl）静态源码编译，支撑 `io_uring` 异步 I/O 与 Multishot Buffer Ring。
  - `BLAKE3`（`1.8.10`，`3rdparty/mcpp-index/pkgs/b/blake3.lua`）：用于 Shadowsocks 2022 密钥派生与数据完整性校验。
  - `argon2`（`20190702`，`3rdparty/mcpp-index/pkgs/a/argon2.lua`）：用于口令派生原语。
  - `beman-inplace-vector`（`0.1.1`，`3rdparty/mcpp-index/pkgs/b/beman-inplace-vector.lua`）：支撑 `containers::inplace_vector<T, N>`。
  - `mimalloc`（`3.7.3`，`3rdparty/mcpp-index/pkgs/m/mimalloc.lua`）：用于静态 Linux musl 发行产物的高性能内存分配。

## HTTP/1.1、HTTP/2 与 QUIC / HTTP/3 核心

- **HTTP/1.1 与 HTTPS**：HTTP/1.1 解析与状态机完全自研，HTTPS 由自研 HTTP 与自研 TLS 组合构成。
- **HTTP/2**：采用无网络 I/O 的 [nghttp2](https://github.com/nghttp2/nghttp2)（`1.72.0`）静态核心库，支撑 gRPC、H2Mux、Naive H2、XHTTP H2、DoH2 与 `http-client-h2`，不引入其工具/示例及其附带 TLS/事件循环依赖。详见[HTTP 架构](../architecture/http.md)。
- **QUIC 与 HTTP/3**：采用无网络 I/O 的 [ngtcp2](https://github.com/ngtcp2/ngtcp2)（`1.27.0`）与 [nghttp3](https://github.com/ngtcp2/nghttp3)（`1.20.0`）静态核心库，配合自研 TLS 引擎与共享 UDP 传输层支撑 Hysteria 2（含独立维护的 Brutal 拥塞控制与 PMTUD 重启补丁）、TUIC v5、Naive H3、MASQUE 与 DoQ/DoH3。详见[QUIC 依赖边界](../build/quic-dependencies.md)。

## 桌面端与 Web 控制台外围依赖（与独立内核解耦）

- **SQLite 3**（`3.55.0`，vendored 源码位于 `3rdparty/vendor/sqlite3/`，独立打包为 `desktop/sqlite3/`）：仅由桌面客户端 `nexus-desktop-bridge` 链接用于 Workspace v2 本地存储，独立内核 `nexus` 保持零数据库依赖。
- **Slint C++ SDK**（`1.19.1`，recipe：`3rdparty/mcpp-index/pkgs/s/slint-cpp-sdk.lua`，锁定于 `desktop/mcpp.lock`）：仅导出纯 `extern "C"` Rust FFI，供 `nexus-desktop` GUI 构建。
- **Web Dashboard**（`web/package.json`，经 `pnpm` 构建为预压缩静态资产并由 C++26 `#embed` 内置，零运行时 Node 依赖）：`@elelcode/lit-router`（`^2.1.7`，基于 Navigation API + URLPattern + View Transitions API）、`lit`（`^3.3.3`）、`typescript`（`^7.1.2`）、`vite`（`8.4.5`）。

## 依赖锁定与模块封装规范

1. 每个第三方依赖均在 `3rdparty/mcpp-index/` 中声明固定源码归档 URL、SHA-256 校验和及补丁清单，并经 `mcpp.lock` 锁定，支持离线构建与安全审计。
2. 第三方头文件隔离在专属桥接模块的 global module fragment 中，统一以受控命名模块向内部子系统导出，详见[第三方模块封装](../build/third-party-modules.md)。
3. 上游安全更新通过显式升级固定提交、核验补丁与重跑模块/互通测试闭环跟进。

## 自研范围与排除的依赖

- **核心自研**：用户态 TUN 双栈 TCP/IP/UDP 引擎、TLS 1.3 状态机、uTLS 指纹引擎、REALITY 与 HTTP/1.1 核心均由 Nexus 自研（见[决策 0002](../decisions/0002-self-developed-network-stack.md)）。
- **明确排除**：除静态 BoringSSL `libcrypto` 外，不引入第三方 `libssl`、系统动态 OpenSSL 或其他第三方通用网络栈；不通过传递依赖或可选回退绕过上述边界。详见[TLS 边界](../architecture/tls.md)与[TUN 边界](../architecture/tun.md)。
