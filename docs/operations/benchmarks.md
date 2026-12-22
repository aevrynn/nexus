# Nexus 内核性能基准记录

> **记录纪律**：本文档仅记录 **Nexus 独立内核自身** 在当前主线基线下的实机性能、延迟、线程/FD 与内存数据，用于纵向回归跟踪与架构验证，**不记录任何第三方内核的横向对比数据**（更早发布前中间版本快照均保留于 Git 历史）。基准方法与验收纪律见[验证体系与验收准则](../planning/validation.md#4-性能验证准则与压测方法)，并发与数据面设计见[并发与多线程架构](../architecture/concurrency.md)与[性能与资源设计](../architecture/performance.md)。

## 2026-12-22 双后端回环基线

使用 `bc15b862` 的内核源码和 `a9e23203` 的基准脚本。测试机为 i9-13900H，Linux 7.3.9-1-cachyos，回环 MTU 65536，内核与 Python 测试进程共享 CPU 0–11。使用 mcpp 2026.12.22.1、Clang 23.1.6、glibc 和 `profile-linux,tailscale-outbound` 的 release 配置编译，开启 LTO，未使用 PGO。二进制大小为 19,895,640 字节，SHA-256 为 `b827b33909a6e28d0f9aec42f1b89bf54f32cff88756301d810a33c7e242aadc`。

每个后端各跑 3 轮，每轮每个场景串行建立 10 条流，每条流发送 8 MiB 并校验等量回显。第 2 轮交换后端顺序。下表分别取 3 轮吞吐、连接 P50 和 P95 的中位数。测试包含 Python 异步回显端和内容校验开销，不能与 12 月 15 日的多线程压测或旧版 Python 测试直接比较。

| 场景 | epoll 双向 Gbit/s | epoll P50 / P95 毫秒 | io_uring 双向 Gbit/s | io_uring P50 / P95 毫秒 |
| --- | ---: | ---: | ---: | ---: |
| SOCKS5 直连 | 9.26 | 0.250 / 0.394 | 9.18 | 0.242 / 0.380 |
| HTTP CONNECT 直连 | 9.57 | 0.236 / 0.319 | 9.55 | 0.229 / 0.334 |
| mixed SOCKS5 直连 | 9.35 | 0.253 / 0.316 | 9.50 | 0.241 / 0.328 |
| Hysteria 2 | 10.47 | 0.331 / 0.581 | 10.62 | 0.318 / 0.513 |
| TUIC v5 | 10.53 | 0.233 / 0.474 | 11.01 | 0.235 / 0.319 |

所有轮次中，直连进程和 QUIC 两端的 FD 增量均为 0。最终 RSS 的最大值为直连 11.26 MiB、Hysteria 2 客户端 13.98 MiB 和服务端 13.46 MiB、TUIC 客户端 15.48 MiB 和服务端 14.16 MiB。

```bash
for backend in epoll io_uring io_uring epoll epoll io_uring; do
  NEXUS_IO_BACKEND="$backend" taskset -c 0-11 python3 tests/bench_protocols.py \
    --nexus ./nexus --commit "$COMMIT" --payload-mib 8 --iterations 10
done
```

## Linux 发布基准

发布工作流用最终的 Linux x86-64 PGO 内核运行 `tests/release_benchmarks.py`。每个后端测试 SOCKS5 直连、HTTP CONNECT 直连、mixed SOCKS5 直连、Hysteria 2 和 TUIC v5。QUIC 场景分别启动客户端与服务端，先传输 64 KiB 预热连接，再通过 SOCKS5 入口建立新流。每种场景传输两次，每次 2 MiB，逐字节核对回显。

- `benchmark-epoll.json` 和 `benchmark-io_uring.json` 随安装包发布，并列入 `SHA256SUMS`。报告记录构建提交、内核文件 SHA-256、版本、实际后端、编译器和运行环境。报告内的哈希对应解包后的可执行文件。
- 吞吐按收发字节之和计算，计时包括建立连接和校验回显。延迟从打开 TCP 连接算到入口握手完成。两次采样的 P95 等于较慢的一次，仅供快速检查。
- 顶层 RSS 和 FD 记录三个直连入口所在的进程。QUIC 行分别记录两端的进程。脚本异步观察 FD 回落，最多等待 3 秒。任一进程最终 RSS 超过 96 MiB 或 FD 增量超过 8 时检查失败。
- 缺件、实测后端与要求不符、场景不完整、构建标识不一致或数据校验失败都会中断发布。吞吐不设跨机器的固定阈值。

在 Linux x86-64 上使用 Python 3.11 以上版本和 OpenSSL 复现，`COMMIT` 指向二进制对应的提交。

```bash
python3 tests/release_benchmarks.py ./nexus ./reports --commit "$COMMIT"
```

---

## 2026-12-15 — `mcpp 2026.12.13.2` / `capy 0.2.24` / `corosio 0.3.25` / `BoringSSL 0.1.11` / Wave 8–9 全上游对齐（`sing-box` + `Xray-core` + `mihomo`）后复测基线

### 1. 构建与测试环境

| 维度 | 配置 |
| --- | --- |
| 宿主机 CPU | 13th Gen Intel Core i9-13900H（P-Core `0–5` 绑定 Nexus、`6–11` 绑定 6 线程 `SO_REUSEPORT` epoll Sink/Echo 压测桩） |
| 操作系统与内核 | Linux `7.3.8-1-cachyos` (`x86_64`)，回环压测（单流 / 8 并发吞吐各 3s，32 线程 CPS/延迟 3s，排空等待 800 ms 后采 `RssAnon` 与 FD；每组协议使用独立 `unshare -Urn` 网络命名空间隔离 `TIME_WAIT` 端口池） |
| 编译器与标准 | LLVM/Clang `23.1.6`（`mcpp 2026.12.13.2`），`-std=c++26` C++ Modules |
| 构建形态 | 本机 `x86_64-linux-gnu`（glibc 2.44）+ `profile = release`（`opt = "z"`、ThinLTO、`strip`）+ `capy 0.2.24` / `corosio 0.3.25` / `BoringSSL 0.1.11` / `liburing 2.15.0` / `ngtcp2 1.26.0` |
| 二进制体积 | 全量 `profile-linux,tailscale-outbound` 动态 glibc Release 版 **`18.94 MiB`**（`19,863,888` 字节） |

### 2. 全协议实机基线（默认 `workers 4`，仅 Nexus 自身）

| 协议 / 场景 | 单流 (Gbps) | 8 流 (Gbps) | CPS (/s) | P50 / P95 延迟 (ms) | 排空匿名内存 `RssAnon` (MiB) | 排空总 FD |
| --- | --- | --- | --- | --- | --- | --- |
| Direct (SOCKS5, `io_uring`) | **`129.53`** | **`128.45`** | **`16,533`** | **`0.32`** / `12.48` | `4.00` | `27` |
| Direct (SOCKS5, `epoll`) | **`129.46`** | **`131.17`** | **`16,687`** | **`0.32`** / `12.11` | `3.97` | `32` |
| Shadowsocks 2022 (`2022-blake3-aes-128-gcm`) | **`39.53`** | **`58.06`** | `15,133` | **`0.70`** / `13.65` | `17.52` | `66` |
| **SS2022 + `h2mux`**（共享 `mux_outbound_pool`） | **`16.78`** | **`18.96`** | **`15,845`** | **`0.67`** / `11.19` | `15.99` | `98` |
| VLESS + TLS 1.3 | **`42.12`** | **`48.73`** | **`9,778`** | **`3.04`** / **`6.02`** | `18.29` | `54` |
| **VLESS + XHTTP `stream-one`** (H2, `w=1`) | **`15.79`** | **`18.50`** | **`14,611`** | **`1.20`** / **`3.03`** | `10.85` | `36` |
| **VLESS + XHTTP `packet-up`** (H2, `w=1`, 动态环形重组, `sc-min-posts-interval-ms=0`) | **`9.29`** | **`8.20`** | — | — | `16.75` | `44` |
| **VLESS REALITY + `ML-DSA-65` (PQ)** | **`43.19`** | **`58.22`** | **`3,960`** | **`6.99`** / **`18.24`** | `28.63` | `54` |
| **VLESS Encryption (`mlkem768x25519plus` PQ 零 TLS)** | **`19.42`** | **`30.67`** | **`14,349`** | **`1.65`** / **`3.96`** | `17.59` | `54` |
| **VLESS Encryption (PQ) + `FinalMask` HTTP** | **`18.52`** | **`29.05`** | **`14,330`** | **`1.72`** / **`4.26`** | `17.64` | `54` |
| Trojan + TLS 1.3 | **`42.72`** | **`49.56`** | **`9,875`** | **`3.00`** / **`6.12`** | `17.88` | `54` |
| AnyTLS | **`21.59`** | **`37.20`** | **`15,777`** | **`0.69`** / `12.05` | `27.39` | `302` |
| Hysteria 2 (QUIC, 共享 `TransportProfile`) | **`12.45`** | **`18.20`** | **`15,543`** | **`0.80`** / `11.44` | `21.23` | `54` |
| TUIC v5 (QUIC, 无遮罩 GSO 直通) | **`14.26`** | **`21.20`** | **`15,757`** | **`0.68`** / `11.94` | `15.73` | `54` |
| **TUIC v5 + `FinalMask` UDP (`salamander` + `dtls`, `w=1`)** | **`2.37`** | **`2.21`** | **`14,554`** | **`1.10`** / **`4.31`** | `5.96` | `29` |

> **本轮纵向变化要点（对比 2026-12-14 基线）**：
> - 完成 Wave 8（`sing-box@d1abdf6e6` 全能力深度对齐）与 Wave 9（`Xray-core@ea4ba94d` + `mihomo@89c812ba` 协议/嗅探/OS 边界直修）后，全协议核心吞吐、CPS 与延迟均无回退且显著改善：Direct 单流 **`93.00 → 129.53 Gbps`**、P50 **`0.39 → 0.32 ms`**；VLESS + TLS 1.3 单流 **`33.49 → 42.12 Gbps`**、REALITY `ML-DSA-65` **`33.29 / 46.07 → 43.19 / 58.22 Gbps`**；XHTTP `stream-one` **`11.65 / 14.48 → 15.79 / 18.50 Gbps`**、P50 **`1.60 → 1.20 ms`**、`packet-up` **`7.65 / 7.12 → 9.29 / 8.20 Gbps`**；TUIC v5 排空匿名内存 **`19.80 → 15.73 MiB`**、TUIC v5 + FinalMask UDP 单流 **`1.81 → 2.37 Gbps`**。

### 3. 稳态压测、主动路径迁移与事件驱动 VPN 空闲功耗复核

全量 `profile-linux,tailscale-outbound` Release 产物复核结果如下（仅 Nexus 自身）：

| 套件 / 场景 | 核心吞吐 / 验证项 | 延迟、CPU 与内存稳态 | 句柄排空 |
| --- | --- | --- | --- |
| `bench_protocols.py`（8 MiB × 3，Python 单线程桩） | `socks5` `34,460` / `http-connect` `31,604` / `mixed-socks5` `31,714 Mbps` | `P50 0.114–0.235 ms`；`VmRSS 11.14 → 11.52 MiB` | `FD 18 → 18`（**`delta = 0`**） |
| `quic_active_migration.py`（`io_uring` & `epoll`） | Hysteria 2 + TUIC v5 各连续 2 次在途 UDP 换绑切换（零断流、零丢字节） | 双后端 4/4 全通过 | 无句柄泄漏 |
| `soak_handover_stability_e2e.py`（`io_uring`, 15.0s） | `89,041 TCP` + `113,296 UDP` + `743 DNS` + `144 SSE` + `32` 热重载 + `32` 探测 | `VmRSS 13.09 → 14.42 → 14.36 MiB` | `FD 27 → 76 → 27`（**`delta = 0`**） |
| `soak_handover_stability_e2e.py`（`epoll`, 15.0s） | `96,395 TCP` + `121,580 UDP` + `744 DNS` + `144 SSE` + `32` 热重载 + `32` 探测 | `VmRSS 12.65 → 13.91 → 13.91 MiB` | `FD 31 → 79 → 31`（**`delta = 0`**） |
| WireGuard 事件驱动空闲态（`workers 1`, 5.0s 稳态） | 已激活运行态空载仅 **`5.0 次/秒`** 自愿上下文切换（`25 次 / 5.0s`） | **`0.0 ms` CPU**；`RssAnon 1.27 MiB` | `FD 16`（稳态零增长） |
