# Nexus 内核性能基准记录

> **记录纪律**：本文档仅记录 **Nexus 独立内核自身** 在当前主线基线下的实机性能、延迟、线程/FD 与内存数据，用于纵向回归跟踪与架构验证，**不记录任何第三方内核的横向对比数据**（更早发布前中间版本快照均保留于 Git 历史）。基准方法与验收纪律见[验证体系与验收准则](../planning/validation.md#4-性能验证准则与压测方法)，并发与数据面设计见[并发与多线程架构](../architecture/concurrency.md)与[性能与资源设计](../architecture/performance.md)。

---

## 2026-12-13 — `mcpp 2026.12.13.2` / `capy 0.2.23` / `corosio 0.3.24` / `BoringSSL 0.1.11` / 协议零横向耦合与去重后全协议基线

### 1. 构建与测试环境

| 维度 | 配置 |
| --- | --- |
| 宿主机 CPU | 13th Gen Intel Core i9-13900H（P-Core `0–5` 绑定 Nexus、`6–11` 绑定 6 线程 `SO_REUSEPORT` epoll Sink/Echo 压测桩） |
| 操作系统与内核 | Linux `7.3.8-1-cachyos` (`x86_64`)，回环压测（单流 / 8 并发吞吐各 3s，32 线程 CPS/延迟 3s，排空等待 800 ms 后采 `RssAnon` 与 FD；每组协议使用独立 `unshare -Urn` 网络命名空间隔离 `TIME_WAIT` 端口池） |
| 编译器与标准 | LLVM/Clang `23.1.6`（`mcpp 2026.12.13.2`），`-std=c++26` C++ Modules |
| 构建形态 | 本机 `x86_64-linux-gnu`（glibc 2.44）+ `profile = release`（`opt = "z"`、ThinLTO、`strip`）+ `capy 0.2.23` / `corosio 0.3.24` / `BoringSSL 0.1.11` / `liburing 2.15.0` / `ngtcp2 1.26.0` |
| 二进制体积 | 全量 `profile-linux,tailscale-outbound` 动态 glibc Release 版 **`18.17 MiB`**（`19,050,968` 字节） |

### 2. 全协议含后量子、`FinalMask` 与去重 `h2mux` 实机基线（`workers 4`，仅 Nexus 自身）

| 协议 / 场景 | 单流 (Gbps) | 8 流 (Gbps) | CPS (/s) | P50 / P95 延迟 (ms) | 排空匿名内存 `RssAnon` (MiB) | 排空总 FD |
| --- | --- | --- | --- | --- | --- | --- |
| Direct (SOCKS5, `io_uring`) | **`73.65`** | **`118.86`** | `15,917` | `0.56` / `12.23` | `4.12` | `24` |
| Direct (SOCKS5, `epoll`) | **`73.00`** | **`114.98`** | `15,773` | `0.56` / `12.77` | `3.59` | `29` |
| Shadowsocks 2022 (`2022-blake3-aes-128-gcm`) | **`26.88`** | **`44.42`** | `14,975` | `0.94` / `11.85` | `17.34` | `60` |
| **SS2022 + `h2mux`**（共享 `mux_outbound_pool`） | **`12.69`** | **`21.74`** | **`16,011`** | **`0.63`** / `12.17` | `17.39` | `92` |
| VLESS + TLS 1.3 | **`28.06`** | **`49.10`** | `8,519` | `3.53` / `6.89` | `17.90` | `48` |
| **VLESS REALITY + `ML-DSA-65` (PQ)** | **`35.32`** | **`52.21`** | **`3,238`** | `8.44` / `22.61` | `25.87` | `48` |
| **VLESS Encryption (`mlkem768x25519plus` PQ 零 TLS)** | **`14.29`** | **`30.12`** | **`14,367`** | **`1.66`** / `4.01` | `15.24` | `48` |
| **VLESS Encryption (PQ) + `FinalMask` HTTP** | **`14.19`** | **`27.13`** | **`14,348`** | **`1.70`** / `4.16` | `16.73` | `48` |
| Trojan + TLS 1.3 | **`34.40`** | **`54.31`** | **`9,520`** | **`3.15`** / `6.22` | `17.96` | `48` |
| AnyTLS | `16.58` | **`31.79`** | **`15,973`** | **`0.64`** / `11.77` | `25.48` | `302` |
| Hysteria 2 (QUIC, 共享 `TransportProfile`) | `10.24` | **`19.36`** | **`15,596`** | **`0.78`** / `11.48` | `19.43` | `48` |
| TUIC v5 (QUIC, 无遮罩 GSO 直通) | **`11.71`** | **`20.76`** | **`15,814`** | **`0.66`** / `11.96` | `17.87` | `48` |
| **TUIC v5 + `FinalMask` UDP (`salamander` + `dtls`, `w=1`)** | **`1.50`** | **`1.57`** | **`14,182`** | `1.65` / `4.52` | `6.14` | `23` |

### 3. 全 QUIC 主动路径迁移、Tailscale Detour 与热路径 `FlatHashMap` 收敛后复核（`0c3ecea7`）

在引入 MASQUE / Naive H3 / XHTTP H3 主动 QUIC 路径迁移与 H3 TLS Ticket 复用、Tailscale 端点全模式 `detour` 以及全仓剩余热路径 `FlatHashMap` 收敛后，全量 `profile-linux,tailscale-outbound` Release 产物复核结果如下（仅 Nexus 自身）：

| 套件 / 后端 | 核心吞吐 / 验证项 | 延迟与内存稳态 | 句柄排空 |
| --- | --- | --- | --- |
| `bench_protocols.py`（8 MiB × 3） | `socks5` **`24,947`** / `http-connect` **`15,266`** / `mixed-socks5` **`14,160 Mbps`** | `P50 0.249–0.477 ms`；`VmRSS 11.11 → 11.29 MiB` | `FD 15 → 15`（**`delta = 0`**） |
| `quic_active_migration.py`（`epoll` & `io_uring`） | Hysteria 2 + TUIC v5 各连续 2 次在途 UDP 换绑切换（零断流、零丢字节） | 双后端 4/4 全通过 | 无句柄泄漏 |
| `soak_handover_stability_e2e.py`（`io_uring`, 15.0s） | `57,264 TCP` + `74,040 UDP` + `739 DNS` + `144 SSE` + `32` 热重载 + `32` 探测 | `VmRSS 13.18 → 14.42 → 14.34 MiB` | `FD 24 → 70 → 24`（**`delta = 0`**） |
| `soak_handover_stability_e2e.py`（`epoll`, 15.0s） | `65,526 TCP` + `84,396 UDP` + `741 DNS` + `144 SSE` + `32` 热重载 + `32` 探测 | `VmRSS 13.16 → 14.44 → 14.35 MiB` | `FD 28 → 75 → 28`（**`delta = 0`**） |
