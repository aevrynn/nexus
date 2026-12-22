# Nexus 内核性能基准记录

这里记录 Nexus 独立内核在同类构建下的版本对照。先按[验证准则](../planning/validation.md#按问题选择产物)选择产物，再核对每组测试的负载、计时范围与后端。历史记录中的本地 glibc、普通 CI 静态构建和发布 PGO 构建分开解读。架构说明见[并发与多线程](../architecture/concurrency.md)和[性能与资源设计](../architecture/performance.md)。

## 获取可对照的 CI 内核

从两次成功的[跨平台 CI](../../.github/workflows/ci-cross-platform.yml)下载同名产物。将 `BASE_RUN` 和 `CANDIDATE_RUN` 设置为对应的工作流运行编号。以下命令在仓库根目录执行，校验后用同一份压测程序在同一台机器上交错运行。

```bash
set -eu
for run in "${BASE_RUN:?}" "${CANDIDATE_RUN:?}"; do
  dir="target/benchmarks/ci-$run"
  gh run view "$run" --json headSha,conclusion,url
  gh run download "$run" -n nexus-linux-x86_64-musl-mimalloc -D "$dir"
  (cd "$dir" && sha256sum -c SHA256SUMS && chmod +x nexus && ./nexus --version --json)
done
```

只比较两份完整内核 `nexus`。记录各自的提交、SHA-256 和实际后端。发布包的验证使用[发布工作流](../../.github/workflows/release.yml)生成的 PGO 内核与配套报告。

## 2026-12-22 Linux 原生单流与并发基线

### 如何读这组数据

本组使用 `native-v1`。C++ 压测端在独立线程中发送和校验数据，Python 负责进程、证书、超时与资源检查。裸 TCP 行不经过 Nexus，用来观测压测端与本机网络栈的上限。本组与下方 Python 脚本的负载、计时和 CPU 亲和性均不同，不能直接换算。

- 每个方向、每种并发数各传输 **合计 1 GiB**。单流传 1 GiB，8 流各传 128 MiB。每条流先握手、双向确认就绪并预热 1 MiB。所有线程同步开始计时，最后一条流校验完成后停止计时。每 64 KiB 校验序号和完整内容，任何失败都会丢弃整次结果。
- CPS 采用 32 个并发线程建立 2048 条连接。每条都必须通过端到端的单字节往返。P50 和 P95 计至该往返完成，CPS 还包含关闭两端套接字的时间。QUIC 测的是已有会话上建立 TCP 代理流的速率。
- CPU 开销取同一计时窗口内 Nexus 的进程 CPU 时间，包含全部工作线程，QUIC 汇总客户端与服务端，排除压测进程。每 GiB 的 CPU 毫秒数越少越好，JSON 另存各进程纳秒数和平均占用核数。

### 复现

在 Linux x86-64 上使用 Python 3.11+、OpenSSL、G++ 和 taskset。示例把 Nexus 放在 CPU 0–5，压测端放在 6–11。应根据实际物理核拓扑分配两组 CPU。

```bash
mkdir -p target/benchmarks
g++ -std=c++20 -O3 -pthread tests/bench/loopback.cpp -o target/benchmarks/nexus-load
for backend in epoll io_uring; do
  NEXUS_IO_BACKEND="$backend" taskset -c 0-5 python3 tests/bench_native.py \
    --nexus ./nexus --load target/benchmarks/nexus-load --load-cpus 6-11 \
    --mib 1024 --connections 2048 > "target/benchmarks/native-$backend.json"
done
```

### 测试结果

测试机为 i9-13900H，Linux 7.3.9-1-cachyos，回环 MTU 65536。使用 G++ 16.2.1 编译压测端。内核为 Clang 23.1.6 编译的 x86-64 glibc Release，启用 LTO、`profile-linux,tailscale-outbound`，未使用 PGO。对照内核为下文的 `9efb171f`，本次内核为 `dbfd36b0`，SHA-256 为 `cb78d1c15c6c24ed66db11ff1ae235d4da8610d6311702daefd9ac694995158c`。

每个后端的 Hy2 新旧版各测 6 轮，每轮交换后端及新旧版顺序。裸 TCP、SOCKS5 和 TUIC 使用本次内核各测 3 轮。下表为每项指标的中位数。吞吐单位为 Gbit/s，CPU 列按单流上传、单流下载、8 流上传、8 流下载排列。

| 后端 | 场景 | 单流上传 | 单流下载 | 8 流上传 | 8 流下载 | CPS | 就绪 P50 / P95 毫秒 | CPU 毫秒/GiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| epoll | 裸 TCP | 68.52 | 76.36 | 160.43 | 155.42 | 149471 | 0.024 / 0.027 | — |
| epoll | SOCKS5 直连 | 66.35 | 68.14 | 106.16 | 103.43 | 21644 | 1.455 / 1.685 | 76 / 79 / 34 / 37 |
| epoll | Hy2 | 13.17 | 12.82 | 11.04 | 11.87 | 19446 | 1.418 / 1.753 | 1139 / 1161 / 1338 / 1252 |
| epoll | TUIC | 14.85 | 13.65 | 12.28 | 12.44 | 23570 | 1.204 / 1.402 | 1005 / 1113 / 1211 / 1198 |
| io_uring | 裸 TCP | 70.01 | 76.16 | 150.23 | 154.89 | 156038 | 0.024 / 0.027 | — |
| io_uring | SOCKS5 直连 | 68.51 | 68.78 | 104.15 | 102.64 | 23107 | 1.342 / 1.541 | 78 / 73 / 31 / 34 |
| io_uring | Hy2 | 13.15 | 13.17 | 11.01 | 11.83 | 20740 | 1.357 / 1.683 | 1141 / 1143 / 1360 / 1262 |
| io_uring | TUIC | 15.34 | 13.78 | 12.29 | 12.07 | 25236 | 1.153 / 1.458 | 986 / 1102 / 1223 / 1247 |

### Hy2 改动前后

服务端把已建立流的收发和 ACK 通知交给数据报驱动处理，避免每次都唤醒监听任务扫描会话。新请求、FIN 和关闭事件仍会通知监听任务。接收队列已有未读数据时，后续数据帧不再重复唤醒读者。

| 后端 | 8 流下载 Gbit/s | 8 流下载 CPU 毫秒/GiB | 单流上传 / 下载变化 | 8 流上传变化 | CPS 变化 |
| --- | ---: | ---: | ---: | ---: | ---: |
| epoll | 10.46 → 11.87（+13.5%） | 1416 → 1252（−11.5%） | +0.7% / +3.2% | −0.5% | −2.8% |
| io_uring | 10.17 → 11.83（+16.2%） | 1466 → 1262（−13.9%） | +0.7% / +2.6% | +1.8% | +0.2% |

变化按各组中位数计算。两后端共 12 对测试，8 流下载吞吐每对都提高。其他指标变化较小，特别是 epoll 的 CPS 从 20,015 降到 19,446，同期就绪 P95 从 1.86 ms 降到 1.75 ms，仍需跟踪。结果只代表本机回环，不能推断公网或高丢包网络的收益。CI 以 16 MiB 和 64 条短连接检查正确性，不设置跨机器的吞吐门槛。

### 独立网络命名空间复查

连续加压至每轮 8192 条短连接时，第 10 次运行有一条 SOCKS CONNECT 被拒绝，原因尚未确定。该系列没有计入结果。复查时在每次运行前新建网络命名空间，避免跨轮共享 TCP 端口和 TIME_WAIT 状态。在支持非特权用户命名空间的 Linux 上，将上方命令中的 `taskset` 替换为 `unshare -Urn bash -c 'ip link set lo up && exec "$@"' run taskset`，并加上 `--routes hysteria2`。

- 每个后端和版本各 12 轮，128 MiB、8192 条短连接。epoll 的 CPS 中位数从 33,324 降至 32,624（−2.1%），io_uring 从 34,718 降至 34,411（−0.9%）。对应就绪 P95 分别增加 7.1% 和 2.1%。
- 每个后端和版本各 6 轮，1 GiB、2048 条短连接。8 流下载在 epoll 上从 10.78 提升至 12.74 Gbit/s，在 io_uring 上从 10.30 提升至 12.80 Gbit/s。每 GiB CPU 开销分别降低 13.9% 和 17.8%。

## 2026-12-22 双后端回环复测

### 旧数据异常的原因

旧脚本 `a9e23203` 把建连、Python 的 4 KiB 回显循环、分块比较和关闭连接都计入吞吐。固定同一份内核 `b827b33909a6` 和 io_uring，只改压测端，SOCKS5 直连的旧口径结果如下。每组跑 3 轮，每轮 10 条流，每条流 8 MiB，取吞吐中位数。

| 回显读取上限 | 每段与 memoryview 比较 | 每段与 bytes 比较 |
| --- | ---: | ---: |
| 4 KiB | 9.09 Gbit/s | 11.20 Gbit/s |
| 256 KiB | 15.92 Gbit/s | 24.13 Gbit/s |

仅改变压测端就能让结果相差 2.65 倍。旧回显结果、12 月 15 日的多线程持续压测和下表的分方向测试使用三种不同的负载，不能跨表计算内核增减幅度。已有 `a9e23203` 发布草稿中的报告沿用旧口径。

### 同机、同脚本、同负载对照

使用 `6166ddfc` 的 `sequential-v2` 脚本，在 i9-13900H、Linux 7.3.9-1-cachyos、回环 MTU 65536 上复测。压测进程与内核共享 CPU 0–11。三份二进制均为 Linux x86-64 glibc Release。12 月 15 日一列按本机产物时间和 19,863,888 字节的大小识别，无法追溯精确提交。改动前后均用 mcpp 2026.12.22.1、Clang 23.1.6、`profile-linux,tailscale-outbound`、LTO 构建，未使用 PGO。

| 版本 | 内核二进制 SHA-256 |
| --- | --- |
| 12 月 15 日留存版 | `caa25f654c807328c864b05bf50a56b019e30bcc8f9c542cd6c51c512d60184a` |
| 改动前 `bc15b862` | `b827b33909a6e28d0f9aec42f1b89bf54f32cff88756301d810a33c7e242aadc` |
| 改动后 `9efb171f` | `0f22f122cc8da44b85655e94d5dd6562f704e421b18567d3cd84a9ce4526f89f` |

每个后端测 6 轮，覆盖三份内核的 6 种运行顺序，逐轮交换后端先后。裸 TCP 对照绕过 Nexus。每个场景先预热 1 条流，再串行测 20 条，每条先上传 8 MiB，再下载 8 MiB。下表取各轮吞吐和连接分位数的中位数，百分比用未舍入数据计算。吞吐单位为 Gbit/s，连接延迟单位为毫秒。

| 后端 | 场景 | 12 月 15 日 | 改动前 | 改动后 | 相对 15 日 | 相对改动前 | 改动后 P50 / P95 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| epoll | 裸 TCP 对照 | 53.62 | 54.44 | 54.73 | +2.1% | +0.5% | 0.060 / 0.074 |
| epoll | SOCKS5 直连 | 34.32 | 35.04 | 34.40 | +0.2% | -1.8% | 0.135 / 0.198 |
| epoll | HTTP CONNECT 直连 | 34.18 | 35.00 | 34.72 | +1.6% | -0.8% | 0.124 / 0.144 |
| epoll | mixed SOCKS5 直连 | 34.97 | 34.51 | 34.82 | -0.4% | +0.9% | 0.131 / 0.162 |
| epoll | Hysteria 2 | 13.28 | 12.95 | 13.10 | -1.4% | +1.2% | 0.210 / 0.235 |
| epoll | TUIC v5 | 13.58 | 14.30 | 14.20 | +4.5% | -0.7% | 0.171 / 0.211 |
| io_uring | 裸 TCP 对照 | 53.50 | 54.50 | 53.97 | +0.9% | -1.0% | 0.057 / 0.073 |
| io_uring | SOCKS5 直连 | 34.86 | 35.14 | 34.91 | +0.1% | -0.7% | 0.133 / 0.179 |
| io_uring | HTTP CONNECT 直连 | 34.75 | 35.17 | 34.71 | -0.1% | -1.3% | 0.128 / 0.150 |
| io_uring | mixed SOCKS5 直连 | 35.55 | 34.49 | 34.66 | -2.5% | +0.5% | 0.134 / 0.201 |
| io_uring | Hysteria 2 | 13.56 | 13.14 | 13.08 | -3.5% | -0.4% | 0.201 / 0.234 |
| io_uring | TUIC v5 | 13.90 | 14.11 | 14.17 | +1.9% | +0.5% | 0.178 / 0.201 |

**结论**　相对改动前，5 条代理路径的吞吐中位数变化介于 −1.8% 和 +1.2% 之间。裸 TCP 对照在各组内的极差为该组中位数的 3.1% 至 5.9%。本轮没有足够证据认定端到端吞吐整体提升或下降。

与 12 月 15 日留存版相比，共享 CPU 下两个后端的 TUIC 中位数均较高，Hysteria 2 分别低 1.4% 和 3.5%。本次代码改动集中在 QUIC 发送缓冲区的分段和流控裁剪、Hysteria 2 接收块扩容以及 TUIC 接收环形缓冲区的读写。直连路径未改动。

另外做了 36 次固定 CPU 的交叉检查。Python 绑定 CPU 2，Nexus 直连或 QUIC 客户端绑定 CPU 4，QUIC 服务端绑定 CPU 6。相对 12 月 15 日留存版，Hysteria 2 在 epoll / io_uring 上分别为 +2.1% / −0.2%，TUIC 为 +3.6% / −1.3%。结果会受进程调度影响，尤其要继续跟踪 Hysteria 2 在共享 CPU 上的波动。两组共 72 次测试，直连与 QUIC 两端的最终 FD 增量均为 0。

### 本地复现与发布检查

使用 Python 3.11 以上版本和 OpenSSL。以下命令复现一份内核在两个后端的单轮测试。`COMMIT` 应对应实际构建提交。

```bash
for backend in epoll io_uring; do
  NEXUS_IO_BACKEND="$backend" taskset -c 0-11 python3 tests/bench_protocols.py \
    --nexus ./nexus --commit "$COMMIT" --payload-mib 8 --iterations 20 \
    --json-out "local-$backend.json"
done
python3 tests/release_benchmarks.py ./nexus ./reports --commit "$COMMIT"
```

- 连接延迟从 TCP 建连开始，计至入口握手完成。传输前双向各发 1 字节确认路径就绪。QUIC 场景另外用 64 KiB 预建会话，测量已建会话上的新流。
- 吞吐计时从开始发送到接收端填满预分配的缓冲区，随后逐字节校验。上下行依次传输，总吞吐按两方向的总比特数除以两段时间之和计算。报告保留每条流的原始耗时，包含慢样本。
- 发布工作流使用最终的 Linux x86-64 PGO 内核，每个场景 20 条流，每方向 2 MiB。脚本检查后端、哈希、提交、场景与资源用量，并从原始样本复核速率、P50 和 P95。`benchmark-epoll.json` 和 `benchmark-io_uring.json` 列入 `SHA256SUMS`，报告内的二进制哈希对应解包后的可执行文件。
- 顶层 RSS 和 FD 记录直连入口进程，QUIC 分别记录两端。脚本异步观察 FD 回落，最多 3 秒。任一进程最终 RSS 超过 96 MiB 或 FD 增量超过 8 时检查失败。不同机器的绝对吞吐不设统一门槛。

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
