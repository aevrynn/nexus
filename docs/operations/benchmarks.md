# Nexus 内核性能基准记录

这里记录 Nexus 独立内核在同类构建下的版本对照。先按[验证准则](../planning/validation.md#按问题选择产物)选择产物，再核对每组测试的负载、计时范围与后端。历史记录中的本地 glibc、普通 CI 静态构建和发布 PGO 构建分开解读。架构说明见[并发与多线程](../architecture/concurrency.md)和[性能与资源设计](../architecture/performance.md)。

| 测量项目 | 复现方法和结果 |
| --- | --- |
| 独立内核体积 | [Linux 静态可执行文件与内嵌资源](#独立内核体积) |
| 固定 UDP 和 SS2022 | [队列与会话回收](#固定-udp-队列和会话回收) · [同批吞吐与尾延迟](#同批-ss2022-回归对照) |
| SS2022 原生 UDP | [基准命令](#ss2022-原生-udp-回环) · [吞吐、CPU 与内存](#2026-12-25-原生-udp-对照) · [大包和分帧](#大包与分帧) |
| TUN 和 XUDP | [双后端 TUN 验证](#tun-与持续负载) · [XUDP 多会话回环](#xudp-多会话回环) |
| QUIC 与 PGO | [训练覆盖、分端复测、长流与半关闭](quic-benchmarks.md) |
| 较早版本 | [12 月 15 日至 22 日基线与异常复核](benchmark-history.md) |

## 获取可对照的 CI 内核

从两次静态内核任务成功的[跨平台 CI](../../.github/workflows/ci-cross-platform.yml)下载同名产物。将 `BASE_RUN` 和 `CANDIDATE_RUN` 设置为对应的工作流运行编号。以下命令在仓库根目录执行，校验后用同一份压测程序在同一台机器上交错运行。

```bash
set -eu
for run in "${BASE_RUN:?}" "${CANDIDATE_RUN:?}"; do
  dir="target/benchmarks/ci-$run"
  gh run view "$run" --json headSha,conclusion,url
  gh run download "$run" -n nexus-linux-x86_64-musl-mimalloc -D "$dir"
  (cd "$dir" && sha256sum -c SHA256SUMS && chmod +x nexus && ./nexus version --json)
done
```

只比较两份完整内核 `nexus`。记录各自的提交、SHA-256 和实际后端。发布包的验证使用[发布工作流](../../.github/workflows/release.yml)生成的 PGO 内核与配套报告。

## 独立内核体积

[`e0addbb7` 的跨平台 CI](https://github.com/aevrynn/nexus/actions/runs/51783326902) 使用 Linux x86_64、musl、mimalloc 和 `release` 档位。下表统计去除调试符号后的可执行文件，不含桌面 GUI。下载后在解压目录执行 `stat -Lc '%n %s' nexus nexus-client` 可核对字节数。后续构建也在 CI 摘要中列出这两个数值。

| 文件 | 字节 | MiB | 功能 |
| --- | ---: | ---: | --- |
| `nexus` | 19,677,336 | 18.77 | 完整客户端与服务端，含内嵌 Web 控制台 |
| `nexus-client` | 13,472,280 | 12.85 | 客户端精简档，保留控制 API，不含内嵌 Web 控制台 |

完整内核内的 [Web 资源](../../src/app/control_api/embedded_assets)合计 83,769 字节，约占完整内核的 0.43%。显式设置 `dashboard-root="embedded"` 后才提供页面。压缩包大小、运行时 RSS 和 PGO 发布构建应分别记录。

## 固定 UDP 队列和会话回收

对比 [`b827df74`](https://github.com/aevrynn/nexus/actions/runs/51758243654) 和 [`e0addbb7`](https://github.com/aevrynn/nexus/actions/runs/51783326902) 的完整静态内核。两份 `nexus` 的 SHA-256 分别以 `dd91980ac2c3` 和 `b0085c2532ef` 开头。`fixed-udp` 的首包使用队列内的一个槽，突发时按页分配。单会话容量仍为 64，已入队的包不会因扩容被移动。

在 Linux 隔离网络命名空间内启用回环。驱动和内核分别固定到 CPU 6、12。两版交替运行 6 轮，每轮为 1,024 个独立来源各发送 1 或 8 个 128 字节的包，核对回包和上游端口。以下命令要求目标机器有相应 CPU，按需调整编号。

```bash
ulimit -Sn 8192
for backend in epoll io_uring; do
  for burst in 1 8; do
    NEXUS_IO_BACKEND="$backend" taskset -c 6 python3 tests/bench_fixed_udp.py \
      "target/benchmarks/ci-${CANDIDATE_RUN}/nexus" --baseline "target/benchmarks/ci-${BASE_RUN}/nexus" \
      --sessions 1024 --rounds 6 --cpu 12 --burst "$burst" --drain
  done
done
```

以内核进程 `smaps_rollup` 的 `Anonymous` 建立会话后减去空载值。前两列内存为各版中位数，最后一列为每轮配对变化率的中位数。

| 后端 | 每来源包数 | 基线 KiB | 新版 KiB | 变化 |
| --- | ---: | ---: | ---: | ---: |
| epoll | 1 | 23,354 | 20,952 | −10.34% |
| io_uring | 1 | 23,304 | 20,926 | −10.19% |
| epoll | 8 | 23,358 | 21,578 | −7.61% |
| io_uring | 8 | 23,336 | 21,602 | −7.47% |

每轮文件描述符均为 13 → 1,037 → 13。空闲 2 秒后所有会话仍能复用原端口。会话超时后，分配器仍保留部分匿名页供后续使用。初测 epoll 单包场景的总 RSS 反而上升约 1.3 MiB，两版空载时就相差约 3.7 MiB。把二进制分别重新复制到同一个 Btrfs 目录和同一个 tmpfs 目录，各复测 4 轮，总 RSS 均下降约 2.5 MiB。文件映射的驻留差异会影响总量，评估队列占用应同时看空载和匿名页增量。

### 同批 SS2022 回归对照

沿用下节的三种算法、每种 8 轮，每版主测校验 2,359,296 个往返包。驱动用 CPU 6，服务端和客户端分别用 CPU 12、16。表内为每组 24 对的变化率中位数。

| 后端 | 载荷 / 窗口 | 往返包数每秒 | 每包 CPU | P99 延迟 |
| --- | ---: | ---: | ---: | ---: |
| epoll | 128 B / 1 | −1.01% | +2.09% | +1.20% |
| epoll | 1,200 B / 8 | −1.46% | +1.81% | +2.51% |
| epoll | 4,096 B / 8 | −1.49% | +1.92% | +1.58% |
| io_uring | 128 B / 1 | +0.37% | −1.14% | +2.49% |
| io_uring | 1,200 B / 8 | −3.65% | +0.66% | +17.96% |
| io_uring | 4,096 B / 8 | −1.28% | +1.56% | +5.46% |

主测 6 组中 5 组吞吐下降，各组变化绝对值均小于组内中位绝对偏差。交换两端 CPU 后，对 1,200 字节场景再校验 786,432 个往返包。epoll、io_uring 吞吐分别变化 −0.40%、+0.64%，每包 CPU 变化 +1.16%、+0.46%，P99 变化 −1.69%、−15.12%。主测与复测的 UDP 输入错误、收发缓冲错误均为零。io_uring 尾延迟变化对绑核敏感，后续继续观察。

## SS2022 原生 UDP 回环

[测试程序](../../tests/bench_ss2022_udp.py) 通过 SOCKS5 UDP 关联连接同版本的 Nexus 客户端与服务端。每组重启两个单 worker 进程，建好会话后预热四个窗口。回环端核对请求，客户端核对回包来源、SOCKS5 目标、序号及完整载荷。允许乱序，出现缺包、重复或内容不符时该组失败。

```bash
NEXUS_IO_BACKEND=epoll python3 tests/bench_ss2022_udp.py \
  "target/benchmarks/ci-${CANDIDATE_RUN}/nexus" --baseline "target/benchmarks/ci-${BASE_RUN}/nexus" \
  --rounds 8 --packets 16384 --window 8 --size 1200 > target/benchmarks/ss2022-udp.jsonl
```

每轮交换两版先后次序，默认依次运行 AES-128-GCM、AES-256-GCM 和 ChaCha20-Poly1305。用 `--server-cpu` 和 `--client-cpu` 固定独立物理核时，也应给负载驱动留出独立核心。每行包含二进制 SHA-256、后端、完整往返包数每秒、延迟分位数、两端 RSS 和线程调度计数。用 `scheduling` 中两端 `runtime_ns` 之和除以包数计算每包 CPU。线程集合变化或无法读取计数器时该值为空。不同窗口、载荷、后端和算法分别做逐轮配对比较。CI 只运行短回环来检查数据正确性。

要观察会话增长，使用 `--associations` 单独压测。每个关联都先发一个指定大小的数据报，此后每个采样点都复查全部活动关联。程序从 Linux `smaps_rollup` 读取 RSS（KiB），同时记录两端的文件描述符数量。可用 `--drain` 等待两端的文件描述符数降回初始值。默认超时为 90 秒，包含服务端的空闲保留时间。大批量关联要为多个进程预留足够的文件描述符，软限制可只在子 shell 内调整。

```bash
(
  ulimit -Sn 4096
  NEXUS_IO_BACKEND=epoll python3 tests/bench_ss2022_udp.py \
    "target/benchmarks/ci-${CANDIDATE_RUN}/nexus" --baseline "target/benchmarks/ci-${BASE_RUN}/nexus" \
    --method aes-128-gcm --associations 256 --rounds 6 > target/benchmarks/ss2022-memory.jsonl
)
```

手动和定时 CI 还会运行[独立对端测试](../../tests/interop_ss2022_udp.py)。sing-box 与 Xray 分别作为客户端和服务端，三种算法均使用本机回环。安装版本见[对端安装脚本](../../scripts/install-interop-peers.sh)。

### 2026-12-25 原生 UDP 对照

比较 [`9cae2c33`](https://github.com/aevrynn/nexus/actions/runs/51722217700) 与 [`1d9b83bb`](https://github.com/aevrynn/nexus/actions/runs/51735325275) 的 `nexus-linux-x86_64-musl-mimalloc` 完整内核。两份二进制均用 Clang 23.1.6 构建，Release 配置启用 io_uring，未训练 PGO。客户端与服务端一起换版，结果只反映整批改动在本机回环的效果。

i9-13900H，Linux 7.4.0-3-cachyos，回环 MTU 65536，Python 3.14.10 负载进程固定在 CPU 6，服务端在 CPU 12，客户端在 CPU 16。三种算法各测 8 对，每个版本每轮 16,384 个有效往返。同算法、同轮次先配对计算变化率，每行汇总 24 对的中位数。波动用变化率的中位绝对偏差表示，单位为百分点。每包 CPU 计入两个内核进程，排除驱动和回显程序。

| 后端 | 载荷 / 窗口 | 往返包数每秒 | 吞吐上升 | 吞吐波动 | 每包 CPU | P99 延迟 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| epoll | 128 B / 1 | +5.72% | 16/24 | 6.23 | −6.65% | −2.28% |
| epoll | 1200 B / 8 | +11.95% | 23/24 | 3.74 | −12.07% | −23.51% |
| epoll | 4096 B / 8 | +9.70% | 23/24 | 3.68 | −8.11% | −12.76% |
| io_uring | 128 B / 1 | +6.93% | 20/24 | 3.45 | −6.78% | −8.99% |
| io_uring | 1200 B / 8 | +9.20% | 24/24 | 1.96 | −12.08% | −7.28% |
| io_uring | 4096 B / 8 | +8.54% | 21/24 | 3.85 | −9.18% | −7.44% |

每版主测共校验 2,359,296 个往返包。有效组的系统 UDP 收发缓冲错误与输入错误增量均为零。执行进程被终止的组保留残缺记录，整组重测，正常慢样本全部保留。交换 CPU 12 和 16 后，1,200 字节、窗口 8 的吞吐变化为 epoll +13.77%、io_uring +9.85%，每包 CPU 变化为 −11.78% 和 −12.21%。

小包尾延迟的波动较大。epoll 下单独看 128 字节的 ChaCha20-Poly1305，主测 8 对的吞吐为 −0.01%，P99 为 +5.75%。按原绑核和交换绑核各追加 16 对，吞吐分别为 +4.91% 和 +4.47%，P99 分别为 −3.99% 和 −2.38%。追加轮次单列，未混入主表。

使用 AES-128-GCM 单独测量 6 对进程，在各采样点复查所有已建立的关联。下表列出客户端与服务端 RSS 之和的中位数，单位 MiB。

| 后端 | 0 关联 | 8 关联 | 64 关联 | 128 关联 | 256 关联 | 256 关联配对变化 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| epoll | 18.61 → 19.15 | 21.24 → 20.63 | 30.14 → 25.94 | 40.51 → 31.95 | 61.50 → 44.04 | −28.39% |
| io_uring | 18.65 → 19.32 | 21.28 → 20.82 | 30.29 → 26.12 | 40.66 → 32.04 | 61.62 → 44.04 | −28.50% |

空载 RSS 增加约 0.5～0.7 MiB。256 个关联时两端合计节约约 17.5 MiB，主要来自客户端。另跑一轮 `--drain`，关闭关联约 62.2 秒后，两种后端的客户端文件描述符都从 1,038 回到初始的 14 个，服务端在 epoll 下从 274 回到 18 个，在 io_uring 下从 273 回到 17 个。此时两端合计 RSS 仍约 26 MiB。

<details>
<summary>产物与压测脚本 SHA-256</summary>

```text
3c3a3c705d53624617f285ffe9cdba27d45da5a3fc4a25d0ce88a8fc637c34cd  9cae2c33/nexus
ad6cd4f2dac63c4653c19bd3136bf25810c6d3a5137cf6b6c6e88ab408ee1405  1d9b83bb/nexus
385532a556bd9b06bbe2c91feb61bd54993a507bbed28ac857f2e2a95082ec16  e5eb2673/tests/bench_ss2022_udp.py
40653b2613c2454e7842350a1b601935b26e9723adb9ee781832ce5ff4c20059  e5eb2673/tests/bench_native.py
bd5ffce88b87b81a70ad62fef65c53bc43a7d6dc3f2ef1614a35abf7652f29a7  e5eb2673/tests/bench_protocols.py
0e619ff1e179f124585264919c635511bdf8e47a5850bbcab6a241a24dc9647f  e5eb2673/tests/quic_loopback.py
```

</details>

### 关联扩展与空载内存

沿用 `9cae2c33` 和 `1d9b83bb`，用 AES-128-GCM 测 4 对进程，每个采样点逐一校验全部关联。1,024 个关联时，epoll 两端合计 RSS 从 187.10 MiB 降至 116.70 MiB，io_uring 从 187.33 MiB 降至 117.11 MiB，均减少约 37.5%。两个版本的文件描述符数量一致。

另取 6 对进程核对 `smaps` 和 `smaps_rollup`。空载时，epoll 和 io_uring 的 RSS 分别增加 552 和 688 KiB，可执行文件映射增加 576 和 704 KiB，匿名页减少 32 和 24 KiB。两类页可能重叠。256 个关联时，匿名页分别减少 18,554 和 18,550 KiB。

### 大包与分帧

同两版静态内核在窗口 1 下的原生 UDP 对照，前四行每组 12 对，交换客户端与服务端绑核后另测 24 对。

| 后端 | 载荷 | 服务端 CPU | 往返包数每秒 | 每包 CPU | P99 延迟 |
| --- | ---: | ---: | ---: | ---: | ---: |
| epoll | 16,375 B | 12 | +11.87% | −11.91% | −11.24% |
| io_uring | 16,375 B | 12 | +10.58% | −11.60% | −7.94% |
| epoll | 65,400 B | 12 | +0.10% | −0.56% | −0.27% |
| io_uring | 65,400 B | 12 | +0.02% | −0.19% | +5.17% |
| epoll | 65,400 B | 16 | −0.13% | −0.27% | −3.50% |
| io_uring | 65,400 B | 16 | −0.17% | −0.51% | +1.04% |

65,400 B 的吞吐基本持平，尾延迟随绑核变化。VLESS `fixed` 在 io_uring、1,200 B、窗口 8 下，首测 8 对吞吐变化 −0.78%。原绑核和交换绑核各复测 16 对，吞吐分别为 −0.84% 和 −0.02%，每包 CPU 分别为 −1.94% 和 −1.73%。分帧负载单独统计。

## TUN 与持续负载

[`18c5d16b` 的静态内核](https://github.com/aevrynn/nexus/actions/runs/51744031019/job/159969064778)与 `7c86419d` 的产物一致，SHA-256 为 `dd91980ac2c3bdf42972dfc7c848df77355bb38521b382ac12fa576256228a46`。纯 IPv4 TUN 在接口启用前关闭自动 IPv6 地址生成。epoll 与 io_uring 下的三组热重载和五档 MTU（576、1279、1280、1500、9000）检查均通过，覆盖地址、路由、所有权和清理。复现见 [Linux 系统集成验证](../planning/validation.md#3-linux-系统集成验证)。

以下各组分别在隔离网络运行 60 秒。`6ea898a9` 与 `1d9b83bb` 的内核哈希相同，尚未包含上述 TUN 改动。`18c5d16b` 覆盖修复后的路径。`e0addbb7` 复测了上述热重载与五档 MTU，两种后端的持续负载并行执行。文件描述符和 RSS 列依次为启动、峰值、排空。各轮均完成 58 次重载、57 次 SIGHUP 和 115 次探测。混合负载用于检查稳定性，单轮计数受主机负载影响。

| 提交 | 后端 | TCP | UDP | DNS | FD | RSS MiB |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `6ea898a9` | epoll | 285,481 | 324,804 | 2,921 | 31 → 80 → 31 | 10.88 → 12.52 → 11.96 |
| `6ea898a9` | io_uring | 330,071 | 373,312 | 2,928 | 27 → 75 → 27 | 11.17 → 12.71 → 12.16 |
| `18c5d16b` | epoll | 309,540 | 354,712 | 2,924 | 31 → 81 → 31 | 10.93 → 12.55 → 11.98 |
| `18c5d16b` | io_uring | 309,701 | 354,316 | 2,924 | 27 → 74 → 27 | 11.14 → 12.72 → 12.19 |
| `e0addbb7` | epoll | 193,075 | 219,056 | 2,916 | 31 → 79 → 31 | 14.75 → 16.07 → 15.53 |
| `e0addbb7` | io_uring | 193,337 | 218,988 | 2,917 | 27 → 74 → 27 | 14.82 → 16.19 → 15.67 |

## XUDP 多会话回环

[测试程序](../../tests/bench_xudp.py) 在一条 VLESS TLS 连接上并发发送 512 字节数据报，逐包校验双向内容和会话编号。CI 与发布报告的 `xudp` 字段覆盖 1、32、128、512 个活跃会话，每组预热两轮后测 2,048 包，每批最多 32 个在途请求。每个规模单独启动内核。

```bash
NEXUS_IO_BACKEND=epoll python3 tests/bench_xudp.py target/benchmarks/ci-${CANDIDATE_RUN}/nexus
NEXUS_IO_BACKEND=io_uring python3 tests/bench_xudp.py target/benchmarks/ci-${CANDIDATE_RUN}/nexus
```

P50、P95、P99 从写入请求到读完整个响应计时，包含 Python、TLS、批内排队和回环开销。用 `--window 1` 测串行往返。CPU 时间取内核进程的用户态与内核态时钟刻度，短样本可能为零。RSS 和描述符数在负载结束时采样。空闲期默认 1 秒，`idle_voluntary_switches` 统计所有线程主动上下文切换的增量，只能近似反映唤醒频率。用 `--idle 5` 延长观察。系统调用次数另用 `strace -f -c` 追踪，包含测试驱动，追踪期间的延迟不参与对照。
