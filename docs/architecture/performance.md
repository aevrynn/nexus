# 性能与资源设计

本文阐述 Nexus 数据面转发、加速通道、多 worker QUIC/UDP 路径、规则索引与内存回收的核心设计。工程原则见[性能与数据面原则](../design-principles/performance-and-datapath.md)，并发架构见[并发与多线程架构](concurrency.md)，验收方法见[验证体系与验收准则](../planning/validation.md#4-性能验证准则与压测方法)，版本演进实测基线见[Nexus 内核性能基准记录](../operations/benchmarks.md)。

## 设计目标

同时评估吞吐、尾延迟、公平性、常驻内存、空闲开销与资源耗尽行为。优化必须保留报文、错误、关闭、取消、计数与路由语义；任何加速路径均须具备明确进入条件与可验证的常规回退路径。内存优化遵循[消除堆分配的边界](../design-principles/performance-and-datapath.md#消除堆分配的边界)。

实现统一采用 C++26 Modules、Corosio、concept、`ngcpp/proxy` / 静态 `LowerOps` 函数表与自研网络/TLS 协议栈，关键热路径缓冲与池容量通过 `mcpp` `[defines.*]` 支持编译期调优，遵循[C++ 编码规范](../development/cpp-guidelines.md)。

## 机制与代价

| 机制 | 预期收益 | 主要代价或限制 | 定位 |
| --- | --- | --- | --- |
| 握手与公共转发器分离 | 复用生命周期与拷贝策略 | 须显式携带首包、成功响应与 flush 状态 | 核心路径 |
| 包视图与零分配帧直写 | 消除热路径中间缓冲分配与头部复制 | 须严格界定缓冲寿命与容量回退 | 核心路径 |
| 自适应每轮让出预算 | 兼顾单流吞吐与高并发连接公平性 | 阈值须随活跃连接数动态折中 | 核心路径 |
| RAII 配额与分片无锁原语 | 控制资源峰值并消除多核锁争用 | 限额变更与析构须显式排空同步 | 核心路径 |
| 不可变预编译规则与内联快路径 | 将索引构建移出热路径并免除冗余协程调度 | 编译期峰值与快路径进入前提校验 | 路由核心 |
| Linux `splice` / kTLS 卸载 | 降低裸 TCP 与 TLS 记录层拷贝及 CPU 开销 | 管道/FD 预算、背压排空与统计一致性 | Linux 可选加速 |
| `UDP_GRO` / `UDP_GSO` 与批量收发 | 摊薄系统调用与内核协议栈路径成本 | 依赖内核能力探测与无损回退语义 | 平台加速 |
| 多 worker 与 cBPF CID 路由 | 实现多核线性扩展并消除跨核热状态共享 | 连接 ID 编码约束与无状态混淆跳过边界 | 多核并发 |
| 紧凑配置与空闲页回收 | 压低多节点常驻内存与空闲驻留 RSS | 回收后再分配的瞬时抖动权衡 | 资源回收 |

## 公共转发契约与加速进入条件

握手结果区分字节流、数据报、带目标/来源信息的消息及长期任务，显式携带已读未转发前缀、响应发送时机与 flush 要求，不让公共转发器猜测协议状态。双向转发独立跟踪读结束、待写数据、flush 与半关闭：读到 EOF 后先排空对应方向再半关闭写侧；任一方向失败先取消会话再等待对端排空。

流式中继按本次读取的字节数申请用户额度。额度充足就直接写入，临时受限时用异步定时器等待，配额耗尽则结束转发。部分写入按已接受的字节结算，未提交的额度在取消时归还。无计费需求的直连套接字仍可尝试非阻塞收发。

进入任何加速路径前必须确认：

- 剩余数据不再需要加密、解密、分帧、padding、限速或内容嗅探；
- 原有读写缓冲、初始响应与 flush 已全部排空；
- 两方向状态切换、流量计数、取消与半关闭语义均完整保留；
- 平台能力、描述符所有权与配额满足要求，资源不足或后端拒绝时无损排空并回退常规路径，不丢包、不乱序、不重复。

动态能力通过窄 facade 暴露，避免按包/按字节重复探测；仅在语义等价成立时缓存选路结果，详见[构建与测试入口](../build/mcpp-workspace.md)。

## 1. 直连 TCP 零拷贝 Linux `splice` 与每 Worker 缓冲池

Linux 裸 TCP 直连路径在握手与已读前缀写完后进入零拷贝 `relay_splice()`（`src/relay/session_splice_linux.cpp`、`src/relay/relay_pool.cppm`）：

- **每 Worker `SplicePipePool` 与管道配额**：
  - 管道并发总数受监听器 `SessionQuota` 约束；每个 worker 拥有独立的无锁 `SplicePipePool`（默认通过 `F_SETPIPE_SZ` 申请 `kTargetPipeSize = 1 MiB` 管道，受内核上限约束时自动回退至 `kFallbackPipeSize = 256 KiB`），缓存管道的空闲生存时间 `kIdleTtl = 500 ms`。
  - 管道生命周期由 RAII `PipeLease` 管理：仅当管道内零残余字节（`remaining == 0`）且读写两端均无错误（`!dirty`）时才清洁归还池中复用，否则立即关闭销毁。
  - 遇到 `EAGAIN` 时直接通过 `tcp_socket::wait(read/write)`（Corosio 独立读写等待槽）挂起等待就绪；遇到 `EINVAL` / `ENOSYS` 等后端不支持错误时，经 `drain_splice_pipe` 无损排空管道内已读数据并回退常规缓冲转发。
- **自适应让出阈值**：连续零拷贝转发达到单轮字节预算后，通过无定时器 `YieldToExecutor`（向当前执行器 `post` 续体）主动让出事件循环。低并发场景（当前 worker 活跃会话数 `<= 32`）让出阈值取 `8 × 256 KiB`（`2 MiB`）以兼顾单流大吞吐；高并发场景（`> 32`）取 `256 KiB`（`kYieldBurst`）以保障多流公平性与尾延迟。
- **每 Worker `DirectBufferPool` 与 `128 KiB` 转发缓冲对齐**：默认非 iOS 构建下每个 worker 维护最多 `32` 块 `128 KiB`（`kBufferSize = 128 * 1024`，可通过 `NEXUS_RELAY_DIRECT_BUF_BYTES` / `NEXUS_RELAY_DIRECT_POOL_CAP` 调优；iOS 默认 `32 KiB` × `4`）堆缓冲租约（`kIdleTtl = 500 ms`），供非 splice 直连转发（`src/relay/session_direct_relay.cpp`）与 HTTP 转发大块载荷（`src/relay/http_forward.cpp`）复用；池满时无阻塞降级至 `16 KiB` 栈缓冲。
- 通用流转发从 16,640 字节的缓冲开始，仍受协议单次读取上限约束。连续四次读到至少 16 KiB 后才申请大块，连续八次读到不超过 4 KiB 后归还大块。只在写完当前数据后换缓冲，申请失败时继续使用原缓冲。`NEXUS_STREAM_RELAY_LARGE_BYTES` 和 `NEXUS_STREAM_RELAY_POOL_CAP` 控制每线程的大块池，默认 4 块 128 KiB，iOS 默认 2 块 32 KiB。
- Shadowsocks 2022 的 `PooledBuffer128K` 默认缓存 16 块 128 KiB，容量由 `NEXUS_SS2022_POOL_BUF_BYTES` 和 `NEXUS_SS2022_POOL_CAP` 控制。稳态读写向底层传递 `Clock::time_point::max()`，省去逐帧定时器并启用 `try_send_nonblock` 和 `try_recv_nonblock`。工作线程统一检查会话空闲超时。

## 2. 事件驱动多 Worker QUIC 与零分配 UDP 路径

`TuicHost`（`src/relay/tuic_inbound.cpp`）与 `Hysteria2Host`（`src/relay/hysteria2_host.cpp`）均采用每核独立 `corosio::io_context` 与事件驱动状态机（详见[并发与多线程架构](concurrency.md)），并针对高并发多核与 UDP 数据面实施系统化优化：

- **Linux `SO_ATTACH_REUSEPORT_CBPF` 连接 ID 精准路由**（`src/base/platform/socket_namespace_linux.cpp`、`src/protocols/proxy/tuic/server.cppm`、`src/protocols/proxy/hysteria2/listener.cppm`、`src/net/quic/datagram_port.cppm`、`src/net/quic/retry_admission.cppm`）：
  - 支持最多 `256` 个多 worker（`uint16_t` 计数与 1 字节 `worker_index` 标识）。服务端在 `RetryAdmission`、`DatagramPort` 与 `NEW_CONNECTION_ID` 签发路径（`stamp_connection_id`）统一将下发给客户端的 SCID 首字节置为本 worker 编号。
  - cBPF 过滤器在剥离 8 字节 UDP 头后检查 QUIC 首字节：对短头 1-RTT 报文（bit 7 == 0）按偏移 1 的 `DCID[0] % worker_count` 精准投递，保证客户端 NAT 源端口迁移后仍命中原 worker；对长头报文（bit 7 == 1），在携带非空可用 DCID 且数据充足时按 RFC 9000 长头偏移 6 的 `DCID[0] % worker_count` 路由，无可用 DCID 时回退 `SKF_AD_RXHASH % worker_count`。
  - 当 Hysteria2 启用 Salamander 混淆（UDP 负载首字节非原始 QUIC 头）时自动跳过 cBPF 附加；非 Linux 平台不支持 cBPF 时安全回退或返回 `operation_not_supported`。
- **客户端加盐轮询 Initial `DCID[0]`**（`src/protocols/proxy/tuic/client.cppm`、`src/protocols/proxy/hysteria2/client.cppm`）：
  - `next_initial_dcid_byte()` 在进程初始化时通过 CSPRNG 生成随机 1 字节 `seed`，每协议、每进程以原子递增 `seed + lane.fetch_add(1, relaxed)` 按 256 次建连循环生成 Initial `DCID[0]`，其余字节保持密码学随机。该设计兼顾 RFC 9000 对 Initial DCID 不可预测性的要求与有界通道轮询：当 `worker_count` 整除 256 时一个完整 256 周期在各 worker 间精确均分；对非 2 的幂次 worker 数，完整周期无法严格等分，但各 worker 落点差值被严格限制在至多 1 次，显著降低回环或 `DCID[0]` 路由场景下的分配偏斜。
- **中继分帧层低分配 UDP 转发路径**：
  - TUIC 与 Hysteria2 出站 UDP 读路径通过 `write_uot_frame` / `write_hy2_uot_frame` 直接写入调用方缓冲区。读侧循环排空可用数据报，单帧放不下时回退到可复用的临时缓冲。发送侧复用目标地址，IPv4 和域名在栈上格式化，IPv6 命中时复用最近目标。
  - TUIC 发送 UDP 时按报文预算分片。同一包的地址只编码一次，每片只更新编号和长度。回调在返回前将头部、载荷写入可复用的队列槽位或单向流首段。首片入队前检查整包所需的槽位，流模式还为认证保留名额。
  - **入站单包直发与同步上行快路径**：TUIC 入站 `TuicHooks::udp_packet`（`src/relay/tuic_inbound_hooks.cppm`）在稳态关联上避免每包 `shared_ptr` 拷贝，POSIX 平台单包上行直接使用非阻塞 `::sendto`（避免单槽 `sendmmsg` 封装开销与冗余 128 字节 `sockaddr_storage` 零初始化）；Hysteria2 入站 `Hysteria2Business::UdpOwner::input`（`src/relay/hysteria2_business.cpp`）对无积压、非有序路由的直连 IP 目标提供同步上行快路径，绕过载荷堆拷贝、`pending` 队列与额外协程唤醒。
- **内核批量 UDP 与高容量接收队列**（`src/net/socket/datagram_driver.cppm`、`src/base/platform/udp_batch_posix.cppm`、`src/base/platform/udp_batch_linux.cpp`）：
  - `DatagramDriver` 在 Linux 上自动尝试启用 `UDP_GRO`（`64 KiB` 合并接收缓冲 + `split_udp_gro` 顺序借用每段数据，保留零长度数据报和短尾段），不可用时使用 `recvmmsg`（单次最多 `kUdpBatchMax = 32` 包）；发包侧结合 `UDP_GSO`（`UDP_SEGMENT`，内核/网卡返回 `EIO`/`EINVAL`/`EOPNOTSUPP` 时由 `UdpGsoSender` 无损回退 `sendmmsg`）与默认 `8 MiB` `SO_RCVBUF`/`SO_SNDBUF` 缓冲调优。
  - GRO 每轮最多执行 32 次系统调用，累计交付 512 包后在合并报文边界结束本轮。触及上限且已交付数据时，先归还缓冲并让出执行器，最多再尝试一轮非阻塞读取，随后等待可读事件。
  - 每次更换套接字后重新探测 GRO。启用时，读取协程只借用线程缓冲区，回退到普通接收时才创建独立接收数组。切换发生在批次中途时，跳过旧批次余下的报文，旧套接字迟到的长度错误也不会降低新路径的 MTU。
- **Tailscale 回包与中继选区**
  - 每台设备用 2 KiB 索引查找 512 条回包记录。桶内按完整地址、协议和端口匹配，所有桶共享原有的先进先出淘汰顺序。TCP 和其他协议分别在 300 秒和 30 秒后过期，匹配成功会续期。
  - DERP 选区只保留当前最优候选和驻留区域的候选，最后为选中目标构造连接参数。避让标记、探测有效期、冷却时间、区域权重和最短驻留时间仍参与选择。
- **QUIC 连接内存**
  - ngtcp2 和 nghttp3 共用连接预算。`used()` 统计活动分配，`reserved()` 包含可复用空间，二者都计入分配头。默认堆每个连接最多保留一个总计 16 KiB 的空闲块，由各条流共享。其他尺寸的分配需要这部分预算时先归还空闲块，活动分配清零时释放缓存。调整大小时优先复用恰好匹配的空闲块，其他尺寸可直接调用 `realloc`，预算仍按新旧块同时存在的峰值检查。自定义堆仍直接释放。
- **QUIC 流头与发送缓冲**
  - 通用 UDP 流表用 LRU 管理默认空闲时间，用最小堆管理单独设置的超时。收发刷新只能推迟过期时间，堆节点只需向下调整。修改超时配置时仍需处理两个方向。
  - HTTP/2 PING 探测使用 512 字节读取缓冲。读取下一帧时最多搬移 16 字节未完成的帧头或 PING 内容，其余帧的载荷按长度跳过。单帧载荷上限仍为 16 KiB。
  - Hy2 和 TUIC 的发送队列通过流槽位索引连接，入队、移除与轮转均为 O(1)。多流时直接将队首移到队尾，单流时不改写链接。流控阻塞的流等待额度更新后重新入队。Hy2 的发送与待处理请求各用独立链路。TUIC 拒绝早期数据后从活动槽位重建发送队列。回调缺少流指针时先复核最近槽位的流 ID，未命中时仍需遍历活动流。
  - Hy2 和 TUIC 重组时按分片编号写入完整包。最后到达的分片仅在当前调用内借用，直接写入对应位置。Hy2 为输出扩容失败时保留已缓存的分片，允许重试。
  - Hy2 固定容量 UDP 会话表内嵌 ID 索引，动态模式按需扩展。空闲槽复用索引链路，释放时无需分配。最早活动时间已知且尚未到期时，过期检查可跳过扫描。刷新或释放最早的会话会使缓存失效，下次扫描按原有槽位顺序通知过期。重组表分别保存分片指针、16 位长度和到达位图，空分片与尚未收到的分片可区分。
  - Hy2 的 TCP 头解码器与 HTTP/3 字段在同一条流上互斥，`StreamState` 用 `std::variant` 共享空间，保留两种格式各自的容量与生命周期。
  - TUIC v5 CONNECT 支持按实际长度写入调用方缓冲，也可返回独立持有的字节数组。最长编码为 261 字节，包含版本和命令 2 字节、地址类型和域名长度 2 字节、最长 255 字节的域名、端口 2 字节。空间不足时编码器在写入前返回错误。
  - Hy2 和 TUIC 把连接头直接编码到新流的首个发送缓冲，成功后一次提交。此处省去临时编码缓冲的堆分配，流对象和发送队列仍按需分配。
  - 两个协议的流索引共用一张表。表头连续保存活跃流，剩余位置保存可复用的槽号。删除时把末尾活跃项移入空位，流对象地址保持稳定。动态模式按需扩容，TUIC 拒绝 0-RTT 后可就地重建索引。
  - Hysteria 2 的 TCP 流和 TUIC 的 QUIC 流共用 `quic::StreamOutput`（`src/net/quic/stream_output.cppm`）。扩容时，旧缓冲区保留已提交和待发送的数据，直到收到覆盖这段数据的 ACK。部分写入后，下一次发送从原地址继续，ngtcp2 可在重传时合并相邻片段。每次最多提交两个连续片段，只有覆盖全部待发送字节时才允许携带 FIN。TUIC 的 0-RTT 被拒后，发送位置回退到首个未确认字节，重放无需复制或重新分配流数据。发送方向提交 FIN 且所有数据均已确认后，流释放最后一块发送缓冲，保留绝对偏移。仍可写的流继续复用缓冲。
  - Linux 只接收一个数据报时走非阻塞 `recvfrom`，保留原始长度，区分零长度数据报、截断和空队列。多包接收只初始化本轮使用的描述符。GSO 回退复用批描述符，部分发送按已提交的完整段数推进，最后的短段按实际长度计入。
  - QUIC 共享端口缓存上次命中的 CID 条目下标。每次命中都比较完整 CID 并校验会话代次，条目复用后仍从当前表中读取所有者。固定容量表和动态表都先从空闲链表分配会话槽，固定表不再从头扫描。
  - UDP 批发送遇到背压时，剩余数据能放入单包缓冲就直接复制。超过单包容量且至少占批缓冲一半时，协程接管整块内存，恢复后按需归还给当前线程。等待期间其他发送者可以继续使用当前线程的缓冲池。
  - HTTP/2 收到 END_STREAM 后仍允许读取已到达的数据。输入环在读空时释放，反向发送可以继续。
  - **TUIC v5 流控与零定时器流转发**（`src/protocols/proxy/tuic/transport_options.cppm`、`application.cppm`、`stream_output.cppm`、`stream.cppm`）：当初始流窗口 `>= 256 KiB` 时开启 `ngtcp2` 自动窗口调优（`max_stream_window = min(4 MiB, max(window, native_bytes / 2))`，默认 8 MiB 下为 **`4 MiB`**；`max_window = 6 MiB`），接收缓冲 `StreamRx` 惰性扩展至 `2 MiB`、发送缓冲 `StreamOutput` 保持 `512 KiB`（`Window × 2`）以在吞吐与客户端 RSS 间取得平衡；`TcpStream::send()` 按 `writable_bytes()` 整块写入并通知驱动，稳态收发省略 `300 s` 每块 `corosio::timeout` 定时器包装（仅在显式提供 `Deadline` 或关闭写侧时启用）。
  - **O(1) 调度、过期最小堆与零分配加密/遮罩热路径**：QUIC `DatagramPort`（`src/net/quic/datagram_port.cppm`）使用索引二叉最小堆管理会话过期并提供可选侵入式双向链表可写队列（`enable_writable_tracking()` / `mark_writable()`），在 Hysteria 2 与 TUIC 服务端跳过空闲会话扫描；Hysteria 2 与 TUIC 协议状态机使用侵入式 FIFO 就绪流队列替代每包 O(N) 活跃流扫描；SS-2022 UDP 入站（`src/net/udp-runtime/listener_ingress.cppm`）按端点与随机密钥 SipHash-2-4 `FlatHashMap` 执行 O(1) 多用户 EIH 路由，有序发送器（`src/net/udp-runtime/ordered_sender.cpp`）以透明查找的 `exact_index_` / `mux_index_` 实现 O(1) 槽位命中；TUN UDP 流表（`src/net/udp/udp.cpp`）采用索引最小堆维护自定义空闲过期；HTTP/2（`streams_charge`）与 `h2mux` 维护 O(1) 活跃流计数，`smux` 仅按字节窗口背压（已移除人为帧计数限制）；WebSocket-over-TLS 提供零分配 `read_into` 与 64-bit XOR 掩码；WireGuard 缓存每会话 `EVP_AEAD_CTX`；SSH（`src/protocols/proxy/ssh/crypto.{cppm,cpp}`）缓存每会话 `crypto::AeadContext` 并使用流式 `CRYPTO_poly1305_{init,update,finish}` 消除每包 `mac_in` 堆分配；ShadowTLS v3（`src/protocols/proxy/shadowtls/{v3.cpp,stream.cppm}`）实现零拷贝 RX 视图直拷调用方缓冲（自动跳过空载荷记录）与 `tx_scratch_` 复用 `encode_into()`；FinalMask UDP（`src/net/transport/finalmask/udp_mask.cppm`）以双缓冲 `scratch_a_`/`scratch_b_` 实现零堆分配遮罩管线；Tailscale DERP 服务端提供 O(1) 客户端索引查找；VLESS Vision 在进入 `direct_`/`plain` 稳态后主动释放 24.8 KiB 暂存缓冲。
  - Hy2 服务端分别维护 TCP 请求和 HTTP/3 伪装请求的就绪队列。请求在各自队列内按就绪顺序认领。认领、重置和关闭会解除排队，槽号复用前移除旧流的链接。发送队列使用独立链接。
  - TUIC 客户端 `UdpInbox` 只保存一份报文，支持按全局到达顺序或指定关联的到达顺序读取。按关联取包时直接定位队首并从全局队列摘除，注销时只清理该关联的包。全局配额为 1,024 包和 1 MiB 载荷。多个关联并存时，单个关联已有 512 包就停止接收新包，保留已排队数据。Hy2 客户端 `UdpReceiver` 的就绪队列容量为 64。

## 3. SOCKS5 UDP 内联直连 IPv4/IPv6 快路径

在 `udp_associate()`（`src/relay/session_udp_route.cpp`）中，当会话满足全部静态前提（未启用有序嗅探/路由 `ordered_tcp`、无 DNS 劫持、无进程/UID/网络监控/FakeIP/反向缓存及扩展元数据依赖）时，为 `socks5::UdpIngress` 启用 `set_inline_ip_route(true)`（`src/protocols/proxy/socks5/udp_ingress.cpp`）：

- 直连 IPv4/IPv6 目标的数据报在 `UdpIngress::step()` 内同步完成 `udp_select()` 规则评估、配额扣减、流量统计与直连发包，零额外协程切换与堆分配；
- 规则语义与常规路径完全一致：命中代理出站、域名目标（`address_type == 3`）或处于回放/前瞻状态的数据报自动落入既有异步路由与 UoT 转发通道。

## 4. 规则索引与缓存

编译期间用 IPv4 和 IPv6 的合法前缀长度直接定位分组，所有指令复用同一张临时表。运行时仍按原有规则顺序匹配。清空 DNS 已缓存的回复时统一重置字节数，保留等待上游的查询。

配置和规则源经过解析、规范化和校验后编译成不可变的 `RouteProgram`。平铺的 KDL 规则集由 `src/net/rules/kdl.cpp` 单遍扫描，遇到嵌套逻辑、转义或非法语法时交给 Glaze 完整解析。SRS 解码直接读取位图，按父节点索引还原域名，在输出规则时保留原始顺序。规范化负责验证合成逻辑节点的深度，解码阶段无需创建临时匹配器。

内存规则、NXMM 编译器和 Linux nftables 共用 `platform.ip_intervals`。每个地址族只按区间起点排序，原地合并重叠或相邻的区间。IPv6 只在两个区间没有重叠时计算前一个区间的下一地址，保留全地址范围以及最大地址的边界语义。

`Matcher::compile_raw` 根据整棵规则树的节点数、子项数和文本字节数分配空间。条目和索引引用同一段只读文本，复制匹配器时共享文本，移动时保留引用。已有局部索引的大型规则组可跳过重复的全局索引和排序。生成 NXMM 时先对域名排序去重，计算包含索引、地址区间和 BEVE 尾部的完整大小，检查预算后写入同一个输出缓冲区。详见[格式设计](rule-set-format.md)与[转换设计](../configuration/rule-sets.md)。

TLS 服务端证书链验签路径（`src/net/tls/certificate_trust.cpp`）基于不可变 `SharedTrustAnchors` 维护无锁 `thread_local` `X509_STORE` 缓存，消除每连接重复 `d2i_X509` 解析与信任库重建；密码学热路径（`src/base/crypto/crypto.cpp`、`mlkem.cpp`）全面改用栈分配 BoringSSL 上下文与 RAII 包装（`EVP_AEAD_CTX_init`、`CBB_init_fixed`、`ScopedEVP_AEAD_CTX`、`ScopedEVP_MD_CTX`、`ScopedHMAC_CTX`），消除单次加解密、摘要与 ML-KEM 公钥序列化的堆分配。

首个命中与信息不足语义始终优先于索引加速；缓存按代次隔离配置变化，DNS TTL、负缓存、同键合并及乐观后台刷新见[DNS 设计](dns.md)，批写阈值与持久化边界见[缓存与状态](state-and-cache.md)。

## 5. 多节点内存紧凑存储与空闲回收

远程规则集管理器、预备配置和规则文件输入共享不可变正文。刷新发布新正文后，旧读者仍持有原数据。相同 URL 的声明按首次出现顺序处理，仍需检查格式、客户端标识、摘要和刷新间隔。解析结果与映射文件另行计费。

预算覆盖连接、会话、协程、包与字节队列、优化 FD、缓存与规则编译；热重载期间须同时计入存量连接持有的旧代次快照、新代编译与共享缓存的重叠内存。

- **多节点配置与出站结构紧凑化**（`src/base/utility/utility.cppm`、`src/app/config/config.cppm`、`src/app/config/config.cpp`、`src/relay/tunnel_facade.cppm`、`src/app/config/reload.cpp`）：
  - 对 `VlessOutbound`、`PasswordTlsOutbound`、`vless::detail::ClientProfile` 与 `TunnelFactory` 中的低频可选字段使用 `utility::IndirectOptional` 与 `IndirectMoveOnlyFunction` 装箱，控制大规模节点订阅场景下的单节点常驻内存占用；
  - 通过 `utility::SharedString` 驻留重复的 `uuid_file` / `ca_file` 路径并在出站构建批次内复用文件读取；
  - 配置名称表使用 `containers::FlatStringMap`。gRPC、AnyTLS 与 DoH H2 池使用 `containers::FlatHashMap` 索引流或连接。MASQUE HTTP/3 通过 `net::OperationToken` 传递取消信号。重载时比较 BLAKE3 摘要，启动装配完成后释放原始重载文本。
- **会话和路由状态的生命周期**
  - 工作线程持有转发缓冲池、splice 配额及监听器信息。父连接和子流借用同一份资源，工作线程在所有会话退出后释放它们。
  - 每次决策独立保存地址和端口覆盖。策略匹配使用解析得到的候选 IP，拨号时才应用显式覆盖和允许的嗅探结果。DNS 问题名只用于分类。UDP 关联内的下一份报文不会继承上一份的覆盖。
  - QUIC 端口按容量共享调度和令牌管理，保留具体会话类型的收发调用。XUDP 的普通异步流共用读写状态机，gRPC 保留原生等待器。
- **多路复用与 UDP 回包的内存占用**
  - SMUX 和 H2Mux 在接收缓冲中直接去掉 sing-mux 的填充。启用填充时，解码器只保留未收完的头和剩余长度。前 16 块结束后直接交付普通数据，包括最后一块同一次读取带回的尾部字节。
  - SMUX 使用 `LruSlab` 分块保存流，表扩容时等待中的流地址保持稳定。只有显式释放才会移除流。SMUX 与 H2Mux 按流通知读写，环形队列排空就归还存储。每个工作线程共享一组空闲缓冲，64 B 到 32 KiB 的各个二次幂容量最多缓存一块，合计小于 64 KiB。更大的队列在排空时直接释放。
  - H2Mux 的单个写协程借用 nghttp2 的序列化结果，底层写入完成后才能请求下一段输出。收到 `END_STREAM` 发送回调时只记录流 ID，实际写入完成才通知半关闭的调用方。
  - 流式 UDP 直连回包在首次直连时启动。Linux 通过一个 epoll 描述符监听两个地址族，空闲等待期间归还 64 KiB 接收缓冲。XUDP 使用自己的读取器，只有普通分帧隧道需要额外的 16 KiB 读取缓冲。
  - XUDP 连续读取帧、排空就绪回复。向 IP 地址发送时复用接纳帧时获取的锁，域名解析和等待重试前释放锁。SOCKS5 隧道回包槽被占用时等待空位通知，关闭关联或切换隧道也会唤醒等待方。
- **每线程空闲池回收与 `mimalloc` 页面归还**（`src/base/platform/socket_protect.cpp`、`src/relay/server_runtime.cpp`、`src/app/tools/proxy_run.cppm`）：
  - `platform::register_thread_reclaim_hook` 提供零堆分配的 `thread_local` 回收钩子注册表，涵盖流转发缓冲池（`src/net/socket/stream_relay.cppm`）、数据报收发 Slab（`src/net/socket/datagram_driver.cppm`）、TLS 应用 I/O 缓冲池（`src/net/tls/corosio_application_io.cppm`）、Shadowsocks 流缓冲池（`src/protocols/proxy/shadowsocks/corosio_client.cppm`）、SOCKS5 UDP 回复 scratch（`src/protocols/proxy/socks5/udp_alias_relay.cpp`）。
  - Worker 常规轮询按 `500 ms` TTL 清理 `DirectBufferPool` 与 `SplicePipePool`；当活跃会话清零且本地空闲池排空持续 `250 ms`（空闲稳态），或处于启动阶段切换、网络切换及内存压力回收（`apply_memory_reclaim`）时，调用 `platform::reclaim_allocator_memory(true)` 依次触发全部线程局部回收钩子，并经弱 ELF 符号 `nexus_mimalloc_collect` 执行 `mi_collect(true)` 将空闲堆页归还操作系统。
- **静态 Linux `musl + mimalloc` 内存基线**（`mcpp/linux-musl-mimalloc/`）：
  - `mcpp/linux-musl-mimalloc/mimalloc-dep/src/mimalloc_anchor.cpp` 通过优先于 mimalloc 自身初始化的 `constructor(100)`（`nexus_mimalloc_configure_defaults`）预设 `mi_option_allow_thp = 0`（禁用透明大页造成的 RSS 膨胀）与 `mi_option_arena_eager_commit = 0`（按需提交 arena 页面），同时保留 `MIMALLOC_*` 环境变量覆写能力；
  - 链接阶段显式设置 `-Wl,-z,stack-size=2097152`（2 MiB musl 默认线程栈），兼顾深层异步调用链安全与多 worker 内存可控性。

### 会话统计与对端查找

连接统计表分块保存对象，活跃列表和空闲列表按几何级数扩容。删除连接时只交换指针，已有连接的地址和 ID 保持稳定。Tailscale 通过 WireGuard 槽号定位对端，使用完整句柄校验代次，拒绝复用前的旧句柄。

## 运行时边界

Corosio 负责异步 I/O 与执行器调度（统一使用 `corosio::connect`、`corosio::socket_option::linger(true, 0)` 与 `capy::read` / `write` 等标准原语，移除手工 `SO_LINGER` 辅助），自研状态机负责协议处理；凡绕过 Corosio 直接调用原生系统调用的路径（如 `splice`、`recvmmsg`/`sendmmsg`/`UDP_GRO`/`UDP_GSO`、`::sendto`），均须明确就绪通知、FD 所有权与取消归属，杜绝重复接管同一描述符。日志在会话层关联上下文，热路径仅做计数与限频汇总，所有加速路径均不得绕过流量统计与配额核算。

Linux 专属内核 bypass、conntrack 判定复用与策略路由见[平台设计](../platform/linux/networking.md)。
