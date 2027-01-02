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

Linux 裸 TCP 直连路径在握手与已读前缀写完后进入零拷贝 `relay_splice()`（`src/relay/session/session_splice_linux.cpp`、`src/relay/server/relay_pool.cppm`）：

- **每 Worker `SplicePipePool` 与管道配额**：
  - 管道并发总数受监听器 `SessionQuota` 约束；每个 worker 拥有独立的无锁 `SplicePipePool`（默认通过 `F_SETPIPE_SZ` 申请 `kTargetPipeSize = 1 MiB` 管道，受内核上限约束时自动回退至 `kFallbackPipeSize = 256 KiB`），缓存管道的空闲生存时间 `kIdleTtl = 500 ms`。
  - 管道生命周期由 RAII `PipeLease` 管理：仅当管道内零残余字节（`remaining == 0`）且读写两端均无错误（`!dirty`）时才清洁归还池中复用，否则立即关闭销毁。
  - 遇到 `EAGAIN` 时直接通过 `tcp_socket::wait(read/write)`（Corosio 独立读写等待槽）挂起等待就绪；遇到 `EINVAL` / `ENOSYS` 等后端不支持错误时，经 `drain_splice_pipe` 无损排空管道内已读数据并回退常规缓冲转发。
- **自适应让出阈值**：连续零拷贝转发达到单轮字节预算后，通过无定时器 `YieldToExecutor`（向当前执行器 `post` 续体）主动让出事件循环。低并发场景（当前 worker 活跃会话数 `<= 32`）让出阈值取 `8 × 256 KiB`（`2 MiB`）以兼顾单流大吞吐；高并发场景（`> 32`）取 `256 KiB`（`kYieldBurst`）以保障多流公平性与尾延迟。
- **每 Worker `DirectBufferPool` 与 `128 KiB` 转发缓冲对齐**：默认非 iOS 构建下每个 worker 维护最多 `32` 块 `128 KiB`（`kBufferSize = 128 * 1024`，可通过 `NEXUS_RELAY_DIRECT_BUF_BYTES` / `NEXUS_RELAY_DIRECT_POOL_CAP` 调优；iOS 默认 `32 KiB` × `4`）堆缓冲租约（`kIdleTtl = 500 ms`），供非 splice 直连转发（`src/relay/session/session_direct_relay.cpp`）与 HTTP 转发大块载荷（`src/relay/http/http_forward.cpp`）复用；池满时无阻塞降级至 `16 KiB` 栈缓冲。
- 通用流转发从 16,640 字节的缓冲开始，仍受协议单次读取上限约束。连续四次读到至少 16 KiB 后才申请大块，连续八次读到不超过 4 KiB 后归还大块。只在写完当前数据后换缓冲，申请失败时继续使用原缓冲。`NEXUS_STREAM_RELAY_LARGE_BYTES` 和 `NEXUS_STREAM_RELAY_POOL_CAP` 控制每线程的大块池，默认 4 块 128 KiB，iOS 默认 2 块 32 KiB。
- Shadowsocks 2022 的 TCP 中继与其他记录流共用宿主的收发循环。发送时，插件通过 `send_record` 把输出写入宿主按需分配并复用的缓冲，省去编码前的明文复制。接收端先排空待交付的数据，遇到分片才保留未完成的记录。协议插件持有密钥和记录状态，宿主负责超时、取消及半关闭。

## 2. 事件驱动多 Worker QUIC 与零分配 UDP 路径

TUIC 与 Hysteria 2 共用 [QUIC 宿主](../../src/relay/quic/quic_application_host.cpp) 和 [监听器](../../src/relay/quic/quic_application_listener.cppm)。每个工作线程持有独立的 `corosio::io_context`。更多细节见[并发与多线程架构](concurrency.md)。

- **连接 ID 路由**。Linux 监听器使用 `SO_REUSEPORT`。未启用外层掩码时，宿主尝试附加 `SO_ATTACH_REUSEPORT_CBPF`。成功后，Retry 和后续签发的连接 ID 都在首字节记录工作线程编号，支持最多 256 个线程。短头按偏移 1 的目标连接 ID 首字节取模。长头使用偏移 6，缺少有效目标连接 ID 时用内核接收哈希。这样同一连接的源端口发生变化后仍可找到原线程。
- **初始目标连接 ID**。[公共客户端](../../src/relay/quic/quic_application_client.cppm) 以随机初值和进程内递增计数生成首字节，其他字节保持随机。每 256 次初始建连，按首字节取模所得的各线程计数最多相差一次。
- **UDP 收发**。出站接收优先将完整帧写入等待中的读取缓冲。空间不足或没有读取时才排队并保留载荷。TUIC 每个包编码一次目标地址，分片时只更新编号和长度。首片提交前检查整包所需的队列或流额度。Hysteria 2 保留独占载荷租约，提交时分别传递包头和载荷视图，直到最后一片被接受或操作取消。
- **直连上行**。[UDP 路由](../../src/relay/quic/quic_application_routes.cpp) 在无积压、无需有序规则、无需保护套接字、目标为直连 IP 时同步发送，省去载荷排队副本和后续唤醒。等待解析、背压或前置出站时使用通用转发队列。读写均保留配额和计量。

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
  - TUIC 和 Hysteria 2 共用 `quic::StreamSlots`，每条流的发送、请求和重置队列分别使用独立链接。入队、移除和轮转均为 O(1)。流对象地址在扩容时保持稳定，槽号搭配代次检查晚到事件。回调缺少流指针时先复核最近槽位，未命中时仍需遍历活动流。
  - 两个插件重组时按分片编号写入完整数据包。最后到达的分片只在本次调用期间借用。Hysteria 2 按需扩展 UDP 会话索引，按活动时间维护双向链表，未到期时只读取最早的到期时间。分片表用位图区分空分片和缺片。
  - 两个插件通常在一次回调中处理完整 TCP 前缀。跨包前缀才需要持久的解析状态。待路由的请求由宿主持有。TUIC CONNECT 最长 261 字节，出站编码使用栈缓冲，随后将实际编码长度的字节写入新流。Hysteria 2 在首个 QUIC 变长整数完成后选择 TCP 或 HTTP/3 解码。
  - Hysteria 2 的 TCP 流和 TUIC 的 QUIC 流共用 `quic::StreamOutput`（`src/net/quic/stream_output.cppm`）。扩容时，旧缓冲区保留已提交和待发送的数据，直到收到覆盖这段数据的 ACK。部分写入后，下一次发送从原地址继续，ngtcp2 可在重传时合并相邻片段。每次最多提交两个连续片段，只有覆盖全部待发送字节时才允许携带 FIN。TUIC 的 0-RTT 被拒后，发送位置回退到首个未确认字节，重放无需复制或重新分配流数据。发送方向提交 FIN 且所有数据均已确认后，流释放最后一块发送缓冲，保留绝对偏移。仍可写的流继续复用缓冲。
  - Linux 只接收一个数据报时走非阻塞 `recvfrom`，保留原始长度，区分零长度数据报、截断和空队列。多包接收只初始化本轮使用的描述符。GSO 回退复用批描述符，部分发送按已提交的完整段数推进，最后的短段按实际长度计入。
  - QUIC 共享端口缓存上次命中的 CID 条目下标。每次命中都比较完整 CID 并校验会话代次，条目复用后仍从当前表中读取所有者。固定容量表和动态表都先从空闲链表分配会话槽，固定表不再从头扫描。
  - UDP 批发送遇到背压时，剩余数据能放入单包缓冲就直接复制。超过单包容量且至少占批缓冲一半时，协程接管整块内存，恢复后按需归还给当前线程。等待期间其他发送者可以继续使用当前线程的缓冲池。
  - HTTP/2 收到 END_STREAM 后仍允许读取已到达的数据。输入环在读空时释放，反向发送可以继续。
  - **流控与双向转发**。公共网关使用 `quic::TransportProfile` 设置窗口。默认 8 MiB 连接预算对应 4 MiB 自动流窗口上限与 6 MiB 自动连接窗口上限。接收缓冲按块从连接预算中分配，单流发送缓冲上限为 512 KiB。TCP 接管后，若已有读取在等待，网关将可容纳的前缀直接复制到 `TcpChannel` 借用的目标缓冲区。其余字节进入接收队列。仅显式设置截止时间时才创建超时等待。认证前的独立限制见 [QUIC 会话恢复](quic-resumption.md)。
  - [DatagramPort](../../src/net/quic/datagram_port.cppm) 用索引最小堆维护会话过期时间。启用可写跟踪后，`mark_writable()` 把待发送会话加入侵入式双向链表，发送调度可以跳过空闲会话。
  - 服务端按就绪顺序认领 TCP 和 HTTP/3 文档请求。监听器只调度有待处理任务的连接，定时维护仍遍历活动连接和 UDP 会话。销毁连接前，宿主先摘除队列链接并等子任务结束。
  - TUIC 客户端按关联维护收包队列。每连接最多缓存 1024 包和 1 MiB 载荷。多个关联并存时，每个关联至多排队 512 包。Hysteria 2 客户端每连接最多排队 64 包，所有工作线程的待重组和已完成载荷共用 32 MiB 预算。队列满时保留已排队数据。

### 会话查找和缓冲复用

- [原生 UDP 入口](../../src/net/udp-runtime/listener_ingress.cppm)按本地端点查找监听器，用随机密钥的 SipHash-2-4 为模块、方法和凭据建立索引。新代监听器优先处理请求，排空中的旧代只接收已有会话。Shadowsocks 2022 的 EIH 用户识别和重放窗口由[插件](../../plugins/proxy/shadowsocks/)维护。宿主[有序发送器](../../src/net/udp-runtime/ordered_sender.cpp)通过 `exact_index_` 和 `mux_index_` 定位槽位。TUN 的 [UDP 流表](../../src/net/udp/udp.cpp)使用索引最小堆维护空闲过期时间。
- HTTP/2 的 `streams_charge` 与 H2Mux 维护活跃流计数。SMUX 按字节窗口施加背压。WebSocket 的 `read_into` 可写入调用方缓冲，掩码按 64 位块处理。
- [WireGuard](../../plugins/vpn/wireguard/plugin_session.cppm) 按会话分别持有发送和接收方向的 AEAD 上下文。[SSH](../../plugins/proxy/ssh/plugin_cipher.cppm) 在安装 AES-GCM 密钥时初始化对应方向的上下文。使用 ChaCha20-Poly1305 时，直接对已编码的包头和密文计算标签，省去构造独立认证输入的分配与复制。
- [ShadowTLS v3](../../plugins/proxy/shadowtls/plugin_session.cppm) 跳过空载荷记录，将通过认证的内容复制到读取方缓冲，空间不足时保留剩余部分。发送经 `encode_into` 写入[宿主复用的输出缓冲](../../src/relay/plugin/plugin_write.cpp)，上一轮写入完成后才能复用。输入已位于目标载荷位置时可省去一次复制。
- [FinalMask UDP](../../src/net/transport/finalmask/udp_mask.cppm) 在 `scratch_a_` 和 `scratch_b_` 间交换中间结果。首尾仍需复制数据，容量不足时会扩容。[DERP 服务端](../../plugins/service/derp/plugin_relay.cppm)通过公钥索引定位客户端，扩容时移动指针，连接对象由会话持有。
- [VLESS Vision](../../plugins/proxy/vless/plugin_vision.cppm) 跟踪跨次写入的 TLS 记录边界，向[会话](../../plugins/proxy/vless/plugin_session.cppm)返回直通或普通流状态。宿主按对应操作切换转发路径。旧实现中 24.8 KiB 暂存缓冲的回收量不能用于估算当前插件的驻留内存。

这些机制描述代码中的处理路径。实际吞吐、CPU、内存和链接体积需结合构建及负载测量。

## 3. SOCKS5 UDP 内联直连 IPv4/IPv6 快路径

在 `udp_associate()`（`src/relay/session/session_udp_route.cpp`）中，当会话满足全部静态前提（未启用有序嗅探/路由 `ordered_tcp`、无 DNS 劫持、无进程/UID/网络监控/FakeIP/反向缓存及扩展元数据依赖）时，为 `net::associated_udp::UdpIngress` 启用 `set_inline_ip_route(true)`（`src/net/socket/associated_udp_ingress.cpp`）：

- 直连 IPv4/IPv6 目标的数据报在 `UdpIngress::step()` 内同步完成 `udp_select()` 规则评估、配额扣减、流量统计与直连发包，零额外协程切换与堆分配；
- 规则语义与常规路径完全一致：命中代理出站、域名目标（`address_type == 3`）或处于回放/前瞻状态的数据报自动落入既有异步路由与 UoT 转发通道。

## 4. 规则索引与缓存

编译期间用 IPv4 和 IPv6 的合法前缀长度直接定位分组，所有指令复用同一张临时表。运行时仍按原有规则顺序匹配。清空 DNS 已缓存的回复时统一重置字节数，保留等待上游的查询。

配置和规则源经过解析、规范化和校验后编译成不可变的 `RouteProgram`。平铺的 KDL 规则集由 `src/net/rules/kdl.cpp` 单遍扫描，遇到嵌套逻辑、转义或非法语法时交给 Glaze 完整解析。SRS 解码直接读取位图，按父节点索引还原域名，在输出规则时保留原始顺序。规范化负责验证合成逻辑节点的深度，解码阶段无需创建临时匹配器。

内存规则、NXMM 编译器和 Linux nftables 共用 `platform.ip_intervals`。每个地址族只按区间起点排序，原地合并重叠或相邻的区间。IPv6 只在两个区间没有重叠时计算前一个区间的下一地址，保留全地址范围以及最大地址的边界语义。

`Matcher::compile_raw` 根据整棵规则树的节点数、子项数和文本字节数分配空间。条目和索引引用同一段只读文本，复制匹配器时共享文本，移动时保留引用。已有局部索引的大型规则组可跳过重复的全局索引和排序。生成 NXMM 时先对域名排序去重，计算包含索引、地址区间和 BEVE 尾部的完整大小，检查预算后写入同一个输出缓冲区。详见[格式设计](rule-set-format.md)与[转换设计](../configuration/rule-sets.md)。

TLS 服务端证书链验签路径（`src/net/tls/certificate/certificate_trust.cpp`）基于不可变 `SharedTrustAnchors` 维护无锁 `thread_local` `X509_STORE` 缓存，消除每连接重复 `d2i_X509` 解析与信任库重建；密码学热路径（`src/base/crypto/crypto.cpp`、`mlkem.cpp`）全面改用栈分配 BoringSSL 上下文与 RAII 包装（`EVP_AEAD_CTX_init`、`CBB_init_fixed`、`ScopedEVP_AEAD_CTX`、`ScopedEVP_MD_CTX`、`ScopedHMAC_CTX`），消除单次加解密、摘要与 ML-KEM 公钥序列化的堆分配。

首个命中与信息不足语义始终优先于索引加速；缓存按代次隔离配置变化，DNS TTL、负缓存、同键合并及乐观后台刷新见[DNS 设计](dns.md)，批写阈值与持久化边界见[缓存与状态](state-and-cache.md)。

## 5. 多节点内存紧凑存储与空闲回收

远程规则集管理器、预备配置和规则文件输入共享不可变正文。刷新发布新正文后，旧读者仍持有原数据。相同 URL 的声明按首次出现顺序处理，仍需检查格式、客户端标识、摘要和刷新间隔。解析结果与映射文件另行计费。

预算覆盖连接、会话、协程、包与字节队列、优化 FD、缓存与规则编译；热重载期间须同时计入存量连接持有的旧代次快照、新代编译与共享缓存的重叠内存。

- **多节点配置与出站结构紧凑化**（`src/base/utility/utility.cppm`、`src/app/config/config.cppm`、`src/app/config/config.cpp`、`src/relay/outbound/tunnel_facade.cppm`、`src/app/config/reload.cpp`）：
  - 各流出站复用 `TcpProxyOutbound` 和 `TunnelFactory`。协议配置由插件持有，宿主缓存角色表、承载和资源句柄。
  - VLESS 在出站装配批次内按文件路径复用已解析的用户标识，批次结束后清理暂存值。监听器重载时，活动配置与排空中的旧配置按插件描述符共享防重放资源。
  - 顺序复用连接按工作线程和承载隔离。空闲槽按插件给出的上限预分配，归还和过期各移动一个句柄。切网更新代次，旧代次连接不会重新入池。
  - 配置名称表使用 `containers::FlatStringMap`。重载时比较 BLAKE3 摘要，启动装配完成后释放原始重载文本。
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
- **工作线程的空闲缓冲回收**（`src/base/platform/socket_protect.cpp`、`src/relay/server/server_runtime.cpp`、`src/app/runtime/proxy_run.cppm`）
  - `platform::register_thread_reclaim_hook` 在每线程的定长表中登记回收钩子。[线程字节池](../../src/base/platform/byte_pool.cppm)供[流转发](../../src/net/socket/stream_relay.cppm)、[TLS 应用 I/O](../../src/net/tls/io/corosio_application_io.cppm) 和[原生数据报过滤器](../../src/relay/udp/packet_filter.cppm)等路径使用。各池只回收已归还的缓冲。[数据报收发 Slab](../../src/net/socket/datagram_driver_io.cppm) 和 [SOCKS5 UDP 回包缓冲](../../src/net/socket/associated_udp_replies.cpp)各自注册回收钩子。
  - 工作线程定期回收 `DirectBufferPool` 和 `SplicePipePool` 的空闲项。当两个池都没有闲置项、最近一次会话活动或数量变化已过去至少 250 ms 时，工作线程调用一次 `platform::reclaim_thread_buffers()`。新的活动会重新启用这次回收。内存压力处理也可直接触发线程回收钩子。
  - Linux 发行包使用 glibc 的系统分配器，Android 转发程序使用 Bionic 的系统分配器。释放线程缓冲后，分配器决定哪些页面归还系统。排查 RSS 时应同时记录活跃会话数和各池的空闲项。

### 会话统计与对端查找

连接统计表分块保存对象，活跃列表和空闲列表按几何级数扩容。删除连接时只交换指针，已有连接的地址和 ID 保持稳定。Tailscale 通过 WireGuard 槽号定位对端，使用完整句柄校验代次，拒绝复用前的旧句柄。

## 运行时边界

Corosio 负责异步 I/O 与执行器调度（统一使用 `corosio::connect`、`corosio::socket_option::linger(true, 0)` 与 `capy::read` / `write` 等标准原语，移除手工 `SO_LINGER` 辅助），自研状态机负责协议处理；凡绕过 Corosio 直接调用原生系统调用的路径（如 `splice`、`recvmmsg`/`sendmmsg`/`UDP_GRO`/`UDP_GSO`、`::sendto`），均须明确就绪通知、FD 所有权与取消归属，杜绝重复接管同一描述符。日志在会话层关联上下文，热路径仅做计数与限频汇总，所有加速路径均不得绕过流量统计与配额核算。

Linux 专属内核 bypass、conntrack 判定复用与策略路由见[平台设计](../platform/linux/networking.md)。
