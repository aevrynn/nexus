# 并发与多线程架构

Nexus 让每个网络工作线程独占一个事件循环。连接与协议会话在所属执行器上串行推进。跨线程共享的规则快照、流量统计、配额和重放状态各自有明确的同步与回收规则。后台服务处理日志、状态落盘等工作。

## 1. 架构权衡与执行器模型

| 模型 | 优势 | 主要代价 | 采用决策 |
| --- | --- | --- | --- |
| 单事件循环多线程共享执行 | 调度灵活、共享状态直观 | 会话、TLS、协议状态机、定时器与取消均需加锁或串行化，热点锁争用严重 | 不采用 |
| 每 worker 独立事件循环，连接固定归属 | 热路径无锁、缓存局部性极佳、单所有者状态机清晰、预算可审计 | 接入分发、全局配额、跨 worker 热重载与停机协调需显式设计 | **采用** |
| 每连接一线程 | 编程直观 | 大量空闲连接的线程栈、上下文切换与内存开销不可控 | 不采用 |

Corosio 的 `tcp_socket` 允许同一时刻最多一个读操作与一个写操作在途，不允许同类操作并发；协议会话、TLS 记录层与路由状态均为单执行器所有，由所属 worker 串行驱动，绝不跨线程并发访问可变会话状态。

- **无锁单线程 `io_context` 配置**：每个独立 worker 均通过 `corosio::unsafe_io_options()` 启用单线程无锁 I/O 模式（`3rdparty/modules/corosio.cppm`、`src/relay/server/server_runtime.cpp`），省去每描述符与每 I/O 操作内部互斥锁，同时保持跨线程调度器 `post` 的线程安全性。
- **跨平台异步 I/O 后端矩阵**：

| 平台 | 运行时后端 | 关键行为 |
| --- | --- | --- |
| Linux | `io_uring` / `epoll` | `profile-linux` 编译启用 `io_uring`，启动阶段执行一次轻量探测并在内核不支持或受 seccomp 限制时自动回退至 `epoll`；支持 `NEXUS_IO_BACKEND` 显式覆写 |
| macOS / iOS | `kqueue` | 单线程事件循环直驱原生 kqueue |
| Windows | `IOCP`（`corosio::iocp`） | 每 worker 拥有独立 IOCP 完成端口与事件循环 |

```mermaid
flowchart LR
    C["控制协调器"] -->|"配置快照 / 热重载 / 停机信号"| W1["Worker 1: io_context (unsafe_io)"]
    C -->|"配置快照 / 热重载 / 停机信号"| W2["Worker 2: io_context (unsafe_io)"]
    W1 -->|"有界拥有型请求"| B["有界后台服务: DNS / 日志 / 状态落盘"]
    W2 -->|"有界拥有型请求"| B
    B -->|"代次校验后投递结果"| W1
    B -->|"代次校验后投递结果"| W2
```

- **单 worker 与多 worker 配置（含进程级 `SharedWorkerPool`）**：主配置顶层 `workers` 默认 `1`，支持显式正整数（按宿主可用并行度校验上限）及 `"auto"`、`"max"`、`"max-N"`、`"auto-N"` 与 `max=M` 属性（Linux 下综合 `sched_getaffinity`、cgroup CPU 配额与 `hardware_concurrency()` 计算总并行度 `H`；在 Intel 混合架构或 ARM big.LITTLE 等异构 CPU 上，`"auto"` / `"auto-N"` 自动对齐可用性能核 P-Core 并行度以消除能效核尾延迟并默认激活全员 P-Core 亲和性，`"max"` / `"max-N"` 则按完整 `H` 调度全部逻辑核；均质 CPU 下两者等价）。TCP 主服务路径在 `workers 1` 下由调用线程直接驱动事件循环而不额外创建网络 worker 线程；当 `workers > 1` 且存在多个普通 TCP 入站监听时，通过进程级 `relay::SharedWorkerPool`（`src/relay/server/shared_worker_pool.cppm`、`src/relay/server/shared_worker_pool.cpp`）令 `K` 个监听器共享严格 `N` 个（而非 `K × N` 个）独立绑核的无锁单线程 `io_context(unsafe_io_options())` 工作线程，每轮维护周期以单定时 `io::delay(wait)` 配合紧循环 `io_context::run()` 驱动完整 `io_uring` 批量完成，每个监听器在槽位 `i` 上的子 `Server` 仅由线程 `i` 独占驱动（含热重载挂载/摘除与 `SO_REUSEPORT` / Windows 单 Acceptor 移交），完整保持 Share-Nothing Thread-Per-Core 模型。QUIC 宿主（`relay::quic_app::Host`）即使在 `workers 1` 下也会启动 1 个独立工作线程并调用 `platform::apply_worker_affinity()`。多 worker 时每个工作线程拥有独立的 `corosio::io_context`、会话表、缓冲池与动态出站上下文。
- **跨线程消息与阻塞隔离**：跨线程仅传递拥有所有权的消息或不可变配置/规则快照，严禁传递借用视图、裸句柄引用或未受保护的可变状态；后台完成回调携带代次标记防止迟到结果访问已销毁对象。磁盘 I/O（状态快照、WAL、日志批量 `writev`）与系统文件快照轮询均由专用后台线程承接；本地 `local` DNS 由后台线程维护 `/etc/hosts` 与 `/etc/resolv.conf` 不可变快照，查询走可取消异步 UDP/TCP，热路径不调用阻塞式 `getaddrinfo`。

`AsyncLoop` 的一次待处理通知可合并并发生产者的后续唤醒。消费者在执行回调前重置标记，在等待前再次检查。WireGuard、OpenVPN 和 OpenConnect 复用的[原始 IP 发送队列](../../src/relay/endpoints/raw_l3_runner.cppm)只在空队列收到第一个包时通知执行器。消费者先清除事件，再持锁交换整批数据，解锁后按 FIFO 发送。两组向量复用索引空间，每个数据包仍独立持有载荷。每个待取队列最多 512 个包。

## 2. 跨平台多 Worker 接入分发模型

- **Linux / macOS（`SO_REUSEPORT` 多监听模型）**：
  - TCP 多 worker 下，每个 worker 均设置 `SO_REUSEPORT` 绑定同一监听端口，由内核直接将新连接分发至各 worker 的监听套接字；`port=0` 时由首个 worker 绑定获取实际端口，其余 worker 加入同一端口。
  - 启动中途任意 worker 绑定失败立即按逆序回滚并释放已建监听；热重载阶段通过 `TcpAdmission` 代次屏障与 `staged_listener`（`src/relay/listener/tcp_listener.cpp`）避免新旧代争抢连接，旧代在发布前静默退役。
  - Linux 多 worker QUIC 宿主（`relay::quic_app::Host`）同样基于 `SO_REUSEPORT`，在未启用 Salamander 混淆时附加 `SO_ATTACH_REUSEPORT_CBPF` 连接 ID 路由过滤器：cBPF 生效时，短头 1-RTT 报文按偏移 1 的 `DCID[0] % worker_count` 路由（长头报文在携带非空可用 DCID 时按偏移 6 的 `DCID[0] % worker_count` 路由，缺失可用 DCID 时回退内核接收哈希），使同一连接在 NAT 源端口迁移后仍命中原 worker；Hysteria2 启用 Salamander 混淆时跳过 cBPF 附加（详见[性能与资源设计](performance.md#2-事件驱动多-worker-quic-与零分配-udp-路径)）。
- **Windows（单 Acceptor + Per-Core IOCP 移交模型）**：
  - Windows 不支持 `SO_REUSEPORT`，且禁用存在端口劫持风险的 `SO_REUSEADDR`，监听套接字统一启用 `SO_EXCLUSIVEADDRUSE`（`src/relay/listener/listener_options.cppm`）。
  - 多 worker 模式下由 worker 0 独占 `SO_EXCLUSIVEADDRUSE` 监听套接字负责 `accept()`，接受连接后按轮询（round-robin）向各 worker 分发：先调用 `corosio::tcp_socket::release()`，在底层通过 `NtSetInformationFile(FileReplaceCompletionInformation)` 解除已接受 `SOCKET` 与 worker 0 IOCP 端口的关联，再以只移动 RAII 包装 `AdoptedNativeSocket` 投递至目标 worker 的事件循环；目标 worker 调用 `assign()` 将原生 `SOCKET` 重新绑定至自身独立的 IOCP `io_context` 并进入 `dispatch_accepted()`。
  - 若目标 worker 在交接前进入排空或停机状态，`AdoptedNativeSocket` 析构自动关闭句柄确保零 `SOCKET` 泄漏；整个连接生命周期后续所有收发均归属目标 worker 的独立 IOCP 上下文，完整保留每核 `locking_mode::unsafe_io` 无锁隔离语义。

## 3. Linux 混合架构 CPU P-Core 优先亲和性调度

独立启动的 worker 线程（TCP 多 worker 线程，以及单/多 worker QUIC 宿主线程）启动时调用 `platform::apply_worker_affinity(worker_index, worker_count)`（模块 `platform.worker_affinity`，实现于 `src/base/platform/worker_affinity.cppm` 与 `src/base/platform/worker_affinity_linux.cpp`），在异构 CPU 平台上避免网络事件循环落入低频能效核：

1. **异构拓扑发现（进程级一次性缓存）**：
   - 优先读取 Intel 混合架构 PMU sysfs 接口 `/sys/devices/cpu_core/cpus` 解析性能核（P-Core）列表；
   - 若不存在则回退扫描 ARM big.LITTLE 的 `/sys/devices/system/cpu/cpu*/cpu_capacity`，选取最高算力（`max_cap`）核心集合作为 P-Core 集合；
   - 同步读取各 P-Core 的 `/sys/devices/system/cpu/cpu<N>/topology/thread_siblings_list`（缺失时回退 `core_cpus_list`）以识别物理核与 SMT 兄弟线程。
2. **与继承亲和性严格求交**：通过 `sched_getaffinity` 读取进程继承掩码（完整尊重 `taskset` 与 cgroup cpuset 限制），取 P-Core 与继承掩码的交集 `allowed`。仅当 `allowed` 非空、严格小于继承 CPU 总数且 `worker_count <= allowed.size()` 时才施加亲和性约束；均质多核、单核约束或 worker 数超出可用 P-Core 数时保持内核默认调度。
3. **默认集合策略与环境变量控制**：
   - **默认模式（P-Core 集合掩码）**：将 worker 线程亲和性设为完整 P-Core 交集 `pcore_mask`，允许内核调度器在全部可用 P-Core 间动态负载均衡，避免同机多进程/多实例单核固定绑定引发的同核冲突。
   - **`NEXUS_NO_WORKER_AFFINITY=1`（或 `true`）**：完全禁用自动亲和性设置。
   - **`NEXUS_WORKER_PIN_STRICT=1`**：启用严格 1 对 1 单核绑定；先经 `order_physical_cores_first()` 按轮次优先排布各物理核首线程、再排布第二 SMT 线程，并结合 `getpid()` 加盐（`((pid * worker_count) + worker_index) % ordered.size()`）分散多进程落点。环境变量说明见[CLI 参考](../reference/cli.md#12-环境变量)。

## 4. 热路径无锁与分片原语

工作线程先查本地缓存或所属分片。需要更新共享状态、回收配额或汇总统计时，再使用相应的原子操作和互斥锁。

| 原语 / 组件 | 实现位置 | 核心并发设计 |
| --- | --- | --- |
| `WorkerRoutePin` 路由快照缓存 | `src/relay/routing/routing_context.cpp` | `Server::current_route_snapshot()` 先以 acquire 语义比对 `route_snapshots->version()`；版本未变时直接复用本地快照，变更时将全局 `RouteGeneration` 包装在 worker 局部 `WorkerRoutePin` 中并构造 aliasing `std::shared_ptr<RouteSnapshot const>`，令同一 worker 的所有并发会话仅增减本地控制块引用计数，消除跨核引用计数缓存行抖动 |
| 32 分片 `SessionQuota` | `src/relay/session/session_quota.cppm` | 32 个 `alignas(64)` 分片（`kShards = 32`）与全局 `counts` 独立占行；仅当上限 `>= 64`（`kShardThreshold`）且未停用分片时启用本地分片，否则直接走全局精确计数。分片启用时线程优先从本地分片弹出/归还令牌，`acquire()` 本地空槽时按单枚令牌全局预留（`cur + 1`），`release()` 仅在缓存严格 `< kMaxLocalFree`（`64`）时回收入槽；全局预留触顶时自动跨分片窃取缓存令牌以维护上限约束。全局 `counts` 将 32 位预留计数、`kClosingBit`（bit 32）与高位 `kOwnerUnit` 打包在单原子字中，末代 owner 析构时置位 `kClosingBit` 并通过 `exchange(kClosedBit)` 排空全部分片；`with_limit()` 变更上限时经 `disable_sharding()` 排空分片并回退无分片精确计数 |
| Per-Worker `TrafficRegistry` | `src/relay/session/session_traffic.cpp`、`src/relay/session/traffic_interface.cppm` | 只要启用流量跟踪（`parent.traffic` 非空）、`count > 1` 且未要求共享父表（`!share_parent_traffic`）（`src/relay/routing/routing_context.cpp`，含对齐 `sing-box` 默认值 `sessions-per-listener = 0`），每个 worker 即独立创建子 `TrafficRegistry` 并通过 `attach_child` / `detach_child` 挂载至父注册表，否则直接共享父注册表；支持通过 `set_close_wake` / `Server::set_traffic_close_wake` 注册即时跨线程关闭唤醒回调。冷路径的 `snapshot()`、`request_close()` 与 `close_group_sessions()` 严格遵循无嵌套锁序访问子表，子表卸载时将其已结束连接流量 `finished_` 折叠回父表保证累计单调性。全局会话 ID 经 `next_traffic_id()` 的 `thread_local` 256-ID 批量块（`kBlockSize = 256`）从全局原子计数器预领，降低每连接原子自增争用 |
| Shadowsocks 2022 的 TCP 防重放 | [密钥历史](../../plugins/proxy/shadowsocks/plugin_directory.cppm)、[盐值表](../../plugins/proxy/shadowsocks/plugin_salts.cppm)、[时钟](../../plugins/proxy/shadowsocks/plugin_clock.cppm) | 插件按完整密钥摘要共享历史，首次接纳时才创建 `SaltTable`。表默认最多容纳 65,536 条记录，按 salt 首字节选取 32 个独立加锁的分片之一。分片一次最多预留 16 个名额。容量用尽时最多清扫两轮，每次只锁一个分片，回收过期条目和未用配额。仍无空位则拒绝新请求。 |
| TLS 票据与动态凭据缓存 | `src/net/tls/client/tcp_handshake_setup.cpp`、`src/net/tls/certificate/server_credential.{cppm,cpp}` | 客户端 TCP TLS 1.3 会话恢复使用 `thread_local ResumptionCache<32>`，热路径零锁存取 PSK 票据；服务端热更新凭据 `AtomicServerCredential` 为实例分配单调 `instance_id_` 与每次 `update()` 递增的 `generation_`，`clone_current()` 通过 `thread_local {instance_id, generation, weak_ptr}` 缓存实现稳态无锁命中，在首次访问、切换不同凭据实例、弱引用过期或证书轮换导致 `generation_` 变化时回退 `mutex_` 刷新缓存 |
| 出站工作线程查找 | [WorkerEpoch](../../src/relay/server/relay_pool.cppm)、[承载工作线程](../../src/relay/transport/transport_workers.cppm)、[QUIC 连接池](../../src/relay/quic/quic_application_pool.cppm) | `cached_worker_ptr` 和 `cached_worker_weak` 各用 4 个线程局部槽，按配置标识、代次、执行器和用途查找。QUIC 连接池区分直连与经前置出站的工作线程。命中有效项时省去共享表锁，未命中、弱引用过期或代次更新时加锁查找。 |

Shadowsocks 2022 的 `SaltClock` 通过序列号发布当前墙钟秒及有效的单调时钟区间。同一窗口内，高水位前进不足 250 微秒时可省去一次共享写入。样本早于已发布的高水位、窗口变化或序列号不稳定时，慢路径在锁内重新采样并复核时间戳。UDP 按会话维护独立的包序号窗口。详见[协议边界](protocols/vless-trojan-ss.md)。

## 5. 事件驱动不变量、有状态流与有序停机

- **执行器唤醒**。`Server`、`TunHost`、`relay::quic_app::Host`、`relay::http3_datagrams::ServerHost` 和 Tailscale 端点通过 I/O 通知、信号、定时器及异步事件驱动。按连接或策略组请求关闭会话时，流量表通知所属工作线程。TCP 由 `Server::process_traffic_closes()` 处理，[TUN](../../src/app/runtime/tun/tun_host.cpp)设置 `close_wake_` 并通知事件循环，[QUIC 工作线程](../../src/relay/quic/quic_worker.cppm)由 `post_wake()` 唤醒后处理关闭请求。
- **插件任务的取消与排空**。使用宿主[异步任务域](../../src/relay/plugin/plugin_scope.cppm)的插件在所属执行器上接收生命周期和完成回调。切网时，宿主先推进代次、撤销旧资源，再发出 `network_changed`。旧代任务即使随后完成，也会标记为 `NX_TASK_STALE`。停机时先通知 `stop`，再取消待处理操作。任务表清空并退出在途回调后，宿主通知一次 `drained`，随后释放缓冲池。
- **有状态流与全局唯一所有权**：
  - TUN、UDP 映射、QUIC 端点与 FakeIP 地址池要求同一有状态流的双向报文归属一致；FakeIP 分配池与持久状态由带串行同步保护的共享注册表统一管理，防止跨 worker 地址冲突。
  - 规则配置与密钥证书先完整校验并编译为不可变快照再发布；存量会话持有创建代次快照直至排空退出，新会话无缝切换至最新代次；DNS 共享缓存由协调器维护代次屏障，防止重载或清空后的旧代在途查询污染新代缓存。
- **分离协程异常边界与绝对期限**：所有分离启动的 `accept`、握手、转发与排空协程均显式安装完成与异常处理器，单会话异常仅关闭该会话并归还 RAII `SessionQuota::Lease`，绝不令默认未捕获异常处理器终止整个进程。拨号候选地址共享绝对截止时间，经 `corosio::timeout` 及时取消慢目标连接。
- **监听错误隔离与有序停机**：运行期 `accept` 遇到临时错误（如 `ECONNABORTED`）继续接收；遇到致命错误或未捕获异常时记录首个故障与系统错误码、通知协调器并有序停止其余 worker。停机时先停止接收新连接与新控制操作，再向全部 worker 与子组件广播取消信号，等待所有网络协程、后台写入与资源清理排空，最后停止事件循环、join 工作线程并释放共享状态（总停机宽限期由 `shutdown-grace-ms` 控制）。

性能验证方法见[验证体系与验收准则](../planning/validation.md#4-性能验证准则与压测方法)。
