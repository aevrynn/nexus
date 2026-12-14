# QUIC TLS 1.3 PSK_DHE 会话恢复与 0-RTT

`quic-resumption`（客户端子特性 `quic-resumption-client`）将无 socket 的 TLS 1.3 恢复材料接入既有 QUIC 状态 owner 与 `ngtcp2` 回调，复用同一套 Hello、HRR、KDF、Finished 与票据派生算法。默认未开启该特性时 QUIC owner 不携带恢复运行时字段。

通用 `ResumingTlsClient` / `ResumingTlsServer` 提供 1-RTT 会话恢复；针对 TUIC v5（`zero_rtt_handshake`）等支持 0-RTT 的协议，则通过 `quic.server_early_data`（`EarlyDataTlsServer`、`EarlyDataServerPolicy`、`EarlyDataTicketStore`）与 `SelectableTlsClient` 提供带单次防重放保护与认证前资源隔离的 0-RTT early data 能力。

## 材料与认证所有权

`ClientResumptionSetup` 从同一 immutable borrowed PKI anchors/name/time snapshot 同时构造证书验证策略和票据绑定，再从调用者有界 cache 取走一个票据。绑定加入 QUIC 专用域和调用者 application scope（包含对端地址、端口及 IPv6 `scope_id`），避免挪用 TCP 或另一配置的材料；QUIC start 再次核对这份绑定。调用者必须保证借用的名称、anchors、cache 与 ALPN 在 owner 生命周期内保持有效且配置不变。

`ResumingTlsClient` 直接继承原 `TlsClient<ResumptionPki>`，只持一次具体 policy；`ResumingTlsServer` 直接继承原 `TlsServer`，只持服务器 policy。二者继承同一 start/receive 算法，不维护第二套转发或解析循环。Connection callbacks 在编译期检测恢复材料能力，仅启用 owner 传一个直接 policy 引用；默认参数包为空。

TLS 失败、异常和 `Connection::stop()` 均清理已启用的恢复材料；`stop` 不依赖应用层 `connection_closed` 回调代清，即使 native 构造尚未成功也能取消当次尝试。调用者拥有的 cache/store 中已发布且有效的票据继续有效。

## 票据与发送边界

认证完成后的 `NewSessionTicket` 通过 1-RTT CRYPTO 交给原唯一 handshake decoder，随后复用 `ResumptionCache::receive` 的 ticket parser、nonce PSK 派生和有界 admission；TCP `ResumptionReceiver` 也调用相同算法。

服务器只有验证 client Finished 并纳入 transcript 后才能 `take_issuer`。`PendingServerTicket` 显式 publish：`ngtcp2_conn_submit_crypto_data` 复制到 native retransmit queue 仅证明排队成功，不证明 UDP 已发出或对端已认证接收，丢弃或失败的 pending 不污染 store。

[RFC 9001 §4.5](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.5) 允许 1-RTT 恢复不依赖旧 transport 参数，新连接采用当前认证参数；启用 0-RTT 时客户端 `TransportTicket` 缓存服务端旧传输参数并在拒绝 0-RTT 时重置早期状态、安全重传应用载荷。

## 必要协议校验

[RFC 9001 §4.6.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6.1) 要求 QUIC ticket 若含 `early_data` 扩展，其 `max_early_data_size` 必须为 `0xffffffff`。共享 parser 的静态 QUIC 分支执行此检查；presence 布尔值填入原 ticket view 的 padding，view 仍保持 48 字节。非法值（`0`、`1` 或 `0xfffffffe` 等）返回 QUIC `PROTOCOL_VIOLATION` 且不入 cache；无恢复 QUIC 的 ticket discard 路径执行同一规则，TCP parser 不施加此 QUIC 专用限制。仅启用 1-RTT 恢复的客户端保存合法 sentinel 但不发送 `early_data` offer。

## 多 Worker 0-RTT 票据共享与认证前安全不变量

在多 worker `TuicHost`（`src/relay/tuic_inbound.cpp`、`src/protocols/proxy/tuic/server.cppm`）及 `quic.server_early_data`（`src/net/quic/server_early_data.cppm`）中，0-RTT 恢复严格遵守以下并发与安全不变量：

- **跨 Worker 共享线程安全票据存储（`EarlyDataTicketStore`）**：
  - `quic::EarlyDataTicketStore<Capacity>`（`tuic::Listener` 使用容量 `256`）通过互斥锁 `mu_` 统一保护票据检索、发布与防重放消费：查找接口 `find_copy()` 返回按值拥有的密钥副本，配合 `PskServerPolicy::selected_psk_` 值持有语义彻底避免跨线程悬垂视图；签发路径通过原子 `publish_with_suite()` 同步登记票据与密码套件（有界上限 `Capacity * 2`）；0-RTT 准入通过原子 `try_consume_early_for_suite()` 校验密码套件匹配并在有界 `used_early_` 消费表（上限 `Capacity * 4`）中单次消耗票据 ID。
  - `TuicHost::start()` 为整组监听 worker 创建唯一的 `std::shared_ptr<TicketStore>` 并注入全部 `tuic::Listener`，既保证客户端在 worker A 获得的票据可在任意 worker B 上完成 0-RTT 恢复，又保证同一票据在全进程所有 worker 间严格仅允许一次 0-RTT early data 消费。
- **接收路径认证期限强制执行**：
  - `quic::DatagramSession::receive()`（`src/net/quic/datagram_session.cppm`）在将每个入站数据报送入 `transport_.read()` 之前，先刷新应用层时间戳并调用 `application_.expire(ts)`，确保超时未认证会话在收到后续报文时立即终止。
  - `tuic::Application` 与 `UniInput`（`src/protocols/proxy/tuic/application.cppm`、`src/protocols/proxy/tuic/stream_input.cppm`）在 `receive`、`handshake_complete`、`stream_data`、`datagram`、`stream_reset` 与 `Authenticate` 校验入口统一检查 `auth_expired()` / `fail_auth_if_expired()`，杜绝持续发包拖延认证超时。
- **认证前 `RESET_STREAM` 字节上界守恒与早期数据报队列上限**：
  - 认证完成前，QUIC 传输参数将初始流控窗口严格限制在 `kTuicPreAuthMaxData = 16384`、`kTuicPreAuthMaxBytes = 16384`、`kTuicPreAuthMaxStreamsBidi = 4`、`kTuicPreAuthMaxStreamsUni = 8` 与 `kTuicPreAuthMaxStreamDataUni = 4096`（`src/protocols/proxy/tuic/transport_options.cppm`）；应用层另单独将未认证期间暂存的早期 UDP 数据报队列限制在最多 `kTuicPreAuthMaxDatagrams = 8` 条且单条不超过 `kTuicPreAuthMaxDatagramBytes`（`src/protocols/proxy/tuic/application.cppm`）。
  - `tuic::Application::stream_reset()` 拒绝认证前携带未投递字节（`final_size > pre_auth_max_offset`）的 `RESET_STREAM` 帧，在 `ngtcp2_conn_close_stream` 补充 `conn->rx.unsent_max_offset` 前直接返回 `err_callback_failure` 终止连接，防止利用流复位提前刷出连接级窗口额度、绕过认证前字节上限；仅在 `Authenticate` 验签通过后由 `UniInput::expand_post_auth()` 一次性扩展完整连接与流窗口。
- **0-RTT 早期流下为 `Authenticate` 预留 50 字节连接窗口**：
  - TUIC `Authenticate` 帧固定长度为 `authenticate_size = 50` 字节（`src/protocols/proxy/tuic/wire.cppm`），由 `static_assert(kTuicPreAuthMaxData > authenticate_size && kTuicPreAuthMaxStreamDataUni >= authenticate_size)` 编译期校验。
  - 客户端 `UniInput::flush_stream()` / `flush_one_stream()` 在发送 0-RTT 早期应用流前，从 `ngtcp2_conn_get_max_data_left2` 中严格保留 `authenticate_size` 字节额度；同时 `tuic::Application::output()` 在握手完成而认证帧尚未刷出前优先刷出 `auth_stream_id_`（严格早于数据报与排队应用流），避免突发 0-RTT 载荷耗尽初始连接窗口导致认证死锁。
- **0-RTT 下的 Retry 准入、未认证会话上界与 ECH 拒绝回退**：
  - `tuic::Listener::Factory`（`src/protocols/proxy/tuic/server.cppm`）维护未认证会话硬上限 `kMaxUnauthenticatedSessions`（动态无上限监听器即 `Sessions == 0`，如 `TuicHost` 实例化时默认为 `32`；有界模板实例化使用 `clamp(Sessions / 4, min(Sessions, 4), 32)`）与自动 Retry 触发阈值 `kAutoRetryThreshold`（`min(kMaxUnauthenticatedSessions, 4)`）。
  - 开启 0-RTT 时不绕过 Retry 准入保护：超出阈值或存在挂起 Retry 时须经 `quic::RetryAdmission` 验证地址令牌后方可建连，令牌校验通过后的 TUIC 路径继续将 `zero_rtt_handshake` 配置传入服务端 TLS；独立于 Retry 路径，当客户端提供了 ECH 但服务端拒绝该 ECH 协商（`ech_.rejected_offered()`）时，`EarlyDataTlsServer`（`src/net/quic/server_early_data.cppm`）自动调用 `recovery_.disallow_early()` 拒绝 0-RTT early data 并安全回退至 1-RTT 握手。

## 验证与隔离边界

独立测试覆盖三类证书、五组密钥交换、三套密码套件、直接握手与真实 HRR、首次与连续 1-RTT/0-RTT 恢复、多 worker 跨核 0-RTT 共享与并发防重放、认证超时、认证前 `RESET_STREAM` 限额守恒、超窗 0-RTT 流下 `Authenticate` 预留、真实 Go IPv4/IPv6 UDP 互操作、拒票回退与再恢复、分片/合包票据、续期、流 FIN/ACK/credit、DATAGRAM、错误分类、取消以及分配失败后同缓存恢复；链接期校验确保 QUIC 路径零调用 TCP `RecordLayer` 工厂，默认无恢复路径保持既有对象布局。
