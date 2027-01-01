# QUIC TLS 1.3 PSK_DHE 会话恢复与 0-RTT

`quic-resumption`（客户端子特性 `quic-resumption-client`）将无 socket 的 TLS 1.3 恢复材料接入既有 QUIC 状态 owner 与 `ngtcp2` 回调，复用同一套 Hello、HRR、KDF、Finished 与票据派生算法。默认未开启该特性时 QUIC owner 不携带恢复运行时字段。

通用 `ResumingTlsClient` / `ResumingTlsServer` 提供 1-RTT 会话恢复；针对 TUIC v5（`zero-rtt-handshake`）等支持 0-RTT 的协议，则通过 `quic.server_early_data`（`EarlyDataTlsServer`、`EarlyDataServerPolicy`、`EarlyDataTicketStore`）与 `SelectableTlsClient` 提供带单次防重放保护与认证前资源隔离的 0-RTT early data 能力。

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

## 多工作线程和认证前的 0-RTT

TUIC 插件在 [配置工厂](../../plugins/proxy/tuic/plugin_profile.cppm) 里声明早期数据、认证窗口和准入上限。宿主 [QUIC 监听器](../../src/relay/quic/quic_application_listener.cppm) 通过 `nx_quic_settings` 读取这些值。服务端需要 `quic-resumption`，只启用 `quic-resumption-client` 时可在出站请求早期数据。

### 票据的范围

同一个 `ServerProfile` 下的所有监听线程共用 `quic::EarlyDataTicketStore<256>`。票据查询、发布和消费在同一把锁下进行。`find_copy()` 返回持有密钥的副本。`try_consume_early_for_suite()` 在接受早期数据前核对密码套件并标记票据已消费。客户端票据按出站隔离，绑定对端、证书信任、验证身份与 ALPN。配置了 ECH 或额外的证书指纹校验时，客户端走完整认证。服务端拒绝 ECH 时也拒绝早期数据。

`RetryAdmission` 在 TLS 层之前检查地址。TUIC 每个监听线程最多保留 32 个等待认证的连接，达到 4 个或已有待发送 Retry 时启动自动 Retry。通过 Retry 的连接仍按配置决定能否使用 0-RTT。

### 认证和流控

- [TUIC 连接](../../plugins/proxy/tuic/plugin.cppm) 通过 `expiry` 向宿主报告认证期限。`DatagramSession::receive()` 在交付每个数据报前处理到期事件。握手完成后仍未认证的连接须在 5 秒内完成认证。
- 认证前连接总窗口和每个双向流的窗口均为 16 KiB，最多 4 条双向流、8 条单向流。每个单向流窗口为 4 KiB。早期 UDP 暂存分别允许 8 个数据报和 4 个通过单向流发送的包，每包最多 1500 字节。
- `RESET_STREAM` 的最终偏移超过已交付字节数时，插件拒绝未认证连接。宿主暂缓归还连接和流的额度。校验 `Authenticate` 并取得用户名额后，模块请求扩展窗口，再发布待路由的请求。
- 客户端预留 50 字节连接额度和一条单向流，用于握手后的 `Authenticate`。宿主优先发送标记为 `NX_QUIC_CONTROL` 的控制流，确认提交后由插件释放预留额度。认证数据确认后，插件可扩大单向流的分片大小。
- 拒绝早期数据时，[QUIC 网关](../../src/relay/quic/quic_application_events.cpp) 保留流句柄和待发送缓冲。握手完成后重新打开流，从首个未确认偏移继续发送。已提交的早期数据报按发出顺序移回待发队首，取消的流不会重开。

## 待集中验证

迁移后的验收需要覆盖跨工作线程的单次票据消费、认证期限、流重置、超窗早期流、Retry、ECH 拒绝、早期数据重放、并发取消以及 IPv4 和 IPv6 真实互通。链接归属和资源释放也需以本轮构建结果确认。
