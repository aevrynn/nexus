# HTTP/1.1、HTTPS、HTTP/2 与 HTTP/3 架构

按[决策 0005](../decisions/0005-http-stack.md)，Nexus 自研 HTTP/1.1 协议核心并与自研 TLS 组合构成 HTTPS；HTTP/2 基于无网络 I/O 的静态 `libnghttp2`（`1.72.0`）核心；HTTP/3 基于无网络 I/O 的静态 `ngtcp2` / `nghttp3` 核心。整套 HTTP 栈统一支撑代理入出站、传输层承载（WebSocket、HTTPUpgrade、gRPC、XHTTP、H2Mux、Naive）、DoH / DoH3、具名 HTTP 客户端与 HTTP 控制面。

## 分层边界

| 层次 | 职责 |
| --- | --- |
| HTTP 公共模型 | 方法、URI/authority、状态码、头部字段、body/trailer 事件及语义校验 |
| HTTP/1.1 自研核心（`http.*`） | 无 I/O 零分配头部语法视图（`http.header`）、`ConnectDecoder`、正向代理请求/响应状态机、通用 `BodyDecoder`（定长 / chunked / 关闭定界）与编码器 |
| HTTP/2 无 I/O 引擎（`http2`） | 封装锁定的 `libnghttp2` 核心，管理会话分配器、帧与流生命周期、HPACK 动态表上限、手动流控窗口确认、两阶段 `GOAWAY` 与逻辑内存预算 |
| HTTP/3 引擎（`quic` / `nghttp3`） | 配合自研 QUIC 传输与 TLS 1.3 支撑 DoH3、具名 HTTP/3 客户端、Naive H3 与 MASQUE |
| 异步连接驱动 | 结合 Corosio 与自研 TLS 处理部分读写、ALPN 协商、背压、deadline、取消与对象生命周期 |
| 业务适配 | 正向代理 / CONNECT（[HTTP 代理线规](http-proxy-spec.md)）、具名客户端（[具名 HTTP 客户端](http-clients.md)）、传输层承载与控制面（[控制面架构](control-api.md)） |

公共模型不向上层暴露 `libnghttp2` 或 `nghttp3` 原始句柄。不同业务按自身需求声明允许的 HTTP 方法、消息限额、重定向与认证策略，不将代理内核等同于通用 Web 服务器或浏览器缓存栈。

## HTTP/1.1 与 HTTPS 状态机

- **零分配头部视图（`http.header`）**：`inspect_header` 与 `HeaderFieldCursor` 直接在调用方持有的输入缓冲上完成严格语法校验与字段迭代（单字段上限 8192B、最多 100 字段、整头上限 16 KiB），保留字段顺序与重复值，避免单值 map 掩盖 `Content-Length` / `Transfer-Encoding` 冲突。
- **增量解析与严格定界**：遵循 [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) 与 [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html)，拒绝有歧义的 `Content-Length` / `Transfer-Encoding` 组合、非法折行与畸形 chunk 长度；区分无 body（HEAD/204/205/304）与零长 body；预读的后续消息或隧道首字节完整保留给后续阶段。
- **HTTPS 与 CONNECT 边界**：HTTPS 独立建模拨号地址、TLS SNI、证书验证身份与 HTTP authority，连接池绝不按 IP 跨身份或代理凭据复用。正向代理 `CONNECT` 仅转发隧道字节，不自动终止或解密隧道内 TLS。ALPN 仅通告当前路径实际支持的协议版本。

## HTTP/2（`libnghttp2`）无 I/O 核心边界

Nexus 仅静态链接 `libnghttp2` 核心库，绝不引入其 CLI 工具、示例服务器及其 TLS/事件循环栈。

- 客户端和服务端通过 `SETTINGS_MAX_HEADER_LIST_SIZE` 通告 `header_bytes`（默认 8192 字节）。nghttp2 按解压后的字段名、值和每个字段 32 字节开销执行限制，超限时重置对应流。Nexus 另行检查字段数量和本地内存占用。
- **内存 I/O 与防重入**：驱动通过 `nghttp2_session_mem_recv2` / `nghttp2_session_mem_send2` 与纯内存字节交互，C 回调不承载协程且严禁在回调内重入 send/recv；每次会话操作由所属执行器串行化，错误统一转换为子系统 `std::expected` / 状态码，防止异常穿越 C 边界。
- **显式流控与窗口确认**：关闭 `nghttp2` 自动窗口更新；业务消费完成 DATA 后经 `consume(StreamTicket, std::size_t)` 显式确认并归还窗口（内部配合 `nghttp2_session_resume_data` 恢复暂停输入），同时通过 `CoreLimits::outbound_ack`（默认 `64`）限制输出停滞时的控制帧积压。
- **逐会话分配器与共享逻辑预算**：
  - `nghttp2` 内部使用逐会话受控分配器（`CoreLimits::library_bytes` / `ClientLimits::library_bytes` 默认上限 `4 MiB`），`realloc` 保守计费旧新块并存峰值；
  - 结合 `memory.budget`（`CoreLimits::shared_bytes` / `ClientLimits::shared_bytes` 默认 `8 MiB`）对 `nghttp2` 活跃分配、独占响应体数组、活动流对象、请求头、TLS 记录与读写暂存实施统一逻辑额度控制，超限时返回 `budget_exceeded` 或重置对应流而不拖垮同进程其他连接；
  - 分配器元数据、内核 socket 缓冲与协程帧等不可由逻辑预算直接控制的开销明确界定为排除项，不将其混同为进程总 RSS。
- **两阶段优雅关闭**：关闭时先发送预通知 `GOAWAY`，随后以最后处理的流 ID 发送最终 `GOAWAY`，等待在途流排空后再有序完成 TLS `close_notify` 与底层套接字关闭；支持针对单流排队 `RST_STREAM` 而不干扰同连接其余活动流。
- **生产接入范围**：已完整接入 gRPC、H2Mux、Naive H2、XHTTP H2、DoH2 与 `http-client-h2`（支持 `h2` 经自研 TLS ALPN 协商；按需裁剪 `http2` / `http2-client` feature）。

## 资源上限与验收重点

- 头部长度、字段数量、chunk 行与 trailer、并发流、HPACK 动态表、正文缓冲与在途连接均设有独立预算与进度/总截止期限，防止慢速滴灌占用执行器或内存。
- 验证覆盖逐字节分片解析、请求走私与畸形 framing 拒绝、1xx/`Expect: 100-continue`、大正文背压、认证关闭与截断区分、HTTP/2 流暂停恢复与并发流隔离、两阶段 `GOAWAY`、内存预算耗尽恢复及独立对端（OpenSSL / curl / Go）互操作，详见[验证体系与实机基线](../planning/validation.md#1-网络协议栈tls-与-http-验证)。
