# Linux kTLS 与内核记录层卸载

Nexus 在 Linux 上通过 `tls.ktls`（`src/net/tls/ktls/`，由 `ktls` feature 控制）实现自研 TLS 1.3 握手后的内核 kTLS 记录层交接。kTLS 仅接管已认证 TLS 1.3 会话的记录加解密收发，不承担握手或证书验证；其是否结合网卡硬件卸载或 `splice(2)` 属于独立运行条件。内核接口规范以 [Linux kTLS 文档](https://docs.kernel.org/networking/tls.html)为准。

## 交接前提与安全边界

1. **握手完成与状态纯净**：自研 TLS 1.3 状态机完成完整握手、证书身份认证及 `Finished` 核验后，持有双向协商密码套件（AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305）、应用流量密钥、IV 与下一条记录的 64 位序列号。仅在确认不存在未消费的用户态密文/明文缓冲与挂起写记录时才执行交接。
2. **ULP 安装与密钥装填**：在已连接 TCP socket 上先设置 `TCP_ULP` 为 `"tls"`，再将按内核 `tls12_crypto_info_*` 布局编码的 `KtlsCryptoBlob`（不可复制，移动与析构时经 `crypto::cleanse` 擦除）分别通过 `SOL_TLS` 的 `TLS_TX` 与 `TLS_RX` 写入内核。严格区分 TLS record sequence 与 TCP sequence，绝不混用。
3. **分状态回退与失败关闭（`KtlsStatus`）**：
   - `unavailable` / `invalid_state`：在尚未改变内核有效记录状态前（例如内核未加载 `tls` 模块、不支持目标 cipher 或存在未读预留字节），安全回退至用户态 TLS 记录层，不中断连接。
   - `would_block`：非阻塞发送控制记录遇到 `EAGAIN`/`EWOULDBLOCK`，待可写后重试。
   - `fatal_error`：一旦部分方向已交接成功后续步骤失败，或活跃 kTLS 会话发生不可恢复错误，**立即关闭套接字**，绝不试图用旧 key/nonce 退回用户态造成 nonce 重用。

## 控制消息与数据面协作

- **控制记录分类（`KtlsRecvKind`）与严格截断防护**：RX 路径通过内核 `recvmsg` 控制消息（`TLS_GET_RECORD_TYPE`）精确区分应用数据、握手后控制记录与告警，映射为 `data`、`would_block`、`eof`、`close_notify`、`user_canceled`、`fatal_alert`、`key_update`、`key_update_requested`、`ticket_discarded`、`protocol_error` 与 `io_error`。未收到 `close_notify` 即遇底层 TCP EOF（或残留半包握手字节）一律判为 `protocol_error`（标记 `failed_`），仅在收到合规 `level == 1` 的 `close_notify` 后方返回 `eof`；`close_notify` 之后再抵达的任意非 EOF 记录均清零缓冲并按 `protocol_error` 拒绝。
- **KeyUpdate 协同**：收到对端 `KeyUpdate` 请求或达到本地密钥使用预算时，按内核 kTLS 语义同步更新对应方向密钥材料并重置序列号，禁止让纯 `splice(2)` 绕过控制消息处理。
- **与 `splice(2)` 的关系**：仅在两端描述符类型、加密边界、协议封装状态（无待处理内层 framing）与统计契约同时满足条件时才进入 `splice(2)` 路径；遇到背压或控制消息时安全排空管内残留字节并切回常规异步读写，保证字节统计与半关闭语义完全一致。

## 验证覆盖

kTLS 回归测试覆盖 Linux 内核支持探测、不支持时的无损用户态回退、双方向交接边界、AES-128/256-GCM 与 ChaCha20-Poly1305 加解密、双向 `close_notify` / alert / `KeyUpdate` / 票据丢弃、半关闭与取消清理，确保无 nonce 重用、数据丢失或密钥泄漏。
