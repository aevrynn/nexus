# 自研 TLS 与指纹能力架构

Nexus 自研完整的 TLS 1.3 / TLS 1.2 协议状态机与现代浏览器指纹编排引擎，以 C++26 Modules 组织并通过 Corosio 接入异步流与 QUIC 承载，统一服务于 `client` 与 `server` 角色。密码学原语统一收口在静态链接的 BoringSSL `libcrypto`（见[决策 0007](../decisions/0007-boringssl-libcrypto-and-ktls.md)），严格不引入第三方 `libssl` 或系统 OpenSSL。

相关专题文档：
- 浏览器指纹单一真源与离线审计：[uTLS 指纹引擎](utls-engine.md)
- TLS 1.3 PSK_DHE 1-RTT 会话恢复：[TLS 会话恢复](tls-resumption.md)
- QUIC 1-RTT / 0-RTT 恢复：[QUIC 会话恢复](quic-resumption.md)
- Linux 内核记录层卸载：[Linux kTLS 设计](ktls.md)
- 密码学底座边界：[BoringSSL libcrypto 底座](boringssl-libcrypto.md)

## 模块分层

| 层次 | 职责 |
| --- | --- |
| 密码学原语（`crypto`） | 封装静态 BoringSSL `libcrypto` 的随机数、SHA-256/384、HKDF、HMAC、AES-128/256-GCM、ChaCha20-Poly1305、X25519、ECDHE、RSA-PSS、ECDSA、Ed25519、ML-KEM-768 与 ML-DSA-44/65/87（热路径优先使用栈分配 `EVP_AEAD_CTX_init` / `EVP_MD_CTX_init` / `HMAC_CTX_init` / `CBB_init_fixed`） |
| 证书与身份验证（`tls.certificate_trust` / `tls.certificate_verify`） | 解析 PEM 信任包（支持系统信任根与显式 `ca-file`）及 DER 证书链，按显式时间与 SAN（DNS/IP，不回退 CN）执行严格链验证与签名核验；支持 `certificate-sha256`（端点别名 `peer-fingerprint`）叶证书 / SPKI 指纹钉扎与 pin-only 叶证书验证（无锚/自签叶证书命中叶指纹且在 `notBefore`/`notAfter` 有效期内方可通过，明确拒绝过期、错钉或仅中间证书命中）以及证书热重载 |
| TLS 协议核心（`tls.*`） | 无 I/O 记录分帧（`record_stream`）、加密记录层（`record`）、有界握手分帧（`handshake`）、增量摘要（`transcript`）、密钥调度（`schedule`）、握手状态机（`client_session_handshake` / `server_handshake`）、`KeyUpdate`、`close_notify` 与告警处理 |
| 浏览器指纹编排（`tls.browser_profiles` / `tls.fingerprint`） | 数据驱动构造真实 ClientHello（套件、扩展顺序、GREASE、padding、证书压缩、ALPS、GREASE ECH、TrustAnchors 与多槽 KeyShare） |
| 扩展协议适配 | REALITY 编译期握手认证适配（`reality.client` / `reality.server`）、QUIC 加密级别密钥导出与传输参数接口、ECH 加密 ClientHello |
| 异步传输与卸载 | Corosio 异步读写与分片连接驱动、可选 Linux `tls.ktls` 内核记录层交接 |

## 核心协议语义与安全不变量

### 1. 严格依赖与身份分离

- **零第三方 `libssl`**：所有记录封装、握手消息解析、transcript 维护与状态转移全部由 Nexus 自研状态机完成，不以任何形式链接或回退到外部 TLS 协议栈。
- **身份字段分离**：拨号目标地址、TLS SNI、证书验证身份名（SAN）与上层 HTTP authority 各自独立建模；浏览器 fingerprint 配置绝不隐式放宽或绕过证书信任校验。
- **ALPN 一致性**：仅通告当前通道实际驱动的应用协议（如 `http/1.1`、`h2`、`h3`），绝不为追求外部指纹通告未实现的 ALPN。

### 2. 后量子密钥交换与签名

- **混合密钥交换 `X25519MLKEM768`（[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)，组 ID `0x11ec`）**：客户端与服务端均已支持直接握手与 HelloRetryRequest 重试；客户端 share 为 ML-KEM-768 公钥（1184B）拼接 X25519 公钥（32B），服务端 share 为 ML-KEM-768 密文（1088B）拼接 X25519 公钥（32B），64B 组合密钥送入标准密钥调度。ML-KEM 解封的隐式拒绝不作为认证依据，篡改密文会在后续记录解密与 Finished 校验阶段失败终止。
- **多槽初始 KeyShare、浏览器指纹 / REALITY 默认 PQ 与后量子签名**：支持最多 3 槽初始真实 KeyShare（覆盖 Firefox `X25519MLKEM768 + X25519 + P-256`）与基于 BoringSSL 的 `ML-DSA-44/65/87`（`0x0904`/`0x0905`/`0x0906`）`CertificateVerify` 签发与验签。配置浏览器或随机 uTLS `fingerprint`（`chrome`/`edge`/`firefox`/`safari`/`ios`/`android`/`random`）**或 VLESS REALITY** 且未显式指定 `key-exchange` 时，自动默认启用 `X25519MLKEM768`（显式配置 `key-exchange "x25519"` 可覆盖）；HTTP CONNECT 与 NaiveProxy TLS 均尊重配置的 `key-exchange`，不再硬编码 X25519。

### 3. REALITY 与自定义认证钩子

首次 ClientHello 的自定义认证经编译期适配接口执行：适配器借用精确握手字节与首个 X25519 share 私钥，仅替换 session ID 并注入专用证书验证器。重试沿用已认证上下文，不回退普通 PKI，仍完整执行 `CertificateVerify` 与 `Finished` 核验。REALITY 逻辑隔离在 `reality.*`，核心 TLS 记录层不感知该协议。

### 4. 记录安全、密钥预算与异常边界

- **发送密钥使用预算**：每个密钥时期保守限制为 $2^{24}$ 条发送记录（低于 [RFC 9846 §5.5](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.5) 中 AES-GCM 参考值，同时适用于 ChaCha20-Poly1305）。剩余 1 条额度时保留给 `KeyUpdate` 或 `close_notify`；异步应用连接在触及边界时自动触发 `KeyUpdate` 轮换密钥并重置预算。
- **序号与异常安全**：加密记录发送在消耗序号后、完整密文构造完成前若发生分配异常，记录层立即标记失效，杜绝不同步序号重用；密钥存储均为不可复制 RAII 对象，移动后源对象失效，析构时以常量栅栏清零（`cleanse`）。
- **关闭与截断区分**：支持认证后的双向 `close_notify` 半关闭、`user_canceled` 与 fatal alert；未收到对端 `close_notify` 即出现传输 EOF 明确报告为截断错误。
- **握手后消息**：客户端支持有界重组 `NewSessionTicket`（启用 `tls-resumption` 时交由票据缓存派生独立 PSK，未启用时校验后丢弃）；服务端拒绝客户端发送的票据，仅接受 `KeyUpdate`。
- **有界内存与缓冲回收**：握手消息与证书链受显式逻辑预算约束（如 VLESS/TLS 入站单次握手 8 MiB 预算，服务端 flight 按 16 KiB 分片封装）；记录完全写出及明文事件消费后及时释放临时向量分配。

## 验证覆盖

TLS 与指纹回归套件在 Linux 双后端及跨平台测试中覆盖：RFC 8448 握手与密钥调度已知答案、RFC 10024 `X25519MLKEM768` 直接/HRR 握手、TLS 1.3/1.2 同连接协商、OpenSSL 与 Go 独立对端互操作、证书链/SAN/过期/篡改负例、`KeyUpdate` 双向轮换、分片与截断、`tls-resumption` 1-RTT 恢复及离线 uTLS 数据漂移审计，详见[验证体系与实机基线](../planning/validation.md#1-网络协议栈tls-与-http-验证)。
