# Hysteria 2 与 QUIC 承载架构

Hysteria 2 入站与出站已接入双后端生产运行时，完整配置与支持边界见[支持矩阵](../../planning/proxy-kernel-support-matrix.md)与[配置规范](../../configuration/spec.md)。协议依据为 [Hysteria 2 规范](https://v2.hysteria.network/docs/developers/Protocol/)、[QUIC RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)、[QUIC TLS RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) 与 [QUIC DATAGRAM RFC 9221](https://www.rfc-editor.org/rfc/rfc9221)。

## QUIC 承载与依赖边界

Nexus 采用**用户态、无网络 I/O 的通用 QUIC / HTTP/3 核心**（静态 `libngtcp2` + `libnghttp3`，见[QUIC 依赖](../../build/third-party-modules.md#quic-依赖边界)），由 Nexus 自身驱动异步 UDP I/O、定时唤醒（事件驱动，无忙轮询）、HTTP/3 认证与 Hysteria 2 编解码，并将自研 TLS 1.3 通过 QUIC TLS 加密级别接口接入。

- **零第三方 `libssl`**：仅链接静态核心库与 BoringSSL `libcrypto` 原语，绝不链接任何第三方 `libssl` 或上游自带 TLS helper。
- **独立模块层次**：第三方桥接模块为 `ngtcp2` / `nghttp3`，项目核心模块为 `quic` 与 `hysteria2`，分别处理 QUIC 加密级别密钥、头保护、AEAD、传输参数、PMTUD 重启与 Brutal 拥塞控制（单份精确补丁 `3rdparty/patches/ngtcp2/mcpp-exact.patch`）。

## 会话与线格式

- **HTTP/3 认证**：建立标准 QUIC + TLS 1.3 连接并验证证书/身份，协商 `h3` 与 DATAGRAM 能力；认证完成前不处理代理业务。客户端发送 HTTP/3 `POST /auth`（authority `hysteria`），携带 `Hysteria-Auth`、`Hysteria-CC-RX` 与可选 `Hysteria-Padding`；服务端认证成功返回状态码 `233` 与 `Hysteria-UDP`、`Hysteria-CC-RX`；认证失败按配置返回普通 HTTP/3 伪装内容或回落伪装站而不泄露错误细节。
- **TCP 双向流**：每条 TCP 代理请求打开新的双向 QUIC stream，编码依次为 QUIC varint `0x401`、地址长度、`host:port`、填充长度与随机填充；服务端回复单字节状态、消息与填充，成功后进入双向转发，失败关闭该流。varint 与各字段长度严格有界并支持分片到达。
- **UDP 数据报与分片重组**：通过 QUIC DATAGRAM 承载，格式为 32 位大端 session ID、16 位 packet ID、8 位 fragment ID、8 位 fragment count、varint 地址长度、地址与载荷。服务端单连接 UDP 会话表按需动态扩容无硬上限（受 `SessionQuota` 与 `user-limits` 约束），分片按同 session/packet、地址与方向有界重组，容忍乱序并对缺片超时整体丢弃。
- **客户端数据报内存预算**：客户端每连接最多缓存 64 个完成的数据报（首个随连接内联，其余按需复用并在排空/关闭时释放）；所有 Hysteria 2 入出站共享 32 MiB 动态数据报载荷逻辑预算，满队或超限时丢弃新数据报而不破坏已有在途分片。
- **1-RTT 会话恢复**：启用 `quic-resumption` 特性时，每个具名出站的执行器保留最多 8 张单次提取的 TLS 1.3 恢复票据（按 peer 端点、证书信任、验证身份与 ALPN 严格隔离）；每次连接仍在 TLS 完成后执行 `POST /auth` 认证，所有请求保持 1-RTT。

## Brutal 拥塞控制

- **速率协商**：认证头 `Hysteria-CC-RX` 单位为**字节/秒**。客户端发送 `0` 表示自身接收速率未知，服务端发送侧自动采用常规拥塞控制；服务端回复 `auto` 时客户端发送侧同样采用常规拥塞控制；回复 `0` 表示不限制其接收速率。双方实际发送目标取本端配置与对端通告值的有效组合。
- **ngtcp2 内部集成**：Nexus 通过精确维护的 [ngtcp2/mcpp-exact.patch](../../../3rdparty/patches/ngtcp2/mcpp-exact.patch) 将 Brutal 拥塞控制器（`nexus_ngtcp2_set_brutal`）直接接入 `ngtcp2_conn` 内部拥塞控制、丢包采样、cwnd 计算与 pacing 调度，避免仅靠 socket 外部限速与 QUIC 内部窗口冲突。
- **采样与窗口模型**：按近期约 5 秒 ACK/loss 包数统计实际确认率（样本不足 50 时 `ack_rate = 1`，否则在启用丢包补偿时将 `acked / (acked + lost)` 下限钳至 `0.8`），结合目标速率与 `smoothed_rtt` 计算拥塞窗口与发送节拍，并支持关闭补偿或切回标准拥塞算法（默认 `bbr`，对齐 `sing-box` 与官方 Hysteria 2，可选 `cubic` / `reno`）。

## 端口跳跃与 Salamander 混淆

- **端口跳跃**：客户端在显式配置服务端端口或端口范围时按有界间隔与随机策略切换目的端口；服务端配合多端口监听或防火墙映射接入同一 QUIC 端点。切换期间保留旧路径并处理路径验证、NAT 重绑定、CID 与 PMTUD，转发规则纳入平台防环回与清理链。
- **Salamander 混淆**：可选数据报外层混淆在每个 UDP 报文前附加 8 字节随机 salt，以 `BLAKE2b-256(key || salt)` 的 32 字节摘要循环 XOR 载荷；仅作流量混淆而非独立认证，缩短有效 MTU，收包还原后由 QUIC 执行完整解密认证。

## 验证覆盖

端到端与互通测试覆盖标准 QUIC/TLS 1.3 向量、HTTP/3 `233` 认证与失败伪装、TCP 半关闭、UDP 会话与分片重组、Brutal 拥塞控制与常规算法回退、Salamander 混淆、端口跳跃、PMTUD 重启、1-RTT 恢复及链接图零 `libssl` 审计。
