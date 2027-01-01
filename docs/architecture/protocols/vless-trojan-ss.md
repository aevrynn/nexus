# VLESS、Trojan 与 Shadowsocks 2022 架构边界

本文阐述 VLESS、Trojan、Shadowsocks 2022 及流内 UDP 封装的协议边界与实现约束。按[决策 0008](../../decisions/0008-protocol-priorities-and-vmess-deprecation.md)，Nexus 聚焦上述现代协议，明确排除 VMess 与经典 Shadowsocks AEAD / 旧式流加密。完整特性开关与双向支持范围见[支持矩阵](../../planning/proxy-kernel-support-matrix.md)与[配置规范](../../configuration/spec.md)。

## VLESS

基础 VLESS（version 0）请求包含版本、16 字节用户 UUID、长度受限的 addons、命令字及目标地址/端口；响应包含版本与 addons。普通 TCP、普通 UDP（Command=2）与 XUDP / Mux 采用各自独立帧格式，数据报边界绝不与连续字节流混同。

- **协议核心与承载组合**：[VLESS 插件](../../../plugins/proxy/vless/)实现 version 0 请求/响应头增量编解码（支持 IPv4、IPv6 与 1..255B ASCII 域名，拒绝零端口及未知命令/addons，完整保留预读载荷），并完整接入自研 TLS 1.3/1.2、REALITY（含 `X25519MLKEM768`、`ML-DSA-65` 后量子证书签名与 fallback）、**VLESS Encryption**（Xray-core `mlkem768x25519plus` 后量子流加密，支持 `native`/`xorpub`/`random` 模式、1-RTT/0-RTT 会话票据、多跳 X25519+ML-KEM-768、AES-256-GCM/ChaCha20-Poly1305 自动协商与分片填充，可独立无 TLS 或叠层 TLS/REALITY 运行，密钥可由 `nxc generate vless-enc` 生成）、**FinalMask** 正交外层 TCP/UDP 流量遮罩（`net.finalmask`）、Vision、WebSocket、HTTPUpgrade、gRPC、XHTTP（`packet-up` / `stream-one` / `stream-up`）以及固定目标 UDP / XUDP / `packetaddr`。
- **异步驱动与握手预算**：客户端允许响应前发送首段载荷并在解析响应时保留同记录尾部；服务端在目标拨号成功后写出响应并移交预读数据。VLESS/TLS 入站为单次 TLS 握手施加 8 MiB 固定逻辑预算，应用记录交接完成后释放交接预留，超限时直接关闭连接。
- **安全边界与 Vision 互操作**：基础 VLESS UUID 仅作用户身份标识，不提供外层机密性或完整性保护，部署须配合经验证的 TLS、REALITY 或 VLESS Encryption（`mlkem768x25519plus`）承载。Vision 流控独立验证内层握手与直通切换条件，不绕过外层身份与传输边界；与 `sing-box` / `Xray-core` 服务端语义对齐，配置 `flow "xtls-rprx-vision"` 的入站按单连接请求头自动分流——携带 `xtls-rprx-vision` 的 TCP/XUDP 走 Vision，无 `flow` 头的普通 TCP、裸 UDP（`Command=2`/`packetaddr`）与普通 XUDP 平滑降级为标准 VLESS 转发。

### XUDP 连接切换

同一入站配置下，只有认证用户、非零 `GlobalId` 和套接字绑定均一致时，新连接才能接管旧连接已释放的直连 UDP 套接字，保留原有源端口。活动连接独占套接字。显式结束会话立即回收，经路由转发的多路复用会话由原转发链管理。

每份入站配置最多保留 64 个待接管套接字。候选在最后活动 30 秒后失效，在存入和取出时清理。[VLESS 插件](../../../plugins/proxy/vless/plugin_association.cppm)提取接管标识，宿主的 [ServerDirect](../../../src/net/socket/packet_ports.cppm) 管理套接字。回归见[跨连接端口测试](../../../tests/xudp_handover.py)。

## Trojan

Trojan 在经严格身份验证的 TLS 1.2/1.3 隧道内以密码的 SHA-224 小写十六进制摘要认证用户，请求携带 CRLF、命令字（TCP `0x01` / UDP `0x03`）、目标地址/端口及后续载荷。

- **实现与隔离**：`trojan` 特性覆盖双后端 TCP/UDP 入出站（支持叠加 WebSocket、HTTPUpgrade、gRPC 与多层 detour）。服务端对鉴权值执行常量时间比较，日志绝不输出密码或摘要；TLS 证书校验不可省略。
- **认证失败策略**：当前认证失败立即关闭连接；若配置了受控 fallback，须单独验证目标范围、并发/速率上限与防递归环边界，不把任意未认证流量隐式转发。

## Shadowsocks 2022

协议依据 [SIP022](https://shadowsocks.org/doc/sip022.html) 与 [SIP023](https://shadowsocks.org/doc/sip023.html)，支持 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm` 与 `2022-blake3-chacha20-poly1305`（PSK 由安全随机源生成，经 Base64 编码保存在 `0600` 凭据文件中；AEAD-2022 不提供前向保密）。

- **密码学与分块**。插件调用宿主提供的 [BLAKE3 和 AEAD 服务](../../../plugins/proxy/shadowsocks/plugin_crypto.cppm)。TCP 使用 AES-GCM 或 ChaCha20-Poly1305 加密分块，12 字节小端 nonce 单调递增，认证失败即结束连接。ChaCha 系列的原生 UDP 使用 XChaCha20-Poly1305 和 24 字节随机 nonce。
- **TCP 抗重放**。每条连接生成随机 salt，校验 30 秒墙钟时间窗和响应中的请求 salt。服务端的[分片表](../../../plugins/proxy/shadowsocks/plugin_salts.cppm)按单调时钟保存已认证请求的 salt，62 秒后才可回收。墙钟偏移和回拨另由[时钟状态](../../../plugins/proxy/shadowsocks/plugin_clock.cppm)检查。容量不足时拒绝新请求。
- **UDP 会话与 EIH**：支持 TCP、原生 UDP（入出站）及流内 UoT v2；按 session ID 与 packet ID 维护每会话 `8192` 包的环形位图。仅在认证和语义校验通过后推进窗口与更新对端地址。顺序包只写一个位，跳号时清除跳过的槽位，跨越整个窗口时清空位图。服务端会话表至少保留 62 秒，并支持 AES EIH 多用户身份头（热重载时隔离新旧用户代次）。
- **重放状态作用域**。同一插件实例内使用相同密钥的监听器和工作线程共享 TCP 防重放历史。静态密钥的历史随插件保留。动态用户目录释放引用后，后续发布在发现历史闲置至少 90 秒时可将其回收。进程重启后历史丢失。UDP 服务端在会话存续期追踪客户端与服务端会话 ID，避免双向派生密钥和 nonce 冲突。

### SS2022 原生 UDP 的数据所有权

监听器只缓存本地端点的地址和哈希。热更新后按当前代次重新选择策略和用户。数字地址通过共享的 UDP 路由校验，IPv4 映射地址保留原始 IPv6 形式供规则匹配，转发使用归一化地址。按目标分流时使用域名或标准文本 IP，IPv6 使用压缩写法。

客户端按需分配首个服务端会话的重放窗口，出现新服务端 ID 时再扩展。切换 ID 后原窗口继续生效。[插件](../../../plugins/proxy/shadowsocks/plugin_client.cppm)在收到的数据报上解密，返回认证后的帧视图。[宿主](../../../src/relay/udp/packet_filter.cppm)在读取方缓冲足够大时直接用它接收。需要分次交付时，宿主持有接收缓冲的租约直到取完剩余字节。服务端为待转发请求独立保存地址和载荷。

同步回包在接收缓冲区有效期间完成封装，逐段提交协议头和载荷给 AEAD。发送队列独立持有密文，待处理 DNS 查询独立持有域名。大包按实际需要扩容，保留的缓冲区容量不限制可收发的数据报长度。验证方法见[原生 UDP 回环](../../operations/benchmarks.md#ss2022-原生-udp-回环)。

## UDP 数据报封装边界

共享解码器的 `next()` 每次最多取出一帧。完整帧借用当前读取缓冲，跨次到达的帧借用解码器的拼包缓冲。在下一次读取或修改解码器前，用完数据或将其移入独立队列。需要覆盖输入后继续持有数据时可使用 `feed()`、`packet()` 和 `consume()`。

各协议的线格式和目标地址约束如下。

| 路径 | 协议封装行为 | 互操作注意事项 |
| --- | --- | --- |
| VLESS（含 REALITY） | 默认支持 XUDP，可选 `packetaddr` 或 `fixed`（普通 VLESS UDP Command=2） | `packetaddr` 拒绝域名目标；REALITY 仅提供外层安全承载，不改变内层 UDP 分帧 |
| Shadowsocks 2022 | 默认原生 UDP；启用 `udp-over-tcp "v2"` 时经 TCP 流承载 UoT v2 | 须双端一致启用对应 UoT 版本 |
| SOCKS5 出站 | 默认 SOCKS5 `UDP ASSOCIATE`；启用 UoT 时经 TCP 流承载 | 普通标准 SOCKS5 服务器不支持 UoT 扩展 |
| AnyTLS | 出站以 AnyTLS 多路复用子流承载 UoT v2，入站由 UoT 路由器识别 | AnyTLS 会话帧负责流复用，UoT 帧保留数据报边界 |

## 验证覆盖

端到端与独立对端互通测试覆盖逐字节拆包、预读载荷、错误凭据/身份拒绝、SS-2022 salt 重放与 30s 时钟偏移、UDP 乱序与 EIH 多用户热重载、XUDP/`packetaddr`/UoT 数据报边界、背压与双向半关闭。
