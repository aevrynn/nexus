# SOCKS5 与 Mixed 入站架构

SOCKS5 与 Mixed 入站已完整接入多后端生产运行时，支持 TCP `CONNECT`、UDP `ASSOCIATE`、可选用户名/密码认证（[RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)）及同端口 HTTP/1.1 协议嗅探分流。协议依据为 [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928) 与 [RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)；HTTP 路径细则见[HTTP 代理线规](../http-proxy-spec.md)，完整配置与支持边界见[配置规范](../../configuration/spec.md)与[支持矩阵](../../planning/proxy-kernel-support-matrix.md)。

协商、请求、应答和 UDP 线格式由同一个 C++ 插件实现。宿主借出握手缓冲、认证和方向队列，准入完成后保留预读载荷并走原有流转发。UDP 首次准入解码，路由重试和回包授权沿用宿主的通用地址表示。 [交互式请求角色](../../reference/protocol-plugins.md)

## Mixed 协议分流

`mixed` 入站在同一 TCP 监听器上根据连接首字节进行有界无损识别：
- 首字节为 `0x05` 时进入 SOCKS5 握手状态机；
- 匹配启用的 HTTP/1.1 方法前缀时转交 [HTTP/1.1 入站](../http-proxy-spec.md)（支持 `CONNECT` 隧道与单次普通 HTTP 正向代理）；
- 无法识别或握手超时则关闭连接，绝不因猜测改写已接收字节。

## TCP 握手、鉴权与路由交接

```text
Detect → Greeting → Method selected → [RFC 1929 Auth] → Request
       → CONNECT: RouteProgram → Dial → Reply → Bidirectional Relay → Half-close / Close
       → UDP ASSOCIATE: Bind UDP → Reply → Event-Driven Relay → TCP Close / Idle Timeout → Close
```

- **握手与认证**：Greeting 为 `VER=5, NMETHODS, METHODS[]`。按配置选择 `0x00`（无认证）或 `0x02`（RFC 1929 用户名/密码，凭据来自受保护的密码文件）；无交集时回复 `05 ff` 并关闭，启用认证时绝不降级为无认证。因 RFC 1929 明文传输凭据，非回环部署应结合网络隔离或加密承载。
- **地址解析与命令约束**：Request 为 `VER=5, CMD, RSV=0, ATYP, DST.ADDR, DST.PORT`，严格校验 IPv4（4B）、IPv6（16B）及 ASCII 域名（1..255B，不做隐式 IDNA 转换）。支持 `CONNECT`（`0x01`）与 `UDP ASSOCIATE`（`0x03`），未支持的 `BIND` 返回 `REP=0x07`，不支持的地址类型返回 `REP=0x08`。
- **有序路由与候选拨号**：域名直接以域名目标进入 `rules::RouteProgram`（避免在代理出站前产生本地 DNS 泄漏）；需要本地解析或直连时按配置 DNS 视图解析候选地址（上限 64 个，IPv4 映射 IPv6 同时检查原地址与嵌入 IPv4）并逐候选校验路由。全部候选被阻断返回 `REP=0x02`，解析失败返回 `REP=0x04`；拨号成功后回复实际绑定端点 `BND.ADDR/BND.PORT`。
- **超时、半关闭与客户端复位检测**：握手、解析与拨号受统一绝对截止期限与会话配额保护；解析与拨号期间监视客户端套接字错误以尽快取消已复位的会话。解析缓冲中预读的首段业务数据在成功应答后精准转发一次，转发阶段保留双向半关闭与有界背压。

## UDP ASSOCIATE 架构

SOCKS5 `UDP ASSOCIATE` 在控制 TCP 连接的生命周期内维护独立的 UDP 关联（`net::associated_udp::UdpIngress` + `UdpAssociation`），并由 Corosio 事件驱动等待（`UdpIngress::wait`），无轮询定时空转：

- **控制连接与关联绑定**：控制 TCP 连接持有唯一关联对象，绑定可达 UDP 端点并返回实际 `BND.ADDR/BND.PORT`；控制 TCP 结束或空闲超时（默认 300 秒）时立即关闭关联、排空异步任务并回收端口。
- **源地址与端口防抢占**：按控制 TCP 对端 IP 约束 UDP 发送方（统一处理 IPv4 映射地址）；客户端请求端口为 0 时，在收到首个合法非分片数据报后学习其源端口，后续拒绝端口抢占。
- **数据报封装与分片策略**：报文头为 `RSV=00 00, FRAG, ATYP, DST.ADDR, DST.PORT, DATA`，支持 IPv4、IPv6、1..255 字节域名及空载荷，拒绝 `FRAG != 0` 的分片报文。
- **目标授权与路由出站**：
  - 直连路径的目标授权表最多保留 64 个目标，每个目标最多 1 个在途发送。发送前预留槽位，发送成功后才允许该端点回包，失败即回滚。满槽时替换最早成功发送且无在途发送的旧目标。代理隧道回包由宿主直接使用 `net::UdpAuthorization` 校验，授权表按需增长。两个路径都由宿主转发逻辑在收到发送完成后提交授权。
  - 支持直连、阻断及具备 UDP 能力的代理出站/隧道（经 `RouteProgram` 统一决策），域名目标经配置 DNS 视图异步解析并逐候选校验规则，解析期间继续正常投递既有回复。
  - 目标发送遇 `EAGAIN`/`EINTR` 时保留待发报文并在可写事件唤醒后重试，持续背压时暂停读取后续输入，确保内存有界。

## 验证覆盖

端到端测试在 `epoll` 与 `io_uring` 双后端及单/双 worker 下覆盖逐字节拆包、预读业务数据透传、RFC 1929 认证与失败负例、IPv4/IPv6/域名目标、慢 DNS 与客户端复位取消、UDP 关联并发/来源过滤/多目标背压/代理隧道出站、空闲回收与 `curl` 互通。
