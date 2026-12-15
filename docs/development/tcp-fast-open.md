# TCP Fast Open 接入边界

各使用物理 TCP 的出站（`direct`、SS-2022、Snell、Trojan、AnyTLS、VLESS、SSH、Naive H2、SOCKS5、HTTP CONNECT 非 H3）及 DoT/DoH DNS 上游共享延迟连接式 TCP Fast Open（TFO）机制，同时严格保留统一的连接期限、候选地址顺序、取消、半关闭和首写背压语义。完整配置与协议支持范围见[支持矩阵](../planning/proxy-kernel-support-matrix.md)与[出站配置详表](../configuration/outbounds.md)。

## 设计约束

Linux `TCP_FASTOPEN_CONNECT` 在已有 cookie 时会让 `connect` 立即返回、直到首次写入才发出 SYN。若直接在普通 `prepare_tcp_socket` 中开启该选项，会破坏 `connect_until` 的成功语义：SOCKS/HTTP 入站可能在 TCP 握手实际完成前就报告成功，先读后写的对端也可能一直阻塞等待。

因此 Nexus 采用显式延迟连接模型：启用 TFO 时先返回延迟流对象，首次非空写入携带首批载荷通过 `MSG_FASTOPEN` 拨号，空首写或读先行则回退至普通拨号；整个过程与绝对连接期限、候选地址重试和异步取消严格一致。

## 核心组件与行为

- **`tcp_fast_open` 原语**：对非空首写使用 `MSG_FASTOPEN`，等待可写并检查 `SO_ERROR`，返回内核已接受字节数及错误。空首写走普通连接；候选地址循环仅在未接受任何字节时重试下一候选；内核不支持或禁用 TFO 时自动对同一候选回退普通连接。由于连接被拒前内核可能已先缓冲首批载荷，错误路径不得假定零字节提交。
- **`FastOpenStream`**：持有候选地址列表与绝对连接期限；首次非空写入携数据建连，读先行、空首写和半关闭自动走普通连接。支持单 executor 下一读一写并发访问并保留首写偏移；所有者销毁流前须完成取消与排空。
- **`FastOpenPhysicalConnector`**：组合 TLS ClientHello 首发写入、`FastOpenStream` 与字节流适配器；TLS 失败后保守终止而不再尝试其余候选地址。
- **出站接入规则**：
  - Trojan、AnyTLS、VLESS 物理出站配置 `tcp-fast-open #true` 后经 `FastOpenPhysicalConnector` 发送首包 ClientHello（VLESS Vision 经适配器执行直通读写）。
  - SS-2022 与 Snell 经 `FastOpenStream` 在首写携带加密请求头，覆盖 TCP 与流承载数据报路径。
  - `direct` 仅在存在已读 HTTP 改写请求或有序嗅探前缀时使用 TFO 拨号并避免数据重放；无前缀时回退普通连接，保持 SOCKS/HTTP 成功应答的语义一致。
  - 配置了 `detour` 的节点拒绝在自身声明 `tcp-fast-open`；显式 `detour "direct"` 沿用 `direct` 的物理选项，其他 detour 的物理连接选项归属底层出站。

## 验收要点

TFO 回归测试需在隔离网络命名空间中验证有/无 cookie 的实际 SYN 携包行为、服务端支持与拒绝、黑洞超时、读先行、空写、部分写与取消恢复；仅 `setsockopt` 成功或普通握手完成不构成 TFO 生效证据。
