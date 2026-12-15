# Fake-IP 分配池与连接嗅探

启用 `dns-fakeip` 特性后，Nexus 统一管理专用 DNS 监听、双栈 IPv4/IPv6 FakeIP 分配池与持久化重启隔离状态（`state.fakeip`），完整接入 SOCKS5、Mixed、透明 TCP（`redirect`/`tproxy`）、Linux UDP TPROXY 与路由式 TUN（含 `TunHost`/`TunFakeIp` 全功能 FakeIP UDP 代理出站、`UdpAliasFlow` UoT 封帧、回包源地址重写、进程元数据与流量路由记录）。Fake-IP 是发给客户端的短期合成地址令牌：代理拨号前先通过权威映射反查原始域名，再经对应 DNS 视图解析真实目标地址，绝不将 Fake-IP 发送到公网。完整配置与边界见[配置规范](../configuration/spec.md)与[支持矩阵](../planning/proxy-kernel-support-matrix.md)。

## 1. 视图隔离与热重载

- DNS 规则热重载时发布全新策略视图，已接收的 DNS 请求与存量流保留各自起始视图，同名域名可在不同视图下并存而不串扰；仅切换出站策略组选择时沿用当前 DNS 视图。
- 持久化存储 `state.fakeip`（`fakeip.meta` + `fakeip.wal` + `fakeip.ckpt`，取代早期独立历史目录方案）记录受保护地址范围与最长隔离期；进程重启后在隔离窗口内拒绝池内未知旧地址，待隔离到期后按当前配置策略重新发布。

## 2. 地址池、双向索引与安全复用

- **范围与冲突检测**：IPv4 常见池段为 `198.18.0.0/15` 的受限子网，IPv6 支持 ULA `fc00::/7`、RFC 5180 `2001:2::/48`（默认）或 RFC 6666 `100::/64`（前缀不长于 `/96`）；池范围、排除保留地址、地址族、DNS 视图、实例 owner 与配置代次共同构成池身份，启动时检测宿主/内网/VPN 冲突，变更范围或 owner 时不静默复用旧映射。
- **串行协调与双向映射**：共享注册表通过串行同步保护同时维护 `canonical_domain + qtype + view → lease` 与 `fake_address → lease` 双向映射，确保并发查询不会将同一合成地址分配给两个域名；单条租约记录唯一代次、对外 TTL、最后一次发布到期界限、活动连接 pin 计数与持久状态。
- **带 pin 的安全 LRU 复用**：仅允许从满足以下全部条件的槽位中回收最久未使用条目：
  1. 无活动连接引用（`pin == 0`），且无未完成发送的待发 DNS 应答 pin；
  2. 此前发给客户端的对外 TTL 加上传播与时钟缓冲已彻底过期；
  3. 持久恢复与代次策略允许复用。
- **池满、查询兼容性与未知地址策略**：FakeIP 查询接受 `AD`/`CD` 标志位、下划线（`_`）域名标签、`DO=1`、最长 `65535` 字节 RFC 1035 查询与入站 EDNS0 选项（按 RFC 6891 §6.2.3 将 `< 512` 的 UDP payload size 钳制为 `512`）；当未配置 `ipv6-pool` 时对 `AAAA` 查询直接返回合成 `NOERROR/NODATA`，避免双栈客户端向真实上游泄露或等待超时。无合格可复用槽位时向 DNS 客户端返回 `SERVFAIL` 并计数，绝不强行抢占已发布地址；流量目的地址落入任何已登记或历史保留 Fake-IP 范围但无有效映射时一律拒绝，绝不将其当作普通公网 IP 直连，同时在拨号候选过滤阶段拒绝所有落入 Fake-IP 空间的解析结果以防回环。

## 3. 崩溃恢复与持久化策略

Core 通过 `fakeip-crash-mode` 提供两种明确的持久保证模型：
- **`"range-reserve"`**（默认高吞吐模式）：通过 WAL 预先持久提交地址段预留与高水位，定期写 `fakeip.ckpt` 快照，避免逐条分配同步写盘导致闪存磨损；崩溃重启后跳过未 checkpoint 区间并结合隔离期防止旧地址被立即复用，未知旧地址安全拒绝。
- **`"per-mapping"`**（逐条落盘模式）：在向客户端发出 DNS 应答前先将映射同步提交至持久存储，提供崩溃后每条已应答映射均可反查的强恢复保证。

恢复阶段校验范围、保留段、owner、代次与双向唯一性；遇到损坏或不兼容版本时保留现场并显式报错，绝不静默清空后立即重发旧地址。详见[缓存与持久状态](state-and-cache.md)。

## 4. 连接嗅探与元数据源优先级

入站捕获连接时始终保留原始目的 IP/端口与来源元数据：
- **Fake-IP 权威反查**：目的地址命中 Fake-IP 池时反查权威映射并 pin 租约，以原始域名进入有序路由。
- **普通 IP SBO 协议嗅探**：对非 Fake-IP 连接可按显式 `sniff` 规则动作执行小缓冲优化（SBO，`NEXUS_SNIFF_INLINE_BYTES` 默认内联栈缓冲，超长时按需溢出到堆）协议嗅探，提取**不可信候选域名**（标记为嗅探来源，绝不与显式代理域名或 Fake-IP 混同）：

| 协议 | 提取字段 | 边界与限制 |
| --- | --- | --- |
| TLS ClientHello（`sniff.tls`） | 明文 SNI、ALPN | 支持跨记录任意长度 SBO 重组与旧版握手（默认上限对齐 sing-box `sniff-max-bytes=65535`，设为 `0` 解除上限）；检测到 ECH（含 GREASE）时保留原始结果并将不可验证外层 SNI 按策略保守处理 |
| 明文 HTTP/1.1（`sniff.http`） | `Host` 或绝对 URI authority | 校验头大小与字段上限；绝对目标与 `Host` 冲突或为数值地址时按无域名处理 |
| UDP / QUIC（`sniff.quic`） | QUIC Initial 等数据报元数据 | 支持跨包重组（默认 `sniff-max-packets=16`，`0` 解除上限），无法解析或加密时保留原 IP 目标 |

- **无损预读重放、`sniff` + `resolve` 与默认 `metadata-only`**：嗅探默认遵循与 sing-box 对齐的安全上限（`sniff-timeout-ms=300`、`sniff-max-packets=16`、`sniff-max-bytes=65535`、`sniff-max-flows=0`、`sniff-skip-ports` 默认跳过常见邮件端口，均可按配置调大或设为 `0` 取消上限），消费的流字节或数据报在后续拨号成功后按原序精确重放一次；纯 UDP 嗅探器自动跳过 TCP 预读，服务端先发端口保留先前嗅探字段。默认仅更新路由元数据而不改写真实拨号 IP；以 IP 为目标的 TCP 连接支持 `sniff` + `resolve`（回退按 `sniffed_domain` 解析并仅在解析成功后清除 `input.ip`），仅在显式配置覆盖目标时才按嗅探域名重新解析并对所有真实候选地址复查访问策略。

验证覆盖见[验证体系与实机基线](../planning/validation.md#2-dns-与持久状态验证)。
