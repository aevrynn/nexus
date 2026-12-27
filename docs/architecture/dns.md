# DNS、DNS 缓存与乐观缓存

Nexus DNS 子系统提供内部地址解析、DNS 代理消息交换、多视图共享缓存、在途请求合并、有序 DNS 规则、持久化快照与乐观刷新，核心设计原则见[路由、DNS 与状态原则](../design-principles/routing-dns-and-state.md)。Fake-IP 分配池、安全复用与重启保护见[Fake-IP 专题](dns-fakeip-engine.md)，完整配置字段与支持传输见[配置规范](../configuration/spec.md)与[支持矩阵](../planning/proxy-kernel-support-matrix.md)。

## 1. 上游传输与本地解析

- **多协议上游（13 类 `dns.servers`）**：支持 `local`、`hosts`、`udp`、`tcp`、`tls`（DoT，`dns-tls`）、`https`（DoH 1.1/2，`dns-https`，HTTP/2 `:authority` 自动为 IPv6 字面量加方括号，响应校验在匹配 `application/dns-message` 前自动剥离 `; charset=...` 等 `Content-Type` 参数）、`quic`（DoQ，`dns-quic`）、`https3`（DoH/3，`dns-https3`；DoQ/DoH3 复用连接遇陈旧传输错误时在共享 deadline 内自动重试一次）、`dhcp`（`dns-dhcp`）、`mdns`（`dns-mdns`）以及 3 类 VPN 专属上游 `tailscale`、`openvpn`、`openconnect`；引擎另内置 `FakeIP`（`dns.fake-ip`，`dns-fakeip`）与 `predefined` 规则动作（`dns.rules`），Linux 宿主链路 DNS 同步则由 TUN `host-dns`（`systemd-resolved` D-Bus）承担。加密传输统一复用自研 TLS 1.3/1.2 与证书信任边界，不引入额外 TLS 依赖。
- **异步 `local` 快照解析**：进程级后台线程每秒采集 `/etc/hosts` 与 `/etc/resolv.conf` 的有界不可变快照；进行中的查询固定起始快照，新查询使用最新快照。数字地址与 hosts 优先（解析 `/etc/hosts` 时跳过合法带作用域的链路本地 IPv6 行如 `fe80::1%lo0`，同时保持对畸形条目的严格拒绝），其余名称向快照中的 nameserver 发起可取消的异步 UDP/TCP 查询（支持最多 6 个搜索域与 `ndots` 顺序），热路径不再调用阻塞式系统 `getaddrinfo`。
- **报文校验与 EDNS(0)**：遵循 [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) 与 [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)，支持单问题递归查询、有界响应解析（65535B / 128 RR，预定义合成响应 4096B）、压缩指针边界校验、16 跳 CNAME 链防环检测、随机事务 ID 与来源端点匹配；UDP 收到匹配 `TC` 截断标志时在同一绝对 deadline 内自动回退 TCP。EDNS(0)（1232B）按 RFC 6891 §7 兼容上游合法标准扩展选项与 `DO=1`，并严格校验 ECS 范围；本地合成传输（`hosts`、`mdns`、本地 `tailscale`）收到 EDNS 查询时回显最小 OPT 记录，显式上游遇到无 OPT 的 `FORMERR` 时更换事务 ID 回退普通 DNS 重试。
- **双栈并发查询语义**：`CoalescedDualResolver`（`src/net/dns-shared/group_coalesced_resolve.cppm`）在统一绝对期限内通过 `capy::when_all` **并发**发起 `A` 与 `AAAA` 查询（带双槽取消语义），单族 `NODATA` 允许另一族成功，拒绝规范名冲突、前正后 `NXDOMAIN` 或超过 64 个候选地址的异常答复。

## 2. 职责与处理链路

DNS 子系统明确区分**内部地址解析**（返回候选地址、规范名、剩余 TTL 与来源视图）与**客户端 DNS 消息交换**（完整保留 RCODE、CNAME、authority、EDNS 与消息边界）：

```mermaid
flowchart LR
    A[内部解析或 DNS 请求] --> B[规范化与请求校验]
    B --> C[有序 DNS 规则与解析视图]
    C --> D{请求类别}
    D --> E[预定义答复或 FakeIP]
    D --> F[多视图缓存判定]
    F --> G[新鲜应答]
    F --> H[窗口内乐观过期应答]
    F --> I[在途合并并查询上游]
    H --> J[有界后台刷新]
    I --> K[校验并按代次发布]
    J --> K
```

## 3. 视图隔离、引导与防回环

- **解析视图身份**：解析视图由上游 profile、实际端点、出口/接口、规则与响应变换、ECS、本地配置快照及配置代次共同决定。先确定视图再查缓存，命中绝不跳过当前路由与响应过滤策略。
- **引导依赖与环检测**：上游域名、代理节点域名与业务域名分别声明解析依赖；配置加载期通过统一 DAG 校验拒绝重复 tag、悬空引用与解析依赖环，运行期携带查询深度与统一总 deadline（覆盖引导、连接、重试与 TCP 回退）。
- **防回环与否定不跨视图传播**：DNS 上游遵循出站路由与 TUN 绕行约束。有效 `NXDOMAIN`/`NODATA` 属于权威否定结果而非传输错误，默认不向不同信任域上游静默回退。

## 4. 缓存键、TTL、负缓存与代次屏障

- **多维缓存键**：缓存按规范化 `QNAME`、`QTYPE`、`QCLASS` 与解析视图身份分键（ECS 纳入前缀与作用域隔离）；不将事务 ID 或请求方特有传输字段混入可复用缓存。
- **TTL 与负缓存（[RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html)）**：正缓存按 CNAME 链与目标 RRset 的最小 TTL 扣除解析耗时并随单调时钟递减，完整保留上游有效 TTL（对齐 `sing-box`，不施加人为 600 秒截断），零 TTL 不缓存。具备覆盖终点的 authority SOA 时按 `min(SOA.TTL, SOA.MINIMUM)`（受链 TTL 约束）缓存 `NXDOMAIN`/`NODATA`；超时、`SERVFAIL`、`REFUSED` 等临时错误独立短期退避，绝不冒充 `NXDOMAIN`。
- **防旧值复活屏障**：每次外部查询登记代次令牌；较新的正答复、确定否定答复、运行期切换路由模式（`rule`/`global`/`direct`）或显式 `global-outbound` 触发的缓存清空都会立即令同键更早的在途查询令牌失效，防止慢查询在更新或清空后将过期记录重新写回缓存。
- **同键合并**：同语义键的前台未命中共享单次上游查询，同时每个等待者保留各自独立的 deadline 与取消语义；首个等待者取消不会中断其余等待者，服务停机时统一取消并排空在途查询。

## 5. 乐观缓存（Serve-Stale）状态模型

对允许缓存的正应答定义取得时间 $t_0$、新鲜期限 `fresh_until = t0 + effective_ttl` 与过期可用截止 `stale_until = fresh_until + stale_window`。命中与刷新失败均不推进这两个期限：

| 状态 | 前台行为 | 后台与失效策略 |
| --- | --- | --- |
| 无记录 | 同键合并后等待上游 | 受请求 deadline 与上游并发配额约束 |
| 新鲜 | 返回扣减后剩余 TTL 的应答 | 正常提供新鲜结果 |
| 已过期且在 `stale_window` 内 | 立即返回短正值对外 TTL（不大于剩余窗口，不足 1 秒则不再返回 stale）并标记过期年龄 | 触发去重后的有界后台刷新，受全局预算与退避约束 |
| 超出 `stale_window` | 按未命中处理，同步等待上游 | 即使上游失败也不无限延长窗口 |
| 视图切换、主动清空或策略不符 | 绕过并失效旧记录 | 旧代刷新结果禁止写回 |

乐观模式为显式配置策略，默认仅作用于可接受的正应答；负缓存、策略拒绝、临时故障与 FakeIP 不进入乐观状态机。刷新成功返回权威否定应答时替换旧正值；临时失败则保留窗口内旧值并施加带抖动退避。

## 6. 持久化快照与 FakeIP 协作

- **磁盘快照（`NXDN04`）**：Core 可在正常关闭与受控刷新时将多视图 DNS 缓存以有界原子快照落盘，保存快照时间、32 位剩余 TTL 与视图语义指纹。内存缓存按访问检查过期，容量不足时按 LRU 淘汰。写快照时同步清理已失效的记录，仍处于乐观缓存窗口的应答仅保留在内存中。S2 使用独立指纹，旧格式快照由缓存预算自动淘汰。重启恢复时核对上游与策略指纹，并按停机经过时间扣减剩余 TTL（时钟回拨或不可信时丢弃受影响记录，绝不重送完整原 TTL）。
- **与 FakeIP 解耦**：FakeIP 域名归属由专用分配池与 WAL 状态独立维护，普通乐观缓存绝不延长已过期或丢失的 FakeIP 映射。

验证覆盖见[验证体系与实机基线](../planning/validation.md#2-dns-与持久状态验证)。
