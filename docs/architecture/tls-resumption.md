# TLS 1.3 PSK_DHE 1-RTT 会话恢复接口

`tls-resumption`（客户端侧独立子特性 `tls-resumption-client`）在既有无 socket 的 TLS 1.3 核心之上提供双端 1-RTT 票据恢复与客户端 external PSK，复用同一套 Hello、HRR、密钥调度、证书校验、记录层与 Finished 实现，不引入重复协议栈。

`tls-resumption` 特性显式启用恢复材料模块；普通 `tls` 特性仅保留空编译期模式标记，不向默认连接对象增加恢复指针、optional 或回调开销。启用路径由外层 owner 持有恢复材料，并将具体 policy 引用传入同一握手状态机。

共享握手方法以默认空参数包成员模板承载，保持默认调用源码不变，不承诺跨编译特性的二进制 ABI 兼容。

## 客户端

- `ResumptionCache<Capacity>` 是调用者拥有的有界票据缓存。`take` 将一张匹配且未过期票据转移给一次尝试；失败不会把其 secret 暗中放回缓存。
- `make_ticket_binding` 用认证名称、精确 SNI、ALPN、CA 集合以及调用者配置代次 scope 绑定材料。新连接创建时再次按实际参数计算和核对，防止把另一服务、验证身份或信任配置的票据挪用。
- `PskClientPolicy<ResumptionTicket,Clock>` 直接组合必要恢复材料供 TCP/QUIC 握手状态机复用（首次握手、服务器拒绝 PSK 后的完整证书回退与真实恢复共用同一状态机）。
- 客户端在握手应用阶段解析认证的 NewSessionTicket，将 nonce 派生的独立 PSK 交给指定 cache；普通无恢复路径仍丢弃有效票据，不持恢复状态。
- `ExternalPsk` 使用不同 binder 标签，客户端 policy 类型明确区分 external PSK 与 ticket resumption；external 成功不能报告为票据恢复。

Hello 最终 key share、扩展顺序和 padding 确定后才计算 binder；PSK extension 永远最后。HRR 更新 age、过滤散列不匹配或过期票据，并在原交换 owner 中按第一 Hello 的 synthetic transcript 重新计算 binder。

## 服务端

- `ServerTicketStore<Capacity>` 与 `PskServerPolicy` 由一个 executor 拥有。所有借用它的 policy 和 issuer 必须遵守同一执行所有权，当前接口没有隐含跨线程锁或全局缓存；恢复成功时省略 Certificate/CertificateVerify，并继续验证同一 Finished 算法。
- ticket 绑定精确 SNI、ALPN、credential chain 摘要与调用者 scope，服务器独立检查存储期限。opaque identity 是 CSPRNG 生成的 32B；secret 使用现有清理 `Secret`。
- 只有 client Finished 已验证并加入 transcript，才可 `take_issuer`。`ServerTicketIssuer::prepare` 使用单调 nonce、随机 age_add 和 opaque identity 产生待发送票据。
- `PendingServerTicket::publish` 必须在整条认证 ticket record 写完后调用；未发送或失败的 pending owner 不污染 store。成功 publish 只允许一次。

## 验证与成本边界

独立互操作与单元测试覆盖双散列 binder/票据参考核验、OpenSSL 双端与 Go 五组密钥交换的认证与 1-RTT 恢复、直接握手与 HRR、服务端拒票后的完整 PKI 回退、坏 binder/索引/散列/SNI/ALPN/凭据/过期负例，以及分配失败后同缓存新 owner 恢复。普通无恢复路径保持既有对象布局不变；当前协议层明确不启用 0-RTT early data，也不向对端通告未支持的 `early_data` 能力。QUIC 1-RTT / 0-RTT 恢复接口见[QUIC 会话恢复](quic-resumption.md)。
