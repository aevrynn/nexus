# 具名 HTTP 客户端架构

具名 HTTP 客户端（`http.named_client`，按 `http-client` / `http-client-h2` / `http-client-h3` 分级编译裁剪）为托管规则集拉取、远程节点订阅同步与 ACME 等后台 HTTPS 请求提供统一的连接池、出口绑定、DNS 引导与严格证书校验。完整配置字段与支持范围见[服务与基础设施配置详表](../configuration/services.md#6-http-clients-具名-http-客户端)与[支持矩阵](../planning/proxy-kernel-support-matrix.md)。

```kdl
http-clients {
    updates {
        outbound "direct"
        domain-resolver "bootstrap"
        ca-file "/etc/nexus/update-ca.pem"
        protocol "auto"
    }
    local-fetch {
        outbound "direct"
        domain-resolver "system"
        ca-file "/etc/nexus/local-ca.pem"
    }
}
```

## 依赖图与隔离边界

- **启动期环检测**：配置加载阶段将所有具名 HTTP 客户端、DNS 服务器、代理出站与规则集/订阅来源纳入统一依赖图校验，拒绝重复 tag、悬空引用、未编译能力与依赖环（例如用于下载远程规则集的出站不得反过来依赖该规则集本身），同时纳入 DNS bootstrap 与代理节点自身解析依赖。
- **直连内部连接器**：后台请求不绕回本机 Mixed 监听端口，而是通过内部连接器直接走选定出站；在启用 TUN 或系统代理时自动遵守平台防环回约束。
- **身份与池隔离**：HTTP framing、TLS 证书认证、DNS 解析与出站拨号分层独立。每次请求分别保留原始 URL scheme、authority、TLS 验证身份与选定出站，连接池绝不按 IP 合并不同 TLS 身份、凭据或出口视图。

## 连接池、多协议复用与流式背压

- **协议复用策略**：
  - **HTTP/1.1**：复用已完成自定界响应的持久连接；若复用连接失效且尚未交付响应状态，GET 请求可在原总期限内自动重拨一次。
  - **HTTP/2 与 HTTP/3**：在同一客户端实例上并发多路复用请求流，正文经流式消费者消费后按块归还接收窗口额度；单请求取消仅终止对应流。
  - **空闲回收与 Alt-Svc**：连接池空闲回收时间为 15 秒；具名 HTTP/3 连接池按实际目标端口区分直连与 Alt-Svc，完整维护 QUIC、静态 ECH 与所选代理 `PacketTunnel` 生命周期。
- **统一总期限与有界发布**：DNS 解析、拨号、TLS 握手、受控重定向与正文读取共享单个绝对截止期限。流式消费者拒绝、请求取消或正文超过配置上限时立即终止下载。规则集与订阅拉取（`nexus rule fetch` / `nexus rule watch` 及托管同步）仅在完成长度、格式与摘要校验后原子发布新快照，任何失败均完整保留当前有效版本。
- **安全与隐私**：严禁静默降级 HTTPS 或跨 origin 泄露认证头；日志与诊断输出严禁泄露 URL 中的凭据或令牌。

## 验证覆盖

回归测试覆盖配置引用与环检测、假连接器与受控 DNS 的多客户端并发隔离、HTTP/1.1·HTTP/2·HTTP/3 独立对端 framing / 证书拒绝 / ALPN / 截断 / 流式背压 / 取消、远程规则集原子发布与失败保留。
