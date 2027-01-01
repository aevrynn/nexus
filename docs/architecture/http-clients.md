# 具名 HTTP 客户端架构

服务用具名 HTTP 客户端拉取托管规则集，管理工具用它同步 HTTPS 订阅。二者复用 `http.named_client` 实现，各自在进程内维护连接池、绑定出口、引导 DNS 并校验证书。可按 `http-client`、`http-client-h2`、`http-client-h3` 分级编译。配置字段与支持范围见[服务与基础设施配置详表](../configuration/services.md#6-http-clients-具名-http-客户端)与[支持矩阵](../planning/proxy-kernel-support-matrix.md)。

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

- 加载原生配置时，内核校验具名 HTTP 客户端、DNS 服务器、代理出站与规则集之间的依赖。管理工具在展开订阅前还会核对清单中的 HTTP 客户端、解析器和出站，拒绝依赖待下载节点的引导配置。
- **直连内部连接器**：后台请求不绕回本机 Mixed 监听端口，而是通过内部连接器直接走选定出站；在启用 TUN 或系统代理时自动遵守平台防环回约束。
- **身份与池隔离**：HTTP framing、TLS 证书认证、DNS 解析与出站拨号分层独立。每次请求分别保留原始 URL scheme、authority、TLS 验证身份与选定出站，连接池绝不按 IP 合并不同 TLS 身份、凭据或出口视图。

- 后台规则刷新保留 HTTP 下载需要的配置。每个客户端仅拷贝选中的客户端设置。直连且 DNS 无代理依赖时，保留解析服务器、视图和拨号设置，省去转发规则和出站表。经代理拨号或 DNS 本身有出站依赖时，保留物理出站顺序、端点和 DNS 策略，以免引导解析或中转使用了错误的下标。
- 同一次重载的凭据核对、DNS 规则加载和路由发布使用同一份规则内容。需要重建监听器时复用本轮已取回的规则。后台下载、正文比较和摘要校验在管理锁外执行。配置代次切换时丢弃旧下载的结果，后台管理器无需再保存完整 KDL 文本。

## 连接池、多协议复用与流式背压

- **协议复用策略**：
  - **HTTP/1.1**：复用已完成自定界响应的持久连接；若复用连接失效且尚未交付响应状态，GET 请求可在原总期限内自动重拨一次。
  - **HTTP/2 与 HTTP/3**：在同一客户端实例上并发多路复用请求流，正文经流式消费者消费后按块归还接收窗口额度；单请求取消仅终止对应流。
  - **空闲回收与 Alt-Svc**：连接池空闲回收时间为 15 秒；具名 HTTP/3 连接池按实际目标端口区分直连与 Alt-Svc，完整维护 QUIC、静态 ECH 与所选代理 `PacketTunnel` 生命周期。
- DNS 解析、拨号、TLS 握手、受控重定向与正文读取共享单个绝对截止期限。流式消费者拒绝、请求取消或正文超过配置上限时终止下载。`nxd rule fetch` 和 `rule watch` 校验规则集后原子替换文件。订阅发布与服务重载分别确认，失败处理见 [`provider` 命令](../reference/cli.md#4-节点提供源-provider)。
- **安全与隐私**：严禁静默降级 HTTPS 或跨 origin 泄露认证头；日志与诊断输出严禁泄露 URL 中的凭据或令牌。

## 验证覆盖

回归测试覆盖配置引用与环检测、假连接器与受控 DNS 的多客户端并发隔离、HTTP/1.1·HTTP/2·HTTP/3 独立对端 framing / 证书拒绝 / ALPN / 截断 / 流式背压 / 取消、远程规则集原子发布与失败保留。
