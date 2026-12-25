# 0005：自研 HTTP/1.1 与无 I/O HTTP/2·HTTP/3 核心

状态：已采纳。

## 背景

HTTP 能力贯穿代理入站/出站、传输层（WebSocket、HTTPUpgrade、gRPC、XHTTP、H2Mux、Naive）、DoH/DoH3、远程规则集/订阅拉取与控制面 API，需要在可控代码体积下同时满足严格的消息边界与多协议复用。

## 决策

- **HTTP/1.1 自研**：增量解析、编码、chunked 校验、连接复用与消息定界均由 Nexus 自行实现，不引入第三方 HTTP/1.1 解析或客户端库。
- **HTTPS 分层组合**：由自研 HTTP 层叠加自研 TLS 状态机与异步流构成，client 与 server 共享核心分层。
- **HTTP/2 基于无 I/O `libnghttp2` 核心**：静态链接锁定的 `libnghttp2` 核心作为纯内存协议帧引擎，由 Nexus 统一管理 Corosio I/O、自研 TLS ALPN、会话内存预算与协程生命周期；不引入其工具/示例程序或附带 TLS/事件循环栈。
- **HTTP/3 基于无 I/O `ngtcp2` / `nghttp3` 核心**：配合自研 TLS 与共享 UDP 传输层支撑 DoH3、具名 HTTP 客户端 H3、Naive H3 与 MASQUE。

## 影响

- 协议核心与 OS 套接字、Corosio 驱动及具体业务用途解耦，支持在内存对端直接做完整协议与故障测试。
- 通过 CONNECT 隧道转发目标 HTTPS 与 Nexus 自身终止/发起 HTTPS 保持清晰区分，互不混淆语义。

详细设计见[HTTP 栈](../architecture/http.md)、[HTTP 代理线规](../architecture/http-proxy-spec.md)与[QUIC 依赖边界](../build/third-party-modules.md#quic-依赖边界)。
