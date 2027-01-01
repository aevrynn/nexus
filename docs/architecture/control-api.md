# Nexus 控制面架构与安全边界

本文档阐述 Nexus 控制面（本地 IPC、HTTP/JSON、多路复用 WebSocket、Web 控制台与 OpenMetrics）的架构设计、信任边界与流量计数语义。

> **权威协议与端点参考已独立拆分，不再在此重复维护**：
> - **HTTP 控制面（`/v1/*`、`/v1/ws`、`/metrics`、插件 HTTP 挂载、`dashboard-root`）**：见 [HTTP 控制面与 `/metrics` 参考](../reference/control-api.md)
> - **本地 IPC（`NEXUS/1` 线规、24 条命令、`SO_PEERCRED` / `getpeereid` / Named Pipe DACL 安全模型）**：见 [本地 IPC (`NEXUS/1`) 参考](../reference/ipc.md)
> - Linux 使用 [`nxd control`](../reference/cli.md#7-本地控制面客户端-control)，macOS、Windows 和开发版使用 `nxd control`。

---

## 1. 双通道架构与统一核心状态机

Nexus 独立内核对外同时暴露 **本地 IPC（`NEXUS/1`）** 与 **HTTP/1.1 控制面（`/v1/*` + `/v1/ws` + `/metrics`）**，二者共享同一个运行期状态快照器与命令调度器，确保任何一侧触发的模式切换、策略组选择、连接终止与配置热重载均具备一致的原子性与代次语义：

```mermaid
flowchart LR
    CLI["CLI / systemd / 运维脚本"] -->|NEXUS/1 UDS / Named Pipe| IPC["本地 IPC 网关\n(OS 内核凭据认证)"]
    GUI["Desktop / Android / Apple / Web UI"] -->|HTTP/1.1 + /v1/ws| HTTP["HTTP 控制面\n(Bearer + Origin/CORS)"]
    Prom["Prometheus / 监控"] -->|GET /metrics| HTTP
    IPC --> Core["统一控制调度器 & 只读快照器\n(control-generation / 串行发布)"]
    HTTP --> Core
    Core --> Runtime["路由引擎 / 策略组 / 监听器 / 日志环"]
```

- **本地 IPC（`NEXUS/1`）**：面向本机 CLI、Linux `systemd` 与低权限只读监控账户（`read-uid`），依赖操作系统内核身份认证（Linux `SO_PEERCRED`、macOS `getpeereid`、Windows Owner-Only SDDL DACL + 客户端管道属主 SID 校验与 `3s` `CancelIoEx` 重叠 `TransactNamedPipe`），零令牌传递。
- **HTTP 控制面**：面向原生四端 GUI（Desktop / Android / Apple）、Web 控制台及 OpenMetrics 采集器，提供结构化 JSON、RFC 6455 单连接多路复用 WebSocket 与低基数 `/metrics`。

---

## 2. 信任边界、认证与防跨站保护

- **默认关闭**：控制服务默认不启动；仅在配置中显式声明 `control socket="..."` 或 `control http-listen="..."` 时启用。
- **零 URL 令牌原则**：HTTP 路由严禁通过 `?token=` / `?secret=` 传递凭据（直接返回 `401`）；`/v1/ws` 握手禁止 `?token=` / `?secret=`（直接返回 `400`），浏览器客户端在 `101` 升级后通过首条 WebSocket 文本帧在 5 秒窗口内完成常量时间 Bearer 鉴权（失败/超时回复 Close `4401`，未鉴权阶段忽略 Ping 帧且退出时清零分片缓冲）。
- **防跨站 WebSocket 劫持（CSWSH）与 CORS 白名单**：HTTP 跨源访问与 `/v1/ws` 升级均执行严格的 `Origin` 校验，仅放行空 `Origin`（原生客户端）、与 `Host` 同源或显式配置的 `cors-allow-origin` 精确白名单（不无条件放行跨端口回环 Origin）；非回环 `http-listen` 绑定强制要求配置 `bearer-token-file`（`16..512` 字节）。
- **只读Web 控制台沙箱**：`nxd dashboard export` 将资源解压至新目录。`nxd` 对 `dashboard-root` 仅允许 `GET`/`HEAD`，附带零内联脚本 CSP 与 `X-Frame-Options: DENY`，且绝不绕过 `/v1/*`、`/metrics` 和插件挂载路径的鉴权分发。
- **持久化与跨代防误操作**：
  - `control-generation` 随每次成功重载或策略组发布递增，进程重启生成全新 `instance` ID。本地 IPC 的 `select` / `close` 可携带 `control-generation` 与 `instance`，不匹配即返回 `stale-generation`。
  - 配置 `selector-state-directory` 时，策略组手动选择经目录独占锁 → 编译候选路由 → 临时文件同步 → 原子替换 `selectors.state` → 发布内存选择，确保异常中断不会留下半写状态。
  - `POST /v1/reload` / IPC `reload` 仅重载启动时锚定的主配置，绝不接受外部传入任意路径或远程 URL；涉及不可热重载边界的变更返回结构化 `restart_required` 与 `restart_reasons[]` 并完整保留旧运行时。
  - 运行期路由模式（`RuntimeRouteMode`）在 `select`、健康选路与在线 TUN 重载间保持单一共享指针并挂载至 `endpoint_server`，跨模式切换/重启保留显式 `global-outbound`，变更活动模式或全局出站时自动清空 DNS 与反查缓存；`close` / 策略组会话关闭经 `TrafficRegistry::set_close_wake` 触发即时跨线程唤醒。

---

## 3. 流量计数与快照契约

### 公共转发边界计数

- 每个逻辑会话在公共转发边界记录上行（客户端 → 目标）与下行（目标 → 客户端）的有效载荷字节；同一字节绝不因多层代理链（`detour`）重复计数。
- 外层协议封装（SOCKS5 协商、CONNECT 响应、TLS/QUIC framing、TCP 重传、链路层头）不混入用户流量计数；`splice(2)`、批处理与零拷贝路径遵循同一统计契约，取消、半关闭或丢弃的数据不计入成功转交。
- **分协议交付边界**：
  - **TCP**：直连按成功部分写入计数；代理出站按完整写操作计数；预读与 TFO 前缀只计一次；普通 HTTP 正向代理计实际转发的 HTTP 应用消息。
  - **UDP**：计完整转交的 payload，按逻辑关联汇总（覆盖单关联多目标）。
  - **CONNECT-IP / TUN**：CONNECT-IP 计完整承载 IP 包；MASQUE 服务端下行在 Capsule 确认后累加；TUN 转发（含 TUN UDP 代理流与 FakeIP UDP 代理流，均写入流量路由记录与进程元数据）按入队与 socket 写入交付边界计数，不重复计算重传 TCP payload。

### 快照一致性与 `SIGUSR1` 本机快照

- 公共转发统计的进程累计与会话字节使用无符号 64 位计数，JSON 接口以十进制字符串表示。进程重启时这些统计从零开始。动态用户目录配置缓存后可恢复配额已用量与本期计量，会话数在重启时清零。[动态用户计量与缓存](../reference/control-api-streams.md#升级旧缓存)
- 快照按监听器无锁采样，允许并发写入下存在单个写入时点的极微时间偏差，不追求全局停顿强一致；OpenMetrics 汇总指标严格维持低基数，禁止使用域名、源 IP 或会话 ID 作为标签。
- 使用 `nxd run --traffic-stats` 启动后，向进程发送 `SIGUSR1` 可直接向 `stderr` 打印各监听器、活动连接（含 `can-close` 标记）与全局汇总统计。

---

## 4. 验收基线

- 验证本地 IPC（Linux `SOCK_SEQPACKET` / `SO_PEERCRED`、macOS `SOCK_STREAM` / `getpeereid`、Windows Named Pipe Owner SDDL DACL + 客户端属主 SID 校验）的同 UID 管理权限、`read-uid` 脱敏只读权限、`stale-generation` 保护与异常退出清理。
- 验证 HTTP `/v1/*` 常量时间 Bearer 鉴权、`Host` / `Content-Type` / CORS 白名单预检、组件级 `/v1/health`、`POST /v1/reload` 的 `202 Accepted` + `restart_required` / `restart_reasons` 契约、`/v1/groups` 的 `display_name` 透传、`/v1/ws` 握手与 5s 首帧鉴权（`4401` / `1009` / `403` / `400`），以及静态控制台的导出、CSP 与 `HEAD` 响应。
- 在直连、代理链、UDP、`splice` 与 TUN 路径注入已知字节流，核验双向计数精度、会话并发关闭与换代排空无计数重复或悬空泄漏。
