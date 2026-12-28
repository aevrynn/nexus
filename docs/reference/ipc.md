# Nexus 本地 IPC (`NEXUS/1`) 参考

本文档为 Nexus 独立内核原生本地 IPC 协议（`NEXUS/1`）的权威参考，详细说明 Unix Domain Socket 与 Windows Named Pipe 的线规封装、全量命令集、OS 内核级身份认证安全模型，以及本地 IPC 与 HTTP 控制面的架构分工。所有行为均与 `src/app/tools/control*.cpp*` 与 `src/app/tools/proxy_control*.cppm` 源码保持一致。

> **相关参考**：[HTTP 控制面与 `/metrics` 参考](control-api.md) · [CLI 参考](cli.md) · [KDL 2.0 配置参考](../configuration/spec.md) · [控制面架构与安全边界](../architecture/control-api.md) · [跨平台路径与隔离边界](../platform/cross-platform-os-boundaries.md)

## 目录

- [1. 架构分工：本地 IPC vs HTTP 控制面](#1-架构分工本地-ipc-vs-http-控制面)
- [2. 传输层与平台差异](#2-传输层与平台差异)
- [3. `NEXUS/1` 线规帧格式](#3-nexus1-线规帧格式)
- [4. 对端认证与 OS 安全模型](#4-对端认证与-os-安全模型)
- [5. 完整 IPC 命令参考](#5-完整-ipc-命令参考)
- [6. 只读角色 (`read-uid`) 权限矩阵](#6-只读角色-read-uid-权限矩阵)
- [7. 多端连接与路径隔离拓扑](#7-多端连接与路径隔离拓扑)

---

## 1. 架构分工：本地 IPC vs HTTP 控制面

Nexus 同时提供 **本地 IPC（`NEXUS/1`）** 与 **HTTP 控制面（`/v1/*` + `/v1/ws` + `/metrics`）**，二者共享同一个内核状态机与操作调度器，但在职责与适用场景上有清晰分工：

| 维度 | 本地 IPC (`NEXUS/1`) | HTTP 控制面 (`/v1/*`, `/v1/ws`, `/metrics`) |
| --- | --- | --- |
| **承载通道** | Linux/macOS Unix Domain Socket；Windows 本地 Named Pipe | 回环或受控 TCP 端口（HTTP/1.1 + SSE + RFC 6455 WS） |
| **认证方式** | 操作系统内核凭据（`SO_PEERCRED` / `getpeereid` / Named Pipe Owner DACL），**零明文令牌** | 常量时间 `Authorization: Bearer <token>` + `Host` / CSWSH `Origin` / `cors-allow-origin` |
| **载荷格式** | 紧凑明文键值线规（单次请求/响应），低延迟、零解析依赖 | 结构化 JSON、SSE 实时流、多路复用 WebSocket、OpenMetrics 1.0.0 |
| **典型调用方** | Linux 的 `nxc control`、其他平台组合入口的 `nxd control`、Linux `systemd` `ExecReload`/运维脚本、受限只读监控账户（`read-uid`）、本地特权辅助进程 | Desktop GUI（Slint）、Android App、Apple App（SwiftUI）、内置 Web Dashboard、Prometheus |
| **默认启用** | 配置 `control socket="..."` 时启用 | 配置 `control http-listen="..."` 时启用 |

---

## 2. 传输层与平台差异

| 平台 | 套接字 / 管道类型 | 最大请求字节 | 最大参数数 | 最大响应字节 | 并发连接上限 | 超时约束 |
| --- | --- | --- | --- | --- | --- | --- |
| **Linux** | `AF_UNIX` + `SOCK_SEQPACKET`（单报文边界） | `1024 B` | `8` | `65536 B` | `32` 个对端 | 服务端等待请求 `2s`；CLI 等待响应 `3s` |
| **macOS / 其他 POSIX** | `AF_UNIX` + `SOCK_STREAM`（写完后 `shutdown(SHUT_WR)` 标志 EOF） | `1024 B` | `8` | `65536 B` | `32` 个对端 | 服务端等待请求 `2s`；CLI 等待响应 `3s`；`sun_path` 限 `104` 字节 |
| **Windows** | 重叠异步本地 Named Pipe（`PIPE_TYPE_MESSAGE \| PIPE_READMODE_MESSAGE \| PIPE_REJECT_REMOTE_CLIENTS`） | `4096 B` | `16` | `65536 B` | `4` 个异步管道实例槽位 | 客户端以 `FILE_FLAG_OVERLAPPED \| SECURITY_IDENTIFICATION` 打开管道、校验服务端所有者 SID 后使用重叠 `TransactNamedPipe` + `3s` `CancelIoEx` 超时收发 |

### 路径安全与清理保证

- **Linux / POSIX**：
  - 服务端在启动期校验 socket 父目录归当前有效用户（`euid`）所有，且除所有者外无写权限（私有模式要求目录 `0700`、socket `0600`；启用 `read-uid` 共享只读模式时目录可为 `0711` 仅允许遍历、socket 权限 `0666` 并完全由内核 UID 拦截）。
  - Linux 通过打开目录 FD 并经由 `/proc/self/fd/<dirfd>/<name>` 锚定绑定，避免路径符号链接竞态（TOCTOU）。
  - 路径若已被其他存活实例占用则启动直接失败；进程优雅退出时仅删除自己创建的 socket 文件。
- **Windows**：
  - 管道名经 `normalize_windows_pipe_name` 规范化至 `\\.\pipe\<name>`；首个实例强制携带 `FILE_FLAG_FIRST_PIPE_INSTANCE`，避免被其他进程抢先劫持同名管道。

---

## 3. `NEXUS/1` 线规帧格式

每个本地 IPC 连接严格执行“**一请求 → 一响应 → 关闭连接**”事务语义。

### 请求帧

```text
NEXUS/1 <command>[\0<arg1>\0<arg2>...]
```

- 固定协议头前缀：`NEXUS/1 `（注意尾部有一个 ASCII 空格）。
- `<command>` 后若有参数，每个参数前以单个 NUL 字节（`0x00`）分隔，因此参数值内部可以安全包含空格、引号与 UTF-8 字符（但不允许内嵌 NUL）。
- Linux（`SOCK_SEQPACKET`）与 Windows（`PIPE_TYPE_MESSAGE`）天然保留单次报文边界；macOS（`SOCK_STREAM`）客户端发送完整个请求帧后必须调用 `shutdown(fd, SHUT_WR)` 通知服务端请求结束。

### 响应帧

**成功响应：**

```text
NEXUS/1 OK\n<payload>
```

**错误响应：**

```text
NEXUS/1 ERROR\n<error-code>\n
```

常见稳定错误码：

| 错误码 | 含义 |
| --- | --- |
| `permission-denied` | 当前对端 UID（如 `read-uid` 只读账户）无权执行该变更或敏感查询 |
| `invalid-command-or-arguments` | 未知 IPC 命令或参数数量/格式不合法 |
| `stale-generation` | 传入的 `control-generation` 或 `instance` 与当前运行实例/代次不匹配 |
| `stale-instance` | 受保护的重载或结果查询指向另一服务实例 |
| `invalid-source-id` | 配置内容指纹必须是 64 个小写十六进制字符 |
| `reload-busy` | 已有配置重载任务在途 |
| `reload-unavailable` | 当前运行模式不支持在线热重载 |
| `unknown-group` / `unknown-outbound` / `unknown-connection` / `unknown-operation` / `unknown-server` | 目标对象不存在 |
| `invalid-id` / `invalid-mode` / `invalid-level` / `invalid-domain` / `invalid-logs-argument` | 参数格式或取值非法 |
| `log-ring-unavailable` / `fakeip-unavailable` / `dns-unavailable` | 对应运行时子系统未启用 |
| `selector-active-persistence-uncertain` | 策略组内存选择已原子切换并生效，但目录 `fsync` 失败导致落盘持久性不确定 |

---

## 4. 对端认证与 OS 安全模型

### Linux：`SO_PEERCRED` 内核凭据校验

- 服务端对每个接入连接调用 `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &ucred, ...)` 获取内核强制填充的 `uid` / `pid`。
- **同 UID（`ucred.uid == geteuid()`）**：授予完整管理员权限（`administrator`）。
- **配置 `read-uid=<uid>`**：允许额外指定一个独立 Linux UID 获得只读监控权限（`reader`）；服务端明确拒绝内核 `overflowuid`（`/proc/sys/kernel/overflowuid`），防止用户命名空间未映射 UID 绕过。
- **双向校验**：客户端通过 `nxc control <socket> --server-uid <uid> ...` 同样使用 `SO_PEERCRED` 校验服务端进程 UID，防止连接到伪造 socket。

### macOS：内核 `getpeereid` 与 App Group 沙箱隔离

- 独立核心 UDS 服务端使用 `getpeereid(fd, &uid, &gid)` 实施同 UID 鉴权（以及可选 `read-uid` 只读鉴权）。
- macOS / iOS 应用端通过 App Group 沙箱目录权限与受控 `NEPacketTunnelProvider` 边界隔离本地控制面，零外部令牌暴露。

### Windows：Owner-Only SDDL DACL + 禁止远程客户端

- 管道创建时显式传入安全描述符 SDDL **`D:P(A;;GA;;;OW)`**（受保护 DACL，仅授予对象所有者 `GENERIC_ALL`，拒绝其他本地用户）。
- 强制开启 **`PIPE_REJECT_REMOTE_CLIENTS`**，从内核层面彻底禁止通过 SMB 命名管道的远程访问。

---

## 5. 完整 IPC 命令参考

Linux 发行包使用 `nxc control <socket> <cmd> [args...]`，组合入口使用 `nxd control <socket|pipe> <cmd> [args...]`。`connection <id>` 在 CLI 层写作 `connection show <id>`。线协议中每个参数是单独的令牌。

Linux 客户端以非阻塞方式连接、发送和收取一帧回复，三步共享 3 秒截止时间。订阅工具发布文件前使用 `reload prepare`，只查询当前服务是否可重载，不持有服务锁。文件替换后，重载请求和操作查询共用 30 秒预算。只有操作查询可以重复，重载请求只发送一次。收到明确拒绝时，工具会再次核对实例、控制代次和输出文件，再尝试恢复旧文件。断连或状态未知时停止发布并返回失败。

已选择出站的 TUN 或透明 TCP 连接有上行、尚无下行字节时，`connections` 和 `connection` 额外返回 `upload-only=1`。该字段只描述采样时的流量方向。

`status` 的 `listeners=N` 只统计真实监听器。存在独立端点时，状态表另列 `listener=N port=0`，可用 `connections N` 查询它的连接。仅运行端点时该索引为 0。统计总流量时按实际返回的各行求和，每行只计一次。

| 命令与线规参数 | 返回载荷摘要与说明 |
| --- | --- |
| `status` | 实例 ID（`instance`）、`control-generation`、可选 `listener-generation`、`network-generation`（Linux 链路/路由快照及双栈默认路由计数）、组件状态（`component=listeners\|dns\|tun`）、重启标记（`restart-required=1 restart-reasons=...`）、各监听器端口/活动数/累计字节（含 `direct-upload`/`direct-download`/`proxy-upload`/`proxy-download`）及策略组当前选择（含引号转义）。 |
| `mode [<rule\|global\|direct> [<outbound>]]` | 无参数时返回当前 `mode=... outbound=...`；带参数时切换全局路由模式（`global` 可同时指定全局出站标签；跨切换/重启保留显式 `global-outbound`，变更活动模式或全局出站时自动清空活动 DNS 缓存）。 |
| `connections <listener> [after_id]` | 分页列出指定监听器的活动连接（单页最多 96 条并受 64 KiB 回复上限约束），返回 `next` 游标、分路径流量（`direct-upload`/`direct-download`/`proxy-upload`/`proxy-download`）、路由字段（`route-mode`/`route-generation`/`route-rule`/`route-predicate`/`route-target`/`outbound`/`outbound-index`）、`process-path`、`source-uid` 及 TPROXY 元数据（`transport-source`/`original-destination`/`ingress-ifindex`）。 |
| `connection <id>` | 返回单个活动连接的全链路详情键值行（CLI 子命令为 `nxc control <sock> connection show <id>`）。 |
| `close <listener> <id> [gen [instance]]` | 标记目标会话关闭并经 `TrafficRegistry::set_close_wake` 即时唤醒所属 executor（TCP worker / `TunHost` / `Hysteria2Host` / `TuicHost`）；传入 `gen` 与 `instance` 可防止跨代次或重启后误操作（不匹配返回 `stale-generation`）。 |
| `close-any <id>` | 按连接 ID 在全部监听器中定位并关闭单个 `can-close=1` 会话。 |
| `close-all` | 关闭全部可关闭活动会话，返回 `closed=<N>\n`。 |
| `select <group> <member \| --auto> [gen [instance]]` | 原子发布 `selector` 手动选择或 `url-test` 临时覆盖（递增 `control-generation`，新连接立即生效，存量连接保持原代次）；传 `--auto` 清除 `url-test` 组的手动覆盖（`fallback` / `load-balance` 返回 `group-is-automatic`）。若配置了 `selector-state-directory`，先原子落盘 `selectors.state` 再发布。 |
| `probe <group>` | 触发自动组的全成员探测，返回 `group=<tag> probe=triggered id=<op_id> state=pending`。使用 `operation <op_id>` 查询完成状态，再查看 `group-health`。手动组返回 `not-probe-group`。 |
| `probe-outbound <tag> [url \| - [timeout-ms \| - [http \| http-reuse \| h2-ping]]]` | 对单个具名出站发起探测，返回 `id=<qid> outbound=... resolved=... state=pending`。使用 `-` 占位可沿用默认 URL 或超时。 |
| `probe-result <id>` | 查询单个出站的探测结果。`state` 为 `pending`、`up` 或 `down`，可附带 `latency-ms`、`status-code`。多个请求可并行完成，按 ID 查询。结果最多保留 64 条，完成 60 秒后过期。 |
| `group-health <group>` | 返回组类型、当前选中项及每个成员的物理出站、状态（`up`/`down`/`stale`/`unknown`/`not-probed`）、`probing=0\|1`、`latency-ms`、`ewma-ms`、`sample-age-ms` 与熔断标记。读取不触发探测。 |
| `user-usage <listener>` | 返回指定监听器各认证用户的活跃连接/流数与累计字节配额状态。 |
| `reload` | 将既有主配置热重载排入宿主主循环，返回 `id=<op_id> state=pending\n`（完成状态与 `restart-required` / `restart-reasons` 通过 `operation <id>` 或 `status` 查询）。 |
| `reload prepare` | 仅管理员可用。确认服务支持重载且无待处理的重载，返回 `instance` 和 `control-generation`。 |
| `reload <source-id> <instance>` | 按实例入队，回复包含 `id`、`state=pending`、`instance`。服务读取自身配置并核对合并覆盖后的 KDL 字节，指纹由 `cli::content_id` 生成。协议不接受文件路径。 |
| `operation <id> [instance]` | 检查可选的实例 ID，返回重载或策略组测速的 `action`、`state` 和 `control-generation`。失败时可附 `reason`、`restart-required` 和 `restart-reasons`。受保护的重载只有明确未应用才附 `rejected=1`。两类操作各保留最近 64 条。 |
| `events [after_id [instance]]` | 从最近 128 条操作与选择审计事件中读取最多 32 条；首行含 `instance`、`next`、`latest`、`gap=0\|1`。 |
| `diagnostics` | 返回控制面鉴权通过数、拒绝数、请求超时数与回包失败数。另有代理 DNS 的 `dns-detour-connect-timeouts`、`dns-detour-send-timeouts` 和 `dns-detour-receive-timeouts`，按查询分别统计建连、发送和等待响应阶段的超时。`dns-detour-connect-<stage>-timeouts` 按隧道统计建连阶段，多个查询在同一握手上超时只计一次。VLESS 分别记录套接字准备 `tcp_prepare`、按网络选择并连接 `tcp_network` 和普通异步连接 `tcp`。另有按原因统计的本机 TUN 重置计数 `tun-tcp-<reason>-resets`。[阶段和原因定义](control-api.md)与 HTTP 接口一致。 |
| `log-level [global \| <domain> <level>]` | 无参数时返回全部 10 个日志域当前级别及队列统计（`dropped`/`sink-errors`/`queued`/`queue-high-water`）；带两参数时在线调整全局或单域级别。 |
| `logs [since=<n>] [level=<lvl>] [domain=<dom>] [search=<txt>] [limit=<1..2048>]` | 读取内存环形日志缓冲；首行 `latest=<n> evicted=<n> count=<n>`，后续每行为 `seq=... ts=... level=... domain=... event=... session=... msg="..."`（总输出上限约 60 KiB）。 |
| `clear-cache [all \| dns \| rulesets \| fakeip]` | 清理指定范围的运行期与持久化缓存（省略参数默认 `all`）。 |
| `flush-fakeip` | 清空运行中 FakeIP 映射表，返回 `flushed=<N>\n`。 |
| `dns-query <name> <qtype_num> [server]` | 发起实时 DNS 查询（注意线规第二参数为十进制数值 QTYPE，如 `1`=`A`、`28`=`AAAA`、`65`=`HTTPS`），返回 `id=<qid>` 或结果 JSON。 |
| `dns-query-result <id>` | 查询 `dns-query` 异步结果；未完成时返回 `state=pending\n`，完成后返回 JSON。 |
| `network-change [gen]` | 通知内核宿主网络切换，可选附带网络代次标识。 |

---

## 6. 只读角色 (`read-uid`) 权限矩阵

在 Linux/POSIX 上通过 `control socket="..." read-uid=<uid>` 授权的独立只读账户（`reader`）受到严格最小权限隔离：

| 权限级别 | 允许调用的 IPC 命令 | 信息脱敏与限制 |
| --- | --- | --- |
| **允许（只读观测）** | `status`、`mode`（仅无参只读）、`operation`、`events`、`diagnostics`、`log-level`（仅无参只读）、`probe-result`、`dns-query-result` | `status` **省略**策略组选择明细；`events` 绝不包含规则详情、用户名、目的地址、会话内容、凭据或原始配置错误。 |
| **拒绝（`permission-denied`）** | `mode <set>`、`connections`、`connection`、`close`、`close-any`、`close-all`、`select`、`probe`、`probe-outbound`、`group-health`、`user-usage`、`reload`、`log-level <set>`、`logs`、`clear-cache`、`flush-fakeip`、`dns-query`、`network-change` | 全部直接返回 `NEXUS/1 ERROR\npermission-denied\n`，并计入控制面拒绝诊断。 |

---

## 7. 多端连接与路径隔离拓扑

独立内核与各原生 GUI 客户端在默认运行时路径上完全隔离，互不冲突，可安全同机并存（完整目录规范见 [跨平台路径与隔离边界](../platform/cross-platform-os-boundaries.md)）：

| 部署形态 | 平台 | 默认控制通道 | 说明 |
| --- | --- | --- | --- |
| **独立内核（CLI / systemd / 服务端）** | Linux | UDS `/run/nexus/control.sock`（或用户态 `$XDG_RUNTIME_DIR/nexus/control.sock`） | `nxd.service` / `nxd@.service` 通过 `nxc control` 或 `SIGHUP` 管理，可选开启 `http-listen` + `/metrics`。 |
| **独立内核（CLI / 服务）** | Windows | Named Pipe `\\.\pipe\nexus-control` | 通过 `nxd control \\.\pipe\nexus-control status` 操控，无 systemd 依赖。 |
| **独立内核（CLI / launchd）** | macOS | UDS `/var/run/nexus/c.sock` | 注意 Darwin `sun_path` 104 字节硬上限，采用短文件名 `c.sock`。 |
| **Desktop GUI（`nxui`）** | Linux / Windows | HTTP 回环控制面（随机/受管端口 + Bearer Token）+ 隔离 IPC（`$XDG_RUNTIME_DIR/nexus-desktop/control.sock` 或 `\\.\pipe\nexus-desktop-control`） | 桌面端以子进程托管 `nxp`（`-D` 指向 `nexus-desktop` / `NexusDesktop` 隔离目录），不安装 systemd 单元，主要通过 `/v1/*` 与 `/v1/ws` 通信。 |
| **Android App** | Android | 私有目录短路径 UDS（`< 108 B`，含 `protect` 的 `SCM_RIGHTS` 描述符传递）和回环 HTTP（`/v1/*`、`/v1/ws`） | 应用通过 JNI 调用工作区库。UDS 和 HTTP 用于与独立的转发进程通信，TUN 包无需经过 JNI。 |
| **Apple App（macOS / iOS）** | macOS / iOS | App Group 短路径 UDS（`<AppGroup>/c.sock` 或 `/var/run/nexus-desktop/c.sock`）+ 回环 HTTP 控制面（`HttpControlClient`） | 网络扩展内嵌或守护进程隔离运行，遵循 App Group 沙箱路径边界。 |
