# Nexus 控制面流式观测、指标与扩展参考

本文档承接 [HTTP 控制面（核心 REST API）参考](control-api.md)，完整规范活动连接管理与 SSE 连接流（`/v1/connections`）、环形日志流与动态日志级别（`/v1/logs`、`/v1/log-level`）、多路复用 RFC 6455 WebSocket（`/v1/ws`）、OpenMetrics 1.0.0 指标端点（`/metrics`）、可选 Shadowsocks 多用户管理接口（`/ssmapi/*`）以及内置/自定义 Web 控制台（`dashboard-root`）。所有路由、鉴权、CORS 与资源限额均遵循 [HTTP 控制面参考 §1–§2](control-api.md#2-鉴权cors限额与错误格式)。

> **相关参考**：[HTTP 控制面（核心 REST API）参考](control-api.md) · [KDL 2.0 配置参考](../configuration/spec.md) · [CLI 参考](cli.md) · [本地 IPC (`NEXUS/1`) 参考](ipc.md) · [控制面架构与安全边界](../architecture/control-api.md)

## 目录

- [1. 活动连接与连接流 (`/v1/connections`)](#1-活动连接与连接流-v1connections)
- [2. 环形日志流与动态日志级别 (`/v1/logs`、`/v1/log-level`)](#2-环形日志流与动态日志级别-v1logsv1log-level)
- [3. 多路复用 WebSocket (`GET /v1/ws`)](#3-多路复用-websocket-get-v1ws)
- [4. OpenMetrics 指标 (`GET /metrics`)](#4-openmetrics-指标-get-metrics)
- [5. Shadowsocks 多用户管理 (`ssmapi`)](#5-shadowsocks-多用户管理-ssmapi)
- [6. 内置与自定义 Web 控制台 (`dashboard-root`)](#6-内置与自定义-web-控制台-dashboard-root)

---

## 1. 活动连接与连接流 (`/v1/connections`)

### `GET /v1/connections` 与 `GET /v1/connections/{id}`

返回当前活动连接分页列表（默认单页最多 `4096` 条，支持 `?cursor=<id>&limit=<n>` 分页，响应顶层含 `connections[]`、`total_active` 与可选 `next_cursor`）或指定数字 ID 的单条连接详情。支持 `GET /v1/connections?stream=1&interval_ms=1000` SSE 实时流（`event: connections`）。

单条连接对象结构：

```json
{
  "id": "42",
  "listener": 0,
  "protocol": "tcp",
  "path": "vless",
  "destination_port": 443,
  "upload_bytes": "2048",
  "download_bytes": "65536",
  "direct_upload_bytes": "0",
  "direct_download_bytes": "0",
  "proxy_upload_bytes": "2048",
  "proxy_download_bytes": "65536",
  "duration_ms": 4820,
  "can_close": true,
  "inbound": "mixed-in",
  "source": "127.0.0.1:51432",
  "target": "api.example.com:443",
  "outbound": "hk-01",
  "outbound_display_name": "香港 01 · BGP",
  "route_mode": "rule",
  "route_rule": "2",
  "process_path": "/usr/bin/curl",
  "source_uid": 1000
}
```

> `id`、`upload_bytes`、`download_bytes` 均为字符串。`inbound`、`source`、`target`、`outbound`、`outbound_display_name`、`route_mode`、`route_rule`、`process_path`、`source_uid` 仅在对应连接上下文具备该信息时出现。

TUN 与透明 TCP 连接已经选定出站、有上行但尚无下行字节时，快照和连接流还会返回 `upload_only: true`。结合 `duration_ms` 和 `route_rule` 可定位长时间等待首个下行数据的连接。字段缺省表示没有观察到这种状态。单向协议也可能一直只有上行。

### `POST /v1/connections/close`

只断开用户确认时选中的连接。客户端应冻结当时的 ID 列表，超过 256 条时分批发送。列表为空时无需发请求。

请求体为 `{"ids":["42","43","44"]}`。仅接受 1 至 256 个非零无符号 64 位整数的十进制字符串，不含前导零。服务端先校验整批，再去重并逐个提交关闭请求。格式错误返回 `400 invalid-ids`，整批均不执行。

成功处理请求返回 `200 OK`，例如 `{"closed":1,"failed":["43"],"expired":["44"]}`。`closed` 是已排队数量，`expired` 表示连接已消失，`failed` 列出其他未能排队的连接。需要关闭所有活动连接时显式使用下方的 DELETE 接口。DELETE 携带查询参数会返回 `400 unexpected-query`。

### `DELETE /v1/connections` 与 `DELETE /v1/connections/{id}`

- `DELETE /v1/connections`：关闭所有标记 `can_close: true` 的活动连接，返回 `{"closed": 12}`。
- `DELETE /v1/connections/{id}`：关闭单个连接，返回 `{"id": "42", "closed": true}`；错误码 `400 invalid-id`、`404 unknown-connection`、`409 Conflict`。

---

## 2. 环形日志流与动态日志级别 (`/v1/logs`、`/v1/log-level`)

### `GET /v1/logs`

读取常驻内存环形日志缓冲（`log { ring-capacity ... }`）。

- **查询参数**（均可省略）：
  - `since=<seq>`：仅返回序号大于 `since` 的增量条目。
  - `level=<trace|debug|info|warn|error|fatal|off>`：最低日志级别过滤。
  - `domain=<core|net|tls|quic|dns|route|tun|proxy|control|state>`：模块域过滤。
  - `search=<substr>`：消息子串过滤。
  - `limit=<1..2048>`：单次返回最大条数。
  - `tail=1` 从匹配记录中选取最近的 `limit` 条，仍按序号递增返回，供日志页首次加载。只用于快照，不能和 `since` 或 `stream` 同用。
  - `stream=1`（或 `stream=true`）：切换为 SSE 实时流，逐条推送 `event: log\ndata: <单条 entry JSON>\n\n` 并自动推进服务端游标。

`latest_seq` 是整个环形缓冲区的最新序号。增量分页时，下一次 `since` 使用本页最后一条记录的 `seq`，避免跳过本页之后的匹配项。返回空页时可以将游标推进到 `latest_seq`。

**快照响应（`200 OK`）**：

```json
{
  "latest_seq": 108,
  "evicted": 0,
  "entries": [
    {
      "seq": 108,
      "timestamp_ns": 1796102400123456789,
      "level": "info",
      "domain": "route",
      "event": 0,
      "session": 42,
      "message": "route decision outbound=hk-01"
    }
  ]
}
```

### `POST /v1/log-level`

在线动态调整全局或单模块日志级别（重启前有效）。

- **请求体**：`{"domain": "global", "level": "debug"}`（`domain` 省略时默认为 `"global"`；单域可选 `core` / `net` / `tls` / `quic` / `dns` / `route` / `tun` / `proxy` / `control` / `state`）。
- **响应（`200 OK`）**：`{"domain": "global", "level": "debug"}`。

---

## 3. 多路复用 WebSocket (`GET /v1/ws`)

单 TCP 连接多路复用日志、连接与实时状态流，供桌面端、移动端与 Web 控制台使用，与 SSE 端点完全共存。

### 握手与安全校验

1. 标准 RFC 6455 Upgrade：`GET /v1/ws`，携带 `Upgrade: websocket`、`Connection: Upgrade`、`Sec-WebSocket-Version: 13` 与 16 字节 Base64 `Sec-WebSocket-Key`。
2. **禁止 URL 令牌**：包含 `?token=` 或 `?secret=` 一律返回 `400 Bad Request`。
3. **CSWSH `Origin` 防护**：仅允许无 `Origin`（原生客户端）、与 `Host` 严格同源（`is_same_origin`，不含跨端口回环放行）或已显式配置在 `cors-allow-origin` 中的来源；其他浏览器来源返回 `403 Forbidden`。
4. **双路径鉴权**：
   - **原生客户端**：在 HTTP Upgrade 请求头携带 `Authorization: Bearer <token>`；令牌错误在升级前直接返回 `401 Unauthorized`。
   - **浏览器客户端**：若服务端启用 Bearer 鉴权且升级请求未携带 `Authorization` 头，完成 `101 Switching Protocols` 后进入 `pending_auth` 状态（**5 秒超时**）；客户端首条文本帧**必须**为 `{"type":"auth","token":"<token>"}`。校验失败、超时或收到非 `auth` 帧将发送 Close `4401` 并断开；鉴权完成前收到的 WebSocket Ping 帧会被直接丢弃（不回复 Pong）以防未鉴权放大，且分片缓冲在连接断开或驱逐时即时清零。

### 帧限制与心跳

- 客户端上行帧必须设置 `MASK = 1`（RFC 6455 §5.1）。
- 单帧最大入站载荷：**`256 KiB`**（超限返回 Close `1009`）；单连接下行发送缓冲区默认上限：**`16 MiB`**（可经 `control max-peer-out-bytes` 调整）。
- 服务端每 `20s` 发送 WebSocket Ping，空闲超时 `60s`。

### JSON 消息协议

| 方向 | 帧内容 | 说明 |
| --- | --- | --- |
| Client → Server | `{"type":"auth","token":"<token>"}` | 浏览器首帧鉴权（仅 `pending_auth` 阶段） |
| Client → Server | `{"type":"subscribe","channels":["logs","connections","metrics"],"since":0,"interval_ms":1000}` | 订阅一个或多个频道，可指定日志起始游标 `since` 与推送间隔 `interval_ms` |
| Client → Server | `{"type":"unsubscribe","channels":["logs"]}` | 动态退订指定频道 |
| Client → Server | `{"type":"ping"}` | 应用层心跳 |
| Server → Client | `{"type":"auth_ok"}` | 首帧鉴权通过 |
| Server → Client | `{"type":"subscribed","channels":["logs","metrics"]}` | 确认当前生效的订阅频道列表 |
| Server → Client | `{"type":"pong"}` | 应用层心跳回复 |
| Server → Client | `{"type":"log","data":{...}}` | 单条增量日志对象（结构同 `GET /v1/logs` 中 `entries[]` 元素） |
| Server → Client | `{"type":"connections","data":{"connections":[...]}}` | 活动连接快照（结构同 `GET /v1/connections`） |
| Server → Client | `{"type":"metrics","data":{...}}` | 运行状态与流量指标快照（结构同 `GET /v1/status`） |
| Server → Client | `{"type":"error","code":"...","message":"..."}` | 结构化错误回报 |

---

## 4. OpenMetrics 指标 (`GET /metrics`)

同时启用 `metrics-openmetrics` 编译特性与 `control metrics=#true` 后暴露，返回 `Content-Type: application/openmetrics-text; version=1.0.0; charset=utf-8`，遵循低基数原则（绝不使用域名、客户端 IP 或会话 ID 作为标签）。

| 指标名称 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `nexus_control_generation` | `gauge` | 无 | 当前控制面配置/选择发布代次 |
| `nexus_dns_detour_timeouts_total` | `counter` | `stage` | 经代理出站的普通 DNS 查询在 `connect`、`send`、`receive` 各阶段的超时次数 |
| `nexus_dns_detour_connect_timeouts_total` | `counter` | `stage` | 隧道首次建连超时的阶段，取 `bootstrap`、`tcp_prepare`、`tcp_network`、`tcp`、`fast_open`、`tls`、`protocol`、`prepare` 或 `other`。同一隧道的并发查询只计一次 |
| `nexus_tun_tcp_resets_total` | `counter` | `reason` | 本机 TUN 栈接受的 TCP 重置次数，与 [`/v1/diagnostics`](control-api.md) 的 `tun_tcp_resets` 同源，不含连接标识 |
| `nexus_quic_excessive_load_total` | `counter` | 无 | 当前进程因 ngtcp2 过载限制而终止的 QUIC 连接总数，与 `/v1/diagnostics` 的 `quic_excessive_load` 一致 |
| `nexus_active_sessions` | `gauge` | `listener` | 各监听器（`"0"`、`"1"`、…、`"endpoint"`）当前活动会话数 |
| `nexus_traffic_upload_bytes_total` | `counter` | `listener` | 各监听器累计上行有效载荷字节数 |
| `nexus_traffic_download_bytes_total` | `counter` | `listener` | 各监听器累计下行有效载荷字节数 |
| `nexus_traffic_direct_upload_bytes_total` | `counter` | `listener` | 各监听器直连路径累计上行字节数 |
| `nexus_traffic_direct_download_bytes_total` | `counter` | `listener` | 各监听器直连路径累计下行字节数 |
| `nexus_traffic_proxy_upload_bytes_total` | `counter` | `listener` | 各监听器代理路径累计上行字节数 |
| `nexus_traffic_proxy_download_bytes_total` | `counter` | `listener` | 各监听器代理路径累计下行字节数 |
| `nexus_outbound_group_members_up` | `gauge` | `group`, `mode` | 各策略组当前状态为 `up` 的成员数量 |
| `nexus_outbound_group_override` | `gauge` | `group`, `mode` | 各策略组是否处于手动覆盖状态（`1` 或 `0`） |
| `nexus_control_requests_total` | `counter` | `outcome` | 控制面请求计数（`outcome` 取 `authorized` / `unauthorized` / `expired`） |

```sh
curl -sS http://127.0.0.1:9090/metrics \
  -H "Authorization: Bearer $(cat /etc/nexus/control.token)"
```

---

## 5. Shadowsocks 多用户管理 (`ssmapi`)

当二进制启用 `ssmapi` 特性且配置 `services { ssmapi enabled=#true prefix="/ssmapi" cache-path="..." cache-save-interval-ms=60000 }` 时，HTTP 控制面会在指定前缀下（同时兼容 `/server/v1/` 路由前缀）挂载 SS-2022 多用户管理接口（与 `/v1/*` 共享同一 Bearer 鉴权与 CORS 策略）。

| 方法与路径（以默认前缀 `/ssmapi` 为例） | 说明 |
| --- | --- |
| `GET /ssmapi/`（及 `GET /server/v1/`） | 返回服务端元信息与协议能力摘要。 |
| `GET /ssmapi/stats`（支持 `?clear=true`） | 返回聚合统计与 `users[]` 按用户计量（`userCount`、`uplinkBytes`、`downlinkBytes`、`uplinkPackets`、`downlinkPackets`、`tcpSessions`、`udpSessions`）；附带 `?clear=true` 时原子读取并清零流量计数。 |
| `GET /ssmapi/users` | 返回 `{"users":[...]}` 用户列表与各自计量（**绝不回显 `uPSK`**）。 |
| `POST /ssmapi/users` | 创建或更新用户；请求体 `{"username":"alice","uPSK":"<base64>","enabled":true,"byteQuota":0}`；成功返回 `201 Created`。 |
| `GET /ssmapi/users/{username}` | 查询单个用户状态与计量（`200` / `404`）。 |
| `PUT /ssmapi/users/{username}` | 更新指定用户的 `uPSK`、`enabled` 或 `byteQuota`（`200` / `400`），递增修订号并由后台按 `cache-save-interval-ms` 异步落盘至 `0600` 缓存（进程退出时同步 flush）。 |
| `DELETE /ssmapi/users/{username}` | 删除用户并清零内存中的密钥（`204 No Content` / `404`）。 |

---

## 6. 内置与自定义 Web 控制台 (`dashboard-root`)

Web 控制台为**显式启用**机制。仅当配置了 `dashboard-root` 时，不属于 `/v1/*`、`/metrics` 或已启用 `ssmapi` 前缀的请求才会交由只读静态控制台处理器分发：

- **默认关闭（省略 `dashboard-root`）**：仅配置 `http-listen` 而省略 `dashboard-root` 时，HTTP 控制面仅暴露 `/v1/*`（以及已启用的 `/metrics`、`/ssmapi/*`），**不会**隐式托管内置 Web 控制台；对 `/` 等非 API 路径返回常规 `404 Not Found` JSON（若启用了 `bearer-token-file` 且未携带有效令牌，先返回 `401 Unauthorized`）。
- **内置嵌入式模式（`dashboard-root="embedded"`）**：显式设置 `dashboard-root="embedded"` 时，直接托管通过 C++26 `#embed` 编译进核心二进制的预压缩 gzip 静态资源（零运行时外部依赖）。若当前二进制未启用 `control-http` 特性（例如仅含 `control-http-json` 的精简客户端构建），启动阶段将 fail-closed 报错拒绝。
- **自定义目录模式（`dashboard-root="/abs/path"`）**：将 `dashboard-root` 设为绝对目录路径时，从该目录托管静态资源；启动时校验可读性并禁止路径穿越、符号链接逃逸与点文件访问（未启用 `control-http` 特性时同样 fail-closed 拒绝）。
- **只读与安全头**：仅允许 `GET` / `HEAD`（其余方法返回 `405 Method Not Allowed` + `Allow: GET, HEAD`）；无扩展名 SPA 路由回退至 `/index.html`。统一附带严格 `Content-Security-Policy`（`default-src 'self'; connect-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'`）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 与 `Referrer-Policy: no-referrer`。
- **压缩协商**：内置资源以 `Content-Encoding: gzip` 与 `Vary: Accept-Encoding` 返回；若客户端显式拒绝 gzip（例如 `Accept-Encoding: identity` 或 `gzip;q=0`），服务端返回 `406 Not Acceptable`。
