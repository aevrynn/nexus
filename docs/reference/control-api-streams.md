# Nexus 控制面流式观测、指标与扩展参考

本文档承接 [HTTP 控制面（核心 REST API）参考](control-api.md)，完整规范活动连接管理与 WebSocket 连接流（`/v1/connections`）、环形日志流与动态日志级别（`/v1/logs`、`/v1/log-level`）、多路复用 RFC 6455 WebSocket（`/v1/ws`）、OpenMetrics 1.0.0 指标端点（`/metrics`）、显式挂载的 Shadowsocks 多用户管理接口以及 Web 控制台（`dashboard-root`）。所有路由、鉴权、CORS 与资源限额均遵循 [HTTP 控制面参考 §1–§2](control-api.md#2-鉴权cors限额与错误格式)。

> **相关参考**：[HTTP 控制面（核心 REST API）参考](control-api.md) · [KDL 2.0 配置参考](../configuration/spec.md) · [CLI 参考](cli.md) · [本地 IPC (`NEXUS/1`) 参考](ipc.md) · [控制面架构与安全边界](../architecture/control-api.md)

## 目录

- [1. 活动连接与连接流 (`/v1/connections`)](#1-活动连接与连接流-v1connections)
- [2. 环形日志流与动态日志级别 (`/v1/logs`、`/v1/log-level`)](#2-环形日志流与动态日志级别-v1logsv1log-level)
- [3. 多路复用 WebSocket (`GET /v1/ws`)](#3-多路复用-websocket-get-v1ws)
- [4. OpenMetrics 指标 (`GET /metrics`)](#4-openmetrics-指标-get-metrics)
- [5. Shadowsocks 多用户管理 (`ssmapi`)](#5-shadowsocks-多用户管理-ssmapi)
- [6. Web 控制台 (`dashboard-root`)](#6-web-控制台-dashboard-root)

---

## 1. 活动连接与连接流 (`/v1/connections`)

### `GET /v1/connections` 与 `GET /v1/connections/{id}`

返回当前活动连接分页列表（默认单页最多 `4096` 条，支持 `?cursor=<id>&limit=<n>` 分页，响应顶层含 `connections[]`、`total_active` 与可选 `next_cursor`）或指定数字 ID 的单条连接详情。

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
  - `tail=1` 从匹配记录中选取最近的 `limit` 条，仍按序号递增返回，供日志页首次加载。只用于快照，不能和 `since` 同用。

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

单 TCP 连接多路复用日志、连接与实时状态流，供桌面端、移动端与 Web 控制台使用。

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
| Client → Server | `{"type":"subscribe","channels":["logs","connections","metrics","endpoints"],"since":0,"interval_ms":1000}` | 订阅一个或多个频道，可指定日志起始游标 `since` 与推送间隔 `interval_ms` |
| Client → Server | `{"type":"unsubscribe","channels":["logs"]}` | 动态退订指定频道 |
| Client → Server | `{"type":"ping"}` | 应用层心跳 |
| Server → Client | `{"type":"auth_ok"}` | 首帧鉴权通过 |
| Server → Client | `{"type":"subscribed","channels":["logs","metrics"]}` | 确认当前生效的订阅频道列表 |
| Server → Client | `{"type":"pong"}` | 应用层心跳回复 |
| Server → Client | `{"type":"log","data":{...}}` | 单条增量日志对象（结构同 `GET /v1/logs` 中 `entries[]` 元素） |
| Server → Client | `{"type":"connections","data":{"connections":[...]}}` | 活动连接快照（结构同 `GET /v1/connections`） |
| Server → Client | `{"type":"endpoints","data":{...}}` | 当前端点快照，首次订阅和内容变化时推送 |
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

Linux 的 `ssmapi` 插件只处理[配置中显式挂载的路径](../configuration/services.md#12-listener-users-与-ssmapi)。以下示例使用 `/ssmapi`。如还挂载 `/server/v1`，将表中的前缀替换为 `/server/v1` 即可访问同一组账户。宿主统一执行鉴权和 CORS 检查，保留 `/v1` 与 `/metrics` 子树，不提供 `/v1/ssmapi`。

| 方法与路径 | 返回值 |
| --- | --- |
| `GET /ssmapi/` | `200`，返回 `{"server":"nexus","apiVersion":"v1"}`。 |
| `GET /ssmapi/users` | `200`，返回 `{"users":[...]}`。 |
| `GET /ssmapi/users/{username}` | `200`，返回单个用户。用户不存在时返回 `404`。 |
| `POST /ssmapi/users` | 按请求体的 `username` 创建用户。成功返回 `201` 和空响应体，用户名重复返回 `400`。 |
| `PUT /ssmapi/users/{username}` | 按 URL 中的用户名替换已有用户。成功返回 `204`，用户不存在返回 `404`。请求体可省略 `username`，提供时须与 URL 一致。 |
| `DELETE /ssmapi/users/{username}` | 删除成功返回 `204`，用户不存在时返回 `404`。 |
| `GET /ssmapi/stats` | `200`，返回 `userCount`、汇总计量和 `users[]`。可选 `?clear=true` 或 `?clear=1` 清零本期流量。 |

用户名为 1 至 255 个可见 ASCII 字符（`0x21..0x7e`），不含 `/`。路径中的用户名按 `%HH` 解码一次，`+` 保留原义。更新账户使用 [sing-box 的 `PUT`](https://github.com/SagerNet/sing-box/blob/6ce13cc0689d78a035b90d350103a7a5ac3f592c/service/ssmapi/api.go#L40)，不支持 `PATCH`。仅 `GET /stats` 接受非空查询串。省略查询串、`clear=false` 和 `clear=0` 均只读取。GET 和 DELETE 不接受请求体。插件对非法输入返回 `400`，未知路径或方法返回 `404`，错误正文形如 `{"error":"invalid username"}`。

**新增与替换**均使用 `Content-Type: application/json`。请求体示例如下，需替换密钥占位符。

```json
{"username":"alice","uPSK":"<base64>","enabled":true,"byteQuota":1048576}
```

- `uPSK` 必填，使用 16 或 32 字节密钥的标准 Base64 编码，必须保留末尾补位符且不含任何空白。密钥长度须与 SS-2022 监听器选用的算法匹配。
- `enabled` 为布尔值。`byteQuota` 是无符号 64 位整数，配额按上下行合计字节计算，`0` 表示不限额。入站 `user-limits` 的 `byte-quota=0` 表示零配额，迁移时请区分两者。插件拒绝未知字段、重复字段与错误类型。
- POST 创建用户时，`enabled` 默认 `true`，`byteQuota` 默认 `0`。有限额的账户须显式传入额度。
- PUT 替换密钥时始终保留已用计量。省略 `enabled` 或 `byteQuota` 会保留对应的旧值。仅轮换密钥可传 `{"uPSK":"<base64>"}`。删除后重建无法保留原计量。

**计量**包括 `uplinkBytes`、`downlinkBytes`、`uplinkPackets`、`downlinkPackets`、`tcpSessions` 和 `udpSessions`。用户对象另含 `username`、`enabled` 和 `byteQuota`，不会回显凭据。按 `username` 关联各次查询。请求清零时先返回本期数据，只有宿主接受成功的 2xx 响应后才扣除该快照中的流量。后续新增流量、会话数与配额已用量都保留。

### 升级旧缓存

HTTP 的 `apiVersion` 仍为 `v1`。宿主的 `listener-users` 缓存使用 JSON `version=2`，分别保存累计计量与清零基线。重启可恢复已用额度和本期流量，会话数不落盘。v2 中的凭据经过 Base64 编码，仍须按密钥文件保护。旧版含明文 `uPSK` 的 v1 缓存和损坏的文件均会导致加载失败，宿主不会覆盖它们。

1. 暂停管理写入和用户流量，等待旧进程正常退出、保存最终计量。备份旧配置、缓存与外部账单，限制访问。保留原文件，勿仅修改版本号。
2. 按[新配置](../configuration/services.md#12-listener-users-与-ssmapi)替换原 `services { ssmapi ... }`，将 `cache-path` 指向新的绝对路径。先只对管理员开放控制面。
3. 逐户核算旧已用字节数 `uplinkBytes + downlinkBytes + clearedUplinkBytes + clearedDownlinkBytes`。旧缓存缺少已清零字段时，先核对是否有历史清零记录。缺失的历史用量需从外部账单补齐。
4. 通过 `POST /ssmapi/users` 逐户创建用户，显式传入用户名、密钥、启用状态和配额。若遇到重名，先核对现有账户与计量。新目录从零开始计量，有限配额只填**剩余字节数**。例如原额度为 10000 字节，累计已用 3500 字节，则传入 `"byteQuota": 6500`。原账户不限额时才使用 `0`。**已耗尽或无法核实余额的账户先不导入，或使用 `"enabled": false` 保持禁用。** 切勿将零余额写成启用且不限额的账户。
5. 通过 `GET /ssmapi/users` 和 `GET /ssmapi/stats` 核对账户、开关与新配额，确认新缓存已保存后再恢复流量。保留迁移前的计量记录，后续调整额度时仍须计入旧用量。

---

## 6. Web 控制台 (`dashboard-root`)

省略 `dashboard-root` 时，控制面仅提供 API 和已启用的指标、计量接口。要托管 Web 控制台，先运行 `nxd dashboard export /srv/nexus-ui`，再为启用 `control-http` 的 `nxd` 配置静态目录。

```kdl
control http-listen="127.0.0.1:9090" bearer-token-file="/etc/nexus/control.token" dashboard-root="/srv/nexus-ui"
```

- `nxd` 仅在导出时解压页面。父目录须已存在且可信，目标路径须尚未创建。升级时可导出到新目录，再修改配置并重启服务。也可以直接使用自行构建的 `web/dist`。
- `nxd` 需要能够进入目录并读取文件。仅启用 `control-http-json` 的构建无法托管页面。旧值 `dashboard-root="embedded"` 会在配置校验时直接报错。
- 静态文件无需 Bearer 令牌即可访问。请将密钥和配置放在目录之外。`/v1/*`、`/metrics` 和已启用的计量接口仍按各自的鉴权规则处理。
- 静态目录仅接受 `GET` 与 `HEAD`，其他方法返回 `405`。无扩展名的前端路由回退至 `/index.html`。单个文件最大 4 MiB，禁止路径穿越、符号链接逃逸和点文件访问。
- 页面响应设置同源内容安全策略、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 和 `Referrer-Policy: no-referrer`。入口页使用 `no-cache`，`assets/` 下的文件按不可变资源缓存一年，更新时请使用含内容哈希的文件名。
