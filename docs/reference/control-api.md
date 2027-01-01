# Nexus HTTP 控制面与 `/metrics` 参考

本文档为 Nexus 独立内核 HTTP/1.1 控制面核心 REST 接口（`/v1/*`）的权威协议参考，涵盖编译特性、鉴权与 CORS、资源限额、组件级健康检查（含 `endpoints`）、L3 端点与策略组管理、路由与 DNS 诊断、热重载及缓存控制。流式连接/日志、多路复用 WebSocket（`/v1/ws`）、OpenMetrics（`/metrics`）、可选的 SSMAPI 插件与 Web 控制台（`dashboard-root`）见姊妹篇 [控制面流式观测、指标与扩展参考](control-api-streams.md)。

> **相关参考**：[控制面流式观测、指标与扩展参考](control-api-streams.md) · [KDL 2.0 配置参考](../configuration/spec.md) · [顶层 `endpoints` 参考](../configuration/endpoints.md) · [CLI 参考](cli.md) · [本地 IPC (`NEXUS/1`) 参考](ipc.md) · [控制面架构与安全边界](../architecture/control-api.md)

## 目录

- [1. 启用方式与编译特性](#1-启用方式与编译特性)
- [2. 鉴权、CORS、限额与错误格式](#2-鉴权cors限额与错误格式)
- [3. 端点总览](#3-端点总览)
- [4. 健康检查、状态与异步操作](#4-健康检查状态与异步操作)
- [5. 模式、策略组、L3 端点与出站探活](#5-模式策略组l3-端点与出站探活)
- [6. 路由规则与实时 DNS 查询](#6-路由规则与实时-dns-查询)
- [7. 热重载、诊断、缓存与网络事件](#7-热重载诊断缓存与网络事件)

---

## 1. 启用方式与编译特性

HTTP 控制面默认关闭，需在主配置顶层 `control` 节点显式启用，且二进制需包含对应编译特性：

| 功能 | 所需编译特性 | 配置字段 |
| --- | --- | --- |
| `/v1/*` JSON / `/v1/ws` | `control-http-json`（被 `control-http` 隐含） | `control http-listen="127.0.0.1:9090"` |
| Web 控制台 | `control-http` | 将 `dashboard-root` 指向静态目录（省略时不托管 Web UI） |
| `/metrics` OpenMetrics 1.0.0 | `metrics-openmetrics` | `metrics=#true` |
| SS-2022 用户管理 | `control-http-json` 与 `ssmapi` | [声明服务别名、用户目录和挂载路径](../configuration/services.md#12-listener-users-与-ssmapi) |

最小配置示例：

```kdl
control socket="/run/nexus/control.sock" \
        http-listen="127.0.0.1:9090" \
        bearer-token-file="/etc/nexus/control.token" \
        metrics=#true \
        dashboard-root="/srv/nexus-ui" {
    cors-allow-origin "http://127.0.0.1:5173"
}
```

---

## 2. 鉴权、CORS、限额与错误格式

### 鉴权模型

- **Bearer 令牌文件**：`bearer-token-file` 读取受限私有文件（自动剔除末尾单个 `\n`），有效长度为 **`16..512` 字节**。
- **回环 vs 非回环绑定**：绑定到非回环地址（如 `0.0.0.0:9090` 或局域网 IP）时，配置加载阶段**强制要求**配置 `bearer-token-file`；仅在回环地址（`127.0.0.1` / `::1`）允许省略令牌（建议生产仍配置令牌）。
- 配置令牌后，`/v1/*`、`/metrics` 和所有 `control-http` 插件路径共用 `Authorization: Bearer <token>` 请求头鉴权。宿主使用常量时间比较令牌。
- **严禁 URL 传参携带令牌**：任何在查询字符串中携带 `?token=` 或 `?secret=` 的 HTTP 请求直接返回 `401 Unauthorized`；`/v1/ws` 握手请求携带 `?token=` 或 `?secret=` 直接返回 `400 Bad Request`。

### 浏览器安全护栏与 CORS

- **Host 防 DNS Rebinding 校验**：`/v1/*`、`/metrics` 和所有插件挂载路径均校验 `Host` 头（仅放行回环与配置绑定地址，非法返回 `400 invalid-host`，未授权主机返回 `403 host-not-allowed`）。
- **变更方法 `Content-Type` 强制**：`POST` / `PUT` / `DELETE` 等携带载荷的 API 变更请求校验 `Content-Type: application/json`（不符返回 `415 invalid-content-type`）。
- **CORS 预检与跨源拦截**：通过 `cors-allow-origin` 显式配置精确的 `scheme://host[:port]` 白名单（也支持 `"*"` 通配，生产不推荐）。
  - 非 `OPTIONS` 的跨源请求若 `Origin` 不在白名单，直接返回 `403 Forbidden`（`error.code = "cors-origin-denied"`）。
  - `OPTIONS` 预检请求中 `Origin` 匹配白名单时返回 `204 No Content`，附带 `Access-Control-Allow-Origin`、`Vary: Origin`、`Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS`、`Access-Control-Allow-Headers: Authorization, Content-Type`、`Access-Control-Max-Age: 600`；否则返回 `403 Forbidden`（`cors-origin-denied`）。

### 服务端资源硬限额

| 限制项 | 数值 | 超限行为 |
| --- | --- | --- |
| 最大并发 HTTP 连接数 | `128` | 超出暂不 accept，等待空闲槽位 |
| 最大并发 WebSocket 连接数 | `128` | 返回 `503 Service Unavailable` |
| 单次 HTTP 请求总大小（头+体） | `64 KiB`（65536 字节） | `413 Payload Too Large`（`request-too-large`） |
| 单次 HTTP 请求体 `Content-Length` | `64 KiB`（65536 字节） | `413 Payload Too Large`（`body-too-large`） |
| 普通 HTTP 请求空闲超时 | `2s` | 服务端关闭连接并计入 `expired_requests` |
| 活动连接列表单页默认上限 | `4096` 条（支持 `?cursor=&limit=` 分页，可经 `max-connections-per-page` 调整） | 返回 `total_active` 与可选 `next_cursor`，受 14 MiB JSON / 16 MiB 单连接输出上限保护 |

### 统一错误响应格式

宿主 JSON API 响应默认携带 `Content-Type: application/json` 与 `Cache-Control: no-store`。插件可能有自己的错误结构。以下示例来自宿主。

```json
{"error":{"code":"unknown-group","message":"unknown-group"}}
```

---

## 3. 端点总览

| 方法与路径 | 说明 | 流式 / 详述位置 |
| --- | --- | --- |
| `GET /v1/health` | 组件级健康状态（`listeners` / `dns` / `tun` / `endpoints`）与 `restart_required` | 同步（[§4](#4-健康检查状态与异步操作)） |
| `GET /v1/capabilities` | 当前构建的协议角色与官方模块加载状态 | 按需读取 |
| `GET /v1/status` | 实例、工作线程、监听器、上下行总量、组件健康与活动会话汇总 | WebSocket `metrics` 频道 |
| `GET /v1/operations/{id}` | 查询异步操作（如 `reload`）状态、`control_generation` 与 `restart_reasons` | 同步（[§4](#4-健康检查状态与异步操作)） |
| `GET /v1/mode` / `PUT /v1/mode` | 读取或切换全局路由模式（`rule` / `global` / `direct`）及全局出站 | 同步（[§5](#5-模式策略组l3-端点与出站探活)） |
| `GET /v1/traffic/outbounds` | 按实际出站标签累计上传和下载字节数 | 只读快照 |
| `GET /v1/groups` / `GET /v1/outbounds` | 列出所有策略组及其成员状态、协议元数据、延迟与 `display_name`（等价别名） | 同步（[§5](#5-模式策略组l3-端点与出站探活)） |
| `GET /v1/endpoints` | 列出所有顶层 L3 `endpoints` 的运行状态、类型、角色、系统 TUN 与地址摘要 | 同步（[§5](#5-模式策略组l3-端点与出站探活)） |
| `PUT /v1/groups/{tag}` | 切换策略组选中成员，或恢复自动策略组优选（`{"auto":true}` / `{"member":"--auto"}`） | 同步（[§5](#5-模式策略组l3-端点与出站探活)） |
| `POST /v1/groups/{tag}/probe` | 触发策略组全成员异步健康探测 | `202 Accepted`（[§5](#5-模式策略组l3-端点与出站探活)） |
| `POST /v1/outbounds/{tag}/probe` | 对单个具名出站发起实时探测并返回延迟与状态码 | 等待返回 `200`（[§5](#5-模式策略组l3-端点与出站探活)） |
| `GET /v1/rules` | 按配置顺序返回当前生效路由规则摘要（含 `target_display_name`） | 同步（[§6](#6-路由规则与实时-dns-查询)） |
| `GET /v1/dns/query` | 经由内核 DNS 引擎执行实时域名解析查询 | 等待返回 `200`（[§6](#6-路由规则与实时-dns-查询)） |
| `POST /v1/reload` | 触发既有主配置热重载；入队及需重启边界均返回 `202 Accepted`（含 `restart_required` / `restart_reasons`） | `200`/`202`/`409`（[§7](#7-热重载诊断缓存与网络事件)） |
| `GET /v1/diagnostics` / `GET /v1/events` | 控制面鉴权/超时诊断统计与操作/选择变更审计事件游标拉取 | 同步（[§7](#7-热重载诊断缓存与网络事件)） |
| `POST /v1/cache/fakeip/flush` / `POST /v1/state/clear-cache` / `POST /v1/network-change` | 清空 FakeIP 映射、清理持久/内存缓存与通知宿主网络切换 | 同步（[§7](#7-热重载诊断缓存与网络事件)） |
| `POST /v1/connections/close` | 按确认时的连接 ID 批量断开 | [请求格式与部分失败处理](control-api-streams.md#post-v1connectionsclose) |
| `GET`/`DELETE /v1/connections[/{id}]` | 活动连接快照、单条详情与关闭控制 | WebSocket `connections` 频道 |
| `GET /v1/logs` / `POST /v1/log-level` | 常驻环形日志查询、实时日志流与动态日志级别调整 | WebSocket `logs` 频道 |
| `GET /v1/ws` | 多路复用 RFC 6455 WebSocket（`logs` / `connections` / `metrics`） | 双向长连接（[扩展参考 §3](control-api-streams.md#3-多路复用-websocket-get-v1ws)） |
| `GET /metrics` | OpenMetrics 1.0.0 低基数文本指标 | 同步（[扩展参考 §4](control-api-streams.md#4-openmetrics-指标-get-metrics)） |
| `control-http` 挂载路径 / `dashboard-root` | 可选 Shadowsocks 2022 多用户管理与显式启用的 Web 控制台 | 同步（[扩展参考 §5–§6](control-api-streams.md#5-shadowsocks-多用户管理-ssmapi)） |

---

## 4. 健康检查、状态与异步操作

### `GET /v1/health`

返回组件级健康探针结果。`components` 包含 `listeners`、`dns`、`tun` 与 `endpoints` 四个组件对象（当所有已启用组件的 `healthy` 全为 `true` 时返回 **`200 OK`**，`status: "ok"`；任一组件异常时返回 **`503 Service Unavailable`**，`status: "degraded"`）。端点逐项摘要请查询 [`GET /v1/endpoints`](#get-v1endpoints)。

```json
{
  "status": "ok",
  "instance": "9f3a2c1e8b4d7012",
  "restart_required": false,
  "restart_reasons": [],
  "components": {
    "listeners": {"state": "running", "healthy": true, "count": 2},
    "dns": {"state": "running", "healthy": true, "count": 1},
    "tun": {"state": "disabled", "healthy": true, "count": 0},
    "endpoints": {"state": "running", "healthy": true, "count": 2}
  }
}
```

组件对象字段：`state`（`"running"` / `"disabled"` / `"degraded"` 等字符串）、`healthy`（布尔）、`count`（整数，如已加载的顶层端点数量）、可选 `detail`（非空时出现）。未声明任何顶层 `endpoints` 时，`components.endpoints` 报告 `{"state": "disabled", "healthy": true, "count": 0}`。

### `GET /v1/capabilities`

沿用控制面鉴权。返回 `instance`、字符串形式的 `control_generation` 和 `protocols` 数组。每项的 `type` 标识能力名称，`roles` 列出该构建支持的 `inbound`、`outbound`、`endpoint`、`service` 或 `transport`。有独立模块的类型另带逻辑名 `module`。例如 `openvpn-client` 和 `openvpn-server` 都对应 `openvpn`，`xhttp` 对应独立传输模块。范围为内置基础转发协议与官方模块，不包含策略组、第三方库和通用运维服务。

`ssmapi` 的 `service` 角色表示该构建支持 SSMAPI 服务插件。实际使用需声明 `libraries` 别名和 `control-http` 挂载路径。能力目录不提供当前挂载列表。

| `state` | 含义 |
| --- | --- |
| `builtin` | 已编入程序 |
| `present` | 安装位置存在普通文件，当前进程没有该安装名的加载结果 |
| `missing` | 未找到文件 |
| `unknown` | 无法确定文件状态 |
| `loaded` | 已按安装名或声明的依赖装入模块，公共描述符通过本次选择和能力检查 |
| `failed` | 解析安装名、加载、检查描述符、选择协议或校验依赖与声明的能力失败。修复已缓存的加载错误后重启内核 |

状态按进程中的安装名汇总。同库的多种角色共享该值。通过显式文件路径加载时，该库的安装名可能仍显示 `present`。`loaded` 不能证明某个角色的工厂已准备成功或实例正在收发。查询不加载模块，不返回文件路径、凭据和错误原文。客户端切换实例或重载后重新查询。文件安装状态也可能在代次不变时变化。查询失败时保留现有配置，不能据此判定模块缺失。

### `GET /v1/status`

返回全局运行快照。版本号、重载 ID 和累计字节数使用十进制字符串。同一 `instance` 内，当 `groups_version` 改变时刷新策略组。`reload_id` 和 `reload_state` 反映最近一次重载。重新连接或实例改变时重新获取完整快照。

```json
{
  "instance": "9f3a2c1e8b4d7012",
  "state": "running",
  "workers": 4,
  "listeners": 2,
  "control_generation": "7",
  "groups_version": "12",
  "reload_id": "3",
  "reload_state": "succeeded",
  "active_sessions": 14,
  "upload_bytes_total": "1048576",
  "download_bytes_total": "18874368",
  "direct_upload_bytes_total": "262144",
  "direct_download_bytes_total": "4194304",
  "proxy_upload_bytes_total": "786432",
  "proxy_download_bytes_total": "14680064",
  "restart_required": false,
  "restart_reasons": [],
  "components": {
    "listeners": {"state": "running", "healthy": true, "count": 2},
    "dns": {"state": "running", "healthy": true, "count": 1},
    "tun": {"state": "disabled", "healthy": true, "count": 0},
    "endpoints": {"state": "running", "healthy": true, "count": 2}
  }
}
```


### `GET /v1/operations/{id}`

用重载或策略组测速返回的 `operation_id` 查询对应操作。两类操作各保留最近 64 条记录。超时后可继续查询同一 ID，避免重复提交。实例切换后丢弃旧 ID。

```json
{
  "id": 3,
  "action": "reload",
  "state": "succeeded",
  "control_generation": "8",
  "restart_required": false,
  "restart_reasons": []
}
```

- `state` 取值：`pending`、`succeeded`、`failed`；重载失败时附带 `"reason": "..."`（触及需重启边界时报告 `"state": "failed"`、`"reason": "reload-failed"`、`"restart_required": true` 与 `"restart_reasons": [...]`）。
- 错误码：`400 invalid-id`、`404 unknown-operation`。

---

## 5. 模式、策略组、L3 端点与出站探活

### `GET /v1/mode` 与 `PUT /v1/mode`

读取或切换运行期全局路由模式。

- **GET 响应（`200 OK`）**：`{"mode": "rule", "outbound": "proxy-auto", "outbound_display_name": "自动优选"}`（`outbound_display_name` 仅配置了 `display-name` 时输出）。
- **PUT 请求体**：`{"mode": "rule" | "global" | "direct", "outbound": "<可选出站标签>"}`
- **副作用与不变量**：切换活动模式或全局出站会自动清空运行期 DNS 与反查缓存（监听器、`endpoint_server` 与 `LiveDnsQueryHub`），并在跨模式切换/重启时保留显式 `global-outbound`；在启用 `hijack-dns` 的 `global`/`direct` 模式下，规则级 `route-options`、覆写与非劫持超时不会泄漏。
- **状态码**：`200 OK`、`400 invalid-body` / `invalid-mode`、`404 unknown-outbound`、`409 Conflict`。

```sh
curl -sS -X PUT http://127.0.0.1:9090/v1/mode \
  -H "Authorization: Bearer $(cat /etc/nexus/control.token)" \
  -H "Content-Type: application/json" \
  -d '{"mode":"global","outbound":"hk-01"}'
```

### `GET /v1/traffic/outbounds`

```json
{"instance":"example","outbounds":[{"tag":"node-a","upload_bytes":"4096","download_bytes":"8192"}]}
```

只列出有流量的出站。字节数为十进制字符串，包含当前和已关闭连接。以实际转发节点的配置标签汇总，直连使用配置中的直连标签，选择组不重复计数。缺少可靠归属的转发流量单列为 `tag: null`。热重载保留同名累计值及已移除节点的历史值。客户端计算增量时应在 `instance` 改变后重置基线。

### `GET /v1/groups` 与 `GET /v1/outbounds`

两者为完全等价的路由别名，返回所有策略组、当前选中项、手动覆盖状态、每个成员的健康度、协议元数据与探活延迟，**绝不返回任何节点密钥、UUID 或密码**。

```json
{
  "groups": [
    {
      "name": "proxy-auto",
      "mode": "url-test",
      "selected": "hk-01",
      "override": false,
      "display_name": "香港自动",
      "selected_display_name": "香港 01 · BGP",
      "members": [
        {
          "name": "hk-01",
          "state": "up",
          "protocol": "vless",
          "kind": "outbound",
          "display_name": "香港 01 · BGP",
          "latency_ms": 28,
          "ewma_ms": 31,
          "last_status": 204
        },
        {
          "name": "wg-office",
          "state": "up",
          "protocol": "wireguard",
          "kind": "endpoint",
          "system": false,
          "display_name": "办公 WireGuard"
        }
      ]
    }
  ]
}
```

策略组可选字段：当 `url-test` / `fallback` 为 UDP 选路出独立于 TCP 的有效出口时，会附加 `selected_udp` 与 `selected_udp_display_name`。成员可选字段仅在有值时出现：`display_name`、`protocol` / `type`（如 `vless`、`snell`、`wireguard`、`openvpn-client` 等）、`kind`（`"outbound"` 或 `"endpoint"`）、`version`（如 Snell `4`/`6`）、`system` / `interface_name`（L3 端点）、`latency_ms`、`ewma_ms`、`last_status`、`breaker_open`（仅熔断打开时输出 `true`）；顶层还可按需附带 `endpoints[]` 摘要数组。

### `POST /v1/endpoints/action`

向已注册的插件端点提交操作。必须启用 Bearer 鉴权，请求头使用 `Content-Type: application/json`。先从 `GET /v1/endpoints` 读取顶层 `instance`、`control_generation` 和目标行的 `actions`、`network_revision`。没有网络代次时传 0。`ping` 和 `select-exit` 还必须提供字符串 `target`，其余操作禁止该字段。

```json
{"name":"mesh","action":"reconnect","instance":"<instance>","control_generation":"3","network_revision":1}
```

只允许端点声明的 `reconnect`、`login`、`logout`、`cancel`、`select-exit`、`ping`、`close-idle`。后两种针对网络对端和空闲连接池。HTTP 202 表示已接受，完成状态以重新读取端点为准。每次接受操作后控制代次都会推进，旧请求重放、重载中、网络已变化或端点忙均返回 409。未知端点返回 404。登录由插件自行发起，接口不接受凭据。

### `GET /v1/endpoints`

在 `/v1/ws` 订阅 `endpoints` 频道 会先收到 `endpoints` 事件，此后按指定间隔采样并只发送变化的完整快照。间隔范围为 200 到 10000 毫秒。每个事件的数据格式与普通 GET 相同。可用出口在 `exits` 字段，已选出口为 `selected_exit`。使用 `pending` 判断是否有待处理的操作。

按需 Mesh 端点休眠时返回 `state: "suspended"`，下一条使用该端点的流会唤醒它。发布路径快照的 Mesh 插件额外返回 `paths`，其中 `generation` 为工作线程代次，`direct`、`peer_relay`、`infrastructure_relay` 和 `unavailable` 为各类路径的对端数。状态来自当前选路，路径计数可用时随同一个快照返回。

插件端点使用当前生效的出站表。网络可用时附带 `network_revision` 和 `addresses`。插件可选报 `latency_ms`、`peers` 和 `needs_login`。未注册、暂无网络、永久失败和状态回调错误分别显示 `stopped`、`disconnected`、`failed`、`degraded`。控制查询不会自动登录或启动隧道。

返回主配置顶层 `endpoints {}` 中各 L3 端点的运行状态。支持交互注册的 Mesh 插件在需要授权时报告 `state: "needs_login"` 和 `needs_login: true`。控制服务有可用验证地址时，还会提供 `auth_url`。

```json
{
  "endpoints": [
    {
      "name": "wg-office",
      "display_name": "办公 WireGuard",
      "type": "wireguard",
      "state": "running",
      "role": "client",
      "system": false,
      "peers": 1,
      "addresses": ["10.42.0.2/32", "fd42::2/128"]
    },
    {
      "name": "corp-vpn",
      "type": "openvpn-client",
      "state": "running",
      "role": "client",
      "system": true,
      "interface_name": "ovpn0"
    }
  ]
}
```

端点对象字段：`name`（标签）、`type`（端点类型）、`state`（`"running"` / `"idle"` / `"degraded"` / `"stopped"` 等），以及可选 `display_name`、`role`（`"client"` / `"server"`）、`system`（是否启用系统态 TUN）、`interface_name`、`latency_ms`、`peers`、`addresses`（本地分配 CIDR 列表）、`detail`（异常或诊断说明）。未声明任何端点时返回 `{"endpoints": []}`。

### `PUT /v1/groups/{tag}`

切换指定策略组的当前选中成员（`{tag}` 执行一次严格 URL 解码，禁止 `%2F` / `/` 与 NUL）。

- 手动指定成员：`{"member": "hk-02"}`（支持 `selector` 与 `url-test` 临时覆盖；`fallback` / `load-balance` 返回 `409 group-is-automatic`）
- 清除 `url-test` 手动覆盖、恢复自动优选：`{"auto": true}` 或 `{"member": "--auto"}`（不可同时传 `"auto": true` 与非 `"--auto"` 的 `"member"`）
- **响应（`200 OK`）**：`{"group": "proxy-auto", "selected": "hk-02", "result": "group=proxy-auto selected=hk-02 override=1\n"}`（`selector` 组不带 `override=1`）
- 错误码：`400 invalid-group` / `invalid-body`、`404 unknown-group`、`409 Conflict`。

手动切换 `url-test` 成员或恢复自动优选后，若新成员支持 UDP，新建的 TCP 和 UDP 连接都使用该成员。若新成员仅支持 TCP，内核优先选用探测成功且延迟最低的 UDP 成员。没有有效探测结果时，内核按组内顺序选择首个支持 UDP 的成员。可通过 `GET /v1/groups` 的 `selected_udp` 字段查看独立的 UDP 出口。

### `POST /v1/groups/{tag}/probe`

异步触发指定自动策略组（`url-test` / `fallback` / `load-balance`）的全成员健康探活。

收到 `202 Accepted` 表示请求已排队。例如 `{"group":"proxy-auto","probe":"triggered","state":"pending","operation_id":1099511627777}`。

通过 `GET /v1/operations/{id}` 跟踪本轮测速。`succeeded` 表示本轮完成，成员是否可用需查看 `GET /v1/groups`。队列持续拒绝、网络切换或重载中断本轮时可返回 `failed`。手动选择组请使用下面的单节点接口。

- 错误码：`400 invalid-group`、`404 unknown-group`、`409 Conflict`。

### `POST /v1/outbounds/{tag}/probe`

对单个具名出站发起实时连通性与延迟探活。请求体为空或可选 JSON 对象 `{"url": "https://www.gstatic.com/generate_204", "timeout_ms": 5000, "mode": "http"}`（`mode` 可选 `"http"`、`"http-reuse"` 或 `"h2-ping"`）。

- 默认的 `http` 计入建立连接和等待第一次 HEAD 响应的时间。
- `http-reuse` 从发送 HEAD 开始计时。首个响应允许复用时，在同一连接上再发一次 HEAD，返回第二次请求耗时。服务端关闭连接时使用第一次请求耗时。两次响应都要通过状态码检查，第二次返回不符合要求的状态码也会报告失败。
- `h2-ping` 要求 HTTPS，完成连接和 TLS 握手后开始计时，收到匹配的 HTTP/2 PING 确认即结束。
- 各模式共用从派发时开始的超时预算，包含握手和全部请求。使用专用连通性检查的出站（如 MASQUE）按协议检查连通性。
- HTTP 和本地控制套接字共享 16 个手动探测名额，包含排队和执行中的请求。按提交顺序派发，结果独立返回。等待派发最长 60 秒，排队时间不计入 `timeout_ms`。
- 服务器异步执行探活并在同一连接上等待完成后返回 **`200 OK`**（含 `outbound`、`resolved_outbound`、`state` (`"up"`/`"down"`)、`latency_ms`（数值或 `null`）、可选 `status_code`、`url`）。
- 参数非法返回 `400`，出站不存在返回 `404`，探测不可用返回 `409`，队列已满返回 `429`。切换网络会取消旧网络上排队和执行中的探测，旧请求返回 `409 network-changed`，客户端应丢弃该轮结果。

---

## 6. 路由规则与实时 DNS 查询

### `GET /v1/rules`

按主配置中的实际求值顺序返回已加载路由规则的公开摘要：

```json
{
  "rules": [
    {
      "index": 1,
      "type": "rule-set",
      "action": "route",
      "target": "proxy-auto",
      "summary": "rule-set=gfw",
      "target_display_name": "香港自动"
    }
  ]
}
```

### `GET /v1/dns/query`

通过运行中的内核 DNS 路由引擎（或指定命名 DNS 服务器）发起实时解析，便于排障与可视化面板诊断。

- **查询参数**：
  - `name`（必填）：合法域名（`1..253` 字节，允许末尾 `.`）。
  - `type`（可选，默认 `A`）：支持 `A`、`NS`、`CNAME`、`SOA`、`PTR`、`MX`、`TXT`、`AAAA`、`SRV`、`SVCB`、`HTTPS`、`CAA` 或十进制数字类型（`1..65535`，排除 OPT `41`）。
  - `server`（可选）：显式指定 `dns.servers` 中的具名服务器标签；省略则走完整 DNS 路由规则。
- **响应（`200 OK`）**：

```json
{
  "name": "example.com",
  "type": "A",
  "rcode": 0,
  "elapsed_ms": 14,
  "answers": [
    {"name": "example.com", "type": "A", "ttl": 300, "data": "93.184.216.34"}
  ]
}
```

客户端根据 `rcode` 显示状态名称，并取回答记录的最小 TTL。没有回答时显示 0。

- 错误码：`400 invalid-name` / `invalid-qtype` / `invalid-server`、`404 unknown-server`、`429 dns-query-busy`、`504 dns-timeout`、`409 dns-unavailable`（最长等待上限 12 秒）。

---

## 7. 热重载、诊断、缓存与网络事件

### `POST /v1/reload`

重新加载启动时指定的主配置文件或配置目录（**不接收**请求体中的任意路径或远程 URL，防止路径注入）。

- **常规异步排队（`202 Accepted`）或同步完成（`200 OK`）**：`{"state": "pending", "operation_id": 4, "restart_required": false, "restart_reasons": [], "detail": "id=4 state=pending\n"}`。
- **触及不可热重载边界（`202 Accepted` + `restart_required: true`）**：当新配置改动了需要重启进程的字段（如 `workers`、`control`、`state`、`tun` 设备参数或系统态 `endpoints`，完整矩阵见 [KDL 2.0 主配置规范 §5](../configuration/spec.md#5-热重载与重启边界矩阵)），内核将操作入队并返回 `202 Accepted`（同时保留旧运行时不受影响，并在 `/v1/health`、`/v1/status` 与 `/v1/operations/{id}` 中反映 `restart_required: true` 与 `restart_reasons[]`）：

```json
{
  "state": "pending",
  "operation_id": 5,
  "restart_required": true,
  "restart_reasons": ["workers", "tun"],
  "detail": "id=5 state=pending restart-required=1 restart-reasons=workers,tun\n"
}
```

> 若当前运行模式不支持热重载，返回 `409 Conflict`（`error.code = "reload-unavailable"`，`restart_required: true`）；已有重载在途时返回 `409 Conflict`（`error.code = "reload-busy"`）。

### `GET /v1/diagnostics` 与 `GET /v1/events`

- `GET /v1/diagnostics` 返回 `instance`、`control_generation`、`authorized_requests`、`unauthorized_requests`、`expired_requests`、`reply_failed`、`listeners`、`active_connections` 和 `quic_excessive_load`。
- `dns_detour_timeouts` 返回经代理出站的普通 DNS 查询在各阶段的累计超时次数。`connect` 包括隧道准备，`send` 包括排队，`receive` 表示已发出查询但未及时收到有效回复。计数随进程重启清零。
- `dns_detour_connect_timeouts` 按实际隧道统计建连超时。一个隧道有多条查询等待时，仅记录首次超时所在的阶段。字段包括 `bootstrap`（解析上游地址）、`tcp_prepare`（套接字准备）、`tcp_network`（按网络选择并连接）、`tcp`（普通异步连接）、`fast_open`、`tls`、`protocol`（协议握手）、`prepare`（准备数据报传输）和 `other`（未细分的连接路径）。这些字段标记首条查询到期时正在执行的操作，无法据此判定对端发送了 TCP 重置。
- `tun_tcp_resets` 按原因累计本机 TUN 栈已接收并发送或排队的 TCP 重置。正常 FIN、静默丢弃和未提交重置的中止不计入。计数不包含域名、IP 或会话标识。重载保留，重启清零。排查时对比故障前后的增量，无法从累计值直接定位某个网站。
  - `quota`、`drain`、`canceled` 分别表示会话配额、停止接收新连接、已有会话取消。
  - `fakeip`、`route`、`reject` 分别表示 Fake-IP 还原失败、路由处理失败和策略明确拒绝。
  - `resolve`、`resolve_timeout` 表示目标域名解析失败或超时。`dns` 表示被接管的 TCP DNS 会话处理失败。
  - `connect`、`connect_timeout` 表示直连或代理出站建立失败或预算耗尽，包含代理自身的引导解析和握手。`replay`、`transfer`、`finish` 分别对应嗅探数据重放、双向转发和连接收尾。
- 若日志环允许 `debug`，`tun` 域的事件 `124` 记录 TCP 路由、拨号和首包回放失败，包含原因、阶段、已耗时长和名称来源。`path=tun` 对应用户态 TCP，`path=auto-redirect` 对应系统重定向的 TCP。建连失败可能发生在提交 RST 之前。只有用户态 TUN 栈接受了 RST 才会增加上面的重置计数。
  - `route-rule` 是有序规则在配置中的序号，从 1 开始。0 表示没有可报告的规则，包括使用默认出站或未走有序规则的情况。`ip-version` 为当时的目标地址族，0 表示未保留 IP。
  - `domain-source` 是命中规则配置的域名来源，即使规则只匹配 IP，也会显示该字段的默认值。`name-source` 表示记录中的名称来自哪里，`outer` 表示 ECH 外层名称。
  - `reverse-match=yes/no` 表示嗅探名称与反向映射是否一致。`-` 表示缺少可比较的名称。同一视图发现一个 IP 同时对应多个域名时，内核停用该映射直至过期。只观察到一个名称时，它仍可能属于同 IP 的其他站点。
- 启用连接统计且日志环允许 `debug` 时，TUN 的用户态 TCP 和系统重定向 TCP 若开始转发后直到结束仍只有上行字节，会产生事件 `126`。日志含连接 ID、耗时、接管路径、目标端口、出站下标和规则编号。客户端主动取消、单向发送、远端未回复及回复未交付都可能出现这种现象。该事件不代表服务端主动重置。连接仍在等待时，可从 [活动连接](control-api-streams.md#1-活动连接与连接流-v1connections) 查询 `upload_only`。
- 独立 DNS 监听器及处理 DNS 劫持的 TUN 执行器在 `dns` 域记录 `debug` 事件 `125`，提供普通 DNS 代理超时的阶段、建连子阶段和查询类型。即使会话上限禁用了空闲复用，也保留这项记录。原有的 `122` 仍记录解析器看到的上游错误。同一请求可能同时留下两条记录。默认隐私设置隐藏域名，不影响阶段统计。
- `quic_excessive_load` 统计当前进程中因 ngtcp2 返回 `NGTCP2_ERR_EXCESSIVE_LOAD` 而终止的 QUIC 连接数。每条连接最多计一次，重载时保留，进程重启后清零。该错误可能由本地应用或对端行为触发。
- `GET /v1/events?cursor=0` 返回最近 128 条操作与策略组选择事件（单次最多 32 条）：

```json
{
  "instance": "9f3a2c1e8b4d7012",
  "next": 6,
  "latest": 6,
  "gap": false,
  "events": [
    {"id": 5, "event": "reload-succeeded", "control_generation": 8, "operation": 4}
  ]
}
```

### `POST /v1/cache/fakeip/flush`、`POST /v1/state/clear-cache` 与 `POST /v1/network-change`

- `POST /v1/cache/fakeip/flush`：立即清空运行中的 FakeIP 映射表。响应（`200 OK`）：`{"flushed": 42, "fakeip": true}`；未启用 FakeIP 时返回 `409 Conflict`（`fakeip-unavailable`）。
- `POST /v1/state/clear-cache`：清理运行中与持久化缓存。通过查询参数 `?scope=<target>` 或请求体 `{"target": "<target>"}` 指定范围（`scope` 优先；省略默认 `"all"`；允许值：`all`、`dns`、`rulesets`、`fakeip`）。响应（`200 OK`）：`{"target": "dns", "cleared": true, "detail": "..."}`。
- `POST /v1/network-change`：通知内核宿主网络接口或默认路由变化，触发探活与网络状态刷新。请求体可选 `{"generation": "<string>"}`；响应（`200 OK`）：`{"accepted": true, "detail": "..."}`。
