# Nexus `dns`、`fake-ip` 与 `routing` 配置详表

本文档完整列出主配置顶层 `dns { ... }`（13 类上游服务器、FakeIP、缓存预算、DNS 规则与响应匹配/预定义记录）与 `routing { ... }`（嗅探默认项、`sub-rule`、7 种路由动作与 40+ 谓词）的全部精确 KDL 2.0 字段、类型、默认值与约束，与 `src/app/config/{dns*,routing*,rule_set_parse,desugar*}.*` 及 `src/net/rules/` 源码严格一致。

> **相关参考**：[主配置总纲](spec.md) · [规则集格式与全部谓词参考](rule-sets.md) · [`inbounds` 详表](inbounds.md) · [`outbounds` 详表](outbounds.md)

---

## 1. `dns` 域名解析与 FakeIP

顶层最多声明一个 `dns {}` 块（无参数、无属性），至少需在 `servers {}` 中声明 1 台服务器。裸写 `dns { server ... }`、`dns { rule ... }`、`dns { rule-set ... }` 或 `dns { domain-resolver ... }` 均会被拒绝。

### 1.1 `dns {}` 全局子节点

| KDL 节点 | 类型 / 语法与范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `servers { ... }` | 服务器容器（**必填**，最多 1 个） | — | 支持 `server "<name>" type="<t>"` 或简写 `<t> "<name>"`。 |
| `default "<srv>"` | 服务器名或 `view` 名 | 未设置 | 提升为全局默认域名解析器（供出站/端点/HTTP 客户端回退使用）。 |
| `final "<srv>"` | 服务器名 | 首个声明的服务器 | 所有 DNS 规则均未命中时的兜底服务器。 |
| `listen` | `host="<num-ip>" port=<1..65535>` | 未设置 | 恰好 2 个属性，数值 IP 无 zone；启用 `fake-ip` 时**必填**。 |
| `fake-ip` | `ipv4-pool="<cidr>" server="<srv>" [ipv6-pool="<cidr>"] [ttl-seconds=<1..u32_max>]` | `ttl-seconds=60` | 详见 §1.2。 |
| `view "<name>" final="<srv>"` | 策略视图（可重复） | 空 | 名称不可与服务器重名；可被 `domain-resolver` 引用。 |
| `strategy` | `"prefer_ipv4"` \| `"prefer_ipv6"` \| `"ipv4_only"` \| `"ipv6_only"` | 自动双栈 | 控制 Nexus 主动解析目标域名时查询的地址族与优先顺序。仅接受下划线写法。 |
| `optimistic-cache-seconds` | `1..4294967295` | `0`（关闭） | 乐观缓存陈旧窗口秒数（无 30 天人为封顶）。 |
| `disable-cache` | `#bool` | `#false` | 禁用 DNS 缓存。 |
| `edns` | `#bool` | `#false` | 启用 EDNS(0)（RFC 6891，支持 `DO=1`、ECS 与标准选项）。 |
| `reverse-mapping` | `#bool` | `#false` | 仅使用 A/AAAA 应答做内存 IP→域名反查，HTTPS/SVCB 地址提示不写入反查缓存；使用路由 `domain-source="reverse"` 时**必填 `#true`**。 |
| `cache-flush-interval-ms` | `1000..3600000` | `60000` | 持久化 DNS 缓存落盘周期（配合 `state { cache-directory }`）。 |
| `cache-capacity` | `1..2147483647` | 运行期默认 | 内存 DNS 缓存最大条目数。 |
| `cache-max-bytes` | `0..size_t_max` | 运行期默认 | 内存 DNS 缓存字节上限（磁盘缓存上限见 `state { dns-cache-max-bytes }`）。 |
| `rulesets { <name> ... }` | 具名规则集容器 | 空 | 声明的每条 DNS 规则集**必须**被至少一条 DNS 规则引用。 |
| `rules { - ... }` | 有序 DNS 规则列表 | 空 | 详见 §1.4。 |

### 1.2 `fake-ip` 精确约束（需 `dns-fakeip` 特性）
- `ipv4-pool`（**必填**）：规范 IPv4 CIDR（无主机位），前缀长度 `8..30`（推荐 `198.18.0.0/16`）。
- `server`（**必填**）：引用 `dns.servers` 中已声明的真实上游服务器。
- 解析出站服务器域名及其 DNS 引导链时，Nexus 会逐跳排除本机 FakeIP 池内的候选地址。混合应答保留其余地址的顺序，全部落入池内时本次解析失败。此检查也适用于缓存结果与命名视图，未配置的网段不受影响。
- `ipv6-pool`（可选）：必须落在 ULA `fc00::/7`、RFC 5180 `2001:2::/48` 或 RFC 6666 `100::/64` 内，前缀 `<= /96` 且无主机位。省略时对 `AAAA` 查询直接合成 `NOERROR/NODATA` 防双栈泄露。
- **前置与兼容条件**：必须同时配置 `dns { listen ... }` 与 `state { directory "..." }`；与非 `socks5`/`mixed`/`http`/`naive`/`redirect`/`tproxy`/`tun` 入站互斥；配合 `tun` 入站时要求 `tun` 的 `udp-mapping` **不能**为 `"endpoint-independent"`（需设为 `"address-dependent"` 或 `"address-port-dependent"`）。

### 1.3 13 类 DNS 上游服务器（`dns { servers { ... } }`）

| 服务器类型 | 专属属性 / 子节点与默认值 | 所需特性 |
| --- | --- | --- |
| `local` | 可选属性 `bridge-socket="<abs-path>"`（`< 104` B，用于 Android `AndroidDnsBridge` 异步桥接）；无子节点。 | 基础图 |
| `hosts` | 可选属性 `file="<abs-path>"`；可选子节点 `entry host="<pattern>" [ip="<ip1,ip2,...>"] [cname="<host>"]`（`ip`/`cname` 至少设其一，`host` 支持 `*.` 与 `.` 前缀）。`file` 与 `entry` 至少设其一。 | 基础图 |
| `dhcp` / `mdns` | 可选属性 `interface="<ifname>"`（`1..63` B）；无子节点。 | `dns-dhcp` / `dns-mdns` |
| `tailscale` / `openvpn` / `openconnect` | 仅使用属性。必填 `endpoint="<ep-tag>"`，分别匹配 [Mesh 父端点](../reference/protocol-plugins.md#mesh-端点)（含 `tailscale`）、`openvpn-client`、`openconnect` 端点。可选 `accept-default-resolvers=#bool` 和 `accept-search-domain=#bool`，均默认 `#false`。 | `mesh-endpoint` / `openvpn` / `openconnect` |
| `udp` / `tcp` | 必填 `host="<ip\|domain>"`；可选 `port`（默认 `53`）、`domain-resolver`（`host` 为域名时必填、为数值 IP 时禁止，须无环）、`bind-interface` 与 `detour`（二者互斥；`udp` 经 `detour` 须数据报能力目标）。 | 基础图 |
| `tls` / `quic` | 同 `udp`/`tcp`（默认端口 `853`），另**必填 `server-name="<host>"`**，可选 `ca-file="<abs>"`；`quic` 专属 `early-data=#bool`（默认 `#false`），经 `detour` 须数据报能力目标。 | `dns-tls` / `dns-quic` |
| `https` / `https3` | 同 `tls`（默认端口 `443`），另可选 `path="<1..2048B>"`（默认 `"/dns-query"`）；`https3` 经 `detour` 须数据报能力目标。 | `dns-https` / `dns-https3` |

同一工作线程通过同一代理出站向同一 UDP 服务器并发查询时，可共用在途隧道。每个查询独立校验事务 ID 和问题，单独取消或超时。最后一笔查询结束后关闭隧道。收到带截断标志的有效应答时，Nexus 在剩余时限内通过同一代理重试 TCP。出站不支持 TCP 时查询失败，不会切换到直连。

### 1.4 `dns { rules { - ... } }` 规则匹配与 6 种动作

#### 匹配条件
- **域名属性**（单条规则最多选 1 个）：`domain`、`domain-suffix`、`domain-keyword`、`domain-wildcard`、`domain-regex`。
- **规则集引用**：`rule-set="<name>"`（或子节点 `rule-set "a" "b"`，多值自动拆分为多条规则），可选 `ip-cidr-match-source=#bool`（需 `srs` 或 `nxmm` 格式）。
- **PTR 查询地址**。设置 `ip-match-ptr=#true` 后，内联 IP 谓词或规则集使用反向域名中的 IPv4 或 IPv6 地址。例如 `- ip-match-ptr=#true to="lan" { ip-cidr "192.168.0.0/16"; }` 将该网段的 PTR 查询交给 `lan`。这一步在发送查询前完成，不读取响应。非 PTR 查询和格式错误的反向域名没有可用目标地址，单独反转 IP 条件也不会命中。此选项与 `match-response`、`ip-cidr-match-source=#true` 互斥。
- **查询类型与类**：`query-type`（`1..65535` 或不区分大小写 RR 名：`A`/`NS`/`CNAME`/`SOA`/`PTR`/`MX`/`TXT`/`AAAA`/`SRV`/`NAPTR`/`DNAME`/`DS`/`RRSIG`/`NSEC`/`DNSKEY`/`SVCB`/`HTTPS`/`SPF`/`ANY`/`CAA`）；`query-class`（`1..65535` 或 `IN`/`CH`/`HS`/`ANY`）。
- 多个子谓词默认按 AND 组合。可用 `and { ... }`、`or { ... }`、`not { ... }` 嵌套条件，`invert=#true` 反转整条规则。旧配置中 `mode="logical" logic="and"` 可直接删除，`logic="or"` 需将子谓词放入 `or { ... }` 并删除 `mode` 和 `logic`。
- **上下文属性**（单规则最多 `24` 个，全 AND）：`network`、`source-ip-cidr`、`source-ip-is-private`（仅 `#true`）、`source-ip-is-cgnat`（仅 `#true`）、`source-ip-accept-any`（仅 `#true`）、`source-port`、`source-port-range`、`source-interface`、`inbound`、`auth-user`、`network-type`、`network-is-expensive`、`network-is-constrained`、`wifi-ssid`、`wifi-bssid`、`gateway-mac`、`default-interface-address`、`source-uid`、`source-gid`、`source-user`、`process-name`、`process-path`、`process-path-regex`、`package-name`、`route-mode`、`client`、`dns-server-address`、`dns-search-domain`（子谓词/简写还额外支持 `network-interface-address` 与 `package-name-regex`）。
- **查询标志与响应匹配属性（需 `dns-response` 特性）**：
  - 查询标志：`query-dnssec=#bool`、`query-checking-disabled=#bool`、`query-authenticated-data=#bool`、`query-client-subnet="<ip/bits>"`。
  - 响应匹配：先声明 `match-response=#true` 或 `match-response="<evaluate-tag>"`（引用前序 `action="evaluate" tag="..."` 的结果，最多 `16` 个具名 tag），随后可用：`response-rcode`（`0..4095`）、`response-authenticated-data=#bool`、`response-record-type`、`response-section`（`"answer"`\|`"authority"`\|`"additional"`）、`response-ip-cidr`、`response-ip-is-private=#bool`、`response-ip-accept-any=#bool`、`response-record-name`、`response-record-class`、`response-record-data-hex`（十六进制编码，解码后最多 65535 字节）、`response-record-ttl-min`/`response-record-ttl-max`、`response-cname-domain` / `-suffix` / `-keyword` / `-regex`。

#### 6 种 DNS 动作

DNS 规则与路由规则统一使用 `to` 指定目标。迁移时，DNS `route` 和 `evaluate` 的 `server`、路由 `route` 和 `bypass` 的 `outbound` 都改为 `to`。路由 `resolve` 和 `fake-ip` 仍使用 `server`。DNS `reject-rcode` 与 `predefined-rcode` 统一改为 `rcode`，匹配上游应答时仍用 `response-rcode`。

`dns.rules` 中的 `strategy` 已移除，配置检查会报错。迁移时按用途选择配置位置。

- 全局只查询 IPv4 时，在 `dns` 中写 `strategy "ipv4_only"`。仅为特定域名调整解析顺序时，在 `routing.rules` 中写 `- action="resolve" strategy="prefer-ipv6" { domain "example.org"; }`。
- 按查询类型选择上游时，在 DNS 规则中使用 `query-type="A"` 或 `query-type="AAAA"`。原有 `route-options` 若只设置了 `strategy`，迁移后删除整条空规则。
- DNS 监听端收到客户端指定的查询类型时，全局策略不会自动过滤它。要给特定域名的 AAAA 查询返回空应答，在对应转发规则前添加 `- domain="example.org" query-type="AAAA" action="predefined" rcode="NOERROR"`，需启用 `dns-response`。

| `action`（默认 `"route"`） | 必填与允许选项（标 `*` 需 `dns-response` 特性） |
| --- | --- |
| `"route"`（默认） | 必填 `to`。还可设置 `disable-cache=#bool`、`timeout-ms=<1..u32_max>`*、`rewrite-ttl=<0..u32_max>`*、`client-subnet="<ip[/bits]>"`*（与 `remove-client-subnet=#bool`* 互斥）、`race=#bool`*（需 `match-response` 且禁 `speculative`）、`speculative=#bool`*。 |
| `"route-options"` | 禁 `to`。至少设置以下一项。可选值包括 `disable-cache`、`timeout-ms`*、`rewrite-ttl`*、`client-subnet`*、`remove-client-subnet`*。 |
| `"reject"` | 禁 `to`/`disable-cache`/`timeout-ms`。可选 `reject-method="reply"\|"drop"`（默认 `"reply"`）、`rcode`（`0..15` 或 `NOERROR`/`FORMERR`/`SERVFAIL`/`NXDOMAIN`/`NOTIMP`/`REFUSED`，`drop` 下禁止）、`race=#bool`*。 |
| `"evaluate"`* | 必填 `to`。可选 `tag="<name>"`（唯一，最多 `16` 个）及全部 `route` 选项与 `speculative=#bool`（运行期上限：并发 evaluate/speculative `<= 32`，race 规则 `<= 64`）。 |
| `"respond"`* | 禁 `to`/`disable-cache`/`timeout-ms`。直接返回当前已评估响应，可选 `race=#bool`。 |
| `"predefined"`* | 禁 `to`/`disable-cache`/`timeout-ms`。可选 `rcode`（默认 `0`）、`race=#bool`，可添加多个 `record` 子节点。编码后的完整 DNS 回复最多 65535 字节，发送时还会检查客户端的 UDP 容量。记录格式为 `record section="answer"\|"authority"\|"additional" name="<owner\|@>" type=<rrtype!=41> [class=<1..65535, def 1>] [ttl=<u32, def 60>] (data-hex="<hex>" \| address="<ip>" \| target="<name>")`。 |

---

## 2. `routing` 路由引擎

> **核心不变量（零隐式 DNS 查询）**：路由匹配采用三态逻辑（真 / 假 / 未知）。**除非显式触发 `action="resolve"`，否则路由阶段绝不发起任何网络 DNS 查询**；`dns.reverse-mapping` 仅执行纯内存零 I/O 反查。

### 2.1 `routing {}` 顶层节点

| KDL 节点 | 必填 | 说明与约束 |
| --- | --- | --- |
| `final "<tag>"` | **是** | 兜底目标（叶出站、策略组或可路由端点；**不可为 `block`**）。也可在 `rules` 中写 `- final "<tag>"` 自动提升。 |
| `global-outbound "<tag>"` | 否 | 控制面切至 `global` 路由模式时使用的目标（不可为 `block`；切换模式或全局出站时自动清空 DNS 缓存）。 |
| `find-process` | 否 | `#bool`（默认 `#false`）。开启按需本机进程名/路径查询（受 20ms 预算保护，同时覆盖 TUN TCP/UDP 流）。 |
| `rulesets { <name> ... }` | 否 | 规则集声明（`local`/`remote`/`inline`，9 种格式，详见 [rule-sets.md](rule-sets.md)）。 |
| `sub-rule "<name>" { - ... }` | 否 | 可复用子规则宏（最大嵌套深度 `8`、无环）；在 `rules` 中以 `- sub-rule "<name>"` 或 `- <前置条件> sub-rule="<name>"` 调用。 |
| `rules [属性...] { - ... }` | 否 | 按声明顺序匹配。独立规则没有固定条数上限。单次子规则调用最多展开 `4,000,000` 项，防止递归放大。 |

### 2.2 `rules` 块级属性（嗅探与边界）

| 属性 | 类型 / 范围 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `sniff-timeout-ms` | `1..10000` | `300` | 嗅探等待首包超时毫秒数。 |
| `unknown` | `"skip"` \| `"pause"` | `"skip"` | 谓词求值为 `unknown` 时跳过继续匹配，或暂停等待嗅探/解析补充。 |
| `udp` | `#bool` | `#true` | 是否对该规则集启用 UDP 路由。 |
| `sniff-max-packets` | `0..4294967295` | `16` | 单流最大嗅探包数（默认对齐 `sing-box`，`0` = 不限）。 |
| `sniff-max-bytes` | `0..4294967295` | `65535` | 单流最大嗅探字节数（默认对齐 `sing-box`，`0` = 不限）。 |
| `sniff-max-flows` | `0..4294967295` | `0` | 最大并发嗅探流数（默认 `0` = 不限）。 |
| `sniff-skip-ports` | `"none"` \| `""` \| 逗号分隔 `1..65535` | 未设置（默认跳过 7 个服务端先发端口 `25,110,143,465,587,993,995`） | 设为 `""` 或 `"none"` 表示不跳过任何端口。 |

### 2.3 路由规则通用属性与 7 种动作

每条 `-` 规则支持通用属性：`action`、`rule-set="<name>"`、`ip-cidr-match-source=#bool`（需 `srs` 或 `nxmm` 规则集）、`invert=#bool`、`domain-source="explicit"|"fakeip"|"reverse"|"sniffed"`（默认 `"explicit"`；`fakeip` 需 `dns.fake-ip`，`reverse` 需 `dns.reverse-mapping #true`，`sniffed` 需搭配谓词）。

| 动作 `action` | 必填与允许选项 |
| --- | --- |
| `route` | 必填 `to`。支持下方 `route-options` 的全部附加属性。 |
| `bypass` | 可选 `to`（省略时直连放行）。支持下方 `route-options` 的全部附加属性。 |
| `route-options` | 禁 `to`。至少设置下列一项。<br>• `connect-timeout-ms`（`1..3600000`，默认 `0`）<br>• `tls-record-fragment`（`#bool`，默认 `#false`）<br>• `tls-fragment-min` / `tls-fragment-max`（`1..16384`，须成对且 `min <= max`；开启 `tls-record-fragment` 且省略时默认 `16..64`）<br>• `tls-fragment-fallback-delay-ms`（`1..10000`，需 `tls-record-fragment=#true`）<br>• `tcp-prefix`（十六进制字符串，最多 `64` 字节）<br>• `udp-timeout-ms`（`1000..3600000`）、`udp-adaptive-timeout`（`#bool`）、`udp-disable-domain-unmapping`（`#bool`）<br>• `override-address`（合法 IP 或域名）、`override-port`（`1..65535`）<br>• `fallback-delay`（**仅允许时长字符串 `<= 60s`**，拒绝纯数字；仅允许用于纯 TCP 规则） |
| `reject` | `method="default"|"drop"`（默认 `"default"` 发送 TCP RST）、`no-drop=#bool`（默认 `#false`）。 |
| `sniff` | `sniffer="<逗号列表>"`（可选值：`http`/`tls`/`tls-ech`/`dns`/`ssh`/`stun`/`quic`/`bittorrent`/`dtls`/`rdp`/`ntp`/`wireguard`/`tailscale-disco`）、`override-destination=#bool`（默认 `#false`）、`sniff-timeout-ms`（`1..10000`，`0` 沿用块默认）。 |
| `resolve` | `route-only=#bool`（默认 `#false`）、`strategy`（连字符/下划线皆可）、`server="<dns-srv>"`、`disable-cache=#bool`、`rewrite-ttl=<0..u32_max>`、`client-subnet="<ip[/bits]>"`。支持与 `sniff` 组合按嗅探域名解析。TCP 原目标是真实 IP 且未明确改写目标时，`route-only=#true` 仅用解析结果匹配规则，仍连接原 IP。 |
| `hijack-dns` | 无附加选项。需配置 `dns` 且存在 UDP 入站（`udp=#true`）或 TUN `dns-hijack-tcp=#true`。 |

UDP 的 `wireguard` 识别握手和 Cookie 回复，仅在有效的 Tailscale 中继封装内识别传输数据包。`tailscale-disco` 同时设置 `client "tailscale"`，支持直连与中继报文。两种协议均不提供嗅探域名。

TLS 和 QUIC 路由使用可见的 SNI。启用 ECH 时，该值可能是外层名称，不能据此推断加密的内层域名。TCP 的 `tls-ech` 谓词仍可独立判断 ECH 扩展是否存在。

TUN 在 QUIC 握手中识别出域名后，同一条流的后续数据包仍可匹配 `domain-source="sniffed"`。共用一个源端口的不同目标分别记录，路由规则仍逐包求值。新握手、空闲过期、路由配置换代或物理网络切换会让旧信息失效。

### 2.4 综合示例（DNS 响应分流 + Predefined + Sub-Rule + 路由选项）

```kdl
dns {
    servers {
        udp "cn-dns" host="223.5.5.5" port=53
        https "global-doh" host="1.1.1.1" port=443 server-name="cloudflare-dns.com" detour="proxy"
        hosts "lan-hosts" {
            entry host="nas.lan" ip="192.168.1.10"
            entry host="*.home.lan" ip="192.168.1.1"
        }
    }
    rulesets {
        cn-ip url="https://example.com/geoip-cn.srs" format="srs" update-interval-ms=86400000
    }
    rules {
        - domain-suffix "lan" to="lan-hosts"
        - domain "ads.example.com" action="predefined" rcode="NOERROR" {
            record section="answer" name="@" type="A" ttl=300 address="0.0.0.0"
        }
        - action="evaluate" tag="cn-probe" to="cn-dns"
        - match-response="cn-probe" rule-set="cn-ip" action="respond"
        - match-response="cn-probe" to="global-doh"
    }
    default "cn-dns"
    final "global-doh"
}

routing {
    global-outbound "proxy"
    final "proxy"
    sub-rule "local-direct" {
        - ip-is-private action="bypass"
        - ip-is-cgnat action="bypass"
    }
    rules sniff-timeout-ms=300 {
        - protocol "dns" action="hijack-dns"
        - inbound "system" action="sniff" override-destination=#true
        - sub-rule "local-direct"
        - network "tcp" domain-suffix "slow.example.org" action="route-options" tls-record-fragment=#true fallback-delay="300ms"
        - protocol "quic" port 443 action="reject" method="drop"
    }
}
```
