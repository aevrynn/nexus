# Nexus 规则集格式、外部源与全量谓词参考

本文档说明 Nexus 规则集（`routing { rulesets { ... } }` 与 `dns { rulesets { ... } }`）的 3 种加载类型、9 种外部格式、独立 KDL 2.0 规则集（`schema-version 2`）、全部 40+ 谓词词汇表，以及 BEVE / NXMM / SRS 离线编译与互转规范，与 `src/app/config/rule_set_parse.cppm` 及 `src/net/rules/` 当前源码 100% 一致。

> **相关参考**：[主配置总纲](spec.md) · [`dns` 与 `routing` 详表](dns-and-routing.md) · [规则集二进制格式架构](../architecture/rule-set-format.md) · [CLI `nexus rule`](../reference/cli.md)

---

## 1. 在主配置中声明规则集（`rulesets {}`）

在 `routing { rulesets { ... } }` 或 `dns { rulesets { ... } }` 中以 `<tag> [属性...] [{ ... }]` 声明（`type`、`url`、`path`、`format`、`http-client`、`sha256`、`update-interval-ms` 既可写为行内属性，也可写为单参子节点）：

### 1.1 三种来源类型（`type` 可省略自动推断）
1. **本地文件（`type="local"`）**：必填 `path="<路径>"` 与 `format="<格式>"`。
2. **远程 HTTPS（`type="remote"`）**：必填 `url="https://..."`（仅 HTTPS，`<= 2048` B）与 `format="<格式>"`；可选 `http-client="<名>"`（默认回退 `http-clients { default }`）、`sha256="<64位Hex>"`（同一归一化 URL 的重复引用必须一致）、`update-interval-ms=<1000..86400000>`（默认 `3600000` / 1h）。
3. **内联谓词（`type="inline"`）**：无外部属性，子节点直接书写谓词（多条子节点自动包裹为 `or` / `any`）。

```kdl
routing {
    rulesets {
        lan-inline type="inline" {
            domain-suffix "lan" "local"
            ip-cidr "10.0.0.0/8"
        }
        geoip-cn path="/etc/nexus/rules/geoip-cn.nxmm" format="nxmm"
        geosite-ads {
            url "https://example.com/geosite-ads.srs"
            format "srs"
            http-client "direct-h2"
            update-interval-ms 86400000
        }
    }
}
```

### 1.2 支持的 9 种外部格式（`format`）

| `format` 值 | 说明 |
| --- | --- |
| `"kdl"` | Nexus 原生 KDL 2.0 谓词规则集（`schema-version 2; kind "predicate"`）。 |
| `"beve"` | Nexus `NXRULES` BEVE 二进制逻辑规则集（支持与 KDL 语义无损互转）。 |
| `"nxmm"` | Nexus 只读 mmap 索引二进制（O(1) 域名后缀树 + IP 基数树，支持 `ip-cidr-match-source`）。 |
| `"srs"` | `sing-box` 二进制规则集（直接加载或离线导入转换，支持 `ip-cidr-match-source`）。 |
| `"json"` | `sing-box` headless JSON 规则集。 |
| `"domain-list"` | 纯文本域名列表（每行域名 / `+.suffix` / 注释）。 |
| `"ipcidr-list"` | 纯文本 IP/CIDR 列表。 |
| `"classical"` | Clash classical 规则列表（`DOMAIN`、`DOMAIN-SUFFIX`、`IP-CIDR` 等）。 |
| `"adguard"` | AdGuard / AdBlock 域名屏蔽规则列表。 |

### 1.3 防放大与解析安全边界（`src/net/rules/validate.cpp`）
- 每份外部规则集最多解析 `256 MiB`、`4,000,000` 个谓词节点，逻辑嵌套最多 `32` 层。DNS 加载时，按路径或 URL 去重后的外部文件总大小也不能超过 `256 MiB`。
- 路由和 DNS 规则不累计正则状态数。每条表达式独立编译，最多 `255` 字节、`16` 层分组、`192` 个 NFA 状态。重复量词会展开，例如 `[0-9]{10}` 会连续匹配十个数字。
- 同一代 DNS 配置中，对同一名称、同一 IP 匹配方向的多次引用共用一个只读匹配器。各条规则仍按声明顺序检查自己的查询类型和动作。热重载成功后才切换到新一代匹配器。

---

## 2. 独立 KDL 2.0 规则集格式（`schema-version 2`）

独立 `.kdl` 规则集文件必须以 `schema-version 2` 与 `kind "predicate"` 开头，支持**规范写法**（`rule type="..." value="..."`）与**简写写法**（直接以谓词名作节点，如 `domain-suffix "example.com"`），逻辑节点支持 `and`（别名 `all`）、`or`（别名 `any`）与 `not`（恰好 1 个子节点）：

```kdl
schema-version 2
kind "predicate"

or {
    domain-suffix "example.com"
    domain-wildcard "*.corp.internal"
    ip-cidr "203.0.113.0/24"
    and {
        network "tcp"
        port-range "8000-8999"
        not { ip-is-private #true }
    }
}
```

---

## 3. 全量谓词词汇表（40+ 谓词）

以下谓词统一用于 `routing.rules`、内联规则集、独立 KDL/BEVE 规则集（`dns.rules` 支持其子集，见 [dns-and-routing.md §1.4](dns-and-routing.md#14-dns--rules-------规则匹配与-6-种动作)）：

| 分类 | 谓词名 | 取值格式与约束 |
| --- | --- | --- |
| **逻辑组合** | `and`（别名 `all`）、`or`（别名 `any`）、`not` | `and`/`or` 含 `1+` 子节点；`not` 含恰好 `1` 个子节点。 |
| **域名匹配** | `domain`、`domain-suffix`、`domain-keyword`、`domain-wildcard`、`domain-regex` | 精确域名 / 后缀 / 子串 / `*.<domain>` 通配 / 有界 NFA 正则。 |
| **目的 IP** | `ip-cidr`、`ip-version`、`ip-is-private`、`ip-is-cgnat`、`ip-accept-any` | CIDR；`"4"`\|`"6"`；后三者为 `#true`（路由简写中可省略参数）。 |
| **源 IP** | `source-ip-cidr`、`source-ip-is-private`、`source-ip-is-cgnat`、`source-ip-accept-any` | CIDR；后三者为 `#true`（路由简写中可省略参数）。 |
| **端口与传输** | `port`、`port-range`、`source-port`、`source-port-range`、`network`、`protocol`、`tls-ech`、`dscp`、`query-type` | 端口 `1..65535`；区间 `"a-b"`；`network` 为 `"tcp"`\|`"udp"`\|`"icmp"`；`protocol` 为 13 种嗅探协议（`http`/`tls`/`tls-ech`/`dns`/`ssh`/`stun`/`quic`/`bittorrent`/`dtls`/`rdp`/`ntp`/`wireguard`/`tailscale-disco`）；`tls-ech` 为 `#bool`；`dscp` 为 `0..63`（支持多参或逗号列表）；`query-type` 为 `1..65535`。 |
| **身份与进程** | `inbound`、`auth-user`、`source-uid`、`source-gid`、`source-user`、`process-name`、`process-path`、`process-path-regex`、`package-name`、`package-name-regex`、`client`、`route-mode` | `source-uid`/`source-gid` 为 `0..4294967294`；`process-path` 为绝对路径；`client` 为 `1..64` 字节 `[A-Za-z0-9._-]`；`route-mode` 为 `"rule"`\|`"global"`\|`"direct"`。 |
| **链路与接口** | `source-interface`、`source-mac`、`gateway-mac`、`wifi-ssid`、`wifi-bssid`、`network-type`、`network-is-expensive`、`network-is-constrained`、`default-interface-address`、`network-interface-address` | `source-interface` `1..15` B；`wifi-bssid` 为 `XX:XX:XX:XX:XX:XX`；`network-type` 为 `"wifi"`\|`"cellular"`\|`"ethernet"`\|`"other"`；`default-interface-address` 为 CIDR；`network-interface-address` 为 `"<net-type>:<cidr>"`。 |
| **VPN / DNS 上下文** | `dns-server-address`、`dns-search-domain` | 支持 `[server="<dns-srv-tag>"] "<ip\|cidr\|domain>"` 或 `"<tag>=<value>"`。 |
| **规则集嵌套** | `rule-set` | 引用同作用域内已声明的其他规则集标签。 |

---

## 4. 离线校验与格式转换

`nexus rule convert` 依次接受输入格式、输出格式、输入路径和输出路径。输出路径使用 `-` 时写入标准输出。以下示例假定目标文件尚不存在，覆盖已有文件需显式传入 `--overwrite`。

```bash
# 规范化 KDL 时经由 BEVE 往返，输入和输出格式必须不同
nexus rule convert kdl beve rules.kdl - | nexus rule convert beve kdl - -

# 在 KDL 和 BEVE 之间往返转换
nexus rule convert kdl beve rules.kdl rules.beve
nexus rule convert beve kdl rules.beve rules-roundtrip.kdl

# 将 SRS 转换为只读 NXMM 索引，需要启用 srs 特性
nexus rule convert srs nxmm geosite.srs geosite.nxmm

# 将外部规则集转换为 KDL
nexus rule convert srs kdl geoip.srs geoip.kdl
nexus rule convert classical kdl classical.txt classical.kdl
nexus rule convert adguard kdl adguard.txt adguard.kdl
```
