# Git 提交信息规范

Nexus 仓库采用统一、克制、机器易检索的子系统前缀提交规范，确保 `git log --oneline` 与变更审计一眼可读。

## 1. 提交标题格式

```text
<scope>: <concise imperative summary>
```

### 规则约束

1. **`<scope>` 必填，全小写**：使用下方标准子系统前缀表中的单个精确子系统名，**不加括号**，**明确禁止**使用 `feat:` / `fix:` / `chore:` / `refactor:` / `perf:` / `test:` 等泛化类型标签或 `type(scope):` Conventional Commits 括号风格。
2. **冒号后留一个空格**，紧接简洁的祈使句摘要（英文小写动词开头，或简洁技术短语；末尾**不加句号**）。
3. **标题总长度建议 ≤ 72 字符**（硬上限 80 字符），直述“改动了什么与为什么”，避免 `update files` / `fix bug` / `misc changes` 等空泛描述。
4. **跨模块提交**：当一次原子变更确需跨越相邻子系统时，优先以**主变更所属子系统**作为前缀；仅在两个对等子系统同步变更时使用逗号分隔（如 `config,control: expose display-name on outbound groups`），禁止超过两个前缀或堆叠文件路径。

---

## 2. 标准子系统前缀表

| 前缀 | 负责范围与典型目录 |
| --- | --- |
| `tls` | 自研 TLS 1.3、uTLS 指纹、REALITY、ECH、kTLS、证书信任缓存与热重载（`src/net/tls/`、`src/base/crypto/`） |
| `quic` | 自研 QUIC 传输、连接迁移、Hysteria 2 / TUIC / HTTP/3 / MASQUE 底层承载（`src/net/quic/`、`plugins/vpn/masque/`） |
| `net-core` | 通用异步网络框架、嗅探、传输层与正交 TCP/UDP FinalMask 遮罩（`src/net/core/`、`src/net/transport/`、`src/net/sniff/`） |
| `protocols` | 代理、VPN 与服务插件的状态机和编解码，以及宿主的协议加载与注册（`plugins/`、`src/protocols/`） |
| `relay` | 代理转发运行时、入出站装配、路由执行引擎、策略组探活与连接复用（`src/relay/`、`src/net/rules/`、`src/net/udp-runtime/`） |
| `dns` | DNS 协议编解码、DoT/DoH/DoQ/DoH3、FakeIP、视图分流、乐观缓存与反向域名映射（`src/net/dns/`、`src/net/dns-shared/`） |
| `tun` | 用户态网络栈、Linux/Darwin/Windows TUN 适配、策略路由、`auto-redirect` 与 `systemd-resolved`（`src/net/tun/`） |
| `platform` | 跨平台 OS 适配、网络事件监听、路由/邻居表与基础支撑（`src/base/platform/`、`src/base/logging/`、`src/base/state/`） |
| `config` | KDL 2.0 解析器、语法糖脱糖、多文件合并、热重载边界校验与 Schema（`src/app/config/`） |
| `provider` | 本地/远程节点提供源同步、外部订阅导入转换（`convert-config`）与 Workspace v2 同步（`src/app/provider/`、`src/app/tools/provider_*`、`src/app/tools/workspace_*`） |
| `control` | HTTP 控制面（`/v1/*`、`/v1/ws`、`/metrics`、插件 HTTP 挂载）、本地 `NEXUS/1` IPC 与静态控制台服务（`src/app/control_api/`、`src/app/runtime/control/`） |
| `tools` | 独立内核 CLI 入口、规则工具、系统服务/系统代理管理与网络诊断子命令（`src/app/cli/`、`src/app/tools/`） |
| `desktop` | Linux / Windows 原生桌面客户端（Slint + C++26，`desktop/`） |
| `android` | Android 客户端与 VPN Bridge（Kotlin + Compose，`android/`） |
| `apple` | macOS / iOS 客户端与 Network Extension Bridge（Swift 6 + SwiftUI，`apple/`） |
| `web` | 通用 Web Dashboard 前端（Lit + Vite，`web/`） |
| `gui` | 跨四端客户端同步的共享 UI / Workspace / 控制面模型变更（`desktop/`、`android/`、`apple/`、`web/`） |
| `packaging` | 多平台发行包脚本、Systemd 单元模板、安装器清单与发布产物构建（`packaging/`、`scripts/`） |
| `ci` | CI 流水线、mcpp 构建配置、依赖锁定与自动化检查（`.github/`、`mcpp.toml`、`3rdparty/`） |
| `docs` | 架构文档、独立内核参考文档、配置示例、设计规范、CHANGELOG 与 README（`README.md`、`CHANGELOG.md`、`docs/`） |
| `tests` | 单元测试、集成测试、模糊测试、跨实现互通与回归套件（`tests/`） |

---

## 3. 正文（Body）规范

简单直观的单点变更可以只有标题；涉及行为变更、架构取舍、安全边界或故障根因修复时，空一行后撰写正文：

- 每行建议换行在 72–80 列内；
- 说明 **动机 / 根因（Why）**、**关键设计或边界变化（What）** 以及 **验证方式（Tests）**；
- 避免粘贴大段无裁剪终端日志或复述代码 diff 本身；
- 若存在配置或 API 破坏性变更，在正文以 `BREAKING:` 段落明确标出迁移路径。

---

## 4. 推荐示例

```text
config: add display-name property and child node to outbounds
```

```text
control: return 409 restart_required payload on non-reloadable diff

Surface structured restart_reasons from POST /v1/reload and expose
component-level health on GET /v1/health so GUI and CLI clients can
distinguish live swaps from restart-only mutations.
```

```text
relay: probe io_uring availability at startup with epoll fallback

When NEXUS_IO_BACKEND is unset or set to auto on Linux builds with
io-uring enabled, probe io_uring_setup once and fall back to epoll on
ENOSYS/EPERM/EACCES/EINVAL (such as default Docker seccomp profiles).
```

```text
provider,gui: align REALITY transports, SSH keys, and split UDP exit
```

```text
tests: add bidirectional Xray 26.11 live interop suite
```

---

## 5. 反面示例（避免）

| 不推荐 | 问题 | 建议改写 |
| --- | --- | --- |
| `fix bug` | 无子系统前缀，无有效信息 | `dns: prevent stale FakeIP reuse after flush` |
| `feat(control): add metrics.` | 禁止 Conventional Commits `type(scope)` 括号风格与末尾句号 | `control: expose OpenMetrics gauges on /metrics` |
| `fix(relay): support zero-TLS HTTPUpgrade...` | 禁止 `type(scope)` 前缀，且标题过长 | `relay: support zero-TLS HTTPUpgrade on VLESS decryption inbound` |
| `Update README.md and spec.md` | 仅列文件名，未说明内容与模块 | `docs: reorganize root README and KDL configuration spec` |
| `wip / temp / fix typo again` | 中间草稿未整理 | 提交或合入前整理为语义完整的原子提交 |
| `tls,quic,relay,dns,config: big refactor` | 单次提交横跨过多无关模块 | 按子系统边界拆分为多个可独立编译测试的原子提交 |

---

## 6. 自动化校验

仓库提供 [scripts/check-commit-msg.sh](../../scripts/check-commit-msg.sh) 脚本，CI 的 `Repo Audits` 任务会自动拦截不符合规范的提交标题（拒绝 `type(scope):`、泛化前缀、未知子系统、末尾句号及超过 80 字符的标题）。本地可按需启用为 `commit-msg` hook：

```bash
ln -sf ../../scripts/check-commit-msg.sh .git/hooks/commit-msg
```
