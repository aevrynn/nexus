# Linux 服务部署与运维指南

Nexus 提供完整的独立 Linux 二进制、CLI 服务管理命令（`nexus service`）、官方 `systemd` 单元模板（单实例与多实例）、OpenWrt `procd` 脚本、`.deb` / `.rpm` / Arch `PKGBUILD` 发行包及 Shell 自动补全。CLI 参数见[CLI 参考](../reference/cli.md)，发行打包脚本见[发行打包说明](../../packaging/README.md)，工程设计原则见[多平台集成与运维原则](../design-principles/platform-and-operations.md)。

## 1. 标准目录布局与多实例隔离

| 类别 | 默认系统服务路径 | 用途与清理边界 |
| --- | --- | --- |
| 主配置与配置目录 | `/etc/nexus/config.kdl`（多实例 `/etc/nexus/%i.kdl`）或 `/etc/nexus/conf.d/` | 声明式 KDL 2.0 配置，支持 `-C <dir>` 按字典序合并 |
| 持久状态 | `/var/lib/nexus/`（多实例平级目录 `/var/lib/nexus-%i/`，`StateDirectory=nexus-%i`） | 策略组手动选择（`selectors.state`）、FakeIP WAL/检查点等影响正确性的持久状态 |
| 可丢弃缓存 | `/var/cache/nexus/`（多实例平级目录 `/var/cache/nexus-%i/`，`CacheDirectory=nexus-%i`） | DNS 磁盘快照（`NXDN04`）与远程规则集内容寻址缓存，可独立清理而不破坏持久状态 |
| 运行时目录 | `/run/nexus/`（多实例平级目录 `/run/nexus-%i/`，`RuntimeDirectory=nexus-%i`） | 本地 IPC 控制套接字（`control.sock`）、实例独占锁与运行期状态 |
| 凭据文件 | `/etc/nexus/secrets/`（`0600`） | 密钥、UUID、密码与控制面 Bearer Token，严禁组/其他用户可读 |
| 日志输出 | 默认继承 `stderr`（由 `journald` 收集） | 也可在 `log { ... }` 中显式配置轮转文件 sink 或原生 `journald` sink（`log-journald` 特性） |

仓库在 `packaging/systemd/` 提供标准单实例单元 [nexus.service](../../packaging/systemd/nexus.service) 与模板单元 [nexus@.service](../../packaging/systemd/nexus@.service)，以及 OpenWrt 的 [nexus.init](../../packaging/openwrt/nexus.init)。多实例部署时除隔离状态与运行目录外，还须确保监听端口、TUN 设备名、nftables 表名与 `fwmark` 不发生冲突（见[Linux 网络集成](../platform/linux/networking.md)）。

## 2. `systemd` 运行与重载模型

- **前台单进程运行**：`nexus run` 以前台单进程模式运行，不自行 daemonize；默认随附单元直接执行 `/usr/bin/nexus run --config /etc/nexus/config.kdl`（或 `%i.kdl`，自定义相对路径部署时亦可按需追加 `-D <dir>`），确保信号、退出码与资源回收可由 `systemd` 直接追踪。
- **启动前静态校验**：通过 `nexus check --config <file>`（或 `--config-dir <dir>`）在启动或重载前验证 KDL 2.0 语法、组件引用、DAG 环、凭据权限与编译特性，防止将坏配置带入运行态。
- **优雅热重载（`SIGHUP` 与控制面）**：官方单元使用两条原生 `ExecReload=`（先执行 `/usr/bin/nexus check ...` 预检，通过后再执行 `/bin/kill -HUP $MAINPID`，零 `/bin/sh -c` Shell 包装），亦支持调用 `nexus control reload` / `POST /v1/reload` 触发热重载。新配置须完整校验与编译成功后才原子切换路由、策略组与可热更组件；涉及不可热重载边界的变更保留当前运行实例并返回明确诊断（HTTP `202 Accepted` 附带 `restart_required: true` 与 `restart_reasons[]`，`/v1/health` 与 `/v1/status` 同步可见）。详见[主配置规范 §5](../configuration/spec.md#5-热重载与重启边界矩阵)。
- **流量与运行诊断**：通过 `nexus control status` / `connections` / `diagnostics`、HTTP 控制面 `/v1/*` 与 OpenMetrics `/metrics` 观测运行健康状态；启用 `--traffic-stats` 时向进程发送 `SIGUSR1` 可直接向 `stderr` 输出即时流量快照。
- **最小权限与默认单元能力**：随附的 `nexus.service` / `nexus@.service` 通过 `/usr/lib/sysusers.d/nexus.conf` 使用静态低权系统用户 `User=nexus` / `Group=nexus`（确保 `/etc/nexus/secrets/` 下 `0600` 凭据文件与运行期 `euid` 属主一致）、`ProtectSystem=strict`、`ProtectKernelTunables=no`（允许按需调整 `rp_filter`）并默认授予 `AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN`（及 `CapabilityBoundingSet` 同步收紧）以同时覆盖低端口监听、TUN、策略路由与 nftables `auto-redirect`，配套安装 polkit 规则 `50-nexus.rules` 以支持非 root 控制 `systemd-resolved`，且不启用会隔离宿主网络命名空间的 `PrivateNetwork`；仅运行普通高端口代理时可在 drop-in 中进一步清空上述 capabilities。

## 3. CLI 服务管理与 Shell 补全

- `nexus service install / uninstall / start / stop / restart / status`：统一管理本机服务单元安装与启停（详见[CLI 参考](../reference/cli.md)）。
- Shell 补全脚本位于 `packaging/completions/`（覆盖 `bash`、`zsh` 与 `fish`），发行包安装时自动部署。

## 4. 运维验收要点

在隔离测试环境或网络命名空间中通过 `systemd-analyze verify` 核验单元文件，并结合[验证体系与实机基线](../planning/validation.md#3-linux-系统集成验证)验证无特权启动、坏配置退出码、`SIGHUP` 多代次热重载排空、`auto-redirect` 与 `systemd-resolved` 退出清理，以及强制 `SIGKILL` 后的残留识别与恢复。
