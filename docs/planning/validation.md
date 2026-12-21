# 验证体系与验收准则

本文汇总 Nexus 在网络协议栈、DNS 与持久状态、Linux 系统集成与性能验证四个维度的验收准则与回归方法。当前生产支持范围见 [支持矩阵](proxy-kernel-support-matrix.md)。

---

## 1. 网络协议栈、TLS 与 HTTP 验证

- **自研 TUN 栈**：从内存包设备（单/多流 IPv4/IPv6 TCP 与 UDP、乱序、重传、MTU 分片、RST/半关闭、背压与流表淘汰）起步，再到隔离 Linux netns 的真实 TUN 设备与撤回验证。
- **自研 TLS 与 uTLS**：覆盖 BoringSSL `libcrypto` 密钥交换（X25519 / NIST / `X25519MLKEM768`）、浏览器指纹默认后量子 `X25519MLKEM768`（`tests/config_tunnels.cpp`）、TLS 1.3/1.2 认证握手、带有效期校验的 pin-only 叶证书 / SPKI SHA-256 验证及过期/错钉/中间证书负例（`tests/tls_certificate_trust.cpp`）、证书压缩（zlib/Brotli/Zstandard）、ALPS、ECH、1-RTT PSK 恢复与负例（错名、错 CA、非法记录、OOM 恢复）。浏览器指纹基线通过 `utls-dump` + [audit-utls.py](../../scripts/audit-utls.py) 离线对照上游 `refraction-networking/utls` 或真实浏览器抓包，严格区分数据漂移与能力缺口。
- **HTTP 与代理互通**：覆盖恶意 framing、请求走私边界、431 头超限、CONNECT 半关闭、HTTP/2 流控与 HTTP/3/QUIC 恢复；所有协议均需与独立第三方实现（OpenSSL、主流开源代理对端、OpenVPN/OpenConnect 对端等）实网互通验证，不以自连自测代替互操作。

---

## 2. DNS 与持久状态验证

- **可控测试优先**：使用可编程假上游、虚拟时钟与可注入故障的存储适配器验证 TTL、负缓存、并发请求合并（singleflight）与双栈并发 `A`/`AAAA`、RFC 6891 EDNS0 响应兼容、FakeIP 无 IPv6 池时的合成 `AAAA` `NOERROR/NODATA`、带作用域链路本地 IPv6 hosts 跳过、乐观刷新、视图隔离与清空屏障；再在隔离 netns / 临时目录验证真实 `local` / DoT / DoH / DoQ / DoH3 / `resolved` / `dhcp` / `mdns`。
- **原子落盘与崩溃恢复**：FakeIP WAL、DNS 缓存快照、规则集缓存与策略组状态均验证断电/写失败回滚、旧版兼容迁移与损坏文件降级恢复，确保故障时不破坏上次已提交状态。

---

## 3. Linux 系统集成验证

- **隔离环境要求**：在独立网络命名空间或专用测试机验证，保留操作前后属于本实例的 nftables 表、策略路由、DNS 与服务状态，绝不清空宿主规则。
- **核心场景**：
  - 无特权普通代理模式（不请求 TUN/nft 权限）；
  - `systemd` 启停、配置错误退出码、优雅停止与 `SIGHUP` 热重载多代次并存；
  - `auto-redirect`（TCP `redirect` / UDP `tproxy`、FakeIP 与 DNS 53 优先劫持、本地/绕行保护与防环回）；
  - `systemd-resolved` TUN 链路配置（含 `SetLinkDNSOverTLS("no")` 及退出恢复）与异常崩溃后清理；
  - 物理 socket 绑定（接口、双栈源地址、`routing-mark`、`netns`、`protect-path`、MPTCP、TFO 与候选回退）。

---

## 4. 性能验证准则与压测方法

> **文档纪律**：架构规范文档不固化随硬件漂移的绝对数值；历次实机性能与资源基线统一归档于[Nexus 内核性能基准记录](../operations/benchmarks.md)，且**仅记录 Nexus 自身各版本指标**，不做第三方横向对比。

- **基准纪律**：正确性未通过的样本不进入性能对比；固定提交、编译器（Clang `llvm@23.1.6` + 静态 `libc++`）、CPU 亲和性、MTU 与交错重复顺序，在双后端（`epoll` / `io_uring`）及加速路径（如 Linux `splice` 与 per-worker 管道池）下统一采集吞吐、TCP/UDP 尾延迟、长流每 GiB CPU 开销、峰值 FD 与常驻内存（RSS）指标。
- **容量与稳定性验收项**：
  - **高并发与排空归零**：高并发活跃流稳定转发，流量排空后文件描述符与会话表自动归零、无句柄泄漏；
  - **受限资源护栏**：在低文件描述符上限（触发 `EMFILE` 退避）与紧缩地址空间/内存配额条件下，不中断既有活跃流、超限新连接按配额优雅拒绝并在压力释放后自动恢复接入；
  - **多代热重载并存**：连续多代热重载期间同时承载存量活跃连接与新代次流量，并平滑排空回收旧代资源；
  - **长时混合压测**：覆盖短流、长流与高并发 DNS 查询混合负载，同时校验双后端功能一致性与资源平稳性。

---

## 5. 发布前检查

为候选提交记录实际检查结果。旧版本的通过记录仅作为历史基线。发布草稿由维护者确认后再公开。

- 核对候选提交的[跨平台 CI](https://github.com/aevrynn/nexus/actions/workflows/ci-cross-platform.yml)。推送可能只检查部分平台，完整验证使用手动运行或同一提交的每周计划。各档位见[构建说明](../build/mcpp-workspace.md#日常-ci-与完整验证)。
- 确认源码行数、依赖锁、架构检查、核心测试及安装包验证结果。核对连接重建、网络变化、测速超时和批量断开，参考[运行时与客户端记录](runtime-client-batches.md)。
- 结合本次变更复核[上游差异](upstream-parity-watch.md)，对照[性能基线](../operations/benchmarks.md)注明平台、后端、工具链和负载。
- 在目标设备验证安装、升级、连接授权、系统休眠和唤醒。Android 覆盖重启后首次解锁与磁贴，Apple 覆盖隧道扩展，桌面覆盖托盘与多显示器切换。
- 核对签名、校验和、变更记录和发布说明，记录未覆盖的平台或场景。
