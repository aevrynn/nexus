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

## 5. `v0.1.0` 发布就绪核查清单（Release Readiness Checklist）

> **发布策略**：GitHub 上的 `v0.1.0` Draft 发布草稿保持草稿态，仅在显式人工放行后正式发布。以下检查项作为最终出包前的硬门禁：

- [x] **跨平台构建门禁**：`Nexus Cross-Platform CI` 9/9 全绿（Repo Audits、Web Dashboard Lit+Vite 8、Android `arm64-v8a` APK 与单测、Windows x64 Clang-MSVC Core + Desktop Bridge、Apple Swift 6 `NexusCoreBridge` + macOS `arm64` Core、Linux `x86_64` 静态 `musl + mimalloc + io_uring/epoll` Core 含 `quic_active_migration.py`、Linux Desktop Slint GUI + 双 `.deb`/`.rpm`、Arch 拆分包 `nexus` + `nexus-desktop`、以及 `Linux Quality Gates` `nexus-tidy` 8/8 AST 门禁 + 全工作区 `libFuzzer` ASan/UBSan/LSan）。
- [x] **架构与代码洁净度门禁**：`./scripts/check-source-lines.sh` 全部手写源码 `<= 500` 行；`src/` 与 `desktop/src/` 零 OS `#if`、零 `Impl` Pimpl、零虚继承；`tests/mcpp_sidecar_isolation.py` 验证 Layer 2 `net-core` / `dns` / `rules` 100% 无代理依赖解耦。
- [x] **现代抗封锁与后量子协议闭环**：REALITY `ML-DSA-65`、`VLESS Encryption`（`mlkem768x25519plus`）、`FinalMask`（VLESS / Trojan / AnyTLS / TUIC QUIC）与 Provider URI/Clash/sing-box/Workspace v2 全部通过双进程 E2E、对抗性 Fuzz 回归以及真实 `sing-box` 与 `Xray-core 26.11` 双向互通验证（`tests/vless_pq_finalmask_e2e.py`、`tests/provider_pq_vless_unit.cpp`、`tests/protocol/{reality_mldsa65,vless_encryption,finalmask,pq_finalmask_fuzz}.cpp`、`tests/interop_singbox_xray.py`、`tests/interop_xray.py`）。
- [x] **上游对照与弱网边界清零**：Rounds 1–6 及 Wave 8–9（`sing-box` / `sing-tun` / `Xray-core` / `mihomo` / `Tailscale` / `Hysteria 2`）全部高信号缺陷与候选项已落地（Tailscale 多 Home DERP 抖动抑制、ACME P-384 轮换、Apple NE & Android Doze 唤醒恢复、FakeIP WAL 故障回滚、可配置上限 SBO 嗅探（默认对齐 `sing-box`））。
- [x] **不可信输入面语料与变异 Fuzz 门禁**：`tests/parser_corpus_fuzz_unit.cpp`（KDL 2.0、Provider 订阅转换、SPKI DER、HTTP/1.1 走私与首行上限、DNS 指针环路、SBO TLS 嗅探）、`tests/protocol/utls_h3_corpus_fuzz.cpp`（11 组 uTLS 指纹与 RFC 9297/9298 HTTP/3 Datagram）、`tests/protocol/pq_finalmask_fuzz.cpp` 及接入 CI 的 `tests/corpus_cli_replay.py` 全部毫秒级通过。
- [x] **独立内核性能与双后端 Soak 零泄漏基线归档**：在 `docs/operations/benchmarks.md` 完成 2026-12-15 基线快照（`mcpp 2026.12.13.2`、`llvm@23.1.6`、`capy 0.2.24`、`corosio 0.3.25`、`BoringSSL 0.1.11`）下 15 组全协议实机吞吐/CPS/延迟/RSS 基线刷新（Direct 单流 `129.53 Gbps`、VLESS+TLS 1.3 `42.12 Gbps`、REALITY `ML-DSA-65` `43.19 Gbps`、XHTTP `stream-one` `15.79 Gbps` / `packet-up` `9.29 Gbps`、WireGuard 空载 `5.0 wakes/s · 0.0 ms CPU`），以及 `io_uring` 与 `epoll` 双后端 15s 热重载 Soak（各 32 次在线热重载、`fd_delta = 0`）核验。
- [ ] **人工最终签核（发版前执行）**：实机核对 Linux / macOS / Windows 桌面安装包与 Android / iOS 签名包，确认 `CHANGELOG` 与 Release Notes 后将 Draft 转为正式 Release。
