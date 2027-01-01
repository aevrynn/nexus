# BoringSSL libcrypto 密码学底座

按[决策 0007](../decisions/0007-boringssl-libcrypto-and-ktls.md)，Nexus 统一静态链接固定版本的 BoringSSL `libcrypto` 作为密码学原语底座，并由 Nexus 自身实现 TLS 协议状态机、记录层、transcript、密钥调度与 uTLS 浏览器指纹，严格不构建、不链接 BoringSSL/OpenSSL `libssl` 或任何系统 OpenSSL。

## 职责边界

| 组件 | 归属 |
| --- | --- |
| 摘要、HMAC、HKDF、AEAD、密钥交换（X25519 / ECDHE / ML-KEM-768）、签名（RSA-PSS / ECDSA / Ed25519 / ML-DSA）、随机数、X.509 底层解析与 `scrypt` | 静态 BoringSSL `libcrypto`。宿主通过 `boringssl` 模块与 `crypto` 适配层封装 |
| `BLAKE3` 与 `argon2` 专项原语 | 独立锁定的轻量源码包（`3rdparty/mcpp-index`） |
| TLS wire 编码、握手/记录状态机、序号管理、transcript、告警、`KeyUpdate`、会话恢复与 kTLS 交接 | Nexus 自研（`src/net/tls/`） |
| ClientHello 扩展顺序、GREASE、padding、浏览器 profile 与能力匹配 | Nexus 自研（`src/net/tls/fingerprint/`、`src/base/utility/`） |
| 主机名/SAN 校验、信任根策略、证书热重载与错误呈现 | Nexus PKI 与平台边界（`src/net/tls/certificate/`、`src/app/runtime/services/`） |

## 依赖锁定与模块隔离

- **固定归档与精确补丁**：源码提交、SHA-256 校验和及跨平台汇编文件清单均由 `3rdparty/mcpp-index/pkgs/b/boringssl-crypto.lua` 与 `mcpp.lock` 统一固定，仅编译静态 `crypto` 目标。精确补丁 `3rdparty/patches/boringssl/mcpp-exact.patch` 确保 `x509_pubkey_changed` 在清理不支持算法错误时保留本地内存分配失败诊断。
- **升级维护策略**：BoringSSL 上游不承诺长期 ABI 稳定，项目通过定期显式更新锁定提交与校验和跟进安全修复，并复跑全量密码向量与 TLS 互通测试。
- **接口封装**：宿主用 `boringssl`（`3rdparty/modules/boringssl.cppm`）与 `crypto`（`src/base/crypto/`）封装 BoringSSL。插件可通过[公共密钥服务](../../include/nexus/protocol_keyed.h)调用宿主提供的原语。BoringSSL 对象留在创建它的模块内。对象以 RAII 管理，依据函数返回值即刻转换为 `std::expected` 错误码，敏感密钥材料（私钥、共享秘密、派生密钥、kTLS blob）均为不可复制对象，移动后使源失效并在析构时通过 `crypto::cleanse`（`utility::secure_zero`）擦除；单次 AEAD、摘要/HMAC 快照及 ML-KEM-768 公钥序列化热路径（`src/base/crypto/crypto.cpp`、`mlkem.cpp`）直接采用栈上初始化原语（`EVP_AEAD_CTX_init`、`EVP_MD_CTX_init`、`HMAC_CTX_init`、`CBB_init_fixed`）配合 RAII 清理守卫，消除按操作堆分配。
- **独立插件的链接边界**。[SSH 插件](../../plugins/proxy/ssh/)通过[宿主密钥表](../../include/nexus/protocol_keyed.h)完成密钥导入、签名与报文保护。宿主持有 BoringSSL 对象并负责释放，插件持有不透明句柄。宿主与插件均不依赖系统 OpenSSL。

## `crypto` 模块原语约定

- **支持原语**：SHA-256 / SHA-384、HMAC、HKDF-Extract / Expand、AES-128/256-GCM、ChaCha20-Poly1305、XChaCha20-Poly1305、X25519、ECDHE（P-256 / P-384 / P-521）、RSA-PSS / ECDSA / Ed25519、ML-KEM-768、ML-DSA-44/65/87、`EVP_PBE_scrypt` 与 CSPRNG（`RAND_bytes`）。
- **AEAD 安全约束**：严格校验密钥与 nonce 长度，认证失败绝不输出明文；调用方负责同一密钥下 nonce 唯一性与密钥使用限额。
- **X25519 与 ML-KEM-768**：X25519 拒绝无效长度与全零低阶共享秘密；ML-KEM-768 遵循 FIPS 203 隐式拒绝语义，调用方不得以解封返回成功推断密文真实性，须由上层协议认证（如 TLS `Finished`）验证。
- **已知答案验证**：覆盖 SHA-2、RFC 5869 HKDF、AES-GCM、RFC 8439 ChaCha20-Poly1305、XChaCha20-Poly1305、RFC 7748 X25519、NIST ML-KEM-768 / ML-DSA 向量以及篡改/截断/长度非法负例。
