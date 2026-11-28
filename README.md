# pollux-go

> Go 语言国密（GM）算法与协议集成工具包。所有核心算法由
> [`github.com/emmansun/gmsm`](https://github.com/emmansun/gmsm) 提供，pollux-go
> 在其之上补充协议集成、SM2 感知的 X.509 处理、以及符合 Go 习惯的封装 API。

pollux-go 是**集成工具包，不是密码学实现**。它把 gmsm 的原语封装成协议层能力，
并对外暴露一致、Go 风格的 API。

## 能力矩阵

| 能力 | 包 | 状态 | 说明 |
|------|----|------|------|
| SM2 签名 / 加密 / 密钥交换 | `sm2` | ✅ | 封装 gmsm/sm2 |
| SM3 哈希 / HMAC / KDF / HKDF | `sm3` | ✅ | 封装 gmsm/sm3 |
| SM4 分组密码（GCM/CBC/CTR/CMAC） | `sm4` | ✅ | 封装 gmsm/sm4 |
| SM9 基于身份加密 | `sm9` | ✅ | 封装 gmsm/sm9 |
| ZUC 序列密码 | `zuc` | ✅ | 封装 gmsm/zuc |
| AES（国际档对照） | `aes` | ✅ | 与 `sm4` 对称的 API：AES-256-GCM 与 SM4-GCM 可互换 |
| 跨算法 KDF | `kdf` | ✅ | HKDF / HMAC / PBKDF2，按 `hash.Hash` 工厂参数化（SM3 与 SHA-256 共用一条代码路径） |
| 口令哈希（PHC 串） | `pwHash` | ✅ | argon2id / PBKDF2-SM3，统一 `PasswordHasher` 接口 |
| JWT 签发与校验 | `jwt` | ✅ | SM2-SM3、ES256、HMAC-SHA-256/512；封装 golang-jwt |
| JWK / JWKS | `jwks` | ✅ | RFC 7517；P-256 与 SM2 公钥 |
| SM2 感知 X.509 | `smx509`、`cert` | ✅ | 证书创建 / 解析 / 验证 / OCSP（含 nonce 回显） |
| CRL 生成与管理 | `crl` | ✅ | 接口注入式 Generator / 多 CA fanout / 解析族 |
| 私钥加密落盘与生成 | `keycrypt` | ✅ | PKCS#8 PBES2（AES-256-GCM，仅 gmsm 系工具可读；口令至少 12 字节）+ RSA/ECDSA/Ed25519/SM2 生成器 |
| SSH CA | `sshca` | ✅ | 用户/主机证书签发 / 校验 / KRL 生成 |
| KMC（双证密钥托管） | `kmc` | ✅ | Manager 抽象；自带的 `LocalKMC` 只是开发占位（GM/T 0018 SDF 设备需自行实现） |
| **路线 A** — 标准 TLS 1.3 | `tls13`、`https` | ✅ 生产 | 基于 `crypto/tls` |
| **路线 A** — 标准 QUIC | `quic` | ✅ 生产 | 基于 `quic-go` |
| **路线 C** — RFC 8998 TLS 1.3 GM | `tls13gm` | ✅ 互通已验证¹ | 完整握手引擎，与 Tongsuo/BabaSSL 互通（见 [互通矩阵](docs/security/interop-matrix.md)） |
| **路线 C** — RFC 9001 QUIC GM | `quicgm` | ⚠️ 仅源码形态可用 | 端到端 + 0-RTT 自测；"独立 fork + 下游 replace" 模型已实测可行（编译 + QUIC GM 回环）；fork 尚未发布，见[安全状态](#安全状态) |
| TLCP 1.1（GB/T 38636-2020） | `tlcp`、`cert/tlcp` | ⚠️ 实验 | 与 Tongsuo/BabaSSL 的 NTLS **互通已验证**（握手 + 应用数据回显，双向 × 4 国密套件，见[互通矩阵](docs/security/interop-matrix.md)）；待第三方安全审计；`cert/tlcp.BuildConfig` 由双证书构建 `tlcp.Config` |
| 国密套件注册 | `tls` | ✅ | 仅套件 ID/名称注册，非完整 TLS |

> ¹ 首轮互通验证在 2026-06；`0.1.2-5` 的握手改动（票据格式、SNI、链签名算法
> 限定、恢复 PSK label 等，见 [CHANGELOG](CHANGELOG.md)）之后已于 2026-11-25 用
> Tongsuo 8.5.0 重跑全部互通：1-RTT 握手、双向应用数据、PSK 恢复、0-RTT
> （early_data + EndOfEarlyData）全部通过，见[互通矩阵](docs/security/interop-matrix.md)。

## 包结构

```text
sm2 sm3 sm4 sm9 zuc           # 国密算法封装；aes 为其国际档对照
smx509 cert                   # SM2 感知 X.509（cert/tlcp：由双证书构建 TLCP 配置）
crl                           # CRL 生成 / 缓存 / fanout / 解析
keycrypt                      # 私钥加密落盘（PKCS#8 PBES2）+ 密钥生成器
sshca                         # SSH 证书 CA（签发 / 校验 / KRL 生成）
kmc                           # 国密双证 KMC 抽象（密钥托管）
kdf pwHash jwt jwks           # 跨算法 KDF、口令哈希、JWT、JWK/JWKS
gmstd                         # GM/T 标准辅助函数
tlcp                          # TLCP 1.1（GB/T 38636-2020）
tls13gm quicgm                # RFC 8998 / RFC 9001 GM 栈（Route C）
tls tls13 quic                # 标准 TLS/QUIC（Route A）
https                         # TLS / TLCP / TLS1.3 HTTP 辅助
quic-go/                      # vendored quic-go fork（独立模块，Route C 的基础；见 quic-go/PATCHES.md）
internal/memsecure            # 密钥材料安全清零
internal/panicsafe            # panic 安全辅助
internal/curveid              # 按曲线参数判别 SM2 / P-256
```

## 快速上手

```bash
go get github.com/iuboy/pollux-go@v0.1.2-3   # 换成最新版本，见下
```

**版本必须显式写。** 版本号恒为 `v0.1.<patch>-<rev>`，按 SemVer 它们都是预发布
版本，而且排在已停用的旧世系（v0.1.0–v0.5.2）之下——那些 tag 虽已从仓库删除，
模块代理仍然缓存着它们。结果是用 `@latest` 会装到旧的 v0.5.2，`go get -u`
会把新世系换回旧世系。下游请固定版本号，升级时改这一个数字；最新版本见
[CHANGELOG](CHANGELOG.md) 顶部。

SM4-GCM 加解密（高级便捷封装，含一次性随机 nonce 与密钥清零）：

```go
import "github.com/iuboy/pollux-go/sm4"

key, _ := sm4.GenerateKey()
defer sm4.ZeroKey(key)
// SealRandomNonce 自动生成随机 nonce 并随密文返回
sealed, _ := sm4.SealRandomNonce(key, plaintext, additionalData)
pt, _ := sm4.OpenWithNonce(key, sealed, additionalData)
```

标准 TLS 1.3 HTTP 服务（路线 A）：

```go
import "github.com/iuboy/pollux-go/https"

srv, err := https.NewTLS13Server(opts)  // MinVersion 强制 TLS 1.3
```

各包的完整 API 见 godoc，设计背景见 [文档](#文档)。

## 构建与测试

```bash
make test         # go test -race -tags=integration ./...（不含 quic-go/，它是独立模块）
make test-unit    # 只跑单元测试
make vet          # go vet
make gosec        # 安全扫描（排除 vendored 的 quic-go/）
make fmt-check    # gofmt 漂移检查
make cover-html   # 生成覆盖率报告
(cd quic-go && go test -race ./...)   # quic-go fork 自身的测试
```

提交前的完整预检清单见[贡献指南](CONTRIBUTING.md)。


## 安全状态

- **算法原语**（sm2/sm3/sm4/sm9/zuc）委托 gmsm，继承其审计状态。
- **TLCP**（`tlcp`）尚未通过独立第三方安全审计，标记 EXPERIMENTAL，不建议未经评估用于生产。
- **RFC 8998 栈**（`tls13gm`/`quicgm`，Route C）已实现完整握手引擎与 QUIC packet
  protection，TLS 握手层已与 Tongsuo/BabaSSL 互通验证（见
  [互通矩阵](docs/security/interop-matrix.md)）。Go / quic-go 上游尚不原生支持
  RFC 8998，QUIC 层为 pollux-go 自有实现。
- **密钥更新职责**：pollux 仅提供 key update 原语（`tls13gm.QUICKeyUpdate`），
  **不强制**更新阈值——由传输层（quic-go）或直接集成方负责在阈值临近时发起更新，
  避免长连接 SM4-GCM nonce 复用风险。
- **Route C 发布形态**：`quicgm` 依赖仓库内 vendored 的 quic-go fork（根
  `go.mod` 的 `replace` 指向 `./quic-go`）。Go 的 `replace` 指令**只在主模块
  内生效**——以依赖形式引入 pollux-go 时会解析到上游无 GM 补丁的 quic-go 并
  编译失败（fail-closed，不会静默降级）。因此 Route C 当前**仅源码形态可用**
  （vendor/replace 本仓库使用）；fork 以独立模块路径发布前，下游无法通过
  `go get` 使用 QUIC GM 能力（见 `quic-go/PATCHES.md`）。
- **私钥文件权限**：`cert`、`https`、`tlcp` 的文件加载器拒绝组或其他用户有权限位的私钥文件
  （规则同 OpenSSH，`chmod 600`），以别的方式管理权限的部署（如 Kubernetes secret 卷）改用
  PEM 版加载器。`https.NewClient` 返回的客户端不跟随离开 `https` 的重定向。
- **证书验证是 fail-closed 的**：
  - 受信链（根或中间 CA）上出现本库无法强制执行的名称约束（例如带主机位的
    CIDR 约束）时，`smx509.Verify`、`cert.VerifyCertificate` 与 Route C 的握手
    直接返回 `smx509.ErrUnsupportedNameConstraint`，而不是放行。
  - Route C（`tls13gm`）要求对端证书链上的每一张证书都以 SM2-with-SM3 签名，
    其余算法一律拒绝；证书固定（pinning）按 `crypto/tls` 的写法表达：
    `InsecureSkipVerify` 加一个 fail-closed 的 `VerifyPeerCertificate`，
    `VerifyPeerCertificate` 本身只在 PKI 验证之上追加检查。

## 文档

- [贡献指南](CONTRIBUTING.md) — 分支模型、提交流程、代码门禁、本地开发
- [安全策略](SECURITY.md) — 漏洞上报渠道与修复时限
- [架构与设计](docs/design/architecture.md) — 项目定位、概念边界、包职责、标准依据
- [内存与密钥管理](docs/security/memory-management.md)
- [RFC 8998 互通矩阵](docs/security/interop-matrix.md) — pollux-go × Tongsuo/BabaSSL 合规验证
- [gosec 配置](docs/security/gosec-configuration.md)
- [quic-go fork 补丁集](quic-go/PATCHES.md) — 相对上游的改动与升级流程
- [全面分析与整改方案](docs/review/)（2026-11）— 架构 / 设计 / 代码 / 安全评审与任务状态

## License

MIT — 详情见 [LICENSE](LICENSE)。
