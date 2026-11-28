# pollux-go 全面分析报告

- **日期**：2026-11-23
- **基线**：`dev` 分支 `9e8bf2b3`，加工作区未提交改动（ES256 签发器、`jwks` 包、`pwHash` 默认迭代次数、依赖升级）。文中行号均对应此基线。
- **配套文档**：[整改实施方案](./2026-11-23-remediation-plan.md) 把本报告的建议拆成了可执行任务。

## 0. 摘要

**整体判断：工程底子很好，未发现可直接利用的远程漏洞；存在 1 个可复现的 PKI 约束绕过、3 处会让在途改动卡住 CI 的问题，以及 1 个已经空转的安全扫描门禁。**

| # | 事项 | 性质 | 证据 |
|---|---|---|---|
| 1 | GM 验证路径上「排除型 IP 名称约束」被静默跳过（S1） | 安全 | 沙箱复现 |
| 2 | 在途改动有 3 处会卡 CI：`go.sum` 缺行、fork `go.mod` 未同步、4 处 SA1019 | 合入阻塞 | 实测 |
| 3 | `go 1.26.10` 已受 GO-2026-6859 影响，CI 的 govulncheck 步骤会红 | 合入阻塞 | 实测 |
| 4 | CI 的 gosec 步骤实际扫描 0 个文件 | 门禁失效 | 实测 |
| 5 | 隐式 pinning 模式、链签名算法不受限、防重放缓存 O(n)（S2–S4） | 安全 / 设计 | 读码确认 |

## 勘误（2026-11-25，执行整改时确认）

正文保持原样；以下是执行[整改方案](./2026-11-23-remediation-plan.md)时确认的修正。

1. **S1 的影响范围比正文写的大。** 正文只确认了 gmsm 路径。执行 T10 时实测 Go 1.26.11 的标准库
   `crypto/x509` 同样接受带 host bits 的排除约束（1.27.4 才拒绝），所以**标准路径也受影响**。护栏因此覆盖
   两条路径（`smx509.CheckNameConstraintSupport` 在选择后端之前执行）。
2. **「已验证正确的部分」里 TLCP 握手消息的上限写错了。** 实际是 16 KiB（`maxHandshake`）/ 128 KiB
   （`maxHandshakeCertificateMsg`，`tlcp/engine_conn.go:131`），不是 64 KiB / 256 KiB。
3. **S4 补充实测数字。** 一次 `Check`，缓存里存活 4 千 / 6.5 万 / 26 万条记录：旧实现约 24.5µs / 361µs /
   2.1ms，新实现（过期堆）约 0.14µs / 0.20µs / 0.37µs。
4. **A1「把 fork 并入主模块的成本可控」不成立。** 可行性验证通过，但落地时发现两处报告没有预料到的代价：
   目录从 `quic-go/` 移走之后 `git subtree` 找不到合并基（需要补一个带 trailer 的桥接提交）；import 改写
   使约 355 个文件与上游不同，每次升级都会有 import 块冲突。维护者据此决定**不并入**（方案 T30 已撤销）。
   另外并入会让 govulncheck 查不到 quic-go 的安全公告（公告按模块路径匹配）。
5. **A4 的口径。** `tls13gm` 的顶层导出名是 139 个（正文的 179 是含方法与字段的粗略统计）。收缩后是 44 个：
   75 个改为首字母小写的未导出名，3 个改了名字，21 个删除，另有 3 个签名变化（逐项见 CHANGELOG
   `0.1.2-5`）。11 月 25 日对照同类项目的公开接口复核过一遍（标准库 `crypto/tls`、quic-go、uTLS v1.8.2、
   gotlcp v1.6.3、Tongsuo 公开头文件、rustls 主分支），结论见方案 1.1。
6. **A5 补充：`@latest` 和 `go get -u` 解析到旧世系。** 模块代理仍缓存着已删除的 v0.1.0–v0.5.2。实测
   `go get github.com/iuboy/pollux-go@latest` 装到 v0.5.2，`go get -u` 把 v0.1.2-3 升到 v0.5.2。下游必须
   显式固定版本号；README 与 CONTRIBUTING 已写明。
7. **6.2 的 golangci-lint。** v2.15.0 在 Go 1.26.11 与 1.27.4 下都是 0 告警（实测），v2.13.2 在 1.27.4 下
   报 2 处 typecheck 错误。CI 已钉 v2.15.0。

## 补审（T40，2026-11-27 至 11-28）

§1.3 列出的「只做了抽查」的范围在这里补齐。方法同正文：完整阅读加实验，结论以实测为准；实验推翻的
猜测不计入发现。覆盖 `crl`、`cert`、`https`、`jwt`、`keycrypt`、`kmc`、`sshca`、`sm2`、`sm9`、`sm4`、
`kdf`、`aes`、`zuc`、`gmstd`、`tls13gm` 的服务端与票据、`tlcp` 的握手全流程，外加三个此前没读过的内部包
（`internal/memsecure`、`panicsafe`、`curveid`）。全部修复记入 CHANGELOG `0.1.2-5`。

### 发现

严重度：P1 可利用或破坏安全性；P2 正确性缺陷或与安全相关的弱点；P3 健壮性。

| # | 级别 | 包 | 问题 | 修复 |
|---|---|---|---|---|
| 1 | P2 | `https` | 混合监听握手后清零期限，`ReadHeaderTimeout` 对每个连接的第一个请求失效（对照实验：`crypto/tls` 监听器 1.5s 关闭停滞连接，混合监听器 6s 后仍开着） | 握手期限不放宽、握手后恢复调用方期限 |
| 2 | P2 | `crl` | 并发生成交错，最后发布的可能是序号更小、列表更旧的 CRL，刚吊销的证书从对外 CRL 里消失（实测 `number=1 serials=[1] counter=2`） | 一次生成整体串行化 |
| 3 | P2 | `sshca` | CA 自己签出的带 `source-address` 的用户证书过不了自己的验证（`CheckCert` 支持列表漏了它） | 列入支持列表 |
| 4 | P2 | `sshca` | Key ID 不校验：换行、ESC 序列、64 KiB 的 ID 都能入证，而 OpenSSH 把它原样写进 auth.log | 新增 `ValidateKeyID` |
| 5 | P2 | `cert` | `LoadKeyPairPEM` 加载不了标准密钥对（"key is not SM2"），尽管包同时是标准 X.509 的门面 | 非 SM2 密钥交给 `tls.X509KeyPair` |
| 6 | P2 | `cert`、`https`、`tlcp` | 私钥文件权限从不检查 | 规则下沉到 `internal/keyfile`，三处加载器共用 |
| 7 | P2 | `memsecure` | `big.Int.SetInt64(0)` 不擦除任何东西（实测 4 个字原样留在底层数组），全库各处的「清零」都是这么写的 | 新增 `memsecure.ZeroInt`，各处改用 |
| 8 | P2 | `tlcp` | 一条空应用数据记录被当成对端关闭——TLCP 与 Tongsuo 的应用数据此前不通的真实原因 | `Read` 跳过空记录 |
| 9 | P2 | `tls13gm` | 空 PSK 的票据可签发、可解析，服务端据此恢复并派生 0-RTT 密钥（早期密钥只取决于公开数据） | 签发、解析、恢复三处拒绝 |
| 10 | P2 | `tls13gm` | `SendEndOfEarlyData` 无位置约束：早调破坏服务器 Finished 验签，晚调静默改变恢复主密钥；文档给的调用位置本身是错的 | 只允许在两个 Finished 之间 |
| 11 | P2 | `sm2` | `CompressPublicKey`/`MarshalUncompressed` 对非 SM2 曲线上的密钥 panic | 不在曲线上返回 nil |
| 12 | P2 | `sm2` | SEC1 编码的 SM2 私钥解析失败，文档声称支持 | 先走 gmsm 解析器 |
| 13 | P3 | `https` | 客户端跟随离开 `https` 的重定向，请求头明文重发（`net/http` 默认行为） | 默认拒绝，`AllowPlaintextRedirect` 放行 |
| 14 | P3 | `https` | `ClientOptions.Timeout` 的注释与实现相反 | 修正注释 |
| 15 | P3 | `cert` | `BuildServerTLSConfig` 对「要求校验客户端证书却没有 CA 池」构造成功 | 构造期报错 |
| 16 | P3 | `sshca` | host 签名器会签出带 critical option 的主机证书，验证端与 sshd 都拒绝 | 签发端拒绝 |
| 17 | P3 | `sshca` | `BuildKRL` 文档把 CA 公钥写成 `cert.Key.Marshal()`；照此调用则吊销全部不生效（`ssh-keygen -Q` 实测） | 修正文档；新增 OpenSSH KRL 互通测试 |
| 18 | P3 | `crl` | 显式 CRL 序号绕过持久序号源（重启后计数器归零，过期序号可签出编号回退的 CRL） | 配置了 `NumberSource` 即拒绝显式序号 |
| 19 | P3 | `tls13gm` | 服务端 `HandleClientHello` 失败后不是终态，`ServerFlight()` 仍成功 | 失败即终态 |
| 20 | P3 | `tls13gm` | 服务端不回显 `legacy_session_id`（RFC 8446 §4.1.3 MUST） | 原样回显 |
| 21 | P3 | `tls13gm` | 不校验 HelloRetryRequest：未提供的组、既无 key_share 又无 cookie、尾随字节 | 按 §4.1.4 校验 |
| 22 | P3 | `tls13gm` | `ClientFinished` 重复调用返回另一条消息 | 返回同一条 |
| 23 | P3 | `tls13gm` | `HandleCertificate` 是唯一不校验消息类型的分步处理器 | 校验 |
| 24 | P3 | `tls13gm` | 多身份 PSK 每身份每密钥一次 AEAD 解密，约 20 倍放大 | 超过 16 个身份整体退回完整握手 |
| 25 | P3 | `tlcp` | 恢复的会话不绑定应用协议（RFC 7301 §3.6）；`RequireAnyClientCert` 恢复时不检查会话是否带客户端身份 | 两端绑定 ALPN；要求身份 |
| 26 | P3 | `quicgm` | `DecodePacketNumber` 对超出窗口的截断值不封闭（fuzz 实测 `(15, 531, 1)` → 275） | 先取掩码 |
| 27 | P3 | `kmc` | 成功路径上软件私钥对象的标量不擦除 | 用 `ZeroInt` |

### 实验与阴性结果

- **结构化变异探测**（`tls13gm`）：对服务端与客户端全部握手入口、票据加解密、全部消息体解析做随机与
  变异输入，5.56 万次迭代零 panic。同一套探测的 19 个定向实验暴露了上表 #9、#10、#19–#24。
- **已有 fuzz 目标**：16 个目标各 20 秒，15 个无崩溃，1 个失败（#26，输入已留作回归种子）；修复后再跑
  40 秒（562 万次）无新发现。
- **随机输入**：`sm2` 的 23 个入口约 680 万次调用零 panic；`sm9` 的解密、解封装、验签 4000 轮零 panic，
  跨身份解密、篡改密文、他人身份的签名均被拒。
- **`jwt`**：对三个签名族的验证器逐一投喂伪造令牌——拿验证器公钥当 HMAC 密钥的 HS256 令牌、`alg=none`、
  改写过 `alg` 头的令牌、跨族令牌、错密钥、翻转载荷——全部被拒；`exp` 缺失、`null`、过期、布尔、
  溢出均被拒，`iss`/`aud` 配置了即强制。未发现漏洞。
- **`keycrypt`**：只接受 PBES2 + PBKDF2，迭代数有上下界，盐长度有上界，PRF 与加密方案各有白名单
  （无 SHA-1、DES、RC2、PBES1），DES 的遗留 PEM 需显式 opt-in。
- **`sm4`**：PKCS#7 去填充是常量时间实现（掩码逻辑逐项推过）；`ComputeCMAC` 与从构造出发手写的 CMAC 在
  9 种长度上一致；AES/SM4 的合并格式可被标准库与 gmsm 互解，截断、错 AAD、翻转密文位均被拒。
  **gmsm v0.45.4 的 CBC-MAC 多段 `Write` 缺陷仍在**（任何分段都与一次性结果不同，连 16 字节整块分段
  也是），所以 `sm4.CMAC` 整段缓冲的绕行方案仍然必要。
- **`crl`**：四个基于标准库的解析函数对 SM2 签名的 CRL 工作正常（此前只是猜测）。
- **`sshca`**：`BuildKRL` 的单序号、列表、区间、空 KRL 与全 CA 形式均被 `ssh-keygen -Q` 正确识别。
- **`kmc`**：加密证书 CSR 申请的 `digitalSignature|keyEncipherment` 能通过 Tongsuo 的用途检查
  （「至少命中一个用途位」，不要求精确匹配）。

### 裁决事项（2026-11-28 已全部裁决并落地）

| 编号 | 事项 | 裁决前的状况 | 裁决与落地 |
|---|---|---|---|
| D9 | `keycrypt` 的口令最小长度 | 非空即可，实测单字符口令可以加密 CA 私钥——60 万次迭代的防暴破前提不复存在 | 按建议加下限。`MarshalEncryptedPrivateKey` 拒绝短于 `keycrypt.MinPasswordLength`（12 字节）的口令；`LoadEncryptedPrivateKey` 不设下限 |
| D10 | `jwt` 验证的三处宽松行为 | 均为 golang-jwt 默认、没有签名密钥利用不了：`exp` 写成数字字符串被接受；`iat` 默认不校验；重复 JSON 键取最后一个 | 按建议保持现状，已在包文档写明，并由测试对三个签名族逐一钉住 |
| D11 | TLCP 的定位 | 与 Tongsuo 的握手和应用数据回显已双向 × 4 套件互通；仍未经过第三方安全审计 | 按建议维持「实验」，等审计结论 |
| D12 | 票据有效性 oracle | 对已知票据提交错误 binder 时握手中止，对未知票据退回完整握手——两者可区分。这是 RFC 8446 §4.2.11 自身规定的差异，OpenSSL 行为相同，且攻击者需要先持有票据 | 按建议接受 |

执行时更正了 D9 的一个前提：这里原先写的是「加下限会让用短 PIN 的现有部署在升级时加载失败」。
实际落地把下限只放在加密入口——加载端拒绝短口令挡不住攻击者（PKCS#8 是公开格式，换一个实现就能
解），只会把合法持有人锁在外面，而本包写出的 AES-256-GCM 方案没有第三方工具可以用来重新加密。
所以升级不影响加载；短 PIN 的部署（`mekbuda` 的 `hsm/filebackend.go` 传入的是配置里的 PIN）只在
生成新密钥时报错，应当在读配置时提前校验。

执行时还核对了 12 这个数的出处：OWASP 认证速查表没有「至少 12 个字符」的说法，它引 NIST SP 800-63B
给的是两条线——有第二因素时短于 8 个字符算弱口令，没有第二因素时是 15。12 是本库取的下限，不是
「足够强」的保证；要再收紧就把常量改成 15。

### 更正

- 11 月 26 日把 TLCP 与 Tongsuo 的应用数据不通记成「记录帧格式差异」。那是误判：日志里那条记录
  `plaintext=0 err=<nil>`，解密成功、明文为空。真实原因见 #8。
- 同一轮把 CLI 探针的失败归因于 Tongsuo 的 `-rev`/`-quiet`，以及「本地 Tongsuo 构建的 NTLS 状态机损坏」。
  两处都撤销：原因同样是这条空记录；旗标的正确用法记在互通矩阵里。

## 1. 范围与方法

### 1.1 项目规模

- 一方代码约 2.57 万行（非测试），测试约 10.3 万行（含 fork）。
- vendored 的 quic-go fork：相对上游 v0.65.0 改动 27 个文件（+4113 / −80），其中第一方维护的 `gm_*` 文件约 1700 行。
- 导出面：一方代码约 840 个导出标识符（粗略统计），`tls13gm` 一个包占约 179 个。

### 1.2 方法

1. **隔离复跑 CI**：把工作区复制到 `/tmp`，在副本里执行构建、vet、`-race -tags=integration` 测试、golangci-lint、staticcheck、gosec、govulncheck、覆盖率统计。仓库本身未被改动。
2. **精确工具链复跑**：用 CI 钉死的 golangci-lint v2.13.2 和 go.mod 指定的 Go 1.26.10 重跑 lint 与 govulncheck（golangci-lint v2.13.2 在 Go 1.27 下无法工作，见 6.2）。
3. **人工阅读**关键路径。
4. **沙箱实验**验证疑点，结论以实测为准；实验推翻的猜测不计入发现。

### 1.3 覆盖范围

**完整阅读**：`tls13gm` 的握手、密钥调度、会话票、AEAD、消息解析层；fork 的全部 `gm_*` 文件；`tlcp` 的记录层与密钥协商；`smx509/verify.go`；在途的 `jwks` 与 ES256 签发器。

**只做了抽查**（测试、lint、gosec、覆盖率、默认值）：`crl`、`cert` 门面、`https` 的混合监听、`jwt` 的 HS/SM2 既有路径、`keycrypt`、`kmc`、`sshca` 签发部分、`sm2` 信封与压缩、`sm4` 的 CBC/KDF/keywrap、`sm9`、`zuc`、`aes`、`gmstd`。补审清单见实施方案的 M4。

这一段列出的范围已在补审（T40）里完整读过并实验，结论见上面的「补审」一节。

说明：分析过程中派出的 6 路并行审计子代理全部因使用配额上限失败，未返回任何结果；本报告结论均来自上述人工阅读与实验。

## 2. 实测结果

### 2.1 CI 等价复跑

| 检查项 | 结果 |
|---|---|
| `go test -race -tags=integration ./...`（Go 1.27.4 与 1.26.10 各一遍） | 27 个包通过，0 data race |
| fork 自身测试加 `-race`（CI 未开） | 25 个包通过，0 data race |
| golangci-lint v2.13.2 @ Go 1.26.10（与 CI 相同） | **失败**：4 处 SA1019，全部在在途代码 |
| govulncheck @ Go 1.26.10（与 CI 相同） | **失败**：GO-2026-6859 可达（1.26.11 已修复） |
| fork 测试（CI `fork-test` 的写法） | **失败**：`quic-go/go.mod` 需要 tidy |
| gosec（CI 的写法） | **空转**：`Files: 0` |
| gosec（改传目录后） | 152 个文件、25997 行，在现有排除规则下 0 告警 |
| staticcheck、gofmt、vet | 通过 |

### 2.2 覆盖率

合并去重后的语句覆盖率（含 `test/` 下的集成测试），一方代码整体约 **79%**（按语句数加权）：

| 包 | 语句数 | 覆盖率 | | 包 | 语句数 | 覆盖率 |
|---|---:|---:|---|---|---:|---:|
| https | 402 | 65.4% | | cert | 269 | 92.2% |
| zuc | 41 | 68.3% | | sm4 | 288 | 92.4% |
| kmc | 39 | 71.8% | | kdf | 18 | 94.4% |
| smx509 | 1231 | 75.6% | | sm3 | 22 | 95.5% |
| tls13gm | 1527 | 78.1% | | internal/panicsafe | 13 | 100% |
| tlcp | 2126 | 78.2% | | tls13 | 18 | 100% |
| crl | 224 | 79.0% | | aes | 50 | 80.0% |
| quicgm | 654 | 79.5% | | gmstd | 25 | 80.0% |
| sshca | 306 | 81.0% | | sm2 | 262 | 81.7% |
| jwks | 50 | 82.0% | | pwHash | 156 | 82.1% |
| sm9 | 62 | 82.3% | | quic | 49 | 83.7% |
| jwt | 183 | 87.4% | | keycrypt | 65 | 87.7% |
| tls | 22 | 90.9% | | internal/memsecure | 24 | 91.7% |

fork 的 GM 文件在 fork 自身测试下的覆盖率（CI 的 `fork-test` job 既不开 `-race` 也不统计覆盖率）：

| 文件 | 语句数 | 覆盖率 |
|---|---:|---:|
| `gm_sealer.go` | 60 | 56.7% |
| `gm_hook.go` | 20 | 60.0% |
| `gm_updatable.go` | 142 | 65.5% |
| `gm_crypto_setup.go` | 342 | 71.9% |
| `gm_config.go` | 13 | 92.3% |

### 2.3 依赖与工具版本

| 组件 | 仓库使用 | 最新（2026-11-23 查询 Go 模块代理） |
|---|---|---|
| github.com/emmansun/gmsm | v0.45.4（在途升级） | v0.45.4 |
| github.com/quic-go/quic-go（fork 基线） | v0.65.0 | v0.65.0 |
| golang.org/x/crypto | v0.59.0（在途升级） | v0.59.0 |
| golang.org/x/net | v0.63.0（在途升级） | v0.63.0 |
| github.com/golang-jwt/jwt/v5 | v5.3.1 | v5.3.1 |
| Go 工具链基线（go 指令） | 1.26.10 | 1.27.4（1.26 线最新为 1.26.11） |
| golangci-lint（CI 钉死） | v2.13.2 | v2.15.0 |
| gosec / staticcheck / govulncheck（CI 用 `@latest`） | v2.30.0 / 2026.2.2 / v1.10.0 | 同左 |

### 2.4 仓库与分支状态

- `dev` 领先 `main` 18 个提交，`main` 的最新提交停留在 2026-10-19。
- 新世系的 6 个标签（`v0.1.0-0` … `v0.1.2-3`）全部打在 `dev` 上，没有一个是 `main` 的祖先。
- HEAD（`9e8bf2b3`）尚未推送到 `origin/dev`。
- 最近一次 dev 上的 CI 成功记录是 2026-11-08（`5a1e7911`）。

## 3. 在途改动评估

按现状提交会让 CI 的三个 job 变红，均为小修：

1. **`go.sum` 缺 6 条 `/go.mod` 哈希**（gmsm v0.45.4、go.yaml.in/yaml、x/crypto、x/net、x/sys、x/term），工作区里 `go build ./...` 直接失败。`go mod tidy` 补的正是这 6 行。
2. **`quic-go/go.mod` 未随根模块的依赖升级同步**。在 `quic-go/` 内 tidy 后 25 个包全部通过。
3. **4 处 SA1019**：`jwks/jwks.go:101,105` 使用已弃用的 `ecdsa.PublicKey.X/Y`，`jwt/signer.go:550-551` 使用 `ecdsa.PrivateKey.D`。`.golangci.yml` 的 SA1019 排除只覆盖 `sm2/` 路径和测试文件。

`jwks` 与 ES256 的逻辑本身没有发现正确性问题。两点小建议：曲线判定函数在 `jwt` 和 `jwks` 各有一份，可下沉到 `sm2`；`thumbprint` 用 `%q` 拼 JSON，当前输入全是 ASCII 所以正确，换成 `encoding/json` 更稳。

无论是否合入在途改动，下一次推送都会在 govulncheck 步骤失败：GO-2026-6859（net/http `MaxBytesReader` 头部竞争导致 HTTP/1 服务崩溃）于 2026-11-11 公布，修复于 Go 1.26.11，govulncheck 显示经 `https.ListenAndServeTLS13` 可达。

## 4. 安全发现

严重度定义：P1 真实安全缺陷，应尽快修；P2 应修的缺陷或明显风险；P3 改进建议。

### S1（P1）GM 验证路径上，带 host bits 的排除型 IP 名称约束被跳过

同一条 SM2 证书链：CA 排除 `10.0.0.0/8`（地址写成 `10.200.200.200`），外加一条 `9.9.9.9/32` 占位，叶子证书 SAN 为 `10.1.2.3`。

| 验证器 | 结果 |
|---|---|
| 标准库 `crypto/x509`（Go 1.27.4） | 拒绝：`IP address "10.1.2.3" is excluded by constraint "10.0.0.0/8"` |
| gmsm `smx509.Verify` v0.45.4 | **返回 nil** |
| pollux `smx509.Verify`（`smx509/verify.go:155`，tlcp/https/tls13gm 的实际入口） | **返回 nil** |

- **根因**：gmsm 的 `smx509` 是标准库旧快照，缺少标准库的归一化修复（golang/go#79833）。`docs/security/gmsm-upstream-stdlib-sync.md` 已记录此问题，状态为「草稿，未提交上游」。本次确认它在在途 go.mod 采用的 v0.45.4 上仍然存在。
- **利用前提**：受害方 PKI 中某个受约束 CA 的证书以带 host bits 的形式编码了排除约束，且该 CA 密钥被攻破或其本身恶意。运维填地址而非网段时就会出现这种编码。
- **影响**：依赖 IP 名称约束做隔离的 GM 路径上，该约束不生效。
- **只触发一条约束时不复现**：单条 host-bits 约束会因二分查找的兜底而被拦下，所以回归测试必须用两条约束（见附录 B）。
- **另一处实验**：按 RFC 5280 严格 EXPLICIT 编码的 4 层名称约束，标准库与 gmsm 都按 `unhandled critical extension` 拒绝，属于 fail-closed，不是缺陷。

### S2（P2）隐式 pinning 模式

`tls13gm.ClientConfig` 中，`Roots == nil` 且设置了 `VerifyPeerCertificate` 时整条 PKI 验证被跳过，回调成为唯一信任决策（`tls13gm/handshake.go:859`）；`Roots` 非空时同一个回调只是附加校验。同一个回调的含义随另一个字段翻转，与 `crypto/tls` 的「始终附加」语义相反。使用者若按标准库习惯只设回调，结果是什么证书都接受。可达路径：直接使用 `tls13gm.ClientConfig`，或通过 fork 的 `quic.Config.GMHandshakeConfig.Client`。

### S3（P2）链上签名算法不受协商集合约束

客户端只声明 `sm2sigsm3`，但一条纯 P-256 证书链在 `HandleCertificate` 返回 nil（走了标准库路径，`tls13gm/handshake.go:883`）。握手最终在 CertificateVerify 失败，原因是 gmsm 强制公钥必须在 SM2 曲线上，**不存在认证绕过**。仍应修复的原因：违反 RFC 8446 §4.4.2.2；错误信息误导；SM2 叶子配非 SM2 签发的中间 CA 时握手会成功，削弱「国密合规」。

### S4（P2）防重放缓存每次 Check 都是 O(n)

`quicgm/antireplay.go:123-132` 的惰性淘汰对整个 `byExpiry` 做 range。过期时间用纳秒时间戳，几乎每次插入生成一个新桶，桶数约等于条目数：100 万条目时每次 Check 都在全局锁内遍历 100 万个 key。注释写的是「amortized O(1)」。

### S5（P2）会话票密钥轮换在多副本下失效

`quicgm/pskstore.go` 的 `ticketKeyRotator` 用共享种子初始化，但轮换后换成每进程独立的随机密钥，只保留「当前 + 上一把」。多副本部署在一个轮换周期（默认 1 小时）后密钥互不相同，跨副本的恢复与 0-RTT 间歇性退化为全握手。文档要求「外部同步轮换」，代码没有留接口。另外种子直接作为 SM4 密钥使用，未经 KDF。

### S6（P2）恢复会话不校验 SNI/ALPN 一致性

服务端恢复 PSK 时只验 binder 和票据有效期（`tls13gm/handshake.go:1335`），票据里没有 SNI 与 ALPN。RFC 8446 §4.6.1 与 RFC 9001 §8.1 要求一致，尤其 0-RTT 场景。共享票据密钥的多个虚拟主机之间票据可以互相通用。附带问题：ClientHello 不携带 SNI 扩展；fork 中 `earlyDataAcceptor` 在传输参数校验之前调用（`quic-go/internal/handshake/gm_crypto_setup.go:466`），0-RTT 被参数校验拒绝时票据已被记入防重放缓存。

### S7（P2）面向网络输入的解析器几乎没有 fuzz

一方代码只有 `smx509/fuzz_test.go` 的 2 个目标。`tls13gm` 握手消息、`tlcp` 记录与握手、`quicgm` 包头与 varint 解析都没有 fuzz 目标；CI 与 Makefile 不跑 fuzz。`docs/security/gosec-configuration.md:36` 声称 `tlcp/fuzz_test.go` 存在，实际没有。

### S8（P3）其他

- **恢复 PSK 的 label 硬编码为非标准值 `"resumption"`**（`tls13gm/labels.go:36`）。为互通 Tongsuo 而偏离 RFC 8446 的 `"res psk"`；与其他遵循 RFC 的 RFC 8998 实现之间恢复会失败。互通矩阵的环境日期是 2026-06，之后经历了世系重置与四轮审计，而互通测试在 CI 上全部跳过。
- **握手消息大小上限为 16 MiB**（`tls13gm/message.go:17`，线宽上限）；`crypto/tls` 是 64 KiB，Certificate 消息 256 KiB。
- **服务端对 PSK 偏严格**：客户端提供 PSK 而服务端未配票据密钥时直接中止，身份数不为 1 时也中止（`tls13gm/handshake.go:1387-1396`）。RFC 要求对不可用的身份降级继续。
- **TLS 记录层 AEAD 不强制更新节奏**（注释已说明），TLCP 没有密钥更新机制。
- **fork 的上一阶段密钥保留期固定为 3 秒**（`gm_updatable.go:28`），未接入真实 PTO 估计。
- **客户端容忍对端缺失 QUIC 传输参数**（`gm_crypto_setup.go:588`），RFC 9001 §8.2 要求报 `TRANSPORT_PARAMETER_ERROR`。

### 已验证正确的部分

- **跨曲线验签**：P-256 密钥伪造的 CertificateVerify 被拒绝（gmsm `publicKeyToInternal` 强制 SM2 曲线）。
- **`tls13gm` 握手**：阶段顺序校验、二次 HRR 拒绝、服务端选中未提供 PSK 的拒绝、Finished 常量时间比较、binder 截断点、密钥调度均正确。ECDHE 走 gmsm 的常量时间实现并对对端公钥二次验点。
- **QUIC key update**：与上游 `updatable_aead.go` 逐段对应；完整性上限、Retry 后重派生 Initial 密钥、0-RTT 的两道闸门（必须有 PSK、必须有防重放缓存）均到位。
- **TLCP 记录层**：CBC 解密是 `extractPadding` 的忠实移植，padding 与 MAC 合并判定，错误不可区分；序列号溢出与 destroy 之后的明文回退均已处理；握手消息有 64 KiB / 256 KiB 上限。
- **TLCP 密钥协商**：SM2 MQV 交给 gmsm `ecdh` 包，对端临时公钥经 `NewPublicKey` 验点。
- **应用层默认值**：`https` 服务端默认 30s/30s/120s 超时；HMAC 密钥长度下限 32/64 字节；RSA ≥ 2048；Argon2 参数有上下界。
- **`sshca.BuildKRL`**：用 OpenSSH 10.5p1 签发序列号 2/5/100 的证书验证，2 被判 `REVOKED`，5 与 100 判 `ok`。OpenSSH 不校验 KRL 尾部的 SHA-1，所以省略它不影响互通。仓库里没有这个互通测试。

## 5. 架构与设计

### A1 Route C 的发布形态

`replace` 只在主模块生效，下游 `go get` 后会解析到无 GM 补丁的上游 quic-go 并编译失败。根模块与 fork 模块互相 require，靠两个 `replace` 形成环。README 已如实说明，但 QUIC GM 实际上只能源码自用。

fork 与 `quicgm` 只用到 `tls13gm` 的 31 个导出标识符（附录 C），fork 对上游的改动也只有 27 个文件，把 fork 并入主模块的成本可控。详见实施方案 T30。

### A2 `cert` 依赖 `tlcp`

包依赖图显示 `cert` → `tlcp`，只用证书加载的使用方也会把实验性 TLCP 协议栈链接进二进制。唯一的耦合点是 `cert/tlcp.go` 的 `TLCPProxyOptions` 与 `BuildTLCPConfig`，调用方只有测试。

### A3 三套 X.509 验证器

标准库、gmsm 的 `smx509`（标准库旧快照）、pollux 的 `smx509` 粘合层并存。S1 是快照漂移的直接后果，`docs/security/gmsm-upstream-stdlib-sync.md` 还记录了另外两处缺口。`smx509.Verify` 对 SM2 证书先走一遍必然失败的标准库路径，再走 gmsm。

### A4 `tls13gm` 导出面过大

约 179 个导出标识符，占一方导出总量的四分之一。在「默认破坏性变更」策略下，每个导出项都是 CHANGELOG 的负担。

### A5 版本与分支

- 标签形如 `v0.1.2-5`，在 SemVer 中是预发布版：下游 `go get -u` 不会自动升级，必须显式写版本。
- 文档描述的「PR → squash 合并 main → 在 main 打标签」没有执行过（见 2.4）。
- `v0.1.2-4` 新增功能，却按热修语义递增 rev。

### A6 TLCP 的定位

README 标「实验」，`docs/design/architecture.md` 写「传输栈均已达生产或互通可用」，两处矛盾。TLCP 与 Tongsuo/BabaSSL 的互通不在互通矩阵里。

## 6. 代码质量、文档与工程配套

代码本身质量明显高于平均：注释写的是「为什么」和历次审计的裁决依据，密钥材料普遍有用后清零，默认值保守。问题集中在文档与实现脱节。

### 6.1 文档与实现脱节

| 位置 | 问题 |
|---|---|
| `quic-go/PATCHES.md:3` | 表头写上游 v0.64.0，实际为 v0.65.0；补丁表中间有空行，后半段表格渲染异常 |
| `doc.go:24` | 列出不存在的 `sha` 包；缺 `jwt`、`jwks`、`pwHash`、`kdf`、`aes` |
| README 能力矩阵 | 缺 `jwt`、`jwks`、`pwHash`、`kdf`、`aes` |
| `docs/design/architecture.md` | 包名写成 `http`（实际是 `https`）；生产状态与 README 矛盾 |
| `docs/security/gosec-configuration.md` | 排除规则表少了 G104；`//nolint:gosec` 是 golangci-lint 写法，gosec 用 `#nosec`；示例命令会扫进 `quic-go/`；引用不存在的 `tlcp/fuzz_test.go` |
| CONTRIBUTING.md | 「已知待办」为空；本地预检未列 `golangci-lint`，而它才是真正的 CI 门禁 |
| `smx509/verify.go:179-201` | 未推送的 `9e8bf2b3` 把 `VerifyDualCertSignatures` 的文档注释错挂到 `VerifyDualCertPairing` 上 |
| `tls13gm.ClientConfig` 类型注释 | 写「Roots 必须非空否则中止」，与字段注释里的 pinning 模式矛盾 |
| CHANGELOG | 在途的依赖升级（gmsm v0.45.4 等）没有条目 |

### 6.2 流程与配套

- **gosec 门禁空转**（见 2.1）：CI 把 `go list` 的 import path 传给 gosec；gosec v2.30.0 的 `Analyzer.load` 对无法解析的参数打印 `Skipping` 并返回空结果、退出码 0，`-quiet` 又压掉了日志。CI 用 `@latest` 安装是直接原因。
- **golangci-lint v2.13.2 与 Go 1.27 不兼容**（`export data version 5 is greater than maximum supported version 4`）。把 go 指令升到 1.27 之前必须先升它。
- **缺 SECURITY.md、Dependabot、CODEOWNERS**；Action 只钉大版本标签；staticcheck 与 govulncheck 也用 `@latest`。
- **没有 API 差异检查**。「破坏性内容必须逐条写进 CHANGELOG」目前靠人工保证。
- **`.gitnexus/` 只靠本机 `.git/info/exclude` 忽略**（262 MB），其他克隆可能误提交。
- **GitNexus 索引没有 PDG 层**：AGENTS.md 要求的 `explain` 与 `pdg_query` 返回空；索引落后 HEAD 6 个提交；AGENTS.md 头部的符号统计与实际索引不符。

### 6.3 注释与实现不符

| 位置 | 问题 |
|---|---|
| `quicgm/antireplay.go:31-34` | 声称淘汰「amortized O(1) per Check」，实际 O(n)（S4） |
| `tlcp/engine_handshake_server.go:247` | 称 `ClientAuthType` 的 iota 顺序与标准库不同，实际相同 |
| `tlcp/tlcp.go:108-109` | `MinVersion` 默认 `tls.VersionTLS12`（0x0303），TLCP 版本是 0x0101，且全包没有读取该字段 |
| `Makefile` gosec 目标注释、CONTRIBUTING「安全相关贡献」 | 称 G103「不排除、保持可见」，但唯一使用 `unsafe` 的 `internal/memsecure/memsecure.go` 已逐处标注 `#nosec`，G103 实际不会报告任何位置 |

## 7. 处理顺序

1. **解除合入阻塞**：`go.sum`、fork `go.mod`、SA1019、go 指令升 1.26.11、修 gosec 调用。
2. **安全修复**：S1 护栏并上报 gmsm；S2、S3；S4、S5；S7 fuzz。
3. **工程加固**：SECURITY.md、Dependabot、钉版本、文档对齐、apidiff。
4. **结构调整**：fork 并入主模块、`cert → tlcp` 解耦、`tls13gm` 导出面收缩、恢复 PSK label 可配置。

任务拆解、验证命令与风险见[整改实施方案](./2026-11-23-remediation-plan.md)。

## 附录 A：主要实测命令

```bash
# 隔离副本
rsync -a --exclude .git --exclude .gitnexus --exclude .DS_Store ./ /tmp/pollux-review/
cd /tmp/pollux-review && go build ./...            # 复现 go.sum 缺行
go mod tidy && diff <(git -C <repo> show HEAD:go.sum) go.sum

go test -race -tags=integration -count=1 ./...
(cd quic-go && go mod tidy && go test -race -count=1 ./...)
go test -race -tags=integration -count=1 -coverprofile=coverage.out -coverpkg=./... ./...

# CI 精确工具链
GOBIN=/tmp/tools go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.2
GOTOOLCHAIN=go1.26.10 /tmp/tools/golangci-lint run ./...
GOTOOLCHAIN=go1.26.10 govulncheck ./...

# gosec：CI 写法 vs 正确写法
go list ./... | grep -v '/quic-go' | xargs gosec -exclude G104,G115,G304,G401,G402,G405,G501,G502,G505 -quiet          # Files: 0
go list ./... | grep -v '/quic-go' | sed -e 's#^github.com/iuboy/pollux-go$#.#' -e 's#^github\.com/iuboy/pollux-go/#./#' \
  | xargs gosec -exclude G104,G115,G304,G401,G402,G405,G501,G502,G505                                           # Files: 152

# fork 相对上游的差异
git diff --stat aa265c3f HEAD:quic-go
```

## 附录 B：S1 复现

把下面的测试放进仓库任意包（如 `smx509/zz_repro_test.go`，包名改为 `smx509_test`）后执行 `go test -run TestNC_ -v ./smx509/`。当前输出：标准库拒绝；gmsm 与 pollux 均返回 nil。

```go
package smx509_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"testing"
	"time"

	gmsm2 "github.com/emmansun/gmsm/sm2"
	gmsmx509 "github.com/emmansun/gmsm/smx509"
	"github.com/iuboy/pollux-go/smx509"
)

// GeneralSubtree ::= SEQUENCE { base GeneralName, ... }；iPAddress 是 [7]。
type subtree struct {
	IP []byte `asn1:"tag:7"`
}

// 现实世界的线格式（OpenSSL 与 Go 一致）：excludedSubtrees 是隐式标记的
// [1] SEQUENCE OF GeneralSubtree。
type nameConstraints struct {
	Excluded []subtree `asn1:"tag:1"`
}

func ncValue() []byte {
	v, _ := asn1.Marshal(nameConstraints{Excluded: []subtree{
		{IP: []byte{10, 200, 200, 200, 255, 0, 0, 0}}, // 10.0.0.0/8，保留 host bits
		{IP: []byte{9, 9, 9, 9, 255, 255, 255, 255}},   // 9.9.9.9/32
	}})
	return v
}

// 对照组：标准库 + P-256 密钥，同一条扩展被正确执行。
func TestNC_ControlStdlib(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: ncValue()}}}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.IP{10, 1, 2, 3}}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	leaf, _ := x509.ParseCertificate(leafDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: pool})
	t.Logf("crypto/x509 Verify(leaf 10.1.2.3) err = %v", err)
}

// 实验组：同一条扩展放进 SM2 链，走 GM 路径。
func TestNC_GMPath(t *testing.T) {
	caKey, _ := gmsm2.GenerateKey(rand.Reader)
	leafKey, _ := gmsm2.GenerateKey(rand.Reader)
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "GM CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: ncValue()}}}
	caDER, err := smx509.CreateCertificate(caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caP, err := smx509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "GM leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IP{10, 1, 2, 3}}}
	leafDER, err := smx509.CreateCertificate(leafTmpl, caP, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafP, err := smx509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	leafGm, _ := gmsmx509.ParseCertificate(leafDER)
	caGm, _ := gmsmx509.ParseCertificate(caDER)
	poolGm := gmsmx509.NewCertPool()
	poolGm.AddCert(caGm)
	_, errGm := leafGm.Verify(gmsmx509.VerifyOptions{Roots: poolGm})
	t.Logf("gmsm smx509.Verify err = %v", errGm)

	pool := smx509.NewCertPool()
	pool.AddCert(caP)
	t.Logf("pollux smx509.Verify err = %v", smx509.Verify(leafP, smx509.VerifyOptions{Roots: pool}))

	// 只保留一条 host-bits 约束时会被拦下——回归用例必须用两条。
	v1, _ := asn1.Marshal(nameConstraints{Excluded: []subtree{{IP: []byte{10, 200, 200, 200, 255, 0, 0, 0}}}})
	caTmpl.ExtraExtensions[0].Value = v1
	caDER1, _ := smx509.CreateCertificate(caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caP1, _ := smx509.ParseCertificate(caDER1)
	leafDER1, _ := smx509.CreateCertificate(leafTmpl, caP1, &leafKey.PublicKey, caKey)
	leafP1, _ := smx509.ParseCertificate(leafDER1)
	pool1 := smx509.NewCertPool()
	pool1.AddCert(caP1)
	t.Logf("pollux smx509.Verify (single constraint) err = %v",
		smx509.Verify(leafP1, smx509.VerifyOptions{Roots: pool1}))
}
```

## 附录 C：fork 与 `quicgm` 实际使用的 `tls13gm` 导出标识符

共 31 个：`QUICPacketKeys`、`ClientConfig`、`DeriveQUICPacketKeys`、`SessionTicketKeyLen`、`ServerConfig`、`ZeroBytes`、`QUICKeyUpdate`、`HandshakeSecrets`、`DeriveQUICInitialSecrets`、`NewAEAD`、`AEAD`、`QUICHeaderSampleLen`、`NewServerHandshakerWithConfig`、`NewClientHandshakerWithConfig`、`EncryptSessionTicketWithData`、`EncryptSessionTicket`、`ClientHandshaker`、`ServerHandshaker`、`ReadHandshakeMessage`、`HeaderProtectionMask`、`Handshaker`、`ErrHelloRetryRequest`，以及握手类型常量 `HandshakeTypeFinished`、`HandshakeTypeServerHello`、`HandshakeTypeNewSessionTicket`、`HandshakeTypeEncryptedExtensions`、`HandshakeTypeClientHello`、`HandshakeTypeCertificateVerify`、`HandshakeTypeCertificate`。
