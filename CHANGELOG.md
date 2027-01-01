# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 版本策略（2026-11-07 起）

库版本自 **v0.1.0-0 重新起算**（世系重置）：此前的 v0.1.0–v0.5.2 及
v0.61.0–v0.64.0（quic-go 跟随）标签已从仓库（本地与 GitHub）移除，其变更
条目保留在本文档末尾仅作历史记录。新世系版本号恒为 `v0.1.<patch>-<rev>`：

- **只有 patch（`0.1.x` 的 x）与 rev（`-0` 的数字）两位会递增**；major/minor
  （`0.1`）不再演进——包括破坏性变更在内的一切变更都只走 patch/rev 节奏
  （quic-go 跟随版本改以 PATCHES.md 记录，不再映射进本库版本号）。
- **默认进行破坏性变更，无兼容要求**：除非维护者在变更指令中显式要求保持
  兼容，API 的破坏性调整不需升 minor、不需兼容别名、不需迁移期——调用方
  随版本更新同步修正。破坏性内容仍须在本文档「Breaking / 破坏性」条目
  逐条列出（知情记录，而非兼容承诺）。
- 同一 patch 内的修正递增 rev（`v0.1.2-0` → `v0.1.2-1`）；新变更发布递增
  patch 并将 rev 复位 0。
- 目标版本号已被占用（打标/推送时发现重复）即视为冲突：rev 向后延续至下一
  个未占用值（`v0.1.2-x` → `v0.1.2-x+1` …），已发布版本号永不重用或覆盖。

## [0.1.2-6] - 2027-01-01

### Changed — quic-go fork 同步上游 v0.67.0

- 依赖与工具链升级随之（go 指令 1.27.5）；mbta/2（RFC 8998 GM-QUIC）传输
  面跟随 fork 子树更新。

### Fixed

- **TLCP 握手 deadline 到点归一 context error**：dialCtx 与 socket 超时同点
  就绪时 select 随机选边，此前可能向调用方返回裸 `net i/o timeout` 而非
  `context.DeadlineExceeded`——违反 DialTLSContext 注释自证的契约（CI
  TestNewTLCPTransport_DeadlineNotOverridden 暴露；resCh 分支在 dialCtx 已
  到期时归一，正常路径零行为变化）。
- test：入库 TLCP 证书在任何全新 clone 恒为 git 的 0644（git 仅记录可执行
  位），被 `keyfile.OwnerOnly` fail-closed 拒载——测试改经
  `LoadTLCPCertificatesFromPEM` 读字节（文件式 loader 文档认可的用法），
  生产面权限检查语义不变。

> 本版同时首次打标携带 [0.1.2-4] 与 [0.1.2-5] 两个仅有定版节、从未打标的
> 版本之全部内容（见其小节）。发版流程改造（dev 检查线、标签定版门禁、
> main 仅快进）见 docs/CONTRIBUTING.md。

## [0.1.2-5] - 2026-11-19

### Breaking — 2026-11 全面评审整改

依据是 [全面分析](docs/review/2026-11-23-full-analysis.md) 与[整改方案](docs/review/2026-11-23-remediation-plan.md)。
按版本策略，下面每一项都是不兼容变更，调用方随版本更新同步修正。

- **`tls13gm` 导出面收缩**：99 个标识符不再导出，另有 3 个签名变化；包的顶层导出名由 139 个减到 44 个。
  判据是「仓库之外有调用才算 API」。留给调用方的分三类：驱动握手器的类型和方法、`HandshakeSecrets`
  里各级的包密钥与流量密钥、把流量密钥变成某种传输格式的密钥所需的函数——QUIC 用
  `DeriveQUICPacketKeys` 等，TLS 记录层用 `DeriveTrafficKeys`；握手消息类型因为传输层要按类型路由
  消息，也保持导出。密钥调度的各步、扩展编号、transcript 和消息编码，与 `crypto/tls` 一样是包内实现
  细节。哪些收回、哪些保留，按同类项目（标准库 `crypto/tls`、uTLS、gotlcp、Tongsuo、rustls）的
  公开接口逐类核对过。
  - **75 个改为未导出，名字是原名的首字母小写**（如 `ClientHelloMsg`→`clientHelloMsg`、
    `Transcript`→`transcript`）：
    - 消息与扩展类型（10）：`Extension`、`CertificateEntry`、`CertificateMsg`、
      `CertificateVerifyMsg`、`ClientHelloMsg`、`EncryptedExtensionsMsg`、
      `FinishedMsg`、`NewSessionTicketMsg`、`ServerHelloMsg`、
      `HandshakeMessage`。
    - 扩展类型常量（11）：`ExtensionTypeALPN`、`ExtensionTypeCookie`、`ExtensionTypeEarlyData`、
      `ExtensionTypeKeyShare`、`ExtensionTypePSKKeyExchangeModes`、`ExtensionTypePreSharedKey`、
      `ExtensionTypeQUICTransportParams`、`ExtensionTypeServerName`、`ExtensionTypeSignatureAlgorithms`、
      `ExtensionTypeSupportedGroups`、`ExtensionTypeSupportedVersions`。
    - HKDF 标签常量（20）：`LabelClientAPTraffic`、`LabelClientHSTraffic`、`LabelClientEarlyTraffic`、
      `LabelDerived`、`LabelExporterMaster`、`LabelExternalBinder`、
      `LabelFinished`、`LabelIV`、`LabelKey`、
      `LabelQUICClientIn`、`LabelQUICHP`、`LabelQUICIV`、
      `LabelQUICKU`、`LabelQUICKey`、`LabelQUICServerIn`、
      `LabelResumption`、`LabelResumptionBinder`、`LabelResumptionMaster`、
      `LabelServerAPTraffic`、`LabelServerHSTraffic`。
    - 密钥调度与签名辅助函数（22）：`BuildCertificateVerifyInput`、`ComputeFinishedVerifyData`、`CurveSM2ECDHE`、
      `DeriveEarlySecret`、`DeriveEarlyTrafficKeys`、`DeriveExporterMasterSecret`、
      `DeriveFinishedKey`、`DeriveHandshakeSecret`、`DeriveMasterSecret`、
      `DeriveQUICInitialSecret`、`DeriveResumptionMasterSecret`、`DeriveResumptionPSK`、
      `DeriveSecret`、`GenerateCurveSM2KeyPair`、`HKDFExpandLabel`、
      `MarshalHandshakeMessage`、`NewCCMAEAD`、`NewTranscript`、
      `SignCertificateVerify`、`SignSM2SM3`、`VerifyCertificateVerify`、
      `VerifySM2SM3`。
    - 其他常量与类型（12）：`ClientCertificateVerifyContext`、`CurveSM2`、`CurveSM2KeySize`、
      `MaxHandshakeMessageLen`、`ProtocolVersion`、`PskIdentity`、
      `SM2IDCertificateVerify`、`SM2IDTLS13KeyExchange`、`ServerCertificateVerifyContext`、
      `Transcript`、`VersionTLS12`、`VersionTLS13`。
  - **3 个改为未导出并换了名字**：`CCMAEAD`→`ccmAEAD`、`PSKKeyExchangeModeDHEKE`→`pskKeyExchangeModeDHEKE`、
    `PSKKeyExchangeModeKE`→`pskKeyExchangeModeKE`。
  - **21 个直接删除**（仓库内外都没有引用）：告警常量 `AlertLevelWarning`、`AlertLevelFatal`、`AlertCloseNotify`、
      `AlertUnexpectedMessage`、`AlertBadRecordMAC`、`AlertHandshakeFailure`、
      `AlertBadCertificate`、`AlertUnsupportedCertificate`、`AlertInternalError`、
      `AlertUserCanceled`、`AlertMissingExtension`、`AlertUnsupportedExtension`、
      `AlertUnrecognizedName`、`AlertBadCertificateStatus`、`AlertUnknownPSKIdentity`、
      `AlertCertificateRequired`、`AlertNoApplicationProtocol`（引擎以 Go error 报告失败，从不产生 TLS 告警记录）；
      以及 `LabelEarlyExporterMaster`、`LabelTrafficUpdate`、`SigSchemeName`、`ParseNewSessionTicketBody`。
  - **签名变化的 3 个**：
    - `ServerConfig.EarlyDataAcceptor`：`func(psk []byte, realAge time.Duration) bool` →
      `func(psk, appData []byte, realAge time.Duration) bool`。新增的 `appData` 是票据里保存的、上次连接的
      应用数据（QUIC 传输参数），供 0-RTT 防重放策略使用。
    - `EncryptSessionTicketWithData`：末尾增加参数 `binding TicketBinding`（`ServerName`、`ALPN`）。
    - `DecryptSessionTicketWithData`：返回值由 `(psk, ageAdd, appData, err)` 变为
      `(psk, appData, ageAdd, TicketBinding, err)`。
  - 仍然导出：`ClientConfig`/`ServerConfig`/`HandshakeSecrets`/`QUICPacketKeys`/`TrafficKeys`/
    `TicketBinding`/`ResumptionPSKMode` 与两个握手器的配置构造和方法；`NewAEAD`/`AEAD`、`DeriveTrafficKeys`、
    `DeriveQUICInitialSecrets`、`DeriveQUICPacketKeys`、`QUICKeyUpdate`、`HeaderProtectionMask`、
    `ReadHandshakeMessage`、`SuiteName`、`ZeroBytes`，以及 `EncryptSessionTicket`/
    `EncryptSessionTicketWithData`/`DecryptSessionTicket`/`DecryptSessionTicketWithData`；常量
    `TLS_SM4_GCM_SM3`、`TLS_SM4_CCM_SM3`、`SM2SigSM3`、`QUICHeaderSampleLen`、`SessionTicketKeyLen`
    与全部 11 个 `HandshakeType*`。
- **`cert.BuildTLCPConfig` 与 `cert.TLCPProxyOptions` 删除**：迁到新子包 `cert/tlcp`
  （`certtlcp.Options`、`certtlcp.BuildConfig`），`cert` 不再依赖 `tlcp`。字段一一对应，只是
  `Options` 没有不起作用的 `MinVersion`。

      // 之前
      cert.BuildTLCPConfig(cert.TLCPProxyOptions{Certificates: dual, SignRoots: roots, ...})
      // 之后
      certtlcp.BuildConfig(certtlcp.Options{Certificates: dual, SignRoots: roots, ...})

- **`tlcp.Config.MinVersion` 与 `MaxVersion` 删除**：TLCP 1.1 是唯一版本，这两个字段从不参与任何判断。
- **补审（T40）引入的行为变化**：每一项的来龙去脉在下方 Fixed 里，这里按调用方逐条列出需要跟着
  改的地方。
  - **私钥文件权限**：`cert.LoadKeyPairFiles`/`cert.LoadDualCertificateFiles`、
    `https.ServerOptions.LoadTLSCertificate`/`LoadTLCPCertificates`、`tlcp.LoadDualCertPair` 拒绝对组或
    其他用户有权限位的私钥文件（`chmod 600`）。以别的方式管理权限的部署改用对应的 PEM 版加载器。
  - **https 客户端重定向**：`https.NewClient` 返回的客户端不再跟随离开 `https` 的重定向；需要跟随的设
    `ClientOptions.AllowPlaintextRedirect = true`。
  - **mTLS 配置**：`cert.BuildServerTLSConfig` 在要求校验客户端证书而没有 `ClientCAs` 时返回错误。
  - **SSH 证书签发**：Key ID 含控制字符、双向控制或零宽字符，或超过 256 字节，签发被拒；带 critical
    option（含 `source-address`）的主机证书签发被拒。把审批接口请求体里的 `KeyID` 原样传给签发器的
    调用方，需要先做校验或向前端返回错误。
  - **SSH 证书验证**：带 `source-address` 的用户证书现在能通过 `ValidateCertificate`（此前被拒）。
  - **tlcp 会话恢复**：恢复只在应用协议与创建时一致时发生；服务端遇到不一致改走全握手，客户端遇到
    「回显了会话却换了协议」中止连接。`RequireAnyClientCert` 只恢复带客户端身份的会话。
  - **tls13gm**：`pre_shared_key` 超过 16 个身份的提议整体退回完整握手；`HandleClientHello` 一旦失败
    即终态；`SendEndOfEarlyData` 只能在 `HandleServerFinished` 与 `ClientFinished` 之间调用；
    `ClientFinished` 重复调用返回同一条消息；HelloRetryRequest 的内容被校验。
  - **crl**：配置了 `NumberSource` 的生成器拒绝显式 `GenerateOptions.Number`。
  - **空 PSK 票据**：`EncryptSessionTicket`/`EncryptSessionTicketWithData` 对空 PSK 返回错误。
- **`keycrypt` 的口令下限**（裁决事项 D9，2026-11-28）：`keycrypt.MarshalEncryptedPrivateKey` 拒绝短于
  `keycrypt.MinPasswordLength`（12，按 UTF-8 字节计）的口令，返回 `keycrypt.ErrPasswordTooShort`；空口令
  仍返回 `ErrPasswordRequired`。此前只要求非空，单字符口令就能加密 CA 私钥，60 万次 PBKDF2 迭代失去意义。
  只约束加密：`LoadEncryptedPrivateKey` 照常加载升级前用短口令写出的文件，升级不会把现有 CA 密钥锁在
  外面。**行为变化**：用短口令（或短 PIN）生成新密钥的调用方升级后开始报错——读配置时用
  `keycrypt.MinPasswordLength` 提前校验并给出明确提示；既有短口令密钥加载后用新口令重新落盘。

### Fixed — 安全修复

- **[P1] GM 验证路径上，带 host bits 的 IP 名称约束被跳过**：CA 以 `10.200.200.200/8` 这种「地址带了主机位」
  的写法排除一个网段时，gmsm 的 `smx509` 不做归一化，约束形同虚设，叶子证书的 IP SAN 照常通过；Go 1.26.11
  的标准库 `crypto/x509` 同样如此（1.27.4 已修）。现在只要受信链（根或中间 CA）上出现本库无法强制执行的
  名称约束，验证就直接失败：`smx509.Verify`（TLCP、`https`、`tls13gm` 的实际入口）返回
  `smx509.ErrUnsupportedNameConstraint`，`cert.VerifyCertificate` 同样。两条验证路径都覆盖。这是本地护栏，
  不依赖上游修复。**行为变化**：PKI 里确有这类编码的部署，升级后验证会从「放行」变成「拒绝」——
  正确做法是让 CA 用规范的网段地址重签。
- **隐式 pinning**：`tls13gm.ClientConfig` 里 `Roots == nil` 而设置了 `VerifyPeerCertificate` 时，原先跳过
  整条 PKI 验证、回调成为唯一信任决策；按 `crypto/tls` 的习惯只设回调，结果是什么证书都接受。现在
  `VerifyPeerCertificate` 始终只是追加检查。要固定证书，按 `crypto/tls` 的写法：`InsecureSkipVerify` 加一个
  fail-closed 的回调；设置了回调而 `Roots == nil`（且未设 `InsecureSkipVerify`）时构造器直接报错。
- **链上签名算法不受协商集合约束**：客户端只声明 `sm2sigsm3`，纯 P-256 证书链却通过了证书处理（最终在
  CertificateVerify 失败，不存在认证绕过）。现在对端证书链上的每一张证书都必须以 SM2-with-SM3 签名
  （RFC 8998 唯一定义的链签名算法），否则握手失败。新增 `smx509.IsSM2WithSM3Signed`。
- **恢复会话不校验 SNI/ALPN 一致性**：票据里原先没有 SNI 与 ALPN，共享票据密钥的多个虚拟主机之间票据可以
  通用。票据现在绑定签发时的 `ServerName` 与 ALPN（`TicketBinding`），不一致时拒绝该 PSK、退回完整握手
  （RFC 8446 §4.6.1、RFC 9001 §8.1）。ClientHello 现在携带 `server_name` 扩展；新增
  `(*ServerHandshaker).ServerName()`。**票据格式升到 v0x05，旧票据全部失效**——客户端遇到退回完整握手，
  只影响升级后的第一次重连。
- **0-RTT 准入顺序**：票据保存的传输参数现在在防重放登记之前校验。原先顺序相反，0-RTT 因参数变化被拒时
  票据已被记成「用过」，同一张票此后连普通恢复都做不了。
- **服务端对不可用的 PSK 中止握手**：客户端提供了 PSK 而服务端没有配置票据密钥时，原先直接中止；现在
  退回完整握手（RFC 8446 §4.2.11）。**多身份 PSK 现在被逐个尝试**（RFC 8446 §4.2.11 的选择循环）：解不开
  的身份跳过，第一个可解、绑定（SNI/ALPN）一致且 binder 校验通过的身份被选中，`selected_identity` 回传
  真实索引；已知票据（可解密）的 binder 不匹配则中止——未知身份忽略、已知 PSK 伪造中止。另补上一条
  RFC 的 MUST：`pre_shared_key` 不是 ClientHello 的最后一个扩展时拒绝握手。
- **握手消息大小上限是 16 MiB**（线宽上限）：改为与 `crypto/tls` 相同——普通消息 64 KiB，Certificate 消息
  256 KiB，按声明长度在缓冲正文之前拒绝。
- **防重放缓存每次 `Check` 都是 O(n)**：`quicgm` 的惰性淘汰每次扫描整张过期表，百万条目时每次 Check 在
  全局锁内遍历一百万个 key。改为过期堆。基准（一次 Check，缓存里存活 4 千 / 6.5 万 / 26 万条记录）：
  旧实现随条目数线性增长，约 24.5µs / 361µs / 2.1ms；新实现约 0.14µs / 0.20µs / 0.37µs。
- **会话票据密钥轮换在多副本下失效**：`quicgm` 用共享种子初始化，轮换后却换成各进程独立的随机密钥，一个
  轮换周期（1 小时）后副本之间的票据互不可解；种子还直接当作密钥使用。现在密钥由种子和墙钟纪元经
  HKDF-SM3 派生（`HKDF(seed, "pollux-go/quicgm/ticket-key/" || epoch)`），所有副本在任一时刻持有相同的
  密钥序列，并保留 3 个纪元（覆盖 2 小时的票据寿命）。**行为变化**：升级前签发的票据不可解，客户端退回
  完整握手一次。
- **quic-go fork：对端缺失 QUIC 传输参数时握手照常完成**：连接的对端参数保持为 nil，应用一开流就在
  `newFlowController` 触发 nil 解引用。现在两端都以 `TRANSPORT_PARAMETER_ERROR` 使握手失败
  （RFC 9001 §7.4）。
- **quic-go fork：上一阶段密钥固定保留 3 秒**：改为按连接的 RTT 统计取 3×PTO（RFC 9001 §6.1），与上游
  一致。原先在 PTO 超过 333ms 的链路上会过早丢弃旧密钥，迟到的包无法解密。
- **quic-go fork：GM 连接在 QUIC 密钥更新处永久卡死**：`gmUpdatableAEAD` 让头部保护密钥跟着流量密钥一起
  轮换，违反 RFC 9001 §5.4（头部保护密钥整个连接不变）。先到更新阈值的一端轮换之后，对端用旧密钥解不开
  新包的头部——读不到 key phase 位，也就无法识别并跟进这次更新。双向数据包从此全部以
  `payload_decrypt_error` 丢弃，直到空闲超时。流量大头在单侧的连接（日志、遥测上报）必然触发：累计约
  10 万个 1-RTT 包，即第一次按间隔触发的更新。头部保护密钥现在在构造时取定、整个连接不变，与上游
  `updatableAEAD` 一致。测试：`gm_updatable_test.go` 走完整头部保护路径的轮换往返；
  `integrationtests/self/gm_key_update_test.go` 是本仓库第一条在真实 socket 上跑 GM 连接的用例。
- **quic-go fork：GM 握手不重组跨 CRYPTO 帧的握手消息，带 SNI 的客户端连不上**：`GMCryptoSetup.HandleMessage`
  把每个 CRYPTO 帧的内容直接交给 `tls13gm` 解析，而 QUIC 允许握手消息在任意两个字节之间被切开。客户端只要
  配了 ServerName（开启证书校验时 `tls13gm` 要求必须有），quic-go 就会刻意在 SNI 中间把 ClientHello 拆成
  3 个 CRYPTO 帧；服务端读到第一片即报 `truncated handshake type 1 body`，以 `INTERNAL_ERROR` 关闭连接。
  也就是说，**开启证书校验的客户端配置此前连不上任何服务端**，能连上的只有 `InsecureSkipVerify`（不带
  SNI）。反方向还有第二个触发点：服务端证书超过约 1 KiB 时，它的 flight 跨多个 Handshake 包，客户端同样
  失败（`truncated handshake type 11 body`）。现在 `GMCryptoSetup` 按加密级别暂存未到齐的消息，凑齐再
  解析（RFC 9001 §4.1 把这件事交给 TLS 实现，上游交给 `crypto/tls`）。暂存总是拷贝（`HandleMessage` 的
  接口不承诺入参切片在调用之后仍然有效），在加密级别被丢弃或连接关闭时释放；长度超过每类型上限的消息在 4 字节头部到达时即被
  拒绝，不暂存其正文，且 QUIC 层每个加密级别的 CRYPTO 流本来就有 16 KiB 上限
  （`protocol.MaxCryptoStreamOffset`）。**错误文案变化**：`tls13gm.ReadHandshakeMessage` 的两个截断
  错误现在带 `tls13gm: incomplete handshake message:` 前缀，原文保留在后半段。测试：
  `internal/handshake/gm_fragment_test.go`（每条握手消息按 1–7 字节切片投递、走完整个握手；暂存上限）；
  `integrationtests/self/gm_handshake_test.go`（带证书校验的 SNI 握手；10 KiB 证书跨 9 个 Handshake 包）。
- **tlcp：一条空应用数据记录就被当成对端关闭**：`Read` 把空记录写进空缓冲区后直接返回，`bytes.Buffer`
  对空缓冲区报 `io.EOF`。OpenSSL/Tongsuo 在握手后的第一次应用数据写之前总会发一条空记录（empty record
  prefix），所以与 Tongsuo 的应用数据此前两个方向都不通。现在 `Read` 跳过空记录，连续空记录上限 32
  （同 OpenSSL 的 `MAX_EMPTY_RECORDS`）。修复后与 Tongsuo 的回显往返双向 × 4 套件通过。
- **crl：并发生成会把刚吊销的证书从对外的 CRL 里弄丢**：序号在回源取吊销列表之后才分配，「取列表 →
  取序号 → 签名 → 发布」并发时会交错，最后发布的可能是序号更小、列表更旧的那一张，并且一直挂到下一次
  刷新（有效期是刷新间隔的两倍，这张漏撤销的 CRL 始终在有效期内）。吊销钩子与定时刷新经 fanout 接在
  同一个生成器上，并发调用是常态路径。现在一次生成整体串行化。
- **crl：显式 CRL 序号绕过持久序号源**：显式序号只对照本进程的计数器校验，重启后计数器归零，一个过期的
  显式序号就能签出编号回退的 CRL。**行为变化**：配置了 `NumberSource` 的生成器现在拒绝显式
  `GenerateOptions.Number`（非零值），只接受自动取号。
- **sshca：CA 自己签出的带 `source-address` 的用户证书过不了自己的验证**：`ValidateCertificate` 给
  `CertChecker.CheckCert` 的支持列表漏了 `source-address`，而签发端允许它——`force-command` +
  `source-address` 的证书同样被拒。现在列入支持列表，值仍由原有的校验把关（x/crypto 自己的服务端
  认证路径也是这么做的）。
- **sshca：host 签名器会签出带 critical option 的主机证书**：`SignHostCertificate` 带上
  `Permissions.SourceAddresses` 或 `CriticalOptions` 时原样写入，而验证端与 sshd 都拒绝这种证书。现在
  host 证书在签发端拒绝任何 critical option。**行为变化**。
- **sshca：Key ID 完全不校验**：换行、ESC 序列、64 KiB 的 ID 都能入证。OpenSSH 每次成功认证都把 Key ID
  原样写进 auth.log，签发方的审计日志也记录它。新增 `ValidateKeyID`：非空、不超过 256 字节、合法 UTF-8、
  不含控制字符/行分隔符/双向控制/零宽字符；可见的 Unicode 照常放行。**行为变化**。
- **`big.Int` 里的私钥标量从未被真正擦除**：`D.SetInt64(0)` 只是把字切片截断到长度 0，底层
  数组里的标量原样留在内存中——`jwt`、`tls13gm`、`sm2`、`kmc` 各处的「清零」都是这样写的，
  `memsecure` 的文档也是这么建议的（`ZeroBytes(D.Bytes())` 擦的同样是副本）。新增
  `memsecure.ZeroInt`：经 `Bits()` 取到同一个底层数组，覆写容量内的每一个字再把 Int 归零；上述各处
  改用它。gmsm 的 `sm2.PrivateKey` 签名时缓存的 `(d+1)⁻¹ mod n` 仍够不着，已在内存管理文档注明。
- **https 混合监听把服务端的读期限清零了**：`HybridListener` 的握手发生在第一次 `Read` 里，成功后
  `SetDeadline(time.Time{})` 清掉的是 `http.Server` 在握手**之前**设好的读期限（`ReadHeaderTimeout`）。
  结果每个连接的第一个请求不受任何超时约束：完成握手后什么都不发的客户端可以无限期占着连接——
  实测 `ReadHeaderTimeout=1.5s` 下，标准 `crypto/tls` 监听器 1.5 秒关闭停滞连接，混合监听器 6 秒后
  仍然开着。现在握手期限只在没有更早的调用方期限时生效、从不放宽调用方的期限，握手后原样恢复。
- **https 客户端默认跟随离开 `https` 的重定向**：重定向到明文 `http` 时请求头（调用方加的 API key 之类）
  以明文重发——标准库 `net/http` 的默认行为，`NewClient` 原样继承。现在默认拒绝；需要跟随的设
  `ClientOptions.AllowPlaintextRedirect`。**行为变化**。
- **cert 加载不了标准密钥对**：`LoadKeyPairPEM` 只调 SM2 的私钥解析器，一对普通的 P-256/RSA/Ed25519
  密钥报 "key is not SM2"，尽管包文档说它同时是标准 X.509 的门面，`BuildClient/ServerTLSConfig` 吃的
  正是标准密钥对。现在非 SM2 密钥交给 `tls.X509KeyPair`。
- **私钥文件权限从不检查**：`cert.LoadKeyPairFiles`/`LoadDualCertificateFiles`、
  `https.ServerOptions.LoadTLSCertificate`/`LoadTLCPCertificates`、`tlcp.LoadDualCertPair` 对人人可读的
  私钥文件照常加载。现在私钥文件对组或其他用户有任何权限位（读/写/执行，同 OpenSSH 的规则）即拒绝，
  返回 `cert.ErrInsecureKeyPermissions`；规则只有一份实现（`internal/keyfile`），符号链接按它指向的文件算，
  Windows 上跳过。部署若以别的方式管理权限（如 Kubernetes secret 卷默认以 0644 挂载），自己读文件后
  用 PEM 版加载器。**行为变化**。
- **`cert.BuildServerTLSConfig` 对无法工作的 mTLS 配置构造成功**：要求校验客户端证书
  （`VerifyClientCertIfGiven`/`RequireAndVerifyClientCert`）却没给 `ClientCAs` 时，此前要到握手时才以一条
  不透明的错误拒绝所有客户端；现在构造期报错，与 `tlcp` 包一致。**行为变化**。
- **sm2 点编码函数对非 SM2 曲线上的密钥 panic**：`CompressPublicKey`/`MarshalUncompressed` 把点连同 SM2
  曲线交给 `crypto/elliptic`，后者对不在曲线上的点直接 panic——标准 P-256 与 SM2 P-256 极易混用，而
  panic 发生在握手时而不是配置密钥时。现在对不在 SM2 曲线上的点返回 nil（与 nil 入参的既有约定一致）。
- **sm2 解析不了 SEC1 编码的 SM2 私钥**：`ParsePrivateKeyFromPEM` 文档说支持 "EC PRIVATE KEY"，但那个分支
  只走标准库，标准库不认识 SM2 的曲线 OID，结果报 "no key found in PEM data"。旧版 OpenSSL 与不少
  国密工具的默认输出就是这个格式。现在先走 gmsm 的解析器。
- **tlcp 恢复的会话没有绑定应用协议**：会话里不记录 ALPN，服务端恢复时重新协商并可能选出另一个协议，
  客户端也不比较（RFC 7301 §3.6：恢复的会话保持创建时的协议）。现在两端都绑定：服务端只在选择一致
  时恢复，否则走全握手；客户端遇到「回显了会话 ID 却报了另一个协议」中止；客户端也不再提议其协议已
  不在当前配置列表里的会话。另：`RequireAnyClientCert` 模式此前完全跳过「会话是否带客户端身份」的
  检查，现在只恢复带身份的会话。
- **tls13gm 握手状态机的八处收口**（由一轮结构化变异探测逐条实测）：
  - `SendEndOfEarlyData` 没有位置约束：服务器 Finished 之前调用会破坏那一侧的验签，`ClientFinished`
    之后调用会静默改变恢复主密钥（下一次恢复 binder 失败）。现在只允许在两者之间，其余位置报错；文档
    此前给的调用位置本身就是错的。
  - 服务端 `HandleClientHello` 在 ClientHello 进入 transcript 之后失败（binder 校验失败、`pre_shared_key`
    不是最后一个扩展等），phase 不变，接着调 `ServerFlight()` 仍然成功。现在失败即终态。
  - 服务端不回显客户端的 `legacy_session_id`（恒为空）。RFC 8446 §4.1.3 要求 MUST 回显，`crypto/tls`
    的客户端会以 "server did not echo the legacy session id" 中止。现在原样回显。
  - 空 PSK：`EncryptSessionTicket` 接受空 PSK，解析端也接受，服务端据此恢复并派生 0-RTT 密钥——空 PSK
    的早期密钥只取决于公开数据，代码里「非 nil 即可」的防护对空切片无效。现在签发、解析、恢复三处
    都拒绝。
  - 客户端不校验 HelloRetryRequest 的内容：要求一个客户端没提供的组、既无 key_share 又无 cookie 的
    HRR 都被接受；消息之后的尾随字节被吸进 transcript。现在按 RFC 8446 §4.1.4 校验。
  - `ClientFinished` 可以重复调用并返回另一条消息（对着已含第一条 Finished 的 transcript 重算），
    恢复主密钥就此与服务端对不上。现在重复调用返回同一条。
  - `HandleCertificate` 是唯一不校验消息类型的分步处理器。现在校验。
  - 多身份 PSK 的成本：每个身份对每把票据密钥做一次 AEAD 解密，塞满 64 KiB 的 ClientHello
    （1257 个身份、2 把密钥）实测约 2ms，是不带 PSK 时的约 20 倍。超过 16 个身份的提议整体退回完整握手。
- **quicgm `DecodePacketNumber` 对超出窗口的截断值不封闭**：fuzz 实测 `(15, 531, n=1)` 返回 275，落在
  期望值 16 的半窗之外。真实报文里截断值取自恰好 n 个字节，不会被触发；现在先按窗口取掩码。

### Added

- `cert/tlcp`（新子包）：`certtlcp.Options` + `certtlcp.BuildConfig`，见上。
- `smx509.ErrUnsupportedNameConstraint`、`smx509.CheckNameConstraintSupport`、`smx509.IsSM2WithSM3Signed`。
- `tls13gm.TicketBinding`、`(*tls13gm.ServerHandshaker).ServerName`。
- `tls13gm.ErrIncompleteHandshakeMessage`：`ReadHandshakeMessage` 在入参只是某条握手消息的开头（不足
  4 字节头部，或头部声明的正文未到齐）时返回的哨兵错误，用 `errors.Is` 匹配。它不表示协议违规，供
  传输层区分「等剩余部分」与「这条消息永远不可能合法」——声明长度超过每类型上限仍是普通错误，先于
  截断判断。quic-go fork 的握手重组依赖它，见上。
- `tls13gm.HandshakeSecrets.ClientEarlyTrafficSecret`：0-RTT 的原始流量密钥（client_early_traffic_secret），
  与 0-RTT 包密钥同时给出。TLS 记录层的用法是 `DeriveTrafficKeys` 加 `NewAEAD`，与握手级、应用级流量密钥
  的用法一致；此前的互通测试要自己重算密钥调度才能得到它。**行为变化**：这个密钥现在保留到
  `DiscardEarlyKeys`（与 0-RTT 包密钥同期清零），此前握手器派生出包密钥后立即清零、不对外保留。
- `(*tls13gm.ClientHandshaker).SendEndOfEarlyData`：TLS 记录层做 0-RTT 时，在服务器 Finished 之后发送
  EndOfEarlyData（RFC 8446 §4.2.10）并把消息记入 transcript（客户端 Finished 必须覆盖它，位置在两个
  Finished 之间）。QUIC 传输不携带 EOE（RFC 9001 §8.3），引擎此前没有任何客户端 EOE 支持，TLS 记录层
  无法与标准服务端完成 0-RTT——Tongsuo 互通实测：缺 EOE 时服务端在 early-data 阶段报 bad record mac
  后中止。仅被接受了 early_data 的握手接受；重复调用报错。
- **恢复 PSK 的派生 label 可以配置**（`ClientConfig.ResumptionPSKMode`、`ServerConfig.ResumptionPSKMode`）。
  默认值 `ResumptionPSKTongsuo` 保持原有行为——用 Tongsuo/BabaSSL 的 `"resumption"`，不是 RFC 8446 的
  `"res psk"`。要与遵循 RFC 的其他 RFC 8998 实现恢复会话，两端都设为 `ResumptionPSKRFC8446`；两端不一致时
  表现为 binder 校验失败。
- **Fuzz 目标 16 个**：`tls13gm`（握手消息、ClientHello 扩展、服务端处理 ClientHello 全路径、票据解密与
  明文解析）、`tlcp`（握手消息、CBC/GCM 记录解密、padding、SM2 密文长度）、`quicgm`（varint、包号重建、
  长短包头、CRYPTO 帧、头部保护）。`go test` 以种子语料运行；夜间工作流 `.github/workflows/fuzz.yml`
  对每个目标做 60 秒真实 fuzz。
- `sshca.ValidateKeyID`、`sshca.MaxKeyIDLength`（256）：证书 Key ID 的签发边界校验——OpenSSH 每次成功
  认证都把 Key ID 原样写进 auth.log，此前换行、ESC 序列、64 KiB 的 ID 都能入证。可见的 Unicode 照常
  放行，拒绝控制字符、行分隔符、双向控制与零宽字符。**行为变化**。
- `https.ClientOptions.AllowPlaintextRedirect`：允许跟随离开 `https` 的重定向（默认拒绝，见上）。
- `cert.ErrInsecureKeyPermissions`：私钥文件对组或其他用户可访问时文件加载器返回的错误
  （`errors.Is` 匹配）。
- `internal/keyfile`：私钥文件权限规则的唯一实现，`cert`、`https`、`tlcp` 的文件加载器共用。
- `keycrypt.MinPasswordLength`、`keycrypt.ErrPasswordTooShort`：加密口令的下限（12 字节）与低于下限时
  返回的错误，见 Breaking。
- **`keycrypt` 信封加密**（`keycrypt/envelope.go`，新文件）：主密钥环 `keycrypt.Keyring` 对任意数据做
  信封加密——每条密文带一把随机数据密钥，由主密钥经 HKDF 派生的密钥加密密钥包裹（AES-256-GCM 用
  HKDF-SHA256，SM4-GCM 用 HKDF-SM3）。环里第一把主密钥是当前密钥，其余只用于解密与被重新包裹，所以
  轮换主密钥不必解密任何数据：`Rewrap` 只换包裹层，数据密文原样保留。此前的 keycrypt 只能加密私钥
  落盘（PKCS#8 PBES2），数据库口令、通知渠道凭据这类数据没有可用的接口，各调用方只能自行实现。
  密文格式带版本与体制字节，主密钥标识取密钥加密密钥摘要的前 8 字节；解密失败只给三种哨兵错误
  （`ErrEnvelopeMalformed`、`ErrEnvelopeKeyUnknown`、`ErrEnvelopeDecrypt`），不区分是哪一层失败。
  `NewKeyring` 会清零入参的主密钥切片，与一次性加密函数“密钥用后即清”的约定一致，还要再用这把主
  密钥的调用方须先复制。导出项：`Cipher`、`CipherAES256GCM`、`CipherSM4GCM`、`KeyIDSize`、
  `EnvelopeTextPrefix`、`Keyring` 及其 `Seal`、`Open`、`Rewrap`、`NeedsRewrap`、`SealText`、`OpenText`、
  `CurrentKeyID`、`Cipher`、`Close`，`NewKeyring`、`GenerateMasterKey`、`EncodeEnvelope`、
  `DecodeEnvelope`、`Zero`，七个错误哨兵。
- [SECURITY.md](SECURITY.md)：私密漏洞上报渠道与响应目标。
- CI：`go mod tidy -diff`（根模块与 `quic-go/` 各查一次）；quic-go fork 的测试在 CI 上以 `-race` 运行
  （此前只在本地跑）；PR 上的 API diff（只报告不阻断，输出即破坏性变更清单的来源）；每周一次
  govulncheck；Dependabot（Go 依赖与 GitHub Actions）；所有 Action 钉到提交 SHA。

### Changed
- **`jwt` 包文档写明声明校验的三处宽松行为**（裁决事项 D10，2026-11-28；行为不变，保持 golang-jwt 默认）：
  带引号的数字时间戳被接受；`iat` 被解码但不与当前时间比较；载荷里重复的成员名按 `encoding/json` 取
  最后一个。三处都利用不了——没有签名密钥造不出这样的令牌；需要严格语义的部署自行预检载荷。新增
  测试对三个签名族逐一钉住这三处行为。
- **Go 指令基线 1.26.10 → 1.26.11**：GO-2026-6859（net/http）在 1.26.11 修复，govulncheck 以 go 指令为
  工具链基线。`quic-go/` 的 go 指令同步。
- **依赖升级**：gmsm v0.45.2 → v0.45.4、x/crypto v0.58.0 → v0.59.0、x/net v0.62.0 → v0.63.0
  （x/sys、x/term 随升）。
- **CI 工具钉版本并修正 gosec 的调用**：gosec v2.30.0 起对无法按路径解析的参数只打印 Skipping 并以 0
  退出——此前喂给它的是 import path，实际扫描 0 个文件而步骤保持绿色。现在喂目录，并断言 `Files:` 不为 0。
  golangci-lint v2.13.2 → v2.15.0（v2.13.2 在 Go 1.27 下无法工作，v2.15.0 在 1.26 与 1.27 下都是 0 告警）；
  staticcheck 钉 `2026.2.2`，govulncheck 钉 `v1.10.0`。
- **`TLS_SM4_CCM_SM3` 的文档写明它只是登记的标识符**：握手引擎只协商 `TLS_SM4_GCM_SM3`，只提供或只选择
  CCM 的一端会被拒绝（新增双向测试）。此前 `tls13gm` 和 `tls` 的文档把两个套件并列为已支持。
  `tls13gm` 的包文档同时列出了留给调用方的三类接口，以及不导出密钥调度各步的理由。
- **`smx509.Verify` 按叶子选择验证后端**：SM2 公钥且以 SM2-with-SM3 签名的叶子直接走 gmsm——标准库验不了
  这个签名，此前的尝试必然失败，只是多建一次链；其余链仍是先标准库、失败后 SM2 叶子回退 gmsm。
  哪些链能通过验证没有变化。
- **文档与实现脱节修正**：README（能力矩阵补 `aes`/`kdf`/`pwHash`/`jwt`/`jwks`/`cert/tlcp`、包结构、
  显式固定版本号、安全状态）；CONTRIBUTING（已知待办、API diff job、tag 安全）；`quic-go/PATCHES.md`
  （表头版本、补丁表、升级流程）；架构文档与根 `doc.go`。`keycrypt` 注明 PBES2 的 AES-256-GCM 方案不在
  RFC 8018 内、OpenSSL 既不能读也不能写（4.1.0 实测），互通范围限于 gmsm 系工具；`kmc.LocalKMC` 注明它
  返回明文私钥、仅限开发；`jwt` 注明导入该包即向 golang-jwt 的进程级注册表登记 `SM2SM3`。
- **互通矩阵新增 TLCP 章节**：与 Tongsuo 8.5.0 的 NTLS 互通验证通过——握手与应用数据回显，双向 × 4
  国密套件（SM2-with-SM3 SKE 签名、ECC CKE、ECDHE 强制客户端双证、密钥块与 Finished 全部字节级一致）。
  TLCP 仍保持「实验」定位（待第三方安全审计）。文档同步注明 Tongsuo CLI 的 NTLS 旗标约定
  （`-enable_ntls -ntls`、`-sign_cert` 槽位）——单独 `-ntls` 走通用状态机报 internal error 属旗标误用。
- **pwHash：`DefaultPBKDF2SM3Params` 迭代 200000 → 600000**（安全审计 M-6 闭环——对齐 OWASP 2023 PBKDF2-HMAC-SHA-256 ≥600000 档；SM3 实测 600k 单次派生 ≈200ms，与 Argon2id 缺省档在线校验成本同量级）。**兼容性**：PHC 串自描述参数——旧 200k 哈希仍可验证；按旧参数加密的静态载体（如 wasat mgmt bundle 文件流）需以新参数重加密（消费方 wasat 同批修订）。

## [0.1.2-4] - 2026-11-19

### Added

- **jwt：ES256 签发器（`NewES256`，RFC 7518 §3.4）**——ECDSA P-256 国际档非对称签发面，与 SM2SM3 同接口同语义（alg 混淆哨兵拒绝、exp 必填 + iss/aud 校验、sign-only / verify-only 半配置形态、Zeroize 尽力语义）；构造期按曲线参数拒绝非 P-256 键（含 SM2 曲线公钥与 P-384）。
- **jwks 包（新）**：RFC 7517 JWK/JWKSet 构建面——标准 P-256 → `crv:"P-256"` / `alg:"ES256"`（RFC 7518 §6.2.1 形态）；SM2 → `crv:"SM2"` / `alg:"SM2SM3"`（**pollux-go 约定值**：JOSE 族无已发布 RFC 定义 SM2 的 JWK 曲线标识，本包为唯一登记点）；kid 恒为 RFC 7638 指纹（EC 必选成员 crv/kty/x/y 字典序规范 JSON 的 SHA-256，base64url 无填充）；密钥生成不在此包（keycrypt generators 既有职责）。

## [0.1.1-0] - 2026-11-07

### Changed

- quic-go subtree 升级 v0.65.0（fork 分歧全部重放零冲突；详见 PATCHES.md v0.65.0 merge note）。依赖升级：gmsm v0.45.2、x/net v0.62.0。

## [0.1.2-3] - 2026-11-08

### Changed

- **Go 指令基线 1.26.9 → 1.26.10**：GO-2026-6809（crypto/x509 不信任被攻陷的中间证书）在 1.26.10 修复——本库证书验证面（smx509/tls13gm/tlcp 双证书/TLCP）直接消费 crypto/x509，下游以 go-version-file 或工具链取 1.26.10 即清零该 stdlib 漏洞（govulncheck 硬门禁基线）。quic-go subtree 的 go 指令同步。

## [0.1.2-2] - 2026-11-07

### Fixed

- **tlcp discardSession 跨连接误删**：客户端拒绝-resume 的清理对 sni/addr 身份键改为**条件删除**——仅当键仍指向被废弃会话（sessionID 比对）时才移除。并行连接共享同一 serverName 时，A 的清理不再误删 B 刚写入的新会话（此前损失一次重握手）。内置 LRU 在缓存锁内原子完成比对与删除（新增 `removeIfSession`）；自定义 SessionCache 经 Get 比对 + Put(nil) 尽力回退（窗口已文档化）。sessionId 键唯一归属、维持无条件删除。回归：身份守卫单元 + 引擎级跨连接场景 + 自定义缓存回退路径。

## [0.1.2-1] - 2026-11-07

### Fixed — 第四轮清单外发现收尾（三批并行 + 手工收尾）

- **tlcp**：`changeCipherSpec` 显式 destroyed 检查（错误可归因）；客户端拒绝 resume 后清空 sni/sessionId 双键缓存（死会话不再被提议至 24h 过期）；`VerifyClientCertIfGiven` 模式的 resume 同样重验缓存证书链（与强制模式语义对齐）；sessionCacheKey addr 分支加 `addr:` 前缀（与 sni/c:/s: 命名空间隔离统一）；`Conn` 全部公共方法（含 LocalAddr/RemoteAddr/Set*Deadline/ConnectionState/NetConn）补 nil 接收者守卫（typed-nil 接口陷阱防御收口）。
- **tls13gm**：`NewServerHandshakerWithConfig` 对 dcid/TransportParameters/NextProtos 深拷贝（与客户端构造器同批语义，切断调用方改写面）；新增 ServerHello `pre_shared_key` 扩展体逐字节 `{0x00,0x00}` 的 wire 锁定测试。
- **pwHash**：`Argon2idParams.Validate` 与解码侧补盐上限 64 KiB（与 PBKDF2 对齐，`kdf.ErrSaltTooLong` 可判别）；修正解码侧过时注释。
- **smx509（OCSP 非 SM2 路径与 SM2 对称）**：补内嵌响应者证书有效期窗校验（错误文案与 SM2 逐字一致）；补 ResponderID↔实际签名者绑定校验（byName 用 RawResponderName 对 RawSubject、byKey 按 CertID 哈希重算——比 RFC 6960 严格 SHA-1 收紧的裁决已注释）。构造错误不再 panic。

## [0.1.2-0] - 2026-11-07

### Breaking — 第四轮安全审计修复（2 P1 / 6 P2 / P3 批，四维度并行审计后执行）

- **[P1] `sm2.EnvelopeDecryptSM4` 畸形 nonce panic**：stdlib GCM `Open` 对 `len(nonce)!=12` panic 而非返回错误——攻击者仅需受害者公钥即可远程崩溃解密端点。已加长度守卫（统一不透明错误，不新增 oracle）。
- **[P1] 非 SM2 OCSP 委派响应者未强制 id-kp-OCSPSigning EKU**（继承 x/crypto 缺口）：持 CA 签发的任意普通叶子证书即可伪造对任意序列号签名有效的 Good/Revoked。验证路径现强制 EKU（镜像 SM2 路径）；撤销掩盖面封死。
- **[P2] GM 配置构造期校验 + hook 不再 panic**：`GMSM4GCM=true` 缺 `GMHandshakeConfig` 此前一条未认证 UDP Initial 即 panic 杀进程（服务端 run() 无 recover）。现 `validateGMConfig` 在 Listen/Dial fail-fast；hook 改返回错误，服务端构造失败按 CONNECTION_REFUSED 单连接拒绝（进程存活），客户端 Dial 直接报错。hook 另断言 QUIC v1（GM Initial keys 固定 v1 salt）。
- **[P2] peerParams 竞争收尾**：`SendDatagram`/`AddPath` 的 peerParams 读纳入 `peerParamsMutex`（0-RTT DialEarly 返回后 app goroutine vs EE 阶段写入）；顺带堵住 `supportsDatagrams` 参数未到达时的 nil-deref。
- **[P2] `ClientHandshaker.Zero()` 不再擦除调用方 Config 的 PSK**：构造时对 `ResumptionPSK/ResumptionIdentity` 真实拷贝（此前注释声称已拷贝、实为别名——缓存 PSK 复用会在旧连接 Close 后被静默清零，resumption 硬 abort）。`ClientSessionTicket()` 与 `GMOnClientSessionTicket` 入参补防御性拷贝。
- **[P2] tlcp `prepareCipherSpec` 纳锁**：staged 密钥字段写入与 `Close→destroy` 清零的数据竞争封堵；删除无读者的 version 字段。
- **[P2] tlcp `Conn.Write` 整调用原子**：并发 Write 不再在记录粒度交错（与 crypto/tls 语义对齐，doc 声明）；close_notify 不再切开在途 Write。
- **[P2] https `hybridConn.Close` 不被慢握手阻塞**：Close 锁外中断握手（此前阻塞至握手超时，`SetHandshakeTimeout(0)` 时永久阻塞——`http.Server.Close` 可被 Slowloris 挂死）。
- **ticket 布局 v0x04（破坏性）**：明文加签发时刻+有效期（AAD 认证）；解密侧超期 decline；客户端拒收 lifetime>604800 的 NST。旧 ticket 确定性失效。
- ** tls13gm**：`Transcript.ResetForHelloRetry` 短输入改返回 error（导出 API 不得静默 desync）；ServerHello 收紧（legacy_session_id 回显校验、selected_identity 越界拒、containsUint16List 奇数长度拒）；NST 顶替前擦除旧 RMS；`NewClientHandshakerWithConfig` 深拷贝（见上）。
- **sm4**：CBC PKCS7Unpad 常数时间化（消除填充 oracle 级时序）。
- **PBKDF2**：salt 上限 64 KiB（kdf/pwHash/smx509 三处统一，`kdf.MaxSaltLen`）；password string 副本限制文档化。
- **OCSP**：responseExtensions 未知 critical 拒（SM2/非 SM2 双路径）；ResponseNonce 重复拒（RFC 8954 exactly-once）。
- **双证书**：enc 侧 KU 三集统一（KeyEncipherment|DataEncipherment|KeyAgreement，`VerifyDualCertSignatures` 与 `cert.VerifyDualCertificate` 一致）。
- **tlcp 会话/mTLS**：SessionCache 键加角色前缀（c:/s:，跨角色不命中）；mTLS resume 必须携带缓存证书且重跑链验证（策略收紧绕过面封死）；服务端对客户端 enc 证书补链验证（`VerifyDualCertSignatures`，ClientAuth）——此前仅验 sign 证书；`Config` 双端 NextProtos 构造期校验（空名/超 255B/总量超 0xffff fail-fast）；`Config.Clone` 补拷 `SupportedSignatureAlgorithms`；destroy 后 halfConn 不再明文回退（返回错误）。
- **https**：`NewTLCPTransport` ctx 无 deadline 时补默认 10s 握手上界；watchdog typed-nil panic 修复。

### Fixed — 第四轮杂项

- quicgm `Conn.SessionTicket` 既有拷贝语义与 #3 的 getter 拷贝对齐；`HandleMessage` 的 NST 回调改锁外投递（每 NST 恰好一次，回调可安全调用加锁方法）；key-update 试开改常驻预构建下一 phase 密钥材料（垃圾包试开零派生，消除 CPU 放大面）；`GMOnClientSessionTicket` doc 更新；GM 模式 `GetConfigForClient` 不支持的语义文档化。

## [0.1.0-0] - 2026-11-07

### Breaking — API 面破坏性收口（默认破坏性策略首批执行）

- **Deprecated 项删除（零生产调用或替身为超集，经只读评估逐项裁决）**：`smx509.ParseOCSPResponse`（不验签旧名 shim，替身 `ParseOCSPResponseUnverified` 在调用点显式安全取舍）；`tls.TLS_SM2_GCM_SM3`（0x00C6 误名 alias，RFC 8998 为 TLS_SM4_GCM_SM3）；`sm2.SM2SignerOption`（强制 forceGMSign 特例，替身 `NewSM2SignerOption(true, uid)`）；`tls13gm.NewClientHandshaker`（硬编码 InsecureSkipVerify 且参数被忽略的安全陷阱）与 `NewServerHandshaker`（无法携带 QUIC transport params）——替身均为 `New*HandshakerWithConfig`。
- **sm4 CFB/ECB 整体移除**：`NewCFBEncrypter`/`NewCFBDecrypter`/`ModeCFB`/`ModeECB` 及 `Encrypt`/`Decrypt` 分派分支与文档——无认证/无语义安全的模式不留功能面，`NewGCM` 为推荐路径；ECB 规范 KAT 由既有单块向量用例覆盖，无测试资产损失。
- **tlcp no-op 启用面删除**：`Enable`/`Disable`/`BuildClientConfig`/`BuildServerConfig`/`ErrTLCPNotSupported`——向 stdlib `crypto/tls.Config.CipherSuites` 追加国密 ID 会被静默丢弃，`Enable` 是保证无效的 no-op 并制造「已启用 TLCP」的安全错觉；Build* 产物同样不能用于 TLCP 且零调用。
- **`smx509.VerifyDualCerts` 升级为真验签并改名 `VerifyDualCertSignatures(signCert, encCert, VerifyOptions)`**：原名仅做配对结构检查（同 issuer/subject/KU），"Verify" 命名下调用者易把结构检查当验签——签名验证缺失即双证书体系核心防线缺席。现先配对约束检查、再经 `Verify` 对两证分别做链+签名验证；`tlcp.VerifyDualCertPair` 签名随动为 `(pair, smx509.VerifyOptions)` 并委托；`tlcp.ValidateDualCertPair`（纯结构检查）doc 加硬警示。
- **`smx509.SignatureAlgorithmForPrivateKey` 改为 `(x509.SignatureAlgorithm, error)`**：SM2 返回 `(Unknown, nil)`（交由签名后端默认 SM2WithSM3）与「不支持」（非 nil error，包装 `x509.ErrUnsupportedAlgorithm`）从此可区分。
- **`tls13gm.handshakeMessage` 接口导出为 `HandshakeMessage`**：`MarshalHandshakeMessage` 的参数类型此前在导出签名里不可命名。
- **`https.ListenAndServeTLSNat` 改名 `ListenAndServeIntlTLS`**："Nat" 读作 national 的误导（函数用国际 stdlib TLS；国密路径是 `ListenAndServeTLCP`），选错即国密合规场景静默降级。
- **`jwt.SetAudience` 加入 `Signer`/`SignerVerifier` 导出接口**：此前只存在于未导出具体类型上，经 `NewHS256`/`NewSM2SM3` 返回值不可达——aud 强制校验功能事实上对外缺席。

### Added — TLCP ALPN 协商(RFC 7301)

- **tlcp `Config.NextProtos`**:客户端非空时在 ClientHello 提议 ALPN 扩展,服务端按「客户端提议 ∩ 本地偏好」选择(客户端优先序,对齐 tls13gm 的 client-preference;任一侧未配置或客户端未提议时不选择、不报错——stdlib `negotiateALPN` 对空列表返回 `("", nil)`,服务端未配置时若采纳客户端首个提议会把操作者从未配置的协议"协商"成真,故不采纳;两侧都配置但无交集时服务端中止,错误文本含 no_application_protocol,alert 走引擎通用 handshake_failure(40)——引擎 alert 词表尚无 120 号,新增属协议面变更,注释已裁决)。协议名校验对齐 stdlib `makeClientHello`(空名/超 255 字节 → invalid NextProtos value,总长超 0xffff → values too large,构造 ClientHello 时报错而非 marshal 深处 panic);`Config.Clone` 同步深拷贝;新增 `Conn.NegotiatedProtocol()`(命名对齐 tls13gm Handshaker,取值与 `ConnectionState().NegotiatedProtocol` 一致);客户端 ALPN 信任门语义不变(服务端选择必须落在提议列表内),resume 的 ServerHello 照常回传选中协议(stdlib TLS 1.2 同姿态)。NextProtos 为空时 wire 行为与此前逐字节一致(不提议 ALPN 扩展)。覆盖:提议+选中/无提议/服务端静默不采纳/wire 往返与非法值/resume 回传(`tlcp/alpn_test.go`),信任门"未提议列表"负例保留于 `tlcp/alpn_gate_test.go`

### Fixed — GM 0-RTT 数据竞争修复(上游 quic-go#4303 同源)

v0.5.1 的 main CI(Go 1.26.9 race)暴露真实数据竞争,PR 检查未触发、本地 Go 1.27.2 未触发——GM 事件时序放大了窗口。根因属上游 quic-go v0.64.0(issue #4303,上游至今未修):DialEarly 早返回后 app 开 0-RTT 流,`newFlowController` 读 `peerParams` 与连接 goroutine 处理 EE 写并发;第二处为 `streamsMap.supportsResetStreamAt`(构造闭包读 vs `HandleTransportParameters` 写)。fork 修复:`peerParams` 专用 RWMutex(app 侧读 RLock、连接侧写 Lock,连接内读保持无锁)、`supportsResetStreamAt` 改 `atomic.Bool`;PATCHES.md 已记录为上游核心文件分歧,上游若修将优先采用其实现。验证:Test0RTT* -race 20 次压力全绿 + fork 全量 + CI 复跑。

- **tlcp `HandshakeContext` 支持中途取消（stdlib 同模型）**：此前仅在入口检查一次 ctx、中途不可取消（下游只能以整体 SetDeadline 兜底防 goroutine/fd 泄漏）。现以 `context.AfterFunc` 在实际握手分支注册 conn 关闭（与 crypto/tls 的 handshakeContext 同构），取消即时生效并返回 ctx.Err()；`Handshake()` 语义零变化。`DialContext` 握手阶段改走 `HandshakeContext(ctx)`，「Context 后缀」名实相符——conn deadline 传播保留为数据面兜底。

## [v0.5.1] - 2026-10-18

> 以下 v0.1.0–v0.5.2 / v0.61.0–v0.64.0 条目属旧世系，仅作历史记录保留——对应标签已移除。

### Added — 第三轮安全审查遗留项收尾(5 项功能/加固)

- **tls13 `CipherSuites` 选项**:`ServerOptions/ClientOptions.CipherSuites` 可选限定 TLS 1.3 套件偏好(三个套件均 AEAD;空=stdlib 默认序)。非 TLS 1.3 套件 ID 报错——Min=Max=TLS1.3 下它们只会静默清空偏好集
- **https 会话票据控制**:`ServerOptions.SessionTicketKeys`(32 字节键,配置期校验——stdlib SetSessionTicketKeys 对错误长度直接 panic;多实例部署共享票据键,替代每进程 24h 独立轮换)与 `DisableSessionTickets`(合规禁恢复)
- **smx509 传统 PEM DES 策略门**:传统 Proc-Type/DEK-Info 信封的 DES-CBC(56 位)/DES-EDE3-CBC 默认拒绝,`DecryptPEMPrivateKey(DER)WithOptions + DecryptOptions.AllowLegacyDESPEM` 显式 opt-in(合规姿态可整体禁用;AES-CBC 传统信封不在此列——MD5 KDF 是整个遗留格式固有的,非可选密码)。原两函数保持签名、策略变严
- **tls13gm CCM 构造器标注**:文档明确 EXPERIMENTAL/NOT WIRED TO NEGOTIATION——无套件常量、无握手路径、无 Tongsuo 互通测试;接线前任何使用它的套件应视为不可互通
- **tlcp `configToNative` 套件校验**:垃圾/非 TLCP 套件 ID(如 stdlib 套件)此前静默入引擎、只在握手深处模糊失败,现入口即拒(套件校验不再依赖要求叶子证书的 `Validate()`);静态 ECC 套件常量与 `LegacyCipherSuites` 补无前向保密警告(遗留互通仍刻意保留)

### Fixed — 第三轮安全审查 P2 低危批(12 项 LOW 修复 + 8 项 INFO 修复;清单由 3 路并行审查重建)

**LOW 修复:**
- **[fork] 0-RTT opener/sealer 每包重建缺陷**:此前每次 Get 都新建,opener 的 `highestRcvdPN` 逐包归零——截断包号按零基线解码,重建的头与 AEAD AAD 失配,对端包号跨 2 字节 epoch 后 0-RTT 包静默解密失败(上游同样缓存)。现缓存实例并在全部弃钥位点/Close 释放;跨 epoch 包号重建有回归锁定
- **[fork] prevRcvKM 终身保留**:对齐上游 startKeyDropTimer——两个密钥更新提交点(对端发起/本端更新被证实)启动 3×PTO(近似)过期,到期在 Open 入口丢弃(RFC 9001 §6.1),收敛前向保密损失与迟到包回放面
- **[quicgm] anti-replay 缓存无界增长**:进程内缓存增加容量上限(默认 2^20,`NewAntiReplayCacheWithCap` 可调),满时 fail-safe 拒新 0-RTT(恢复仍走 1-RTT)——此前长窗口配置下高恢复量或攻击者重放大量合法票据可耗尽内存
- **[fork] 密钥材料擦除**:rollKeys 擦除被替换的滚动 traffic secret(tls13gm 新导出 `ZeroBytes` 包装,供独立模块的 fork 绕过 internal/ 可见性);Close 擦除已采集 resumption PSK/identity。注意 1-RTT AEAD 不在 Close 自动擦除——拆除路径要在其后用 1-RTT 密钥封 CONNECTION_CLOSE(实测回归后回退,`gmUpdatableAEAD.Zero` 保留给确知不再发包的所有者显式调用)
- **[fork] Initial/Handshake/0-RTT opener 无完整性上限**:`gmLongOpener` 计入 AEAD 认证失败,达 SM4-GCM 上限返回 AEADLimitReached(RFC 9001 §6.6)——此前仅 1-RTT 有界,攻击者可用垃圾包无界消耗解密 CPU
- **[sshca] 密钥类型白名单**:`AllowedKeyTypes`(默认 ed25519/ecdsa/rsa≥2048,可整体替换)同时约束 CA 密钥与被签公钥——此前任意 `ssh.PublicKey` 原样入证,CA 会为 ssh-dss 等弱类型背书
- **[sshca] 扩展白名单**:host 证书拒绝一切请求扩展(PROTOCOL.certkeys 明确禁止;此前原样拷贝),user 证书扩展名必须落在 permit-* 白名单——与 critical option 同样的签发/验证对称白名单
- **[tlcp] 客户端 ALPN 信任门**:客户端从不提议 ALPN,恶意服务器此前可让 `ConnectionState().NegotiatedProtocol` 报告任意未协商协议;现按提议列表校验(与 tls13gm 已修的 ALPN 信任族同类),恶意 ServerHello 注入有 pipe 级回归锁定
- **[tlcp] 空套件回退对齐 DefaultCipherSuites**:engine 级空 cipherSuites 此前回退到 static-ECC(无 PFS)+CBC 套件,与包级默认安全姿态矛盾——直接构造 tlcpEngineConfig 的调用方会静默降级
- **[https] 标准 TLS 密码套件白名单**:显式 CipherSuites 列表(服务端/客户端)必须是 AEAD+PFS;CBC/3DES/RSA 密钥交换报错。共享字段中的 GM 套件 ID(hybrid 模式)剔除而非报错;全 GM 列表回落 stdlib 默认组
- **[kdf] PBKDF2 拒绝空盐**:空盐使派生跨用户确定、彩虹表抵抗整体失效(pwHash 的 8 字节下限既有不变;RFC 2898 向量的 4 字节盐仍合法)
- **[tls13gm] 票据明文擦除**:解密循环内解析失败与非保留命中的整套明文(含另一把有效 PSK)即刻擦除——此前 decline/TEK 轮换场景裸 PSK 留在堆上

**INFO 修复:** tls13gm 密钥调度局部变量擦除(ECDHE 共享密钥/early secret/finished key/verify data/binder 派生链,13 处 defer);`ticket_age_add` 改由 tls13gm 内部随机生成(`NewSessionTicket(With Data)` 签名变更,fork 调用方同步);key_share/ALPN/cookie 解析与编解码严格化(trailing 字节拒绝、>65535 cookie 报错、ALPN 名字 1-255 字节校验);sshca 序列号生成 fail-closed(取消熵故障时的时间戳回退);sshca 有效期校验 60s 时钟偏差容忍(CertChecker.Clock 垫片);https NewTLS13Client 补齐与 NewClient 一致的 fail-closed 信任门;tlcp CKE 解密失败错误统一(消除格式预言机);quicgm 负值传输参数拒绝 + `ObfuscatedTicketAge` 帮助函数(直传 harvested ageAdd 会令服务端年龄门失效);fork NextEvent 弹出槽清零

**上游阻塞(注释归档,待 gmsm 暴露擦除接口):** tlcp MQV 临时标量、SM4 密钥编排均无法从外部擦除(gmsm ecdh/AEAD 封装)。**经上游对照撤销:** fork numRcvd 提交包计数(与上游 v0.64.0 行为一致,非缺陷)。**遗留未修(功能项):** https 会话票据键轮换钩子、smx509 传统 PEM 弱密码策略开关、tls13 CipherSuites 选项、tls13gm CCM 构造器标注、tlcp 静态 ECC 套件协商面

### Fixed — 第三轮安全审查收尾:M7 Retry 互操作 + M6 gmsm 上游同步缺口实证

- **[中] GM QUIC Retry 互操作**(fork `GMCryptoSetup.ChangeConnectionID`,M7):此前为 no-op——收到 Retry 的 GM 连接双方向仍用**原 DCID** 派生的 Initial 密钥封解密,post-Retry 包永远打不开(RFC 9001 §5.2 要求按新 DCID 重推 Initial secrets)。现按新 DCID 重推双向密钥(`reinitInitialKeys`);派生失败 panic(接口无错误返回,对齐上游 32 字节 DCID "不可能失败"不变量)。回归测试 `gm_retry_test.go` 三断言:新密钥可解、旧密钥不可解、独立推导的 ClientInitialKeys 交叉验证
- **M6 gmsm 上游同步缺口草稿**(`docs/security/gmsm-upstream-stdlib-sync.md`,未对外提交):两处缺口均已在 gmsm v0.45.0(当前最新)上实证复现——(1) **excluded IP 名称约束可被静默绕过**:smx509 遗漏 stdlib CL 787220(golang/go#79833,Go 1.27 已修)的 host-bit 归一化,host-bits 非零约束 + 一条邻居槽位约束即令二分查找跳过真正匹配项,stdlib 拒绝的链 smx509 放行;(2) `parseRFC2821Mailbox` 缺 stdlib 后续硬化(域内 `@` 等被 gmsm 接受、stdlib 拒绝)。pollux-go 侧不做 fork 补丁,依赖上游修复;依赖 IP 名称约束做隔离的部署在修复前不应将 GM 校验路径作为唯一防线

### Fixed/Added — M11/M12:票据携带传输参数,0-RTT 全链路补全(DialEarly 真正可用)

- **tls13gm 会话票据 v0x03**:票据明文新增不透明应用数据区(`psk ‖ be32(ageAdd) ‖ appData ‖ be32(len)`),`EncryptSessionTicketWithData`/`DecryptSessionTicketWithData` 新导出变体(旧签名保留为包装);解密循环改为与注释一致的 keep-FIRST(修复 L5:teks 新者在前,首个命中即最新密钥);同轮修复旧"bad version"测试硬编码 0x03 的自指问题
- **M11 客户端参数恢复**:fork `StartHandshake` 按上游契约——0-RTT 密钥与已存服务端参数**同时**具备才发 `EventRestoredTransportParameters`(连接层恢复流控限额并释放 DialEarly 早返回通道;该事件此前从不发出,DialEarly 实际等到握手完成);缺参数时按 crypto/tls 语义弃置 0-RTT 密钥(降级 1-RTT)
- **M12 服务端 ValidFor0RTT 准入门**:票据内保存的传输参数不满足当前参数的 `ValidFor0RTT`(如服务端缩限后)或票据无参数 → 拒 0-RTT(丢弃早密钥,EE 不回显 early_data),PSK 恢复继续——修复服务端缩限后 0-RTT 触发 FLOW_CONTROL_ERROR 断连
- **票据采集链路扩容**:fork `GMOnClientSessionTicket` 回调与服务端 `GetSessionTicket` 均携带服务端传输参数;quicgm `Conn.SessionTicket()` 返回 4 元组(新增 serverParams,破坏性签名变更),`ClientConfig.ResumptionAppData` 必填校验(EarlyData 缺它直接报错,对齐 crypto/tls"无已存参数不做 0-RTT")
- 回归测试:票据数据往返/TEK 轮换窗口/恢复事件/缺参数降级/参数变更拒 0-RTT(含同票据同参数对照组)

### Fixed/Added — 第三轮安全审查 P1(协议一致性 + GM QUIC 与上游契约对齐)

- **GM ALPN(RFC 9001 §8.1)**:tls13gm 新增 `NextProtos`(ClientConfig/ServerConfig)+ ALPN 扩展编解码与协商——客户端按 crypto/tls 偏好策略(客户端顺序)选择、服务端 EE 回显；三重 fail-closed:双方配置但无交集→服务端中止(no_application_protocol 语义)、客户端提供但服务端未回显→客户端中止、服务端选择未提供协议→客户端中止。quicgm 的 `ServerConfig/ClientConfig.NextProtos` 变为**必填**(Listen/Dial 空列表报错,对齐 `quic/` Route A);fork ConnectionState 暴露 `NegotiatedProtocol`
- **M3 HRR×PSK 三缺陷**(tls13gm):HRR 后清除 CH1 派生的 0-RTT 密钥并撤回 early_data 提议(RFC 8446 §4.2.10,CH2 不再携带 early_data);CH2 binder 现按 §4.2.11.2 覆盖 `message_hash(CH1)‖HRR‖Truncate(CH2)` 前缀(此前必与 Tongsuo/OpenSSL 失配)——回归测试按 RFC 独立重算锁定
- **M10 0-RTT 拒绝照会**:客户端 0-RTT 被拒(EE 无 early_data)或收到 HRR 时,GMCryptoSetup 发出 `EventDiscard0RTTKeys` 并丢弃 0-RTT 密钥——连接层重置 0-RTT 流、应用收到 `Err0RTTRejected`(此前静默 1-RTT 补送,DialEarly 的拒绝语义从未生效;zero_rtt 测试已按真实契约更新)
- **M9 Allow0RTT 接线**:`NewGMCryptoSetupServer` 接收 quic 级 `Allow0RTT` 并 AND 进 tls13gm 的 AllowEarlyData;quicgm Listen 按自身 0-RTT 策略(AntiReplay 必需)设置该开关——GM 连接不再绕过传输级 0-RTT 准入
- **M13 服务端 1-RTT opener 时序**:`Get1RTTOpener` 在服务端消费并验证客户端 Finished 之前返回 ErrKeysNotYetAvailable(早到 1-RTT 包缓冲重放),恢复上游"handshakeComplete ⇒ 对端已认证"不变量
- **L1 顺带修复**:客户端 EE 的 early_data 接受增加 `pskMode` 门(恶意服务器对非 PSK 握手谎报 0-RTT 接受的 visibility lie 面闭合)
- 剩余待办:M11/M12(票据携带传输参数 + EventRestoredTransportParameters/ValidFor0RTT,DialEarly 早返回)、M7(Retry/ChangeConnectionID)、M6(向 gmsm 上游报 IP 名称约束同步)

### Fixed — 第三轮全量安全审查(3 高危 + 2 中危 + fork 密钥更新缺陷)

- **[高] tls13gm 0-RTT 全零 PSK 注入**：PSK 票据解密失败被拒（降级全握手）后，0-RTT 接受块此前仍以 nil PSK 调用 acceptor 并派生 early keys——`DeriveEarlySecret(nil)` 走全零 IKM 公开路径，任何攻击者可用伪造票据 + early_data 扩展自行推导 0-RTT 密钥，注入被服务端解密并投递的"0-RTT 数据"。现要求 binder 验证通过的 PSK（非 nil）才会触发 acceptor 与派生；quicgm 的 acceptor 增加纵深 nil-psk 拒绝（回归测试锁定双路径）
- **[高] 主机名校验静默跳过缺陷族**：`tlcp` 引擎新增 crypto/tls 同款握手守卫——空 ServerName 且未显式 InsecureSkipVerify 时拒绝握手（此前空 DNSName 使 smx509 跳过主机名匹配，"配了根 CA 漏填 ServerName"退化为只验链不验域名，同根 CA 下任意域名证书均被接受）；`tls13gm` 客户端构造器要求 Roots 模式下 ServerName 非空；`https` 的 TLCP 传输从 URL host 回填 ServerName（对齐 net/http 标准路径行为）
- **[高] quic-go fork GM 密钥更新结构性缺陷**：`gmUpdatableAEAD.Open()` 相位失配分支按上游 v0.64.0 结构重写——本端发起更新后对端旧相位迟到包改用 prevRcvKM 解密且不再推进相位（旧逻辑每个迟到包都再 roll 一次，相位永久失步直至断连）；疑似更新包先用 next 密钥试解，RFC 9001 §6.1 "too quickly" 检查移到 AEAD 认证之后（单个损坏包不再确定性拆连接，改为计入完整性上限）。连带修复 `rollKeys` 的 `keyPhase ^= 1` 枚举翻转缺陷：iota 布局 `KeyPhaseUndefined=0/Zero=1/One=2` 下首次更新后相位变 Undefined、wire 相位位恒为 0——**GM 密钥更新自 v0.62 事件枚举适配以来实际从未可用**；新增 `gm_updatable_test.go` 四场景锁定（该文件此前零测试覆盖）
- **[中] https 标准 TLS 服务端 mTLS 门**：`TLSClientAuth` ≥ VerifyClientCertIfGiven 但未配 `ClientCAs` 时报错，不再静默回退系统根（否则任何公共 CA 签发的客户端证书都能通过 mTLS）；对齐 tlcp/tls13 路径已有的 fail-closed 门
- **[中] sshca 有效期上限守卫**：`NewCertificateSigner`/`NewAuthority` 拒绝 `maxDuration <= 0`（零值使 SignCertificate 的上限守卫整体短路，配合 ValidBefore=MaxInt64 可签出约 2262 年证书）
- CI：新增 quic-go fork 模块测试 job（fork 为独立模块，此前被根 `./...` 与全部 lint/安全门禁排除，GM 测试套件仅在本地运行）
- README：安全状态一节明示 Route C（quicgm）当前仅源码形态可用——根 `go.mod` 的 `replace` 不随发布生效，下游 `go get` 会解析到无 GM 补丁的上游 quic-go（fail-closed 编译失败，非静默降级）；fork 独立模块发布待决策
- `tls13.ClientConfig` 补充信任模型文档：RootCAs 为空且未跳过验证时走系统根，系刻意保留的 crypto/tls 语义（quic 包装依赖之）；不引入 https 式严格门

### Changed — 依赖第二轮刷新 + quic-go v0.64.0

- vendored quic-go fork：subtree 升级到上游 **v0.64.0**（跨 v0.63/v0.64 两个 minor，174 文件）。合并基线自上次修复后表现正确——仅 `config.go` 一处真实冲突（上游删除 `initialPacketSize` 归一化块、回退逻辑移至连接层；保留 fork 的 `cfg := / copyGMConfigFields` 包装）。GM 适配一处：`gmUpdatableAEAD.shouldInitiateKeyUpdate` 改读 `keyUpdateInterval.Load()`（上游删除了 `protocol.KeyUpdateInterval` 常量），同时修复既有偏差——`SetKeyUpdateInterval` 此前对 GM 连接不生效。随版新增：`ErrStreamClosed`、`InitialPacketSize=0` 运行时 1280→1200 回退语义
- 依赖：`emmansun/gmsm` v0.44.1→**v0.45.0**（RISC-V/LoongArch 向量加速、smx509 对齐 1.26 stdlib 基线、pkcs7 越界读修复；SM2/ecdh 无 API 变化，GM 核心包 race 全绿复核，枚举守卫继续成立）、`x/crypto` v0.58.0、`x/net` v0.61.0、`x/sys`/`x/sync` 等随升；fork 依赖同步（gmsm v0.45、go 指令对齐 1.26.6）

### Changed — 依赖升级与 Go 1.26 加解密适配（破坏性 API，无向后兼容）

- vendored quic-go fork：subtree 升级到上游 **v0.62.0**（根模块 require 同步 v0.62.0）。适配上游事件枚举拆分：`GMCryptoSetup` 按 0-RTT/Handshake/1-RTT 三级分别发出读密钥事件；服务端 `EventReceived1RTTReadKeys` 推迟到客户端 Finished 验证后（对齐 crypto/tls 语义，避免提前 `Finish` Handshake CRYPTO 流）。上游同版本带来的改进随之生效：`errors.AsType`、流优先级调度（RFC 9218）、`dropEncryptionLevel` 简化、pre-Go1.26 构建标签清理。注意：v0.60→v0.61 曾手工同步导致本次 subtree 合并基线偏旧，17 个 fork 零增量文件的冲突已逐一验证取上游侧，此后合并基线恢复正常（见 quic-go/PATCHES.md）

- 依赖：`emmansun/gmsm` v0.44.0→v0.44.1、`golang.org/x/crypto` v0.54.0→v0.57.0、`stretchr/testify` v1.11.1→v1.12.1（间接 `x/net`/`x/sys` 随升；vendored quic-go fork 不变）
- `tls13gm`：`GenerateCurveSM2KeyPair` **去掉 `io.Reader` 参数**——对齐 Go 1.26 随机数硬化语义（`crypto/ecdh.Curve.GenerateKey` 等已忽略调用方 reader），临时密钥恒取 `crypto/rand`
- `tls13gm`：`CurveSM2ECDHE` 内部从废弃的 `elliptic.Curve.ScalarMult` 手工裸乘迁移到 gmsm `ecdh`（`crypto/ecdh` 的 SM2 等价实现，常数时间点运算）：私钥标量校验 [1, N-1]、对端点在曲线校验、无穷远点拒绝、输出定长 32 字节；行为等价（KAT/互通测试不变）
- `tls13gm`：`DeriveEarlySecret` 返回 `([]byte, error)`（随 `sm3.HKDFExtract` 签名变化级联）
- `sm3`：HKDF 构造从 `golang.org/x/crypto/hkdf` 迁移到标准库 `crypto/hkdf`（Go 1.25+）；`HKDFExtract` 返回 `([]byte, error)`。`GODEBUG=fips140=only` 下按标准库语义 fail-closed（拒绝在 FIPS-only 进程内做 SM3 派生）
- `kdf`：PBKDF2 从 `golang.org/x/crypto/pbkdf2` 迁移到标准库 `crypto/pbkdf2`（Go 1.24+），导出签名不变
- `smx509`：PBES2 解密同迁标准库 `crypto/pbkdf2`；新增攻击者可控 PBKDF2 迭代次数上界（10,000,000，对齐 `kdf` 包 `maxIteration` 的 CPU 耗尽防护，此前仅有下界）
- 已核验（Go 1.27.1 实测）：smx509 枚举守卫共享前缀仍然准确（SignatureAlgorithm≤16 / PublicKeyAlgorithm≤4 / ExtKeyUsage≤13），stdlib ML-DSA 值冲突防护不变

### Changed — Go 1.26 适配收尾（SA1019 门禁实装 + PQ 密钥交换）

- `https`：标准 TLS 路径的 `CurvePreferences` 白名单加入 `X25519MLKEM768`/`SecP256r1MLKEM768`——显式列表会整体替换 stdlib 默认组，旧列表 `[X25519, P256]` 等于悄悄退出 Go 1.24/1.26 起默认开启的抗量子混合密钥交换；经典组保留为协商回落
- `https`：SM2 私钥/证书匹配校验改用 `sm2.Equal`（曲线身份优先 + 参数回落，防跨曲线坐标碰撞），去除废弃的 `ecdsa.PublicKey.X/Y` 直接访问
- 门禁：`.golangci.yml` 中 staticcheck 的 `SA1019`（废弃 API）从全局禁用改为**启用** + 路径级豁免（仅 `sm2/` 原始点运算与测试文件）——Go 1.26 新废弃面（如 ecdsa big.Int 字段）今后在提交时即被拦截，非豁免包引入废弃用法将 fail CI（已用金丝雀验证门禁生效）；CI golangci-lint v2.13.1→v2.13.2

### Changed — 依赖与 CI 全面刷新

- 依赖：`x/net` v0.59.0（根+fork）；fork 开发依赖 `go.uber.org/mock` v0.5.2→v0.6.0、`gcassert`/`x/tools` 随升，fork 对 pollux-go 的 require 对齐已发布版本（本地仍由 replace 覆盖）
- CI：`actions/checkout` v5→v6、`actions/setup-go` v6→v7（已核验 v6 的破坏性变更同时存在于 v5.1 回移版，v7 仅 ESM 内部迁移，输入面不变）
- CI：新增 **govulncheck** 步骤（Go 漏洞库可达性扫描）——本地预跑根+fork 均 0 可达漏洞（唯一模块级通告 GO-2026-5932 为 x/crypto/openpgp 弃用提示，无人导入、无修复版本、不影响门禁）

## [v0.5.0] - 2026-08-22

> 本版本为**破坏性安全加固版本**：对全库进行对抗性 Go 最佳实践审查后，根治全部 High/Medium 缺陷及配套 Low/Info 项。多处公共 API 有破坏性变更（见文末清单）。

### Fixed — 第三轮对抗性审查（5 项 High）

- `https`：HybridListener.Accept 对客户端可触发错误（连上即断/明文字节/握手失败）直接返回，而 `http.Server.Serve` 对非临时 Accept 错误会退出整个服务循环——**单个 TCP 包即可永久杀死 Hybrid 服务器**。根治：重写为惰性连接（对齐 `crypto/tls.Listener` 语义），Accept 零 I/O、永不因客户端行为失败，嗅探+握手推迟到首次 Read/Write，慢速客户端不再占用 accept 循环
- `tlcp`：握手消息 3 字节长度无上限——恶意对端每连接可驻留 ~16MB。对齐 crypto/tls：非证书消息 16KB、Certificate 128KB 硬上限
- `tlcp`：Listener.Accept 同步握手且无 deadline——单个不发数据的连接永久阻塞全部后续连接。改为惰性握手；`DialWithDialer` 的 Timeout 现在也约束握手；新增 `DialContext`
- `tlcp`：客户端 Finished 校验失败泄露期望 verify_data（master_secret 派生材料）——与服务端既有反 oracle 策略对齐
- `sshca`：maxDuration 检查被 uint64 溢出精确绕过（delta=2^55 时乘积≡0），可签出 ~10^12 年有效期 SSH 证书。全 uint64 域比较 + int64 范围守卫

### Fixed — 第三轮对抗性审查（Medium）

- `tlcp`：加密 alert 记录此前按密文解析（CCS 后的 close_notify 被误报为错误而非 `io.EOF`）→ 先解密后解析，close_notify 映射 io.EOF；Read 路径补读锁满足 `net.Conn` 并发契约；Close 的 close_notify 写入有界化（5s deadline，任何传输不再挂起）；CBC 填充校验整体移植 crypto/tls 常量时间算法（定长扫描、统一错误、MAC 时间均衡）；会话恢复从不可达死代码接线为可用功能（`Config.SessionCache` + 导出 API + 24h 过期）；握手失败发送 fatal alert；每条记录校验版本字节；`Close` 清零 halfConn 密钥
- `tls13gm`：客户端在服务端拒绝 PSK 时按 RFC 8446 §7.1 用全零重算 early secret（此前任何票据被拒都导致硬失败）；服务端票据解密失败优雅降级继续完全握手（§4.2.11）；`Zero()` 补 ECDHE 临时私钥清零（PFS 兜底）；pinning 模式（nil Roots + 回调）真正可用；线上中间证书参与链构建；服务端补 phase guard + 双端 Failed 终态（transcript 中途失败拒绝重试）；ECDHE 标量副本/票据明文 PSK/binder 失败路径密钥全部用后清零；扩展列表解析 fail-closed
- `quicgm`：`Listen` 的 ctx 真正传播取消；packet protector 构造时快照密钥（解除与 `Handshaker.Zero()` 的共享别名竞争）；`Conn.Close` 清零复用材料；防重放缓存按到期分桶（`Check` 摊还 O(1)，消除持锁全量扫描延迟尖峰）
- `smx509`：`copyCertFields` 三条静默跳过路径全部可观测（skipped 列表 + `CopyFieldDriftHook`），CRL 签发前断言撤销条目数一致（fail-closed 阻止"空名单 CRL"）；`mapEnumField` 重做 fail-closed 并补 ExtKeyUsage 守卫；OCSP ResponderID 补 ASN.1 Class 校验；`ToSMX509Certificate` 补 stdlib 回退；新增 `IsSM3CertID`（SM3 响应的 IssuerHash 谎报问题的显式判别）
- `crl`：标准 CA 路径 nil key panic（落在无 recover 的后台 goroutine 即崩进程）、`opts==nil` panic、`GetCRLNumber` 截断全部修复；fanout 全部子生成器停止后自动退出（停机泄漏）
- `https`：Transport 补 TLSHandshakeTimeout/IdleConnTimeout/ResponseHeaderTimeout；TLCP 拨号真传播 ctx 取消；客户端 nil Timeout 从无限改为默认 120s；删除服务端无效且误导的 `ServerOptions.InsecureSkipVerify`
- `jwt`：HMAC signer 深拷贝 secret（`Zeroize` 不再清调用方数组）；`NewSM2SM3` 曲线 fail-fast；`IssueWithExpiry` 拒绝 ttl<=0
- `kmc`：CSR 补默认 keyUsage 扩展；`https.DetectMode` 增加证书公钥回落判别（只配证书的客户端不再走错协议）

### Changed（破坏性 API，无向后兼容）

- `tlcp`：`NewLRUSessionCache`（原 `NewTLCPLRUSessionCache`）返回导出 `SessionCache`/`SessionState`；删除 `GetCipherSuites`/`IsAvailable`/`GetStandardSummary`/`Version12`；`GetCipherSuiteName`→`CipherSuiteName`；`ConnectionState` 删 `VerifiedChains`（永不填充的契约谎言）、增 `DidResume`/`NegotiatedProtocol`；`Config` 增 `SessionCache`
- `https`：`HybridListener` 导出（主路径调用者可用调优方法）；`ServerOptions` 删 `InsecureSkipVerify`；客户端 nil Timeout 语义变更
- `smx509`：`SMX509ToStdCertificate(s)`→`ToStdCertificate(s)`；`NewOCSPResponseTemplate` 签名变更；新增 `CopyFieldDriftHook`/`IsSM3CertID`
- `crl`：`CRLCache`→`Cache`、`CRLRecord`→`Record`、`NewMemoryCRLCache`→`NewMemoryCache`；`GetCRLNumber` 返回 `*big.Int`
- `tls`：`GetCipherSuites`→`CipherSuites`
- `tlcp` 行为变更：Listener.Accept 不再内联握手（crypto/tls 语义）

### Added

- CI 新增 golangci-lint 门禁（errcheck/revive/gocritic/errorlint/nilerr 等，v2.13.1）+ 仓库级 `.golangci.yml`（每条豁免附理由）；当前全仓 0 告警
- 新增约 20 个回归测试锁定本全部修复行为

### Removed

- `tlcp`：死代码清理（未用方法/类型/保 import 变量/冗余 Get* 包装）；`randReader` 包级可变全局；冗余 `nolint:staticcheck`（SA1019 已配置层统一豁免）

### Fixed — 第二轮审查剩余项(Low/Info 补完)

- `smx509`:OCSP `RevocationReason` 取值域校验(RFC 5280 §5.3.1:0-6/8-10,7 未分配);无 `NextUpdate` 响应对 `ThisUpdate` 施加 7 天本地 max-age(封住无界重放窗口);内嵌 responder 证书自身有效期校验;`ExtractOCSPRequestNonce` 拒绝尾部垃圾与重复 nonce 扩展;`CurrentTime` SM2 路径限制文档标注
- `sshca`:新增 `NewAuthorityWithRevocation`(吊销谓词接入 `CertChecker.IsRevoked`,验证端点不再仅依赖消费端 sshd 兜底);`SignCertificate` 校验 `req.Type` 与签名器类型一致(此前 user 签名器静默签出 HostCert 语义的 user 证书)
- `crl`:撤销原因码取值域校验(同 RFC 5280 §5.3.1);`Get()` 共享数组文档标注
- `tlcp`:session 缓存键 SNI 规范化(RFC 6066 大小写不敏感,消除缓存碎片)
- `sm2`:导出 `ErrDecryptFailed`(调用方可 `errors.Is` 匹配信封解密失败);空消息/可变全局/`from==to` 别名行为文档标注
- `sm4`:CMAC O(n) 缓冲内存特征文档标注(大输入调用方决策依据)
- `tls13gm`:session ticket 注释与 newest-first 约定对齐

### Fixed — 第二轮安全审查修复（18 项 Medium + 关键 Low，逐模块审查）

**crl**（fail-closed 与健壮性）：
- 空撤销列表（非 nil 空切片）回源存储——此前误传 `[]` 会签发"空名单"权威 CRL，所有已撤销证书在依赖方恢复有效
- 非法/非正数序列号拒绝整轮签发（此前 fail-open 静默跳过 = 漏撤销）
- 显式 CRL number 强制单调且拒绝负数（RFC 5280 §5.2.3）
- `StartAutoUpdate` 非正 interval 返回错误（此前 ticker panic 于子 goroutine 不可 recover，崩溃进程）；接口签名变更为返回 error
- `validity`/`numberSource` 读写纳入锁（数据竞争）；fanout stop 通道构造期创建（stop-before-start 泄漏）+ 刷新循环超时

**sm2**：
- `NewPrivateKeyFromInt` 标量域校验 [1, n-1]——越界 panic（不可信输入 DoS）与负数静默取绝对值均转为错误
- `AdjustCipherOrder` 对 ASN.1 输入显式拒绝（此前静默输出 Plain 编码，契约违背）
- `PlainToASN1` 拒绝压缩点输入（此前静默产出损坏 ASN.1）
- `NewEncrypterOpts(EncodingASN1, OrderC1C2C3)` 显式报错（此前静默忽略 order）

**sshca**：
- `ValidateCertificate` 放行 force-command（`CertChecker.SupportedCriticalOptions` 此前为空，所有带 force-command 的合法证书被误拒，手写白名单成死代码）
- 签发边界应用 critical option 白名单（force-command 非空/source-address 校验/未知拒绝——签发与验证对称）
- `ValidateSourceAddresses` 拒绝空串与非规范 CIDR（此前签出 OpenSSH 拒收的"死证书"）
- `BuildKRL` 预校验 CA wire 格式（非法 KRL 被 OpenSSH 整体拒收，sshd 对 KRL 解析错误拒绝所有密钥）
- host 证书不再写 permit-* 扩展（PROTOCOL.certkeys 规定 host 证书无扩展）；`NewCertificateSigner` 校验 certType

**smx509**：
- OCSP 签名分流：SM2 曲线的 `*ecdsa.PrivateKey` 显式拒绝（此前静默降级为普通 ECDSA-SHA256，违反包内自身约定）
- 新增 `VerifyOCSPResponseNonce`：客户端发出 nonce 后响应缺失/不匹配必须拒绝（RFC 6960 §4.4.1 完整绑定，防剥离重放）
- nonce 最小长度 16 字节（RFC 8954 §2.3，构造与解析双侧）；空 nonce 扩展报错而非空切片

**keycrypt / kmc**：
- PBKDF2 迭代 100k → 600k（对齐仓库 smx509 自定的 MUST 标准；此前库内自相矛盾）
- 密码副本与私钥中间态清零（memsecure 惯例对齐）；RSA <2048 位与 nil curve 构造期拒绝

**tls13gm**：
- 0-RTT age 改为 RFC 8446 §4.2.10 的 mod 2^32 语义（此前显式回绕守卫误拒约 14% ticket 生命末段的诚实客户端 0-RTT；新鲜度策略交还 acceptor）

### Added

- **`smx509`: OCSP 响应级扩展支持**（自 mekbuda 的 vendored fork 上移，消除双端维护）：
  - `CreateOCSPResponseExt`：RFC 6960 §4.4.1 nonce 回显（responseExtensions 标准位置）+
    统一签名分流（SM2 SM2+SM3 / RSA / ECDSA / Ed25519；`x/crypto/ocsp.CreateResponse`
    不支持响应级扩展，其验签表亦无 Ed25519/SM2 条目）
  - `ExtractOCSPRequestNonce` / `ResponseNonce`：请求与响应侧 nonce 提取
  - `OCSPErrorResponse`：responseStatus-only 错误响应
  - 互操作实测：带 nonce 响应可被 `x/crypto` `ParseResponse`、本包 SM2 解析器与
    `openssl ocsp` 解析（Go `encoding/asn1` 宽松忽略尾部元素，无需双位置模式）
- **`kmc` 包**：国密双证模型 KMC 抽象（`Manager` 接口 + `LocalKMC` 占位实现，
  GM/T 0018 SDF 实现方可直接接入；CSR subject 参数化）
- **`crl` 包**：CRL 生成 / 缓存 / fan-out / 解析（接口注入式 `Authority` /
  `CRLCache` / `NumberSource`；SM2 密钥自动 SM2+SM3 签名；RFC 5280 §5.2.3
  CRL number 单调性语义）
- **`keycrypt` 包**：私钥加密落盘（PKCS#8 PBES2 AES-256-GCM + PBKDF2-SHA256，
  与 `smx509.DecryptPEMPrivateKey` 格式闭环、明文一律拒绝）+ RSA/ECDSA/Ed25519/SM2
  密钥生成器族（默认算法选择属应用策略，库不预设）
- **`sshca` 包**：SSH 证书 CA——用户/主机证书签发（maxDuration 强制）、
  `CertChecker` 完整验签、**KRL 生成**（`x/crypto/ssh` 只有解析无生成，Go 生态
  稀缺能力）
- `smx509,sm2`：补全 PKIX 公钥解析与标量私钥构造 API（#21）
- `sm2`：C1C2C3 拼接顺序与 Plain 密文编码支持（#19）

### Fixed

- `smx509`：OCSP `revokedInfo` reason=unspecified(0) 时省略 reason 字段
  （RFC 5280 §5.3.1 SHOULD be absent；新旧构造 API 一致生效，行为变更）
- `sm4`：CMAC 迁移至 `gmsm/cbcmac`，keywrap 状态文档化

### Changed

- `sm3`/`kdf`/`sha`：HKDF / PBKDF2 迁移至 `golang.org/x/crypto` 参考实现
- 四个新包补齐 `doc.go`（英文 godoc 规范，与既有包对齐）；README 能力矩阵与
  根 `doc.go` Sub-packages 清单同步
- `sshca` KRL 默认 comment 中性化（应用名 → `pollux-go SSH KRL`）
- `sm4` 一键封装测试覆盖 47% → 91%

### Removed

- **`http/` deprecation shim（破坏性变更）**：`http`→`https` 重命名的兼容层，
  自 v0.1.1 起在全部已发布版本中提供，迁移窗口远超弃用政策。下游将
  `github.com/iuboy/pollux-go/http` 的 import 迁移到 `github.com/iuboy/pollux-go/https`
  （API 面除包名外完全一致）
- `sha` 包中无消费者的死代码入口

## [v0.4.2] - 2026-07-31

tlcp resume 缓存键修复（SNI 优先绑定），修复 `TestNative_Resume_NativeServer`
在端口不复用场景下的 flaky。详见 tag 注释。

## [v0.4.1] - 2026-07-31

安全审计加固：H1-H3 / M1-M8 / P3 共 15 项（GCM nonce panic DoS、0-RTT
fail-closed、resume 缓存键绑定 SNI、OCSP 时效校验、信封错误脱敏、密钥缓冲区
清零、JWT audience 等）。详见 tag 注释。
