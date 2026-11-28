# pollux-go 整改实施方案

- **日期**：2026-11-23
- **依据**：[全面分析报告](./2026-11-23-full-analysis.md)（下称「报告」）。本文的 S*/A* 编号与报告一致。
- **基线**：`dev` 分支 `9e8bf2b3` 加工作区未提交改动；行号对应此基线。

## 0. 使用说明

**粒度**：一项任务对应一个可独立回滚的 PR；任务内的破坏性变更按 AGENTS.md 逐条写入 CHANGELOG。

**门禁**（AGENTS.md 的要求，每个任务都适用）：

- 改动函数前先做影响分析：`impact({target: "<符号>", direction: "upstream"})`。
- 提交前做变更分析：`detect_changes({scope: "all"})`；`partial` 或 `truncated` 为真不算通过。
- 当前 GitNexus 索引落后 HEAD 6 个提交，开始 M1 之前先重建：`node .gitnexus/run.cjs analyze --index-only`。
  （原文写的是 `--pdg`；实测用 `--pdg` 建出来的索引会让 `impact` 返回无关结果，见 1.1 的工具备注。）

**每个任务结束时都要跑的验证**：

```bash
make fmt-check && make vet
go test -race -tags=integration ./...
(cd quic-go && go test -race ./...)          # 执行 T30 之前
golangci-lint run ./...                        # 版本与 CI 钉死的一致
```

**规模**：S ≤ 半天，M 1–2 天，L ≥ 3 天。**代码片段均为示意**，落地时以单测为准。

## 1. 里程碑与任务总览

| 里程碑 | 目标 | 任务 |
|---|---|---|
| M0 | 解除合入阻塞，CI 恢复全绿 | T1–T6 |
| M1 | 安全修复 | T10–T16 |
| M2 | 工程加固 | T20–T24 |
| M3 | 结构调整 | T30–T35 |
| M4 | 补审本次未深审的范围 | T40 |

| 任务 | 名称 | 规模 | 依赖 | 对应报告条目 | 状态 |
|---|---|---|---|---|---|
| T1 | 根模块 `go mod tidy` | S | — | 第 3 节 | [x] |
| T2 | fork `go.mod` 同步 | S | — | 第 3 节 | [x] |
| T3 | 修复 4 处 SA1019 | S | — | 第 3 节 | [x] |
| T4 | go 指令升 1.26.11 | S | — | 第 3 节 | [x] |
| T5 | gosec 调用修正并钉版本 | S | — | 6.2 | [x] |
| T6 | fork 测试开 `-race` | S | T2 | 2.1 | [x] |
| T10 | GM 名称约束护栏并上报 gmsm | M | — | S1 | [x]（护栏完成；未上报 gmsm，维护者决定不通报） |
| T11 | pinning 语义显式化 | M | — | S2 | [x] |
| T12 | 链签名算法限定 sm2sigsm3 | S | — | S3 | [x] |
| T13 | 防重放缓存淘汰改堆 | S | — | S4 | [x] |
| T14 | 票据密钥按纪元派生 | M | — | S5 | [x] |
| T15 | 恢复会话绑定 SNI/ALPN，理顺 0-RTT 准入 | L | — | S6 | [x] |
| T16 | 解析器 fuzz 目标与夜间 fuzz | M | — | S7 | [x] |
| T20 | 安全策略与供应链配套 | S | — | 6.2 | [x] |
| T21 | 文档对齐 | S | T16、T35（个别条目） | 6.1 | [x] |
| T22 | API 差异检查进 CI | S | — | 6.2 | [x] |
| T23 | 版本与分支流程对齐 | S | 裁决 D1、D2 | A5 | [x]（D1 已裁决：保持 `v0.1.<patch>-<rev>`；D2 未裁决，CONTRIBUTING 的分支描述未动） |
| T24 | 小修集 | M | — | S8、6.3 | [x]（互通重跑 2026-11-25 完成，含 0-RTT + EndOfEarlyData） |
| T30 | fork 并入主模块 | L | T2、T6 | A1 | [✗] 已撤销（实施后按维护者决定回退，见 1.1） |
| T31 | `cert → tlcp` 解耦 | S | — | A2 | [x] |
| T32 | `tls13gm` 导出面收缩 | M | — | A4 | [x] |
| T33 | `smx509.Verify` 按密钥类型分派 | S | T10 | A3 | [x] |
| T34 | 恢复 PSK label 可配置 | M | T15、裁决 D6 | S8 | [x]（默认值保持 Tongsuo，见 D6） |
| T35 | TLCP 定位与互通 | M | — | A6 | [x]（握手 + 应用数据回显，双向×4套件，2026-11-27） |
| T40 | 补审 | L | — | 报告 1.3 | [x]（2026-11-28：27 项发现全部修复；裁决事项 D9–D12 同日裁决并落地，见报告「补审」一节） |

**发版建议**（属裁决 D7）：T1–T6 与在途的 ES256/jwks/pwHash 一同进入尚未打标签的 `v0.1.2-4`；M1 作为一个 patch 发版（`v0.1.3-0`）；M3 的每个 PR 各自记入 CHANGELOG。

### 1.1 执行状态（2026-11-25）

**全部改动都在 `dev` 的工作区里，尚未提交。** 上面「一项任务一个 PR」的粒度没有执行：各任务的改动落在同一
个工作区，按任务拆分提交需要维护者来做（新文件按任务归属清楚，被多个任务改过的文件有 `tls13gm/handshake.go`、
`smx509/verify.go`、`.github/workflows/ci.yml`、`CHANGELOG.md`）。

| 门禁 | 结果 |
|---|---|
| 根模块 `go test -race -tags=integration ./...` | 29 个包通过 |
| fork `go test -race ./...` | 25 个包通过 |
| golangci-lint v2.15.0（Go 1.26.11）、staticcheck 2026.2.2、gosec v2.30.0 | 0 告警 |
| 两个模块 `go mod tidy -diff` | 无输出 |

**与方案的偏离**：

- **T30 撤销。** 并入已完整实施并通过全部门禁，维护者看过升级流程的复杂度之后决定不并入，工作区已恢复到
  并入之前的状态（与备份逐字节一致）。原因见报告勘误第 4 条。A1 的问题（`quicgm` 以依赖形式不可用）因此
  仍然存在；「独立 fork + 下游 `replace`」只在本地用替身模块验证过，没有在真实仓库上验证。
- **T10 没有上报 gmsm**（维护者决定），护栏只做在本地。报告与本目录的复现材料是公开的，推送即公开披露。
- **D6 的默认值没有改成 RFC 的 label。** 改默认值会让现有部署与 Tongsuo 的恢复会话失效，而互通无法在本地
  重跑。现在默认值仍是 `"resumption"`，RFC 的 `"res psk"` 需显式选择。
- **发版落点。** 维护者要求保持 `v0.1.2-5`，所以全部变更都记在 CHANGELOG 的 `0.1.2-5`，没有按建议拆成
  `0.1.2-4` / `0.1.3-0`。该版本的标题日期（2026-11-19）是此前写下的，定版时需要改成实际发版日。
- **T24 里的「golangci-lint 升级」与方案不同**：方案说它是升 Go 1.27 的前置条件，实测 v2.15.0 在 1.26 下同样
  可用，所以直接把 CI 钉到了 v2.15.0。

**执行中新发现、已处理的问题**（方案里没有）：

- `pre_shared_key` 不是 ClientHello 最后一个扩展时，服务端没有拒绝（RFC 8446 §4.2.11 的 MUST）。
- quic-go fork：对端缺失传输参数时握手照常完成，随后应用开流会 nil 解引用；已改为 `TRANSPORT_PARAMETER_ERROR`。
- quic-go fork：上一阶段密钥的保留期用的是固定值，没有接入连接的 RTT；已改为 3×PTO。
- `smx509.VerifyDualCertSignatures` 的文档注释错挂到了 `VerifyDualCertPairing` 上。
- 裸 `git fetch quic-go-upstream` 会把上游 tag 带进本仓库，随 `git push --tags` 推上去会触发 bogus release；
  `quic-go/PATCHES.md` 已写明预防办法。
- 下游的 `@latest` / `go get -u` 解析到旧世系 v0.5.2（报告勘误第 6 条）。

**2026-11-25 追加：T32 按同类项目的公开接口复核。** 实施时只用了「仓库外有没有调用」这一条判据，有的收
回并无先例支撑，有的保留是半截状态。对照标准库 `crypto/tls` 1.26.11、quic-go v0.65.0、uTLS v1.8.2、
gotlcp v1.6.3、Tongsuo 公开头文件、rustls 主分支之后：

- 重新导出 5 个：4 个握手类型常量（Tongsuo 的 `SSL3_MT_*`、rustls 的 `enums::HandshakeType` 都是整张表
  公开，而 `tls13gm` 因为 fork 要按类型路由消息已经导出了 7 个）和 `DecryptSessionTicketWithData`
  （标准库把 `Config.EncryptTicket` 和 `DecryptTicket` 成对导出）。
- 留给调用方的规则改成三类：驱动握手器的类型、`HandshakeSecrets` 里各级的包密钥与流量密钥、把流量密钥
  变成某种传输格式的密钥所需的函数（QUIC 的 `DeriveQUICPacketKeys` 等，TLS 记录层的
  `DeriveTrafficKeys`）。据此 `TrafficKeys` 恢复导出；`DeriveEarlySecret`、`DeriveSecret`、
  `HKDFExpandLabel`、`LabelClientEarlyTraffic` 改为未导出——它们此前只因为 `test/` 下的互通测试要用而
  导出。互通测试改为读新增的 `HandshakeSecrets.ClientEarlyTrafficSecret`。

**2026-11-25 追加：0-RTT 互通重跑已执行**（Tongsuo 8.5.0，`/opt/local/tongsuo`）。1-RTT 握手、双向应用
数据、PSK 恢复、0-RTT 全链 PASS，keylog 交叉验证 `CLIENT_EARLY_TRAFFIC_SECRET` 逐字节一致。重跑暴露并修掉
一个真实缺陷：引擎没有客户端 EndOfEarlyData 支持（QUIC 传输不携带该消息），TLS 记录层无法完成 0-RTT——
服务端在 early-data 阶段等待 EOE，收到 handshake 密钥加密的 Finished 后报 bad record mac 中止。新增
`(*ClientHandshaker).SendEndOfEarlyData`（记录 transcript，位置在服务器 Finished 之后、客户端 Finished
之前，RFC 8446 §4.2.10/§4.4.4），互通矩阵的 0-RTT 用例改为三重断言（EE 回显 + NewSessionTicket 探针 +
keylog 一致），引擎单测钉死门禁与 transcript 位置。
- `TLS_SM4_CCM_SM3` 保持导出：标准库也导出未启用的套件编号，它是一个登记的标识符。此前文档把它和
  `TLS_SM4_GCM_SM3` 并列成已支持，现在写明只协商后者，并有双向拒绝测试。
- `VersionTLS12`、`VersionTLS13` 有先例但没有调用方，维持未导出。

**工具备注**（GitNexus 1.6.12）：用 `analyze --pdg` 重建索引之后，`impact` 对任何符号都返回几百个无关的
调用方；改用 `analyze --index-only` 重建后，一层调用方恢复准确。本仓库做影响分析请用后者。重建之后也有失真，
2026-11-28 用两个符号做了对照：名字唯一的 `cert.validatePrivateKeyMatchesLeaf` 报 1 个调用方、风险 LOW，与文本
检索一致；`memsecure.ZeroInt` 深度 1 的 6 个调用方逐一吻合，深度 2 却报出 134 个，其中可见的部分（fork 的日志
编码器、quic-go 的收发包流程）不可能到达。后者的放大很可能来自一层调用方里的 `Zeroize` 这类常见方法名（推测，
未查实现）。受影响流程随之被放大，风险等级恒为 CRITICAL。`detect_changes` 的逐步归属同样不可读：每条受影响流程
的每一步都标成同一个符号名，而流程自身的步骤是对的（用 cypher 查 `STEP_IN_PROCESS` 边核对过）。在本仓库：
一层调用方可以采信；更深的层级、流程名单和风险等级只作提示，调用方结论以文本检索为准。

**2026-11-27 追加：多身份 PSK 选择循环落地。** 服务端此前对多身份 `pre_shared_key` 提议直接整体退回完整
握手；现按 RFC 8446 §4.2.11 逐个尝试：解不开的身份跳过，第一个可解、SNI/ALPN 绑定一致且 binder 校验通过
的身份被选中，ServerHello 回传真实 `selected_identity` 索引（原先硬编码 0）；可解密身份的 binder 不匹配
仍然中止（已知 PSK 伪造 ≠ 未知身份）。`pskBinderTranscript` 的单身份限制解除（占位 binder 数量随身份列表）。

**2026-11-27 至 11-28 追加：T40 补审执行完毕。** 范围是 M4 清单的全部条目，外加三个此前没读过的内部包。
完整阅读加实验，27 项发现全部修复并各有回归测试，逐条列在报告的「补审」一节与 CHANGELOG。影响面最大
的几项：

- **混合监听清零调用方期限**（`https`）：`ReadHeaderTimeout` 对每个连接的第一个请求失效，完成握手后
  不发数据的客户端可以无限期占着连接。对照实验见报告 #1。
- **并发生成把刚吊销的证书从对外 CRL 里弄丢**（`crl`）。
- **`big.Int` 里的私钥标量从未被真正擦除**（`memsecure`）：全库的「清零」写法都是 `SetInt64(0)`，它只把
  字切片截断到长度 0。新增 `memsecure.ZeroInt`。
- **私钥文件权限**：`cert`、`https`、`tlcp` 的文件加载器都不检查，现在共用 `internal/keyfile` 的一条规则。

T35 的应用数据层在此期间闭环：当时的「记录帧格式差异」是误判，真实原因是一条空应用数据记录被
`Read` 当成了连接关闭（报告 #8）。

T40 引入的行为变化（私钥文件权限、`https` 客户端的明文重定向、mTLS 配置、SSH 证书的 Key ID 与
critical option、`tlcp` 会话恢复、`tls13gm` 与 `crl` 的若干入口）按调用方逐条列在 CHANGELOG 的
Breaking 段。

**2026-11-28 追加：收尾验证在最终代码上重跑**（Go 1.26.11）。CI 两个测试任务的原命令（两个模块
`tidy -diff`、build、vet、根模块 `-race -tags=integration`、fork `-race`）与 Lint 任务的五步（gofmt、
gosec v2.30.0、staticcheck 2026.2.2、golangci-lint v2.15.0、govulncheck v1.10.0）全部通过：根模块 30 个包、
fork 25 个包，无失败。铜锁互通的 9 个测试函数在 CI 上会跳过，本地实跑全部通过（12 个子测试，0 跳过，
Tongsuo 8.5.0）。`detect_changes` 完整返回（非 partial、非 truncated），报 110 个文件、379 个符号、540 条
流程、风险 critical。按上面的工具备注，流程数既会因同名串接而偏大，也受流程提取的预算限制（重建索引时
工具自述 1633 个候选入口里有 1433 个没有排进去），所以它是整个未提交改动集的提示，不是逐项核对的结论。

**2026-11-28 追加：D9–D12 裁决并落地。** 维护者按方案的建议逐项裁决：

- **D9**：`keycrypt.MarshalEncryptedPrivateKey` 拒绝短于 `keycrypt.MinPasswordLength`（12 字节）的口令
  （`ErrPasswordTooShort`）。下限只加在加密入口，加载入口不变，所以升级不会锁住既有的 CA 密钥；
  短 PIN 的部署在读配置时用这个常量提前校验。
- **D10**：`jwt` 保持 golang-jwt 的默认行为。三处宽松之处（带引号的数字时间戳被接受、`iat` 不与当前
  时间比较、重复的成员名取最后一个）已写进包文档，并由测试对三个签名族逐一钉住。
- **D11**：TLCP 维持「实验」，等第三方审计。
- **D12**：票据有效性 oracle，接受。

裁决时更正了报告里 D9 的一个前提（原先担心的是「升级后加载失败」，而落地的方案不影响加载），并核对了
12 这个数的出处——OWASP 没有 12 的说法，详见报告的「裁决事项」。

**未关闭**：A1 的发布形态。裁决事项 D9–D12 已全部关闭。

**2026-11-26 追加：T35 TLCP 互通首轮执行**（Tongsuo 8.5.0，`/opt/local/tongsuo`）。结论分两层：

- **握手互通：双向 × 4 国密套件（ECC/ECDHE × GCM/CBC）全部完成**。字节级一致的内容：CH/SH（版本
  0x0101）、双证书顺序、SKE 签名（SM2-with-SM3、默认 UID、tbs 含 uint24 前缀的加密证书）、ECC CKE
  （SM2 EncryptASN1、PMS 前缀版本号）、ECDHE 的客户端强制双证认证、密钥块与 Finished（双向校验通过）。
  Tongsuo CLI 的 NTLS 旗标约定（`-enable_ntls -ntls` 成对、`-sign_cert` 专用槽位）与证书-密钥配对断言
  记录在互通矩阵。`TestTLCP_Tongsuo_ServerInterop`、`TestTLCP_Tongsuo_ClientInterop`。
- **应用数据：首轮记为「阻塞」，2026-11-27 更正并闭环**。当时的结论——「Tongsuo 的记录帧格式与引擎
  不同，对端的应用数据解不开」——是误判：调试日志里那条记录是 `plaintext=0 err=<nil>`，解密成功、明文
  为空，被读成了解密失败；而握手末尾的 Finished 用同一套记录保护双向验证通过，帧格式本就兼容。真实
  原因是 OpenSSL/Tongsuo 在握手后的第一次应用数据写之前发一条空记录（empty record prefix），引擎的
  `Read` 把空记录写进空缓冲区后返回了 `io.EOF`。修复后双向 × 4 套件的回显往返全部通过（T35 关闭）。
  同一轮把 CLI 探针失败归因于 `-rev`/`-quiet` 的说法一并撤销。教训：排查互通问题时，「解密成功但内容
  为空」与「解密失败」要分清，先看日志里的 err 字段再下结论。

## 2. M0：解除合入阻塞

### T1 根模块 `go mod tidy`

- **做法**：仓库根目录执行 `go mod tidy`。
- **预期变化**：`go.sum` 增加 6 行 `/go.mod` 哈希——`github.com/emmansun/gmsm v0.45.4`、`go.yaml.in/yaml/v3 v3.0.6`、`golang.org/x/crypto v0.59.0`、`golang.org/x/net v0.63.0`、`golang.org/x/sys v0.50.0`、`golang.org/x/term v0.48.0`。`go.mod` 不变。
- **验证**：`go build ./...` 通过；`go mod tidy -diff` 无输出；`go mod verify` 通过。
- **防复发**：CI 的 `Build & Test` job 在 Build 之前加一步 `go mod tidy -diff`（有输出即失败）。

### T2 fork `go.mod` 同步

- **做法**：`cd quic-go && go mod tidy`，提交 `quic-go/go.mod` 与 `quic-go/go.sum`。
- **预期变化**（按副本实跑）：`quic-go/go.mod` 中 x/crypto、x/net、x/sync、x/sys、go.uber.org/mock、gmsm（间接）、yaml、x/mod、x/text、x/tools 升到与根模块一致；`go.sum` 行数不变。
- **验证**：`cd quic-go && go build ./... && go vet ./... && go test -race ./...`，25 个包通过。
- **防复发**：CONTRIBUTING 的「vendored quic-go」小节补一句——根模块依赖变更后必须在 `quic-go/` 重跑 tidy。执行 T30 后本任务与 T6 不复存在。

### T3 修复 4 处 SA1019

**实测前提**（决定了改法）：

| API | P-256 密钥 | SM2 密钥 |
|---|---|---|
| `ecdsa.PublicKey.Bytes()` | 可用（返回 65 字节） | **报错** `ecdsa: curve not supported by PublicKey.Bytes` |
| `sm2.MarshalUncompressed()` | **panic** `crypto/elliptic: attempted operation on invalid point` | 可用 |

所以两个函数都不能统一使用，必须按曲线分派。

**`jwks/jwks.go`**：去掉对 `pub.X`、`pub.Y` 的访问，按曲线取编码后的点，再切坐标。

```go
func FromECDSA(pub *ecdsa.PublicKey) (JWK, error) {
	if pub == nil || !isP256Curve(pub.Curve) {
		return JWK{}, fmt.Errorf("jwks: ES256 public key must be on the standard P-256 curve")
	}
	point, err := pub.Bytes() // 非弃用 API
	if err != nil {
		return JWK{}, fmt.Errorf("jwks: encode P-256 point: %w", err)
	}
	return fromPoint(point, CurveP256, "ES256")
}

func FromSM2(pub *ecdsa.PublicKey) (JWK, error) {
	if pub == nil || !isSM2Curve(pub.Curve) {
		return JWK{}, fmt.Errorf("jwks: SM2 public key must be on the SM2 curve")
	}
	return fromPoint(sm2.MarshalUncompressed(pub), CurveSM2, "SM2SM3")
}

func fromPoint(point []byte, crv, alg string) (JWK, error) {
	if len(point) != 65 || point[0] != 4 {
		return JWK{}, errors.New("jwks: unexpected point encoding")
	}
	jwk := JWK{
		Kty: "EC", Crv: crv, Alg: alg, Use: "sig",
		X: base64.RawURLEncoding.EncodeToString(point[1:33]),
		Y: base64.RawURLEncoding.EncodeToString(point[33:65]),
	}
	jwk.Kid = thumbprint(jwk)
	return jwk, nil
}
```

删除 `encodeCoordinate` 与 `coordinateSize`。坐标字节与改前相同，所以 `kid` 不变；`jwks_test.go` 里对坐标和 `kid` 的断言应当原样通过。顺手做两件事：`thumbprint` 改用 `encoding/json`（字段已按字典序声明）；把 `isP256Curve` 与 `isSM2Curve` 下沉到 `sm2` 包（`jwt` 里有同样的两份）。

**`jwt/signer.go` 的 `ecdsaSignerVerifier.Zeroize`**（第 547 行起）：不再改写 `priv.D`。

```go
// Zeroize 让实例停止持有私钥引用，之后 Sign 返回 errKeyZeroized。
// 构造器是别名而非拷贝，密钥内存归调用方所有；Go 无法可靠地擦除 big.Int 的底层字。
func (s *ecdsaSignerVerifier) Zeroize() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.priv = nil
	s.zeroized = true
}
```

现有测试 `TestNewES256HalfConfiguredAndZeroize` 只断言 Zeroize 之后 Sign 报错，仍然通过。备选做法是保留 `D.SetInt64(0)` 并加 `//nolint:staticcheck // SA1019: …`，与 SM2 签发器的语义一致，但继续使用弃用字段，不推荐。

- **验证**：用 CI 钉死的版本跑 `golangci-lint run ./...`，0 issues；`go test ./jwks/ ./jwt/`。

### T4 go 指令升 1.26.11

- **做法**：`go.mod:3` 与 `quic-go/go.mod:3` 改为 `go 1.26.11`。
- **原因**：GO-2026-6859（net/http）修复于 1.26.11，govulncheck 显示经 `https.ListenAndServeTLS13` 可达。
- **验证**：`GOTOOLCHAIN=go1.26.11 govulncheck ./...` 输出 `No vulnerabilities found.`。CI 通过 `go-version-file: go.mod` 自动使用新版本。
- **注意**：本地工具链低于 1.26.11 时，`GOTOOLCHAIN=auto` 会自动下载。

### T5 gosec 调用修正并钉版本

- **改动点**：`.github/workflows/ci.yml:87-88`、`Makefile` 的 `gosec` 目标、CONTRIBUTING 的两处命令、`docs/security/gosec-configuration.md`。
- **做法**：把 import path 改成目录传给 gosec，去掉 `-quiet` 以便检查扫描结果，并断言扫描到的文件数不为 0。

```bash
go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0
dirs=$(go list ./... | grep -v '/quic-go' \
  | sed -e 's#^github.com/iuboy/pollux-go$#.#' -e 's#^github\.com/iuboy/pollux-go/#./#')
out=$(printf '%s\n' "$dirs" | xargs gosec -exclude G104,G115,G304,G401,G402,G405,G501,G502,G505 2>&1); rc=$?
printf '%s\n' "$out"
if printf '%s\n' "$out" | grep -Eq '^[[:space:]]*Files[[:space:]]*:[[:space:]]*0$'; then
  echo "gosec 扫描了 0 个文件"; exit 1
fi
exit $rc
```

- **预期**：`Files: 152`、`Issues: 0`。这段命令已在 bash 与 zsh 下实测（经 `xargs` 传参，两种 shell 行为一致）。「0 个文件」的断言针对的正是这次的失效形态：gosec 把每个包都报成 `Skipping`，汇总行显示 `Files: 0`。
- **同时钉版本**：staticcheck `@2026.2.2`、govulncheck `@v1.10.0`；golangci-lint 保持 `v2.13.2`（它在 Go 1.27 下无法工作，升 go 指令到 1.27 之前必须先升它，见 T24）。
- **文档更正**：`gosec-configuration.md` 的排除规则表补 G104；`//nolint:gosec` 改为 `#nosec`；示例命令换成上面的写法；删除对 `tlcp/fuzz_test.go` 的引用（T16 完成后再改回）。`Makefile` 头注释与 CONTRIBUTING 中「G103 保持可见」的说法与事实不符（`internal/memsecure` 的 5 处 `unsafe` 已逐处标注 `#nosec`），改为如实描述。
- **备选**：用 golangci-lint 自带的 `gosec` linter 取代独立步骤，只维护一个钉版本的入口。代价是现有 `.gosec.json` 的 `#nosec` 标注需要改成 `//nolint:gosec`。

### T6 fork 测试开 `-race`

- **做法**：`ci.yml:57` 改为 `cd quic-go && go test -race ./...`。
- **依据**：副本实跑 25 个包通过，0 data race。
- **可选**：加 `-coverprofile` 并在 job 末尾打印 `gm_*` 文件的覆盖率。

## 3. M1：安全修复

### T10 GM 名称约束护栏并上报 gmsm（S1）

**目标**：gmsm 修复之前，pollux 的 GM 验证路径遇到带 host bits 的 IP 名称约束时显式拒绝，而不是静默放行。

- **改动点**：新增 `smx509/nameconstraints.go` 与对应测试；`smx509/verify.go` 的 `verifySM2`。`cert/verify.go` 的 `verifySM2` 委托到 `smx509.Verify`，所以只需改一处。
- **做法**：

```go
var ErrUnsupportedNameConstraint = errors.New("smx509: CA carries an IP name constraint with non-zero host bits")

// hasHostBitIPConstraint 报告 cert 的名称约束中是否存在「地址与掩码按位与后不等于自身」的 iPAddress 约束。
// 线格式与标准库解析器一致：[0]/[1] 内直接是 GeneralSubtree SEQUENCE。
func hasHostBitIPConstraint(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidExtensionNameConstraints) {
			continue
		}
		var outer, permitted, excluded, subtrees cryptobyte.String
		var have bool
		s := cryptobyte.String(ext.Value)
		if !s.ReadASN1(&outer, casn1.SEQUENCE) {
			continue
		}
		s = outer
		if !s.ReadOptionalASN1(&permitted, &have, casn1.Tag(0).ContextSpecific().Constructed()) ||
			!s.ReadOptionalASN1(&excluded, &have, casn1.Tag(1).ContextSpecific().Constructed()) {
			continue
		}
		for _, list := range []cryptobyte.String{permitted, excluded} {
			for !list.Empty() {
				var seq, value cryptobyte.String
				var tag casn1.Tag
				if !list.ReadASN1(&seq, casn1.SEQUENCE) || !seq.ReadAnyASN1(&value, &tag) {
					break
				}
				if tag != casn1.Tag(7).ContextSpecific() || (len(value) != 8 && len(value) != 32) {
					continue
				}
				ip, mask := net.IP(value[:len(value)/2]), net.IPMask(value[len(value)/2:])
				if m := ip.Mask(mask); m == nil || !m.Equal(ip) {
					return true
				}
			}
		}
	}
	return false
}
```

在 `verifySM2` 构建 gmsm 证书池之前，对 `opts.Roots.Certificates()` 与 `opts.Intermediates.Certificates()` 逐张检查；命中即返回 `fmt.Errorf("%w: %s", ErrUnsupportedNameConstraint, cert.Subject)`。

- **回归测试**：以报告附录 B 为基础改写为断言——两条约束的用例返回的错误满足 `errors.Is(err, ErrUnsupportedNameConstraint)`；无 host bits 的约束（`10.0.0.0/8`）正常生效，叶子 `10.1.2.3` 被拒绝。对照组（标准库）保留，作为 gmsm 修复后的判定依据。
- **上报上游**：`docs/security/gmsm-upstream-stdlib-sync.md` 已是可直接粘贴的 issue 草稿，状态为「未提交」。提交后把状态行改为「已上报」并附链接。同目录的 `docs/gmsm-cbcmac-multipart-bug.md` 同样标注未上报，一并核实 v0.45.4 是否已修，未修则一并提交。
- **裁决 D5**：护栏策略是「拒绝」还是「规范化后交 gmsm」。推荐拒绝：实现简单、fail-closed；受影响的证书极少，且这些证书在标准库路径上的行为本就不同。gmsm 修复并发版后，用回归测试验证，再决定是否保留护栏（建议至少保留一个大版本）。
- **影响面**：`impact({target: "verifySM2", direction: "upstream"})`；调用链为 `smx509.Verify`、`smx509.VerifyDualCertSignatures` → `cert.VerifyCertificate` → `tlcp`、`https`。

### T11 pinning 语义显式化（S2）

**目标**：消除「`Roots == nil` 加回调等于跳过 PKI」的隐式模式。

- **推荐做法**：与 `crypto/tls` 完全一致，不新增 API。
  1. `VerifyPeerCertificate` 永远是附加校验，只在 PKI 验证通过之后调用。`tls13gm/handshake.go:859` 删除条件 `!(c.rootPool == nil && c.verifyPeerCert != nil)`。
  2. 跳过 PKI 的唯一方式是 `InsecureSkipVerify=true`；其文档改为「关闭链验证；与 `VerifyPeerCertificate` 组合即 crypto/tls 的证书固定写法」，去掉「仅限测试」的表述。
  3. `NewClientHandshakerWithConfig` 增加一条拒绝：`!InsecureSkipVerify && Roots == nil && VerifyPeerCertificate != nil` 时报错，说明回调是附加校验、不能替代 Roots。
  4. 更新 `ClientConfig` 的类型注释与字段注释。
- **影响面**：`tls13gm/handshake_verify_test.go` 中 3 处 pinning 用例需加 `InsecureSkipVerify: true`。fork 的 `GMHandshakeConfig.Client` 直接暴露 `*tls13gm.ClientConfig`，属破坏性变更，写入 CHANGELOG。`quicgm` 不透传该回调，不受影响。
- **新增测试**：(a) `Roots == nil` 加回调但不设 `InsecureSkipVerify`，构造报错；(b) `InsecureSkipVerify` 加回调拒绝，握手失败；(c) `Roots` 加回调，链验证失败时回调不被调用。
- **裁决 D4**：备选是新增数据型的 `PeerCertificatePins [][32]byte`（叶子证书 DER 的 SHA-256），由握手器自行匹配。更不容易误用，但多一块 API 面。

### T12 链签名算法限定 sm2sigsm3（S3）

**目标**：`tls13gm` 客户端拒绝任何一张不是 SM2-with-SM3 签发的链上证书，错误信息直接说明原因。

- **改动点**：新增 `smx509.IsSM2WithSM3Signed`；`tls13gm/handshake.go` 的 `HandleCertificate`。
- **注意**：经 `ToStdCertificate` 转换后，SM2 签名算法的枚举值已被降级为 Unknown（fork 的 `SM2WithSM3=17` 与标准库的 `MLDSA44=17` 相撞，见 `smx509/cert.go` 的 `mapEnumField`），所以不能看 `SignatureAlgorithm` 字段，要解析 DER。

```go
// smx509
func IsSM2WithSM3Signed(cert *x509.Certificate) bool {
	var outer struct {
		TBS       asn1.RawValue
		AlgID     pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.Raw, &outer); err != nil {
		return false
	}
	return outer.AlgID.Algorithm.Equal(oidSignatureSM2WithSM3) // 1.2.156.10197.1.501，包内已有常量
}
```

在 `HandleCertificate` 解析完 `CertificateList` 后逐张检查，不满足则返回 `tls13gm: certificate[i] is not signed with SM2-with-SM3 (only sm2sigsm3 was offered)`。

- **测试**：P-256 链在 `HandleCertificate` 即报算法错误；SM2 链通过。
- **风险**：对端若用 SM2 配其他摘要签发证书会被拒绝，这符合 RFC 8998 的本意，但需要在互通矩阵里加一条「SM2 证书链」用例确认 Tongsuo 行为（其 SM2 证书使用同一 OID）。

### T13 防重放缓存淘汰改堆（S4）

- **改动点**：`quicgm/antireplay.go`。
- **做法**：去掉 `byExpiry map[int64][]string`，改为 `container/heap` 保存 `(过期时间, key)`。`Check` 开头只弹出已过期的堆顶：

```go
for h.Len() > 0 && h[0].exp <= nowN {
	e := heap.Pop(&h).(expiryEntry)
	if seen[e.key] <= nowN { // 同一 key 被再次插入时，旧条目不会误删新记录
		delete(seen, e.key)
	}
}
```

- **复杂度**：每次 Check 摊还 O(log n)，注释里的「amortized O(1)」同步更正为 O(log n)。
- **测试**：现有 `antireplay_test.go`、`antireplay_cap_test.go` 全过；新增 `BenchmarkAntiReplayCheck`（10 万条目下运行），把结果记入 PR 描述作为前后对比。

### T14 票据密钥按纪元派生（S5）

- **改动点**：`quicgm/pskstore.go`、`quicgm/config.go` 的 `SessionTicketKey` 文档、`quicgm/pskstore_test.go`。
- **做法**：轮换不再生成随机密钥，而是按纪元从种子确定性派生，共享种子的副本在任一时刻得到相同的密钥序列。

```go
epoch := now.Unix() / int64(rotationPeriod.Seconds())
key := func(epoch int64) []byte {
	prk := sm3.HKDFExtract(nil, seed)                       // 种子任意长度 ≥ 16 字节
	info := append([]byte("pollux-go/ticket-key/"), be64(epoch)...)
	return sm3.HKDFExpand(prk, info, tls13gm.SessionTicketKeyLen)
}
keys() → [key(epoch), key(epoch-1)]
```

- **保留**：种子为空时进程内随机（单进程语义不变）；`rotate()` 测试辅助函数改为「推进时间」。
- **文档**：`SessionTicketKey` 写明「至少 16 字节，需不少于 128 位熵；不再直接作为密钥使用」。
- **升级影响**：升级后旧票据全部失效，客户端做一次全握手，可接受。
- **备选**：`ServerConfig.SessionTicketKeys [][16]byte` 静态列表（新到旧），由部署方轮换，类似 `crypto/tls.Config.SetSessionTicketKeys`。两者可以并存，静态列表优先。

### T15 恢复会话绑定 SNI/ALPN，理顺 0-RTT 准入（S6）

这是 M1 中最大的一项，涉及 `tls13gm`、fork 与 `quicgm` 三处，建议按下面四步分提交。

1. **ClientHello 携带 server_name**。`buildClientHello` 在 `ServerName` 非空且不是 IP 字面量时加入 SNI 扩展；`pre_shared_key` 必须保持最后一个扩展。HRR 之后的 CH2 同样携带。
2. **票据格式升到 v0x05**。明文布局在 `lifetime` 之后增加 `sniLen(1) || sni || alpnLen(1) || alpn`，其余不变（`tls13gm/session_ticket.go`）。`ServerHandshaker` 解析 CH 中的 SNI 并记录；`NewSessionTicketWithData` 把本次握手的 SNI 与协商出的 ALPN 写入。旧票据因版本字节不符被 decline，回退全握手。票据里的 SNI/ALPN 只供服务端恢复时比对，客户端不需要读回，所以客户端的返回值与回调签名都不用动。
3. **恢复时比对**。`HandleClientHello` 解出票据里的 SNI/ALPN，与本次 CH 的 SNI（缺失视为空）、协商出的 ALPN 不一致时不选该 PSK（`return nil`，decline），继续全握手。
4. **0-RTT 准入顺序**。`tls13gm.ServerConfig.EarlyDataAcceptor` 的签名增加 `appData []byte`，`HandleClientHello` 把刚解出的 appData 传入。fork 的 `NewGMCryptoSetupServer` 包装一层：先反序列化并执行 `ourParams.ValidFor0RTT`，通过后才调用 `quicgm` 注入的防重放回调。`handleOneServer` 里原有的 `savedParamsValidFor0RTT` 检查保留为兜底。

- **测试**：SNI 不同 → 全握手；ALPN 不同 → 全握手；一致 → 恢复；参数变化时票据不进入防重放缓存；HRR 后仍一致。
- **互通**：重跑 Tongsuo 互通（T35），确认携带 SNI 的 CH 不影响 Tongsuo 服务端。
- **规范依据**：RFC 8446 §4.6.1、RFC 9001 §8.1、RFC 6066 §3。

### T16 解析器 fuzz 目标与夜间 fuzz（S7）

- **新增目标**（种子语料从现有单测的输入收集）：

| 文件 | 目标 | 覆盖面 |
|---|---|---|
| `tls13gm/fuzz_test.go` | `FuzzHandshakeMessageUnmarshal` | 按首字节分派到各消息的 `unmarshalBody` |
| 同上 | `FuzzPreSharedKeyExtension`、`FuzzALPNExtension`、`FuzzSessionTicketPlaintext` | 扩展与票据解析 |
| `tlcp/fuzz_test.go` | `FuzzCBCRecordDecrypt`、`FuzzAEADRecordDecrypt` | 固定密钥构造 `tlcpHalfConn`，断言不 panic、失败返回 `errDecrypt` |
| 同上 | `FuzzHandshakeUnmarshal` | 各握手消息的 `unmarshal` |
| `quicgm/fuzz_test.go` | `FuzzDecodePacketNumber`、`FuzzVarint`、`FuzzLongHeader`、`FuzzShortHeader` | 包号重建、varint、包头解析 |

- **CI**：新增 `.github/workflows/fuzz.yml`，夜间调度加手动触发，对每个目标执行 `go test -run=^$ -fuzz=<名称> -fuzztime=60s ./<包>`，失败时上传崩溃输入。常规 CI 不用改：fuzz 目标会以种子语料作为普通测试运行。
- **验收**：三个包各有不少于 2 个目标；`docs/security/gosec-configuration.md` 第 36 行的描述与实际一致。

## 4. M2：工程加固

### T20 安全策略与供应链配套

- **SECURITY.md**：支持的版本范围、报告渠道（在仓库设置中开启 private vulnerability reporting 后用 "Report a vulnerability"）、响应时限、请勿公开提 issue。
- **`.github/dependabot.yml`**：`gomod`（根目录与 `quic-go/` 两个 directory）与 `github-actions`，每周。
- **Action 钉提交哈希**：`actions/checkout`、`actions/setup-go`，注释里写明对应版本。
- **工具版本**：随 T5 钉死。`go install` 安装的工具 Dependabot 不会跟踪，建议每月人工检查一次，或改用 `tools.go` 纳入 go.mod。
- **每周 govulncheck**：`schedule` 工作流跑一次 `govulncheck ./...`，stdlib 的新漏洞会像这次一样通过 go 指令基线暴露出来，提前于 CI 变红发现。
- **`.gitignore`**：加入 `.gitnexus/`（目前只靠本机 `.git/info/exclude`）。
- **GitNexus**：重建索引并带 `--pdg`；重新生成 AGENTS.md 头部的统计。

### T21 文档对齐

逐条修正报告 6.1 的表：

- `quic-go/PATCHES.md`：表头改为 v0.65.0；补丁表中间的空行删掉，后半段每行补上首列的 `|`。
- `doc.go`：删除 `sha`，补 `jwt`、`jwks`、`pwHash`、`kdf`、`aes`。
- README 能力矩阵：补上述五个包。
- `docs/design/architecture.md`：`http` 改为 `https`；「均已达生产或互通可用」与 README 的实验标记统一（随 T35 的结论）。
- CONTRIBUTING.md：本地预检补 `golangci-lint run ./...`；「已知待办」链接到本文并只保留未完成项。
- CHANGELOG：在途的依赖升级（gmsm v0.45.4、x/crypto、x/net、quic-go require）补条目。
- 可选：README 的文档列表链接到 `docs/review/`。

### T22 API 差异检查进 CI

- **目的**：让「破坏性内容必须逐条写入 CHANGELOG」有工具支撑。
- **做法**：PR 的 CI 里用 `golang.org/x/exp/cmd/apidiff` 对比基线与 PR 的 API，把输出作为 job 摘要贴出来。具体做法是先对基线提交导出 API 快照，再对 PR 树比较；工具的参数以其 `-h` 为准，落地时先手动跑通一遍再写进 workflow。
- **原则**：只报告不阻断——本项目的策略就是允许破坏性变更。

### T23 版本与分支流程对齐

见裁决 D1、D2。裁决之后只做一件事：让 CONTRIBUTING 的描述与实际做法一致。

### T24 小修集

| 项 | 改动点 | 做法 |
|---|---|---|
| 握手消息上限 | `tls13gm` 消息分派处 | 非 Certificate 消息 64 KiB，Certificate 消息 256 KiB，与 `crypto/tls` 一致 |
| PSK 降级而非中止 | `tls13gm/handshake.go:1387-1396` | 无票据密钥、身份数不为 1 时 `return nil`（decline）；只对 binder 不匹配中止 |
| `MinVersion` | `tlcp/tlcp.go:108-109,139,505`、`cert/tlcp.go` | 删除该字段及 Clone 中的拷贝；`test/cert_tlcp_test.go` 的 `…_MinVersion` 用例随动 |
| 注释更正 | `tlcp/engine_handshake_server.go:247`、`tls13gm.ClientConfig` 类型注释 | iota 顺序与标准库相同；Roots 的约束与新语义一致 |
| 文档注释错位 | `smx509/verify.go:196` | 在「VerifyDualCertPairing verifies ONLY…」之前把注释块拆开 |
| PTO 注入 | `gm_updatable.go:23-28` | 把 `rttStats.PTO` 传给 `startKeyDropTimer`，与上游一致 |
| 传输参数缺失 | `gm_crypto_setup.go:588` | 客户端在握手完成时仍未收到对端参数则报 `TRANSPORT_PARAMETER_ERROR` |
| `kmc.LocalKMC` 护栏 | `kmc/kmc.go` | 文档明示返回明文私钥、仅限开发；可加一个必须显式确认的构造函数 |
| `keycrypt` 互通说明 | `keycrypt/doc.go` | 注明 PBES2 的 AES-256-GCM 方案不在 RFC 8018 内，互通范围限于 gmsm 系工具 |
| `jwt` 全局注册 | `jwt/sm2_sm3.go:24-26` | 文档注明 `init` 会向 golang-jwt 的全局注册表写入 `SM2SM3` |
| golangci-lint 升级 | `ci.yml:112` | 升到 v2.15.0（Go 1.27 下可用）；这是把 go 指令升到 1.27 的前置条件 |
| 互通重跑 | 本地 | ✅ 2026-11-25 完成：Tongsuo 8.5.0（`/opt/local/tongsuo`）全链重跑（握手/应用数据/PSK/0-RTT），
  互通矩阵已更新；顺带修复引擎缺失的客户端 EndOfEarlyData（见「2026-11-25 追加」） |

## 5. M3：结构调整

### T30 fork 并入主模块（A1）

> **状态：已撤销（2026-11-24）。** 本节保留为当初的方案记录。实施中发现下面的升级流程不成立——
> `git subtree pull --prefix=third_party/quic-go` 在目录移动后找不到合并基；补上桥接之后每次升级仍有
> import 块冲突。详见报告勘误第 4 条与 1.1。

**目标**：`go get github.com/iuboy/pollux-go` 之后 QUIC GM 可用；消除根模块与 fork 模块的环；fork 的 GM 代码进入主模块的 `-race` 测试与覆盖率统计。

- **裁决 D3**：并入主模块，还是把 fork 作为独立模块路径发布到单独的仓库。推荐并入，理由是 fork 对上游只改了 27 个文件，而且其中第一方维护的只有 5 个 `gm_*` 文件。
- **步骤**：
  1. **可行性验证**（单独分支，先于一切讨论）：`git mv quic-go third_party/quic-go`；把所有文件里的 `github.com/quic-go/quic-go` 批量替换为 `github.com/iuboy/pollux-go/third_party/quic-go`；把 fork `go.mod` 的依赖并入根 `go.mod`；删除两个 `replace` 与 fork 的 `go.mod`/`go.sum`；`go mod tidy`；全量测试。
  2. **记录数据**：测试时长、模块压缩包体积变化（`golang.org/x/mod/zip`）、CI 各 job 的耗时。
  3. **升级流程改造**：`git subtree pull --prefix=third_party/quic-go …` 之后运行重写脚本并 tidy。脚本放进 `scripts/`，幂等。
  4. **CI**：删除 `fork-test` job；gofmt 的排除从 `^quic-go/` 改为 `^third_party/quic-go/`；golangci-lint 的 `exclude-dirs` 与 gosec 的 `grep -v '/quic-go'` 同步。
  5. **文档**：README「Route C 发布形态」改写；CONTRIBUTING 的 vendored 小节改写；`PATCHES.md` 补一节「升级后必须执行重写脚本」。
- **为什么可行**：fork 的 `internal/handshake` 只导入 `tls13gm` 与 `sm4`，不反向导入 `quic` 或 `quicgm`，并入后不存在包级导入环。`third_party/quic-go/internal/…` 仍然只允许该目录树内导入，`internal` 语义不变。
- **合并冲突的真实规模**：三方合并只在「上游改了导入块」的文件上冲突；上游没动的文件会直接采用重写后的版本。每次上游升级的冲突面与上游在导入层面的改动量成正比，而不是与文件总数成正比。
- **破坏性**：下游若自行 `replace` 并直接导入 `github.com/quic-go/quic-go/…`，需要改导入路径。写入 CHANGELOG。
- **回滚**：整项改动保持在一个合并提交内，可整体 revert。

### T31 `cert → tlcp` 解耦（A2）

- **做法**：`cert/tlcp.go` 移到新包 `cert/tlcp`（包名 `certtlcp`），`TLCPProxyOptions` → `certtlcp.Options`，`BuildTLCPConfig` → `certtlcp.BuildConfig`。调用方只有 `cert/tlcp_test.go` 与 `test/cert_tlcp_test.go`，随动迁移。`cert/doc.go` 的列表更新。`https` 不经过这个构造器，不受影响。
- **不采用的做法**：把构造器挪进 `tlcp` 包。那会让协议层反过来依赖门面。
- **验证**：`go list -deps ./cert | grep -c tlcp` 输出 0。

### T32 `tls13gm` 导出面收缩（A4）

- **现状**：约 179 个导出标识符；fork 与 `quicgm` 实际使用 31 个（报告附录 C）。
- **做法**：分三批，每批一个 PR。
  1. 盘点：对每个导出标识符执行 `grep -rn 'tls13gm\.<名称>' --include='*.go' .`，按使用方分类为「fork/quicgm 使用」「仅测试与 test/ 使用」「无人使用」。可辅以 `go run golang.org/x/tools/cmd/deadcode@latest -test ./...`。
  2. 消息编解码类型（`ClientHelloMsg`、`ServerHelloMsg` 等）及其 `Marshal`/`Unmarshal` 方法下沉到 `internal/tls13msg`；`tls13gm` 包内继续可用，外部不可见。
  3. 其余「无人使用」与「仅测试使用」的导出项改为未导出。测试夹具需要的，在 `internal/` 下提供测试辅助包。
- **约束**：报告附录 C 的 31 个标识符，加上 `test/` 互通测试直接使用的导出项，保持导出。
- **验证**：T22 的 apidiff 输出即 CHANGELOG 的破坏性条目清单。

### T33 `smx509.Verify` 按密钥类型分派（A3）

- **现状**：先走标准库（SM2 叶子必然失败），再走 gmsm。
- **做法**：`IsSM2PublicKey(cert.PublicKey)` 为真直接 `verifySM2`，否则只走标准库。
- **结果**：SM2 叶子省掉一次无效验签；行为不变。T10 的护栏随之只挂在 GM 分支上。
- **验证**：`smx509`、`cert` 现有测试全过。

### T34 恢复 PSK label 可配置（S8）

- **做法**：`ClientConfig` 与 `ServerConfig` 增加 `ResumptionPSKMode`，取值 `ResumptionPSKStandard`（RFC 8446 的 `"res psk"`）或 `ResumptionPSKTongsuo`（`"resumption"`）。默认值见裁决 D6。票据随 T15 的 v0x05 格式记录所用模式，避免两种模式的票据混用。
- **文档**：`tls13gm/labels.go:21-35` 的说明补充该 label 在 Tongsuo 侧作用的 secret，并引用源码行；互通矩阵写明哪种组合下验证过。
- **验证**：pollux 对 pollux 两种模式各一组；pollux 对 Tongsuo 在 Tongsuo 模式下两个方向都要跑。

### T35 TLCP 定位与互通（A6）

- **互通**：增加 TLCP 与 Tongsuo 的互通测试（Tongsuo 的 TLCP 服务端与客户端两个方向），纳入互通矩阵。
- **定位**：互通通过之前，文档统一写「实验」；通过之后由维护者决定是否改标，并在独立安全审计完成前保留警示。

## 6. M4：补审清单

本次只做了抽查的范围，按包列出补审时的重点。方法与本次相同：完整阅读加沙箱实验。
**2026-11-28：已全部执行**，结论在报告的「补审」一节。

| 包 | 重点 |
|---|---|
| `crl` | 签名验证、过期是否 fail-closed、缓存与 fanout 的并发与无界增长、`NumberSource` 的单调性 |
| `cert` | 加载时的文件权限检查、`Pool` 构造、`load.go`、`tls.go` |
| `https` | 混合监听按首字节识别 TLCP 与 TLS 的短读与超时、Accept 循环的退避、客户端重定向与凭据 |
| `jwt` | HS256/HS512 与 SM2SM3 的既有路径、`exp` 与 `iss`/`aud` 校验、并发 |
| `keycrypt` | PBES2 参数、口令最小长度、是否接受弱遗留 PBE |
| `kmc` | 接口建模、`LocalKMC` 的明文私钥 |
| `sshca` | 证书签发（critical options、principals、有效期、序列号）、校验路径 |
| `sm2` | 信封加密、点压缩与解压、PEM 私钥加密写盘 |
| `sm4` | CBC 模式的 padding 方案与错误可区分性、CTR/CFB 的实例复用、KDF 与 keywrap 的长度校验、CMAC 多段写入的绕行是否仍需要 |
| `sm9`、`zuc`、`aes`、`gmstd`、`kdf` | 封装正确性、输入校验 |
| `tlcp` | `engine_messages.go` 全文、客户端与服务端握手的完整流程、会话恢复的属性一致性 |
| `tls13gm` | 服务端 `ServerFlight`、`NewSessionTicket`、post-handshake 消息处理 |

## 7. 需要维护者裁决的事项

| 编号 | 事项 | 选项 | 建议 |
|---|---|---|---|
| D1 | 版本号格式是否保持 `v0.1.<patch>-<rev>` | 保持（SemVer 预发布，`go get -u` 不自动升级）；或改为不带后缀的 `v0.1.N` | 保持现状与 AGENTS.md 一致；若希望下游能自动获得修复，则去掉后缀。两者都可行，但要在 README 写明下游的升级方式 |
| D2 | 分支流程 | 回到 CONTRIBUTING 的「PR → squash 合并 main → 在 main 打标签」；或改为「在 dev 打标签」并改文档 | 前者让 main 分支保护真正起作用；后者与现状一致但 `main` 会持续过期 |
| D3 | fork 的归宿 | 并入主模块（T30）；或独立仓库发布 | 并入 → **裁决：不并入**（2026-11-24，T30 已撤销） |
| D4 | pinning 的 API 形态 | 对齐 crypto/tls（T11 推荐）；或新增数据型 pin 字段 | 对齐 crypto/tls |
| D5 | 名称约束护栏的策略 | 拒绝；或规范化后放行 | 拒绝 |
| D6 | 恢复 PSK label 的默认值 | RFC 的 `"res psk"`；或 Tongsuo 的 `"resumption"` | 默认 RFC，互通 Tongsuo 的部署显式开启。需先确认 Tongsuo 作为客户端时两个方向都验证过 → **执行时未改默认值**（保持 `"resumption"`，理由见 1.1） |
| D7 | 发版映射 | 见第 1 节的发版建议 | 按建议 |
| D9 | `keycrypt` 是否设口令最小长度 | 现状非空即可（单字符口令能加密 CA 私钥）；或加下限（建议 12 字节） | 加下限并列为本版本的行为变化；用短 PIN 的部署（`mekbuda` 的文件后端）在调用方校验 → **裁决：按建议**（2026-11-28，已实现；下限只加在加密入口，见报告「裁决事项」） |
| D10 | `jwt` 验证的宽松行为 | 保持 golang-jwt 默认（数字字符串的 `exp`、不校验 `iat`、重复 JSON 键取最后一个）；或加严格模式 | 保持，并在包文档写明 → **裁决：按建议**（2026-11-28，已实现） |
| D11 | TLCP 的定位 | 与 Tongsuo 的握手与应用数据已双向互通，未经过第三方审计：维持「实验」，或改标 | 维持，等审计 → **裁决：按建议**（2026-11-28） |
| D12 | 已知票据的 binder 失败是否仍中止握手 | 中止（RFC 8446 §4.2.11，与 OpenSSL 一致，但与未知票据的可区分性构成有效性 oracle）；或也退回完整握手 | 中止 → **裁决：按建议**（2026-11-28） |
| D8 | 本文档的公开 | 报告与本文包含尚未上报 gmsm 的漏洞细节（S1），敏感级别与仓库里已有的 `docs/security/gmsm-upstream-stdlib-sync.md` 相同 | 推送之前先完成上游通报（T10 的一部分） |

## 8. 风险与回滚

| 范围 | 行为变化 | 回滚方式 |
|---|---|---|
| M0 | 无行为变化（T4 升 go 指令、T5 改 CI 调用） | 逐项 revert |
| T10 | 带 host bits 约束的 CA 在 GM 路径上被拒绝 | 单个提交，可独立 revert；保留回归测试 |
| T11、T12 | 破坏性：仅设回调的调用方需改配置；非 SM2 签发的链被拒绝 | 各自一个 PR；CHANGELOG 逐条列出 |
| T14 | 升级后旧票据失效一次全握手 | 保留旧轮换实现一个版本作为开关，或不设开关直接切换 |
| T15 | 票据格式升级、`EarlyDataAcceptor` 签名变化 | 分四步提交，可按步回滚 |
| T30 | 导入路径变化 | 单个合并提交 |

所有任务都应保持「一项任务一个 PR」，出现回归时用 `git bisect` 定位到具体任务。
