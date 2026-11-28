# RFC 8998 互通矩阵 — pollux-go × Tongsuo (BabaSSL)

Route C（`tls13gm` + `quicgm`）的合规性验证记录。互通对象为
[Tongsuo 8.5](https://github.com/Tongsuo-Project/Tongsuo)（原 BabaSSL），RFC 8998 参考实现之一。

## 范围

RFC 8998 定义 TLS 1.3 层国密套件（`TLS_SM4_GCM_SM3` = `0x00C6`，SM2/SM3/SM4）。本矩阵在 **TLS 1.3 over TCP** 层验证 pollux-go 握手引擎与 Tongsuo 的字节级互通。

QUIC 层不在互通范围：Tongsuo/BabaSSL 不提供独立的「QUIC + RFC 8998」可执行对端（QUIC SM4-GCM packet protection 也无正式 RFC 标准化）。pollux-go 的 QUIC transport 层（`quicgm`）通过内部端到端测试验证（`quicgm/zero_rtt_test.go`、`quicgm/listener_test.go`）。

## 矩阵

| 方向        | 模式               | Tongsuo 角色                                               | pollux-go 角色                       | 结果                             |
| ----------- | ------------------ | ---------------------------------------------------------- | ------------------------------------ | -------------------------------- |
| TCP TLS 1.3 | 1-RTT 全握手       | `s_server`（SM2 证书 + `TLS_SM4_GCM_SM3` + `-groups SM2`） | tls13gm client（TCP record harness） | ✅ 握手成功                       |
| TCP TLS 1.3 | 1-RTT 应用数据双向 | `s_server -rev`（行回显）                                  | tls13gm client（应用数据往返）       | ✅ 双向 SM4-GCM + secret 字节一致 |
| TCP TLS 1.3 | PSK 恢复           | `s_server -naccept 2`（同实例两连接）                      | tls13gm client（标准 RFC 8446 恢复） | ✅ binder/Finished 通过           |
| TCP TLS 1.3 | 0-RTT              | `s_server -max_early_data -early_data`                     | tls13gm client（0-RTT + EndOfEarlyData） | ✅ 0-RTT 接受并解密 + secret 字节一致 |

验证覆盖：ClientHello（`cipher_suites=[0x00C6]`、`supported_groups=[curveSM2]`、`signature_algorithms=[sm2_sm3]`）、ECDHE（curveSM2 共享密钥一致）、HKDF-SM3 密钥调度、SM4-GCM 握手记录保护、CertificateVerify（SM2-SM3 验签）、Finished（SM3 transcript MAC 双向验证）。

**应用数据密钥一致性**：pollux-go 的 `ClientHandshakeTrafficSecret` / `ClientApplicationTrafficSecret` 与 Tongsuo 通过 `-keylogfile` 导出的 NSS keylog 按 client_random 索引**逐字节相等**，证明两端 SM3 HKDF transcript 完全一致。

服务端确认（`s_server` 输出）：`Protocol version: TLSv1.3` / `Ciphersuite: TLS_SM4_GCM_SM3` / `Signature Algorithms: SM2+SM3` / `Supported groups: curveSM2` / `Peer Temp Key: ECDH, SM2, 256 bits`。

## 测试

- `test/tongsuo_rfc8998_test.go::TestRFC8998_Tongsuo_HandshakeInterop` — 起 Tongsuo `s_server`，用 tls13gm 引擎完成 RFC 8998 握手，Finished 验证通过即证明字节级合规。
- `TestRFC8998_Tongsuo_AppDataEcho` — 握手后双向交换 1-RTT 应用数据，对照 NSS keylog 验证 traffic secret 一致。
- 前置条件：Tongsuo/BabaSSL 在 `PATH` 或 `/opt/local/tongsuo/bin/openssl`，缺失则 `t.Skip`。

## 复现

```sh
# 1. 起 Tongsuo s_server（SM2 证书 + RFC 8998）
/opt/local/tongsuo/bin/openssl ecparam -genkey -name SM2 -out server.key
/opt/local/tongsuo/bin/openssl req -x509 -new -key server.key -out server.crt \
    -sm3 -days 30 -subj "/CN=localhost" -sigopt sm2_id:1234567812345678
/opt/local/tongsuo/bin/openssl s_server -accept 127.0.0.1:4433 \
    -cert server.crt -key server.key -tls1_3 -ciphersuites TLS_SM4_GCM_SM3 -groups SM2

# 2. 跑互通测试（自动起 s_server）
go test ./test/ -run TestRFC8998_Tongsuo -v
```

## PSK resumption / 0-RTT（已与 Tongsuo 互通）

采用标准 stateless-ticket 模型（无状态 ticket + PSK 派生 `resumption_master_secret` + `ticket_nonce`）。

三个互通适配点：

- **binder wire 语义**：binder transcript 截断到 `binders_len` 字段前（identities 含、binders 不含），`pre_shared_key` 的 `ext_len` 保持 full 值，匹配 OpenSSL `binderoffset` / Go crypto/tls `bindersOffset`。
- **resumption PSK label**：BabaSSL/Tongsuo 用非标准 `"resumption"` label（非 RFC 8446 §7.1 的 `"res psk"`）派生 resumption PSK。pollux 适配 `"resumption"` 以互通；pollux↔pollux 两端同 label 仍一致。
- **EndOfEarlyData（仅 TLS 记录层）**：服务端接受 0-RTT 后，TLS 记录层客户端必须在 early 密钥下发送 EOE，且 transcript 顺序为 CH, SH, EE, 服务器 Finished, **EOE**, 客户端 Finished（RFC 8446 §4.4.4——缺发或位置错误都会让对端 Finished 摘要校验失败）。QUIC 传输不携带该消息（RFC 9001 §8.3），引擎因此不自动产生它；TLS 记录层在服务器 Finished 之后调用 `(*ClientHandshaker).SendEndOfEarlyData` 完成。

验证（`TestRFC8998_Tongsuo_PSKResume`、`TestRFC8998_Tongsuo_0RTT`）：恢复与 0-RTT 均 PASS，且 0-RTT 用例断言三重证据——服务端 EncryptedExtensions 回显 early_data、连接上解出服务端 NewSessionTicket（服务端端到端完成的探针）、Tongsuo keylog 的 `CLIENT_EARLY_TRAFFIC_SECRET` 与 pollux 客户端 `HandshakeSecrets.ClientEarlyTrafficSecret` 逐字节一致，0-RTT 载荷被服务端解密。pollux↔pollux PSK resume + 0-RTT + TEK 轮换全绿（`Test0RTT_TicketHarvest`、`Test0RTT_DialEarly`、`Test0RTT_TEKRotation`）。

## TLCP 1.1（NTLSv1.1，GB/T 38636-2020）

| 方向        | 模式                          | Tongsuo 角色                          | pollux-go 角色       | 结果                                          |
| ----------- | ----------------------------- | ------------------------------------ | -------------------- | --------------------------------------------- |
| TCP NTLS1.1 | ECC/ECDHE × GCM/CBC 握手（4 套件） | `s_server -enable_ntls`（双证书）    | tlcp client          | ✅ 双向握手完成（2026-11-26）                  |
| TCP NTLS1.1 | ECC/ECDHE × GCM/CBC 握手（4 套件） | `s_client -enable_ntls -ntls`        | tlcp server          | ✅ 双向握手完成（2026-11-26）                  |
| TCP NTLS1.1 | 应用数据回显（4 套件，双向）    | `s_server -rev` / `s_client`          | tlcp client / server | ✅ 回显逐字节一致（2026-11-27）                |

**已验证内容**：ClientHello/ServerHello 编码（版本 0x0101）、双证书交换与顺序、ServerKeyExchange 签名（SM2-with-SM3，默认 UID `1234567812345678`，tbs = `client_random || server_random || uint24(加密证书 DER) || 加密证书 DER`）、ECC 模式 CKE（SM2 EncryptASN1 加密预主密钥，前 2 字节为版本号）、ECDHE 模式的客户端强制双证认证、密钥块派生与 SM4 记录保护（握手 flight 双向解密验证）、Finished 双向校验——全部字节级一致。验证入口：`test/tongsuo_tlcp_test.go`（测试内对生成的双证书做证书-密钥配对断言——不配对的证书会把所有下游失败伪装成 "bad signature"）。

**空应用数据记录（2026-11-27 修复）**：握手后的第一次应用数据往返此前两个方向都失败。原因不在帧格式——握手末尾的 Finished 用的是同一套记录保护，双向验证通过，帧格式本就兼容。OpenSSL/Tongsuo 在握手后的第一次应用数据写之前会发一条**空记录**（`tls1_allocate_write_buffers` 的 empty record prefix，针对 CBC 攻击的 1/n-1 拆分），而引擎的 `Read` 把空记录写进空缓冲区后直接返回，`bytes.Buffer` 对空缓冲区报 `io.EOF`——一条合法的、认证通过的空记录就让连接看起来被对端关闭。现在 `Read` 跳过空记录，连续空记录的上限为 32（同 OpenSSL 的 `MAX_EMPTY_RECORDS`）。回归：`tlcp/empty_record_test.go`。

**一处更正**：2026-11-26 的记录把这一现象写成「记录帧格式差异导致的阻塞」，是把「明文为空」误读成「解密失败」；同一轮还把 CLI 探针的失败归因于 `-rev`/`-quiet`，实际同样是这条空记录。

**Tongsuo CLI 的 NTLS 旗标约定**（本地反复踩坑后确认，来源：Tongsuo 仓库 `test/recipes/70-test_ntlssni.t`）：服务端用 `-enable_ntls` + `-sign_cert/-sign_key/-enc_cert/-enc_key`（专用证书槽位）；客户端用 `-enable_ntls -ntls` 成对给出。单独 `-ntls` 会走通用 TLS 状态机并对 0x0101 版本报 internal error——那是旗标误用，不是实现缺陷。用 `exec` 启动 `s_server`/`s_client` 时要把它们的 stdin 保持打开：stdin 即刻 EOF 会让进程在读到回显之前就收工。`-quiet` 隐含 `-ign_eof`，`s_client` 在 stdin 读到 EOF 后不会主动断开，连接由对端关闭结束。

## 环境

- 2026-06：Tongsuo 8.5.0-pre1（OpenSSL 3.5.6 兼容）——首轮 1-RTT、PSK 恢复
- 2026-11-25：Tongsuo 8.5.0（OpenSSL 3.5.9 兼容）——`0.1.2-5` 握手改动后全链重跑，含 0-RTT + EndOfEarlyData
- 2026-11-26：Tongsuo 8.5.0——TLCP/NTLS 首轮互通（双向握手 × 4 套件）
- 2026-11-27：Tongsuo 8.5.0——TLCP/NTLS 应用数据回显双向 × 4 套件通过（空记录修复后）
