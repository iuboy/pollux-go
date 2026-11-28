package tlcp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/iuboy/pollux-go/internal/memsecure"
	polluxsmx509 "github.com/iuboy/pollux-go/smx509"
)

// This file implements the client-side TLCP full handshake for ECC cipher
// suites (GB/T 38636-2020 §6.4.5). Phase 3 scope:
//   - ECC key exchange (SM2 public-key encryption of the PMS)
//   - Full handshake (no session resume, no client auth yet)
//   - Dual-certificate parsing and (optional) verification
//
// The handshake follows the standard TLS 1.2 full-handshake flow with TLCP's
// dual-certificate twist: the server sends two certificates ([sign, enc]) and
// the client encrypts the PMS with the encryption cert's SM2 public key.
//
// Reference: gotlcp/tlcp/handshake_client.go (structure consulted; rewritten for
// the pollux engine using the Phase 1/2 primitives).

// --- ClientHello construction ---

// tlcpMakeClientHello builds the ClientHello message. Phase 3 advertises the
// ECC SM4 suites, SM2 curve, and the SM2+SM3 signature algorithm.
func tlcpMakeClientHello(config *tlcpEngineConfig) (*tlcpClientHelloMsg, error) {
	suites := config.cipherSuites
	if len(suites) == 0 {
		// 空列表回退与 DefaultCipherSuites 保持一致(ECDHE+GCM,前向保密)。
		// 此前回退到 static-ECC(无 PFS)+CBC 套件,与包级默认安全姿态
		// 矛盾——直接配置 tlcpEngineConfig 的调用方会静默降级。
		suites = DefaultCipherSuites()
	}
	// NextProtos 校验与 stdlib makeClientHello 对齐（编码约束详见
	// validateNextProtos）：经 Client()/configToNative 构造的连接已在构造期
	// 校验过，此处兜底直构 tlcpEngineConfig 的调用方（引擎级测试/内嵌方）——
	// mustMarshal 对 marshal 错误 panic，校验兜底后非法配置只会得到显式
	// error（fail-closed）。
	if err := validateNextProtos(config.nextProtos); err != nil {
		return nil, err
	}
	random := make([]byte, 32)
	// Per TLCP (like TLS 1.2), the first 4 bytes carry gmt_unix_time.
	binary.BigEndian.PutUint32(random, uint32(time.Now().Unix()))
	if _, err := io.ReadFull(config.rand, random[4:]); err != nil {
		return nil, err
	}
	return &tlcpClientHelloMsg{
		version:                      tlcpVersionTLCP,
		random:                       random,
		sessionID:                    nil, // Phase 3: no session resume
		cipherSuites:                 suites,
		compressionMethods:           []uint8{0}, // null compression
		serverName:                   config.serverName,
		supportedCurves:              []tlcpCurveID{tlcpCurveSM2},
		supportedSignatureAlgorithms: []tlcpSignatureScheme{tlcpSigSM2WithSM3},
		// ALPN 提议：仅在本端配置了 NextProtos 时非空（wire 行为随之变化）；
		// 空配置不提议 ALPN 扩展，与历史行为逐字节一致。config.nextProtos
		// 在 configToNative 已做防御性拷贝且此后只读，直接共享切片头。
		alpnProtocols: config.nextProtos,
	}, nil
}

// --- Client handshake driver ---

// clientHandshake drives the full TLCP client handshake (Phase 3: ECC suites,
// no session resume, no client auth). On success the connection's in/out half
// conns hold the negotiated traffic keys and handshakeStatus is set by the
// caller (Handshake).
func (c *tlcpConn) clientHandshakeReal() error {
	config := c.config
	if config == nil {
		return errors.New("tlcp: nil config")
	}
	// Fail closed (mirrors crypto/tls handshake_client.go): the certificate
	// verifier runs hostname matching under DNSName = ServerName, and an empty
	// DNSName makes it skip hostname matching entirely. "Verification enabled
	// + empty ServerName" would therefore degrade to chain-only validation —
	// any certificate issued under a trusted CA would be accepted. Callers
	// must name the server or explicitly opt out with InsecureSkipVerify.
	if config.serverName == "" && !config.insecureSkipVerify {
		return errors.New("tlcp: either ServerName or InsecureSkipVerify must be specified in Config")
	}

	// 0. Load a cached session (keyed by server identity: SNI + remote address)
	// so we can offer to resume. Binding SNI into the key prevents reusing a
	// session authenticated under one server identity against a different
	// service that shares the same IP (resume skips certificate verification).
	// A session that negotiated a protocol this configuration no longer offers
	// is left alone: resuming it could only yield a protocol the client would
	// refuse below (RFC 7301 §3.6 — crypto/tls gates its offers the same way).
	if config.sessionCache != nil && c.isClient {
		if sess, ok := config.sessionCache.Get(sessionCacheKey(c.conn.RemoteAddr().String(), config.serverName)); ok && sess != nil && sessionFresh(sess) && sessionProtocolAcceptable(sess, config.nextProtos) {
			c.session = sess
		}
	}

	// 1. Build and send ClientHello (not yet in transcript — written after SH).
	hello, err := tlcpMakeClientHello(config)
	if err != nil {
		return err
	}
	// If we have a cached session, advertise its sessionId to offer resumption.
	if c.session != nil {
		hello.sessionID = c.session.sessionID
	}
	if err := c.writeRecord(tlcpRecordHandshake, mustMarshal(hello)); err != nil {
		return err
	}

	// 2. Read ServerHello.
	shData, err := c.readHandshake(nil)
	if err != nil {
		return err
	}
	var serverHello tlcpServerHelloMsg
	if !serverHello.unmarshal(shData) {
		return errors.New("tlcp: failed to parse ServerHello")
	}
	if serverHello.version != tlcpVersionTLCP {
		return fmt.Errorf("tlcp: server chose version %04x, want %04x", serverHello.version, tlcpVersionTLCP)
	}
	// vers/haveVers are read by writeRecord under out.mu (see engine_conn.go);
	// write them under the same lock so Close()'s alert goroutine can't observe
	// a torn update while a concurrent Handshake() is mid-flight.
	c.out.mu.Lock()
	c.vers = serverHello.version
	c.haveVers = true
	c.out.mu.Unlock()
	c.cipherSuite = serverHello.cipherSuite

	suite := tlcpLookupCipherSuite(serverHello.cipherSuite)
	if suite == nil {
		return fmt.Errorf("tlcp: server selected unknown cipher suite %04x", serverHello.cipherSuite)
	}
	// Verify the server's choice is one we actually offered, preventing
	// downgrade attacks where a malicious server selects a suite the client
	// did not advertise.
	offers := hello.cipherSuites
	if len(offers) == 0 {
		offers = config.cipherSuites
	}
	suiteOffered := false
	for _, id := range offers {
		if id == serverHello.cipherSuite {
			suiteOffered = true
			break
		}
	}
	if !suiteOffered {
		return fmt.Errorf("tlcp: server selected cipher suite %04x that was not offered", serverHello.cipherSuite)
	}
	if serverHello.compressionMethod != 0 {
		return errors.New("tlcp: server selected non-null compression")
	}
	c.serverName = config.serverName
	// ALPN 信任门：服务端选择的协议必须落在客户端实际提议的列表内
	// （提议列表由 tlcpMakeClientHello 从 Config.NextProtos 填充）。恶意
	// 服务器选出的未提议协议会让 ConnectionState().NegotiatedProtocol
	// 报告任意值（与 tls13gm 已修的 ALPN 信任族同类），此处 fail-closed。
	// 服务端不回 ALPN 扩展视为未协商，客户端按空协议继续——stdlib TLS 1.2
	// 语义（TLCP 非 QUIC，不适用 RFC 9001 §8.1 的强制协商）。
	if serverHello.alpnProtocol != "" {
		offered := false
		for _, p := range hello.alpnProtocols {
			if p == serverHello.alpnProtocol {
				offered = true
				break
			}
		}
		if !offered {
			return errors.New("tlcp: server selected ALPN protocol that was not offered")
		}
	}
	c.clientProtocol = serverHello.alpnProtocol

	// 2b. Resume branch: server echoed our sessionId and we have a matching
	// cached session. Skip the full handshake and reuse the cached master secret.
	//
	// A server that resumes the session but names another application protocol
	// violates RFC 7301 §3.6 (a resumed session keeps the protocol it was
	// created with). The server has committed to resuming at this point, so a
	// full handshake cannot replace it: abort, and drop the session.
	if c.resumedSessionProtocolMismatch(&serverHello) {
		got, want := serverHello.alpnProtocol, c.session.alpnProtocol
		c.discardSession()
		return fmt.Errorf("tlcp: server resumed the session with ALPN protocol %q, want %q (RFC 7301 §3.6)", got, want)
	}
	if c.serverResumedSession(&serverHello) {
		if err := c.clientResumeHandshake(suite, hello, &serverHello, shData); err != nil {
			c.discardSession()
			return err
		}
		c.didResume = true
		return nil
	}
	// If we offered a session but the server declined (different/empty
	// sessionId), the offered session is dead: this server will never resume
	// it. Evict it from the cache (sessionId key + sni/addr key) via
	// discardSession, not just the in-memory reference — otherwise the dead
	// session keeps being offered on every reconnection until its 24h lifetime
	// expires（死会话被持续提议 = 每次 reconnect 都白跑一轮拒绝路径）.
	c.discardSession()

	// 3. Initialize transcript and feed ClientHello + ServerHello.
	transcript := newTLCPFinishedHash()
	transcript.Write(mustMarshal(hello))
	transcript.Write(shData)

	// 4. Read Certificate (dual: [sign, enc, ...chain]).
	certData, err := c.readHandshake(transcript)
	if err != nil {
		return err
	}
	var certMsg tlcpCertificateMsg
	if !certMsg.unmarshal(certData) || len(certMsg.certificates) < 2 {
		return errors.New("tlcp: server did not present a dual certificate pair")
	}
	signCertDER := certMsg.certificates[0]
	encCertDER := certMsg.certificates[1]
	c.peerCertificates = certMsg.certificates

	// 5. Parse the encryption certificate to extract its SM2 public key.
	encCert, err := polluxsmx509.ParseCertificate(encCertDER)
	if err != nil {
		return fmt.Errorf("tlcp: parse encryption certificate: %w", err)
	}
	encPub, ok := encCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("tlcp: encryption cert public key is not ECDSA (SM2)")
	}
	signCert, err := polluxsmx509.ParseCertificate(signCertDER)
	if err != nil {
		return fmt.Errorf("tlcp: parse signing certificate: %w", err)
	}
	signPub, ok := signCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("tlcp: signing cert public key is not ECDSA (SM2)")
	}
	sigType, err := tlcpSigTypeForSuite(suite.id)
	if err != nil {
		return err
	}
	isECDHE := suite.flags&tlcpFlagECDHE != 0

	// 6. Read ServerKeyExchange and verify its signature.
	skeData, err := c.readHandshake(transcript)
	if err != nil {
		return err
	}
	var ske tlcpServerKeyExchangeMsg
	if !ske.unmarshal(skeData) || len(ske.key) < 2 {
		return errors.New("tlcp: failed to parse ServerKeyExchange")
	}
	var ecdheState *tlcpECDHEClientState
	if isECDHE {
		ecdheState, err = tlcpECDHEClientProcessSKE(sigType, signPub, hello.random, serverHello.random, ske.key)
		if err != nil {
			return fmt.Errorf("tlcp: ECDHE ServerKeyExchange: %w", err)
		}
	} else {
		if err := tlcpECCProcessServerKeyExchange(sigType, signPub, hello.random, serverHello.random, encCertDER, ske.key); err != nil {
			return fmt.Errorf("tlcp: ServerKeyExchange verification: %w", err)
		}
	}

	// 6b. Verify the server's dual-certificate chain against configured root CAs.
	if !config.insecureSkipVerify {
		roots := polluxsmx509.NewCertPool()
		for _, raw := range config.rootCAs {
			rc, err := polluxsmx509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("tlcp: failed to parse root CA: %w", err)
			}
			roots.AddCert(rc)
		}
		if roots.Len() == 0 {
			return errors.New("tlcp: no root CAs configured for verification")
		}
		// Build an intermediates pool from the extra certs in the chain
		// (certMsg.certificates[2:] are intermediate CA certs). A malformed
		// intermediate is a handshake failure, not silently skipped: chain
		// verification would then run with a missing intermediate and produce a
		// confusing "unknown authority" error that hides the real parse failure.
		intermediates := polluxsmx509.NewCertPool()
		for _, raw := range certMsg.certificates[2:] {
			ic, err := polluxsmx509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("tlcp: failed to parse intermediate certificate: %w", err)
			}
			intermediates.AddCert(ic)
		}
		// Verify the server's dual-certificate pair: both chains (and hence
		// the CA signatures on the sign cert used for ServerKeyExchange/
		// CertificateVerify and on the enc cert) against the root pool, plus
		// the pairing constraints (same CA, same subject, correct key usages).
		if err := polluxsmx509.VerifyDualCertSignatures(signCert, encCert, polluxsmx509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			DNSName:       config.serverName,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return fmt.Errorf("tlcp: server dual certificate verification failed: %w", err)
		}
	}

	// 7. Read optional CertificateRequest, then ServerHelloDone.
	nextData, err := c.readHandshake(transcript)
	if err != nil {
		return err
	}
	certRequested := false
	var crData []byte
	if nextData[0] == tlcpTypeCertificateRequest {
		certRequested = true
		crData = nextData
		var cr tlcpCertificateRequestMsg
		if !cr.unmarshal(crData) {
			return errors.New("tlcp: failed to parse CertificateRequest")
		}
		nextData, err = c.readHandshake(transcript)
		if err != nil {
			return err
		}
	}
	var shd tlcpServerHelloDoneMsg
	if !shd.unmarshal(nextData) {
		return errors.New("tlcp: failed to parse ServerHelloDone")
	}

	// 7b. If the server requested a certificate, send a Certificate message.
	// Per TLS/TLCP, after a CertificateRequest the client MUST send a
	// Certificate message (which may be empty) to avoid handshake desync.
	var pms []byte
	if certRequested {
		var certs [][]byte
		if config.clientCerts != nil {
			certs = [][]byte{config.clientCerts.signCertDER, config.clientCerts.encCertDER}
		}
		clientCertMsg := &tlcpCertificateMsg{certificates: certs}
		if err := c.writeHandshakeRecord(clientCertMsg, transcript); err != nil {
			return err
		}
	}

	// 8. Generate and send ClientKeyExchange (ECC: SM2-encrypted PMS; ECDHE:
	// ephemeral key + MQV-derived PMS).
	var ckePayload []byte
	if isECDHE {
		if config.clientCerts == nil || config.clientCerts.encDecrypter == nil {
			return errors.New("tlcp: ECDHE requires a client encryption certificate")
		}
		pms, ckePayload, err = tlcpECDHEClientGenerateCKE(ecdheState, config.clientCerts.encDecrypter, encPub)
	} else {
		pms, ckePayload, err = tlcpECCGenerateClientKeyExchange(c.vers, config.rand, encPub)
	}
	if err != nil {
		zeroBytes(pms)
		return err
	}
	cke := &tlcpClientKeyExchangeMsg{ciphertext: ckePayload}
	if err := c.writeHandshakeRecord(cke, transcript); err != nil {
		zeroBytes(pms)
		return err
	}

	// 8b. Send CertificateVerify (if we sent a client signing cert): SM2 sign
	// over the transcript hash up to this point.
	if certRequested && config.clientCerts != nil && config.clientCerts.signSigner != nil {
		signed := transcript.sum()
		sig, err := tlcpSignHandshake(config.rand, sigType, config.clientCerts.signSigner, signed)
		if err != nil {
			zeroBytes(pms)
			return err
		}
		cv := &tlcpCertificateVerifyMsg{signature: sig}
		if err := c.writeHandshakeRecord(cv, transcript); err != nil {
			zeroBytes(pms)
			return err
		}
	}

	// 9. Derive master secret and establish traffic keys.
	masterSecret := tlcpMasterFromPreMaster(pms, hello.random, serverHello.random)
	zeroBytes(pms)
	if err := c.establishKeys(suite, masterSecret, hello.random, serverHello.random); err != nil {
		zeroBytes(masterSecret)
		return err
	}

	// 10. Send CCS + client Finished (buffered, then flushed).
	c.buffering.Store(true)
	if err := c.writeRecord(tlcpRecordChangeCipherSpec, []byte{1}); err != nil {
		zeroBytes(masterSecret) // mirror clientResumeHandshake: clear secret on every error path
		return err
	}
	finished := &tlcpFinishedMsg{verifyData: transcript.clientSum(masterSecret)}
	if err := c.writeHandshakeRecord(finished, transcript); err != nil {
		zeroBytes(masterSecret)
		return err
	}
	if err := c.flush(); err != nil {
		zeroBytes(masterSecret)
		return err
	}

	// 11. Read server CCS + Finished.
	if err := c.readServerCCSAndFinished(transcript, masterSecret); err != nil {
		zeroBytes(masterSecret)
		return err
	}

	// 12. Cache the session for future resumption (full handshake only).
	c.createNewClientSession(&serverHello, masterSecret)

	zeroBytes(masterSecret)
	return nil
}

// serverResumedSession reports whether the server agreed to resume the session
// the client offered. Requires a cached session, a non-empty echoed sessionId
// in ServerHello, and that the two sessionIds match (GB/T 38636-2020 §6.4.5.3).
// resumedSessionProtocolMismatch reports whether the server echoed this
// client's sessionId — so it resumed the session — under another application
// protocol than the one the session was created with.
func (c *tlcpConn) resumedSessionProtocolMismatch(serverHello *tlcpServerHelloMsg) bool {
	return c.session != nil &&
		len(c.session.sessionID) > 0 &&
		len(serverHello.sessionID) > 0 &&
		bytes.Equal(serverHello.sessionID, c.session.sessionID) &&
		serverHello.alpnProtocol != c.session.alpnProtocol
}

func (c *tlcpConn) serverResumedSession(serverHello *tlcpServerHelloMsg) bool {
	return c.session != nil &&
		len(c.session.sessionID) > 0 &&
		len(serverHello.sessionID) > 0 &&
		bytes.Equal(serverHello.sessionID, c.session.sessionID) &&
		serverHello.version == c.session.version &&
		serverHello.cipherSuite == c.session.cipherSuite &&
		serverHello.alpnProtocol == c.session.alpnProtocol
}

// discardSession removes the offered session from the cache after a failed
// resume attempt (GB/T 38636-2020 §6.4.5.2.1: a session is invalidated on
// handshake error). Two entry points: the client-side resume handshake failed
// mid-flight, and the server declined the offered session (fell back to a full
// handshake)——两者都意味着该会话已死，缓存条目（sessionId 键 + sni/addr 键）
// 一并删除，避免死会话被后续连接持续提议至 24h 过期。
func (c *tlcpConn) discardSession() {
	if c.config == nil || c.config.sessionCache == nil || c.session == nil {
		return
	}
	// sessionId 键唯一归属本会话：无条件删除。
	c.config.sessionCache.Put(clientSessionKey(c.session.sessionID), nil)
	// sni/addr 键为同一 serverName 的并行连接共享：仅当仍指向本会话时删除。
	// 无条件删除会误删其他连接刚写入的新会话（如 A 拒绝-resume 的清理窗口
	// 内 B 已完成全握手并把新会话写入同键），使 B 的下次连接多跑一轮全握手。
	c.discardSessionIdentityKey()
	c.session = nil
}

// discardSessionIdentityKey 条件删除 sni/addr 身份键。内置 LRU 经
// removeIfSession 在缓存锁内原子完成比对与删除；自定义 SessionCache（仅有
// Get/Put 面）以 Get 克隆比对 + Put(nil) 尽力而为——比对与删除之间存在窗口
// （并行连接可在两步之间覆写同键），最坏结果退化为误删一次新会话（损失一次
// 重握手），概率与影响面均较无守卫版本大幅收敛。
func (c *tlcpConn) discardSessionIdentityKey() {
	idKey := sessionCacheKey(c.conn.RemoteAddr().String(), c.config.serverName)
	if lc, ok := c.config.sessionCache.(*lruSessionCache); ok {
		lc.removeIfSession(idKey, c.session)
		return
	}
	got, ok := c.config.sessionCache.Get(idKey)
	if !ok || got == nil || !bytes.Equal(got.sessionID, c.session.sessionID) {
		return // 键为空或已被其他连接的新会话接管：不动
	}
	c.config.sessionCache.Put(idKey, nil)
}

// createNewClientSession stores the freshly negotiated session so a subsequent
// connection to the same peer can resume. Only called after a successful full
// handshake (resume does not refresh the cache).
func (c *tlcpConn) createNewClientSession(serverHello *tlcpServerHelloMsg, masterSecret []byte) {
	if c.config == nil || c.config.sessionCache == nil {
		return
	}
	msCopy := make([]byte, len(masterSecret))
	copy(msCopy, masterSecret)
	peerCertsCopy := make([][]byte, len(c.peerCertificates))
	copy(peerCertsCopy, c.peerCertificates)
	sess := &SessionState{
		sessionID:        serverHello.sessionID,
		version:          c.vers,
		cipherSuite:      c.cipherSuite,
		masterSecret:     msCopy,
		peerCertificates: peerCertsCopy,
		alpnProtocol:     c.clientProtocol,
		createdAt:        time.Now(),
	}
	key := clientSessionKey(sess.sessionID)
	c.config.sessionCache.Put(key, sess)
	c.config.sessionCache.Put(sessionCacheKey(c.conn.RemoteAddr().String(), c.config.serverName), sess)
}

// clientResumeHandshake drives the client-side abbreviated (resume) handshake.
// Resume ordering (opposite of full): establishKeys → read server CCS+Finished
// → send client CCS+Finished. The transcript covers only ClientHello +
// ServerHello. masterSecret comes from the cached session (no re-derivation).
func (c *tlcpConn) clientResumeHandshake(suite *tlcpCipherSuite, hello *tlcpClientHelloMsg, serverHello *tlcpServerHelloMsg, shData []byte) error {
	transcript := newTLCPFinishedHash()
	transcript.Write(mustMarshal(hello))
	transcript.Write(shData)

	masterSecret := make([]byte, len(c.session.masterSecret))
	copy(masterSecret, c.session.masterSecret)
	c.peerCertificates = c.session.peerCertificates

	if err := c.establishKeys(suite, masterSecret, hello.random, serverHello.random); err != nil {
		zeroBytes(masterSecret)
		return err
	}

	// Resume: server sends its Finished first, client reads then sends its own.
	if err := c.readServerCCSAndFinished(transcript, masterSecret); err != nil {
		zeroBytes(masterSecret)
		return err
	}

	c.buffering.Store(true)
	if err := c.writeRecord(tlcpRecordChangeCipherSpec, []byte{1}); err != nil {
		zeroBytes(masterSecret)
		return err
	}
	finished := &tlcpFinishedMsg{verifyData: transcript.clientSum(masterSecret)}
	if err := c.writeHandshakeRecord(finished, transcript); err != nil {
		zeroBytes(masterSecret)
		return err
	}
	if err := c.flush(); err != nil {
		zeroBytes(masterSecret)
		return err
	}

	zeroBytes(masterSecret)
	return nil
}

// establishKeys and hmacSM3Size are defined in engine_conn.go (shared by
// client + server handshake drivers).

// readServerCCSAndFinished reads the server's ChangeCipherSpec (switching the
// input cipher) and Finished message, verifying the server's verify_data.
func (c *tlcpConn) readServerCCSAndFinished(transcript *tlcpFinishedHash, masterSecret []byte) error {
	// The serverFinished is read WITHOUT feeding the transcript (nil), because
	// serverSum must cover the transcript state up to (but not including) the
	// serverFinished itself. Mirrors gotlcp readFinished (nil then transcriptMsg).
	finData, err := c.readHandshake(nil)
	if err != nil {
		return err
	}
	var fin tlcpFinishedMsg
	if !fin.unmarshal(finData) {
		return errors.New("tlcp: failed to parse server Finished")
	}
	want := transcript.serverSum(masterSecret)
	if constantTimeEq(fin.verifyData, want) != 1 {
		// Do not leak the expected verify_data — it is derived from the master
		// secret and transcript hash; exposing it could enable Finished-message
		// oracle attacks (same posture as the server side, readClientCCSAndFinished).
		return errors.New("tlcp: server's Finished verify_data mismatch")
	}
	// Now feed the verified serverFinished into the transcript.
	transcript.Write(finData)
	return nil
}

// mustMarshal panics on marshal error (used for ClientHello which is freshly built).
func mustMarshal(m interface{ marshal() ([]byte, error) }) []byte {
	b, err := m.marshal()
	if err != nil {
		panic(err)
	}
	return b
}

// zeroBytes overwrites b with zeros (sensitive material).
// Delegates to memsecure.ZeroBytes for multi-layer defense against dead-store
// elimination (crypto/subtle XOR + unsafe write + runtime.KeepAlive).
func zeroBytes(b []byte) {
	memsecure.ZeroBytes(b)
}

// Replace the conn.go clientHandshake stub with the real driver (build-tag
// guard ensures single definition).
func (c *tlcpConn) clientHandshake() error { return c.clientHandshakeReal() }
