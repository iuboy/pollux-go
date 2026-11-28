package tls13gm

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/iuboy/pollux-go/internal/memsecure"
	"github.com/iuboy/pollux-go/sm2"
	"github.com/iuboy/pollux-go/smx509"
)

// HandshakeSecrets holds the QUIC packet-protection keys for all three
// encryption levels produced by a completed TLS 1.3 GM handshake. Each pair is
// derived from the corresponding traffic secret via DeriveQUICPacketKeys, so
// each side can build a quicgm.QUICPacketProtector for Initial, Handshake, and
// 1-RTT packets.
type HandshakeSecrets struct {
	// Initial level: derived from the DCID via DeriveQUICInitialSecrets.
	ClientInitialKeys, ServerInitialKeys *QUICPacketKeys
	// 0-RTT level: derived from the early secret (client early traffic). Only
	// set in PSK mode with early data offered or accepted; the client sends,
	// the server opens.
	ClientEarlyKeys *QUICPacketKeys
	// Handshake level: derived from the handshake secret (c/s hs traffic).
	ClientHandshakeKeys, ServerHandshakeKeys *QUICPacketKeys
	// Application (1-RTT) level: derived from the master secret (c/s ap traffic).
	ClientApplicationKeys, ServerApplicationKeys *QUICPacketKeys
	// ClientApplicationTrafficSecret / ServerApplicationTrafficSecret are the raw
	// 1-RTT traffic secrets, exposed so a QUIC transport can initiate key updates
	// via tls13gm.QUICKeyUpdate. Not zeroed by Zero() (the transport owns the
	// copy used for key rotation).
	ClientApplicationTrafficSecret, ServerApplicationTrafficSecret []byte
	// ClientHandshakeTrafficSecret / ServerHandshakeTrafficSecret are the raw
	// handshake-level traffic secrets, exposed so a non-QUIC consumer (e.g. a
	// TLS 1.3 record-layer interop harness) can derive record keys for the
	// Handshake flight. Not zeroed by Zero() (same ownership rule).
	ClientHandshakeTrafficSecret, ServerHandshakeTrafficSecret []byte
	// ClientEarlyTrafficSecret is the raw 0-RTT traffic secret
	// (client_early_traffic_secret), set alongside ClientEarlyKeys for the
	// same consumer: a TLS record layer derives its 0-RTT record keys from it.
	// Unlike the other raw secrets it has no later use once the early-data
	// phase is over, so DiscardEarlyKeys zeroes it. Not zeroed by Zero().
	ClientEarlyTrafficSecret []byte
}

// Zero securely zeroes every key set in the secret bundle. Call it once the
// connection that owns these keys has closed. Nil fields are skipped.
//
// Scope: Zero zeroes the packet-protection key sets (Initial/0-RTT/Handshake/
// 1-RTT) but NOT the raw traffic secrets (Client/ServerApplicationTrafficSecret,
// Client/ServerHandshakeTrafficSecret, ClientEarlyTrafficSecret) — those are
// owned by the transport for key rotation. To also clear the traffic secrets
// (e.g. after a connection is fully torn down and no further key update is
// possible), call ZeroAll instead.
func (h *HandshakeSecrets) Zero() {
	if h == nil {
		return
	}
	for _, k := range []*QUICPacketKeys{
		h.ClientInitialKeys, h.ServerInitialKeys,
		h.ClientEarlyKeys,
		h.ClientHandshakeKeys, h.ServerHandshakeKeys,
		h.ClientApplicationKeys, h.ServerApplicationKeys,
	} {
		if k != nil {
			k.Zero()
		}
	}
}

// ZeroAll zeroes the packet-protection key sets AND the raw traffic secrets
// (Client/ServerApplicationTrafficSecret, Client/ServerHandshakeTrafficSecret,
// ClientEarlyTrafficSecret).
//
// Use this instead of Zero when the owning connection is fully closed and will
// never initiate another key update — for example, after a QUIC connection has
// terminated and its transport-side copies of the traffic secrets have been
// independently cleared. Calling ZeroAll while the transport still holds
// references to these slices for ongoing key rotation would leave the transport
// with zeroed keys; in that case prefer Zero.
//
// Like Zero, it skips nil fields and is safe to call on a nil receiver.
func (h *HandshakeSecrets) ZeroAll() {
	if h == nil {
		return
	}
	h.Zero()
	for _, s := range [][]byte{
		h.ClientApplicationTrafficSecret, h.ServerApplicationTrafficSecret,
		h.ClientHandshakeTrafficSecret, h.ServerHandshakeTrafficSecret,
		h.ClientEarlyTrafficSecret,
	} {
		if len(s) > 0 {
			memsecure.ZeroBytes(s)
		}
	}
}

// discardEarly drops the 0-RTT level: zeroes the early packet keys and the
// early traffic secret. Both have no use once the early-data phase is over.
func (h *HandshakeSecrets) discardEarly() {
	if h.ClientEarlyKeys != nil {
		h.ClientEarlyKeys.Zero()
		h.ClientEarlyKeys = nil
	}
	memsecure.ZeroBytes(h.ClientEarlyTrafficSecret)
	h.ClientEarlyTrafficSecret = nil
}

// equalConstantTime reports whether a and b are equal in constant time.
func equalConstantTime(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// ErrHelloRetryRequest is returned by HandleServerHello when the server replies
// with a HelloRetryRequest (a ServerHello carrying the sentinel random) instead
// of a real ServerHello. The caller should then call HandleHelloRetryRequest to
// produce ClientHello2 and resend it on the Initial stream.
var ErrHelloRetryRequest = errors.New("tls13gm: server sent HelloRetryRequest")

// clientHandshakePhase tracks client-side handshake progress so the step-wise
// Handle* methods enforce the RFC 8446 server-flight ordering (ServerHello,
// EncryptedExtensions, Certificate, CertificateVerify, Finished). The QUIC
// transport feeds these messages one at a time via CRYPTO frames; the phase
// guard makes each step idempotent-by-refusal (calling a step out of order or
// twice is an error rather than silently corrupting the transcript hash).
type clientHandshakePhase uint8

const (
	clientPhaseNone clientHandshakePhase = iota // ClientHello not yet sent
	clientAfterClientHello
	clientAfterServerHello
	clientAfterEncryptedExtensions
	clientAfterCertificate
	clientAfterCertificateVerify
	clientAfterServerFinished
	// clientFailed is terminal: a step errored after mutating the transcript
	// hash, so the handshaker can no longer accept retries (re-running the
	// failed step would double-add its message and corrupt every later
	// verify_data). Every further step refuses to run.
	clientFailed
)

// serverHandshakePhase is the server-side ordering guard, mirroring
// clientHandshakePhase: HandleClientHello → ServerFlight → HandleClientFinished
// (→ NewSessionTicket). Without it, a transport delivering duplicated or
// reordered CRYPTO frames could double-add a ClientHello to the transcript or
// drive HandleClientFinished against an unkeyed server — both fail-closed
// today but only by accident, surfacing as an opaque verify_data mismatch
// instead of a clean ordering error.
type serverHandshakePhase uint8

const (
	serverPhaseNone serverHandshakePhase = iota
	serverAfterClientHello
	serverAfterFlight
	serverAfterClientFinished
	serverFailed
)

// ClientHandshaker drives the TLS 1.3 GM handshake from the client side. It is
// transport-agnostic: it produces and consumes raw handshake-message bytes
// (4-byte header + body), which QUIC carries in CRYPTO frames.
type ClientHandshaker struct {
	// dcid 种子 QUIC Initial 包保护密钥（RFC 9001 §5.2）。真实拷贝自
	// ClientConfig（独立底层数组，第四轮批 C 后续），调用方改写原切片不影响
	// handshaker。
	dcid       []byte
	ephemeral  *sm2.PrivateKey // ECDHE key for this handshake
	transcript *transcript

	// Peer certificate verification. When insecureSkipVerify is false the server
	// leaf (taken from the Certificate message) is verified against rootPool and
	// serverName via smx509.Verify before its public key is trusted for
	// CertificateVerify. insecureSkipVerify disables that check (testing only).
	insecureSkipVerify bool
	rootPool           *smx509.CertPool
	intermediates      *smx509.CertPool
	serverName         string
	verifyPeerCert     func(rawCerts [][]byte) error

	// derived secrets
	handshakeSecret        []byte
	masterSecret           []byte
	resumptionMasterSecret []byte
	clientHSTraffic        []byte
	serverHSTraffic        []byte
	secrets                HandshakeSecrets

	// leafCert is the verified server leaf from the Certificate step; the
	// CertificateVerify step needs its public key. Held across steps because the
	// step-wise API processes the flight one message at a time.
	leafCert *x509.Certificate

	// phase enforces server-flight ordering across the step-wise Handle* methods.
	phase clientHandshakePhase

	// localTransportParams is the raw QUIC transport parameters advertised in
	// the ClientHello (RFC 9001 §8). May be nil for a non-QUIC (TCP record layer)
	// consumer; a QUIC transport always supplies it. 真实拷贝自 ClientConfig
	// （独立底层数组，第四轮批 C 后续），调用方改写原切片不影响 ClientHello
	// 的通告内容。
	localTransportParams []byte
	// peerTransportParams is the raw QUIC transport parameters received in the
	// server's EncryptedExtensions. Available after HandleEncryptedExtensions.
	peerTransportParams []byte
	// clientHello1Full is the full ClientHello1 bytes (header + body), retained
	// only between ClientHello() and a potential HelloRetryRequest so the
	// transcript can be reset per RFC 8446 §4.4.1. Cleared after use.
	clientHello1Full []byte

	// resumptionPSK is the derived PSK keying the binder / early secret;
	// resumptionIdentity is the opaque pre_shared_key identity (the server's
	// encrypted ticket); resumptionObfAge is the obfuscated ticket age. 真实
	// 拷贝自 ClientConfig(独立底层数组):Zero() 会清零这两个字段,若与调用
	// 方 Config 别名共享,擦除 handshaker 会连带破坏调用方仍持有的凭据副本
	// (第四轮审计 P2 修复,原实现为直接别名)。
	resumptionPSK      []byte
	resumptionIdentity []byte
	resumptionObfAge   uint32
	resumptionPSKMode  ResumptionPSKMode
	offerEarlyData     bool
	// pskMode is set in HandleServerHello when the server selected our PSK. It
	// makes the handshake skip Certificate/CertificateVerify (server omits them
	// in PSK mode) and derive the early secret from resumptionPSK.
	pskMode bool
	// earlyDataAccepted is set in HandleEncryptedExtensions when the server
	// echoed early_data, i.e. it accepted the client's 0-RTT.
	earlyDataAccepted bool
	// nextProtos is the ALPN offer copied from ClientConfig; negotiatedProto is
	// the protocol the server selected in EncryptedExtensions (empty until
	// then, and permanently empty when no ALPN was offered). 真实拷贝（独立底层
	// 数组，第四轮批 C 后续）：string 元素不可变，仅拷贝切片本身即可。
	nextProtos      []string
	negotiatedProto string
	// clientFinishedSent records that ClientFinished has appended the client's
	// Finished to the transcript. HandleNewSessionTicket refuses to run until
	// this is true, because the resumption master secret MUST be derived over
	// the full transcript (CH..client Finished) per RFC 8446 §4.6.1 — deriving
	// it over an incomplete transcript yields a PSK the server will not accept.
	clientFinishedSent bool
	// clientEOESent guards SendEndOfEarlyData against double submission: a
	// second EndOfEarlyData would corrupt the transcript and with it the
	// Finished verify_data.
	clientEOESent bool
	// clientFinishedMsg is the client's Finished message, kept so that a
	// repeated ClientFinished returns the same bytes instead of computing a
	// second one over a transcript that already contains the first.
	clientFinishedMsg []byte
}

// PeerTransportParams returns the raw QUIC transport parameters received from
// the peer (server EncryptedExtensions / client ClientHello). Empty until the
// relevant message has been processed. The QUIC transport layer unmarshals it.
func (c *ClientHandshaker) PeerTransportParams() []byte { return c.peerTransportParams }

// ClientConfig configures a TLS 1.3 GM client handshaker.
//
// Security model: the server leaf is taken from the peer's Certificate message
// (not pre-supplied) and verified against Roots with ServerName before its
// public key is trusted for CertificateVerify. Every certificate of the chain
// must be signed with SM2-with-SM3 (sm2sigsm3), the only signature algorithm
// RFC 8998 defines for the chain — a chain carrying any other algorithm is
// rejected. This is fail-closed — when InsecureSkipVerify is false, Roots MUST
// be non-nil or the constructor rejects the configuration.
// VerifyPeerCertificate is additive (as in crypto/tls) and never stands in for
// Roots; certificate pinning is expressed the crypto/tls way,
// InsecureSkipVerify plus a fail-closed VerifyPeerCertificate.
type ClientConfig struct {
	// DCID seeds the QUIC Initial packet-protection keys (RFC 9001 §5.2). Required.
	// The handshaker takes a private copy at construction, so the caller may
	// freely reuse or mutate the slice afterwards.
	DCID []byte

	// ServerName is the DNS name matched against the server leaf's SAN/CN
	// during PKI verification. It is also sent as the server_name extension
	// (RFC 6066) unless it is empty or an IP literal, and a session resumed
	// with a ticket must present the same name it was issued for. Leave empty
	// only when pinning via VerifyPeerCertificate.
	ServerName string

	// Roots is the trusted root certificate pool for chain verification.
	// Required unless InsecureSkipVerify is set. A nil Roots together with
	// VerifyPeerCertificate (and InsecureSkipVerify false) is rejected at
	// construction: the callback is additive and cannot replace a trust
	// anchor.
	Roots *smx509.CertPool

	// Intermediates is an optional pool of non-root intermediary certificates
	// used to build the chain when they are not sent in the Certificate message.
	Intermediates *smx509.CertPool

	// InsecureSkipVerify disables chain and hostname verification. On its own
	// it accepts ANY certificate — keep it to self-signed test fixtures. To
	// pin certificates, set it together with VerifyPeerCertificate and make
	// the whole trust decision in the callback; this is exactly how crypto/tls
	// expresses pinning.
	InsecureSkipVerify bool

	// VerifyPeerCertificate, if set, is invoked with the raw DER certificate
	// chain from the Certificate message. It is ADDITIVE: when Roots is set it
	// runs only after chain verification succeeded and can only reject
	// further (use it to add checks on top of PKI, or to pin). When
	// InsecureSkipVerify is set it is the only trust decision, so it MUST fail
	// closed on a chain it does not recognize.
	VerifyPeerCertificate func(rawCerts [][]byte) error

	// NextProtos is the ALPN protocol list offered in the ClientHello
	// (RFC 7301). RFC 9001 §8.1 requires QUIC endpoints to negotiate ALPN, so
	// a QUIC caller must set it. When non-empty the handshake fails closed:
	// the server must select exactly one of the offered protocols. The
	// handshaker copies the slice at construction (string elements are
	// immutable, so a slice-level copy suffices).
	NextProtos []string

	// TransportParameters is the raw marshaled QUIC transport parameters to
	// advertise in the ClientHello (RFC 9001 §8). Optional for a non-QUIC
	// consumer; a QUIC transport layer supplies it so the peer can configure the
	// connection. tls13gm carries the bytes verbatim. The handshaker takes a
	// private copy at construction, so the caller may freely reuse or mutate
	// the slice afterwards.
	TransportParameters []byte

	// ResumptionPSK is the resumption PSK (derived by this client from the
	// resumption master secret via deriveResumptionPSK, NOT the opaque ticket
	// bytes). The client uses it to key the pre_shared_key binder and the 0-RTT
	// early secret. Pair with ResumptionIdentity and ResumptionObfuscatedTicketAge.
	// When nil, a full (certificate) handshake is performed. The handshaker
	// takes a private copy at construction, so the caller may freely reuse or
	// zero its own slice afterwards; ClientHandshaker.Zero does not touch it.
	ResumptionPSK []byte
	// ResumptionIdentity is the opaque pre_shared_key identity sent in the
	// ClientHello — the Ticket field from a server NewSessionTicket (an encrypted
	// stateless ticket under RFC 8446). The server decrypts it to recover the
	// PSK; the client never uses the identity bytes as a key. Copied at
	// construction, like ResumptionPSK.
	ResumptionIdentity []byte
	// ResumptionObfuscatedTicketAge is the obfuscated_ticket_age for the PSK
	// identity: (ticket_age + ticket_age_add) mod 2^32, computed by the caller
	// from the original NewSessionTicket's TicketAgeAdd and the elapsed time.
	ResumptionObfuscatedTicketAge uint32
	// ResumptionAppData is the opaque application-data blob that traveled in
	// the resumption ticket alongside the PSK (see
	// EncryptSessionTicketWithData). tls13gm never interprets it; a QUIC
	// transport sets it to the server's transport parameters harvested with
	// the ticket, so 0-RTT data can be sent under the restored limits. A QUIC
	// caller attempting 0-RTT MUST supply it (the GM transport declines 0-RTT
	// without it, mirroring crypto/tls). 别名裁决：ClientHandshaker 不持有该
	// 值——0-RTT 恢复参数由 QUIC 传输层从其自留的 ClientConfig 读取——本包
	// 构造器因此不拷贝它，持有期由 QUIC 层的契约约束。
	ResumptionAppData []byte
	// EarlyData, when true with ResumptionPSK, makes the client offer 0-RTT
	// (the ClientHello carries early_data; early traffic keys are derived).
	// When false, PSK resumption proceeds without 0-RTT (no early_data
	// extension). Servers that don't support 0-RTT will still accept the PSK.
	EarlyData bool

	// ResumptionPSKMode selects the label used to turn a NewSessionTicket into
	// the resumption PSK. It must match the issuing server's mode. The zero
	// value keeps the Tongsuo-compatible label (see ResumptionPSKMode).
	ResumptionPSKMode ResumptionPSKMode
}

// NewClientHandshaker prepares a client handshaker from an explicit, fail-closed
// ClientConfig. See ClientConfig for the security model.
func NewClientHandshakerWithConfig(cfg ClientConfig) (*ClientHandshaker, error) {
	if len(cfg.DCID) == 0 {
		return nil, errors.New("tls13gm: dcid is required to seed Initial keys")
	}
	if !cfg.InsecureSkipVerify && cfg.Roots == nil {
		if cfg.VerifyPeerCertificate != nil {
			// crypto/tls semantics: the callback is additive, never a trust
			// anchor. Staying silent here would turn "set a callback, expect it
			// to run on top of PKI" into "skip PKI entirely".
			return nil, errors.New("tls13gm: VerifyPeerCertificate is additive and cannot replace Roots; for certificate pinning set InsecureSkipVerify and make the trust decision in the callback")
		}
		return nil, errors.New("tls13gm: ClientConfig.Roots is required (use InsecureSkipVerify only for testing)")
	}
	// With Roots configured, HandleCertificate verifies the chain under
	// DNSName = ServerName; an empty DNSName makes smx509 skip hostname
	// matching, silently degrading to chain-only validation (any certificate
	// issued under a trusted CA would pass). Fail closed instead.
	if !cfg.InsecureSkipVerify && cfg.Roots != nil && cfg.ServerName == "" {
		return nil, errors.New("tls13gm: ClientConfig.ServerName is required when Roots is set (an empty ServerName silently skips hostname verification)")
	}
	priv, err := generateCurveSM2KeyPair()
	if err != nil {
		return nil, fmt.Errorf("tls13gm: generate ECDHE keypair: %w", err)
	}
	clientIn, serverIn, err := DeriveQUICInitialSecrets(cfg.DCID)
	if err != nil {
		return nil, err
	}
	cInit, err := DeriveQUICPacketKeys(clientIn)
	if err != nil {
		return nil, err
	}
	sInit, err := DeriveQUICPacketKeys(serverIn)
	if err != nil {
		return nil, err
	}
	// 保留切片字段的别名裁决(第四轮批 C 后续,与批 C 的 PSK 拷贝同语义:
	// handshaker 持有私有副本,调用方构造后可自由复用/改写 Config):
	//   - dcid/TransportParameters:[]byte 逐字段真实拷贝(独立底层数组);
	//   - NextProtos:[]string 拷贝切片本身,string 元素不可变,无需逐元素复制;
	//   - ResumptionAppData:ClientHandshaker 不持有该值(0-RTT 恢复参数由 QUIC
	//     传输层从其自留的 ClientConfig 读取),本构造器无可拷贝面;
	//   - ServerName 等字符串与 Roots/Intermediates/VerifyPeerCertificate:不可变
	//     值或共享指针,别名安全。
	// nil 输入经 append(nil, ...) 保持 nil:len(nextProtos)==0(不 offer ALPN)与
	// localTransportParams==nil(不通告)的判定语义不变;resumptionPSK/
	// resumptionIdentity 同理,pskMode/EarlyData 判定(len == 0)不受影响。
	return &ClientHandshaker{
		dcid:               append([]byte(nil), cfg.DCID...),
		ephemeral:          priv,
		transcript:         newTranscript(),
		insecureSkipVerify: cfg.InsecureSkipVerify,
		rootPool:           cfg.Roots,
		intermediates:      cfg.Intermediates,
		serverName:         cfg.ServerName,
		verifyPeerCert:     cfg.VerifyPeerCertificate,
		secrets:            HandshakeSecrets{ClientInitialKeys: cInit, ServerInitialKeys: sInit},
		// resumptionPSK/resumptionIdentity 真实拷贝(独立底层数组):Zero()
		// 会清零 handshaker 内的副本,别名会让这次擦除连带清空调用方 Config
		// 里仍需复用的 PSK/identity(第四轮审计 P2)。
		localTransportParams: append([]byte(nil), cfg.TransportParameters...),
		resumptionPSK:        append([]byte(nil), cfg.ResumptionPSK...),
		resumptionIdentity:   append([]byte(nil), cfg.ResumptionIdentity...),
		resumptionObfAge:     cfg.ResumptionObfuscatedTicketAge,
		offerEarlyData:       cfg.EarlyData,
		nextProtos:           append([]string(nil), cfg.NextProtos...),
		resumptionPSKMode:    cfg.ResumptionPSKMode,
	}, nil
}

// Secrets returns the packet-protection keys derived so far.
func (c *ClientHandshaker) Secrets() HandshakeSecrets { return c.secrets }

// ClientHello produces the ClientHello1 handshake message, records it in the
// transcript, and retains the full bytes in case the server replies with a
// HelloRetryRequest (see HandleHelloRetryRequest). It must be called once before
// HandleServerHello.
func (c *ClientHandshaker) ClientHello() ([]byte, error) {
	if c.phase != clientPhaseNone {
		// A second ClientHello would double-add to the transcript (and the
		// legitimate second one, after HRR, is produced by
		// HandleHelloRetryRequest, not here).
		return nil, fmt.Errorf("tls13gm: ClientHello called out of order (phase %d)", c.phase)
	}
	full, err := c.buildClientHello(nil)
	if err != nil {
		c.phase = clientFailed
		return nil, err
	}
	c.clientHello1Full = full
	c.transcript.AddMessage(HandshakeTypeClientHello, full[4:])
	c.phase = clientAfterClientHello
	// 0-RTT: when resuming with a PSK, derive the early traffic keys now (over
	// the ClientHello transcript) so the transport can send 0-RTT data before
	// the server responds.
	if c.resumptionPSK != nil && c.offerEarlyData {
		c.secrets.ClientEarlyKeys, c.secrets.ClientEarlyTrafficSecret, err = deriveEarlyTrafficKeys(c.resumptionPSK, c.transcript.Sum())
		if err != nil {
			// The transcript already contains ClientHello; a retry would
			// corrupt it. Mark the handshaker terminally failed.
			c.phase = clientFailed
			return nil, fmt.Errorf("tls13gm: derive 0-RTT keys: %w", err)
		}
	}
	return full, nil
}

// buildClientHello marshals a ClientHello. A non-nil cookie produces
// ClientHello2 — the second ClientHello carrying the server's cookie echoed
// back from a HelloRetryRequest (RFC 8446 §4.1.4). The cookie extension is
// placed before the QUIC transport-params extension.
func (c *ClientHandshaker) buildClientHello(cookie []byte) ([]byte, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	pub, ok := c.ephemeral.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("tls13gm: unexpected ECDHE public key type")
	}
	ch := &clientHelloMsg{
		LegacyVersion: uint16(versionTLS12),
		Random:        random,
		CipherSuites:  []uint16{TLS_SM4_GCM_SM3},
		Extensions: []extension{
			{Type: extensionTypeSupportedVersions, Data: []byte{0x02, 0x03, 0x04}},
			{Type: extensionTypeSignatureAlgorithms, Data: []byte{0x00, 0x02, byte(SM2SigSM3 >> 8), byte(SM2SigSM3 & 0xff)}},
			{Type: extensionTypeSupportedGroups, Data: []byte{0x00, 0x02, byte(curveSM2 >> 8), byte(curveSM2 & 0xff)}},
			{Type: extensionTypeKeyShare, Data: marshalClientKeyShare(curveSM2, sm2.MarshalUncompressed(pub))},
			// Advertise psk_key_exchange_modes in CH1 so the server issues a
			// resumption ticket usable with psk_dhe_ke (RFC 8446 §4.2.9).
			{Type: extensionTypePSKKeyExchangeModes, Data: marshalPSKKeyExchangeModesExtension([]uint8{pskKeyExchangeModeDHEKE})},
		},
	}
	// server_name (RFC 6066 §3): sent for a DNS name, never for an IP literal
	// (crypto/tls behaviour). Besides letting the server pick the right
	// certificate it is one half of the resumption binding — a later resumption
	// ClientHello must carry the same name for the server to select the PSK.
	if c.serverName != "" && net.ParseIP(c.serverName) == nil {
		sni, err := marshalServerNameExtension(c.serverName)
		if err != nil {
			return nil, fmt.Errorf("tls13gm: ClientHello server_name: %w", err)
		}
		ch.Extensions = append(ch.Extensions, extension{Type: extensionTypeServerName, Data: sni})
	}
	// ALPN (RFC 7301 / RFC 9001 §8.1 — mandatory for QUIC): offer the
	// configured protocol list when non-empty. The server must select exactly
	// one of them in EncryptedExtensions or the handshake fails closed at the
	// client.
	if len(c.nextProtos) > 0 {
		alpnExt, err := marshalALPNExtension(c.nextProtos)
		if err != nil {
			return nil, err
		}
		ch.Extensions = append(ch.Extensions, extension{Type: extensionTypeALPN, Data: alpnExt})
	}
	if cookie != nil {
		cookieExt, err := marshalCookieExtension(cookie)
		if err != nil {
			return nil, err
		}
		ch.Extensions = append(ch.Extensions, extension{Type: extensionTypeCookie, Data: cookieExt})
	}
	if c.localTransportParams != nil {
		ch.Extensions = append(ch.Extensions, extension{Type: extensionTypeQUICTransportParams, Data: c.localTransportParams})
	}
	if c.resumptionPSK != nil {
		// PSK resumption: append psk_key_exchange_modes + pre_shared_key (which
		// must be the last extension) and compute the binder over the truncated
		// ClientHello (empty binders list).
		return c.appendPreSharedKey(ch)
	}
	return marshalHandshakeMessage(ch)
}

// appendPreSharedKey adds psk_key_exchange_modes (psk_dhe_ke) and the
// pre_shared_key extension to a ClientHello and returns the marshalled full
// message. The binder is computed over the truncated form (binders list empty)
// per RFC 8446 §4.2.11; pre_shared_key must be the last extension.
func (c *ClientHandshaker) appendPreSharedKey(ch *clientHelloMsg) ([]byte, error) {
	identities := []pskIdentity{{Identity: c.resumptionIdentity, ObfuscatedTicketAge: c.resumptionObfAge}}
	// psk_key_exchange_modes is already in ch.Extensions (added in
	// buildClientHello for every CH). Only append early_data (if offering
	// 0-RTT) here; pre_shared_key is appended after the binder is computed.
	if c.offerEarlyData {
		ch.Extensions = append(ch.Extensions, extension{Type: extensionTypeEarlyData})
	}
	// RFC 8446 §4.2.11: the binder is computed over the ClientHello truncated
	// just before the binders field — identities included, binders excluded,
	// and the pre_shared_key ext_len keeps its full value. pskBinderTranscript
	// adds a placeholder pre_shared_key extension, marshals the full message,
	// and strips the trailing binders field, matching OpenSSL's binderoffset.
	truncated, err := pskBinderTranscript(ch, identities)
	if err != nil {
		return nil, fmt.Errorf("tls13gm: binder transcript: %w", err)
	}
	// RFC 8446 §4.2.11.2: for ClientHello2 the binder transcript is
	// message_hash(ClientHello1) || HRR || Truncate(ClientHello2). The running
	// transcript holds exactly the pre-ClientHello messages at this point —
	// empty for CH1, message_hash(CH1) || HRR for CH2 (ResetForHelloRetry ran
	// before buildClientHello) — so its raw bytes prefixed to the truncated
	// ClientHello reproduce the RFC transcript in both cases. (The server-side
	// binder verification needs no prefix: the pollux server never sends an
	// HRR, so it only ever verifies CH1 binders.)
	prefix := c.transcript.Bytes()
	binder, err := computeResumptionBinder(c.resumptionPSK, append(prefix, truncated...))
	if err != nil {
		return nil, fmt.Errorf("tls13gm: compute binder: %w", err)
	}
	fullExt, err := marshalPreSharedKeyExtension(identities, [][]byte{binder})
	if err != nil {
		return nil, err
	}
	ch.Extensions = append(ch.Extensions, extension{Type: extensionTypePreSharedKey, Data: fullExt})
	return marshalHandshakeMessage(ch)
}

// HandleServerFlight processes the complete server flight (ServerHello,
// EncryptedExtensions, Certificate, CertificateVerify, Finished) in order. It is
// a convenience wrapper around the step-wise Handle* methods for callers that
// receive the whole flight at once. Each argument is a complete handshake message
// (4-byte header + body). Callers receiving messages incrementally (e.g. a QUIC
// transport feeding one CRYPTO frame at a time) should call the step-wise methods
// directly in the same order.
func (c *ClientHandshaker) HandleServerFlight(serverHello, encryptedExt, certificate, certVerify, finished []byte) error {
	if err := c.HandleServerHello(serverHello); err != nil {
		return err
	}
	if err := c.HandleEncryptedExtensions(encryptedExt); err != nil {
		return err
	}
	// PSK mode: server omits Certificate/CertificateVerify.
	if !c.pskMode {
		if err := c.HandleCertificate(certificate); err != nil {
			return err
		}
		if err := c.HandleCertificateVerify(certVerify); err != nil {
			return err
		}
	}
	return c.HandleServerFinished(finished)
}

// HandleServerHello processes the ServerHello: it extracts the server key share,
// completes curveSM2 ECDHE, derives the handshake secret, and derives the
// Handshake-level QUIC packet keys. The transcript now spans ClientHello..ServerHello.
func (c *ClientHandshaker) HandleServerHello(serverHello []byte) error {
	if c.phase != clientAfterClientHello {
		return fmt.Errorf("tls13gm: HandleServerHello called out of order (phase %d)", c.phase)
	}
	shType, shBody, _, err := ReadHandshakeMessage(serverHello)
	if err != nil {
		return fmt.Errorf("tls13gm: read ServerHello: %w", err)
	}
	if shType != HandshakeTypeServerHello {
		return fmt.Errorf("tls13gm: expected ServerHello, got type %d", shType)
	}
	var sh serverHelloMsg
	if err := sh.unmarshalBody(shBody); err != nil {
		return fmt.Errorf("tls13gm: ServerHello: %w", err)
	}
	// legacy_session_id 回显校验(RFC 8446 §4.1.3:echo MUST equal what the
	// client sent)。行为收紧(第四轮审计 P3):tls13gm 客户端在 buildClientHello
	// 中从不发送 legacy_session_id(恒为空),因此任何非空回显都是协议违规,
	// 一律拒绝——此前完全不校验该字段。
	if len(sh.LegacySessionID) > 0 {
		return errors.New("tls13gm: ServerHello echoed a non-empty legacy_session_id but the client sent none (RFC 8446 §4.1.3)")
	}
	// Verify the server actually negotiated the GM cipher suite. pollux only
	// implements TLS_SM4_GCM_SM3; a server selecting anything else is a
	// downgrade attempt we reject (defense in depth; the Finished transcript
	// binding would also catch it).
	if sh.CipherSuite != TLS_SM4_GCM_SM3 {
		return fmt.Errorf("tls13gm: ServerHello negotiated cipher suite %#x, expected TLS_SM4_GCM_SM3", sh.CipherSuite)
	}
	if sh.Random == helloRetryRequestRandom {
		// This is a HelloRetryRequest (a ServerHello carrying the sentinel
		// random), not a real ServerHello. Do not derive keys or advance the
		// transcript; the caller must run HandleHelloRetryRequest and resend
		// ClientHello2 before re-invoking HandleServerHello.
		return ErrHelloRetryRequest
	}
	// RFC 8446 §4.1.3: a real (non-HRR) ServerHello MUST carry supported_versions
	// == 0x0304. Checked after the HRR sentinel check so a HelloRetryRequest
	// (sentinel random) is routed to its own path without requiring the extension.
	sv := findExtension(sh.Extensions, extensionTypeSupportedVersions)
	if len(sv) != 2 || uint16(sv[0])<<8|uint16(sv[1]) != uint16(versionTLS13) {
		return errors.New("tls13gm: ServerHello did not negotiate TLS 1.3")
	}
	if pskSel := findExtension(sh.Extensions, extensionTypePreSharedKey); pskSel != nil {
		// Server selected PSK (psk_dhe_ke). This is only legitimate if the
		// client actually offered a PSK in its ClientHello (resumptionPSK !=
		// nil). A server that selects a PSK the client never offered is a
		// protocol violation — and accepting it would skip
		// Certificate/CertificateVerify below, handing an active attacker a
		// full authentication bypass. Fail closed.
		if c.resumptionPSK == nil {
			return errors.New("tls13gm: ServerHello selected pre_shared_key but client offered none")
		}
		// selected_identity 语义校验(RFC 8446 §4.2.11):ServerHello 的
		// pre_shared_key 扩展体是单个 uint16 的 selected_identity,必须落在
		// 客户端实际提供的身份列表内。tls13gm 客户端恒只提供一个身份(索引
		// 0),任何非零选择(越界/不一致)都是违规——接受会跳过下方
		// Certificate/CertificateVerify。行为收紧(第四轮审计 P3):此前不
		// 解析扩展体,非法索引同样被当作"选中我们的 PSK"。
		if len(pskSel) != 2 {
			return fmt.Errorf("tls13gm: ServerHello pre_shared_key selected_identity is %d bytes, want 2", len(pskSel))
		}
		if selected := uint16(pskSel[0])<<8 | uint16(pskSel[1]); selected != 0 {
			return fmt.Errorf("tls13gm: ServerHello selected_identity %d but the client offered exactly one identity (index 0)", selected)
		}
		c.pskMode = true
	}
	ks := findExtension(sh.Extensions, extensionTypeKeyShare)
	if ks == nil {
		return errors.New("tls13gm: ServerHello missing key_share extension")
	}
	serverKeyBytes, err := parseServerKeyShare(ks, curveSM2)
	if err != nil {
		return fmt.Errorf("tls13gm: ServerHello key_share: %w", err)
	}
	serverPub, err := sm2.UnmarshalUncompressed(serverKeyBytes)
	if err != nil {
		return fmt.Errorf("tls13gm: decode server key share: %w", err)
	}
	sharedSecret, err := curveSM2ECDHE(c.ephemeral, serverPub)
	if err != nil {
		return fmt.Errorf("tls13gm: ECDHE: %w", err)
	}
	defer memsecure.ZeroBytes(sharedSecret)
	c.transcript.AddMessage(shType, shBody)

	// RFC 8446 §7.1: when the offered PSK was NOT selected (no pre_shared_key
	// in the ServerHello), the client MUST compute the early secret from a
	// zero-length PSK, matching the server. Deriving from the offered PSK
	// here desynchronized both sides' key schedules and made every PSK
	// decline (server restart, TEK rotation, third-party peer) a hard
	// handshake failure instead of a graceful fallback to a full handshake.
	earlyPSK := c.resumptionPSK
	if !c.pskMode {
		earlyPSK = nil
	}
	earlySecret, err := deriveEarlySecret(earlyPSK)
	if err != nil {
		c.phase = clientFailed // key schedule inputs are unusable; fail terminally
		return fmt.Errorf("tls13gm: derive early secret: %w", err)
	}
	defer memsecure.ZeroBytes(earlySecret)
	c.handshakeSecret, err = deriveHandshakeSecret(earlySecret, sharedSecret)
	if err != nil {
		c.phase = clientFailed // transcript already includes SH; retries would double-add
		return err
	}
	if c.clientHSTraffic, err = deriveSecret(c.handshakeSecret, labelClientHSTraffic, c.transcript.Sum()); err != nil {
		c.phase = clientFailed
		return err
	}
	if c.serverHSTraffic, err = deriveSecret(c.handshakeSecret, labelServerHSTraffic, c.transcript.Sum()); err != nil {
		c.phase = clientFailed
		return err
	}
	if c.secrets.ClientHandshakeKeys, err = DeriveQUICPacketKeys(c.clientHSTraffic); err != nil {
		c.phase = clientFailed
		return err
	}
	if c.secrets.ServerHandshakeKeys, err = DeriveQUICPacketKeys(c.serverHSTraffic); err != nil {
		c.phase = clientFailed
		return err
	}
	// Copy the traffic secrets into the transport-facing HandshakeSecrets rather
	// than aliasing them. Zero() zeroes the local clientHSTraffic/serverHSTraffic
	// buffers to bound the lifetime of these handshake-only secrets; if the
	// secrets struct aliased the same backing arrays, that Zero would also wipe
	// the transport layer's copies (violating the documented "Zero does NOT zero
	// the raw traffic secrets" contract). DeriveQUICPacketKeys already produced
	// independent key material above; the traffic-secret fields need the same
	// treatment.
	c.secrets.ClientHandshakeTrafficSecret = append([]byte(nil), c.clientHSTraffic...)
	c.secrets.ServerHandshakeTrafficSecret = append([]byte(nil), c.serverHSTraffic...)
	c.phase = clientAfterServerHello
	return nil
}

// HandleHelloRetryRequest processes a HelloRetryRequest (a ServerHello carrying
// the sentinel random): it extracts the server's cookie, resets the transcript
// to message_hash(ClientHello1) || HRR (RFC 8446 §4.4.1), and produces
// ClientHello2 with the cookie echoed back. The caller resends ClientHello2 on
// the Initial stream and then feeds the real ServerHello to HandleServerHello.
//
// Since tls13gm speaks only curveSM2, HRR's key_share group selection is not
// exercised; the cookie (stateless anti-DoS) path is the supported use.
func (c *ClientHandshaker) HandleHelloRetryRequest(hrr []byte) ([]byte, error) {
	if c.phase != clientAfterClientHello {
		return nil, fmt.Errorf("tls13gm: HandleHelloRetryRequest called out of order (phase %d)", c.phase)
	}
	if c.clientHello1Full == nil {
		// clientHello1Full is retained only between ClientHello and the first
		// HRR (consumed by HandleHelloRetryRequest). A nil value here with the
		// phase guard already passed means a SECOND HRR — illegal per
		// RFC 8446 §4.1.4 (a server MUST NOT send HRR twice).
		return nil, errors.New("tls13gm: received a second HelloRetryRequest (RFC 8446 §4.1.4 forbids two HRRs), or HandleHelloRetryRequest before ClientHello")
	}
	hrrType, hrrBody, hrrLen, err := ReadHandshakeMessage(hrr)
	if err != nil {
		return nil, fmt.Errorf("tls13gm: read HelloRetryRequest: %w", err)
	}
	if hrrType != HandshakeTypeServerHello {
		return nil, fmt.Errorf("tls13gm: expected HelloRetryRequest (ServerHello), got type %d", hrrType)
	}
	if hrrLen != len(hrr) {
		// Only the message itself belongs in the transcript; trailing bytes
		// would be hashed as if the server had sent them.
		return nil, fmt.Errorf("tls13gm: HelloRetryRequest has %d trailing bytes", len(hrr)-hrrLen)
	}
	var hrrMsg serverHelloMsg
	if err := hrrMsg.unmarshalBody(hrrBody); err != nil {
		return nil, fmt.Errorf("tls13gm: HelloRetryRequest: %w", err)
	}
	if hrrMsg.Random != helloRetryRequestRandom {
		return nil, errors.New("tls13gm: HandleHelloRetryRequest given a non-HRR ServerHello")
	}
	// HRR 同样是 ServerHello,legacy_session_id_echo 的回显约束一致
	// (RFC 8446 §4.1.4 引用 §4.1.3);客户端恒发空 session id,非空即拒。
	if len(hrrMsg.LegacySessionID) > 0 {
		return nil, errors.New("tls13gm: HelloRetryRequest echoed a non-empty legacy_session_id but the client sent none (RFC 8446 §4.1.3)")
	}
	var cookie []byte
	if cookieData := findExtension(hrrMsg.Extensions, extensionTypeCookie); cookieData != nil {
		cookie, err = parseCookieExtension(cookieData)
		if err != nil {
			return nil, fmt.Errorf("tls13gm: HelloRetryRequest cookie: %w", err)
		}
	}
	// RFC 8446 §4.1.4: an HRR's key_share names the group the server wants in
	// ClientHello2, and MUST be one the client offered — curveSM2 is the only
	// group this client offers, so any other is an illegal_parameter. An HRR
	// carrying neither a key_share nor a cookie asks for nothing
	// (missing_extension). Neither was checked: the client re-sent its
	// existing key share whatever the server had asked for.
	if ks := findExtension(hrrMsg.Extensions, extensionTypeKeyShare); ks != nil {
		if len(ks) != 2 || binary.BigEndian.Uint16(ks) != curveSM2 {
			return nil, fmt.Errorf("tls13gm: HelloRetryRequest asked for key share group %#x, which the client did not offer (RFC 8446 §4.1.4)", ks)
		}
	} else if cookie == nil {
		return nil, errors.New("tls13gm: HelloRetryRequest carries neither key_share nor cookie (RFC 8446 §4.1.4)")
	}
	// RFC 8446 §4.4.1: transcript becomes message_hash(CH1) || HRR.
	// hrr 已经成功解出完整 ServerHello 消息,长度守卫在此不可达;防御性
	// 返回仅守住"转写永不静默 desync"的契约(第四轮审计 P3)。
	if err := c.transcript.ResetForHelloRetry(c.clientHello1Full, hrr); err != nil {
		return nil, fmt.Errorf("tls13gm: reset transcript for HelloRetryRequest: %w", err)
	}
	// RFC 8446 §4.2.10: "a client MUST NOT offer early data" in ClientHello2.
	// The CH1-derived early keys cover the CH1 transcript, which was just
	// replaced by message_hash(CH1) || HRR — they can never match what the
	// server would derive, so zero and drop them; the transport is told via
	// its own 0-RTT-discard path (Get0RTTSealer then reports unavailable).
	c.offerEarlyData = false
	c.DiscardEarlyKeys()
	// ClientHello2 carries the echoed cookie. Single curveSM2 group: reuse the
	// existing ephemeral (HRR does not select a different group here).
	ch2, err := c.buildClientHello(cookie)
	if err != nil {
		return nil, err
	}
	c.transcript.AddMessage(HandshakeTypeClientHello, ch2[4:])
	c.clientHello1Full = nil         // ClientHello1 consumed
	c.phase = clientAfterClientHello // await the real ServerHello
	return ch2, nil
}

// HandleEncryptedExtensions records EncryptedExtensions in the transcript. No
// keys are derived; it exists to keep the transcript hash consistent for the
// later CertificateVerify/Finished computations.
func (c *ClientHandshaker) HandleEncryptedExtensions(encryptedExt []byte) error {
	if c.phase != clientAfterServerHello {
		return fmt.Errorf("tls13gm: HandleEncryptedExtensions called out of order (phase %d)", c.phase)
	}
	eeType, eeBody, _, err := ReadHandshakeMessage(encryptedExt)
	if err != nil {
		return fmt.Errorf("tls13gm: read EncryptedExtensions: %w", err)
	}
	if eeType != HandshakeTypeEncryptedExtensions {
		return fmt.Errorf("tls13gm: expected EncryptedExtensions, got type %d", eeType)
	}
	var ee encryptedExtensionsMsg
	if err := ee.unmarshalBody(eeBody); err != nil {
		return fmt.Errorf("tls13gm: EncryptedExtensions: %w", err)
	}
	if tp := findExtension(ee.Extensions, extensionTypeQUICTransportParams); tp != nil {
		c.peerTransportParams = tp
	}
	// ALPN (RFC 7301 / RFC 9001 §8.1): a client that offered a protocol list
	// must have exactly one of its offered protocols selected — anything else
	// (no ALPN in EE, a multi-element list, or a protocol we never offered)
	// fails the handshake.
	if len(c.nextProtos) > 0 {
		alpn := findExtension(ee.Extensions, extensionTypeALPN)
		if alpn == nil {
			return errors.New("tls13gm: server did not negotiate an ALPN protocol (RFC 9001 §8.1 requires ALPN for QUIC)")
		}
		selected, err := parseALPNExtension(alpn)
		if err != nil {
			return fmt.Errorf("tls13gm: server ALPN: %w", err)
		}
		if len(selected) != 1 {
			return fmt.Errorf("tls13gm: server ALPN selection must carry exactly one protocol, got %d", len(selected))
		}
		offered := false
		for _, p := range c.nextProtos {
			if p == selected[0] {
				offered = true
				break
			}
		}
		if !offered {
			return fmt.Errorf("tls13gm: server selected ALPN protocol %q which the client did not offer", selected[0])
		}
		c.negotiatedProto = selected[0]
	}
	// The server echoes early_data only when it accepted the client's 0-RTT —
	// and only the 0-RTT the client actually offered with a PSK the server
	// selected. Accepting an echo when we never offered early_data would let a
	// malicious server flip ConnectionState().Used0RTT (visibility lie), and
	// RFC 8446 §4.2.10 permits the EE early_data extension only on PSK
	// handshakes — gate on both.
	if c.offerEarlyData && c.pskMode && hasExtension(ee.Extensions, extensionTypeEarlyData) {
		c.earlyDataAccepted = true
	}
	c.transcript.AddMessage(eeType, eeBody)
	// In PSK mode the server omits Certificate/CertificateVerify, so advance
	// straight to the Finished-expecting phase.
	if c.pskMode {
		c.phase = clientAfterCertificateVerify
	} else {
		c.phase = clientAfterEncryptedExtensions
	}
	return nil
}

// HandleCertificate parses the server Certificate chain, verifies the leaf
// against the configured roots (fail-closed unless InsecureSkipVerify), runs the
// optional VerifyPeerCertificate callback, and records it. The verified leaf is
// retained for HandleCertificateVerify.
func (c *ClientHandshaker) HandleCertificate(certificate []byte) error {
	if c.phase != clientAfterEncryptedExtensions {
		return fmt.Errorf("tls13gm: HandleCertificate called out of order (phase %d)", c.phase)
	}
	certType, certBody, _, err := ReadHandshakeMessage(certificate)
	if err != nil {
		return fmt.Errorf("tls13gm: read Certificate: %w", err)
	}
	// The step-wise handlers each own one message type; every other one checks
	// it. Without the check a message of any type carrying a certificate body
	// was accepted and recorded as a Certificate.
	if certType != HandshakeTypeCertificate {
		return fmt.Errorf("tls13gm: expected Certificate, got type %d", certType)
	}
	var certMsg certificateMsg
	if err := certMsg.unmarshalBody(certBody); err != nil {
		return fmt.Errorf("tls13gm: Certificate: %w", err)
	}
	if len(certMsg.CertificateList) == 0 {
		return errors.New("tls13gm: server sent an empty Certificate chain")
	}
	// Parse the whole chain once. Every certificate must be signed with
	// SM2-with-SM3: the client offered exactly one signature algorithm
	// (sm2sigsm3), and RFC 8446 §4.4.2.2 requires chain signatures to be among
	// the offered algorithms. gmsm's SM2-curve check stops a non-SM2 leaf at
	// CertificateVerify anyway, but only with a misleading "signature
	// verification failed" — and a chain mixing in other algorithms (an
	// RSA-signed intermediate above an SM2 leaf) would verify without notice.
	chain := make([]*x509.Certificate, len(certMsg.CertificateList))
	for i, entry := range certMsg.CertificateList {
		cert, err := smx509.ParseCertificate(entry.Certificate)
		if err != nil {
			return fmt.Errorf("tls13gm: parse certificate[%d]: %w", i, err)
		}
		if !smx509.IsSM2WithSM3Signed(cert) {
			return fmt.Errorf("tls13gm: certificate[%d] is signed with %s, but only SM2-with-SM3 (sm2sigsm3) was offered", i, cert.SignatureAlgorithm)
		}
		chain[i] = cert
	}
	leaf := chain[0]
	if !c.insecureSkipVerify {
		// PKI verification: chain to a trusted root, hostname match, validity,
		// SM2 signature. Fail-closed. Roots is non-nil here (the constructor
		// rejects nil Roots unless InsecureSkipVerify is set); VerifyPeerCertificate
		// never substitutes for it — it runs after this block.
		opts := smx509.VerifyOptions{DNSName: c.serverName}
		if c.rootPool != nil {
			opts.Roots = c.rootPool
		}
		// The intermediates the server SENT are part of the Certificate
		// message's whole purpose — feed them into chain building instead of
		// demanding the client pre-load them (which pushes callers toward the
		// anti-pattern of adding intermediates to Roots, promoting untrusted
		// CAs to trust anchors). Configured intermediates still contribute.
		if len(certMsg.CertificateList) > 1 || c.intermediates != nil {
			pool := smx509.NewCertPool()
			if c.intermediates != nil {
				for _, inter := range c.intermediates.Certificates() {
					pool.AddCert(inter)
				}
			}
			for _, inter := range chain[1:] {
				pool.AddCert(inter)
			}
			opts.Intermediates = pool
		}
		if err := smx509.Verify(leaf, opts); err != nil {
			return fmt.Errorf("tls13gm: server certificate verification failed: %w", err)
		}
	}
	if c.verifyPeerCert != nil {
		rawCerts := make([][]byte, len(certMsg.CertificateList))
		for i, e := range certMsg.CertificateList {
			rawCerts[i] = e.Certificate
		}
		if err := c.verifyPeerCert(rawCerts); err != nil {
			return fmt.Errorf("tls13gm: VerifyPeerCertificate: %w", err)
		}
	}
	c.transcript.AddMessage(HandshakeTypeCertificate, certBody)
	c.leafCert = leaf
	c.phase = clientAfterCertificate
	return nil
}

// HandleCertificateVerify verifies the server's CertificateVerify against the
// verified leaf's public key (transcript = ClientHello..Certificate).
func (c *ClientHandshaker) HandleCertificateVerify(certVerify []byte) error {
	if c.phase != clientAfterCertificate {
		return fmt.Errorf("tls13gm: HandleCertificateVerify called out of order (phase %d)", c.phase)
	}
	cvType, cvBody, _, err := ReadHandshakeMessage(certVerify)
	if err != nil {
		return fmt.Errorf("tls13gm: read CertificateVerify: %w", err)
	}
	if cvType != HandshakeTypeCertificateVerify {
		return fmt.Errorf("tls13gm: expected CertificateVerify, got type %d", cvType)
	}
	var cv certificateVerifyMsg
	if err := cv.unmarshalBody(cvBody); err != nil {
		return fmt.Errorf("tls13gm: CertificateVerify: %w", err)
	}
	if cv.SignatureScheme != SM2SigSM3 {
		return fmt.Errorf("tls13gm: CertificateVerify signature scheme %04x is not SM2SigSM3", cv.SignatureScheme)
	}
	serverPubCert, ok := c.leafCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("tls13gm: server cert public key is not ECDSA")
	}
	if !verifyCertificateVerify(serverPubCert, serverCertificateVerifyContext, c.transcript.Sum(), cv.Signature) {
		return errors.New("tls13gm: CertificateVerify signature verification failed")
	}
	c.transcript.AddMessage(cvType, cvBody)
	c.phase = clientAfterCertificateVerify
	return nil
}

// HandleServerFinished verifies the server Finished (transcript =
// ClientHello..CertificateVerify), records it, and derives the Application-level
// (1-RTT) QUIC packet keys from the master secret. After this returns, Secrets()
// exposes the full Initial/Handshake/Application key set.
func (c *ClientHandshaker) HandleServerFinished(finished []byte) error {
	if c.phase != clientAfterCertificateVerify {
		return fmt.Errorf("tls13gm: HandleServerFinished called out of order (phase %d)", c.phase)
	}
	finType, finBody, _, err := ReadHandshakeMessage(finished)
	if err != nil {
		return fmt.Errorf("tls13gm: read Finished: %w", err)
	}
	if finType != HandshakeTypeFinished {
		return fmt.Errorf("tls13gm: expected Finished, got type %d", finType)
	}
	var fin finishedMsg
	if err := fin.unmarshalBody(finBody); err != nil {
		return fmt.Errorf("tls13gm: Finished: %w", err)
	}
	serverFinishedKey, err := deriveFinishedKey(c.serverHSTraffic)
	if err != nil {
		return err
	}
	defer memsecure.ZeroBytes(serverFinishedKey)
	expected, err := computeFinishedVerifyData(serverFinishedKey, c.transcript.Sum())
	if err != nil {
		return err
	}
	defer memsecure.ZeroBytes(expected)
	if !equalConstantTime(expected, fin.VerifyData) {
		return errors.New("tls13gm: server Finished verify_data mismatch")
	}
	c.transcript.AddMessage(finType, finBody)

	// Application keys (transcript = CH..server Finished)
	c.masterSecret, err = deriveMasterSecret(c.handshakeSecret)
	if err != nil {
		c.phase = clientFailed // transcript mutated; retries would double-add
		return err
	}
	cAP, err := deriveSecret(c.masterSecret, labelClientAPTraffic, c.transcript.Sum())
	if err != nil {
		c.phase = clientFailed
		return err
	}
	sAP, err := deriveSecret(c.masterSecret, labelServerAPTraffic, c.transcript.Sum())
	if err != nil {
		c.phase = clientFailed
		return err
	}
	c.secrets.ClientApplicationTrafficSecret = cAP
	c.secrets.ServerApplicationTrafficSecret = sAP
	if c.secrets.ClientApplicationKeys, err = DeriveQUICPacketKeys(cAP); err != nil {
		c.phase = clientFailed
		return err
	}
	if c.secrets.ServerApplicationKeys, err = DeriveQUICPacketKeys(sAP); err != nil {
		c.phase = clientFailed
		return err
	}
	c.phase = clientAfterServerFinished
	return nil
}

// SendEndOfEarlyData returns the EndOfEarlyData message (RFC 8446 §4.2.10) for
// a TLS record layer to send under the early traffic keys, and records it in
// the transcript. Call it after HandleServerFinished (or HandleServerFlight)
// and before ClientFinished, and send it ahead of the client's Finished: the
// client's verify_data covers the message, the server's does not, so that is
// the only position at which both Finished checks pass (RFC 8446 §4.4.4).
// Recorded any earlier it breaks the server's Finished check; any later it
// lands after the client's Finished and silently changes the resumption master
// secret, so the next resumption fails its binder. Both are refused.
//
// QUIC transports never carry EndOfEarlyData — RFC 9001 §8.3 ends the 0-RTT
// phase implicitly — and must not call this.
func (c *ClientHandshaker) SendEndOfEarlyData() ([]byte, error) {
	if !c.offerEarlyData || !c.earlyDataAccepted {
		return nil, errors.New("tls13gm: SendEndOfEarlyData requires an accepted early_data offer")
	}
	// Position: between the server's Finished and the client's. After
	// ClientFinished the phase is unchanged, so clientFinishedSent marks that
	// boundary.
	if c.phase != clientAfterServerFinished || c.clientFinishedSent {
		return nil, fmt.Errorf("tls13gm: SendEndOfEarlyData called out of order (phase %d); it belongs between HandleServerFinished and ClientFinished", c.phase)
	}
	if c.clientEOESent {
		return nil, errors.New("tls13gm: EndOfEarlyData already sent")
	}
	c.transcript.AddMessage(HandshakeTypeEndOfEarlyData, nil)
	c.clientEOESent = true
	return []byte{HandshakeTypeEndOfEarlyData, 0x00, 0x00, 0x00}, nil
}

// ClientFinished produces the client's Finished message (verify_data over the
// transcript CH..server Finished, keyed by the client handshake traffic secret)
// and records it. HandleServerFlight must have completed.
func (c *ClientHandshaker) ClientFinished() ([]byte, error) {
	if c.phase != clientAfterServerFinished {
		return nil, errors.New("tls13gm: HandleServerFinished must complete before ClientFinished")
	}
	// RFC 8446 §4.4.4: exactly one Finished per handshake. Computing a second
	// one would hash a transcript that already contains the first and yield a
	// different message — and add that to the transcript too, so the
	// resumption master secret would no longer match the server's and the
	// next resumption would fail its binder. A repeat call gets the same
	// message back (a copy, so the cached one cannot be altered).
	if c.clientFinishedSent {
		return append([]byte(nil), c.clientFinishedMsg...), nil
	}
	finishedKey, err := deriveFinishedKey(c.clientHSTraffic)
	if err != nil {
		return nil, err
	}
	defer memsecure.ZeroBytes(finishedKey)
	verifyData, err := computeFinishedVerifyData(finishedKey, c.transcript.Sum())
	if err != nil {
		return nil, err
	}
	defer memsecure.ZeroBytes(verifyData) // full 里的消息副本已由 Marshal 复制
	full, err := marshalHandshakeMessage(&finishedMsg{VerifyData: verifyData})
	if err != nil {
		return nil, err
	}
	c.transcript.AddMessage(HandshakeTypeFinished, full[4:])
	c.clientFinishedSent = true
	c.clientFinishedMsg = full
	return append([]byte(nil), full...), nil
}

// HandleNewSessionTicket processes a post-handshake NewSessionTicket received
// from the server. It derives the resumption master secret over the full
// transcript (CH..client Finished, which is complete once ClientFinished has
// run), then derives the resumption PSK from the ticket nonce (RFC 8446
// §4.6.1). The returned identity is the opaque ticket (to send back as the
// pre_shared_key identity on a later connection); psk is the keying material
// for the binder / 0-RTT early secret; ageAdd is the ticket_age_add needed to
// compute the obfuscated ticket age.
//
// This is the standard RFC 8446 client model: the client stores (identity,
// psk, age) and never treats the ticket bytes as a key. It is what makes a
// pollux-go client interoperable with any RFC 8446 server's resumption.
func (c *ClientHandshaker) HandleNewSessionTicket(nstBody []byte) (identity, psk []byte, ageAdd uint32, err error) {
	if !c.clientFinishedSent {
		return nil, nil, 0, errors.New("tls13gm: HandleNewSessionTicket before ClientFinished (transcript incomplete; resumption master secret requires CH..client Finished per RFC 8446 §4.6.1)")
	}
	msg := &newSessionTicketMsg{}
	if err := msg.unmarshalBody(nstBody); err != nil {
		return nil, nil, 0, fmt.Errorf("tls13gm: NewSessionTicket: %w", err)
	}
	// RFC 8446 §4.6.1:ticket_lifetime MUST NOT exceed 604800 秒(7 天)。
	// 客户端拒收超限票据(第四轮审计 P3:此前不做任何校验)。
	if msg.TicketLifetime > maxSessionTicketLifetime {
		return nil, nil, 0, fmt.Errorf("tls13gm: NewSessionTicket lifetime %d exceeds RFC 8446 §4.6.1 maximum %d", msg.TicketLifetime, maxSessionTicketLifetime)
	}
	rms, err := deriveResumptionMasterSecret(c.masterSecret, c.transcript.Sum())
	if err != nil {
		return nil, nil, 0, fmt.Errorf("tls13gm: resumption master secret: %w", err)
	}
	// 覆盖前擦除旧缓冲:同一连接可能收到多张 NST,直接顶替 resumptionMasterSecret
	// 会把过期密钥材料留在堆上(第四轮审计杂项加固)。
	if len(c.resumptionMasterSecret) > 0 {
		memsecure.ZeroBytes(c.resumptionMasterSecret)
	}
	c.resumptionMasterSecret = rms
	psk, err = deriveResumptionPSKWithMode(rms, msg.TicketNonce, c.resumptionPSKMode)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("tls13gm: resumption PSK: %w", err)
	}
	return msg.Ticket, psk, msg.TicketAgeAdd, nil
}

// ServerHandshaker drives the TLS 1.3 GM handshake from the server side.
type ServerHandshaker struct {
	dcid       []byte
	ephemeral  *sm2.PrivateKey   // ECDHE key for this handshake
	clientPub  *ecdsa.PublicKey  // peer curveSM2 public key (from ClientHello)
	serverCert *x509.Certificate // certificate to present
	serverKey  *sm2.PrivateKey   // cert private key, signs CertificateVerify
	transcript *transcript

	// derived secrets
	handshakeSecret []byte
	masterSecret    []byte
	clientHSTraffic []byte
	serverHSTraffic []byte
	secrets         HandshakeSecrets

	// localTransportParams is advertised in EncryptedExtensions (RFC 9001 §8).
	localTransportParams []byte
	// peerTransportParams is taken from the client's ClientHello.
	peerTransportParams []byte

	// resumptionMasterSecret is derived after the client Finished (transcript
	// CH..client Finished) and seeds NewSessionTicket via deriveResumptionPSK.
	// Empty until HandleClientFinished.
	resumptionMasterSecret []byte

	// resumptionSelectedPSK is set by HandleClientHello when the client's
	// pre_shared_key binder validates (PSK recovered by decrypting the ticket
	// identity with the TEK); ServerFlight derives the early secret from it.
	resumptionSelectedPSK []byte
	// resumptionSelectedIndex is the position (in the client's pre_shared_key
	// identities list) of the identity verifyPSKBinder selected; ServerFlight
	// echoes it back as the selected_identity.
	resumptionSelectedIndex uint16
	// clientLegacySessionID is the ClientHello's legacy_session_id, copied at
	// HandleClientHello; ServerFlight echoes it verbatim (RFC 8446 §4.1.3).
	// Empty for a client not using middlebox-compatibility mode.
	clientLegacySessionID []byte

	// resumptionRealAge is the real ticket age reconstructed in verifyPSKBinder
	// from the client obfuscated_ticket_age minus the ticket_age_add encoded in
	// the ticket identity; consumed by EarlyDataAcceptor for 0-RTT anti-replay
	// (RFC 8446 §8).
	resumptionRealAge time.Duration
	// phase enforces server-flight ordering across the step-wise methods.
	phase serverHandshakePhase
	// ticketKeys returns the current TEK list (newest first) for stateless
	// session-ticket encrypt/decrypt. Mirrors ServerConfig.SessionTicketKeys.
	ticketKeys func() [][]byte
	// resumptionPSKMode echoes ServerConfig.ResumptionPSKMode.
	resumptionPSKMode ResumptionPSKMode
	// allowEarlyData echoes ServerConfig.AllowEarlyData; clientOfferedEarlyData
	// is set in HandleClientHello when the ClientHello carries early_data.
	allowEarlyData         bool
	clientOfferedEarlyData bool
	acceptedEarlyData      bool // set when the server echoes early_data in EE
	// earlyDataAcceptor is ServerConfig.EarlyDataAcceptor: (psk, appData,
	// realAge) → accept. appData is the ticket's application data, so the
	// transport can validate what the 0-RTT would run under (saved QUIC
	// transport parameters) before spending replay-detection state on it.
	earlyDataAcceptor func(psk, appData []byte, realAge time.Duration) bool
	// nextProtos is the ALPN support list copied from ServerConfig;
	// negotiatedProto is the protocol selected from the client's offer (empty
	// until a ClientHello carrying ALPN selected one).
	nextProtos      []string
	negotiatedProto string
	// serverName is the host_name from the ClientHello's server_name extension
	// (a single trailing dot removed), empty when the client sent none. With
	// negotiatedProto it forms the binding of tickets issued for this session.
	serverName string

	// resumptionAppData is the opaque application-data blob recovered from a
	// resuming client's ticket (nil for a full handshake or a ticket issued
	// without data). A QUIC transport reads it via ResumptionAppData to run
	// the ValidFor0RTT admission check before accepting 0-RTT.
	resumptionAppData []byte
}

// DiscardEarlyKeys clears the 0-RTT keys and the early traffic secret (called
// by the transport once the handshake is confirmed, or when the server rejects
// 0-RTT).
func (s *ServerHandshaker) DiscardEarlyKeys() {
	s.secrets.discardEarly()
}

// PeerTransportParams returns the raw QUIC transport parameters received from
// the client's ClientHello. Empty until HandleClientHello has run.
func (s *ServerHandshaker) PeerTransportParams() []byte { return s.peerTransportParams }

// NegotiatedProtocol returns the ALPN protocol selected from the client's
// offer (empty when the client offered no ALPN, or before HandleClientHello).
func (s *ServerHandshaker) NegotiatedProtocol() string { return s.negotiatedProto }

// ServerName returns the host_name carried by the ClientHello's server_name
// extension (a single trailing dot removed), or "" when the client sent none
// or before HandleClientHello.
func (s *ServerHandshaker) ServerName() string { return s.serverName }

// ResumptionAppData returns the opaque application data embedded in the
// resuming client's ticket (nil unless the current handshake resumed from a
// ticket issued with data — see NewSessionTicketWithData). A QUIC server uses
// it for the ValidFor0RTT 0-RTT admission check.
func (s *ServerHandshaker) ResumptionAppData() []byte { return s.resumptionAppData }

// ServerConfig configures a TLS 1.3 GM server handshaker.
type ServerConfig struct {
	// DCID seeds the QUIC Initial packet-protection keys. Required.
	DCID []byte
	// Certificate is the server's SM2 leaf certificate. Required.
	Certificate *x509.Certificate
	// PrivateKey is the certificate's SM2 private key, used to sign
	// CertificateVerify. Required.
	PrivateKey *sm2.PrivateKey
	// TransportParameters is the raw marshaled QUIC transport parameters to
	// advertise in EncryptedExtensions (RFC 9001 §8). Optional for a non-QUIC
	// consumer; a QUIC transport layer supplies it so the peer can configure the
	// connection. tls13gm carries the bytes verbatim.
	TransportParameters []byte

	// NextProtos is the server's supported ALPN protocols (RFC 7301). RFC 9001
	// §8.1 requires QUIC endpoints to negotiate ALPN, so a QUIC caller must set
	// it. When the client offers ALPN and this list is non-empty, the first
	// client-offered protocol also present here is selected (crypto/tls's
	// client-preference policy) and echoed in EncryptedExtensions; with no
	// overlap the handshake is aborted (the RFC 7301 no_application_protocol
	// case).
	NextProtos []string

	// SessionTicketKeys returns the current session-ticket encryption keys
	// (TEKs), newest first: typically [current, previous] to cover a rotation
	// window. The server uses keys()[0] to encrypt new tickets and tries each
	// key in turn when decrypting a resumption identity. This is the standard
	// RFC 8446 stateless-ticket model: the PSK is not stored server-side; it is
	// encrypted into the opaque NewSessionTicket.Ticket and recovered on
	// resumption. Required for NewSessionTicket.
	//
	// Ownership: the returned slices belong to the PROVIDER. The handshaker
	// never mutates or zeroes them, so a provider may return shared/static
	// lists. Providers handing out per-call copies own those copies' lifetime
	// (quicgm's ticketKeyRotator zeroes its internal keys on rotation).
	SessionTicketKeys func() [][]byte

	// AllowEarlyData, when true, lets the server accept 0-RTT data from a
	// resuming client (the EncryptedExtensions then carries early_data). A server
	// accepting 0-RTT MUST pair this with an EarlyDataAcceptor that consults an
	// AntiReplayCache (quicgm); 0-RTT is rejected even when this is true if no
	// acceptor is configured, because 0-RTT is replayable by design and accepting
	// it without replay detection is unsafe.
	AllowEarlyData bool

	// EarlyDataAcceptor, when set, is called when a client offers 0-RTT
	// (early_data + PSK) and AllowEarlyData is true. It returns true to accept
	// the 0-RTT, false to reject (replay suspected). It is REQUIRED to accept
	// 0-RTT: when nil, 0-RTT is always rejected even if AllowEarlyData is true.
	// The psk argument is the recovered resumption PSK (decrypted from the
	// client's ticket identity) and appData the opaque data embedded in the
	// ticket (for a QUIC server: the transport parameters it advertised when
	// the ticket was issued). The acceptor typically checks that appData still
	// admits 0-RTT FIRST and consults an AntiReplayCache second, so that an
	// attempt which fails the parameter check does not consume the ticket's
	// single use in the replay cache.
	EarlyDataAcceptor func(psk, appData []byte, realAge time.Duration) bool

	// ResumptionPSKMode selects the label used to derive the PSK of the
	// tickets the server issues. Resuming clients must be configured with the
	// same mode. The zero value keeps the Tongsuo-compatible label (see
	// ResumptionPSKMode).
	ResumptionPSKMode ResumptionPSKMode
}

// NewServerHandshakerWithConfig prepares a server handshaker from an explicit
// ServerConfig. See ServerConfig for field semantics.
func NewServerHandshakerWithConfig(cfg ServerConfig) (*ServerHandshaker, error) {
	if len(cfg.DCID) == 0 {
		return nil, errors.New("tls13gm: dcid is required to seed Initial keys")
	}
	if cfg.Certificate == nil || cfg.PrivateKey == nil {
		return nil, errors.New("tls13gm: server certificate and key are required")
	}
	priv, err := generateCurveSM2KeyPair()
	if err != nil {
		return nil, fmt.Errorf("tls13gm: generate ECDHE keypair: %w", err)
	}
	clientIn, serverIn, err := DeriveQUICInitialSecrets(cfg.DCID)
	if err != nil {
		return nil, err
	}
	cInit, err := DeriveQUICPacketKeys(clientIn)
	if err != nil {
		return nil, err
	}
	sInit, err := DeriveQUICPacketKeys(serverIn)
	if err != nil {
		return nil, err
	}
	return &ServerHandshaker{
		// 与 NewClientHandshakerWithConfig 同批的深拷贝语义：切断对调用方
		// Config 底层数组的别名（调用方改写不影响握手）。
		dcid:                 append([]byte(nil), cfg.DCID...),
		ephemeral:            priv,
		serverCert:           cfg.Certificate,
		serverKey:            cfg.PrivateKey,
		transcript:           newTranscript(),
		secrets:              HandshakeSecrets{ClientInitialKeys: cInit, ServerInitialKeys: sInit},
		localTransportParams: append([]byte(nil), cfg.TransportParameters...),
		ticketKeys:           cfg.SessionTicketKeys,
		allowEarlyData:       cfg.AllowEarlyData,
		earlyDataAcceptor:    cfg.EarlyDataAcceptor,
		nextProtos:           append([]string(nil), cfg.NextProtos...),
		resumptionPSKMode:    cfg.ResumptionPSKMode,
	}, nil
}

// Secrets returns the packet-protection keys derived so far.
func (s *ServerHandshaker) Secrets() HandshakeSecrets { return s.secrets }

// HandleClientHello records the ClientHello, extracts the client's curveSM2 key
// share, and stores the shared secret. The handshake secret and Handshake-level
// keys are derived in ServerFlight once the ServerHello is also in the transcript.
//
// Terminal on failure once the ClientHello is in the transcript: an error
// returned after that point (an unusable pre_shared_key offer, a failed
// binder) leaves the handshaker in serverFailed, and no further step runs.
// Before, the phase stayed at serverAfterClientHello and a caller that went on
// calling ServerFlight got a server flight for a handshake that had failed —
// on a binder failure, for a connection that may be under attack.
func (s *ServerHandshaker) HandleClientHello(ch []byte) (err error) {
	if s.phase != serverPhaseNone {
		return fmt.Errorf("tls13gm: HandleClientHello called out of order (phase %d)", s.phase)
	}
	defer func() {
		if err != nil && s.phase != serverPhaseNone {
			s.phase = serverFailed
		}
	}()
	mt, body, _, err := ReadHandshakeMessage(ch)
	if err != nil {
		return fmt.Errorf("tls13gm: read ClientHello: %w", err)
	}
	if mt != HandshakeTypeClientHello {
		return fmt.Errorf("tls13gm: expected ClientHello, got type %d", mt)
	}
	var chMsg clientHelloMsg
	if err := chMsg.unmarshalBody(body); err != nil {
		return fmt.Errorf("tls13gm: ClientHello: %w", err)
	}
	// RFC 8998 capability gate: the server only speaks the GM suite, so reject a
	// ClientHello that does not offer the required SM4-GCM-SM3 cipher suite, TLS
	// 1.3, SM2SigSM3, and curveSM2 before doing any ECDHE work.
	if !containsCipherSuite(chMsg.CipherSuites, TLS_SM4_GCM_SM3) {
		return errors.New("tls13gm: ClientHello does not offer TLS_SM4_GCM_SM3")
	}
	if sv := findExtension(chMsg.Extensions, extensionTypeSupportedVersions); sv == nil ||
		!containsUint16List(sv, 1, uint16(versionTLS13)) {
		return errors.New("tls13gm: ClientHello does not advertise TLS 1.3")
	}
	if sa := findExtension(chMsg.Extensions, extensionTypeSignatureAlgorithms); sa == nil ||
		!containsUint16List(sa, 2, SM2SigSM3) {
		return errors.New("tls13gm: ClientHello does not offer SM2SigSM3")
	}
	if sg := findExtension(chMsg.Extensions, extensionTypeSupportedGroups); sg == nil ||
		!containsUint16List(sg, 2, curveSM2) {
		return errors.New("tls13gm: ClientHello does not offer curveSM2")
	}
	ks := findExtension(chMsg.Extensions, extensionTypeKeyShare)
	if ks == nil {
		return errors.New("tls13gm: ClientHello missing key_share extension")
	}
	// ALPN (RFC 7301 / RFC 9001 §8.1): when both sides configured protocols,
	// select the first client-offered protocol this server also supports
	// (crypto/tls's client-preference policy). No overlap aborts the handshake —
	// the RFC 7301 no_application_protocol case. A client that offered no ALPN
	// negotiates nothing here; the client-side EE gate fails that combination
	// when the client was configured to offer protocols.
	if len(s.nextProtos) > 0 {
		if alpn := findExtension(chMsg.Extensions, extensionTypeALPN); alpn != nil {
			clientProtos, err := parseALPNExtension(alpn)
			if err != nil {
				return fmt.Errorf("tls13gm: ClientHello ALPN: %w", err)
			}
			selected := ""
		sel:
			for _, cp := range clientProtos {
				for _, sp := range s.nextProtos {
					if cp == sp {
						selected = cp
						break sel
					}
				}
			}
			if selected == "" {
				return errors.New("tls13gm: no overlapping ALPN protocol (no_application_protocol)")
			}
			s.negotiatedProto = selected
		}
	}
	// server_name (RFC 6066 §3): recorded as one half of the ticket binding.
	// A single trailing dot is ignored, as in crypto/tls.
	if sni := findExtension(chMsg.Extensions, extensionTypeServerName); sni != nil {
		name, err := parseServerNameExtension(sni)
		if err != nil {
			return fmt.Errorf("tls13gm: ClientHello server_name: %w", err)
		}
		s.serverName = strings.TrimSuffix(name, ".")
	}
	clientKeyBytes, err := parseClientKeyShare(ks, curveSM2)
	if err != nil {
		return fmt.Errorf("tls13gm: ClientHello key_share: %w", err)
	}
	clientPub, err := sm2.UnmarshalUncompressed(clientKeyBytes)
	if err != nil {
		return fmt.Errorf("tls13gm: decode client key share: %w", err)
	}
	s.transcript.AddMessage(mt, body)
	s.clientPub = clientPub
	// RFC 8446 §4.1.3: a server offered a non-empty legacy_session_id (the
	// middlebox-compatibility mode every standard client uses) MUST echo it in
	// its ServerHello; crypto/tls aborts with "server did not echo the legacy
	// session id" otherwise. The echo was always empty.
	s.clientLegacySessionID = append([]byte(nil), chMsg.LegacySessionID...)
	if tp := findExtension(chMsg.Extensions, extensionTypeQUICTransportParams); tp != nil {
		s.peerTransportParams = tp
	}
	s.phase = serverAfterClientHello
	// PSK resumption (RFC 8446 §4.2.11): if the client offered pre_shared_key,
	// validate the binder against a known PSK. On success the selected PSK is
	// recorded for ServerFlight to derive the early secret from.
	if pskExt := findExtension(chMsg.Extensions, extensionTypePreSharedKey); pskExt != nil {
		// RFC 8446 §4.2.11: pre_shared_key MUST be the last ClientHello
		// extension, and the server MUST check — the binder is computed over
		// the ClientHello truncated right before the binders, which is only
		// well-defined when nothing follows them.
		if last := chMsg.Extensions[len(chMsg.Extensions)-1]; last.Type != extensionTypePreSharedKey {
			return errors.New("tls13gm: pre_shared_key is not the last ClientHello extension")
		}
		// RFC 8446 §4.2.9: the server MUST NOT select a key exchange mode the
		// client did not offer. pollux servers only do psk_dhe_ke; if the client
		// did not offer it (or omitted psk_key_exchange_modes), ignore the PSK
		// offer and fall back to a full handshake.
		if !offersPSKDHEKE(findExtension(chMsg.Extensions, extensionTypePSKKeyExchangeModes)) {
			return nil
		}
		if err := s.verifyPSKBinder(&chMsg, pskExt); err != nil {
			return err
		}
		// 0-RTT: derive the early traffic keys (over the ClientHello transcript)
		// so the server can decrypt any 0-RTT data the client sends. Whether the
		// server actually accepts the 0-RTT is a transport-layer policy decision.
		if hasExtension(chMsg.Extensions, extensionTypeEarlyData) {
			s.clientOfferedEarlyData = true
			// Only derive 0-RTT keys when the server is willing to accept early
			// data; otherwise the client's 0-RTT is rejected (no early_data in EE).
			// 0-RTT is replayable by design, so accepting it without a replay
			// guard is unsafe. Fail closed: require an EarlyDataAcceptor (which
			// typically consults an AntiReplayCache) — AllowEarlyData alone does
			// NOT accept 0-RTT. This matches quicgm's policy (AntiReplay != nil
			// is required) and the ServerConfig.AllowEarlyData doc comment.
			//
			// The PSK must have passed binder verification: verifyPSKBinder
			// DECLINES an undecryptable ticket by returning nil (leaving
			// resumptionSelectedPSK nil) and falling through to a full
			// handshake. Deriving early keys in that state would feed the
			// zero-IKM fallback (deriveEarlySecret), making the 0-RTT keys a
			// function of public data only (zero PSK + the attacker's own
			// ClientHello transcript) — anyone could forge "0-RTT" that the
			// server decrypts and delivers. Gate on a non-nil PSK.
			if s.resumptionSelectedPSK != nil &&
				s.allowEarlyData && s.earlyDataAcceptor != nil &&
				s.earlyDataAcceptor(s.resumptionSelectedPSK, s.resumptionAppData, s.resumptionRealAge) {
				s.secrets.ClientEarlyKeys, s.secrets.ClientEarlyTrafficSecret, err = deriveEarlyTrafficKeys(s.resumptionSelectedPSK, s.transcript.Sum())
				if err != nil {
					return fmt.Errorf("tls13gm: derive 0-RTT keys: %w", err)
				}
			}
		}
	}
	return nil
}

// maxPSKIdentities caps how many pre_shared_key identities a ClientHello may
// offer before the server declines the offer instead of trying each one.
const maxPSKIdentities = 16

// verifyPSKBinder validates the client's pre_shared_key binder. The identities
// are tried in turn (a client may offer several, e.g. one per outstanding
// ticket): each identity is an opaque stateless ticket decrypted with the
// configured TEKs; the first identity that decrypts, passes the resumption
// binding (server_name/ALPN) and whose binder verifies is selected, and
// s.resumptionSelectedPSK is set so ServerFlight can derive the early secret
// from the PSK instead of zeros.
//
// A nil error means either "PSK selected" (s.resumptionSelectedPSK != nil) or
// "declined": the server then goes on with a full handshake. RFC 8446 §4.2.11:
// "Any unknown PSKs (e.g., ones not in the PSK database or encrypted with an
// unknown key) SHOULD simply be ignored. If no acceptable PSKs are found, the
// server SHOULD perform a non-PSK handshake if possible." Only a binder that
// fails to validate for an identity the server could decrypt (a known PSK)
// aborts — that combination is a forged or corrupted offer, not an unknown
// identity.
func (s *ServerHandshaker) verifyPSKBinder(chMsg *clientHelloMsg, pskExt []byte) error {
	// Nothing to resume with: the server has no ticket keys, so no identity can
	// decrypt. Aborting here meant a server without ticket keys refused every
	// resuming client for good, full handshake included.
	if s.ticketKeys == nil {
		return nil
	}
	identities, binders, err := parsePreSharedKeyExtension(pskExt)
	if err != nil {
		return fmt.Errorf("tls13gm: parse pre_shared_key: %w", err)
	}
	// One binder per identity is part of the extension's structure; anything
	// else is a malformed ClientHello, not an offer the server cannot use.
	if len(identities) != len(binders) {
		return fmt.Errorf("tls13gm: pre_shared_key offers %d identities and %d binders", len(identities), len(binders))
	}
	// An oversized offer is declined whole rather than worked through: every
	// identity costs one ticket AEAD decryption per configured key, so a
	// ClientHello full of tiny identities (1257 of them) measures ~2 ms with
	// two keys — about twenty times a ClientHello without a PSK. Real clients
	// offer a handful of identities at most.
	if len(identities) > maxPSKIdentities {
		return nil
	}
	// The binder transcript depends only on the identities list (identities
	// included, binders excluded — RFC 8446 §4.2.11), which is the same for
	// every identity, so it is reconstructed once here.
	transcript, err := pskBinderTranscript(chMsg, identities)
	if err != nil {
		return err
	}
	// NOTE: the slices returned by ticketKeys are CALLER-OWNED — the API does
	// not guarantee fresh copies (a caller may return a shared static list),
	// so they must not be zeroed here. Providers that hand out copies (e.g.
	// quicgm's rotator) own their scrubbing.
	keys := s.ticketKeys()
	for i := range identities {
		psk, appData, ageAdd, binding, err := DecryptSessionTicketWithData(keys, identities[i].Identity)
		if err != nil {
			// Unknown/expired/rotated-out ticket: ignore THIS identity and try
			// the next (the "unknown PSKs SHOULD simply be ignored" of RFC 8446
			// §4.2.11). Aborting here meant a server that rotated its TEKs
			// could never again accept a resuming client, even for a full
			// handshake. Expired tickets (validity window inside the ticket
			// plaintext elapsed, 第四轮审计 P3) land on this same ignore path:
			// errTicketExpired wraps errTicketUndecryptable, so
			// errors.Is(err, errTicketUndecryptable) stays true for decline-site
			// matching. Tickets issued before the binding trailer existed
			// (v0x04 and earlier) fail at the version byte and are ignored the
			// same way.
			continue
		}
		// Resumption binding (RFC 8446 §4.6.1 with RFC 6066 §3, RFC 9001 §8.1):
		// a session may only be resumed — and its 0-RTT data accepted — for the
		// same server_name and the same ALPN protocol it was established with.
		// A mismatch is no protocol violation (the client may simply connect to
		// another virtual host on the same deployment, which shares the ticket
		// keys), so this identity is ignored and the next one is tried.
		if binding.ServerName != s.serverName || binding.ALPN != s.negotiatedProto {
			memsecure.ZeroBytes(psk)
			continue
		}
		expected, err := computeResumptionBinder(psk, transcript)
		if err != nil {
			memsecure.ZeroBytes(psk)
			return err
		}
		if !equalConstantTime(expected, binders[i]) {
			// The identity decrypted but the binder does not match: a genuinely
			// forged or corrupted pre_shared_key. Abort (the connection may be
			// under attack), zeroing the recovered PSK first — it is real key
			// material that must not linger in the error path.
			memsecure.ZeroBytes(psk)
			return errors.New("tls13gm: PSK binder verification failed")
		}
		// The opaque application data the issuing server embedded in the
		// ticket (for QUIC: its transport parameters at issuance). Surfaced via
		// ResumptionAppData so the transport can run the ValidFor0RTT admission
		// check before accepting 0-RTT.
		s.resumptionAppData = appData
		// Reconstruct the real ticket age from the obfuscated value the client
		// reported and the ticket_age_add encoded in the ticket (RFC 8446
		// §4.2.11.1); forwarded to EarlyDataAcceptor for 0-RTT anti-replay (§8).
		//
		// RFC 8446 §4.2.10 defines the operation as modular: age = (obfuscated −
		// age_add) mod 2^32 — Go's uint32 subtraction IS that modular arithmetic.
		// "obfuscated < age_add" is a legal wrap for honest clients near the end
		// of a ticket's life (ageAdd is uniform random, ticket lifetime ≤ 7 days,
		// so ~14% of tickets wrap in their final days); an earlier guard treated
		// the wrap as forgery and mis-rejected those 0-RTT attempts. Freshness
		// policy stays where it belongs: the EarlyDataAcceptor / AntiReplayCache
		// compares the age against its max-age window (uint32's 49.7-day span is
		// itself far outside any sane window).
		s.resumptionRealAge = time.Duration(uint64(identities[i].ObfuscatedTicketAge-ageAdd)) * time.Millisecond
		s.resumptionSelectedPSK = psk
		s.resumptionSelectedIndex = uint16(i)
		return nil
	}
	// No identity could be decrypted: decline the whole offer (full handshake).
	return nil
}

// ServerFlight builds the server's flight (ServerHello, EncryptedExtensions,
// Certificate, CertificateVerify, Finished), derives the Handshake and
// Application keys, and records each message in the transcript.
// Certificate, CertificateVerify, Finished), derives the Handshake and
// Application keys, and records each message in the transcript.
func (s *ServerHandshaker) ServerFlight() (serverHello, encExt, certificate, certVerify, finished []byte, err error) {
	if s.phase != serverAfterClientHello {
		return nil, nil, nil, nil, nil, fmt.Errorf("tls13gm: ServerFlight called out of order (phase %d)", s.phase)
	}
	fail := func(e error) ([]byte, []byte, []byte, []byte, []byte, error) {
		// The transcript is partially mutated by now; refuse retries.
		s.phase = serverFailed
		return nil, nil, nil, nil, nil, e
	}
	clientPub := s.clientPub

	// --- ServerHello ---
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fail(err)
	}
	pub, ok := s.ephemeral.Public().(*ecdsa.PublicKey)
	if !ok {
		return fail(errors.New("tls13gm: unexpected ECDHE public key type"))
	}
	shMsg := &serverHelloMsg{
		LegacyVersion:   uint16(versionTLS12),
		LegacySessionID: s.clientLegacySessionID,
		Random:          random,
		CipherSuite:     TLS_SM4_GCM_SM3,
		Extensions: []extension{
			{Type: extensionTypeSupportedVersions, Data: []byte{0x03, 0x04}},
			{Type: extensionTypeKeyShare, Data: marshalServerKeyShare(curveSM2, sm2.MarshalUncompressed(pub))},
		},
	}
	if s.resumptionSelectedPSK != nil {
		// PSK resumption: echo the selected_identity (uint16) — the index of
		// the identity the binder loop selected, which is the client's own
		// position for it in pre_shared_key.
		idx := make([]byte, 2)
		binary.BigEndian.PutUint16(idx, s.resumptionSelectedIndex)
		shMsg.Extensions = append(shMsg.Extensions, extension{Type: extensionTypePreSharedKey, Data: idx})
	}
	if serverHello, err = marshalHandshakeMessage(shMsg); err != nil {
		return fail(err)
	}
	s.transcript.AddMessage(HandshakeTypeServerHello, serverHello[4:])

	// --- Handshake secret + Handshake keys (transcript = CH+SH) ---
	sharedSecret, err := curveSM2ECDHE(s.ephemeral, clientPub)
	if err != nil {
		return fail(fmt.Errorf("tls13gm: ECDHE: %w", err))
	}
	defer memsecure.ZeroBytes(sharedSecret)
	// PSK resumption: derive the early secret from the selected PSK; otherwise
	// (nil) deriveEarlySecret uses zeros. psk_dhe_ke still mixes ECDHE below.
	earlySecret, err := deriveEarlySecret(s.resumptionSelectedPSK)
	if err != nil {
		return fail(fmt.Errorf("tls13gm: derive early secret: %w", err))
	}
	defer memsecure.ZeroBytes(earlySecret)
	s.handshakeSecret, err = deriveHandshakeSecret(earlySecret, sharedSecret)
	if err != nil {
		return fail(err)
	}
	if s.clientHSTraffic, err = deriveSecret(s.handshakeSecret, labelClientHSTraffic, s.transcript.Sum()); err != nil {
		return fail(err)
	}
	if s.serverHSTraffic, err = deriveSecret(s.handshakeSecret, labelServerHSTraffic, s.transcript.Sum()); err != nil {
		return fail(err)
	}
	if s.secrets.ClientHandshakeKeys, err = DeriveQUICPacketKeys(s.clientHSTraffic); err != nil {
		return fail(err)
	}
	if s.secrets.ServerHandshakeKeys, err = DeriveQUICPacketKeys(s.serverHSTraffic); err != nil {
		return fail(err)
	}
	// Copy (not alias) the traffic secrets into the transport-facing
	// HandshakeSecrets — see the matching comment in HandleServerHello. Zero()
	// wipes the local clientHSTraffic/serverHSTraffic buffers; aliasing would
	// let that wipe the transport layer's copies too.
	s.secrets.ClientHandshakeTrafficSecret = append([]byte(nil), s.clientHSTraffic...)
	s.secrets.ServerHandshakeTrafficSecret = append([]byte(nil), s.serverHSTraffic...)

	// --- EncryptedExtensions (carries QUIC transport params if configured) ---
	ee := &encryptedExtensionsMsg{}
	if s.localTransportParams != nil {
		ee.Extensions = append(ee.Extensions, extension{Type: extensionTypeQUICTransportParams, Data: s.localTransportParams})
	}
	// ALPN (RFC 7301): echo the selected protocol — exactly one entry — so the
	// client can complete its fail-closed negotiation check.
	if s.negotiatedProto != "" {
		alpnExt, aerr := marshalALPNExtension([]string{s.negotiatedProto})
		if aerr != nil {
			return nil, nil, nil, nil, nil, aerr
		}
		ee.Extensions = append(ee.Extensions, extension{Type: extensionTypeALPN, Data: alpnExt})
	}
	// Accept the client's 0-RTT only when the early traffic keys were actually
	// derived in HandleClientHello — which happens iff the policy (allowEarlyData
	// + EarlyDataAcceptor) admitted it. Echoing early_data without the keys would
	// advertise acceptance while being unable to decrypt the 0-RTT.
	if s.secrets.ClientEarlyKeys != nil {
		s.acceptedEarlyData = true
		ee.Extensions = append(ee.Extensions, extension{Type: extensionTypeEarlyData})
	}
	if encExt, err = marshalHandshakeMessage(ee); err != nil {
		return fail(err)
	}
	s.transcript.AddMessage(HandshakeTypeEncryptedExtensions, encExt[4:])

	// --- Certificate / CertificateVerify (omitted in PSK resumption mode) ---
	if s.resumptionSelectedPSK == nil {
		if certificate, err = marshalHandshakeMessage(&certificateMsg{
			CertificateList: []certificateEntry{{Certificate: s.serverCert.Raw}},
		}); err != nil {
			return fail(err)
		}
		s.transcript.AddMessage(HandshakeTypeCertificate, certificate[4:])

		// --- CertificateVerify (sign over transcript = CH+SH+EE+Cert) ---
		sig, err := signCertificateVerify(s.serverKey, serverCertificateVerifyContext, s.transcript.Sum())
		if err != nil {
			return fail(err)
		}
		if certVerify, err = marshalHandshakeMessage(&certificateVerifyMsg{SignatureScheme: SM2SigSM3, Signature: sig}); err != nil {
			return fail(err)
		}
		s.transcript.AddMessage(HandshakeTypeCertificateVerify, certVerify[4:])
	}

	// --- Finished (verify_data over transcript = CH+SH+EE+Cert+CV) ---
	serverFinishedKey, err := deriveFinishedKey(s.serverHSTraffic)
	if err != nil {
		return fail(err)
	}
	defer memsecure.ZeroBytes(serverFinishedKey)
	verifyData, err := computeFinishedVerifyData(serverFinishedKey, s.transcript.Sum())
	if err != nil {
		return fail(err)
	}
	defer memsecure.ZeroBytes(verifyData) // finished 消息副本已由 Marshal 复制
	if finished, err = marshalHandshakeMessage(&finishedMsg{VerifyData: verifyData}); err != nil {
		return fail(err)
	}
	s.transcript.AddMessage(HandshakeTypeFinished, finished[4:])

	// --- Application keys (transcript = CH..server Finished) ---
	s.masterSecret, err = deriveMasterSecret(s.handshakeSecret)
	if err != nil {
		return fail(err)
	}
	cAP, err := deriveSecret(s.masterSecret, labelClientAPTraffic, s.transcript.Sum())
	if err != nil {
		return fail(err)
	}
	sAP, err := deriveSecret(s.masterSecret, labelServerAPTraffic, s.transcript.Sum())
	if err != nil {
		return fail(err)
	}
	s.secrets.ClientApplicationTrafficSecret = cAP
	s.secrets.ServerApplicationTrafficSecret = sAP
	if s.secrets.ClientApplicationKeys, err = DeriveQUICPacketKeys(cAP); err != nil {
		return fail(err)
	}
	if s.secrets.ServerApplicationKeys, err = DeriveQUICPacketKeys(sAP); err != nil {
		return fail(err)
	}
	s.phase = serverAfterFlight
	return serverHello, encExt, certificate, certVerify, finished, nil
}

// HandleClientFinished verifies the client's Finished message. The application
// keys are already derived in ServerFlight.
func (s *ServerHandshaker) HandleClientFinished(cf []byte) error {
	if s.phase != serverAfterFlight {
		return fmt.Errorf("tls13gm: HandleClientFinished called out of order (phase %d)", s.phase)
	}
	mt, body, _, err := ReadHandshakeMessage(cf)
	if err != nil {
		return fmt.Errorf("tls13gm: read client Finished: %w", err)
	}
	if mt != HandshakeTypeFinished {
		return fmt.Errorf("tls13gm: expected client Finished, got type %d", mt)
	}
	var fin finishedMsg
	if err := fin.unmarshalBody(body); err != nil {
		return fmt.Errorf("tls13gm: client Finished: %w", err)
	}
	// Client Finished verify_data is over the transcript CH..server Finished
	// (the client Finished not yet added).
	finishedKey, err := deriveFinishedKey(s.clientHSTraffic)
	if err != nil {
		return err
	}
	defer memsecure.ZeroBytes(finishedKey)
	expected, err := computeFinishedVerifyData(finishedKey, s.transcript.Sum())
	if err != nil {
		return err
	}
	defer memsecure.ZeroBytes(expected)
	if !equalConstantTime(expected, fin.VerifyData) {
		return errors.New("tls13gm: client Finished verify_data mismatch")
	}
	s.transcript.AddMessage(mt, body)
	// Resumption master secret over the full transcript (CH..client Finished);
	// seeds NewSessionTicket for a future PSK resumption.
	s.resumptionMasterSecret, err = deriveResumptionMasterSecret(s.masterSecret, s.transcript.Sum())
	if err != nil {
		s.phase = serverFailed // transcript mutated; retries would double-add
		return fmt.Errorf("tls13gm: derive resumption master secret: %w", err)
	}
	s.phase = serverAfterClientFinished
	return nil
}

// AcceptedEarlyData reports whether this server accepted the client's 0-RTT
// (echoed early_data in EncryptedExtensions). It is meaningful after the server
// flight has been built.
func (s *ServerHandshaker) AcceptedEarlyData() bool { return s.acceptedEarlyData }

// EarlyDataAccepted reports whether the server accepted this client's 0-RTT
// (echoed early_data in EncryptedExtensions). Meaningful after the server flight
// is processed.
func (c *ClientHandshaker) EarlyDataAccepted() bool { return c.earlyDataAccepted }

// EarlyDataOffered reports whether this client offered 0-RTT (PSK plus the
// early_data extension) in its most recent ClientHello. The transport uses it
// after EncryptedExtensions to detect server rejection (offered && !accepted
// ⇒ the 0-RTT keys must be discarded). After a HelloRetryRequest the offer is
// withdrawn per RFC 8446 §4.2.10 and this reports false; the transport is
// expected to discard the CH1-era 0-RTT keys at HRR time instead.
func (c *ClientHandshaker) EarlyDataOffered() bool { return c.offerEarlyData }

// DiscardEarlyKeys zeroes and drops the client's 0-RTT keys and early traffic
// secret (called by the transport when the server rejects early data, or after
// a HelloRetryRequest).
func (c *ClientHandshaker) DiscardEarlyKeys() {
	c.secrets.discardEarly()
}

// NegotiatedProtocol returns the ALPN protocol the server selected in
// EncryptedExtensions (empty when no ALPN was offered, or before EE).
func (c *ClientHandshaker) NegotiatedProtocol() string { return c.negotiatedProto }

// ResumptionMasterSecret returns the resumption master secret computed during
// HandleNewSessionTicket (nil before). Diagnostic / interop debugging aid.
func (c *ClientHandshaker) ResumptionMasterSecret() []byte { return c.resumptionMasterSecret }

// TranscriptBytes returns the raw accumulated handshake transcript bytes
// (every message as type|length|body). Diagnostic / interop debugging aid.
func (c *ClientHandshaker) TranscriptBytes() []byte { return c.transcript.Bytes() }

// MasterSecret returns the TLS 1.3 master secret. Diagnostic aid.
func (c *ClientHandshaker) MasterSecret() []byte { return c.masterSecret }

// NewSessionTicket produces a NewSessionTicket message whose ticket carries
// only the PSK and ticket_age_add. ticket_age_add is generated fresh from
// crypto/rand per ticket (RFC 8446 §2.2: it exists to obfuscate the ticket
// age; a caller-supplied constant would defeat that). The client reads the
// value from the NST message body. See NewSessionTicketWithData.
func (s *ServerHandshaker) NewSessionTicket(ticketLifetime uint32) ([]byte, error) {
	return s.NewSessionTicketWithData(ticketLifetime, nil)
}

// NewSessionTicketWithData additionally embeds an opaque application-data blob
// in the ticket (see EncryptSessionTicketWithData). A QUIC server passes its
// marshaled transport parameters so a resuming client can restore its 0-RTT
// limits and a resuming server can run the ValidFor0RTT admission check.
func (s *ServerHandshaker) NewSessionTicketWithData(ticketLifetime uint32, appData []byte) ([]byte, error) {
	// RFC 8446 §4.6.1: ticket_lifetime MUST NOT exceed 604800 seconds (7 days).
	// (maxSessionTicketLifetime 定义于 session_ticket.go,与票据明文内的有效期
	// 共用同一上限。)夹取后的值同时写入 NST 消息与票据明文,保证解密侧的
	// 过期校验对照的正是握手广告的 ticket_lifetime。
	if ticketLifetime > maxSessionTicketLifetime {
		ticketLifetime = maxSessionTicketLifetime
	}
	if s.phase != serverAfterClientFinished {
		return nil, fmt.Errorf("tls13gm: NewSessionTicket called out of order (phase %d)", s.phase)
	}
	if s.ticketKeys == nil {
		return nil, errors.New("tls13gm: session-ticket key required for NewSessionTicket")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("tls13gm: generate ticket nonce: %w", err)
	}
	// ticket_age_add:每张票据独立随机(RFC 8446 §2.2 用于模糊化票据年龄;
	// 常量值会令 0-RTT 重放窗口的年龄校验整体失效)。不取自调用方。
	var ageAddBytes [4]byte
	if _, err := rand.Read(ageAddBytes[:]); err != nil {
		return nil, fmt.Errorf("tls13gm: generate ticket_age_add: %w", err)
	}
	ticketAgeAdd := binary.BigEndian.Uint32(ageAddBytes[:])
	psk, err := deriveResumptionPSKWithMode(s.resumptionMasterSecret, nonce[:], s.resumptionPSKMode)
	if err != nil {
		return nil, err
	}
	// Encrypt the PSK into the opaque ticket identity under the current TEK.
	// ticketKeys()[0] is the current key; DecryptSessionTicket will also try
	// historical keys during rotation. The ticket is bound to this session's
	// server_name and ALPN protocol, so it can only be resumed for them.
	keys := s.ticketKeys()
	if len(keys) == 0 {
		memsecure.ZeroBytes(psk)
		return nil, errors.New("tls13gm: session-ticket key list is empty")
	}
	ticket, err := EncryptSessionTicketWithData(keys[0], psk, ticketAgeAdd, ticketLifetime, appData,
		TicketBinding{ServerName: s.serverName, ALPN: s.negotiatedProto})
	if err != nil {
		memsecure.ZeroBytes(psk) // never linger key material in an error path
		return nil, fmt.Errorf("tls13gm: encrypt session ticket: %w", err)
	}
	// The PSK now lives (encrypted) inside the ticket; the plaintext copy is
	// no longer needed.
	memsecure.ZeroBytes(psk)
	return marshalHandshakeMessage(&newSessionTicketMsg{
		TicketLifetime: ticketLifetime,
		TicketAgeAdd:   ticketAgeAdd,
		TicketNonce:    nonce[:],
		Ticket:         ticket,
	})
}

// offersPSKDHEKE reports whether the client psk_key_exchange_modes
// extension advertises psk_dhe_ke (PSK with (EC)DHE). pollux servers only
// perform psk_dhe_ke, so a client offering only psk_ke (or omitting the
// extension) forces a full handshake.
func offersPSKDHEKE(modesExt []byte) bool {
	if len(modesExt) == 0 {
		return false
	}
	listLen := int(modesExt[0])
	if 1+listLen > len(modesExt) {
		return false
	}
	for _, m := range modesExt[1 : 1+listLen] {
		if m == pskKeyExchangeModeDHEKE {
			return true
		}
	}
	return false
}

// containsCipherSuite reports whether list offers the cipher suite want.
func containsCipherSuite(list []uint16, want uint16) bool {
	for _, c := range list {
		if c == want {
			return true
		}
	}
	return false
}

// containsUint16List reports whether a TLS vector-of-uint16 extension body
// contains want. lenSize is the width (in bytes) of the vector length prefix:
// 1 for supported_versions in ClientHello, 2 for signature_algorithms and
// supported_groups. A vector whose declared length exceeds the bytes present
// is rejected (fail-closed): every other parser here enforces strict
// trailing-byte discipline, and silently clamping the length would accept a
// truncated body as if it were well-formed. An ODD list length is likewise
// rejected rather than silently ignoring the trailing byte (第四轮审计 P3:
// uint16 向量必为偶数字节,奇数长度是畸形消息,按拒绝处理).
func containsUint16List(data []byte, lenSize int, want uint16) bool {
	if len(data) < lenSize {
		return false
	}
	var listLen int
	if lenSize == 1 {
		listLen = int(data[0])
	} else {
		listLen = int(data[0])<<8 | int(data[1])
	}
	body := data[lenSize:]
	if listLen > len(body) || listLen%2 != 0 {
		return false
	}
	for i := 0; i+1 < listLen; i += 2 {
		if uint16(body[i])<<8|uint16(body[i+1]) == want {
			return true
		}
	}
	return false
}

// zeroEphemeral wipes the ECDHE ephemeral private scalar. The ephemeral is
// exactly the key that provides forward secrecy, so leaving it on the heap
// after teardown lets a later memory disclosure (crash dump, core file, heap
// inspection) recover the connection's shared secret and decrypt recorded
// traffic — defeating PFS. ZeroInt overwrites every limb of the backing
// array; SetInt64(0), used here before, only truncates the limb slice and
// leaves the scalar in place.
func zeroEphemeral(priv *sm2.PrivateKey) {
	if priv == nil {
		return
	}
	memsecure.ZeroInt(priv.D)
}

// Zero securely zeroes every secret-bearing field held by the
// ClientHandshaker: the TLS 1.3 key-derivation intermediates (handshake /
// master / resumption-master secrets, handshake-traffic secrets), the ECDHE
// ephemeral scalar, the HandshakeSecrets sub-structure (via Zero, which
// preserves the traffic secrets owned by the transport layer — see the
// inline note at the call site), and the resumption PSK / identity copied
// from ClientConfig.
//
// It is intended to be called when the handshaker is no longer needed (e.g.
// from the QUIC CryptoSetup's Close path) so that long-lived key-derivation
// intermediates do not linger on the heap. Best-effort, like crypto/tls.
func (c *ClientHandshaker) Zero() {
	if c == nil {
		return
	}
	memsecure.ZeroBytes(c.handshakeSecret)
	memsecure.ZeroBytes(c.masterSecret)
	memsecure.ZeroBytes(c.resumptionMasterSecret)
	memsecure.ZeroBytes(c.clientHSTraffic)
	memsecure.ZeroBytes(c.serverHSTraffic)
	memsecure.ZeroBytes(c.resumptionPSK)
	memsecure.ZeroBytes(c.resumptionIdentity)
	zeroEphemeral(c.ephemeral)
	c.secrets.Zero() // Use Zero (not ZeroAll) per docs: traffic secrets owned by transport layer
}

// Zero is the ServerHandshaker counterpart of ClientHandshaker.Zero. In
// addition to the common derivation intermediates it clears the
// resumptionSelectedPSK recovered from a validated client PSK binder and the
// ECDHE ephemeral scalar.
func (s *ServerHandshaker) Zero() {
	if s == nil {
		return
	}
	memsecure.ZeroBytes(s.handshakeSecret)
	memsecure.ZeroBytes(s.masterSecret)
	memsecure.ZeroBytes(s.clientHSTraffic)
	memsecure.ZeroBytes(s.serverHSTraffic)
	memsecure.ZeroBytes(s.resumptionMasterSecret)
	memsecure.ZeroBytes(s.resumptionSelectedPSK)
	zeroEphemeral(s.ephemeral)
	s.secrets.Zero() // Use Zero (not ZeroAll) per docs: traffic secrets owned by transport layer
}
