package tlcp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/emmansun/gmsm/sm2"
	polluxSM2 "github.com/iuboy/pollux-go/sm2"
)

// This file implements the TLCP ECC key exchange (GB/T 38636-2020 §6.4.5.4/
// §6.4.5.9): the client encrypts a 48-byte pre-master secret with the server's
// encryption certificate SM2 public key; the server decrypts it with the
// encryption certificate private key. This is the "public-key encryption of
// PMS" model (like RSA key exchange, but using SM2), NOT ECDH.
//
// The ServerKeyExchange for ECC carries a signature over (client_random +
// server_random + encryption-cert-DER), signed by the signing certificate.
//
// Reference: gotlcp/tlcp/key_agreement.go eccKeyAgreement (logic consulted,
// independently written). ECDHE (sm2ECDHEKeyAgreement) is out of scope.

const tlcpPreMasterSecretLength = 48

// --- Client side ---

// tlcpECCProcessServerKeyExchange verifies the server's signed_params: the
// signature over (client_random || server_random || enc-cert-DER), made by the
// server's signing certificate.
//
// signCert/encCert are the server's two certificates (peerCertificates[0]/[1]).
func tlcpECCProcessServerKeyExchange(sigType tlcpSigType, signCertPub crypto.PublicKey, clientRandom, serverRandom, encCertDER, skeKey []byte) error {
	if len(skeKey) < 2 {
		return errors.New("tlcp: ServerKeyExchange too short")
	}
	sigLen := int(binary.BigEndian.Uint16(skeKey[:2]))
	if sigLen+2 != len(skeKey) {
		return errors.New("tlcp: ServerKeyExchange signature length mismatch")
	}
	sig := skeKey[2:]
	tbs := tlcpECCSignedParams(clientRandom, serverRandom, encCertDER)
	return tlcpVerifyHandshakeSignature(sigType, signCertPub, tbs, sig)
}

// tlcpECCGenerateClientKeyExchange encrypts a fresh 48-byte pre-master secret
// with the server's encryption certificate public key and returns both the PMS
// (for local key derivation) and the ClientKeyExchange ciphertext payload
// (uint16-length-prefixed SM2-ASN1 ciphertext).
func tlcpECCGenerateClientKeyExchange(version uint16, r io.Reader, encCertPub *ecdsa.PublicKey) (preMasterSecret, ckePayload []byte, err error) {
	preMasterSecret = make([]byte, tlcpPreMasterSecretLength)
	// First two bytes of the PMS carry the client-offered version (RFC 5246 §8.1.1
	// / GB/T 38636-2020 §6.5.1), matching the ClientHello.version field.
	preMasterSecret[0] = byte(version >> 8)
	preMasterSecret[1] = byte(version)
	if _, err = io.ReadFull(r, preMasterSecret[2:]); err != nil {
		return nil, nil, err
	}
	encrypted, err := polluxSM2.EncryptASN1(r, encCertPub, preMasterSecret)
	if err != nil {
		return nil, nil, err
	}
	ckePayload = make([]byte, len(encrypted)+2)
	binary.BigEndian.PutUint16(ckePayload[:2], uint16(len(encrypted)))
	copy(ckePayload[2:], encrypted)
	return preMasterSecret, ckePayload, nil
}

// --- Server side (used in Phase 4, defined here for cohesion) ---

// tlcpECCGenerateServerKeyExchange signs (client_random || server_random ||
// enc-cert-DER) with the server's signing certificate private key and returns
// the ServerKeyExchange payload (uint16-length-prefixed signature).
func tlcpECCGenerateServerKeyExchange(sigType tlcpSigType, signer crypto.Signer, clientRandom, serverRandom, encCertDER []byte) ([]byte, error) {
	tbs := tlcpECCSignedParams(clientRandom, serverRandom, encCertDER)
	sig, err := tlcpSignHandshake(rand.Reader, sigType, signer, tbs)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(sig)+2)
	binary.BigEndian.PutUint16(out[:2], uint16(len(sig)))
	copy(out[2:], sig)
	return out, nil
}

// tlcpECCProcessClientKeyExchange decrypts the client's SM2-encrypted PMS using
// the server's encryption certificate private key. Returns the 48-byte PMS or
// an error if the length/format is wrong.
//
// The decryption uses SM2 ASN1 mode (matching the client's EncryptASN1).
// errClientKeyExchangeFailed is the uniform error for all ClientKeyExchange
// pre-master-secret decryption failures (SM2 decrypt error and malformed-PMS
// length collapse into one): distinguishable messages form a format oracle.
var errClientKeyExchangeFailed = errors.New("tlcp: failed to decrypt ClientKeyExchange")

func tlcpECCProcessClientKeyExchange(decrypter crypto.Decrypter, ckePayload []byte) ([]byte, error) {
	if len(ckePayload) < 2 {
		return nil, errors.New("tlcp: ClientKeyExchange too short")
	}
	ctLen := int(binary.BigEndian.Uint16(ckePayload[:2]))
	if ctLen+2 != len(ckePayload) {
		return nil, errors.New("tlcp: ClientKeyExchange ciphertext length mismatch")
	}
	ciphertext := ckePayload[2:]
	if len(ciphertext) == 0 || ciphertext[0] != 0x30 {
		return nil, errors.New("tlcp: ClientKeyExchange ciphertext is not SM2 ASN1")
	}
	// gotlcp trims trailing extra padding beyond the ASN1 sequence length; we do
	// the same so a client that pads (or a non-conformant peer) does not break.
	// Handle all DER length forms (short, 0x81, 0x82) and REJECT non-canonical
	// encodings per DER (X.690 §8.1.3): a length < 128 MUST use the short form,
	// and a long-form length byte MUST NOT have trailing zero padding.
	// Rejecting malformed lengths prevents an attacker from crafting ambiguous
	// wire bytes that bypass length-based checks downstream.
	if len(ciphertext) >= 2 {
		seqLen, err := decodeSM2ASN1SequenceLength(ciphertext)
		if err != nil {
			return nil, fmt.Errorf("tlcp: ClientKeyExchange ciphertext ASN.1 length: %w", err)
		}
		if seqLen <= len(ciphertext) {
			ciphertext = ciphertext[:seqLen]
		}
	}
	plain, err := decrypter.Decrypt(rand.Reader, ciphertext, sm2.ASN1DecrypterOpts)
	if err != nil {
		// 解密失败与长度异常统一为同一错误(对齐 crypto/tls 的 CKE 处理):
		// 可区分的错误文案构成格式预言机,攻击者可借错误差异探测 PMS
		// 结构信息。SM2-KEM 场景下泄漏有限,但统一无代价。
		return nil, errClientKeyExchangeFailed
	}
	if len(plain) != tlcpPreMasterSecretLength {
		return nil, errClientKeyExchangeFailed
	}
	return plain, nil
}

// decodeSM2ASN1SequenceLength parses the length prefix of an SM2 ASN.1
// SEQUENCE (tag 0x30) and returns the total byte count the sequence occupies
// (tag + length-prefix + content). Enforces DER canonical-encoding rules
// (X.690 §8.1.3):
//   - Lengths < 128 MUST use the short form (single byte 0x00..0x7F).
//   - Long-form lengths MUST NOT use more length bytes than necessary (no
//     leading zero padding), and MUST NOT encode a value < 128.
//   - Indefinite-length form (0x80) is forbidden in DER.
//
// Rejecting non-canonical encodings prevents ambiguous wire bytes that could
// be used to bypass length-based checks downstream.
func decodeSM2ASN1SequenceLength(ciphertext []byte) (int, error) {
	// The caller checks both conditions; re-checking keeps the parser safe for
	// any future caller (a 1-byte input would otherwise panic on the index
	// below — found by the fuzz seed corpus).
	if len(ciphertext) < 2 || ciphertext[0] != 0x30 {
		return 0, errors.New("tlcp: ciphertext is not an SM2 ASN.1 SEQUENCE")
	}
	switch b := ciphertext[1]; {
	case b <= 0x7F: // short-form length
		return 2 + int(b), nil
	case b == 0x80:
		return 0, errors.New("indefinite-length form (0x80) is forbidden in DER")
	case b == 0x81:
		if len(ciphertext) < 3 {
			return 0, errors.New("truncated 0x81 long-form length")
		}
		v := int(ciphertext[2])
		// DER: a value < 128 MUST use short form, not 0x81 <v>.
		if v < 0x80 {
			return 0, fmt.Errorf("non-canonical DER length: 0x81 0x%02x encodes %d (< 128, must use short form)", v, v)
		}
		return 3 + v, nil
	case b == 0x82:
		if len(ciphertext) < 4 {
			return 0, errors.New("truncated 0x82 long-form length")
		}
		v := int(ciphertext[2])<<8 | int(ciphertext[3])
		// DER: a value that fits in one length byte MUST use 0x81, not 0x82.
		if v < 0x100 {
			return 0, fmt.Errorf("non-canonical DER length: 0x82 encodes %d (fits in 0x81 form)", v)
		}
		return 4 + v, nil
	case b == 0x83, b == 0x84:
		// pollux SM2 ciphertexts are at most a few hundred bytes; 3- or 4-byte
		// length encodings only appear in adversarial input. Reject rather than
		// than handling forms we never expect to see legitimately.
		return 0, fmt.Errorf("unsupported DER long-form length 0x%02x (SM2 ciphertexts never reach this size)", b)
	default:
		return 0, fmt.Errorf("reserved/invalid DER length prefix 0x%02x", b)
	}
}

// tlcpECCSignedParams assembles the bytes signed in a TLCP ECC
// ServerKeyExchange (GB/T 38636-2020 §6.4.5.4 e): client_random || server_random
// || uint24-length-prefixed encryption certificate DER.
func tlcpECCSignedParams(clientRandom, serverRandom, encCertDER []byte) []byte {
	var buf bytes.Buffer
	buf.Write(clientRandom)
	buf.Write(serverRandom)
	var lenBytes [3]byte
	cl := len(encCertDER)
	lenBytes[0] = byte(cl >> 16)
	lenBytes[1] = byte(cl >> 8)
	lenBytes[2] = byte(cl)
	buf.Write(lenBytes[:])
	buf.Write(encCertDER)
	return buf.Bytes()
}

// =====================================================================
// ECDHE key exchange (SM2 MQV, GB/T 36322-2018)
//
// Unlike ECC (SM2 public-key encryption of the PMS), ECDHE uses the SM2 MQV
// key-agreement protocol: both sides contribute a long-term key (from the
// encryption certificate) AND an ephemeral key. MQV combines all four to
// derive a shared secret point, which is fed through SM3-KDF to produce the
// 48-byte PMS.
//
// Because MQV needs both peers' long-term encryption keys, ECDHE mandates
// mutual authentication: the client MUST also send a dual certificate pair
// (sign + enc), and the server requests it via CertificateRequest.
//
// The server is the MQV sponsor (initiator), the client is the responder:
//   - Server (sponsor): GenerateAgreementData (ephemeral key) → later GenerateKey
//     (after receiving the client's ephemeral key).
//   - Client (responder): GenerateAgreementDataAndKey (ephemeral key + PMS in
//     one step, using the server's ephemeral key from ServerKeyExchange).
//
// Wire format (ServerKeyExchange.key / ClientKeyExchange.ciphertext):
//   curve_type(1, =3) || named_curve(2, =CurveSM2=41) || pubkey_len(1) || point(65)
//   followed (server side only) by uint16-length-prefixed SM2 signature over
//   (client_random || server_random || ServerECDHParams).
//
// Reference: gotlcp/tlcp/key_agreement.go sm2ECDHEKeyAgreement + key_schedule.go
// sm2ke (logic consulted, independently written).
// =====================================================================

const (
	tlcpECDHECurveTypeNamed = 3  // curve_type: named_curve
	tlcpSM2PointLength      = 65 // uncompressed SM2 point: 0x04 || X(32) || Y(32)
)

// tlcpECDHEServerKeyExchange holds the server's ECDHE state across the two
// handshake steps (generate SKE → process CKE).
type tlcpECDHEServerKeyExchange struct {
	sponsorPriv *ecdhPrivateKey // server long-term enc key (ecdh form)
	sponsorEph  *ecdhPrivateKey // server ephemeral key
}

// tlcpECDHEClientState holds the client's parsed server ephemeral key.
type tlcpECDHEClientState struct {
	serverEphPub *ecdhPublicKey // server ephemeral public key (from SKE)
}

// marshalECDHEParams encodes an SM2 ephemeral public key into the TLCP
// ECDHEParams wire format: curve_type(3) || named_curve(41) || len || point.
func tlcpMarshalECDHEParams(pubKey *ecdhPublicKey) ([]byte, error) {
	point := pubKey.bytes()
	if len(point) != tlcpSM2PointLength {
		return nil, fmt.Errorf("tlcp: unexpected SM2 point length %d", len(point))
	}
	out := make([]byte, 0, 4+len(point))
	out = append(out, tlcpECDHECurveTypeNamed)
	out = append(out, byte(uint16(tlcpCurveSM2)>>8), byte(uint16(tlcpCurveSM2)))
	out = append(out, byte(len(point)))
	out = append(out, point...)
	return out, nil
}

// parseECDHEParams decodes the ECDHEParams wire format and returns the point
// bytes (consumes curve_type + named_curve + len + point). Returns the params
// bytes (for signature verification) and the public key.
func tlcpParseECDHEParams(data []byte) (paramsBytes []byte, pubKey *ecdhPublicKey, err error) {
	if len(data) < 4 {
		return nil, nil, errors.New("tlcp: ECDHE params too short")
	}
	// Validate curve_type and named_curve per GB/T 38636.
	if data[0] != tlcpECDHECurveTypeNamed {
		return nil, nil, fmt.Errorf("tlcp: ECDHE unsupported curve_type %d", data[0])
	}
	if binary.BigEndian.Uint16(data[1:3]) != uint16(tlcpCurveSM2) {
		return nil, nil, fmt.Errorf("tlcp: ECDHE unsupported named_curve %d", binary.BigEndian.Uint16(data[1:3]))
	}
	pubLen := int(data[3])
	if pubLen != tlcpSM2PointLength {
		return nil, nil, fmt.Errorf("tlcp: ECDHE unexpected point length %d", pubLen)
	}
	if len(data) < 4+pubLen {
		return nil, nil, errors.New("tlcp: ECDHE params truncated")
	}
	paramsBytes = data[:4+pubLen]
	pubKey, err = newEcdhPublicKey(paramsBytes[4:])
	if err != nil {
		return nil, nil, fmt.Errorf("tlcp: parse ECDHE ephemeral key: %w", err)
	}
	return paramsBytes, pubKey, nil
}

// --- Server side (MQV sponsor / initiator) ---

// tlcpECDHEServerGenerateSKE generates the server's ephemeral key and produces
// the ServerKeyExchange payload (ECDHEParams || uint16-sig-len || SM2 signature
// over client_random||server_random||ECDHEParams).
func tlcpECDHEServerGenerateSKE(sigType tlcpSigType, signer crypto.Signer, encPriv crypto.Decrypter, clientRandom, serverRandom []byte) (*tlcpECDHEServerKeyExchange, []byte, error) {
	sponsorPriv, err := ecdhPrivFromDecrypter(encPriv)
	if err != nil {
		return nil, nil, err
	}
	sponsorEph, err := generateECDHEKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	// NOTE(内存卫生,上游封装限制): sponsorEph 的 MQV 临时标量无法在使用后
	// 擦除——gmsm ecdh.PrivateKey 的私钥字节未导出(无 Zero/擦除 API),
	// 引用在 tlcpECDHEServerProcessCKE 派生 PMS 后即弃,标量字节存活至 GC
	// 回收。tls13gm 侧的 ECDHE 擦除(zeroEphemeral)因直接持有
	// sm2.PrivateKey.D 而可行;此处需 gmsm 上游提供擦除接口后跟进。
	params, err := tlcpMarshalECDHEParams(sponsorEph.publicKey())
	if err != nil {
		return nil, nil, err
	}
	// Signature over client_random || server_random || ECDHEParams.
	tbs := tlcpECDHESignedParams(clientRandom, serverRandom, params)
	sig, err := tlcpSignHandshake(rand.Reader, sigType, signer, tbs)
	if err != nil {
		return nil, nil, err
	}
	payload := make([]byte, 0, len(params)+2+len(sig))
	payload = append(payload, params...)
	payload = append(payload, byte(len(sig)>>8), byte(len(sig)))
	payload = append(payload, sig...)
	return &tlcpECDHEServerKeyExchange{sponsorPriv: sponsorPriv, sponsorEph: sponsorEph}, payload, nil
}

// tlcpECDHEServerProcessCKE derives the PMS from the client's ephemeral key
// (and the client's long-term enc public key from the encryption certificate).
// Uses SM2 MQV (sponsor role) + SM3-KDF.
//
// state MUST be non-nil — it carries the server's long-term + ephemeral MQV
// keys produced by tlcpECDHEServerGenerateSKE. A nil state is a programmer
// error (the engine pipeline guarantees state was created by GenerateSKE);
// we reject it explicitly rather than dereferencing nil on sponsorPriv.
func tlcpECDHEServerProcessCKE(state *tlcpECDHEServerKeyExchange, clientEncPub *ecdsa.PublicKey, ckePayload []byte) ([]byte, error) {
	if state == nil {
		return nil, errors.New("tlcp: ECDHE server state is nil (GenerateSKE not called)")
	}
	if state.sponsorPriv == nil || state.sponsorEph == nil {
		return nil, errors.New("tlcp: ECDHE server state is incomplete (sponsorPriv/sponsorEph missing)")
	}
	_, clientEphPub, err := tlcpParseECDHEParams(ckePayload)
	if err != nil {
		return nil, err
	}
	clientLongPub, err := ecdhPubFromECDSA(clientEncPub)
	if err != nil {
		return nil, err
	}
	// MQV: uv = [t]·(sRemote + [avf(eRemote)]·eRemote), where t is the sponsor's
	// implicit signature from its long-term + ephemeral keys.
	uv, err := state.sponsorPriv.sm2mqv(state.sponsorEph, clientLongPub, clientEphPub)
	if err != nil {
		return nil, fmt.Errorf("tlcp: ECDHE MQV: %w", err)
	}
	// KDF: SM2SharedKey(isResponder=false, keyLen=48, sPub=sponsorPub, sRemote=clientLongPub).
	pms, err := uv.sm2SharedKey(false, tlcpPreMasterSecretLength, state.sponsorPriv.publicKey(), clientLongPub)
	if err != nil {
		return nil, err
	}
	return pms, nil
}

// --- Client side (MQV responder) ---

// tlcpECDHEClientProcessSKE verifies the server's ServerKeyExchange signature
// and extracts the server's ephemeral public key. Returns the client state
// holding the server ephemeral key.
//
// The ECDHEParams prefix (curve_type + named_curve + point) is decoded via the
// shared tlcpParseECDHEParams helper rather than re-implementing the curve
// validation inline — keeping the two call sites (server-side CKE parsing and
// client-side SKE parsing) in lockstep so a future wire-format change only
// needs one edit.
func tlcpECDHEClientProcessSKE(sigType tlcpSigType, signCertPub *ecdsa.PublicKey, clientRandom, serverRandom, skeKey []byte) (*tlcpECDHEClientState, error) {
	if len(skeKey) < 4 {
		return nil, errors.New("tlcp: ECDHE ServerKeyExchange too short")
	}
	// Reuse the shared ECDHEParams parser for curve_type/named_curve/point
	// validation. It returns paramsBytes (the consumed prefix) so we can slice
	// the trailing signature cleanly.
	paramsBytes, serverEphPub, err := tlcpParseECDHEParams(skeKey)
	if err != nil {
		return nil, err
	}
	// SKE = ECDHEParams || uint16-sig-len || signature. Validate the trailing
	// signature length field and verify the signature over the reconstructed
	// signed-params input.
	rest := skeKey[len(paramsBytes):]
	if len(rest) < 2 {
		return nil, errors.New("tlcp: ECDHE ServerKeyExchange truncated before signature length")
	}
	sigLen := int(rest[0])<<8 | int(rest[1])
	if 2+sigLen != len(rest) {
		return nil, errors.New("tlcp: ECDHE SKE signature length mismatch")
	}
	sig := rest[2:]
	tbs := tlcpECDHESignedParams(clientRandom, serverRandom, paramsBytes)
	if err := tlcpVerifyHandshakeSignature(sigType, signCertPub, tbs, sig); err != nil {
		return nil, fmt.Errorf("tlcp: ECDHE SKE signature: %w", err)
	}
	return &tlcpECDHEClientState{serverEphPub: serverEphPub}, nil
}

// tlcpECDHEClientGenerateCKE generates the client's ephemeral key and derives
// the PMS (MQV responder role). Returns the PMS and the ClientKeyExchange
// payload (ECDHEParams of the client's ephemeral key).
func tlcpECDHEClientGenerateCKE(state *tlcpECDHEClientState, clientEncPriv crypto.Decrypter, serverEncPub *ecdsa.PublicKey) (preMasterSecret, ckePayload []byte, err error) {
	responderPriv, err := ecdhPrivFromDecrypter(clientEncPriv)
	if err != nil {
		return nil, nil, err
	}
	responderEph, err := generateECDHEKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	// NOTE(内存卫生): 同 sponsorEph——responder 侧 MQV 临时标量受 gmsm
	// ecdh.PrivateKey 封装限制无法擦除,函数返回后引用即弃,待上游暴露
	// 擦除接口后跟进。
	serverLongPub, err := ecdhPubFromECDSA(serverEncPub)
	if err != nil {
		return nil, nil, err
	}
	// MQV (responder side): uv = [t]·(sRemote + [avf(eRemote)]·eRemote)
	uv, err := responderPriv.sm2mqv(responderEph, serverLongPub, state.serverEphPub)
	if err != nil {
		return nil, nil, fmt.Errorf("tlcp: ECDHE MQV: %w", err)
	}
	// KDF (responder): isResponder=true.
	pms, err := uv.sm2SharedKey(true, tlcpPreMasterSecretLength, responderPriv.publicKey(), serverLongPub)
	if err != nil {
		return nil, nil, err
	}
	payload, err := tlcpMarshalECDHEParams(responderEph.publicKey())
	if err != nil {
		return nil, nil, err
	}
	return pms, payload, nil
}

// tlcpECDHESignedParams assembles the bytes signed in an ECDHE
// ServerKeyExchange: client_random || server_random || ECDHEParams.
func tlcpECDHESignedParams(clientRandom, serverRandom, ecdheParams []byte) []byte {
	var buf bytes.Buffer
	buf.Write(clientRandom)
	buf.Write(serverRandom)
	buf.Write(ecdheParams)
	return buf.Bytes()
}
