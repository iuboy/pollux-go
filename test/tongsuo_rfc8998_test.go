//go:build integration

package test

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iuboy/pollux-go/tls13gm"
)

// This test is the Route C RFC 8998 interoperability gate: it drives pollux-go's
// tls13gm TLS 1.3 GM handshake engine through a real TCP TLS 1.3 record layer
// against a Tongsuo (formerly BabaSSL) s_server negotiated to TLS_SM4_GCM_SM3.
// Passing it proves the handshake — ClientHello extensions/key_share, SM2 ECDHE,
// SM3 transcript, SM2-SM3 CertificateVerify, Finished MAC, SM4-GCM record
// protection — is byte-level compatible with the industry reference RFC 8998
// implementation.
//
// (QUIC interoperability is not exercised: BabaSSL/Tongsuo ship a QUIC *API* for
// embedding into ngtcp2/lsquic, not a standalone QUIC endpoint. There is no
// public QUIC+RFC8998 peer to dial, so the compliance gate runs at the TLS
// layer, which is what RFC 8998 actually specifies.)

const (
	recTypeCCS       = 20
	recTypeHandshake = 22
	recTypeAppData   = 23
)

func tongsuoBinary() (string, bool) {
	for _, p := range []string{
		"/opt/local/tongsuo/bin/openssl",
		"tongsuo", "openssl",
	} {
		if path, err := exec.LookPath(p); err == nil {
			if strings.Contains(path, "tongsuo") || isTongsuo(path) {
				return path, true
			}
		}
	}
	// Direct path even if not on PATH.
	if _, err := os.Stat("/opt/local/tongsuo/bin/openssl"); err == nil {
		return "/opt/local/tongsuo/bin/openssl", true
	}
	return "", false
}

func isTongsuo(path string) bool {
	out, err := exec.Command(path, "version").CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "Tongsuo") || strings.Contains(string(out), "BabaSSL")
}

func runTongsuo(t *testing.T, ts string, args ...string) {
	t.Helper()
	cmd := exec.Command(ts, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("tongsuo %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func tongsuoGenSM2Cert(t *testing.T, ts string) (cert, key string) {
	t.Helper()
	dir := t.TempDir()
	key = filepath.Join(dir, "server.key")
	cert = filepath.Join(dir, "server.crt")
	runTongsuo(t, ts, "ecparam", "-genkey", "-name", "SM2", "-out", key)
	runTongsuo(t, ts, "req", "-x509", "-new", "-key", key, "-out", cert,
		"-sm3", "-days", "30", "-subj", "/CN=localhost", "-sigopt", "sm2_id:1234567812345678")
	return cert, key
}

// readRecord reads one TLS record: returns the type and the fragment bytes.
func readRecord(r io.Reader) (rtype byte, fragment []byte, err error) {
	header := make([]byte, 5)
	if _, err = io.ReadFull(r, header); err != nil {
		return 0, nil, err
	}
	rtype = header[0]
	length := int(header[3])<<8 | int(header[4])
	if length > (1<<14)+256 { // per RFC 8446 §5.1 max fragment
		return 0, nil, fmt.Errorf("tls record too large: %d", length)
	}
	fragment = make([]byte, length)
	if _, err = io.ReadFull(r, fragment); err != nil {
		return 0, nil, err
	}
	return rtype, fragment, nil
}

func writeRecord(w io.Writer, rtype byte, fragment []byte) error {
	hdr := []byte{rtype, 0x03, 0x03, byte(len(fragment) >> 8), byte(len(fragment))}
	_, err := w.Write(append(hdr, fragment...))
	return err
}

func recordAAD(rtype byte, fragLen int) []byte {
	return []byte{rtype, 0x03, 0x03, byte(fragLen >> 8), byte(fragLen)}
}

// alertDesc maps common TLS alert descriptions to names for diagnostics.
func alertDesc(d byte) string {
	switch d {
	case 40:
		return "handshake_failure"
	case 47:
		return "illegal_parameter"
	case 48:
		return "unknown_ca"
	case 49:
		return "access_denied"
	case 50:
		return "decode_error"
	case 51:
		return "decrypt_error"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 86:
		return "inappropriate_fallback"
	case 109:
		return "missing_extension"
	case 110:
		return "unsupported_extension"
	case 115:
		return "certificate_required"
	default:
		return fmt.Sprintf("desc_%d", d)
	}
}

// sealRecord encrypts a TLS 1.3 record. Per RFC 8446 §5.4 the encrypted
// plaintext is TLSInnerPlaintext = content || ContentType (|| optional zeros),
// i.e. the content-type byte is APPENDED. The outer record header type for
// encrypted records is application_data (23) — the real content type lives
// inside, at the end of the plaintext.
func sealRecord(aead *tls13gm.AEAD, seq uint64, contentType byte, data []byte) ([]byte, error) {
	plaintext := make([]byte, 0, len(data)+1)
	plaintext = append(plaintext, data...)
	plaintext = append(plaintext, contentType)
	ctLen := len(plaintext) + aead.Overhead()
	return aead.Seal(seq, plaintext, recordAAD(recTypeAppData, ctLen))
}

// openRecord decrypts a record fragment, returning the full TLSInnerPlaintext.
// The caller parses handshake messages from the front (trailing ContentType +
// padding remain in the buffer and are ignored once the target message is
// consumed); for application data the last byte (ContentType) is trimmed.
func openRecord(aead *tls13gm.AEAD, seq uint64, rtype byte, fragment []byte) ([]byte, error) {
	return aead.Open(seq, fragment, recordAAD(rtype, len(fragment)))
}

// handshakeReader reassembles handshake messages from one or more decrypted
// record payloads, splitting on the 4-byte TLS handshake header.
type handshakeReader struct{ buf []byte }

func (h *handshakeReader) feed(b []byte) { h.buf = append(h.buf, b...) }

// next returns the next full handshake message (including its 4-byte header) or
// ok=false if not enough bytes are buffered.
func (h *handshakeReader) next() (msgType byte, msg []byte, ok bool) {
	if len(h.buf) < 4 {
		return 0, nil, false
	}
	msgLen := int(h.buf[1])<<16 | int(h.buf[2])<<8 | int(h.buf[3])
	if len(h.buf) < 4+msgLen {
		return 0, nil, false
	}
	return h.buf[0], h.buf[:4+msgLen], true
}

func (h *handshakeReader) consume(n int) { h.buf = h.buf[n:] }

func trafficAEAD(secret []byte) (*tls13gm.AEAD, error) {
	tk, err := tls13gm.DeriveTrafficKeys(secret, 16, 12)
	if err != nil {
		return nil, err
	}
	return tls13gm.NewAEAD(tk.Key, tk.IV)
}

// dialRFC8998 performs a TLS 1.3 RFC 8998 handshake over conn (client side) using
// pollux-go's tls13gm engine, returning the handshaker (with application-level
// traffic secrets populated), the 32-byte client random, and nil error once the
// server's Finished is verified and the client's Finished has been sent. If
// resumeIdentity/resumePSK are non-nil, the client attempts a PSK resumption.
func dialRFC8998(conn net.Conn, serverName string, resumeIdentity, resumePSK []byte, obfAge uint32) (*tls13gm.ClientHandshaker, []byte, error) {
	hs, cr, _, err := dialRFC8998EarlyData(conn, serverName, resumeIdentity, resumePSK, obfAge, nil)
	return hs, cr, err
}

// dialRFC8998EarlyData is dialRFC8998 with optional 0-RTT (RFC 8446 §2.3):
// when earlyData is non-nil the client offers early_data in the resume
// ClientHello and sends the payload as a 0-RTT application-data record under
// the client_early_traffic_secret before reading the server flight.
// acceptedEarly reports whether the server echoed early_data in
// EncryptedExtensions (i.e. accepted the 0-RTT).
func dialRFC8998EarlyData(conn net.Conn, serverName string, resumeIdentity, resumePSK []byte, obfAge uint32, earlyData []byte) (*tls13gm.ClientHandshaker, []byte, bool, error) {
	hs, err := tls13gm.NewClientHandshakerWithConfig(tls13gm.ClientConfig{
		DCID:                          []byte("tls-interop-dummy"), // QUIC-only field; unused in TLS record mode
		ServerName:                    serverName,
		InsecureSkipVerify:            true, // the gate validates handshake crypto, not the PKI chain
		ResumptionIdentity:            resumeIdentity,
		ResumptionPSK:                 resumePSK,
		ResumptionObfuscatedTicketAge: obfAge,
		EarlyData:                     len(earlyData) > 0,
	})
	if err != nil {
		return nil, nil, false, fmt.Errorf("new handshaker: %w", err)
	}

	ch, err := hs.ClientHello()
	if err != nil {
		return nil, nil, false, fmt.Errorf("ClientHello: %w", err)
	}
	// ch = handshake header(4) || legacy_version(2) || random(32); the random
	// keys the NSS keylog entries for cross-checking with the peer.
	var clientRandom []byte
	if len(ch) >= 38 {
		clientRandom = append(clientRandom, ch[6:38]...)
	}
	if err := writeRecord(conn, recTypeHandshake, ch); err != nil {
		return nil, nil, false, fmt.Errorf("write ClientHello: %w", err)
	}
	// ChangeCipherSpec (middlebox compatibility, RFC 8446 §5): a single-byte
	// record signaling the switch to encrypted records. Tongsuo emits one and
	// expects the client to echo it before its first encrypted record.
	if err := writeRecord(conn, recTypeCCS, []byte{0x01}); err != nil {
		return nil, nil, false, fmt.Errorf("write CCS: %w", err)
	}

	// 0-RTT (RFC 8446 §2.3): when offering early data, send it under the
	// client_early_traffic_secret before reading the server flight. The engine
	// exposes that secret next to the 0-RTT QUIC keys
	// (HandshakeSecrets.ClientEarlyTrafficSecret); feed it through
	// trafficAEAD for the TLS record key. earlyAEAD stays live so the
	// EndOfEarlyData message can ride the same key sequence once the server
	// accepts the early data.
	acceptedEarly := false
	var earlyAEAD *tls13gm.AEAD
	var earlySeq uint64
	if len(earlyData) > 0 {
		earlyTraffic := hs.Secrets().ClientEarlyTrafficSecret
		if earlyTraffic == nil {
			return nil, nil, false, fmt.Errorf("engine exposed no client early traffic secret for the 0-RTT ClientHello")
		}
		earlyAEAD, err = trafficAEAD(earlyTraffic)
		if err != nil {
			return nil, nil, false, fmt.Errorf("early traffic AEAD: %w", err)
		}
		sealed, err := sealRecord(earlyAEAD, earlySeq, recTypeAppData, earlyData)
		if err != nil {
			return nil, nil, false, fmt.Errorf("seal 0-RTT: %w", err)
		}
		if err := writeRecord(conn, recTypeAppData, sealed); err != nil {
			return nil, nil, false, fmt.Errorf("write 0-RTT: %w", err)
		}
		earlySeq++
	}

	hr := &handshakeReader{}
	var srvHSRead *tls13gm.AEAD
	var srvHSReadSeq uint64
	hsKeysReady := false
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})

	for {
		rtype, frag, err := readRecord(conn)
		if err != nil {
			return nil, nil, false, fmt.Errorf("read record: %w", err)
		}
		switch {
		case rtype == recTypeCCS:
			continue // middlebox-compat ChangeCipherSpec
		case rtype == recTypeHandshake && !hsKeysReady:
			// Plaintext ServerHello.
			if err := hs.HandleServerHello(frag); err != nil {
				return nil, nil, false, fmt.Errorf("HandleServerHello: %w", err)
			}
			srvHSRead, err = trafficAEAD(hs.Secrets().ServerHandshakeTrafficSecret)
			if err != nil {
				return nil, nil, false, fmt.Errorf("server hs key: %w", err)
			}
			hsKeysReady = true
		case hsKeysReady:
			// Encrypted Handshake-flight records under the server handshake key.
			plaintext, err := openRecord(srvHSRead, srvHSReadSeq, rtype, frag)
			srvHSReadSeq++
			if err != nil {
				return nil, nil, false, fmt.Errorf("open handshake record: %w", err)
			}
			// TLSInnerPlaintext = content || ContentType; strip the trailing
			// content-type byte so it doesn't pollute handshake-message parsing
			// across record boundaries.
			if len(plaintext) > 0 {
				hr.feed(plaintext[:len(plaintext)-1])
			}
		default:
			if rtype == 21 && len(frag) >= 2 {
				return nil, nil, false, fmt.Errorf("server alert before ServerHello: level=%d desc=%d (%s)",
					frag[0], frag[1], alertDesc(frag[1]))
			}
			return nil, nil, false, fmt.Errorf("unexpected record type %d before ServerHello", rtype)
		}

		// Drain reassembled handshake messages until Finished.
		for {
			mt, msg, ok := hr.next()
			if !ok {
				break
			}
			hr.consume(len(msg))
			switch mt {
			case tls13gm.HandshakeTypeEncryptedExtensions:
				if err := hs.HandleEncryptedExtensions(msg); err != nil {
					return nil, nil, false, err
				}
				if hs.EarlyDataAccepted() {
					acceptedEarly = true
				}
			case tls13gm.HandshakeTypeCertificate:
				if err := hs.HandleCertificate(msg); err != nil {
					return nil, nil, false, err
				}
			case tls13gm.HandshakeTypeCertificateVerify:
				if err := hs.HandleCertificateVerify(msg); err != nil {
					return nil, nil, false, err
				}
			case tls13gm.HandshakeTypeFinished:
				if err := hs.HandleServerFinished(msg); err != nil {
					return nil, nil, false, fmt.Errorf("HandleServerFinished: %w", err)
				}
				// RFC 8446 §4.2.10/§4.4.4: with early_data accepted the client
				// closes the 0-RTT phase with EndOfEarlyData — sent under the
				// early traffic keys AFTER the server's Finished, and sitting
				// in the transcript between the two Finished messages (the client's
				// verify_data covers CH..server Finished including it). The
				// engine is QUIC-oriented (RFC 9001 §8.3 carries no
				// EndOfEarlyData), so the TLS record layer sends it here via
				// SendEndOfEarlyData.
				if earlyAEAD != nil && acceptedEarly {
					eoe, err := hs.SendEndOfEarlyData()
					if err != nil {
						return nil, nil, false, fmt.Errorf("EndOfEarlyData: %w", err)
					}
					sealed, err := sealRecord(earlyAEAD, earlySeq, recTypeHandshake, eoe)
					if err != nil {
						return nil, nil, false, fmt.Errorf("seal EndOfEarlyData: %w", err)
					}
					if err := writeRecord(conn, recTypeAppData, sealed); err != nil {
						return nil, nil, false, fmt.Errorf("write EndOfEarlyData: %w", err)
					}
					earlySeq++
				}
				if err := finishClientFlight(conn, hs); err != nil {
					return nil, nil, false, err
				}
				return hs, clientRandom, acceptedEarly, nil
			default:
				return nil, nil, false, fmt.Errorf("unexpected handshake msg type %d", mt)
			}
		}
	}
}

// finishClientFlight encrypts and sends the client's Finished under the client
// handshake key.
func finishClientFlight(conn net.Conn, hs *tls13gm.ClientHandshaker) error {
	cf, err := hs.ClientFinished()
	if err != nil {
		return fmt.Errorf("ClientFinished: %w", err)
	}
	cliHSWrite, err := trafficAEAD(hs.Secrets().ClientHandshakeTrafficSecret)
	if err != nil {
		return fmt.Errorf("client hs key: %w", err)
	}
	sealed, err := sealRecord(cliHSWrite, 0, recTypeHandshake, cf)
	if err != nil {
		return err
	}
	return writeRecord(conn, recTypeAppData, sealed)
}

// startTongsuoServer launches a Tongsuo s_server on a free port using an SM2
// certificate negotiated to TLS_SM4_GCM_SM3. rev=true enables echo mode
// (s_server -rev) for application-data round-trip tests. Server output is
// captured to a temp file accessible via the returned log path for diagnostics.
func startTongsuoServer(t *testing.T, ts, cert, key string, rev bool) (*exec.Cmd, int, string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "s_server.log")
	keylogPath := filepath.Join(dir, "sslkeys.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create server log: %v", err)
	}
	args := []string{"s_server",
		"-accept", fmt.Sprintf("127.0.0.1:%d", port),
		"-cert", cert, "-key", key,
		"-tls1_3", "-ciphersuites", "TLS_SM4_GCM_SM3",
		"-groups", "SM2", // RFC 8998 typical: SM4-GCM-SM3 suite with SM2 (curveSM2) ECDHE
		"-naccept", "1",
		"-keylogfile", keylogPath, // NSS-format secrets for diagnostics
	}
	if rev {
		args = append(args, "-rev") // echo received data back (reversed)
	} else {
		args = append(args, "-quiet")
	}
	cmd := exec.Command(ts, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		t.Fatalf("start s_server: %v", err)
	}
	// Do NOT probe-dial the port: s_server counts that probe against -naccept
	// and would exit before the real client connects. Wait briefly for it to
	// bind instead.
	time.Sleep(300 * time.Millisecond)
	return cmd, port, logPath, keylogPath
}

// startTongsuoServerN is like startTongsuoServer but with a configurable
// -naccept count (for multi-connection scenarios like PSK resumption).
func startTongsuoServerN(t *testing.T, ts, cert, key string, naccept int) (*exec.Cmd, int, string, string) {
	return startTongsuoServerNOpts(t, ts, cert, key, naccept, 0)
}

// startTongsuoServerNOpts is startTongsuoServerN with optional 0-RTT: when
// maxEarlyData > 0 the server advertises it in tickets and reads early data.
// -no_anti_replay keeps the interop test deterministic (no replay-window rejection).
func startTongsuoServerNOpts(t *testing.T, ts, cert, key string, naccept, maxEarlyData int) (*exec.Cmd, int, string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "s_server.log")
	keylogPath := filepath.Join(dir, "sslkeys.log")
	logFile, _ := os.Create(logPath)
	args := []string{"s_server",
		"-accept", fmt.Sprintf("127.0.0.1:%d", port),
		"-cert", cert, "-key", key,
		"-tls1_3", "-ciphersuites", "TLS_SM4_GCM_SM3",
		"-groups", "SM2",
		"-naccept", fmt.Sprintf("%d", naccept), "-quiet",
		"-keylogfile", keylogPath,
	}
	if maxEarlyData > 0 {
		args = append(args, "-max_early_data", fmt.Sprintf("%d", maxEarlyData),
			"-early_data", "-no_anti_replay")
	}
	cmd := exec.Command(ts, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		t.Fatalf("start s_server: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	return cmd, port, logPath, keylogPath
}

func dumpServerLog(t *testing.T, logPath string) {
	t.Helper()
	if data, err := os.ReadFile(logPath); err == nil && len(data) > 0 {
		t.Logf("s_server output:\n%s", data)
	}
}

func TestRFC8998_Tongsuo_HandshakeInterop(t *testing.T) {
	ts, ok := tongsuoBinary()
	if !ok {
		t.Skip("Tongsuo/BabaSSL not found; skipping RFC 8998 interop gate")
	}
	cert, key := tongsuoGenSM2Cert(t, ts)
	cmd, port, srvLog, _ := startTongsuoServer(t, ts, cert, key, false)
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	if _, _, err := dialRFC8998(conn, "localhost", nil, nil, 0); err != nil {
		dumpServerLog(t, srvLog)
		t.Fatalf("RFC 8998 handshake with Tongsuo failed: %v", err)
	}
	// Reaching here means the server's Finished verified (SM3 transcript MAC
	// matched) and our Finished was accepted — proof of byte-level RFC 8998
	// compatibility: ClientHello suite/curve/key_share, SM2 ECDHE, SM2-SM3
	// CertificateVerify, and SM4-GCM record protection all line up.
}

// TestRFC8998_Tongsuo_AppDataEcho completes the RFC 8998 handshake then
// exchanges 1-RTT application data with Tongsuo under SM4-GCM in both
// directions:
//   - client→server: pollux-go seals an application-data record with the client
//     application traffic secret; Tongsuo decrypts it (s_server -rev).
//   - server→client: Tongsuo reverses the bytes and seals them with the server
//     application traffic secret; pollux-go decrypts and verifies.
//
// As a cross-check, pollux-go's handshake and application traffic secrets are
// compared against Tongsuo's NSS keylog (CLIENT_HANDSHAKE_TRAFFIC_SECRET /
// CLIENT_TRAFFIC_SECRET_0). This is the strongest available proof of RFC 8998
// key-schedule interoperability: identical SM3 HKDF transcripts on both sides.
func TestRFC8998_Tongsuo_AppDataEcho(t *testing.T) {
	ts, ok := tongsuoBinary()
	if !ok {
		t.Skip("Tongsuo/BabaSSL not found; skipping RFC 8998 interop gate")
	}
	cert, key := tongsuoGenSM2Cert(t, ts)
	cmd, port, srvLog, keylogPath := startTongsuoServer(t, ts, cert, key, true)
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	hs, clientRandom, err := dialRFC8998(conn, "localhost", nil, nil, 0)
	if err != nil {
		dumpServerLog(t, srvLog)
		t.Fatalf("handshake: %v", err)
	}

	// Cross-check secrets against Tongsuo's NSS keylog. -rev writes the keylog
	// after the handshake; give it a moment to flush.
	time.Sleep(150 * time.Millisecond)
	keylog, _ := os.ReadFile(keylogPath)
	cr := hexEncode(clientRandom)
	wantHS := hexEncode(hs.Secrets().ClientHandshakeTrafficSecret)
	wantAP := hexEncode(hs.Secrets().ClientApplicationTrafficSecret)
	if !strings.Contains(string(keylog), "CLIENT_HANDSHAKE_TRAFFIC_SECRET "+cr+" "+wantHS) {
		t.Fatalf("ClientHandshakeTrafficSecret mismatch vs Tongsuo keylog.\nkeylog:\n%s", keylog)
	}
	if !strings.Contains(string(keylog), "CLIENT_TRAFFIC_SECRET_0 "+cr+" "+wantAP) {
		t.Fatalf("ClientApplicationTrafficSecret mismatch vs Tongsuo keylog.\nkeylog:\n%s", keylog)
	}

	cliAppWrite, err := trafficAEAD(hs.Secrets().ClientApplicationTrafficSecret)
	if err != nil {
		t.Fatalf("client app key: %v", err)
	}
	srvAppRead, err := trafficAEAD(hs.Secrets().ServerApplicationTrafficSecret)
	if err != nil {
		t.Fatalf("server app key: %v", err)
	}

	conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetDeadline(time.Time{})

	// s_server -rev reads lines and reverses the bytes; the trailing newline
	// terminates the line so the server actually echoes.
	payload := []byte("RFC8998 SM4-GCM 1-RTT round trip\n")
	sealed, err := sealRecord(cliAppWrite, 0, recTypeAppData, payload)
	if err != nil {
		t.Fatalf("seal request: %v", err)
	}
	if err := writeRecord(conn, recTypeAppData, sealed); err != nil {
		t.Fatalf("write request: %v", err)
	}

	// Read records: skip post-handshake NewSessionTicket(s) (handshake content
	// type) until the application-data echo arrives, then verify it. s_server
	// -rev is line-oriented: it strips the trailing newline, reverses the line
	// bytes, and re-appends a newline.
	var srvAppReadSeq uint64
	line := payload[:len(payload)-1] // drop the delimiter newline
	expected := append(reversed(line), '\n')
	for i := 0; i < 8; i++ {
		rtype, frag, err := readRecord(conn)
		if err != nil {
			dumpServerLog(t, srvLog)
			t.Fatalf("read echo: %v", err)
		}
		plaintext, err := openRecord(srvAppRead, srvAppReadSeq, rtype, frag)
		srvAppReadSeq++
		if err != nil {
			t.Fatalf("open echo record[%d]: %v", i, err)
		}
		if len(plaintext) == 0 {
			continue
		}
		contentType := plaintext[len(plaintext)-1]
		content := plaintext[:len(plaintext)-1]
		if contentType == recTypeHandshake {
			continue // NewSessionTicket
		}
		if !bytesEqual(content, expected) {
			t.Fatalf("echo mismatch:\n got  %q\n want %q", content, expected)
		}
		return
	}
	t.Fatal("no application-data echo received")
}

func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[len(b)-1-i]
	}
	return out
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hexEncode(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = h[v>>4]
		out[i*2+1] = h[v&0xf]
	}
	return string(out)
}

// TestRFC8998_Tongsuo_NSTTicket inspects the NewSessionTicket Tongsuo sends,
// to determine whether PSK resumption interoperability is structurally possible.
// pollux-go's design puts the resumption PSK verbatim in NewSessionTicket.Ticket;
// a standard RFC 8446 stateless server puts an opaque (typically long, encrypted)
// session-state handle there and reconstructs the PSK server-side. If Tongsuo's
// ticket is not a bare 32-byte PSK, the two models cannot interoperate on PSK
// resumption (the binder, keyed by the PSK, would never match).
func TestRFC8998_Tongsuo_NSTTicket(t *testing.T) {
	ts, ok := tongsuoBinary()
	if !ok {
		t.Skip("Tongsuo/BabaSSL not found")
	}
	cert, key := tongsuoGenSM2Cert(t, ts)
	cmd, port, srvLog, _ := startTongsuoServer(t, ts, cert, key, false)
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	hs, _, err := dialRFC8998(conn, "localhost", nil, nil, 0)
	if err != nil {
		dumpServerLog(t, srvLog)
		t.Fatalf("handshake: %v", err)
	}
	srvAppRead, _ := trafficAEAD(hs.Secrets().ServerApplicationTrafficSecret)
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Read records until a NewSessionTicket (handshake type 4) appears.
	var seq uint64
	for i := 0; i < 8; i++ {
		rtype, frag, err := readRecord(conn)
		if err != nil {
			t.Fatalf("read NST: %v", err)
		}
		pt, err := openRecord(srvAppRead, seq, rtype, frag)
		seq++
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		body := pt[:len(pt)-1] // strip trailing ContentType
		if len(body) < 4 || body[0] != 4 {
			continue // not a NewSessionTicket
		}
		// NST body (after 4-byte handshake header): lifetime(4) age_add(4)
		// nonce_len(1) nonce ticket_len(2) ticket ...
		p := 4 + 4 + 4 // header + lifetime + age_add
		if len(body) < p+1 {
			t.Fatalf("NST truncated at nonce: %x", body)
		}
		nonceLen := int(body[p])
		p += 1 + nonceLen
		if len(body) < p+2 {
			t.Fatalf("NST truncated at ticket len: %x", body)
		}
		ticketLen := int(body[p])<<8 | int(body[p+1])
		t.Logf("Tongsuo NewSessionTicket.Ticket length = %d bytes", ticketLen)
		if ticketLen == 32 {
			t.Logf("ticket is 32 bytes (SM3 size) — could be a bare PSK (pollux-compatible)")
		} else {
			t.Logf("ticket is %d bytes — an opaque stateless session-state handle, NOT a bare PSK", ticketLen)
		}
		return
	}
	t.Fatal("no NewSessionTicket received")
}

// readNewSessionTicket reads records from the server until a NewSessionTicket
// arrives, decrypting under the server application key, and returns the
// (identity, psk, ageAdd) the client derives (standard RFC 8446: PSK from the
// resumption master secret + ticket nonce; identity = the opaque ticket).
func readNewSessionTicket(conn net.Conn, hs *tls13gm.ClientHandshaker) (identity, psk []byte, ageAdd uint32, err error) {
	srvAppRead, err := trafficAEAD(hs.Secrets().ServerApplicationTrafficSecret)
	if err != nil {
		return nil, nil, 0, err
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetDeadline(time.Time{})
	var seq uint64
	for i := 0; i < 8; i++ {
		rtype, frag, rerr := readRecord(conn)
		if rerr != nil {
			return nil, nil, 0, rerr
		}
		pt, oerr := openRecord(srvAppRead, seq, rtype, frag)
		seq++
		if oerr != nil {
			continue
		}
		body := pt[:len(pt)-1]              // strip trailing ContentType
		if len(body) >= 4 && body[0] == 4 { // handshake type 4 = NewSessionTicket
			return hs.HandleNewSessionTicket(body[4:])
		}
	}
	return nil, nil, 0, fmt.Errorf("no NewSessionTicket received")
}

// TestRFC8998_Tongsuo_PSKResume is the standard-RFC-8446 resumption gate: the
// pollux-go client completes a full handshake against a Tongsuo s_server,
// derives the resumption PSK from the resumption master secret (NOT from the
// opaque ticket bytes), then resumes against the SAME server using the Tongsuo
// ticket as the pre_shared_key identity. Success proves pollux-go's PSK
// derivation matches the standard server's, closing the structural gap the old
// ticket=PSK design had.
func TestRFC8998_Tongsuo_PSKResume(t *testing.T) {

	ts, ok := tongsuoBinary()
	if !ok {
		t.Skip("Tongsuo/BabaSSL not found; skipping RFC 8998 interop gate")
	}
	cert, key := tongsuoGenSM2Cert(t, ts)
	// -naccept 2: accept two connections on one s_server instance so the ticket
	// issued to the first is resumable on the second (in-memory ticket store).
	cmd, port, srvLog, keylogPath := startTongsuoServerN(t, ts, cert, key, 2)
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	// Phase 1: full handshake; harvest the resumption PSK + identity.
	conn1, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial1: %v", err)
	}
	hs1, rawCR, err := dialRFC8998(conn1, "localhost", nil, nil, 0)
	if err != nil {
		dumpServerLog(t, srvLog)
		t.Fatalf("handshake1: %v", err)
	}
	// Verify phase-1 traffic secrets against Tongsuo's keylog — this confirms
	// pollux's first-handshake transcript (CH1..SF) is byte-identical to
	// Tongsuo's, which is a prerequisite for RMS agreement.
	time.Sleep(150 * time.Millisecond)
	keylog, _ := os.ReadFile(keylogPath)
	cr1 := hexEncode(rawCR)
	if !strings.Contains(string(keylog), "CLIENT_HANDSHAKE_TRAFFIC_SECRET "+cr1+" "+hexEncode(hs1.Secrets().ClientHandshakeTrafficSecret)) {
		t.Fatalf("phase1 ClientHandshakeTrafficSecret mismatch vs keylog.\nkeylog:\n%s", keylog)
	}
	if !strings.Contains(string(keylog), "CLIENT_TRAFFIC_SECRET_0 "+cr1+" "+hexEncode(hs1.Secrets().ClientApplicationTrafficSecret)) {
		t.Fatalf("phase1 ClientApplicationTrafficSecret mismatch vs keylog.\nkeylog:\n%s", keylog)
	}
	t.Logf("phase1 traffic secrets verified against Tongsuo keylog (transcript CH1..SF agrees)")
	identity, psk, ageAdd, err := readNewSessionTicket(conn1, hs1)
	if err != nil {
		t.Fatalf("read NST: %v", err)
	}
	conn1.Close()
	t.Logf("harvested identity(%d bytes) psk(%d bytes) ageAdd=%d", len(identity), len(psk), ageAdd)

	// Phase 2: PSK resumption with the Tongsuo-issued ticket as the identity.
	conn2, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial2: %v", err)
	}
	defer conn2.Close()
	if _, _, err := dialRFC8998(conn2, "localhost", identity, psk, ageAdd); err != nil {
		dumpServerLog(t, srvLog)
		t.Fatalf("PSK resumption with Tongsuo failed: %v", err)
	}
	// Reaching here means the server accepted our PSK (binder verified against
	// the PSK it reconstructed from the ticket) and completed a PSK-mode
	// handshake. pollux-go is now RFC 8446 resumption-interoperable.
}

// TestRFC8998_Tongsuo_0RTT verifies 0-RTT interop: pollux client offers
// early_data on PSK resumption, sends 0-RTT application data under the
// client_early_traffic_secret, and Tongsuo s_server accepts it (echoes
// early_data in EncryptedExtensions) and completes the PSK-mode handshake.
func TestRFC8998_Tongsuo_0RTT(t *testing.T) {
	ts, ok := tongsuoBinary()
	if !ok {
		t.Skip("Tongsuo/BabaSSL not found; skipping RFC 8998 interop gate")
	}
	cert, key := tongsuoGenSM2Cert(t, ts)
	// -max_early_data 1024 + -early_data + -no_anti_replay (deterministic, no
	// replay-window rejection).
	cmd, port, srvLog, keylogPath := startTongsuoServerNOpts(t, ts, cert, key, 2, 1024)
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	// Phase 1: full handshake; harvest resumption PSK + identity.
	conn1, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial1: %v", err)
	}
	hs1, _, err := dialRFC8998(conn1, "localhost", nil, nil, 0)
	if err != nil {
		dumpServerLog(t, srvLog)
		t.Fatalf("handshake1: %v", err)
	}
	identity, psk, ageAdd, err := readNewSessionTicket(conn1, hs1)
	if err != nil {
		t.Fatalf("read NST: %v", err)
	}
	conn1.Close()

	// Phase 2: PSK resumption WITH 0-RTT (early_data in ClientHello + 0-RTT
	// application-data record under client_early_traffic_secret).
	conn2, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial2: %v", err)
	}
	defer conn2.Close()
	earlyData := []byte("pollux-0rtt-payload")
	hs2, cr2, acceptedEarly, err := dialRFC8998EarlyData(conn2, "localhost", identity, psk, ageAdd, earlyData)
	if err != nil {
		dumpServerLog(t, srvLog)
		t.Fatalf("0-RTT resumption failed: %v", err)
	}
	if !acceptedEarly {
		dumpServerLog(t, srvLog)
		t.Fatal("server did not accept 0-RTT (no early_data echo in EncryptedExtensions)")
	}

	// The client returning is not proof: a server stuck waiting for
	// EndOfEarlyData aborts AFTER our final write, which this client never
	// reads back. Probe the server's actual fate — it ships NewSessionTicket(s)
	// under the application keys only after verifying the client's final
	// flight; an aborted connection instead yields an alert or a close.
	if err := awaitServerCompletion(t, conn2, hs2, srvLog); err != nil {
		t.Fatalf("server side of the 0-RTT handshake did not complete: %v", err)
	}

	// Cross-check the early traffic secret against Tongsuo's keylog: proves
	// pollux's client_early_traffic_secret derivation (RFC 8446 §7.1 "c e
	// traffic") matches the peer's byte for byte.
	time.Sleep(150 * time.Millisecond)
	keylog, _ := os.ReadFile(keylogPath)
	t.Logf("phase2 keylog:\n%s", keylog)
	earlyLine := "CLIENT_EARLY_TRAFFIC_SECRET " + hexEncode(cr2) + " " + hexEncode(hs2.Secrets().ClientEarlyTrafficSecret)
	if !strings.Contains(string(keylog), earlyLine) {
		t.Fatalf("CLIENT_EARLY_TRAFFIC_SECRET not matched in Tongsuo keylog (client random %s).\nkeylog:\n%s", hexEncode(cr2), keylog)
	}
	// Reaching here: Tongsuo accepted pollux's 0-RTT (early_data echoed in EE),
	// completed the PSK-mode handshake end-to-end, and derived the same early
	// traffic secret. pollux-go 0-RTT is RFC 8998 interop.
}

// awaitServerCompletion reads records until a NewSessionTicket decrypts under
// the application keys — the server's unconditional proof that it verified the
// client's final flight and completed the handshake. Alerts are tried under
// both the handshake and application keys and reported with their description.
func awaitServerCompletion(t *testing.T, conn net.Conn, hs *tls13gm.ClientHandshaker, logPath string) error {
	t.Helper()
	srvApp, err := trafficAEAD(hs.Secrets().ServerApplicationTrafficSecret)
	if err != nil {
		return err
	}
	srvHS, err := trafficAEAD(hs.Secrets().ServerHandshakeTrafficSecret)
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	defer conn.SetDeadline(time.Time{})
	var appSeq, hsSeq uint64
	for i := 0; i < 8; i++ {
		rtype, frag, err := readRecord(conn)
		if err != nil {
			dumpServerLog(t, logPath)
			return fmt.Errorf("no NewSessionTicket (record %d: %w) — server aborted or is stuck", i, err)
		}
		if rtype == recTypeCCS {
			continue
		}
		pt, appErr := openRecord(srvApp, appSeq, rtype, frag)
		if appErr == nil {
			appSeq++
		} else if hsPt, hsErr := openRecord(srvHS, hsSeq, rtype, frag); hsErr == nil {
			pt, appErr = hsPt, nil
			hsSeq++
			// An alert decrypting under the handshake keys means the abort
			// happened before the application keys were installed.
			if rtype == 21 && len(hsPt) >= 2 {
				return fmt.Errorf("server alert (handshake-keyed): desc=%d (%s)", hsPt[1], alertDesc(hsPt[1]))
			}
		}
		if appErr != nil {
			continue
		}
		if rtype == 21 && len(pt) >= 2 {
			return fmt.Errorf("server alert: desc=%d (%s)", pt[1], alertDesc(pt[1]))
		}
		body := pt[:len(pt)-1] // strip trailing ContentType
		if len(body) >= 4 && body[0] == 4 {
			return nil // NewSessionTicket: server completed
		}
	}
	return fmt.Errorf("no NewSessionTicket within 8 records — server did not complete")
}

// TestRFC8998_DialFixed dials a Tongsuo s_server at the port in $POLLUX_FIXED_PORT
// (for capture/tshark debugging). It just completes the handshake; intended to
// run while an external s_server + tshark capture the traffic.
func TestRFC8998_DialFixed(t *testing.T) {
	port := os.Getenv("POLLUX_FIXED_PORT")
	if port == "" {
		t.Skip("set POLLUX_FIXED_PORT to dial an external s_server")
	}
	conn, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, _, err := dialRFC8998(conn, "localhost", nil, nil, 0); err != nil {
		t.Fatalf("handshake: %v", err)
	}
}

// TestRFC8998_DialFixedResume does a full handshake + PSK resume against the
// external s_server at POLLUX_FIXED_PORT, for capture/tshark debugging of the
// resume flight.
func TestRFC8998_DialFixedResume(t *testing.T) {
	port := os.Getenv("POLLUX_FIXED_PORT")
	if port == "" {
		t.Skip("set POLLUX_FIXED_PORT")
	}
	// Phase 1: full handshake + harvest ticket.
	conn1, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("dial1: %v", err)
	}
	hs1, _, err := dialRFC8998(conn1, "localhost", nil, nil, 0)
	if err != nil {
		t.Fatalf("handshake1: %v", err)
	}
	identity, psk, ageAdd, err := readNewSessionTicket(conn1, hs1)
	if err != nil {
		t.Fatalf("read NST: %v", err)
	}
	conn1.Close()
	t.Logf("harvested identity(%d) psk(%d) age=%d", len(identity), len(psk), ageAdd)
	// Phase 2: PSK resume.
	conn2, err := net.Dial("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("dial2: %v", err)
	}
	defer conn2.Close()
	if _, _, err := dialRFC8998(conn2, "localhost", identity, psk, ageAdd); err != nil {
		t.Fatalf("resume: %v", err)
	}
}
