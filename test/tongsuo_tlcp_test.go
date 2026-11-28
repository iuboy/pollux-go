//go:build integration

package test

// Route B (TLCP 1.1, GB/T 38636-2020) interoperability gate against Tongsuo
// (BabaSSL) NTLSv1.1 — the reference TLCP implementation. Both directions:
//
//   - pollux-go tlcp client  → Tongsuo s_server (four national suites)
//   - Tongsuo s_client       → pollux-go tlcp server (four national suites)
//
// Tongsuo CLI NTLS flag conventions (test/recipes/70-test_ntlssni.t in the
// Tongsuo tree): the server takes `-enable_ntls` with `-sign_cert/-sign_key/
// -enc_cert/-enc_key`; the client takes the pair `-enable_ntls -ntls`. A bare
// `-ntls` without `-enable_ntls` runs the generic TLS state machine, which
// aborts with an internal error on NTLS's 0x0101 version — that failure mode
// is a flag misuse, not an implementation gap.
//
// Suite selection: s_server runs with its default list (all eight NTLS
// suites); each pollux client subtest offers exactly one suite. The ECDHE
// suites (0xE011/0xE051) carry mandatory client authentication per GB/T
// 38636 — both implementations require a client dual-certificate pair
// there — so the ECDHE subtests run with a client certificate and the
// server verifying it against the test CA; the static-ECC suites run
// server-authentication-only.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emmansun/gmsm/sm2"
	polluxsmx509 "github.com/iuboy/pollux-go/smx509"
	"github.com/iuboy/pollux-go/tlcp"
)

// tlcpCertSet is one generated PKI for the interop gate: a CA plus two
// dual-certificate pairs (server and client), all SM2 signed SM2-with-SM3.
type tlcpCertSet struct {
	caFile       string
	signCertFile string
	signKeyFile  string
	encCertFile  string
	encKeyFile   string
	cliSignCert  string
	cliSignKey   string
	cliEncCert   string
	cliEncKey    string
}

// tongsuoGenTLCPPKI generates the whole cert set via the Tongsuo CLI. Keys
// are generated with `ecparam -genkey -noout` so each PEM holds a single
// EC PRIVATE KEY block (the gmsm key parser rejects multi-block output).
// The key-usage split follows GB/T 38636: digitalSignature on sign certs,
// keyEncipherment+dataEncipherment on encrypt certs.
func tongsuoGenTLCPPKI(t *testing.T, ts string) tlcpCertSet {
	t.Helper()
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }
	set := tlcpCertSet{
		caFile:       p("ca.crt"),
		signCertFile: p("sign.crt"), signKeyFile: p("sign.key"),
		encCertFile: p("enc.crt"), encKeyFile: p("enc.key"),
		cliSignCert: p("cli-sign.crt"), cliSignKey: p("cli-sign.key"),
		cliEncCert: p("cli-enc.crt"), cliEncKey: p("cli-enc.key"),
	}

	runTongsuo(t, ts, "ecparam", "-genkey", "-name", "SM2", "-out", p("ca.key"))
	runTongsuo(t, ts, "req", "-x509", "-new", "-key", p("ca.key"), "-out", set.caFile,
		"-sm3", "-days", "30", "-subj", "/CN=test-tlcp-ca")

	genLeaf := func(certFile, keyFile, cn string) string {
		runTongsuo(t, ts, "ecparam", "-genkey", "-name", "SM2", "-noout", "-out", keyFile)
		csr := certFile + ".csr"
		runTongsuo(t, ts, "req", "-new", "-key", keyFile, "-out", csr, "-subj", "/CN="+cn)
		ext := p(filepath.Base(certFile) + ".ext")
		extBody := "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\n"
		if strings.Contains(certFile, "sign") {
			extBody += "keyUsage=critical,digitalSignature\n"
		} else {
			extBody += "keyUsage=critical,keyEncipherment,dataEncipherment\n"
		}
		if err := os.WriteFile(ext, []byte(extBody), 0o600); err != nil {
			t.Fatal(err)
		}
		runTongsuo(t, ts, "x509", "-req", "-in", csr, "-CA", set.caFile, "-CAkey", p("ca.key"),
			"-CAcreateserial", "-out", certFile, "-days", "30", "-sm3", "-extfile", ext)
		return certFile
	}
	genLeaf(set.signCertFile, set.signKeyFile, "localhost")
	genLeaf(set.encCertFile, set.encKeyFile, "localhost")
	genLeaf(set.cliSignCert, set.cliSignKey, "tlcp-client")
	genLeaf(set.cliEncCert, set.cliEncKey, "tlcp-client")
	return set
}

// startTongsuoTLCPServer launches s_server in NTLS mode. rev=true enables
// line-echo mode (s_server -rev); quiet=true runs -quiet (the two are
// mutually exclusive — -quiet suppresses the echo-mode output path). When
// requestClientCerts is set the server asks for and verifies the client's
// dual certificate pair (mandatory for the ECDHE suites).
func startTongsuoTLCPServer(t *testing.T, ts string, certs tlcpCertSet, rev, requestClientCerts bool) (*exec.Cmd, int, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "s_server.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create server log: %v", err)
	}
	args := []string{"s_server",
		"-enable_ntls",
		"-accept", fmt.Sprintf("127.0.0.1:%d", port),
		"-sign_cert", certs.signCertFile, "-sign_key", certs.signKeyFile,
		"-enc_cert", certs.encCertFile, "-enc_key", certs.encKeyFile,
		"-naccept", "1",
	}
	if requestClientCerts {
		args = append(args, "-Verify", "2", "-CAfile", certs.caFile)
	}
	if rev {
		args = append(args, "-rev")
	}
	cmd := exec.Command(ts, args...)
	// Hold s_server's stdin open: verbose s_server multiplexes stdin, and
	// EOF there (an exec'd command with no Stdin gets an immediate EOF)
	// shuts the connection down before any application data flows. This
	// also gates the -rev echo path.
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	cmd.Stdin = stdinR
	// stdinR/stdinW stay open for the server's lifetime: closing the write
	// end (as a defer on this function would) delivers EOF to s_server and
	// shuts the session down before the echo can flow. stopServer kills the
	// process; the pipe is reaped with the test process.
	_ = stdinW
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		t.Fatalf("start s_server: %v", err)
	}
	// No probe-dial: it would count against -naccept. Wait for the bind.
	time.Sleep(300 * time.Millisecond)
	return cmd, port, logPath
}

func dumpTLCPServerLog(t *testing.T, logPath string) {
	t.Helper()
	if data, err := os.ReadFile(logPath); err == nil && len(data) > 0 {
		t.Logf("s_server output:\n%s", data)
	}
}

func stopServer(cmd *exec.Cmd) {
	cmd.Process.Kill()
	cmd.Wait()
}

// tlcpSuites are the four GB/T 38636 national suites the gate covers.
func tlcpSuites() map[string]uint16 {
	return map[string]uint16{
		"ECDHE-SM2-SM4-GCM-SM3": tlcp.SuiteECDHE_SM2_SM4_GCM_SM3,
		"ECC-SM2-SM4-GCM-SM3":   tlcp.SuiteECC_SM2_SM4_GCM_SM3,
		"ECDHE-SM2-SM4-CBC-SM3": tlcp.SuiteECDHE_SM2_SM4_CBC_SM3,
		"ECC-SM2-SM4-CBC-SM3":   tlcp.SuiteECC_SM2_SM4_CBC_SM3,
	}
}

func isECDHESuiteName(name string) bool { return strings.HasPrefix(name, "ECDHE") }

// TestTLCP_Tongsuo_ServerInterop dials a Tongsuo NTLS s_server from the
// pollux-go tlcp client, one subtest per national suite, and round-trips one
// line of application data in both directions (s_server -rev echoes the line
// reversed). Handshake success proves ClientHello/ServerHello encoding, the
// ECC/ECDHE SM2 key agreement, SM4-GCM/CBC record protection and the SM3
// Finished MAC are byte-compatible; the echo proves both record directions.
func TestTLCP_Tongsuo_ServerInterop(t *testing.T) {
	ts, ok := tongsuoBinary()
	if !ok {
		t.Skip("Tongsuo/BabaSSL not found; skipping TLCP interop gate")
	}
	certs := tongsuoGenTLCPPKI(t, ts)
	clientPair, err := tlcp.LoadDualCertPair(certs.cliSignCert, certs.cliSignKey, certs.cliEncCert, certs.cliEncKey)
	if err != nil {
		t.Fatalf("load client dual cert pair: %v", err)
	}
	clientCerts, err := clientPair.ToTLSCertificates()
	if err != nil {
		t.Fatalf("client ToTLSCertificates: %v", err)
	}

	for name, suite := range tlcpSuites() {
		t.Run(name, func(t *testing.T) {
			ecdhe := isECDHESuiteName(name)
			cmd, port, srvLog := startTongsuoTLCPServer(t, ts, certs, true, ecdhe)
			defer stopServer(cmd)

			cfg := tlcp.NewConfig()
			cfg.ServerName = "localhost"
			cfg.InsecureSkipVerify = true // the gate validates handshake crypto, not the PKI chain
			cfg.CipherSuites = []uint16{suite}
			if ecdhe {
				// GB/T 38636 ECDHE carries mandatory client authentication:
				// the CKE binds the client's encryption certificate.
				cfg.SignCertificate = &clientCerts[0]
				cfg.EncCertificate = &clientCerts[1]
			}
			conn, err := tlcp.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), cfg)
			if err != nil {
				dumpTLCPServerLog(t, srvLog)
				t.Fatalf("TLCP handshake with Tongsuo (%s): %v", name, err)
			}
			defer conn.Close()
			if cs := conn.ConnectionState().CipherSuite; cs != suite {
				t.Fatalf("negotiated suite 0x%04x, want 0x%04x", cs, suite)
			}

			// Application data in both directions: s_server -rev reverses the
			// line and writes it back. OpenSSL prefixes its first application
			// data write with an empty record, so the read also exercises
			// Read skipping empty records.
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			payload := []byte("tlcp-interop " + name + "\n")
			want := append(reversed(payload[:len(payload)-1]), '\n')
			if _, err := conn.Write(payload); err != nil {
				dumpTLCPServerLog(t, srvLog)
				t.Fatalf("write (%s): %v", name, err)
			}
			got := make([]byte, len(want))
			if _, err := connReadFull(conn, got); err != nil {
				dumpTLCPServerLog(t, srvLog)
				t.Fatalf("read echo (%s): %v", name, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("echo mismatch (%s):\n got  %q\n want %q", name, got, want)
			}
		})
	}
}

// TestTLCP_Tongsuo_ClientInterop connects a Tongsuo s_client (-enable_ntls
// -ntls) to a pollux-go tlcp server, one subtest per national suite, and
// round-trips one line: the server handler reverses and echoes it.
func TestTLCP_Tongsuo_ClientInterop(t *testing.T) {
	ts, ok := tongsuoBinary()
	if !ok {
		t.Skip("Tongsuo/BabaSSL not found; skipping TLCP interop gate")
	}
	certs := tongsuoGenTLCPPKI(t, ts)

	pair, err := tlcp.LoadDualCertPair(certs.signCertFile, certs.signKeyFile, certs.encCertFile, certs.encKeyFile)
	if err != nil {
		t.Fatalf("load server dual cert pair: %v", err)
	}
	// Fail fast on a cert/key mismatch: the Tongsuo CLI generation steps run
	// with -extfile/-CA plumbing that can silently leave a stale cert behind
	// when a step fails, and every downstream failure would then look like a
	// protocol bug.
	if err := assertCertKeyPair(t, "sign", pair.SignCert, pair.SignKey); err != nil {
		t.Fatal(err)
	}
	if err := assertCertKeyPair(t, "enc", pair.EncCert, pair.EncKey); err != nil {
		t.Fatal(err)
	}
	serverCerts, err := pair.ToTLSCertificates()
	if err != nil {
		t.Fatalf("server ToTLSCertificates: %v", err)
	}
	caPEM, err := os.ReadFile(certs.caFile)
	if err != nil {
		t.Fatal(err)
	}
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil {
		t.Fatal("CA file has no PEM block")
	}
	caCert, err := polluxsmx509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}

	for name, suite := range tlcpSuites() {
		t.Run(name, func(t *testing.T) {
			ecdhe := isECDHESuiteName(name)
			cfg := tlcp.NewConfig()
			cfg.SignCertificate = &serverCerts[0]
			cfg.EncCertificate = &serverCerts[1]
			cfg.CipherSuites = []uint16{suite}
			if ecdhe {
				// GB/T 38636 ECDHE carries mandatory client authentication.
				cfg.ClientAuth = tlcp.RequireAndVerifyClientCert
				cfg.ClientCACertificates = []*x509.Certificate{caCert}
			}
			ln, err := tlcp.Listen("tcp", "127.0.0.1:0", cfg)
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			defer ln.Close()

			handshakeDone := make(chan error, 1)
			go func() {
				nc, err := ln.Accept()
				if err != nil {
					handshakeDone <- err
					return
				}
				conn := nc.(*tlcp.Conn)
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				// An explicit, full handshake: it verifies the client's entire
				// flight — CKE, Finished — under the negotiated SM4 keys.
				if err := conn.Handshake(); err != nil {
					handshakeDone <- fmt.Errorf("handshake: %w", err)
					return
				}
				if cs := conn.ConnectionState().CipherSuite; cs != suite {
					handshakeDone <- fmt.Errorf("negotiated suite 0x%04x, want 0x%04x", cs, suite)
					return
				}
				// Echo the line back reversed, then close (the deferred Close
				// sends close_notify, which ends s_client). s_client's first
				// application-data write is preceded by an empty record, so
				// this read also exercises Read skipping empty records.
				line, err := readLine(conn)
				if err != nil {
					handshakeDone <- fmt.Errorf("read client data: %w", err)
					return
				}
				echo := append(reversed(bytes.TrimSuffix(line, []byte{'\n'})), '\n')
				if _, err := conn.Write(echo); err != nil {
					handshakeDone <- fmt.Errorf("write echo: %w", err)
					return
				}
				handshakeDone <- nil
			}()

			args := []string{"s_client", "-enable_ntls", "-ntls",
				"-connect", ln.Addr().String(), "-quiet"}
			if ecdhe {
				args = append(args,
					"-sign_cert", certs.cliSignCert, "-sign_key", certs.cliSignKey,
					"-enc_cert", certs.cliEncCert, "-enc_key", certs.cliEncKey,
					"-CAfile", certs.caFile)
			}
			payload := "tlcp-interop-client-dir " + name + "\n"
			want := string(append(reversed([]byte(payload[:len(payload)-1])), '\n'))
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, ts, args...)
			// Feed one line so s_client has data to send post-handshake.
			cmd.Stdin = strings.NewReader(payload)
			out, _ := cmd.CombinedOutput()
			if err := <-handshakeDone; err != nil {
				t.Fatalf("pollux server side (%s): %v\ns_client output:\n%s", name, err, out)
			}
			if !strings.Contains(string(out), want) {
				t.Fatalf("s_client (%s) did not get the echo: output %q does not contain %q", name, out, want)
			}
		})
	}
}

// readLine reads from conn until a newline or EOF and returns everything read.
func readLine(conn net.Conn) ([]byte, error) {
	var buf []byte
	chunk := make([]byte, 256)
	for !bytes.Contains(buf, []byte{'\n'}) {
		n, err := conn.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil {
			if err == io.EOF && len(buf) > 0 {
				return buf, nil
			}
			return buf, err
		}
	}
	return buf, nil
}

// assertCertKeyPair checks that a certificate's public key matches the
// private key it is paired with (TLCP servers sign with the sign key and the
// peer verifies against the sign certificate — a mismatch fails with confusing
// "bad signature" errors far away from the cause).
func assertCertKeyPair(t *testing.T, name string, cert *x509.Certificate, key *sm2.PrivateKey) error {
	t.Helper()
	cpub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("%s cert public key is %T, not ECDSA", name, cert.PublicKey)
	}
	if cpub.X.Cmp(key.X) != 0 || cpub.Y.Cmp(key.Y) != 0 {
		return fmt.Errorf("%s certificate public key does not match its private key (stale cert?)", name)
	}
	return nil
}

// connReadFull reads exactly len(buf) bytes.
func connReadFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
