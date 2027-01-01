package tls13gm

import (
	"bytes"
	"errors"
	"testing"

	"github.com/iuboy/pollux-go/sm3"
)

// wantTranscript builds the expected on-the-wire handshake framing for the
// given (type, body) pairs and returns its SM3 digest, to compare against
// transcript.Sum().
func wantTranscript(t *testing.T, msgs ...struct {
	typ  uint8
	body []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, m := range msgs {
		buf.WriteByte(m.typ)
		l := len(m.body)
		buf.WriteByte(byte(l >> 16))
		buf.WriteByte(byte(l >> 8))
		buf.WriteByte(byte(l))
		buf.Write(m.body)
	}
	sum := sm3.Sum(buf.Bytes())
	return sum[:]
}

func TestTranscript_SingleMessage(t *testing.T) {
	body := []byte("ClientHello-body")
	tr := newTranscript()
	tr.AddMessage(HandshakeTypeClientHello, body)

	got := tr.Sum()
	want := wantTranscript(t, struct {
		typ  uint8
		body []byte
	}{HandshakeTypeClientHello, body})
	if !bytes.Equal(got, want) {
		t.Errorf("single-message transcript mismatch:\n got %x\nwant %x", got, want)
	}
}

func TestTranscript_AccumulatesMultiple(t *testing.T) {
	ch := []byte("CH")
	sh := []byte("ServerHello-body-longer")
	ee := []byte{0x00, 0x00} // empty EncryptedExtensions body

	tr := newTranscript()
	tr.AddMessage(HandshakeTypeClientHello, ch)
	tr.AddMessage(HandshakeTypeServerHello, sh)
	tr.AddMessage(HandshakeTypeEncryptedExtensions, ee)

	want := wantTranscript(t,
		struct {
			typ  uint8
			body []byte
		}{HandshakeTypeClientHello, ch},
		struct {
			typ  uint8
			body []byte
		}{HandshakeTypeServerHello, sh},
		struct {
			typ  uint8
			body []byte
		}{HandshakeTypeEncryptedExtensions, ee},
	)
	if got := tr.Sum(); !bytes.Equal(got, want) {
		t.Errorf("multi-message transcript mismatch:\n got %x\nwant %x", got, want)
	}
}

func TestTranscript_SumPreservesState(t *testing.T) {
	tr := newTranscript()
	tr.AddMessage(HandshakeTypeClientHello, []byte("A"))

	first := tr.Sum()
	// A second Sum with nothing added must be identical (state preserved).
	if again := tr.Sum(); !bytes.Equal(first, again) {
		t.Error("Sum altered running state (two consecutive Sum calls differ)")
	}
	// Adding another message changes the digest.
	tr.AddMessage(HandshakeTypeFinished, []byte("B"))
	if changed := tr.Sum(); bytes.Equal(first, changed) {
		t.Error("digest did not change after adding a second message")
	}
}

func TestTranscript_EmptyBody(t *testing.T) {
	// An empty body still contributes the 4-byte header to the transcript.
	tr := newTranscript()
	tr.AddMessage(HandshakeTypeEncryptedExtensions, nil)
	want := wantTranscript(t, struct {
		typ  uint8
		body []byte
	}{HandshakeTypeEncryptedExtensions, nil})
	if got := tr.Sum(); !bytes.Equal(got, want) {
		t.Errorf("empty-body transcript mismatch:\n got %x\nwant %x", got, want)
	}
}

func TestHandshakeHeaderRoundTrip(t *testing.T) {
	// Verify the message header framing round-trips and that ReadHandshakeMessage
	// reports the exact consumed length, so trailing bytes are not swallowed.
	body := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	full := []byte{HandshakeTypeFinished, 0x00, 0x00, byte(len(body))}
	full = append(full, body...)
	trailing := []byte{0xAA, 0xBB}
	packet := append(full, trailing...)

	msgType, gotBody, n, err := ReadHandshakeMessage(packet)
	if err != nil {
		t.Fatalf("ReadHandshakeMessage: %v", err)
	}
	if msgType != HandshakeTypeFinished {
		t.Errorf("type: got %d want %d", msgType, HandshakeTypeFinished)
	}
	if !bytes.Equal(gotBody, body) {
		t.Errorf("body: got %x want %x", gotBody, body)
	}
	if n != len(full) {
		t.Errorf("consumed: got %d want %d (trailing must be left untouched)", n, len(full))
	}
}

func TestReadHandshakeMessage_Truncated(t *testing.T) {
	cases := [][]byte{
		nil,
		{HandshakeTypeFinished},
		{HandshakeTypeFinished, 0x00},
		{HandshakeTypeFinished, 0x00, 0x00},
		// Declares 1 byte of body but none present.
		{HandshakeTypeFinished, 0x00, 0x00, 0x01},
	}
	for i, b := range cases {
		_, _, _, err := ReadHandshakeMessage(b)
		if err == nil {
			t.Errorf("case %d: expected error for truncated header", i)
			continue
		}
		// A message that has merely not arrived in full is not a violation. A
		// transport that reassembles messages tells it apart by this sentinel.
		if !errors.Is(err, ErrIncompleteHandshakeMessage) {
			t.Errorf("case %d: error = %v, want ErrIncompleteHandshakeMessage", i, err)
		}
	}
}

// TestResetForHelloRetry covers the HelloRetryRequest transcript synthesis
// (RFC 8446 §4.4.1), previously untested. After ResetForHelloRetry the running
// transcript must equal:
//
//	SM3( message_hash( Hash(ClientHello1) ) || ServerHello( hrr_body ) )
//
// where ClientHello1 is hashed in full and hrr is the full ServerHello-carrying
// message whose 4-byte handshake header is stripped before adding the body.
func TestResetForHelloRetry(t *testing.T) {
	// Full ClientHello1 (4-byte header + body) and full HRR (4-byte header + body).
	ch1Body := []byte("ClientHello1-body")
	ch1Full := append([]byte{HandshakeTypeClientHello, 0x00, 0x00, byte(len(ch1Body))}, ch1Body...)
	hrrBody := []byte("HRR-ServerHello-body")
	hrrFull := append([]byte{HandshakeTypeServerHello, 0x00, 0x00, byte(len(hrrBody))}, hrrBody...)

	tr := newTranscript()
	// Seed with an unrelated message to confirm ResetForHelloRetry clears it.
	tr.AddMessage(HandshakeTypeClientHello, []byte("should-be-discarded"))
	if err := tr.ResetForHelloRetry(ch1Full, hrrFull); err != nil {
		t.Fatalf("ResetForHelloRetry: %v", err)
	}

	// Build the expected transcript independently.
	hash1 := sm3.Sum(ch1Full)
	want := wantTranscript(t,
		struct {
			typ  uint8
			body []byte
		}{HandshakeTypeMessageHash, hash1[:]},
		struct {
			typ  uint8
			body []byte
		}{HandshakeTypeServerHello, hrrBody},
	)
	if got := tr.Sum(); !bytes.Equal(got, want) {
		t.Errorf("HRR transcript mismatch:\n got %x\nwant %x", got, want)
	}

	// Subsequent messages append normally after the synthetic prefix.
	tr.AddMessage(HandshakeTypeClientHello, []byte("CH2"))
	want2 := wantTranscript(t,
		struct {
			typ  uint8
			body []byte
		}{HandshakeTypeMessageHash, hash1[:]},
		struct {
			typ  uint8
			body []byte
		}{HandshakeTypeServerHello, hrrBody},
		struct {
			typ  uint8
			body []byte
		}{HandshakeTypeClientHello, []byte("CH2")},
	)
	if got := tr.Sum(); !bytes.Equal(got, want2) {
		t.Errorf("post-HRR append mismatch:\n got %x\nwant %x", got, want2)
	}
}

// TestResetForHelloRetry_ShortHRRError 是第四轮审计 P3 的回归守卫:导出 API
// 不得静默 desync。短于 4 字节握手头的 hrr 旧实现会静默跳过(HRR 不进转写,
// 两侧 transcript 从此分叉且无报告),现必须返回 error。同时断言失败路径
// 无副作用:转写保持调用前的原样,后续仍可正常累加。
func TestResetForHelloRetry_ShortHRRError(t *testing.T) {
	ch1Body := []byte("ClientHello1-body")
	ch1Full := append([]byte{HandshakeTypeClientHello, 0x00, 0x00, byte(len(ch1Body))}, ch1Body...)

	for _, tc := range []struct {
		name string
		hrr  []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"3 bytes", []byte{HandshakeTypeServerHello, 0x00, 0x00}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newTranscript()
			seed := []byte("seed-message")
			tr.AddMessage(HandshakeTypeClientHello, seed)
			before := tr.Bytes()
			if err := tr.ResetForHelloRetry(ch1Full, tc.hrr); err == nil {
				t.Fatal("ResetForHelloRetry accepted a truncated HRR (regression: silent desync)")
			}
			if got := tr.Bytes(); !bytes.Equal(got, before) {
				t.Errorf("failed ResetForHelloRetry mutated the transcript: got %x, want %x", got, before)
			}
			// 转写未受污染,继续正常累加。
			tr.AddMessage(HandshakeTypeServerHello, []byte("SH"))
			if got := tr.Sum(); len(got) != sm3.Size {
				t.Errorf("transcript unusable after refused reset (Sum len = %d)", len(got))
			}
		})
	}
}
