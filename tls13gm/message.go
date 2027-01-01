package tls13gm

import (
	"errors"
	"fmt"
)

// handshakeMessage is implemented by every TLS 1.3 handshake message type
// (ClientHello, ServerHello, ...). marshalBody serializes the message body
// excluding the 4-byte handshake header; msgType reports the handshake type
// byte used in that header; unmarshalBody parses a body in place.
type handshakeMessage interface {
	msgType() uint8
	marshalBody() ([]byte, error)
	unmarshalBody([]byte) error
}

// maxHandshakeMessageLen is the largest handshake message body (2^24 - 1),
// imposed by the 3-byte length field in the handshake header.
const maxHandshakeMessageLen = 1<<24 - 1

// Per-type limits on what a peer may send, the same as crypto/tls. The
// 3-byte length admits 16 MiB and the transport buffers the whole message
// before it is parsed, so the limit is what keeps a peer from making the
// reader allocate that much, per connection, before anything rejects it. It
// is enforced on the declared length as soon as the 4-byte header is in, so
// the transport never buffers the body of a message that exceeds it.
const (
	// maxHandshakeBody limits every handshake message but Certificate.
	maxHandshakeBody = 1 << 16 // 64 KiB
	// maxCertificateMsgBody limits Certificate, the one message that is
	// expected to exceed maxHandshakeBody (a long chain).
	maxCertificateMsgBody = 1 << 18 // 256 KiB
)

// maxHandshakeBodyLen returns the largest body accepted for a message of the
// given type.
func maxHandshakeBodyLen(msgType uint8) int {
	if msgType == HandshakeTypeCertificate {
		return maxCertificateMsgBody
	}
	return maxHandshakeBody
}

// marshalHandshakeMessage wraps a message body in the TLS handshake header
// [type(1) | length(3) | body] and returns the full handshake message bytes.
// The returned slice is what gets appended to the transcript and (in record or
// CRYPTO framing) carried over the wire.
//
// m is any [handshakeMessage] implementation; the error is non-nil when the
// message body fails to marshal or exceeds [maxHandshakeMessageLen].
func marshalHandshakeMessage(m handshakeMessage) ([]byte, error) {
	body, err := m.marshalBody()
	if err != nil {
		return nil, err
	}
	if len(body) > maxHandshakeMessageLen {
		return nil, fmt.Errorf("tls13gm: handshake %d message body length %d exceeds maximum", m.msgType(), len(body))
	}
	out := make([]byte, 4+len(body))
	out[0] = m.msgType()
	l := len(body)
	out[1] = byte(l >> 16)
	out[2] = byte(l >> 8)
	out[3] = byte(l)
	copy(out[4:], body)
	return out, nil
}

// ErrIncompleteHandshakeMessage reports that b holds only the beginning of a
// handshake message: less than its 4-byte header, or a header whose declared
// body has not arrived in full. It is not a protocol violation. A transport
// that receives it from [ReadHandshakeMessage] keeps the bytes it was given and
// calls again once more arrive.
//
// A declared body length above the per-type limit is never reported this way:
// that check comes first, so a transport can tell "wait for the rest" apart
// from "this message can never be valid" while holding no more than 4 bytes.
var ErrIncompleteHandshakeMessage = errors.New("tls13gm: incomplete handshake message")

// ReadHandshakeMessage parses the handshake header from b and returns the type,
// the body, and the total number of bytes consumed (header + body). It rejects
// a declared body length above the per-type limit (see maxHandshakeBodyLen)
// before it looks at how much of the body is present, and reports a header or
// a body that has not arrived in full as [ErrIncompleteHandshakeMessage].
//
// IMPORTANT: the returned body slice is a SUBSLICE of the input b — it shares
// b's backing array. If the caller subsequently reuses or mutates b (e.g.
// recycling a read buffer), the body's contents will be silently corrupted.
// This matches the io.Reader convention (callers own the buffer lifecycle)
// and avoids a copy on the hot path, but callers that retain the body past
// the next use of b MUST copy it first (append([]byte(nil), body...)).
func ReadHandshakeMessage(b []byte) (msgType uint8, body []byte, n int, err error) {
	if len(b) < 4 {
		return 0, nil, 0, fmt.Errorf("%w: truncated handshake header (have %d bytes)", ErrIncompleteHandshakeMessage, len(b))
	}
	msgType = b[0]
	bodyLen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if max := maxHandshakeBodyLen(msgType); bodyLen > max {
		return 0, nil, 0, fmt.Errorf("tls13gm: handshake type %d body length %d exceeds the %d-byte limit", msgType, bodyLen, max)
	}
	if len(b) < 4+bodyLen {
		return 0, nil, 0, fmt.Errorf("%w: truncated handshake type %d body (declared %d, have %d)", ErrIncompleteHandshakeMessage, msgType, bodyLen, len(b)-4)
	}
	body = b[4 : 4+bodyLen]
	return msgType, body, 4 + bodyLen, nil
}
