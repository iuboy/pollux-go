package tls13gm

import (
	"errors"
	"fmt"
)

// marshalServerNameExtension encodes the server_name extension (RFC 6066 §3)
// with a single host_name entry:
//
//	server_name_list<2> { NameType(1) = host_name(0) ; HostName<2> }
//
// An empty name is rejected: RFC 6066 defines the extension as "MUST NOT have
// … an empty HostName".
func marshalServerNameExtension(name string) ([]byte, error) {
	if name == "" {
		return nil, errors.New("tls13gm: server_name must not be empty")
	}
	if len(name) > 0xFFFF-3 {
		return nil, fmt.Errorf("tls13gm: server_name length %d exceeds the extension limit", len(name))
	}
	listLen := 3 + len(name)
	out := make([]byte, 0, 2+listLen)
	out = append(out, byte(listLen>>8), byte(listLen))
	out = append(out, 0) // name_type: host_name
	out = append(out, byte(len(name)>>8), byte(len(name)))
	return append(out, name...), nil
}

// parseServerNameExtension returns the host_name of a server_name extension
// (RFC 6066 §3). Exactly one host_name entry is accepted, as in crypto/tls:
// any other name_type, an empty hostname, a second entry or a length that
// disagrees with the extension body is a malformed extension (the handshake
// fails rather than resuming against a name that was not understood).
func parseServerNameExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", errors.New("tls13gm: server_name extension is truncated")
	}
	listLen := int(data[0])<<8 | int(data[1])
	if listLen != len(data)-2 {
		return "", fmt.Errorf("tls13gm: server_name extension length mismatch (declared %d, have %d)", listLen, len(data)-2)
	}
	p := data[2:]
	if len(p) < 3 {
		return "", errors.New("tls13gm: server_name extension is truncated")
	}
	nameType, nameLen := p[0], int(p[1])<<8|int(p[2])
	if len(p) < 3+nameLen {
		return "", errors.New("tls13gm: server_name extension is truncated")
	}
	if nameType != 0 {
		return "", fmt.Errorf("tls13gm: server_name contains unsupported resource type %d", nameType)
	}
	if nameLen == 0 {
		return "", errors.New("tls13gm: server_name extension is empty")
	}
	if len(p) != 3+nameLen {
		return "", errors.New("tls13gm: server_name extension has more than one entry")
	}
	return string(p[3 : 3+nameLen]), nil
}
