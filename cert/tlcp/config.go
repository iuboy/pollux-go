// Package certtlcp builds a TLCP configuration from the cert package's types.
//
// It is a separate package so that importing cert — the certificate facade —
// does not link the TLCP protocol stack: tlcp is an experimental,
// independently implemented protocol (see the tlcp package documentation),
// and a caller that only loads or verifies certificates should not pull it in.
package certtlcp

import (
	"errors"

	polluxCert "github.com/iuboy/pollux-go/cert"
	polluxTLCP "github.com/iuboy/pollux-go/tlcp"
)

// Options holds the parameters for building a TLCP configuration.
type Options struct {
	// Certificates is the dual certificate pair (sign + encrypt). Required.
	Certificates *polluxCert.DualCertificate
	// SignRoots and EncRoots are the root pools the peer's sign and encrypt
	// certificate chains are verified against.
	SignRoots *polluxCert.Pool
	EncRoots  *polluxCert.Pool
	// CipherSuites is the client-offered / server-preferred suite list. Empty
	// selects tlcp.DefaultCipherSuites.
	CipherSuites []uint16
	ServerName   string
	ClientAuth   polluxTLCP.ClientAuthType
	// ClientCAs is the pool client certificates are verified against
	// (server side).
	ClientCAs *polluxCert.Pool
}

// BuildConfig builds a *tlcp.Config for TLCP (Transport Layer Cryptography
// Protocol, GB/T 38636-2020).
//
// The dual certificate pair's fields are validated before they are handed to
// tlcp.Config: zero-value tls.Certificate fields would otherwise surface as
// opaque handshake failures deep inside the TLCP engine.
func BuildConfig(opts Options) (*polluxTLCP.Config, error) {
	if opts.Certificates == nil {
		return nil, errors.New("cert/tlcp: dual certificate is required for TLCP")
	}
	if len(opts.Certificates.Sign.Certificate) == 0 || opts.Certificates.Sign.PrivateKey == nil {
		return nil, errors.New("cert/tlcp: TLCP sign certificate is missing cert chain or private key")
	}
	if len(opts.Certificates.Enc.Certificate) == 0 || opts.Certificates.Enc.PrivateKey == nil {
		return nil, errors.New("cert/tlcp: TLCP encrypt certificate is missing cert chain or private key")
	}

	cfg := &polluxTLCP.Config{
		CipherSuites: opts.CipherSuites,
		ServerName:   opts.ServerName,
		ClientAuth:   opts.ClientAuth,

		SignCertificate: &opts.Certificates.Sign,
		EncCertificate:  &opts.Certificates.Enc,
	}

	if opts.SignRoots != nil {
		cfg.SignRootCAs = opts.SignRoots.ToStandardPool()
		cfg.SignRootCertificates = opts.SignRoots.Certificates()
	}
	if opts.EncRoots != nil {
		cfg.EncRootCAs = opts.EncRoots.ToStandardPool()
		cfg.EncRootCertificates = opts.EncRoots.Certificates()
	}
	if opts.ClientCAs != nil {
		cfg.ClientCACertificates = opts.ClientCAs.Certificates()
	}
	if len(cfg.CipherSuites) == 0 {
		cfg.CipherSuites = polluxTLCP.DefaultCipherSuites()
	}
	return cfg, nil
}
