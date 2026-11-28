package smx509

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
)

// IsSM2WithSM3Signed reports whether cert's outer signature — the issuer's
// signature over tbsCertificate — uses SM2-with-SM3 (OID 1.2.156.10197.1.501,
// GB/T 32918.2).
//
// The SignatureAlgorithm field cannot answer this. After ToStdCertificate,
// SM2 algorithm values are downgraded to Unknown: gmsm's SM2WithSM3 and the
// standard library's MLDSA44 are both the numeric value 17, so the shared
// range stops at 16 (see mapEnumField). The DER is parsed directly instead.
// A nil certificate or unparseable DER reports false.
func IsSM2WithSM3Signed(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	var signed struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.Raw, &signed); err != nil {
		return false
	}
	return signed.Algorithm.Algorithm.Equal(oidSignatureSM2WithSM3)
}
