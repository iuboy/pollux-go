package jwt

import (
	"github.com/golang-jwt/jwt/v5"
)

// Algorithm is the name of a JWT signing algorithm, used as the JWT "alg"
// header value. Implementations are registered with [jwt.RegisterSigningMethod]
// so golang-jwt's parser can dispatch by alg.
type Algorithm string

const (
	// AlgHS256 is HMAC-SHA-256 (RFC 7519 / RFC 2104). Symmetric.
	AlgHS256 Algorithm = "HS256"
	// AlgHS512 is HMAC-SHA-512 (RFC 7519 / RFC 2104). Symmetric.
	AlgHS512 Algorithm = "HS512"
	// AlgES256 is ECDSA over P-256 with SHA-256 (RFC 7518 §3.4).
	// Asymmetric; the international counterpart to AlgSM2SM3.
	AlgES256 Algorithm = "ES256"
	// AlgSM2SM3 is SM2 with SM3 prehash per GM/T 0009-2012. Asymmetric.
	// Used as the JWT "alg" header value for GM tokens.
	AlgSM2SM3 Algorithm = "SM2SM3"
)

// Claims is an alias for jwt.Claims, re-exported so consumers do not need to
// import golang-jwt directly to define their claims struct.
type Claims = jwt.Claims

// RegisteredClaims is an alias for jwt.RegisteredClaims, re-exported for the
// same reason as [Claims].
type RegisteredClaims = jwt.RegisteredClaims

// Signer signs a JWT for a given set of claims and returns the encoded token
// string. The signing algorithm and key are configured on the Signer
// instance, not passed per call.
//
// The concrete Signers in this package (see NewHS256/NewHS512/NewSM2SM3) are
// also [Verifier]s; SetAudience is part of this interface so that "aud"
// enforcement on the Verify side is reachable through the SignerVerifier
// returned by those constructors.
type Signer interface {
	// Algorithm returns the JWT "alg" header value this signer produces.
	Algorithm() Algorithm

	// Sign encodes claims into a signed JWT string.
	Sign(claims Claims) (tokenString string, err error)

	// SetAudience configures the expected "aud" claim enforced during Verify.
	// An empty audience (the default) disables the check; a non-empty value
	// makes Verify reject tokens whose "aud" claim does not match, preventing
	// a token issued for one service from being replayed against another.
	// It must be set before any concurrent Verify call.
	SetAudience(aud string)
}

// Verifier parses and validates a JWT, populating claims. The signing
// algorithm and key are configured on the Verifier instance.
//
// Verify MUST reject any token whose alg header does not match the configured
// algorithm — this is the standard JWT alg-confusion defense (rejecting
// "alg=none" or "alg=HS256" when the verifier is configured for SM2, etc.).
type Verifier interface {
	// Verify parses tokenString and writes the validated claims into v.
	// Returns an error if the signature is invalid, the alg header does not
	// match, or the token is malformed.
	//
	// v MUST be a non-nil POINTER to a claims struct (e.g. *RegisteredClaims
	// or *MyCustomClaims). Verify internally calls jwt.ParseWithClaims, which
	// JSON-deserializes the token payload into v via json.Decode; passing a
	// non-pointer value (MyClaims{}) leaves v unpopulated and returns no
	// explicit error — claims silently stay zero. The pointer requirement
	// matches golang-jwt/jwt/v5's ParseWithClaims contract.
	//
	// Claim validation beyond the signature and alg checks is golang-jwt's
	// default. The package doc lists the three lenient behaviors (a quoted
	// NumericDate, an unchecked iat, a repeated member name) that a caller
	// needing stricter semantics must validate itself.
	Verify(tokenString string, v Claims) error
}

// SignerVerifier combines [Signer] and [Verifier]. Most concrete types in
// this package implement both (the same key can sign and verify).
type SignerVerifier interface {
	Signer
	Verifier
}
