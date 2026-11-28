// Package jwt provides JWT signing methods for both the GM regime
// (SM2-SM3, asymmetric) and the international regime (HMAC-SHA-256/512,
// symmetric), plus a uniform [Signer] / [Verifier] abstraction so callers
// can switch algorithms by configuration without touching the call site.
//
// The package wraps [github.com/golang-jwt/jwt/v5] (the de-facto Go JWT
// library) rather than implementing JWS from scratch. Two pieces are added:
//
//   - SigningMethodSM2SM3: a jwt.SigningMethod implementation that signs the
//     JWT signing-string using SM2 with SM3 as the prehash, per GM/T 0009-2012.
//     golang-jwt does not ship an SM2 method, so pollux-go registers one.
//   - HMAC signer/verifier wrappers around jwt.SigningMethodHS256/HS512 that
//     expose the uniform [Signer] / [Verifier] interface.
//
// # Why a uniform interface?
//
// cloudfile's cryptosuite needs to switch JWT backends by configuration:
// HS256 for the international default, SM2-SM3 for GM compliance. Exposing
// both behind [Signer] / [Verifier] keeps the token manager call site
// agnostic. The interface mirrors cloudfile's token/manager.go call shape —
// Sign(claims) to issue and Verify(tokenString, claims) to validate — so the
// migration is a constructor swap. Note the Verifier method is named Verify
// (not Parse, unlike the underlying golang-jwt API); the call-site rename is
// part of the migration.
//
// # GM/T 0009 user ID
//
// SM2 signatures incorporate a "user ID" (ZA value derivation). GM/T 0009-2012
// fixes the default user ID as "1234567812345678". [SigningMethodSM2SM3] uses
// [github.com/iuboy/pollux-go/gmstd.DefaultSM2UserID] for both sign and verify
// so the two ends interoperate by default.
//
// The user ID is fixed at package init time on the singleton
// SigningMethodSM2SM3. Callers that need a non-default user ID should call
// [NewSM2SM3SigningMethod] to obtain a distinct SigningMethod and register it
// under a different alg name (signingMethodSM2SM3 is unexported).
//
// # Key formats
//
//   - HS256/HS512: symmetric secret ([]byte).
//   - SM2-SM3: *sm2.PrivateKey for signing, *ecdsa.PublicKey for verifying.
//     Use [github.com/iuboy/pollux-go/sm2] PEM helpers to load keys.
//   - ES256: *ecdsa.PrivateKey over P-256 for signing, *ecdsa.PublicKey for
//     verifying.
//
// # Claim validation
//
// On top of the signature and the alg check, Verify applies golang-jwt's
// default claim validation: exp is required and checked, as are nbf and the
// iss/aud values configured on the verifier, with no clock leeway. Three
// behaviors are left at the library defaults on purpose. None of them is
// reachable without the signing key, so none is a vulnerability; a deployment
// that needs stricter semantics should validate the payload itself.
//
//   - A quoted NumericDate is accepted: {"exp": "1893456000"} is treated as
//     the JSON number 1893456000. RFC 7519 requires a number, but the
//     comparison is unchanged, so an expired token stays rejected.
//   - iat is decoded but never compared with the current time. golang-jwt
//     checks it only under WithIssuedAt, which this package does not pass, so
//     a token whose iat lies in the future verifies.
//   - A payload object with a repeated member name is decoded by
//     encoding/json, where the last value wins. Parsers disagree on this, so
//     an issuer must not emit one: a consumer on a first-wins parser would
//     read a different claim than this verifier did.
//
// The three are pinned by TestVerify_DocumentedLenientClaims, so that a
// golang-jwt upgrade which changes them fails a test until this section is
// updated.
package jwt
