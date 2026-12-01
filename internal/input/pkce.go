package input

import (
	"crypto/sha256"
	"encoding/base64"
)

// PKCE (RFC 7636), with S256 as the only method.

const (
	// CodeChallengeLen is the length of a CodeChallenge: unpadded base64url of a
	// SHA-256. Must match `length(code_challenge) = 43` on
	// oauth_grants_v3.code_challenge.
	CodeChallengeLen = 43

	// MinCodeVerifierLen bounds a CodeVerifier below (RFC 7636 section 4.1). A
	// verifier is never stored, so no schema CHECK applies.
	MinCodeVerifierLen = 43
	// MaxCodeVerifierLen bounds a CodeVerifier above.
	MaxCodeVerifierLen = 128
)

// Error codes, stable for clients.
const (
	CodeInvalidCodeChallenge       = "invalid_code_challenge"
	CodeInvalidCodeChallengeMethod = "invalid_code_challenge_method"
	CodeInvalidCodeVerifier        = "invalid_code_verifier"
)

const (
	descInvalidCodeChallenge = "code_challenge must be exactly 43 base64url characters, the S256 challenge of a verifier"
	descInvalidMethod        = "code_challenge_method must be S256"
	descInvalidCodeVerifier  = "code_verifier must be 43 to 128 characters from A-Z, a-z, 0-9, '-', '.', '_' and '~'"
)

const methodS256 = "S256"

// CodeChallenge is the S256 challenge of a client's code verifier.
type CodeChallenge struct{ v string }

// ParseCodeChallenge accepts only the canonical unpadded base64url of 32 bytes,
// so an equality test in the database is a test of the hash.
func ParseCodeChallenge(raw string) (CodeChallenge, error) {
	if len(raw) != CodeChallengeLen || !base64URL(raw) || !canonicalBody(raw) {
		return CodeChallenge{}, refuse(CodeInvalidCodeChallenge, descInvalidCodeChallenge)
	}

	return CodeChallenge{v: raw}, nil
}

// String returns the challenge exactly as it was parsed.
func (c CodeChallenge) String() string { return c.v }

// CodeChallengeMethod is the transformation a client says it applied to its
// verifier: only S256.
type CodeChallengeMethod struct{ v string }

// ParseCodeChallengeMethod accepts exactly "S256". A request that names no
// method is the caller's to refuse, because RFC 7636 would read it as plain.
func ParseCodeChallengeMethod(raw string) (CodeChallengeMethod, error) {
	if raw != methodS256 {
		return CodeChallengeMethod{}, refuse(CodeInvalidCodeChallengeMethod, descInvalidMethod)
	}

	return CodeChallengeMethod{v: raw}, nil
}

// String returns "S256".
func (m CodeChallengeMethod) String() string { return m.v }

// CodeVerifier is the secret a client proves it holds when it exchanges a code.
type CodeVerifier struct{ v string }

// ParseCodeVerifier accepts MinCodeVerifierLen to MaxCodeVerifierLen characters
// of [A-Za-z0-9-._~].
func ParseCodeVerifier(raw string) (CodeVerifier, error) {
	if len(raw) < MinCodeVerifierLen || len(raw) > MaxCodeVerifierLen || !onlyBytes(raw, isUnreserved) {
		return CodeVerifier{}, refuse(CodeInvalidCodeVerifier, descInvalidCodeVerifier)
	}

	return CodeVerifier{v: raw}, nil
}

func isUnreserved(c byte) bool {
	return isBase64URL(c) || c == '.' || c == '~'
}

// String returns the verifier exactly as it was parsed.
func (v CodeVerifier) String() string { return v.v }

// Challenge returns the S256 challenge of the verifier.
func (v CodeVerifier) Challenge() CodeChallenge {
	sum := sha256.Sum256([]byte(v.v))

	return CodeChallenge{v: base64.RawURLEncoding.EncodeToString(sum[:])}
}
