package input

const (
	// MaxStateBytes bounds State. No schema CHECK applies: it travels in the
	// sealed pending request (TestPendingRequestFitsItsPayload).
	MaxStateBytes = 256

	// MaxNonceBytes bounds Nonce. Must match
	// `length(cast(nonce AS BLOB)) BETWEEN 1 AND 128` on oauth_grants_v3.nonce.
	MaxNonceBytes = 128
)

// Error codes, stable for clients.
const (
	CodeInvalidState        = "invalid_state"
	CodeInvalidNonce        = "invalid_nonce"
	CodeInvalidResponseType = "invalid_response_type"
	CodeInvalidGrantType    = "invalid_grant_type"
)

const (
	descInvalidState        = "state must be 1 to 256 printable ASCII characters"
	descInvalidNonce        = "nonce must be 1 to 128 printable ASCII characters"
	descInvalidResponseType = "response_type must be code"
	descInvalidGrantType    = "grant_type must be authorization_code, refresh_token or the token exchange URN"
)

// isVSChar reports whether c is a VSCHAR (RFC 6749 appendix A).
func isVSChar(c byte) bool { return c >= 0x20 && c <= 0x7e }

func vsString(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes && onlyBytes(s, isVSChar)
}

// State is the opaque value a client sends to be handed back unchanged.
type State struct{ v string }

// ParseState accepts 1 to MaxStateBytes VSCHARs, space included. An absent state
// is the caller's to allow. The caller must URL-encode the value when returning it.
func ParseState(raw string) (State, error) {
	if !vsString(raw, MaxStateBytes) {
		return State{}, refuse(CodeInvalidState, descInvalidState)
	}

	return State{v: raw}, nil
}

// String returns the state exactly as it was parsed.
func (s State) String() string { return s.v }

// Nonce is the value an OpenID client sends to be echoed in its ID token.
type Nonce struct{ v string }

// ParseNonce accepts 1 to MaxNonceBytes VSCHARs.
func ParseNonce(raw string) (Nonce, error) {
	if !vsString(raw, MaxNonceBytes) {
		return Nonce{}, refuse(CodeInvalidNonce, descInvalidNonce)
	}

	return Nonce{v: raw}, nil
}

// String returns the nonce exactly as it was parsed.
func (n Nonce) String() string { return n.v }

// ResponseType is what an authorization request asks to be returned: only "code".
type ResponseType struct{ v string }

// ParseResponseType parses a client value, refusing rather than correcting it.
func ParseResponseType(raw string) (ResponseType, error) {
	if raw != "code" {
		return ResponseType{}, refuse(CodeInvalidResponseType, descInvalidResponseType)
	}

	return ResponseType{v: raw}, nil
}

// String returns "code".
func (r ResponseType) String() string { return r.v }

// The grant types of the token endpoint; see also GrantTokenExchange.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
)

// GrantType is what a token request asks to be exchanged.
type GrantType struct{ v string }

// ParseGrantType parses a client value, refusing rather than correcting it.
func ParseGrantType(raw string) (GrantType, error) {
	if raw != GrantAuthorizationCode && raw != GrantRefreshToken && raw != GrantTokenExchange {
		return GrantType{}, refuse(CodeInvalidGrantType, descInvalidGrantType)
	}

	return GrantType{v: raw}, nil
}

// String returns the grant type exactly as it was parsed.
func (g GrantType) String() string { return g.v }

// AuthorizationCode reports whether the grant type is authorization_code.
func (g GrantType) AuthorizationCode() bool { return g.v == GrantAuthorizationCode }

// RefreshToken reports whether the grant type is refresh_token.
func (g GrantType) RefreshToken() bool { return g.v == GrantRefreshToken }

// TokenExchange reports whether the grant type is the RFC 8693 token exchange.
func (g GrantType) TokenExchange() bool { return g.v == GrantTokenExchange }
