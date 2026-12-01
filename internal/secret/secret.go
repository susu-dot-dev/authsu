// Package secret generates and hashes the bearer secrets authsu issues:
// invitations, sessions, API keys and OAuth codes and tokens.
//
// A token is "susu_<tag>_" followed by a random body; what is stored is Hash,
// the SHA-256 of the whole token including its prefix. Parsing a token that
// comes back from a client is internal/input's job. See docs/secrets_design.md.
package secret

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
)

// Tag names a kind of secret inside its token's prefix.
type Tag string

// The tag of each kind of secret.
const (
	TagInvitation Tag = "inv"
	TagSession    Tag = "ses"
	TagAPIKey     Tag = "key"

	// TagOAuthCode is an OAuth authorization code.
	TagOAuthCode Tag = "code"
	// TagOAuthRefresh is an OAuth refresh token.
	TagOAuthRefresh Tag = "rt"
	// TagOAuthAccess is an OAuth access token.
	TagOAuthAccess Tag = "at"
)

const (
	// BodyBytes is the number of random bytes in a token body.
	BodyBytes = 32

	// BodyLen is the body's length as unpadded base64url.
	BodyLen = 43
)

const brand = "susu_"

// Prefix returns the start of every token of the kind named by tag.
func Prefix(tag Tag) string { return brand + string(tag) + "_" }

// Generate returns a new token of the kind named by tag, with a body read from
// r. A reader that fails or ends early is an error.
func Generate(r io.Reader, tag Tag) (string, error) {
	var body [BodyBytes]byte

	_, err := io.ReadFull(r, body[:])
	if err != nil {
		return "", fmt.Errorf("read %d random bytes for a token: %w", BodyBytes, err)
	}

	return Prefix(tag) + base64.RawURLEncoding.EncodeToString(body[:]), nil
}

// Hash returns the SHA-256 of the whole token string, prefix included.
func Hash(token string) [sha256.Size]byte { return sha256.Sum256([]byte(token)) }
