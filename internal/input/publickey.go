package input

import (
	"encoding/base64"

	"github.com/susu-dot-dev/authsu/internal/seal"
)

// PublicKeyLen is the length of a PublicKey: the base64url of seal.RecipientLen
// bytes, which is exactly 44 characters with no padding and no spare bits.
const PublicKeyLen = 44

// CodeInvalidPublicKey is the error code of a public key that is refused.
const CodeInvalidPublicKey = "invalid_public_key"

const descInvalidPublicKey = "publicKey must be exactly 44 base64url characters: " +
	"the suite byte 1 and a 32-byte X25519 public key"

// PublicKey is the recipient a response's secret is sealed to (internal/seal).
// The zero value is no key.
type PublicKey struct {
	raw [seal.RecipientLen]byte
	set bool
}

// ParsePublicKey checks the shape and not the key: a point of low order parses,
// and seal.Seal refuses it, so a handler must seal before it writes anything.
func ParsePublicKey(raw string) (PublicKey, error) {
	if len(raw) != PublicKeyLen || !base64URL(raw) {
		return PublicKey{}, refuse(CodeInvalidPublicKey, descInvalidPublicKey)
	}

	var decoded [seal.RecipientLen]byte

	_, err := base64.RawURLEncoding.Decode(decoded[:], []byte(raw))
	if err != nil || decoded[0] != seal.SuiteX25519 {
		return PublicKey{}, refuse(CodeInvalidPublicKey, descInvalidPublicKey)
	}

	return PublicKey{raw: decoded, set: true}, nil
}

// Present reports whether the client sent a key.
func (k PublicKey) Present() bool { return k.set }

// Recipient returns what seal.Seal takes, or nil for the zero value.
func (k PublicKey) Recipient() []byte {
	if !k.set {
		return nil
	}

	return k.raw[:]
}

// String returns the key as parsed, and "" for the zero value.
func (k PublicKey) String() string {
	if !k.set {
		return ""
	}

	return base64.RawURLEncoding.EncodeToString(k.raw[:])
}
