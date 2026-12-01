// Package seal encrypts a secret to a public key the client sent with its
// request, so a response can carry the secret through a place that logs
// responses without exposing it.
//
// The scheme is HPKE base mode (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
// AES-128-GCM), one message per call. A recipient is the suite byte followed by
// the 32-byte public key; a sealed secret is the suite byte, the ephemeral
// public key and the ciphertext, as unpadded base64url. Only confidentiality of
// the secret is a goal. See docs/secrets_design.md.
package seal

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"fmt"
)

const (
	// SuiteX25519 is the suite byte of the one suite: DHKEM(X25519,
	// HKDF-SHA256), HKDF-SHA256 and AES-128-GCM.
	SuiteX25519 byte = 1

	// KeyLen is the length of an X25519 public key.
	KeyLen = 32

	// RecipientLen is the length of a recipient: the suite byte and the key.
	RecipientLen = 1 + KeyLen
)

const info = "authsu secret v1"

// ErrRecipient is returned for a recipient that cannot be sealed to. It is the
// client's mistake.
var ErrRecipient = errors.New("seal: invalid recipient")

// Seal encrypts plaintext to recipient and returns the sealed secret, or
// ErrRecipient. crypto/hpke reads its own entropy, so tests inject Seal itself.
func Seal(recipient []byte, plaintext string) (string, error) {
	if len(recipient) == 0 || recipient[0] != SuiteX25519 {
		return "", ErrRecipient
	}

	public, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(recipient[1:])
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrRecipient, err)
	}

	sealed, err := hpke.Seal(public, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte(info), []byte(plaintext))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrRecipient, err)
	}

	return base64.RawURLEncoding.EncodeToString(append([]byte{SuiteX25519}, sealed...)), nil
}
