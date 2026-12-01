package config

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// SecretOAuthSigningKey is the Worker secret holding the RSA private key the ID
// tokens are signed with (docs/oauth_design.md). It is its own secret, never
// derived from SecretHMAC. The value is the key's PKCS#8 DER in base64url
// without padding, as one line. Make it with:
//
//	openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER |
//	  base64 -w0 | tr '+/' '-_' | tr -d '='
const SecretOAuthSigningKey = "OAUTH_SIGNING_KEY" //nolint:gosec // the name of a secret, not its value

// What a signing key may be.
const (
	// MinSigningKeyBits and MaxSigningKeyBits bound the modulus, inclusive.
	MinSigningKeyBits = 2048
	MaxSigningKeyBits = 4096
	// SigningKeyExponent is the one public exponent accepted.
	SigningKeyExponent = 65537
	// MaxSigningKeyChars bounds the encoded secret, so a runaway value is not decoded.
	MaxSigningKeyChars = 8192
)

// kidBytes is how much of the modulus digest the key ID keeps.
const kidBytes = 8

// ErrSigningKey means OAUTH_SIGNING_KEY is missing or is not an RSA key the
// service accepts. The wrapped reason never includes any of the value.
var ErrSigningKey = errors.New("oauth signing key is missing or invalid")

// SigningKey is a loaded OAUTH_SIGNING_KEY: an RSA private key accepted for
// signing, and its key ID. The zero value holds no key.
type SigningKey struct {
	private *rsa.PrivateKey
	kid     string
}

// JWK is a public RSA key as a JSON Web Key (RFC 7517), as listed in the key set.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// LoadSigningKey reads and validates OAUTH_SIGNING_KEY. It is separate from Load
// because parsing an RSA key is expensive under wasm. The value must be strict
// base64url without padding wrapping a PKCS#8 RSA key and nothing after it, with
// a modulus within the bounds and the accepted exponent, so one key has one
// spelling. Every failure is ErrSigningKey.
func LoadSigningKey(getenv func(string) string) (SigningKey, error) {
	return ParseSigningKey(getenv(SecretOAuthSigningKey))
}

// ParseSigningKey is LoadSigningKey for a value already read.
func ParseSigningKey(value string) (SigningKey, error) {
	der, err := decodeSigningKey(value)
	if err != nil {
		return SigningKey{}, err
	}

	// x509.ParsePKCS8PrivateKey ignores whatever follows the key, so the end of the
	// DER is checked here: one key has one spelling.
	rest, err := asn1.Unmarshal(der, &asn1.RawValue{})
	if err != nil {
		return SigningKey{}, signingKeyError("is not a PKCS#8 private key")
	}

	if len(rest) != 0 {
		return SigningKey{}, signingKeyError("has trailing data after the key")
	}

	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return SigningKey{}, signingKeyError("is not a PKCS#8 private key")
	}

	private, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return SigningKey{}, signingKeyError("is not an RSA key")
	}

	err = checkSigningKey(private)
	if err != nil {
		return SigningKey{}, err
	}

	return SigningKey{private: private, kid: keyID(private.N)}, nil
}

// decodeSigningKey decodes the secret, strictly.
func decodeSigningKey(value string) ([]byte, error) {
	if value == "" {
		return nil, signingKeyError("is not set")
	}

	// The decoder skips CR and LF wherever they are, so a value spread over lines
	// would decode: refuse them first.
	if len(value) > MaxSigningKeyChars || strings.ContainsAny(value, "\r\n") {
		return nil, signingKeyError("is not one line of at most MaxSigningKeyChars characters")
	}

	der, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, signingKeyError("is not base64url without padding")
	}

	return der, nil
}

// checkSigningKey refuses a key outside the accepted shape.
func checkSigningKey(key *rsa.PrivateKey) error {
	if bits := key.N.BitLen(); bits < MinSigningKeyBits || bits > MaxSigningKeyBits {
		return signingKeyError(fmt.Sprintf("must be %d to %d bits, not %d", MinSigningKeyBits, MaxSigningKeyBits, bits))
	}

	if key.E != SigningKeyExponent {
		return signingKeyError(fmt.Sprintf("must have the public exponent %d", SigningKeyExponent))
	}

	return nil
}

// signingKeyError is ErrSigningKey with the reason the value was refused.
func signingKeyError(reason string) error {
	return fmt.Errorf("%w: %s: %s", ErrSigningKey, SecretOAuthSigningKey, reason)
}

// keyID is the key ID of a modulus: base64url of the first eight bytes of the
// SHA-256 of its big-endian bytes, so the same key always has the same ID.
func keyID(modulus *big.Int) string {
	digest := sha256.Sum256(modulus.Bytes())

	return base64.RawURLEncoding.EncodeToString(digest[:kidBytes])
}

// Private is the private key, to sign with.
func (k SigningKey) Private() *rsa.PrivateKey { return k.private }

// KeyID is the "kid" the key is published and signed under.
func (k SigningKey) KeyID() string { return k.kid }

// JWK is the public half as a key for the key set: use "sig", algorithm RS256.
func (k SigningKey) JWK() JWK {
	public := k.private.PublicKey

	return JWK{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		Kid: k.kid,
		N:   base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes()),
	}
}
