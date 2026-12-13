package keys_test

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/seal"
)

// clientPair is the key pair a client makes for one request.
type clientPair struct {
	private hpke.PrivateKey
	// public is the publicKey member's value.
	public string
}

func newClientPair(t *testing.T) clientPair {
	t.Helper()

	private, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	wire := append([]byte{seal.SuiteX25519}, private.PublicKey().Bytes()...)

	return clientPair{private: private, public: base64.RawURLEncoding.EncodeToString(wire)}
}

// open is what a client does with the sealed member of a response.
func (c clientPair) open(t *testing.T, sealed string) string {
	t.Helper()

	raw, err := base64.RawURLEncoding.Strict().DecodeString(sealed)
	if err != nil {
		t.Fatalf("sealed %q: %v", sealed, err)
	}

	plain, err := hpke.Open(c.private, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte("authsu secret v1"), raw[1:])
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	return string(plain)
}
