//go:build e2e

package e2e_test

// This file is the client half of sealed secrets: send plays the CLI, adding a
// fresh publicKey to a create that returns a secret, whatever the credential, and
// putting the opened plain token back where the test reads it. request.noSeal
// shows the wire instead.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

var sealedMembers = map[string]string{ //nolint:gochecknoglobals // a constant table
	pathAgent:      "token", //nolint:goconst // a JSON member, not the OAuth parameter
	pathKey:        "token",
	pathInvitation: "code", //nolint:goconst // a JSON member, not the OAuth parameter
}

// sealedMember is the member a route that issues a secret returns it in, once opened.
func sealedMemberOf(r request) (string, bool) {
	if r.method == http.MethodPost && strings.HasPrefix(r.path, pathUser+"/") && strings.HasSuffix(r.path, "/recovery") {
		return "code", true
	}

	member, ok := sealedMembers[r.path]

	return member, ok
}

type clientPair struct {
	private hpke.PrivateKey
	public  string
}

func newClientPair(t *testing.T) clientPair {
	t.Helper()

	private, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	wire := append([]byte{1}, private.PublicKey().Bytes()...)

	return clientPair{private: private, public: base64.RawURLEncoding.EncodeToString(wire)}
}

func (c clientPair) open(t *testing.T, sealed string) string {
	t.Helper()

	raw, err := base64.RawURLEncoding.Strict().DecodeString(sealed)
	if err != nil || len(raw) < 1 || raw[0] != 1 {
		t.Fatalf("sealed %q is not a suite byte and a canonical base64url: %v", sealed, err)
	}

	plain, err := hpke.Open(c.private, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte("authsu secret v1"), raw[1:])
	if err != nil {
		t.Fatalf("open %q: %v", sealed, err)
	}

	return string(plain)
}

func (r request) sealsFor() (string, bool) {
	member, ok := sealedMemberOf(r)

	return member, ok && !r.noSeal && r.method == http.MethodPost &&
		bytes.HasPrefix(r.body, []byte("{")) && !bytes.Contains(r.body, []byte(`"publicKey"`))
}

func (r request) withPublicKey(key string) request {
	member := []byte(`"publicKey":"` + key + `"`)

	if bytes.Equal(r.body, []byte("{}")) {
		r.body = append(append([]byte("{"), member...), '}')

		return r
	}

	r.body = append(append([]byte("{"), member...), append([]byte(","), r.body[1:]...)...)

	return r
}

var sealedMember = regexp.MustCompile(`"sealed":"([A-Za-z0-9_-]+)"`)

func (c clientPair) opened(t *testing.T, member string, got reply) reply {
	t.Helper()

	got.body = sealedMember.ReplaceAllStringFunc(got.body, func(found string) string {
		return `"` + member + `":"` + c.open(t, sealedMember.FindStringSubmatch(found)[1]) + `"`
	})

	return got
}
