//go:build e2e

package e2e_test

// This file drives the sealed responses of POST /api/agent and POST
// /api/invitation: the TinyGo build must seal (X25519, randomness, AEAD) such
// that a client's key opens the real token. See docs/secrets_design.md.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// lowOrderKey is well-formed but a point the sealer refuses.
func lowOrderKey() string {
	return base64.RawURLEncoding.EncodeToString(append([]byte{1}, make([]byte, 32)...))
}

func sealedBodyOf(name, publicKey string) []byte {
	return []byte(`{"name":"` + name + `","publicKey":"` + publicKey + `"}`)
}

//
//nolint:paralleltest // shares one database
func TestACreateByAKeyIsSealedToTheRequestsPublicKey(t *testing.T) {
	admin := newAdmin(t)
	userKey := sbSeedKey(t, idN(sbKeyFam, 70), admin.userID, "", `["default:user"]`)
	pair := newClientPair(t)

	got := send(t, request{
		method: http.MethodPost, path: pathAgent, body: sealedBodyOf("sealed", pair.public), bearer: userKey, noSeal: true,
	})
	got.expect(t, "create with a key and a publicKey", http.StatusCreated, "")

	var response struct {
		Key map[string]any `json:"key"`
	}

	err := json.Unmarshal([]byte(got.body), &response)
	if err != nil {
		t.Fatalf("body %s: %v", got.body, err)
	}

	sealed, _ := response.Key["sealed"].(string)
	if _, plain := response.Key["token"]; plain || sealed == "" {
		t.Fatalf("key = %v, want a sealed member and no token", response.Key)
	}

	token := pair.open(t, sealed)
	if !strings.HasPrefix(token, "susu_key_") || strings.Contains(got.body, token) {
		t.Errorf("opened %q from %s, want an API key that is not in the body", token, got.body)
	}

	send(t, request{path: pathAgent, bearer: token}).expect(t, "the opened token as a bearer", http.StatusOK, "")
}

// TestACreateNeedsAPublicKey: whatever the credential, a refused key (absent or unsealable) must leave no agent row
// behind, even when the refusal comes after the key was issued.
//
//nolint:paralleltest,goconst // shares one database; the table repeats codes and bodies on purpose
func TestACreateNeedsAPublicKey(t *testing.T) {
	admin := newAdmin(t)
	session := login(t, admin)
	userKey := sbSeedKey(t, idN(sbKeyFam, 71), admin.userID, "", `["default:user"]`)

	before := count(t, "agents")

	for _, tc := range []struct {
		name, code string
		body       string
	}{
		{"no publicKey", "public_key_required", `{"name":"x"}`},
		{"a null publicKey", "public_key_required", `{"name":"x","publicKey":null}`},
		{"an empty publicKey", "invalid_public_key", `{"name":"x","publicKey":""}`},
		{"a bare 32-byte key", "invalid_public_key",
			`{"name":"x","publicKey":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) + `"}`},
		{"the low-order key", "invalid_public_key", `{"name":"x","publicKey":"` + lowOrderKey() + `"}`},
	} {
		for who, credential := range map[string]request{
			"a session": {token: session},
			"a key":     {bearer: userKey},
		} {
			credential.method, credential.path, credential.body, credential.noSeal = http.MethodPost, pathAgent,
				[]byte(tc.body), true

			got := send(t, credential)
			got.expect(t, who+": "+tc.name, http.StatusBadRequest, tc.code)

			if strings.Contains(got.body, "susu_key_") {
				t.Errorf("%s, %s: the refusal holds a token: %s", who, tc.name, got.body)
			}
		}
	}

	if after := count(t, "agents"); after != before {
		t.Errorf("refused creates left agents behind: %s -> %s", before, after)
	}
}

// TestASessionIsSentItsSecretSealed: a browser session, like every other credential, gets only a sealed secret.
//
//nolint:paralleltest // shares one database
func TestASessionIsSentItsSecretSealed(t *testing.T) {
	admin := newAdmin(t)
	session := login(t, admin)
	pair := newClientPair(t)

	sealed := send(t, request{
		method: http.MethodPost, path: pathAgent, body: sealedBodyOf("sealed", pair.public), token: session, noSeal: true,
	})
	sealed.expect(t, "a session with a key", http.StatusCreated, "")

	if strings.Contains(sealed.body, `"token"`) || !strings.Contains(sealed.body, `"sealed":"`) {
		t.Errorf("body %s, want a sealed member and no token", sealed.body)
	}
}

//
//nolint:paralleltest // shares one database
func TestAnInvitationByAKeyIsSealed(t *testing.T) {
	admin := newAdmin(t)
	key := sbSeedKey(t, idN(sbKeyFam, 72), admin.userID, "", `["invitation:create"]`)
	pair := newClientPair(t)

	body := []byte(`{"type":"member","numInvites":1,"publicKey":"` + pair.public + `"}`)

	got := send(t, request{method: http.MethodPost, path: pathInvitation, body: body, bearer: key, noSeal: true})
	got.expect(t, "create with a publicKey", http.StatusCreated, "")

	var response struct {
		ID     string  `json:"id"`
		Code   *string `json:"code"`
		Sealed string  `json:"sealed"`
	}

	err := json.Unmarshal([]byte(got.body), &response)
	if err != nil || response.Code != nil || response.Sealed == "" {
		t.Fatalf("body %s (%v), want a sealed member and no code", got.body, err)
	}

	code := pair.open(t, response.Sealed)
	if !strings.HasPrefix(code, "susu_inv_") || strings.Contains(got.body, code) {
		t.Errorf("opened %q from %s, want an invitation token that is not in the body", code, got.body)
	}

	expectCount(t, "secrets WHERE hash = ?", "1", tokenHash(code))

	refused := send(t, request{
		method: http.MethodPost, path: pathInvitation, body: []byte(`{"type":"member","numInvites":1}`), bearer: key,
		noSeal: true,
	})
	refused.expect(t, "create without a publicKey", http.StatusBadRequest, "public_key_required")
}
