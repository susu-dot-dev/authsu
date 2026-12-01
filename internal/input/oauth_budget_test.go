package input_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/input"
)

// pendingRandomChars is the random value the pending request carries, at its
// longest (the plan: 16 to 32 bytes), as base64url: 43 characters.
const pendingRandomChars = 43

// payloadKeyOverhead is generous room for the JSON syntax of the nine members.
const payloadKeyOverhead = 512

// TestPendingRequestFitsItsPayload: every member of the pending request at its
// parser's maximum must fit the sealed payload (challenge.MaxPayloadLen). State,
// Nonce and the client_name may hold characters JSON writes as two bytes, so
// they are counted twice; the request must be encoded with the HTML escape off,
// which would otherwise write '<', '>' and '&' as 6 bytes.
func TestPendingRequestFitsItsPayload(t *testing.T) {
	t.Parallel()

	plain := input.MaxClientIDBytes + input.MaxRedirectURIBytes + input.CodeChallengeLen + input.MaxResourceBytes +
		input.MaxOAuthScopeBytes + pendingRandomChars
	escaped := 2 * (input.MaxStateBytes + input.MaxNonceBytes + input.MaxClientNameBytes)
	worst := plain + escaped + payloadKeyOverhead

	// A quarter of the payload is spare at the very least.
	if limit := challenge.MaxPayloadLen / 4 * 3; worst > limit {
		t.Errorf("the worst case is %d bytes, over %d (three quarters of %d)", worst, limit, challenge.MaxPayloadLen)
	}

	// The same, by encoding the widest request there can be.
	worstEscaped := strings.Repeat(`"`, input.MaxStateBytes)
	// Every member the plan names, as text, at its widest.
	request := map[string]string{
		"client_id":      "https://example.com/" + strings.Repeat("a", input.MaxClientIDBytes-len("https://example.com/")),
		"redirect_uri":   "https://example.com/" + strings.Repeat("a", input.MaxRedirectURIBytes-len("https://example.com/")),
		"code_challenge": strings.Repeat("A", input.CodeChallengeLen),
		"state":          worstEscaped,
		"nonce":          strings.Repeat(`\`, input.MaxNonceBytes),
		"resource":       strings.Repeat("r", input.MaxResourceBytes),
		"scope":          strings.Repeat("s", input.MaxOAuthScopeBytes),
		"client_name":    strings.Repeat(`"`, input.MaxClientNameBytes),
		"random":         strings.Repeat("R", pendingRandomChars),
	}

	var encoded bytes.Buffer

	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)

	err := encoder.Encode(request)
	if err != nil {
		t.Fatal(err)
	}

	if encoded.Len() > worst || encoded.Len() > challenge.MaxPayloadLen/4*3 {
		t.Errorf("the widest request encodes to %d bytes; the arithmetic allows %d, and the payload %d",
			encoded.Len(), worst, challenge.MaxPayloadLen)
	}

	t.Logf("widest request: %d bytes of %d (%d without framing)", encoded.Len(), challenge.MaxPayloadLen, plain+escaped)
}

// TestBoundsAreWhatTheMigrationsAreToCarry pins the numbers the schema CHECKs of
// oauth_grants_v3 are sized to, so a bound cannot change without the migration
// being changed with it: the test fails and names the column.
func TestBoundsAreWhatTheMigrationsAreToCarry(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		column string
		got    int
		want   int
	}{
		{"oauth_grants_v3.client_id", input.MaxClientIDBytes, 512},
		{"oauth_grants_v3.redirect_uri", input.MaxRedirectURIBytes, 512},
		{"oauth_grants_v3.client_name", input.MaxClientNameBytes, 128},
		{"oauth_grants_v3.resource", input.MaxResourceBytes, 128},
		{"oauth_grants_v3.scope", input.MaxOAuthScopeBytes, 256},
		{"oauth_grants_v3.code_challenge", input.CodeChallengeLen, 43},
		{"oauth_grants_v3.nonce", input.MaxNonceBytes, 128},
		{"the pending request's state", input.MaxStateBytes, 256},
		{"a document's redirect_uris", input.MaxRedirectURIs, 10},
		{"a document", input.MaxClientMetadataBytes, 5120},
		{"scope names", input.MaxOAuthScopeEntries, 16},
		{"a verifier, shortest", input.MinCodeVerifierLen, 43},
		{"a verifier, longest", input.MaxCodeVerifierLen, 128},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: the bound is %d, the migration is sized to %d", tc.column, tc.got, tc.want)
		}
	}
}
