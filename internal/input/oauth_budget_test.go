package input_test

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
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

	// The arithmetic never exceeds the payload, with the framing counted generously.
	if worst > challenge.MaxPayloadLen {
		t.Errorf("the worst case is %d bytes, over the payload of %d", worst, challenge.MaxPayloadLen)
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

	// The widest request that can actually be encoded keeps a quarter of the payload spare at the very least.
	if encoded.Len() > worst || encoded.Len() > challenge.MaxPayloadLen/4*3 {
		t.Errorf("the widest request encodes to %d bytes; the arithmetic allows %d, and three quarters of the payload %d",
			encoded.Len(), worst, challenge.MaxPayloadLen/4*3)
	}

	t.Logf("widest request: %d bytes of %d (%d without framing)", encoded.Len(), challenge.MaxPayloadLen, plain+escaped)
}

// TestScopeRefusalNamesItsBounds: the refusal tells a client the limits it is held to, so it must say the
// ones in force.
func TestScopeRefusalNamesItsBounds(t *testing.T) {
	t.Parallel()

	_, err := input.ParseOAuthScopes("\x00", true, audience.Select("https://auth.susu.dev").Auth())
	if err == nil {
		t.Fatal("a NUL was accepted")
	}

	for _, want := range []string{strconv.Itoa(input.MaxOAuthScopeBytes), strconv.Itoa(input.MaxOAuthScopeEntries)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q does not name %s", err, want)
		}
	}
}

// TestBoundsAreWhatTheRequestsAreToCarry pins the numbers the parsers hold a request to, so that one cannot
// change without the sealed payload budget above and the guards of oauth_grants_v4 being looked at with it:
// the test fails and names the bound. The schema's own CHECKs are wider guards and are not these numbers
// (TestOAuthBoundsFitTheSchema holds each of these inside its guard).
func TestBoundsAreWhatTheRequestsAreToCarry(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		column string
		got    int
		want   int
	}{
		{"oauth_grants_v4.client_id", input.MaxClientIDBytes, 512},
		{"oauth_grants_v4.redirect_uri", input.MaxRedirectURIBytes, 512},
		{"oauth_grants_v4.client_name", input.MaxClientNameBytes, 128},
		{"oauth_grants_v4.resource", input.MaxResourceBytes, 128},
		{"oauth_grants_v4.scope", input.MaxOAuthScopeBytes, 512},
		{"oauth_grants_v4.code_challenge", input.CodeChallengeLen, 43},
		{"oauth_grants_v4.nonce", input.MaxNonceBytes, 128},
		{"the pending request's state", input.MaxStateBytes, 256},
		{"a document's redirect_uris", input.MaxRedirectURIs, 10},
		{"a document", input.MaxClientMetadataBytes, 5120},
		{"scope names", input.MaxOAuthScopeEntries, 40},
		{"a verifier, shortest", input.MinCodeVerifierLen, 43},
		{"a verifier, longest", input.MaxCodeVerifierLen, 128},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: the bound is %d, the request budget is sized to %d", tc.column, tc.got, tc.want)
		}
	}
}
