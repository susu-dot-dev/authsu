package input

import (
	"encoding/json"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
)

const (
	// MaxClientMetadataBytes bounds the document: the most the fetch reads.
	MaxClientMetadataBytes = 5 * 1024

	// MaxClientNameBytes bounds client_name. Must match
	// `length(cast(client_name AS BLOB)) BETWEEN 1 AND 128` on
	// oauth_grants_v3.client_name.
	MaxClientNameBytes = 128

	// MaxRedirectURIs bounds a document's redirect_uris; they are not stored.
	MaxRedirectURIs = 10
)

// Error codes, stable for clients.
const (
	// CodeInvalidClientMetadata is the error code of ParseClientMetadata.
	CodeInvalidClientMetadata = "invalid_client_metadata"

	CodeInvalidClientName = "invalid_client_name"
)

const descInvalidClientName = "client_name must be 1 to 128 bytes of normalised text without control characters " +
	"or formatting characters"

const descInvalidClientMetadata = "the client metadata document must be a JSON object of at most 5120 bytes, " +
	"with no repeated member, whose client_id is the URL it was fetched from, with a client_name of 1 to 128 bytes " +
	"and 1 to 10 redirect_uris of at most 512 bytes each, at least one of them valid, and whose " +
	"token_endpoint_auth_method is none if present"

const authNone = "none"

// ClientName is the name a client's metadata document gave itself, shown to the
// person approving it. It identifies the client, so it takes the AccountName rule.
type ClientName struct{ v string }

// ParseClientName accepts display text of 1 to MaxClientNameBytes bytes.
func ParseClientName(raw string) (ClientName, error) {
	if !displayText(raw, textRule{unit: unitBytes, max: MaxClientNameBytes, allowEmpty: false, identifying: true}) {
		return ClientName{}, refuse(CodeInvalidClientName, descInvalidClientName)
	}

	return ClientName{v: raw}, nil
}

// String returns the name exactly as it was parsed.
func (n ClientName) String() string { return n.v }

// ClientMetadata is a Client ID Metadata Document that was fetched from a
// client_id and checked against it.
type ClientMetadata struct {
	clientID  ClientID
	name      ClientName
	redirects []RedirectURI
}

// ParseClientMetadata reads the body fetched from clientID, refusing it with
// CodeInvalidClientMetadata unless it is a strictly decoded JSON object (as
// httpapi.Decode reads one) whose client_id equals clientID, with an acceptable
// client_name, redirect_uris of which at least one is valid, no client secret and
// no auth method but "none". Unknown members are ignored. See docs/oauth_design.md.
func ParseClientMetadata(clientID ClientID, body []byte) (ClientMetadata, error) {
	parsed := result.Ok(body).
		Check(func(body []byte) error {
			if len(body) > MaxClientMetadataBytes {
				return refuse(CodeInvalidClientMetadata, descInvalidClientMetadata)
			}

			return nil
		}).
		Then(decodeMembers).
		Then(func(members map[string]json.RawMessage) (ClientMetadata, error) {
			return readMetadata(clientID, members)
		}).
		MapErr(func(error) error { return refuse(CodeInvalidClientMetadata, descInvalidClientMetadata) })

	return parsed.Get() //nolint:wrapcheck // every error in the chain is already the classified client error
}

func decodeMembers(body []byte) (map[string]json.RawMessage, error) {
	members := httpapi.Decode[map[string]json.RawMessage](httpapi.Request{Body: body})

	return members.Get() //nolint:wrapcheck // ParseClientMetadata replaces the error
}

type reader struct {
	members map[string]json.RawMessage
	err     error
}

// read decodes members[key] into a T and reports whether it was present. A
// member of another JSON type is the reader's failure.
func read[T any](r *reader, key string) (T, bool) {
	var value T

	raw, present := r.members[key]
	if !present {
		return value, false
	}

	err := json.Unmarshal(raw, &value)
	if err != nil && r.err == nil {
		r.err = err
	}

	return value, true
}

func readMetadata(clientID ClientID, members map[string]json.RawMessage) (ClientMetadata, error) {
	// A client of this server is public, so a secret in its document is refused.
	_, hasSecret := members["client_secret"]
	_, hasSecretExpiry := members["client_secret_expires_at"]

	if hasSecret || hasSecretExpiry {
		return ClientMetadata{}, refuse(CodeInvalidClientMetadata, descInvalidClientMetadata)
	}

	r := &reader{members: members}
	documentID, _ := read[string](r, "client_id")
	name, _ := read[string](r, "client_name")
	uris, _ := read[[]*string](r, "redirect_uris")
	method, hasMethod := read[string](r, "token_endpoint_auth_method")

	parsedName, nameErr := ParseClientName(name)

	if r.err != nil || documentID != clientID.String() || (hasMethod && method != authNone) || nameErr != nil {
		return ClientMetadata{}, refuse(CodeInvalidClientMetadata, descInvalidClientMetadata)
	}

	redirects, err := parseRedirects(uris)
	if err != nil {
		return ClientMetadata{}, refuse(CodeInvalidClientMetadata, descInvalidClientMetadata)
	}

	return ClientMetadata{clientID: clientID, name: parsedName, redirects: redirects}, nil
}

// parseRedirects reads 1 to MaxRedirectURIs strings of at most
// MaxRedirectURIBytes bytes, bounds checked before any is parsed. An entry that
// is not a RedirectURI is skipped, because real clients list redirects for
// platforms this server never accepts; at least one must parse.
func parseRedirects(uris []*string) ([]RedirectURI, error) {
	// A JSON null decodes to a nil element, which is refused, not skipped.
	if len(uris) == 0 || len(uris) > MaxRedirectURIs || slices.Contains(uris, nil) {
		return nil, refuse(CodeInvalidClientMetadata, descInvalidClientMetadata)
	}

	if slices.ContainsFunc(uris, func(raw *string) bool { return len(*raw) > MaxRedirectURIBytes }) {
		return nil, refuse(CodeInvalidClientMetadata, descInvalidClientMetadata)
	}

	redirects := make([]RedirectURI, 0, len(uris))

	for _, raw := range uris {
		parsed, err := ParseRedirectURI(*raw)
		if err == nil {
			redirects = append(redirects, parsed)
		}
	}

	if len(redirects) == 0 {
		return nil, refuse(CodeInvalidClientMetadata, descInvalidClientMetadata)
	}

	return redirects, nil
}

// ClientID returns the URL the document was fetched from.
func (m ClientMetadata) ClientID() ClientID { return m.clientID }

// Name returns the client_name, exactly as the document spells it.
func (m ClientMetadata) Name() string { return m.name.v }

// ClientName is the name the document gave itself.
func (m ClientMetadata) ClientName() ClientName { return m.name }

// RedirectURIs returns a copy of the registered redirect URIs in document order.
func (m ClientMetadata) RedirectURIs() []RedirectURI { return slices.Clone(m.redirects) }

// Registers reports whether some registered URI Matches uri. The zero
// ClientMetadata registers nothing.
func (m ClientMetadata) Registers(uri RedirectURI) bool {
	return slices.ContainsFunc(m.redirects, uri.Matches)
}
