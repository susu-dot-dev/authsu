package oauth

import (
	"encoding/json"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/scope"
)

// identityClaims are the claims about a person that the ID token and UserInfo
// share, so the two cannot differ. email_verified is a pointer so that false is
// written and not omitted: authsu does not verify addresses.
type identityClaims struct {
	Subject string `json:"sub"`
	Act     *Actor `json:"act,omitempty"`
	OrgID   string `json:"oid"`

	Name  *string `json:"name,omitempty"`
	Email *string `json:"email,omitempty"`
	//nolint:tagliatelle // OpenID Connect Core section 5.1 names this claim
	EmailVerified *bool `json:"email_verified,omitempty"`
}

// storedProfile is users.profile, each member kept raw so that one of the wrong
// type is left out without costing the other.
type storedProfile struct {
	Name  json.RawMessage `json:"name"`
	Email json.RawMessage `json:"email"`
}

// text reads a profile member as a string, or nil when it is absent, null or not
// a string.
func text(raw json.RawMessage) *string {
	var value *string

	err := json.Unmarshal(raw, &value)
	if err != nil {
		return nil
	}

	return value
}

// newIdentityClaims is the claims of the user for the scope words held. The agent
// is "" when the user acts. A stored profile that does not decode is no profile:
// the claims are issued without name and email.
func newIdentityClaims(userID, agentID, orgID string, held []string, profile string) identityClaims {
	claims := identityClaims{
		Subject: userID, Act: nil, OrgID: orgID, Name: nil, Email: nil, EmailVerified: nil,
	}

	if agentID != "" {
		claims.Act = &Actor{Sub: agentID}
	}

	wantName := slices.Contains(held, string(scope.Profile))
	wantEmail := slices.Contains(held, string(scope.Email))

	if !wantName && !wantEmail {
		return claims
	}

	var stored storedProfile

	_ = json.Unmarshal([]byte(profile), &stored)

	if wantName {
		claims.Name = text(stored.Name)
	}

	if wantEmail {
		claims.Email = text(stored.Email)
		if claims.Email != nil {
			unverified := false
			claims.EmailVerified = &unverified
		}
	}

	return claims
}
