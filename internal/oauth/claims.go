package oauth

import (
	"encoding/json"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/scope"
)

// identityClaims are the claims about a person that the ID token and UserInfo
// carry, one definition so the two cannot spell or omit them differently:
//
//   - sub is the user's id, who the credential speaks for;
//   - act is the actor claim (RFC 8693 section 4.1) whose sub is the id of the
//     agent that holds the grant, who acts for them; it is absent when no agent
//     does, which is a grant the user holds and a signed-in session;
//   - oid is the id of the user's organization (an extension claim, as in the
//     introspection answer), which is fixed when the account is created;
//   - name is the user's name, present only when the scope holds profile, and
//     email and email_verified are present only when it holds email: both are read
//     from the user's stored profile, and authsu does not verify an address, so
//     email_verified is always false when sent. It is a pointer so that false is
//     written and not omitted, and the relying party is told outright that the
//     address is unverified.
//
// Everything is driven by the scope's words and nothing else: no role, no
// capability and no expiry is ever a claim, so what a relying party learns is the
// same whichever credential it asked with.
type identityClaims struct {
	Subject string `json:"sub"`
	Act     *Actor `json:"act,omitempty"`
	OrgID   string `json:"oid"`

	Name  *string `json:"name,omitempty"`
	Email *string `json:"email,omitempty"`
	//nolint:tagliatelle // OpenID Connect Core section 5.1 names this claim
	EmailVerified *bool `json:"email_verified,omitempty"`
}

// storedProfile is users.profile as registration writes it (store.profile): the
// name and the email the person gave, each kept raw so that one member of the
// wrong type is left out without costing the other.
type storedProfile struct {
	Name  json.RawMessage `json:"name"`
	Email json.RawMessage `json:"email"`
}

// text reads a profile member as a string, or nil when it is absent, is JSON
// null or is not a string: a null decodes to "" without an error, which would
// otherwise be sent as an empty claim.
func text(raw json.RawMessage) *string {
	var value *string

	err := json.Unmarshal(raw, &value)
	if err != nil {
		return nil
	}

	return value
}

// newIdentityClaims is the claims of the user, for a credential whose OAuth scope
// holds the words held (the resource's own, with openid and offline_access left
// out, or all of them: only profile and email are read). The agent is "" when the
// user acts. A stored profile that does not decode is no profile: the claims are
// issued without name and email and the sign-in is not failed for it. A value of
// a claim that is missing from the profile is left out, never sent empty.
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

	// An object that does not decode leaves both members empty, and so absent.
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
