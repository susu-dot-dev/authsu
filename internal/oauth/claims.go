package oauth

import (
	"slices"

	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// identityClaims are the claims about a person that the ID token and UserInfo
// share, so the two cannot differ. email_verified is a pointer so that false is
// written and not omitted: authsu does not verify addresses.
type identityClaims struct {
	Subject string `json:"sub"`
	Act     *Actor `json:"act,omitempty"`
	OrgID   string `json:"oid"`

	Name    *string `json:"name,omitempty"`
	Picture *string `json:"picture,omitempty"`
	Email   *string `json:"email,omitempty"`
	//nolint:tagliatelle // OpenID Connect Core section 5.1 names this claim
	EmailVerified *bool `json:"email_verified,omitempty"`
}

// newIdentityClaims is the claims of the user for the scope words held. The agent
// is "" when the user acts.
func newIdentityClaims(
	userID, agentID, orgID, apiOrigin string, held []string, id store.Identity,
) identityClaims {
	claims := identityClaims{
		Subject: userID, Act: nil, OrgID: orgID,
	}

	if agentID != "" {
		claims.Act = &Actor{Sub: agentID}
	}

	if slices.Contains(held, string(scope.Profile)) {
		if id.Name != "" {
			claims.Name = &id.Name
		}

		if formatted := media.FormatURL(apiOrigin, id.Picture); formatted != "" {
			claims.Picture = &formatted
		}
	}

	if slices.Contains(held, string(scope.Email)) && id.Email != "" {
		claims.Email = &id.Email
		unverified := false
		claims.EmailVerified = &unverified
	}

	return claims
}
