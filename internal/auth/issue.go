package auth

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The kinds of credential a request can present, as the store records them.
const (
	// KindSession is a login session, carried in a cookie.
	KindSession = store.KindSession
	// KindAPIKey is a key presented as a bearer token.
	KindAPIKey = store.KindAPIKey
	// KindOAuthAccess is an OAuth access token presented as a bearer token at
	// authsu's own API. No route accepts it unless Access.FromOAuth.
	KindOAuthAccess = store.KindOAuthAccess
)

// Lifetimes of the credentials auth issues. A secret's expiry is fixed when it is issued.
const (
	// SessionLifetime is how long a session lasts. It is never renewed.
	SessionLifetime = 14 * 24 * time.Hour

	// AgentKeyLifetime is how long an agent's key lasts.
	AgentKeyLifetime = 90 * 24 * time.Hour

	// MaxAgentKeyLifetime is the longest an agent's key may live.
	MaxAgentKeyLifetime = 90 * 24 * time.Hour

	// MaxUserKeyLifetime is the longest a user may give one of their own keys.
	MaxUserKeyLifetime = 365 * 24 * time.Hour

	// CodeLifetime is how long an OAuth authorization code can be exchanged.
	CodeLifetime = 60 * time.Second

	// RefreshTokenLifetime is how long an OAuth refresh token lasts from the
	// exchange or refresh that issued it.
	RefreshTokenLifetime = 30 * 24 * time.Hour

	// AccessTokenLifetime is how long an OAuth access token lasts.
	AccessTokenLifetime = 15 * time.Minute

	// ExchangedTokenLifetime is how long the access token of a token exchange lasts.
	ExchangedTokenLifetime = 5 * time.Minute
)

// CookieName is the session cookie. The __Host- prefix makes browsers refuse it
// unless it is Secure, has Path=/ and no Domain.
const CookieName = "__Host-session"

// ErrKeyLifetime is why IssueAPIKey or IssueUserAPIKey refused a lifetime: it is
// not positive or exceeds the issuer's maximum.
var ErrKeyLifetime = errors.New("API key lifetime is out of range")

// Issued is a secret that has just been issued: what is shown to the client
// once, and what is stored.
type Issued struct {
	// ID is the secret's identifier; empty for a secret stored under an id it already has.
	ID string
	// Token is the value the client presents. It is shown once and never stored.
	Token string
	// Hash is secret.Hash(Token), the 32 bytes that are stored.
	Hash []byte
	// ExpiresAt is when the secret stops being active.
	ExpiresAt time.Time
}

// IssueSession issues a session token that expires SessionLifetime after now.
// Randomness comes from r and the id from newID. Nothing is stored.
func IssueSession(r io.Reader, newID func() string, now time.Time) (Issued, error) {
	return issue(r, newID, secret.TagSession, now.Add(SessionLifetime)).Get() //nolint:wrapcheck // issue wraps its error
}

// IssueAPIKey issues an agent's API key token that expires lifetime after now,
// or ErrKeyLifetime if lifetime is not positive or exceeds MaxAgentKeyLifetime.
func IssueAPIKey(r io.Reader, newID func() string, now time.Time, lifetime time.Duration) (Issued, error) {
	return issueKey(r, newID, now, lifetime, MaxAgentKeyLifetime)
}

// IssueUserAPIKey is IssueAPIKey for a user's own key, allowing up to MaxUserKeyLifetime.
func IssueUserAPIKey(r io.Reader, newID func() string, now time.Time, lifetime time.Duration) (Issued, error) {
	return issueKey(r, newID, now, lifetime, MaxUserKeyLifetime)
}

// issueKey issues an API key token that lives lifetime, which must be positive
// and at most longest.
func issueKey(r io.Reader, newID func() string, now time.Time, lifetime, longest time.Duration) (Issued, error) {
	if lifetime <= 0 || lifetime > longest {
		return Issued{}, fmt.Errorf("%w: %v is not in (0, %v]", ErrKeyLifetime, lifetime, longest)
	}

	return issue(r, newID, secret.TagAPIKey, now.Add(lifetime)).Get() //nolint:wrapcheck // issue wraps its error
}

// IssueGrantCode issues the authorization code of a new OAuth grant, expiring
// CodeLifetime after now. The id is the grant's for its whole life.
func IssueGrantCode(r io.Reader, newID func() string, now time.Time) (Issued, error) {
	return issueToken(r, newID, secret.TagOAuthCode, now.Add(CodeLifetime))
}

// IssueRefreshToken issues the refresh token that replaces an OAuth grant's code
// or previous refresh token. The grant keeps its id, so Issued.ID is empty.
func IssueRefreshToken(r io.Reader, now time.Time) (Issued, error) {
	return issueToken(r, noID, secret.TagOAuthRefresh, now.Add(RefreshTokenLifetime))
}

// IssueAccessToken issues an OAuth access token that expires AccessTokenLifetime
// after now. newID's value is used only the first time a grant gets one.
func IssueAccessToken(r io.Reader, newID func() string, now time.Time) (Issued, error) {
	return issueToken(r, newID, secret.TagOAuthAccess, now.Add(AccessTokenLifetime))
}

// IssueExchangedToken issues the access token of a token exchange. Unlike
// IssueAccessToken it is a new secret under newID's value, never stored in place
// of another.
func IssueExchangedToken(r io.Reader, newID func() string, now time.Time) (Issued, error) {
	return issueToken(r, newID, secret.TagOAuthAccess, now.Add(ExchangedTokenLifetime))
}

// issueToken is issue as a plain (value, error) pair.
func issueToken(r io.Reader, newID func() string, tag secret.Tag, expiresAt time.Time) (Issued, error) {
	return issue(r, newID, tag, expiresAt).Get() //nolint:wrapcheck // issue wraps its error
}

// noID is the id source of a secret that is stored under an id it already has.
func noID() string { return "" }

// issue generates a token of tag and builds what is stored and shown for it.
func issue(r io.Reader, newID func() string, tag secret.Tag, expiresAt time.Time) result.Result[Issued] {
	return result.Of(secret.Generate(r, tag)).
		MapErr(func(err error) error { return fmt.Errorf("issue a %s secret: %w", tag, err) }).
		Map(func(token string) Issued {
			hash := secret.Hash(token)

			return Issued{ID: newID(), Token: token, Hash: hash[:], ExpiresAt: expiresAt}
		})
}

// SessionScope is the scope list every session carries: the default:session
// bundle. A session is limited only by the user's role.
func SessionScope() scope.List { return scope.List{scope.DefaultSession} }

// LoginGrant is the granted_from value for the session a login challenge
// produced: the SHA-256 of the challenge. The column is unique, so a replayed
// login collides with the first session.
func LoginGrant(challenge []byte) []byte {
	sum := sha256.Sum256(challenge)

	return sum[:]
}

// SessionCookie builds the session cookie for an issued session. SameSite=Lax
// withholds it from cross-site POSTs; the UI must be on the same site as the API.
func SessionCookie(issued Issued) *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Value:    issued.Token,
		Path:     "/",
		Expires:  issued.ExpiresAt,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

// ClearSessionCookie expires the session cookie in the browser. It carries the
// same attributes as SessionCookie, because a browser only replaces a cookie
// with the same name, path and domain.
func ClearSessionCookie() *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}
