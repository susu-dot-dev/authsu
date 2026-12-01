// Package login implements usernameless passkey login: begin issues a signed
// challenge and finish verifies the assertion and issues a session. See
// docs/login_design.md.
package login

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The routes.
const (
	// PathBegin is the route that starts a login.
	PathBegin = "/api/login/begin"
	// PathFinish is the route that completes one.
	PathFinish = "/api/login/finish"
)

const (
	// ChallengeTTL is how long a begin response stays valid, and the timeout sent
	// in the request options. It must stay far below auth.SessionLifetime
	// (docs/login_design.md).
	ChallengeTTL = 5 * time.Minute

	// MaxBeginBody caps the begin request body.
	MaxBeginBody = 1 << 10

	// MaxFinishBody caps the finish request body: the sum of what its members may
	// legally be, with room for JSON syntax.
	MaxFinishBody = 16 << 10
)

// Store is the part of the store login uses. *store.Store satisfies it.
type Store interface {
	// CredentialByID finds the passkey a credential id names, and reports false
	// when there is none or its account is revoked.
	CredentialByID(ctx context.Context, credentialID []byte) (store.Credential, bool, error)

	// CreateSession records the login's flags and stores the session in one
	// operation. It reports store.ErrConflict when the login cannot stand.
	CreateSession(ctx context.Context, session store.NewSession) error
}

// Deps are the collaborators of the routes. All are required.
type Deps struct {
	// Store reads and writes the database.
	Store Store
	// Now is the clock.
	Now func() time.Time
	// Entropy is where the challenge's nonce comes from.
	Entropy io.Reader
	// NewID returns a fresh session identifier.
	NewID func() string
	// IssueSession is auth.IssueSession in production.
	IssueSession func(r io.Reader, newID func() string, now time.Time) (auth.Issued, error)
}

type handlers struct {
	store        Store
	now          func() time.Time
	entropy      io.Reader
	newID        func() string
	issueSession func(io.Reader, func() string, time.Time) (auth.Issued, error)
}

// Routes returns the login routes. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "Entropy": deps.Entropy == nil,
		"NewID": deps.NewID == nil, "IssueSession": deps.IssueSession == nil,
	} {
		if missing {
			panic("login: Deps." + name + " is required")
		}
	}

	handle := &handlers{
		store: deps.Store, now: deps.Now, entropy: deps.Entropy, newID: deps.NewID, issueSession: deps.IssueSession,
	}

	return []auth.Route{
		{
			Method: http.MethodPost, Path: PathBegin, MaxBody: MaxBeginBody,
			Credential: auth.None, Handle: handle.begin,
		},
		{
			Method: http.MethodPost, Path: PathFinish, MaxBody: MaxFinishBody,
			Credential: auth.None, Handle: handle.finish,
		},
	}
}
