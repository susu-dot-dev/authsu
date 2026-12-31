// Package app builds the Worker's HTTP handler: it is the one place that knows
// which features exist. It collects each feature's auth.Routes, adds the health
// check, hands the table to auth.Handler and puts CORS around the result. The
// runtime is fixed: the real clock, crypto/rand and UUIDv7 ids.
package app

import (
	"context"
	"crypto/rand"
	"net/http"
	"slices"
	"time"
	"uuid"

	"github.com/susu-dot-dev/authsu/internal/agents"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/fetch"
	"github.com/susu-dot-dev/authsu/internal/firstrun"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/invitations"
	"github.com/susu-dot-dev/authsu/internal/keys"
	"github.com/susu-dot-dev/authsu/internal/login"
	"github.com/susu-dot-dev/authsu/internal/mcp"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/oauth"
	"github.com/susu-dot-dev/authsu/internal/orgs"
	"github.com/susu-dot-dev/authsu/internal/pictures"
	"github.com/susu-dot-dev/authsu/internal/profile"
	"github.com/susu-dot-dev/authsu/internal/registration"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/seal"
	"github.com/susu-dot-dev/authsu/internal/session"
	"github.com/susu-dot-dev/authsu/internal/stepup"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
	"github.com/susu-dot-dev/authsu/internal/users"
)

// PathHealth is the health check.
const PathHealth = "/healthz"

// Platform carries the resources the Worker runtime provides, never services. Every field is required.
type Platform struct {
	// Exec runs database statements as one atomic batch (D1 in production).
	Exec store.Exec
	// Getenv reads a deploy-time secret or variable, per request.
	Getenv func(name string) string
	// Log records an error the HTTP boundary turned into a response.
	Log httpapi.Logger
	// Info records a structured non-error operational event.
	Info func(Event)
	// Fetch sends an outbound HTTP request; it must not follow redirects.
	Fetch fetch.Doer
	// Edge reads what Cloudflare reports of a request's connection, by the httpapi.Edge names. It returns nil
	// when there is nothing to report. Only the Worker can read it.
	Edge httpapi.EdgeReader
	// Blobs stores uploaded picture variants (R2 in production).
	Blobs media.BlobStore
	// Images validates and resizes uploaded images (Cloudflare Images in production).
	Images media.ImageProcessor
	// Queue accepts one signed message and returns once the queue has stored it (Cloudflare Queues in production),
	// or the reason it did not.
	Queue syncout.Queue
	// WaitUntil keeps the Worker alive for a task that may continue after the response.
	WaitUntil func(task func())
}

// Handlers is what the Worker serves: the HTTP handler and the scheduled pass.
type Handlers struct {
	// HTTP serves requests.
	HTTP http.Handler
	// Scheduled deletes a bounded batch of expired sandboxes and sends notifications still pending.
	Scheduled func(ctx context.Context) error
}

// NewHandler returns the Worker's HTTP handler, built from platform. It panics
// when a Platform field is nil.
func NewHandler(platform Platform) http.Handler {
	return New(platform).HTTP
}

// checkPlatform panics naming the first Platform field that is nil: there is no degraded mode.
func checkPlatform(platform Platform) {
	for name, missing := range map[string]bool{
		"Exec": platform.Exec == nil, "Getenv": platform.Getenv == nil, "Log": platform.Log == nil,
		"Info": platform.Info == nil, "Fetch": platform.Fetch == nil, "Edge": platform.Edge == nil,
		"Blobs": platform.Blobs == nil, "Images": platform.Images == nil,
		"Queue": platform.Queue == nil, "WaitUntil": platform.WaitUntil == nil,
	} {
		if missing {
			panic("app: Platform." + name + " is required")
		}
	}
}

// New builds the HTTP handler and the scheduled pass from platform. It panics when a Platform field is nil.
func New(platform Platform) Handlers {
	checkPlatform(platform)

	db := store.New(platform.Exec, newID)
	dispatcher := newDispatcher(platform, db)
	notify := dispatcher.Notify(platform.WaitUntil)
	drain := dispatcher.NotifyDrain(platform.WaitUntil)
	notifyAndDrain := dispatcher.NotifyAndDrain(platform.WaitUntil)

	routes := slices.Concat(
		[]auth.Route{healthRoute()},
		firstrun.Routes(firstrun.Deps{Store: db, Now: time.Now, NewID: newID}),
		registration.Routes(registration.Deps{Store: db, Now: time.Now, Entropy: rand.Reader, NewID: newID, Notify: notify}),
		login.Routes(login.Deps{
			Store: db, Now: time.Now, Entropy: rand.Reader, NewID: newID, IssueSession: auth.IssueSession,
		}),
		session.Routes(session.Deps{Store: db, Now: time.Now}),
		agents.Routes(agents.Deps{
			Store: db, Now: time.Now, NewID: newID, Entropy: rand.Reader, IssueAPIKey: auth.IssueAPIKey,
			Seal: seal.Seal, Notify: notify,
		}),
		keys.Routes(keys.Deps{
			Store: db, Now: time.Now, NewID: newID, Entropy: rand.Reader, IssueUserAPIKey: auth.IssueUserAPIKey,
			Seal: seal.Seal,
		}),
		invitations.Routes(invitations.Deps{Store: db, Now: time.Now, Entropy: rand.Reader, NewID: newID, Seal: seal.Seal}),
		users.Routes(users.Deps{Store: db, Now: time.Now, Notify: notify, Drain: drain}),
		profile.Routes(profile.Deps{Store: db, Now: time.Now, Notify: notify}),
		pictures.Routes(pictures.Deps{
			Store: db, Blobs: platform.Blobs, Images: platform.Images,
			Now: time.Now, NewID: newID, Entropy: rand.Reader, Log: platform.Log,
		}),
		stepup.Routes(stepup.Deps{Store: db, Now: time.Now, Entropy: rand.Reader}),
		orgs.Routes(orgs.Deps{
			Store: db, Now: time.Now, NewID: newID, Notify: notify, NotifyAndDrain: notifyAndDrain,
		}),
		oauth.Routes(oauth.Deps{
			Store: db, Resources: audience.Select, Fetch: platform.Fetch, Now: time.Now, Entropy: rand.Reader,
			NewID: newID, MaxAgents: agents.MaxAgentsPerUser, Log: platform.Log,
			AppClientSecret: func() string { return config.AppClientSecret(platform.Getenv) }, Notify: notify,
		}),
	)

	deps := auth.Deps{
		Credentials: db, Resources: audience.Select, Now: time.Now, Getenv: platform.Getenv, Log: platform.Log,
		StepUp: auth.StepUpDeps{Approvals: db, NewID: newID},
	}

	// The MCP endpoint runs each tool through a table that does not hold itself.
	api := auth.Handler(routes, deps)
	tools := mcp.Routes(mcp.Deps{Do: httpapi.Local(api), Resources: audience.Select})

	handler := auth.Handler(slices.Concat(routes, tools), deps)

	// CORS is outermost so a preflight is answered before routing, which would
	// otherwise answer OPTIONS with 405.
	paths := httpapi.CORSPaths{
		Public: slices.Concat(oauth.PublicPaths(), mcp.PublicPaths()), PublicMatch: media.PublicPicturePath,
		None: oauth.NoCORSPaths(), Split: oauth.SplitPaths(),
	}

	serve := withEdge(platform.Edge, httpapi.CORS(func() string { return allowedOrigin(platform.Getenv) }, paths, handler))

	return Handlers{HTTP: serve, Scheduled: scheduled(platform, db, dispatcher, time.Now)}
}

// withEdge puts what the platform reports of each request's connection on its context, where the HTTP
// boundary reads it for the audit log.
func withEdge(edge httpapi.EdgeReader, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(httpapi.WithEdge(r.Context(), edge(r))))
	})
}

// newID returns a fresh UUIDv7 in canonical text form.
func newID() string { return uuid.NewV7().String() }

// allowedOrigin returns UI_ORIGIN, the one origin allowed to call the API from a
// browser, or "" when it is unset or not a bare origin.
func allowedOrigin(getenv func(string) string) string {
	ui, err := config.ParseOrigin(getenv(config.VarUIOrigin))
	if err != nil {
		return ""
	}

	return ui.String
}

// healthBody is the JSON response body of GET /healthz.
type healthBody struct {
	Status string `json:"status"`
}

// healthRoute is the liveness check. It touches neither the configuration nor
// the database, so it answers while the rest of the service is down.
func healthRoute() auth.Route {
	return auth.Route{
		Method: http.MethodGet, Path: PathHealth, MaxBody: 0, Credential: auth.None,
		Handle: func(*auth.Call) result.Result[httpapi.Response] {
			return result.Ok(httpapi.JSON(http.StatusOK, healthBody{Status: "ok"}))
		},
	}
}
