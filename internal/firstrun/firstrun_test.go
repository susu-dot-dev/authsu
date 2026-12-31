//nolint:gosec // the secrets in these tests are fixtures, not credentials
package firstrun_test

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/firstrun"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// TestRouteDeclaration: the route is public by design, so a requirement added by mistake would show here.
func TestRouteDeclaration(t *testing.T) {
	t.Parallel()

	routes := newRig(t).routes()

	if len(routes) != 1 {
		t.Fatalf("Routes returned %d routes, want 1", len(routes))
	}

	route := routes[0]

	if route.Method != http.MethodPost || route.Path != "/api/first-run" {
		t.Errorf("route = %s %s, want POST /api/first-run", route.Method, route.Path)
	}

	if route.Credential != auth.None {
		t.Errorf("Credential = %v, want None", route.Credential)
	}

	if route.Access != (auth.Access{}) || route.MaxBody != 0 || route.Handle == nil {
		t.Errorf("Access = %+v, MaxBody = %d, Handle set = %t, want none, 0, set",
			route.Access, route.MaxBody, route.Handle != nil)
	}
}

// TestRoutesRequireEveryDependency: a missing dependency is found when the routes are built.
func TestRoutesRequireEveryDependency(t *testing.T) {
	t.Parallel()

	complete := newRig(t)
	deps := firstrun.Deps{
		Store: complete.store,
		Now:   func() time.Time { return complete.now },
		NewID: func() string { return firstRunID },
	}

	tests := []struct {
		name   string
		mutate func(*firstrun.Deps)
	}{
		{name: "no store", mutate: func(d *firstrun.Deps) { d.Store = nil }},
		{name: "no clock", mutate: func(d *firstrun.Deps) { d.Now = nil }},
		{name: "no id generator", mutate: func(d *firstrun.Deps) { d.NewID = nil }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			broken := deps
			tt.mutate(&broken)

			defer func() {
				if recover() == nil {
					t.Error("Routes did not panic")
				}
			}()

			firstrun.Routes(broken)
		})
	}
}

// TestBootstrap covers every database state against every secret state, including promotion,
// concurrent skips, and whether FIRST_RUN_SECRET was consulted.
//
//nolint:funlen,cyclop // the case table is the test; splitting it would only scatter the cases
func TestBootstrap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		states      []stateAnswer
		creates     []createAnswer
		secret      string
		wantStatus  int
		wantBody    string
		wantReads   int
		wantCreates int
		wantSecret  bool
		wantCode    string
	}{
		// Setup is over: 409 and the secret is not consulted.
		{
			name: "users, no invitation, secret set", states: []stateAnswer{reading(usersOnly())}, secret: validSecret,
			wantStatus: http.StatusConflict, wantBody: bodyAcceptedError, wantReads: 1, wantCode: firstrun.CodeAccepted,
		},
		{
			name:   "users and first-run invitation, secret set",
			states: []stateAnswer{reading(usersAndInvitation())}, secret: validSecret,
			wantStatus: http.StatusConflict, wantBody: bodyAcceptedError, wantReads: 1, wantCode: firstrun.CodeAccepted,
		},
		{
			name:   "users and another invitation, secret set",
			states: []stateAnswer{reading(usersAndOtherInvitation())}, secret: validSecret,
			wantStatus: http.StatusConflict, wantBody: bodyAcceptedError, wantReads: 1, wantCode: firstrun.CodeAccepted,
		},
		{
			name: "users, secret not set", states: []stateAnswer{reading(usersOnly())}, secret: "",
			wantStatus: http.StatusConflict, wantBody: bodyAcceptedError, wantReads: 1, wantCode: firstrun.CodeAccepted,
		},
		// An invitation is already waiting: 200 and the secret is not consulted.
		{
			name: "first-run invitation exists, secret set", states: []stateAnswer{reading(invited())}, secret: validSecret,
			wantStatus: http.StatusOK, wantBody: bodyPending, wantReads: 1,
		},
		{
			name:   "first-run invitation exists, secret since changed to garbage",
			states: []stateAnswer{reading(invited())}, secret: "x",
			wantStatus: http.StatusOK, wantBody: bodyPending, wantReads: 1,
		},
		{
			name: "first-run invitation exists, secret since removed", states: []stateAnswer{reading(invited())}, secret: "",
			wantStatus: http.StatusOK, wantBody: bodyPending, wantReads: 1,
		},
		// Blocked database: 409 and the secret is not consulted.
		{
			name:   "another invitation and no account, secret set",
			states: []stateAnswer{reading(otherInvited())}, secret: validSecret,
			wantStatus: http.StatusConflict, wantBody: bodyBlocked, wantReads: 1, wantCode: firstrun.CodeBlocked,
		},
		{
			name: "another invitation and no account, no secret", states: []stateAnswer{reading(otherInvited())}, secret: "",
			wantStatus: http.StatusConflict, wantBody: bodyBlocked, wantReads: 1, wantCode: firstrun.CodeBlocked,
		},
		// Empty database: depends on the secret.
		{
			name: "empty, no secret", states: []stateAnswer{reading(empty())}, secret: "",
			wantStatus: http.StatusInternalServerError, wantBody: bodyMissingError, wantReads: 1,
			wantSecret: true, wantCode: firstrun.CodeMissingSecret,
		},
		{
			name: "empty, invalid secret", states: []stateAnswer{reading(empty())}, secret: "x",
			wantStatus: http.StatusInternalServerError, wantBody: bodyMissingError, wantReads: 1,
			wantSecret: true, wantCode: firstrun.CodeMissingSecret,
		},
		{
			name:   "empty, valid secret promotes invitation",
			states: []stateAnswer{reading(empty())}, creates: []createAnswer{{created: true}}, secret: validSecret,
			wantStatus: http.StatusCreated, wantBody: bodyPending, wantReads: 1, wantCreates: 1, wantSecret: true,
		},
		// Concurrent race: insert skipped, re-read decides response.
		{
			name:    "skipped then first-run invitation present",
			states:  []stateAnswer{reading(empty()), reading(invited())},
			creates: []createAnswer{{created: false}}, secret: validSecret,
			wantStatus: http.StatusOK, wantBody: bodyPending, wantReads: 2, wantCreates: 1, wantSecret: true,
		},
		{
			name:    "skipped then account already exists",
			states:  []stateAnswer{reading(empty()), reading(usersOnly())},
			creates: []createAnswer{{created: false}}, secret: validSecret,
			wantStatus: http.StatusConflict, wantBody: bodyAcceptedError, wantReads: 2, wantCreates: 1,
			wantSecret: true, wantCode: firstrun.CodeAccepted,
		},
		{
			name:    "skipped then other invitation exists",
			states:  []stateAnswer{reading(empty()), reading(otherInvited())},
			creates: []createAnswer{{created: false}}, secret: validSecret,
			wantStatus: http.StatusConflict, wantBody: bodyBlocked, wantReads: 2, wantCreates: 1,
			wantSecret: true, wantCode: firstrun.CodeBlocked,
		},
		{
			name:    "skipped then database empty again",
			states:  []stateAnswer{reading(empty()), reading(empty())},
			creates: []createAnswer{{created: false}}, secret: validSecret,
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   bodyUnavailable,
			wantReads:  2, wantCreates: 1, wantSecret: true, wantCode: store.CodeFirstRunCheckFailed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t, tt.states...).withCreate(tt.creates...)
			rig.env[config.SecretFirstRun] = tt.secret

			rec := rig.serve(request{method: http.MethodPost})

			if rec.Code != tt.wantStatus || rec.Body.String() != tt.wantBody {
				t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), tt.wantStatus, tt.wantBody)
			}

			if rig.store.calls != tt.wantReads {
				t.Errorf("FirstRunState called %d times, want %d", rig.store.calls, tt.wantReads)
			}

			if rig.store.createCalls != tt.wantCreates {
				t.Errorf("CreateFirstRunInvitation called %d times, want %d", rig.store.createCalls, tt.wantCreates)
			}

			if got := rig.reads[config.SecretFirstRun]; (got != 0) != tt.wantSecret {
				t.Errorf("FIRST_RUN_SECRET read %d times, want a read: %t", got, tt.wantSecret)
			}

			if tt.wantCreates == 1 {
				got := rig.store.created[0]
				if got.ID != firstRunID || got.Token.String() != tt.secret || got.Label != firstrun.Label ||
					!got.CreatedAt.Equal(rig.now) || !got.ExpiresAt.Equal(rig.now.Add(input.ExpiryHorizon)) {
					t.Errorf("created invitation = %+v", got)
				}
			}

			wantLoggedCode(t, rig, tt.wantCode)
			wantSecretStays(t, rec.Header(), rec.Body.String(), tt.secret)

			if rig.creds.calls != 0 {
				t.Error("the credential store was read for a route with no credential")
			}
		})
	}
}

func wantLoggedCode(t *testing.T, rig *rig, code string) {
	t.Helper()

	if code == "" {
		if len(rig.logged) != 0 {
			t.Errorf("logged = %v, want nothing", rig.logged)
		}

		return
	}

	if len(rig.logged) != 1 || rig.logged[0].Code != code {
		t.Errorf("logged = %v, want one %q", rig.logged, code)
	}
}

// TestStoreFailures: a failed read or write passes through as the store classified it, never as a status.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestStoreFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		states     []stateAnswer
		creates    []createAnswer
		wantStatus int
		wantBody   string
		wantCode   string
	}{
		{
			name: "the read fails", states: []stateAnswer{{err: unavailable(store.CodeFirstRunCheckFailed)}},
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   bodyUnavailable, wantCode: store.CodeFirstRunCheckFailed,
		},
		{
			name: "the read is malformed",
			states: []stateAnswer{
				{err: apierr.Wrap(errDB, apierr.Internal, store.CodeFirstRunCheckRejected, "internal error")},
			},
			wantStatus: http.StatusInternalServerError, wantBody: bodyInternal, wantCode: store.CodeFirstRunCheckRejected,
		},
		{
			name: "the failure quotes the secret in its cause",
			states: []stateAnswer{
				{err: apierr.Wrap(errLeaky, apierr.Unavailable, store.CodeFirstRunCheckFailed, unavailableText)},
			},
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   bodyUnavailable, wantCode: store.CodeFirstRunCheckFailed,
		},
		{
			name:       "the create fails",
			states:     []stateAnswer{reading(empty())},
			creates:    []createAnswer{{err: unavailable(store.CodeFirstRunCheckFailed)}},
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   bodyUnavailable, wantCode: store.CodeFirstRunCheckFailed,
		},
		{
			name:       "the create hits a secret hash conflict",
			states:     []stateAnswer{reading(empty())},
			creates:    []createAnswer{{err: store.ErrConflict}},
			wantStatus: http.StatusConflict, wantBody: bodyBlocked, wantCode: firstrun.CodeBlocked,
		},
		{
			name:       "the re-read after skip fails",
			states:     []stateAnswer{reading(empty()), {err: unavailable(store.CodeFirstRunCheckFailed)}},
			creates:    []createAnswer{{created: false}},
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   bodyUnavailable, wantCode: store.CodeFirstRunCheckFailed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t, tt.states...).withCreate(tt.creates...)
			rig.env[config.SecretFirstRun] = validSecret

			rec := rig.serve(request{method: http.MethodPost})

			if rec.Code != tt.wantStatus || rec.Body.String() != tt.wantBody {
				t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), tt.wantStatus, tt.wantBody)
			}

			wantLoggedCode(t, rig, tt.wantCode)
			wantSecretStays(t, rec.Header(), rec.Body.String(), validSecret)
		})
	}
}

func wantSecretStays(t *testing.T, headers http.Header, body, secret string) {
	t.Helper()

	if secret == "" || len(secret) < 8 {
		return
	}

	var everything strings.Builder

	everything.WriteString(body)

	for name, values := range headers {
		everything.WriteString(name + ": " + strings.Join(values, ",") + "\n")
	}

	for start := 0; start+8 <= len(secret); start += 4 {
		if strings.Contains(everything.String(), secret[start:start+8]) {
			t.Errorf("the response contains part of the secret: %q", everything.String())

			return
		}
	}
}

// TestSecretMustBeAnInvitationToken: only a complete token is a usable secret; anything else is missing_secret.
func TestSecretMustBeAnInvitationToken(t *testing.T) {
	t.Parallel()

	wholeBody := strings.TrimPrefix(validSecret, "susu_inv_")

	tests := map[string]struct {
		secret string
		valid  bool
	}{
		"a token":                         {secret: validSecret, valid: true},
		"another canonical token":         {secret: "susu_inv_" + strings.Repeat("A", 43), valid: true},
		"unset":                           {secret: ""},
		"random body without the prefix":  {secret: wholeBody},
		"old-style 32 random characters":  {secret: "k3Jx9Qp-Zr2_LmN8vB5tYcD1fGhWaX0e"},
		"a session token":                 {secret: "susu_ses_" + wholeBody},
		"an API key":                      {secret: "susu_key_" + wholeBody},
		"prefix only":                     {secret: "susu_inv_"},
		"prefix without the underscore":   {secret: "susu_inv" + wholeBody},
		"upper-case prefix":               {secret: "SUSU_INV_" + wholeBody},
		"body of 42 characters":           {secret: validSecret[:len(validSecret)-1]},
		"body of 44 characters":           {secret: validSecret + "A"},
		"leading space":                   {secret: " " + validSecret},
		"trailing space":                  {secret: validSecret + " "},
		"trailing newline":                {secret: validSecret + "\n"},
		"leading tab":                     {secret: "\t" + validSecret},
		"carriage return":                 {secret: validSecret + "\r\n"},
		"non-canonical last character":    {secret: validSecret[:len(validSecret)-1] + "F"},
		"character outside base64url":     {secret: "susu_inv_" + wholeBody[:42] + "+"},
		"padding":                         {secret: validSecret[:len(validSecret)-1] + "="},
		"multibyte character in the body": {secret: "susu_inv_" + wholeBody[:41] + "\u00e9"},
		"two tokens":                      {secret: validSecret + validSecret},
		"a very long value":               {secret: strings.Repeat("k", 1<<16)},
		"the prefix in the middle":        {secret: "x" + validSecret},
		"NUL byte":                        {secret: validSecret + "\x00"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t, reading(empty())).withCreate(createAnswer{created: true})
			rig.env[config.SecretFirstRun] = tt.secret

			rec := rig.serve(request{method: http.MethodPost})

			wantStatus, wantBody, wantCode := http.StatusInternalServerError, bodyMissingError, firstrun.CodeMissingSecret
			if tt.valid {
				wantStatus, wantBody, wantCode = http.StatusCreated, bodyPending, ""
			}

			if rec.Code != wantStatus || rec.Body.String() != wantBody {
				t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), wantStatus, wantBody)
			}

			wantLoggedCode(t, rig, wantCode)
			wantSecretStays(t, rec.Header(), rec.Body.String(), tt.secret)
		})
	}
}

// TestNeedsNoCredentialAndNoConfiguration: a deployment calls this route before it is fully configured.
func TestNeedsNoCredentialAndNoConfiguration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		req  request
	}{
		{name: "no cookie", req: request{method: http.MethodPost}},
		{
			name: "a session cookie that is not valid",
			req: request{
				method:  http.MethodPost,
				cookies: []*http.Cookie{requestCookie(auth.CookieName, "not a token")},
			},
		},
		{
			name: "two session cookies",
			req: request{
				method:  http.MethodPost,
				cookies: []*http.Cookie{requestCookie(auth.CookieName, "a"), requestCookie(auth.CookieName, "b")},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t, reading(empty()))

			rec := rig.serve(tt.req)

			if rec.Code != http.StatusInternalServerError || rec.Body.String() != bodyMissingError {
				t.Errorf("response = %d %q, want 500 %q", rec.Code, rec.Body.String(), bodyMissingError)
			}

			if rig.creds.calls != 0 {
				t.Error("the credential store was read")
			}

			if len(rig.reads) != 1 || rig.reads[config.SecretFirstRun] != 1 {
				t.Errorf("environment reads = %v, want only %s once", rig.reads, config.SecretFirstRun)
			}
		})
	}
}

func TestHTTPContract(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		method     string
		wantStatus int
		wantAllow  string
	}{
		{name: "GET", method: http.MethodGet, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
		{name: "PUT", method: http.MethodPut, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
		{name: "DELETE", method: http.MethodDelete, wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t)
			rig.env[config.SecretFirstRun] = validSecret

			rec := rig.serve(request{method: tt.method, contentType: jsonType})

			if rec.Code != tt.wantStatus || rec.Header().Get("Allow") != tt.wantAllow {
				t.Errorf("response = %d Allow %q, want %d Allow %q",
					rec.Code, rec.Header().Get("Allow"), tt.wantStatus, tt.wantAllow)
			}

			wantNoWork(t, rig)
		})
	}
	t.Run("POST without Content-Type is refused", func(t *testing.T) {
		t.Parallel()

		rig := newRig(t)
		rig.env[config.SecretFirstRun] = validSecret

		rec := rig.serve(request{method: http.MethodPost, contentType: "-"})
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("response = %d %q, want 415", rec.Code, rec.Body.String())
		}

		wantNoWork(t, rig)
	})
}

func wantNoWork(t *testing.T, rig *rig) {
	t.Helper()

	if rig.store.calls != 0 || rig.store.createCalls != 0 || len(rig.reads) != 0 {
		t.Errorf("a refused request did work: state calls %d, create calls %d, env %v",
			rig.store.calls, rig.store.createCalls, rig.reads)
	}
}

// TestFirstRunLabelIsOneTheSchemaAndTheParserAccept: the label is written straight to the column, so it must fit the
// CHECK and be one the parser accepts.
func TestFirstRunLabelIsOneTheSchemaAndTheParserAccept(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join("..", "..", "migrations", "0018_schema_overhaul.sql"))
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}

	match := regexp.MustCompile(`length\(cast\(label AS BLOB\)\) <= (\d+)`).FindSubmatch(data)
	if match == nil {
		t.Fatal("label CHECK not found in migration")
	}

	limit, err := strconv.Atoi(string(match[1]))
	if err != nil {
		t.Fatalf("parse label limit: %v", err)
	}

	if size := len(firstrun.Label); size == 0 || size > limit {
		t.Errorf("the label is %d bytes; the schema allows up to %d", size, limit)
	}

	parsed, err := input.ParseInvitationLabel(firstrun.Label)
	if err != nil || parsed.String() != firstrun.Label {
		t.Errorf("the parser does not accept the first-run label as it is: %v", err)
	}
}
