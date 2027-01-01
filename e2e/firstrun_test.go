//go:build e2e

//nolint:goconst,funlen,cyclop,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// First run against the real Worker and database: POST /api/first-run promotes
// FIRST_RUN_SECRET into a single-use first-run admin invitation on an empty database,
// and registration treats that invitation like any other. See docs/first_run_design.md.
//
// missing_secret is not reachable here: the Worker always has a valid FIRST_RUN_SECRET, read per
// request from an environment a test cannot change. Unit tests cover it.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"testing"
)

const (
	frPending  = `{"status":"invitation_pending"}` + "\n"
	frAccepted = `{"error":{"code":"invitation_accepted","message":"first-run setup has already completed"}}` + "\n"
	frBlocked  = `{"error":{"code":"first_run_blocked","message":` +
		`"first-run setup cannot finish with this database: wipe it and redeploy"}}` + "\n"

	frLabel = "First run: initial administrator"
)

// frSecretHashHex is the hex of sha256 of the whole FIRST_RUN_SECRET token, with its prefix.
func frSecretHashHex() string {
	sum := sha256.Sum256([]byte(firstRunSecret))

	return hex.EncodeToString(sum[:])
}

// frExpectPending posts to /api/first-run and requires wantStatus (201 or 200) with pending body.
func frExpectPending(t *testing.T, what string, wantStatus int) {
	t.Helper()

	got := post(t, pathFirstRun, nil, "")
	if got.status != wantStatus || !bodyMatches(got.body, frPending) {
		t.Errorf("%s: POST %s = %d %q, want %d %q", what, pathFirstRun, got.status, got.body, wantStatus, frPending)
	}
}

// frExpectAccepted posts to /api/first-run and requires 409 invitation_accepted.
func frExpectAccepted(t *testing.T, what string) {
	t.Helper()

	got := post(t, pathFirstRun, nil, "")
	if got.status != http.StatusConflict || !bodyMatches(got.body, frAccepted) {
		t.Errorf("%s: POST %s = %d %q, want 409 %q", what, pathFirstRun, got.status, got.body, frAccepted)
	}
}

// frSeedFirstRunInvitation inserts a first_run invitation for the configured secret, optionally
// setting one extra secret column (revoked_at or expires_at) to value.
func frSeedFirstRunInvitation(t *testing.T, id, extraColumn string, extraValue any) {
	t.Helper()

	seedSecret(t, id, kindInvitation, firstRunSecret)

	if extraColumn != "" {
		seed(t, "UPDATE secrets SET "+extraColumn+" = ? WHERE id = ?", extraValue, id)
	}

	seed(t, "INSERT INTO invitations (id, type, label, num_invites) VALUES (?, 'first_run', ?, 1)", id, frLabel)
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	out, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}

	return out
}

// TestFirstRunBootstrapCreatesTheInvitation proves POST /api/first-run promotes the secret once,
// repeat POST calls are idempotent 200s, and registration redeems that invitation normally.
//
//nolint:paralleltest // shares one database
func TestFirstRunBootstrapCreatesTheInvitation(t *testing.T) {
	reset(t)
	expectCount(t, "invitations", "0")
	expectCount(t, "secrets", "0")

	frExpectPending(t, "first call creates invitation", http.StatusCreated)
	for range 4 {
		frExpectPending(t, "repeat call is idempotent", http.StatusOK)
	}

	row := func(column string) string { return scalar(t, "SELECT "+column+" FROM invitations") }
	secret := func(column string) string { return scalar(t, "SELECT "+column+" FROM secrets") }

	expectCount(t, "invitations", "1")
	expectCount(t, "secrets", "1")
	expectCount(t, "users", "0")

	if got := secret("lower(hex(hash))"); got != frSecretHashHex() {
		t.Errorf("secrets.hash = %s, want sha256 of the whole token %s", got, frSecretHashHex())
	}

	for column, want := range map[string]string{
		"typeof(hash)":                      "blob",
		"length(hash)":                      "32",
		"kind":                              kindInvitation,
		"id = (SELECT id FROM invitations)": "1",
		"revoked_at IS NULL":                "1",
		"typeof(expires_at)":                "integer",
		"typeof(created_at)":                "integer",
		"expires_at - created_at = 10 * 365 * 24 * 3600": "1",
		"abs(created_at - strftime('%s','now')) < 60":    "1",
	} {
		if got := secret(column); got != want {
			t.Errorf("secrets.%s = %q, want %q", column, got, want)
		}
	}

	for column, want := range map[string]string{
		"type":                "first_run",
		"kind":                kindInvitation,
		"label":               frLabel,
		"num_invites":         "1",
		"uses":                "0",
		"typeof(num_invites)": "integer",
		"created_by IS NULL":  "1",
		"length(id)":          "36",
	} {
		if got := row(column); got != want {
			t.Errorf("invitations.%s = %q, want %q", column, got, want)
		}
	}

	// A UUIDv7 (version nibble 7), the invitation's own id.
	if got := scalar(t, "SELECT substr(id, 15, 1) FROM invitations"); got != "7" {
		t.Errorf("invitation id %s is not a UUIDv7", scalar(t, "SELECT id FROM invitations"))
	}

	options := mustBeginRegistration(t, firstRunSecret, "Admin")
	post(t, pathRegisterEnd, newAuthenticator().finishBody(t, options, firstRunSecret, "Admin"), "").
		expect(t, "the first registration", http.StatusCreated, "")

	expectCount(t, "invitations", "1")
	expectCount(t, "secrets", "1")
	expectCount(t, "users", "1")

	if got := scalar(t, "SELECT secret_id = (SELECT id FROM invitations) FROM audit_events WHERE type = 'account.register'"); got != "1" {
		t.Error("the registration audit event does not refer to the first-run invitation")
	}

	if got := scalar(t, "SELECT role FROM users"); got != roleAdmin {
		t.Errorf("role = %q, want admin", got)
	}

	if got := scalar(t, "SELECT (SELECT id FROM invitations) IN (SELECT id FROM users UNION SELECT id FROM credentials)"); got != "0" {
		t.Error("the invitation shares an id with the account or the passkey")
	}

	expectStoredNowhere(t, firstRunSecret)
	expectNoOrphanSecrets(t)

	frExpectAccepted(t, "after the first registration")
	expectCount(t, "invitations", "1")
}

// TestFirstRunStateMachine seeds each database state and checks POST /api/first-run.
//
//nolint:paralleltest // shares one database
func TestFirstRunStateMachine(t *testing.T) {
	const (
		idFirstRun = "00000000-0000-7000-8000-00000000f001"
		idOther    = "00000000-0000-7000-8000-00000000f002"
	)

	tests := []struct {
		name            string
		setup           func(t *testing.T)
		wantStatus      int
		wantBody        string
		wantInvitations string
		wantFirstRun    string
		repeatStatus    int
	}{
		{
			name:            "an empty database creates the invitation",
			setup:           func(*testing.T) {},
			wantStatus:      http.StatusCreated,
			wantBody:        frPending,
			wantInvitations: "1",
			wantFirstRun:    "1",
			repeatStatus:    http.StatusOK,
		},
		{
			name:       "a first_run invitation exists: pending",
			setup:      func(t *testing.T) { t.Helper(); frSeedFirstRunInvitation(t, idFirstRun, "", nil) },
			wantStatus: http.StatusOK, wantBody: frPending, wantInvitations: "1", wantFirstRun: "1",
		},
		{
			name: "a first_run invitation with a DIFFERENT code hash is still pending (the secret is not consulted)",
			setup: func(t *testing.T) {
				t.Helper()
				seedSecret(t, idFirstRun, kindInvitation, newToken(tagInvitation))
				seed(t, "INSERT INTO invitations (id, type, label, num_invites) VALUES (?, 'first_run', 'older secret', 1)", idFirstRun)
			},
			wantStatus: http.StatusOK, wantBody: frPending, wantInvitations: "1", wantFirstRun: "1",
		},
		{
			name: "a revoked first_run invitation and no account reads pending (dead end: wipe)",
			setup: func(t *testing.T) {
				t.Helper()
				frSeedFirstRunInvitation(t, idFirstRun, "revoked_at", 1)
			},
			wantStatus: http.StatusOK, wantBody: frPending, wantInvitations: "1", wantFirstRun: "1",
		},
		{
			name: "an expired first_run invitation and no account reads pending (dead end: wipe)",
			setup: func(t *testing.T) {
				t.Helper()
				frSeedFirstRunInvitation(t, idFirstRun, "expires_at", 1)
			},
			wantStatus: http.StatusOK, wantBody: frPending, wantInvitations: "1", wantFirstRun: "1",
		},
		{
			name: "an invitation of another type and no account is blocked",
			setup: func(t *testing.T) {
				t.Helper()
				seedInvitation(t, idOther, 1)
			},
			wantStatus: http.StatusConflict, wantBody: frBlocked, wantInvitations: "1", wantFirstRun: "0",
		},
		{
			name: "another type plus an account reads accepted: the secret is never consulted",
			setup: func(t *testing.T) {
				t.Helper()
				seedInvitation(t, idOther, 1)
				seedUser(t, idUserB, "e2e_member")
			},
			wantStatus: http.StatusConflict, wantBody: frAccepted, wantInvitations: "1", wantFirstRun: "0",
		},
		{
			name: "a first_run invitation plus an account reads accepted",
			setup: func(t *testing.T) {
				t.Helper()
				frSeedFirstRunInvitation(t, idFirstRun, "", nil)
				seedUser(t, idUserB, roleAdmin)
			},
			wantStatus: http.StatusConflict, wantBody: frAccepted, wantInvitations: "1", wantFirstRun: "1",
		},
		{
			name: "an account whose invitation was revoked still reads accepted",
			setup: func(t *testing.T) {
				t.Helper()
				frSeedFirstRunInvitation(t, idFirstRun, "", nil)
				seedUser(t, idUserB, roleAdmin)
				seed(t, "UPDATE secrets SET revoked_at = 1 WHERE kind = 'invitation'")
			},
			wantStatus: http.StatusConflict, wantBody: frAccepted, wantInvitations: "1", wantFirstRun: "1",
		},
		{
			name: "a revoked account does not reopen first run",
			setup: func(t *testing.T) {
				t.Helper()
				frSeedFirstRunInvitation(t, idFirstRun, "", nil)
				seedUser(t, idUserB, roleAdmin)
				seed(t, "UPDATE users SET revoked_at = 1")
			},
			wantStatus: http.StatusConflict, wantBody: frAccepted, wantInvitations: "1", wantFirstRun: "1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reset(t)
			tt.setup(t)

			usersBefore := count(t, "users")

			got := post(t, pathFirstRun, nil, "")
			if got.status != tt.wantStatus || !bodyMatches(got.body, tt.wantBody) {
				t.Errorf("POST %s = %d %q, want %d %q", pathFirstRun, got.status, got.body, tt.wantStatus, tt.wantBody)
			}

			expectCount(t, "invitations", tt.wantInvitations)
			expectCount(t, "invitations WHERE type = 'first_run'", tt.wantFirstRun)
			expectCount(t, "users", usersBefore)

			wantRepeat := tt.wantStatus
			if tt.repeatStatus != 0 {
				wantRepeat = tt.repeatStatus
			}

			again := post(t, pathFirstRun, nil, "")
			if again.status != wantRepeat || !bodyMatches(again.body, tt.wantBody) {
				t.Errorf("second POST = %d %q, want %d %q", again.status, again.body, wantRepeat, tt.wantBody)
			}

			expectCount(t, "invitations", tt.wantInvitations)
		})
	}
}

// TestFirstRunDeadInvitationCannotRegister pins that a revoked or expired first_run invitation reads
// "pending" but is refused by registration. The design accepts this: see docs/first_run_design.md.
//
//nolint:paralleltest // shares one database
func TestFirstRunDeadInvitationCannotRegister(t *testing.T) {
	const idStored = "00000000-0000-7000-8000-00000000f001"

	frSeedDifferentHash := func(t *testing.T) {
		t.Helper()

		seedSecret(t, idStored, kindInvitation, regUnknownCode)
		seed(t, "INSERT INTO invitations (id, type, label, num_invites) VALUES (?, 'first_run', ?, 1)", idStored, frLabel)
	}

	tests := []struct {
		name  string
		setup func(t *testing.T)
	}{
		{"revoked", func(t *testing.T) { t.Helper(); frSeedFirstRunInvitation(t, idStored, "revoked_at", 1) }},
		{"expired", func(t *testing.T) { t.Helper(); frSeedFirstRunInvitation(t, idStored, "expires_at", 1) }},
		{"stored under a different secret than the configured one", frSeedDifferentHash},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reset(t)
			tt.setup(t)

			frExpectPending(t, "dead invitation", http.StatusOK)
			beginRegistration(t, firstRunSecret, "Admin").
				expect(t, "begin with a dead first-run code", http.StatusForbidden, "invalid_invitation")

			expectCount(t, "users", "0")
			expectCount(t, "credentials", "0")
			expectCount(t, "invitations", "1")
			expectCount(t, "invitations WHERE type = 'first_run'", "1")
			expectCount(t, "secrets", "1")
			expectNoOrphanSecrets(t)
		})
	}

	t.Run("a first_run invitation revoked after begin is refused at finish", func(t *testing.T) {
		reset(t)
		frExpectPending(t, "bootstrap", http.StatusCreated)
		options := mustBeginRegistration(t, firstRunSecret, "Admin")

		seed(t, "UPDATE secrets SET revoked_at = 1 WHERE kind = 'invitation'")

		frExpectPending(t, "revoked invitation", http.StatusOK)
		post(t, pathRegisterEnd, newAuthenticator().finishBody(t, options, firstRunSecret, "Admin"), "").
			expect(t, "finish with a revoked first-run code", http.StatusForbidden, "invalid_invitation")

		expectCount(t, "users", "0")
		expectCount(t, "credentials", "0")
		expectCount(t, "invitations", "1")
		expectCount(t, "secrets", "1")
		expectNoOrphanSecrets(t)
	})

	t.Run("an exhausted first_run invitation reads accepted", func(t *testing.T) {
		reset(t)
		frSeedFirstRunInvitation(t, idStored, "", nil)
		seedUsers(t, idStored, 1)

		frExpectAccepted(t, "exhausted")
		beginRegistration(t, firstRunSecret, "Admin").
			expect(t, "begin after exhaustion", http.StatusForbidden, "invalid_invitation")
	})
}

// TestFirstRunRequestShapes proves that only POST with application/json promotes, and every other
// method or path leaves the database empty.
//
//nolint:paralleltest // shares one database
func TestFirstRunRequestShapes(t *testing.T) {
	tests := []struct {
		name            string
		req             request
		wantStatus      int
		wantCode        string
		wantBody        string
		wantInvitations string
	}{
		{name: "plain POST", req: request{method: http.MethodPost, path: pathFirstRun}, wantStatus: http.StatusCreated, wantBody: frPending, wantInvitations: "1"},
		{
			name:            "POST with a query string is harmless",
			req:             request{method: http.MethodPost, path: pathFirstRun + "?status=invitation_accepted&secret=x&code=y"},
			wantStatus:      http.StatusCreated,
			wantBody:        frPending,
			wantInvitations: "1",
		},
		{
			name:            "POST with a body is harmless",
			req:             request{method: http.MethodPost, path: pathFirstRun, body: []byte(`{"secret":"x"}`)},
			wantStatus:      http.StatusCreated,
			wantBody:        frPending,
			wantInvitations: "1",
		},
		{
			name:            "POST with a huge body is harmless",
			req:             request{method: http.MethodPost, path: pathFirstRun, body: []byte(strings.Repeat("x", 4096))},
			wantStatus:      http.StatusCreated,
			wantBody:        frPending,
			wantInvitations: "1",
		},
		{
			name:            "POST with a session cookie of nobody is harmless",
			req:             request{method: http.MethodPost, path: pathFirstRun, token: "not.a.token"},
			wantStatus:      http.StatusCreated,
			wantBody:        frPending,
			wantInvitations: "1",
		},
		{
			name:            "POST with a foreign Origin header does not echo CORS",
			req:             request{method: http.MethodPost, path: pathFirstRun, headers: map[string]string{"Origin": "https://evil.example"}},
			wantStatus:      http.StatusCreated,
			wantBody:        frPending,
			wantInvitations: "1",
		},
		{
			name:            "POST without Content-Type is refused and creates nothing",
			req:             request{method: http.MethodPost, path: pathFirstRun, noType: true},
			wantStatus:      http.StatusUnsupportedMediaType,
			wantCode:        codeUnsupportedType,
			wantInvitations: "0",
		},
		{
			name:            "GET is refused and creates nothing",
			req:             request{method: http.MethodGet, path: pathFirstRun},
			wantStatus:      http.StatusMethodNotAllowed,
			wantCode:        codeMethodNotAllow,
			wantInvitations: "0",
		},
		{
			name:            "PUT is refused and creates nothing",
			req:             request{method: http.MethodPut, path: pathFirstRun, body: []byte("{}")},
			wantStatus:      http.StatusMethodNotAllowed,
			wantCode:        codeMethodNotAllow,
			wantInvitations: "0",
		},
		{
			name:            "PATCH is refused and creates nothing",
			req:             request{method: http.MethodPatch, path: pathFirstRun, body: []byte("{}")},
			wantStatus:      http.StatusMethodNotAllowed,
			wantCode:        codeMethodNotAllow,
			wantInvitations: "0",
		},
		{
			name:            "DELETE is refused and creates nothing",
			req:             request{method: http.MethodDelete, path: pathFirstRun},
			wantStatus:      http.StatusMethodNotAllowed,
			wantCode:        codeMethodNotAllow,
			wantInvitations: "0",
		},
		{
			name:            "HEAD is refused and creates nothing",
			req:             request{method: http.MethodHead, path: pathFirstRun},
			wantStatus:      http.StatusMethodNotAllowed,
			wantInvitations: "0",
		},
		{
			name:            "OPTIONS is refused and creates nothing",
			req:             request{method: http.MethodOptions, path: pathFirstRun},
			wantStatus:      http.StatusMethodNotAllowed,
			wantCode:        codeMethodNotAllow,
			wantInvitations: "0",
		},
		{
			name:            "TRACE is refused and creates nothing",
			req:             request{method: http.MethodTrace, path: pathFirstRun},
			wantStatus:      http.StatusMethodNotAllowed,
			wantCode:        codeMethodNotAllow,
			wantInvitations: "0",
		},
		{
			name:            "a path that only looks like it is not found and creates nothing",
			req:             request{method: http.MethodPost, path: pathFirstRun + "/"},
			wantStatus:      http.StatusNotFound,
			wantCode:        codeNotFound,
			wantInvitations: "0",
		},
		{
			name:            "a longer path is not found and creates nothing",
			req:             request{method: http.MethodPost, path: pathFirstRun + "/x"},
			wantStatus:      http.StatusNotFound,
			wantCode:        codeNotFound,
			wantInvitations: "0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reset(t)

			got := send(t, tt.req)
			if got.status != tt.wantStatus {
				t.Errorf("%s %s = %d %q, want %d", tt.req.method, tt.req.path, got.status, got.body, tt.wantStatus)
			}

			if tt.wantCode != "" && got.errorCode() != tt.wantCode {
				t.Errorf("error code = %q, want %q (body %q)", got.errorCode(), tt.wantCode, got.body)
			}

			if tt.wantBody != "" && !bodyMatches(got.body, tt.wantBody) {
				t.Errorf("body = %q, want %q", got.body, tt.wantBody)
			}

			expectCount(t, "invitations", tt.wantInvitations)
			expectCount(t, "secrets", tt.wantInvitations)
			expectCount(t, "users", "0")

			if got.header.Get("Access-Control-Allow-Origin") == "https://evil.example" || got.header.Get("Access-Control-Allow-Origin") == "*" {
				t.Errorf("a foreign origin was allowed: %v", got.header)
			}

			if got.header.Get("Cache-Control") != "no-store" && (got.status == http.StatusOK || got.status == http.StatusCreated) {
				t.Errorf("Cache-Control = %q, want no-store", got.header.Get("Cache-Control"))
			}
		})
	}
}

// TestFirstRunNeverDisclosesTheSecret checks every response, in every state, for the secret, its hash
// and the invitation's id: the route is open to the world.
//
//nolint:paralleltest // shares one database
func TestFirstRunNeverDisclosesTheSecret(t *testing.T) {
	reset(t)

	forbidden := func(extra ...string) []string {
		return append([]string{
			firstRunSecret, b64([]byte(firstRunSecret)), frSecretHashHex(), strings.ToUpper(frSecretHashHex()),
			b64(mustDecodeHex(t, frSecretHashHex())), "susu_inv_", "invitation_id",
		}, extra...)
	}

	check := func(what string, got reply, extra ...string) {
		t.Helper()

		var builder strings.Builder

		builder.WriteString(got.body)

		for name, values := range got.header {
			builder.WriteString("\n" + name + ": " + strings.Join(values, ","))
		}

		blob := builder.String()

		for _, bad := range forbidden(extra...) {
			if strings.Contains(blob, bad) {
				t.Errorf("%s leaks %q: %s", what, bad, blob)
			}
		}
	}

	// Created & repeat pending.
	check("created", post(t, pathFirstRun, nil, ""))
	id := scalar(t, "SELECT id FROM invitations")
	check("pending", post(t, pathFirstRun, nil, ""), id)

	// Accepted: the invitation's id is as private as the secret.
	registerWith(t, "Admin")
	check("accepted", post(t, pathFirstRun, nil, ""), id, scalar(t, "SELECT id FROM users"))

	// Blocked.
	reset(t)
	seedInvitation(t, idInvitationA, 1)
	check("blocked", post(t, pathFirstRun, nil, ""), idInvitationA)
}

// TestFirstRunConcurrentBootstrapsCreateOneInvitation releases many POST /api/first-run calls at once;
// exactly one returns 201, the rest return 200 pending, and exactly one invitation exists.
//
//nolint:paralleltest // shares one database
func TestFirstRunConcurrentBootstrapsCreateOneInvitation(t *testing.T) {
	const (
		rounds  = 4
		callers = 16
	)

	for round := range rounds {
		reset(t)

		outcomes := make([]reply, callers)
		start := make(chan struct{})

		var wg sync.WaitGroup

		for i := range callers {
			wg.Go(func() {
				<-start

				outcomes[i] = post(t, pathFirstRun, nil, "")
			})
		}

		close(start)
		wg.Wait()

		created := 0

		for _, got := range outcomes {
			switch {
			case got.status == http.StatusCreated && bodyMatches(got.body, frPending):
				created++
			case got.status == http.StatusOK && bodyMatches(got.body, frPending):
			default:
				t.Errorf("round %d: concurrent bootstrap = %d %q, want 201 or 200 pending", round, got.status, got.body)
			}
		}

		if created != 1 {
			t.Errorf("round %d: %d callers got 201 Created, want exactly 1", round, created)
		}

		expectCount(t, "invitations", "1")
		expectCount(t, "invitations WHERE type = 'first_run' AND num_invites = 1", "1")
		expectCount(t, "secrets", "1")
		expectNoOrphanSecrets(t)
	}
}

// TestFirstRunRegistrationIgnoresUnpromotedSecret proves registration never consults FIRST_RUN_SECRET
// directly: before POST /api/first-run creates the row, registration refuses the secret.
//
//nolint:paralleltest // shares one database
func TestFirstRunRegistrationIgnoresUnpromotedSecret(t *testing.T) {
	reset(t)

	beginRegistration(t, firstRunSecret, "Admin").
		expect(t, "begin before bootstrap", http.StatusForbidden, "invalid_invitation")

	expectCount(t, "invitations", "0")
	expectCount(t, "secrets", "0")
	expectCount(t, "users", "0")
	expectCount(t, "credentials", "0")
}

// TestFirstRunRacesARegistration interleaves bootstrap calls with the closing registration: it succeeds
// once, every bootstrap answers 200 pending or 409 accepted, and there is never a second invitation.
//
//nolint:paralleltest // shares one database
func TestFirstRunRacesARegistration(t *testing.T) {
	const (
		rounds   = 3
		checkers = 16
	)

	for round := range rounds {
		reset(t)
		frExpectPending(t, "setup", http.StatusCreated)
		expectCount(t, "invitations", "1")

		options := mustBeginRegistration(t, firstRunSecret, "Racer")
		auth := newAuthenticator()
		body := auth.finishBody(t, options, firstRunSecret, "Racer")

		start := make(chan struct{})
		statuses := make([]reply, checkers)

		var (
			wg     sync.WaitGroup
			finish reply
		)

		wg.Go(func() {
			<-start

			finish = post(t, pathRegisterEnd, body, "")
		})

		for i := range checkers {
			wg.Go(func() {
				<-start

				statuses[i] = post(t, pathFirstRun, nil, "")
			})
		}

		close(start)
		wg.Wait()

		finish.expect(t, "racing finish", http.StatusCreated, "")

		mix := map[string]int{}

		for _, got := range statuses {
			mix[got.body]++

			okPending := got.status == http.StatusOK && bodyMatches(got.body, frPending)
			okAccepted := got.status == http.StatusConflict && bodyMatches(got.body, frAccepted)
			if !okPending && !okAccepted {
				t.Errorf("round %d: racing bootstrap = %d %q, want 200 pending or 409 accepted", round, got.status, got.body)
			}
		}

		t.Logf("round %d: %v", round, mix)

		expectCount(t, "invitations", "1")
		expectCount(t, "users", "1")
		expectCount(t, "credentials", "1")
		frExpectAccepted(t, "after the race")
	}
}

// TestFirstRunSingleUseThroughRegistration proves the same code cannot create a second account.
//
//nolint:paralleltest // shares one database
func TestFirstRunSingleUseThroughRegistration(t *testing.T) {
	reset(t)
	frExpectPending(t, "setup", http.StatusCreated)

	first := mustBeginRegistration(t, firstRunSecret, "First")
	second := mustBeginRegistration(t, firstRunSecret, "Second")

	post(t, pathRegisterEnd, newAuthenticator().finishBody(t, first, firstRunSecret, "First"), "").
		expect(t, "first finish", http.StatusCreated, "")
	frExpectAccepted(t, "after the first account")

	post(t, pathRegisterEnd, newAuthenticator().finishBody(t, second, firstRunSecret, "Second"), "").
		expect(t, "second finish", http.StatusForbidden, "invalid_invitation")
	beginRegistration(t, firstRunSecret, "Third").
		expect(t, "begin after first run", http.StatusForbidden, "invalid_invitation")

	expectCount(t, "users", "1")
	expectCount(t, "credentials", "1")
	expectCount(t, "invitations", "1")
	frExpectAccepted(t, "still accepted")
	expectCount(t, "invitations", "1")
}

// TestFirstRunFailedBootstrapLeavesNothingBehind proves the promotion batch rolls the secret back
// when inserting the invitation row fails.
//
//nolint:paralleltest // shares one database
func TestFirstRunFailedBootstrapLeavesNothingBehind(t *testing.T) {
	reset(t)

	seed(t, "CREATE TRIGGER e2e_first_run_fail BEFORE INSERT ON invitations "+
		"BEGIN SELECT RAISE(ABORT, 'e2e: forced failure after the secret insert'); END")

	got := post(t, pathFirstRun, nil, "")

	seed(t, "DROP TRIGGER e2e_first_run_fail")

	if got.status < http.StatusBadRequest {
		t.Fatalf("bootstrap = %d %s, want a refusal", got.status, got.body)
	}

	expectCount(t, "invitations", "0")
	expectCount(t, "secrets", "0")
	expectNoOrphanSecrets(t)

	frExpectPending(t, "retry without the trigger", http.StatusCreated)
	expectCount(t, "invitations WHERE type = 'first_run'", "1")
	expectCount(t, "secrets", "1")
}

// TestFirstRunSecretHashCollisionIsAConflict proves a secret of another kind already holding the
// configured hash makes bootstrap a clean 409 conflict without creating an invitation.
//
//nolint:paralleltest // shares one database
func TestFirstRunSecretHashCollisionIsAConflict(t *testing.T) {
	reset(t)

	seedSecret(t, "00000000-0000-7000-8000-00000000f201", kindSession, firstRunSecret)

	post(t, pathFirstRun, nil, "").
		expect(t, "bootstrap with a colliding hash", http.StatusConflict, "first_run_blocked")

	expectCount(t, "users", "0")
	expectCount(t, "credentials", "0")
	expectCount(t, "invitations", "0")
	expectCount(t, "secrets", "1")
}
