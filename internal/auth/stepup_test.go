package auth_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	probeRoute  = "GET /probe"
	probeAction = "probe"
	stepUpPath  = "/probe"
	existing    = "00000000-0000-7000-8000-0000000000e0"
)

// probeSubject is what the probe route's approval covers.
type probeSubject struct {
	Action string `json:"action"`
	Label  string `json:"label"`
}

// probe is a gated route: what its parse returns, and what its handler was given.
type probe struct {
	// parseErr fails the parse, and subject is what the approval covers.
	parseErr error
	subject  auth.Subject
	// handled is every call the handler ran for, with the value it was given, and events the event each recorded.
	handled []string
	events  []store.Audit
}

func (p *probe) route(access auth.Access) auth.Route {
	gate := auth.WithApproval(
		func(call *auth.Call) (string, auth.Subject, error) {
			return strings.Join(call.Request.Query["v"], ","), p.subject, p.parseErr
		},
		func(call *auth.Call, value string) result.Result[httpapi.Response] {
			p.handled = append(p.handled, value)
			p.events = append(p.events, call.Audit(store.EventKeyCreate))

			return result.Ok(httpapi.JSON(http.StatusOK, map[string]bool{"ok": true}))
		})

	return auth.Route{
		Method: http.MethodGet, Path: stepUpPath, MaxBody: 0, Credential: auth.Authenticated, Access: access,
		Approved: gate,
	}
}

func newProbe() *probe {
	return &probe{subject: probeSubject{Action: probeAction, Label: "a"}}
}

func neededBody(id string) string {
	return `{"error":{"code":"approval_needed","message":"an administrator's approval is needed",` +
		`"data":{"approvalId":"` + id + `"}}}` + "\n"
}

func (r *rig) callProbe(p *probe, access auth.Access, query string) (*httptest.ResponseRecorder, auth.Issued) {
	session := r.session()
	rec := r.serve([]auth.Route{p.route(access)},
		request{target: stepUpPath + query, cookies: []*http.Cookie{sessionCookie(session)}})

	return rec, session
}

// TestGateOutcomes: an approved request is used up and handled; a pending one is reused; none is stored as
// pending; an approval that is gone by the time it is used is treated exactly as having none.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestGateOutcomes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		approvals func(*fakeApprovals)
		status    int
		body      string
		code      string
		created   int
		redeemed  int
		handled   bool
	}{
		{
			name: "an approved approval is used up and handled", status: http.StatusOK, redeemed: 1, handled: true,
			approvals: func(a *fakeApprovals) { a.match, a.found = store.ApprovalMatch{ID: existing, Approved: true}, true },
		},
		{
			name: "a pending approval is reused", status: http.StatusForbidden, body: neededBody(existing),
			approvals: func(a *fakeApprovals) { a.match, a.found = store.ApprovalMatch{ID: existing, Approved: false}, true },
		},
		{
			name: "no approval makes a pending one", status: http.StatusForbidden, body: neededBody(newApprovalID),
			created: 1, approvals: func(a *fakeApprovals) { a.found = false },
		},
		{
			name: "an approval gone when it is used is asked for again", status: http.StatusForbidden,
			body: neededBody(newApprovalID), created: 1, redeemed: 1,
			approvals: func(a *fakeApprovals) {
				a.match, a.found, a.gone = store.ApprovalMatch{ID: existing, Approved: true}, true, true
			},
		},
		{
			name: "approvals that cannot be read", status: http.StatusServiceUnavailable, code: auth.CodeApprovalUnavailable,
			approvals: func(a *fakeApprovals) { a.matchErr = errDB },
		},
		{
			name: "an approval that cannot be used up", status: http.StatusServiceUnavailable,
			code: auth.CodeApprovalUnavailable, redeemed: 1,
			approvals: func(a *fakeApprovals) {
				a.match, a.found, a.redeemErr = store.ApprovalMatch{ID: existing, Approved: true}, true, errDB
			},
		},
		{
			name: "an approval that cannot be stored", status: http.StatusServiceUnavailable,
			code: auth.CodeApprovalUnavailable, created: 1,
			approvals: func(a *fakeApprovals) { a.found, a.createErr = false, store.ErrConflict },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg, p := newRig(t), newProbe()
			tc.approvals(rg.approvals)

			rec, _ := rg.callProbe(p, auth.Open(), "?v=x")

			if rec.Code != tc.status {
				t.Fatalf("status = %d %s, want %d", rec.Code, rec.Body.String(), tc.status)
			}

			if tc.body != "" && rec.Body.String() != tc.body {
				t.Errorf("body = %s, want %s", rec.Body.String(), tc.body)
			}

			if tc.code != "" && !strings.Contains(rec.Body.String(), `"code":"`+tc.code+`"`) {
				t.Errorf("body = %s, want the code %s", rec.Body.String(), tc.code)
			}

			if len(rg.approvals.created) != tc.created || len(rg.approvals.redeemed) != tc.redeemed {
				t.Errorf("created %d and used %d approvals, want %d and %d",
					len(rg.approvals.created), len(rg.approvals.redeemed), tc.created, tc.redeemed)
			}

			if (len(p.handled) == 1) != tc.handled {
				t.Errorf("handler ran %d times, want it to run = %t", len(p.handled), tc.handled)
			}
		})
	}
}

// TestGateHandsTheHandlerWhatTheParseReturned: the handler gets the parsed value, the approval it ran under is on
// the call, and every event it records names that approval.
func TestGateHandsTheHandlerWhatTheParseReturned(t *testing.T) {
	t.Parallel()

	rg, p := newRig(t), newProbe()
	rg.approvals.match, rg.approvals.found = store.ApprovalMatch{ID: existing, Approved: true}, true

	rg.callProbe(p, auth.Open(), "?v=hello")

	if len(p.handled) != 1 || p.handled[0] != "hello" || p.events[0].ApprovalID != existing {
		t.Errorf("handled %v with events %+v, want the parsed value under the approval, named in the event",
			p.handled, p.events)
	}
}

// TestGateUsesUpTheApprovalBeforeTheHandlerRuns: the redemption names the approval, its owner, the hash looked up
// and the instant.
func TestGateUsesUpTheApprovalBeforeTheHandlerRuns(t *testing.T) {
	t.Parallel()

	rg, p := newRig(t), newProbe()
	rg.approvals.match, rg.approvals.found = store.ApprovalMatch{ID: existing, Approved: true}, true

	rg.callProbe(p, auth.Open(), "")

	if len(rg.approvals.redeemed) != 1 || len(rg.approvals.hashes) != 1 {
		t.Fatalf("redeemed %d, looked up %d, want 1 and 1", len(rg.approvals.redeemed), len(rg.approvals.hashes))
	}

	got := rg.approvals.redeemed[0]

	if got.ID != existing || got.UserID != userID || !got.At.Equal(rg.now) ||
		!bytes.Equal(got.RequestHash.Bytes(), rg.approvals.hashes[0]) {
		t.Errorf("redeemed %+v, want the approval found, its owner, the instant and the hash looked up", got)
	}
}

// TestGateRecordsTheUseWithTheCredentialThatPresentedIt: the use is an event of the caller, made with the
// credential that presented the approval, which may be another than the one that asked for it.
func TestGateRecordsTheUseWithTheCredentialThatPresentedIt(t *testing.T) {
	t.Parallel()

	rg, p := newRig(t), newProbe()
	rg.approvals.match, rg.approvals.found = store.ApprovalMatch{ID: existing, Approved: true}, true

	_, session := rg.callProbe(p, auth.Open(), "")

	audit := rg.approvals.redeemed[0].Audit

	if audit.Type != store.EventApprovalUse || audit.CredentialKind != auth.KindSession ||
		audit.SecretID != session.ID || audit.UserID != userID {
		t.Errorf("audit = %+v, want an approval.use of the caller with the session that presented it", audit)
	}
}

// TestGateHashesTheBytesTheConsentPageShows: the stored details are the canonical JSON of the subject, and the hash
// that is looked up and stored is the hash of the administrator, the route from the declaration and those details.
func TestGateHashesTheBytesTheConsentPageShows(t *testing.T) {
	t.Parallel()

	rg, p := newRig(t), newProbe()
	p.subject = probeSubject{Action: "probe <&>", Label: `"quoted"`}

	rg.callProbe(p, auth.Open(), "")

	if len(rg.approvals.created) != 1 {
		t.Fatalf("created %d approvals, want 1", len(rg.approvals.created))
	}

	made := rg.approvals.created[0]
	wantDetails := `{"action":"probe <&>","label":"\"quoted\""}`

	route, err := input.ParseApprovalRoute(probeRoute)
	if err != nil {
		t.Fatal(err)
	}

	details, err := input.ParseApprovalDetails(wantDetails)
	if err != nil {
		t.Fatal(err)
	}

	want := input.HashRequest(userID, route, details)

	if made.Details.String() != wantDetails || made.Route != route || made.RequestHash != want ||
		!bytes.Equal(rg.approvals.hashes[0], want.Bytes()) {
		t.Errorf("approval = %+v, want the encoded subject, the declared route and its hash, looked up and stored",
			made)
	}
}

// TestGateStoresTheApprovalOfTheCaller: the pending approval is the caller's, new, made at the instant.
func TestGateStoresTheApprovalOfTheCaller(t *testing.T) {
	t.Parallel()

	rg, p := newRig(t), newProbe()

	rg.callProbe(p, auth.Open(), "")

	if len(rg.approvals.created) != 1 {
		t.Fatalf("created %d approvals, want 1", len(rg.approvals.created))
	}

	made := rg.approvals.created[0]

	if made.ID != newApprovalID || made.UserID != userID || !made.CreatedAt.Equal(rg.now) || made.SealingKey.Present() {
		t.Errorf("approval = %+v, want the caller's, new, at the instant, with no sealing key", made)
	}
}

// TestGateRecordsTheRequestWithTheCredentialThatAsked: the create event names the credential that asked and targets
// the approval; it is not yet authorised by one.
func TestGateRecordsTheRequestWithTheCredentialThatAsked(t *testing.T) {
	t.Parallel()

	rg, p := newRig(t), newProbe()

	_, session := rg.callProbe(p, auth.Open(), "")

	audit := rg.approvals.created[0].Audit

	if audit.Type != store.EventApprovalCreate || audit.CredentialKind != auth.KindSession ||
		audit.SecretID != session.ID || audit.TargetID != newApprovalID || audit.ApprovalID != "" {
		t.Errorf("audit = %+v, want an approval.create made with the session that asked, targeting the approval", audit)
	}
}

// TestGateDiffersByEverythingTheHashBinds: the same request finds the same hash, and another administrator, route
// or subject does not.
func TestGateDiffersByEverythingTheHashBinds(t *testing.T) {
	t.Parallel()

	hashOf := func(subject auth.Subject, mutate func(*rig)) string {
		rg, p := newRig(t), newProbe()
		p.subject = subject

		if mutate != nil {
			mutate(rg)
		}

		rg.callProbe(p, auth.Open(), "")

		return string(rg.approvals.hashes[0])
	}

	same := hashOf(probeSubject{Action: probeAction, Label: "a"}, nil)

	cases := []struct {
		name    string
		subject auth.Subject
		mutate  func(*rig)
		want    bool
	}{
		{"the same request", probeSubject{Action: probeAction, Label: "a"}, nil, true},
		{"another value", probeSubject{Action: probeAction, Label: "b"}, nil, false},
		{"another field", map[string]string{"action": "probe"}, nil, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := hashOf(tc.subject, tc.mutate) == same; got != tc.want {
				t.Errorf("hash equals the first request's = %t, want %t", got, tc.want)
			}
		})
	}
}

// TestGateRefusesBeforeAnythingIsAsked: the credential and access are judged first, and a parse refusal is the
// client's 400, with no approval looked up, made or used.
func TestGateRefusesBeforeAnythingIsAsked(t *testing.T) {
	t.Parallel()

	t.Run("a parse refusal", func(t *testing.T) {
		t.Parallel()

		rg, p := newRig(t), newProbe()
		p.parseErr = apierr.New(apierr.BadRequest, "invalid_thing", "bad")

		rec, _ := rg.callProbe(p, auth.Open(), "")

		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_thing") {
			t.Errorf("response = %d %s, want the parser's 400", rec.Code, rec.Body.String())
		}

		wantUntouched(t, rg, p)
	})

	t.Run("a caller the access refuses", func(t *testing.T) {
		t.Parallel()

		rg, p := newRig(t), newProbe()
		member := rg.sessionFor(auth.RoleMember)

		rec := rg.serve([]auth.Route{p.route(auth.Open().Admin())},
			request{target: stepUpPath, cookies: []*http.Cookie{sessionCookie(member)}})

		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "approval") {
			t.Errorf("response = %d %s, want the access refusal before any approval", rec.Code, rec.Body.String())
		}

		wantUntouched(t, rg, p)
	})

	t.Run("no credential", func(t *testing.T) {
		t.Parallel()

		rg, p := newRig(t), newProbe()

		rec := rg.serve([]auth.Route{p.route(auth.Open())}, request{target: stepUpPath})

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}

		wantUntouched(t, rg, p)
	})
}

func wantUntouched(t *testing.T, rg *rig, p *probe) {
	t.Helper()

	a := rg.approvals

	if len(a.hashes) != 0 || len(a.created) != 0 || len(a.redeemed) != 0 || len(p.handled) != 0 {
		t.Errorf("looked up %d, created %d, used %d approvals and ran the handler %d times, want none",
			len(a.hashes), len(a.created), len(a.redeemed), len(p.handled))
	}
}

// TestGateRefusesWhatTheServerWroteWrong: a route pattern, or a subject, that the approval's parsers refuse is the
// service's defect and never a 400 that blames the client, and nothing is looked up.
func TestGateRefusesWhatTheServerWroteWrong(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		subject auth.Subject
		path    string
	}{
		{"a subject that cannot be encoded", make(chan int), stepUpPath},
		{"a subject that is not an object", []string{"a"}, stepUpPath},
		{"a subject too large to store", map[string]string{"a": strings.Repeat("a", input.MaxApprovalDetailsBytes)},
			stepUpPath},
		{"a route pattern too long to store", probeSubject{}, "/" + strings.Repeat("a", input.MaxApprovalRouteBytes)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rg, p := newRig(t), newProbe()
			p.subject = tc.subject

			route := p.route(auth.Open())
			route.Path = tc.path

			session := rg.session()
			rec := rg.serve([]auth.Route{route},
				request{target: tc.path, cookies: []*http.Cookie{sessionCookie(session)}})

			const bare = `{"error":{"code":"internal","message":"internal error"}}` + "\n"

			if rec.Code != http.StatusInternalServerError || rec.Body.String() != bare {
				t.Errorf("response = %d %s, want a bare 500", rec.Code, rec.Body.String())
			}

			wantUntouched(t, rg, p)
		})
	}
}

// TestGatedRouteDeclarationsAreExclusive: a route has a plain handler or an approved one, and only an authenticated
// route may be gated.
func TestGatedRouteDeclarationsAreExclusive(t *testing.T) {
	t.Parallel()

	gated := newProbe().route(auth.Open())

	cases := []struct {
		name   string
		change func(*auth.Route)
		want   string
	}{
		{"neither", func(r *auth.Route) { r.Approved = nil }, "Handle is nil"},
		{"both", func(r *auth.Route) {
			r.Handle = func(*auth.Call) result.Result[httpapi.Response] { return result.Ok(httpapi.Response{}) }
		}, "Handle or Approved, not both"},
		{"an open route", func(r *auth.Route) { r.Credential, r.Access = auth.None, auth.Access{} },
			"Approved is for an Authenticated"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			route := gated
			tc.change(&route)

			defer func() {
				if message, _ := recover().(string); !strings.Contains(message, tc.want) {
					t.Errorf("panic = %q, want it to say %q", message, tc.want)
				}
			}()

			auth.Handler([]auth.Route{route}, newRig(t).deps())

			t.Error("Handler did not panic")
		})
	}
}

// TestHandlerRequiresTheStepUpDependencies: there is no degraded mode, so a missing collaborator is found when the
// routes are built.
func TestHandlerRequiresTheStepUpDependencies(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*auth.Deps){
		"StepUp.Approvals": func(d *auth.Deps) { d.StepUp.Approvals = nil },
		"StepUp.NewID":     func(d *auth.Deps) { d.StepUp.NewID = nil },
	}

	for name, without := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			deps := newRig(t).deps()
			without(&deps)

			defer func() {
				if message, _ := recover().(string); !strings.Contains(message, name+" is required") {
					t.Errorf("panic = %q, want it to name Deps.%s", message, name)
				}
			}()

			auth.Handler(nil, deps)

			t.Error("Handler did not panic")
		})
	}
}

// TestAPlainRouteHasNoApproval: a route that is not gated carries no approval, so its events name none.
func TestAPlainRouteHasNoApproval(t *testing.T) {
	t.Parallel()

	rg := newRig(t)

	var event store.Audit

	route := auth.Route{
		Method: http.MethodGet, Path: stepUpPath, Credential: auth.Authenticated, Access: auth.Open(),
		Handle: func(c *auth.Call) result.Result[httpapi.Response] {
			event = c.Audit(store.EventKeyCreate)

			return result.Ok(httpapi.JSON(http.StatusOK, map[string]bool{"ok": true}))
		},
	}

	session := rg.session()
	rg.serve([]auth.Route{route}, request{target: stepUpPath, cookies: []*http.Cookie{sessionCookie(session)}})

	if event.Type != store.EventKeyCreate || event.ApprovalID != "" {
		t.Errorf("event = %+v, want one that names no approval", event)
	}
}
