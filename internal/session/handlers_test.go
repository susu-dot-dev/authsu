package session_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/session"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const formType = "application/x-www-form-urlencoded"

// clearedCookie matches the cookie it replaces (a browser only replaces the same
// name, path and domain) and has no Domain, which the __Host- prefix forbids.
const clearedCookie = "__Host-session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"

func wantNoCookies(t *testing.T, headers http.Header) {
	t.Helper()

	if got := headers.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("Set-Cookie = %q, want none", got)
	}
}

type present struct {
	name string
	// key presents an API key; otherwise a session.
	key bool
}

func presenters() []present {
	return []present{
		{name: "session", key: false},
		{name: "API key", key: true},
	}
}

func (r *rig) secretFor(p present, role string, expiresAt time.Time) (request, string) {
	r.t.Helper()

	if p.key {
		token, id := r.liveKey(role, "", expiresAt)

		return request{authorization: []string{bearer(token)}}, id
	}

	cookie, id := r.activeSession(userID, role, expiresAt)

	return request{cookies: []*http.Cookie{cookie}}, id
}

// TestLogout: either a session or an API key ends the secret it presents, and the cookie is cleared.
func TestLogout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		role string
		// contentType is sent as it is; "" is application/json.
		contentType string
		body        string
	}{
		{name: "administrator", role: roleAdmin, contentType: "", body: ""},
		{name: "member", role: roleMember, contentType: "", body: ""},
		{name: "a body is ignored", role: roleMember, contentType: "", body: `{"anything":true}`},
		{name: "json with a charset", role: roleMember, contentType: "application/json; charset=utf-8", body: ""},
	}

	for _, p := range presenters() {
		for _, tt := range tests {
			t.Run(p.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				rig := newRig(t)
				req, id := rig.secretFor(p, tt.role, rig.authNow.Add(time.Hour))
				req.method, req.target, req.contentType, req.body = http.MethodPost, session.PathLogout, tt.contentType, tt.body

				rec := rig.serve(req)

				if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
					t.Errorf("response = %d %q, want 204 with no body", rec.Code, rec.Body.String())
				}

				if got := rec.Header().Values("Set-Cookie"); !slices.Equal(got, []string{clearedCookie}) {
					t.Errorf("Set-Cookie = %q, want %q", got, clearedCookie)
				}

				wantRevokes := []revokeCall{{userID: userID, id: id, now: rig.logoutNow}}
				if got := withoutAudits(rig.store.calls); !slices.Equal(got, wantRevokes) {
					t.Errorf("revocations = %v, want %v", got, wantRevokes)
				}

				if len(rig.logged) != 0 {
					t.Errorf("logged %v, want nothing", rig.logged)
				}
			})
		}
	}
}

// TestLogoutByAnAgentsKeyEndsThatKey: an agent's key speaks for its owner, and logging out revokes that key.
func TestLogoutByAnAgentsKeyEndsThatKey(t *testing.T) {
	t.Parallel()

	rig := newRig(t)
	token, id := rig.liveKey(roleMember, "00000000-0000-7000-8000-0000000000a1", rig.authNow.Add(time.Hour))

	rec := rig.serve(request{
		method: http.MethodPost, target: session.PathLogout, authorization: []string{bearer(token)},
	})

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d (%s), want 204", rec.Code, rec.Body)
	}

	wantRevokes := []revokeCall{{userID: userID, id: id, now: rig.logoutNow}}
	if got := withoutAudits(rig.store.calls); !slices.Equal(got, wantRevokes) {
		t.Errorf("revocations = %v, want %v", got, wantRevokes)
	}
}

type logoutOutcome struct {
	name        string
	revoked     bool
	err         error
	wantStatus  int
	wantBody    string
	wantCode    string
	wantCause   error
	wantCookies bool
}

func checkLogoutOutcome(t *testing.T, p present, tt logoutOutcome) {
	t.Helper()

	rig := newRig(t)
	rig.store.revoked, rig.store.err = tt.revoked, tt.err
	req, id := rig.secretFor(p, roleMember, rig.authNow.Add(time.Hour))
	req.method, req.target = http.MethodPost, session.PathLogout

	rec := rig.serve(req)

	if rec.Code != tt.wantStatus || rec.Body.String() != tt.wantBody {
		t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), tt.wantStatus, tt.wantBody)
	}

	wantRevokes := []revokeCall{{userID: userID, id: id, now: rig.logoutNow}}
	if got := withoutAudits(rig.store.calls); !slices.Equal(got, wantRevokes) {
		t.Errorf("revocations = %v, want %v", got, wantRevokes)
	}

	if tt.wantCookies {
		if got := rec.Header().Values("Set-Cookie"); !slices.Equal(got, []string{clearedCookie}) {
			t.Errorf("Set-Cookie = %q, want %q", got, clearedCookie)
		}

		return
	}

	wantNoCookies(t, rec.Header())

	if len(rig.logged) != 1 {
		t.Fatalf("logged %d errors, want 1: %v", len(rig.logged), rig.logged)
	}

	if rig.logged[0].Code != tt.wantCode {
		t.Errorf("logged code = %q, want %q", rig.logged[0].Code, tt.wantCode)
	}

	if tt.wantCause != nil && !strings.Contains(rig.logged[0].Error(), tt.wantCause.Error()) {
		t.Errorf("logged error %q does not carry the cause %q", rig.logged[0], tt.wantCause)
	}
}

// TestLogoutOutcomes: no failure clears the cookie or leaks a cause.
func TestLogoutOutcomes(t *testing.T) {
	t.Parallel()

	tests := []logoutOutcome{
		{name: "revoked", revoked: true, err: nil, wantStatus: http.StatusNoContent, wantBody: "", wantCookies: true},
		{
			// A concurrent request revoked the secret first.
			name: "revoked by a concurrent request", revoked: false, err: nil,
			wantStatus: http.StatusUnauthorized, wantBody: bodyUnauthenticated, wantCode: auth.CodeUnauthenticated,
		},
		{
			name: "database failure", revoked: false,
			err:        apierr.Wrap(errDB, apierr.Unavailable, store.CodeSessionLogoutFailed, unavailableText),
			wantStatus: http.StatusServiceUnavailable, wantBody: bodyLogoutFailed,
			wantCode: store.CodeSessionLogoutFailed, wantCause: errDB,
		},
		{
			name: "malformed result", revoked: false,
			err:        apierr.Wrap(errDB, apierr.Internal, store.CodeSessionLogoutRejected, "internal error"),
			wantStatus: http.StatusInternalServerError, wantBody: bodyInternal,
			wantCode: store.CodeSessionLogoutRejected, wantCause: errDB,
		},
		{
			// An unclassified failure is never shown to the client.
			name: "unclassified failure", revoked: false, err: errPlain,
			wantStatus: http.StatusInternalServerError, wantBody: bodyInternal, wantCode: "internal", wantCause: errPlain,
		},
	}

	for _, p := range presenters() {
		for _, tt := range tests {
			t.Run(p.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				checkLogoutOutcome(t, p, tt)
			})
		}
	}
}

// TestLogoutRaceIsIndistinguishable: losing a race is told exactly what a request without a secret is told.
func TestLogoutRaceIsIndistinguishable(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t)
			rig.store.revoked = false
			req, _ := rig.secretFor(p, roleMember, rig.authNow.Add(time.Hour))
			req.method, req.target = http.MethodPost, session.PathLogout

			raced := rig.serve(req)
			none := rig.serve(request{method: http.MethodPost, target: session.PathLogout})

			if raced.Code != http.StatusUnauthorized || raced.Body.String() != none.Body.String() ||
				raced.Header().Get("Content-Type") != none.Header().Get("Content-Type") ||
				raced.Header().Get("Cache-Control") != none.Header().Get("Cache-Control") {
				t.Errorf("raced = %d %q, no secret = %d %q", raced.Code, raced.Body, none.Code, none.Body)
			}

			wantNoCookies(t, raced.Header())
		})
	}
}

// TestLogoutTwice: the second logout is a plain 401 at the boundary and never reaches the store.
func TestLogoutTwice(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t)
			req, _ := rig.secretFor(p, roleMember, rig.authNow.Add(time.Hour))
			req.method, req.target = http.MethodPost, session.PathLogout

			if got := rig.serve(req).Code; got != http.StatusNoContent {
				t.Fatalf("first logout = %d, want 204", got)
			}

			if got := rig.serve(req).Code; got != http.StatusUnauthorized {
				t.Errorf("second logout = %d, want 401", got)
			}

			if len(rig.store.calls) != 1 {
				t.Errorf("revocations = %d, want 1", len(rig.store.calls))
			}
		})
	}
}

// TestLogoutRevokesOnlyThePresentedSecret: only the presented secret, by id, is ended.
func TestLogoutRevokesOnlyThePresentedSecret(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t)
			other, _ := rig.activeSession(otherUserID, roleAdmin, rig.authNow.Add(time.Hour))
			otherKey, otherKeyID := rig.liveKey(roleMember, "", rig.authNow.Add(time.Hour))
			req, id := rig.secretFor(p, roleMember, rig.authNow.Add(time.Hour))
			req.method, req.target = http.MethodPost, session.PathLogout

			if rec := rig.serve(req); rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", rec.Code)
			}

			if len(rig.store.calls) != 1 || rig.store.calls[0].id != id {
				t.Errorf("revoked %v, want only %s", rig.store.calls, id)
			}

			if _, stillActive := rig.creds.rows[tokenHash(other.Value)]; !stillActive {
				t.Error("another user's session was ended")
			}

			if _, stillActive := rig.creds.rows[tokenHash(otherKey)]; !stillActive && otherKeyID != id {
				t.Error("another key was ended")
			}
		})
	}
}

func refusedRoutes() []struct {
	name           string
	method, target string
} {
	return []struct {
		name           string
		method, target string
	}{
		{name: "logout", method: http.MethodPost, target: session.PathLogout},
	}
}

type refusal struct {
	name       string
	arrange    func(rig *rig) request
	wantStatus int
	wantBody   string
	wantCode   string
	// wantReads is empty when the request was refused before the store was read.
	wantReads []string
}

//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func refusals() []refusal {
	unauthenticated := func(name string, wantReads []string, arrange func(rig *rig) request) refusal {
		return refusal{
			name: name, arrange: arrange, wantStatus: http.StatusUnauthorized, wantBody: bodyUnauthenticated,
			wantCode: auth.CodeUnauthenticated, wantReads: wantReads,
		}
	}
	valid := func(rig *rig) (*http.Cookie, string) {
		cookie, _ := rig.activeSession(userID, roleAdmin, rig.authNow.Add(time.Hour))
		token, _ := rig.liveKey(roleAdmin, "", rig.authNow.Add(time.Hour))

		return cookie, token
	}

	return []refusal{
		unauthenticated("no credential", nil, func(*rig) request { return request{} }),
		unauthenticated("empty cookie", nil, func(*rig) request {
			return request{cookies: []*http.Cookie{requestCookie(auth.CookieName, "")}}
		}),
		unauthenticated("a cookie that is not a token", nil, func(*rig) request {
			return request{cookies: []*http.Cookie{requestCookie(auth.CookieName, "not a token")}}
		}),
		unauthenticated("a session token for no stored session", []string{auth.KindSession}, func(rig *rig) request {
			cookie, id := rig.activeSession(userID, roleAdmin, rig.authNow.Add(time.Hour))
			rig.creds.forget(id)

			return request{cookies: []*http.Cookie{cookie}}
		}),
		unauthenticated("only a cookie of another name", nil, func(rig *rig) request {
			cookie, _ := valid(rig)

			return request{cookies: []*http.Cookie{requestCookie("session", cookie.Value)}}
		}),
		unauthenticated("two session cookies", nil, func(rig *rig) request {
			first, _ := rig.activeSession(userID, roleAdmin, rig.authNow.Add(time.Hour))
			second, _ := rig.activeSession(userID, roleAdmin, rig.authNow.Add(time.Hour))

			return request{cookies: []*http.Cookie{first, second}}
		}),
		unauthenticated("an API key in the cookie", nil, func(rig *rig) request {
			_, token := valid(rig)

			return request{cookies: []*http.Cookie{requestCookie(auth.CookieName, token)}}
		}),
		unauthenticated("a session token as a bearer token", nil, func(rig *rig) request {
			cookie, _ := valid(rig)

			return request{authorization: []string{bearer(cookie.Value)}}
		}),
		unauthenticated("a bearer token that is not a token", nil, func(*rig) request {
			return request{authorization: []string{bearer("not a token")}}
		}),
		unauthenticated("an Authorization header that is not Bearer", nil, func(rig *rig) request {
			_, token := valid(rig)

			return request{authorization: []string{"Basic " + token}}
		}),
		unauthenticated("two Authorization headers", nil, func(rig *rig) request {
			_, token := valid(rig)

			return request{authorization: []string{bearer(token), bearer(token)}}
		}),
		unauthenticated("a cookie and a bearer token", nil, func(rig *rig) request {
			cookie, token := valid(rig)

			return request{cookies: []*http.Cookie{cookie}, authorization: []string{bearer(token)}}
		}),
		unauthenticated("an API key that is not stored", []string{auth.KindAPIKey}, func(rig *rig) request {
			token, id := rig.liveKey(roleAdmin, "", rig.authNow.Add(time.Hour))
			rig.creds.forget(id)

			return request{authorization: []string{bearer(token)}}
		}),
		{
			name: "the credential store fails",
			arrange: func(rig *rig) request {
				cookie, _ := rig.activeSession(userID, roleAdmin, rig.authNow.Add(time.Hour))
				rig.creds.err = apierr.Wrap(errDB, apierr.Unavailable, store.CodeSessionVerifyFailed, unavailableText)

				return request{cookies: []*http.Cookie{cookie}}
			},
			wantStatus: http.StatusServiceUnavailable, wantBody: bodyVerifyFailed, wantCode: store.CodeSessionVerifyFailed,
			wantReads: []string{auth.KindSession},
		},
		{
			name: "the credential store fails for an API key",
			arrange: func(rig *rig) request {
				token, _ := rig.liveKey(roleAdmin, "", rig.authNow.Add(time.Hour))
				rig.creds.err = apierr.Wrap(errDB, apierr.Unavailable, store.CodeSessionVerifyFailed, unavailableText)

				return request{authorization: []string{bearer(token)}}
			},
			wantStatus: http.StatusServiceUnavailable, wantBody: bodyVerifyFailed, wantCode: store.CodeSessionVerifyFailed,
			wantReads: []string{auth.KindAPIKey},
		},
	}
}

// TestRefusedRequests: a boundary refusal never reaches either route, writes nothing and touches no cookie.
func TestRefusedRequests(t *testing.T) {
	t.Parallel()

	for _, route := range refusedRoutes() {
		for _, sit := range refusals() {
			t.Run(route.name+"/"+sit.name, func(t *testing.T) {
				t.Parallel()

				rig := newRig(t)
				req := sit.arrange(rig)
				req.method, req.target = route.method, route.target

				rec := rig.serve(req)

				if rec.Code != sit.wantStatus || rec.Body.String() != sit.wantBody {
					t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), sit.wantStatus, sit.wantBody)
				}

				wantNoCookies(t, rec.Header())

				if len(rig.store.calls) != 0 {
					t.Errorf("a refused request wrote: %v", rig.store.calls)
				}

				reads := make([]string, 0, len(rig.creds.calls))
				for _, call := range rig.creds.calls {
					reads = append(reads, call.kind)
				}

				if !slices.Equal(reads, sit.wantReads) {
					t.Errorf("credential reads = %v, want %v", reads, sit.wantReads)
				}

				if len(rig.logged) != 1 || rig.logged[0].Code != sit.wantCode {
					t.Errorf("logged = %v, want one %q", rig.logged, sit.wantCode)
				}
			})
		}
	}
}

// TestUnconfiguredDeploymentStillServes: resolving a secret needs no deployment configuration.
func TestUnconfiguredDeploymentStillServes(t *testing.T) {
	t.Parallel()

	rig := newRig(t)
	cookie, _ := rig.activeSession(userID, roleAdmin, rig.authNow.Add(time.Hour))

	rec := rig.serve(request{
		method: http.MethodPost, target: session.PathLogout, cookies: []*http.Cookie{cookie},
	})

	if rec.Code != http.StatusNoContent {
		t.Errorf("status = %d (%s), want 204", rec.Code, rec.Body)
	}
}

// TestHTTPContract: the method, content type and body size are decided before any
// credential is read.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestHTTPContract(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		req        request
		wantStatus int
		wantAllow  string
	}{
		{
			name:       "GET on logout",
			req:        request{method: http.MethodGet, target: session.PathLogout},
			wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost,
		},
		{
			name:       "the route that was removed",
			req:        request{method: http.MethodGet, target: "/api/session"},
			wantStatus: http.StatusNotFound, wantAllow: "",
		},
		{
			name:       "DELETE on logout",
			req:        request{method: http.MethodDelete, target: session.PathLogout},
			wantStatus: http.StatusMethodNotAllowed, wantAllow: http.MethodPost,
		},
		{
			name:       "logout without a content type",
			req:        request{method: http.MethodPost, target: session.PathLogout, contentType: "-"},
			wantStatus: http.StatusUnsupportedMediaType, wantAllow: "",
		},
		{
			name:       "logout as a form",
			req:        request{method: http.MethodPost, target: session.PathLogout, contentType: formType},
			wantStatus: http.StatusUnsupportedMediaType, wantAllow: "",
		},
		{
			name: "logout with a body over the limit",
			req: request{
				method: http.MethodPost, target: session.PathLogout,
				body: strings.Repeat("x", httpapi.DefaultMaxBody+1),
			},
			wantStatus: http.StatusRequestEntityTooLarge, wantAllow: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rig := newRig(t)
			cookie, _ := rig.activeSession(userID, roleAdmin, rig.authNow.Add(time.Hour))
			tt.req.cookies = []*http.Cookie{cookie}

			rec := rig.serve(tt.req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d (%s)", rec.Code, tt.wantStatus, rec.Body.String())
			}

			if got := rec.Header().Get("Allow"); got != tt.wantAllow {
				t.Errorf("Allow = %q, want %q", got, tt.wantAllow)
			}

			wantNoCookies(t, rec.Header())

			if len(rig.store.calls) != 0 || len(rig.creds.calls) != 0 {
				t.Errorf("a refused request touched the database: revokes %v, reads %v", rig.store.calls, rig.creds.calls)
			}
		})
	}
}

// TestLogoutRecordsItsEvent: the event that goes in the revoking batch names the account and the
// secret it ended, with the caller as seen at the edge and nothing a client chose beyond the capped
// user agent. The body and the cookie value never reach it.
func TestLogoutRecordsItsEvent(t *testing.T) {
	t.Parallel()

	rig := newRig(t)
	req, id := rig.secretFor(presenters()[0], roleMember, rig.authNow.Add(time.Hour))
	req.method, req.target = http.MethodPost, session.PathLogout
	req.body = `{"secret":"do-not-store"}`
	req.remote = "203.0.113.9"
	req.headers = map[string]string{"User-Agent": "TestAgent/1.0", "Cf-Ray": "8a1b2c3d4e5f-AMS"}
	req.edge = map[string]string{httpapi.EdgeCountry: "NL", httpapi.EdgeColo: "AMS", httpapi.EdgeTLSVersion: "TLSv1.3"}

	rec := rig.serve(req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}

	if len(rig.store.calls) != 1 {
		t.Fatalf("revocations = %d, want 1", len(rig.store.calls))
	}

	got := rig.store.calls[0].audit
	want := store.Audit{
		Type: store.EventSessionRevoke, UserID: userID,
		CredentialKind: auth.KindSession, SecretID: id, TargetID: id,
		Client: input.ParseClient(input.ClientFacts{
			IP: "203.0.113.9", UserAgent: "TestAgent/1.0", Ray: "8a1b2c3d4e5f-AMS", Country: "NL",
			Detail: map[string]string{httpapi.EdgeColo: "AMS", httpapi.EdgeTLSVersion: "TLSv1.3"},
		}),
	}

	if got != want {
		t.Errorf("event = %+v, want %+v", got, want)
	}

	// The event is dated by the write it is attached to, which the logout takes at the request's instant.
	if at := rig.store.calls[0].now; !at.Equal(rig.logoutNow) {
		t.Errorf("revoked at %v, want %v", at, rig.logoutNow)
	}

	for _, field := range []string{got.TargetID, got.Client.UserAgent(), got.Client.Detail()} {
		if strings.Contains(field, "do-not-store") || strings.Contains(field, req.cookies[0].Value) {
			t.Errorf("event field %q carries request data", field)
		}
	}
}
