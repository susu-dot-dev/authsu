package scimreceivers_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// accessRoute is a route and the request that reaches its handler with the store programmed to succeed.
type accessRoute struct {
	name         string
	method       string
	target       string
	body         string
	scope        scope.Scope
	successCode  int
	callsTheGate bool
}

func accessRoutes() []accessRoute {
	create := `{"description":"` + description + `","baseUrl":"` + baseURL + `"}`

	return []accessRoute{
		{opList, http.MethodGet, collection, "", scope.SCIMRead, http.StatusOK, false},
		{opGet, http.MethodGet, itemPath, "", scope.SCIMRead, http.StatusOK, false},
		{opCreate, http.MethodPost, collection, create, scope.SCIMCreate, http.StatusCreated, true},
		{opRemove, http.MethodDelete, itemPath, "", scope.SCIMRevoke, http.StatusOK, true},
	}
}

func programmed(rg *rig) {
	rg.store.list = []store.SCIMReceiverRow{row(receiverID, nil)}
	rg.store.got = row(receiverID, nil)
	rg.store.created = row(newReceiverID, nil)
	rg.store.removed = row(receiverID, nil)
}

// credentialKind is how an actor in the access matrix authenticates.
type credentialKind int

const (
	viaSession credentialKind = iota
	viaKey
	viaToken
	viaNothing
	viaUnknownSession
)

// actor is one caller of the access matrix, as data: who they are, how they authenticate and what that credential
// names. A key or token names every scope, the route's own, a sibling's or nothing, as scopes says.
type actor struct {
	name   string
	via    credentialKind
	userID string
	role   string
	scopes scopesNamed
	// outcome is what every route must answer.
	outcome refusal
}

// scopesNamed is what a key or token names.
type scopesNamed int

const (
	namesEverything scopesNamed = iota
	namesTheRoutes
	namesASibling
	namesNothing
)

// refusal is what an actor's request ends in.
type refusal int

const (
	reaches refusal = iota
	lacksTheScope
	notAnAdmin
	notSignedIn
)

func actors() []actor {
	return []actor{
		{"an administrator's session", viaSession, adminID, roleAdmin, namesEverything, reaches},
		{"an administrator's key naming every scope", viaKey, adminID, roleAdmin, namesEverything, reaches},
		{"an administrator's key naming only the route's scope", viaKey, adminID, roleAdmin, namesTheRoutes, reaches},
		{"an administrator's OAuth token naming the route's scope", viaToken, adminID, roleAdmin, namesTheRoutes, reaches},
		{"an administrator's key naming a sibling's scope", viaKey, adminID, roleAdmin, namesASibling, lacksTheScope},
		{"an administrator's key naming nothing", viaKey, adminID, roleAdmin, namesNothing, lacksTheScope},
		{"a member's session", viaSession, memberID, roleMember, namesEverything, notAnAdmin},
		{"a member's key naming every scope", viaKey, memberID, roleMember, namesEverything, notAnAdmin},
		{"a member's OAuth token naming the route's scope", viaToken, memberID, roleMember, namesTheRoutes, notAnAdmin},
		{"an account whose role differs only in case", viaSession, adminID, "Admin", namesEverything, notAnAdmin},
		{"no credential", viaNothing, "", "", namesEverything, notSignedIn},
		{"a session no session has", viaUnknownSession, "", "", namesEverything, notSignedIn},
	}
}

// requestFor is the actor's request to the route, signed in as the actor is.
func (a actor) requestFor(rg *rig, rt accessRoute) request {
	req := request{method: rt.method, target: rt.target, body: rt.body}

	switch a.via {
	case viaSession:
		req.cookies = []*http.Cookie{rg.signIn(a.userID, a.role)}
	case viaKey:
		req.authorization = rg.signInKey(a.userID, a.role, a.scopes.list(rt.scope))
	case viaToken:
		req.authorization = rg.signInToken(a.userID, a.role, strings.Join(a.scopes.list(rt.scope), " "))
	case viaUnknownSession:
		req.cookies = []*http.Cookie{sessionCookie("susu_ses_" + sessionBody)}
	case viaNothing:
	}

	return req
}

// list is the scopes a credential names for the route.
func (n scopesNamed) list(route scope.Scope) scope.List {
	switch n {
	case namesTheRoutes:
		return scope.List{string(route)}
	case namesASibling:
		return scope.List{wrongScope(route)}
	case namesNothing:
		return scope.List{}
	case namesEverything:
	}

	return scope.List{scope.DefaultAdmin}
}

// wrongScope is a scope that is not the one given, of the same family, so a key that names a sibling does not
// reach the route.
func wrongScope(not scope.Scope) string {
	if not == scope.SCIMRead {
		return string(scope.SCIMCreate)
	}

	return string(scope.SCIMRead)
}

// want is the status, the exact body and the logged code of the refusal for the route.
func (r refusal) want(rt accessRoute) (int, string, string) {
	switch r {
	case lacksTheScope:
		return http.StatusForbidden,
			errorBody("insufficient_scope", "this credential lacks the scope "+string(rt.scope)), "insufficient_scope"
	case notAnAdmin:
		return http.StatusForbidden, bodyForbidden, codeForbidden
	case notSignedIn:
		return http.StatusUnauthorized, bodyUnauthenticated, "unauthenticated"
	case reaches:
	}

	return rt.successCode, "", ""
}

// TestAccess: every route is for an administrator with a live credential that names its scope, whatever the
// credential is, and a request that is refused before the gate costs no approval and reaches no store.
func TestAccess(t *testing.T) {
	t.Parallel()

	for _, rt := range accessRoutes() {
		for _, who := range actors() {
			t.Run(rt.name+"/"+who.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				programmed(rg)

				rec := rg.do(who.requestFor(rg, rt))
				status, body, logged := who.outcome.want(rt)

				if rec.Code != status || (body != "" && rec.Body.String() != body) {
					t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), status, body)
				}

				wantLogged(t, rg, logged)

				if who.outcome == reaches {
					wantReached(t, rg)

					return
				}

				if got := rg.store.callsOf(); len(got) != 0 {
					t.Errorf("the store was reached by a refused request: %+v", got)
				}

				wantNoApprovals(t, rg)
			})
		}
	}
}

// wantReached is that the request got as far as the store, once.
func wantReached(t *testing.T, rg *rig) {
	t.Helper()

	if got := len(rg.store.callsOf()); got != 1 {
		t.Errorf("store calls = %d, want 1", got)
	}
}
