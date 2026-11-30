//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package agents_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/agents"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file is the impersonation half of the agent routes
// (docs/permissions_design.md, "Acting as one of your agents"): a user's
// credential that names one of the user's agents in X-Susu-Impersonate is that
// agent in every decision. The agent routes decide the reach of a list and a
// read, where a create lands and with what lists, and who the creator is, so each
// must read the principal as the agent when it is impersonating, whatever kind of
// credential presented the header. A grant is the dangerous one: the routes
// branch on its kind first, because a grant is a first-party app that manages
// sandboxes, which an agent is not.

// Who a test impersonates. Each is an agent of user A held by the fake
// credential store.
const (
	// actOrdinary is an ordinary agent that holds the agent scopes.
	actOrdinary = agentA1
	// actSandboxed is the agent of sandboxMine that holds the agent scopes.
	actSandboxed = agentInMine1
	// actNarrow is an ordinary agent that holds only agent:read.
	actNarrow = agentA3
	// actManager is an ordinary agent that holds the scopes to rename and revoke,
	// so only the rule that agents may not is left to refuse it.
	actManager = "00000000-0000-7000-8000-0000000007e2"
	// actEmpty is an ordinary agent whose list is empty.
	actEmpty = "00000000-0000-7000-8000-0000000007e1"

	// malformedAgentID is a header value that is not an id.
	malformedAgentID = "garbled"
)

// impersonationRig is a sandbox rig whose credential store knows the agents a
// user's credential may act as.
func impersonationRig(t *testing.T) *rig {
	t.Helper()

	rg := sandboxRig(t)

	rg.seed(userA, stored(agentA3, "narrow", 150, nil), stored(actEmpty, "empty", 160, nil),
		stored(actManager, "manager", 170, nil))
	rg.store.agent3Scopes(agentA3, scope.List{agentRead}.JSON())

	hold := func(id, scopes, sandbox string) {
		rg.creds.impersonable[id] = fakeImpersonable{
			owner: userA, row: store.ImpersonatedAgent{ID: id, Scopes: scopes, SandboxID: sandbox},
		}
	}

	both := scope.List{agentRead, agentCreate}.JSON()

	hold(actOrdinary, both, "")
	hold(actManager, scope.List{agentRead, "agent:update", "agent:revoke"}.JSON(), "")
	hold(actSandboxed, both, sandboxMine)
	hold(agentInSecond, both, sandboxSecond)
	hold(actNarrow, scope.List{agentRead}.JSON(), "")
	hold(actEmpty, scope.List{}.JSON(), "")
	// An agent of another user is held too, so the owner check is what refuses it.
	rg.creds.impersonable[agentB1] = fakeImpersonable{
		owner: userB, row: store.ImpersonatedAgent{ID: agentB1, Scopes: both},
	}

	return rg
}

// agent3Scopes sets the stored scopes of an agent, so the rows the routes read
// back match the credential store's.
func (f *fakeStore) agent3Scopes(id, scopes string) {
	for at := range f.rows {
		if f.rows[at].agent.ID == id {
			f.rows[at].agent.Scopes = scopes
		}
	}
}

// presenter is a way a user's credential is presented, and so a way to send the
// impersonation header.
type presenter struct {
	name string
	// header returns the Authorization value, or "" for a session.
	header func(*rig, scope.List) string
	// cookie is whether the credential is a session cookie.
	cookie bool
	// grant is whether it is an OAuth grant.
	grant bool
	// scope is the credential's list; for a grant the access token's scope text.
	list scope.List
}

// presenters are the three credentials that may impersonate. Each holds both
// agent scopes, so what refuses a request is the agent's own list and reach.
func presenters() []presenter {
	return []presenter{
		{name: "a session", cookie: true, list: scope.List{scope.DefaultSession}},
		{name: "a user's key", list: scope.List{agentRead, agentCreate, "agent:update", "agent:revoke"}, header: func(rg *rig, l scope.List) string {
			return rg.signInKey(keySpec{owner: userA, role: roleMember, scope: l})
		}},
		{name: "an OAuth grant", grant: true, list: scope.List{agentRead, agentCreate}, header: func(rg *rig, l scope.List) string {
			return rg.signInGrant(grantSpec{scope: "profile " + joinNames(l), agentScopes: agentGrantList()})
		}},
	}
}

func joinNames(l scope.List) string { return strings.Join(l, " ") }

// actAs sends method target with body, presented as p and naming agent in the
// impersonation header. A create carries a publicKey unless the body names one,
// and a session needs none but sends one anyway: the impersonating session is an
// agent and must seal.
func (p presenter) actAs(rg *rig, agent, method, target, body string) *httptest.ResponseRecorder {
	rg.t.Helper()

	if method == http.MethodPost && target == collection {
		body = withPublicKey(body)
	}

	req := request{method: method, target: target, body: body, impersonate: []string{agent}}

	if p.cookie {
		req.cookies = []*http.Cookie{rg.signIn(userA, roleMember)}
	} else {
		req.authorization = p.header(rg, p.list)
	}

	return rg.serve(req)
}

// TestImpersonatedListAndGetReachOnlyTheAgents: acting as an agent, a list and a
// read reach what that agent's own key would reach and nothing the credential's
// kind alone would: an ordinary agent reaches only ordinary agents, an agent of a
// sandbox only its sandbox's, whichever of the three credentials names it. A
// grant's administered-sandbox reach in particular must not apply: that is the
// first-party app's, and the agent is not the app.
func TestImpersonatedListAndGetReachOnlyTheAgents(t *testing.T) {
	t.Parallel()

	ordinary := []string{agentA3, agentA2, agentA1, actEmpty, actManager}
	slices.Sort(ordinary)
	slices.Reverse(ordinary)

	tests := []struct {
		name  string
		agent string
		// list is the ids a list shows, newest first.
		list []string
		// visible and hidden are agents a read finds and does not find.
		visible, hidden []string
	}{
		{
			name: "an ordinary agent sees only ordinary agents", agent: actOrdinary, list: ordinary,
			visible: []string{agentA1, agentA2}, hidden: []string{agentInMine1, agentInSecond, agentB1},
		},
		{
			name: "an agent of a sandbox sees only its sandbox", agent: actSandboxed, list: []string{agentInMine2, agentInMine1},
			visible: []string{agentInMine1, agentInMine2}, hidden: []string{agentA1, agentInSecond, agentB1},
		},
		{
			name: "an agent of the second sandbox sees only the second", agent: agentInSecond, list: []string{agentInSecond},
			visible: []string{agentInSecond}, hidden: []string{agentA1, agentInMine1, agentB1},
		},
	}

	for _, p := range presenters() {
		for _, test := range tests {
			t.Run(p.name+": "+test.name, func(t *testing.T) {
				t.Parallel()

				rg := impersonationRig(t)

				rec := p.actAs(rg, test.agent, http.MethodGet, collection+"?limit=100", "")
				if rec.Code != http.StatusOK {
					t.Fatalf("list status = %d, body %s", rec.Code, rec.Body)
				}

				if got := idsOf(t, rec); !slices.Equal(got, test.list) {
					t.Errorf("the list = %v, want %v", got, test.list)
				}

				for _, id := range test.visible {
					if got := p.actAs(rg, test.agent, http.MethodGet, itemPrefix+id, "").Code; got != http.StatusOK {
						t.Errorf("get %s = %d, want 200", id, got)
					}
				}

				for _, id := range test.hidden {
					if got := p.actAs(rg, test.agent, http.MethodGet, itemPrefix+id, "").Code; got != http.StatusNotFound {
						t.Errorf("get %s = %d, want 404", id, got)
					}
				}
			})
		}
	}
}

// TestImpersonatedReadsAreBoundByTheAgentsList: the agent's list narrows the
// credential's, so an agent without agent:read is refused a list and a read by
// every credential, a grant included.
func TestImpersonatedReadsAreBoundByTheAgentsList(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		for _, target := range []string{collection, itemPrefix + agentA1} {
			t.Run(p.name+": "+target, func(t *testing.T) {
				t.Parallel()

				rg := impersonationRig(t)
				rec := p.actAs(rg, actEmpty, http.MethodGet, target, "")

				wantCode(t, rg, rec, http.StatusForbidden, auth.CodeInsufficientScope)
				rg.untouched()
			})
		}
	}
}

// TestImpersonatedCreateIsTheAgentsCreate: acting as an agent, a create is what
// that agent's own key's would be: the new agent is a copy of the acting agent,
// in its sandbox, so the write names the acting agent and no sandbox of the
// request's choosing. A grant's rules (choose the lists, name a sandbox) must
// not apply, whichever credential names the agent.
func TestImpersonatedCreateIsTheAgentsCreate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		agent string
		body  string
		// status is the answer; sandbox is the sandbox of the new agent.
		status  int
		sandbox string
		code    string
	}{
		{"an ordinary agent creates an ordinary agent", actOrdinary, `{"name":"x"}`, http.StatusCreated, "", ""},
		{"an agent of a sandbox creates inside it", actSandboxed, `{"name":"x"}`, http.StatusCreated, sandboxMine, ""},
		{"an agent of a sandbox naming its own sandbox", actSandboxed, createInSandboxBody(`"` + sandboxMine + `"`), http.StatusCreated, sandboxMine, ""},
		{"an agent of a sandbox naming another of the user's", actSandboxed, createInSandboxBody(`"` + sandboxSecond + `"`), http.StatusForbidden, "", codeSandboxInherited},
		{"an agent of a sandbox naming nobody's", actSandboxed, createInSandboxBody(`"` + sandboxNone + `"`), http.StatusForbidden, "", codeSandboxInherited},
		{"an ordinary agent naming a sandbox of the user", actOrdinary, createInSandboxBody(`"` + sandboxMine + `"`), http.StatusForbidden, "", codeSandboxInherited},
		{"an agent may not choose the new agent's scopes", actOrdinary, `{"name":"x","scopes":["agent:read"]}`, http.StatusForbidden, "", agents.CodeScopesInherited},
		{"an agent without agent:create", actNarrow, `{"name":"x"}`, http.StatusForbidden, "", auth.CodeInsufficientScope},
		{"an agent with an empty list", actEmpty, `{"name":"x"}`, http.StatusForbidden, "", auth.CodeInsufficientScope},
	}

	for _, p := range presenters() {
		for _, test := range tests {
			t.Run(p.name+": "+test.name, func(t *testing.T) {
				t.Parallel()

				rg := impersonationRig(t)
				rec := p.actAs(rg, test.agent, http.MethodPost, collection, test.body)

				if test.status != http.StatusCreated {
					wantCode(t, rg, rec, test.status, test.code)

					if len(rg.issueCalls) != 0 || rg.writes() != 0 {
						t.Errorf("a refused create issued %d keys and %d writes", len(rg.issueCalls), rg.writes())
					}

					return
				}

				if rec.Code != http.StatusCreated {
					t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
				}

				checkInSandbox(t, rg, rec, test.sandbox)

				written := rg.store.calls[len(rg.store.calls)-1].agent
				if written.CreatedBy != test.agent || written.Owner != userA {
					t.Errorf("written = created by %q for %q, want the acting agent %q for %q", written.CreatedBy, written.Owner, test.agent, userA)
				}

				// The store reads the sandbox from the creator's row when CreatedBy is
				// set, so what the response reports is the creator's, which
				// checkInSandbox compared with the table above.
			})
		}
	}
}

// TestImpersonatedCreateKeyScopesAreBoundByBoth: the first key of an agent
// created while acting is bounded by the credential's own list, as the agent's
// own key's is, and defaults to it. A credential that holds more than the agent
// cannot widen the agent, and one that holds less cannot be exceeded.
func TestImpersonatedCreateKeyScopesAreBoundByBoth(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want int
		code string
		key  []string
	}{
		{"absent defaults to the credential's list", `{"name":"x"}`, http.StatusCreated, "", nil},
		{"a subset of the credential's list", `{"name":"x","keyScopes":["agent:read"]}`, http.StatusCreated, "", []string{agentRead}},
		{"an empty list", `{"name":"x","keyScopes":[]}`, http.StatusCreated, "", []string{}},
		{"a scope the credential does not hold", `{"name":"x","keyScopes":["agent:read","key:read"]}`, http.StatusForbidden, agents.CodeKeyScopesExceeded, nil},
		{"a bundle the credential does not hold", `{"name":"x","keyScopes":["default:agent"]}`, http.StatusForbidden, agents.CodeKeyScopesExceeded, nil},
	}

	// Only the credentials whose list is the bound: a session's list is the
	// whole session bundle, tested apart below.
	for _, p := range presenters()[1:] {
		for _, test := range tests {
			t.Run(p.name+": "+test.name, func(t *testing.T) {
				t.Parallel()

				rg := impersonationRig(t)
				rec := p.actAs(rg, actOrdinary, http.MethodPost, collection, test.body)

				if test.want != http.StatusCreated {
					wantCode(t, rg, rec, test.want, test.code)

					return
				}

				if rec.Code != http.StatusCreated {
					t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
				}

				var response agents.CreateResponse

				err := json.Unmarshal(rec.Body.Bytes(), &response)
				if err != nil {
					t.Fatal(err)
				}

				// The agent holds the acting agent's stored list, never a list the
				// request chose. The seeded row holds the default agent list.
				if want := rg.store.agent(t, actOrdinary).Scopes; scope.List(response.Agent.Scopes).JSON() != want {
					t.Errorf("agent scopes = %v, want a copy of the acting agent's %s", response.Agent.Scopes, want)
				}

				want := test.key
				if want == nil {
					want = slices.Clone(p.list)
				}

				if !slices.Equal(response.Key.Scopes, want) {
					t.Errorf("key scopes = %v, want %v", response.Key.Scopes, want)
				}
			})
		}
	}
}

// TestImpersonatedCreateIsSealedLikeAnAgents: acting as an agent, a create must
// send a public key and is sent the new key only sealed, a session's included,
// and a request without one creates nothing.
func TestImpersonatedCreateIsSealedLikeAnAgents(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()

			rg := impersonationRig(t)

			req := request{
				method: http.MethodPost, target: collection, body: `{"name":"x"}`, impersonate: []string{actOrdinary},
			}

			if p.cookie {
				req.cookies = []*http.Cookie{rg.signIn(userA, roleMember)}
			} else {
				req.authorization = p.header(rg, p.list)
			}

			rec := rg.serve(req)

			wantCode(t, rg, rec, http.StatusBadRequest, auth.CodePublicKeyRequired)

			if len(rg.issueCalls) != 0 || rg.writes() != 0 {
				t.Errorf("a refused create issued %d keys and %d writes", len(rg.issueCalls), rg.writes())
			}
		})
	}
}

// TestImpersonatedAgentRoutesStillRefuseWhatAgentsRefuse: renaming and revoking
// refuse an agent whatever it holds, so a credential acting as one is refused
// too, and a grant is refused first as it always is on them.
func TestImpersonatedAgentRoutesStillRefuseWhatAgentsRefuse(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		for _, route := range everyRoute() {
			if route.name == routeList || route.name == routeCreate || route.name == routeGet {
				continue
			}

			t.Run(p.name+": "+route.name, func(t *testing.T) {
				t.Parallel()

				rg := impersonationRig(t)
				rec := p.actAs(rg, actManager, route.method, route.target, route.body)

				code := auth.CodeForbidden
				if p.grant {
					code = auth.CodeGrantNotAccepted
				}

				wantCode(t, rg, rec, http.StatusForbidden, code)

				if rg.writes() != 0 {
					t.Errorf("a refused request wrote: %+v", rg.store.calls)
				}
			})
		}
	}
}

// TestImpersonationRefusalsReachNothing: another user's agent, an unknown one and
// a malformed one are one 401 for every credential, and nothing is read or
// written.
func TestImpersonationRefusalsReachNothing(t *testing.T) {
	t.Parallel()

	for _, p := range presenters() {
		for _, named := range []string{agentB1, nobody, malformedAgentID, ""} {
			t.Run(p.name+": "+named, func(t *testing.T) {
				t.Parallel()

				rg := impersonationRig(t)

				for _, route := range everyRoute() {
					rec := p.actAs(rg, named, route.method, route.target, route.body)
					wantCode(t, rg, rec, http.StatusUnauthorized, auth.CodeUnauthenticated)
					rg.logged = nil
				}

				rg.untouched()
			})
		}
	}
}

// TestImpersonatedCreateByAnAgentRevokedMidRequest is the timing case: the agent
// was good when the boundary resolved it and is revoked before the create's
// write. The write names the acting agent (CreatedBy) and the statement requires
// it to be the owner's and active, so the create is refused as a conflict and
// leaves nothing, whichever credential named the agent and whichever way it went
// bad: revoked, handed to another user, gone, or its sandbox expired.
func TestImpersonatedCreateByAnAgentRevokedMidRequest(t *testing.T) {
	t.Parallel()

	revoked := int64(5)

	tests := []struct {
		name  string
		agent string
		// spoil makes the stored row bad after the credential store has said it was good.
		spoil func(*rig)
	}{
		{"revoked", actOrdinary, func(rg *rig) { rg.store.setRevoked(actOrdinary, &revoked) }},
		{"handed to another user", actOrdinary, func(rg *rig) { rg.store.setOwner(actOrdinary, userB) }},
		{"gone", actOrdinary, func(rg *rig) { rg.store.remove(actOrdinary) }},
		{"its sandbox expired", actSandboxed, func(rg *rig) {
			rg.store.sandboxes[sandboxMine] = fakeSandbox{admin: userA, expired: true}
		}},
		{"revoked, in a sandbox", actSandboxed, func(rg *rig) { rg.store.setRevoked(actSandboxed, &revoked) }},
	}

	for _, p := range presenters() {
		for _, test := range tests {
			t.Run(p.name+": "+test.name, func(t *testing.T) {
				t.Parallel()

				rg := impersonationRig(t)

				// The credential store still says the agent is good: the boundary has
				// already passed it, and only the write sees the change.
				test.spoil(rg)

				before := len(rg.store.rows)
				rec := p.actAs(rg, test.agent, http.MethodPost, collection, `{"name":"late"}`)

				wantCode(t, rg, rec, http.StatusConflict, agents.CodeLimit)

				if len(rg.store.rows) != before {
					t.Errorf("a refused create left %d rows, had %d", len(rg.store.rows), before)
				}

				for _, row := range rg.store.rows {
					if row.agent.Name == "late" {
						t.Error("a refused create left an agent behind")
					}
				}
			})
		}
	}
}

// TestImpersonatedMixedUsersNeverCross: the credential store is asked for the
// credential's own user, so a credential of user B that names user A's agent
// reaches nothing of A's, and the same id works for A. Mixed credentials of the
// two users, in both directions and in every kind, in one rig.
func TestImpersonatedMixedUsersNeverCross(t *testing.T) {
	t.Parallel()

	rg := impersonationRig(t)

	// A second user's key, and an agent of theirs that holds the agent scopes.
	rg.seed(userB, stored(agentB1, "b's", 900, nil))
	rg.creds.impersonable[agentB1] = fakeImpersonable{
		owner: userB, row: store.ImpersonatedAgent{ID: agentB1, Scopes: scope.List{agentRead, agentCreate}.JSON()},
	}

	asB := rg.signInKey(keySpec{owner: userB, role: roleMember, scope: scope.List{agentRead, agentCreate}})
	asA := rg.signInKey(keySpec{owner: userA, role: roleMember, scope: scope.List{agentRead, agentCreate}})

	send := func(header, agent, target string) int {
		return rg.serve(request{method: http.MethodGet, target: target, authorization: header, impersonate: []string{agent}}).Code
	}

	for _, test := range []struct {
		name          string
		header, agent string
		want          int
	}{
		{"A naming A's agent", asA, actOrdinary, http.StatusOK},
		{"B naming B's agent", asB, agentB1, http.StatusOK},
		{"A naming B's agent", asA, agentB1, http.StatusUnauthorized},
		{"B naming A's agent", asB, actOrdinary, http.StatusUnauthorized},
		{"B naming A's sandboxed agent", asB, actSandboxed, http.StatusUnauthorized},
	} {
		if got := send(test.header, test.agent, collection); got != test.want {
			t.Errorf("%s: status = %d, want %d", test.name, got, test.want)
		}
	}

	// B acting as B's agent lists B's agents only, never A's.
	rec := rg.serve(request{method: http.MethodGet, target: collection, authorization: asB, impersonate: []string{agentB1}})
	if got := idsOf(t, rec); !slices.Equal(got, []string{agentB1}) {
		t.Errorf("B acting as B's agent lists %v, want only B's", got)
	}
}
