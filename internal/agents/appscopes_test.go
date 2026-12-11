//nolint:goconst,lll,funlen,cyclop // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package agents_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/agents"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file is the app scope half of the agent routes (docs/agents_design.md).
// The fake store restates the write's own bound; the real SQL is tested in store.

const (
	fieldAppScopes = "appScopes"
	codeAppScopes  = input.CodeInvalidAppScopes
	codeExceeded   = agents.CodeAppScopesExceeded
	pagesRead      = "pages:read"
	pagesWrite     = "pages:write"
	mcpRead        = "mcp:read"
)

// appList is the AppScopes of exactly these names.
func appList(t *testing.T, names ...string) audience.AppScopes {
	t.Helper()

	list, err := audience.NewAppScopes(names).Get()
	if err != nil {
		t.Fatalf("test bug: %v is not a list of app scopes: %v", names, err)
	}

	return list
}

// sameNames reports whether two lists hold the same names. An app scope list is a
// set: its order carries no meaning, so no test pins one.
func sameNames(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// withAppScopes is stored with an app scope list.
func withAppScopes(t *testing.T, agent store.Agent, names ...string) store.Agent {
	t.Helper()

	agent.AppScopes = appList(t, names...)

	return agent
}

// credential is a kind of caller of the agent routes. One table of them (send)
// serves every test here, so a row of a test names a credential and the data
// that differs, and carries no closure of its own.
type credential int

const (
	viaSession credential = iota
	viaUserKey
	viaUserKeyReadOnly
	viaAgentKey
	viaAgentKeyUpdate
	viaUserGrant
	viaAgentGrant
	viaUpdateGrant
)

// send makes the request as who, on a rig that holds the agents the test seeded. An
// agent's key and grant are those of agentA1.
func (c credential) send(rg *rig, method, target, body string) *httptest.ResponseRecorder {
	rg.t.Helper()

	switch c {
	case viaSession:
		return rg.as(rg.signIn(userA, roleMember), method, target, body)
	case viaUserKey:
		return rg.withKey(rg.signInKey(keySpec{owner: userA, role: roleMember, scope: scope.List{bundleUser}}),
			method, target, body)
	case viaUserKeyReadOnly:
		return rg.withKey(rg.signInKey(keySpec{owner: userA, role: roleMember, scope: scope.List{agentRead}}),
			method, target, body)
	case viaAgentKey:
		return rg.withKey(agentCaller(rg, scope.List{agentCreate}, scope.List{agentCreate}), method, target, body)
	case viaAgentKeyUpdate:
		return rg.withKey(rg.signInKey(keySpec{
			owner: userA, role: roleMember, scope: scope.List{"agent:update"}, agent: agentA1,
			agentScopes: scope.List{"agent:update"}.JSON(),
		}), method, target, body)
	case viaUserGrant:
		return rg.asGrant(grantSpec{scope: tokenAll, noAgent: true}, method, target, body)
	case viaAgentGrant:
		return rg.asGrant(grantSpec{scope: tokenAll, agentScopes: agentGrantList()}, method, target, body)
	case viaUpdateGrant:
		return rg.asGrant(grantSpec{scope: "profile agent:update", noAgent: true}, method, target, body)
	}

	panic("test bug: unknown credential")
}

// viaGrant reports whether c is an OAuth access token, whose create must name a sandbox.
func (c credential) viaGrant() bool { return c == viaUserGrant || c == viaAgentGrant }

// appBody is the body of a create of an agent named "a" whose appScopes member is
// the raw JSON given ("" leaves it out).
func appBody(raw string) string {
	if raw == "" {
		return labelledBody("")
	}

	return `{"name":"a","appScopes":` + raw + `}`
}

// badAppScopeLists are JSON values of appScopes that must be refused.
func badAppScopeLists() map[string]string {
	repeated := strings.Repeat(`"pages:read",`, input.MaxAppScopeEntries) + `"pages:read"`

	return map[string]string{
		"an authsu scope":               `["agent:read"]`,
		"an authsu scope beside a good": `["pages:read","agent:read"]`,
		"a bundle":                      `["` + scope.DefaultAgent + `"]`,
		"the session bundle":            `["default:session"]`,
		"an OpenID word":                `["openid"]`,
		"a claim scope":                 `["profile"]`,
		"offline access":                `["offline_access"]`,
		"an unknown app name":           `["pages:delete"]`,
		"an unknown resource":           `["nope:read"]`,
		"all":                           `["all"]`,
		"a wildcard":                    `["pages:*"]`,
		"an empty name":                 `[""]`,
		"capitalised":                   `["Pages:read"]`,
		"upper case":                    `["PAGES:READ"]`,
		"padded":                        `[" pages:read"]`,
		"trailing space":                `["pages:read "]`,
		"a NUL":                         `["pages:read\u0000"]`,
		"a NUL inside":                  `["pages:\u0000read"]`,
		"a tab":                         `["pages:read\t"]`,
		"two names in one string":       `["pages:read pages:write"]`,
		"unicode":                       `["\u30da\u30fc\u30b8:\u8aad\u3080"]`,
		"a zero-width space":            `["pages:\u200bread"]`,
		"a lone surrogate in a name":    `["pages:\ud800"]`,
		"an invalid unicode escape":     `["pages:\u00zz"]`,
		"the same name twice":           `["pages:read","pages:read"]`,
		"a number":                      `[1]`,
		"null in the list":              `[null]`,
		"an object":                     `[{"pages":"read"}]`,
		"a nested list":                 `[["pages:read"]]`,
		"one name over the bound":       `[` + repeated + `]`,
		"a name a kilobyte long":        `["` + strings.Repeat("a", 1<<10) + `"]`,
	}
}

// TestCreateAppScopesOfAUser: a user, by session or key, names the new agent's
// app scopes freely; absent and null are none; and the lists are apart: the
// authsu list is as it was whatever the app list holds, in the write, the
// response and the stored row.
func TestCreateAppScopesOfAUser(t *testing.T) {
	t.Parallel()

	every := audience.AllAppScopes().Claim()

	tests := []struct {
		name string
		raw  string
		want []string
	}{
		{"absent is none", "", []string{}},
		{"null is none", `null`, []string{}},
		{"an empty list is none", `[]`, []string{}},
		{"one", `["pages:read"]`, []string{"pages:read"}},
		{"several", `["mcp:write","pages:read"]`, []string{"mcp:write", "pages:read"}},
		{"every app scope", marshalNames(every), every},
	}

	users := map[string]credential{"a session": viaSession, "a user's key": viaUserKey}

	for _, test := range tests {
		for name, who := range users {
			t.Run(name+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rec := who.send(rg, http.MethodPost, collection, appBody(test.raw))

				if rec.Code != http.StatusCreated {
					t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
				}

				response := created(t, rec.Body.Bytes())

				if !sameNames(response.Agent.AppScopes, test.want) || response.Agent.AppScopes == nil {
					t.Errorf("response appScopes = %#v, want %v", response.Agent.AppScopes, test.want)
				}

				// Apart from the authsu list: the default bundle, nothing else, whatever the app list holds.
				if !slices.Equal(response.Agent.Scopes, []string{scope.DefaultAgent}) {
					t.Errorf("response scopes = %v, want only the default agent bundle: the lists are never merged",
						response.Agent.Scopes)
				}

				written := rg.store.calls[0].agent
				if written.AppScopes.JSON() != appList(t, test.want...).JSON() || written.AppScopesBoundBy != "" {
					t.Errorf("written app scopes %s bound by %q, want %v and no bound for a user",
						written.AppScopes.JSON(), written.AppScopesBoundBy, test.want)
				}

				if made := rg.store.agent(t, newAgentID); made.AppScopes.JSON() != appList(t, test.want...).JSON() {
					t.Errorf("stored app scopes %s, want %v", made.AppScopes.JSON(), test.want)
				}

				// The key's list never takes the app scopes either.
				if !slices.Equal(response.Key.Scopes, []string{scope.DefaultAgent}) {
					t.Errorf("key scopes = %v, want only the default agent bundle", response.Key.Scopes)
				}
			})
		}
	}
}

// marshalNames is the JSON array of the names.
func marshalNames(names []string) string {
	encoded, err := json.Marshal(names)
	if err != nil {
		panic(err)
	}

	return string(encoded)
}

// TestCreateRefusesBadAppScopes: a list that is anything but distinct names of the
// app's own scopes is refused whole with the app scopes' code, before a key is
// issued or anything is written, for a user and for an agent alike.
func TestCreateRefusesBadAppScopes(t *testing.T) {
	t.Parallel()

	refusers := map[string]credential{"a session": viaSession, "an agent": viaAgentKey}

	for name, list := range badAppScopeLists() {
		for who, via := range refusers {
			t.Run(who+"/"+name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rg.seed(userA, withAppScopes(t, stored(agentA1, "creator", 1, nil), pagesRead))

				rec := via.send(rg, http.MethodPost, collection, appBody(list))

				// A number, null entry, object or nested list is refused by the decoder
				// with its own code; every other value reaches the parser.
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("status = %d (%s), want 400", rec.Code, rec.Body.String())
				}

				// The decoder refuses what is not an array of strings, and an array over
				// the maxitems tag, with its own codes; every other value reaches the parser.
				if len(rg.logged) != 1 || (rg.logged[0].Code != codeAppScopes && rg.logged[0].Code != "too_many_items" &&
					!strings.HasPrefix(rg.logged[0].Code, "invalid_")) {
					t.Errorf("logged %v, want one refusal of the list", rg.logged)
				}

				if rg.writes() != 0 || len(rg.issueCalls) != 0 {
					t.Errorf("a refused create issued %d keys and %d writes", len(rg.issueCalls), rg.writes())
				}
			})
		}
	}
}

// TestBadAppScopesRefusalIsFixed: the message is the same whatever was sent and
// never echoes it.
func TestBadAppScopesRefusalIsFixed(t *testing.T) {
	t.Parallel()

	for _, body := range []string{
		`{"name":"a","appScopes":["secret-typo-zzz"]}`,
		`{"name":"a","appScopes":["pages:read","pages:read"]}`,
	} {
		rg := newRig(t)
		rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection, body)

		wantFailure(t, rg, rec, http.StatusBadRequest,
			errorBody(codeAppScopes, "appScopes must be a list of at most 16 distinct names of the app's own scopes"),
			codeAppScopes)

		if strings.Contains(rec.Body.String(), "typo") {
			t.Error("the refusal echoed the input")
		}
	}
}

// TestAppScopesOfTheWrongJSONType: a value that is not a JSON array is refused by
// the decoder before the parser sees it, and so is an oversized array.
func TestAppScopesOfTheWrongJSONType(t *testing.T) {
	t.Parallel()

	// One over the maxitems tag, which the decoder refuses before the parser: a
	// body far over the route's limit is refused as too large before either.
	oversized := marshalNames(slices.Repeat([]string{pagesRead}, input.MaxAppScopeEntries+1))

	for _, raw := range []string{`"pages:read"`, `{}`, `1`, `true`, oversized} {
		t.Run(raw[:min(len(raw), 20)], func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection, appBody(raw))

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d (%s), want 400", rec.Code, rec.Body)
			}

			rg.untouched()
		})
	}
}

// TestAppScopesAndScopesAreNeverMerged: each list refuses the other's names, on a
// create, in both directions.
func TestAppScopesAndScopesAreNeverMerged(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		code string
	}{
		{"an app scope in scopes", `{"name":"a","scopes":["pages:read"]}`, "invalid_scope"},
		{"an app scope in keyScopes", `{"name":"a","keyScopes":["pages:read"]}`, "invalid_scope"},
		{"an authsu scope in appScopes", `{"name":"a","appScopes":["agent:read"]}`, codeAppScopes},
		{"the default bundle in appScopes", `{"name":"a","appScopes":["default:agent"]}`, codeAppScopes},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection, test.body)

			wantBadRequest(t, rg, rec, test.code)
			rg.untouched()
		})
	}
}

// TestAnAgentCreatesAgentsWithinItsAppScopes: the new agent's appScopes must be a
// subset of the creating agent's own, decided by the write against its row.
func TestAnAgentCreatesAgentsWithinItsAppScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		creator []string
		raw     string
		want    []string
		refused bool
	}{
		{"none asked: none", []string{pagesRead}, "", []string{}, false},
		{"none asked of an agent with none", nil, "", []string{}, false},
		{"an empty list of an agent with none", nil, `[]`, []string{}, false},
		{"null is none", []string{pagesRead}, `null`, []string{}, false},
		{"one asked of an agent with none", nil, `["pages:read"]`, nil, true},
		{"the same", []string{pagesRead}, `["pages:read"]`, []string{pagesRead}, false},
		{"a subset", []string{pagesRead, pagesWrite, mcpRead}, `["pages:write"]`, []string{pagesWrite}, false},
		{"all it holds", []string{pagesRead, mcpRead}, `["mcp:read","pages:read"]`, []string{mcpRead, pagesRead}, false},
		{"one it holds and one it does not", []string{pagesRead}, `["pages:read","pages:write"]`, nil, true},
		{"one it does not hold", []string{pagesRead}, `["mcp:write"]`, nil, true},
		{"every scope of an agent with every scope", audience.AllAppScopes().Claim(), marshalNames(audience.AllAppScopes().Claim()),
			audience.AllAppScopes().Claim(), false},
		{"every scope of an agent with all but one", audience.AllAppScopes().Claim()[1:], marshalNames(audience.AllAppScopes().Claim()),
			nil, true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			creator := scope.List{bundleAgent, agentCreate}
			rg.seed(userA, withAppScopes(t, stored(agentA1, "creator", 1, nil), test.creator...))
			rg.store.rows[0].agent.Scopes = creator.JSON()

			rec := rg.withKey(agentCaller(rg, creator, creator), http.MethodPost, collection, appBody(test.raw))

			if test.refused {
				wantCode(t, rg, rec, http.StatusForbidden, codeExceeded)

				if rg.writes() != 1 || len(rg.store.rows) != 1 {
					t.Errorf("a refused create wrote %d times and left %d agents, want it to reach the write that refused it and add none",
						rg.writes(), len(rg.store.rows))
				}

				return
			}

			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d (%s), want 201", rec.Code, rec.Body)
			}

			response := created(t, rec.Body.Bytes())

			if !sameNames(response.Agent.AppScopes, test.want) {
				t.Errorf("response appScopes = %v, want %v", response.Agent.AppScopes, test.want)
			}

			written := rg.store.calls[0].agent
			if written.AppScopesBoundBy != agentA1 || written.CreatedBy != agentA1 {
				t.Errorf("written bound by %q created by %q, want the creating agent for both", written.AppScopesBoundBy, written.CreatedBy)
			}

			// The authsu list is the copy of the creator's, and unaffected.
			if !slices.Equal(response.Agent.Scopes, creator.Claim()) {
				t.Errorf("scopes = %v, want a copy of the creator's %v", response.Agent.Scopes, creator.Claim())
			}
		})
	}
}

// appSubsets is every subset of names, each in the order of names.
func appSubsets(names []string) [][]string {
	out := make([][]string, 0, 1<<len(names))

	for mask := range 1 << len(names) {
		one := make([]string, 0, len(names))

		for i, name := range names {
			if mask&(1<<i) != 0 {
				one = append(one, name)
			}
		}

		out = append(out, one)
	}

	return out
}

// TestAnAgentCannotCreateAgentsWithMoreAppScopes is the property of that bound:
// for every list the creating agent may hold and every list that may be asked,
// whatever the server accepts is within the creating agent's.
func TestAnAgentCannotCreateAgentsWithMoreAppScopes(t *testing.T) {
	t.Parallel()

	names := audience.AllAppScopes().Claim()

	subsets := appSubsets(names)

	creator := scope.List{bundleAgent, agentCreate}

	for _, held := range subsets {
		for _, asked := range subsets {
			rg := newRig(t)
			rg.seed(userA, withAppScopes(t, stored(agentA1, "creator", 1, nil), held...))
			rg.store.rows[0].agent.Scopes = creator.JSON()

			rec := rg.withKey(agentCaller(rg, creator, creator), http.MethodPost, collection,
				appBody(marshalNames(append([]string{}, asked...))))

			within := appList(t, asked...).SubsetOf(appList(t, held...))

			if got := rec.Code == http.StatusCreated; got != within {
				t.Fatalf("held %v, asked %v: created = %v, want %v (%d %s)", held, asked, got, within, rec.Code, rec.Body)
			}

			if within && !sameNames(created(t, rec.Body.Bytes()).Agent.AppScopes, asked) {
				t.Fatalf("held %v, asked %v: the new agent holds %v", held, asked, created(t, rec.Body.Bytes()).Agent.AppScopes)
			}
		}
	}
}

// TestTheAppScopesResponseIsWhatTheWriteStored: the response reports the list the
// write returned and not the one that was asked, so a client is never told an
// agent holds app scopes its row does not.
func TestTheAppScopesResponseIsWhatTheWriteStored(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.store.failures = nil

	rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection, appBody(`["mcp:read","pages:write"]`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body)
	}

	got := created(t, rec.Body.Bytes()).Agent.AppScopes
	if want := rg.store.agent(t, newAgentID).AppScopes.Claim(); !sameNames(got, want) {
		t.Errorf("response %v, stored %v", got, want)
	}
}

// TestAnAgentCreatedThroughACredentialIsBoundedByItsAgent is the create across
// every kind of credential: who creates, and what of the list asked is allowed. A
// user (session, user key, or a grant the user holds) is bounded by nothing
// beyond the parser; an agent (its key, or a grant it holds) by its own list.
func TestAnAgentCreatedThroughACredentialIsBoundedByItsAgent(t *testing.T) {
	t.Parallel()

	const asked = `["pages:read"]`

	tests := []struct {
		name string
		who  credential
		// agentApps is the app list of the acting agent, if any.
		agentApps []string
		wantBound string
		want      int
	}{
		{"a session, no bound", viaSession, nil, "", http.StatusCreated},
		{"a user key, no bound", viaUserKey, nil, "", http.StatusCreated},
		{"an agent's key holding the list", viaAgentKey, []string{pagesRead}, agentA1, http.StatusCreated},
		{"an agent's key not holding the list", viaAgentKey, []string{pagesWrite}, agentA1, http.StatusForbidden},
		{"a grant the user holds, no bound", viaUserGrant, nil, "", http.StatusCreated},
		{"a grant an agent holds, the agent holding the list", viaAgentGrant, []string{pagesRead, mcpRead}, agentA1, http.StatusCreated},
		{"a grant an agent holds, the agent not holding the list", viaAgentGrant, []string{mcpRead}, agentA1, http.StatusForbidden},
		{"a grant an agent holds, the agent holding no app scope", viaAgentGrant, nil, agentA1, http.StatusForbidden},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rg := grantRig(t)

			at := slices.IndexFunc(rg.store.rows, func(row ownedAgent) bool { return row.agent.ID == agentA1 })
			rg.store.rows[at].agent.AppScopes = appList(t, test.agentApps...)

			body := `{"name":"a","appScopes":` + asked + `}`
			if test.who.viaGrant() {
				body = `{"name":"a","sandboxId":"` + sandboxMine + `","appScopes":` + asked + `}`
			}

			rec := test.who.send(rg, http.MethodPost, collection, body)
			if rec.Code != test.want {
				t.Fatalf("status = %d (%s), want %d", rec.Code, rec.Body, test.want)
			}

			last := rg.store.calls[len(rg.store.calls)-1]
			if last.method != methodCreate {
				t.Fatalf("the last store call is %s, want a create", last.method)
			}

			if last.agent.AppScopesBoundBy != test.wantBound {
				t.Errorf("bound by %q, want %q", last.agent.AppScopesBoundBy, test.wantBound)
			}

			if test.want == http.StatusForbidden {
				wantCode(t, rg, rec, http.StatusForbidden, codeExceeded)

				return
			}

			if got := created(t, rec.Body.Bytes()).Agent.AppScopes; !sameNames(got, []string{pagesRead}) {
				t.Errorf("appScopes = %v, want [pages:read]", got)
			}
		})
	}
}

// TestPatchReplacesAppScopes: a PATCH replaces the list whole, absent and null
// leave it, an empty list clears it, a bad list is refused with nothing written,
// the authsu list is never touched, and it is a change on its own (it needs no
// name or label).
func TestPatchReplacesAppScopes(t *testing.T) {
	t.Parallel()

	atTheBound := marshalNames(slices.Repeat([]string{pagesRead}, input.MaxAppScopeEntries))
	overTheBound := marshalNames(slices.Repeat([]string{pagesRead}, input.MaxAppScopeEntries+1))

	tests := []struct {
		name   string
		before []string
		body   string
		want   []string
		status int
		code   string
	}{
		{"an entry over the bound is refused by the decoder", []string{pagesRead}, `{"appScopes":` + overTheBound + `}`, nil, http.StatusBadRequest, codeTooManyItems},
		{"an entry over the bound beside a good change", []string{pagesRead}, `{"name":"r","appScopes":` + overTheBound + `}`, nil, http.StatusBadRequest, codeTooManyItems},
		{"entries at the bound reach the parser, which refuses the repeats", []string{pagesRead}, `{"appScopes":` + atTheBound + `}`, nil, http.StatusBadRequest, codeAppScopes},
		{"replace with another list", []string{pagesRead}, `{"appScopes":["mcp:write","pages:share"]}`, []string{"mcp:write", "pages:share"}, http.StatusOK, ""},
		{"replace none with some", nil, `{"appScopes":["pages:read"]}`, []string{pagesRead}, http.StatusOK, ""},
		{"clear it", []string{pagesRead, mcpRead}, `{"appScopes":[]}`, []string{}, http.StatusOK, ""},
		{"the same list again is a no-op", []string{pagesRead}, `{"appScopes":["pages:read"]}`, []string{pagesRead}, http.StatusOK, ""},
		{"absent leaves it, beside a rename", []string{pagesRead}, `{"name":"renamed"}`, []string{pagesRead}, http.StatusOK, ""},
		{"null leaves it, beside a rename", []string{pagesRead}, `{"name":"renamed","appScopes":null}`, []string{pagesRead}, http.StatusOK, ""},
		{"null alone changes nothing: it is refused as an empty patch", []string{pagesRead}, `{"appScopes":null}`, nil, http.StatusBadRequest, agents.CodeNothingToChange},
		{"with a rename and labels together", []string{pagesRead}, `{"name":"r","addLabels":["x"],"appScopes":["mcp:read"]}`, []string{mcpRead}, http.StatusOK, ""},
		{"an authsu scope", []string{pagesRead}, `{"appScopes":["agent:read"]}`, nil, http.StatusBadRequest, codeAppScopes},
		{"a bundle", []string{pagesRead}, `{"appScopes":["default:agent"]}`, nil, http.StatusBadRequest, codeAppScopes},
		{"an unknown name", []string{pagesRead}, `{"appScopes":["pages:delete"]}`, nil, http.StatusBadRequest, codeAppScopes},
		{"a repeat", []string{pagesRead}, `{"appScopes":["pages:read","pages:read"]}`, nil, http.StatusBadRequest, codeAppScopes},
		{"another case", []string{pagesRead}, `{"appScopes":["Pages:read"]}`, nil, http.StatusBadRequest, codeAppScopes},
		{"a NUL", []string{pagesRead}, `{"appScopes":["pages:read\u0000"]}`, nil, http.StatusBadRequest, codeAppScopes},
		{"the wrong type", []string{pagesRead}, `{"appScopes":"pages:read"}`, nil, http.StatusBadRequest, codeFieldType},
		{"a good name beside a bad one changes none", []string{pagesRead}, `{"name":"r","appScopes":["mcp:read","nope"]}`, nil, http.StatusBadRequest, codeAppScopes},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, withAppScopes(t, stored(agentA1, "alpha", 100, nil), test.before...))
			before := rg.store.agent(t, agentA1)

			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPatch, itemPrefix+agentA1, test.body)

			if test.status != http.StatusOK {
				wantCode(t, rg, rec, test.status, test.code)

				if rg.writes() != 0 || !sameAgent(rg.store.agent(t, agentA1), before) {
					t.Errorf("a refused patch wrote %d times and left %+v", rg.writes(), rg.store.agent(t, agentA1))
				}

				return
			}

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d (%s)", rec.Code, rec.Body)
			}

			var got agents.Agent

			err := json.Unmarshal(rec.Body.Bytes(), &got)
			if err != nil {
				t.Fatal(err)
			}

			if !sameNames(got.AppScopes, test.want) || got.AppScopes == nil {
				t.Errorf("response appScopes = %#v, want %v", got.AppScopes, test.want)
			}

			// The authsu list is never touched by the app list.
			if !slices.Equal(got.Scopes, scope.Read(before.Scopes).Claim()) {
				t.Errorf("scopes = %v, want %v unchanged", got.Scopes, scope.Read(before.Scopes).Claim())
			}

			if stored := rg.store.agent(t, agentA1).AppScopes.Claim(); !sameNames(stored, test.want) {
				t.Errorf("stored appScopes %v, want %v", stored, test.want)
			}
		})
	}
}

// TestPatchAppScopesRulesOfWhoMayUpdate: the scope decides who may patch, and what a patch may do to the app scopes
// depends on who asks. Only the person at a passkey session may add one. Every other credential, an agent's key and an
// OAuth token included, may keep or take scopes away and is refused, with nothing written, for naming one the agent
// does not hold, however the owner's approval would have gone: an approval confirms a request, it is not a bound.
func TestPatchAppScopesRulesOfWhoMayUpdate(t *testing.T) {
	t.Parallel()

	const (
		widen  = `{"appScopes":["pages:read","mcp:read"]}`
		swap   = `{"appScopes":["mcp:read"]}`
		narrow = `{"appScopes":[]}`
		keep   = `{"appScopes":["pages:read"]}`
		mixed  = `{"name":"renamed","appScopes":["pages:read","mcp:read"]}`
	)

	tests := []struct {
		name   string
		who    credential
		target string
		body   string
		want   int
		code   string
		// scopes is what the agent holds after, and renamed whether the name changed.
		scopes  []string
		renamed bool
	}{
		{"the user's session widens", viaSession, agentA1, widen, http.StatusOK, "", []string{pagesRead, mcpRead}, false},
		{"the user's session swaps", viaSession, agentA1, swap, http.StatusOK, "", []string{mcpRead}, false},
		{"the user's key narrows", viaUserKey, agentA1, narrow, http.StatusOK, "", []string{}, false},
		{"the user's key keeps", viaUserKey, agentA1, keep, http.StatusOK, "", []string{pagesRead}, false},
		{"the user's key may not widen", viaUserKey, agentA1, widen, http.StatusForbidden, agents.CodeAppScopesWidened,
			[]string{pagesRead}, false},
		{"the user's key may not swap", viaUserKey, agentA1, swap, http.StatusForbidden, agents.CodeAppScopesWidened,
			[]string{pagesRead}, false},
		{"the user's key may not widen beside a rename", viaUserKey, agentA1, mixed, http.StatusForbidden,
			agents.CodeAppScopesWidened, []string{pagesRead}, false},
		{"the user's key without agent:update", viaUserKeyReadOnly, agentA1, narrow, http.StatusForbidden,
			"insufficient_scope", []string{pagesRead}, false},
		{"an agent with agent:update narrows its own", viaAgentKeyUpdate, agentA1, narrow, http.StatusOK, "",
			[]string{}, false},
		{"an agent with agent:update may not widen its own", viaAgentKeyUpdate, agentA1, widen, http.StatusForbidden,
			agents.CodeAppScopesWidened, []string{pagesRead}, false},
		{"an agent with agent:update may not swap its own", viaAgentKeyUpdate, agentA1, swap, http.StatusForbidden,
			agents.CodeAppScopesWidened, []string{pagesRead}, false},
		{"an OAuth token holding agent:update narrows", viaUpdateGrant, agentA1, narrow, http.StatusOK, "",
			[]string{}, false},
		{"an OAuth token holding agent:update may not widen", viaUpdateGrant, agentA1, widen, http.StatusForbidden,
			agents.CodeAppScopesWidened, []string{pagesRead}, false},
		{"another user's agent", viaSession, agentB1, narrow, http.StatusNotFound, agents.CodeNotFound,
			[]string{pagesRead}, false},
		{"a revoked agent", viaSession, agentA2, narrow, http.StatusConflict, agents.CodeRevoked, []string{pagesRead},
			false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			revoked := int64(500)
			rg.seed(userA, withAppScopes(t, stored(agentA1, "alpha", 100, nil), pagesRead),
				withAppScopes(t, stored(agentA2, "gone", 200, &revoked), pagesRead))
			rg.seed(userB, withAppScopes(t, stored(agentB1, "bravo", 300, nil), pagesRead))

			rec := test.who.send(rg, http.MethodPatch, itemPrefix+test.target, test.body)

			if rec.Code != test.want {
				t.Fatalf("status = %d (%s), want %d", rec.Code, rec.Body, test.want)
			}

			if test.code != "" {
				wantCode(t, rg, rec, test.want, test.code)
			}

			if got := rg.store.agent(t, test.target).AppScopes.Claim(); !sameNames(got, test.scopes) {
				t.Errorf("the agent's app scopes are %v, want %v", got, test.scopes)
			}

			// A refused list takes the rest of the patch with it.
			if name := rg.store.agent(t, test.target).Name; (name == "renamed") != test.renamed {
				t.Errorf("the agent is named %q, want it renamed = %t", name, test.renamed)
			}
		})
	}
}

// TestPatchNarrowsOnlyForCredentialsThatAreNotASession: the store is told to hold a patch to the agent's own list for
// every credential but a passkey session, which is how the write, and not the route, enforces it.
func TestPatchNarrowsOnlyForCredentialsThatAreNotASession(t *testing.T) {
	t.Parallel()

	for who, want := range map[credential]bool{
		viaSession: false, viaUserKey: true, viaAgentKeyUpdate: true, viaUpdateGrant: true,
	} {
		rg := newRig(t)
		rg.seed(userA, withAppScopes(t, stored(agentA1, "alpha", 100, nil), pagesRead))

		who.send(rg, http.MethodPatch, itemPrefix+agentA1, `{"appScopes":[]}`)

		var patched []store.AgentPatch

		for _, call := range rg.store.calls {
			if call.method == methodPatch {
				patched = append(patched, call.patch)
			}
		}

		if len(patched) != 1 || patched[0].NarrowOnly != want {
			t.Errorf("credential %d: patches %+v, want one with NarrowOnly = %t", who, patched, want)
		}
	}
}

// TestEveryResponseCarriesAppScopes: a read, a list, a create and a PATCH each show
// appScopes as an array of its own, always present, empty when the agent has
// none, in the order stored and apart from scopes.
func TestEveryResponseCarriesAppScopes(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA,
		withAppScopes(t, stored(agentA1, "with", 200, nil), pagesRead, mcpRead),
		stored(agentA2, "without", 100, nil),
	)

	user := rg.signIn(userA, roleMember)

	type shape struct {
		AppScopes *[]string `json:"appScopes"`
		Scopes    []string  `json:"scopes"`
	}

	decode := func(t *testing.T, rec *httptest.ResponseRecorder, into any) {
		t.Helper()

		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("status = %d (%s)", rec.Code, rec.Body)
		}

		err := json.Unmarshal(rec.Body.Bytes(), into)
		if err != nil {
			t.Fatal(err)
		}
	}

	var one shape

	decode(t, rg.as(user, http.MethodGet, itemPrefix+agentA1, ""), &one)

	if one.AppScopes == nil || !sameNames(*one.AppScopes, []string{pagesRead, mcpRead}) || !slices.Equal(one.Scopes, []string{scope.DefaultAgent}) {
		t.Errorf("read = %+v", one)
	}

	var none shape

	decode(t, rg.as(user, http.MethodGet, itemPrefix+agentA2, ""), &none)

	if none.AppScopes == nil || len(*none.AppScopes) != 0 {
		t.Errorf("an agent with none reads %+v, want an empty array", none)
	}

	var page struct {
		Agents []shape `json:"agents"`
	}

	rec := rg.as(user, http.MethodGet, collection, "")
	decode(t, rec, &page)

	if len(page.Agents) != 2 || !strings.Contains(rec.Body.String(), `"appScopes":["pages:read","mcp:read"]`) ||
		!strings.Contains(rec.Body.String(), `"appScopes":[]`) {
		t.Errorf("list = %s", rec.Body)
	}

	for _, agent := range page.Agents {
		if agent.AppScopes == nil {
			t.Errorf("a listed agent has no appScopes member: %s", rec.Body)
		}
	}

	rec = rg.as(user, http.MethodPost, collection, bodyX)
	if !strings.Contains(rec.Body.String(), `"appScopes":[]`) {
		t.Errorf("create = %s, want an empty appScopes", rec.Body)
	}

	rec = rg.as(user, http.MethodPatch, itemPrefix+agentA2, bodyRenamed)
	if !strings.Contains(rec.Body.String(), `"appScopes":[]`) {
		t.Errorf("patch = %s, want an empty appScopes", rec.Body)
	}

	rec = rg.as(user, http.MethodDelete, itemPrefix+agentA1, "")
	if !strings.Contains(rec.Body.String(), `"appScopes":["pages:read","mcp:read"]`) {
		t.Errorf("revoke = %s, want the agent's appScopes", rec.Body)
	}
}

// TestAStoredAppScopeListThatIsNotOneReportsAsEmpty: the response never reports
// more than the stored text says (the store reads it leniently), so a damaged or
// foreign list is the empty list in the response, as the authsu list is.
func TestAStoredAppScopeListThatIsNotOneReportsAsEmpty(t *testing.T) {
	t.Parallel()

	for name, stored := range map[string]string{
		"not json":                `not a list`,
		"an authsu name":          `["agent:read"]`,
		"a bundle":                `["` + scope.DefaultAgent + `"]`,
		"an object":               `{"pages:read":1}`,
		"null":                    `null`,
		"a number":                `1`,
		"a name that is a prefix": `["pages:rea"]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			agent := stored0(agentA1)
			agent.AppScopes = audience.ReadAppScopes(stored)
			rg.seed(userA, agent)

			rec := rg.as(rg.signIn(userA, roleMember), http.MethodGet, itemPrefix+agentA1, "")
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"appScopes":[]`) {
				t.Errorf("response = %d %s, want an empty appScopes", rec.Code, rec.Body)
			}
		})
	}
}

// stored0 is a stored agent with the fixture's name and no app scopes.
func stored0(id string) store.Agent { return stored(id, "n", 1, nil) }
