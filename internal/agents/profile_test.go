//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package agents_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/agents"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// jsonNull is the JSON null.
const jsonNull = "null"

// codeInvalidProfile is the refusal of a sprite that is not one.
const codeInvalidProfile = "invalid_agent_profile"

// profileBodyOf is a create body for an agent named "a" whose profile member is
// the raw JSON given.
func profileBodyOf(raw string) string { return `{"name":"a","profile":` + raw + `}` }

// longestSprite is the longest sprite there is.
func longestSprite() string { return strings.Repeat("z", input.MaxSpriteBytes) }

// TestCreateAcceptsAProfile: what a create stores and shows, for each way of
// sending a profile. The store is given the profile's JSON, the response shows
// the same object, and a read of the agent agrees.
func TestCreateAcceptsAProfile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		// want is the profile as stored and as shown.
		want string
	}{
		{"no profile member", labelledBody(""), `{}`},
		{"a null profile", profileBodyOf(jsonNull), `{}`},
		{"an empty profile", profileBodyOf(`{}`), `{}`},
		{"a null sprite", profileBodyOf(`{"sprite":null}`), `{}`},
		{"a sprite", profileBodyOf(`{"sprite":"cat"}`), `{"sprite":"cat"}`},
		{"every character of the alphabet", profileBodyOf(`{"sprite":"az09_-"}`), `{"sprite":"az09_-"}`},
		{"the longest sprite", profileBodyOf(spriteOf(longestSprite())), spriteOf(longestSprite())},
		{"a sprite escaped in JSON", profileBodyOf(`{"sprite":"c\u0061t"}`), `{"sprite":"cat"}`},
		{"whitespace in the body", profileBodyOf(` { "sprite" : "cat" } `), `{"sprite":"cat"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection, tt.body)

			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d, body %.300q, want 201", rec.Code, rec.Body.String())
			}

			if got := string(created(t, rec.Body.Bytes()).Agent.Profile); got != tt.want {
				t.Errorf("response profile = %s, want %s", got, tt.want)
			}

			if len(rg.store.calls) != 1 || rg.store.calls[0].agent.Profile.JSON() != tt.want {
				t.Errorf("store calls = %+v, want one create of the profile %s", rg.store.calls, tt.want)
			}

			read := rg.as(rg.signIn(userA, roleMember), http.MethodGet, itemPrefix+newAgentID, "")
			if got := string(agentFrom(t, read).Profile); got != tt.want {
				t.Errorf("a read of the new agent shows the profile %s, want %s", got, tt.want)
			}
		})
	}
}

// spriteOf is the profile with this sprite, as raw JSON.
func spriteOf(sprite string) string { return `{"sprite":"` + sprite + `"}` }

// badProfileBodies are the bodies a bad profile makes, for a create (bodyOf
// builds it) and for a PATCH, and what each is refused as.
func badProfileBodies() []struct{ name, raw, code string } {
	return []struct{ name, raw, code string }{
		{"an upper case sprite", `{"sprite":"Cat"}`, codeInvalidProfile},
		{"an empty sprite is not an absent one", `{"sprite":""}`, codeInvalidProfile},
		{"a sprite with a dot", `{"sprite":"a.b"}`, codeInvalidProfile},
		{"a sprite with a space", `{"sprite":"a b"}`, codeInvalidProfile},
		{"a sprite with a NUL", `{"sprite":"a\u0000b"}`, codeInvalidProfile},
		{"a sprite with a newline", `{"sprite":"a\n"}`, codeInvalidProfile},
		{"a sprite of another script", `{"sprite":"\u0430"}`, codeInvalidProfile},
		{"an emoji sprite", `{"sprite":"\ud83d\ude00"}`, codeInvalidProfile},
		{"a SQL-looking sprite", `{"sprite":"'; DROP TABLE agents; --"}`, codeInvalidProfile},
		{"a sprite one over the limit", spriteOf(strings.Repeat("a", input.MaxSpriteBytes+1)), codeInvalidProfile},
		{"a sprite far over the limit", spriteOf(strings.Repeat("a", 5000)), codeInvalidProfile},
		{"an unknown member", `{"colour":"red"}`, codeUnknownField},
		{"an unknown member beside a sprite", `{"sprite":"cat","colour":"red"}`, codeUnknownField},
		{"a member in another case", `{"Sprite":"cat"}`, codeUnknownField},
		{"a sprite given twice", `{"sprite":"cat","sprite":"dog"}`, "duplicate_field"},
		{"a sprite that is a number", `{"sprite":1}`, codeFieldType},
		{"a sprite that is an object", `{"sprite":{}}`, codeFieldType},
		{"a profile that is a string", `"cat"`, codeFieldType},
		{"a profile that is an array", `[]`, codeFieldType},
		{"a profile that is a number", `1`, codeFieldType},
		{"a profile that is a boolean", `true`, codeFieldType},
	}
}

// TestCreateRefusesABadProfile: every refusal is a 400 with its code, before a
// key is created and before anything is written.
func TestCreateRefusesABadProfile(t *testing.T) {
	t.Parallel()

	for _, tt := range badProfileBodies() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection, profileBodyOf(tt.raw))

			wantCode(t, rg, rec, http.StatusBadRequest, tt.code)
			rg.untouched()
		})
	}
}

// TestCreateProfileRefusalIsFixed pins the exact body of a refused sprite, and
// that the sprite sent is never echoed back.
func TestCreateProfileRefusalIsFixed(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rec := rg.as(rg.signIn(userA, roleMember), http.MethodPost, collection, profileBodyOf(`{"sprite":"Secret-Value"}`))

	wantFailure(t, rg, rec, http.StatusBadRequest,
		errorBody(codeInvalidProfile, "sprite must be 1 to 63 characters, each a lower-case letter, a digit, '_' or '-'"),
		codeInvalidProfile)
}

// TestAnAgentCreatesAgentsWithAProfile: a profile is presentation and carries no
// authority, so an agent that may create agents chooses the new agent's profile
// freely, and it is never copied from the creating agent.
func TestAnAgentCreatesAgentsWithAProfile(t *testing.T) {
	t.Parallel()

	creator := scope.List{bundleAgent, agentCreate, agentRead}

	tests := []struct {
		name, body, want string
	}{
		{"none is not the creator's", `{"name":"a"}`, `{}`},
		{"its own", profileBodyOf(`{"sprite":"dog"}`), `{"sprite":"dog"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, stored(agentA1, "creator", 1, nil))
			rg.store.rows[0].agent.Scopes = creator.JSON()
			rg.store.rows[0].agent.Profile = `{"sprite":"cat"}`

			rec := rg.withKey(agentCaller(rg, creator, creator), http.MethodPost, collection, tt.body)
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d (%s), want 201", rec.Code, rec.Body)
			}

			if got := string(created(t, rec.Body.Bytes()).Agent.Profile); got != tt.want {
				t.Errorf("response profile = %s, want %s", got, tt.want)
			}

			if got := rg.store.calls[0].agent.Profile.JSON(); got != tt.want {
				t.Errorf("written profile = %s, want %s", got, tt.want)
			}

			if got := rg.store.agent(t, agentA1).Profile; got != `{"sprite":"cat"}` {
				t.Errorf("the creating agent's profile = %s, want it unchanged", got)
			}
		})
	}
}

// TestPatchProfile: a profile in a PATCH is a JSON merge patch (RFC 7396) of the
// stored one, alone or with other changes: a member sent overwrites, one sent as
// null is removed, and one left out is kept. A null profile is absent.
func TestPatchProfile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// before is the agent's stored profile.
		before string
		body   string
		// after is the profile stored and shown afterwards, and agentName the name.
		after, agentName string
	}{
		{"set a sprite", `{}`, `{"profile":{"sprite":"cat"}}`, `{"sprite":"cat"}`, nameAlpha},
		{"replace a sprite", `{"sprite":"cat"}`, `{"profile":{"sprite":"dog"}}`, `{"sprite":"dog"}`, nameAlpha},
		{"the same sprite", `{"sprite":"cat"}`, `{"profile":{"sprite":"cat"}}`, `{"sprite":"cat"}`, nameAlpha},
		{"an empty patch keeps it", `{"sprite":"cat"}`, `{"profile":{}}`, `{"sprite":"cat"}`, nameAlpha},
		{"a null sprite removes it", `{"sprite":"cat"}`, `{"profile":{"sprite":null}}`, `{}`, nameAlpha},
		{"a null sprite that is not there", `{}`, `{"profile":{"sprite":null}}`, `{}`, nameAlpha},
		{"an empty patch of an empty profile", `{}`, `{"profile":{}}`, `{}`, nameAlpha},
		{"a member this patch does not name is kept", `{"sprite":"cat","x":1}`,
			`{"profile":{"sprite":"dog"}}`, `{"sprite":"dog","x":1}`, nameAlpha},
		{"a stored profile that is not an object is replaced", `[1]`, `{"profile":{"sprite":"dog"}}`,
			`{"sprite":"dog"}`, nameAlpha},
		{"with a rename", `{}`, `{"name":"renamed","profile":{"sprite":"cat"}}`, `{"sprite":"cat"}`, "renamed"},
		{"a rename alone keeps it", `{"sprite":"cat"}`, `{"name":"renamed"}`, `{"sprite":"cat"}`, "renamed"},
		{"a null profile is absent", `{"sprite":"cat"}`, `{"name":"renamed","profile":null}`, `{"sprite":"cat"}`, "renamed"},
		{"labels alone keep it", `{"sprite":"cat"}`, `{"addLabels":["a"]}`, `{"sprite":"cat"}`, nameAlpha},
		{"the longest sprite over the longest", spriteOf(longestSprite()),
			`{"profile":` + spriteOf(strings.Repeat("y", input.MaxSpriteBytes)) + `}`,
			spriteOf(strings.Repeat("y", input.MaxSpriteBytes)), nameAlpha},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, stored(agentA1, nameAlpha, 100, nil))
			rg.store.rows[0].agent.Profile = tt.before

			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPatch, itemPrefix+agentA1, tt.body)

			got := agentFrom(t, rec)
			if string(got.Profile) != tt.after || got.Name != tt.agentName {
				t.Errorf("response = name %q, profile %s; want %q and %s", got.Name, got.Profile, tt.agentName, tt.after)
			}

			if stored := rg.store.agent(t, agentA1).Profile; stored != tt.after {
				t.Errorf("stored profile = %s, want %s", stored, tt.after)
			}
		})
	}
}

// TestPatchProfileReachesTheStoreAsGiven: the store is given the merge patch,
// with an explicit null for a removal and `{}` for an empty patch, which is how
// removing differs from leaving alone. A profile that is absent or null is nil.
func TestPatchProfileReachesTheStoreAsGiven(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, body string
		want       *string
	}{
		{"a sprite", `{"profile":{"sprite":"cat"}}`, new(`{"sprite":"cat"}`)},
		{"a null sprite", `{"profile":{"sprite":null}}`, new(`{"sprite":null}`)},
		{"an empty patch", `{"profile":{}}`, new(`{}`)},
		{"a null profile", `{"name":"x","profile":null}`, nil},
		{"no profile", `{"name":"x"}`, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, stored(agentA1, nameAlpha, 100, nil))

			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPatch, itemPrefix+agentA1, tt.body)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
			}

			got := rg.store.calls[0].patch.Profile

			switch {
			case tt.want == nil && got != nil:
				t.Errorf("the store was given the patch %s, want none", got.JSON())
			case tt.want != nil && (got == nil || got.JSON() != *tt.want):
				t.Errorf("the store was given %v, want %s", got, *tt.want)
			}
		})
	}
}

// badPatchProfileBodies are badProfileBodies as a PATCH refuses them: a member
// that is not known is the patch parser's refusal, not the body decoder's.
func badPatchProfileBodies() []struct{ name, raw, code string } {
	bodies := badProfileBodies()

	for i := range bodies {
		if bodies[i].code == codeUnknownField {
			bodies[i].code = codeUnknownProfileMember
		}
	}

	return bodies
}

// codeUnknownProfileMember is the refusal of a profile patch member that is not
// known.
const codeUnknownProfileMember = "unknown_agent_profile_member"

// TestPatchRefusesABadProfile: every refusal is a 400 with its code, with
// nothing written, even beside a valid rename.
func TestPatchRefusesABadProfile(t *testing.T) {
	t.Parallel()

	for _, tt := range badPatchProfileBodies() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, stored(agentA1, nameAlpha, 100, nil))

			rec := rg.as(rg.signIn(userA, roleMember), http.MethodPatch, itemPrefix+agentA1,
				`{"name":"renamed","profile":`+tt.raw+`}`)

			wantCode(t, rg, rec, http.StatusBadRequest, tt.code)
			rg.untouched()
		})
	}
}

// TestPatchProfileUnknownMemberRefusalIsFixed pins the exact body of a refused
// patch member, and that the member's name is never echoed back.
func TestPatchProfileUnknownMemberRefusalIsFixed(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, nameAlpha, 100, nil))

	rec := rg.as(rg.signIn(userA, roleMember), http.MethodPatch, itemPrefix+agentA1,
		`{"profile":{"secret-name":null}}`)

	wantFailure(t, rg, rec, http.StatusBadRequest,
		errorBody(codeUnknownProfileMember, "profile has a member that is not known; the members are: sprite"),
		codeUnknownProfileMember)
}

// TestPatchProfileOfARevokedAgentIsRefused: a revoked agent is final, its
// profile included.
func TestPatchProfileOfARevokedAgentIsRefused(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, nameAlpha, 100, new(int64(150))))

	rec := rg.as(rg.signIn(userA, roleMember), http.MethodPatch, itemPrefix+agentA1, `{"profile":{"sprite":"cat"}}`)

	wantFailure(t, rg, rec, http.StatusConflict, bodyRevoked, codeRevoked)

	if got := rg.store.agent(t, agentA1).Profile; got != `{}` {
		t.Errorf("a revoked agent's profile = %s, want it unchanged", got)
	}
}

// TestStoredProfileIsCheckedOnTheWayOut: a stored profile that is not a JSON
// object is logged, naming the agent, and the agent is served with an empty one,
// in every response that shows an agent. The request does not fail, so one
// corrupt row cannot hide the others, nor report a revocation that was applied
// as failed. A profile that is an object is sent as stored.
func TestStoredProfileIsCheckedOnTheWayOut(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		stored string
		// shown is the profile served, and defect is whether it is logged.
		shown  string
		defect bool
	}{
		{"an empty object", `{}`, `{}`, false},
		{"a sprite", `{"sprite":"cat"}`, `{"sprite":"cat"}`, false},
		{"an object with other members, as stored", `{"sprite":"cat","x":[1,{"y":null}]}`,
			`{"sprite":"cat","x":[1,{"y":null}]}`, false},
		{"an object with leading whitespace, which JSON encoding trims", " \n\t{\"a\":1}", `{"a":1}`, false},
		{"an array", `[]`, `{}`, true},
		{"null", jsonNull, `{}`, true},
		{"a string", `"cat"`, `{}`, true},
		{"a number", `1`, `{}`, true},
		{"empty text", ``, `{}`, true},
		{"text that is not JSON", `cat`, `{}`, true},
		{"an object that is cut short", `{"a":`, `{}`, true},
		{"an object followed by more", `{"a":1}{"b":2}`, `{}`, true},
		{"an object with invalid UTF-8", "{\"a\":\"\xff\"}", `{}`, true},
	}

	requests := []struct {
		name, method, target, body string
	}{
		{"get", http.MethodGet, itemPrefix + agentA1, ""},
		{"list", http.MethodGet, collection, ""},
		{"patch", http.MethodPatch, itemPrefix + agentA1, `{"name":"renamed"}`},
		{"revoke", http.MethodDelete, itemPrefix + agentA1, ""},
	}

	for _, tt := range tests {
		for _, req := range requests {
			t.Run(tt.name+"/"+req.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rg.seed(userA, stored(agentA1, nameAlpha, 100, nil))
				rg.store.rows[0].agent.Profile = tt.stored

				rec := rg.as(rg.signIn(userA, roleMember), req.method, req.target, req.body)
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, body %q, want 200", rec.Code, rec.Body.String())
				}

				shown := shownAgent(t, rec).Profile
				if string(shown) != tt.shown {
					t.Errorf("profile served = %s, want %s", shown, tt.shown)
				}

				checkProfileLogged(t, rg, tt.defect)
			})
		}
	}
}

// shownAgent is the one agent a response shows, whether it is the body or the
// only member of a list.
func shownAgent(t *testing.T, rec *httptest.ResponseRecorder) agents.Agent {
	t.Helper()

	if strings.HasPrefix(rec.Body.String(), `{"agents"`) {
		page := listFrom(t, rec)
		if len(page.Agents) != 1 {
			t.Fatalf("listed %d agents, want 1: %s", len(page.Agents), rec.Body)
		}

		return page.Agents[0]
	}

	return agentFrom(t, rec)
}

// checkProfileLogged checks that the stored-profile defect was logged exactly
// when it should be: once, under its code, naming the agent in the cause.
func checkProfileLogged(t *testing.T, rg *rig, defect bool) {
	t.Helper()

	if !defect {
		if len(rg.logged) != 0 {
			t.Errorf("logged %v, want nothing", rg.logged)
		}

		return
	}

	if len(rg.logged) != 1 || rg.logged[0].Code != agents.CodeProfileInvalid {
		t.Fatalf("logged %v, want one %q", rg.logged, agents.CodeProfileInvalid)
	}

	if !strings.Contains(rg.logged[0].Error(), agentA1) {
		t.Errorf("the log entry %q does not name the agent %s", rg.logged[0], agentA1)
	}
}

// TestOneCorruptProfileDoesNotHideTheOthers: a list holds every agent, the
// corrupt one with an empty profile and the others as they are.
func TestOneCorruptProfileDoesNotHideTheOthers(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, nameAlpha, 100, nil), stored(agentA2, "beta", 200, nil),
		stored(agentA3, "gamma", 300, nil))
	rg.store.rows[0].agent.Profile = `[1]`
	rg.store.rows[1].agent.Profile = `{"sprite":"dog"}`

	rec := rg.as(rg.signIn(userA, roleMember), http.MethodGet, collection, "")

	page := listFrom(t, rec)
	if len(page.Agents) != 3 {
		t.Fatalf("listed %d agents, want 3: %s", len(page.Agents), rec.Body)
	}

	want := map[string]string{agentA1: `{}`, agentA2: `{"sprite":"dog"}`, agentA3: `{}`}
	for _, agent := range page.Agents {
		if string(agent.Profile) != want[agent.ID] {
			t.Errorf("agent %s profile = %s, want %s", agent.ID, agent.Profile, want[agent.ID])
		}
	}

	if len(rg.logged) != 1 || rg.logged[0].Code != agents.CodeProfileInvalid {
		t.Errorf("logged %v, want one %q", rg.logged, agents.CodeProfileInvalid)
	}
}
