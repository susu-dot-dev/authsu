//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// agents_profile_test.go drives the profile of /api/agent against the real
// Worker: that a PATCH of the profile is an RFC 7396 merge patch done by the
// real SQLite's json_patch inside the UPDATE (a member sent sets, null removes,
// absent is kept), that the merged text passes the real CHECK at its largest,
// and that a refused patch, or one for a revoked agent, writes nothing.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const (
	// agCodeBadProfile and agCodeUnknownMember are input.CodeInvalidAgentProfile
	// and input.CodeUnknownAgentProfileMember.
	agCodeBadProfile    = "invalid_agent_profile"
	agCodeUnknownMember = "unknown_agent_profile_member"

	// agSpriteMax is input.MaxSpriteBytes.
	agSpriteMax = 63
)

// agProfileInDB is the stored profile text of an agent.
func agProfileInDB(t *testing.T, id string) string {
	t.Helper()

	return scalar(t, "SELECT profile FROM agents WHERE id = ?", id)
}

// agShownProfile is the profile member of a response, as sent.
func agShownProfile(t *testing.T, r reply) string {
	t.Helper()

	return string(agDecode[struct {
		Profile json.RawMessage `json:"profile"`
	}](t, r).Profile)
}

// TestAgentProfileMergePatch: each step patches the agent and checks the
// response and the stored text, so an overwrite, a removal, a removal of what is
// not there, an empty patch and a rename that leaves the profile alone are
// exercised in order against the real json_patch. The steps share one agent.
//
//nolint:paralleltest // shares one database
func TestAgentProfileMergePatch(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	seedAgent(t, idAgentA, owner, "painter")

	item := agItem(idAgentA)

	if got := agProfileInDB(t, idAgentA); got != "{}" {
		t.Fatalf("a new agent's profile = %s, want {}", got)
	}

	steps := []struct {
		name, body, want string
	}{
		{"set a sprite", `{"profile":{"sprite":"cat"}}`, `{"sprite":"cat"}`},
		{"overwrite it", `{"profile":{"sprite":"dog"}}`, `{"sprite":"dog"}`},
		{"an empty patch keeps it", `{"profile":{}}`, `{"sprite":"dog"}`},
		{"a rename keeps it", `{"name":"renamed"}`, `{"sprite":"dog"}`},
		{"a null profile is absent", `{"name":"again","profile":null}`, `{"sprite":"dog"}`},
		{"a null sprite removes it", `{"profile":{"sprite":null}}`, `{}`},
		{"removing it again is a no-op", `{"profile":{"sprite":null}}`, `{}`},
		{"set it again beside a rename", `{"name":"third","profile":{"sprite":"pixel-cat_2"}}`, `{"sprite":"pixel-cat_2"}`},
		{"the longest sprite over a short one", `{"profile":{"sprite":"` + strings.Repeat("z", agSpriteMax) + `"}}`,
			`{"sprite":"` + strings.Repeat("z", agSpriteMax) + `"}`},
		{"a short sprite over the longest", `{"profile":{"sprite":"a"}}`, `{"sprite":"a"}`},
		{"the longest again", `{"profile":{"sprite":"` + strings.Repeat("y", agSpriteMax) + `"}}`,
			`{"sprite":"` + strings.Repeat("y", agSpriteMax) + `"}`},
		{"the longest over the longest", `{"profile":{"sprite":"` + strings.Repeat("x", agSpriteMax) + `"}}`,
			`{"sprite":"` + strings.Repeat("x", agSpriteMax) + `"}`},
		{"removed from the longest", `{"profile":{"sprite":null}}`, `{}`},
	}

	for _, step := range steps {
		got := patch(t, item, []byte(step.body), world.tokenB)
		got.expect(t, step.name, http.StatusOK, "")

		if shown := agShownProfile(t, got); shown != step.want {
			t.Errorf("%s: response profile = %s, want %s", step.name, shown, step.want)
		}

		if stored := agProfileInDB(t, idAgentA); stored != step.want {
			t.Errorf("%s: stored profile = %s, want %s", step.name, stored, step.want)
		}

		// A read shows what the write left.
		if shown := agShownProfile(t, get(t, item, world.tokenB)); shown != step.want {
			t.Errorf("%s: a read shows %s, want %s", step.name, shown, step.want)
		}
	}
}

// TestAgentProfileMergeIsDoneByTheDatabase: json_patch merges into what is
// stored, not into what a request could have read first, so a member the patch
// does not name survives, a stored profile that is not an object is replaced
// (RFC 7396), and the merged text is compact whatever the stored one looked like.
//
//nolint:paralleltest // shares one database
func TestAgentProfileMergeIsDoneByTheDatabase(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID
	item := agItem(idAgentA)

	tests := []struct {
		name, stored, body, want string
	}{
		{"an unnamed member survives a set", `{"sprite":"cat","future":{"a":1}}`,
			`{"profile":{"sprite":"dog"}}`, `{"sprite":"dog","future":{"a":1}}`},
		{"an unnamed member survives a removal", `{"sprite":"cat","future":[1,2]}`,
			`{"profile":{"sprite":null}}`, `{"future":[1,2]}`},
		{"an unnamed member survives an empty patch", `{"future":true}`,
			`{"profile":{}}`, `{"future":true}`},
		{"stored whitespace is not kept", ` { "sprite" : "cat" } `,
			`{"profile":{"sprite":"dog"}}`, `{"sprite":"dog"}`},
		{"a stored array is replaced", `[1,2]`, `{"profile":{"sprite":"dog"}}`, `{"sprite":"dog"}`},
		{"a stored string is replaced", `"cat"`, `{"profile":{"sprite":"dog"}}`, `{"sprite":"dog"}`},
		{"a stored null is replaced", `null`, `{"profile":{"sprite":"dog"}}`, `{"sprite":"dog"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seedAgent(t, idAgentA, owner, "painter")
			seed(t, "UPDATE agents SET profile = ? WHERE id = ?", tt.stored, idAgentA)

			patch(t, item, []byte(tt.body), world.tokenB).expect(t, tt.name, http.StatusOK, "")

			if stored := agProfileInDB(t, idAgentA); stored != tt.want {
				t.Errorf("stored profile = %s, want %s", stored, tt.want)
			}
		})

		seed(t, "DELETE FROM agents WHERE id = ?", idAgentA)
	}
}

// TestAgentProfilePatchRefusals: a refused patch is a 400 whose code is the
// parser's, and nothing is written, not even a rename beside it. A revoked agent
// keeps its profile, and one that is not the caller's is not found.
//
//nolint:paralleltest // shares one database
func TestAgentProfilePatchRefusals(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	seedAgent(t, idAgentA, owner, "painter")
	seed(t, "UPDATE agents SET profile = '{\"sprite\":\"cat\"}' WHERE id = ?", idAgentA)

	item := agItem(idAgentA)

	for _, c := range []struct{ name, raw, code string }{
		{"an empty sprite", `{"sprite":""}`, agCodeBadProfile},
		{"an upper case sprite", `{"sprite":"Cat"}`, agCodeBadProfile},
		{"a sprite one over", `{"sprite":"` + strings.Repeat("a", agSpriteMax+1) + `"}`, agCodeBadProfile},
		{"a sprite with a NUL", `{"sprite":"a\u0000b"}`, agCodeBadProfile},
		{"an unknown member", `{"colour":"red"}`, agCodeUnknownMember},
		{"an unknown member that is null", `{"colour":null}`, agCodeUnknownMember},
		{"an unknown member beside a sprite", `{"sprite":"dog","colour":"red"}`, agCodeUnknownMember},
		{"a member in another case", `{"Sprite":"dog"}`, agCodeUnknownMember},
		{"a repeated sprite", `{"sprite":"a","sprite":null}`, "duplicate_field"},
		{"a sprite that is a number", `{"sprite":1}`, "invalid_field_type"},
		{"a profile that is an array", `[]`, "invalid_field_type"},
		{"a profile that is a string", `"cat"`, "invalid_field_type"},
	} {
		t.Run(c.name, func(t *testing.T) {
			patch(t, item, []byte(`{"name":"renamed","profile":`+c.raw+`}`), world.tokenB).
				expect(t, c.name, http.StatusBadRequest, c.code)

			if got := scalar(t, "SELECT name||'|'||profile FROM agents WHERE id = ?", idAgentA); got != `painter|{"sprite":"cat"}` {
				t.Errorf("a refused patch changed the agent: %s", got)
			}
		})
	}

	// Another user's agent is not found, and is not changed.
	patch(t, item, []byte(`{"profile":{"sprite":null}}`), world.tokenA).
		expect(t, "another user's agent", http.StatusNotFound, agCodeMissing)

	if got := agProfileInDB(t, idAgentA); got != `{"sprite":"cat"}` {
		t.Errorf("another user changed the profile: %s", got)
	}

	// A revoked agent is final.
	del(t, item, world.tokenB).expect(t, "revoke", http.StatusOK, "")

	patch(t, item, []byte(`{"profile":{"sprite":null}}`), world.tokenB).
		expect(t, "profile of a revoked agent", http.StatusConflict, agCodeRevoked)

	if got := agProfileInDB(t, idAgentA); got != `{"sprite":"cat"}` {
		t.Errorf("a revoked agent's profile changed: %s", got)
	}
}

// TestAgentProfileCreate: a create stores the whole profile it is given, the
// longest included, and a profile that is null, empty or absent is `{}`.
//
//nolint:paralleltest // shares one database
func TestAgentProfileCreate(t *testing.T) {
	world := agNewPair(t, roleMember)

	tests := []struct {
		name, body, want string
	}{
		{"none", `{"name":"a"}`, `{}`},
		{"null", `{"name":"a","profile":null}`, `{}`},
		{"empty", `{"name":"a","profile":{}}`, `{}`},
		{"a null sprite", `{"name":"a","profile":{"sprite":null}}`, `{}`},
		{"a sprite", `{"name":"a","profile":{"sprite":"cat"}}`, `{"sprite":"cat"}`},
		{"the longest sprite", `{"name":"a","profile":{"sprite":"` + strings.Repeat("z", agSpriteMax) + `"}}`,
			`{"sprite":"` + strings.Repeat("z", agSpriteMax) + `"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := post(t, pathAgent, []byte(tt.body), world.tokenB)
			got.expect(t, tt.name, http.StatusCreated, "")

			created := agDecode[struct {
				Agent struct {
					ID      string          `json:"id"`
					Profile json.RawMessage `json:"profile"`
				} `json:"agent"`
			}](t, got)

			if string(created.Agent.Profile) != tt.want {
				t.Errorf("response profile = %s, want %s", created.Agent.Profile, tt.want)
			}

			if stored := agProfileInDB(t, created.Agent.ID); stored != tt.want {
				t.Errorf("stored profile = %s, want %s", stored, tt.want)
			}
		})
	}

	// A create takes a full profile, not a patch: an unknown member is refused by
	// the body decoder.
	post(t, pathAgent, []byte(`{"name":"a","profile":{"colour":"red"}}`), world.tokenB).
		expect(t, "unknown member", http.StatusBadRequest, "unknown_field")
}
