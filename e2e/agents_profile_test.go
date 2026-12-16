//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const (
	agCodeBadPicture = "invalid_picture"
	agSpriteMax      = 63
)

func agPictureInDB(t *testing.T, id string) string {
	t.Helper()

	return scalar(t, "SELECT picture FROM agents WHERE id = ?", id)
}

func agShownPicture(t *testing.T, r reply) string {
	t.Helper()

	return agDecode[struct {
		Picture string `json:"picture"`
	}](t, r).Picture
}

//nolint:paralleltest // shares one database
func TestAgentPicturePatch(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	seedAgent(t, idAgentA, owner, "painter")

	item := agItem(idAgentA)
	spriteURL := target.apiOrigin + "/picture/sprite?variant="

	if got := agPictureInDB(t, idAgentA); got != "" {
		t.Fatalf("a new agent's picture = %q, want empty", got)
	}

	steps := []struct {
		name, body, want, wantShown string
	}{
		{"set a sprite", `{"picture":"sprite:courier"}`, spriteCourier, spriteURL + "courier"},
		{"overwrite with monogram", `{"picture":"monogram:cobalt:AK"}`, "monogram:cobalt:AK",
			target.apiOrigin + "/picture/monogram?text=AK&theme=cobalt"},
		{"clear with null", `{"picture":null}`, "", ""},
		{"empty name patch keeps picture", `{"picture":"sprite:sari"}`, "sprite:sari", spriteURL + "sari"},
		{"rename alone keeps picture", `{"name":"sculptor"}`, "sprite:sari", spriteURL + "sari"},
	}

	for _, step := range steps {
		patch(t, item, []byte(step.body), world.tokenB).expect(t, step.name, http.StatusOK, "")

		if stored := agPictureInDB(t, idAgentA); stored != step.want {
			t.Fatalf("%s: stored picture = %q, want %q", step.name, stored, step.want)
		}

		if shown := agShownPicture(t, get(t, item, world.tokenB)); shown != step.wantShown {
			t.Errorf("%s: shown picture = %q, want %q", step.name, shown, step.wantShown)
		}
	}
}

//nolint:paralleltest // shares one database
func TestAgentPicturePatchRefusals(t *testing.T) {
	world := agNewPair(t, roleMember)
	seedAgent(t, idAgentA, world.b.userID, "painter")
	seed(t, "UPDATE agents SET picture = 'sprite:courier' WHERE id = ?", idAgentA)

	item := agItem(idAgentA)

	cases := []struct {
		name, raw, code string
	}{
		{"empty picture", `""`, agCodeBadPicture},
		{"upper case sprite", `"sprite:Cat"`, agCodeBadPicture},
		{"unknown sprite", `"sprite:pixel-cat"`, agCodeBadPicture},
		{"sprite one over", `"sprite:` + strings.Repeat("a", agSpriteMax+1) + `"`, agCodeBadPicture},
		{"upload prefix from client", `"upload:0123456789abcdef0123456789abcdef"`, agCodeBadPicture},
		{"array", `[]`, "invalid_field_type"},
		{"object", `{}`, "invalid_field_type"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			patch(t, item, []byte(`{"name":"renamed","picture":`+c.raw+`}`), world.tokenB).
				expect(t, c.name, http.StatusBadRequest, c.code)

			if got := scalar(t, "SELECT name||'|'||picture FROM agents WHERE id = ?", idAgentA); got != "painter|sprite:courier" {
				t.Errorf("refused patch changed agent to %q", got)
			}
		})
	}

	patch(t, item, []byte(`{"picture":null}`), world.tokenA).
		expect(t, "other user cannot clear picture", http.StatusNotFound, "agent_not_found")

	if got := agPictureInDB(t, idAgentA); got != spriteCourier {
		t.Errorf("other user changed picture: %q", got)
	}

	seed(t, "UPDATE agents SET revoked_at = 1 WHERE id = ?", idAgentA)

	patch(t, item, []byte(`{"picture":null}`), world.tokenB).
		expect(t, "revoked agent", http.StatusConflict, agCodeRevoked)

	if got := agPictureInDB(t, idAgentA); got != spriteCourier {
		t.Errorf("revoked agent picture changed: %q", got)
	}
}

//nolint:paralleltest // shares one database
func TestAgentPictureCreate(t *testing.T) {
	world := agNewPair(t, roleMember)
	spriteURL := target.apiOrigin + "/picture/sprite?variant="

	for _, tc := range []struct {
		name, body, want, wantShown string
	}{
		{"absent", `{"name":"a"}`, "", ""},
		{"null", `{"name":"a","picture":null}`, "", ""},
		{"sprite", `{"name":"a","picture":"sprite:courier"}`, spriteCourier,
			spriteURL + "courier"},
		{"monogram", `{"name":"a","picture":"monogram:cobalt:AK"}`, "monogram:cobalt:AK",
			target.apiOrigin + "/picture/monogram?text=AK&theme=cobalt"},
		{"sari sprite", `{"name":"a","picture":"sprite:sari"}`, "sprite:sari", spriteURL + "sari"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := post(t, pathAgent, []byte(tc.body), world.tokenB)
			rec.expect(t, tc.name, http.StatusCreated, "")

			var created struct {
				Agent struct {
					ID      string `json:"id"`
					Picture string `json:"picture"`
				} `json:"agent"`
			}

			agDecodeInto(t, rec.body, &created)

			if created.Agent.Picture != tc.wantShown {
				t.Errorf("response picture = %q, want %q", created.Agent.Picture, tc.wantShown)
			}

			if stored := agPictureInDB(t, created.Agent.ID); stored != tc.want {
				t.Errorf("stored picture = %q, want %q", stored, tc.want)
			}
		})
	}

	post(t, pathAgent, []byte(`{"name":"a","picture":"upload:0123456789abcdef0123456789abcdef"}`), world.tokenB).
		expect(t, "client upload prefix refused", http.StatusBadRequest, agCodeBadPicture)
}

func agDecodeInto(t *testing.T, body string, out any) {
	t.Helper()

	err := json.Unmarshal([]byte(body), out)
	if err != nil {
		t.Fatalf("decode: %v\n%s", err, body)
	}
}
