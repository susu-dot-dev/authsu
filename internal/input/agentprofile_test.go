//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package input_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
)

// spriteCases are the sprites the parser must accept and refuse. The alphabet
// is [a-z0-9_-], so the label cases that hold a dot are refused here, and the
// bound is in bytes.
func spriteCases() []parseCase {
	return []parseCase{
		{"one letter", "a", true},
		{"one digit", "0", true},
		{"an underscore", "_", true},
		{"a dash", "-", true},
		{"a word", "cat", true},
		{"with a dash", "pixel-cat", true},
		{"with an underscore", "pixel_cat", true},
		{"every allowed class", "az09_-", true},
		{"exactly the maximum", strings.Repeat("a", input.MaxSpriteBytes), true},
		{"one over the maximum", strings.Repeat("a", input.MaxSpriteBytes+1), false},
		{"far over the maximum, hostile tail", strings.Repeat("a", 4096) + "\x00", false},
		{"empty is refused, not read as absent", "", false},
		{"a dot, which a label allows", "a.b", false},
		{"upper case is not an alias", "Cat", false},
		{"a space", "a b", false},
		{"a trailing newline", "cat\n", false},
		{"NUL", "a\x00b", false},
		{"a quote", `a"b`, false},
		{"a backslash", `a\b`, false},
		{"a slash", "a/b", false},
		{"a SQL injection", "' OR '1'='1", false},
		{"e acute (NFC)", "caf\u00e9", false},
		{"a cyrillic a that looks latin", "\u0430", false},
		{"a zero-width space", "a\u200bb", false},
		{"an emoji", "\U0001F600", false},
		{"an invalid UTF-8 byte", "a\xffb", false},
	}
}

func parseSpriteText(raw string) (string, error) {
	profile, err := input.ParseAgentProfile(&raw)
	if err != nil {
		return "", err //nolint:wrapcheck // the refusal itself is what the table checks
	}

	sprite, set := profile.Sprite()
	if !set {
		return "", nil
	}

	return sprite, nil
}

func TestParseAgentProfileSprite(t *testing.T) {
	t.Parallel()
	runStringTable(t, spriteCases(), parseSpriteText, input.CodeInvalidAgentProfile)
}

var spritePattern = regexp.MustCompile(`^[a-z0-9_-]{1,63}$`)

func FuzzParseAgentProfile(f *testing.F) {
	fuzzString(f, seedsOf(spriteCases()),
		func(raw string) (input.AgentProfile, error) { return input.ParseAgentProfile(&raw) },
		func(p input.AgentProfile) string { sprite, _ := p.Sprite(); return sprite },
		input.CodeInvalidAgentProfile, spritePattern.MatchString)
}

func TestAgentProfileAbsentAndJSON(t *testing.T) {
	t.Parallel()

	empty, err := input.ParseAgentProfile(nil)
	if err != nil {
		t.Fatalf("an absent sprite was refused: %v", err)
	}

	if sprite, set := empty.Sprite(); set || sprite != "" {
		t.Errorf("an absent sprite = %q, %v; want none", sprite, set)
	}

	if got := empty.JSON(); got != "{}" {
		t.Errorf("the empty profile's JSON = %s, want {}", got)
	}

	if got := (input.AgentProfile{}).JSON(); got != "{}" {
		t.Errorf("the zero profile's JSON = %s, want {}", got)
	}

	cat := "pixel-cat_2"

	set, err := input.ParseAgentProfile(&cat)
	if err != nil {
		t.Fatalf("a sprite was refused: %v", err)
	}

	if got := set.JSON(); got != `{"sprite":"pixel-cat_2"}` {
		t.Errorf("JSON = %s", got)
	}
}

// TestAgentProfileBoundsFitTheSchema: the largest profile is what
// MaxAgentProfileBytes says, and fits the 1024 characters of the CHECK on
// agents.profile (migration 0002) with room to spare.
func TestAgentProfileBoundsFitTheSchema(t *testing.T) {
	t.Parallel()

	const schemaMaxChars = 1024 // agents.profile CHECK, migration 0002

	sprite := strings.Repeat("z", input.MaxSpriteBytes)

	largest, err := input.ParseAgentProfile(&sprite)
	if err != nil {
		t.Fatalf("the largest sprite was refused: %v", err)
	}

	if got := len(largest.JSON()); got != input.MaxAgentProfileBytes || got > schemaMaxChars {
		t.Errorf("the largest profile is %d bytes, want %d and at most %d", got, input.MaxAgentProfileBytes, schemaMaxChars)
	}
}

func TestAgentProfileDescriptionStatesTheBound(t *testing.T) {
	t.Parallel()

	empty := ""
	_, err := input.ParseAgentProfile(&empty)
	requireMentions(t, descriptionOf(t, err, input.CodeInvalidAgentProfile), input.MaxSpriteBytes)
}

// patchOf is the members of a profile patch with a sprite that is a value.
func patchOf(sprite string) map[string]*string { return map[string]*string{"sprite": &sprite} }

func parseSpritePatchText(raw string) (string, error) {
	patch, err := input.ParseAgentProfilePatch(patchOf(raw))
	if err != nil {
		return "", err //nolint:wrapcheck // the refusal itself is what the table checks
	}

	sprite, state := patch.Sprite()
	if state != input.PatchSet {
		return "", nil
	}

	return sprite, nil
}

// TestParseAgentProfilePatchSprite: a sprite that is a value in a patch is
// parsed exactly as the create parser does, with the same table.
func TestParseAgentProfilePatchSprite(t *testing.T) {
	t.Parallel()
	runStringTable(t, spriteCases(), parseSpritePatchText, input.CodeInvalidAgentProfile)
}

func FuzzParseAgentProfilePatch(f *testing.F) {
	fuzzString(f, seedsOf(spriteCases()),
		func(raw string) (input.AgentProfilePatch, error) { return input.ParseAgentProfilePatch(patchOf(raw)) },
		func(p input.AgentProfilePatch) string { sprite, _ := p.Sprite(); return sprite },
		input.CodeInvalidAgentProfile, spritePattern.MatchString)
}

// TestParseAgentProfilePatchMembers: each way a patch can name the sprite, and
// the merge patch document it serializes to, with an explicit null for a
// removal.
func TestParseAgentProfilePatchMembers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		members map[string]*string
		state   input.PatchState
		sprite  string
		json    string
	}{
		{"no members is the empty patch", nil, input.PatchAbsent, "", `{}`},
		{"an empty object is the empty patch", map[string]*string{}, input.PatchAbsent, "", `{}`},
		{"a null sprite removes it", map[string]*string{"sprite": nil}, input.PatchNull, "", `{"sprite":null}`},
		{"a sprite sets it", patchOf("pixel-cat_2"), input.PatchSet, "pixel-cat_2", `{"sprite":"pixel-cat_2"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			patch, err := input.ParseAgentProfilePatch(tt.members)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}

			if sprite, state := patch.Sprite(); state != tt.state || sprite != tt.sprite {
				t.Errorf("Sprite() = %q, %v; want %q, %v", sprite, state, tt.sprite, tt.state)
			}

			if got := patch.JSON(); got != tt.json {
				t.Errorf("JSON = %s, want %s", got, tt.json)
			}
		})
	}

	if got := (input.AgentProfilePatch{}).JSON(); got != "{}" {
		t.Errorf("the zero patch's JSON = %s, want {}", got)
	}
}

// TestParseAgentProfilePatchRefusesUnknownMembers: a member that is not known is
// refused whatever it holds and wherever it sits, and always with the same
// refusal, even beside a sprite that is itself refused.
func TestParseAgentProfilePatchRefusesUnknownMembers(t *testing.T) {
	t.Parallel()

	bad := "Cat"

	tests := []struct {
		name    string
		members map[string]*string
	}{
		{"an unknown member", map[string]*string{"colour": new("red")}},
		{"an unknown member that is null", map[string]*string{"colour": nil}},
		{"a member in another case", map[string]*string{"Sprite": new("cat")}},
		{"an empty name", map[string]*string{"": new("cat")}},
		{"beside a sprite", map[string]*string{"sprite": new("cat"), "colour": new("red")}},
		{"beside a sprite that is refused", map[string]*string{"sprite": &bad, "colour": new("red")}},
		{"beside a null sprite", map[string]*string{"sprite": nil, "colour": nil}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Map order is random, so repeating makes an order dependence show.
			for range 50 {
				_, err := input.ParseAgentProfilePatch(tt.members)
				requireFixedRefusal(t, err, input.CodeUnknownAgentProfileMember,
					descriptionOf(t, err, input.CodeUnknownAgentProfileMember))
			}
		})
	}
}

// TestAgentProfilePatchBoundsFitTheSchema: the patch is applied by the database
// as a merge, so the CHECK on agents.profile (migration 0002) applies to the
// merged result, not to the patch. Every member of a profile is independent and
// held once, so the merged text is at most the profile with every member at its
// longest, which is MaxAgentProfileBytes. A patch that sets every member to its
// longest is exactly that text, so it cannot be larger than what fits, and a
// patch that removes members only shrinks the result.
func TestAgentProfilePatchBoundsFitTheSchema(t *testing.T) {
	t.Parallel()

	const schemaMaxChars = 1024 // agents.profile CHECK, migration 0002

	largest, err := input.ParseAgentProfilePatch(patchOf(strings.Repeat("z", input.MaxSpriteBytes)))
	if err != nil {
		t.Fatalf("the longest sprite was refused: %v", err)
	}

	if got := len(largest.JSON()); got != input.MaxAgentProfileBytes || got > schemaMaxChars {
		t.Errorf("the largest patch is %d bytes, want %d and at most %d", got, input.MaxAgentProfileBytes, schemaMaxChars)
	}

	removal, err := input.ParseAgentProfilePatch(map[string]*string{"sprite": nil})
	if err != nil {
		t.Fatalf("a null sprite was refused: %v", err)
	}

	if got := len(removal.JSON()); got > input.MaxAgentProfileBytes {
		t.Errorf("a removal is %d bytes, more than a profile's %d", got, input.MaxAgentProfileBytes)
	}
}
