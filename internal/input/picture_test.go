package input_test

import (
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
)

const (
	token       = "0123456789abcdef0123456789abcdef"
	caseEmpty   = "empty"
	caseAbsent  = "absent"
	caseNull    = "null"
	caseNone    = "none"
	spriteCat   = "sprite:courier"
	caseShort   = "short"
	caseUpper   = "upper case"
	caseTooLong = "too long"
)

func TestParsePictureValid(t *testing.T) {
	t.Parallel()

	valid := []string{
		"sprite:nehru",
		"sprite:blazer",
		spriteCat,
		"sprite:cape",
		"sprite:coat",
		"sprite:sari",
		"monogram:cobalt:AK",
		"monogram:sumi-ink:A",
		"monogram:" + strings.Repeat("t", input.MaxMonogramThemeBytes) + ":123",
		"monogram:twilight:\u00e9",
		input.LibraryPrefix + "01900000-0000-7000-8000-0000000c0101",
		input.LibraryPrefix + "01234567-89ab-cdef-0123-456789abcdef",
	}

	for _, raw := range valid {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()

			got, err := input.ParsePicture(raw)
			if err != nil {
				t.Fatalf("ParsePicture(%q) failed: %v", raw, err)
			}

			if got.String() != raw {
				t.Errorf("got %q, want %q", got.String(), raw)
			}
		})
	}
}

func TestParsePictureInvalid(t *testing.T) {
	t.Parallel()

	invalid := []struct {
		name string
		raw  string
	}{
		{"empty picture", ""},
		{caseTooLong, "sprite:" + strings.Repeat("a", input.MaxPictureBytes)},
		{"unknown prefix", "emoji:smile"},
		{"upload refused", "upload:0123456789abcdef0123456789abcdef"},
		{"library without an id", "picture:"},
		{"library with a token, not an id", "picture:0123456789abcdef0123456789abcdef"},
		{"library with an upper-case id", "picture:01234567-89AB-CDEF-0123-456789ABCDEF"},
		{"library with a short id", "picture:01234567-89ab-cdef-0123-456789abcde"},
		{"library with a long id", "picture:01234567-89ab-cdef-0123-456789abcdef0"},
		{"library with a path", "picture:../01234567-89ab-cdef-0123-4567"},
		{"library with a trailing space", "picture:01234567-89ab-cdef-0123-456789abcdef "},
		{"library prefix in the wrong case", "Picture:01234567-89ab-cdef-0123-456789abcdef"},
		{"sprite empty", "sprite:"},
		{"sprite too long", "sprite:" + strings.Repeat("a", input.MaxSpriteBytes+1)},
		{"unknown sprite identifier", "sprite:a_b-09"},
		{"sprite uppercase", "sprite:Courier"},
		{"sprite slash", "sprite:a/b"},
		{"monogram no colon", "monogram:cobalt"},
		{"monogram empty theme", "monogram::AK"},
		{"monogram bad theme", "monogram:Cobalt:AK"},
		{"monogram long theme", "monogram:" + strings.Repeat("a", input.MaxMonogramThemeBytes+1) + ":AK"},
		{"monogram empty text", "monogram:cobalt:"},
		{"monogram too many runes", "monogram:cobalt:ABCD"},
		{"monogram extra colon", "monogram:cobalt:A:B"},
		{"monogram space", "monogram:cobalt:A B"},
		{"monogram control", "monogram:cobalt:A\x00"},
		{"monogram non-NFC", "monogram:cobalt:e\u0301"},
		{"monogram invalid utf8", "monogram:cobalt:\xff"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := input.ParsePicture(tc.raw)
			if err == nil {
				t.Fatalf("ParsePicture(%q) succeeded, want error", tc.raw)
			}

			if got := apierr.As(err).Code; got != input.CodeInvalidPicture {
				t.Errorf("code = %q, want %q", got, input.CodeInvalidPicture)
			}
		})
	}
}

func TestParseOptionalPicture(t *testing.T) {
	t.Parallel()

	sprite := "sprite:blazer"
	upload := media.UploadPrefix + token
	empty := ""

	tests := []struct {
		name     string
		raw      *string
		want     string
		wantCode string
	}{
		{caseAbsent, nil, "", ""},
		{"a sprite", &sprite, sprite, ""},
		{"an upload is refused", &upload, "", input.CodeInvalidPicture},
		{"an empty string is refused", &empty, "", input.CodeInvalidPicture},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := input.ParseOptionalPicture(tt.raw)
			if tt.wantCode != "" {
				if err == nil || apierr.As(err).Code != tt.wantCode {
					t.Fatalf("got %v, want code %q", err, tt.wantCode)
				}

				return
			}

			if err != nil || got.String() != tt.want {
				t.Errorf("got (%q, %v), want (%q, nil)", got.String(), err, tt.want)
			}
		})
	}
}

func TestParsePicturePatch(t *testing.T) {
	t.Parallel()

	set := "monogram:nocturne:JD"
	upload := media.UploadPrefix + token

	tests := []struct {
		name      string
		present   bool
		raw       *string
		wantState input.PatchState
		wantVal   string
		wantCode  string
	}{
		{caseAbsent, false, nil, input.PatchAbsent, "", ""},
		{caseNull, true, nil, input.PatchNull, "", ""},
		{"set", true, &set, input.PatchSet, set, ""},
		{"an upload is refused", true, &upload, input.PatchAbsent, "", input.CodeInvalidPicture},
		{"absent wins over a value", false, &set, input.PatchAbsent, "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := input.ParsePicturePatch(tt.present, tt.raw)
			if tt.wantCode != "" {
				if err == nil || apierr.As(err).Code != tt.wantCode {
					t.Fatalf("got %v, want code %q", err, tt.wantCode)
				}

				return
			}

			if err != nil || got.State() != tt.wantState || got.Value() != tt.wantVal {
				t.Errorf("got (%v, %q, %v), want (%v, %q, nil)", got.State(), got.Value(), err, tt.wantState, tt.wantVal)
			}
		})
	}
}

// TestParsePictureToken pins the parser to the token the server
// issues and the public path it serves, which media defines.
func TestParsePictureToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		raw   string
		valid bool
	}{
		{"valid", token, true},
		{caseEmpty, "", false},
		{caseShort, "short", false},
		{caseUpper, strings.ToUpper(token), false},
		{"not hex", "0123456789abcdef0123456789abcdeg", false},
		{caseTooLong, token + "0", false},
		{"a path", "../" + token[:29], false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := input.ParsePictureToken(tt.raw)
			if tt.valid {
				if err != nil || got.String() != tt.raw {
					t.Fatalf("got (%q, %v), want it accepted", got.String(), err)
				}

				if !media.ValidToken(tt.raw) {
					t.Errorf("parser accepted %q, media.ValidToken refused it", tt.raw)
				}

				return
			}

			if err == nil || apierr.As(err).Code != input.CodeInvalidPictureToken {
				t.Errorf("got %v, want code %q", err, input.CodeInvalidPictureToken)
			}
		})
	}
}

// TestStoredObjectDescriptorsAreNeverClientSettable pins the descriptor a reader shows for an uploaded picture to what
// the parser refuses: a client names a library picture by its id and never by the token its objects are stored under.
func TestStoredObjectDescriptorsAreNeverClientSettable(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{media.UploadPrefix + token, media.UploadPrefix, media.UploadPrefix + "x"} {
		_, err := input.ParsePicture(raw)
		if err == nil || apierr.As(err).Code != input.CodeInvalidPicture {
			t.Errorf("ParsePicture(%q) = %v, want %q", raw, err, input.CodeInvalidPicture)
		}
	}
}

const libraryPictureID = "01234567-89ab-cdef-0123-456789abcdef"

// The stored shapes a descriptor takes: a library picture is its id in the one place and a built-in picture its
// descriptor in the other, never both.
func storedInLibrary() input.Stored { return input.Stored{Descriptor: "", LibraryID: libraryPictureID} }
func storedBuiltIn() input.Stored   { return input.Stored{Descriptor: spriteCat, LibraryID: ""} }
func storedNothing() input.Stored   { return input.Stored{Descriptor: "", LibraryID: ""} }

// TestLibraryPicturePatchValues: a patch hands the store its value only when it sets one, and as the one shape.
func TestLibraryPicturePatchValues(t *testing.T) {
	t.Parallel()

	library := input.LibraryPrefix + libraryPictureID
	sprite := spriteCat

	for _, tt := range []struct {
		name    string
		present bool
		raw     *string
		want    string
		state   input.PatchState
		stored  input.Stored
	}{
		{"set to a library picture", true, &library, library, input.PatchSet, storedInLibrary()},
		{"set to a sprite", true, &sprite, sprite, input.PatchSet, storedBuiltIn()},
		{caseNull, true, nil, "", input.PatchNull, storedNothing()},
		{caseAbsent, false, &library, "", input.PatchAbsent, storedNothing()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			patch, err := input.ParsePicturePatch(tt.present, tt.raw)
			if err != nil {
				t.Fatal(err)
			}

			if patch.State() != tt.state || patch.Value() != tt.want {
				t.Errorf("patch = (%v, %q), want (%v, %q)", patch.State(), patch.Value(), tt.state, tt.want)
			}

			if patch.Stored() != tt.stored {
				t.Errorf("stored = %+v, want %+v", patch.Stored(), tt.stored)
			}
		})
	}
}

// TestLibraryPictureValues: a library picture is held as exactly the descriptor the client sent, and handed to the
// store as its id.
func TestLibraryPictureValues(t *testing.T) {
	t.Parallel()

	library := input.LibraryPrefix + libraryPictureID
	sprite := spriteCat

	for _, tt := range []struct {
		name   string
		raw    *string
		want   string
		stored input.Stored
	}{
		{"a library picture", &library, library, storedInLibrary()},
		{"a sprite", &sprite, sprite, storedBuiltIn()},
		{caseNone, nil, "", storedNothing()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := input.ParseOptionalPicture(tt.raw)
			if err != nil {
				t.Fatal(err)
			}

			if parsed.String() != tt.want {
				t.Errorf("String() = %q, want %q", parsed.String(), tt.want)
			}

			if parsed.Stored() != tt.stored {
				t.Errorf("stored = %+v, want %+v", parsed.Stored(), tt.stored)
			}
		})
	}
}

// TestDefaultPictureOf pins the default monogram descriptor to the frontend's
// suggestMonogramText + DEFAULT_MONOGRAM_THEME rules and verifies every output
// round-trips through ParsePicture.
func TestDefaultPictureOf(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"two words", "Ada Lovelace", "AL"},
		{"single word", "Cher", "CH"},
		{"single character", "K", "K"},
		{"three words", "Alice Bob Carol", "AB"},
		{"punctuation only", "...", "SU"},
		{"symbols only", "!@# $%^", "SU"},
		{"punctuation with words", "!a !b", "AB"},
		{"punctuation inside word", "a!!b", "AB"},
		{"apostrophe in single word", "O'Brien", "OB"},
		{"apostrophe with second word", "O'Brien Smith", "OS"},
		{"hyphen separator", "jean-luc picard", "JL"},
		{"underscore separator", "bob_smith", "BS"},
		{"repeated separators", "  bob  _  smith  ", "BS"},
		{"leading separators", "--a", "A"},
		{"unicode spaces", "ada\u00a0lovelace", "AL"},
		{"ideographic space", "ada\u3000lovelace", "AL"},
		{"only digits", "42 99", "49"},
		{"single digit", "7", "7"},
		{"superscript number ignored", "²", "SU"},
		{"superscript before letters", "²a b", "AB"},
		{"roman numeral ignored", "Ⅳ", "SU"},
		{"non-ASCII single word", "étoile", "ÉT"},
		{"non-ASCII two words", "zoë ångström", "ZÅ"},
		{"sharp s single", "ß", "ß"},
		{"sharp s two words", "ßa ßb", "ßß"},
		{"sharp s inside word", "straße", "ST"},
		{"CJK two words", "\u7530\u4e2d \u592a\u90ce", "\u7530\u592a"},
		{"emoji only", "😀", "SU"},
		{"trailing spaces after two words", "Ada Lovelace   ", "AL"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			accountName, err := input.ParseAccountName(tt.raw)
			if err != nil {
				t.Fatalf("ParseAccountName(%q): %v", tt.raw, err)
			}

			got := input.DefaultPictureOf(accountName)
			want := "monogram:" + input.DefaultMonogramTheme + ":" + tt.want

			if got.String() != want {
				t.Errorf("DefaultPictureOf(%q) = %q, want %q", tt.raw, got.String(), want)
			}

			parsed, err := input.ParsePicture(got.String())
			if err != nil || parsed.String() != want {
				t.Errorf("ParsePicture(%q) = (%q, %v), want %q", got.String(), parsed.String(), err, want)
			}
		})
	}
}

// FuzzParsePicture holds an accepted descriptor to its one spelling, and a refused one to the type's code.
func FuzzParsePicture(f *testing.F) {
	for _, seed := range []string{
		"", spriteCat, "monogram:cobalt:AK", input.LibraryPrefix + "01234567-89ab-cdef-0123-456789abcdef",
		media.UploadPrefix + token, "picture:", "picture:x",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		got, err := input.ParsePicture(raw)
		if err != nil {
			if apierr.As(err).Code != input.CodeInvalidPicture {
				t.Fatalf("code = %q for %q", apierr.As(err).Code, raw)
			}

			return
		}

		if got.String() != raw {
			t.Fatalf("accepted %q but holds %q", raw, got.String())
		}

		if id, ok := strings.CutPrefix(raw, input.LibraryPrefix); ok && !input.CanonicalUUID(id) {
			t.Fatalf("accepted a library picture whose id %q is not an id", id)
		}

		if strings.HasPrefix(raw, media.UploadPrefix) {
			t.Fatalf("accepted the stored-object descriptor %q", raw)
		}
	})
}
