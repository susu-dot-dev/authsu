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
	caseShort   = "short"
	caseUpper   = "upper case"
	caseTooLong = "too long"
)

func TestParsePictureValid(t *testing.T) {
	t.Parallel()

	valid := []string{
		"sprite:courier",
		"sprite:" + strings.Repeat("a", input.MaxSpriteBytes),
		"sprite:a_b-09",
		"monogram:cobalt:AK",
		"monogram:sumi-ink:A",
		"monogram:" + strings.Repeat("t", input.MaxMonogramThemeBytes) + ":123",
		"monogram:twilight:\u00e9",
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
		{"sprite empty", "sprite:"},
		{"sprite too long", "sprite:" + strings.Repeat("a", input.MaxSpriteBytes+1)},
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

// TestUploadsAreNeverClientSettable pins the server-issued prefix to what the
// parser refuses: a descriptor media treats as an upload must not parse.
func TestUploadsAreNeverClientSettable(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{media.UploadPrefix + token, media.UploadPrefix, media.UploadPrefix + "x"} {
		_, err := input.ParsePicture(raw)
		if err == nil || apierr.As(err).Code != input.CodeInvalidPicture {
			t.Errorf("ParsePicture(%q) = %v, want %q", raw, err, input.CodeInvalidPicture)
		}
	}
}
