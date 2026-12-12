package input

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/susu-dot-dev/authsu/internal/media"
)

// Picture bounds, fitting within `length(cast(picture AS BLOB)) <= 256` on
// users.picture and agents.picture (migration 0011).
const (
	MaxPictureBytes       = 256
	MaxSpriteBytes        = 63
	MaxMonogramThemeBytes = 32
	MaxMonogramTextRunes  = 3
)

// Picture error codes, stable for clients.
const (
	CodeInvalidPicture      = "invalid_picture"
	CodeInvalidPictureToken = "invalid_picture_token"
)

const (
	spritePrefix   = "sprite:"
	monogramPrefix = "monogram:"

	descInvalidPicture = "picture must be sprite:<name> or monogram:<theme>:<text> within 256 bytes"
	descInvalidToken   = "picture token must be 32 lowercase hexadecimal characters"
)

// PatchState is what a JSON merge patch says about a nullable field.
type PatchState uint8

const (
	// PatchAbsent leaves the field as it is.
	PatchAbsent PatchState = iota
	// PatchNull clears the field.
	PatchNull
	// PatchSet sets the field to the value given.
	PatchSet
)

func isTokenByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

// Picture is a validated, namespaced picture descriptor a client may set:
// sprite or monogram. Upload descriptors are issued only by the server.
type Picture struct{ v string }

// ParsePicture parses a client-supplied picture descriptor: "sprite:<name>" or
// "monogram:<theme>:<text>". Uploaded descriptors ("upload:...") are refused.
func ParsePicture(raw string) (Picture, error) {
	if len(raw) == 0 || len(raw) > MaxPictureBytes {
		return Picture{}, refuse(CodeInvalidPicture, descInvalidPicture)
	}

	if name, ok := strings.CutPrefix(raw, spritePrefix); ok {
		return parseSpritePicture(raw, name)
	}

	if rest, ok := strings.CutPrefix(raw, monogramPrefix); ok {
		return parseMonogramPicture(raw, rest)
	}

	return Picture{}, refuse(CodeInvalidPicture, descInvalidPicture)
}

func parseSpritePicture(raw, name string) (Picture, error) {
	if len(name) == 0 || len(name) > MaxSpriteBytes || !onlyBytes(name, isTokenByte) {
		return Picture{}, refuse(CodeInvalidPicture, descInvalidPicture)
	}

	return Picture{v: raw}, nil
}

func parseMonogramPicture(raw, rest string) (Picture, error) {
	theme, text, hasSep := strings.Cut(rest, ":")
	if !hasSep || !validMonogramTheme(theme) || !validMonogramText(text) {
		return Picture{}, refuse(CodeInvalidPicture, descInvalidPicture)
	}

	return Picture{v: raw}, nil
}

func validMonogramTheme(theme string) bool {
	return len(theme) > 0 && len(theme) <= MaxMonogramThemeBytes && onlyBytes(theme, isTokenByte)
}

func validMonogramText(text string) bool {
	if text == "" || !utf8.ValidString(text) || !norm.NFC.IsNormalString(text) {
		return false
	}

	runes := 0

	for _, r := range text {
		runes++
		if runes > MaxMonogramTextRunes || (!unicode.IsLetter(r) && !unicode.IsDigit(r)) {
			return false
		}
	}

	return true
}

// ParseOptionalPicture parses an optional pointer to a client picture
// descriptor. nil returns the zero Picture.
func ParseOptionalPicture(raw *string) (Picture, error) {
	if raw == nil {
		return Picture{}, nil
	}

	return ParsePicture(*raw)
}

// String returns the canonical descriptor, or "" when unset.
func (p Picture) String() string { return p.v }

// PicturePatch is a parsed update to a picture field: absent, null (clear), or
// a validated client-settable descriptor.
type PicturePatch struct {
	state PatchState
	v     string
}

// ParsePicturePatch parses a nullable picture field in a PATCH body.
func ParsePicturePatch(present bool, raw *string) (PicturePatch, error) {
	if !present {
		return PicturePatch{}, nil
	}

	if raw == nil {
		return PicturePatch{state: PatchNull}, nil
	}

	parsed, err := ParsePicture(*raw)
	if err != nil {
		return PicturePatch{}, err
	}

	return PicturePatch{state: PatchSet, v: parsed.v}, nil
}

// State returns whether the patch leaves, clears, or sets the picture.
func (p PicturePatch) State() PatchState { return p.state }

// Value returns the new picture descriptor when State() == PatchSet.
func (p PicturePatch) Value() string { return p.v }

// PictureToken is a picture object token, as media defines it.
type PictureToken struct{ v string }

// ParsePictureToken validates a picture token from a URL path segment.
func ParsePictureToken(raw string) (PictureToken, error) {
	if !media.ValidToken(raw) {
		return PictureToken{}, refuse(CodeInvalidPictureToken, descInvalidToken)
	}

	return PictureToken{v: raw}, nil
}

// String returns the validated token.
func (t PictureToken) String() string { return t.v }
