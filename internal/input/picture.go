package input

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/susu-dot-dev/authsu/internal/media"
)

// Default monogram picture settings for newly created accounts.
const (
	// DefaultMonogramTheme is the theme of a new account's default monogram picture.
	DefaultMonogramTheme = "vermilion"
	defaultMonogramText  = "SU"
	monogramInitialsLen  = 2
)

// Picture bounds, fitting within `length(cast(picture AS BLOB)) <= 256` on
// users.picture and agents.picture (migration 0011). A library picture is held as its id in picture_id and not in
// that column.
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

	// LibraryPrefix starts the descriptor of a picture from the owner's library: "picture:<id>".
	LibraryPrefix = "picture:"

	descInvalidPicture = "picture must be a supported sprite, monogram:<theme>:<text> or picture:<id> within 256 bytes"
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

// Picture is a validated, namespaced picture descriptor a client may set: a
// sprite, a monogram, or a picture of the library named by id. That a library
// picture exists and is the owner's is decided by the write that stores it.
type Picture struct{ v string }

// Stored is where a picture is kept: a built-in descriptor in the picture column and a library picture's id in
// picture_id, never both. The zero value is no picture.
type Stored struct {
	// Descriptor is the built-in descriptor, or "" for none or for a library picture.
	Descriptor string

	// LibraryID is the id of the library picture, or "" for none or for a built-in one.
	LibraryID string
}

// ParsePicture parses a client-supplied picture descriptor: a supported sprite,
// "monogram:<theme>:<text>" or "picture:<id>".
func ParsePicture(raw string) (Picture, error) {
	if len(raw) == 0 || len(raw) > MaxPictureBytes {
		return Picture{}, refuse(CodeInvalidPicture, descInvalidPicture)
	}

	if id, ok := strings.CutPrefix(raw, LibraryPrefix); ok {
		if !canonicalUUID(id) {
			return Picture{}, refuse(CodeInvalidPicture, descInvalidPicture)
		}

		return Picture{v: raw}, nil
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
	if len(name) == 0 || len(name) > MaxSpriteBytes || !onlyBytes(name, isTokenByte) || !knownSprite(name) {
		return Picture{}, refuse(CodeInvalidPicture, descInvalidPicture)
	}

	return Picture{v: raw}, nil
}

func knownSprite(name string) bool {
	switch name {
	case "nehru", "blazer", "courier", "cape", "coat", "sari":
		return true
	default:
		return false
	}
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

// Stored returns the picture as the columns that hold it take it.
func (p Picture) Stored() Stored { return storedOf(p.v) }

// DefaultPictureOf returns the default monogram picture for an account name, matching
// the frontend's suggestion: "monogram:vermilion:<text>", where text is the uppercase
// initials of the first two words (or first two letters/digits of one word), or "SU"
// when the name has no letters or digits.
func DefaultPictureOf(n AccountName) Picture {
	return Picture{v: monogramPrefix + DefaultMonogramTheme + ":" + suggestMonogramText(n.v)}
}

func suggestMonogramText(name string) string {
	var (
		words [monogramInitialsLen][monogramInitialsLen]rune
		lens  [monogramInitialsLen]int
		count int
		cur   int
	)

	finishWord := func() {
		if cur > 0 {
			lens[count] = cur
			count++
			cur = 0
		}
	}

	for _, r := range name {
		if isMonogramSep(r) {
			finishWord()
			if count == monogramInitialsLen {
				break
			}

			continue
		}

		if cur < monogramInitialsLen && isMonogramChar(r) {
			words[count][cur] = r
			cur++
		}
	}

	finishWord()

	if count == 0 {
		return defaultMonogramText
	}

	if count == 1 {
		return uppercaseMonogram(words[0][:lens[0]])
	}

	return uppercaseMonogram([]rune{words[0][0], words[1][0]})
}

func isMonogramSep(r rune) bool {
	return unicode.IsSpace(r) || r == '_' || r == '-'
}

func isMonogramChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func uppercaseMonogram(runes []rune) string {
	var out strings.Builder

	for _, r := range runes {
		out.WriteRune(unicode.ToUpper(r))
	}

	return norm.NFC.String(out.String())
}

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

// Stored returns the picture the patch sets as the columns that hold it take it; a patch that clears it, or leaves
// it, is the zero Stored.
func (p PicturePatch) Stored() Stored {
	if p.state != PatchSet {
		return Stored{}
	}

	return storedOf(p.v)
}

func storedOf(descriptor string) Stored {
	if id, ok := strings.CutPrefix(descriptor, LibraryPrefix); ok {
		return Stored{LibraryID: id}
	}

	return Stored{Descriptor: descriptor}
}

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
