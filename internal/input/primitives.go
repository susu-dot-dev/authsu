package input

import (
	"strconv"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/susu-dot-dev/authsu/internal/apierr"
)

// MaxSafeInteger is 2^53-1, the largest integer a JavaScript number represents
// exactly. Every integer type in this package stays at or below it.
const MaxSafeInteger int64 = 1<<53 - 1

func refuse(code, description string) *apierr.Error {
	return apierr.New(apierr.BadRequest, code, description)
}

type unit uint8

const (
	unitBytes unit = iota
	unitRunes
)

const maxRuneBytes = 4

type textRule struct {
	unit unit

	max int

	allowEmpty bool

	// identifying text admits no format character; other display text may hold
	// the zero-width joiners that emoji and several scripts need.
	identifying bool
}

// displayText reports whether s may be shown to a person and stored as-is: valid
// UTF-8, no control or format characters, already NFC, not blank, within the
// rule's bound. It is the core of the PRECIS Nickname profile (RFC 8266) that
// WebAuthn asks for, without the rewriting steps.
func displayText(s string, rule textRule) bool {
	// Cheap refusal before scanning.
	byteLimit := rule.max
	if rule.unit == unitRunes {
		byteLimit = rule.max * maxRuneBytes
	}

	if len(s) > byteLimit {
		return false
	}

	if s == "" {
		return rule.allowEmpty
	}

	if !showable(s, rule.identifying) || !norm.NFC.IsNormalString(s) {
		return false
	}

	return rule.unit == unitBytes || utf8.RuneCountInString(s) <= rule.max
}

const (
	zeroWidthNonJoiner = '\u200c'
	zeroWidthJoiner    = '\u200d'
)

func showable(s string, identifying bool) bool {
	visible := false

	for _, r := range s {
		joiner := !identifying && (r == zeroWidthNonJoiner || r == zeroWidthJoiner)

		if r == utf8.RuneError || (!joiner && unicode.In(r, unicode.Cc, unicode.Cf)) {
			return false
		}

		visible = visible || (!joiner && !unicode.IsSpace(r))
	}

	return visible
}

const decimalBase = 10

// decimal parses s as a canonical non-negative decimal integer in [lo, hi]:
// digits only, no leading zeros. hi must not exceed MaxSafeInteger.
func decimal(s string, lo, hi int64) (int64, bool) {
	maxDigits := len(strconv.FormatInt(hi, 10))

	if s == "" || len(s) > maxDigits || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}

	var n int64

	for i := range len(s) {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}

		n = n*decimalBase + int64(c-'0')
	}

	if n < lo || n > hi {
		return 0, false
	}

	return n, true
}

// singleValue reads a query parameter that may appear at most once, returning
// the value, whether it was present, and whether it was not repeated. Several
// values are refused rather than choosing one, because proxies disagree on which
// wins.
func singleValue(values []string) (string, bool, bool) {
	switch len(values) {
	case 0:
		return "", false, true
	case 1:
		return values[0], true, true
	default:
		return "", false, false
	}
}

const (
	uuidLen   = 36
	uuidDash1 = 8
	uuidDash2 = 13
	uuidDash3 = 18
	uuidDash4 = 23
)

// canonicalUUID reports whether s is a lower-case UUID in 8-4-4-4-12 form. It
// ignores the version and variant nibbles.
func canonicalUUID(s string) bool {
	if len(s) != uuidLen {
		return false
	}

	for i := range len(s) {
		c := s[i]

		switch i {
		case uuidDash1, uuidDash2, uuidDash3, uuidDash4:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}

	return true
}

func isBase64URL(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// base64URL reports whether every byte of s is base64url, padding excluded. It
// accepts the empty string; callers bound the length.
func base64URL(s string) bool {
	return onlyBytes(s, isBase64URL)
}

func onlyBytes(s string, ok func(byte) bool) bool {
	for i := range len(s) {
		if !ok(s[i]) {
			return false
		}
	}

	return true
}
