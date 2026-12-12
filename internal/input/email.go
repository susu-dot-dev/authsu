package input

import "strings"

const (
	// MaxEmailBytes bounds Email in bytes. Must fit within
	// `length(cast(email AS BLOB)) <= 256` on users.email (migration 0011). It is
	// below RFC 5321's 254 so an address is never close to the column's limit.
	MaxEmailBytes = 200

	// MaxEmailLocalBytes is the longest local part (RFC 5321).
	MaxEmailLocalBytes = 64

	// MaxEmailLabelBytes is the longest label of the domain (RFC 1035).
	MaxEmailLabelBytes = 63
)

// CodeInvalidEmail is the code of a refused Email.
const CodeInvalidEmail = "invalid_email"

const descInvalidEmail = "email must be an address of the form local@domain, 5 to 200 bytes, " +
	"in ASCII, with a dotted domain name"

// Email is the address a person registers with: a conservative ASCII subset of
// RFC 5322's addr-spec (a dot-atom local part and a dotted host name).
type Email struct{ v string }

// emailLocalSpecials is RFC 5322's atext less alphanumerics, the dot and the
// ampersand, which encoding/json escapes to six bytes.
const emailLocalSpecials = "!#$%'*+-/=?^_`{|}~"

// ParseEmail accepts an address of at most MaxEmailBytes bytes, as Email describes.
func ParseEmail(raw string) (Email, error) {
	if !validEmail(raw) {
		return Email{}, refuse(CodeInvalidEmail, descInvalidEmail)
	}

	return Email{v: raw}, nil
}

// String returns the address exactly as it was parsed.
func (e Email) String() string { return e.v }

func validEmail(s string) bool {
	if len(s) > MaxEmailBytes {
		return false
	}

	local, domain, found := strings.Cut(s, "@")
	if !found || strings.Contains(domain, "@") {
		return false
	}

	return validEmailLocal(local) && validEmailDomain(domain)
}

func validEmailLocal(s string) bool {
	if s == "" || len(s) > MaxEmailLocalBytes {
		return false
	}

	for atom := range strings.SplitSeq(s, ".") {
		if atom == "" || !allBytes(atom, func(c byte) bool {
			return alphanumeric(c) || strings.IndexByte(emailLocalSpecials, c) >= 0
		}) {
			return false
		}
	}

	return true
}

const minDomainLabels = 2

func validEmailDomain(s string) bool {
	labels := strings.Split(s, ".")
	if len(labels) < minDomainLabels {
		return false
	}

	for _, label := range labels {
		if !validEmailLabel(label) {
			return false
		}
	}

	return !allBytes(labels[len(labels)-1], digit)
}

func validEmailLabel(s string) bool {
	if s == "" || len(s) > MaxEmailLabelBytes || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}

	return allBytes(s, func(c byte) bool { return alphanumeric(c) || c == '-' })
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func alphanumeric(c byte) bool {
	return digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// allBytes reports whether every byte of s satisfies ok. No predicate here
// accepts a byte above 0x7f, so non-ASCII text is refused.
func allBytes(s string, ok func(byte) bool) bool {
	for i := range len(s) {
		if !ok(s[i]) {
			return false
		}
	}

	return true
}
