package input

const (
	// MaxSCIMBaseURLBytes bounds SCIMBaseURL; the receiver's schema CHECK must be at least as wide.
	MaxSCIMBaseURLBytes = 512

	// MaxSCIMDescriptionBytes bounds SCIMDescription in bytes. Must fit within
	// `length(cast(description AS BLOB)) BETWEEN 1 AND 128` on scim_receivers.description (migration 0015).
	MaxSCIMDescriptionBytes = 128
)

// Error codes, stable for clients.
const (
	// CodeInvalidSCIMBaseURL is a base URL that does not parse.
	CodeInvalidSCIMBaseURL = "invalid_scim_base_url"
	// CodeInvalidSCIMDescription is a description that does not parse.
	CodeInvalidSCIMDescription = "invalid_scim_description"
)

const descInvalidSCIMDescription = "description must be 1 to 128 bytes of normalised text without control " +
	"characters or hidden formatting"

const descInvalidSCIMBaseURL = "base URL must be an https URL, or an http URL for 127.0.0.1 or localhost, of at " +
	"most 512 characters, as lower-case ASCII, with no userinfo, query, fragment, port 443 or port 80"

// SCIMBaseURL is the root of a receiver's SCIM service, which the Worker sends its signed token to.
type SCIMBaseURL struct{ v, origin string }

// ParseSCIMBaseURL accepts a canonical https URL with a public DNS name, or http to exactly 127.0.0.1 or
// localhost on any port, with no userinfo, query or fragment.
func ParseSCIMBaseURL(raw string) (SCIMBaseURL, error) {
	u, ok := canonicalURL(raw, MaxSCIMBaseURLBytes)
	if !ok || u.RawQuery != "" || u.ForceQuery {
		return SCIMBaseURL{}, refuse(CodeInvalidSCIMBaseURL, descInvalidSCIMBaseURL)
	}

	host, ok := plainAuthority(u)
	if !ok {
		return SCIMBaseURL{}, refuse(CodeInvalidSCIMBaseURL, descInvalidSCIMBaseURL)
	}

	local := u.Scheme == schemeHTTP && (host == loopbackIPv4 || host == loopbackLocalhost)
	if !local && (u.Scheme != schemeHTTPS || !dnsName(host)) {
		return SCIMBaseURL{}, refuse(CodeInvalidSCIMBaseURL, descInvalidSCIMBaseURL)
	}

	return SCIMBaseURL{v: raw, origin: u.Scheme + "://" + u.Host}, nil
}

// String returns the URL exactly as it was parsed.
func (b SCIMBaseURL) String() string { return b.v }

// Origin is the scheme, host and port of the URL, without a path: what a receiver is addressed as when a token is
// made for it alone.
func (b SCIMBaseURL) Origin() string { return b.origin }

// SCIMDescription is the operator's label for a receiver, shown to the administrators who manage it. It names the
// receiver in the audit trail and the approval screen, so it admits no formatting character at all, joiners included.
type SCIMDescription struct{ v string }

// ParseSCIMDescription accepts display text of 1 to MaxSCIMDescriptionBytes bytes.
func ParseSCIMDescription(raw string) (SCIMDescription, error) {
	if !displayText(raw, textRule{unit: unitBytes, max: MaxSCIMDescriptionBytes, allowEmpty: false, identifying: true}) {
		return SCIMDescription{}, refuse(CodeInvalidSCIMDescription, descInvalidSCIMDescription)
	}

	return SCIMDescription{v: raw}, nil
}

// String returns the description exactly as it was parsed.
func (d SCIMDescription) String() string { return d.v }

// SCIMScope is who a receiver is told about: everything, or one organization's people, their agents and the
// sandboxes they made. The zero SCIMScope is everything, so a forgotten scope can only be the one an administrator
// would have to have asked for, and it is never built from a string without being parsed.
type SCIMScope struct{ org *ID }

// SCIMEverything is the scope of a receiver that hears of every organization, including those made later.
func SCIMEverything() SCIMScope { return SCIMScope{} }

// ParseSCIMScope reads the optional organization a receiver is limited to: nil is everything, anything else must be
// an organization id.
func ParseSCIMScope(org *string) (SCIMScope, error) {
	if org == nil {
		return SCIMScope{}, nil
	}

	id, err := ParseID(*org)
	if err != nil {
		return SCIMScope{}, err
	}

	return SCIMScope{org: &id}, nil
}

// Org returns the organization the receiver is limited to, and false when it hears of everything.
func (s SCIMScope) Org() (ID, bool) {
	if s.org == nil {
		return ID{}, false
	}

	return *s.org, true
}
