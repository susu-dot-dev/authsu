package input

import (
	"net/url"
	"strings"
)

// MaxRedirectURIBytes bounds RedirectURI. Must match
// `length(cast(redirect_uri AS BLOB)) BETWEEN 1 AND 512` on
// oauth_grants_v3.redirect_uri, and fit the sealed pending request.
const MaxRedirectURIBytes = 512

// CodeInvalidRedirectURI is the error code of ParseRedirectURI.
const CodeInvalidRedirectURI = "invalid_redirect_uri"

const descInvalidRedirectURI = "redirect_uri must be an https URL, or an http URL for 127.0.0.1, [::1] or " +
	"localhost, of at most 512 characters, as lower-case ASCII, with no userinfo, fragment, port 443 or port 80"

// Loopback hosts of a native client (RFC 8252 section 7.3). localhost is
// accepted although RFC 8252 section 8.3 discourages it, because MCP clients in
// the wild register only http://localhost.
const (
	loopbackIPv4      = "127.0.0.1"
	loopbackIPv6      = "::1"
	loopbackLocalhost = "localhost"
)

func isLoopbackHost(host string) bool {
	return host == loopbackIPv4 || host == loopbackIPv6 || host == loopbackLocalhost
}

// RedirectURI is a URI an authorization response is sent to.
type RedirectURI struct {
	v, host string
	// base is v without the port for a loopback URI, and v otherwise.
	base     string
	loopback bool
}

// ParseRedirectURI accepts a canonical absolute URI: https with a public DNS
// name, or http to exactly 127.0.0.1, [::1] or localhost on any port. A query
// may not use a parameter name the authorization response itself sends. It is
// only compared, never fetched, so unlike a ClientID it may hold percent-encoding.
func ParseRedirectURI(raw string) (RedirectURI, error) {
	u, ok := canonicalURL(raw, MaxRedirectURIBytes)
	if !ok {
		return RedirectURI{}, refuse(CodeInvalidRedirectURI, descInvalidRedirectURI)
	}

	host, ok := plainAuthority(u)
	loopback := ok && u.Scheme == schemeHTTP && isLoopbackHost(host)

	if !ok || (!loopback && (u.Scheme != schemeHTTPS || !dnsName(host))) || hasReservedQueryName(u.RawQuery) {
		return RedirectURI{}, refuse(CodeInvalidRedirectURI, descInvalidRedirectURI)
	}

	base := raw
	if loopback {
		base = withoutPort(u, host)
	}

	return RedirectURI{v: raw, host: u.Host, base: base, loopback: loopback}, nil
}

// reservedQueryName reports whether name is a parameter an authorization
// response sends (RFC 6749 section 4.1.2, RFC 9207).
func reservedQueryName(name string) bool {
	switch name {
	case "code", "state", "iss", "error", "error_description":
		return true
	default:
		return false
	}
}

// hasReservedQueryName reads the query as httpapi.ParseParams does: pairs split
// at "&" only, names percent-decoded and compared exactly.
func hasReservedQueryName(rawQuery string) bool {
	for pair := range strings.SplitSeq(rawQuery, "&") {
		name, _, _ := strings.Cut(pair, "=")

		decoded, err := url.QueryUnescape(name)
		if err == nil && reservedQueryName(decoded) {
			return true
		}
	}

	return false
}

func withoutPort(u *url.URL, host string) string {
	bare := *u
	bare.Host = host

	if strings.Contains(host, ":") {
		bare.Host = "[" + host + "]"
	}

	return bare.String()
}

// Matches reports whether a request for r is allowed by the registered URI: the
// same string, except that a loopback URI's port (RFC 8252 section 7.3) may
// differ. 127.0.0.1, [::1] and localhost are three different hosts. The zero
// RedirectURI matches nothing.
func (r RedirectURI) Matches(registered RedirectURI) bool {
	return r.base != "" && r.loopback == registered.loopback && r.base == registered.base
}

// Loopback reports whether the URI is an http loopback URI, whose port is free in Matches.
func (r RedirectURI) Loopback() bool { return r.loopback }

func (r RedirectURI) String() string { return r.v }

// Host returns the URI's host with its port, if any, as shown to the person approving.
func (r RedirectURI) Host() string { return r.host }
