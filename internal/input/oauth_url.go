package input

import (
	"net/url"
	"strings"
)

// The canonical-form test and authority rules shared by ClientID and RedirectURI.

const (
	maxPort = 65535

	// maxHostBytes and maxLabelLen are the DNS limits (RFC 1035).
	maxHostBytes = 253
	maxLabelLen  = 63

	minLabels = 2

	defaultHTTPSPort = 443
	defaultHTTPPort  = 80
)

const (
	schemeHTTPS = "https"
	schemeHTTP  = "http"
)

func isURLByte(c byte) bool { return c > ' ' && c < 0x7f }

// canonicalURL parses raw as an absolute URL with a host and no userinfo,
// fragment or backslash, and returns it only if raw is exactly what net/url
// would write, so each URL has one client spelling.
func canonicalURL(raw string, maxBytes int) (*url.URL, bool) {
	if raw == "" || len(raw) > maxBytes || !onlyBytes(raw, isURLByte) || strings.ContainsAny(raw, `#\`) {
		return nil, false
	}

	u, err := url.Parse(raw)
	if err != nil || u.String() != raw || u.User != nil || u.Host == "" {
		return nil, false
	}

	return u, true
}

// plainAuthority returns u's host without port or brackets, refusing upper case,
// '%', and an empty, non-canonical or scheme-default port.
func plainAuthority(u *url.URL) (string, bool) {
	if u.Host != strings.ToLower(u.Host) || strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") {
		return "", false
	}

	if port := u.Port(); port != "" {
		n, ok := decimal(port, 1, maxPort)
		if !ok || n == defaultPort(u.Scheme) {
			return "", false
		}
	}

	return u.Hostname(), true
}

func defaultPort(scheme string) int64 {
	if scheme == schemeHTTPS {
		return defaultHTTPSPort
	}

	return defaultHTTPPort
}

// dnsName reports whether host is a lower-case DNS name of at least two labels
// that could not be read as an address. The last label must start with a letter,
// which keeps out every IPv4 spelling the WHATWG URL parser and inet_aton accept
// ("127.1", "0x7f.1", "2130706433").
func dnsName(host string) bool {
	if host == "" || len(host) > maxHostBytes {
		return false
	}

	labels := strings.Split(host, ".")
	if len(labels) < minLabels {
		return false
	}

	for _, label := range labels {
		if !dnsLabel(label) {
			return false
		}
	}

	last := labels[len(labels)-1]

	return last[0] >= 'a' && last[0] <= 'z'
}

func dnsLabel(label string) bool {
	return label != "" && len(label) <= maxLabelLen &&
		label[0] != '-' && label[len(label)-1] != '-' &&
		onlyBytes(label, func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' })
}
