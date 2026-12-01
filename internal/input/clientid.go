package input

import (
	"net/url"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/audience"
)

// MaxClientIDBytes bounds ClientID. Must match
// `length(cast(client_id AS BLOB)) BETWEEN 1 AND 512` on oauth_grants_v3.client_id,
// and fit the sealed pending request (TestPendingRequestFitsItsPayload).
const MaxClientIDBytes = 512

// CodeInvalidClientID is the error code of ParseClientID.
const CodeInvalidClientID = "invalid_client_id"

const descInvalidClientID = "client_id must be an https URL of at most 512 characters, as lower-case ASCII, " +
	"naming a public host and a path, with no userinfo, port 443, query, fragment, percent-encoding or dot segment"

// ClientID is the identifier of an OAuth client: the URL of its Client ID
// Metadata Document.
type ClientID struct{ v, host string }

// ParseClientID accepts only the canonical spelling of an https URL naming a
// public host and a path, which this server may fetch as a client's metadata
// document; table.AllowsLocalHTTP additionally allows plain http to localhost.
// The URL is compared byte for byte wherever used, so it has one spelling.
func ParseClientID(raw string, table audience.Table) (ClientID, error) {
	u, ok := canonicalURL(raw, MaxClientIDBytes)
	if !ok || strings.ContainsAny(raw, "?%") || !clientIDLocation(u, table) {
		return ClientID{}, refuse(CodeInvalidClientID, descInvalidClientID)
	}

	return ClientID{v: raw, host: u.Host}, nil
}

func clientIDLocation(u *url.URL, table audience.Table) bool {
	host, ok := plainAuthority(u)
	if !ok || u.Path == "" || u.Path == "/" || dotSegment(u.Path) {
		return false
	}

	if table.AllowsLocalHTTP(u) {
		return true
	}

	return u.Scheme == schemeHTTPS && dnsName(host) && !reservedTLD(host)
}

// reservedTLDs are the last labels of names that are never public hosts:
// special-use names (RFC 6761, 6762, 7686, 8375) and common private-network
// suffixes.
//
//nolint:gochecknoglobals // a fixed table, read only
var reservedTLDs = map[string]bool{
	"localhost": true, "local": true, "localdomain": true, "internal": true, "arpa": true,
	"lan": true, "home": true, "corp": true, "intranet": true, "private": true,
	"test": true, "invalid": true, "example": true, "onion": true,
}

// reservedTLD is a first line only against a client_id that resolves inside a
// network; the fetch must still not trust name resolution. Plain-http localhost
// is allowed earlier, by audience.Table.AllowsLocalHTTP.
func reservedTLD(host string) bool {
	return reservedTLDs[host[strings.LastIndexByte(host, '.')+1:]]
}

func dotSegment(path string) bool {
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}

	return false
}

// String returns the URL exactly as parsed.
func (c ClientID) String() string { return c.v }

// Host returns the URL's host with its port, if any, as shown to the person approving.
func (c ClientID) Host() string { return c.host }
