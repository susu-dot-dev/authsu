package input

import (
	"encoding/json"
	"unicode/utf8"
)

// Bounds for what an audit event records of the caller, each within the schema
// CHECK it names (migration 0007).
const (
	// MaxEventTypeBytes bounds an event's type, which is a constant of the store and never client text.
	// Must fit within `length(cast(type AS BLOB)) BETWEEN 1 AND 64` on audit_events.type.
	MaxEventTypeBytes = 64

	// MaxClientIPBytes bounds the network address. Must fit within
	// `length(cast(ip AS BLOB)) BETWEEN 1 AND 64` on audit_events.ip; the longest
	// IPv6 text, with a zone, is 45 bytes without one.
	MaxClientIPBytes = 64

	// MaxClientUserAgentBytes bounds the user agent. Must fit within
	// `length(cast(user_agent AS BLOB)) BETWEEN 1 AND 512` on audit_events.user_agent.
	MaxClientUserAgentBytes = 512

	// MaxClientRayBytes bounds the Cloudflare request id. Must fit within
	// `length(cast(ray_id AS BLOB)) BETWEEN 1 AND 64` on audit_events.ray_id.
	MaxClientRayBytes = 64

	// MaxClientCountryBytes bounds the country code. Must fit within
	// `length(cast(country AS BLOB)) BETWEEN 1 AND 8` on audit_events.country.
	MaxClientCountryBytes = 8

	// MaxClientDetailBytes bounds the JSON of the other facts. Must fit within
	// `length(client) <= 1024` on audit_events.client.
	MaxClientDetailBytes = 1024
)

// ClientFacts are the raw observations of one request, as the platform and the
// headers report them. Nothing here is trusted: ParseClient decides what is kept.
type ClientFacts struct {
	// IP is the address the connection came from.
	IP string
	// UserAgent is the User-Agent header.
	UserAgent string
	// Ray is the Cloudflare request id.
	Ray string
	// Country is the two-letter country the address maps to.
	Country string
	// Detail is the other facts as a map of short names to short values (network,
	// data centre, TLS version). Only string values are kept.
	Detail map[string]string
}

// Client is what an audit event records of the caller. It is observation, never
// input to a decision, so ParseClient does not refuse: a value that cannot be
// stored whole is dropped or capped, and an event is never lost because a header
// was odd. Only ParseClient makes one, so every field is within its schema bound.
type Client struct {
	ip, userAgent, ray, country, detail string
}

// ParseClient keeps each fact that is displayable text within its bound.
//
//   - A value that is empty, not reported by the platform, not valid UTF-8, or
//     holds a control character (NUL included) is dropped.
//   - A user agent longer than its bound is cut at a character boundary, since
//     a client may send any length and the cut is only for display.
//   - Any other value longer than its bound is dropped, because a cut address or
//     id would be wrong rather than shortened.
//   - Detail keeps the string entries that fit, in sorted key order, and is
//     dropped whole if the JSON would pass its bound.
func ParseClient(facts ClientFacts) Client {
	return Client{
		ip:        keep(facts.IP, MaxClientIPBytes),
		userAgent: keepCapped(facts.UserAgent, MaxClientUserAgentBytes),
		ray:       keep(facts.Ray, MaxClientRayBytes),
		country:   keep(facts.Country, MaxClientCountryBytes),
		detail:    detailJSON(facts.Detail),
	}
}

// IP returns the address, or "" when unknown.
func (c Client) IP() string { return c.ip }

// UserAgent returns the user agent as kept, or "" when unknown.
func (c Client) UserAgent() string { return c.userAgent }

// Ray returns the Cloudflare request id, or "" when unknown.
func (c Client) Ray() string { return c.ray }

// Country returns the country code, or "" when unknown.
func (c Client) Country() string { return c.country }

// Detail returns the other facts as a JSON object, or "" when there are none.
func (c Client) Detail() string { return c.detail }

// unreported is how the platform library words a property Cloudflare did not send.
const unreported = "<undefined>"

// printable reports whether s is a reported value: non-empty, valid UTF-8 and free of control characters.
func printable(s string) bool {
	if s == "" || s == unreported || !utf8.ValidString(s) {
		return false
	}

	for _, r := range s {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}

	return true
}

// keep is s when it is printable and at most limit bytes, else "".
func keep(s string, limit int) string {
	if len(s) > limit || !printable(s) {
		return ""
	}

	return s
}

// keepCapped is keep, but a value over limit is cut to the longest whole-character prefix that fits.
func keepCapped(s string, limit int) string {
	if !printable(s) {
		return ""
	}

	if len(s) <= limit {
		return s
	}

	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}

	return s[:cut]
}

// detailJSON is the entries of detail that are short printable strings, as a JSON
// object with sorted keys, or "" when none fit or the object passes its bound.
func detailJSON(detail map[string]string) string {
	kept := make(map[string]string, len(detail))

	for key, value := range detail {
		if keep(key, MaxClientRayBytes) != "" && keep(value, MaxClientRayBytes) != "" {
			kept[key] = value
		}
	}

	if len(kept) == 0 {
		return ""
	}

	// A map of strings always encodes, and encoding/json sorts the keys.
	encoded, _ := json.Marshal(kept) //nolint:errchkjson // a map of strings cannot fail to encode

	if len(encoded) > MaxClientDetailBytes {
		return ""
	}

	return string(encoded)
}
