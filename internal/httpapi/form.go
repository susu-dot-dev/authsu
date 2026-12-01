package httpapi

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Params is the recognised parameters of one form body or query string, parsed by ParseParams.
type Params struct {
	known  map[string]struct{}
	values map[string]string
}

// FormParams parses the request body as application/x-www-form-urlencoded and
// returns the parameters named names: see ParseParams.
func (r Request) FormParams(names ...string) result.Result[Params] {
	return ParseParams(string(r.Body), names...)
}

// QueryParams is FormParams for the raw query string. It reads RawQuery, not
// Query, because net/http's parse silently drops what it cannot decode.
func (r Request) QueryParams(names ...string) result.Result[Params] {
	return ParseParams(r.RawQuery, names...)
}

// Get returns the value of the recognised parameter name and whether it was sent
// with a value; one sent empty or with no "=" is absent (RFC 6749 section 3.1).
// Asking for a name not declared to ParseParams panics.
func (p Params) Get(name string) (string, bool) {
	if _, recognised := p.known[name]; !recognised {
		panic("httpapi: parameter " + name + " was not declared to ParseParams")
	}

	value, present := p.values[name]

	return value, present
}

// ParseParams parses raw as application/x-www-form-urlencoded and keeps the
// parameters named names. A malformed percent-encoding or an empty name is
// refused in every pair, and a recognised name may appear once. Unrecognised
// parameters are ignored, as RFC 6749 section 3.1 requires.
func ParseParams(raw string, names ...string) result.Result[Params] {
	params := Params{known: make(map[string]struct{}, len(names)), values: make(map[string]string, len(names))}

	for _, name := range names {
		params.known[name] = struct{}{}
	}

	seen := make(map[string]struct{}, len(names))

	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}

		err := params.add(pair, seen)
		if err != nil {
			return result.Fail[Params](err)
		}
	}

	return result.Ok(params)
}

// add decodes one non-empty pair and keeps it if it is recognised; seen holds
// the recognised names already added.
func (p Params) add(pair string, seen map[string]struct{}) *apierr.Error {
	rawName, rawValue, _ := strings.Cut(pair, "=")

	name, nameErr := url.QueryUnescape(rawName)
	value, valueErr := url.QueryUnescape(rawValue)

	switch {
	case nameErr != nil:
		return apierr.New(apierr.BadRequest, "invalid_encoding", "a parameter name is not validly percent-encoded").
			WithCause(nameErr)
	case valueErr != nil:
		return apierr.New(apierr.BadRequest, "invalid_encoding", "a parameter value is not validly percent-encoded").
			WithCause(valueErr)
	case name == "":
		return apierr.New(apierr.BadRequest, "invalid_parameter_name", "a parameter has no name")
	}

	if _, recognised := p.known[name]; !recognised {
		return nil
	}

	if _, repeated := seen[name]; repeated {
		return apierr.New(apierr.BadRequest, "duplicate_parameter", "a parameter was sent more than once")
	}

	seen[name] = struct{}{}

	if strings.ContainsRune(value, 0) || !utf8.ValidString(value) {
		return apierr.New(apierr.BadRequest, "invalid_text", "a parameter is not valid text")
	}

	if value != "" {
		p.values[name] = value
	}

	return nil
}
