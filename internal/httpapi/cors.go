package httpapi

import (
	"net/http"
	"slices"
	"strings"
)

// Header names used by CORS.
const (
	headerOrigin      = "Origin"
	headerVary        = "Vary"
	headerAllowOrigin = "Access-Control-Allow-Origin"
	headerAllowCreds  = "Access-Control-Allow-Credentials"
	headerAllowMeths  = "Access-Control-Allow-Methods"
	headerAllowHdrs   = "Access-Control-Allow-Headers"
	headerMaxAge      = "Access-Control-Max-Age"
	headerReqMethod   = "Access-Control-Request-Method"
	headerReqHeaders  = "Access-Control-Request-Headers"

	headerAuthorization = "Authorization"
)

// corsMethods are the methods a preflight may be answered for on the credentialed
// policy. Every unsafe method also requires Content-Type: application/json.
func corsMethods() []string {
	return []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
}

// publicMethods are the methods a preflight may be answered for on a public path.
func publicMethods() []string {
	return []string{http.MethodGet, http.MethodPost}
}

// preflightMaxAge is how long, in seconds, a browser may cache a preflight answer.
const preflightMaxAge = "600"

// CORSPaths are the paths that have a CORS policy of their own, matched exactly
// against the request's URL path. Every other path has the credentialed policy.
type CORSPaths struct {
	// Public are the paths any origin may call, without credentials.
	Public []string

	// Split are the paths that answer a request with a bearer token as a public
	// path and any other as the credentialed policy (UserInfo).
	Split []string

	// None are the paths that get no CORS header at all, whatever the origin.
	None []string

	// PublicMatch, when set, marks additional paths (such as capability-token
	// picture URLs) as public GET/HEAD paths without opening a broad prefix.
	PublicMatch func(path string) bool
}

// corsPolicy is the policy of one path.
type corsPolicy int

const (
	policyCredentialed corsPolicy = iota
	policyPublic
	policyNone
	policySplit
)

// policies indexes the paths by policy. A path in more than one set panics, at
// construction.
func (p CORSPaths) policies() map[string]corsPolicy {
	out := make(map[string]corsPolicy, len(p.Public)+len(p.None)+len(p.Split))

	for policy, paths := range map[corsPolicy][]string{
		policyPublic: p.Public, policyNone: p.None, policySplit: p.Split,
	} {
		for _, path := range paths {
			if _, taken := out[path]; taken {
				panic("httpapi: CORS path " + path + " is in more than one policy")
			}

			out[path] = policy
		}
	}

	return out
}

// CORS wraps next with four policies chosen by the request's path: credentialed
// (the default: the one origin getOrigin returns, matched as a whole string,
// with credentials), public (any origin, never credentials), none (no CORS
// header at all) and split (a bearer-token request is public, any other
// credentialed). Paths match exactly, so a route added under a path never
// silently becomes public. See docs/oauth_design.md.
func CORS(getOrigin func() string, paths CORSPaths, next http.Handler) http.Handler {
	policies := paths.policies()
	credentialed := credentialedCORS(getOrigin, next)
	split := splitCORS(credentialed, next)

	return http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		p, matched := policies[req.URL.Path]
		if !matched && paths.PublicMatch != nil && paths.PublicMatch(req.URL.Path) {
			p = policyPublic
		}

		switch p {
		case policyPublic:
			writer.Header().Set(headerAllowOrigin, "*")

			if isPreflight(req) {
				answerPreflight(writer, req, publicMethods())

				return
			}

			next.ServeHTTP(writer, req)
		case policySplit:
			split.ServeHTTP(writer, req)
		case policyNone:
			next.ServeHTTP(writer, req)
		case policyCredentialed:
			credentialed.ServeHTTP(writer, req)
		}
	})
}

// splitCORS is the policy of a path that takes either a bearer token or the cookie.
func splitCORS(credentialed, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		writer.Header().Add(headerVary, headerAuthorization)

		if !presentsBearer(req) {
			credentialed.ServeHTTP(writer, req)

			return
		}

		writer.Header().Set(headerAllowOrigin, "*")

		if isPreflight(req) {
			answerPreflightWith(writer, req, publicMethods(), true)

			return
		}

		next.ServeHTTP(writer, req)
	})
}

// presentsBearer reports whether req is, or for a preflight asks to be, a request
// that carries an Authorization header.
func presentsBearer(req *http.Request) bool {
	if !isPreflight(req) {
		return len(req.Header.Values(headerAuthorization)) > 0
	}

	for name := range strings.SplitSeq(req.Header.Get(headerReqHeaders), ",") {
		if strings.EqualFold(strings.TrimSpace(name), headerAuthorization) {
			return true
		}
	}

	return false
}

// credentialedCORS is the one-origin policy with credentials.
func credentialedCORS(getOrigin func() string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		origin := req.Header.Get(headerOrigin)
		if origin == "" {
			next.ServeHTTP(writer, req)

			return
		}

		// The answer depends on Origin, allowed or not.
		writer.Header().Add(headerVary, headerOrigin)

		allowed := getOrigin()
		if allowed == "" || origin != allowed {
			next.ServeHTTP(writer, req)

			return
		}

		writer.Header().Set(headerAllowOrigin, origin)
		writer.Header().Set(headerAllowCreds, "true")

		if isPreflight(req) {
			answerPreflight(writer, req, corsMethods())

			return
		}

		next.ServeHTTP(writer, req)
	})
}

// isPreflight reports whether req is a CORS preflight: an OPTIONS request that
// names the method it asks about.
func isPreflight(req *http.Request) bool {
	return req.Method == http.MethodOptions && req.Header.Get(headerReqMethod) != ""
}

// answerPreflight answers an allowed origin's preflight without looking at the
// route: the real request's rules are enforced when it arrives. The requested
// method is echoed only if allowed, and the only header allowed is Content-Type.
func answerPreflight(writer http.ResponseWriter, req *http.Request, allowed []string) {
	answerPreflightWith(writer, req, allowed, false)
}

// answerPreflightWith is answerPreflight for a policy that may also allow the Authorization header.
func answerPreflightWith(writer http.ResponseWriter, req *http.Request, allowed []string, authorization bool) {
	header := writer.Header()
	header.Add(headerVary, headerReqMethod)
	header.Add(headerVary, headerReqHeaders)

	method := req.Header.Get(headerReqMethod)
	if slices.Contains(allowed, method) {
		header.Set(headerAllowMeths, method)
	}

	if allowedHeaders := requestedHeaders(req.Header.Get(headerReqHeaders), authorization); allowedHeaders != "" {
		header.Set(headerAllowHdrs, allowedHeaders)
	}

	header.Set(headerMaxAge, preflightMaxAge)
	header.Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

// requestedHeaders is the value of Access-Control-Allow-Headers for a preflight
// asking for requested, or "" when it asks for any header the policy does not
// allow. The names are the policy's own, never the request's text.
func requestedHeaders(requested string, authorization bool) string {
	wantsAuthorization := false

	for name := range strings.SplitSeq(requested, ",") {
		name = strings.TrimSpace(name)

		switch {
		case name == "" || strings.EqualFold(name, "content-type"):
		case authorization && strings.EqualFold(name, headerAuthorization):
			wantsAuthorization = true
		default:
			return ""
		}
	}

	if wantsAuthorization {
		return "Content-Type, " + headerAuthorization
	}

	return "Content-Type"
}
