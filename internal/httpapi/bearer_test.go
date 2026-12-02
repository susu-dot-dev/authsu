package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
)

const (
	pathUserInfo = "/oauth/userinfo"

	challengeInvalidToken = `Bearer realm="authsu", error="invalid_token"` //nolint:gosec // a challenge, not a credential
	challengeInsufficient = `Bearer realm="authsu", error="insufficient_scope"`
	wwwAuthenticate       = "WWW-Authenticate"
	headerAuthorization   = "Authorization"
	headerVaryName        = "Vary"
	bearerX               = "Bearer x"
	codeInvalidToken      = "invalid_token"
	codeUnauthorizedCl    = "unauthorized_client"
	allowedWithAuth       = "Content-Type, Authorization"
)

// bearerRoute answers a GET with handler in the format of a protected resource.
func bearerRoute(handler httpapi.Handler) http.Handler {
	return serveRoute(http.MethodGet, httpapi.MethodRoute{
		Handler: handler, MaxBody: 0, Media: httpapi.MediaJSON, Errors: httpapi.ErrorsBearer,
	})
}

func getBearer(t *testing.T, h http.Handler) *httptest.ResponseRecorder {
	t.Helper()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, pathUserInfo, nil))

	return rec
}

// bearerFailureCase is a failure and what a protected resource sends for it.
type bearerFailureCase struct {
	err        error
	wantStatus int
	wantCode   string
	wantDesc   string
	challenge  string
}

func bearerFailureCases() map[string]bearerFailureCase {
	return map[string]bearerFailureCase{
		"unauthorized": {
			apierr.New(apierr.Unauthorized, "unauthenticated", "not signed in"),
			http.StatusUnauthorized, codeInvalidToken, "not signed in", challengeInvalidToken,
		},
		"unauthorized under an oauth code": {
			apierr.New(apierr.Unauthorized, errClient, "d"), http.StatusUnauthorized, codeInvalidToken, "d",
			challengeInvalidToken,
		},
		"insufficient scope": {
			httpapi.BearerInsufficient(), http.StatusForbidden, "insufficient_scope",
			"the access token does not carry the scope this needs", challengeInsufficient,
		},
		"insufficient scope code on the wrong kind": {
			apierr.New(apierr.Unauthorized, httpapi.BearerInsufficientScope, "d"), http.StatusUnauthorized,
			codeInvalidToken, "d", challengeInvalidToken,
		},
		"insufficient scope code on a bad request": {
			apierr.New(apierr.BadRequest, httpapi.BearerInsufficientScope, "d"), http.StatusBadRequest,
			errInvalidRequest, "d", "",
		},
		"forbidden of another code": {
			apierr.New(apierr.Forbidden, "x", "d"), http.StatusForbidden, codeUnauthorizedCl, "d", "",
		},
		"unavailable": {
			apierr.New(apierr.Unavailable, "x", "d"), http.StatusServiceUnavailable, errUnavailable, "d", "",
		},
		"bad request": {
			apierr.New(apierr.BadRequest, "x", "d"), http.StatusBadRequest, errInvalidRequest, "d", "",
		},
		"internal": {
			apierr.New(apierr.Internal, "x", "table users"), http.StatusInternalServerError, errServer, descInternal, "",
		},
	}
}

// TestBearerFormatOfEveryFailure: a 401 is invalid_token with the Bearer
// challenge, a 403 insufficient_scope carries its own, and nothing else does.
func TestBearerFormatOfEveryFailure(t *testing.T) {
	t.Parallel()

	for name, tt := range bearerFailureCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec := getBearer(t, bearerRoute(failWith(tt.err)))

			want := oauthBodyOf(tt.wantCode, tt.wantDesc)
			if rec.Code != tt.wantStatus || rec.Body.String() != want {
				t.Errorf("status = %d, body = %q, want %d, %q", rec.Code, rec.Body, tt.wantStatus, want)
			}

			if got := rec.Header().Get(wwwAuthenticate); got != tt.challenge {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tt.challenge)
			}

			if rec.Header().Get("Content-Type") != jsonType || rec.Header().Get("Cache-Control") != noStore {
				t.Errorf("headers = %v, want JSON that is not cached", rec.Header())
			}
		})
	}
}

// TestBearerRouteCarriesNoChallengeOnSuccess: a success is plain and the token endpoint's format is unchanged.
func TestBearerRouteCarriesNoChallengeOnSuccess(t *testing.T) {
	t.Parallel()

	rec := getBearer(t, bearerRoute(respond(httpapi.JSON(http.StatusOK, 1))))

	if rec.Code != http.StatusOK || rec.Header().Get(wwwAuthenticate) != "" {
		t.Errorf("= %d %v, want 200 with no challenge", rec.Code, rec.Header())
	}

	rec = postForm(t, oauthRoute(failWith(apierr.New(apierr.Unauthorized, "x", "d"))), "")
	if rec.Header().Get(wwwAuthenticate) != httpapi.OAuthChallenge {
		t.Errorf("the token endpoint's challenge = %q, want %q", rec.Header().Get(wwwAuthenticate), httpapi.OAuthChallenge)
	}
}

// TestBearerChallengeOfTheBoundaryFailures: the boundary's own failures are in
// the same format and carry no challenge, since they are no verdict on a token.
func TestBearerChallengeOfTheBoundaryFailures(t *testing.T) {
	t.Parallel()

	h := bearerRoute(respond(httpapi.JSON(http.StatusOK, 1)))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodDelete, pathUserInfo, nil))

	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get(wwwAuthenticate) != "" ||
		!strings.Contains(rec.Body.String(), `"error":"invalid_request"`) {
		t.Errorf("= %d %v %q, want 405 in the OAuth format with no challenge", rec.Code, rec.Header(), rec.Body)
	}
}

// splitPaths is the set the app passes for UserInfo.
func splitCORS(allowed string) http.Handler {
	mux := http.NewServeMux()
	ok := respond(httpapi.JSON(http.StatusOK, 1))
	logger := func(httpapi.Request, *apierr.Error) {}

	for _, path := range []string{pathUserInfo, pathUserInfo + "/", "/x"} {
		mux.Handle(path, serveMethods(logger, nil, map[string]httpapi.Handler{http.MethodGet: ok, http.MethodPost: ok}))
	}

	return httpapi.CORS(func() string { return allowed }, httpapi.CORSPaths{Split: []string{pathUserInfo}}, mux)
}

// TestCORSSplitResponses: a request with an Authorization header is answered as
// a public path, any other as the credentialed policy, and every answer varies on Authorization.
func TestCORSSplitResponses(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		path, origin, authorization string
		allowOrigin, allowCreds     string
		vary                        []string
	}{
		"a bearer from a stranger": {pathUserInfo, evilOrigin, bearerX, star, "", []string{headerAuthorization}},
		"a bearer from the UI":     {pathUserInfo, uiOrigin, bearerX, star, "", []string{headerAuthorization}},
		"a bearer with no origin":  {pathUserInfo, "", bearerX, star, "", []string{headerAuthorization}},
		"a bearer from null":       {pathUserInfo, nullOrigin, bearerX, star, "", []string{headerAuthorization}},
		"any Authorization header": {pathUserInfo, evilOrigin, "Basic x", star, "", []string{headerAuthorization}},
		"a cookie from the UI": {
			pathUserInfo, uiOrigin, "", uiOrigin, credsTrue, []string{headerAuthorization, originName},
		},
		"a cookie from a stranger":  {pathUserInfo, evilOrigin, "", "", "", []string{headerAuthorization, originName}},
		"a cookie with no origin":   {pathUserInfo, "", "", "", "", []string{headerAuthorization}},
		"a look-alike path, bearer": {pathUserInfo + "/", evilOrigin, bearerX, "", "", []string{originName}},
		"a look-alike path, UI":     {pathUserInfo + "/", uiOrigin, "", uiOrigin, credsTrue, []string{originName}},
		"a query is not in the path": {
			pathUserInfo + "?x=/x", evilOrigin, bearerX, star, "", []string{headerAuthorization},
		},
		"another path is credentialed": {"/x", evilOrigin, bearerX, "", "", []string{originName}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tt.path, nil)
			if tt.origin != "" {
				req.Header.Set(originName, tt.origin)
			}

			if tt.authorization != "" {
				req.Header.Set(headerAuthorization, tt.authorization)
			}

			rec := httptest.NewRecorder()
			splitCORS(uiOrigin).ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Errorf("status = %d, want 200", rec.Code)
			}

			if got := rec.Header().Get(allowOrigin); got != tt.allowOrigin {
				t.Errorf("Allow-Origin = %q, want %q", got, tt.allowOrigin)
			}

			if got := rec.Header().Get(allowCreds); got != tt.allowCreds {
				t.Errorf("Allow-Credentials = %q, want %q", got, tt.allowCreds)
			}

			if got := rec.Header().Values(headerVaryName); !slices.Equal(got, tt.vary) {
				t.Errorf("Vary = %v, want %v", got, tt.vary)
			}
		})
	}
}

// TestCORSSplitPreflight: a preflight asking for Authorization is answered for
// any origin without credentials, one that does not is the credentialed
// policy's, and one asking for any other header is refused.
func TestCORSSplitPreflight(t *testing.T) {
	t.Parallel()

	tests := map[string]preflightCase{
		"a bearer GET from a stranger": publicPreflight(
			pathUserInfo, evilOrigin, http.MethodGet, "authorization", http.MethodGet, allowedWithAuth),
		"a bearer POST from the UI": publicPreflight(pathUserInfo, uiOrigin, http.MethodPost,
			"content-type, authorization", http.MethodPost, allowedWithAuth),
		"the header is matched in any case": publicPreflight(pathUserInfo, evilOrigin, http.MethodGet, "AUTHORIZATION",
			http.MethodGet, allowedWithAuth),
		"a bearer DELETE is refused": publicPreflight(pathUserInfo, evilOrigin, http.MethodDelete, "authorization", "",
			allowedWithAuth),
		"a cookie GET from the UI": {
			pathUserInfo, uiOrigin, http.MethodGet, lowerCT, http.StatusNoContent,
			map[string]string{
				allowOrigin: uiOrigin, allowCreds: credsTrue, allowMethods: http.MethodGet, allowHeaders: contentType,
			}, nil,
		},
		"a cookie GET from a stranger":  refusedPreflight(pathUserInfo, evilOrigin, http.MethodGet),
		"a cookie GET from null":        refusedPreflight(pathUserInfo, nullOrigin, http.MethodGet),
		"a look-alike, bearer, refused": refusedPreflight(pathUserInfo+"/", evilOrigin, http.MethodGet),
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, tt.path, nil)
			req.Header.Set(originName, tt.origin)
			req.Header.Set("Access-Control-Request-Method", tt.method)

			if tt.requested != "" {
				req.Header.Set("Access-Control-Request-Headers", tt.requested)
			}

			rec := httptest.NewRecorder()
			splitCORS(uiOrigin).ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}

			for header, want := range tt.want {
				if got := rec.Header().Get(header); got != want {
					t.Errorf("%s = %q, want %q", header, got, want)
				}
			}

			for _, header := range tt.wantAbsent {
				if got := rec.Header().Values(header); len(got) != 0 {
					t.Errorf("%s = %v, want absent", header, got)
				}
			}
		})
	}
}

// TestCORSSplitPreflightHeaders holds the exact Allow-Headers of a bearer preflight.
func TestCORSSplitPreflightHeaders(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"authorization":                      allowedWithAuth,
		"content-type, authorization":        allowedWithAuth,
		"Authorization,Content-Type":         allowedWithAuth,
		"authorization, authorization":       allowedWithAuth,
		"authorization, x-evil":              "",
		"authorization, ":                    allowedWithAuth,
		"authorization, content-type, x-a":   "",
		"authorization, content-length":      "",
		"authorization, accept":              "",
		"content-type, authorization, other": "",
	}

	for requested, want := range tests {
		t.Run(requested, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, pathUserInfo, nil)
			req.Header.Set(originName, evilOrigin)
			req.Header.Set("Access-Control-Request-Method", http.MethodGet)
			req.Header.Set("Access-Control-Request-Headers", requested)

			rec := httptest.NewRecorder()
			splitCORS(uiOrigin).ServeHTTP(rec, req)

			if got := rec.Header().Get(allowHeaders); got != want {
				t.Errorf("Allow-Headers = %q, want %q", got, want)
			}

			if got := rec.Header().Get(allowOrigin); got != star {
				t.Errorf("Allow-Origin = %q, want *", got)
			}

			if got := rec.Header().Values(headerVaryName); !slices.Contains(got, headerAuthorization) {
				t.Errorf("Vary = %v, want Authorization among it", got)
			}
		})
	}
}

// TestCORSSplitNeedsNoConfiguration: the bearer branch does not depend on
// UI_ORIGIN; the cookie branch then allows nobody.
func TestCORSSplitNeedsNoConfiguration(t *testing.T) {
	t.Parallel()

	bearer := httptest.NewRequestWithContext(t.Context(), http.MethodGet, pathUserInfo, nil)
	bearer.Header.Set(originName, evilOrigin)
	bearer.Header.Set(headerAuthorization, bearerX)

	rec := httptest.NewRecorder()
	splitCORS("").ServeHTTP(rec, bearer)

	if got := rec.Header().Get(allowOrigin); got != star {
		t.Errorf("a bearer with no UI_ORIGIN: Allow-Origin = %q, want *", got)
	}

	cookie := httptest.NewRequestWithContext(t.Context(), http.MethodGet, pathUserInfo, nil)
	cookie.Header.Set(originName, evilOrigin)

	rec = httptest.NewRecorder()
	splitCORS("").ServeHTTP(rec, cookie)

	if got := rec.Header().Get(allowOrigin); got != "" {
		t.Errorf("a cookie with no UI_ORIGIN: Allow-Origin = %q, want none", got)
	}
}

// TestCORSPathsOverlapPanics: a path in more than one set is found at construction.
func TestCORSPathsOverlapPanics(t *testing.T) {
	t.Parallel()

	sets := map[string]httpapi.CORSPaths{
		"public and none":  {Public: []string{"/a"}, None: []string{"/a"}},
		"public and split": {Public: []string{"/a"}, Split: []string{"/a"}},
		"none and split":   {None: []string{"/a"}, Split: []string{"/a"}},
	}

	for name, paths := range sets {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if recover() == nil {
					t.Error("CORS did not panic")
				}
			}()

			httpapi.CORS(func() string { return uiOrigin }, paths, http.NewServeMux())
		})
	}
}

// TestAChallengeOfTheFailureIsSentOnlyWithA401: a failure that carries its own challenge sends it
// with a 401 in any format, and a challenge on any other failure is never sent.
func TestAChallengeOfTheFailureIsSentOnlyWithA401(t *testing.T) {
	t.Parallel()

	const own = `Bearer resource_metadata="https://auth.example.com/.well-known/oauth-protected-resource"`

	tests := map[string]struct {
		kind   apierr.Kind
		format httpapi.ErrorFormat
		want   string
	}{
		"a 401 in the API's format":  {apierr.Unauthorized, httpapi.ErrorsAPI, own},
		"a 401 in the bearer format": {apierr.Unauthorized, httpapi.ErrorsBearer, own},
		"a 403":                      {apierr.Forbidden, httpapi.ErrorsAPI, ""},
		"a 400":                      {apierr.BadRequest, httpapi.ErrorsAPI, ""},
		"a 503":                      {apierr.Unavailable, httpapi.ErrorsAPI, ""},
		"a 500":                      {apierr.Internal, httpapi.ErrorsAPI, ""},
		"a 403 in the bearer format": {apierr.Forbidden, httpapi.ErrorsBearer, ""},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			failure := apierr.New(tt.kind, "x", "d").WithChallenge(own)
			h := serveRoute(http.MethodGet, httpapi.MethodRoute{
				Handler: failWith(failure), MaxBody: 0, Media: httpapi.MediaJSON, Errors: tt.format,
			})

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil))

			if got := rec.Header().Get(wwwAuthenticate); got != tt.want {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tt.want)
			}
		})
	}
}
