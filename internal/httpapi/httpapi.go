// Package httpapi is the boundary between net/http and the rest of the code.
//
// Handlers are pure functions from a Request to a Result[Response]: they never
// see an http.ResponseWriter and never choose a status for a failure.
// ServeRoutes and ServeAny wrap handlers as an http.Handler and do everything
// that touches HTTP once: the method check, the Content-Type rule for unsafe
// methods (the CSRF defence: application/json forces a CORS preflight), body and
// query limits, panic recovery, and turning a failure into a redacted JSON body
// that is also logged in full.
//
// Routes are registered as plain paths, because TinyGo's http.ServeMux ignores
// method-qualified patterns; ServeRoutes dispatches on the method instead.
package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// maxBodyBytes caps how much of a request body is read.
const maxBodyBytes = 1 << 20

// DefaultMaxBody is the cap on a request body for a route that does not ask for
// a smaller one.
const DefaultMaxBody = maxBodyBytes

// Request is the part of an HTTP request a handler may use.
type Request struct {
	// Method and Path identify the request in logs.
	Method string
	Path   string
	// Context is cancelled when the client goes away.
	Context context.Context //nolint:containedctx // a request value is the unit that carries its context
	// Query holds the URL query parameters as net/http parses them, leniently;
	// use QueryParams for a strict read of RawQuery.
	Query map[string][]string
	// RawQuery is the query string as sent, still encoded, without the "?".
	RawQuery string
	// PathValues holds the values of the route's path wildcards, by name.
	PathValues map[string]string
	// Body is the raw request body, read up to the route's limit.
	Body []byte
	// ContentType is the lower-cased bare media type when a single Content-Type
	// header was sent, or "".
	ContentType string
	// Cookies are the request's cookies.
	Cookies []*http.Cookie
	// Authorization holds every value of the Authorization header, in order, so a
	// header sent twice is visible.
	Authorization []string
	// Client is what the platform and the headers say about the caller: unparsed
	// observation for the audit log, never an input to a decision.
	Client Client
}

// Client is the raw observations of one request's caller. Nothing in it is
// trusted or bounded: internal/input.ParseClient decides what an event keeps.
type Client struct {
	// IP is the connection's address, which the Cloudflare edge sets and the
	// client cannot choose.
	IP string
	// UserAgent is the User-Agent header, which the client chooses.
	UserAgent string
	// Ray is the Cloudflare request id (the Cf-Ray header).
	Ray string
	// Edge is what Cloudflare reports of the connection, as the Worker's adapter
	// read it, by the Edge names below.
	Edge map[string]string
}

// The names of the Edge facts the Worker's adapter reports. A fact the platform
// does not give is left out, and Country is the only one with a column of its own.
const (
	EdgeCountry      = "country"
	EdgeASN          = "asn"
	EdgeColo         = "colo"
	EdgeTLSVersion   = "tls"
	EdgeTLSCipher    = "cipher"
	EdgeHTTPProtocol = "http"

	// EdgeTLSCiphersSHA1 and the three after it are the client's TLS fingerprints: the hash of its cipher list,
	// of its extension list and the length of its hello come with every plan; JA3 and JA4 need Bot Management.
	EdgeTLSCiphersSHA1    = "tls_ciphers"
	EdgeTLSExtensionsSHA1 = "tls_extensions"
	EdgeTLSHelloLength    = "tls_hello_len"
	EdgeJA3               = "ja3"
	EdgeJA4               = "ja4"
)

// EdgeReader reads what the platform reports of a request's connection, by the Edge names, or nil when it
// reports nothing. It is platform wiring that only the Worker can supply.
type EdgeReader func(*http.Request) map[string]string

type edgeKey struct{}

// WithEdge returns ctx carrying Cloudflare's per-request facts, which only the
// Worker's adapter can read. The boundary copies them into Request.Client.
func WithEdge(ctx context.Context, edge map[string]string) context.Context {
	return context.WithValue(ctx, edgeKey{}, edge)
}

// edgeOf is the facts WithEdge stored in ctx, or nil.
func edgeOf(ctx context.Context) map[string]string {
	edge, _ := ctx.Value(edgeKey{}).(map[string]string)

	return edge
}

// Response is what a successful handler returns.
type Response struct {
	// Status is the HTTP status code.
	Status int
	// Body is marshalled to JSON. Nil means no body.
	Body any
	// RawBody, when hasRaw is true, is written verbatim with ContentType.
	RawBody     []byte
	ContentType string
	hasRaw      bool
	// Headers are optional response headers applied before writing the status.
	Headers map[string]string
	// Location is where a redirect points. It is set exactly when Status is 302
	// or 303, and must be printable ASCII with no spaces; the boundary neither
	// parses nor rewrites it.
	Location string
	// Cookies are sent as Set-Cookie headers, each built in full by the handler.
	Cookies []*http.Cookie
}

// Handler is a pure request handler.
type Handler func(Request) result.Result[Response]

// Logger records an error that the boundary is about to turn into a response,
// with the request and the full error, cause included.
type Logger func(Request, *apierr.Error)

// JSON returns a successful Response carrying body.
func JSON(status int, body any) Response {
	return Response{Status: status, Body: body, Cookies: nil, Location: ""}
}

// Bytes returns a successful Response carrying raw binary bytes and ContentType.
func Bytes(status int, contentType string, data []byte) Response {
	return Response{Status: status, RawBody: data, ContentType: contentType, hasRaw: true}
}

// Redirect returns a redirect Response. status must be 302 or 303; this is
// checked when the response is sent.
func Redirect(status int, location string) Response {
	return Response{Status: status, Body: nil, Cookies: nil, Location: location}
}

// WithHeaders returns r with additional response headers merged in.
func (r Response) WithHeaders(headers map[string]string) Response {
	merged := maps.Clone(r.Headers)
	if merged == nil {
		merged = make(map[string]string, len(headers))
	}

	maps.Copy(merged, headers)
	r.Headers = merged

	return r
}

// Nullable represents an optional JSON field whose presence and explicit null
// value are both preserved (for RFC 7396 PATCH payloads).
type Nullable[T any] struct {
	present bool
	value   *T
}

type nullableValue interface {
	nullableType() reflect.Type
}

func (Nullable[T]) nullableType() reflect.Type { return reflect.TypeFor[T]() }

// Present reports whether the field appeared in the JSON object.
func (n Nullable[T]) Present() bool { return n.present }

// Value returns the decoded pointer, or nil when absent or null.
func (n Nullable[T]) Value() *T { return n.value }

// UnmarshalJSON records presence and decodes either null or a T.
func (n *Nullable[T]) UnmarshalJSON(data []byte) error {
	n.present = true

	if string(bytes.TrimSpace(data)) == "null" {
		n.value = nil

		return nil
	}

	var decoded T

	err := json.Unmarshal(data, &decoded)
	if err != nil {
		return err //nolint:wrapcheck // decodeError classifies json errors uniformly
	}

	n.value = &decoded

	return nil
}

// WithCookies returns r that also sets cookies.
func (r Response) WithCookies(cookies ...*http.Cookie) Response {
	r.Cookies = cookies

	return r
}

// Decode parses the request body as a T. Malformed input is a BadRequest.
// Unknown and repeated members and invalid UTF-8 are refused, so the body means
// the same thing to every parser.
func Decode[T any](req Request) result.Result[T] {
	return DecodeBody[T](req.Body)
}

// DecodeBody is Decode for a JSON document that is not a request's body, such
// as the params of a JSON-RPC message.
func DecodeBody[T any](body []byte) result.Result[T] {
	var out T

	strict := json.NewDecoder(bytes.NewReader(body))
	strict.UseNumber() // a number is checked, not converted, so none can overflow here

	err := checkStrict(strict, reflect.TypeFor[T]())
	if err != nil {
		return result.Fail[T](decodeError(err))
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	// checkStrict has already refused unknown members; this is a backstop.
	decoder.DisallowUnknownFields()

	err = decoder.Decode(&out)
	if err != nil {
		return result.Fail[T](decodeError(err))
	}

	if decoder.More() {
		return result.Fail[T](apierr.New(apierr.BadRequest, "trailing_data", "request body has trailing data"))
	}

	return result.Ok(out)
}

// decodeError classifies a json decoding failure. The descriptions are fixed
// text, because the raw json error can quote client input back.
func decodeError(err error) *apierr.Error {
	if errors.Is(err, io.EOF) {
		return apierr.New(apierr.BadRequest, "empty_body", "request body is empty").WithCause(err)
	}

	if _, isType := errors.AsType[*json.UnmarshalTypeError](err); isType {
		return apierr.New(apierr.BadRequest, "invalid_field_type", "a field has the wrong type").WithCause(err)
	}

	switch {
	case errors.Is(err, errUnknownMember):
		return apierr.New(apierr.BadRequest, "unknown_field", "request body has an unknown field").WithCause(err)
	case errors.Is(err, errTooManyItems):
		return apierr.New(apierr.BadRequest, "too_many_items", "request body has an array with too many items").WithCause(err)
	case errors.Is(err, errDuplicateMember):
		return apierr.New(apierr.BadRequest, "duplicate_field", "request body repeats a field").WithCause(err)
	case errors.Is(err, errInvalidText):
		return apierr.New(apierr.BadRequest, "invalid_text", "request body has text that is not valid UTF-8").WithCause(err)
	}

	return apierr.New(apierr.BadRequest, "invalid_json", "request body is not valid JSON").WithCause(err)
}

// Media is the Content-Type an unsafe request to a route must carry.
type Media uint8

// The media types a route may declare. The zero value is JSON.
const (
	// MediaJSON is application/json, optionally with charset=utf-8.
	MediaJSON Media = iota
	// MediaForm is application/x-www-form-urlencoded, for the standard OAuth
	// endpoints. It is CORS-safelisted, so it gives no CSRF defence.
	MediaForm
	// MediaImage is image/png, image/jpeg, or image/webp for binary image uploads.
	MediaImage
)

// ImageTypes are the media types an image upload may carry, and the only place
// they are listed: the boundary admits exactly these, and the media package
// accepts exactly these.
func ImageTypes() []string { return []string{"image/png", "image/jpeg", "image/webp"} }

// imageTypesText is ImageTypes as the sentence a refusal quotes: "a, b, or c".
func imageTypesText() string {
	types := ImageTypes()

	return strings.Join(types[:len(types)-1], ", ") + ", or " + types[len(types)-1]
}

// mediaType is the Content-Type value a route of media requires.
func (m Media) mediaType() string {
	switch m {
	case MediaForm:
		return formMediaType
	case MediaImage:
		return imageTypesText()
	case MediaJSON:
		fallthrough
	default:
		return jsonMediaType
	}
}

// ErrorFormat is how a route's failures are written.
type ErrorFormat uint8

// The error formats a route may declare. The zero value is the API's own.
const (
	// ErrorsAPI is {"error":{"code","message","data?"}}.
	ErrorsAPI ErrorFormat = iota
	// ErrorsOAuth is RFC 6749 section 5.2: {"error","error_description"}. See OAuthError.
	ErrorsOAuth
	// ErrorsBearer is the failure of a bearer-token protected resource (RFC 6750):
	// the body of ErrorsOAuth plus a WWW-Authenticate challenge. See BearerChallenge.
	ErrorsBearer
)

// MethodRoute is how ServeRoutes answers one method of a path.
type MethodRoute struct {
	// Handler answers the method.
	Handler Handler
	// MaxBody caps this method's request body and query string, in bytes. Zero
	// means DefaultMaxBody, and a larger value is clamped to it.
	MaxBody int64
	// Media is the Content-Type an unsafe request must carry; ignored for GET and HEAD.
	Media Media
	// Errors is the format of this method's failures.
	Errors ErrorFormat
}

// policy is what the boundary enforces for one method of a path.
type policy struct {
	limit  int64
	media  Media
	errors ErrorFormat
	// checkMedia is whether an unsafe request must carry media; false for the catch-all.
	checkMedia bool
}

// defaultPolicy is the policy of a request no route declared anything for.
func defaultPolicy(format ErrorFormat) policy {
	return policy{limit: maxBodyBytes, media: MediaJSON, errors: format, checkMedia: false}
}

// ServeRoutes returns the http.Handler for one path that answers several
// methods, each with its own handler, body limit, media type and error format.
// Any other method gets 405 with an Allow header. wildcards names the {name}
// wildcards to copy into Request.PathValues. It panics on a Media or ErrorFormat
// that does not exist, so the mistake is found at construction.
func ServeRoutes(logger Logger, wildcards []string, routes map[string]MethodRoute) http.Handler {
	methods := slices.Sorted(maps.Keys(routes))
	policies := make(map[string]policy, len(routes))
	pathFormat, agreed := ErrorsAPI, false

	for _, method := range methods {
		route := routes[method]
		if route.Media > MediaImage || route.Errors > ErrorsBearer {
			panic(fmt.Sprintf("httpapi: route %s has an unknown Media or ErrorFormat", method))
		}

		limit := int64(maxBodyBytes)
		if route.MaxBody > 0 {
			limit = min(route.MaxBody, maxBodyBytes)
		}

		policies[method] = policy{limit: limit, media: route.Media, errors: route.Errors, checkMedia: true}

		if !agreed {
			pathFormat, agreed = route.Errors, true
		} else if pathFormat != route.Errors {
			pathFormat = ErrorsAPI
		}
	}

	return serveWith(methods, wildcards, pathFormat, func(method string) policy { return policies[method] }, logger,
		func(req Request) result.Result[Response] { return routes[req.Method].Handler(req) })
}

// ServeAny is ServeRoutes for a handler that accepts every method: the
// catch-all. It has no method check and no Content-Type rule.
func ServeAny(logger Logger, handler Handler) http.Handler {
	return serveWith(nil, nil, ErrorsAPI, func(string) policy { return defaultPolicy(ErrorsAPI) }, logger, handler)
}

// serveWith implements ServeRoutes and ServeAny: policyOf returns what is
// enforced for a method, and pathFormat is the error format of a failure no
// method owns. No methods accepts every method.
func serveWith(
	methods, wildcards []string, pathFormat ErrorFormat, policyOf func(method string) policy, logger Logger,
	handler Handler,
) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")

		contentTypes := req.Header.Values("Content-Type")
		request := Request{
			Method:        req.Method,
			Path:          req.URL.Path,
			Context:       req.Context(),
			Query:         req.URL.Query(),
			RawQuery:      req.URL.RawQuery,
			PathValues:    pathValues(req, wildcards),
			Body:          nil,
			ContentType:   bareMediaType(contentTypes),
			Cookies:       req.Cookies(),
			Authorization: req.Header.Values("Authorization"),
			Client: Client{
				IP: req.RemoteAddr, UserAgent: req.UserAgent(), Ray: req.Header.Get("Cf-Ray"), Edge: edgeOf(req.Context()),
			},
		}

		known := len(methods) == 0 || slices.Contains(methods, req.Method)

		rule := defaultPolicy(pathFormat)
		if known {
			rule = policyOf(req.Method)
		}

		if rule.errors == ErrorsOAuth {
			// no-store is already set; Pragma is for HTTP/1.0 caches (RFC 6749 section 5.1).
			writer.Header().Set("Pragma", "no-cache")
		}

		failure := precheck(request, contentTypes, rule, known)
		if failure != nil {
			if !known {
				writer.Header().Set("Allow", strings.Join(methods, ", "))
			}

			refuse(writer, logger, request, rule.errors, failure)

			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(writer, req.Body, rule.limit))
		if err != nil {
			refuse(writer, logger, request, rule.errors, bodyReadError(err))

			return
		}

		request.Body = body

		write(writer, logger, request, rule.errors, safely(handler, request))
	})
}

// precheck is what the boundary refuses before it reads the body: 405, 415 and
// 413 for the query string. It returns nil when the request may go on.
func precheck(request Request, contentType []string, rule policy, known bool) *apierr.Error {
	switch {
	case !known:
		return apierr.New(apierr.MethodNotAllowed, "method_not_allowed", "method not allowed")
	case rule.checkMedia && !safeMethod(request.Method) && !hasMediaType(contentType, rule.media):
		return apierr.New(apierr.UnsupportedMediaType, "unsupported_media_type",
			"request Content-Type must be "+rule.media.mediaType())
	case int64(len(request.RawQuery)) > rule.limit:
		return apierr.New(apierr.PayloadTooLarge, "query_too_large", "request query string is too large")
	}

	return nil
}

// refuse answers the request with failure, in format.
func refuse(writer http.ResponseWriter, logger Logger, req Request, format ErrorFormat, failure *apierr.Error) {
	write(writer, logger, req, format, result.Fail[Response](failure))
}

// pathValues returns the value the mux matched for each named wildcard; the map is never nil.
func pathValues(req *http.Request, wildcards []string) map[string]string {
	values := make(map[string]string, len(wildcards))

	for _, name := range wildcards {
		if value := req.PathValue(name); value != "" {
			values[name] = value
		}
	}

	return values
}

// bodyReadError classifies a failure to read the request body. Only the size cap
// is the client's doing; any other failure is Internal.
func bodyReadError(err error) *apierr.Error {
	if _, tooBig := errors.AsType[*http.MaxBytesError](err); tooBig {
		return apierr.New(apierr.PayloadTooLarge, "body_too_large", "request body is too large").WithCause(err)
	}

	return apierr.New(apierr.Internal, "body_read_failed", "request body could not be read").WithCause(err)
}

// safely runs handler and converts a panic into a failed Result, so the error
// contract holds even for a bug such as a nil step in a Result chain.
//
//nolint:nonamedreturns // recover can only change the result through a named return
func safely(handler Handler, req Request) (res result.Result[Response]) {
	defer func() {
		if recovered := recover(); recovered != nil {
			res = result.Fail[Response](panicError(recovered))
		}
	}()

	return handler(req)
}

// errInvalidStatus is the cause when a handler returns a status outside 200-599.
var errInvalidStatus = errors.New("handler returned an invalid status")

// errPanic is the cause of an Internal error that came from a recovered panic.
var errPanic = errors.New("handler panicked")

// panicError describes a recovered panic value.
func panicError(recovered any) *apierr.Error {
	return apierr.New(apierr.Internal, "handler_panic", "handler panicked").
		WithCause(fmt.Errorf("%w: %v", errPanic, recovered))
}

// write sends res, converting a failure into its error response in format.
func write(writer http.ResponseWriter, logger Logger, req Request, format ErrorFormat, res result.Result[Response]) {
	resp, err := res.Get()
	if err == nil {
		err = send(writer, req.Method == http.MethodHead, resp)
		if err == nil {
			return
		}
	}

	failure := apierr.As(err)
	logger(req, failure)

	// Nothing has been written yet because send encodes before it writes.
	writer.Header().Set("Content-Type", "application/json")

	if format == ErrorsOAuth && failure.Kind == apierr.Unauthorized {
		// The token endpoint accepts only Basic (RFC 6749 section 5.2).
		writer.Header().Set("WWW-Authenticate", OAuthChallenge)
	}

	if challenge := bearerChallenge(failure, format); challenge != "" {
		writer.Header().Set("WWW-Authenticate", challenge)
	}

	if failure.Kind == apierr.Unauthorized && failure.Challenge != "" {
		writer.Header().Set("WWW-Authenticate", failure.Challenge)
	}

	writer.WriteHeader(failure.Kind.Status())
	_, _ = writer.Write(failureBody(failure, format))
}

// FailureBody is the body the API answers a failure with, in its own format, for
// a feature that carries a refusal somewhere other than a response (an MCP
// tool's result).
func FailureBody(failure *apierr.Error) []byte { return failureBody(failure, ErrorsAPI) }

// failureBody is the body of an error response in format.
func failureBody(failure *apierr.Error, format ErrorFormat) []byte {
	data, err := marshalFailure(failure, format)
	if err != nil {
		// Unreachable for real values.
		return []byte(`{"error":{"code":"internal","message":"internal error"}}` + "\n")
	}

	return data
}

// marshalFailure builds the body of an error response in format.
func marshalFailure(failure *apierr.Error, format ErrorFormat) ([]byte, error) {
	if format == ErrorsOAuth || format == ErrorsBearer {
		return marshalOAuthError(failure, format), nil
	}

	return marshalError(failure)
}

// send encodes and writes a successful response. It writes nothing when
// encoding fails, so the caller can still send an error response.
func send(writer http.ResponseWriter, headOnly bool, resp Response) error {
	err := checkStatus(resp)
	if err != nil {
		return err
	}

	data, err := encodeBody(writer, resp)
	if err != nil {
		return err
	}

	writeHeaders(writer, resp)
	writer.WriteHeader(resp.Status)

	if !headOnly && len(data) > 0 {
		_, _ = writer.Write(data)
	}

	return nil
}

func encodeBody(writer http.ResponseWriter, resp Response) ([]byte, error) {
	switch {
	case resp.hasRaw:
		if resp.ContentType != "" {
			writer.Header().Set("Content-Type", resp.ContentType)
		}

		return resp.RawBody, nil
	case resp.Body != nil:
		data, err := json.Marshal(resp.Body)
		if err != nil {
			return nil, apierr.Wrap(err, apierr.Internal, "marshal_failed", "internal error")
		}

		writer.Header().Set("Content-Type", "application/json")

		return append(data, '\n'), nil
	default:
		return nil, nil
	}
}

func writeHeaders(writer http.ResponseWriter, resp Response) {
	for name, value := range resp.Headers {
		writer.Header().Set(name, value)
	}

	if resp.Location != "" {
		writer.Header().Set("Location", resp.Location)
	}

	for _, cookie := range resp.Cookies {
		http.SetCookie(writer, cookie)
	}
}

// errInvalidRedirect is the cause when a handler returns an invalid Location.
var errInvalidRedirect = errors.New("handler returned an invalid redirect location")

// checkStatus refuses a response whose status and Location do not agree, or
// whose Location is not printable ASCII without spaces. A handler's mistake is
// Internal, not a panic in net/http.
func checkStatus(resp Response) error {
	redirect := resp.Status == http.StatusFound || resp.Status == http.StatusSeeOther
	threeXX := resp.Status >= http.StatusMultipleChoices && resp.Status < http.StatusBadRequest

	switch {
	case resp.Status < http.StatusOK || resp.Status > 599 || (threeXX && !redirect) || redirect != (resp.Location != ""):
		return apierr.Wrap(fmt.Errorf("%w: %d, has Location %t", errInvalidStatus, resp.Status, resp.Location != ""),
			apierr.Internal, "invalid_status", "internal error")
	case strings.ContainsFunc(resp.Location, func(r rune) bool { return r <= ' ' || r >= 0x7f }):
		return apierr.Wrap(errInvalidRedirect, apierr.Internal, "invalid_redirect", "internal error")
	}

	return nil
}

// errorBody is the JSON shape of every error response.
type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// marshalError builds the error body. Internal errors expose neither their
// description nor their data.
func marshalError(failure *apierr.Error) ([]byte, error) {
	detail := errorDetail{Code: failure.Code, Message: failure.Description, Data: failure.Data}
	if failure.Kind == apierr.Internal {
		detail = errorDetail{Code: "internal", Message: "internal error", Data: nil}
	}

	data, err := json.Marshal(errorBody{Error: detail})
	if err != nil {
		return nil, err //nolint:wrapcheck // single call site; the caller replaces the body on any error
	}

	return append(data, '\n'), nil
}

// NotFound is a Handler that fails with a structured not_found error, to register for "/".
func NotFound(Request) result.Result[Response] {
	return result.Fail[Response](apierr.New(apierr.NotFound, "not_found", "no such route"))
}

// safeMethod reports whether method is GET or HEAD.
func safeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

// The Content-Types a route may require of an unsafe request.
const (
	jsonMediaType = "application/json"
	formMediaType = "application/x-www-form-urlencoded"
)

// hasMediaType reports whether values, a request's Content-Type header lines,
// are exactly one line naming media's type. For JSON and images this is the
// CSRF defence: neither is CORS-safelisted, so another site cannot make a
// browser deliver it.
func hasMediaType(values []string, media Media) bool {
	if len(values) != 1 {
		return false
	}

	mediaType, params, hasParams := strings.Cut(values[0], ";")
	trimmed := strings.ToLower(strings.TrimSpace(mediaType))

	if media == MediaImage {
		return !hasParams && slices.Contains(ImageTypes(), trimmed)
	}

	if trimmed != media.mediaType() {
		return false
	}

	if !hasParams {
		return true
	}

	for param := range strings.SplitSeq(params, ";") {
		if !strings.EqualFold(strings.TrimSpace(param), "charset=utf-8") {
			return false
		}
	}

	return true
}

func bareMediaType(values []string) string {
	if len(values) != 1 {
		return ""
	}

	mediaType, _, _ := strings.Cut(values[0], ";")

	return strings.ToLower(strings.TrimSpace(mediaType))
}
