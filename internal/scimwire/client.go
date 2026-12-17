package scimwire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/fetch"
)

const (
	// DefaultTimeout bounds one request.
	DefaultTimeout = 10 * time.Second
	// DefaultMaxBytes is the largest response body read.
	DefaultMaxBytes = 64 * 1024

	// MaxIDBytes is the longest receiver id kept; the outbox column's CHECK must be at least as wide.
	MaxIDBytes = 256

	// MaxRetryAfter caps a receiver's Retry-After, so one receiver cannot park a job for long.
	MaxRetryAfter = time.Hour

	mediaType = "application/scim+json"
)

// Outcome is what a caller does next after one request.
type Outcome int

// The outcomes, in the order a caller tests them.
const (
	// OK means the receiver accepted the request.
	OK Outcome = iota
	// Created means the receiver created the resource; Response.ID is its id when the body carried one.
	Created
	// Gone means the resource does not exist on the receiver (404).
	Gone
	// Conflict means the resource already exists (409).
	Conflict
	// Retry means try again later: 429, a 5xx, or a transport failure.
	Retry
	// Permanent means the receiver refused the request and repeating it cannot help.
	Permanent
)

// Response is the classified answer to one request.
type Response struct {
	Outcome Outcome
	// Status is the HTTP status, or 0 when there was no response.
	Status int
	// ID is the receiver's id of the resource when the body carried one; it may be empty even for Created.
	ID string
	// RetryAfter is how long the receiver asked to wait, within MaxRetryAfter; zero when it did not say.
	RetryAfter time.Duration
	// Err describes a Retry or Permanent outcome for the log. It never holds the bearer token.
	Err error
}

// The errors a failed Response carries, for the log and for errors.Is.
var (
	// ErrRedirect is the Err of a receiver that answered with a 3xx: the bearer token is never sent on.
	ErrRedirect = errors.New("scim receiver redirected")
	// ErrRateLimited is the Err of a 429.
	ErrRateLimited = errors.New("scim receiver rate limited")
	// ErrReceiverFailed is the Err of a 5xx.
	ErrReceiverFailed = errors.New("scim receiver failed")
	// ErrRefused is the Err of a 4xx the receiver will answer the same way again.
	ErrRefused = errors.New("scim receiver refused the request")
	// ErrNoBody means the Doer returned a response without a body.
	ErrNoBody = errors.New("scim request returned no response body")
	// ErrTooLarge means the body was over the cap.
	ErrTooLarge = errors.New("scim response body is too large")
	// ErrBadID means the receiver's id of a resource cannot be kept or sent back in a path.
	ErrBadID = errors.New("scim receiver gave an unusable resource id")
)

// Client sends SCIM requests through Do. Every field is required.
type Client struct {
	Do       fetch.Doer
	Timeout  time.Duration
	MaxBytes int64
}

// NewClient returns a Client with the default limits.
func NewClient(do fetch.Doer) Client {
	return Client{Do: do, Timeout: DefaultTimeout, MaxBytes: DefaultMaxBytes}
}

// Create POSTs resource to its endpoint under base.
func (c Client) Create(ctx context.Context, base, bearer string, resource Resource) Response {
	return c.send(ctx, http.MethodPost, endpoint(base, resource.Kind(), ""), bearer, resource)
}

// Replace PUTs resource, which must carry the receiver's id, to its endpoint under base.
func (c Client) Replace(ctx context.Context, base, bearer, id string, resource Resource) Response {
	return c.send(ctx, http.MethodPut, endpoint(base, resource.Kind(), id), bearer, resource.WithID(id))
}

// Delete DELETEs the resource of kind with the receiver's id.
func (c Client) Delete(ctx context.Context, base, bearer string, kind Kind, id string) Response {
	return c.send(ctx, http.MethodDelete, endpoint(base, kind, id), bearer, nil)
}

// FindByExternalID GETs the resource of kind whose externalId is externalID. OK with an empty ID means there
// is none.
func (c Client) FindByExternalID(ctx context.Context, base, bearer string, kind Kind, externalID string) Response {
	target := endpoint(base, kind, "") + "?filter=" + url.QueryEscape(`externalId eq "`+quoted(externalID)+`"`)

	return c.send(ctx, http.MethodGet, target, bearer, nil)
}

// quoted escapes s for a SCIM filter string literal.
func quoted(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}

// endpoint joins base, which may end in a slash, with the kind and an optional id.
func endpoint(base string, kind Kind, id string) string {
	target := strings.TrimSuffix(base, "/") + "/" + string(kind)
	if id != "" {
		target += "/" + url.PathEscape(id)
	}

	return target
}

func (c Client) send(ctx context.Context, method, target, bearer string, resource Resource) Response {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	req, err := c.request(ctx, method, target, bearer, resource)
	if err != nil {
		return Response{Outcome: Permanent, Err: err}
	}

	return c.exchange(ctx, req)
}

func (c Client) request(
	ctx context.Context, method, target, bearer string, resource Resource,
) (*http.Request, error) {
	var body io.Reader

	if resource != nil {
		data, err := resource.Encode()
		if err != nil {
			return nil, fmt.Errorf("encode scim resource: %w", err)
		}

		body = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, fmt.Errorf("build scim request: %w", err)
	}

	req.Header.Set("Accept", mediaType)
	req.Header.Set("Authorization", "Bearer "+bearer)

	if resource != nil {
		req.Header.Set("Content-Type", mediaType)
	}

	return req, nil
}

// exchange sends req and classifies the answer. A failure to reach the receiver, or to read its answer, is
// Retry: nothing says the receiver refused.
func (c Client) exchange(ctx context.Context, req *http.Request) Response {
	resp, err := c.Do(req)
	if err != nil {
		return Response{Outcome: Retry, Err: fmt.Errorf("scim request: %w", withContext(ctx, err))}
	}

	if resp == nil || resp.Body == nil {
		return Response{Outcome: Retry, Err: ErrNoBody}
	}

	defer func() { _ = resp.Body.Close() }()

	out := classify(resp)

	// A 204 has no body, and the platform's response body is null then: reading it is a crash, not an empty read.
	if (out.Outcome == OK || out.Outcome == Created) && resp.StatusCode != http.StatusNoContent {
		return c.readID(ctx, resp, out)
	}

	return out
}

func withContext(ctx context.Context, err error) error {
	if ctx.Err() == nil || errors.Is(err, ctx.Err()) {
		return err
	}

	return fmt.Errorf("%w: %w", ctx.Err(), err)
}

// classify maps a status to an outcome. A redirect is Permanent, never followed, so the token stays with the
// host that was configured.
func classify(resp *http.Response) Response {
	status := resp.StatusCode
	out := Response{Status: status}

	switch {
	case status == http.StatusCreated:
		out.Outcome = Created
	case status >= http.StatusOK && status < http.StatusMultipleChoices:
		out.Outcome = OK
	case status == http.StatusNotFound:
		out.Outcome = Gone
	case status == http.StatusConflict:
		out.Outcome = Conflict
	case status == http.StatusTooManyRequests || status >= http.StatusInternalServerError:
		out.Outcome, out.RetryAfter = Retry, retryAfter(resp.Header.Get("Retry-After"))
		out.Err = retryError(status)
	default:
		out.Outcome, out.Err = Permanent, permanentError(status)
	}

	return out
}

func retryError(status int) error {
	if status == http.StatusTooManyRequests {
		return fmt.Errorf("%w: status %d", ErrRateLimited, status)
	}

	return fmt.Errorf("%w: status %d", ErrReceiverFailed, status)
}

func permanentError(status int) error {
	if status >= http.StatusMultipleChoices && status < http.StatusBadRequest {
		return fmt.Errorf("%w: status %d", ErrRedirect, status)
	}

	return fmt.Errorf("%w: status %d", ErrRefused, status)
}

// retryAfter reads the delay-seconds form of Retry-After, clamped to MaxRetryAfter. The HTTP-date form, and
// anything unreadable, is zero: the caller then uses its own backoff.
func retryAfter(value string) time.Duration {
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil || seconds <= 0 {
		return 0
	}

	if seconds >= int64(MaxRetryAfter/time.Second) {
		return MaxRetryAfter
	}

	return time.Duration(seconds) * time.Second
}

// idBody is the part of a receiver's answer the client reads: the resource's id, from a created or fetched
// resource or from the first match of a list.
type idBody struct {
	ID        string   `json:"id"`
	Total     int      `json:"totalResults"`
	Resources []idBody `json:"Resources"` //nolint:tagliatelle // the member name is fixed by RFC 7644
}

// readID reads the receiver's id from the body of a successful answer. A body that is empty or not JSON
// leaves the ID empty: Created is never downgraded, because repeating a POST that succeeded would duplicate
// the resource, and the caller finds the id with FindByExternalID.
func (c Client) readID(ctx context.Context, resp *http.Response, out Response) Response {
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBytes+1))
	if err != nil {
		return Response{Outcome: Retry, Status: out.Status, Err: fmt.Errorf("scim read body: %w", withContext(ctx, err))}
	}

	if int64(len(data)) > c.MaxBytes {
		return Response{Outcome: Retry, Status: out.Status, Err: fmt.Errorf("%w: over %d bytes", ErrTooLarge, c.MaxBytes)}
	}

	var body idBody

	if json.Unmarshal(data, &body) == nil {
		out.ID = body.ID

		if out.ID == "" && len(body.Resources) > 0 {
			out.ID = body.Resources[0].ID
		}
	}

	if out.ID != "" && !usableID(out.ID) {
		// The resource may exist now, so this is not Permanent: the row is retried, and a retry adopts it by its
		// external id and finds the same id, until the receiver or its operator fixes it. Attempts bound the wait.
		return Response{Outcome: Retry, Status: out.Status, Err: ErrBadID}
	}

	return out
}

// usableID reports whether id can be stored and sent back as one path segment: bounded, printable ASCII, and not a
// dot segment, which url.PathEscape leaves as it is and a server may resolve to another resource.
func usableID(id string) bool {
	if len(id) > MaxIDBytes || id == "." || id == ".." {
		return false
	}

	for i := range len(id) {
		if id[i] < ' ' || id[i] > '~' {
			return false
		}
	}

	return true
}
