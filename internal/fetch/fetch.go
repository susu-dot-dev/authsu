// Package fetch is the outbound HTTP port and the one client built on it: a
// GET of a small JSON document from a URL a stranger chose.
//
// GetJSON refuses redirects, any status but 200, any content type but JSON, and
// any body over its limits, and enforces a timeout. It does not check the URL
// (input.ClientID does) and does not parse the body. Every error wraps
// ErrFailed and is for the log, never a client.
package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/result"
)

const (
	// DefaultTimeout bounds the whole exchange.
	DefaultTimeout = 5 * time.Second
	// DefaultMaxBytes is the largest document accepted: 5 KiB.
	DefaultMaxBytes = 5 * 1024
)

// Doer sends one request and returns its response. An implementation must not
// follow redirects, must return a non-nil Body when the error is nil, and must
// end the exchange, including a pending Body read, when the request's context
// ends: GetJSON relies on this for its timeout. The caller closes the Body.
type Doer func(*http.Request) (*http.Response, error)

// Limits bound one GetJSON call. Zero values are not unlimited.
type Limits struct {
	Timeout time.Duration

	MaxBytes int64
}

// DefaultLimits are the limits for a client metadata document.
func DefaultLimits() Limits {
	return Limits{Timeout: DefaultTimeout, MaxBytes: DefaultMaxBytes}
}

var (
	// ErrFailed is the root of every error GetJSON returns.
	ErrFailed = errors.New("fetch failed")
	// ErrRequest means the request could not be built.
	ErrRequest = fmt.Errorf("%w: the request could not be built", ErrFailed)
	// ErrTransport means the Doer failed or the body could not be read.
	ErrTransport = fmt.Errorf("%w: the request could not be completed", ErrFailed)
	// ErrAborted means the context ended before the exchange finished.
	ErrAborted = fmt.Errorf("%w: the request did not finish in time", ErrFailed)
	// ErrRedirect means the server answered with a 3xx.
	ErrRedirect = fmt.Errorf("%w: the server redirected", ErrFailed)
	// ErrStatus means the status was not 200.
	ErrStatus = fmt.Errorf("%w: the status is not 200", ErrFailed)
	// ErrContentType means Content-Type was not application/json.
	ErrContentType = fmt.Errorf("%w: the content type is not application/json", ErrFailed)
	// ErrTooLarge means the body was over Limits.MaxBytes.
	ErrTooLarge = fmt.Errorf("%w: the body is too large", ErrFailed)
)

const jsonMediaType = "application/json"

// GetJSON fetches rawURL with GET through do and returns the body. A failure
// wraps ErrFailed.
func GetJSON(ctx context.Context, do Doer, limits Limits, rawURL string) result.Result[[]byte] {
	ctx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()

	return result.Of(newRequest(ctx, rawURL)).
		Then(func(req *http.Request) ([]byte, error) {
			body, err := exchange(do, req, limits.MaxBytes)

			return body, aborted(ctx, err)
		})
}

func newRequest(ctx context.Context, rawURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRequest, err)
	}

	req.Header.Set("Accept", jsonMediaType)

	return req, nil
}

// aborted reclassifies a failure that happened once ctx had ended as ErrAborted,
// because the Doer words the end of the context in its own way.
func aborted(ctx context.Context, err error) error {
	if err == nil || ctx.Err() == nil || errors.Is(err, ErrAborted) {
		return err
	}

	return fmt.Errorf("%w: %w: %w", ErrAborted, ctx.Err(), err)
}

func exchange(do Doer, req *http.Request, maxBytes int64) ([]byte, error) {
	resp, err := do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTransport, err)
	}

	if resp == nil || resp.Body == nil {
		return nil, fmt.Errorf("%w: the Doer returned no response body", ErrTransport)
	}

	defer func() { _ = resp.Body.Close() }()

	err = checkResponse(resp, maxBytes)
	if err != nil {
		return nil, err
	}

	return readCapped(resp.Body, maxBytes)
}

func checkResponse(resp *http.Response, maxBytes int64) error {
	switch {
	case resp.StatusCode >= http.StatusMultipleChoices && resp.StatusCode < http.StatusBadRequest:
		return fmt.Errorf("%w: status %d", ErrRedirect, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("%w: status %d", ErrStatus, resp.StatusCode)
	case !isJSON(resp.Header.Values("Content-Type")):
		return fmt.Errorf("%w: %q", ErrContentType, resp.Header.Values("Content-Type"))
	case resp.ContentLength > maxBytes:
		return fmt.Errorf("%w: Content-Length %d, limit %d", ErrTooLarge, resp.ContentLength, maxBytes)
	}

	return nil
}

// readCapped reads one byte past maxBytes so an oversized body is told apart
// from one that is exactly the cap.
func readCapped(body io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %w", ErrTransport, err)
	}

	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, maxBytes)
	}

	return data, nil
}

// isJSON applies the rule of internal/httpapi's media type check, which is
// unexported there.
func isJSON(values []string) bool {
	if len(values) != 1 {
		return false
	}

	mediaType, params, hasParams := strings.Cut(values[0], ";")
	if !strings.EqualFold(strings.TrimSpace(mediaType), jsonMediaType) {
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
