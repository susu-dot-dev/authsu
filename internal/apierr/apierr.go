// Package apierr defines the structured error that HTTP handlers return.
//
// A handler returns an *Error (or an error wrapping one); the boundary in
// internal/httpapi turns it into a status and JSON body and never sends the
// cause to the client. Internal is the fail-closed fallback, not a default:
// classify each failing step with a Code of its own.
//
// Errors carry no stack, because TinyGo's runtime.Callers returns no frames on
// wasm: add context by wrapping with fmt.Errorf.
package apierr

import (
	"errors"
	"net/http"
)

// Kind classifies an error and selects its HTTP status.
type Kind uint8

// Kinds. The zero value, Internal, is the safe default for the unclassified.
const (
	Internal Kind = iota
	// Misconfigured is a 500 caused by deployment configuration whose fixed
	// code and description are shown to clients.
	Misconfigured
	BadRequest
	Unauthorized
	Forbidden
	NotFound
	MethodNotAllowed
	Conflict
	PayloadTooLarge
	RateLimited
	Unavailable
	UnsupportedMediaType
)

// Status returns the HTTP status for the kind; an unknown kind is 500.
func (k Kind) Status() int {
	statuses := [...]int{
		Internal:             http.StatusInternalServerError,
		Misconfigured:        http.StatusInternalServerError,
		BadRequest:           http.StatusBadRequest,
		Unauthorized:         http.StatusUnauthorized,
		Forbidden:            http.StatusForbidden,
		NotFound:             http.StatusNotFound,
		MethodNotAllowed:     http.StatusMethodNotAllowed,
		Conflict:             http.StatusConflict,
		PayloadTooLarge:      http.StatusRequestEntityTooLarge,
		RateLimited:          http.StatusTooManyRequests,
		Unavailable:          http.StatusServiceUnavailable,
		UnsupportedMediaType: http.StatusUnsupportedMediaType,
	}

	if int(k) < len(statuses) {
		return statuses[k]
	}

	return http.StatusInternalServerError
}

// Error is a classified error.
type Error struct {
	Kind Kind
	// Code is a stable identifier clients can switch on.
	Code string
	// Description is shown to clients for every Kind except Internal, so it must
	// be fixed text, never err.Error(): use WithCause for the underlying error.
	Description string
	// Data is optional detail for the client, never sent for Internal errors.
	Data any
	// Challenge is the WWW-Authenticate value a 401 is sent with; empty for none.
	// It is fixed text built by the boundary, never anything a client sent.
	Challenge string

	cause error
}

// New returns an Error with no cause.
func New(kind Kind, code, description string) *Error {
	return &Error{Kind: kind, Code: code, Description: description, Data: nil, Challenge: "", cause: nil}
}

func (e *Error) Error() string {
	if e.cause == nil {
		return e.Code + ": " + e.Description
	}

	return e.Code + ": " + e.Description + ": " + e.cause.Error()
}

func (e *Error) Unwrap() error {
	return e.cause
}

// WithData returns a copy of e carrying data for the client.
func (e *Error) WithData(data any) *Error {
	clone := *e
	clone.Data = data

	return &clone
}

// WithChallenge returns a copy of e that is sent with the WWW-Authenticate value challenge.
func (e *Error) WithChallenge(challenge string) *Error {
	clone := *e
	clone.Challenge = challenge

	return &clone
}

// WithCause returns a copy of e that wraps cause. The cause is for logs only.
func (e *Error) WithCause(cause error) *Error {
	clone := *e
	clone.cause = cause

	return &clone
}

// Wrap classifies err as kind, unless an *Error is already in its chain, in
// which case err is returned untouched. Wrap(nil, ...) is nil.
func Wrap(err error, kind Kind, code, description string) error {
	if err == nil {
		return nil
	}

	if _, found := errors.AsType[*Error](err); found {
		return err
	}

	return New(kind, code, description).WithCause(err)
}

// As returns the *Error in err's chain, or an Internal one wrapping err.
func As(err error) *Error {
	if found, ok := errors.AsType[*Error](err); ok {
		return found
	}

	return New(Internal, "internal", "internal error").WithCause(err)
}
