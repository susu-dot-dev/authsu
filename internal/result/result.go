// Package result provides Result, a value that holds either a T or an error,
// so a sequence of fallible steps reads as one chain. The first step to fail
// ends the chain and its error is carried through unchanged.
//
// Methods that change the value's type (Then, Map) are generic methods, which
// need Go 1.27.
package result

// Result is either a value or an error, never both. The zero Result is a
// successful zero value.
type Result[T any] struct {
	value T
	err   error
}

// Ok returns a successful Result holding value.
func Ok[T any](value T) Result[T] {
	return Result[T]{value: value, err: nil}
}

// Fail returns a failed Result holding err.
func Fail[T any](err error) Result[T] {
	var zero T

	return Result[T]{value: zero, err: err}
}

// Of adapts the (T, error) pair that Go functions return: Of(os.ReadFile(name)).
// When err is non-nil the value is discarded.
func Of[T any](value T, err error) Result[T] {
	if err != nil {
		return Fail[T](err)
	}

	return Ok(value)
}

// Get returns the value and error, for handing back to ordinary Go code.
func (r Result[T]) Get() (T, error) {
	return r.value, r.err
}

// Err returns the error, or nil when the Result succeeded.
func (r Result[T]) Err() error {
	return r.err
}

// Then runs next on the value, which may change the type and may fail.
func (r Result[T]) Then[U any](next func(T) (U, error)) Result[U] {
	if r.err != nil {
		return Fail[U](r.err)
	}

	return Of(next(r.value))
}

// Map runs a step that cannot fail.
func (r Result[T]) Map[U any](next func(T) U) Result[U] {
	if r.err != nil {
		return Fail[U](r.err)
	}

	return Ok(next(r.value))
}

// Check fails the Result with the guard's error, if it returns one.
func (r Result[T]) Check(guard func(T) error) Result[T] {
	if r.err == nil {
		r.err = guard(r.value)
	}

	return r
}

// MapErr transforms a failure; it is not called on success.
func (r Result[T]) MapErr(next func(error) error) Result[T] {
	if r.err != nil {
		r.err = next(r.err)
	}

	return r
}

// Found adapts a lookup that returns (value, found, error), for a port whose
// absence is an answer rather than a failure. When nothing was found the Result
// fails with missing.
func Found[T any](value T, found bool, err error, missing error) Result[T] {
	switch {
	case err != nil:
		return Fail[T](err)
	case !found:
		return Fail[T](missing)
	default:
		return Ok(value)
	}
}
