// Package input turns every value a client sends into a type that can only
// exist if it was valid: parse, don't validate.
//
// Each type is a struct with an unexported field, so only its parser can build
// one. A parser refuses and never rewrites, and returns a BadRequest
// *apierr.Error with a fixed description that never echoes the input. Each size
// bound sits beside its type and names the schema CHECK it must fit within.
// Integers stay at or below MaxSafeInteger, because D1 moves numbers through
// JavaScript floats. See docs/ARCHITECTURE.md.
package input
