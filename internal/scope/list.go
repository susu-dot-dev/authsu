package scope

import (
	"encoding/json"
	"slices"
	"strconv"

	"github.com/susu-dot-dev/authsu/internal/result"
)

// List is a credential's scope and bundle names exactly as written. Names makes
// one strictly from client input, Read leniently from stored text.
type List []string

// DefaultAgentList is the scope list an agent is given when none is named. See
// docs/permissions_design.md.
func DefaultAgentList() List { return List{DefaultAgent} }

// UnknownNameError is why Names refused a list: the name at Index is neither a
// scope nor a bundle.
type UnknownNameError struct {
	// Index is the position of the first refused name.
	Index int
}

// Error describes the refusal by position and never repeats the client's name.
func (e UnknownNameError) Error() string {
	return "scope list entry " + strconv.Itoa(e.Index) + " is not a known scope or bundle"
}

// Names reads client-written names as a List, failing with an UnknownNameError
// for the first that is neither a scope nor a bundle. It does not sort, trim or
// remove duplicates.
func Names(names []string) result.Result[List] {
	for i, name := range names {
		if !Known(name) {
			return result.Fail[List](UnknownNameError{Index: i})
		}
	}

	return result.Ok(List(slices.Clone(names)))
}

// JSON is the stored form of the list: a JSON array of strings, "[]" when empty.
func (l List) JSON() string {
	names := []string(l)
	if names == nil {
		names = []string{}
	}

	encoded, err := json.Marshal(names)
	// coverage:ignore: encoding a slice of strings cannot fail
	if err != nil {
		return "[]"
	}

	return string(encoded)
}

// Read reads a list from its stored JSON. It never fails: text that is not a
// JSON array of strings is the empty list, so a damaged value fails closed.
func Read(stored string) List {
	var names []string

	err := json.Unmarshal([]byte(stored), &names)
	if err != nil {
		return List{}
	}

	if names == nil {
		return List{}
	}

	return List(names)
}

// Claim is a copy of the list for a JSON response, never nil.
func (l List) Claim() []string {
	if l == nil {
		return []string{}
	}

	return slices.Clone([]string(l))
}

// Expand returns the scopes the list grants. A name the code does not know
// grants nothing.
func (l List) Expand() Set {
	out := Set{m: map[Scope]struct{}{}}
	table := bundles()

	for _, name := range l {
		if members, bundle := table[name]; bundle {
			for _, member := range members {
				out.m[member] = struct{}{}
			}

			continue
		}

		if isScope(name) {
			out.m[Scope(name)] = struct{}{}
		}
	}

	return out
}

func isScope(name string) bool {
	for _, def := range definitions() {
		if string(def.scope) == name {
			return true
		}
	}

	return false
}

// SubsetOf reports whether every entry of l is an entry of of, compared as
// written, so a bundle is never contained in a list of its current scopes.
func (l List) SubsetOf(of List) bool {
	for _, name := range l {
		if !slices.Contains(of, name) {
			return false
		}
	}

	return true
}
