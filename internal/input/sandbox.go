package input

// Error codes, stable for clients.
const (
	CodeInvalidSandboxID     = "invalid_sandbox_id"
	CodeInvalidSandboxFilter = "invalid_sandbox_filter"
)

const (
	descInvalidSandboxID     = "sandboxId must be a lower-case UUID such as 01234567-89ab-cdef-0123-456789abcdef"
	descInvalidSandboxFilter = "sandbox must be given at most once, as a lower-case UUID such as " +
		"01234567-89ab-cdef-0123-456789abcdef"
)

// SandboxID names the sandbox a request asks to create an agent in. It has its
// own code so a client can tell a bad sandboxId from a bad path id.
type SandboxID struct{ v string }

// ParseSandboxID accepts exactly the canonical lower-case UUID text form.
func ParseSandboxID(raw string) (SandboxID, error) {
	if !canonicalUUID(raw) {
		return SandboxID{}, refuse(CodeInvalidSandboxID, descInvalidSandboxID)
	}

	return SandboxID{v: raw}, nil
}

// String returns the id as parsed; the zero SandboxID is empty.
func (s SandboxID) String() string { return s.v }

// SandboxFilter is the sandbox a list request asks for, or nothing for no filter.
type SandboxFilter struct {
	id  SandboxID
	set bool
}

// ParseSandboxFilter reads the "sandbox" query parameter: no values mean no
// filter, otherwise exactly one canonical id. A repeated or empty value is refused.
func ParseSandboxFilter(values []string) (SandboxFilter, error) {
	raw, present, single := singleValue(values)
	if !single || (present && !canonicalUUID(raw)) {
		return SandboxFilter{}, refuse(CodeInvalidSandboxFilter, descInvalidSandboxFilter)
	}

	if !present {
		return SandboxFilter{}, nil
	}

	return SandboxFilter{id: SandboxID{v: raw}, set: true}, nil
}

// Sandbox returns the sandbox to filter by, and false when there is no filter.
func (f SandboxFilter) Sandbox() (SandboxID, bool) { return f.id, f.set }
