package input

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"unicode/utf8"
)

// Bounds of the values an approval holds. The server produces all three, so a refusal here is a defect of the
// caller and never a client's mistake.
const (
	// MaxApprovalRouteBytes bounds ApprovalRoute. Must fit within
	// `length(cast(route AS BLOB)) BETWEEN 1 AND 128` on approvals.route (migration 0008).
	MaxApprovalRouteBytes = 128

	// MaxApprovalDetailsBytes bounds ApprovalDetails. Must fit within
	// `length(cast(details AS BLOB)) BETWEEN 2 AND 4096` on approvals.details (migration 0008).
	MaxApprovalDetailsBytes = 4096

	// minApprovalDetailsBytes is the empty object.
	minApprovalDetailsBytes = 2

	// RequestHashLen is the length of a RequestHash. Must equal
	// `length(request_hash) = 32` on approvals.request_hash (migration 0008).
	RequestHashLen = sha256.Size
)

// Error codes, stable for the callers that surface them.
const (
	CodeInvalidApprovalRoute   = "invalid_approval_route"
	CodeInvalidApprovalDetails = "invalid_approval_details"
	CodeInvalidRequestHash     = "invalid_request_hash"
)

const (
	descInvalidApprovalRoute = "an approval's route must be 1 to 128 printable ASCII characters, " +
		"not starting or ending with a space"
	descInvalidApprovalDetails = "an approval's details must be a JSON object of valid UTF-8, at most 4096 bytes"
	descInvalidRequestHash     = "a request hash must be exactly 32 bytes"
)

// ApprovalRoute names the route an approval is for, such as "DELETE /api/user/{id}".
type ApprovalRoute struct{ v string }

// ParseApprovalRoute accepts 1 to MaxApprovalRouteBytes bytes of printable ASCII that neither start nor end
// with a space.
func ParseApprovalRoute(raw string) (ApprovalRoute, error) {
	if raw == "" || len(raw) > MaxApprovalRouteBytes || raw[0] == ' ' || raw[len(raw)-1] == ' ' ||
		!onlyBytes(raw, isPrintableASCII) {
		return ApprovalRoute{}, refuse(CodeInvalidApprovalRoute, descInvalidApprovalRoute)
	}

	return ApprovalRoute{v: raw}, nil
}

// String returns the route exactly as it was parsed.
func (r ApprovalRoute) String() string { return r.v }

func isPrintableASCII(c byte) bool { return c >= ' ' && c <= '~' }

// ApprovalDetails is the server's own description of what an approval grants, as the JSON object a consent
// screen shows. Nothing a client sent is in it unparsed.
type ApprovalDetails struct{ v string }

// ParseApprovalDetails accepts a JSON object of valid UTF-8 of 2 to MaxApprovalDetailsBytes bytes with no
// whitespace around it.
func ParseApprovalDetails(raw string) (ApprovalDetails, error) {
	if len(raw) < minApprovalDetailsBytes || len(raw) > MaxApprovalDetailsBytes ||
		raw[0] != '{' || raw[len(raw)-1] != '}' || !utf8.ValidString(raw) || !json.Valid([]byte(raw)) {
		return ApprovalDetails{}, refuse(CodeInvalidApprovalDetails, descInvalidApprovalDetails)
	}

	return ApprovalDetails{v: raw}, nil
}

// String returns the details exactly as they were parsed.
func (d ApprovalDetails) String() string { return d.v }

// RequestHash is the digest of the request an approval covers, computed by the server from the parsed request.
type RequestHash struct{ raw [RequestHashLen]byte }

// ParseRequestHash accepts exactly RequestHashLen bytes.
func ParseRequestHash(raw []byte) (RequestHash, error) {
	if len(raw) != RequestHashLen {
		return RequestHash{}, refuse(CodeInvalidRequestHash, descInvalidRequestHash)
	}

	return RequestHash{raw: [RequestHashLen]byte(raw)}, nil
}

// Bytes returns a copy of the hash.
func (h RequestHash) Bytes() []byte { return bytes.Clone(h.raw[:]) }
