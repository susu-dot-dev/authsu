package scimwire

// EncodeForTest exposes marshal to the external test package.
func EncodeForTest(v any) ([]byte, error) { return marshal(v) }
