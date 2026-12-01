package input

// This file exposes the unexported primitives to the external test package.
// It is compiled only into tests.

func DisplayText(s string, runes bool, limit int, allowEmpty, identifying bool) bool {
	rule := textRule{unit: unitBytes, max: limit, allowEmpty: allowEmpty, identifying: identifying}
	if runes {
		rule.unit = unitRunes
	}

	return displayText(s, rule)
}

func Decimal(s string, lo, hi int64) (int64, bool) { return decimal(s, lo, hi) }

func SingleValue(values []string) (string, bool, bool) { return singleValue(values) }

func CanonicalUUID(s string) bool { return canonicalUUID(s) }

func Base64URL(s string) bool { return base64URL(s) }
