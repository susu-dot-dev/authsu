package auth

// This file exposes unexported seams to the external test package.

// CheckAccess exposes Access.check, so the order of the checks can be pinned on a hand-built Principal.
func CheckAccess(a Access, who Principal) error { return a.check(who) }
