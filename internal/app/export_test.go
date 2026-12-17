package app

import (
	"log"

	"github.com/susu-dot-dev/authsu/internal/scim"
)

// This file exposes the unexported helpers to the external test package.

// LogScheduledTo is logScheduledTo.
func LogScheduledTo(out *log.Logger) func(string, error) { return logScheduledTo(out) }

// SignerFor is signerFor.
func SignerFor(getenv func(string) string) (scim.Signer, error) { return signerFor(getenv) }
