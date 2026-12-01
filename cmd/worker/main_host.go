//go:build !(js && wasm)

// Command worker is the Cloudflare Worker entrypoint. It only runs as js/wasm;
// this host stub keeps `go build ./...`, `go vet` and linters working on a developer machine.
package main

import (
	"fmt"
	"os"
)

func main() {
	// The platform resources exist only in js/wasm, so the host has nothing to hand to internal/app.
	fmt.Fprintln(os.Stderr, "authsu runs as a Cloudflare Worker; use `make dev`.")
	os.Exit(1)
}
