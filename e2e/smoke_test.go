//go:build e2e

package e2e_test

import (
	"net/http"
	"testing"
)

// TestSmoke is the end-to-end walk the foundation must support: first run,
// registration, login, session read, logout, all through the real Worker.
//
//nolint:paralleltest // resets the shared database
func TestSmoke(t *testing.T) {
	pk := newAdmin(t)
	token := login(t, pk)

	get(t, pathUserInfo, token).expect(t, "GET /oauth/userinfo", http.StatusOK, "")
	post(t, pathLogout, nil, token).expect(t, "POST /api/logout", http.StatusNoContent, "")
	get(t, pathUserInfo, token).expect(t, "GET /oauth/userinfo after logout", http.StatusUnauthorized, "")
	expectCount(t, "users", "1")
}
