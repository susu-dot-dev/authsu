//go:build e2e

package e2e_test

import (
	"net/http"
	"testing"
)

// TestSmoke walks first run, login, session read and logout through the Worker.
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

// TestScheduledSmoke fires each cron trigger twice: the scheduled entry runs in the real Worker, a run leaves the
// Worker serving, and a second run of the same job is as good as the first.
//
//nolint:paralleltest // resets the shared database
func TestScheduledSmoke(t *testing.T) {
	for _, cron := range []string{"* * * * *", "17 * * * *"} {
		for run := 1; run <= 2; run++ {
			if got := fireScheduled(t, cron); got != "ok" {
				t.Fatalf("cron %q run %d: outcome = %q, want ok", cron, run, got)
			}
		}
	}

	get(t, pathHealth, "").expect(t, "GET /healthz after the scheduled runs", http.StatusOK, "")
}
