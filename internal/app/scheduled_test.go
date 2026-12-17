package app_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/app"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/store"
)

var errJob = errors.New("job failed")

const (
	jobDrain     = "drain"
	jobReconcile = "reconcile"
)

// TestScheduledRunsTheJobTheCronNames: each trigger runs its own job and no other, and its error comes back.
func TestScheduledRunsTheJobTheCronNames(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cron string
		want string
		err  error
	}{
		jobDrain:               {cron: app.CronDrain, want: jobDrain},
		jobReconcile:           {cron: app.CronReconcile, want: jobReconcile},
		"drain failing":        {cron: app.CronDrain, want: jobDrain, err: errJob},
		"reconcile failing":    {cron: app.CronReconcile, want: jobReconcile, err: errJob},
		"an unknown cron":      {cron: "*/5 * * * *", err: app.ErrUnknownCron},
		"an empty cron":        {cron: "", err: app.ErrUnknownCron},
		"a cron with a suffix": {cron: app.CronDrain + " ", err: app.ErrUnknownCron},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var ran []string

			job := func(label string) app.Job {
				return func(context.Context) error {
					ran = append(ran, label)

					if errors.Is(tt.err, errJob) {
						return errJob
					}

					return nil
				}
			}

			scheduled := app.NewScheduledWith(app.Jobs{Drain: job(jobDrain), Reconcile: job(jobReconcile)})

			err := scheduled(context.Background(), tt.cron)
			if !errors.Is(err, tt.err) {
				t.Errorf("error = %v, want %v", err, tt.err)
			}

			if tt.err == nil && err != nil {
				t.Errorf("error = %v, want nil", err)
			}

			if got := strings.Join(ran, ","); got != tt.want {
				t.Errorf("ran %q, want %q", got, tt.want)
			}
		})
	}
}

// TestCronExpressionsMatchWrangler: the triggers the Worker is deployed with are the ones it has jobs for.
func TestCronExpressionsMatchWrangler(t *testing.T) {
	t.Parallel()

	for _, file := range []string{"wrangler.jsonc", "wrangler.e2e.jsonc"} {
		raw := readRepoFile(t, file)

		for _, cron := range []string{app.CronDrain, app.CronReconcile} {
			if !strings.Contains(raw, fmt.Sprintf("%q", cron)) {
				t.Errorf("%s does not list the cron trigger %q", file, cron)
			}
		}
	}
}

// TestNewScheduledRequiresEveryJob: there is no degraded mode, so a missing job is found when the Worker starts.
func TestNewScheduledRequiresEveryJob(t *testing.T) {
	t.Parallel()

	noop := func(context.Context) error { return nil }

	tests := map[string]struct {
		jobs  app.Jobs
		field string
	}{
		"Drain":     {jobs: app.Jobs{Reconcile: noop}, field: "Drain"},
		"Reconcile": {jobs: app.Jobs{Drain: noop}, field: "Reconcile"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				message := fmt.Sprint(recover())
				if !strings.Contains(message, "Jobs."+tt.field+" is required") {
					t.Errorf("panic = %q, want it to name Jobs.%s", message, tt.field)
				}
			}()

			app.NewScheduledWith(tt.jobs)

			t.Error("NewScheduledWith did not panic")
		})
	}
}

// TestNewScheduledRequiresEveryResource: NewScheduled validates the platform as NewHandler does.
func TestNewScheduledRequiresEveryResource(t *testing.T) {
	t.Parallel()

	t.Run("the zero value", func(t *testing.T) {
		t.Parallel()

		defer func() {
			message := fmt.Sprint(recover())
			if !strings.Contains(message, "Platform.") || !strings.Contains(message, "is required") {
				t.Errorf("panic = %q, want it to name a missing Platform field", message)
			}
		}()

		app.NewScheduled(app.Platform{})

		t.Error("NewScheduled(Platform{}) did not panic")
	})

	// The jobs are the real ones: each reaches the database through the platform, which is how a scheduled run
	// does anything at all.
	t.Run("a complete platform", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			cron  string
			query string
		}{
			"drain reads the receivers":    {cron: app.CronDrain, query: "FROM scim_receivers"},
			"reconcile queues the missing": {cron: app.CronReconcile, query: "INSERT INTO scim_sync"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				var queries []string

				platform := completePlatform()
				platform.Exec = func(_ context.Context, statements ...store.Statement) ([]store.Result, error) {
					for _, statement := range statements {
						queries = append(queries, statement.Query)
					}

					return make([]store.Result, len(statements)), nil
				}

				err := app.NewScheduled(platform)(context.Background(), tt.cron)
				if err != nil {
					t.Errorf("error = %v, want nil", err)
				}

				if len(queries) != 1 || !strings.Contains(queries[0], tt.query) {
					t.Errorf("queries = %q, want one containing %q", queries, tt.query)
				}
			})
		}
	})
}

func TestScheduledFailuresAreLoggedWithTheirCause(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	app.LogScheduledTo(log.New(&out, "", 0))("scim receiver x failed", errUnscripted)

	got := out.String()
	if !strings.Contains(got, "scim receiver x failed") || !strings.Contains(got, errUnscripted.Error()) {
		t.Errorf("log = %q, want the message and the cause", got)
	}
}

// TestTheDrainSignsWithTheKeyTheKeySetPublishes: a token the drain makes verifies against the key the JWKS route
// serves, and says who made it. This is what lets a receiver trust it with nothing stored on either side.
func TestTheDrainSignsWithTheKeyTheKeySetPublishes(t *testing.T) {
	t.Parallel()

	env := map[string]string{config.SecretOAuthSigningKey: testSigningKey, config.VarAPIOrigin: apiOrigin}

	signer, err := app.SignerFor(func(name string) string { return env[name] })
	if err != nil {
		t.Fatal(err)
	}

	if signer.Issuer != apiOrigin {
		t.Errorf("issuer = %q, want the API origin %q", signer.Issuer, apiOrigin)
	}

	token, err := signer.Sign(map[string]any{"iss": signer.Issuer})
	if err != nil {
		t.Fatal(err)
	}

	key, err := config.ParseSigningKey(testSigningKey)
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token = %q, want three parts", token)
	}

	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || !strings.Contains(string(header), `"kid":"`+key.KeyID()+`"`) {
		t.Errorf("header = %q (%v), want the published key id %q", header, err, key.KeyID())
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))

	err = rsa.VerifyPKCS1v15(&key.Private().PublicKey, crypto.SHA256, digest[:], signature)
	if err != nil {
		t.Errorf("the token does not verify against the published key: %v", err)
	}
}

// TestTheSignerIsRefusedWithoutItsConfiguration: no key or no origin means no token, and says which.
func TestTheSignerIsRefusedWithoutItsConfiguration(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		env  map[string]string
		want string
	}{
		"no signing key": {
			env:  map[string]string{config.VarAPIOrigin: apiOrigin},
			want: config.SecretOAuthSigningKey,
		},
		"an unusable signing key": {
			env:  map[string]string{config.VarAPIOrigin: apiOrigin, config.SecretOAuthSigningKey: "not a key"},
			want: config.SecretOAuthSigningKey,
		},
		"no API origin": {
			env:  map[string]string{config.SecretOAuthSigningKey: testSigningKey},
			want: config.VarAPIOrigin,
		},
		"an API origin that is not an origin": {
			env:  map[string]string{config.SecretOAuthSigningKey: testSigningKey, config.VarAPIOrigin: "auth.example.com/x"},
			want: config.VarAPIOrigin,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := app.SignerFor(func(name string) string { return tt.env[name] })
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want one naming %s", err, tt.want)
			}
		})
	}
}

// TestTheDrainLoadsTheSigningKeyFromThePlatform: a receiver to send to makes the real jobs read the key and origin
// from the platform's environment, and with neither set the whole drain fails and says so.
func TestTheDrainLoadsTheSigningKeyFromThePlatform(t *testing.T) {
	t.Parallel()

	platform := completePlatform()
	platform.Exec = func(_ context.Context, _ ...store.Statement) ([]store.Result, error) {
		return []store.Result{{Rows: [][]any{{"01900000-0000-7000-8000-0000000c0001", "r", "https://r.example/scim"}}}},
			nil
	}

	err := app.NewScheduled(platform)(context.Background(), app.CronDrain)
	if err == nil || !strings.Contains(err.Error(), config.VarAPIOrigin) {
		t.Errorf("error = %v, want the drain to fail naming %s", err, config.VarAPIOrigin)
	}
}
