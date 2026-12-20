//go:build e2e

// Package e2e drives the real Worker (the TinyGo wasm in workerd under
// `wrangler dev`, with a simulated D1) for what host tests cannot see.
//
// Run with `make test-e2e`, which builds the Worker first; the harness never
// rebuilds it.
package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const (
	readyTimeout  = 3 * time.Minute
	readyInterval = 500 * time.Millisecond
	dialTimeout   = time.Second
	stateDirEnv   = "E2E_STATE"
	defaultState  = ".wrangler/e2e-state"

	// shardsEnv is how many Workers a local run uses; 1 turns sharding off.
	// shardIndexEnv and shardTotalEnv select one slice (index from 0) of the
	// suite; CI sets them directly, and shardIndexEnv also marks a non-coordinator.
	shardsEnv      = "E2E_SHARDS"
	shardIndexEnv  = "E2E_SHARD_INDEX"
	shardTotalEnv  = "E2E_SHARD_TOTAL"
	defaultShards  = 2
	listOnlyEnv    = "E2E_LIST_ONLY"
	listOnlyMarker = "1"

	// wranglerConfig is wrangler.jsonc without its build command.
	wranglerConfig = "wrangler.e2e.jsonc"

	// firstRunSecret is the fixed, throwaway FIRST_RUN_SECRET the Worker is
	// started with, so tests can compute what it should have stored. The Worker
	// reads it per request from the environment, so no test can vary it.
	firstRunSecret = "susu_inv_wYCCgEx_IWkXKzIV3WMZoYb7BSpdE7IzkSfl8f3uuA8"

	testEmail = "alice@example.com"

	// authHMACSecret is the fixed, throwaway AUTH_HMAC_SECRET of the Worker.
	authHMACSecret = "e2e-auth-hmac-secret-0123456789ABCDEFGHIJKLMN"

	// appClientSecret is the APP_CLIENT_SECRET of the Worker, which the app
	// client authenticates with.
	appClientSecret = "e2e-app-client-secret-0123456789ABCDEFGHIJKL"

	// rpID is the relying party ID, the host of UI_ORIGIN.
	rpID = "localhost"

	// uiPort is the UI origin's port. No UI runs there; it differs from the
	// Worker's port so tests exercise a cross-origin UI.
	uiPort = "3000"

	// envFileName lives in the state directory, so a developer's own .dev.vars
	// is never used or clobbered.
	envFileName = "e2e.env"

	envFilePerm = 0o600

	// signingKeyBits is the smallest size the Worker accepts.
	signingKeyBits = 2048
)

var errNotReady = errors.New("worker not ready")

// signingKey is this run's OAUTH_SIGNING_KEY; tests only assert no response
// carries it.
var signingKey string //nolint:gochecknoglobals // process-wide fixture shared by all e2e tests

// worker is the running Worker under test.
type worker struct {
	baseURL string
	// origin is the UI origin.
	origin string
	// apiOrigin is the origin the Worker is served from.
	apiOrigin string

	// state is the local D1 state directory, relative to root.
	root  string
	state string
}

var target worker //nolint:gochecknoglobals // process-wide fixture shared by all e2e tests

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	root, err := filepath.Abs("..")
	if err != nil {
		return fail("resolve repo root: %v", err)
	}

	switch {
	case os.Getenv(listOnlyEnv) == listOnlyMarker:
		return m.Run()
	case os.Getenv(shardIndexEnv) == "" && shardCount() > 1:
		return coordinate(ctx, root)
	}

	err = selectSlice(ctx)
	if err != nil {
		return fail("%v", err)
	}

	state := os.Getenv(stateDirEnv)
	if state == "" {
		state = defaultState
	}

	err = os.RemoveAll(filepath.Join(root, state))
	if err != nil {
		return fail("clear state: %v", err)
	}

	out, err := command(ctx, root, "npx", "wrangler", "d1", "migrations", "apply", "DB",
		"--config", wranglerConfig, "--local", "--persist-to", state).CombinedOutput()
	if err != nil {
		return fail("apply migrations: %v\n%s", err, out)
	}

	return serve(ctx, root, state, m)
}

// writeEnvFile writes the Worker's secrets and variables to dir as a dotenv
// file for wrangler's --env-file, with a fresh OAUTH_SIGNING_KEY, and returns its path.
func writeEnvFile(dir, apiOrigin, uiOrigin string) (string, error) {
	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		return "", fmt.Errorf("create %s: %w", dir, err)
	}

	key, err := newSigningKey()
	if err != nil {
		return "", err
	}

	signingKey = key

	path := filepath.Join(dir, envFileName)

	contents := "FIRST_RUN_SECRET=" + firstRunSecret + "\n" +
		"AUTH_HMAC_SECRET=" + authHMACSecret + "\n" +
		"APP_CLIENT_SECRET=" + appClientSecret + "\n" +
		"OAUTH_SIGNING_KEY=" + key + "\n" +
		"API_ORIGIN=" + apiOrigin + "\n" +
		"UI_ORIGIN=" + uiOrigin + "\n"

	err = os.WriteFile(path, []byte(contents), envFilePerm)
	if err != nil {
		return "", fmt.Errorf("write %s: %w", path, err)
	}

	return path, nil
}

// newSigningKey returns a fresh RSA key as PKCS#8 DER in unpadded base64url.
func newSigningKey() (string, error) {
	key, err := rsa.GenerateKey(rand.Reader, signingKeyBits)
	if err != nil {
		return "", fmt.Errorf("generate signing key: %w", err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", fmt.Errorf("encode signing key: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(der), nil
}

func serve(ctx context.Context, root, state string, m *testing.M) int {
	port, err := freePort(ctx)
	if err != nil {
		return fail("pick port: %v", err)
	}

	apiOrigin := "http://" + rpID + ":" + port
	uiOrigin := "http://" + rpID + ":" + uiPort

	envFile, err := writeEnvFile(filepath.Join(root, state), apiOrigin, uiOrigin)
	if err != nil {
		return fail("write env file: %v", err)
	}

	inspector, err := freePort(ctx)
	if err != nil {
		return fail("pick inspector port: %v", err)
	}

	cmd := command(ctx, root, "npx", "wrangler", "dev", "--config", wranglerConfig, "--local",
		"--port", port, "--inspector-port", inspector,
		"--persist-to", state, "--env-file", envFile, "--test-scheduled", "--show-interactive-dev-session=false")

	var logs bytes.Buffer

	cmd.Stdout, cmd.Stderr = &logs, &logs
	// Own process group, so one signal stops wrangler and workerd.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	err = cmd.Start()
	if err != nil {
		return fail("start wrangler: %v", err)
	}

	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		_ = cmd.Wait()
	}()

	// Tests dial 127.0.0.1 because wrangler binds IPv4 and "localhost" may
	// resolve to ::1; the origins are only strings, so they keep "localhost".
	target = worker{
		baseURL: "http://127.0.0.1:" + port, origin: uiOrigin, apiOrigin: apiOrigin, root: root, state: state,
	}

	err = waitReady(ctx, target.baseURL+"/healthz")
	if err != nil {
		return fail("%v\n--- wrangler output ---\n%s", err, logs.String())
	}

	code := m.Run()
	if code != 0 {
		_, _ = fmt.Fprintf(os.Stderr, "--- wrangler output ---\n%s\n", logs.String())
	}

	return code
}

func command(ctx context.Context, dir, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir

	return cmd
}

func freePort(ctx context.Context) (string, error) {
	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = lis.Close() }()

	_, port, err := net.SplitHostPort(lis.Addr().String())
	if err != nil {
		return "", fmt.Errorf("split address: %w", err)
	}

	return port, nil
}

func waitReady(ctx context.Context, url string) error {
	deadline := time.Now().Add(readyTimeout)

	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return fmt.Errorf("build readiness request: %w", err)
		}

		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()

			return nil
		}

		time.Sleep(readyInterval)
	}

	return fmt.Errorf("%w after %s", errNotReady, readyTimeout)
}

func fail(format string, args ...any) int {
	_, _ = fmt.Fprintf(os.Stderr, "e2e: "+format+"\n", args...)

	return 1
}
