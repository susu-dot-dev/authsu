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
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	readyTimeout        = 3 * time.Minute
	readyInterval       = 500 * time.Millisecond
	dialTimeout         = time.Second
	stopGrace           = 3 * time.Second
	shardStopGrace      = 8 * time.Second
	supervisorExitSlack = 3 * time.Second
	pollGroupInterval   = 50 * time.Millisecond
	stateDirEnv         = "E2E_STATE"
	defaultState        = ".wrangler/e2e-state"

	// supervisorEnv makes TestMain act as a pipe-watched process-group
	// supervisor so children (wrangler, workerd, esbuild, shards) are stopped
	// even if the parent dies from SIGINT, SIGTERM, SIGABRT, or SIGKILL.
	supervisorEnv      = "E2E_SUPERVISE"
	supervisorMarker   = "1"
	supervisorGraceEnv = "E2E_SUPERVISE_GRACE"
	parentPipeFD       = 3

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

var (
	errNotReady     = errors.New("worker not ready")
	errWorkerExited = errors.New("worker exited before becoming ready")
)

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
	if os.Getenv(supervisorEnv) == supervisorMarker {
		return supervise()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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

	var logs bytes.Buffer

	proc, err := startSupervised(ctx, root, os.Environ(), &logs, &logs, stopGrace,
		"npx", "wrangler", "dev", "--config", wranglerConfig, "--local",
		"--port", port, "--inspector-port", inspector,
		"--persist-to", state, "--env-file", envFile, "--test-scheduled", "--show-interactive-dev-session=false")
	if err != nil {
		return fail("start wrangler: %v", err)
	}

	defer func() { _ = proc.stop() }()

	// Tests dial 127.0.0.1 because wrangler binds IPv4 and "localhost" may
	// resolve to ::1; the origins are only strings, so they keep "localhost".
	target = worker{
		baseURL: "http://127.0.0.1:" + port, origin: uiOrigin, apiOrigin: apiOrigin, root: root, state: state,
	}

	err = waitReady(ctx, target.baseURL+"/healthz", proc.done)
	if err != nil {
		return fail("%v\n--- wrangler output ---\n%s", err, logs.String())
	}

	testsDone := make(chan int, 1)
	go func() {
		testsDone <- m.Run()
	}()

	select {
	case code := <-testsDone:
		if code != 0 {
			_, _ = fmt.Fprintf(os.Stderr, "--- wrangler output ---\n%s\n", logs.String())
		}

		return code
	case <-ctx.Done():
		return 1
	}
}

func command(ctx context.Context, dir, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}

		return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	cmd.WaitDelay = stopGrace

	return cmd
}

type supervised struct {
	pipe      *os.File
	done      chan error
	closeOnce sync.Once
	waitOnce  sync.Once
	err       error
}

// startSupervised runs name in a child process watched by a re-executed
// supervisor that holds a pipe to this process. Closing the pipe (normally, on
// cancellation, or by the kernel on SIGABRT/SIGKILL) terminates the child's
// entire process group with SIGTERM and escalates to SIGKILL after grace.
func startSupervised(
	ctx context.Context,
	dir string,
	env []string,
	stdout, stderr io.Writer,
	grace time.Duration,
	name string,
	args ...string,
) (*supervised, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("find test binary: %w", err)
	}

	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create supervisor pipe: %w", err)
	}

	cmdArgs := append([]string{name}, args...)
	cmd := exec.CommandContext(ctx, exe, cmdArgs...)
	cmd.Dir = dir
	cmd.Env = append(clearEnv(env, supervisorEnv, supervisorGraceEnv),
		supervisorEnv+"="+supervisorMarker,
		supervisorGraceEnv+"="+grace.String(),
	)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.ExtraFiles = []*os.File{pipeR}
	// Own process group so terminal SIGINT hits TestMain first, letting the
	// supervisor tear down the child group cleanly.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return pipeW.Close()
	}
	cmd.WaitDelay = grace + supervisorExitSlack

	err = cmd.Start()
	_ = pipeR.Close()

	if err != nil {
		_ = pipeW.Close()

		return nil, fmt.Errorf("start supervisor: %w", err)
	}

	proc := &supervised{
		pipe: pipeW,
		done: make(chan error, 1),
	}

	go func() {
		proc.done <- cmd.Wait()
	}()

	return proc, nil
}

func (p *supervised) stop() error {
	p.closeOnce.Do(func() {
		_ = p.pipe.Close()
	})

	return p.wait()
}

func (p *supervised) wait() error {
	p.waitOnce.Do(func() {
		p.err = <-p.done
	})

	return p.err
}

func supervisorGrace() time.Duration {
	if raw := os.Getenv(supervisorGraceEnv); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err == nil && parsed > 0 {
			return parsed
		}
	}

	return stopGrace
}

func supervise() int {
	if len(os.Args) < 2 {
		return fail("supervisor missing command")
	}

	grace := supervisorGrace()

	parentPipe := os.NewFile(parentPipeFD, "parent-pipe")
	if parentPipe == nil {
		return fail("supervisor missing parent pipe")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	child := exec.CommandContext(context.Background(), os.Args[1], os.Args[2:]...)
	child.Env = clearEnv(os.Environ(), supervisorEnv, supervisorGraceEnv)
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	err := child.Start()
	if err != nil {
		_ = parentPipe.Close()

		return fail("supervisor start %s: %v", os.Args[1], err)
	}

	childDone := make(chan error, 1)
	childExited := make(chan struct{})

	go func() {
		childDone <- child.Wait()
		close(childExited)
	}()

	parentGone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, parentPipe)
		_ = parentPipe.Close()
		close(parentGone)
	}()

	select {
	case err = <-childDone:
		waitGroupGone(child.Process.Pid, stopGrace)

		return exitCode(err)
	case <-parentGone:
		stopProcessGroup(child, childExited, grace)

		return 0
	case <-sigCh:
		stopProcessGroup(child, childExited, grace)

		return 1
	}
}

func stopProcessGroup(cmd *exec.Cmd, done <-chan struct{}, grace time.Duration) {
	if cmd.Process == nil {
		return
	}

	pgid := cmd.Process.Pid
	_ = syscall.Kill(-pgid, syscall.SIGTERM)

	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-done:
		waitGroupUntil(pgid, timer.C)
	case <-timer.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
	}
}

func waitGroupGone(pgid int, grace time.Duration) {
	err := syscall.Kill(-pgid, 0)
	if err != nil {
		return
	}

	_ = syscall.Kill(-pgid, syscall.SIGTERM)

	timer := time.NewTimer(grace)
	defer timer.Stop()

	waitGroupUntil(pgid, timer.C)
}

func waitGroupUntil(pgid int, deadline <-chan time.Time) {
	ticker := time.NewTicker(pollGroupInterval)
	defer ticker.Stop()

	for {
		err := syscall.Kill(-pgid, 0)
		if err != nil {
			return
		}

		select {
		case <-deadline:
			_ = syscall.Kill(-pgid, syscall.SIGKILL)

			return
		case <-ticker.C:
		}
	}
}

func clearEnv(env []string, keys ...string) []string {
	filtered := make([]string, 0, len(env))

	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		if !slices.Contains(keys, name) {
			filtered = append(filtered, entry)
		}
	}

	return filtered
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}

	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return exitErr.ExitCode()
	}

	return 1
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

func waitReady(ctx context.Context, url string, exited <-chan error) error {
	deadline := time.Now().Add(readyTimeout)

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait ready cancelled: %w", ctx.Err())
		case err := <-exited:
			return fmt.Errorf("%w: %w", errWorkerExited, err)
		default:
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return fmt.Errorf("build readiness request: %w", err)
		}

		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()

			return nil
		}

		timer := time.NewTimer(readyInterval)
		select {
		case <-ctx.Done():
			timer.Stop()

			return fmt.Errorf("wait ready cancelled: %w", ctx.Err())
		case err := <-exited:
			timer.Stop()

			return fmt.Errorf("%w: %w", errWorkerExited, err)
		case <-timer.C:
		}
	}

	return fmt.Errorf("%w after %s", errNotReady, readyTimeout)
}

func fail(format string, args ...any) int {
	_, _ = fmt.Fprintf(os.Stderr, "e2e: "+format+"\n", args...)

	return 1
}
