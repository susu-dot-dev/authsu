//go:build e2e

package e2e_test

// This file splits the suite into slices, each on its own Worker and database
// (E2E_SHARD_INDEX=i, E2E_SHARD_TOTAL=n runs every n-th test starting at i).
// Locally, the `go test` process re-executes itself once per slice and never
// starts a Worker; CI starts one slice per job. See docs/TESTING.md.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func shardCount() int {
	if value := os.Getenv(shardsEnv); value != "" {
		n, err := strconv.Atoi(value)
		if err == nil && n >= 1 {
			return n
		}
	}

	return defaultShards
}

// sliceFromEnv returns ok=false when neither slice variable is set; both must be
// valid when either is.
func sliceFromEnv() (int, int, bool, error) {
	indexText, totalText := os.Getenv(shardIndexEnv), os.Getenv(shardTotalEnv)
	if indexText == "" && totalText == "" {
		return 0, 0, false, nil
	}

	index, indexErr := strconv.Atoi(indexText)
	total, totalErr := strconv.Atoi(totalText)

	if indexErr != nil || totalErr != nil || total < 1 || index < 0 || index >= total {
		return 0, 0, false, fmt.Errorf("%w: %s=%q, %s=%q", errBadSlice, shardIndexEnv, indexText, shardTotalEnv, totalText)
	}

	return index, total, true, nil
}

// selectSlice narrows this process to its slice by setting -test.run.
func selectSlice(ctx context.Context) error {
	index, total, ok, err := sliceFromEnv()
	if err != nil || !ok {
		return err
	}

	if !flag.Parsed() {
		flag.Parse()
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find the test binary: %w", err)
	}

	names, err := listTests(ctx, exe)
	if err != nil {
		return err
	}

	// A slice with nothing to run must not fall back to running everything.
	pattern := "^$"
	if mine := shardOf(names, index, total); len(mine) > 0 {
		pattern = "^(" + strings.Join(quoteAll(mine), "|") + ")$"
	}

	err = flag.Set("test.run", pattern)
	if err != nil {
		return fmt.Errorf("select slice: %w", err)
	}

	return nil
}

// coordinate runs the slices in parallel and returns the exit code to report.
func coordinate(ctx context.Context, root string) int {
	// TestMain runs before testing parses the command line.
	if !flag.Parsed() {
		flag.Parse()
	}

	exe, err := os.Executable()
	if err != nil {
		return fail("find the test binary: %v", err)
	}

	names, err := listTests(ctx, exe)
	if err != nil {
		return fail("%v", err)
	}

	base := os.Getenv(stateDirEnv)
	if base == "" {
		base = defaultState
	}

	err = os.RemoveAll(filepath.Join(root, base))
	if err != nil {
		return fail("clear state: %v", err)
	}

	count := min(shardCount(), max(len(names), 1))
	failed := make([]bool, count)

	var (
		wg  sync.WaitGroup
		out sync.Mutex
	)

	for shard := range count {
		wg.Go(func() {
			if len(shardOf(names, shard, count)) == 0 {
				return
			}

			failed[shard] = !runShard(ctx, exe, shard, count, filepath.Join(base, "shard"+strconv.Itoa(shard)), &out)
		})
	}

	wg.Wait()

	for shard, bad := range failed {
		if bad {
			_, _ = fmt.Fprintf(os.Stderr, "e2e: shard %d failed\n", shard)

			return 1
		}
	}

	return 0
}

func shardOf(names []string, shard, count int) []string {
	var mine []string

	for i := shard; i < len(names); i += count {
		mine = append(mine, names[i])
	}

	return mine
}

// listTests lists the top-level tests the command line selects; -test.list
// ignores -test.run, so the pattern is passed to it explicitly.
func listTests(ctx context.Context, exe string) ([]string, error) {
	pattern := flagValue("run")
	if pattern == "" {
		pattern = "."
	}

	args := []string{"-test.list=" + pattern}

	if skip := flagValue("skip"); skip != "" {
		args = append(args, "-test.skip="+skip)
	}

	// -test.list still runs TestMain; the marker keeps it from coordinating or
	// starting a Worker.
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = append(os.Environ(), listOnlyEnv+"="+listOnlyMarker)

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list tests: %w", err)
	}

	var names []string

	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.HasPrefix(line, "Test") && !strings.ContainsAny(line, " \t") {
			names = append(names, line)
		}
	}

	return names, nil
}

func flagValue(name string) string {
	if f := flag.Lookup("test." + name); f != nil {
		return f.Value.String()
	}

	return ""
}

func passThrough() []string {
	var kept []string

	for _, name := range []string{"v", "timeout", "count", "failfast", "shuffle", "run", "skip"} {
		if value := flagValue(name); value != "" && value != flagOff && value != "off" {
			kept = append(kept, "-test."+name+"="+value)
		}
	}

	return kept
}

// runShard runs one slice and reports whether it passed. Output is written in
// one piece at the end so slices never interleave.
func runShard(ctx context.Context, exe string, shard, count int, state string, out *sync.Mutex) bool {
	args := append(passThrough(), "-test.v=true")
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = append(os.Environ(),
		shardIndexEnv+"="+strconv.Itoa(shard),
		shardTotalEnv+"="+strconv.Itoa(count),
		stateDirEnv+"="+state)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	progress := &shardProgress{}
	cmd.Stdout, cmd.Stderr = progress, progress
	stop := make(chan struct{})
	done := make(chan struct{})
	go progress.report(shard, out, stop, done)

	err := cmd.Run()
	close(stop)
	<-done

	out.Lock()
	defer out.Unlock()

	report(os.Stdout, shard, progress.output.Bytes(), err == nil)

	return err == nil
}

type shardProgress struct {
	mu      sync.Mutex
	output  bytes.Buffer
	partial string
	current string
}

func (p *shardProgress) Write(data []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	n, _ := p.output.Write(data)
	p.partial += string(data)

	for {
		line, rest, found := strings.Cut(p.partial, "\n")
		if !found {
			break
		}

		p.partial = rest
		if name, ok := strings.CutPrefix(line, "=== RUN   "); ok {
			p.current = name
		}
	}

	return n, nil
}

func (p *shardProgress) report(shard int, out *sync.Mutex, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			p.mu.Lock()
			current := p.current
			p.mu.Unlock()

			out.Lock()
			_, _ = fmt.Fprintf(os.Stdout, "[shard %d] running %s\n", shard, current)
			out.Unlock()
		}
	}
}

func TestShardProgressTracksSplitLines(t *testing.T) {
	t.Parallel()

	var progress shardProgress

	for _, chunk := range []string{"=== RU", "N   TestOne\n=== RUN   TestTwo/", "case\n--- PASS: TestTwo\n"} {
		_, err := progress.Write([]byte(chunk))
		if err != nil {
			t.Fatal(err)
		}
	}

	if progress.current != "TestTwo/case" {
		t.Errorf("current = %q, want TestTwo/case", progress.current)
	}

	if got := progress.output.String(); got != "=== RUN   TestOne\n=== RUN   TestTwo/case\n--- PASS: TestTwo\n" {
		t.Errorf("captured output = %q", got)
	}
}

func report(dst io.Writer, shard int, output []byte, passed bool) {
	verbose := flagValue("v") != "" && flagValue("v") != flagOff

	prefix := "[shard " + strconv.Itoa(shard) + "] "
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 0, 1<<20), 1<<26)

	var lines []string

	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}

	if passed && !verbose {
		lines = lines[max(len(lines)-1, 0):]
	}

	for _, line := range lines {
		_, _ = fmt.Fprintln(dst, prefix+line)
	}
}

const flagOff = "false"

var errBadSlice = errors.New("bad E2E_SHARD_INDEX/E2E_SHARD_TOTAL")

var nameMeta = regexp.MustCompile(`[.+*?()|\[\]{}^$\\]`)

func quoteAll(names []string) []string {
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = nameMeta.ReplaceAllString(name, `\$0`)
	}

	return quoted
}
