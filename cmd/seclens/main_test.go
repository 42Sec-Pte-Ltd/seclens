package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"seclens/internal/assessor"
)

func TestRunJSONLStreaming(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	opts := assessor.AssessmentOpts{
		Timeout: 2 * time.Second,
	}

	domains := []string{"example.invalid", "also.invalid"}
	if err := runJSONLStreaming(ctx, domains, opts, 2); err != nil {
		t.Fatal(err)
	}
}

func TestBinaryAssessSubcmdJSONL(t *testing.T) {
	root := mustModuleRoot(t)
	bin := filepath.Join(t.TempDir(), "seclens")

	build := exec.Command("go", "build", "-o", bin, "./cmd/seclens")
	build.Dir = root
	if err := build.Run(); err != nil {
		t.Fatalf("build failed: %v", err)
	}

	args := []string{"assess", "--format", "jsonl", "--concurrency", "4"}
	for i := 0; i < 20; i++ {
		args = append(args, fmt.Sprintf("d%d.invalid", i))
	}
	run := exec.Command(bin, args...)
	var out bytes.Buffer
	run.Stdout = &out
	run.Stderr = &out

	err := runWithTimeout(run, 20*time.Second)
	if err == context.DeadlineExceeded {
		t.Fatal("runJSONLStreaming deadlocked or too slow for N=20@conc=4 (killed)")
	}

	s := out.String()
	if strings.Contains(s, "Usage:") || strings.Contains(s, "no valid domains after input gating") {
		t.Fatalf("assess subcmd should reach fastpath, not usage: %s", s)
	}
	lines := strings.Count(s, `"Domain"`)
	if lines != 20 {
		t.Fatalf("expected exactly 20 Domain lines from N=20@4 fastpath (got %d)", lines)
	}
}

func TestBinaryAssessFileSmoke(t *testing.T) {
	root := mustModuleRoot(t)
	bin := filepath.Join(t.TempDir(), "seclens")

	build := exec.Command("go", "build", "-o", bin, "./cmd/seclens")
	build.Dir = root
	if err := build.Run(); err != nil {
		t.Fatalf("build failed: %v", err)
	}

	slice := filepath.Join(t.TempDir(), "slice.txt")
	var content strings.Builder
	for i := 0; i < 20; i++ {
		content.WriteString(fmt.Sprintf("dfile%d.invalid\n", i))
	}
	if err := os.WriteFile(slice, []byte(content.String()), 0644); err != nil {
		t.Fatal(err)
	}

	run := exec.Command(bin, "assess", "--file", slice, "--concurrency", "4", "--format", "jsonl")
	var out bytes.Buffer
	run.Stdout = &out
	run.Stderr = &out

	err := runWithTimeout(run, 20*time.Second)
	if err == context.DeadlineExceeded {
		t.Fatal("runJSONLStreaming deadlocked on --file N=20@4")
	}

	s := out.String()
	if strings.Contains(s, "Usage:") {
		t.Fatalf("file smoke hit usage: %s", s)
	}
	lines := strings.Count(s, `"Domain"`)
	if lines != 20 {
		t.Fatalf("expected 20 lines from --file N=20@4 (got %d)", lines)
	}
}

// An interrupted run prints the domains it finished and no failure lines for the
// others, and its exit code says that the output is not complete.
func TestInterruptedJSONLRun(t *testing.T) {
	// The resolver says NXDOMAIN to the first names and then goes silent.
	const answered = 6
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	silent := make(chan struct{})
	go func() {
		buf := make([]byte, 1500)
		for n := 0; ; n++ {
			size, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			// Both workers wait for an answer now, so every earlier domain is through.
			if n == answered+1 {
				close(silent)
			}
			if n >= answered || size < 12 {
				continue
			}
			buf[2] |= 0x80 // response
			buf[3] = 3     // NXDOMAIN
			_, _ = pc.WriteTo(buf[:size], addr)
		}
	}()

	bin := filepath.Join(t.TempDir(), "seclens")
	build := exec.Command("go", "build", "-o", bin, "./cmd/seclens")
	build.Dir = mustModuleRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}
	list := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(list, []byte(strings.Repeat("gone.example\n", 200)), 0o600); err != nil {
		t.Fatal(err)
	}
	run := exec.Command(bin, "assess", "--resolver", pc.LocalAddr().String(), "--file", list, "--concurrency", "2", "--format", "jsonl")
	var stdout, stderr bytes.Buffer
	run.Stdout, run.Stderr = &stdout, &stderr
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = run.Process.Kill() }()
	select {
	case <-silent:
	case <-time.After(20 * time.Second):
		t.Fatalf("no queries arrived: %s", stderr.String())
	}
	if err := run.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- run.Wait() }()
	select {
	case err = <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("still running after the interrupt")
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("exit: %v, want code 1", err)
	}
	if !strings.Contains(stderr.String(), "6 of 200 domains done") {
		t.Errorf("stderr: %s", stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != answered {
		t.Errorf("%d lines, want %d", len(lines), answered)
	}
	for _, line := range lines {
		if !strings.Contains(line, "domain does not exist") {
			t.Errorf("a cut-off domain was printed: %s", line)
		}
	}
}

func mustModuleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}").Output()
	if err != nil {
		t.Fatalf("go list -m failed: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func runWithTimeout(cmd *exec.Cmd, d time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		return context.DeadlineExceeded
	}
}
