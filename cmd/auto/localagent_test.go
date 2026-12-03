package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A stand-in agent: a shell script that notes each start in a file.
func fakeAgent(t *testing.T, body string) (bin, starts string) {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	dir := t.TempDir()
	starts = filepath.Join(dir, "starts")
	bin = filepath.Join(dir, "agent")
	script := "#!/bin/sh\necho \"$@\" >> " + starts + "\n" + body + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, starts
}

func countLines(path string) int {
	b, _ := os.ReadFile(path)
	return strings.Count(string(b), "\n")
}

func TestHub_LocalAgentRestartsAfterExit(t *testing.T) {
	bin, starts := fakeAgent(t, "exit 1")
	cfg := filepath.Join(t.TempDir(), "agent.yaml")
	os.WriteFile(cfg, []byte("hubs: [http://127.0.0.1:8140]\n"), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &localAgent{Bin: bin, Config: cfg, Pause: 20 * time.Millisecond, Log: log.New(io.Discard, "", 0)}
	done := make(chan struct{})
	go func() { a.run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for countLines(starts) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if n := countLines(starts); n < 3 {
		t.Fatalf("agent started %d times, want it started again after each exit", n)
	}
	b, _ := os.ReadFile(starts)
	if !strings.HasPrefix(string(b), "run --config "+cfg+"\n") {
		t.Fatalf("agent args = %q", b)
	}
}

func TestHub_LocalAgentWaitsForConfig(t *testing.T) {
	bin, starts := fakeAgent(t, "exec sleep 30")
	cfg := filepath.Join(t.TempDir(), "agent.yaml")
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &localAgent{Bin: bin, Config: cfg, Pause: 20 * time.Millisecond, Log: log.New(&logs, "", 0)}
	done := make(chan struct{})
	go func() { a.run(ctx); close(done) }()
	time.Sleep(100 * time.Millisecond)
	if countLines(starts) != 0 {
		t.Fatal("agent started without an agent.yaml")
	}
	if c := strings.Count(logs.String(), "waiting for"); c != 1 {
		t.Fatalf("logged the wait %d times, want once:\n%s", c, logs.String())
	}
	os.WriteFile(cfg, []byte("hubs: []\n"), 0o600)
	deadline := time.Now().Add(5 * time.Second)
	for countLines(starts) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if countLines(starts) != 1 {
		t.Fatal("agent didn't start once agent.yaml appeared")
	}
	// Stopping the hub stops the agent too (sleep 30 would outlast the test).
	stopped := time.Now()
	cancel()
	<-done
	if time.Since(stopped) > 5*time.Second {
		t.Fatal("agent wasn't stopped with the hub")
	}
}
