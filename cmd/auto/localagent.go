package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// localAgent runs the Unraid box's own agent inside the hub's container, so
// Unraid needs no separate auto-agent container (AUTO_LOCAL_AGENT=<agent.yaml>).
//
// It stays its own process: the agent keeps its own fix list and its own
// identity, and talks to the hub over HTTP like any other machine. If it
// exits, it is started again after a pause; when the hub stops, so does it.
type localAgent struct {
	Bin    string        // the agent program (/auto-agent)
	Config string        // its agent.yaml
	Pause  time.Duration // between restarts, and between looks for a missing agent.yaml
	Log    *log.Logger
}

func (a *localAgent) run(ctx context.Context) {
	waiting := false
	for ctx.Err() == nil {
		if _, err := os.Stat(a.Config); err != nil {
			if !waiting {
				a.Log.Printf("local agent: waiting for %s (get it from Add a machine)", a.Config)
				waiting = true
			}
			if !sleep(ctx, a.Pause) {
				return
			}
			continue
		}
		waiting = false
		start := time.Now()
		err := a.once(ctx)
		if ctx.Err() != nil {
			return
		}
		a.Log.Printf("local agent stopped after %s: %v; starting it again in %s", time.Since(start).Round(time.Second), err, a.Pause)
		if !sleep(ctx, a.Pause) {
			return
		}
	}
}

func (a *localAgent) once(ctx context.Context) error {
	cmd := exec.Command(a.Bin, "run", "--config", a.Config)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			err = errors.New("exited")
		}
		return err
	case <-ctx.Done():
		// Ask nicely, then insist.
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
			<-done
		}
		return ctx.Err()
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
