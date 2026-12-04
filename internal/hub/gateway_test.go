package hub

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/gateway"
	"github.com/wizard815/auto/internal/report"
)

const (
	titanKey  = "titan-key-titan-key-titan-key-0001"
	hermesKey = "hermes-key-hermes-key-hermes-key-01"
)

// gw puts a gateway with two keys on the rig: titan may say Yes, hermes may not.
func (r *rig) gw() (titan, hermes *gateway.Client) {
	r.h.Gateway = gateway.New(gateway.Options{App: "auto"}, []gateway.Key{
		gateway.NewKey("titan", titanKey, gateway.ScopeRead, gateway.ScopeRun, gateway.ScopeApprove),
		gateway.NewKey("hermes", hermesKey),
	}, &GatewayBackend{H: r.h, Poll: 20 * time.Millisecond})
	srv := httptest.NewServer(r.h.Handler())
	r.t.Cleanup(srv.Close)
	return &gateway.Client{BaseURL: srv.URL, Key: titanKey}, &gateway.Client{BaseURL: srv.URL, Key: hermesKey}
}

// jobs answers every job the machine gets, like its agent would.
func (r *rig) jobs(a *agentd.Agent) chan report.Job {
	ran := make(chan report.Job, 10)
	go func() {
		m := r.machineOf(a)
		for r.ctx.Err() == nil {
			for _, j := range r.h.WaitJobs(r.ctx, m, 200*time.Millisecond) {
				ran <- j
				r.h.Result(r.ctx, m, report.Result{ID: j.ID, Action: j.Action, Target: j.Target, OK: true, Output: "did " + j.Action, At: time.Now()})
			}
		}
	}()
	return ran
}

func runUntil(t *testing.T, c *gateway.Client, id string, want string) gateway.Run {
	t.Helper()
	for i := 0; i < 300; i++ {
		run, err := c.Get(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if run.Status == want {
			return run
		}
		time.Sleep(20 * time.Millisecond)
	}
	run, _ := c.Get(context.Background(), id)
	t.Fatalf("run is %s (%+v), want %s", run.Status, run.Error, want)
	return run
}

func apiCode(err error) string {
	var ae *gateway.APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

func TestHub_GatewayOffWithoutKeys(t *testing.T) {
	r := newRig(t)
	res, err := http.Get(r.srv.URL + "/v1/ops")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("no keys, got %d", res.StatusCode)
	}
}

func TestHub_GatewayReadsAndLooks(t *testing.T) {
	r := newRig(t)
	_, hermes := r.gw()
	a := r.agent("once", &agentd.Config{Actions: agentd.ActionConfig{RestartService: []string{"plex"}}}, func() report.Snapshot { return base("nas") })
	a.Round(r.ctx)
	r.jobs(a)
	ctx := context.Background()
	run, err := hermes.Start(ctx, gateway.Request{Op: "fleet"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if d := runUntil(t, hermes, run.ID, gateway.Completed); !strings.Contains(d.Output, "nas") {
		t.Fatalf("fleet %q", d.Output)
	}
	look, err := hermes.Start(ctx, gateway.Request{Op: "look", Args: map[string]string{"machine": "nas", "action": "recheck"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if d := runUntil(t, hermes, look.ID, gateway.Completed); d.Output != "did recheck" {
		t.Fatalf("look %q", d.Output)
	}
	// The machine's own list is the wall.
	if _, err := hermes.Start(ctx, gateway.Request{Op: "look", Args: map[string]string{"machine": "nas", "action": "restart_service", "target": "plex"}}, ""); apiCode(err) != "not_allowed" {
		t.Fatalf("a fix ran as a look: %v", err)
	}
	if _, err := hermes.Start(ctx, gateway.Request{Op: "fix", Args: map[string]string{"machine": "nas", "action": "restart_service", "target": "sshd", "why": "x"}}, ""); apiCode(err) != "not_allowed" {
		t.Fatalf("an unlisted fix was offered: %v", err)
	}
	if _, err := hermes.Start(ctx, gateway.Request{Op: "machine", Args: map[string]string{"machine": "ghost"}}, ""); apiCode(err) != "bad_args" {
		t.Fatalf("unknown machine: %v", err)
	}
}

func TestHub_GatewayFixWaitsForWizardsYesOnThePage(t *testing.T) {
	r := newRig(t)
	_, hermes := r.gw()
	a := r.agent("once", &agentd.Config{Actions: agentd.ActionConfig{RestartService: []string{"plex"}}}, func() report.Snapshot { return base("nas") })
	a.Round(r.ctx)
	ran := r.jobs(a)
	ctx := context.Background()
	run, err := hermes.Start(ctx, gateway.Request{Op: "fix", Args: map[string]string{"machine": "nas", "action": "restart_service", "target": "plex", "why": "Plex stopped answering"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	w := runUntil(t, hermes, run.ID, gateway.Waiting)
	if w.Approval == nil || !strings.HasPrefix(w.Approval.ID, "p_") {
		t.Fatalf("approval %+v", w.Approval)
	}
	select {
	case j := <-ran:
		t.Fatalf("ran before the Yes: %+v", j)
	case <-time.After(100 * time.Millisecond):
	}
	// hermes has no approve scope.
	if _, err := hermes.Answer(ctx, run.ID, true, "hermes"); apiCode(err) != "forbidden" {
		t.Fatalf("hermes said Yes: %v", err)
	}
	p, _ := r.h.DB.Proposal(r.ctx, w.Approval.ID)
	if p.By != "hermes" || !strings.Contains(p.Why, "From hermes") {
		t.Fatalf("proposal %+v", p)
	}
	if err := r.h.Answer(r.ctx, p.ID, true); err != nil { // Wizard on A.U.T.O's page
		t.Fatal(err)
	}
	if d := runUntil(t, hermes, run.ID, gateway.Completed); d.Output != "did restart_service" {
		t.Fatalf("output %q", d.Output)
	}
}

func TestHub_GatewayTitanAnswersAndStopWithdraws(t *testing.T) {
	r := newRig(t)
	titan, _ := r.gw()
	a := r.agent("once", &agentd.Config{Actions: agentd.ActionConfig{RestartService: []string{"plex", "sonarr"}}}, func() report.Snapshot { return base("nas") })
	a.Round(r.ctx)
	r.jobs(a)
	ctx := context.Background()
	fix := func(target string) gateway.Run {
		run, err := titan.Start(ctx, gateway.Request{Op: "fix", By: "owner-1", Args: map[string]string{"machine": "nas", "action": "restart_service", "target": target, "why": "down"}}, "")
		if err != nil {
			t.Fatal(err)
		}
		return runUntil(t, titan, run.ID, gateway.Waiting)
	}
	yes := fix("plex")
	if _, err := titan.Answer(ctx, yes.ID, true, "owner-1"); err != nil {
		t.Fatal(err)
	}
	runUntil(t, titan, yes.ID, gateway.Completed)
	evs, _ := r.h.DB.Events(r.ctx, "", 50)
	found := false
	for _, e := range evs {
		found = found || strings.Contains(e.Text, "came through titan (signed in as owner-1)")
	}
	if !found {
		t.Fatal("the Yes through titan wasn't logged")
	}
	no := fix("sonarr")
	titan.Answer(ctx, no.ID, false, "owner-1")
	if d := runUntil(t, titan, no.ID, gateway.Cancelled); d.Error.Code != "refused" {
		t.Fatalf("no: %+v", d.Error)
	}
	// Stopping a waiting fix takes the offer back.
	st := fix("sonarr")
	titan.Stop(ctx, st.ID)
	runUntil(t, titan, st.ID, gateway.Cancelled)
	r.wait("the offer withdrawn", func() bool { p, _ := r.h.DB.Proposal(r.ctx, st.Approval.ID); return p.Status == "withdrawn" })
}
