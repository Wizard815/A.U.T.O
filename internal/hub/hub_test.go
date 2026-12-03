package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/fakes"
	"github.com/wizard815/auto/internal/hub/brain"
	"github.com/wizard815/auto/internal/hub/db"
	"github.com/wizard815/auto/internal/report"
)

type rig struct {
	t     *testing.T
	h     *Hub
	srv   *httptest.Server
	argos *fakes.Argos
	ov    *fakes.Overseer
	ctx   context.Context
}

func newRig(t *testing.T) *rig {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "auto.db"))
	if err != nil {
		t.Fatal(err)
	}
	argos := fakes.NewArgos()
	as := httptest.NewServer(http.StripPrefix("/v1", argos))
	ov := &fakes.Overseer{}
	os := httptest.NewServer(ov)
	t.Cleanup(func() { as.Close(); os.Close() })
	b := &brain.Brain{Models: &brain.Models{URL: as.URL + "/v1", Switch: &brain.Switch{}}, Decide: "auto-decide", Chat: "auto-chat", Fallback: "auto-fallback"}
	h := New(d, b, Settings{ReadToken: "read-token", MCPToken: "mcp-token", Overseer: Overseer{URL: os.URL, Token: "ingest-token"}}, log.New(io.Discard, "", 0))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.Start(ctx)
	srv := httptest.NewServer(h.Handler())
	t.Cleanup(srv.Close)
	h.Auth.SetPassword(ctx, "wizard", "correct horse battery")
	return &rig{t: t, h: h, srv: srv, argos: argos, ov: ov, ctx: ctx}
}

// agent joins a real agentd.Agent with a fake snapshot.
func (r *rig) agent(kind string, cfg *agentd.Config, snap func() report.Snapshot) *agentd.Agent {
	r.t.Helper()
	code, err := r.h.NewCode(r.ctx, kind, "")
	if err != nil {
		r.t.Fatal(err)
	}
	cfg.Hubs = []string{r.srv.URL}
	cfg.State = r.t.TempDir()
	cfg.BenchEvery = -1
	a := agentd.New(cfg)
	a.Snap = func(context.Context) report.Snapshot { return snap() }
	if _, err := a.Join(r.ctx, code); err != nil {
		r.t.Fatal(err)
	}
	return a
}

func base(name string) report.Snapshot {
	return report.Snapshot{TakenAt: time.Now().UTC(), Host: report.Host{Name: name, OS: "linux", Platform: "ubuntu 24.04", Serial: "SN-" + name},
		CPU: report.CPU{Threads: 8, UsedPct: 10, Load5: 1}, Mem: report.Mem{TotalMB: 16000, UsedPct: 40},
		Disks: []report.Disk{{Mount: "/", TotalGB: 500, UsedPct: 50}}}
}

func (r *rig) wait(what string, cond func() bool) {
	r.t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.t.Fatalf("timed out waiting for %s", what)
}

func (r *rig) machineOf(a *agentd.Agent) *db.Machine {
	id, _ := a.LoadIdentity()
	m, err := r.h.DB.Machine(r.ctx, id.ID)
	if err != nil {
		r.t.Fatal(err)
	}
	return m
}

func TestHub_JoinCodeWorksOnce(t *testing.T) {
	r := newRig(t)
	code, _ := r.h.NewCode(r.ctx, "once", "")
	if _, err := r.h.Join(r.ctx, "1.2.3.4", report.JoinRequest{Code: code, Name: "Box One"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.h.Join(r.ctx, "1.2.3.4", report.JoinRequest{Code: code, Name: "Box Two"}); err == nil {
		t.Fatal("a once code joined twice")
	}
	if _, err := r.h.Join(r.ctx, "1.2.3.4", report.JoinRequest{Code: "nope", Name: "x"}); err == nil {
		t.Fatal("a wrong code joined")
	}
	for i := 0; i < 10; i++ {
		r.h.Join(r.ctx, "5.6.7.8", report.JoinRequest{Code: "nope"})
	}
	if _, err := r.h.Join(r.ctx, "5.6.7.8", report.JoinRequest{Code: code}); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("no join limit: %v", err)
	}
}

func TestHub_FullDiskGoesToDecisionModelThenMemory(t *testing.T) {
	r := newRig(t)
	full := false
	a := r.agent("once", &agentd.Config{Actions: agentd.ActionConfig{CleanTemp: []string{"/srv/tmp"}}}, func() report.Snapshot {
		s := base("nas")
		if full {
			s.Disks[0].UsedPct = 95
		}
		return s
	})
	if _, err := a.Round(r.ctx); err != nil {
		t.Fatal(err)
	}
	full = true
	a.Round(r.ctx)
	r.wait("a proposal", func() bool { ps, _ := r.h.DB.Proposals(r.ctx, "waiting", 10); return len(ps) == 1 })
	ps, _ := r.h.DB.Proposals(r.ctx, "waiting", 10)
	if ps[0].Action != "clean_temp" || ps[0].By != LayerDecide {
		t.Fatalf("proposal %+v", ps[0])
	}
	if r.argos.Count("auto-chat") != 0 {
		t.Fatal("the chat model was woken for a full disk")
	}
	// Wizard says No, the disk clears, then fills again: memory decides, no model call.
	r.h.Answer(r.ctx, ps[0].ID, false)
	full = false
	a.Round(r.ctx)
	calls := r.argos.Count("auto-decide")
	full = true
	a.Round(r.ctx)
	r.wait("the second decision", func() bool {
		fs, _ := r.h.DB.OpenFindings(r.ctx, r.machineOf(a).ID)
		return len(fs) == 1 && fs[0].Layer != ""
	})
	fs, _ := r.h.DB.OpenFindings(r.ctx, r.machineOf(a).ID)
	if fs[0].Layer != LayerMemory || r.argos.Count("auto-decide") != calls {
		t.Fatalf("second time: layer %q, decide calls %d -> %d", fs[0].Layer, calls, r.argos.Count("auto-decide"))
	}
}

func TestHub_FailedServiceEscalatesChatReadsLogsWizardApproves(t *testing.T) {
	r := newRig(t)
	failed := true
	cfg := &agentd.Config{Actions: agentd.ActionConfig{RestartService: []string{"hermes-agent"}}}
	a := r.agent("once", cfg, func() report.Snapshot {
		s := base("hermes-box")
		if failed {
			s.Failed = []string{"hermes-agent"}
		}
		return s
	})
	// The agent's job loop answers looks and approved fixes.
	ran := make(chan report.Job, 10)
	go func() {
		m := r.machineOf(a)
		for r.ctx.Err() == nil {
			for _, j := range r.h.WaitJobs(r.ctx, m, time.Second) {
				ran <- j
				out := "ok"
				if j.Action == agentd.CollectLogs {
					out = "hermes-agent: error: stale lock /run/hermes.lock password=hunter22"
				}
				r.h.Result(r.ctx, m, report.Result{ID: j.ID, Action: j.Action, Target: j.Target, OK: true, Output: out, At: time.Now()})
			}
		}
	}()
	if _, err := a.Round(r.ctx); err != nil {
		t.Fatal(err)
	}
	r.wait("the chat model's proposal", func() bool { ps, _ := r.h.DB.Proposals(r.ctx, "waiting", 10); return len(ps) == 1 })
	ps, _ := r.h.DB.Proposals(r.ctx, "waiting", 10)
	if ps[0].By != LayerChat || ps[0].Action != "restart_service" || ps[0].Target != "hermes-agent" || ps[0].Incident == 0 {
		t.Fatalf("proposal %+v", ps[0])
	}
	if j := <-ran; j.Action != agentd.CollectLogs {
		t.Fatalf("first job %+v", j)
	}
	select {
	case j := <-ran:
		t.Fatalf("a fix ran before Wizard said Yes: %+v", j)
	default:
	}
	if err := r.h.Answer(r.ctx, ps[0].ID, true); err != nil {
		t.Fatal(err)
	}
	select {
	case j := <-ran:
		if j.Action != "restart_service" || j.Target != "hermes-agent" {
			t.Fatalf("ran %+v", j)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the approved fix never reached the agent")
	}
	r.wait("the proposal to be done", func() bool { p, _ := r.h.DB.Proposal(r.ctx, ps[0].ID); return p.Status == "done" })
	inc, _ := r.h.DB.Incident(r.ctx, ps[0].Incident)
	if len(inc.Messages) < 3 {
		t.Fatalf("incident messages: %+v", inc.Messages)
	}
	// Overseer gets metrics, the decision, and the fix on its timeline.
	r.h.pushOverseer(r.ctx)
	k, tl := r.ov.Kinds(), r.ov.TimelineKinds()
	if k["metrics"] == 0 || k["decision"] == 0 || k["fix"] == 0 || tl["fix"] != 1 || tl["incident"] != 1 {
		t.Fatalf("overseer got %v, timeline %v", k, tl)
	}
	r.h.pushOverseer(r.ctx)
	if r.ov.TimelineKinds()["fix"] != 1 {
		t.Fatal("timeline posted twice")
	}
}

func TestHub_DecisionModelCantPickAnUnlistedFix(t *testing.T) {
	r := newRig(t)
	a := r.agent("once", &agentd.Config{}, func() report.Snapshot {
		s := base("hot")
		s.Temps = []report.Temp{{Sensor: "cpu", C: 90}}
		return s
	})
	a.Round(r.ctx)
	a.Round(r.ctx) // temp needs two rounds in a row
	r.wait("an incident", func() bool { is, _ := r.h.DB.Incidents(r.ctx, "open", 5); return len(is) == 1 })
	fs, _ := r.h.DB.OpenFindings(r.ctx, r.machineOf(a).ID)
	if len(fs) != 1 || fs[0].Verdict != brain.Escalate || !strings.Contains(fs[0].Reason, "isn't on this machine's list") {
		t.Fatalf("finding %+v", fs)
	}
	if ps, _ := r.h.DB.Proposals(r.ctx, "", 10); len(ps) != 0 {
		t.Fatalf("a made-up fix became a proposal: %+v", ps)
	}
}

func TestHub_InfoAndModelDownSkipTheModels(t *testing.T) {
	r := newRig(t)
	r.argos.Down["auto-decide"] = true
	a := r.agent("once", &agentd.Config{}, func() report.Snapshot {
		s := base("pc")
		s.Errors = []string{"smart: no smartctl"}
		s.Disks[0].UsedPct = 92
		return s
	})
	a.Round(r.ctx)
	m := r.machineOf(a)
	r.wait("both decided", func() bool {
		fs, _ := r.h.DB.OpenFindings(r.ctx, m.ID)
		return len(fs) == 2 && fs[0].Layer != "" && fs[1].Layer != ""
	})
	fs, _ := r.h.DB.OpenFindings(r.ctx, m.ID)
	for _, f := range fs {
		switch f.Check {
		case "probe":
			if f.Layer != LayerRule || f.Verdict != brain.Watch {
				t.Fatalf("info note: %+v", f)
			}
		case "disk":
			if f.Verdict != brain.Escalate || !strings.Contains(f.Reason, "isn't answering") {
				t.Fatalf("model down should escalate: %+v", f)
			}
		}
	}
}

// login signs Wizard in and returns a caller for the owner API.
func (r *rig) login() func(method, path string, body any) (int, map[string]any) {
	r.t.Helper()
	b, _ := json.Marshal(map[string]string{"name": "wizard", "password": "correct horse battery"})
	req, _ := http.NewRequest("POST", r.srv.URL+"/api/login", bytes.NewReader(b))
	req.Header.Set("X-Auto", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		r.t.Fatalf("login: %v %v", resp, err)
	}
	resp.Body.Close()
	ck := resp.Cookies()
	return func(method, path string, body any) (int, map[string]any) {
		var rd io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rd = bytes.NewReader(raw)
		}
		req, _ := http.NewRequest(method, r.srv.URL+path, rd)
		req.Header.Set("X-Auto", "1")
		for _, c := range ck {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			r.t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
}

func TestHub_ModelCallsSwitchStopsEveryModelCall(t *testing.T) {
	r := newRig(t)
	c := r.login()
	if code, _ := c("GET", "/api/model-calls", nil); code != 200 {
		t.Fatalf("get: %d", code)
	}
	if code, _ := c("PUT", "/api/model-calls", map[string]bool{"on": false}); code != 200 {
		t.Fatalf("switch off: %d", code)
	}
	a := r.agent("once", &agentd.Config{}, func() report.Snapshot {
		s := base("pc")
		s.Disks[0].UsedPct = 92
		return s
	})
	a.Round(r.ctx)
	m := r.machineOf(a)
	r.wait("decided", func() bool {
		fs, _ := r.h.DB.OpenFindings(r.ctx, m.ID)
		return len(fs) == 1 && fs[0].Layer != ""
	})
	fs, _ := r.h.DB.OpenFindings(r.ctx, m.ID)
	if fs[0].Verdict != brain.Escalate || !strings.Contains(fs[0].Reason, "switched off") {
		t.Fatalf("off should hand it to Wizard: %+v", fs[0])
	}
	time.Sleep(50 * time.Millisecond) // the chat model would start here
	if n := r.argos.Count("auto-decide") + r.argos.Count("auto-chat") + r.argos.Count("auto-fallback"); n != 0 {
		t.Fatalf("no model may be called while off: %d calls", n)
	}
	// Saved: a fresh load from the database keeps it off.
	r.h.Brain.Models.Switch.Set(true)
	if err := r.h.LoadModelCalls(r.ctx, false); err != nil || r.h.ModelCallsOn() {
		t.Fatalf("the switch should be saved off: %v", err)
	}
	if code, b := c("GET", "/api/model-calls", nil); code != 200 || b["on"] != false {
		t.Fatalf("get: %d %v", code, b)
	}
}

func TestHub_StickMachinesOnlyLook(t *testing.T) {
	r := newRig(t)
	cfg := &agentd.Config{Actions: agentd.ActionConfig{CleanTemp: []string{"/srv/tmp"}, Reboot: true}}
	a := r.agent("stick", cfg, func() report.Snapshot { s := base("ignored"); s.Host.Model = "Dell OptiPlex 7050"; return s })
	a.Round(r.ctx)
	m := r.machineOf(a)
	if !m.Live || !strings.HasPrefix(m.Name, "usb-dell-optiplex") {
		t.Fatalf("machine %+v", m)
	}
	for _, act := range m.Actions {
		if act.Changes {
			t.Fatalf("a stick machine kept a changing action: %+v", act)
		}
	}
	if _, err := r.h.Queue(r.ctx, m, "clean_temp", "", "", "wizard"); err == nil {
		t.Fatal("queued a fix on a stick machine")
	}
	// The same PC booting the stick again comes back as the same machine.
	code, _ := r.h.NewCode(r.ctx, "stick", "")
	id, _ := a.LoadIdentity()
	rep, err := a.Join(r.ctx, code)
	if err != nil || rep.ID != id.ID {
		t.Fatalf("rejoin: %+v %v", rep, err)
	}
}

func TestHub_SpooledReportsKeepTheirTime(t *testing.T) {
	r := newRig(t)
	a := r.agent("once", &agentd.Config{}, func() report.Snapshot { return base("laptop") })
	m := r.machineOf(a)
	old := base("laptop")
	old.TakenAt = time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Second)
	old.Disks[0].UsedPct = 99
	if n := r.h.Spooled(r.ctx, m, []report.Report{{Snapshot: old}}); n != 1 {
		t.Fatalf("stored %d", n)
	}
	if fs, _ := r.h.DB.OpenFindings(r.ctx, m.ID); len(fs) != 0 {
		t.Fatal("an old report opened a finding")
	}
	r.h.pushOverseer(r.ctx)
	found := false
	for _, rec := range r.ov.Records {
		if rec["kind"] == "metrics" && rec["ts"] == old.TakenAt.Format(time.RFC3339) {
			found = true
		}
	}
	if !found {
		t.Fatal("Overseer didn't get the spooled sample with its own time")
	}
}

func TestHub_PageNeedsLoginAndHeader(t *testing.T) {
	r := newRig(t)
	get := func(path, tok string) int {
		req, _ := http.NewRequest("GET", r.srv.URL+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := get("/api/overview", ""); c != 401 {
		t.Fatalf("overview without login: %d", c)
	}
	if c := get("/api/glance", ""); c != 401 {
		t.Fatalf("glance without token: %d", c)
	}
	if c := get("/api/glance", "read-token"); c != 200 {
		t.Fatalf("glance with token: %d", c)
	}
	if c := get("/metrics", "read-token"); c != 200 {
		t.Fatalf("metrics: %d", c)
	}
	login := func(pw string, header bool) *http.Response {
		b, _ := json.Marshal(map[string]string{"name": "wizard", "password": pw})
		req, _ := http.NewRequest("POST", r.srv.URL+"/api/login", bytes.NewReader(b))
		if header {
			req.Header.Set("X-Auto", "1")
		}
		resp, _ := http.DefaultClient.Do(req)
		return resp
	}
	if resp := login("correct horse battery", false); resp.StatusCode != 403 {
		t.Fatalf("login without header: %d", resp.StatusCode)
	}
	if resp := login("wrong password!!", true); resp.StatusCode != 401 {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}
	resp := login("correct horse battery", true)
	if resp.StatusCode != 200 {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	ck := resp.Cookies()[0]
	req, _ := http.NewRequest("POST", r.srv.URL+"/api/codes", strings.NewReader(`{"kind":"once"}`))
	req.AddCookie(ck)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 403 {
		t.Fatalf("change without X-Auto: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("GET", r.srv.URL+"/api/overview", nil)
	req.AddCookie(ck)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("overview: %d", resp.StatusCode)
	}
	// An agent token isn't a login.
	if c := get("/api/agent/report", "auto_whatever"); c != 405 && c != 401 {
		t.Fatalf("agent route: %d", c)
	}
}

func TestHub_PageOpensOnOverview(t *testing.T) {
	r := newRig(t)
	resp, err := http.Get(r.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	page := string(b)
	for _, want := range []string{"let view = 'home'", "['home','Overview']", "function home()"} {
		if !strings.Contains(page, want) {
			t.Fatalf("page is missing %q", want)
		}
	}
}
