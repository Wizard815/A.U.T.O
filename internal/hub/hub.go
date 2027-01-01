// Package hub is A.U.T.O's server: agents report to it, rules and the two
// models decide what each problem needs, and Wizard says Yes or No on its
// page. It pushes its numbers and decisions to Overseer.
package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/gateway"
	"github.com/wizard815/auto/internal/hub/auth"
	"github.com/wizard815/auto/internal/hub/brain"
	"github.com/wizard815/auto/internal/hub/db"
	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/rules"
)

type Settings struct {
	Map        MapSettings
	Owner      string // the one account, "wizard"
	ReadToken  string // DASH glance and /metrics
	MCPToken   string // Hermes Studio's /mcp
	PublicURL  string // how agents off the LAN reach the hub (Cloudflare tunnel)
	LANURL     string // how agents at home reach it
	SampleDays int
	// ProposalTTL: a fix nobody answered expires.
	ProposalTTL time.Duration
	Limits      rules.Limits
	Overseer    Overseer
	Ntfy        Ntfy
	Dist        string // folder with the agent builds to hand out
	Secure      bool   // cookies only over https
}

type Hub struct {
	DB    *db.DB
	Auth  *auth.Auth
	Brain *brain.Brain
	Set   Settings
	Log   *log.Logger
	// Gateway is the run gateway (docs/gateway.md); nil or keyless is off.
	Gateway *gateway.Gateway
	// Screen is the home screen's other sources (screen.go).
	Screen Screen
	// Syslog is the firewalls' syslog (AUTO_SYSLOG_ADDR); nil is off.
	Syslog *Syslog

	queue chan int64 // findings to decide

	mu      sync.Mutex
	pokes   map[string]chan struct{}      // machine id -> wake its job poll
	waiting map[string]chan report.Result // job id -> a look someone waits on
	joins   map[string][]time.Time        // join tries per address
	busy    map[int64]bool                // incidents the chat model is on
	// syslogBacklog is firewall records Overseer didn't take yet.
	syslogBacklog []map[string]any
	mapSeen       map[string]map[string]int64 // map box -> model box -> last asked
	ignoreMu      sync.Mutex                  // the map\'s ignore list
}

func New(d *db.DB, b *brain.Brain, s Settings, l *log.Logger) *Hub {
	if s.Owner == "" {
		s.Owner = "wizard"
	}
	if s.SampleDays <= 0 {
		s.SampleDays = 90
	}
	if s.ProposalTTL <= 0 {
		s.ProposalTTL = 48 * time.Hour
	}
	return &Hub{DB: d, Auth: &auth.Auth{DB: d}, Brain: b, Set: s, Log: l, queue: make(chan int64, 1000),
		pokes: map[string]chan struct{}{}, waiting: map[string]chan report.Result{}, joins: map[string][]time.Time{}, busy: map[int64]bool{}}
}

// Start runs the background work: deciding, offline watch, Overseer push, pruning.
func (h *Hub) Start(ctx context.Context) {
	go h.decider(ctx)
	go h.every(ctx, 30*time.Second, h.watchOffline)
	go h.every(ctx, 30*time.Second, h.pushOverseer)
	go h.every(ctx, time.Minute, h.pushSyslog)
	go h.every(ctx, time.Hour, func(ctx context.Context) {
		h.DB.Prune(ctx, h.Set.SampleDays)
		h.DB.ExpireProposals(ctx, h.Set.ProposalTTL)
	})
	// Findings left undecided by a restart.
	if fs, err := h.DB.OpenFindings(ctx, ""); err == nil {
		for _, f := range fs {
			if f.Layer == "" && f.Streak >= f.Sustain {
				h.enqueue(f.ID)
			}
		}
	}
}

func (h *Hub) every(ctx context.Context, d time.Duration, f func(context.Context)) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f(ctx)
		}
	}
}

func NewID(prefix string) string {
	b := make([]byte, 8)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// ---- joining ----

// NewCode makes a join code. "once" codes join one machine within a day;
// "stick" keys are for the USB stick: many machines, look-only, 90 days.
func (h *Hub) NewCode(ctx context.Context, kind, label string) (string, error) {
	if kind != "once" && kind != "stick" {
		return "", fmt.Errorf("kind is once or stick")
	}
	b := make([]byte, 10)
	rand.Read(b)
	code := strings.ToUpper(hex.EncodeToString(b))
	code = code[:5] + "-" + code[5:10] + "-" + code[10:15] + "-" + code[15:]
	exp := time.Now().Add(24 * time.Hour)
	if kind == "stick" {
		exp = time.Now().Add(90 * 24 * time.Hour)
	}
	err := h.DB.AddCode(ctx, db.Code{Hash: auth.HashToken(normCode(code)), Kind: kind, Label: label, Expires: exp.Unix()})
	return code, err
}

func normCode(c string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(c)))
}

var errBadCode = fmt.Errorf("that join code is wrong, used or expired; make a new one on the hub's Add page")

func (h *Hub) Join(ctx context.Context, addr string, req report.JoinRequest) (report.JoinReply, error) {
	if !h.joinAllowed(addr) {
		return report.JoinReply{}, fmt.Errorf("too many join tries from here; wait 10 minutes")
	}
	code, err := h.DB.UseCode(ctx, auth.HashToken(normCode(req.Code)))
	if err != nil {
		return report.JoinReply{}, errBadCode
	}
	live := code.Kind == "stick"
	tok := "auto_" + auth.NewToken()
	// A live boot of a PC seen before comes back as the same machine.
	if live && req.Serial != "" {
		if m, err := h.DB.MachineBySerial(ctx, req.Serial); err == nil && m.Live {
			if err := h.DB.Rejoin(ctx, m.ID, auth.HashToken(tok)); err != nil {
				return report.JoinReply{}, err
			}
			h.event(ctx, db.Event{Machine: m.Name, Kind: "joined", Text: m.Name + " booted the A.U.T.O stick again"})
			return report.JoinReply{ID: m.ID, Name: m.Name, Token: tok}, nil
		}
	}
	name := cleanName(req.Name)
	if live {
		name = "usb-" + cleanName(firstNonEmpty(req.Model, req.Name))
	}
	base := name
	for i := 2; h.DB.NameTaken(ctx, name); i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	m := &db.Machine{ID: NewID("m_"), Name: name, OS: req.OS, Model: req.Model, Serial: req.Serial, Live: live}
	if err := h.DB.AddMachine(ctx, m, auth.HashToken(tok)); err != nil {
		return report.JoinReply{}, err
	}
	how := "joined"
	if live {
		how = "booted the A.U.T.O stick (look-only)"
	}
	h.event(ctx, db.Event{Machine: name, Kind: "joined", Text: fmt.Sprintf("%s %s: %s %s", name, how, req.OS, req.Model)})
	h.notify(ctx, "New machine: "+name, name+" "+how+".", 3)
	return report.JoinReply{ID: m.ID, Name: name, Token: tok}, nil
}

func (h *Hub) joinAllowed(addr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	var keep []time.Time
	for _, t := range h.joins[addr] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) >= 10 {
		h.joins[addr] = keep
		return false
	}
	h.joins[addr] = append(keep, time.Now())
	return true
}

func cleanName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	dash := false
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		if ok {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	if out == "" {
		out = "machine"
	}
	return out
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}

// ---- reports ----

func (h *Hub) interval(m *db.Machine) int {
	if m.Live {
		return 30
	}
	return 60
}

// Report takes one live report.
func (h *Hub) Report(ctx context.Context, m *db.Machine, r report.Report, via string) (report.ReportReply, error) {
	if r.Version > report.Version {
		return report.ReportReply{}, fmt.Errorf("this agent is newer than the hub; update the hub")
	}
	if r.Snapshot.TakenAt.IsZero() || r.Snapshot.TakenAt.After(time.Now().Add(5*time.Minute)) {
		r.Snapshot.TakenAt = time.Now().UTC()
	}
	if m.Live {
		r.Actions = looksOnly(r.Actions) // a stick key never gets fixes
	}
	if err := h.DB.Seen(ctx, m.ID, r, h.interval(m), via); err != nil {
		return report.ReportReply{}, err
	}
	m.Actions, m.Snapshot = r.Actions, r.Snapshot
	if err := h.DB.AddSample(ctx, db.SampleOf(m.ID, r.Snapshot)); err != nil {
		h.Log.Printf("sample: %v", err)
	}
	for _, res := range r.Results {
		h.Result(ctx, m, res)
	}
	h.reconcile(ctx, m, h.check(ctx, m, r.Snapshot), r.Snapshot.TakenAt.Unix())
	reply := report.ReportReply{NextS: h.interval(m)}
	jobs, err := h.DB.TakeJobs(ctx, m.ID)
	if err == nil {
		for _, j := range jobs {
			reply.Jobs = append(reply.Jobs, report.Job{ID: j.ID, Action: j.Action, Target: j.Target})
		}
	}
	// A machine with no benchmark in a week gets one.
	if bs, _ := h.DB.Benches(ctx, m.ID, 1, 0); len(bs) == 0 || time.Since(bs[0].At) > 7*24*time.Hour {
		reply.Bench = r.Snapshot.Bench == nil
	}
	return reply, nil
}

// Spooled takes reports a machine kept while it was offline: their numbers
// go in (and on to Overseer with their own times), but only the live report
// decides what's open now.
func (h *Hub) Spooled(ctx context.Context, m *db.Machine, rs []report.Report) int {
	n := 0
	for _, r := range rs {
		if r.Snapshot.TakenAt.IsZero() || r.Snapshot.TakenAt.After(time.Now().Add(5*time.Minute)) {
			continue
		}
		if h.DB.AddSample(ctx, db.SampleOf(m.ID, r.Snapshot)) == nil {
			n++
		}
		for _, f := range rules.Check(r.Snapshot, h.Set.Limits) {
			if f.Severity == report.Crit {
				h.event(ctx, db.Event{TS: r.Snapshot.TakenAt.Unix(), Machine: m.Name, Kind: "finding",
					Text: fmt.Sprintf("%s (while offline): %s. %s", m.Name, f.Summary, f.Evidence), Data: map[string]any{"key": f.Key, "severity": f.Severity, "spooled": true}})
			}
		}
	}
	return n
}

func looksOnly(as []report.Action) []report.Action {
	var out []report.Action
	for _, a := range as {
		if agentd.Looks[a.Name] {
			out = append(out, a)
		}
	}
	return out
}

func (h *Hub) check(ctx context.Context, m *db.Machine, s report.Snapshot) []report.Finding {
	fs := rules.Check(s, h.Set.Limits)
	// A machine that watches a Sophos firewall also carries what that
	// firewall's syslog says (same name in agent.yaml and AUTO_SYSLOG_FROM).
	for _, p := range s.Plugins {
		if name, ok := strings.CutPrefix(p.Name, "sophos-"); ok {
			fs = append(fs, h.Syslog.Findings(name)...)
		}
	}
	if s.Bench != nil {
		if prev, _ := h.DB.Benches(ctx, m.ID, 10, s.TakenAt.Unix()); len(prev) >= 3 {
			fs = append(fs, rules.Bench(*s.Bench, rules.Median(prev), h.Set.Limits)...)
		}
	}
	return fs
}

// reconcile matches this round's findings with the open ones.
func (h *Hub) reconcile(ctx context.Context, m *db.Machine, fs []report.Finding, at int64) {
	open, err := h.DB.OpenFindings(ctx, m.ID)
	if err != nil {
		h.Log.Printf("findings: %v", err)
		return
	}
	byKey := map[string]db.Finding{}
	for _, f := range open {
		byKey[f.Key] = f
	}
	fs = h.dropIgnored(ctx, m.ID, fs)
	seen := map[string]bool{}
	for _, f := range fs {
		seen[f.Key] = true
		old, ok := byKey[f.Key]
		if !ok {
			id, err := h.DB.AddFinding(ctx, m.ID, f, at)
			if err != nil {
				continue
			}
			if max(f.Sustain, 1) <= 1 {
				h.enqueue(id)
			}
			continue
		}
		h.DB.TouchFinding(ctx, old.ID, f, at)
		streak := old.Streak + 1
		switch {
		case old.Layer == "" && streak >= old.Sustain:
			h.enqueue(old.ID)
		case old.Layer != "" && rules.Rank(f.Severity) > rules.Rank(old.DecidedSev):
			h.enqueue(old.ID) // it got worse: decide again
		}
	}
	for _, f := range open {
		// Bench findings live until the next benchmark; offline is cleared
		// by the report itself.
		if seen[f.Key] || (f.Check == "bench" && !hasBench(fs) && m.Snapshot.Bench == nil) {
			continue
		}
		h.DB.Resolve(ctx, f.ID)
		if f.Layer != "" && f.Layer != "rule" || f.Check == "offline" {
			h.event(ctx, db.Event{Machine: m.Name, Kind: "cleared", Text: fmt.Sprintf("%s: cleared: %s", m.Name, f.Summary), Data: map[string]any{"key": f.Key}})
		}
		if f.Check == "offline" {
			h.notify(ctx, m.Name+" is back", m.Name+" is reporting again.", 3)
		}
		if f.Incident > 0 {
			h.DB.AddMessage(ctx, f.Incident, "note", "The problem cleared: "+f.Summary+" is no longer seen.", "")
		}
	}
}

func hasBench(fs []report.Finding) bool {
	for _, f := range fs {
		if f.Check == "bench" {
			return true
		}
	}
	return false
}

func (h *Hub) enqueue(id int64) {
	select {
	case h.queue <- id:
	default:
		h.Log.Printf("decision queue full; finding %d waits for the next round", id)
	}
}

// watchOffline opens an "offline" finding for machines that stopped reporting.
func (h *Hub) watchOffline(ctx context.Context) {
	ms, err := h.DB.Machines(ctx)
	if err != nil {
		return
	}
	nowT := time.Now().Unix()
	for _, m := range ms {
		if m.LastSeen == 0 || m.Live {
			continue // the USB stick leaves when the PC is turned off
		}
		late := nowT - m.LastSeen
		if late <= int64(3*max(m.IntervalS, 10)+60) {
			continue
		}
		open, _ := h.DB.OpenFindings(ctx, m.ID)
		if slices.ContainsFunc(open, func(f db.Finding) bool { return f.Check == "offline" }) {
			continue
		}
		f := report.Finding{Key: "offline", Check: "offline", Severity: report.Crit,
			Summary: m.Name + " stopped reporting", Evidence: fmt.Sprintf("last report %s ago", (time.Duration(late) * time.Second).String())}
		id, err := h.DB.AddFinding(ctx, m.ID, f, nowT)
		if err != nil {
			continue
		}
		h.DB.Decide(ctx, id, "rule", brain.Watch, "Nothing to look at until it's back.", "", report.Crit)
		h.event(ctx, db.Event{Machine: m.Name, Kind: "offline", Text: f.Summary + " (" + f.Evidence + ")"})
		h.notify(ctx, m.Name+" stopped reporting", f.Evidence+". It may be off, or its network is down.", 4)
	}
}

// ---- jobs ----

func (h *Hub) poke(machine string) {
	h.mu.Lock()
	ch := h.pokes[machine]
	h.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// WaitJobs is the agent's long poll.
func (h *Hub) WaitJobs(ctx context.Context, m *db.Machine, wait time.Duration) []report.Job {
	h.mu.Lock()
	ch := h.pokes[m.ID]
	if ch == nil {
		ch = make(chan struct{}, 1)
		h.pokes[m.ID] = ch
	}
	h.mu.Unlock()
	deadline := time.After(wait)
	for {
		js, err := h.DB.TakeJobs(ctx, m.ID)
		if err == nil && len(js) > 0 {
			var out []report.Job
			for _, j := range js {
				out = append(out, report.Job{ID: j.ID, Action: j.Action, Target: j.Target})
			}
			return out
		}
		select {
		case <-ctx.Done():
			return nil
		case <-deadline:
			return nil
		case <-ch:
		}
	}
}

// allows says whether the machine advertised this action and target.
func allows(m *db.Machine, action, target string) (report.Action, bool) {
	for _, a := range m.Actions {
		if a.Name != action {
			continue
		}
		if len(a.Targets) == 0 {
			return a, target == ""
		}
		return a, slices.Contains(a.Targets, target)
	}
	return report.Action{}, false
}

// Queue puts a job on a machine's list. Changing jobs need a proposal
// Wizard approved, or Wizard pressing the button directly (by "wizard").
func (h *Hub) Queue(ctx context.Context, m *db.Machine, action, target, proposal, by string) (db.Job, error) {
	a, ok := allows(m, action, target)
	if !ok {
		if target != "" {
			return db.Job{}, fmt.Errorf("%s can't run %s on %s: it isn't on that machine's list (its agent.yaml)", m.Name, action, target)
		}
		return db.Job{}, fmt.Errorf("%s can't run %s: it isn't on that machine's list (its agent.yaml)", m.Name, action)
	}
	if a.Changes && m.Live {
		return db.Job{}, fmt.Errorf("%s was booted from the USB stick, which only looks", m.Name)
	}
	j := db.Job{ID: NewID("j_"), Machine: m.ID, Action: action, Target: target, Look: !a.Changes, Proposal: proposal, By: by}
	if err := h.DB.AddJob(ctx, j); err != nil {
		return db.Job{}, err
	}
	h.poke(m.ID)
	return j, nil
}

// Look runs a look and waits for its answer (for the chat model).
func (h *Hub) Look(ctx context.Context, machine, action, target string) (string, error) {
	return h.look(ctx, machine, action, target, "chat")
}

func (h *Hub) look(ctx context.Context, machine, action, target, by string) (string, error) {
	if !agentd.Looks[action] {
		return "", fmt.Errorf("%s isn't a look; use propose_fix for changes", action)
	}
	m, err := h.DB.Machine(ctx, machine)
	if err != nil {
		return "", fmt.Errorf("no machine called %s", machine)
	}
	ch := make(chan report.Result, 1)
	j, err := h.Queue(ctx, m, action, target, "", by)
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	h.waiting[j.ID] = ch
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.waiting, j.ID)
		h.mu.Unlock()
	}()
	wait := 90 * time.Second
	if action == agentd.RunBenchmark {
		wait = 3 * time.Minute
	}
	select {
	case r := <-ch:
		if !r.OK {
			return r.Output, fmt.Errorf("%s", r.Err)
		}
		return r.Output, nil
	case <-time.After(wait):
		return "", fmt.Errorf("%s didn't answer in %s (it may be offline)", m.Name, wait)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Result files a job's outcome.
func (h *Hub) Result(ctx context.Context, m *db.Machine, r report.Result) {
	j, err := h.DB.FinishJob(ctx, m.ID, r)
	if err != nil {
		return // unknown or already answered
	}
	h.mu.Lock()
	ch := h.waiting[j.ID]
	h.mu.Unlock()
	if ch != nil {
		select {
		case ch <- r:
		default:
		}
	}
	if j.Look {
		return
	}
	what := strings.TrimSpace(j.Action + " " + j.Target)
	if j.Proposal != "" {
		to := "done"
		if !r.OK {
			to = "failed"
		}
		h.DB.SetProposal(ctx, j.Proposal, "approved", to, "")
		if p, err := h.DB.Proposal(ctx, j.Proposal); err == nil && p.Incident > 0 {
			line := "Ran " + what + ": " + firstNonEmpty(r.Err, r.Output, "ok")
			h.DB.AddMessage(ctx, p.Incident, "note", trim(line, 2000), "")
		}
	}
	if r.OK {
		h.event(ctx, db.Event{Machine: m.Name, Kind: "fix", Timeline: true,
			Text: fmt.Sprintf("%s: ran %s (%s). %s", m.Name, what, byWho(j.By), trim(r.Output, 400)),
			Data: map[string]any{"action": j.Action, "target": j.Target, "by": j.By, "ok": true}})
	} else {
		h.event(ctx, db.Event{Machine: m.Name, Kind: "fix", Text: fmt.Sprintf("%s: %s failed: %s", m.Name, what, r.Err),
			Data: map[string]any{"action": j.Action, "target": j.Target, "by": j.By, "ok": false}})
		h.notify(ctx, "Fix failed on "+m.Name, what+": "+r.Err, 4)
	}
}

func byWho(by string) string {
	switch by {
	case "auto":
		return "automatic, on this machine's auto-fix list"
	case "wizard":
		return "Wizard pressed it"
	case "hermes":
		return "Wizard said Yes to Hermes Studio's proposal"
	}
	return "Wizard said Yes to " + by + "'s proposal"
}

// Answer is Wizard's Yes or No on a proposal.
func (h *Hub) Answer(ctx context.Context, id string, yes bool) error {
	p, err := h.DB.Proposal(ctx, id)
	if err != nil {
		return fmt.Errorf("no such fix waiting")
	}
	if p.Status != "waiting" {
		return fmt.Errorf("that fix is already %s", p.Status)
	}
	m, err := h.DB.Machine(ctx, p.Machine)
	if err != nil {
		return fmt.Errorf("that machine is gone")
	}
	if !yes {
		if err := h.DB.SetProposal(ctx, id, "waiting", "refused", ""); err != nil {
			return err
		}
		h.event(ctx, db.Event{Machine: m.Name, Kind: "decision", Text: fmt.Sprintf("Wizard said No to %s %s (%s's idea: %s)", p.Action, p.Target, p.By, p.Why),
			Data: map[string]any{"proposal": id, "answer": "no"}})
		return nil
	}
	j, err := h.Queue(ctx, m, p.Action, p.Target, p.ID, p.By)
	if err != nil {
		h.DB.SetProposal(ctx, id, "waiting", "failed", "")
		return err
	}
	return h.DB.SetProposal(ctx, id, "waiting", "approved", j.ID)
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func (h *Hub) event(ctx context.Context, e db.Event) {
	if err := h.DB.AddEvent(ctx, e); err != nil {
		h.Log.Printf("event: %v", err)
	}
}
