package hub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/hub/brain"
	"github.com/wizard815/auto/internal/hub/db"
	"github.com/wizard815/auto/internal/report"
)

// Layers, cheapest first. The page shows how many problems each settled.
const (
	LayerRule   = "rule"   // plain code: info notes, failing drives, offline
	LayerMemory = "memory" // the same problem was decided this week
	LayerDecide = "decide" // the small decision model
	LayerChat   = "chat"   // the chat model, for the hard ones
	LayerHermes = "hermes" // Hermes Studio, through /mcp
)

func (h *Hub) decider(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-h.queue:
			h.decide(ctx, id)
		}
	}
}

// fixesFor is what a finding suggests that the machine actually allows.
func fixesFor(m *db.Machine, f db.Finding) []report.Fix {
	var out []report.Fix
	if firewallFinding(f.Check, f.Key) {
		return nil // firewalls are look-only: nothing on the watching machine fixes them
	}
	for _, fx := range f.Fixes {
		if agentd.Looks[fx.Action] {
			continue
		}
		if _, ok := allows(m, fx.Action, fx.Target); ok {
			out = append(out, fx)
		}
	}
	return out
}

func (h *Hub) decide(ctx context.Context, id int64) {
	f, err := h.DB.Finding(ctx, id)
	if err != nil || f.Status != "open" {
		return
	}
	m, err := h.DB.Machine(ctx, f.Machine)
	if err != nil {
		return
	}
	rf := report.Finding{Key: f.Key, Check: f.Check, Severity: f.Severity, Summary: f.Summary, Evidence: f.Evidence, Fixes: f.Fixes}
	fixes := fixesFor(m, *f)
	week := time.Now().Add(-7 * 24 * time.Hour).Unix()
	seen := h.DB.CountKey(ctx, m.ID, f.Key, week)

	var layer, model string
	var d brain.Decision
	switch {
	case f.Severity == report.Info:
		layer, d = LayerRule, brain.Decision{Verdict: brain.Watch, Reason: "A note, not a problem."}
	case f.Check == "smart" && f.Severity == report.Crit:
		layer, d = LayerRule, brain.Decision{Verdict: brain.Escalate, Reason: "A drive says it is failing: back it up now."}
	default:
		if last, err := h.DB.LastDecision(ctx, m.ID, f.Key, week); err == nil && last.ID != f.ID && last.DecidedSev == f.Severity {
			if seen >= 3 && last.Verdict == brain.DoFix {
				layer, d = LayerRule, brain.Decision{Verdict: brain.Escalate, Reason: fmt.Sprintf("It came back %d times this week after fixes.", seen)}
			} else if last.Verdict != brain.Escalate {
				layer, d = LayerMemory, brain.Decision{Verdict: last.Verdict, Reason: "Same as last time: " + last.Reason}
				if last.Verdict == brain.DoFix {
					d.Fix = lastFix(last, fixes)
					if d.Fix.Action == "" {
						d = brain.Decision{}
						layer = ""
					}
				}
			}
		}
		if layer == "" {
			c := brain.Case{Machine: m.Name, Platform: m.Snapshot.Host.Platform, Note: m.Note, Finding: rf, Seen7d: seen, Fixes: fixes}
			if last, err := h.DB.LastDecision(ctx, m.ID, f.Key, week); err == nil && last.ID != f.ID {
				c.LastTime = last.Verdict + " (" + last.Reason + ")"
			}
			dd, err := h.Brain.Triage(ctx, c)
			if errors.Is(err, brain.ErrModelsOff) {
				layer, d = LayerRule, brain.Decision{Verdict: brain.Escalate, Reason: "Model calls are switched off, so this one is yours."}
			} else if err != nil {
				layer, d = LayerRule, brain.Decision{Verdict: brain.Escalate, Reason: "The decision model isn't answering (" + trim(err.Error(), 160) + ")."}
			} else {
				layer, d, model = LayerDecide, dd, dd.Model
			}
		}
	}
	h.apply(ctx, m, f, layer, model, d)
}

// firewallFinding is a problem about a Sophos firewall: from its syslog
// (check "firewall") or from the agent's watch (plugin sophos-<name>).
func firewallFinding(check, key string) bool {
	return check == "firewall" || strings.HasPrefix(key, "plugin:sophos-")
}

// lastFix finds the fix a remembered decision used, if still allowed.
func lastFix(last *db.Finding, fixes []report.Fix) report.Fix {
	for _, fx := range fixes {
		if strings.Contains(last.Reason, fx.Action) {
			return fx
		}
	}
	if len(fixes) == 1 {
		return fixes[0]
	}
	return report.Fix{}
}

func (h *Hub) apply(ctx context.Context, m *db.Machine, f *db.Finding, layer, model string, d brain.Decision) {
	reason := d.Reason
	if d.Verdict == brain.DoFix {
		reason = strings.TrimSpace(d.Fix.Action+" "+d.Fix.Target) + ": " + reason
	}
	h.DB.Decide(ctx, f.ID, layer, d.Verdict, reason, model, f.Severity)
	h.event(ctx, db.Event{Machine: m.Name, Kind: "decision",
		Text: fmt.Sprintf("%s: %s (%s). %s Decided by %s: %s. %s", m.Name, f.Summary, f.Severity, f.Evidence, layerName(layer, model), d.Verdict, reason),
		Data: map[string]any{"key": f.Key, "check": f.Check, "severity": f.Severity, "layer": layer, "model": model, "verdict": d.Verdict, "confidence": d.Confidence}})

	switch d.Verdict {
	case brain.DoFix:
		if slices.Contains(m.AutoFix, d.Fix.Action) {
			if _, err := h.Queue(ctx, m, d.Fix.Action, d.Fix.Target, "", "auto"); err == nil {
				return
			}
		}
		p, isNew, err := h.DB.AddProposal(ctx, db.Proposal{ID: NewID("p_"), Machine: m.ID, Finding: f.ID, Action: d.Fix.Action, Target: d.Fix.Target, Why: f.Summary + ". " + d.Reason, By: layer})
		if err == nil && isNew {
			h.notify(ctx, "Fix waiting on "+m.Name, fmt.Sprintf("%s. Suggested: %s %s. Open A.U.T.O to say Yes.", f.Summary, p.Action, p.Target), 3)
		}
	case brain.Escalate:
		h.openIncident(ctx, m, f, d.Reason)
	default:
		if f.Severity == report.Crit {
			h.notify(ctx, m.Name+": "+f.Summary, f.Evidence, 4)
		}
	}
}

func layerName(layer, model string) string {
	switch layer {
	case LayerRule:
		return "a rule"
	case LayerMemory:
		return "memory of last time"
	case LayerHermes:
		return "Hermes Studio"
	}
	if model != "" {
		return model
	}
	return layer
}

func (h *Hub) openIncident(ctx context.Context, m *db.Machine, f *db.Finding, why string) {
	id, ok := h.DB.OpenIncidentFor(ctx, m.ID, f.ID)
	if !ok {
		var err error
		id, err = h.DB.AddIncident(ctx, m.ID, f.ID, m.Name+": "+f.Summary)
		if err != nil {
			return
		}
		h.DB.SetFindingIncident(ctx, f.ID, id)
		h.DB.AddMessage(ctx, id, "note", "Passed to the chat model: "+why, "")
		h.event(ctx, db.Event{Machine: m.Name, Kind: "incident", Timeline: true, Text: fmt.Sprintf("%s: %s. %s %s", m.Name, f.Summary, f.Evidence, why),
			Data: map[string]any{"incident": id, "key": f.Key, "severity": f.Severity}})
		h.notify(ctx, "Problem on "+m.Name, f.Summary+". A.U.T.O is looking into it.", 4)
	}
	go h.investigate(context.WithoutCancel(ctx), id)
}

// investigate has the chat model take a turn on an incident.
func (h *Hub) investigate(ctx context.Context, id int64) {
	if !h.ModelCallsOn() {
		h.DB.AddMessage(ctx, id, "note", "Model calls are switched off, so A.U.T.O didn't look into this. Turn them on to let it.", "")
		return
	}
	h.mu.Lock()
	if h.busy[id] {
		h.mu.Unlock()
		return
	}
	h.busy[id] = true
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.busy, id)
		h.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	inc, err := h.DB.Incident(ctx, id)
	if err != nil {
		return
	}
	m, err := h.DB.Machine(ctx, inc.Machine)
	if err != nil {
		return
	}
	t := brain.Thread{Incident: id, Machine: m.Name, Note: m.Note}
	if f, err := h.DB.Finding(ctx, inc.Finding); err == nil {
		t.Problem = fmt.Sprintf("%s (%s, %s)\n%s", f.Summary, f.Severity, f.Key, f.Evidence)
	} else {
		t.Problem = inc.Title
	}
	var fixes []string
	for _, a := range m.Actions {
		if a.Changes {
			fixes = append(fixes, strings.TrimSpace(a.Name+" "+strings.Join(a.Targets, ", ")))
		}
	}
	t.Fixes = "none"
	if len(fixes) > 0 {
		t.Fixes = "- " + strings.Join(fixes, "\n- ")
	}
	if f, err := h.DB.Finding(ctx, inc.Finding); err == nil && firewallFinding(f.Check, f.Key) {
		t.Fixes = "none: this is the house firewall, which A.U.T.O only watches. Explain what to check on the firewall's web console instead."
	}
	for _, msg := range inc.Messages {
		if msg.Role != "tool" {
			t.Said = append(t.Said, brain.Said{Role: msg.Role, Content: msg.Content})
		}
	}
	turn, err := h.Brain.Talk(ctx, t, &chatTools{h})
	if err != nil {
		h.DB.AddMessage(ctx, id, "note", "The chat model isn't answering: "+trim(err.Error(), 300), "")
		h.notify(ctx, "A.U.T.O can't think about "+m.Name, "The chat model isn't answering. The problem is on the page.", 4)
		return
	}
	h.DB.AddMessage(ctx, id, "auto", turn.Reply, strings.Join(turn.Calls, "\n"))
	if inc.Finding > 0 {
		if f, err := h.DB.Finding(ctx, inc.Finding); err == nil && f.Layer != LayerChat {
			h.DB.Decide(ctx, f.ID, LayerChat, f.Verdict, f.Reason, turn.Model, f.Severity)
		}
	}
	h.event(ctx, db.Event{Machine: m.Name, Kind: "diagnosis", Text: fmt.Sprintf("%s: %s\n%s", m.Name, t.Problem, turn.Reply),
		Data: map[string]any{"incident": id, "model": turn.Model, "calls": turn.Calls}})
}

// Say adds Wizard's message to an incident and has the chat model answer.
func (h *Hub) Say(ctx context.Context, id int64, text string) error {
	inc, err := h.DB.Incident(ctx, id)
	if err != nil {
		return fmt.Errorf("no such problem")
	}
	if inc.Status != "open" {
		return fmt.Errorf("that problem is closed")
	}
	if err := h.DB.AddMessage(ctx, id, "wizard", trim(text, 4000), ""); err != nil {
		return err
	}
	go h.investigate(context.WithoutCancel(ctx), id)
	return nil
}

func (h *Hub) Busy(id int64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.busy[id]
}

// chatTools are the chat model's tools.
type chatTools struct{ h *Hub }

func (c *chatTools) MachineStatus(ctx context.Context, machine string) (string, error) {
	m, err := c.h.DB.Machine(ctx, machine)
	if err != nil {
		return "", fmt.Errorf("no machine called %s", machine)
	}
	return Describe(m), nil
}

func (c *chatTools) History(ctx context.Context, machine string) (string, error) {
	m, err := c.h.DB.Machine(ctx, machine)
	if err != nil {
		return "", fmt.Errorf("no machine called %s", machine)
	}
	fs, _ := c.h.DB.RecentFindings(ctx, m.ID, time.Now().AddDate(0, 0, -30).Unix(), 40)
	js, _ := c.h.DB.Jobs(ctx, m.ID, 20)
	var b strings.Builder
	b.WriteString("Problems, newest first:\n")
	for _, f := range fs {
		fmt.Fprintf(&b, "- %s %s: %s [%s, %s by %s] seen %d times\n", time.Unix(f.LastSeen, 0).UTC().Format("2006-01-02 15:04"), f.Severity, f.Summary, f.Status, f.Verdict, f.Layer, f.Streak)
	}
	b.WriteString("Jobs, newest first:\n")
	for _, j := range js {
		fmt.Fprintf(&b, "- %s %s %s: %s %s\n", time.Unix(j.Created, 0).UTC().Format("2006-01-02 15:04"), j.Action, j.Target, j.Status, trim(firstNonEmpty(j.Err, j.Output), 200))
	}
	return b.String(), nil
}

func (c *chatTools) Look(ctx context.Context, machine, action, target string) (string, error) {
	return c.h.Look(ctx, machine, action, target)
}

func (c *chatTools) PastIncidents(ctx context.Context, q string) (string, error) {
	return c.h.Set.Overseer.Search(ctx, q)
}

func (c *chatTools) Propose(ctx context.Context, machine string, incident int64, action, target, why string) (string, error) {
	return c.h.Propose(ctx, machine, incident, action, target, why, LayerChat)
}

// Propose offers Wizard a fix from the machine's own list. It never runs
// anything: the proposal waits for Wizard's Yes on the page.
func (h *Hub) Propose(ctx context.Context, machine string, incident int64, action, target, why, by string) (string, error) {
	p, err := h.proposal(ctx, machine, incident, action, target, why, by)
	if err != nil {
		return "", err
	}
	return "Offered to Wizard (" + p.ID + "). It runs only if Wizard presses Yes.", nil
}

// proposal files the offer (or finds the same one already waiting).
func (h *Hub) proposal(ctx context.Context, machine string, incident int64, action, target, why, by string) (db.Proposal, error) {
	m, err := h.DB.Machine(ctx, machine)
	if err != nil {
		return db.Proposal{}, fmt.Errorf("no machine called %s", machine)
	}
	a, ok := allows(m, action, target)
	if !ok || !a.Changes {
		return db.Proposal{}, fmt.Errorf("%s %s isn't a fix on %s's list", action, target, m.Name)
	}
	var finding int64
	if inc, err := h.DB.Incident(ctx, incident); err == nil && inc.Machine == m.ID {
		finding = inc.Finding
		if f, err := h.DB.Finding(ctx, finding); err == nil && firewallFinding(f.Check, f.Key) {
			return db.Proposal{}, fmt.Errorf("the firewall is look-only: A.U.T.O offers no fixes for it; say what to check on its web console instead")
		}
	} else {
		incident = 0
	}
	p, isNew, err := h.DB.AddProposal(ctx, db.Proposal{ID: NewID("p_"), Machine: m.ID, Finding: finding, Incident: incident, Action: action, Target: target, Why: trim(why, 500), By: by})
	if err != nil {
		return db.Proposal{}, err
	}
	if isNew {
		h.notify(ctx, "Fix waiting on "+m.Name, fmt.Sprintf("%s %s: %s", action, target, why), 3)
	}
	return p, nil
}

// Describe is a machine's latest state in a few lines of text.
func Describe(m *db.Machine) string {
	s := m.Snapshot
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s, %s %s, up %s, last report %s ago\n", m.Name, s.Host.Platform, s.Host.Model, s.Host.Arch,
		(time.Duration(s.Host.UptimeS) * time.Second).Round(time.Minute), time.Since(time.Unix(m.LastSeen, 0)).Round(time.Second))
	fmt.Fprintf(&b, "CPU %s: %.0f%% busy, load %.1f/%.1f/%.1f on %d threads\n", s.CPU.Model, s.CPU.UsedPct, s.CPU.Load1, s.CPU.Load5, s.CPU.Load15, s.CPU.Threads)
	fmt.Fprintf(&b, "Memory %.0f%% of %d MB, swap %.0f%% of %d MB\n", s.Mem.UsedPct, s.Mem.TotalMB, s.Mem.SwapUsedPct, s.Mem.SwapTotalMB)
	for _, d := range s.Disks {
		fmt.Fprintf(&b, "Disk %s (%s %s): %.0f%% of %.0f GB, inodes %.0f%%\n", d.Mount, d.Device, d.FS, d.UsedPct, d.TotalGB, d.InodesUsedPct)
	}
	for _, t := range s.Temps {
		fmt.Fprintf(&b, "Temp %s: %.0f °C\n", t.Sensor, t.C)
	}
	for _, d := range s.SMART {
		fmt.Fprintf(&b, "Drive %s %s: passed=%v reallocated=%d pending=%d hours=%d wear=%d%% %s\n", d.Device, d.Model, d.Passed, d.Reallocated, d.Pending, d.PowerOnH, d.WearPct, d.Err)
	}
	if len(s.Failed) > 0 {
		fmt.Fprintf(&b, "Failed services: %s\n", strings.Join(s.Failed, ", "))
	}
	for _, c := range s.Containers {
		if c.State != "running" || c.Health == "unhealthy" {
			fmt.Fprintf(&b, "Container %s: %s %s exit %d\n", c.Name, c.State, c.Health, c.ExitCode)
		}
	}
	if s.Bench != nil {
		fmt.Fprintf(&b, "Benchmark %s: CPU %.0f (all cores), memory %.0f MB/s, disk write %.0f MB/s, read %.0f MB/s\n", s.Bench.At.Format("2006-01-02"), s.Bench.CPUAllScore, s.Bench.MemMBs, s.Bench.DiskWriteMB, s.Bench.DiskReadMB)
	}
	if len(s.Errors) > 0 {
		fmt.Fprintf(&b, "Checks that failed: %s\n", strings.Join(s.Errors, "; "))
	}
	return b.String()
}
