package hub

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/gateway"
	"github.com/wizard815/auto/internal/hub/db"
)

// The run gateway (docs/gateway.md): T.I.T.A.N's A.U.T.O section, Hermes
// or a script start runs here with their own key. Reads and looks run
// straight away. A fix is a proposal like any other: it waits for Wizard's
// Yes, on this page or, for a key with the approve scope, from the caller.

// GatewayBackend is A.U.T.O's side of the gateway.
type GatewayBackend struct {
	H *Hub
	// Poll is how often a waiting fix checks its proposal (default 1 s).
	Poll time.Duration
}

var (
	argMachine = gateway.Arg{Name: "machine", Title: "machine name or id", Required: true}
	argTarget  = gateway.Arg{Name: "target", Title: "service or container, if the action takes one"}
)

func (b *GatewayBackend) Ops(c gateway.Caller) []gateway.Op {
	return []gateway.Op{
		{Name: "fleet", Title: "Every machine: up or down, CPU, memory, disk, heat, open problems"},
		{Name: "problems", Title: "Open problems worst first, and fixes waiting for Wizard"},
		{Name: "machine", Title: "One machine in detail, with the actions on its list", Args: []gateway.Arg{argMachine}},
		{Name: "history", Title: "A machine's problems and jobs over 30 days", Args: []gateway.Arg{argMachine}},
		{Name: "look", Title: "Run a look (recheck, collect_logs, run_benchmark) and wait for it",
			Args: []gateway.Arg{argMachine, {Name: "action", Title: "recheck, collect_logs or run_benchmark", Required: true}, argTarget}},
		{Name: "fix", Title: "Offer Wizard a fix from the machine's own list; it runs after the Yes", Changes: true,
			Args: []gateway.Arg{argMachine, {Name: "action", Title: "a changing action on that machine's list", Required: true}, argTarget,
				{Name: "why", Title: "a sentence for Wizard", Required: true}}},
	}
}

func (b *GatewayBackend) Check(ctx context.Context, c gateway.Caller, req gateway.Request) error {
	name := req.Args["machine"]
	if name == "" {
		return nil
	}
	m, err := b.H.DB.Machine(ctx, name)
	if err != nil {
		return gateway.BadArgs("no machine called %s", name)
	}
	act, target := req.Args["action"], req.Args["target"]
	switch req.Op {
	case "look":
		if !agentd.Looks[act] {
			return gateway.NotAllowed("%s isn't a look; offer it with the fix op", act)
		}
		if _, ok := allows(m, act, target); !ok {
			return gateway.NotAllowed("%s can't run %s %s: it isn't on that machine's list", m.Name, act, target)
		}
	case "fix":
		a, ok := allows(m, act, target)
		if !ok || !a.Changes {
			return gateway.NotAllowed("%s %s isn't a fix on %s's list", act, target, m.Name)
		}
		if m.Live {
			return gateway.NotAllowed("%s was booted from the USB stick, which only looks", m.Name)
		}
	}
	return nil
}

func (b *GatewayBackend) Do(ctx context.Context, c gateway.Caller, r *gateway.Run) (string, error) {
	t := &chatTools{b.H}
	a := r.Args
	switch r.Op {
	case "fleet":
		return b.H.fleetText(ctx), nil
	case "problems":
		return b.H.problemsText(ctx), nil
	case "machine":
		out, err := t.MachineStatus(ctx, a["machine"])
		if err != nil {
			return "", err
		}
		m, err := b.H.DB.Machine(ctx, a["machine"])
		if err != nil {
			return out, nil
		}
		for _, x := range m.Actions {
			if x.Changes {
				out += strings.TrimRight("Fix on its list: "+x.Name+" "+strings.Join(x.Targets, ", "), " ") + "\n"
			}
		}
		return out, nil
	case "history":
		return t.History(ctx, a["machine"])
	case "look":
		r.Progress("Asked " + a["machine"] + " to " + strings.TrimSpace(a["action"]+" "+a["target"]))
		lctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		return b.H.look(lctx, a["machine"], a["action"], a["target"], c.Name)
	case "fix":
		return b.fix(ctx, c, r)
	}
	return "", gateway.NotAllowed("no op %s", r.Op)
}

func (b *GatewayBackend) fix(ctx context.Context, c gateway.Caller, r *gateway.Run) (string, error) {
	a := r.Args
	why := a["why"]
	if r.By != "" {
		why = fmt.Sprintf("From %s (%s): %s", c.Name, r.By, why)
	} else {
		why = fmt.Sprintf("From %s: %s", c.Name, why)
	}
	p, err := b.H.proposal(ctx, a["machine"], 0, a["action"], a["target"], why, c.Name)
	if err != nil {
		return "", gateway.NotAllowed("%s", err.Error())
	}
	m, _ := b.H.DB.Machine(ctx, p.Machine)
	mname := a["machine"]
	if m != nil {
		mname = m.Name
	}
	what := strings.TrimSpace(p.Action + " " + p.Target)
	where := strings.TrimRight(firstNonEmpty(b.H.Set.LANURL, b.H.Set.PublicURL), "/")
	if where != "" {
		where += "/"
	}
	r.Wait(gateway.Approval{ID: p.ID, Text: fmt.Sprintf("Run %s on %s. Why: %s", what, mname, p.Why), Where: where})
	poll := b.Poll
	if poll <= 0 {
		poll = time.Second
	}
	tick := time.NewTicker(poll)
	defer tick.Stop()
	resumed := false
	for {
		select {
		case <-ctx.Done():
			// Stopping the run takes the offer back if nobody answered it yet.
			b.H.DB.SetProposal(context.Background(), p.ID, "waiting", "withdrawn", "")
			return "", ctx.Err()
		case <-tick.C:
		}
		cur, err := b.H.DB.Proposal(ctx, p.ID)
		if err != nil {
			return "", fmt.Errorf("the proposal %s is gone", p.ID)
		}
		switch cur.Status {
		case "waiting":
			continue
		case "refused":
			return "", gateway.Refused("Wizard said No to %s on %s", what, mname)
		case "expired", "withdrawn":
			return "", gateway.Refused("nobody answered %s on %s in time", what, mname)
		case "approved":
			if !resumed {
				r.Resume(true, "wizard")
				r.Progress("Wizard said Yes; " + mname + " is running " + what)
				resumed = true
			}
		case "done", "failed":
			j, err := b.H.DB.Job(ctx, cur.Job)
			if err != nil {
				return "", fmt.Errorf("the job for %s is gone", what)
			}
			if !resumed {
				r.Resume(true, "wizard")
			}
			if cur.Status == "failed" {
				if j.Err == "" {
					j.Err = what + " didn't start (" + mname + " may have dropped it from its list)"
				}
				return j.Output, fmt.Errorf("%s", j.Err)
			}
			return j.Output, nil
		}
	}
}

// Approve is a Yes or No from a caller with the approve scope (T.I.T.A.N's
// A.U.T.O section, signed in as an owner). It goes through Answer, exactly
// like the button on this page.
func (b *GatewayBackend) Approve(ctx context.Context, c gateway.Caller, r *gateway.Run, yes bool, by string) error {
	ap := r.Pending()
	if ap == nil {
		return gateway.BadArgs("that run isn't waiting for a Yes")
	}
	p, err := b.H.DB.Proposal(ctx, ap.ID)
	if err != nil {
		return gateway.BadArgs("that fix is gone")
	}
	if err := b.H.Answer(ctx, p.ID, yes); err != nil {
		return gateway.BadArgs("%s", err.Error())
	}
	answer := "No"
	if yes {
		answer = "Yes"
	}
	m, _ := b.H.DB.Machine(ctx, p.Machine)
	name := p.Machine
	if m != nil {
		name = m.Name
	}
	b.H.event(ctx, db.Event{Machine: name, Kind: "decision",
		Text: fmt.Sprintf("%s for %s %s came through %s (signed in as %s)", answer, p.Action, p.Target, c.Name, by),
		Data: map[string]any{"proposal": p.ID, "answer": strings.ToLower(answer), "via": c.Name, "by": by}})
	return nil
}
