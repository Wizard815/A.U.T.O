package brain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wizard815/auto/internal/report"
)

func TestHub_DecisionHeldToTheRules(t *testing.T) {
	b := &Brain{}
	c := Case{Finding: report.Finding{Severity: report.Warn}, Fixes: []report.Fix{{Action: "restart_service", Target: "hermes-agent"}}}
	cases := []struct {
		in   string
		sev  string
		want string
	}{
		{`{"verdict":"fix","fix":"restart_service hermes-agent","confidence":0.9}`, report.Warn, DoFix},
		{`{"verdict":"fix","fix":"restart_service sshd","confidence":0.9}`, report.Warn, Escalate},
		{`{"verdict":"fix","fix":"restart_service hermes-agent","confidence":0.3}`, report.Warn, Escalate},
		{`{"verdict":"ok","confidence":0.99}`, report.Crit, Escalate},
		{`sure thing`, report.Warn, Escalate},
		{`Here you go: {"verdict":"watch","confidence":0.8}`, report.Warn, Watch},
	}
	for _, tc := range cases {
		c.Finding.Severity = tc.sev
		if got := b.check(ParseDecision(tc.in), c); got.Verdict != tc.want {
			t.Errorf("%s (%s): got %s want %s", tc.in, tc.sev, got.Verdict, tc.want)
		}
	}
}

// A finding's decision and a turn A.U.T.O starts by itself wait for room in
// Argos (low); a turn answering Wizard does not.
func TestHub_ArgosPriority(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Argos-App") != "auto" {
			t.Errorf("app header: %q", r.Header.Get("X-Argos-App"))
		}
		got = append(got, r.Header.Get("X-Argos-Priority"))
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"verdict\":\"watch\",\"confidence\":0.9}"}}]}`))
	}))
	defer srv.Close()
	b := &Brain{Models: &Models{URL: srv.URL}, Decide: "d", Chat: "c"}
	ctx := context.Background()
	b.Triage(ctx, Case{Finding: report.Finding{Severity: report.Warn}})
	b.Talk(ctx, Thread{}, nil)
	b.Talk(ctx, Thread{Said: []Said{{Role: "wizard", Content: "why?"}}}, nil)
	if len(got) != 3 || got[0] != "low" || got[1] != "low" || got[2] != "" {
		t.Fatalf("priorities: %q", got)
	}
}

// A thinking model that used all its room on thinking sent no answer: A.U.T.O
// says so and asks the fallback, instead of "nothing to add".
func TestHub_ThinkingModelOutOfRoom(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Model string }
		json.NewDecoder(r.Body).Decode(&body)
		if body.Model == "big" {
			w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":""},"finish_reason":"length"}]}`))
			return
		}
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"Plex stopped; restart it."},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()
	m := &Models{URL: srv.URL}
	if _, err := m.Chat(context.Background(), "big", nil, nil, false); err == nil || !strings.Contains(err.Error(), "ran out of room") {
		t.Fatalf("want an out-of-room error, got %v", err)
	}
	b := &Brain{Models: m, Chat: "big", Fallback: "small"}
	turn, err := b.Talk(context.Background(), Thread{}, nil)
	if err != nil || turn.Model != "small" || !strings.Contains(turn.Reply, "Plex") {
		t.Fatalf("fallback: %+v %v", turn, err)
	}
}
