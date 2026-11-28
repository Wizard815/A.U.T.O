package brain

import (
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
