package sophos

import (
	"testing"
	"time"
)

func FuzzSophos_Parse(f *testing.F) {
	fk := NewFake()
	now := time.Now()
	for _, k := range []string{"allowed", "denied", "ips", "atp", "login_failed", "admin_login", "gateway_down", "vpn_down", "health"} {
		f.Add(fk.Line(k, "192.168.20.44", now))
	}
	f.Add(`log_type="x\"y" message="a=b c=\"d\"" src_ip=`)
	f.Add(`log_type= log_component="" severity=99 priority=-1`)
	f.Add("log_type=\"Firewall\"\x00\xff message=\"\xc3\x28\"")
	f.Fuzz(func(t *testing.T, s string) {
		w := NewWatch("fw", Limits{}, now)
		l, ok := Parse(s, now)
		if !ok {
			return
		}
		if l.Severity < 0 || l.Severity > 7 {
			t.Fatalf("severity %d", l.Severity)
		}
		w.Add(l, now)
		w.Findings(now.Add(time.Hour))
		w.Drain()
	})
}
