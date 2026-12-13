package sophos

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wizard815/auto/internal/report"
)

// TestSophos_RealSNMPAgent runs the real gosnmp path against a net-snmp
// snmpd serving SFOS values (see docs/sophos.md, "Testing with snmpd").
// Skipped unless SOPHOS_SNMPD=host:port is set.
func TestSophos_RealSNMPAgent(t *testing.T) {
	addr := os.Getenv("SOPHOS_SNMPD")
	if addr == "" {
		t.Skip("SOPHOS_SNMPD not set")
	}
	host, port, _ := strings.Cut(addr, ":")
	var p16 uint16
	for _, c := range port {
		p16 = p16*10 + uint16(c-'0')
	}
	secrets := env(map[string]string{"C": "labcommunity", "A": "authpass12345", "P": "privpass12345", "BAD": "nope-nope-nope"})
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		cfg  SNMPConfig
	}{
		{"v2c", SNMPConfig{Host: host, Port: p16, CommunityEnv: "C"}},
		{"v3", SNMPConfig{Host: host, Port: p16, Version: "3", User: "auto", AuthProto: "SHA256", AuthEnv: "A", PrivProto: "AES", PrivEnv: "P"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := c.cfg
			p := &Prober{Cfg: Config{Name: "fw", SNMP: &cfg, WAN: []string{"lo"}}, Getenv: secrets, Now: func() time.Time { return now }}
			r := p.Look(context.Background())
			k := keys(r)
			want := map[string]string{"mem": report.Warn, "service:ips": report.Crit, "vpn:home-to-cabin": report.Warn, "licence:web_protection": report.Warn}
			for key, sev := range want {
				if k[key].Severity != sev {
					t.Errorf("%s: %+v", key, k[key])
				}
			}
			if len(k) != len(want) {
				t.Errorf("extra problems: %+v", r.Problems)
			}
			if r.Metrics["wan_lo_up"] != 1 || r.Metrics["uptime_h"] != 20 || r.Metrics["services_running"] != 20 {
				t.Errorf("metrics: %v", r.Metrics)
			}
		})
	}
	bad := SNMPConfig{Host: host, Port: p16, Version: "3", User: "auto", AuthProto: "SHA256", AuthEnv: "BAD", PrivProto: "AES", PrivEnv: "P"}
	p := &Prober{Cfg: Config{Name: "fw", SNMP: &bad}, Getenv: secrets}
	k := keys(p.Look(context.Background()))
	if k["down"].Severity != report.Crit || strings.Contains(k["down"].Evidence, "nope-nope") {
		t.Fatalf("wrong v3 password: %+v", k)
	}
}
