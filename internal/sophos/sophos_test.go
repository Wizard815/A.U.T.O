package sophos

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wizard815/auto/internal/report"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func probeOf(t *testing.T, f *Fake, srv *httptest.Server, mod func(*Config)) *Prober {
	t.Helper()
	c := Config{Name: "fellaswall", URL: srv.URL, User: f.User, PasswordEnv: "PW", SNMP: &SNMPConfig{Host: "fake"}}
	if mod != nil {
		mod(&c)
	}
	return &Prober{Cfg: c, Getenv: env(map[string]string{"PW": f.Password}), HTTP: srv.Client(), Dial: f.SNMP}
}

func keys(p report.Plugin) map[string]report.Finding {
	out := map[string]report.Finding{}
	for _, f := range p.Problems {
		out[f.Key] = f
	}
	return out
}

func TestSophos_HealthyFirewallHasNoProblems(t *testing.T) {
	f := NewFake()
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	r := probeOf(t, f, srv, nil).Look(context.Background())
	if r.Name != "sophos-fellaswall" {
		t.Fatalf("name %q", r.Name)
	}
	if len(r.Problems) != 0 {
		t.Fatalf("healthy fake has problems: %+v", r.Problems)
	}
	for _, m := range []string{"up", "api_up", "snmp_up", "wan_port10_up", "mem_pct", "services_running", "vpn_up", "licence_days_base_firewall"} {
		if _, ok := r.Metrics[m]; !ok {
			t.Errorf("metric %s missing: %v", m, r.Metrics)
		}
	}
	if r.Metrics["wan_port10_up"] != 1 {
		t.Errorf("WAN should be up")
	}
	if f.Sets != 0 {
		t.Fatalf("the watch sent %d writes", f.Sets)
	}
}

func TestSophos_FindsWANServiceVPNAndBackupProblems(t *testing.T) {
	f := NewFake()
	f.WANDown, f.MemPct, f.Backup = true, 95, "Never"
	f.Services["ips"], f.Services["dns"] = 5, 1
	f.Tunnels[0].Status = 0
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	k := keys(probeOf(t, f, srv, nil).Look(context.Background()))
	for key, sev := range map[string]string{"wan:port10": report.Crit, "service:ips": report.Crit, "service:dns": report.Crit,
		"vpn:home-to-cabin": report.Warn, "mem": report.Warn, "backup": report.Info} {
		if k[key].Severity != sev {
			t.Errorf("%s: got %+v, want %s", key, k[key], sev)
		}
	}
	if _, ok := k["service:pop3"]; ok {
		t.Error("a stopped service nobody needs isn't a problem")
	}
	if !strings.HasPrefix(k["wan:port10"].Summary, "fellaswall: ") {
		t.Errorf("summary should name the firewall: %q", k["wan:port10"].Summary)
	}
}

func TestSophos_APIOnlyAndWrongPassword(t *testing.T) {
	f := NewFake()
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	p := probeOf(t, f, srv, func(c *Config) { c.SNMP = nil })
	p.Getenv = env(map[string]string{"PW": "wrong"})
	r := p.Look(context.Background())
	k := keys(r)
	if k["down"].Severity != report.Crit || !strings.Contains(k["down"].Evidence, "refused the API user or password") {
		t.Fatalf("want a plain 'down' with the reason, got %+v", r.Problems)
	}
	if strings.Contains(k["down"].Evidence, "wrong") {
		t.Fatal("the password leaked into the evidence")
	}
	// API only, right password, WAN down: the API's state is used.
	p.Getenv = env(map[string]string{"PW": f.Password})
	f.Set(func(f *Fake) { f.WANDown = true })
	if keys(p.Look(context.Background()))["wan:port10"].Severity != report.Crit {
		t.Fatal("API-only should still see the WAN port off")
	}
}

func TestSophos_ReadsOnlyAllowedTags(t *testing.T) {
	a := &API{URL: "https://example.invalid"}
	if _, _, err := a.Get(context.Background(), "FirewallRule"); err == nil {
		t.Fatal("a tag off the read list must be refused before any request")
	}
}

func TestSophos_TLSPinRefusesOtherCert(t *testing.T) {
	f := NewFake()
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	if got, _, err := Fingerprint(context.Background(), srv.Listener.Addr().String()); err != nil || got != hex.EncodeToString(sum[:]) {
		t.Fatalf("sophos-pin gave %q, %v", got, err)
	}
	good := Config{Name: "x", TLSSHA256: hex.EncodeToString(sum[:])}
	hc, err := good.HTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	api := &API{URL: srv.URL, User: f.User, Password: f.Password, HTTP: hc}
	if _, _, err := api.Get(context.Background(), "Interface"); err != nil {
		t.Fatalf("pinned cert refused: %v", err)
	}
	bad := Config{Name: "x", TLSSHA256: strings.Repeat("ab", 32)}
	hc, _ = bad.HTTPClient()
	api.HTTP = hc
	if _, _, err := api.Get(context.Background(), "Interface"); err == nil || !strings.Contains(err.Error(), "certificate changed") {
		t.Fatalf("wrong pin must fail plainly, got %v", err)
	}
}

func TestSophos_ConfigCheck(t *testing.T) {
	c := Config{Name: "Bad Name", URL: "http://fw:4444"}
	p := strings.Join(c.Check(), "\n")
	for _, want := range []string{"lower-case", "https://", "password_env", "tls_sha256"} {
		if !strings.Contains(p, want) {
			t.Errorf("check should mention %s: %s", want, p)
		}
	}
	if len((Config{Name: "fw", SNMP: &SNMPConfig{Host: "fw"}}).Check()) != 0 {
		t.Error("SNMP alone is a valid setup")
	}
	logs := Config{Name: "fw"}
	if len(logs.Check()) != 0 {
		t.Error("logs only is a valid setup")
	}
	if r := (&Prober{Cfg: logs}).Look(context.Background()); len(r.Problems) != 0 || r.Metrics["logs_only"] != 1 {
		t.Errorf("logs only should look clean: %+v", r)
	}
}

func TestSophos_ParseBothLayouts(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	f := NewFake()
	l, ok := Parse(f.Line("ips", "192.168.20.44", now), now)
	if !ok || l.Type != "IDP" || l.Src != "192.168.20.44" || l.Severity != 4 || !l.At.Equal(now) || Kind(l) != KIPS {
		t.Fatalf("new layout: %+v kind %s", l, Kind(l))
	}
	old := `device="SFW" date=2026-12-12 time=11:00:00 timezone="UTC" device_name="XG125" device_id=S1 log_id=010101600001 log_type="Firewall" log_component="Firewall Rule" log_subtype="Denied" status="Deny" priority=Information src_ip=10.0.0.9 dst_ip=1.1.1.1`
	l, ok = Parse(old, now)
	if !ok || l.Severity != 6 || l.Src != "10.0.0.9" || Kind(l) != KDenied {
		t.Fatalf("old layout: %+v kind %s", l, Kind(l))
	}
	if _, ok := Parse("Dec 12 sshd[1]: Accepted publickey", now); ok {
		t.Fatal("a non-Sophos line must not parse")
	}
	for kind, want := range map[string]string{"allowed": KAllowed, "denied": KDenied, "atp": KATP, "login_failed": KLoginFailed,
		"admin_login": KAdminLogin, "gateway_down": KGateway, "vpn_down": KVPN, "health": KHealth} {
		l, _ := Parse(f.Line(kind, "192.168.20.44", now), now)
		if Kind(l) != want {
			t.Errorf("%s: kind %s, want %s", kind, Kind(l), want)
		}
	}
}

func TestSophos_LogFindings(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	f := NewFake()
	w := NewWatch("fellaswall", Limits{DenyBurst: 50}, now)
	feed := func(kind, src string, n int) {
		for i := 0; i < n; i++ {
			l, _ := Parse(f.Line(kind, src, now), now)
			w.Add(l, now)
		}
	}
	feed("allowed", "192.168.20.44", 1000)
	feed("denied", "203.0.113.9", 900) // the internet knocking: just counted
	if fs := w.Findings(now); len(fs) != 0 {
		t.Fatalf("normal traffic raised %+v", fs)
	}
	feed("gateway_down", "", 1)
	feed("atp", "192.168.20.44", 2)
	feed("ips", "192.168.20.44", 1)
	feed("ips", "45.95.1.1", 30) // inbound: counted only
	feed("denied", "192.168.20.61", 60)
	feed("login_failed", "45.95.1.2", 6)
	feed("admin_login", "192.168.20.10", 1)
	feed("vpn_down", "", 1)
	feed("health", "", 1)
	got := map[string]string{}
	for _, f := range w.Findings(now) {
		got[strings.TrimPrefix(f.Key, "sophos:fellaswall:")] = f.Severity
	}
	want := map[string]string{"gateway:WAN_GW": report.Crit, "threat:192.168.20.44": report.Crit, "ips:192.168.20.44": report.Warn,
		"denies:192.168.20.61": report.Warn, "logins:45.95.1.2": report.Crit, "admin:192.168.20.10": report.Info,
		"vpn:home-to-cabin": report.Warn, "log:disk": report.Warn}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s: got %q want %q (all: %v)", k, got[k], sev, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("extra findings: %v", got)
	}
	// Recovery and time passing clear them.
	feed("gateway_up", "", 1)
	later := now.Add(2 * time.Hour)
	w.Add(Line{Type: "Firewall", Component: "Firewall Rule", Subtype: "Allowed"}, later)
	for _, f := range w.Findings(later) {
		if !strings.Contains(f.Key, "vpn:") {
			t.Errorf("still open after 2h: %s", f.Key)
		}
	}
	counts, notable, _ := w.Drain()
	if counts[KAllowed] != 1001 || counts[KDenied] != 960 || counts[KIPS] != 31 {
		t.Errorf("counts %v", counts)
	}
	for _, l := range notable {
		if k := Kind(l); k == KAllowed || k == KDenied {
			t.Fatalf("plain traffic must not go to Overseer as lines: %+v", l)
		}
	}
}

func TestSophos_SilentFirewall(t *testing.T) {
	now := time.Now()
	w := NewWatch("fw", Limits{}, now)
	if len(w.Findings(now.Add(5*time.Minute))) != 0 {
		t.Fatal("too early to call it silent")
	}
	fs := w.Findings(now.Add(11 * time.Minute))
	if len(fs) != 1 || fs[0].Key != "sophos:fw:silent" {
		t.Fatalf("want silent, got %+v", fs)
	}
}

func TestSophos_WANFoundByIfNameToo(t *testing.T) {
	f := NewFake()
	f.WANDown = true
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	p := probeOf(t, f, srv, func(c *Config) { c.URL = ""; c.WAN = []string{"Port10"} })
	p.Dial = func() (SNMP, error) {
		s, _ := f.SNMP()
		m := s.(MapSNMP)
		for k, v := range m {
			if idx, ok := strings.CutPrefix(k, oidIfDescr+"."); ok {
				m[oidIfName+"."+idx] = v
				m[k] = "Intel 82574L " + str(v) // a long description, the port name only in ifName
			}
		}
		return m, nil
	}
	if k := keys(p.Look(context.Background())); k["wan:port10"].Severity != report.Crit {
		t.Fatalf("WAN by ifName not found: %+v", k)
	}
}
