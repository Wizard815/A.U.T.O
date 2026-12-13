package hub

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/sophos"
)

var fw = netip.MustParseAddr("192.168.20.1")

func TestHub_SyslogFindingsRideOnTheWatchingMachine(t *testing.T) {
	r := newRig(t)
	r.h.Syslog = &Syslog{From: map[netip.Addr]string{fw: "fellaswall"}}
	f := sophos.NewFake()
	a := r.agent("once", &agentd.Config{Sophos: []sophos.Config{{Name: "fellaswall"}}}, func() report.Snapshot { return base("unraid") })
	other := r.agent("once", &agentd.Config{}, func() report.Snapshot { return base("codebox") })

	if r.h.Syslog.Handle(netip.MustParseAddr("192.168.20.99"), f.Line("gateway_down", "", time.Now())) {
		t.Fatal("a line from an address not in AUTO_SYSLOG_FROM was taken")
	}
	r.h.Syslog.Handle(fw, f.Line("gateway_down", "", time.Now()))
	r.h.Syslog.Handle(fw, f.Line("atp", "192.168.20.44", time.Now()))
	a.Round(r.ctx)
	other.Round(r.ctx)
	open := func(a *agentd.Agent) map[string]string {
		fs, _ := r.h.DB.OpenFindings(r.ctx, r.machineOf(a).ID)
		out := map[string]string{}
		for _, f := range fs {
			out[f.Key] = f.Severity
		}
		return out
	}
	got := open(a)
	if got["sophos:fellaswall:gateway:WAN_GW"] != report.Crit || got["sophos:fellaswall:threat:192.168.20.44"] != report.Crit {
		t.Fatalf("watching machine findings: %v", got)
	}
	if len(open(other)) != 0 {
		t.Fatalf("a machine that doesn't watch the firewall got its findings: %v", open(other))
	}
	r.h.Syslog.Handle(fw, f.Line("gateway_up", "", time.Now()))
	a.Round(r.ctx)
	if _, ok := open(a)["sophos:fellaswall:gateway:WAN_GW"]; ok {
		t.Fatal("gateway came back but the finding stayed open")
	}
}

func TestHub_SyslogGoesToOverseerWithPseudonyms(t *testing.T) {
	r := newRig(t)
	s := &Syslog{From: map[netip.Addr]string{fw: "fellaswall"}, Key: []byte("0123456789abcdef0123456789abcdef")}
	r.h.Syslog = s
	f := sophos.NewFake()
	for i := 0; i < 50; i++ {
		s.Handle(fw, f.Line("allowed", "192.168.20.44", time.Now()))
	}
	s.Handle(fw, `device_name="SFVH" log_type="Event" log_component="SSL VPN" log_subtype="Authentication" status="Failed" user_name="kidname" src_ip="203.0.113.5" message="User kidname failed to login to SSL VPN"`)
	r.h.pushSyslog(r.ctx)
	kinds := r.ov.Kinds()
	if kinds["firewall"] != 1 || kinds["metrics"] != 1 {
		t.Fatalf("kinds pushed: %v", kinds)
	}
	all := fmt.Sprint(r.ov.Records)
	if strings.Contains(all, "kidname") {
		t.Fatal("a user name went to Overseer")
	}
	if !strings.Contains(all, "user-") || !strings.Contains(all, "sophos_log_allowed") {
		t.Fatalf("records: %s", all)
	}
	if !r.ov.MetricNames()["sophos_log_allowed{firewall=fellaswall}"] {
		t.Fatalf("metric names: %v", r.ov.MetricNames())
	}
	// Drained: a second push carries only zero counts.
	r.h.pushSyslog(r.ctx)
	if r.ov.Kinds()["firewall"] != 1 {
		t.Fatal("lines were sent twice")
	}
}

func TestHub_SyslogFromParsesAndRefusesJunk(t *testing.T) {
	m, err := ParseSyslogFrom("fellaswall=192.168.20.1, lab=10.0.0.1")
	if err != nil || m[fw] != "fellaswall" || len(m) != 2 {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{"", "192.168.20.1", "fw=not-an-ip", "Bad Name=10.0.0.1"} {
		if _, err := ParseSyslogFrom(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestHub_SyslogServesUDPAndTCP(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	// Find a free port both ways.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	s := &Syslog{Addr: addr, From: map[netip.Addr]string{lo: "fw"}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Serve(ctx, t.Logf)
	time.Sleep(100 * time.Millisecond)
	f := sophos.NewFake()

	u, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(u, f.Line("gateway_down", "", time.Now()))
	u.Close()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	line := f.Line("atp", "192.168.20.44", time.Now())
	fmt.Fprintf(c, "%d %s", len(line), line)                 // octet counted
	fmt.Fprintf(c, "%s\n", f.Line("health", "", time.Now())) // newline framed
	c.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		keys := map[string]bool{}
		for _, f := range s.Findings("fw") {
			keys[f.Key] = true
		}
		if keys["sophos:fw:gateway:WAN_GW"] && keys["sophos:fw:threat:192.168.20.44"] && keys["sophos:fw:log:disk"] {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not all lines arrived: %+v", s.Findings("fw"))
}

func TestHub_SyslogLinesNeverShareAnID(t *testing.T) {
	s := &Syslog{From: map[netip.Addr]string{fw: "fellaswall"}}
	f := sophos.NewFake()
	at := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ids := map[string]bool{}
	for round := 0; round < 2; round++ {
		for i := 0; i < 3; i++ {
			s.Handle(fw, f.Line("login_failed", "45.95.1.2", at)) // same second, same text
		}
		for _, r := range s.Records() {
			if r["kind"] != "firewall" {
				continue
			}
			id := r["id"].(string)
			if ids[id] {
				t.Fatalf("id %s sent twice: Overseer would keep only one", id)
			}
			ids[id] = true
		}
	}
	if len(ids) != 6 {
		t.Fatalf("want 6 lines, got %d", len(ids))
	}
}
