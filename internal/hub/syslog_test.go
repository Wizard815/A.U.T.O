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

func TestHub_SyslogIPv6RefusedTCPAndFlood(t *testing.T) {
	v6 := netip.MustParseAddr("::1")
	l, _ := net.Listen("tcp", "[::1]:0")
	if l == nil {
		t.Skip("no IPv6 loopback")
	}
	addr := l.Addr().String()
	l.Close()
	s := &Syslog{Addr: addr, From: map[netip.Addr]string{v6: "fw"}, MaxPerSec: 50}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Serve(ctx, t.Logf)
	time.Sleep(100 * time.Millisecond)
	f := sophos.NewFake()
	u, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	// Several lines in one datagram, and a flood past MaxPerSec.
	fmt.Fprint(u, f.Line("gateway_down", "", time.Now())+"\n"+f.Line("atp", "fd00::44", time.Now())+"\r\n")
	for i := 0; i < 500; i++ {
		fmt.Fprint(u, f.Line("allowed", "fd00::44", time.Now()))
	}
	u.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && len(s.Findings("fw")) < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	keys := map[string]bool{}
	for _, f := range s.Findings("fw") {
		keys[f.Key] = true
	}
	if !keys["sophos:fw:gateway:WAN_GW"] || !keys["sophos:fw:threat:fd00::44"] {
		t.Fatalf("IPv6 source lines missing: %v", keys)
	}
	time.Sleep(200 * time.Millisecond)
	s.mu.Lock()
	skipped := s.skipped["fw"]
	s.mu.Unlock()
	if skipped == 0 {
		t.Fatal("a flood past MaxPerSec should be skipped, not parsed")
	}
}

func TestHub_SyslogTCPFromStrangerIsClosed(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	s := &Syslog{Addr: addr, From: map[netip.Addr]string{fw: "fw"}} // 127.0.0.1 not listed
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Serve(ctx, t.Logf)
	time.Sleep(100 * time.Millisecond)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection from an unlisted address stayed open")
	}
	s.mu.Lock()
	refused := s.refused
	s.mu.Unlock()
	if refused == 0 {
		t.Fatal("refusal not counted")
	}
}

func TestHub_SyslogWaitsForOverseer(t *testing.T) {
	r := newRig(t)
	s := &Syslog{From: map[netip.Addr]string{fw: "fellaswall"}}
	r.h.Syslog = s
	f := sophos.NewFake()
	good := r.h.Set.Overseer.Token
	r.h.Set.Overseer.Token = "wrong" // Overseer refuses: as good as down
	s.Handle(fw, f.Line("gateway_down", "", time.Now()))
	r.h.pushSyslog(r.ctx)
	if r.ov.Kinds()["firewall"] != 0 {
		t.Fatal("nothing should have landed")
	}
	r.h.Set.Overseer.Token = good
	s.Handle(fw, f.Line("atp", "192.168.20.44", time.Now()))
	r.h.pushSyslog(r.ctx)
	if n := r.ov.Kinds()["firewall"]; n != 2 {
		t.Fatalf("the missed line should come with the new one: %d firewall records", n)
	}
}

func TestHub_FirewallProblemsGetNoFixes(t *testing.T) {
	r := newRig(t)
	r.h.Syslog = &Syslog{From: map[netip.Addr]string{fw: "fellaswall"}}
	f := sophos.NewFake()
	a := r.agent("once", &agentd.Config{Sophos: []sophos.Config{{Name: "fellaswall"}},
		Actions: agentd.ActionConfig{RestartService: []string{"sshd"}, Reboot: true}}, func() report.Snapshot { return base("unraid") })
	r.h.Syslog.Handle(fw, f.Line("gateway_down", "", time.Now()))
	a.Round(r.ctx)
	m := r.machineOf(a)
	var inc int64
	r.wait("an incident for the gateway", func() bool {
		fs, _ := r.h.DB.OpenFindings(r.ctx, m.ID)
		for _, f := range fs {
			if f.Key == "sophos:fellaswall:gateway:WAN_GW" && f.Incident > 0 {
				inc = f.Incident
				return true
			}
		}
		return false
	})
	if fs, _ := r.h.DB.OpenFindings(r.ctx, m.ID); len(fixesFor(m, fs[0])) != 0 {
		t.Fatal("a firewall finding was offered the machine's fixes")
	}
	if _, err := r.h.proposal(r.ctx, m.ID, inc, "reboot", "", "the firewall is down", LayerChat); err == nil || !strings.Contains(err.Error(), "look-only") {
		t.Fatalf("a fix for a firewall incident should be refused, got %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if ps, _ := r.h.DB.Proposals(r.ctx, "waiting", 10); len(ps) != 0 {
		t.Fatalf("proposals for a firewall problem: %+v", ps)
	}
	// Plugin findings from the agent's watch count too.
	if !firewallFinding("plugin", "plugin:sophos-fellaswall:wan:port10") || firewallFinding("plugin", "plugin:amdgpu:gpu0-hot") {
		t.Fatal("firewallFinding misreads plugin keys")
	}
}
