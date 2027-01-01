// Command demo runs the hub with fake Argos and Overseer and five pretend
// machines, so the page can be tried without touching anything:
//
//	go run ./demo        then open http://127.0.0.1:9940 (wizard / password-wizard)
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/fakes"
	"github.com/wizard815/auto/internal/gateway"
	"github.com/wizard815/auto/internal/hub"
	"github.com/wizard815/auto/internal/hub/brain"
	"github.com/wizard815/auto/internal/hub/db"
	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/sophos"
)

func main() {
	dir, _ := os.MkdirTemp("", "auto-demo")
	d, err := db.Open(filepath.Join(dir, "auto.db"))
	if err != nil {
		log.Fatal(err)
	}
	argos := httptest.NewServer(http.StripPrefix("/v1", fakes.NewArgos()))
	ov := httptest.NewServer(&fakes.Overseer{})
	b := &brain.Brain{Models: &brain.Models{URL: argos.URL + "/v1"}, Decide: "auto-decide", Chat: "auto-chat", Fallback: "auto-fallback"}
	h := hub.New(d, b, hub.Settings{ReadToken: "read-token", LANURL: "http://192.168.20.5:8140", PublicURL: "https://auto.example.net",
		Overseer: hub.Overseer{URL: ov.URL, Token: "ingest-token"}}, log.New(os.Stderr, "hub ", log.LstdFlags))
	// The run gateway, so T.I.T.A.N's demo can show its A.U.T.O tab:
	// TITAN_AUTO_URL=http://127.0.0.1:9940 TITAN_AUTO_KEY=demo-titan-key-0123456789abcdef
	h.Gateway = gateway.New(gateway.Options{App: "auto"}, []gateway.Key{
		gateway.NewKey("titan", "demo-titan-key-0123456789abcdef", gateway.ScopeRead, gateway.ScopeRun, gateway.ScopeApprove)},
		&hub.GatewayBackend{H: h})
	// For the map: a pretend Argos overview (who asked a model this hour) and a
	// pretend T.I.T.A.N that answers "check".
	now := time.Now().Unix()
	overview := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"pcs":[{"name":"unraid","gpus":[]}],"traffic":{"apps":[{"client":"FAITH","requests":41,"last_ts":%d},{"client":"titan","requests":7,"last_ts":%d},{"client":"auto","requests":3,"last_ts":%d},{"client":"hermes-studio","requests":12,"last_ts":%d}]}}`, now, now, now, now)
	}))
	h.Screen.ArgosURL = overview.URL
	titan := httptest.NewServer(fakes.Titan("demo-auto-key-0123456789abcdef"))
	h.Set.Map = hub.MapSettings{Token: "demo-map-token", Titan: &gateway.Client{BaseURL: titan.URL, Key: "demo-auto-key-0123456789abcdef"}}
	ctx := context.Background()
	h.Start(ctx)
	h.Auth.SetPassword(ctx, "wizard", "password-wizard")
	srv := &http.Server{Addr: "127.0.0.1:9940", Handler: h.Handler()}
	go srv.ListenAndServe()
	time.Sleep(200 * time.Millisecond)

	// A pretend Sophos firewall: its XML API, SNMP, and syslog sent over UDP
	// to the hub's listener, like the real one would. After a minute its
	// internet gateway drops, an IoT plug calls out to a known-bad address,
	// and someone on the internet guesses the admin password.
	fw := sophos.NewFake()
	fwAPI := httptest.NewTLSServer(fw)
	h.Syslog = &hub.Syslog{Addr: "127.0.0.1:9514", From: map[netip.Addr]string{netip.MustParseAddr("127.0.0.1"): "fellaswall"}}
	go h.Syslog.Serve(ctx, log.Printf)
	go fakeFirewallLogs(ctx, fw)

	machines := []struct {
		kind string
		cfg  agentd.Config
		snap func(int) report.Snapshot
	}{
		{"once", agentd.Config{Actions: agentd.ActionConfig{CleanTemp: []string{"/mnt/cache/tmp"}, RestartContainer: []string{"faith", "argos"}, PruneImages: true}, Docker: "x",
			// The house firewall, watched from this box (a fake: see below).
			Sophos: []sophos.Config{{Name: "fellaswall", User: "auto-reader", PasswordEnv: "DEMO_SOPHOS_PASSWORD", SNMP: &sophos.SNMPConfig{Host: "fake"}, Every: 15 * time.Second}}}, func(i int) report.Snapshot {
			s := snap("unraid", "unraid 7.2.1", "HPE ProLiant DL380 Gen9", "Intel Xeon E5-2690 v4", 56, 257000, 38+float64(i%5))
			s.Disks = []report.Disk{{Mount: "/mnt/cache", Device: "/dev/nvme0n1p1", FS: "btrfs", TotalGB: 2000, UsedPct: 93}, {Mount: "/mnt/user", Device: "shfs", FS: "fuse.shfs", TotalGB: 64000, UsedPct: 71}}
			s.Temps = []report.Temp{{Sensor: "coretemp_package_id_0", C: 61}, {Sensor: "amdgpu_edge", C: 72}}
			s.SMART = []report.Smart{{Device: "/dev/sdb", Model: "WDC WD140EDGZ", Passed: true, PowerOnH: 31000, TempC: 36}}
			for _, n := range []string{"argos", "faith", "titan", "titan-hands", "radio-tower", "overseer", "allglance", "forgejo", "workshop", "coinpile", "firefly", "plex"} {
				s.Containers = append(s.Containers, report.Container{Name: n, State: "running"})
			}
			s.Containers = append(s.Containers, report.Container{Name: "bmo", State: "exited", ExitCode: 1})
			return s
		}},
		{"once", agentd.Config{Actions: agentd.ActionConfig{RestartService: []string{"hermes-agent"}, VacuumJournal: true}}, func(i int) report.Snapshot {
			s := snap("hermes-nuc", "ubuntu 24.04", "Intel NUC13ANHi7", "13th Gen Intel Core i7-1360P", 16, 32000, 14)
			s.Failed = []string{"hermes-agent"}
			s.Containers = []report.Container{{Name: "ekko-studio", State: "running"}, {Name: "pondering-orb", State: "running"}}
			s.Temps = []report.Temp{{Sensor: "coretemp_package_id_0", C: 54}}
			return s
		}},
		{"once", agentd.Config{Actions: agentd.ActionConfig{CleanTemp: []string{`C:\Windows\Temp`}}}, func(i int) report.Snapshot {
			s := snap("wizard-pc", "Microsoft Windows 11 Pro 24H2", "ASUS ROG STRIX B650E-F", "AMD Ryzen 9 7950X", 32, 65000, 22+float64(i%7))
			s.Host.OS = "windows"
			s.Disks = []report.Disk{{Mount: "C:", FS: "NTFS", TotalGB: 2000, UsedPct: 64}, {Mount: "D:", FS: "NTFS", TotalGB: 4000, UsedPct: 81}}
			s.Temps = []report.Temp{{Sensor: "cpu", C: 87}}
			return s
		}},
		{"once", agentd.Config{}, func(i int) report.Snapshot {
			s := snap("pi-dash-gw", "debian 12", "Raspberry Pi 5 Model B", "Cortex-A76", 4, 8000, 9)
			s.Host.Arch = "arm64"
			return s
		}},
		{"stick", agentd.Config{}, func(i int) report.Snapshot {
			s := snap("auto-live", "alpine 3.24.4", "Dell OptiPlex 7050", "Intel Core i5-7500", 4, 16000, 6)
			s.Host.Live = true
			s.SMART = []report.Smart{{Device: "/dev/sda", Model: "ST1000DM010", Passed: true, Reallocated: 24, Pending: 8, PowerOnH: 41000}}
			return s
		}},
	}
	for _, m := range machines {
		m := m
		code, _ := h.NewCode(ctx, m.kind, "demo")
		cfg := m.cfg
		cfg.Hubs = []string{"http://127.0.0.1:9940"}
		cfg.State, _ = os.MkdirTemp(dir, "agent")
		cfg.BenchEvery = -1
		cfg.Live = m.kind == "stick"
		if cfg.Docker == "x" {
			cfg.Docker = "/nonexistent.sock"
		}
		a := agentd.New(&cfg)
		for _, p := range a.Sophos() {
			p.Cfg.URL, p.HTTP, p.Dial = fwAPI.URL, fwAPI.Client(), fw.SNMP
			p.Getenv = func(string) string { return fw.Password }
		}
		i := 0
		a.Snap = func(context.Context) report.Snapshot { i++; return m.snap(i) }
		if _, err := a.Join(ctx, code); err != nil {
			log.Fatal(err)
		}
		go func() {
			for {
				reply, _ := a.Round(ctx)
				for _, j := range reply.Jobs {
					fakeJob(ctx, h, a, j)
				}
				time.Sleep(3 * time.Second)
			}
		}()
		go func() {
			id, _ := a.LoadIdentity()
			for {
				mm, err := h.DB.Machine(ctx, id.ID)
				if err != nil {
					time.Sleep(time.Second)
					continue
				}
				for _, j := range h.WaitJobs(ctx, mm, 5*time.Second) {
					fakeJob(ctx, h, a, j)
				}
			}
		}()
	}
	fmt.Println("A.U.T.O demo on http://127.0.0.1:9940  (wizard / password-wizard)")
	select {}
}

func fakeFirewallLogs(ctx context.Context, fw *sophos.Fake) {
	time.Sleep(500 * time.Millisecond)
	c, err := net.Dial("udp", "127.0.0.1:9514")
	if err != nil {
		log.Print(err)
		return
	}
	start := time.Now()
	send := func(kind, src string) { fmt.Fprint(c, fw.Line(kind, src, time.Now())) }
	for tick := 0; ctx.Err() == nil; tick++ {
		for i := 0; i < 40; i++ {
			send("allowed", fmt.Sprintf("192.168.20.%d", 10+i%30))
		}
		send("denied", "203.0.113.9")
		if tick%10 == 0 {
			send("admin_login", "192.168.20.10")
		}
		if time.Since(start) > time.Minute && tick%20 == 0 {
			send("gateway_down", "")
			send("atp", "192.168.30.41")
			for i := 0; i < 6; i++ {
				send("login_failed", "45.95.1.2")
			}
			fw.Set(func(f *sophos.Fake) { f.WANDown = true })
		}
		if time.Since(start) > 3*time.Minute && tick%20 == 10 {
			send("gateway_up", "")
			fw.Set(func(f *sophos.Fake) { f.WANDown = false })
		}
		time.Sleep(time.Second)
	}
}

func fakeJob(ctx context.Context, h *hub.Hub, a *agentd.Agent, j report.Job) {
	id, _ := a.LoadIdentity()
	m, _ := h.DB.Machine(ctx, id.ID)
	out := "done"
	if j.Action == agentd.CollectLogs {
		out = "2026-11-28T03:10:44 hermes-agent[812]: Traceback: sqlite3.OperationalError: database is locked (/var/lib/hermes/state.db-wal)\n2026-11-28T03:10:44 systemd[1]: hermes-agent.service: Main process exited, code=exited, status=1/FAILURE"
	}
	h.Result(ctx, m, report.Result{ID: j.ID, Action: j.Action, Target: j.Target, OK: true, Output: out, At: time.Now()})
}

func snap(name, platform, model, cpu string, threads int, memMB uint64, cpuPct float64) report.Snapshot {
	return report.Snapshot{TakenAt: time.Now().UTC(), Host: report.Host{Name: name, OS: "linux", Platform: platform, Model: model, Arch: "amd64", UptimeS: 864000, Serial: "SN-" + name},
		CPU:   report.CPU{Model: cpu, Threads: threads, Cores: threads / 2, UsedPct: cpuPct, Load1: 1.2, Load5: 1.1, Load15: 0.9},
		Mem:   report.Mem{TotalMB: memMB, UsedPct: 48, SwapTotalMB: 8000, SwapUsedPct: 3},
		Disks: []report.Disk{{Mount: "/", Device: "/dev/nvme0n1p2", FS: "ext4", TotalGB: 1000, UsedPct: 42}},
		Bench: &report.Bench{At: time.Now(), CPUAllScore: 9000, MemMBs: 12000, DiskWriteMB: 1800, DiskReadMB: 2900}}
}
