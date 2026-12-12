// Command auto-agent watches one machine for A.U.T.O.
//
//	auto-agent join --code CODE   join the hub (once)
//	auto-agent run [--console]    the service: report every round, run approved jobs
//	auto-agent once               take one look and print it, with the rules' findings
//	auto-agent qr                 print the offline QR code of one look
//	auto-agent check              check agent.yaml
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/offline"
	"github.com/wizard815/auto/internal/probe"
	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/rules"
	"github.com/wizard815/auto/internal/sophos"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	if cmd == "sophos-pin" {
		// auto-agent sophos-pin 192.168.20.1:4444 -> the tls_sha256 for agent.yaml
		if len(os.Args) != 3 {
			usage()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		sum, subj, err := sophos.Fingerprint(ctx, os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("tls_sha256: %s\n# certificate: %s (check it matches the firewall's own)\n", sum, subj)
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", agentd.DefaultConfigPath(), "agent.yaml")
	code := fs.String("code", "", "join code from the hub's Add page")
	hubFlag := fs.String("hub", "", "hub address (adds to hubs: in agent.yaml)")
	console := fs.Bool("console", false, "draw a status screen (the USB stick's tty1)")
	fs.Parse(os.Args[2:])

	cfg, err := agentd.Load(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	if *hubFlag != "" {
		cfg.Hubs = append([]string{strings.TrimRight(*hubFlag, "/")}, cfg.Hubs...)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stickRoot := cfg.State
	if cfg.Live {
		// One stick boots many PCs: each keeps its own identity and spool.
		cfg.State = filepath.Join(cfg.State, "machines", machineKey(ctx, cfg))
	}
	a := agentd.New(cfg)

	switch cmd {
	case "check":
		if p := cfg.Check(); len(p) > 0 {
			for _, x := range p {
				fmt.Println("✗", x)
			}
			os.Exit(1)
		}
		for _, act := range a.Runner().List() {
			fmt.Printf("✓ %s %s\n", act.Name, strings.Join(act.Targets, ", "))
		}
	case "join":
		if *code == "" {
			*code = cfg.JoinCode
		}
		if *code == "" {
			log.Fatal("give --code (make one on the hub's Add page)")
		}
		if p := cfg.Check(); len(p) > 0 {
			log.Fatal(strings.Join(p, "\n"))
		}
		id, err := a.Join(ctx, *code)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Joined as %s. Start the service: auto-agent run\n", id.Name)
	case "run":
		if p := cfg.Check(); len(p) > 0 {
			if !*console {
				log.Fatal(strings.Join(p, "\n"))
			}
			// The stick still checks the PC and shows the QR code with no hub.
			fmt.Println(strings.Join(p, "\n"))
		}
		if *console {
			a.Log = log.New(logFile(cfg), "", log.LstdFlags)
			a.Status = func(st agentd.Status) { draw(cfg, stickRoot, st) }
		}
		a.Run(ctx)
	case "once":
		s := a.Snap(ctx)
		s.Plugins = a.PluginResults(ctx)
		fs := rules.Check(s, cfg.Limits)
		out, _ := json.MarshalIndent(map[string]any{"snapshot": s, "findings": fs}, "", "  ")
		fmt.Println(string(out))
	case "qr":
		s := a.Snap(ctx)
		s.Plugins = a.PluginResults(ctx)
		r := report.Report{Snapshot: s, Findings: rules.Check(s, cfg.Limits)}
		text := offline.Encode(offline.FromReport(r, serialHash(s.Host.Serial)))
		q, err := offline.Terminal(text)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(q)
		fmt.Println(text)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: auto-agent join --code CODE | run [--console] | once | qr | check   [--config agent.yaml]\n       auto-agent sophos-pin HOST:PORT   (the tls_sha256 for a Sophos firewall)")
	os.Exit(2)
}

func serialHash(s string) string {
	if s == "" {
		return ""
	}
	h := sha256.Sum256([]byte("auto-serial:" + s))
	return hex.EncodeToString(h[:12])
}

// machineKey names this PC's folder on the stick.
func machineKey(ctx context.Context, cfg *agentd.Config) string {
	s := probe.Take(ctx, probe.Options{})
	if s.Host.Serial != "" {
		return serialHash(s.Host.Serial)[:16]
	}
	for _, n := range s.Net {
		if len(n.Name) > 0 && n.Name != "lo" {
			if b, err := os.ReadFile("/sys/class/net/" + n.Name + "/address"); err == nil {
				return "mac-" + strings.ReplaceAll(strings.TrimSpace(string(b)), ":", "")
			}
		}
	}
	return "host-" + s.Host.Name
}

// appendLine keeps one line per machine: a new code replaces the old one
// for the same machine name.
func appendLine(path, text string) {
	s, _ := offline.Decode(text)
	b, _ := os.ReadFile(path)
	var keep []string
	for _, l := range strings.Fields(string(b)) {
		if o, err := offline.Decode(l); err == nil && o.Name != s.Name {
			keep = append(keep, l)
		}
	}
	keep = append(keep, text)
	os.WriteFile(path, []byte(strings.Join(keep, "\n")+"\n"), 0o644)
}

func logFile(cfg *agentd.Config) *os.File {
	os.MkdirAll(cfg.State, 0o700)
	f, err := os.OpenFile(filepath.Join(cfg.State, "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return os.Stderr
	}
	return f
}

// draw is the USB stick's screen: what it found, whether the hub got it,
// and with no network the QR code to scan with the phone.
func draw(cfg *agentd.Config, stickRoot string, st agentd.Status) {
	var b strings.Builder
	b.WriteString("\033[H\033[2J")
	fmt.Fprintf(&b, "A.U.T.O  Autonomous Upkeep & Troubleshooting Officer        %s\n", time.Now().Format("15:04:05"))
	fmt.Fprintf(&b, "%s  %s  %s\n\n", st.Name, st.Snap.Host.Model, st.Snap.CPU.Model)
	if st.Online {
		fmt.Fprintf(&b, "\033[32m● Sent to the hub\033[0m (%s)\n", st.Hub)
	} else {
		fmt.Fprintf(&b, "\033[31m● Not sent:\033[0m %s\n", st.Err)
		b.WriteString("  Plug in Ethernet, or plug in your phone by USB and turn on USB tethering.\n  For Wi-Fi: Alt+F2, log in as root, run `auto-wifi`.\n")
	}
	if st.Spooled > 0 {
		fmt.Fprintf(&b, "  %d reports saved on the stick; they go up once the hub is reachable.\n", st.Spooled)
	}
	b.WriteString("\nNetwork: ")
	var nets []string
	for _, n := range st.Snap.Net {
		if n.Up && len(n.Addrs) > 0 {
			nets = append(nets, n.Name+" "+strings.Join(n.Addrs, ","))
		}
	}
	if len(nets) == 0 {
		nets = []string{"none"}
	}
	b.WriteString(strings.Join(nets, "  ") + "\n")
	s := st.Snap
	fmt.Fprintf(&b, "CPU %.0f%%  memory %.0f%% of %d MB  load %.1f\n", s.CPU.UsedPct, s.Mem.UsedPct, s.Mem.TotalMB, s.CPU.Load5)
	if s.Bench != nil {
		fmt.Fprintf(&b, "Benchmark: CPU %.0f  memory %.0f MB/s\n", s.Bench.CPUAllScore, s.Bench.MemMBs)
	}
	b.WriteString("\n")
	if len(st.Findings) == 0 {
		b.WriteString("No problems found.\n")
	}
	for _, f := range st.Findings {
		col := "33"
		if f.Severity == report.Crit {
			col = "31"
		} else if f.Severity == report.Info {
			col = "36"
		}
		fmt.Fprintf(&b, "\033[%sm%-4s\033[0m %s\n", col, f.Severity, f.Summary)
	}
	if !st.Online {
		r := report.Report{Snapshot: s, Findings: st.Findings}
		text := offline.Encode(offline.FromReport(r, serialHash(s.Host.Serial)))
		// Next to the machine's own folder and at the top of the stick, so
		// it's easy to find from any computer.
		os.WriteFile(filepath.Join(cfg.State, "AUTO-OFFLINE.txt"), []byte(text+"\n"), 0o644)
		appendLine(filepath.Join(stickRoot, "AUTO-OFFLINE.txt"), text)
		if q, err := offline.Terminal(text); err == nil {
			b.WriteString("\nNo network? Scan this with your phone and paste it on the hub's Add page:\n")
			b.WriteString(q)
		}
	}
	os.Stdout.WriteString(b.String())
}
