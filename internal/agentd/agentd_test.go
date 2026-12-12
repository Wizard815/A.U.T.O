package agentd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/sophos"
)

func TestRunner_OnlyItsOwnList(t *testing.T) {
	r := &Runner{Cfg: &Config{Actions: ActionConfig{RestartService: []string{"hermes-agent"}}}}
	if err := r.Allowed(report.Job{Action: RestartService, Target: "hermes-agent"}); err != nil {
		t.Fatal(err)
	}
	for _, j := range []report.Job{
		{Action: RestartService, Target: "sshd"},
		{Action: RestartService, Target: "hermes-agent; rm -rf /"},
		{Action: Reboot},
		{Action: "shell", Target: "id"},
		{Action: CleanTemp},
	} {
		if err := r.Allowed(j); err == nil {
			t.Fatalf("allowed %+v", j)
		}
	}
}

func TestRunner_LiveOnlyLooks(t *testing.T) {
	r := &Runner{Cfg: &Config{Live: true, Actions: ActionConfig{RestartService: []string{"x"}, Reboot: true, CleanTemp: []string{"/srv/tmp"}}}}
	for _, a := range r.List() {
		if a.Changes {
			t.Fatalf("live agent offers %s", a.Name)
		}
	}
	if err := r.Allowed(report.Job{Action: Reboot}); err == nil || !strings.Contains(err.Error(), "only looks") {
		t.Fatalf("live reboot: %v", err)
	}
}

func TestRunner_CooldownOnFixes(t *testing.T) {
	dir := t.TempDir()
	r := &Runner{Cfg: &Config{Actions: ActionConfig{CleanTemp: []string{dir}, CleanDays: 7}}}
	if res := r.Run(context.Background(), report.Job{ID: "1", Action: CleanTemp}); !res.OK {
		t.Fatal(res.Err)
	}
	if res := r.Run(context.Background(), report.Job{ID: "2", Action: CleanTemp}); res.OK || !strings.Contains(res.Err, "wait") {
		t.Fatalf("second run: %+v", res)
	}
}

func TestRunner_CleanTempOnlyOldFiles(t *testing.T) {
	dir := t.TempDir()
	old, fresh := filepath.Join(dir, "old.log"), filepath.Join(dir, "sub", "fresh.log")
	os.MkdirAll(filepath.Dir(fresh), 0o755)
	os.WriteFile(old, []byte("x"), 0o644)
	os.WriteFile(fresh, []byte("y"), 0o644)
	past := time.Now().Add(-10 * 24 * time.Hour)
	os.Chtimes(old, past, past)
	outside := filepath.Join(t.TempDir(), "keep")
	os.WriteFile(outside, []byte("z"), 0o644)
	os.Chtimes(outside, past, past)
	os.Symlink(outside, filepath.Join(dir, "link"))
	if _, err := cleanTemp([]string{dir}, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old file kept")
	}
	for _, p := range []string{fresh, outside} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s removed", p)
		}
	}
	if _, err := cleanTemp([]string{"/"}, time.Hour); err == nil {
		t.Fatal("cleaned /")
	}
}

func TestConfig_RejectsSystemFolders(t *testing.T) {
	c := &Config{Hubs: []string{"http://hub:8140"}, Actions: ActionConfig{CleanTemp: []string{"/", "/etc", "tmp", "/var/tmp"}}}
	c.fill()
	if p := c.Check(); len(p) != 3 {
		t.Fatalf("problems: %v", p)
	}
}

func TestAgent_SpoolsWhenNoHub(t *testing.T) {
	cfg := &Config{Hubs: []string{"http://127.0.0.1:1"}, State: t.TempDir(), BenchEvery: -1}
	cfg.fill()
	a := New(cfg)
	a.Snap = func(context.Context) report.Snapshot { return report.Snapshot{TakenAt: time.Now()} }
	a.id = &Identity{ID: "m", Token: "t"}
	a.Round(context.Background())
	a.Round(context.Background())
	if n := a.spoolCount(); n != 2 {
		t.Fatalf("spooled %d", n)
	}
	if _, err := os.Stat(filepath.Join(cfg.State, "latest.json")); err != nil {
		t.Fatal("no latest.json")
	}
}

func TestAgent_StateFromEnvInContainer(t *testing.T) {
	t.Setenv("AUTO_AGENT_STATE", "/agent")
	c, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.State != "/agent" {
		t.Fatalf("state = %q, want the mounted folder from AUTO_AGENT_STATE", c.State)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.yaml")
	os.WriteFile(p, []byte("state: /elsewhere\n"), 0o600)
	if c, _ := Load(p); c.State != "/elsewhere" {
		t.Fatalf("state = %q, agent.yaml's state: should win", c.State)
	}
}

func TestAgent_WatchesSophosFromAgentYAML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.yaml")
	os.WriteFile(p, []byte(`hubs: [http://127.0.0.1:8140]
plugins: {dir: `+dir+`/none}
sophos:
  - name: fellaswall
    url: https://192.168.20.1:4444
    user: auto-reader
    password_env: AUTO_SOPHOS_PASSWORD
    tls_sha256: "`+strings.Repeat("ab:", 31)+`ab"
    snmp: {host: 192.168.20.1, version: "3", user: auto, auth: SHA256, auth_env: AUTO_SOPHOS_SNMP_AUTH, priv: AES, priv_env: AUTO_SOPHOS_SNMP_PRIV}
    wan: [Port10]
`), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if pr := c.Check(); len(pr) != 0 {
		t.Fatalf("problems: %v", pr)
	}
	if len(c.Sophos) != 1 || c.Sophos[0].SNMP.Version != "3" || c.Sophos[0].WAN[0] != "Port10" {
		t.Fatalf("sophos config: %+v", c.Sophos)
	}
	c.Sophos = append(c.Sophos, c.Sophos[0])
	if pr := strings.Join(c.Check(), " "); !strings.Contains(pr, "two firewalls") {
		t.Fatalf("duplicate names should be caught: %s", pr)
	}
	c.Sophos = c.Sophos[:1]
	// The firewall shows up as a plugin, so its problems take the usual path.
	f := sophos.NewFake()
	f.WANDown = true
	a := New(c)
	a.sophos[0].Cfg.URL, a.sophos[0].Cfg.SNMP = "", &sophos.SNMPConfig{}
	a.sophos[0].Dial = f.SNMP
	got := a.PluginResults(context.Background())
	if len(got) != 1 || got[0].Name != "sophos-fellaswall" || len(got[0].Problems) == 0 || got[0].Problems[0].Key != "wan:port10" {
		t.Fatalf("plugins: %+v", got)
	}
}
