// Package agentd is the agent: it takes a snapshot every round, sends it to
// the hub, and runs the jobs the hub hands back, but only those on its own
// list. With no hub in reach it keeps the reports in a spool and sends them
// later.
package agentd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/wizard815/auto/internal/rules"
	"github.com/wizard815/auto/internal/sophos"
)

// Config is agent.yaml. Only this file decides what the agent may change;
// the hub can ask, never add.
type Config struct {
	Name          string        `yaml:"name"`
	Hubs          []string      `yaml:"hubs"` // tried in order: LAN first, then the public address
	State         string        `yaml:"state"`
	Every         time.Duration `yaml:"every"`
	BenchEvery    time.Duration `yaml:"bench_every"`
	BenchDir      string        `yaml:"bench_dir"`
	Docker        string        `yaml:"docker"`
	SMART         *bool         `yaml:"smart"`
	Reach         []string      `yaml:"reach"`
	WatchServices []string      `yaml:"watch_services"`
	SkipFS        []string      `yaml:"skip_fs"`
	Limits        rules.Limits  `yaml:"limits"`
	Live          bool          `yaml:"live"`
	Actions       ActionConfig  `yaml:"actions"`
	Plugins       PluginConfig  `yaml:"plugins"`
	// Sophos firewalls to watch through their read-only XML API and SNMP
	// (docs/sophos.md). The agent only reads them; nothing here can change one.
	Sophos []sophos.Config `yaml:"sophos"`
	// JoinCode is used once when there's no token yet (the USB stick puts
	// its stick key here).
	JoinCode string `yaml:"join_code"`
}

type ActionConfig struct {
	RestartService   []string `yaml:"restart_service"`
	RestartContainer []string `yaml:"restart_container"`
	CleanTemp        []string `yaml:"clean_temp"` // folders; files older than CleanDays go
	CleanDays        int      `yaml:"clean_days"`
	VacuumJournal    bool     `yaml:"vacuum_journal"`
	PruneImages      bool     `yaml:"prune_images"`
	// UpdatePackages installs pending updates (apt: unattended-upgrade or
	// upgrade; dnf: security only; pacman: -Syu). Never runs on its own.
	UpdatePackages bool `yaml:"update_packages"`
	Reboot         bool `yaml:"reboot"`
}

func DefaultState() string {
	if runtime.GOOS == "windows" {
		if p := os.Getenv("ProgramData"); p != "" {
			return filepath.Join(p, "auto-agent")
		}
	}
	return "/var/lib/auto-agent"
}

func DefaultConfigPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(DefaultState(), "agent.yaml")
	}
	return "/etc/auto-agent/agent.yaml"
}

// Load reads agent.yaml. A missing file is fine: defaults plus the flags.
func Load(path string) (*Config, error) {
	c := &Config{}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := yaml.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("%s isn't valid YAML: %v", path, err)
		}
	}
	if c.Docker == "" {
		// The Unraid compose file points the agent at its socket proxy this way.
		c.Docker = os.Getenv("AUTO_AGENT_DOCKER")
	}
	if c.State == "" {
		// In a container the default state folder is thrown away with the
		// container, and the agent's identity with it. The Unraid compose
		// file points it at the mounted folder instead.
		c.State = os.Getenv("AUTO_AGENT_STATE")
	}
	c.fill()
	return c, nil
}

func (c *Config) fill() {
	if c.State == "" {
		c.State = DefaultState()
	}
	if c.Every <= 0 {
		c.Every = time.Minute
	}
	if c.Every < 10*time.Second {
		c.Every = 10 * time.Second
	}
	if c.BenchEvery == 0 {
		c.BenchEvery = 24 * time.Hour
	}
	if c.BenchDir == "" {
		c.BenchDir = c.State
	}
	if c.SMART == nil {
		t := true
		c.SMART = &t
	}
	if c.Plugins.Dir == "" {
		c.Plugins.Dir = DefaultPluginDir()
	}
	if c.Plugins.Every <= 0 {
		c.Plugins.Every = 5 * time.Minute
	}
	if c.Plugins.Timeout <= 0 {
		c.Plugins.Timeout = 30 * time.Second
	}
	if c.Actions.CleanDays <= 0 {
		c.Actions.CleanDays = 7
	}
	for i, h := range c.Hubs {
		c.Hubs[i] = strings.TrimRight(strings.TrimSpace(h), "/")
	}
}

// Check says what's wrong with a config, in plain words.
func (c *Config) Check() []string {
	var p []string
	if len(c.Hubs) == 0 {
		p = append(p, "hubs: list at least one hub address, like http://192.168.20.5:8140")
	}
	for _, h := range c.Hubs {
		if !strings.HasPrefix(h, "http://") && !strings.HasPrefix(h, "https://") {
			p = append(p, "hubs: "+h+" needs http:// or https://")
		}
	}
	for _, d := range c.Actions.CleanTemp {
		if !filepath.IsAbs(d) || len(filepath.Clean(d)) < 4 || isSystemRoot(d) {
			p = append(p, "actions.clean_temp: "+d+" must be a full path to a temp folder, not / or a system folder")
		}
	}
	names := map[string]bool{}
	for _, s := range c.Sophos {
		p = append(p, s.Check()...)
		if names[s.Name] {
			p = append(p, "sophos: two firewalls are called "+s.Name)
		}
		names[s.Name] = true
	}
	return p
}

func isSystemRoot(d string) bool {
	d = strings.ToLower(filepath.ToSlash(filepath.Clean(d)))
	for _, bad := range []string{"/", "/etc", "/usr", "/bin", "/boot", "/home", "/root", "/var", "/mnt", "/mnt/user", "/opt", "c:/", "c:/windows", "c:/users", "c:/program files"} {
		if d == bad {
			return true
		}
	}
	return false
}
