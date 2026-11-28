package agentd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/redact"
	"github.com/wizard815/auto/internal/report"
)

// PluginConfig: any program in Dir is run every Every and prints JSON:
//
//	{"metrics": {"pool_free_pct": 12.5},
//	 "problems": [{"key": "tank", "severity": "warn", "summary": "pool tank is 88% full",
//	               "evidence": "...", "fixes": [{"action": "clean_temp"}]}]}
//
// Plugins live only on the machine: the hub can't add or change one.
type PluginConfig struct {
	Dir     string        `yaml:"dir"`
	Every   time.Duration `yaml:"every"`
	Timeout time.Duration `yaml:"timeout"`
}

func DefaultPluginDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(DefaultState(), "plugins.d")
	}
	return "/etc/auto-agent/plugins.d"
}

type plugins struct {
	cfg  PluginConfig
	mu   sync.Mutex
	last map[string]report.Plugin
}

var pluginName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

// MaxPluginOutput is how much of a plugin's answer is read.
const MaxPluginOutput = 64 << 10

// Results runs the plugins that are due and returns every plugin's latest answer.
func (p *plugins) Results(ctx context.Context) []report.Plugin {
	ents, err := os.ReadDir(p.cfg.Dir)
	if err != nil {
		return nil
	}
	if err := safePath(p.cfg.Dir, true); err != nil {
		return []report.Plugin{{Name: "plugins.d", Err: err.Error(), At: time.Now().UTC()}}
	}
	p.mu.Lock()
	if p.last == nil {
		p.last = map[string]report.Plugin{}
	}
	p.mu.Unlock()
	var out []report.Plugin
	seen := map[string]bool{}
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".md") || strings.HasSuffix(name, ".txt") {
			continue
		}
		short := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, filepath.Ext(name)), ".plugin"), ".")
		if !pluginName.MatchString(short) {
			continue
		}
		seen[short] = true
		p.mu.Lock()
		prev, ok := p.last[short]
		p.mu.Unlock()
		if ok && time.Since(prev.At) < p.cfg.Every {
			out = append(out, prev)
			continue
		}
		r := p.run(ctx, short, filepath.Join(p.cfg.Dir, name))
		p.mu.Lock()
		p.last[short] = r
		p.mu.Unlock()
		out = append(out, r)
	}
	p.mu.Lock()
	for k := range p.last {
		if !seen[k] {
			delete(p.last, k) // removed from the folder
		}
	}
	p.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (p *plugins) run(ctx context.Context, name, path string) report.Plugin {
	r := report.Plugin{Name: name, At: time.Now().UTC()}
	if err := safePath(path, false); err != nil {
		r.Err = err.Error()
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" && strings.EqualFold(filepath.Ext(path), ".ps1") {
		cmd = exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	} else {
		cmd = exec.CommandContext(ctx, path)
	}
	cmd.Dir = p.cfg.Dir
	// A plugin that leaves children holding its output open must not hold the round.
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "AUTO_PLUGIN=" + name, "LANG=C"}
	for _, k := range []string{"HOST_ROOT", "HOST_PROC", "HOST_SYS"} {
		if v := os.Getenv(k); v != "" { // in a container: where the host is
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	if runtime.GOOS == "windows" {
		cmd.Env = append(cmd.Env, "SystemRoot="+os.Getenv("SystemRoot"))
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &limited{b: &stdout, n: MaxPluginOutput}, &limited{b: &stderr, n: 4096}
	err := cmd.Run()
	if ctx.Err() != nil {
		r.Err = fmt.Sprintf("took longer than %s", p.cfg.Timeout)
		return r
	}
	var out struct {
		Metrics  map[string]float64 `json:"metrics"`
		Problems []report.Finding   `json:"problems"`
	}
	if jerr := json.Unmarshal(stdout.Bytes(), &out); jerr != nil {
		msg := "its output isn't the JSON expected"
		if err != nil {
			msg = err.Error()
		}
		if s := strings.TrimSpace(stderr.String()); s != "" {
			msg += ": " + s
		}
		r.Err = redact.Line(trim(msg, 400))
		return r
	}
	for k, v := range out.Metrics {
		if pluginName.MatchString(k) && len(r.Metrics) < 50 {
			if r.Metrics == nil {
				r.Metrics = map[string]float64{}
			}
			r.Metrics[k] = v
		}
	}
	for _, f := range out.Problems {
		if len(r.Problems) >= 20 || f.Summary == "" {
			continue
		}
		f.Summary, f.Evidence = redact.Line(trim(f.Summary, 200)), redact.Line(trim(f.Evidence, 1000))
		r.Problems = append(r.Problems, f)
	}
	return r
}

type limited struct {
	b *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		l.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// safePath: a plugin and its folder must belong to root (or the agent's own
// user) and not be writable by anyone else, or another user could make the
// agent run their code.
func safePath(path string, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a link; put the program itself there", path)
	}
	if dir != fi.IsDir() || (!dir && !fi.Mode().IsRegular()) {
		return errors.New(path + " isn't a plain file")
	}
	if runtime.GOOS == "windows" {
		return nil // ProgramData\auto-agent is admin-only by default
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by other users (chmod go-w it)", path)
	}
	if !dir && fi.Mode().Perm()&0o100 == 0 {
		return fmt.Errorf("%s isn't executable (chmod 755 it)", path)
	}
	if uid, ok := owner(fi); ok && uid != 0 && uid != os.Getuid() {
		return fmt.Errorf("%s belongs to another user (chown root it)", path)
	}
	return nil
}
