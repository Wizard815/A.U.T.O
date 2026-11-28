package agentd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/probe"
	"github.com/wizard815/auto/internal/redact"
	"github.com/wizard815/auto/internal/report"
)

// Names of the actions. Looks change nothing and run without a Yes.
const (
	Recheck          = "recheck"
	CollectLogs      = "collect_logs"
	RunBenchmark     = "run_benchmark"
	RestartService   = "restart_service"
	RestartContainer = "restart_container"
	CleanTemp        = "clean_temp"
	VacuumJournal    = "vacuum_journal"
	PruneImages      = "prune_images"
	Reboot           = "reboot"
	UpdatePackages   = "update_packages"
)

// NeverAuto are fixes that always wait for Wizard's Yes, even when ticked.
var NeverAuto = map[string]bool{Reboot: true, UpdatePackages: true}

// Looks are the read-only actions.
var Looks = map[string]bool{Recheck: true, CollectLogs: true, RunBenchmark: true}

// Cooldown between two runs of the same changing action on the same target.
const Cooldown = 10 * time.Minute

// Runner runs jobs, but only those its config allows.
type Runner struct {
	Cfg *Config
	// Last is the latest snapshot, so logs can be read for whatever is
	// failing right now.
	Last  func() report.Snapshot
	Bench func(ctx context.Context) (string, error)

	mu   sync.Mutex
	last map[string]time.Time
}

// List is what the agent tells the hub it can do.
func (r *Runner) List() []report.Action {
	c := r.Cfg.Actions
	out := []report.Action{{Name: Recheck}, {Name: RunBenchmark}, {Name: CollectLogs, Targets: r.logTargets()}}
	if r.Cfg.Live {
		return out // the USB stick only looks
	}
	if len(c.RestartService) > 0 {
		out = append(out, report.Action{Name: RestartService, Targets: c.RestartService, Changes: true})
	}
	if len(c.RestartContainer) > 0 && r.Cfg.Docker != "" {
		out = append(out, report.Action{Name: RestartContainer, Targets: c.RestartContainer, Changes: true})
	}
	if len(c.CleanTemp) > 0 {
		out = append(out, report.Action{Name: CleanTemp, Changes: true})
	}
	if c.VacuumJournal && runtime.GOOS == "linux" {
		out = append(out, report.Action{Name: VacuumJournal, Changes: true})
	}
	if c.PruneImages && r.Cfg.Docker != "" {
		out = append(out, report.Action{Name: PruneImages, Changes: true})
	}
	if c.UpdatePackages && runtime.GOOS == "linux" {
		out = append(out, report.Action{Name: UpdatePackages, Changes: true})
	}
	if c.Reboot {
		out = append(out, report.Action{Name: Reboot, Changes: true})
	}
	return out
}

func (r *Runner) logTargets() []string {
	t := slices.Clone(r.Cfg.Actions.RestartService)
	t = append(t, r.Cfg.Actions.RestartContainer...)
	t = append(t, r.Cfg.WatchServices...)
	if r.Last != nil {
		s := r.Last()
		t = append(t, s.Failed...)
		for _, c := range s.Containers {
			if c.State != "running" || c.Health == "unhealthy" {
				t = append(t, c.Name)
			}
		}
	}
	slices.Sort(t)
	return slices.Compact(t)
}

// Allowed says whether this agent runs the job, and why not.
func (r *Runner) Allowed(j report.Job) error {
	for _, a := range r.List() {
		if a.Name != j.Action {
			continue
		}
		if len(a.Targets) == 0 {
			if j.Target != "" && j.Action != CollectLogs {
				return fmt.Errorf("%s takes no target", j.Action)
			}
			if j.Action == CollectLogs {
				return fmt.Errorf("there is nothing this agent reads logs for")
			}
			return nil
		}
		if !slices.Contains(a.Targets, j.Target) {
			return fmt.Errorf("%s isn't on this machine's list for %s (agent.yaml)", j.Target, j.Action)
		}
		return nil
	}
	if r.Cfg.Live && !Looks[j.Action] {
		return fmt.Errorf("the USB stick only looks; it never runs %s", j.Action)
	}
	return fmt.Errorf("%s isn't turned on in this machine's agent.yaml", j.Action)
}

// Run runs one job. It never runs a shell; each action is a fixed command
// or API call with the target as a single argument.
func (r *Runner) Run(ctx context.Context, j report.Job) report.Result {
	res := report.Result{ID: j.ID, Action: j.Action, Target: j.Target, At: time.Now().UTC()}
	if err := r.Allowed(j); err != nil {
		res.Err = err.Error()
		return res
	}
	if !Looks[j.Action] {
		key := j.Action + "|" + j.Target
		r.mu.Lock()
		if r.last == nil {
			r.last = map[string]time.Time{}
		}
		if t, ok := r.last[key]; ok && time.Since(t) < Cooldown {
			r.mu.Unlock()
			res.Err = fmt.Sprintf("%s ran %s ago; wait %s between runs", j.Action, time.Since(t).Round(time.Second), Cooldown)
			return res
		}
		r.last[key] = time.Now()
		r.mu.Unlock()
	}
	limit := 5 * time.Minute
	if j.Action == UpdatePackages {
		limit = 45 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := r.run(ctx, j)
	res.Output = redact.Line(trim(out, 16000))
	if err != nil {
		res.Err = redact.Line(err.Error())
	} else {
		res.OK = true
	}
	res.At = time.Now().UTC()
	return res
}

func (r *Runner) run(ctx context.Context, j report.Job) (string, error) {
	dk := probe.Docker{Socket: r.Cfg.Docker}
	isContainer := r.Cfg.Docker != "" && (slices.Contains(r.Cfg.Actions.RestartContainer, j.Target) || r.containerNamed(j.Target))
	switch j.Action {
	case Recheck:
		return "checking again now", nil
	case RunBenchmark:
		if r.Bench == nil {
			return "", errors.New("no benchmark here")
		}
		return r.Bench(ctx)
	case CollectLogs:
		if isContainer {
			b, err := dk.Do(ctx, "GET", "/containers/"+url.PathEscape(j.Target)+"/logs?stdout=1&stderr=1&tail=200&timestamps=1")
			return probe.DemuxLogs(b), err
		}
		return serviceLogs(ctx, j.Target)
	case RestartService:
		return restartService(ctx, j.Target)
	case RestartContainer:
		_, err := dk.Do(ctx, "POST", "/containers/"+url.PathEscape(j.Target)+"/restart?t=20")
		if err != nil {
			return "", err
		}
		return j.Target + " restarted", nil
	case PruneImages:
		b, err := dk.Do(ctx, "POST", `/images/prune?filters=`+url.QueryEscape(`{"dangling":["true"]}`))
		return string(b), err
	case CleanTemp:
		return cleanTemp(r.Cfg.Actions.CleanTemp, time.Duration(r.Cfg.Actions.CleanDays)*24*time.Hour)
	case VacuumJournal:
		b, err := exec.CommandContext(ctx, "journalctl", "--vacuum-size=500M").CombinedOutput()
		return string(b), err
	case Reboot:
		return reboot(ctx)
	case UpdatePackages:
		return updatePackages(ctx)
	}
	return "", fmt.Errorf("unknown action %s", j.Action)
}

func (r *Runner) containerNamed(name string) bool {
	if r.Last == nil {
		return false
	}
	for _, c := range r.Last().Containers {
		if c.Name == name {
			return true
		}
	}
	return false
}

// cleanTemp removes files older than age in the listed folders. It doesn't
// follow links or cross into other file systems' mount points, and it
// leaves folders in place.
func cleanTemp(dirs []string, age time.Duration) (string, error) {
	cut := time.Now().Add(-age)
	var n int
	var freed int64
	var errs []string
	for _, d := range dirs {
		if isSystemRoot(d) {
			errs = append(errs, d+" is a system folder; skipped")
			continue
		}
		filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if e.Type()&fs.ModeSymlink != 0 || !e.Type().IsRegular() {
				return nil
			}
			info, err := e.Info()
			if err != nil || info.ModTime().After(cut) {
				return nil
			}
			if os.Remove(p) == nil {
				n++
				freed += info.Size()
			}
			return nil
		})
	}
	out := fmt.Sprintf("removed %d files older than %s, %.1f MB freed", n, age, float64(freed)/1e6)
	if len(errs) > 0 {
		return out, errors.New(strings.Join(errs, "; "))
	}
	return out, nil
}

func trim(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}
