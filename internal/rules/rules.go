// Package rules turns a snapshot into findings with plain code. This is the
// first and cheapest layer: most rounds end here with nothing to decide.
package rules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/wizard815/auto/internal/report"
)

// Limits are the thresholds. Zero values take the defaults.
type Limits struct {
	DiskWarn   float64 `yaml:"disk_warn" json:"disk_warn"`
	DiskCrit   float64 `yaml:"disk_crit" json:"disk_crit"`
	InodesWarn float64 `yaml:"inodes_warn" json:"inodes_warn"`
	MemWarn    float64 `yaml:"mem_warn" json:"mem_warn"`
	SwapWarn   float64 `yaml:"swap_warn" json:"swap_warn"`
	LoadWarn   float64 `yaml:"load_warn" json:"load_warn"` // load1 per thread
	TempWarn   float64 `yaml:"temp_warn" json:"temp_warn"`
	TempCrit   float64 `yaml:"temp_crit" json:"temp_crit"`
	WearWarn   int64   `yaml:"wear_warn" json:"wear_warn"`
	BenchDrop  float64 `yaml:"bench_drop" json:"bench_drop"` // fraction slower than usual
	// Ignore lists finding keys or key prefixes ("disk:/boot", "container:") to skip.
	Ignore []string `yaml:"ignore" json:"ignore,omitempty"`
}

func (l Limits) withDefaults() Limits {
	d := func(v *float64, def float64) {
		if *v == 0 {
			*v = def
		}
	}
	d(&l.DiskWarn, 90)
	d(&l.DiskCrit, 97)
	d(&l.InodesWarn, 90)
	d(&l.MemWarn, 92)
	d(&l.SwapWarn, 50)
	d(&l.LoadWarn, 2)
	d(&l.TempWarn, 85)
	d(&l.TempCrit, 95)
	d(&l.BenchDrop, 0.35)
	if l.WearWarn == 0 {
		l.WearWarn = 90
	}
	return l
}

// Check runs every rule on one snapshot. Findings come back sorted by key.
func Check(s report.Snapshot, lim Limits) []report.Finding {
	lim = lim.withDefaults()
	var out []report.Finding
	add := func(f report.Finding) {
		for _, ig := range lim.Ignore {
			if ig != "" && (f.Key == ig || (strings.HasSuffix(ig, ":") && strings.HasPrefix(f.Key, ig)) || strings.HasPrefix(f.Key, ig+"/")) {
				return
			}
		}
		out = append(out, f)
	}

	for _, d := range s.Disks {
		if d.TotalGB < 0.5 {
			continue // tiny boot and firmware partitions fill up by design
		}
		if d.UsedPct >= lim.DiskWarn {
			sev := report.Warn
			if d.UsedPct >= lim.DiskCrit {
				sev = report.Crit
			}
			f := report.Finding{Key: "disk:" + d.Mount, Check: "disk", Severity: sev,
				Summary:  fmt.Sprintf("%s is %.0f%% full", d.Mount, d.UsedPct),
				Evidence: fmt.Sprintf("%.0f GB %s on %s, %.1f%% used", d.TotalGB, d.FS, d.Device, d.UsedPct),
				Fixes:    []report.Fix{{Action: "clean_temp"}, {Action: "vacuum_journal"}, {Action: "prune_images"}}}
			add(f)
		}
		if d.InodesUsedPct >= lim.InodesWarn {
			add(report.Finding{Key: "inodes:" + d.Mount, Check: "inodes", Severity: report.Warn,
				Summary:  fmt.Sprintf("%s is out of room for new files (%.0f%% of inodes used)", d.Mount, d.InodesUsedPct),
				Evidence: "lots of small files; usually a cache or log folder",
				Fixes:    []report.Fix{{Action: "clean_temp"}}})
		}
	}

	if s.Mem.TotalMB > 0 && s.Mem.UsedPct >= lim.MemWarn && (s.Mem.SwapTotalMB == 0 || s.Mem.SwapUsedPct >= lim.SwapWarn) {
		add(report.Finding{Key: "memory", Check: "memory", Severity: report.Warn, Sustain: 3,
			Summary:  fmt.Sprintf("memory is %.0f%% used", s.Mem.UsedPct),
			Evidence: fmt.Sprintf("%d MB total, swap %.0f%% of %d MB", s.Mem.TotalMB, s.Mem.SwapUsedPct, s.Mem.SwapTotalMB)})
	}
	if s.CPU.Threads > 0 && s.CPU.Load5/float64(s.CPU.Threads) >= lim.LoadWarn {
		add(report.Finding{Key: "cpu", Check: "cpu", Severity: report.Warn, Sustain: 3,
			Summary:  fmt.Sprintf("the CPU is overloaded (load %.1f on %d threads)", s.CPU.Load5, s.CPU.Threads),
			Evidence: fmt.Sprintf("load %.1f / %.1f / %.1f, %.0f%% busy", s.CPU.Load1, s.CPU.Load5, s.CPU.Load15, s.CPU.UsedPct)})
	}

	for _, t := range s.Temps {
		warn := lim.TempWarn
		if t.HighC > 0 && t.HighC < warn {
			warn = t.HighC
		}
		if t.C >= warn {
			sev := report.Warn
			if t.C >= lim.TempCrit {
				sev = report.Crit
			}
			add(report.Finding{Key: "temp:" + t.Sensor, Check: "temp", Severity: sev, Sustain: 2,
				Summary:  fmt.Sprintf("%s is hot (%.0f °C)", t.Sensor, t.C),
				Evidence: fmt.Sprintf("warning at %.0f °C", warn)})
		}
	}

	for _, d := range s.SMART {
		key := "smart:" + d.Device
		switch {
		case d.Err != "":
			add(report.Finding{Key: key, Check: "smart", Severity: report.Info,
				Summary: "couldn't read the health of " + d.Device, Evidence: d.Err})
		case !d.Passed:
			add(report.Finding{Key: key, Check: "smart", Severity: report.Crit,
				Summary:  d.Device + " says it is failing (SMART)",
				Evidence: smartLine(d), Tags: []string{"backup-now"}})
		case d.Reallocated > 0 || d.Pending > 0:
			add(report.Finding{Key: key, Check: "smart", Severity: report.Warn,
				Summary: d.Device + " has bad sectors", Evidence: smartLine(d)})
		case d.WearPct >= lim.WearWarn:
			add(report.Finding{Key: key, Check: "smart", Severity: report.Warn,
				Summary: fmt.Sprintf("%s is %d%% worn out", d.Device, d.WearPct), Evidence: smartLine(d)})
		}
	}

	for _, u := range s.Failed {
		add(report.Finding{Key: "service:" + u, Check: "service", Severity: report.Warn,
			Summary: u + " has failed", Fixes: []report.Fix{{Action: "collect_logs", Target: u}, {Action: "restart_service", Target: u}}})
	}

	for _, c := range s.Containers {
		var sum string
		switch {
		case c.Health == "unhealthy":
			sum = c.Name + " is unhealthy"
		case c.State == "restarting":
			sum = c.Name + " keeps restarting"
		case c.State == "exited" && c.ExitCode != 0:
			sum = fmt.Sprintf("%s stopped with an error (exit %d)", c.Name, c.ExitCode)
		case c.State == "dead":
			sum = c.Name + " is dead"
		}
		if sum != "" {
			add(report.Finding{Key: "container:" + c.Name, Check: "container", Severity: report.Warn,
				Summary: sum, Evidence: fmt.Sprintf("state %s, health %q, %d restarts", c.State, c.Health, c.Restarts),
				Fixes: []report.Fix{{Action: "collect_logs", Target: c.Name}, {Action: "restart_container", Target: c.Name}}})
		}
	}

	for _, r := range s.Reach {
		if !r.OK {
			add(report.Finding{Key: "reach:" + r.Target, Check: "reach", Severity: report.Warn, Sustain: 2,
				Summary: "can't reach " + r.Target, Evidence: r.Err})
		}
	}

	if len(s.Errors) > 0 {
		add(report.Finding{Key: "probe", Check: "probe", Severity: report.Info,
			Summary: "some checks couldn't run", Evidence: strings.Join(s.Errors, "; ")})
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func smartLine(d report.Smart) string {
	return fmt.Sprintf("%s: passed=%v, reallocated %d, pending %d, %d h on, %d °C, wear %d%%",
		d.Model, d.Passed, d.Reallocated, d.Pending, d.PowerOnH, d.TempC, d.WearPct)
}

// Bench compares a benchmark with this machine's usual numbers (the median
// of earlier runs) and says what got slower.
func Bench(cur report.Bench, usual report.Bench, lim Limits) []report.Finding {
	lim = lim.withDefaults()
	var out []report.Finding
	cmp := func(key, what string, now, was float64) {
		if was <= 0 || now <= 0 {
			return
		}
		if drop := 1 - now/was; drop >= lim.BenchDrop {
			out = append(out, report.Finding{Key: "bench:" + key, Check: "bench", Severity: report.Warn,
				Summary:  fmt.Sprintf("%s is %.0f%% slower than usual", what, drop*100),
				Evidence: fmt.Sprintf("%.0f now, %.0f usual", now, was)})
		}
	}
	cmp("cpu", "the CPU", cur.CPUAllScore, usual.CPUAllScore)
	cmp("mem", "memory", cur.MemMBs, usual.MemMBs)
	cmp("disk_write", "writing to disk", cur.DiskWriteMB, usual.DiskWriteMB)
	cmp("disk_read", "reading from disk", cur.DiskReadMB, usual.DiskReadMB)
	return out
}

// Median of earlier benchmarks, field by field.
func Median(bs []report.Bench) report.Bench {
	pick := func(f func(report.Bench) float64) float64 {
		var v []float64
		for _, b := range bs {
			if x := f(b); x > 0 {
				v = append(v, x)
			}
		}
		if len(v) == 0 {
			return 0
		}
		sort.Float64s(v)
		return v[len(v)/2]
	}
	return report.Bench{
		CPUScore:    pick(func(b report.Bench) float64 { return b.CPUScore }),
		CPUAllScore: pick(func(b report.Bench) float64 { return b.CPUAllScore }),
		MemMBs:      pick(func(b report.Bench) float64 { return b.MemMBs }),
		DiskWriteMB: pick(func(b report.Bench) float64 { return b.DiskWriteMB }),
		DiskReadMB:  pick(func(b report.Bench) float64 { return b.DiskReadMB }),
	}
}

// Rank orders severities for sorting and "worst" picks.
func Rank(sev string) int {
	switch sev {
	case report.Crit:
		return 3
	case report.Warn:
		return 2
	case report.Info:
		return 1
	}
	return 0
}
