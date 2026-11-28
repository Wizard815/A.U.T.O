package rules

import (
	"testing"

	"github.com/wizard815/auto/internal/report"
)

func TestRules_Findings(t *testing.T) {
	s := report.Snapshot{
		CPU:        report.CPU{Threads: 4, Load5: 9},
		Mem:        report.Mem{TotalMB: 8000, UsedPct: 95},
		Disks:      []report.Disk{{Mount: "/", TotalGB: 100, UsedPct: 98}, {Mount: "/boot/efi", TotalGB: 0.2, UsedPct: 99}, {Mount: "/mnt/cache", TotalGB: 1000, UsedPct: 50, InodesUsedPct: 95}},
		Temps:      []report.Temp{{Sensor: "cpu", C: 70}, {Sensor: "nvme", C: 80, HighC: 75}},
		SMART:      []report.Smart{{Device: "/dev/sda", Passed: false}, {Device: "/dev/sdb", Passed: true, Pending: 3}, {Device: "/dev/nvme0", Passed: true, WearPct: 95}},
		Failed:     []string{"hermes.service"},
		Containers: []report.Container{{Name: "faith", State: "exited", ExitCode: 1}, {Name: "done", State: "exited"}, {Name: "argos", State: "running", Health: "unhealthy"}},
		Reach:      []report.Reach{{Target: "1.1.1.1:53", OK: false}},
	}
	got := map[string]string{}
	for _, f := range Check(s, Limits{Ignore: []string{"container:argos"}}) {
		got[f.Key] = f.Severity
	}
	want := map[string]string{"disk:/": "crit", "inodes:/mnt/cache": "warn", "memory": "warn", "cpu": "warn", "temp:nvme": "warn",
		"smart:/dev/sda": "crit", "smart:/dev/sdb": "warn", "smart:/dev/nvme0": "warn", "service:hermes.service": "warn",
		"container:faith": "warn", "reach:1.1.1.1:53": "warn"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q want %q", k, got[k], v)
		}
	}
	for _, k := range []string{"disk:/boot/efi", "temp:cpu", "container:done", "container:argos"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s should not be a finding", k)
		}
	}
}

func TestRules_BenchSlower(t *testing.T) {
	usual := Median([]report.Bench{{DiskWriteMB: 500, CPUAllScore: 1000}, {DiskWriteMB: 520, CPUAllScore: 1010}, {DiskWriteMB: 480, CPUAllScore: 990}})
	fs := Bench(report.Bench{DiskWriteMB: 200, CPUAllScore: 980}, usual, Limits{})
	if len(fs) != 1 || fs[0].Key != "bench:disk_write" {
		t.Fatalf("%+v", fs)
	}
}

func TestRules_UnraidLinuxAndPlugins(t *testing.T) {
	s := report.Snapshot{
		Unraid: &report.Unraid{ArrayState: "STARTED", ParityErrors: 4, Disks: []report.UnraidDisk{
			{Name: "parity", Status: "DISK_OK", TempC: 41},
			{Name: "disk1", Status: "DISK_DSBL"},
			{Name: "disk2", Status: "DISK_OK", Errors: 7},
			{Name: "disk3", Status: "DISK_OK", TempC: 56},
			{Name: "cache", Status: "DISK_OK", TempC: 72},
		}},
		Linux: &report.Linux{Distro: "apt", Updates: 30, SecurityUpdates: 5, RebootNeeded: true, OOMKills: 2, JournalErrors: 150},
		Plugins: []report.Plugin{
			{Name: "zfs", Problems: []report.Finding{{Key: "tank", Severity: "panic", Summary: "pool tank is degraded", Sustain: 99, Tags: []string{"auto-ok"}}}},
			{Name: "ups", Err: "took longer than 30s"},
		},
	}
	got := map[string]report.Finding{}
	for _, f := range Check(s, Limits{}) {
		got[f.Key] = f
	}
	want := map[string]string{"unraid:parity": "warn", "unraid:disk1": "crit", "unraid:disk2": "warn", "unraid:disk3:temp": "crit",
		"unraid:cache:temp": "warn", "linux:security-updates": "warn", "linux:reboot": "warn", "linux:oom": "warn", "linux:journal": "warn",
		"plugin:zfs:tank": "warn", "plugin:ups": "info"}
	for k, v := range want {
		if got[k].Severity != v {
			t.Errorf("%s: got %q want %q", k, got[k].Severity, v)
		}
	}
	for _, k := range []string{"unraid:array", "unraid:parity:temp", "linux:updates"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s should not be a finding", k)
		}
	}
	if f := got["plugin:zfs:tank"]; f.Sustain != 10 || f.Tags != nil || f.Check != "plugin" {
		t.Errorf("a plugin can't set its own tags or a huge sustain: %+v", f)
	}
	if fx := got["linux:security-updates"].Fixes; len(fx) != 1 || fx[0].Action != "update_packages" {
		t.Errorf("fixes %+v", fx)
	}
	s.Unraid = &report.Unraid{ArrayState: "STOPPED", ParityRunning: true, ParityErrors: 2}
	got = map[string]report.Finding{}
	for _, f := range Check(s, Limits{}) {
		got[f.Key] = f
	}
	if got["unraid:array"].Severity != "warn" {
		t.Error("a stopped array should be a problem")
	}
	if _, ok := got["unraid:parity"]; ok {
		t.Error("errors during a running check aren't final yet")
	}
}
