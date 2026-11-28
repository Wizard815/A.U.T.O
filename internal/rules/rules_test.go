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
