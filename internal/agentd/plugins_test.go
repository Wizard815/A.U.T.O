//go:build !windows

package agentd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgent_Plugins(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
	}
	write("zfs", `echo '{"metrics":{"tank_free_pct":12.5,"bad name!":1},"problems":[{"key":"tank","severity":"warn","summary":"tank is 88% full","evidence":"password=hunter22"}]}'`, 0o755)
	write("slow.sh", "exec sleep 10", 0o755)
	write("open", `echo '{}'`, 0o777)
	write("notexec", `echo '{}'`, 0o644)
	write("junk", "echo hello", 0o755)
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("notes"), 0o644)

	p := &plugins{cfg: PluginConfig{Dir: dir, Every: time.Hour, Timeout: 500 * time.Millisecond}}
	start := time.Now()
	rs := p.Results(context.Background())
	if time.Since(start) > 5*time.Second {
		t.Fatal("a slow plugin held the round")
	}
	got := map[string]string{}
	for _, r := range rs {
		got[r.Name] = r.Err
	}
	if len(rs) != 5 {
		t.Fatalf("results %+v", rs)
	}
	zfs := rs[len(rs)-1]
	if zfs.Name != "zfs" || zfs.Err != "" || zfs.Metrics["tank_free_pct"] != 12.5 || len(zfs.Metrics) != 1 || len(zfs.Problems) != 1 {
		t.Fatalf("zfs %+v", zfs)
	}
	if strings.Contains(zfs.Problems[0].Evidence, "hunter22") {
		t.Fatal("a secret got through")
	}
	for name, want := range map[string]string{"slow": "longer than", "open": "other users", "notexec": "executable", "junk": "JSON"} {
		if !strings.Contains(got[name], want) {
			t.Errorf("%s: err %q, want %q", name, got[name], want)
		}
	}
	// Not due yet: the cached answer, no run.
	os.Remove(filepath.Join(dir, "slow.sh"))
	start = time.Now()
	rs = p.Results(context.Background())
	if time.Since(start) > 300*time.Millisecond || len(rs) != 4 {
		t.Fatalf("second round ran again or kept a removed plugin: %d results in %s", len(rs), time.Since(start))
	}
	// A folder others can write to: nothing runs.
	os.Chmod(dir, 0o777)
	rs = p.Results(context.Background())
	if len(rs) != 1 || rs[0].Name != "plugins.d" || rs[0].Err == "" {
		t.Fatalf("unsafe folder %+v", rs)
	}
}
