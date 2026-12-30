// Package probe takes a snapshot of the machine the agent runs on. It works
// on Linux, Windows and macOS; parts a platform doesn't have stay empty.
package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/sensors"

	"github.com/wizard815/auto/internal/report"
)

// Options say what to look at beyond the basics.
type Options struct {
	Name     string   // shown name; the hostname when empty
	Live     bool     // booted from the USB stick
	Reach    []string // "host:port" (TCP) or "http(s)://..." (GET)
	Docker   string   // Docker socket path; "" skips containers
	SMART    bool     // run smartctl when it's installed
	Services []string // services to watch by name (Windows, OpenRC); systemd's failed list is always read
	SkipFS   []string // file system types to leave out, on top of the built-in list
}

// Take builds one snapshot. It never fails: each probe that errors adds a
// line to Errors instead.
func Take(ctx context.Context, o Options) report.Snapshot {
	s := report.Snapshot{TakenAt: time.Now().UTC()}
	fail := func(what string, err error) {
		if err != nil {
			s.Errors = append(s.Errors, what+": "+err.Error())
		}
	}

	if h, err := host.InfoWithContext(ctx); err == nil {
		s.Host = report.Host{Name: h.Hostname, OS: h.OS, Platform: strings.TrimSpace(h.Platform + " " + h.PlatformVersion),
			Kernel: h.KernelVersion, Arch: runtime.GOARCH, UptimeS: h.Uptime}
		if h.VirtualizationRole == "guest" {
			s.Host.Virtual = h.VirtualizationSystem
		}
	} else {
		fail("host", err)
		s.Host.OS, s.Host.Arch = runtime.GOOS, runtime.GOARCH
	}
	if unraid := unraidVersion(); unraid != "" {
		s.Host.Platform = "unraid " + unraid
	}
	if o.Name != "" {
		s.Host.Name = o.Name
	}
	s.Host.Model, s.Host.Serial = dmi()
	s.Host.Live = o.Live

	if p, err := cpu.PercentWithContext(ctx, time.Second, false); err == nil && len(p) > 0 {
		s.CPU.UsedPct = round(p[0])
	} else {
		fail("cpu", err)
	}
	s.CPU.Threads, _ = cpu.CountsWithContext(ctx, true)
	s.CPU.Cores, _ = cpu.CountsWithContext(ctx, false)
	if info, err := cpu.InfoWithContext(ctx); err == nil && len(info) > 0 {
		s.CPU.Model = strings.TrimSpace(info[0].ModelName)
	}
	if l, err := load.AvgWithContext(ctx); err == nil {
		s.CPU.Load1, s.CPU.Load5, s.CPU.Load15 = round(l.Load1), round(l.Load5), round(l.Load15)
	}

	if v, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		s.Mem.TotalMB, s.Mem.UsedPct = v.Total>>20, round(v.UsedPercent)
	} else {
		fail("memory", err)
	}
	if sw, err := mem.SwapMemoryWithContext(ctx); err == nil {
		s.Mem.SwapTotalMB, s.Mem.SwapUsedPct = sw.Total>>20, round(sw.UsedPercent)
	}

	s.Disks = disks(ctx, o.SkipFS, fail)
	s.Temps = temps(ctx)
	if o.SMART {
		var err error
		s.SMART, err = smart(ctx)
		fail("smart", err)
	}
	failed, err := failedServices(ctx, o.Services)
	fail("services", err)
	s.Failed = failed
	if o.Docker != "" {
		cs, err := containers(ctx, o.Docker)
		fail("docker", err)
		s.Containers = cs
	}
	s.Net = netIfs(ctx)
	s.Reach = reach(ctx, o.Reach)
	s.Unraid = unraid()
	if !o.Live {
		s.Linux = distro(ctx)
	}
	return s
}

var skipFS = map[string]bool{"tmpfs": true, "devtmpfs": true, "overlay": true, "squashfs": true, "proc": true, "sysfs": true,
	"cgroup": true, "cgroup2": true, "nsfs": true, "autofs": true, "efivarfs": true, "ramfs": true, "iso9660": true,
	"fuse.lxcfs": true, "devpts": true, "mqueue": true, "debugfs": true, "tracefs": true, "securityfs": true, "pstore": true,
	"bpf": true, "configfs": true, "devfs": true, "fusectl": true, "hugetlbfs": true, "binfmt_misc": true, "rootfs": true, "shm": true}

// macSkip leaves out Mac mounts that can't be cleaned from here: read-only
// images (Xcode's simulator runtimes and the sealed system volume are always
// full) and network shares, which belong to the machine that serves them.
func macSkip(fs string, opts []string) bool {
	switch fs {
	case "smbfs", "nfs", "afpfs", "webdav":
		return true
	}
	return slices.Contains(opts, "ro")
}

func disks(ctx context.Context, extra []string, fail func(string, error)) []report.Disk {
	parts, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		fail("disks", err)
		return nil
	}
	skip := map[string]bool{}
	for _, f := range extra {
		skip[f] = true
	}
	seen := map[string]bool{}
	var out []report.Disk
	for _, p := range parts {
		if skipFS[p.Fstype] || skip[p.Fstype] || seen[p.Device+"|"+p.Fstype] && p.Device != "shfs" {
			continue
		}
		if runtime.GOOS == "darwin" && macSkip(p.Fstype, p.Opts) {
			continue
		}
		// Docker's own bind mounts of single files show up as partitions too.
		if strings.HasPrefix(p.Mountpoint, "/etc/") || strings.HasPrefix(p.Mountpoint, "/var/lib/docker/") {
			continue
		}
		u, err := disk.UsageWithContext(ctx, hostPath(p.Mountpoint))
		if err != nil || u.Total == 0 {
			continue
		}
		seen[p.Device+"|"+p.Fstype] = true
		out = append(out, report.Disk{Mount: p.Mountpoint, Device: p.Device, FS: p.Fstype,
			TotalGB: round(float64(u.Total) / 1e9), UsedPct: round(u.UsedPercent), InodesUsedPct: round(u.InodesUsedPercent)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out
}

func temps(ctx context.Context) []report.Temp {
	ts, _ := sensors.TemperaturesWithContext(ctx)
	// Keep the hottest reading per sensor name; per-core lines add nothing.
	best := map[string]report.Temp{}
	for _, t := range ts {
		if t.Temperature <= 0 || t.Temperature > 150 {
			continue
		}
		name := t.SensorKey
		for _, suf := range []string{"_input", "_core_0", "_core_1"} {
			name = strings.TrimSuffix(name, suf)
		}
		if b, ok := best[name]; !ok || t.Temperature > b.C {
			best[name] = report.Temp{Sensor: name, C: round(t.Temperature), HighC: t.High}
		}
	}
	out := make([]report.Temp, 0, len(best))
	for _, t := range best {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Sensor < out[j].Sensor })
	return out
}

func netIfs(ctx context.Context) []report.NetIf {
	ifs, err := gnet.InterfacesWithContext(ctx)
	if err != nil {
		return nil
	}
	var out []report.NetIf
	for _, i := range ifs {
		if i.Name == "lo" || strings.HasPrefix(i.Name, "veth") || strings.HasPrefix(i.Name, "br-") || strings.HasPrefix(i.Name, "docker") || strings.HasPrefix(i.Name, "Loopback") {
			continue
		}
		n := report.NetIf{Name: i.Name}
		for _, f := range i.Flags {
			if f == "up" {
				n.Up = true
			}
		}
		for _, a := range i.Addrs {
			if !strings.HasPrefix(a.Addr, "fe80:") {
				n.Addrs = append(n.Addrs, a.Addr)
			}
		}
		out = append(out, n)
	}
	return out
}

func reach(ctx context.Context, targets []string) []report.Reach {
	var out []report.Reach
	for _, t := range targets {
		r := report.Reach{Target: t}
		start := time.Now()
		var err error
		if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
			var req *http.Request
			req, err = http.NewRequestWithContext(ctx, "GET", t, nil)
			if err == nil {
				c := &http.Client{Timeout: 5 * time.Second}
				var resp *http.Response
				resp, err = c.Do(req)
				if err == nil {
					resp.Body.Close()
					if resp.StatusCode >= 500 {
						err = fmt.Errorf("answered %d", resp.StatusCode)
					}
				}
			}
		} else {
			var c net.Conn
			d := net.Dialer{Timeout: 5 * time.Second}
			c, err = d.DialContext(ctx, "tcp", t)
			if err == nil {
				c.Close()
			}
		}
		r.Ms = round(float64(time.Since(start).Microseconds()) / 1000)
		if err != nil {
			r.Err = err.Error()
		} else {
			r.OK = true
		}
		out = append(out, r)
	}
	return out
}

// smart reads every drive smartctl can see. Without smartctl it says nothing.
func smart(ctx context.Context) ([]report.Smart, error) {
	bin, err := exec.LookPath("smartctl")
	if err != nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	raw, _ := exec.CommandContext(ctx, bin, "--scan-open", "--json").Output()
	var scan struct {
		Devices []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(raw, &scan); err != nil {
		return nil, fmt.Errorf("smartctl --scan-open: %v", err)
	}
	var out []report.Smart
	for _, d := range scan.Devices {
		// smartctl's exit code is a bit mask of drive problems, so the
		// JSON is read whatever it returns.
		b, _ := exec.CommandContext(ctx, bin, "-a", "-j", "-d", d.Type, d.Name).Output()
		out = append(out, ParseSmart(d.Name, b))
	}
	return out, nil
}

// ParseSmart reads one `smartctl -a -j` answer.
func ParseSmart(dev string, b []byte) report.Smart {
	var j struct {
		Model       string `json:"model_name"`
		SmartStatus *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
		Attrs struct {
			Table []struct {
				ID  int `json:"id"`
				Raw struct {
					Value int64 `json:"value"`
				} `json:"raw"`
			} `json:"table"`
		} `json:"ata_smart_attributes"`
		PowerOn struct {
			Hours int64 `json:"hours"`
		} `json:"power_on_time"`
		Temp struct {
			Current int64 `json:"current"`
		} `json:"temperature"`
		NVMe *struct {
			PercentageUsed int64 `json:"percentage_used"`
			MediaErrors    int64 `json:"media_errors"`
		} `json:"nvme_smart_health_information_log"`
		Smartctl struct {
			Messages []struct {
				String   string `json:"string"`
				Severity string `json:"severity"`
			} `json:"messages"`
		} `json:"smartctl"`
	}
	s := report.Smart{Device: dev}
	if err := json.Unmarshal(b, &j); err != nil {
		s.Err = "smartctl gave no JSON"
		return s
	}
	s.Model, s.PowerOnH, s.TempC = j.Model, j.PowerOn.Hours, j.Temp.Current
	if j.SmartStatus == nil {
		for _, m := range j.Smartctl.Messages {
			if m.Severity == "error" {
				s.Err = m.String
			}
		}
		if s.Err == "" {
			s.Err = "no SMART status (USB bridge or virtual disk?)"
		}
		return s
	}
	s.Passed = j.SmartStatus.Passed
	for _, a := range j.Attrs.Table {
		switch a.ID {
		case 5:
			s.Reallocated = a.Raw.Value
		case 197:
			s.Pending = a.Raw.Value
		}
	}
	if j.NVMe != nil {
		s.WearPct = j.NVMe.PercentageUsed
		s.Pending += j.NVMe.MediaErrors
	}
	return s
}

func unraidVersion() string {
	b, err := os.ReadFile(hostPath("/etc/unraid-version"))
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(b))
	v = strings.TrimPrefix(v, "version=")
	return strings.Trim(v, `"`)
}

// hostPath maps a path under HOST_ROOT when the agent runs in a container
// with the host's / mounted (Unraid).
func hostPath(p string) string {
	if r := os.Getenv("HOST_ROOT"); r != "" {
		return strings.TrimRight(r, "/") + p
	}
	return p
}

func round(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }
