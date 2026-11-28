package probe

import (
	"context"
	"os"
	"os/exec"
	"strings"
)

func dmi() (model, serial string) {
	rd := func(f string) string {
		b, _ := os.ReadFile(hostPath("/sys/class/dmi/id/" + f))
		v := strings.TrimSpace(string(b))
		switch strings.ToLower(v) {
		case "", "to be filled by o.e.m.", "default string", "system product name", "system serial number", "none", "0":
			return ""
		}
		return v
	}
	model = strings.TrimSpace(rd("sys_vendor") + " " + rd("product_name"))
	serial = rd("product_serial")
	if serial == "" {
		serial = rd("board_serial")
	}
	if serial == "" {
		serial = rd("product_uuid")
	}
	return model, serial
}

// failedServices reads systemd's failed units, or for OpenRC (the USB
// stick, Alpine) the crashed ones. Named services that aren't running are
// added too.
func failedServices(ctx context.Context, watch []string) ([]string, error) {
	var out []string
	if bin, err := exec.LookPath("systemctl"); err == nil {
		b, err := exec.CommandContext(ctx, bin, "list-units", "--state=failed", "--plain", "--no-legend", "--no-pager").Output()
		if err != nil {
			// Inside a container without systemd running this fails; that's normal.
			return nil, nil
		}
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				out = append(out, f[0])
			}
		}
		for _, w := range watch {
			if exec.CommandContext(ctx, bin, "is-active", "--quiet", w).Run() != nil && !contains(out, w) && !contains(out, w+".service") {
				out = append(out, w)
			}
		}
		return out, nil
	}
	if bin, err := exec.LookPath("rc-status"); err == nil {
		b, _ := exec.CommandContext(ctx, bin, "--crashed").Output()
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				out = append(out, f[0])
			}
		}
	}
	return out, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
