package probe

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/redact"
	"github.com/wizard815/auto/internal/report"
)

// UpdatesEvery: how often the package manager is asked (it's slow).
var UpdatesEvery = 6 * time.Hour

var upd struct {
	sync.Mutex
	at     time.Time
	tool   string
	n, sec int
}

// distro adds what a normal Debian/Ubuntu, Fedora or Arch box knows:
// pending updates, reboot needed, memory kills and log errors. In a
// container looking at another host (HOST_ROOT) it says nothing.
func distro(ctx context.Context) *report.Linux {
	if os.Getenv("HOST_ROOT") != "" || unraidVersion() != "" {
		return nil
	}
	l := &report.Linux{}
	upd.Lock()
	if time.Since(upd.at) >= UpdatesEvery {
		upd.tool, upd.n, upd.sec = updates(ctx)
		upd.at = time.Now()
	}
	l.Distro, l.Updates, l.SecurityUpdates, l.UpdatesAt = upd.tool, upd.n, upd.sec, upd.at.Unix()
	upd.Unlock()

	if b, err := os.ReadFile("/var/run/reboot-required"); err == nil {
		l.RebootNeeded, l.RebootWhy = true, strings.TrimSpace(string(b))
		if p, err := os.ReadFile("/var/run/reboot-required.pkgs"); err == nil {
			l.RebootWhy += " (" + strings.Join(strings.Fields(string(p)), ", ") + ")"
		}
	} else if kernelGone() {
		l.RebootNeeded, l.RebootWhy = true, "the running kernel was updated (its modules are gone)"
	}

	if bin, err := exec.LookPath("journalctl"); err == nil {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if b, err := exec.CommandContext(ctx, bin, "-p", "err", "-q", "--since=-1h", "--no-pager", "-o", "cat").Output(); err == nil {
			lines := nonEmpty(b)
			l.JournalErrors = len(lines)
			if n := len(lines); n > 0 {
				l.LastErrors = redact.Line(strings.Join(lines[max(0, n-5):], "\n"))
			}
		}
		if b, err := exec.CommandContext(ctx, bin, "-k", "-q", "--since=-1h", "--no-pager", "-o", "cat").Output(); err == nil {
			for _, line := range nonEmpty(b) {
				if strings.Contains(line, "Out of memory: Killed process") || strings.Contains(line, "oom-kill:") && strings.Contains(line, "task=") {
					l.OOMKills++
				}
			}
		}
	}
	return l
}

func nonEmpty(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// kernelGone is the Arch case: pacman replaced the kernel, so the running
// one's modules folder no longer exists until a reboot.
func kernelGone() bool {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return false
	}
	ents, _ := os.ReadDir("/usr/lib/modules")
	if len(ents) == 0 {
		return false
	}
	_, err = os.Stat(filepath.Join("/usr/lib/modules", strings.TrimSpace(string(b))))
	return os.IsNotExist(err)
}

// updates counts pending updates from the local package lists (it doesn't
// refresh them; the distro's own timer does that).
func updates(ctx context.Context) (tool string, n, sec int) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	switch {
	case has("apt-get"):
		b, _ := exec.CommandContext(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade").Output()
		for _, l := range nonEmpty(b) {
			if strings.HasPrefix(l, "Inst ") {
				n++
				if strings.Contains(l, "-security") {
					sec++
				}
			}
		}
		return "apt", n, sec
	case has("dnf"):
		b, _ := exec.CommandContext(ctx, "dnf", "-q", "--cacheonly", "check-update").Output()
		for _, l := range nonEmpty(b) {
			if len(strings.Fields(l)) == 3 && !strings.HasPrefix(l, "Obsoleting") {
				n++
			}
		}
		s, _ := exec.CommandContext(ctx, "dnf", "-q", "--cacheonly", "updateinfo", "list", "--security").Output()
		sec = len(nonEmpty(s))
		return "dnf", n, sec
	case has("pacman"):
		// pacman has no security channel; checkupdates (pacman-contrib) is
		// the fresh list, pacman -Qu the local one.
		var b []byte
		if has("checkupdates") {
			b, _ = exec.CommandContext(ctx, "checkupdates").Output()
		} else {
			b, _ = exec.CommandContext(ctx, "pacman", "-Qu").Output()
		}
		return "pacman", len(nonEmpty(b)), 0
	}
	return "", 0, 0
}

func has(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}
