//go:build !windows

package agentd

import (
	"context"
	"errors"
	"os"
	"os/exec"
)

func serviceLogs(ctx context.Context, unit string) (string, error) {
	if bin, err := exec.LookPath("journalctl"); err == nil {
		b, err := exec.CommandContext(ctx, bin, "-u", unit, "-n", "200", "--no-pager", "-o", "short-iso").CombinedOutput()
		return string(b), err
	}
	return "", errors.New("no journal on this machine; logs can be read for containers only")
}

func restartService(ctx context.Context, unit string) (string, error) {
	if bin, err := exec.LookPath("systemctl"); err == nil {
		b, err := exec.CommandContext(ctx, bin, "restart", "--", unit).CombinedOutput()
		if err == nil {
			return unit + " restarted", nil
		}
		return string(b), err
	}
	if bin, err := exec.LookPath("rc-service"); err == nil {
		b, err := exec.CommandContext(ctx, bin, unit, "restart").CombinedOutput()
		return string(b), err
	}
	return "", errors.New("no systemctl or rc-service here")
}

func reboot(ctx context.Context) (string, error) {
	// A minute's delay so the result reaches the hub first.
	b, err := exec.CommandContext(ctx, "shutdown", "-r", "+1", "A.U.T.O: reboot approved by Wizard").CombinedOutput()
	return string(b), err
}

// updatePackages: Debian/Ubuntu run unattended-upgrade when it's there
// (what the distro already trusts), else a plain upgrade; Fedora takes
// security updates only; Arch does a full -Syu (it has no partial upgrades).
func updatePackages(ctx context.Context) (string, error) {
	run := func(env []string, name string, args ...string) (string, error) {
		c := exec.CommandContext(ctx, name, args...)
		c.Env = append(os.Environ(), env...)
		b, err := c.CombinedOutput()
		return string(b), err
	}
	deb := []string{"DEBIAN_FRONTEND=noninteractive"}
	switch {
	case have("apt-get"):
		out, err := run(deb, "apt-get", "update", "-q")
		if err != nil {
			return out, err
		}
		if have("unattended-upgrade") {
			o, err := run(deb, "unattended-upgrade", "-v")
			return out + o, err
		}
		o, err := run(deb, "apt-get", "-y", "-q", "-o", "Dpkg::Options::=--force-confold", "upgrade")
		return out + o, err
	case have("dnf"):
		return run(nil, "dnf", "-y", "-q", "upgrade", "--security")
	case have("pacman"):
		return run(nil, "pacman", "-Syu", "--noconfirm")
	}
	return "", errors.New("no apt, dnf or pacman here")
}

func have(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}
