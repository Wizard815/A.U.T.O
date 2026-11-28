//go:build !windows

package agentd

import (
	"context"
	"errors"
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
