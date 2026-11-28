package agentd

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func serviceLogs(ctx context.Context, name string) (string, error) {
	return "", errors.New("reading service logs on Windows isn't built yet; look in Event Viewer")
}

func restartService(ctx context.Context, name string) (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return "", fmt.Errorf("no service called %s: %v", name, err)
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return "", err
		}
		for i := 0; i < 60; i++ {
			st, err := s.Query()
			if err != nil || st.State == svc.Stopped {
				break
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	if err := s.Start(); err != nil {
		return "", err
	}
	return name + " restarted", nil
}

func reboot(ctx context.Context) (string, error) {
	b, err := exec.CommandContext(ctx, "shutdown", "/r", "/t", "60", "/c", "A.U.T.O: reboot approved by Wizard").CombinedOutput()
	return string(b), err
}

func updatePackages(context.Context) (string, error) {
	return "", errors.New("updates on Windows go through Windows Update")
}
