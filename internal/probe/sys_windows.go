package probe

import (
	"context"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func dmi() (model, serial string) {
	// PowerShell's CIM is on every Windows 10/11; no shell string is built
	// from outside input.
	q := func(class, prop string) string {
		b, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-CimInstance -ClassName "+class+")."+prop).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	model = strings.TrimSpace(q("Win32_ComputerSystem", "Manufacturer") + " " + q("Win32_ComputerSystem", "Model"))
	serial = q("Win32_BIOS", "SerialNumber")
	return model, serial
}

// failedServices on Windows: many automatic services stop on purpose, so
// only the services named in the agent's config are watched.
func failedServices(ctx context.Context, watch []string) ([]string, error) {
	if len(watch) == 0 {
		return nil, nil
	}
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	var out []string
	for _, name := range watch {
		s, err := m.OpenService(name)
		if err != nil {
			out = append(out, name)
			continue
		}
		st, err := s.Query()
		s.Close()
		if err != nil || st.State != svc.Running {
			out = append(out, name)
		}
	}
	return out, nil
}
