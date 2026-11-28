package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wizard815/auto/internal/report"
)

// Docker is a tiny Docker Engine API client. Socket is a unix socket path
// (/var/run/docker.sock) or a socket proxy address (tcp://auto-docker-proxy:2375
// or http://...), which is safer: the proxy lets through only what it allows.
type Docker struct{ Socket string }

// remote is the base URL when Socket is a TCP address.
func (d Docker) remote() string {
	switch {
	case strings.HasPrefix(d.Socket, "tcp://"):
		return "http://" + strings.TrimPrefix(d.Socket, "tcp://")
	case strings.HasPrefix(d.Socket, "http://"), strings.HasPrefix(d.Socket, "https://"):
		return strings.TrimRight(d.Socket, "/")
	}
	return ""
}

func (d Docker) client() *http.Client {
	if d.remote() != "" {
		return &http.Client{Timeout: 30 * time.Second}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, "unix", strings.TrimPrefix(d.Socket, "unix://"))
		}}}
}

// Do sends one request and returns the body, or an error with Docker's message.
func (d Docker) Do(ctx context.Context, method, path string) ([]byte, error) {
	base := d.remote()
	if base == "" {
		base = "http://docker"
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("Docker isn't answering on %s: %v", d.Socket, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		var m struct {
			Message string `json:"message"`
		}
		json.Unmarshal(b, &m)
		if resp.StatusCode == 403 && d.remote() != "" {
			return nil, fmt.Errorf("the Docker socket proxy at %s doesn't allow %s %s; turn it on in the proxy's settings if you want it", d.Socket, method, strings.SplitN(path, "?", 2)[0])
		}
		return nil, fmt.Errorf("Docker answered %d: %s", resp.StatusCode, m.Message)
	}
	return b, nil
}

var exitRe = regexp.MustCompile(`Exited \((-?\d+)\)`)

func containers(ctx context.Context, socket string) ([]report.Container, error) {
	b, err := Docker{socket}.Do(ctx, "GET", "/containers/json?all=1")
	if err != nil {
		return nil, err
	}
	var list []struct {
		Names  []string `json:"Names"`
		State  string   `json:"State"`
		Status string   `json:"Status"`
		Labels map[string]string
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	var out []report.Container
	for _, c := range list {
		if c.Labels["auto.enable"] == "false" {
			continue
		}
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		ct := report.Container{Name: name, State: c.State}
		switch {
		case strings.Contains(c.Status, "(unhealthy)"):
			ct.Health = "unhealthy"
		case strings.Contains(c.Status, "(healthy)"):
			ct.Health = "healthy"
		case strings.Contains(c.Status, "health: starting"):
			ct.Health = "starting"
		}
		if m := exitRe.FindStringSubmatch(c.Status); m != nil {
			ct.ExitCode, _ = strconv.Atoi(m[1])
		}
		out = append(out, ct)
	}
	return out, nil
}

// DemuxLogs turns Docker's multiplexed log stream into plain text.
func DemuxLogs(b []byte) string {
	var sb strings.Builder
	for len(b) >= 8 && (b[0] == 0 || b[0] == 1 || b[0] == 2) && b[1] == 0 && b[2] == 0 && b[3] == 0 {
		n := int(b[4])<<24 | int(b[5])<<16 | int(b[6])<<8 | int(b[7])
		b = b[8:]
		if n > len(b) {
			n = len(b)
		}
		sb.Write(b[:n])
		b = b[n:]
	}
	sb.Write(b) // a TTY container sends plain text
	return sb.String()
}
