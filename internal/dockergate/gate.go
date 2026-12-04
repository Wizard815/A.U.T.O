// Package dockergate is a cut-down Docker socket inside the app's own
// container, in place of a separate socket proxy container.
//
// The gate runs as root, holds the real socket and lets through only the
// calls listed in its Rules. The app runs as an unprivileged user that can't
// open the socket itself, so it gets only what the gate allows: the same
// wall the docker-socket-proxy container gave, without the extra container.
package dockergate

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Rule is one allowed call: a method and a path pattern. In the pattern,
// {id} matches one container name or ID.
type Rule struct {
	Method string
	Path   string
}

// AgentRules is what the A.U.T.O agent needs: list, logs, and restart (only
// the containers its agent.yaml lists; the agent checks that).
var AgentRules = []Rule{
	{"GET", "/_ping"}, {"HEAD", "/_ping"}, {"GET", "/version"}, {"GET", "/info"},
	{"GET", "/containers/json"},
	{"GET", "/containers/{id}/json"},
	{"GET", "/containers/{id}/stats"},
	{"GET", "/containers/{id}/logs"},
	{"POST", "/containers/{id}/restart"},
}

var version = regexp.MustCompile(`^/v1\.\d+(/.*)$`)

// Gate is an http.Handler that forwards allowed calls to the socket.
type Gate struct {
	rules []*regexp.Regexp
	meth  []string
	proxy *httputil.ReverseProxy
	log   *slog.Logger
}

func New(socket string, rules []Rule, log *slog.Logger) *Gate {
	g := &Gate{log: log}
	for _, r := range rules {
		p := regexp.QuoteMeta(r.Path)
		p = strings.ReplaceAll(p, `\{id\}`, `[A-Za-z0-9][A-Za-z0-9_.-]*`)
		g.rules = append(g.rules, regexp.MustCompile("^"+p+"$"))
		g.meth = append(g.meth, r.Method)
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: "docker"})
			r.Out.Host = "docker"
		},
		Transport:     tr,
		FlushInterval: -1, // events and logs stream
	}
	return g
}

// Allowed reports whether a call may go through. The path is cleaned first,
// so "/containers/x/../../exec" can't sneak past a rule.
func (g *Gate) Allowed(method, path string) bool {
	if strings.Contains(path, "..") || strings.Contains(path, "//") || strings.Contains(path, "%") {
		return false
	}
	if m := version.FindStringSubmatch(path); m != nil {
		path = m[1]
	}
	for i, re := range g.rules {
		if g.meth[i] == method && re.MatchString(path) {
			return true
		}
	}
	return false
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.Allowed(r.Method, r.URL.EscapedPath()) {
		g.log.Warn("docker gate: refused", "method", r.Method, "path", r.URL.Path)
		http.Error(w, "not allowed by the docker gate", http.StatusForbidden)
		return
	}
	g.proxy.ServeHTTP(w, r)
}

// Serve listens on addr (127.0.0.1:2375) until ctx ends. It warns when the
// socket is open to everyone, because then the app could skip the gate.
func Serve(ctx context.Context, addr, socket string, rules []Rule, log *slog.Logger) error {
	if fi, err := os.Stat(socket); err != nil {
		return fmt.Errorf("docker gate: %s: %w (mount /var/run/docker.sock)", socket, err)
	} else if fi.Mode().Perm()&0o006 != 0 {
		log.Warn("docker gate: the socket is open to every user, so the gate can be skipped; on the host: chmod 660 " + socket)
	}
	srv := &http.Server{Addr: addr, Handler: New(socket, rules, log), ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	log.Info("docker gate listening", "addr", addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
