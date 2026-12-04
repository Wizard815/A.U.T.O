package dockergate

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestDockerGate_AllowsOnlyListedCalls(t *testing.T) {
	g := New("/nope.sock", AgentRules, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ok := [][2]string{
		{"GET", "/containers/json"},
		{"GET", "/v1.47/containers/json"},
		{"GET", "/containers/argos/stats"},
		{"GET", "/containers/abc123/logs"},
		{"HEAD", "/_ping"},
	}
	for _, c := range ok {
		if !g.Allowed(c[0], c[1]) {
			t.Errorf("%s %s refused, want allowed", c[0], c[1])
		}
	}
	no := [][2]string{
		{"POST", "/containers/argos/stop"},
		{"POST", "/containers/create"},
		{"POST", "/containers/argos/exec"},
		{"DELETE", "/containers/argos"},
		{"GET", "/containers/argos/../../images/json"},
		{"GET", "/containers/argos%2F..%2Fexec/json"},
		{"GET", "//containers/json"},
		{"GET", "/images/json"},
		{"GET", "/volumes"},
		{"GET", "/v1.47/secrets"},
	}
	for _, c := range no {
		if g.Allowed(c[0], c[1]) {
			t.Errorf("%s %s allowed, want refused", c[0], c[1])
		}
	}
}

func TestDockerGate_ForwardsToSocketAndRefuses(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets here")
	}
	fake := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("docker:" + r.Method + " " + r.URL.Path))
	})}
	go fake.Serve(l)
	defer fake.Close()

	srv := httptest.NewServer(New(sock, AgentRules, slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer srv.Close()
	res, err := http.Get(srv.URL + "/containers/json?all=1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(b) != "docker:GET /containers/json" {
		t.Fatalf("got %d %q", res.StatusCode, b)
	}
	res, _ = http.Post(srv.URL+"/containers/argos/kill", "", nil)
	if res.StatusCode != 403 {
		t.Fatalf("kill got %d, want 403", res.StatusCode)
	}
}

func TestDockerGate_AgentMayRestart(t *testing.T) {
	g := New("/nope.sock", AgentRules, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !g.Allowed("POST", "/containers/faith/restart") {
		t.Fatal("restart refused")
	}
	if g.Allowed("GET", "/events") || g.Allowed("POST", "/containers/faith/start") {
		t.Fatal("more than list, logs and restart allowed")
	}
}
