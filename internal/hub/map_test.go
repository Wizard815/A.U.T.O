package hub

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/fakes"
	"github.com/wizard815/auto/internal/gateway"
	"github.com/wizard815/auto/internal/report"
)

func TestHub_Map(t *testing.T) {
	r := newRig(t)
	argos := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"pcs":[{"name":"box","gpus":[{"id":"0","name":"MI50"}]}],"engine":{"models":[{"id":"qwen","state":"ready","cards":["box-t400:0"],"nodes":["box-t400"],"busy":2}],"stopped":[{"id":"spare"}]},"traffic":{"apps":[{"client":"overseer / FAITH","requests":5},{"client":"opencode","requests":2}],"recent":[{"client":"overseer / FAITH","model":"qwen"}]}}`)
	}))
	titan := httptest.NewServer(fakes.Titan("test-auto-key-0123456789abcdef"))
	t.Cleanup(func() { argos.Close(); titan.Close() })
	r.h.Screen.ArgosURL = argos.URL
	r.h.Screen.Nodes = []string{"box", "codebox"} // codebox reports nothing
	r.h.Set.Map = MapSettings{Token: "map-token", Titan: &gateway.Client{BaseURL: titan.URL, Key: "test-auto-key-0123456789abcdef"}}
	a := r.agent("once", &agentd.Config{Actions: agentd.ActionConfig{RestartContainer: []string{"faith"}}, Docker: "/nonexistent.sock"}, func() report.Snapshot {
		s := base("box")
		s.Containers = []report.Container{{Name: "faith", State: "running"}, {Name: "argos", State: "exited", ExitCode: 1}}
		return s
	})
	if _, err := a.Round(r.ctx); err != nil {
		t.Fatal(err)
	}

	m, err := r.h.BuildMap(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	// T.I.T.A.N watches a few things on codebox under its own ids.
	um := slices.IndexFunc(m.Nodes, func(n MapNode) bool { return n.Wall == "machine:codebox" && n.Title == "Upstream Manager" })
	if um < 0 || m.Nodes[um].Titan != "kuma-46" {
		t.Fatalf("no check for Upstream Manager on codebox: %+v", m.Nodes)
	}
	// Known things no agent reports are drawn as not reporting, and T.I.T.A.N
	// is not offered for them.
	unseen := slices.IndexFunc(m.Nodes, func(n MapNode) bool { return n.Title == "Jina reranker" })
	if unseen < 0 || m.Nodes[unseen].Group != "Outside Docker (no agent)" || m.Nodes[unseen].State != "unknown" || m.Nodes[unseen].Titan != "" {
		t.Fatalf("known but not reporting: %+v", m.Nodes)
	}
	m.Nodes = slices.DeleteFunc(m.Nodes, func(n MapNode) bool { return n.Wall == "machine:codebox" })
	m.Walls = slices.DeleteFunc(m.Walls, func(w MapWall) bool { return w.ID == "machine:codebox" })
	nodes := map[string]MapNode{}
	for _, n := range m.Nodes {
		nodes[n.ID] = n
	}
	if nodes["faith"].State != "up" || nodes["argos"].State != "down" || nodes["faith"].Titan != "faith" {
		t.Fatalf("nodes: %+v", m.Nodes)
	}
	restart := false
	for _, act := range nodes["faith"].Actions {
		restart = restart || act.Name == agentd.RestartContainer && act.Changes
	}
	if !restart {
		t.Fatalf("faith should offer its listed restart: %+v", nodes["faith"].Actions)
	}
	lit := false
	for _, l := range m.Links {
		lit = lit || l.From == "faith" && l.To == "argos" && l.Live && l.Count == 5
		if l.From == "faith" && l.To != "argos" && l.Live {
			t.Fatalf("a cable nothing was seen on is lit: %+v", l)
		}
	}
	if !lit {
		t.Fatalf("faith's model cable isn't lit: %+v", m.Links)
	}

	// Every engine stands inside its machine's wall, with a cable to Argos that
	// is lit while it answers; cards and models not loaded are there too.
	for _, n := range m.Nodes {
		nodes[n.ID] = n
	}
	e := nodes["engine:qwen"]
	if e.Wall != "machine:box" || e.Wall != nodes["faith"].Wall || nodes["gpu:box/0"].Wall != e.Wall || nodes["engine:spare"].State != "off" || len(m.Walls) != 2 {
		t.Fatalf("walls: %+v %+v", m.Walls, m.Nodes)
	}
	engine := false
	for _, l := range m.Links {
		engine = engine || l.From == "engine:qwen" && l.To == "argos" && l.Live
	}
	if !engine {
		t.Fatalf("the engine's cable isn't lit: %+v", m.Links)
	}

	// The flow: who asked, which model they reached, and what it runs on.
	if f := nodes["faith"]; f.Requests != 5 || len(f.Uses) != 1 || f.Uses[0] != "engine:qwen" || nodes["caller:opencode"].Requests != 2 {
		t.Fatalf("callers: %+v", m.Nodes)
	}
	if e.Busy != 2 || len(e.GPUs) != 1 || e.GPUs[0] != "gpu:box/0" {
		t.Fatalf("the model's GPU: %+v", e)
	}
	cfg, _ := r.h.mapConfig()
	boxes := []MapNode{{ID: "mx-llama", Tier: "engines"}, {ID: "argos-node-cuda", Tier: "engines"}}
	eng := func(model, cmd string, on ...string) string { return engineOf(cfg, boxes, "", model, cmd, on) }
	if eng("a", "remote-llama -m a") != "mx-llama" || eng("g", "remote-llama", "codebox-t400") != "argos-node-cuda" || eng("g", "remote-llama", "elsewhere") != "" || eng("a", "llama-server") != "" {
		t.Fatal("a model's engine comes from its name, node or command, never a guess")
	}

	get := func(path, token string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", r.srv.URL+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	// The full map is the owner's; the embed needs its own token and only looks.
	for _, c := range []struct{ path, token string }{{"/api/map", ""}, {"/api/map", "map-token"}, {"/api/map/embed", ""}, {"/api/map/embed", "read-token"}} {
		if res, _ := get(c.path, c.token); res.StatusCode != 401 {
			t.Fatalf("%s with %q answered %d", c.path, c.token, res.StatusCode)
		}
	}
	res, body := get("/api/map/embed", "map-token")
	if res.StatusCode != 200 {
		t.Fatalf("embed: %d %s", res.StatusCode, body)
	}
	for _, secret := range []string{"actions", "machine_id", `"container":`, "problems", "titan\":", "restart"} {
		if strings.Contains(body, secret) {
			t.Fatalf("the embed view shows %q: %s", secret, body)
		}
	}
	if res, _ := get("/map/embed", ""); res.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("with no frame origins set, the embed must not be framed")
	}
	if res, _ := get("/api/map/check", ""); res.StatusCode == 200 {
		t.Fatal("check is a signed-in POST only")
	}

	// Ask T.I.T.A.N, signed in.
	jar := &http.Client{}
	in, _ := http.NewRequest("POST", r.srv.URL+"/api/login", strings.NewReader(`{"name":"wizard","password":"correct horse battery"}`))
	in.Header.Set("X-Auto", "1")
	login, err := jar.Do(in)
	if err != nil || login.StatusCode != 200 {
		t.Fatal("login", err)
	}
	req, _ := http.NewRequest("POST", r.srv.URL+"/api/map/check", strings.NewReader(`{"service":"faith"}`))
	req.Header.Set("X-Auto", "1")
	req.AddCookie(login.Cookies()[0])
	out, err := jar.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var run gateway.Run
	json.NewDecoder(out.Body).Decode(&run)
	if run.Status != gateway.Completed || !strings.Contains(run.Output, "faith is up") {
		t.Fatalf("check: %d %+v", out.StatusCode, run)
	}
}

// What was asked stays on the map after Argos's short list moves on.
func TestHub_MapRemembersUses(t *testing.T) {
	h := &Hub{}
	h.seenUses("faith", []string{"engine:a"}, 100)
	if got := h.seenUses("faith", nil, 100+3600); len(got) != 1 {
		t.Fatalf("forgotten after an hour: %v", got)
	}
	if got := h.seenUses("faith", nil, 100+seenFor+1); len(got) != 0 {
		t.Fatalf("still there after a day: %v", got)
	}
}

// Containers are sorted by purpose, and a database is storage whoever owns it.
func TestHub_MapGroups(t *testing.T) {
	var cfg mapConfig
	if err := json.Unmarshal(mapLinks, &cfg); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"coinpile-db": "Databases", "sonarr": "Downloads", "allglance": "Calendar, lists and home",
		"faith": "Assistants", "Plex-Auto-Languages": "Plex and watching", "nginx": "Network and access", "something-else": ""} {
		if got := cfg.group(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

// What no agent reports is still on the map, and T.I.T.A.N is asked by the id
// it knows a container by.
func TestHub_MapKnownAndTitan(t *testing.T) {
	var cfg mapConfig
	if err := json.Unmarshal(mapLinks, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Known) == 0 {
		t.Fatal("nothing listed as known")
	}
	for _, a := range cfg.Apps {
		if a.ID == "faith" && a.Titan != "faith" {
			t.Fatalf("faith is asked as %q", a.Titan)
		}
	}
}

// An ignored box stops being red, and its finding isn't raised again.
func TestHub_MapIgnore(t *testing.T) {
	nodes := []MapNode{
		{ID: "a", MachineID: "m1", Container: "old", State: "down", Problems: []string{"old is down"}},
		{ID: "b", MachineID: "m1", Container: "web", State: "down"},
		{ID: "engine:x", State: "up"},
	}
	markIgnored(nodes, []string{"m1/old", "engine:x"})
	if nodes[0].State != "ignored" || nodes[0].Problems != nil || !nodes[0].Ignored || nodes[1].State != "down" || nodes[2].State != "up" || !nodes[2].Ignored {
		t.Fatalf("%+v", nodes)
	}
	r := newRig(t)
	ctx := context.Background()
	call := r.login()
	if code, _ := call("POST", "/api/map/ignore", map[string]any{"id": "nothing", "on": true}); code != 404 {
		t.Fatalf("unknown box: %d", code)
	}
	if code, body := call("POST", "/api/map/ignore", map[string]any{"id": "auto", "on": true}); code != 200 {
		t.Fatalf("ignore: %d %v", code, body)
	}
	if got := r.h.ignored(ctx); len(got) != 1 || got[0] != "auto" {
		t.Fatalf("saved %v", got)
	}
	r.h.DB.SetSetting(ctx, ignoredKey, `["m1/old"]`)
	fs := r.h.dropIgnored(ctx, "m1", []report.Finding{{Key: "container:old"}, {Key: "container:web"}, {Key: "disk:/"}})
	if len(fs) != 2 || fs[0].Key != "container:web" {
		t.Fatalf("findings %v", fs)
	}
	if fs = r.h.dropIgnored(ctx, "m2", []report.Finding{{Key: "container:old"}}); len(fs) != 1 {
		t.Fatal("ignored on the wrong machine")
	}
	call("POST", "/api/map/ignore", map[string]any{"id": "auto", "on": true})
	call("POST", "/api/map/ignore", map[string]any{"id": "auto", "on": false})
	if got := r.h.ignored(ctx); len(got) != 1 {
		t.Fatalf("un-ignore left %v", got)
	}
}
