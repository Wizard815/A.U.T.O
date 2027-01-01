package hub

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/wizard815/auto/internal/gateway"
	"github.com/wizard815/auto/internal/report"
)

// The map: every app and machine as a node, with the connections between
// them. A cable is lit only when something was really seen on it. The owner's
// page can act through A.U.T.O's own routes and ask T.I.T.A.N to check a
// service; the embed view (Home Assistant, Pondering Orb) only looks.

//go:embed map.html
var mapPage []byte

//go:embed maplinks.json
var mapLinks []byte

// MapSettings is the map's part of Settings.
type MapSettings struct {
	File  string          // AUTO_MAP_FILE: replaces the built-in apps and links
	Token string          // AUTO_MAP_TOKEN: the read-only embed view; empty is off
	Frame []string        // AUTO_MAP_FRAME: origins that may show the embed in a frame
	Titan *gateway.Client // AUTO_TITAN_URL, AUTO_TITAN_KEY: "ask T.I.T.A.N to check"
}

type mapApp struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Col     int      `json:"col"`
	Match   []string `json:"match"`
	Outside bool     `json:"outside"` // not a container A.U.T.O sees
	Titan   string   `json:"titan"`   // T.I.T.A.N service id, if not ID
}

type mapConfig struct {
	Apps  []mapApp `json:"apps"`
	Links []struct {
		From  string `json:"from"`
		To    string `json:"to"`
		Label string `json:"label"`
	} `json:"links"`
}

type MapNode struct {
	ID        string          `json:"id"`
	Title     string          `json:"title"`
	Kind      string          `json:"kind"` // app, outside, other, machine
	Col       int             `json:"col"`
	State     string          `json:"state"` // up, warn, down, unknown
	Machine   string          `json:"machine,omitempty"`
	MachineID string          `json:"machine_id,omitempty"`
	Container string          `json:"container,omitempty"`
	Problems  []string        `json:"problems,omitempty"`
	Waiting   int             `json:"waiting,omitempty"`
	Actions   []report.Action `json:"actions,omitempty"`
	Titan     string          `json:"titan,omitempty"`
}

type MapLink struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label"`
	Live  bool   `json:"live"`
	Count int    `json:"count,omitempty"`
}

// MapBee is a job A.U.T.O sent out to look at or fix something.
type MapBee struct {
	From string `json:"from"`
	To   string `json:"to"`
	What string `json:"what,omitempty"`
	Done bool   `json:"done"`
}

type Map struct {
	At    int64     `json:"at"`
	Nodes []MapNode `json:"nodes"`
	Links []MapLink `json:"links"`
	Bees  []MapBee  `json:"bees"`
}

func (h *Hub) mapConfig() (mapConfig, error) {
	raw := mapLinks
	if h.Set.Map.File != "" {
		b, err := os.ReadFile(h.Set.Map.File)
		if err != nil {
			return mapConfig{}, fmt.Errorf("AUTO_MAP_FILE: %w", err)
		}
		raw = b
	}
	var c mapConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("the map's app list isn't valid JSON: %w", err)
	}
	return c, nil
}

func mapKey(s string) string {
	return strings.NewReplacer(".", "", "-", "", "_", "").Replace(strings.ToLower(s))
}

// BuildMap puts the machines and containers agents report onto the app list.
func (h *Hub) BuildMap(ctx context.Context) (Map, error) {
	cfg, err := h.mapConfig()
	if err != nil {
		return Map{}, err
	}
	ms, err := h.DB.Machines(ctx)
	if err != nil {
		return Map{}, err
	}
	open, err := h.DB.OpenFindings(ctx, "")
	if err != nil {
		return Map{}, err
	}
	waiting, err := h.DB.Proposals(ctx, "waiting", 100)
	if err != nil {
		return Map{}, err
	}
	m := Map{At: time.Now().Unix(), Nodes: []MapNode{}, Links: []MapLink{}, Bees: []MapBee{}}
	byID := map[string]int{}
	add := func(n MapNode) {
		byID[n.ID] = len(m.Nodes)
		m.Nodes = append(m.Nodes, n)
	}
	byContainer := map[string]string{} // machine id/container -> node id
	// Machines come from the screen's node list (A.U.T.O's machines joined
	// with Argos's PCs and Workshop's nodes), so nothing is collected twice.
	screen, err := h.screenData(ctx)
	if err != nil {
		return Map{}, err
	}
	canon := func(name string) string {
		if a := h.Screen.Aliases[strings.ToLower(name)]; a != "" {
			name = a
		}
		return strings.ToLower(name)
	}
	machineNode := map[string]string{} // canonical name -> node id
	for _, sn := range screen.Nodes {
		st := map[string]string{"up": "up", "late": "warn", "down": "down"}[sn.State]
		if st == "" {
			st = "unknown"
		}
		if st == "up" && sn.Worst != "" {
			st = "warn"
		}
		id := "machine:" + canon(sn.Name)
		machineNode[canon(sn.Name)] = id
		add(MapNode{ID: id, Title: sn.Name, Kind: "machine", State: st, Problems: sn.Problems})
	}
	for _, mc := range ms {
		c := card(mc, open)
		if i, ok := byID[machineNode[canon(mc.Name)]]; ok {
			m.Nodes[i].MachineID, m.Nodes[i].Actions = mc.ID, untargeted(mc.Actions)
		}
		for _, ct := range mc.Snapshot.Containers {
			app := mapApp{ID: "other:" + mc.ID + "/" + ct.Name, Title: ct.Name, Col: 5}
			kind := "other"
			for _, a := range cfg.Apps {
				if slices.ContainsFunc(a.Match, func(s string) bool { return mapKey(s) == mapKey(ct.Name) }) {
					app, kind = a, "app"
					break
				}
			}
			nid := app.ID
			if _, taken := byID[nid]; taken {
				nid += "@" + mc.ID
			}
			n := MapNode{ID: nid, Title: app.Title, Kind: kind, Col: app.Col, Machine: mc.Name, MachineID: mc.ID, Container: ct.Name,
				State: containerState(ct, c.State)}
			for _, f := range open {
				if f.Machine == mc.ID && f.Severity != report.Info && f.Key == "container:"+ct.Name {
					n.Problems = append(n.Problems, f.Summary)
				}
			}
			if n.State == "up" && len(n.Problems) > 0 {
				n.State = "warn"
			}
			for _, p := range waiting {
				if p.Machine == mc.ID && p.Target == ct.Name {
					n.Waiting++
				}
			}
			for _, a := range mc.Actions {
				if slices.Contains(a.Targets, ct.Name) {
					n.Actions = append(n.Actions, report.Action{Name: a.Name, Targets: []string{ct.Name}, Changes: a.Changes})
				}
			}
			if kind == "app" && h.Set.Map.Titan.On() {
				n.Titan = firstNonEmpty(app.Titan, app.ID)
			}
			add(n)
			byContainer[mc.ID+"/"+ct.Name] = nid
		}
	}
	// A.U.T.O is always on its own map, and so are outside apps a shown app talks to.
	if _, ok := byID["auto"]; !ok {
		add(MapNode{ID: "auto", Title: "A.U.T.O", Kind: "app", Col: 1, State: "up"})
	}
	for _, a := range cfg.Apps {
		if _, ok := byID[a.ID]; ok || !a.Outside {
			continue
		}
		for _, l := range cfg.Links {
			_, f := byID[l.From]
			_, t := byID[l.To]
			if (l.From == a.ID && t) || (l.To == a.ID && f) {
				add(MapNode{ID: a.ID, Title: a.Title, Kind: "outside", Col: a.Col, State: "unknown"})
				break
			}
		}
	}
	argos, _, _ := h.Screen.fetch(ctx)
	traffic := map[string]int{}
	for _, t := range argos.Traffic.Apps {
		traffic[mapKey(t.Client)] += t.Requests
	}
	for _, l := range cfg.Links {
		f, ok1 := byID[l.From]
		_, ok2 := byID[l.To]
		if !ok1 || !ok2 {
			continue
		}
		out := MapLink{From: l.From, To: l.To, Label: l.Label}
		if l.To == "argos" {
			app := m.Nodes[f]
			for _, name := range []string{app.ID, app.Title, app.Container} {
				if n := traffic[mapKey(name)]; name != "" && n > 0 {
					out.Live, out.Count = true, n
					break
				}
			}
		}
		m.Links = append(m.Links, out)
	}
	for _, mc := range ms {
		s := card(mc, open).State
		mn := machineNode[canon(mc.Name)]
		m.Links = append(m.Links, MapLink{From: mn, To: "auto", Label: "reports", Live: s == "up"})
		jobs, err := h.DB.Jobs(ctx, mc.ID, 10)
		if err != nil {
			return Map{}, err
		}
		for _, j := range jobs {
			done := j.DoneAt > 0
			if done && m.At-j.DoneAt > 60 || !done && m.At-j.Created > 600 {
				continue
			}
			to := byContainer[mc.ID+"/"+j.Target]
			if to == "" {
				to = mn
			}
			m.Bees = append(m.Bees, MapBee{From: "auto", To: to, What: strings.TrimSpace(j.Action + " " + j.Target), Done: done})
		}
	}
	return m, nil
}

func containerState(c report.Container, machine string) string {
	if machine != "up" && machine != "late" {
		return "unknown"
	}
	switch {
	case c.State == "running" && c.Health != "unhealthy":
		return "up"
	case c.State == "running" || c.State == "restarting":
		return "warn"
	}
	return "down"
}

// untargeted is a machine's actions that aren't about one service.
func untargeted(as []report.Action) (out []report.Action) {
	for _, a := range as {
		if len(a.Targets) == 0 {
			out = append(out, a)
		}
	}
	return out
}

// lookOnly drops everything the embed view has no business showing.
func (m Map) lookOnly() Map {
	for i, n := range m.Nodes {
		m.Nodes[i] = MapNode{ID: n.ID, Title: n.Title, Kind: n.Kind, Col: n.Col, State: n.State, Machine: n.Machine}
	}
	for i := range m.Bees {
		m.Bees[i].What = ""
	}
	return m
}

func finished(status string) bool {
	return status == gateway.Completed || status == gateway.Failed || status == gateway.Cancelled || status == gateway.Interrupted
}

// ---- routes ----

func (h *Hub) mapRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /map", h.mapHTML(nil))
	mux.HandleFunc("GET /api/map", h.owner(func(w http.ResponseWriter, r *http.Request) { h.mapData(w, r, false) }))
	mux.HandleFunc("POST /api/map/check", h.owner(h.mapCheck))
	mux.HandleFunc("GET /map/embed", h.mapHTML(h.Set.Map.Frame))
	mux.HandleFunc("GET /api/map/embed", h.mapEmbed)
}

func (h *Hub) mapHTML(frame []string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ancestors := "'none'"
		if len(frame) > 0 {
			ancestors = "'self' " + strings.Join(frame, " ")
			w.Header().Del("X-Frame-Options")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors "+ancestors)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(mapPage)
	}
}

func (h *Hub) mapData(w http.ResponseWriter, r *http.Request, lookOnly bool) {
	m, err := h.BuildMap(r.Context())
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if lookOnly {
		m = m.lookOnly()
	}
	writeJSON(w, 200, m)
}

func (h *Hub) mapEmbed(w http.ResponseWriter, r *http.Request) {
	t := bearer(r)
	if h.Set.Map.Token == "" || subtle.ConstantTimeCompare([]byte(t), []byte(h.Set.Map.Token)) != 1 {
		fail(w, 401, "needs the map token (AUTO_MAP_TOKEN)")
		return
	}
	h.mapData(w, r, true)
}

// mapCheck asks T.I.T.A.N to check one service again. T.I.T.A.N applies its
// own rules for A.U.T.O's key; this only ever starts its "check" op.
func (h *Hub) mapCheck(w http.ResponseWriter, r *http.Request) {
	var b struct{ Service string }
	if err := readJSON(r, 4096, &b); err != nil || b.Service == "" {
		fail(w, 400, "send {service}")
		return
	}
	c := h.Set.Map.Titan
	if !c.On() {
		fail(w, 404, "T.I.T.A.N isn't connected. Set AUTO_TITAN_URL and AUTO_TITAN_KEY.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	run, err := c.Start(ctx, gateway.Request{Op: "check", Args: map[string]string{"service": b.Service}, By: h.Set.Owner}, "")
	for err == nil && !finished(run.Status) {
		select {
		case <-ctx.Done():
			err = fmt.Errorf("it didn't finish in time")
		case <-time.After(500 * time.Millisecond):
			run, err = c.Get(ctx, run.ID)
		}
	}
	if err != nil {
		fail(w, 502, "T.I.T.A.N: "+err.Error())
		return
	}
	writeJSON(w, 200, run)
}
