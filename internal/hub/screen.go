package hub

// The home screen (GET /screen, data GET /api/screen): one read-only page
// for a monitor. It shows the machines A.U.T.O knows, joined by name with
// what Argos and Workshop already report, so nothing is collected twice.
// No model writes any of it.

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/rules"
)

//go:embed screen.html
var screenPage []byte

// Screen is where the home screen reads from besides the hub itself.
type Screen struct {
	ArgosURL, ArgosKey       string // the Argos page's address (no /v1)
	WorkshopURL, WorkshopKey string // Workshop and its read token
	// Nodes are always shown, in this order, even when nothing reports them.
	Nodes []string
	// Aliases joins other apps' names to one node: "this pc" -> "RaidLab".
	Aliases map[string]string

	mu    sync.Mutex
	at    time.Time
	argos argosOverview
	shop  workshopState
	src   []ScreenSource
}

// ParseScreenNames reads AUTO_SCREEN_NODES ("RaidLab,codebox") and
// AUTO_SCREEN_ALIASES ("this pc=RaidLab,unraid=RaidLab").
func ParseScreenNames(nodes, aliases string) ([]string, map[string]string) {
	var list []string
	for _, n := range strings.Split(nodes, ",") {
		if n = strings.TrimSpace(n); n != "" {
			list = append(list, n)
		}
	}
	m := map[string]string{}
	for _, p := range strings.Split(aliases, ",") {
		from, to, ok := strings.Cut(p, "=")
		if from, to = strings.TrimSpace(from), strings.TrimSpace(to); ok && from != "" && to != "" {
			m[strings.ToLower(from)] = to
		}
	}
	return list, m
}

type ScreenSource struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type ScreenGPU struct {
	ID       string   `json:"id,omitempty"`
	Name     string   `json:"name"`
	Util     *float64 `json:"util"`
	MemUsed  *float64 `json:"mem_used_mb"`
	MemTotal *float64 `json:"mem_total_mb"`
	Temp     *float64 `json:"temp_c"`
	Power    *float64 `json:"power_w"`
}

type ScreenNode struct {
	Name     string      `json:"name"`
	State    string      `json:"state"` // up, late, down, new, gone, nodata
	Platform string      `json:"platform,omitempty"`
	CPU      *float64    `json:"cpu"`
	Mem      *float64    `json:"mem"`
	Disk     *float64    `json:"disk"`
	Temp     *float64    `json:"temp"`
	LastSeen int64       `json:"last_seen,omitempty"`
	Worst    string      `json:"worst,omitempty"`
	Problems []string    `json:"problems"`
	GPUs     []ScreenGPU `json:"gpus"`
	Runs     int         `json:"runs"`
	From     []string    `json:"from"` // which apps report it
}

type ScreenItem struct {
	Who    string `json:"who"` // Argos, Workshop, A.U.T.O
	Where  string `json:"where,omitempty"`
	Text   string `json:"text"`
	Detail string `json:"detail,omitempty"`
	TS     int64  `json:"ts,omitempty"`
}

type ScreenData struct {
	At       int64          `json:"at"`
	Headline string         `json:"headline"`
	Level    string         `json:"level"` // ok, warn, bad
	Nodes    []*ScreenNode  `json:"nodes"`
	Doing    []ScreenItem   `json:"doing"`
	Needs    []ScreenItem   `json:"needs"`
	Recent   []ScreenItem   `json:"recent"`
	LastHour *ScreenHour    `json:"last_hour,omitempty"`
	Sources  []ScreenSource `json:"sources"`
}

type ScreenHour struct {
	Requests int `json:"requests"`
	Errors   int `json:"errors"`
}

// The parts of Argos's GET /api/overview the screen reads.
type argosOverview struct {
	PCs []struct {
		Name string      `json:"name"`
		GPUs []ScreenGPU `json:"gpus"`
		CPU  *struct {
			Util     *float64 `json:"util"`
			MemUsed  float64  `json:"mem_used_mb"`
			MemTotal float64  `json:"mem_total_mb"`
		} `json:"cpu"`
	} `json:"pcs"`
	Engine struct {
		Error  string `json:"error"`
		Models []struct {
			ID      string   `json:"id"`
			State   string   `json:"state"`
			Nodes   []string `json:"nodes"`
			Busy    int      `json:"busy"`
			Crashed bool     `json:"crashed"`
			Cards   []string `json:"cards"`
			SizeGiB float64  `json:"size_gib"`
			OnCPU   bool     `json:"on_cpu"`
		} `json:"models"`
		Stopped []struct {
			ID string `json:"id"`
		} `json:"stopped"`
		Queue []struct {
			Model  string  `json:"model"`
			Waited float64 `json:"waited_seconds"`
		} `json:"queue"`
		Loading []struct {
			Model   string  `json:"model"`
			Seconds float64 `json:"seconds"`
		} `json:"loading"`
	} `json:"engine"`
	LastHour *ScreenHour `json:"last_hour"`
	Traffic  struct {
		Apps []struct {
			Client   string  `json:"client"`
			Requests int     `json:"requests"`
			Errors   int     `json:"errors"`
			LastTS   float64 `json:"last_ts"`
		} `json:"apps"`
		Recent []struct {
			TS     float64 `json:"ts"`
			Model  string  `json:"model"`
			Client string  `json:"client"`
		} `json:"recent"`
	} `json:"traffic"`
}

type workshopState struct {
	Nodes []struct {
		Name   string   `json:"name"`
		Online bool     `json:"online"`
		Runs   int      `json:"runs"`
		GPUs   []string `json:"gpus"`
	}
	Runs []struct {
		Caller   string `json:"caller"`
		Kind     string `json:"kind"`
		State    string `json:"state"`
		Node     string `json:"node"`
		Created  int64  `json:"created"`
		Started  int64  `json:"started"`
		Finished int64  `json:"finished"`
		Spec     struct {
			Name string `json:"name"`
		} `json:"spec"`
	}
}

func getJSON(ctx context.Context, url, key string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	// No redirects: the key goes to the address Wizard set and nowhere else.
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("no answer")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("answered %d", resp.StatusCode)
	}
	return json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 8<<20)).Decode(v)
}

// fetch asks Argos and Workshop at most every 5 s, however many screens look.
func (s *Screen) fetch(ctx context.Context) (argosOverview, workshopState, []ScreenSource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.at.IsZero() && time.Since(s.at) < 5*time.Second {
		return s.argos, s.shop, s.src
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
	defer cancel()
	var a argosOverview
	var w workshopState
	var aerr, werr error
	var wg sync.WaitGroup
	if s.ArgosURL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var got argosOverview
			if aerr = getJSON(ctx, strings.TrimRight(s.ArgosURL, "/")+"/api/overview", s.ArgosKey, &got); aerr == nil {
				a = got
			}
		}()
	}
	if s.WorkshopURL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			base := strings.TrimRight(s.WorkshopURL, "/")
			var got workshopState
			if werr = getJSON(ctx, base+"/api/nodes", s.WorkshopKey, &got); werr != nil {
				return
			}
			if werr = getJSON(ctx, base+"/api/runs?limit=50", s.WorkshopKey, &got); werr == nil {
				w = got
			}
		}()
	}
	wg.Wait()
	var src []ScreenSource
	add := func(name, url string, err error) {
		if url == "" {
			return
		}
		x := ScreenSource{Name: name, OK: err == nil}
		if err != nil {
			x.Error = err.Error()
		}
		src = append(src, x)
	}
	add("Argos", s.ArgosURL, aerr)
	add("Workshop", s.WorkshopURL, werr)
	s.argos, s.shop, s.src, s.at = a, w, src, time.Now()
	return a, w, src
}

func (h *Hub) screenData(ctx context.Context) (*ScreenData, error) {
	sc := &h.Screen
	ms, err := h.DB.Machines(ctx)
	if err != nil {
		return nil, err
	}
	open, err := h.DB.OpenFindings(ctx, "")
	if err != nil {
		return nil, err
	}
	argos, shop, src := sc.fetch(ctx)
	d := &ScreenData{At: time.Now().Unix(), Nodes: []*ScreenNode{}, Doing: []ScreenItem{}, Needs: []ScreenItem{}, Recent: []ScreenItem{},
		Sources: append([]ScreenSource{}, src...), LastHour: argos.LastHour}

	byKey := map[string]*ScreenNode{}
	canon := func(name string) string {
		if a := sc.Aliases[strings.ToLower(name)]; a != "" {
			return a
		}
		return name
	}
	node := func(name, from string) *ScreenNode {
		name = canon(name)
		n := byKey[strings.ToLower(name)]
		if n == nil {
			n = &ScreenNode{Name: name, State: "nodata", Problems: []string{}, GPUs: []ScreenGPU{}, From: []string{}}
			byKey[strings.ToLower(name)] = n
			d.Nodes = append(d.Nodes, n)
		}
		if from != "" && !slices.Contains(n.From, from) {
			n.From = append(n.From, from)
		}
		return n
	}
	for _, name := range sc.Nodes {
		node(name, "")
	}

	names := map[string]string{}
	sort.SliceStable(open, func(i, j int) bool { return rules.Rank(open[i].Severity) > rules.Rank(open[j].Severity) })
	for _, m := range ms {
		c := card(m, open)
		n := node(m.Name, "A.U.T.O")
		names[m.ID] = n.Name
		n.State, n.Platform, n.LastSeen, n.Worst = c.State, c.Platform, c.LastSeen, c.Worst
		if c.State == "up" || c.State == "late" {
			n.CPU, n.Mem, n.Disk = &c.CPU, &c.Mem, &c.DiskMax
			if c.TempMax > 0 {
				n.Temp = &c.TempMax
			}
		}
		for _, f := range open {
			if f.Machine == m.ID && f.Severity != report.Info {
				n.Problems = append(n.Problems, f.Summary)
			}
		}
	}

	for _, pc := range argos.PCs {
		n := node(pc.Name, "Argos")
		n.GPUs = append(n.GPUs, pc.GPUs...)
		if n.State == "nodata" && (len(pc.GPUs) > 0 || pc.CPU != nil) {
			n.State = "up"
		}
		if pc.CPU != nil && n.CPU == nil {
			n.CPU = pc.CPU.Util
			if pc.CPU.MemTotal > 0 {
				p := 100 * pc.CPU.MemUsed / pc.CPU.MemTotal
				n.Mem = &p
			}
		}
	}

	for _, w := range shop.Nodes {
		n := node(w.Name, "Workshop")
		n.Runs = w.Runs
		if n.State == "nodata" && w.Online {
			n.State = "up"
		}
	}

	// What is happening now.
	for _, l := range argos.Engine.Loading {
		d.Doing = append(d.Doing, ScreenItem{Who: "Argos", Text: "Loading " + l.Model, Detail: fmt.Sprintf("%.0f s so far", l.Seconds)})
	}
	for _, m := range argos.Engine.Models {
		var where []string
		for _, x := range m.Nodes {
			where = append(where, canon(x))
		}
		it := ScreenItem{Who: "Argos", Where: strings.Join(where, ", "), Text: m.ID, Detail: "loaded, idle"}
		switch {
		case m.Crashed:
			it.Detail = "crashed"
		case m.Busy > 0:
			it.Detail = fmt.Sprintf("answering %d", m.Busy)
		case m.State != "" && m.State != "ready" && m.State != "running":
			it.Detail = m.State
		}
		d.Doing = append(d.Doing, it)
	}
	for _, q := range argos.Engine.Queue {
		d.Doing = append(d.Doing, ScreenItem{Who: "Argos", Text: "Waiting for " + q.Model, Detail: fmt.Sprintf("%.0f s in line", q.Waited)})
	}
	var apps []string
	for _, a := range argos.Traffic.Apps {
		if a.Client != "" && len(apps) < 4 {
			apps = append(apps, fmt.Sprintf("%s (%d)", a.Client, a.Requests))
		}
	}
	if len(apps) > 0 {
		d.Doing = append(d.Doing, ScreenItem{Who: "Argos", Text: "Asking this hour", Detail: strings.Join(apps, ", ")})
	}
	for _, r := range shop.Runs {
		if r.Finished != 0 {
			continue
		}
		what := r.Spec.Name
		if what == "" {
			what = r.Kind
		}
		where := ""
		if r.Node != "" {
			where = canon(r.Node)
		}
		d.Doing = append(d.Doing, ScreenItem{Who: "Workshop", Where: where, Text: what, Detail: r.State + " for " + r.Caller, TS: max(r.Started, r.Created)})
	}
	for _, m := range ms {
		jobs, err := h.DB.Jobs(ctx, m.ID, 10)
		if err != nil {
			return nil, err
		}
		for _, j := range jobs {
			if j.DoneAt == 0 && d.At-j.Created < 3600 {
				d.Doing = append(d.Doing, ScreenItem{Who: "A.U.T.O", Where: names[m.ID], Text: strings.TrimSpace(j.Action + " " + j.Target), Detail: j.Status, TS: j.Created})
			}
		}
	}

	// What waits for Wizard.
	props, err := h.DB.Proposals(ctx, "waiting", 50)
	if err != nil {
		return nil, err
	}
	for _, p := range props {
		d.Needs = append(d.Needs, ScreenItem{Who: "A.U.T.O", Where: names[p.Machine], Text: "Yes or No: " + strings.TrimSpace(p.Action+" "+p.Target), Detail: p.Why, TS: p.Created})
	}
	for _, f := range open {
		if f.Severity != report.Info {
			d.Needs = append(d.Needs, ScreenItem{Who: "A.U.T.O", Where: names[f.Machine], Text: f.Summary, Detail: f.Severity, TS: f.FirstSeen})
		}
	}

	evs, err := h.DB.Events(ctx, "", 12)
	if err != nil {
		return nil, err
	}
	for _, e := range evs {
		d.Recent = append(d.Recent, ScreenItem{Who: "A.U.T.O", Where: names[e.Machine], Text: e.Text, TS: e.TS})
	}
	d.Headline, d.Level = headline(d, len(props))
	return d, nil
}

// headline is the one-line summary, worst news first.
func headline(d *ScreenData, waiting int) (string, string) {
	var down, silent []string
	up, problems, critical := 0, 0, false
	for _, n := range d.Nodes {
		switch n.State {
		case "up", "late":
			up++
		case "down":
			down = append(down, n.Name)
		case "nodata":
			silent = append(silent, n.Name)
		}
		problems += len(n.Problems)
		critical = critical || n.Worst == report.Crit
	}
	var parts []string
	level := "ok"
	if len(down) > 0 {
		parts, level = append(parts, strings.Join(down, " and ")+" is down"), "bad"
		if len(down) > 1 {
			parts[len(parts)-1] = strings.Join(down, " and ") + " are down"
		}
	} else {
		parts = append(parts, fmt.Sprintf("%d of %d machines up", up, len(d.Nodes)))
	}
	if problems > 0 {
		parts = append(parts, plural(problems, "problem", "problems"))
		if level == "ok" {
			level = "warn"
		}
	}
	if critical {
		level = "bad"
	}
	if waiting > 0 {
		parts = append(parts, plural(waiting, "fix waits for your Yes", "fixes wait for your Yes"))
	}
	if len(silent) > 0 {
		parts = append(parts, "no data from "+strings.Join(silent, ", "))
	}
	for _, s := range d.Sources {
		if !s.OK {
			parts = append(parts, s.Name+" did not answer")
			if level == "ok" {
				level = "warn"
			}
		}
	}
	if level == "ok" && problems == 0 && waiting == 0 && len(silent) == 0 {
		parts = append(parts, "nothing needs you")
	}
	return strings.Join(parts, " · "), level
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// screenAuth lets Wizard's session or the read token look; the screen has
// no buttons.
func (h *Hub) screenAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if t := bearer(r); t != "" && h.Set.ReadToken != "" && subtle.ConstantTimeCompare([]byte(t), []byte(h.Set.ReadToken)) == 1 {
			next(w, r)
			return
		}
		h.owner(next)(w, r)
	}
}

func (h *Hub) screen(w http.ResponseWriter, r *http.Request) {
	d, err := h.screenData(r.Context())
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, d)
}
