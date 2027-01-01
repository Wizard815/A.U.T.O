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
	// The Argos engine (AUTO_ARGOS_URL without /v1): which engine each loaded
	// model runs in. Only that name is kept from what it answers.
	EngineURL, EngineKey string
}

type mapApp struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Col     int      `json:"col"`
	Match   []string `json:"match"`
	Outside bool     `json:"outside"` // not a container A.U.T.O sees
	Titan   string   `json:"titan"`   // T.I.T.A.N service id, if not ID
	Tier    string   `json:"tier"`    // "engines" for a model engine's container
	Nodes   []string `json:"nodes"`   // Argos node names this engine container serves
	Models  []string `json:"models"`  // model names only this engine runs
	Cmd     []string `json:"cmd"`     // what Argos's command for a model says when this engine runs it
}

type mapConfig struct {
	Apps  []mapApp `json:"apps"`
	Links []struct {
		From  string `json:"from"`
		To    string `json:"to"`
		Label string `json:"label"`
	} `json:"links"`
	// Groups sort apps and containers by what they are for. First match wins.
	Groups []mapGroup `json:"groups"`
	// TitanOn gives T.I.T.A.N's service ids for what it watches on other
	// machines, by machine and then container or title.
	TitanOn map[string]map[string]string `json:"titan_on"`
	// SetUp is which apps are set up to use which models (a part of the model
	// id), so the map says so even when nothing asked lately.
	SetUp []struct {
		App   string `json:"app"`
		Model string `json:"model"`
	} `json:"set_up"`
	// Known are things that are really there but that no agent reports: VMs,
	// host services, machines with no agent. They show as not reporting.
	Known []struct {
		Machine string   `json:"machine"`
		Items   []string `json:"items"`
	} `json:"known"`
}

// elsewhere is the id TitanOn has for this box, "" for none.
func elsewhere(cfg mapConfig, machine string, n MapNode) string {
	ids := cfg.TitanOn[strings.ToLower(machine)]
	return firstNonEmpty(ids[n.Container], ids[n.Title])
}

// notReporting is the group the Known things are drawn under.
const notReporting = "Not reporting: no agent sees these"

type mapGroup struct {
	Title string   `json:"title"`
	Match []string `json:"match"`
}

// group is what a container is for, "" when no rule names it.
func (c mapConfig) group(name string) string {
	name = strings.ToLower(name)
	for _, g := range c.Groups {
		if slices.ContainsFunc(g.Match, func(s string) bool { return strings.Contains(name, s) }) {
			return g.Title
		}
	}
	return ""
}

type MapNode struct {
	ID        string          `json:"id"`
	Title     string          `json:"title"`
	Kind      string          `json:"kind"` // app, outside, other, engine, gpu
	Wall      string          `json:"wall"` // the machine's wall it stands in
	Tier      string          `json:"tier"` // apps, containers, engines, gpus
	Col       int             `json:"col"`
	State     string          `json:"state"` // up, warn, down, unknown, off
	Detail    string          `json:"detail,omitempty"`
	Machine   string          `json:"machine,omitempty"`
	MachineID string          `json:"machine_id,omitempty"`
	Container string          `json:"container,omitempty"`
	Problems  []string        `json:"problems,omitempty"`
	Waiting   int             `json:"waiting,omitempty"`
	Actions   []report.Action `json:"actions,omitempty"`
	Titan     string          `json:"titan,omitempty"`
	// The flow: what asked Argos, and what a loaded model runs on.
	Requests int      `json:"requests,omitempty"` // model requests in the last hour
	Last     int64    `json:"last,omitempty"`     // when it last asked
	Uses     []string `json:"uses,omitempty"`     // the models its newest requests went to
	SetFor   []string `json:"set_for,omitempty"`  // models it is set up to use
	Busy     int      `json:"busy,omitempty"`     // requests a model is answering now
	Engine   string   `json:"engine,omitempty"`   // the engine box a model runs in, when known
	GPUs     []string `json:"gpus,omitempty"`     // the GPU boxes it sits on
	Ignored  bool     `json:"ignored,omitempty"`  // marked as not an error while down
	SizeGiB  float64  `json:"size_gib,omitempty"`
	Group    string   `json:"group,omitempty"` // what an app or container is for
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

// MapWall is one machine: everything on it stands inside its wall.
type MapWall struct {
	ID        string          `json:"id"`
	Title     string          `json:"title"`
	State     string          `json:"state"`
	Detail    string          `json:"detail,omitempty"`
	MachineID string          `json:"machine_id,omitempty"`
	Problems  []string        `json:"problems,omitempty"`
	Actions   []report.Action `json:"actions,omitempty"`
}

type Map struct {
	At     int64     `json:"at"`
	Walls  []MapWall `json:"walls"`
	Nodes  []MapNode `json:"nodes"`
	Links  []MapLink `json:"links"`
	Bees   []MapBee  `json:"bees"`
	Groups []string  `json:"groups"` // the purposes, in the order they are drawn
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
	m := Map{At: time.Now().Unix(), Nodes: []MapNode{}, Walls: []MapWall{}, Links: []MapLink{}, Bees: []MapBee{}}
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
	argos, _, _ := h.Screen.fetch(ctx)
	machineNode := map[string]string{} // canonical name -> wall id
	wallAt := map[string]int{}
	wallFor := func(name string) string {
		k := canon(name)
		if id, ok := machineNode[k]; ok {
			return id
		}
		if a := h.Screen.Aliases[strings.ToLower(name)]; a != "" {
			name = a
		}
		id := "machine:" + k
		machineNode[k], wallAt[id] = id, len(m.Walls)
		m.Walls = append(m.Walls, MapWall{ID: id, Title: name, State: "unknown"})
		return id
	}
	// onPC finds the machine an engine node or a model name belongs to when
	// Argos only says it in the name: "codebox-t400", "codebox-gemma-...".
	onPC := func(name string) (string, bool) {
		if a := h.Screen.Aliases[strings.ToLower(name)]; a != "" {
			name = a
		}
		best := ""
		for k := range machineNode {
			if (strings.ToLower(name) == k || strings.HasPrefix(strings.ToLower(name), k+"-")) && len(k) > len(best) {
				best = k
			}
		}
		return machineNode[best], best != ""
	}
	for _, sn := range screen.Nodes {
		st := map[string]string{"up": "up", "late": "warn", "down": "down"}[sn.State]
		if st == "" {
			st = "unknown"
		}
		if st == "up" && sn.Worst != "" {
			st = "warn"
		}
		w := wallFor(sn.Name)
		i := wallAt[w]
		m.Walls[i].State, m.Walls[i].Problems, m.Walls[i].Detail = st, sn.Problems, sn.Platform
		for n, g := range sn.GPUs {
			add(MapNode{ID: fmt.Sprintf("gpu:%s/%d", canon(sn.Name), n), Title: g.Name, Kind: "gpu", Wall: w, Tier: "gpus",
				State: "up", Detail: gpuDetail(g)})
		}
	}
	for _, mc := range ms {
		c := card(mc, open)
		w := wallFor(mc.Name)
		m.Walls[wallAt[w]].MachineID, m.Walls[wallAt[w]].Actions = mc.ID, untargeted(mc.Actions)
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
			tier := firstNonEmpty(app.Tier, "apps")
			if app.ID == "argos" {
				tier = "server"
			}
			if kind == "other" {
				tier = "containers"
			}
			n := MapNode{ID: nid, Title: app.Title, Kind: kind, Wall: w, Tier: tier, Col: app.Col, Machine: m.Walls[wallAt[w]].Title, MachineID: mc.ID, Container: ct.Name,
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
			n.Titan = app.Titan // made into a real service id below
			add(n)
			byContainer[mc.ID+"/"+ct.Name] = nid
		}
	}
	var knownGroups []string
	for _, k := range cfg.Known {
		// Only on a machine the screen already has (an agent, or
		// AUTO_SCREEN_NODES), so another house's list draws nothing.
		w, ok := machineNode[canon(k.Machine)]
		if !ok {
			continue
		}
		for _, item := range k.Items {
			// "Title" or "Title|Group".
			title, group, _ := strings.Cut(item, "|")
			group = firstNonEmpty(group, notReporting)
			if !slices.Contains(knownGroups, group) {
				knownGroups = append(knownGroups, group)
			}
			if slices.ContainsFunc(m.Nodes, func(n MapNode) bool {
				return n.Wall == w && (mapKey(n.Title) == mapKey(title) || mapKey(n.Container) == mapKey(title))
			}) {
				continue
			}
			n := MapNode{ID: "known:" + mapKey(k.Machine) + "/" + mapKey(title), Title: title, Kind: "known", Wall: w, Tier: "containers", Machine: m.Walls[wallAt[w]].Title, State: "unknown", Group: group, Detail: "not reporting"}
			// A listed app keeps its own id, so its cables still reach it.
			for _, a := range cfg.Apps {
				if _, taken := byID[a.ID]; !taken && mapKey(a.Title) == mapKey(title) {
					n.ID, n.Kind, n.Tier, n.Titan = a.ID, "app", "apps", a.Titan
				}
			}
			add(n)
		}
	}
	// A.U.T.O is always on its own map, and so are outside apps a shown app talks to.
	if _, ok := byID["auto"]; !ok {
		add(MapNode{ID: "auto", Title: "A.U.T.O", Kind: "app", Wall: "outside", Tier: "apps", Col: 1, State: "up"})
	}
	for _, a := range cfg.Apps {
		if _, ok := byID[a.ID]; ok || !a.Outside {
			continue
		}
		for _, l := range cfg.Links {
			_, f := byID[l.From]
			_, t := byID[l.To]
			if (l.From == a.ID && t) || (l.To == a.ID && f) {
				add(MapNode{ID: a.ID, Title: a.Title, Kind: "outside", Wall: "outside", Tier: "apps", Col: a.Col, State: "unknown"})
				break
			}
		}
	}
	// One box per model engine Argos has loaded, on the machine whose cards it
	// uses. Its cable to Argos is lit only while it is answering.
	home := "outside"
	if i, ok := byID["argos"]; ok {
		home = m.Nodes[i].Wall
	}
	cmds := h.modelCommands(ctx)
	for _, e := range argos.Engine.Models {
		w := home
		if len(argos.PCs) > 0 {
			w = wallFor(argos.PCs[0].Name)
		}
		if len(e.Nodes) > 0 {
			if pc, ok := onPC(e.Nodes[0]); ok {
				w = pc
			} else {
				w = wallFor(e.Nodes[0])
			}
		} else if pc, ok := onPC(e.ID); ok {
			w = pc
		}
		var d []string
		switch {
		case e.OnCPU:
			d = append(d, "CPU")
		case len(e.Cards) > 0:
			var cards []string
			for _, c := range e.Cards {
				cards = append(cards, c[strings.LastIndex(c, ":")+1:]) // "codebox-t400:0" is card 0 there
			}
			d = append(d, "GPU "+strings.Join(cards, "+"))
		}
		if len(e.Nodes) > 1 {
			d = append(d, "split over "+strings.Join(e.Nodes, ", "))
		}
		if e.SizeGiB > 0 {
			d = append(d, fmt.Sprintf("%.0f GiB", e.SizeGiB))
		}
		st := "up"
		switch {
		case e.Crashed:
			st, d = "down", append(d, "crashed")
		case e.Busy > 0:
			d = append(d, fmt.Sprintf("answering %d", e.Busy))
		case e.State != "" && e.State != "ready" && e.State != "running":
			st, d = "warn", append(d, e.State)
		default:
			d = append(d, "idle")
		}
		node := MapNode{ID: "engine:" + e.ID, Title: e.ID, Kind: "engine", Wall: w, Tier: "models", State: st, Detail: strings.Join(d, " · "), Busy: e.Busy}
		node.SizeGiB = e.SizeGiB
		node.Engine = engineOf(cfg, m.Nodes, w, e.ID, cmds[e.ID], e.Nodes)
		for _, c := range e.Cards {
			if id := gpuOf(screen, canon, m.Walls[wallAt[w]].Title, c); id != "" && !e.OnCPU {
				node.GPUs = append(node.GPUs, id)
			}
		}
		add(node)
		if _, ok := byID["argos"]; ok {
			m.Links = append(m.Links, MapLink{From: "engine:" + e.ID, To: "argos", Label: "model", Live: e.Busy > 0})
		}
	}
	// Who uses which model: what was seen in the last day (Argos lists only a
	// few requests, so one busy caller would push the rest out), then what is
	// set up here.
	for i, n := range m.Nodes {
		if n.Tier == "apps" || n.Tier == "server" {
			m.Nodes[i].Uses = h.seenUses(n.ID, n.Uses, m.At)
		}
	}
	for _, set := range cfg.SetUp {
		i, ok := byID[set.App]
		if !ok {
			continue
		}
		for _, x := range m.Nodes {
			if x.Tier == "models" && strings.Contains(strings.ToLower(x.Title), strings.ToLower(set.Model)) && !slices.Contains(m.Nodes[i].Uses, x.ID) {
				m.Nodes[i].SetFor = append(m.Nodes[i].SetFor, x.ID)
			}
		}
	}
	for _, e := range argos.Engine.Stopped {
		add(MapNode{ID: "engine:" + e.ID, Title: e.ID, Kind: "engine", Wall: wallOr(onPC, e.ID, home), Tier: "stopped", State: "off", Detail: "not loaded"})
	}
	// Who asked a model: "key / app" is the app, unless that is only "node".
	callerName := func(client string) string {
		parts := strings.Split(client, " / ")
		if last := parts[len(parts)-1]; last != "node" {
			return last
		}
		return parts[0]
	}
	find := func(name string) (int, bool) {
		for i, n := range m.Nodes {
			if n.Kind != "engine" && n.Kind != "gpu" && (mapKey(n.ID) == mapKey(name) || mapKey(n.Title) == mapKey(name) || n.Container != "" && mapKey(n.Container) == mapKey(name)) {
				return i, true
			}
		}
		return 0, false
	}
	traffic := map[string]int{}
	for _, t := range argos.Traffic.Apps {
		name := callerName(t.Client)
		if name == "" || t.Requests == 0 {
			continue
		}
		i, ok := find(name)
		if !ok {
			add(MapNode{ID: "caller:" + mapKey(name), Title: name, Kind: "caller", Wall: "outside", Tier: "apps", State: "unknown"})
			i = len(m.Nodes) - 1
		}
		m.Nodes[i].Requests += t.Requests
		m.Nodes[i].Last = max(m.Nodes[i].Last, int64(t.LastTS))
		traffic[m.Nodes[i].ID] = m.Nodes[i].Requests
	}
	for _, q := range argos.Traffic.Recent {
		if i, ok := find(callerName(q.Client)); ok && q.Model != "" {
			if id := "engine:" + q.Model; !slices.Contains(m.Nodes[i].Uses, id) {
				m.Nodes[i].Uses = append(m.Nodes[i].Uses, id)
			}
		}
	}
	for _, n := range m.Nodes {
		if n.Wall != "outside" {
			continue
		}
		if _, ok := wallAt["outside"]; !ok {
			wallAt["outside"] = len(m.Walls)
			m.Walls = append(m.Walls, MapWall{ID: "outside", Title: "Not seen by an agent", State: "unknown"})
		}
	}
	for _, l := range cfg.Links {
		f, ok1 := byID[l.From]
		_, ok2 := byID[l.To]
		if !ok1 || !ok2 {
			continue
		}
		out := MapLink{From: l.From, To: l.To, Label: l.Label}
		if n := traffic[m.Nodes[f].ID]; l.To == "argos" && n > 0 {
			out.Live, out.Count = true, n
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
	for _, g := range cfg.Groups {
		m.Groups = append(m.Groups, g.Title)
	}
	m.Groups = append(m.Groups, knownGroups...)
	// T.I.T.A.N lives on Argos's machine and sees its containers: by the id set
	// here for it, else the one it gives a container it found ("docker-name").
	for i, n := range m.Nodes {
		switch {
		case !h.Set.Map.Titan.On():
			m.Nodes[i].Titan = ""
		case elsewhere(cfg, m.Walls[wallAt[n.Wall]].Title, n) != "":
			m.Nodes[i].Titan = elsewhere(cfg, m.Walls[wallAt[n.Wall]].Title, n)
		case n.Titan == "" && n.Container != "" && n.Wall == home:
			m.Nodes[i].Titan = "docker-" + n.Container
		case n.Container != "" && n.Wall != home:
			m.Nodes[i].Titan = ""
		}
	}
	for i, n := range m.Nodes {
		if n.Group == "" && (n.Tier == "apps" || n.Tier == "containers" || n.Tier == "server") {
			m.Nodes[i].Group = cfg.group(firstNonEmpty(n.Container, n.Title))
		}
	}
	markIgnored(m.Nodes, h.ignored(ctx))
	return m, nil
}

// seenFor is how long the map remembers that an app asked a model.
const seenFor = 24 * 60 * 60

// seenUses adds now's requests to what was seen for this box and returns what
// is still remembered. Kept in memory: a restart starts over.
func (h *Hub) seenUses(app string, now []string, at int64) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.mapSeen == nil {
		h.mapSeen = map[string]map[string]int64{}
	}
	if len(now) > 0 && h.mapSeen[app] == nil {
		h.mapSeen[app] = map[string]int64{}
	}
	for _, id := range now {
		h.mapSeen[app][id] = at
	}
	var out []string
	for id, t := range h.mapSeen[app] {
		if at-t > seenFor {
			delete(h.mapSeen[app], id)
			continue
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// modelCommands asks the Argos engine what it runs for each loaded model.
func (h *Hub) modelCommands(ctx context.Context) map[string]string {
	out := map[string]string{}
	if h.Set.Map.EngineURL == "" {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var r struct {
		Running []struct {
			Model string `json:"model"`
			Cmd   string `json:"cmd"`
		} `json:"running"`
	}
	if getJSON(ctx, strings.TrimRight(h.Set.Map.EngineURL, "/")+"/running", h.Set.Map.EngineKey, &r) == nil {
		for _, x := range r.Running {
			out[x.Model] = x.Cmd
		}
	}
	return out
}

// engineOf is the engine box a model runs in: by the model's name, else the
// one serving its Argos node, else the one its command names. Only an engine on
// the model's own machine counts. "" when none of those say. The command itself never leaves here.
func engineOf(cfg mapConfig, nodes []MapNode, wall, model, cmd string, on []string) string {
	first := func(match func(mapApp) bool) string {
		for _, a := range cfg.Apps {
			if a.Tier == "engines" && match(a) && slices.ContainsFunc(nodes, func(n MapNode) bool { return n.ID == a.ID && n.Tier == "engines" && n.Wall == wall }) {
				return a.ID
			}
		}
		return ""
	}
	in := func(text string, parts []string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(strings.ToLower(text), strings.ToLower(p)) })
	}
	if id := first(func(a mapApp) bool { return in(model, a.Models) }); id != "" {
		return id
	}
	if len(on) > 0 {
		return first(func(a mapApp) bool { return slices.Contains(a.Nodes, on[0]) })
	}
	return first(func(a mapApp) bool { return in(cmd, a.Cmd) })
}

// gpuOf finds a model's card ("0", or "codebox-t400:0" on a node) among the
// machine's GPUs. A node named after its card picks that card.
func gpuOf(screen *ScreenData, canon func(string) string, wall, card string) string {
	node, id, ok := strings.Cut(card, ":")
	if !ok {
		node, id = "", card
	}
	for _, sn := range screen.Nodes {
		if canon(sn.Name) != canon(wall) {
			continue
		}
		if i := strings.LastIndex(node, "-"); i >= 0 {
			for n, g := range sn.GPUs {
				if strings.Contains(strings.ToLower(g.Name), strings.ToLower(node[i+1:])) {
					return fmt.Sprintf("gpu:%s/%d", canon(sn.Name), n)
				}
			}
		}
		for n, g := range sn.GPUs {
			if g.ID == id {
				return fmt.Sprintf("gpu:%s/%d", canon(sn.Name), n)
			}
		}
	}
	return ""
}

func wallOr(on func(string) (string, bool), name, other string) string {
	if w, ok := on(name); ok {
		return w
	}
	return other
}

func gpuDetail(g ScreenGPU) string {
	var d []string
	if g.Util != nil {
		d = append(d, fmt.Sprintf("%.0f%%", *g.Util))
	}
	if g.MemUsed != nil && g.MemTotal != nil && *g.MemTotal > 0 {
		d = append(d, fmt.Sprintf("%.1f of %.0f GB", *g.MemUsed/1024, *g.MemTotal/1024))
	}
	if g.Temp != nil {
		d = append(d, fmt.Sprintf("%.0f °C", *g.Temp))
	}
	return strings.Join(d, " · ")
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
	case c.State == "created" || c.State == "exited" && c.ExitCode == 0:
		return "off" // stopped on purpose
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
		m.Nodes[i] = MapNode{ID: n.ID, Title: n.Title, Kind: n.Kind, Wall: n.Wall, Tier: n.Tier, Col: n.Col, State: n.State, Detail: n.Detail, Machine: n.Machine,
			Requests: n.Requests, Last: n.Last, Uses: n.Uses, Busy: n.Busy, Engine: n.Engine, GPUs: n.GPUs}
	}
	for i, w := range m.Walls {
		m.Walls[i] = MapWall{ID: w.ID, Title: w.Title, State: w.State}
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
	mux.HandleFunc("POST /api/map/ignore", h.owner(h.mapIgnore))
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
