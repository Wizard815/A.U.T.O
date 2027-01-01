package hub

import (
	"compress/gzip"
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/hub/auth"
	"github.com/wizard815/auto/internal/hub/db"
	"github.com/wizard815/auto/internal/offline"
	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/rules"
)

//go:embed page.html
var page []byte

const cookie = "auto_session"

func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(page)
	})
	// The home screen (screen.go): read only.
	mux.HandleFunc("GET /screen", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(screenPage)
	})
	mux.HandleFunc("GET /api/screen", h.screenAuth(h.screen))
	mux.HandleFunc("GET /screen.txt", h.screenAuth(h.screenText))
	mux.HandleFunc("GET /install.sh", h.installSh)
	mux.HandleFunc("GET /install.ps1", h.installPs1)
	mux.HandleFunc("GET /download/{file}", h.download)

	h.mapRoutes(mux)

	// Agents.
	mux.HandleFunc("POST /api/agent/join", h.agentJoin)
	mux.HandleFunc("POST /api/agent/report", h.agent(h.agentReport))
	mux.HandleFunc("POST /api/agent/spool", h.agent(h.agentSpool))
	mux.HandleFunc("POST /api/agent/jobs", h.agent(h.agentJobs))
	mux.HandleFunc("POST /api/agent/result", h.agent(h.agentResult))

	// Wizard.
	mux.HandleFunc("POST /api/login", h.login)
	mux.HandleFunc("POST /api/logout", h.owner(h.logout))
	mux.HandleFunc("GET /api/overview", h.owner(h.overview))
	mux.HandleFunc("GET /api/model-calls", h.owner(h.modelCallsGet))
	mux.HandleFunc("PUT /api/model-calls", h.owner(h.modelCallsPut))
	mux.HandleFunc("GET /api/machines/{id}", h.owner(h.machine))
	mux.HandleFunc("PUT /api/machines/{id}", h.owner(h.setMachine))
	mux.HandleFunc("DELETE /api/machines/{id}", h.owner(h.removeMachine))
	mux.HandleFunc("POST /api/machines/{id}/run", h.owner(h.run))
	mux.HandleFunc("POST /api/proposals/{id}/{answer}", h.owner(h.answer))
	mux.HandleFunc("GET /api/incidents/{id}", h.owner(h.incident))
	mux.HandleFunc("POST /api/incidents/{id}/say", h.owner(h.say))
	mux.HandleFunc("POST /api/incidents/{id}/close", h.owner(h.closeIncident))
	mux.HandleFunc("POST /api/codes", h.owner(h.newCode))
	mux.HandleFunc("DELETE /api/codes/{id}", h.owner(h.revokeCode))
	mux.HandleFunc("POST /api/offline", h.owner(h.addOffline))

	// Read token: DASH and Prometheus/Grafana.
	mux.HandleFunc("GET /api/glance", h.reader(h.glance))
	mux.HandleFunc("GET /metrics", h.reader(h.metrics))

	// Hermes Studio (MCP), with AUTO_MCP_TOKEN.
	mux.HandleFunc("POST /mcp", h.mcp)

	// Run gateway: each caller's own key (AUTO_GATEWAY_KEY_<CALLER>).
	if h.Gateway != nil {
		h.Gateway.Register(mux)
	}
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// readJSON reads a body (gzip or not) of at most n bytes.
func readJSON(r *http.Request, n int64, v any) error {
	var body io.Reader = http.MaxBytesReader(nil, r.Body, n)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return errors.New("the body isn't gzip")
		}
		body = io.LimitReader(zr, n*8)
	}
	if err := json.NewDecoder(body).Decode(v); err != nil {
		return fmt.Errorf("the body isn't the JSON expected: %v", err)
	}
	return nil
}

func bearer(r *http.Request) string {
	a := r.Header.Get("Authorization")
	if strings.HasPrefix(a, "Bearer ") {
		return strings.TrimSpace(a[7:])
	}
	return ""
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type ctxKey int

const machineKey ctxKey = 1

func (h *Hub) agent(next func(http.ResponseWriter, *http.Request, *db.Machine)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := bearer(r)
		if tok == "" {
			fail(w, 401, "no agent token; join first with `auto-agent join`")
			return
		}
		m, err := h.DB.MachineByToken(r.Context(), auth.HashToken(tok))
		if err != nil {
			fail(w, 401, "this machine isn't known to the hub (removed?); join it again")
			return
		}
		next(w, r, m)
	}
}

func (h *Hub) owner(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookie)
		if err != nil {
			fail(w, 401, "sign in first")
			return
		}
		u, err := h.Auth.Session(r.Context(), c.Value)
		if err != nil || u.Name != h.Set.Owner {
			fail(w, 401, "sign in first")
			return
		}
		// Changes need the page's own header, which another site can't send.
		if r.Method != "GET" && r.Header.Get("X-Auto") != "1" {
			fail(w, 403, "missing X-Auto header")
			return
		}
		next(w, r)
	}
}

func (h *Hub) reader(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t := bearer(r)
		if t == "" {
			t = r.URL.Query().Get("token")
		}
		if h.Set.ReadToken == "" || subtle.ConstantTimeCompare([]byte(t), []byte(h.Set.ReadToken)) != 1 {
			fail(w, 401, "needs the read token (AUTO_READ_TOKEN) as a Bearer token")
			return
		}
		next(w, r)
	}
}

// ---- agent endpoints ----

func (h *Hub) agentJoin(w http.ResponseWriter, r *http.Request) {
	var req report.JoinRequest
	if err := readJSON(r, 64<<10, &req); err != nil {
		fail(w, 400, err.Error())
		return
	}
	reply, err := h.Join(r.Context(), clientIP(r), req)
	if err != nil {
		code := 403
		if strings.HasPrefix(err.Error(), "too many") {
			code = 429
		}
		fail(w, code, err.Error())
		return
	}
	writeJSON(w, 200, reply)
}

func via(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-Host"); f != "" {
		return f
	}
	return r.Host
}

func (h *Hub) agentReport(w http.ResponseWriter, r *http.Request, m *db.Machine) {
	var rep report.Report
	if err := readJSON(r, 4<<20, &rep); err != nil {
		fail(w, 400, err.Error())
		return
	}
	reply, err := h.Report(r.Context(), m, rep, via(r))
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, reply)
}

func (h *Hub) agentSpool(w http.ResponseWriter, r *http.Request, m *db.Machine) {
	var reps []report.Report
	if err := readJSON(r, 32<<20, &reps); err != nil {
		fail(w, 400, err.Error())
		return
	}
	n := h.Spooled(r.Context(), m, reps)
	writeJSON(w, 200, map[string]int{"stored": n})
}

func (h *Hub) agentJobs(w http.ResponseWriter, r *http.Request, m *db.Machine) {
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	wait = min(max(wait, 0), 30)
	jobs := h.WaitJobs(r.Context(), m, time.Duration(wait)*time.Second)
	if jobs == nil {
		jobs = []report.Job{}
	}
	writeJSON(w, 200, jobs)
}

func (h *Hub) agentResult(w http.ResponseWriter, r *http.Request, m *db.Machine) {
	var res report.Result
	if err := readJSON(r, 1<<20, &res); err != nil {
		fail(w, 400, err.Error())
		return
	}
	h.Result(r.Context(), m, res)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- sign in ----

func (h *Hub) login(w http.ResponseWriter, r *http.Request) {
	var b struct{ Name, Password string }
	if err := readJSON(r, 4096, &b); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if r.Header.Get("X-Auto") != "1" {
		fail(w, 403, "missing X-Auto header")
		return
	}
	tok, _, err := h.Auth.Login(r.Context(), b.Name, b.Password)
	if err != nil {
		code := 401
		if errors.Is(err, auth.ErrLocked) {
			code = 429
		}
		fail(w, code, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: tok, Path: "/", HttpOnly: true, Secure: h.Set.Secure,
		SameSite: http.SameSiteStrictMode, MaxAge: int(auth.SessionFor.Seconds())})
	writeJSON(w, 200, map[string]string{"name": h.Set.Owner})
}

func (h *Hub) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookie); err == nil {
		h.Auth.Logout(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- the page's data ----

type MachineCard struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Platform string          `json:"platform"`
	Model    string          `json:"model,omitempty"`
	Live     bool            `json:"live"`
	State    string          `json:"state"` // up, late, down, new
	LastSeen int64           `json:"last_seen"`
	CPU      float64         `json:"cpu"`
	Mem      float64         `json:"mem"`
	DiskMax  float64         `json:"disk_max"`
	TempMax  float64         `json:"temp_max"`
	Worst    string          `json:"worst"` // severity of the worst open problem
	Problems int             `json:"problems"`
	Hub      string          `json:"hub,omitempty"`
	Actions  []report.Action `json:"actions"`
	Note     string          `json:"note,omitempty"`
	AutoFix  []string        `json:"auto_fix"`
}

func card(m *db.Machine, open []db.Finding) MachineCard {
	c := MachineCard{ID: m.ID, Name: m.Name, Platform: m.Snapshot.Host.Platform, Model: m.Model, Live: m.Live, LastSeen: m.LastSeen,
		Hub: m.Hub, Actions: m.Actions, Note: m.Note, AutoFix: m.AutoFix}
	s := db.SampleOf(m.ID, m.Snapshot)
	c.CPU, c.Mem, c.DiskMax, c.TempMax = s.CPU, s.Mem, s.DiskMax, s.TempMax
	late := time.Now().Unix() - m.LastSeen
	iv := int64(max(m.IntervalS, 10))
	switch {
	case m.LastSeen == 0:
		c.State = "new"
	case late <= 2*iv+30:
		c.State = "up"
	case late <= 3*iv+60:
		c.State = "late"
	case m.Live:
		c.State = "gone"
	default:
		c.State = "down"
	}
	for _, f := range open {
		if f.Machine != m.ID || f.Severity == report.Info {
			continue
		}
		c.Problems++
		if rules.Rank(f.Severity) > rules.Rank(c.Worst) {
			c.Worst = f.Severity
		}
	}
	return c
}

// Stats says who settled the problems over the last 30 days.
type Stats struct {
	Layers     map[string]int `json:"layers"`
	Total      int            `json:"total"`
	WithoutLLM float64        `json:"without_chat_pct"` // rule + memory + decide
}

func (h *Hub) stats(ctx context.Context) Stats {
	l, _ := h.DB.Layers(ctx, time.Now().AddDate(0, 0, -30).Unix())
	s := Stats{Layers: l}
	for _, n := range l {
		s.Total += n
	}
	if s.Total > 0 {
		s.WithoutLLM = float64(s.Total-l[LayerChat]) * 100 / float64(s.Total)
	}
	return s
}

func (h *Hub) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ms, err := h.DB.Machines(ctx)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	open, _ := h.DB.OpenFindings(ctx, "")
	names := map[string]string{}
	cards := []MachineCard{}
	for _, m := range ms {
		names[m.ID] = m.Name
		cards = append(cards, card(m, open))
	}
	sort.SliceStable(open, func(i, j int) bool { return rules.Rank(open[i].Severity) > rules.Rank(open[j].Severity) })
	type F struct {
		db.Finding
		Name string `json:"machine_name"`
	}
	var fs []F
	for _, f := range open {
		if f.Severity != report.Info {
			fs = append(fs, F{f, names[f.Machine]})
		}
	}
	props, _ := h.DB.Proposals(ctx, "waiting", 50)
	type P struct {
		db.Proposal
		Name string `json:"machine_name"`
	}
	var ps []P
	for _, p := range props {
		ps = append(ps, P{p, names[p.Machine]})
	}
	incs, _ := h.DB.Incidents(ctx, "open", 50)
	evs, _ := h.DB.Events(ctx, "", 60)
	codes, _ := h.DB.Codes(ctx)
	offs, _ := h.DB.Offlines(ctx, 20)
	writeJSON(w, 200, map[string]any{"owner": h.Set.Owner, "machines": cards, "findings": fs, "proposals": ps, "incidents": incs,
		"events": evs, "codes": codes, "offline": offs, "stats": h.stats(ctx), "lan_url": h.Set.LANURL, "public_url": h.Set.PublicURL,
		"overseer": h.Set.Overseer.on(), "model_calls": h.ModelCallsOn(), "now": time.Now().Unix()})
}

func (h *Hub) machine(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	m, err := h.DB.Machine(ctx, r.PathValue("id"))
	if err != nil {
		fail(w, 404, "no such machine")
		return
	}
	samples, _ := h.DB.Samples(ctx, m.ID, time.Now().Add(-24*time.Hour).Unix())
	hist, _ := h.DB.RecentFindings(ctx, m.ID, time.Now().AddDate(0, 0, -30).Unix(), 100)
	jobs, _ := h.DB.Jobs(ctx, m.ID, 30)
	open, _ := h.DB.OpenFindings(ctx, m.ID)
	writeJSON(w, 200, map[string]any{"card": card(m, open), "snapshot": m.Snapshot, "samples": samples, "findings": hist, "jobs": jobs,
		"text": Describe(m)})
}

func (h *Hub) setMachine(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Note    string   `json:"note"`
		AutoFix []string `json:"auto_fix"`
	}
	if err := readJSON(r, 16<<10, &b); err != nil {
		fail(w, 400, err.Error())
		return
	}
	m, err := h.DB.Machine(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, 404, "no such machine")
		return
	}
	var af []string
	for _, a := range b.AutoFix {
		// Only changing actions the machine has, and never a reboot.
		if act, ok := findAction(m, a); ok && act.Changes && !agentd.NeverAuto[a] && !m.Live {
			af = append(af, a)
		}
	}
	if err := h.DB.SetMachine(r.Context(), m.ID, trim(b.Note, 1000), af); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "auto_fix": af})
}

func findAction(m *db.Machine, name string) (report.Action, bool) {
	for _, a := range m.Actions {
		if a.Name == name {
			return a, true
		}
	}
	return report.Action{}, false
}

func (h *Hub) removeMachine(w http.ResponseWriter, r *http.Request) {
	m, err := h.DB.Machine(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, 404, "no such machine")
		return
	}
	if err := h.DB.RemoveMachine(r.Context(), m.ID); err != nil {
		fail(w, 500, err.Error())
		return
	}
	h.event(r.Context(), db.Event{Machine: m.Name, Kind: "removed", Text: m.Name + " was removed from A.U.T.O"})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// run is Wizard pressing a button on a machine: a look, or a fix (the press is the Yes).
func (h *Hub) run(w http.ResponseWriter, r *http.Request) {
	var b struct{ Action, Target string }
	if err := readJSON(r, 4096, &b); err != nil {
		fail(w, 400, err.Error())
		return
	}
	m, err := h.DB.Machine(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, 404, "no such machine")
		return
	}
	j, err := h.Queue(r.Context(), m, b.Action, b.Target, "", "wizard")
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, j)
}

func (h *Hub) answer(w http.ResponseWriter, r *http.Request) {
	a := r.PathValue("answer")
	if a != "yes" && a != "no" {
		fail(w, 404, "answer is yes or no")
		return
	}
	if err := h.Answer(r.Context(), r.PathValue("id"), a == "yes"); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (h *Hub) incidentID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, 404, "no such problem")
		return 0, false
	}
	return id, true
}

func (h *Hub) incident(w http.ResponseWriter, r *http.Request) {
	id, ok := h.incidentID(w, r)
	if !ok {
		return
	}
	inc, err := h.DB.Incident(r.Context(), id)
	if err != nil {
		fail(w, 404, "no such problem")
		return
	}
	name := inc.Machine
	if m, err := h.DB.Machine(r.Context(), inc.Machine); err == nil {
		name = m.Name
	}
	props, _ := h.DB.Proposals(r.Context(), "", 200)
	var mine []db.Proposal
	for _, p := range props {
		if p.Incident == id {
			mine = append(mine, p)
		}
	}
	writeJSON(w, 200, map[string]any{"incident": inc, "machine_name": name, "thinking": h.Busy(id), "proposals": mine})
}

func (h *Hub) say(w http.ResponseWriter, r *http.Request) {
	id, ok := h.incidentID(w, r)
	if !ok {
		return
	}
	var b struct{ Text string }
	if err := readJSON(r, 16<<10, &b); err != nil || strings.TrimSpace(b.Text) == "" {
		fail(w, 400, "write something first")
		return
	}
	if err := h.Say(r.Context(), id, b.Text); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (h *Hub) closeIncident(w http.ResponseWriter, r *http.Request) {
	id, ok := h.incidentID(w, r)
	if !ok {
		return
	}
	if err := h.DB.CloseIncident(r.Context(), id); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (h *Hub) newCode(w http.ResponseWriter, r *http.Request) {
	var b struct{ Kind, Label string }
	if err := readJSON(r, 4096, &b); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if b.Kind == "" {
		b.Kind = "once"
	}
	code, err := h.NewCode(r.Context(), b.Kind, trim(b.Label, 80))
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"code": code, "kind": b.Kind, "agent_yaml": h.agentYAML(b.Kind, code)})
}

func (h *Hub) hubs() []string {
	var out []string
	for _, u := range []string{h.Set.LANURL, h.Set.PublicURL} {
		if u != "" {
			out = append(out, strings.TrimRight(u, "/"))
		}
	}
	return out
}

func (h *Hub) agentYAML(kind, code string) string {
	var b strings.Builder
	b.WriteString("# A.U.T.O agent. Hubs are tried in order: home first, then the public address.\nhubs:\n")
	for _, u := range h.hubs() {
		fmt.Fprintf(&b, "  - %s\n", u)
	}
	if len(h.hubs()) == 0 {
		b.WriteString("  - http://192.168.20.5:8140   # set AUTO_LAN_URL / AUTO_PUBLIC_URL on the hub to fill this in\n")
	}
	fmt.Fprintf(&b, "join_code: %s\n", code)
	if kind == "stick" {
		b.WriteString("live: true\nstate: /media/auto-stick/auto\nbench_dir: /tmp\nevery: 30s\n")
		return b.String()
	}
	b.WriteString(`# Fixes this machine may run when Wizard says Yes. Leave out what you don't want.
actions:
  clean_temp: [/tmp, /var/tmp]
  vacuum_journal: true
  # restart_service: [hermes-agent]
  # restart_container: [faith, argos]   # needs docker below
  # prune_images: true
  # update_packages: true             # apt, dnf or pacman; never automatic
  # reboot: false
# docker: /var/run/docker.sock          # or tcp://docker-proxy:2375 (a read-only socket proxy)
# reach: [192.168.20.1:53, https://argos.local]
`)
	return b.String()
}

func (h *Hub) revokeCode(w http.ResponseWriter, r *http.Request) {
	if err := h.DB.RevokeCode(r.Context(), r.PathValue("id")); err != nil {
		fail(w, 404, "no such code")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// addOffline files a report from the USB stick's QR code (or its
// AUTO-OFFLINE.txt file) for a machine that had no network.
func (h *Hub) addOffline(w http.ResponseWriter, r *http.Request) {
	var b struct{ Text string }
	if err := readJSON(r, 64<<10, &b); err != nil {
		fail(w, 400, err.Error())
		return
	}
	var added []string
	for _, line := range strings.Fields(b.Text) {
		if !strings.HasPrefix(line, offline.Prefix) {
			continue
		}
		s, err := offline.Decode(line)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		o := db.Offline{Name: s.Name, TS: s.At.Unix()}
		if m, err := h.DB.MachineBySerial(r.Context(), s.Serial); err == nil {
			o.Machine = m.ID
		}
		js, _ := json.Marshal(s)
		o.Summary = string(js)
		if _, err := h.DB.AddOffline(r.Context(), o); err != nil {
			fail(w, 500, err.Error())
			return
		}
		var probs []string
		for _, f := range s.Find {
			if len(f) == 2 && f[0] != report.Info {
				probs = append(probs, f[1])
			}
		}
		text := fmt.Sprintf("Offline report from %s (%s, %s): CPU %.0f%%, memory %.0f%%, fullest disk %.0f%%, hottest %.0f °C. Problems: %s",
			s.Name, s.Model, s.At.Format("2006-01-02 15:04"), s.CPU, s.Mem, s.Disk, s.TempC, firstNonEmpty(strings.Join(probs, "; "), "none"))
		h.event(r.Context(), db.Event{TS: s.At.Unix(), Machine: s.Name, Kind: "offline-report", Text: text, Data: map[string]any{"summary": s}})
		added = append(added, s.Name)
	}
	if len(added) == 0 {
		fail(w, 400, "no A.U.T.O offline code found; it starts with AUTO1:")
		return
	}
	writeJSON(w, 200, map[string]any{"added": added})
}

// ---- DASH and Grafana ----

// Glance is the small feed DASH (the handheld and its phone app) shows.
type Glance struct {
	At        int64         `json:"at"`
	Machines  int           `json:"machines"`
	Up        int           `json:"up"`
	Down      []string      `json:"down"`
	Worst     *GlanceThing  `json:"worst,omitempty"`
	Waiting   int           `json:"fixes_waiting"`
	Incidents int           `json:"incidents_open"`
	List      []GlanceEntry `json:"list"`
	Handled   float64       `json:"without_chat_pct"`
}

type GlanceThing struct {
	Machine  string `json:"machine"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

type GlanceEntry struct {
	Name  string  `json:"n"`
	State string  `json:"s"`
	Worst string  `json:"w,omitempty"`
	CPU   float64 `json:"c"`
	Mem   float64 `json:"m"`
	Disk  float64 `json:"d"`
}

func (h *Hub) glance(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ms, _ := h.DB.Machines(ctx)
	open, _ := h.DB.OpenFindings(ctx, "")
	g := Glance{At: time.Now().Unix(), Machines: len(ms), Down: []string{}, List: []GlanceEntry{}}
	names := map[string]string{}
	for _, m := range ms {
		names[m.ID] = m.Name
		c := card(m, open)
		if c.State == "up" || c.State == "late" {
			g.Up++
		} else if c.State == "down" {
			g.Down = append(g.Down, m.Name)
		}
		g.List = append(g.List, GlanceEntry{Name: m.Name, State: c.State, Worst: c.Worst, CPU: c.CPU, Mem: c.Mem, Disk: c.DiskMax})
	}
	for _, f := range open {
		if f.Severity == report.Info {
			continue
		}
		if g.Worst == nil || rules.Rank(f.Severity) > rules.Rank(g.Worst.Severity) {
			g.Worst = &GlanceThing{Machine: names[f.Machine], Severity: f.Severity, Summary: f.Summary}
		}
	}
	ps, _ := h.DB.Proposals(ctx, "waiting", 100)
	is, _ := h.DB.Incidents(ctx, "open", 100)
	g.Waiting, g.Incidents = len(ps), len(is)
	g.Handled = h.stats(ctx).WithoutLLM
	writeJSON(w, 200, g)
}

var promName = regexp.MustCompile(`[^a-zA-Z0-9_.:-]`)

var metricName = regexp.MustCompile(`[^a-zA-Z0-9_]`)

func (h *Hub) metrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ms, _ := h.DB.Machines(ctx)
	open, _ := h.DB.OpenFindings(ctx, "")
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	var b strings.Builder
	g := func(name, help string) { fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name) }
	type row struct {
		name string
		val  func(MachineCard) float64
		help string
	}
	rows := []row{
		{"auto_machine_up", func(c MachineCard) float64 { return b2f(c.State == "up" || c.State == "late") }, "1 when the machine reported recently"},
		{"auto_cpu_percent", func(c MachineCard) float64 { return c.CPU }, "CPU busy"},
		{"auto_mem_percent", func(c MachineCard) float64 { return c.Mem }, "memory used"},
		{"auto_disk_max_percent", func(c MachineCard) float64 { return c.DiskMax }, "fullest disk"},
		{"auto_temp_max_c", func(c MachineCard) float64 { return c.TempMax }, "hottest sensor"},
		{"auto_problems_open", func(c MachineCard) float64 { return float64(c.Problems) }, "open warn and crit problems"},
	}
	cards := []MachineCard{}
	for _, m := range ms {
		cards = append(cards, card(m, open))
	}
	for _, rw := range rows {
		g(rw.name, rw.help)
		for _, c := range cards {
			fmt.Fprintf(&b, "%s{machine=%q} %g\n", rw.name, promName.ReplaceAllString(c.Name, "_"), rw.val(c))
		}
	}
	// Unraid, distro and plugin numbers, grouped by name.
	extra := map[string][]string{}
	for _, m := range ms {
		for _, x := range db.Extra(m.Snapshot) {
			name := metricName.ReplaceAllString(x.Name, "_")
			ls := []string{fmt.Sprintf("machine=%q", promName.ReplaceAllString(m.Name, "_"))}
			keys := make([]string, 0, len(x.Labels))
			for k := range x.Labels {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if k != "machine" {
					ls = append(ls, fmt.Sprintf("%s=%q", metricName.ReplaceAllString(k, "_"), x.Labels[k]))
				}
			}
			extra[name] = append(extra[name], fmt.Sprintf("%s{%s} %g\n", name, strings.Join(ls, ","), x.Value))
		}
	}
	names := make([]string, 0, len(extra))
	for n := range extra {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		g(n, "from the agent's Unraid, distro or plugin checks")
		for _, l := range extra[n] {
			b.WriteString(l)
		}
	}
	g("auto_decisions_30d", "problems settled in the last 30 days, by layer")
	for l, n := range h.stats(ctx).Layers {
		fmt.Fprintf(&b, "auto_decisions_30d{layer=%q} %d\n", l, n)
	}
	w.Write([]byte(b.String()))
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// ---- handing out the agent ----

var fileRe = regexp.MustCompile(`^auto-agent-(linux|windows|darwin)-(amd64|arm64)(\.exe)?$`)

func (h *Hub) download(w http.ResponseWriter, r *http.Request) {
	f := r.PathValue("file")
	if !fileRe.MatchString(f) && f != "auto-live.iso" || h.Set.Dist == "" {
		fail(w, 404, "no such download")
		return
	}
	p := filepath.Join(h.Set.Dist, f)
	if _, err := os.Stat(p); err != nil {
		fail(w, 404, f+" isn't built into this hub image")
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename="+f)
	http.ServeFile(w, r, p)
}

func (h *Hub) base(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (h *Hub) installSh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript")
	hubs := strings.Join(append([]string{h.base(r)}, h.hubs()...), " ")
	fmt.Fprintf(w, installShTmpl, hubs)
}

func (h *Hub) installPs1(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	hubs := strings.Join(append([]string{h.base(r)}, h.hubs()...), "','")
	fmt.Fprintf(w, installPs1Tmpl, hubs)
}
