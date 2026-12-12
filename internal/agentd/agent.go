package agentd

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/bench"
	"github.com/wizard815/auto/internal/probe"
	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/rules"
	"github.com/wizard815/auto/internal/sophos"
)

const Build = "0.1.0"

// Spool limits: about a week of minute reports.
const (
	SpoolMax   = 10000
	SpoolBatch = 50
)

// Identity is what joining gave this machine. Kept in state/identity.json (0600).
type Identity struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Token string `json:"token"`
}

type Agent struct {
	Cfg    *Config
	HTTP   *http.Client
	Log    *log.Logger
	Snap   func(context.Context) report.Snapshot // stubbed in tests
	Status func(Status)                          // the USB stick's screen

	plugins  *plugins
	sophos   []*sophos.Prober
	mu       sync.Mutex
	id       *Identity
	last     report.Snapshot
	results  []report.Result
	lastB    time.Time
	wantB    bool
	hub      string
	runner   *Runner
	poke     chan struct{}
	failures int
}

// Status is shown on the USB stick's screen after each round.
type Status struct {
	Online   bool
	Hub      string
	Name     string
	Findings []report.Finding
	Spooled  int
	Err      string
	Snap     report.Snapshot
}

func New(cfg *Config) *Agent {
	a := &Agent{Cfg: cfg, HTTP: &http.Client{Timeout: 40 * time.Second}, Log: log.New(os.Stderr, "auto-agent ", log.LstdFlags), poke: make(chan struct{}, 1)}
	a.runner = &Runner{Cfg: cfg, Last: a.Last, Bench: a.bench}
	a.plugins = &plugins{cfg: cfg.Plugins}
	for _, c := range cfg.Sophos {
		a.sophos = append(a.sophos, &sophos.Prober{Cfg: c})
	}
	a.Snap = func(ctx context.Context) report.Snapshot {
		return probe.Take(ctx, probe.Options{Name: cfg.Name, Live: cfg.Live, Reach: cfg.Reach, Docker: cfg.Docker,
			SMART: *cfg.SMART, Services: cfg.WatchServices, SkipFS: cfg.SkipFS})
	}
	return a
}

func (a *Agent) Runner() *Runner { return a.runner }

// Sophos are the firewall watchers from agent.yaml (the demo swaps in fakes).
func (a *Agent) Sophos() []*sophos.Prober { return a.sophos }

func (a *Agent) Last() report.Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last
}

func (a *Agent) idPath() string     { return filepath.Join(a.Cfg.State, "identity.json") }
func (a *Agent) spoolDir() string   { return filepath.Join(a.Cfg.State, "spool") }
func (a *Agent) latestPath() string { return filepath.Join(a.Cfg.State, "latest.json") }

// LoadIdentity reads the saved identity, if any.
func (a *Agent) LoadIdentity() (*Identity, error) {
	b, err := os.ReadFile(a.idPath())
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(b, &id); err != nil || id.Token == "" {
		return nil, fmt.Errorf("%s is damaged; delete it and join again", a.idPath())
	}
	a.mu.Lock()
	a.id = &id
	a.mu.Unlock()
	return &id, nil
}

// Join trades a join code (or the USB stick key) for this machine's own token.
func (a *Agent) Join(ctx context.Context, code string) (*Identity, error) {
	s := a.Snap(ctx)
	req := report.JoinRequest{Code: strings.TrimSpace(code), Name: s.Host.Name, OS: s.Host.OS, Model: s.Host.Model, Live: a.Cfg.Live}
	if s.Host.Serial != "" {
		h := sha256.Sum256([]byte("auto-serial:" + s.Host.Serial))
		req.Serial = hex.EncodeToString(h[:12])
	}
	var reply report.JoinReply
	hub, err := a.post(ctx, "/api/agent/join", "", req, &reply)
	if err != nil {
		return nil, err
	}
	id := &Identity{ID: reply.ID, Name: reply.Name, Token: reply.Token}
	if err := os.MkdirAll(a.Cfg.State, 0o700); err != nil {
		return nil, err
	}
	b, _ := json.MarshalIndent(id, "", "  ")
	if err := os.WriteFile(a.idPath(), b, 0o600); err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.id, a.hub = id, hub
	a.mu.Unlock()
	return id, nil
}

// post tries each hub in turn and returns the one that answered.
func (a *Agent) post(ctx context.Context, path, token string, body, out any) (string, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	hubs := a.order()
	if len(hubs) == 0 {
		return "", errors.New("no hub address in agent.yaml (hubs:)")
	}
	var errs []string
	for _, h := range hubs {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write(raw)
		zw.Close()
		req, _ := http.NewRequestWithContext(ctx, "POST", h+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		req.Header.Set("User-Agent", "auto-agent/"+Build)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := a.HTTP.Do(req)
		if err != nil {
			errs = append(errs, h+": "+shortErr(err))
			continue
		}
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			var e struct {
				Error string `json:"error"`
			}
			json.Unmarshal(rb, &e)
			if e.Error == "" {
				e.Error = strings.TrimSpace(string(rb))
			}
			// The hub answered: another address won't say otherwise.
			return h, &HubError{Status: resp.StatusCode, Msg: e.Error}
		}
		a.mu.Lock()
		a.hub = h
		a.mu.Unlock()
		if out != nil {
			if err := json.Unmarshal(rb, out); err != nil {
				return h, fmt.Errorf("the hub's answer didn't make sense: %v", err)
			}
		}
		return h, nil
	}
	return "", fmt.Errorf("no hub answered (%s)", strings.Join(errs, "; "))
}

// HubError is the hub saying no (as opposed to not answering).
type HubError struct {
	Status int
	Msg    string
}

func (e *HubError) Error() string { return fmt.Sprintf("the hub said %d: %s", e.Status, e.Msg) }

// order puts the hub that answered last first.
func (a *Agent) order() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []string{}
	if a.hub != "" {
		out = append(out, a.hub)
	}
	for _, h := range a.Cfg.Hubs {
		if h != a.hub {
			out = append(out, h)
		}
	}
	return out
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && len(s) > 80 {
		s = s[i+2:]
	}
	return s
}

func (a *Agent) bench(ctx context.Context) (string, error) {
	b, err := bench.Run(ctx, bench.Options{Dir: a.Cfg.BenchDir})
	a.mu.Lock()
	a.lastB = time.Now()
	s := a.last
	s.Bench = &b
	a.last = s
	a.mu.Unlock()
	if err != nil {
		return "", err
	}
	j, _ := json.Marshal(b)
	return string(j), nil
}

// Round takes a snapshot and sends it (or spools it).
func (a *Agent) Round(ctx context.Context) (report.ReportReply, error) {
	s := a.Snap(ctx)
	if s.Plugins == nil {
		s.Plugins = a.PluginResults(ctx)
	}
	a.mu.Lock()
	due := a.wantB || (a.Cfg.BenchEvery > 0 && time.Since(a.lastB) >= a.Cfg.BenchEvery)
	a.wantB = false
	a.mu.Unlock()
	if due {
		if b, err := bench.Run(ctx, bench.Options{Dir: a.Cfg.BenchDir}); err == nil {
			s.Bench = &b
		} else {
			s.Errors = append(s.Errors, "benchmark: "+err.Error())
		}
		a.mu.Lock()
		a.lastB = time.Now()
		a.mu.Unlock()
	}
	a.mu.Lock()
	a.last = s
	results := a.results
	a.results = nil
	id := a.id
	a.mu.Unlock()

	rep := report.Report{Version: report.Version, Agent: Build, Snapshot: s, Actions: a.runner.List(), Results: results,
		Findings: rules.Check(s, a.Cfg.Limits)}
	a.writeLatest(rep)
	st := Status{Name: s.Host.Name, Findings: rep.Findings, Snap: s}
	if id == nil {
		st.Err = "not joined to a hub yet"
		a.spool(rep)
		st.Spooled = a.spoolCount()
		a.show(st)
		return report.ReportReply{NextS: int(a.Cfg.Every.Seconds())}, errors.New(st.Err)
	}
	var reply report.ReportReply
	hub, err := a.post(ctx, "/api/agent/report", id.Token, rep, &reply)
	if err != nil {
		var he *HubError
		if !errors.As(err, &he) || he.Status >= 500 {
			a.spool(rep)
		}
		a.mu.Lock()
		a.results = append(results, a.results...) // try again next round
		a.failures++
		a.mu.Unlock()
		st.Err, st.Spooled = err.Error(), a.spoolCount()
		a.show(st)
		return report.ReportReply{NextS: int(a.Cfg.Every.Seconds())}, err
	}
	a.mu.Lock()
	a.failures = 0
	if reply.Bench {
		a.wantB = true
	}
	a.mu.Unlock()
	a.flushSpool(ctx, id.Token)
	st.Online, st.Hub, st.Spooled = true, hub, a.spoolCount()
	a.show(st)
	return reply, nil
}

func (a *Agent) show(st Status) {
	if a.Status != nil {
		a.Status(st)
	}
}

// writeLatest keeps the last report on disk: on the USB stick that's the
// file you can open on any computer.
func (a *Agent) writeLatest(r report.Report) {
	os.MkdirAll(a.Cfg.State, 0o700)
	b, _ := json.MarshalIndent(r, "", "  ")
	os.WriteFile(a.latestPath(), b, 0o600)
}

func (a *Agent) spool(r report.Report) {
	dir := a.spoolDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	r.Spooled = true
	b, _ := json.Marshal(r)
	name := fmt.Sprintf("%s.json", r.Snapshot.TakenAt.Format("20060102T150405.000000000Z"))
	os.WriteFile(filepath.Join(dir, name), b, 0o600)
	// Over the limit, the oldest go first.
	files := a.spoolFiles()
	for len(files) > SpoolMax {
		os.Remove(filepath.Join(dir, files[0]))
		files = files[1:]
	}
}

func (a *Agent) spoolFiles() []string {
	ents, _ := os.ReadDir(a.spoolDir())
	var out []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func (a *Agent) spoolCount() int { return len(a.spoolFiles()) }

// flushSpool sends saved reports, oldest first, a batch per round so a
// week offline doesn't flood the hub in one go.
func (a *Agent) flushSpool(ctx context.Context, token string) {
	files := a.spoolFiles()
	if len(files) > SpoolBatch {
		files = files[:SpoolBatch]
	}
	var batch []report.Report
	var names []string
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(a.spoolDir(), f))
		var r report.Report
		if err != nil || json.Unmarshal(b, &r) != nil {
			os.Remove(filepath.Join(a.spoolDir(), f))
			continue
		}
		r.Spooled = true
		r.Results = nil // results were sent with the next live report
		batch = append(batch, r)
		names = append(names, f)
	}
	if len(batch) == 0 {
		return
	}
	if _, err := a.post(ctx, "/api/agent/spool", token, batch, nil); err != nil {
		a.Log.Printf("couldn't send %d saved reports yet: %v", len(batch), err)
		return
	}
	for _, f := range names {
		os.Remove(filepath.Join(a.spoolDir(), f))
	}
}

// Run is the main loop: rounds on a timer and a long poll for jobs.
func (a *Agent) Run(ctx context.Context) error {
	if _, err := a.LoadIdentity(); err != nil {
		if a.Cfg.JoinCode == "" {
			a.Log.Printf("not joined yet (%v); run `auto-agent join --code ...` or put join_code in agent.yaml", err)
		}
	}
	go a.jobLoop(ctx)
	for {
		a.mu.Lock()
		joined := a.id != nil
		a.mu.Unlock()
		if !joined && a.Cfg.JoinCode != "" {
			if id, err := a.Join(ctx, a.Cfg.JoinCode); err != nil {
				a.Log.Printf("join: %v", err)
			} else {
				a.Log.Printf("joined the hub as %s", id.Name)
			}
		}
		reply, err := a.Round(ctx)
		if err != nil {
			a.Log.Printf("round: %v", err)
		}
		for _, j := range reply.Jobs {
			a.do(ctx, j)
		}
		next := time.Duration(reply.NextS) * time.Second
		if next <= 0 || next > time.Hour {
			next = a.Cfg.Every
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(next):
		case <-a.poke:
		}
	}
}

func (a *Agent) do(ctx context.Context, j report.Job) {
	res := a.runner.Run(ctx, j)
	a.Log.Printf("job %s %s %s: ok=%v %s", j.ID, j.Action, j.Target, res.OK, res.Err)
	a.mu.Lock()
	id := a.id
	a.mu.Unlock()
	sent := false
	if id != nil {
		_, err := a.post(ctx, "/api/agent/result", id.Token, res, nil)
		sent = err == nil
	}
	if !sent {
		a.mu.Lock()
		a.results = append(a.results, res)
		a.mu.Unlock()
	}
	if j.Action == Recheck || !Looks[j.Action] {
		select {
		case a.poke <- struct{}{}:
		default:
		}
	}
}

// jobLoop long-polls the hub so a look the chat model asks for, or a fix
// Wizard says Yes to, runs within seconds instead of next round.
func (a *Agent) jobLoop(ctx context.Context) {
	for ctx.Err() == nil {
		a.mu.Lock()
		id := a.id
		a.mu.Unlock()
		if id == nil {
			sleep(ctx, 10*time.Second)
			continue
		}
		var jobs []report.Job
		_, err := a.post(ctx, "/api/agent/jobs?wait=25", id.Token, map[string]any{}, &jobs)
		if err != nil {
			sleep(ctx, 15*time.Second)
			continue
		}
		for _, j := range jobs {
			a.do(ctx, j)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// PluginResults runs the plugins that are due, then looks at the Sophos
// firewalls in agent.yaml (each shows up as plugin sophos-<name>).
func (a *Agent) PluginResults(ctx context.Context) []report.Plugin {
	out := a.plugins.Results(ctx)
	for _, p := range a.sophos {
		out = append(out, p.Result(ctx))
	}
	return out
}
