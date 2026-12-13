package hub

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wizard815/auto/internal/hub/db"
)

// Overseer is where A.U.T.O's numbers and decisions go to be kept for years
// and trained on. A.U.T.O pushes; Overseer never calls the hub, so a USB
// boot or a machine that was offline just catches up later with its own
// timestamps.
type Overseer struct {
	URL       string // e.g. http://overseer:8099
	Token     string // an ingest token
	ReadToken string // optional: a read token, so the chat model can search past incidents
	HTTP      *http.Client
}

func (o Overseer) on() bool { return o.URL != "" && o.Token != "" }

func (o Overseer) client() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (o Overseer) post(ctx context.Context, path string, body any) error {
	raw, _ := json.Marshal(body)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(raw)
	zw.Close()
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(o.URL, "/")+path, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Authorization", "Bearer "+o.Token)
	resp, err := o.client().Do(req)
	if err != nil {
		return fmt.Errorf("Overseer isn't answering: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("Overseer answered %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// Search asks Overseer about earlier A.U.T.O problems.
func (o Overseer) Search(ctx context.Context, q string) (string, error) {
	if o.URL == "" || o.ReadToken == "" {
		return "", fmt.Errorf("Overseer search isn't set up (AUTO_OVERSEER_READ_TOKEN)")
	}
	u := strings.TrimRight(o.URL, "/") + "/api/search?limit=6&source=import:auto&q=" + url.QueryEscape(q)
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("Authorization", "Bearer "+o.ReadToken)
	resp, err := o.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("Overseer isn't answering: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		Results []struct {
			TS   string `json:"ts"`
			Text string `json:"text"`
		} `json:"results"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("Overseer answered %d", resp.StatusCode)
	}
	json.Unmarshal(b, &out)
	if len(out.Results) == 0 {
		return "Nothing like it in Overseer.", nil
	}
	var sb strings.Builder
	for _, r := range out.Results {
		fmt.Fprintf(&sb, "- %s: %s\n", r.TS, trim(r.Text, 600))
	}
	return sb.String(), nil
}

// pushOverseer sends what's new: numbers as "metrics" (Overseer's telemetry,
// rolled up hourly and kept for years), events as readable records, and
// applied fixes and real incidents onto the timeline.
func (h *Hub) pushOverseer(ctx context.Context) {
	o := h.Set.Overseer
	if !o.on() {
		return
	}
	names := map[string]string{}
	if ms, err := h.DB.Machines(ctx); err == nil {
		for _, m := range ms {
			names[m.ID] = m.Name
		}
	}
	for round := 0; round < 20; round++ {
		ss, err := h.DB.UnpushedSamples(ctx, 500)
		if err != nil || len(ss) == 0 {
			break
		}
		var recs []map[string]any
		for _, s := range ss {
			name := firstNonEmpty(names[s.Machine], s.Machine)
			recs = append(recs, MetricsRecord(name, s))
		}
		if err := o.post(ctx, "/api/ingest?name=auto", recs); err != nil {
			h.Log.Printf("overseer metrics: %v", err)
			return
		}
		h.DB.MarkSamplesPushed(ctx, ss)
	}
	for round := 0; round < 10; round++ {
		es, err := h.DB.UnpushedEvents(ctx, 200)
		if err != nil || len(es) == 0 {
			return
		}
		var recs []map[string]any
		for _, e := range es {
			data := map[string]any{"machine": e.Machine}
			for k, v := range e.Data {
				data[k] = v
			}
			recs = append(recs, map[string]any{"id": fmt.Sprintf("auto-event-%d", e.ID), "ts": time.Unix(e.TS, 0).UTC().Format(time.RFC3339),
				"kind": e.Kind, "text": e.Text, "data": data})
		}
		if err := o.post(ctx, "/api/ingest?name=auto", recs); err != nil {
			h.Log.Printf("overseer events: %v", err)
			return
		}
		for _, e := range es {
			if !e.Timeline {
				continue
			}
			kind := e.Kind
			if kind != "fix" && kind != "incident" {
				kind = "note"
			}
			tl := map[string]any{"kind": kind, "title": trim(firstLine(e.Text), 120), "note": e.Text,
				"ts": time.Unix(e.TS, 0).UTC().Format(time.RFC3339), "data": map[string]any{"machine": e.Machine, "source": "auto", "event": e.ID}}
			if err := o.post(ctx, "/api/timeline", tl); err != nil {
				h.Log.Printf("overseer timeline: %v", err)
			}
		}
		h.DB.MarkEventsPushed(ctx, es[len(es)-1].ID)
	}
}

// pushSyslog sends the firewalls' log counts and notable lines to Overseer
// as source import:sophos. Without Overseer they are dropped, so the
// waiting lines never pile up.
func (h *Hub) pushSyslog(ctx context.Context) {
	if h.Syslog == nil {
		return
	}
	recs := h.Syslog.Records()
	if !h.Set.Overseer.on() {
		return
	}
	// What Overseer missed last time goes first; past maxSyslogBacklog the
	// oldest are dropped, so a long Overseer outage can't fill the hub.
	h.mu.Lock()
	recs = append(h.syslogBacklog, recs...)
	h.syslogBacklog = nil
	h.mu.Unlock()
	for i := 0; i < len(recs); i += 500 {
		if err := h.Set.Overseer.post(ctx, "/api/ingest?name=sophos", recs[i:min(i+500, len(recs))]); err != nil {
			h.Log.Printf("overseer sophos: %v", err)
			rest := recs[i:]
			if len(rest) > maxSyslogBacklog {
				rest = rest[len(rest)-maxSyslogBacklog:]
			}
			h.mu.Lock()
			h.syslogBacklog = append(rest, h.syslogBacklog...)
			h.mu.Unlock()
			return
		}
	}
}

// maxSyslogBacklog is how many firewall records wait while Overseer is away.
const maxSyslogBacklog = 20000

// MetricsRecord is one sample in the shape Overseer's telemetry takes.
func MetricsRecord(machine string, s db.Sample) map[string]any {
	ts := time.Unix(s.TS, 0).UTC().Format(time.RFC3339)
	l := map[string]string{"machine": machine}
	var samples []map[string]any
	add := func(name string, v float64) {
		samples = append(samples, map[string]any{"name": name, "labels": l, "value": v})
	}
	add("auto_cpu_percent", s.CPU)
	add("auto_mem_percent", s.Mem)
	add("auto_swap_percent", s.Swap)
	add("auto_load5", s.Load5)
	add("auto_disk_max_percent", s.DiskMax)
	if s.TempMax > 0 {
		add("auto_temp_max_c", s.TempMax)
	}
	if b := s.Bench; b != nil {
		add("auto_bench_cpu_score", b.CPUAllScore)
		add("auto_bench_mem_mbs", b.MemMBs)
		add("auto_bench_disk_write_mbs", b.DiskWriteMB)
		add("auto_bench_disk_read_mbs", b.DiskReadMB)
	}
	for _, m := range s.Extra {
		ls := map[string]string{"machine": machine}
		for k, v := range m.Labels {
			if k != "machine" {
				ls[k] = v
			}
		}
		samples = append(samples, map[string]any{"name": m.Name, "labels": ls, "value": m.Value})
	}
	return map[string]any{"id": machine + "-" + ts, "ts": ts, "kind": "metrics", "data": map[string]any{"samples": samples}}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// Ntfy sends Wizard a phone notification.
type Ntfy struct {
	URL   string // the topic URL, e.g. http://odysseus-ntfy-1/auto
	Token string
}

func (h *Hub) notify(ctx context.Context, title, body string, prio int) {
	n := h.Set.Ntfy
	h.event(ctx, db.Event{Kind: "notice", Text: title + ": " + body})
	if n.URL == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "POST", n.URL, strings.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Title", "A.U.T.O: "+title)
		req.Header.Set("Priority", fmt.Sprint(prio))
		req.Header.Set("Tags", "robot")
		if h.Set.PublicURL != "" {
			req.Header.Set("Click", h.Set.PublicURL)
		}
		if n.Token != "" {
			req.Header.Set("Authorization", "Bearer "+n.Token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			h.Log.Printf("ntfy: %v", err)
			return
		}
		resp.Body.Close()
	}()
}
