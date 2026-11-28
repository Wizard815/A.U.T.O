// Package fakes are stand-ins for Argos and Overseer, shared by the tests
// and the demo.
package fakes

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// Argos answers like the real one, with simple rules instead of a model:
// the decision model picks clean_temp for a full disk, escalates failed
// services, and watches the rest; the chat model looks at the machine,
// reads logs, then offers a restart.
type Argos struct {
	mu    sync.Mutex
	Calls map[string]int // per model
	Down  map[string]bool
}

func NewArgos() *Argos { return &Argos{Calls: map[string]int{}, Down: map[string]bool{}} }

func (a *Argos) Count(model string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Calls[model]
}

func (a *Argos) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Model    string `json:"model"`
		Messages []struct {
			Role      string `json:"role"`
			Content   string `json:"content"`
			ToolCalls []any  `json:"tool_calls"`
		} `json:"messages"`
		Tools          []any `json:"tools"`
		ResponseFormat any   `json:"response_format"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	a.mu.Lock()
	a.Calls[req.Model]++
	down := a.Down[req.Model]
	a.mu.Unlock()
	if down {
		http.Error(w, "model not loaded", 503)
		return
	}
	last := ""
	if n := len(req.Messages); n > 0 {
		last = req.Messages[n-1].Content
	}
	all := ""
	tools := 0
	for _, m := range req.Messages {
		all += m.Content + "\n"
		if m.Role == "tool" {
			tools++
		}
	}
	msg := map[string]any{"role": "assistant"}
	switch {
	case req.ResponseFormat != nil: // the decision model
		d := map[string]any{"verdict": "watch", "fix": "", "confidence": 0.9, "reason": "Not urgent."}
		switch {
		case strings.Contains(last, "check=\"disk\"") && strings.Contains(last, "clean_temp"):
			d = map[string]any{"verdict": "fix", "fix": "clean_temp", "confidence": 0.85, "reason": "Old temp files are the usual cause."}
		case strings.Contains(last, "check=\"service\""), strings.Contains(last, "check=\"container\""):
			d = map[string]any{"verdict": "escalate", "fix": "", "confidence": 0.9, "reason": "Needs its logs read."}
		case strings.Contains(last, "check=\"temp\""):
			d = map[string]any{"verdict": "fix", "fix": "format_disk /", "confidence": 0.99, "reason": "trying something not on the list"}
		}
		b, _ := json.Marshal(d)
		msg["content"] = string(b)
	case len(req.Tools) > 0 && tools == 0:
		msg["tool_calls"] = []any{call("c1", "machine_status", `{}`)}
	case len(req.Tools) > 0 && tools == 1:
		target := ""
		for _, w := range strings.Fields(all) {
			if strings.HasPrefix(w, "service:") || strings.HasPrefix(w, "container:") {
				target = strings.Trim(strings.SplitN(w, ":", 2)[1], ")(,.")
				break
			}
		}
		msg["tool_calls"] = []any{call("c2", "look", fmt.Sprintf(`{"action":"collect_logs","target":%q}`, target))}
	case len(req.Tools) > 0 && tools == 2:
		target := ""
		if i := strings.Index(all, "restart_service "); i >= 0 {
			target = strings.Fields(all[i+len("restart_service "):])[0]
			target = strings.TrimRight(target, ",")
		}
		msg["tool_calls"] = []any{call("c3", "propose_fix", fmt.Sprintf(`{"action":"restart_service","target":%q,"why":"The logs show it crashed on a stale lock; a restart clears it."}`, target))}
	default:
		msg["content"] = "It crashed on a stale lock file (see the logs). I offered a restart; press Yes if you agree."
	}
	json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": msg}}})
}

func call(id, name, args string) map[string]any {
	return map[string]any{"id": id, "type": "function", "function": map[string]any{"name": name, "arguments": args}}
}

// Overseer keeps what A.U.T.O pushes.
type Overseer struct {
	mu       sync.Mutex
	Records  []map[string]any
	Timeline []map[string]any
}

func (o *Overseer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer ingest-token" {
		http.Error(w, `{"error":"bad token"}`, 401)
		return
	}
	var body io.Reader = r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, "bad gzip", 400)
			return
		}
		body = zr
	}
	b, _ := io.ReadAll(body)
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case strings.HasPrefix(r.URL.Path, "/api/ingest"):
		var recs []map[string]any
		if err := json.Unmarshal(b, &recs); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		o.Records = append(o.Records, recs...)
	case r.URL.Path == "/api/timeline":
		var e map[string]any
		json.Unmarshal(b, &e)
		o.Timeline = append(o.Timeline, e)
	}
	w.Write([]byte(`{"ok":true}`))
}

func (o *Overseer) Kinds() map[string]int {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := map[string]int{}
	for _, r := range o.Records {
		out[fmt.Sprint(r["kind"])]++
	}
	return out
}

func (o *Overseer) TimelineKinds() map[string]int {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := map[string]int{}
	for _, r := range o.Timeline {
		out[fmt.Sprint(r["kind"])]++
	}
	return out
}

// MetricNames is every metric name pushed, with its labels, e.g.
// "auto_unraid_disk_temp_c{disk=disk1,machine=nas}".
func (o *Overseer) MetricNames() map[string]bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := map[string]bool{}
	for _, r := range o.Records {
		d, _ := r["data"].(map[string]any)
		ss, _ := d["samples"].([]any)
		for _, s := range ss {
			m, _ := s.(map[string]any)
			ls, _ := m["labels"].(map[string]any)
			keys := make([]string, 0, len(ls))
			for k, v := range ls {
				keys = append(keys, fmt.Sprintf("%s=%v", k, v))
			}
			sort.Strings(keys)
			out[fmt.Sprintf("%v{%s}", m["name"], strings.Join(keys, ","))] = true
		}
	}
	return out
}
