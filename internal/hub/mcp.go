package hub

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/rules"
)

// MCP is a small Model Context Protocol endpoint (streamable HTTP, JSON
// replies only) so Hermes Studio can add A.U.T.O like any other MCP server.
// Hermes can read the fleet, run looks and propose fixes. A proposal waits
// for Wizard's Yes on A.U.T.O's page like any other; nothing here runs a fix.

const mcpProtocol = "2025-06-18"

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcErr         `json:"error,omitempty"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func schema(required []string, props map[string]string) map[string]any {
	p := map[string]any{}
	for k, d := range props {
		p[k] = map[string]any{"type": "string", "description": d}
	}
	s := map[string]any{"type": "object", "properties": p}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var mcpTools = []mcpTool{
	{"auto_fleet", "Every machine A.U.T.O watches: up or down, CPU, memory, fullest disk, hottest sensor, open problems.", schema(nil, nil)},
	{"auto_machine", "One machine's latest state in detail, and the actions on its own list.", schema([]string{"machine"}, map[string]string{"machine": "machine name or id"})},
	{"auto_problems", "Open problems on every machine, worst first, with what A.U.T.O decided about each.", schema(nil, nil)},
	{"auto_history", "A machine's problems and jobs over the last 30 days.", schema([]string{"machine"}, map[string]string{"machine": "machine name or id"})},
	{"auto_look", "Run a look on a machine and wait for the answer: recheck, collect_logs (target: a service or container on its list) or run_benchmark. Looks change nothing.",
		schema([]string{"machine", "action"}, map[string]string{"machine": "machine name or id", "action": "recheck, collect_logs or run_benchmark", "target": "service or container, for collect_logs"})},
	{"auto_propose_fix", "Offer Wizard a fix from the machine's own list. It does NOT run it: it waits for Wizard's Yes on A.U.T.O's page.",
		schema([]string{"machine", "action", "why"}, map[string]string{"machine": "machine name or id", "action": "a changing action on that machine's list", "target": "its target, if it takes one", "why": "one or two sentences for Wizard"})},
}

func (h *Hub) mcp(w http.ResponseWriter, r *http.Request) {
	if h.Set.MCPToken == "" || subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(h.Set.MCPToken)) != 1 {
		fail(w, 401, "needs the MCP token (AUTO_MCP_TOKEN) as a Bearer token")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 256<<10))
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	var req rpcReq
	if err := json.Unmarshal(body, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		writeJSON(w, 200, rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcErr{-32700, "send one JSON-RPC 2.0 request"}})
		return
	}
	if len(req.ID) == 0 { // a notification: nothing to answer
		w.WriteHeader(http.StatusAccepted)
		return
	}
	res, rerr := h.mcpCall(r.Context(), req)
	writeJSON(w, 200, rpcResp{JSONRPC: "2.0", ID: req.ID, Result: res, Error: rerr})
}

func (h *Hub) mcpCall(ctx context.Context, req rpcReq) (any, *rpcErr) {
	switch req.Method {
	case "initialize":
		return map[string]any{
			"protocolVersion": mcpProtocol,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "auto", "version": "0.2.0"},
			"instructions":    "A.U.T.O watches Wizard's machines. Read with auto_fleet, auto_problems, auto_machine and auto_history; run looks with auto_look. Fixes only go through auto_propose_fix, which waits for Wizard's Yes.",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": mcpTools}, nil
	case "tools/call":
		var p struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcErr{-32602, "arguments must be strings"}
		}
		text, err := h.mcpTool(ctx, p.Name, p.Arguments)
		if err != nil {
			return map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": err.Error()}}}, nil
		}
		return map[string]any{"content": []map[string]string{{"type": "text", "text": text}}}, nil
	}
	return nil, &rpcErr{-32601, "no method " + req.Method}
}

func (h *Hub) mcpTool(ctx context.Context, name string, a map[string]string) (string, error) {
	need := func(k string) (string, error) {
		if v := strings.TrimSpace(a[k]); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%s needs %q", name, k)
	}
	t := &chatTools{h}
	switch name {
	case "auto_fleet":
		return h.fleetText(ctx), nil
	case "auto_problems":
		return h.problemsText(ctx), nil
	case "auto_machine", "auto_history":
		m, err := need("machine")
		if err != nil {
			return "", err
		}
		if name == "auto_history" {
			return t.History(ctx, m)
		}
		return t.MachineStatus(ctx, m)
	case "auto_look":
		m, err := need("machine")
		if err != nil {
			return "", err
		}
		act, err := need("action")
		if err != nil {
			return "", err
		}
		lctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		return h.look(lctx, m, act, a["target"], LayerHermes)
	case "auto_propose_fix":
		m, err := need("machine")
		if err != nil {
			return "", err
		}
		act, err := need("action")
		if err != nil {
			return "", err
		}
		why, err := need("why")
		if err != nil {
			return "", err
		}
		return h.Propose(ctx, m, 0, act, a["target"], "From Hermes Studio: "+why, LayerHermes)
	}
	return "", fmt.Errorf("no tool %s", name)
}

func (h *Hub) fleetText(ctx context.Context) string {
	ms, _ := h.DB.Machines(ctx)
	open, _ := h.DB.OpenFindings(ctx, "")
	if len(ms) == 0 {
		return "No machines have joined yet."
	}
	var b strings.Builder
	for _, m := range ms {
		c := card(m, open)
		fmt.Fprintf(&b, "- %s (%s): %s, CPU %.0f%%, memory %.0f%%, fullest disk %.0f%%, hottest %.0f °C, %d open problems", c.Name, c.Platform, c.State, c.CPU, c.Mem, c.DiskMax, c.TempMax, c.Problems)
		if c.Worst != "" {
			fmt.Fprintf(&b, " (worst %s)", c.Worst)
		}
		if c.Live {
			b.WriteString(", booted from the USB stick")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (h *Hub) problemsText(ctx context.Context) string {
	ms, _ := h.DB.Machines(ctx)
	names := map[string]string{}
	for _, m := range ms {
		names[m.ID] = m.Name
	}
	open, _ := h.DB.OpenFindings(ctx, "")
	sort.SliceStable(open, func(i, j int) bool { return rules.Rank(open[i].Severity) > rules.Rank(open[j].Severity) })
	var b strings.Builder
	for _, f := range open {
		if f.Severity == report.Info {
			continue
		}
		fmt.Fprintf(&b, "- %s on %s: %s", f.Severity, names[f.Machine], f.Summary)
		if f.Verdict != "" {
			fmt.Fprintf(&b, " [decided %s by %s: %s]", f.Verdict, layerName(f.Layer, f.Model), trim(f.Reason, 200))
		}
		b.WriteString("\n")
	}
	ps, _ := h.DB.Proposals(ctx, "waiting", 50)
	for _, p := range ps {
		fmt.Fprintf(&b, "- fix waiting for Wizard on %s: %s %s (%s)\n", names[p.Machine], p.Action, p.Target, trim(p.Why, 200))
	}
	if b.Len() == 0 {
		return "Nothing is wrong right now."
	}
	return b.String()
}
