package hub

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/hub/db"
	"github.com/wizard815/auto/internal/report"
)

func (r *rig) mcp(token, method string, params any) (int, map[string]any) {
	r.t.Helper()
	body := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		body["params"] = params
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", r.srv.URL+"/mcp", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// call runs one tool and returns its text and whether it was an error.
func (r *rig) call(name string, args map[string]string) (string, bool) {
	r.t.Helper()
	code, out := r.mcp("mcp-token", "tools/call", map[string]any{"name": name, "arguments": args})
	res, _ := out["result"].(map[string]any)
	if code != 200 || res == nil {
		r.t.Fatalf("%s: %d %v", name, code, out)
	}
	c := res["content"].([]any)[0].(map[string]any)
	isErr, _ := res["isError"].(bool)
	return c["text"].(string), isErr
}

func TestHub_MCPForHermesStudio(t *testing.T) {
	r := newRig(t)
	if code, _ := r.mcp("", "tools/list", nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := r.mcp("read-token", "tools/list", nil); code != 401 {
		t.Fatalf("the read token opened /mcp: %d", code)
	}
	if _, out := r.mcp("mcp-token", "initialize", map[string]any{"protocolVersion": mcpProtocol}); out["result"].(map[string]any)["serverInfo"] == nil {
		t.Fatalf("initialize %v", out)
	}
	_, out := r.mcp("mcp-token", "tools/list", nil)
	tools := out["result"].(map[string]any)["tools"].([]any)
	if len(tools) != len(mcpTools) {
		t.Fatalf("tools %v", tools)
	}
	if _, out := r.mcp("mcp-token", "nope", nil); out["error"] == nil {
		t.Fatal("an unknown method should be an error")
	}

	failed := true
	a := r.agent("once", &agentd.Config{Actions: agentd.ActionConfig{RestartService: []string{"hermes-agent"}}}, func() report.Snapshot {
		s := base("hermes-box")
		if failed {
			s.Failed = []string{"hermes-agent"}
		}
		return s
	})
	ran := make(chan report.Job, 10)
	go func() {
		m := r.machineOf(a)
		for r.ctx.Err() == nil {
			for _, j := range r.h.WaitJobs(r.ctx, m, time.Second) {
				ran <- j
				r.h.Result(r.ctx, m, report.Result{ID: j.ID, Action: j.Action, Target: j.Target, OK: true, Output: "logs: stale lock", At: time.Now()})
			}
		}
	}()
	a.Round(r.ctx)
	if txt, _ := r.call("auto_fleet", nil); !strings.Contains(txt, "hermes-box") {
		t.Fatalf("fleet %q", txt)
	}
	if txt, _ := r.call("auto_problems", nil); !strings.Contains(txt, "hermes-agent") {
		t.Fatalf("problems %q", txt)
	}
	if txt, isErr := r.call("auto_machine", map[string]string{"machine": "hermes-box"}); isErr || !strings.Contains(txt, "Failed services: hermes-agent") {
		t.Fatalf("machine %q", txt)
	}
	if _, isErr := r.call("auto_machine", map[string]string{"machine": "nobody"}); !isErr {
		t.Fatal("an unknown machine should be a tool error")
	}
	// Drain the chat model's own look from the escalation first.
	r.wait("the chat model's proposal", func() bool { ps, _ := r.h.DB.Proposals(r.ctx, "waiting", 10); return len(ps) == 1 })
	for len(ran) > 0 {
		<-ran
	}
	if txt, isErr := r.call("auto_look", map[string]string{"machine": "hermes-box", "action": "collect_logs", "target": "hermes-agent"}); isErr || !strings.Contains(txt, "stale lock") {
		t.Fatalf("look %q", txt)
	}
	<-ran
	// A look can't be a fix.
	if txt, isErr := r.call("auto_look", map[string]string{"machine": "hermes-box", "action": "restart_service", "target": "hermes-agent"}); !isErr {
		t.Fatalf("a fix ran as a look: %q", txt)
	}
	// Not on the machine's list.
	if _, isErr := r.call("auto_propose_fix", map[string]string{"machine": "hermes-box", "action": "reboot", "why": "x"}); !isErr {
		t.Fatal("proposed a fix the machine doesn't list")
	}
	// The chat model's proposal is already there; Hermes' becomes its own,
	// or the same one when it matches. Either way nothing runs.
	r.h.Answer(r.ctx, mustOne(t, r).ID, false)
	txt, isErr := r.call("auto_propose_fix", map[string]string{"machine": "hermes-box", "action": "restart_service", "target": "hermes-agent", "why": "the lock is stale"})
	if isErr || !strings.Contains(txt, "Yes") {
		t.Fatalf("propose %q", txt)
	}
	p := mustOne(t, r)
	if p.By != LayerHermes || !strings.Contains(p.Why, "Hermes Studio") {
		t.Fatalf("proposal %+v", p)
	}
	select {
	case j := <-ran:
		t.Fatalf("Hermes ran a fix without Wizard: %+v", j)
	case <-time.After(300 * time.Millisecond):
	}
	r.h.Answer(r.ctx, p.ID, true)
	select {
	case j := <-ran:
		if j.Action != "restart_service" {
			t.Fatalf("ran %+v", j)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the approved fix never ran")
	}
}

func mustOne(t *testing.T, r *rig) db.Proposal {
	t.Helper()
	ps, _ := r.h.DB.Proposals(r.ctx, "waiting", 10)
	if len(ps) != 1 {
		t.Fatalf("waiting proposals: %+v", ps)
	}
	return ps[0]
}

func TestHub_UnraidAndPluginNumbersReachOverseer(t *testing.T) {
	r := newRig(t)
	a := r.agent("once", &agentd.Config{}, func() report.Snapshot {
		s := base("nas")
		s.Unraid = &report.Unraid{ArrayState: "STARTED", Disks: []report.UnraidDisk{{Name: "disk1", Status: "DISK_OK", TempC: 38}}}
		s.Plugins = []report.Plugin{{Name: "rocm", Metrics: map[string]float64{"gpu0_temp_c": 61}, At: time.Now()}}
		return s
	})
	if _, err := a.Round(r.ctx); err != nil {
		t.Fatal(err)
	}
	r.h.pushOverseer(r.ctx)
	names := r.ov.MetricNames()
	var disk, plug bool
	for n := range names {
		disk = disk || strings.HasPrefix(n, "auto_unraid_disk_temp_c{disk=disk1,machine=")
		plug = plug || strings.HasPrefix(n, "auto_plugin_gpu0_temp_c{machine=") && strings.Contains(n, "plugin=rocm")
	}
	if !disk || !plug {
		t.Fatalf("overseer got %v", names)
	}
	req, _ := http.NewRequest("GET", r.srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer read-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	if !strings.Contains(buf.String(), `auto_plugin_gpu0_temp_c{machine="nas",plugin="rocm"} 61`) {
		t.Fatalf("/metrics:\n%s", buf.String())
	}
}
