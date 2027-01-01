package hub

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wizard815/auto/internal/agentd"
	"github.com/wizard815/auto/internal/report"
)

func TestHub_ScreenJoinsNodesAndStaysReadOnly(t *testing.T) {
	r := newRig(t)
	argos := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/overview" || req.Header.Get("Authorization") != "Bearer argos-key" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"pcs":[{"name":"This PC","gpus":[{"name":"MI50","util":80}]}],"engine":{"models":[{"id":"gemma","busy":2,"nodes":["codebox"]}]}}`))
	}))
	defer argos.Close()
	shop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { w.WriteHeader(500) }))
	defer shop.Close()
	r.h.Screen.ArgosURL, r.h.Screen.ArgosKey, r.h.Screen.WorkshopURL = argos.URL, "argos-key", shop.URL
	r.h.Screen.Nodes, r.h.Screen.Aliases = ParseScreenNames("RaidLab, codebox, Mac", "this pc=RaidLab")
	a := r.agent("once", &agentd.Config{}, func() report.Snapshot { return base("raidlab") })
	a.Round(r.ctx)

	get := func(tok string) (int, ScreenData, string) {
		req, _ := http.NewRequest("GET", r.srv.URL+"/api/screen", nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var d ScreenData
		json.NewDecoder(resp.Body).Decode(&d)
		b, _ := json.Marshal(d)
		return resp.StatusCode, d, string(b)
	}
	for _, tok := range []string{"", "nope", "mcp-token"} {
		if code, _, _ := get(tok); code != 401 {
			t.Fatalf("token %q: %d", tok, code)
		}
	}
	code, d, body := get("read-token")
	if code != 200 {
		t.Fatalf("read token: %d", code)
	}
	if len(d.Nodes) != 3 {
		t.Fatalf("want 3 joined nodes: %s", body)
	}
	raid := d.Nodes[0]
	if raid.State != "up" || len(raid.GPUs) != 1 || raid.CPU == nil || strings.Join(raid.From, ",") != "A.U.T.O,Argos" {
		t.Fatalf("raidlab: %+v", raid)
	}
	if d.Nodes[2].State != "nodata" || !strings.Contains(d.Headline, "no data from codebox, Mac") || !strings.Contains(d.Headline, "Workshop did not answer") {
		t.Fatalf("headline %q: %s", d.Headline, body)
	}
	if len(d.Doing) == 0 || d.Doing[0].Detail != "answering 2" {
		t.Fatalf("doing: %s", body)
	}
	if strings.Contains(body, "argos-key") {
		t.Fatal("a key reached the screen")
	}
	// The read token only reads.
	req, _ := http.NewRequest("POST", r.srv.URL+"/api/codes", strings.NewReader(`{"kind":"once"}`))
	req.Header.Set("Authorization", "Bearer read-token")
	req.Header.Set("X-Auto", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("read token changed something: %d", resp.StatusCode)
	}
}

func TestHub_ScreenTextNeedsTokenAndStripsControlCharacters(t *testing.T) {
	r := newRig(t)
	r.h.Screen.Nodes = []string{"code\x1b[2Jbox"}
	get := func(tok string) (int, string) {
		req, _ := http.NewRequest("GET", r.srv.URL+"/screen.txt", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := get("nope"); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	code, body := get("read-token")
	if code != 200 || strings.Contains(body, "\x1b") || !strings.Contains(body, "DOING NOW") || !strings.Contains(body, "no data") {
		t.Fatalf("%d %q", code, body)
	}
}
