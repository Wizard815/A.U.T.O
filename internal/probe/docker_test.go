package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbe_DockerThroughAProxy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/containers/json" {
			w.WriteHeader(403) // what the socket proxy does with what it doesn't allow
			return
		}
		w.Write([]byte(`[{"Names":["/faith"],"State":"exited","Status":"Exited (1) 2 minutes ago"},{"Names":["/argos"],"State":"running","Status":"Up 3 hours (unhealthy)"}]`))
	}))
	defer srv.Close()
	addr := "tcp://" + strings.TrimPrefix(srv.URL, "http://")
	cs, err := containers(context.Background(), addr)
	if err != nil || len(cs) != 2 {
		t.Fatalf("%v %+v", err, cs)
	}
	by := map[string]string{}
	for _, c := range cs {
		by[c.Name] = c.State + "/" + c.Health
	}
	if by["faith"] != "exited/" || by["argos"] != "running/unhealthy" {
		t.Fatalf("%v", by)
	}
	_, err = Docker{addr}.Do(context.Background(), "POST", "/containers/faith/kill")
	if err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("a refused call should say the proxy refused it: %v", err)
	}
}
