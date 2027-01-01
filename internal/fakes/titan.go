package fakes

import (
	"context"
	"net/http"

	"github.com/wizard815/auto/internal/gateway"
)

// Titan is a stand-in T.I.T.A.N run gateway that only knows "check".
func Titan(key string) http.Handler {
	mux := http.NewServeMux()
	gateway.New(gateway.Options{App: "titan"}, []gateway.Key{gateway.NewKey("auto", key, gateway.ScopeRead)}, titanBackend{}).Register(mux)
	return mux
}

type titanBackend struct{}

func (titanBackend) Ops(gateway.Caller) []gateway.Op {
	return []gateway.Op{{Name: "check", Title: "Check a service again now", Args: []gateway.Arg{{Name: "service", Title: "service id", Required: true}}}}
}
func (titanBackend) Check(context.Context, gateway.Caller, gateway.Request) error { return nil }
func (titanBackend) Do(_ context.Context, _ gateway.Caller, r *gateway.Run) (string, error) {
	return r.Args["service"] + " is up (checked just now)", nil
}
func (titanBackend) Approve(context.Context, gateway.Caller, *gateway.Run, bool, string) error {
	return gateway.BadArgs("nothing to answer")
}
