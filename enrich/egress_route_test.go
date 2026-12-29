package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/testnet"
	"github.com/Autumn-27/artex/sandbox"
)

// With the recording proxy unable to connect, the probe saves no status.
func TestProbeSavesNoStatusForTheRecorderFailure(t *testing.T) {
	recorder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer recorder.Close()
	e := New(nil, func() string { return recorder.URL }, 1) // a nil store panics on a save
	defer e.Close()
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return false }})
	e.doHTTP(ctx, 1, "http://203.0.113.7/")
}

// Both probe clients follow the global proxy.
func TestProbesFollowTheGlobalProxy(t *testing.T) {
	policy, err := sandbox.NewEgressPolicy("7", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	clients := map[string]*http.Client{
		"recording": buildClient(func() string { return "" }),
		"sandbox":   sandboxClient(policy),
	}
	for name, client := range clients {
		for _, state := range []string{"valid", "down", "invalid"} {
			t.Run(name+"/"+state, func(t *testing.T) {
				target, hits := testnet.Target(t)
				proxy, connects := testnet.ConnectProxy(t)
				raw := map[string]string{"valid": proxy, "down": testnet.DeadProxy, "invalid": testnet.BadProxy}[state]
				route, _ := egressroute.New(raw, nil)
				intercept.SetEgressRoute(func() egressroute.Route { return route })
				defer intercept.SetEgressRoute(nil)

				ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return false }})
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := client.Do(req)
				if err == nil {
					resp.Body.Close()
				}
				if state == "valid" {
					if hits.Load() == 0 || connects.Load() == 0 {
						t.Fatalf("hits=%d connects=%d err=%v, want the target through the proxy", hits.Load(), connects.Load(), err)
					}
				} else if hits.Load() != 0 || err == nil {
					t.Fatalf("hits=%d err=%v with the proxy %s", hits.Load(), err, state)
				}
			})
		}
	}
}
