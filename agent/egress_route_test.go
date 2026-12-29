package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/testnet"
	actool "github.com/Autumn-27/norma/tool"
)

// Each web tool of the panel leaves through the global proxy, and reaches
// nothing when the proxy is down or its setting is invalid.
func TestPanelWebToolsFollowTheGlobalProxy(t *testing.T) {
	wire := func(tool actool.CoreTool, in map[string]any) func(context.Context) string {
		return func(ctx context.Context) string {
			raw, _ := json.Marshal(in)
			res, err := tool.Call(ctx, raw, &actool.ToolContext{})
			if err != nil {
				t.Fatal(err)
			}
			return res.Flatten()
		}
	}
	for _, c := range []struct {
		name string
		call func(url string) func(context.Context) string
	}{
		{"WebFetch", func(url string) func(context.Context) string {
			return func(ctx context.Context) string {
				body, _ := callWebFetch(t, ctx, "http://stale-proxy.invalid:3128", url)
				return body
			}
		}},
		{"RawHTTP", func(url string) func(context.Context) string {
			return wire(NewToolSet(nil, "worker").rawHTTPTool(), map[string]any{"url": url})
		}},
		{"RaceHTTP", func(url string) func(context.Context) string {
			return wire(NewToolSet(nil, "worker").raceHTTPTool(), map[string]any{"single": map[string]any{"url": url}, "count": 2})
		}},
	} {
		for _, state := range []string{"valid", "down", "invalid"} {
			t.Run(c.name+"/"+state, func(t *testing.T) {
				target, hits := testnet.Target(t)
				proxy, connects := testnet.ConnectProxy(t)
				raw := map[string]string{"valid": proxy, "down": testnet.DeadProxy, "invalid": testnet.BadProxy}[state]
				route, _ := egressroute.New(raw, nil)
				intercept.SetEgressRoute(func() egressroute.Route { return route })
				defer intercept.SetEgressRoute(nil)

				out := c.call(target + "/x")(wireTestContext("7", []string{"127.0.0.1/32"}, &fakeWireRecorder{}))
				if state == "valid" {
					if hits.Load() == 0 || connects.Load() == 0 {
						t.Fatalf("hits=%d connects=%d, want the target through the proxy: %s", hits.Load(), connects.Load(), out)
					}
					return
				}
				if hits.Load() != 0 || strings.Contains(out, "REACHED") {
					t.Fatalf("the target was reached with the proxy %s: %s", state, out)
				}
			})
		}
	}
}
