package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	actool "github.com/Autumn-27/norma/tool"
)

func pinGovernor(t *testing.T, p egress.Profile) {
	t.Helper()
	old := egressGovernor
	g := egress.New(p)
	egressGovernor = func() *egress.Governor { return g }
	t.Cleanup(func() { egressGovernor = old })
}

func countingTarget(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

func callWire(t *testing.T, ctx context.Context, tool actool.CoreTool, input any) actool.Result {
	t.Helper()
	in, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(ctx, in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// Raw sends follow the pace of the noise profile, every one of them sent once.
func TestRawHTTPToolsFollowNoiseProfile(t *testing.T) {
	quiet, ok := egress.ProfileByName("quiet")
	if !ok {
		t.Fatal("no quiet profile")
	}
	pinGovernor(t, quiet)
	target, hits := countingTarget(t)
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, &fakeWireRecorder{})
	ts := NewToolSet(nil, "worker")
	start := time.Now()
	for range 5 {
		if res := callWire(t, ctx, ts.rawHTTPTool(), map[string]any{"url": target}); res.IsError {
			t.Fatal(res.Flatten())
		}
	}
	if d := time.Since(start); d < 400*time.Millisecond { // burst 4, then 2 per second
		t.Errorf("5 RawHTTP under quiet took %v", d)
	}
	start = time.Now()
	race := map[string]any{"single": map[string]any{"url": target}, "count": 4}
	if res := callWire(t, ctx, ts.raceHTTPTool(), race); res.IsError {
		t.Fatal(res.Flatten())
	}
	if d := time.Since(start); d < time.Second {
		t.Errorf("a burst after an empty bucket took only %v", d)
	}
	if n := hits.Load(); n != 9 {
		t.Errorf("target hits = %d, want 9", n)
	}
}

// Stopped while waiting for its turn, a call sends nothing.
func TestRawHTTPToolStoppedWhileWaitingSendsNothing(t *testing.T) {
	pinGovernor(t, egress.Profile{RPS: 0.001, Burst: 1, MaxPerHost: 1, MaxGlobal: 1})
	target, hits := countingTarget(t)
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	ts := NewToolSet(nil, "worker")
	if res := callWire(t, ctx, ts.rawHTTPTool(), map[string]any{"url": target}); res.IsError {
		t.Fatal(res.Flatten())
	}
	for _, c := range []struct {
		tool  actool.CoreTool
		input any
	}{
		{ts.rawHTTPTool(), map[string]any{"url": target}},
		{ts.raceHTTPTool(), map[string]any{"single": map[string]any{"url": target}}},
	} {
		stopped, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		res := callWire(t, stopped, c.tool, c.input)
		cancel()
		if !res.IsError {
			t.Errorf("%s: no error: %s", c.tool.Name(), res.Flatten())
		}
	}
	if hits.Load() != 1 || len(rec.exchanges) != 1 {
		t.Fatalf("hits=%d exchanges=%d, want 1 and 1", hits.Load(), len(rec.exchanges))
	}
}
