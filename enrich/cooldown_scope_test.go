package enrich

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// hangingUpTarget counts the connections and answers nothing, so the probe ends
// in a network error before it would save anything.
func hangingUpTarget(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

func gateScope(on bool) context.Context {
	return intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return on }})
}

// A task that may not probe an asset takes no cooldown and causes no traffic,
// and a task that may still probes it (D-57).
func TestRefusedProbeLeavesTheCooldownFree(t *testing.T) {
	url, hits := hangingUpTarget(t)
	var lookups atomic.Int32
	policy := func(domains, nets []string) *sandbox.EgressPolicy {
		p, err := sandbox.NewEgressPolicy("7", domains, nets, nil)
		if err != nil {
			t.Fatal(err)
		}
		p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
			lookups.Add(1)
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return p
	}
	outside, inside := policy([]string{"other.example"}, nil), policy(nil, []string{"127.0.0.1/32"})
	current := outside
	e := New(nil, func() string { return "" }, 1)
	defer e.Close()
	e.SetSandboxPolicy(func(context.Context) *sandbox.EgressPolicy { return current })

	probe := job{kind: jobHTTP, id: 1, arg: url, ctx: gateScope(false)}
	named := job{kind: jobHTTP, id: 2, arg: "http://app.lab.test/", ctx: gateScope(false)}
	for range 10 {
		e.run(probe) // an address outside the scope
		e.run(named) // a name outside the scope
	}
	if hits.Load() != 0 || lookups.Load() != 0 {
		t.Fatalf("refused probes: %d requests, %d lookups", hits.Load(), lookups.Load())
	}
	if _, ok := e.reserve(named); !ok {
		t.Fatal("a refused name took the cooldown")
	}
	current = inside
	e.run(probe)
	if hits.Load() != 1 {
		t.Fatalf("the authorized probe did not run: %d requests", hits.Load())
	}
	// A real network error keeps the cooldown.
	e.run(probe)
	if hits.Load() != 1 {
		t.Fatalf("%d requests, want the cooldown after a network error", hits.Load())
	}

	// The scope is read when the job runs: revoked after queueing, no connection.
	queued := job{kind: jobHTTP, id: 3, arg: url, ctx: gateScope(false)}
	current = outside
	e.run(queued)
	if hits.Load() != 1 {
		t.Fatal("a probe ran under a revoked scope")
	}
}

// A refusal of the target gate frees the shared cooldown, so another task
// probes at once. The refused task waits its own, unless approved meanwhile.
func TestProbeRefusedByTheGateLeavesTheCooldownFree(t *testing.T) {
	url, hits := hangingUpTarget(t)
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	ic := intercept.New(d)
	// The probed address is a documentation one; the connection goes to the fixture.
	ic.SetBaseDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(url, "http://"))
	})
	e := New(nil, func() string { return "" }, 1)
	defer e.Close()

	gated := func() (context.Context, string) {
		on := true
		task, err := d.CreateTaskWithOptions("enrich cooldown", "probe", db.TaskCreateOptions{TargetGate: &on})
		if err != nil {
			t.Fatal(err)
		}
		id := strconv.FormatInt(task.ID, 10)
		t.Cleanup(func() {
			_ = d.DeleteTask(task.ID)
			_, _ = d.Exec(`DELETE FROM target_pins WHERE task_id=$1`, task.ID)
			_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, id)
		})
		return intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: id, Interceptor: ic,
			Enabled: func() bool { return true }}), id
	}
	probe := func(asset int64, ctx context.Context) {
		e.run(job{kind: jobHTTP, id: asset, arg: "http://192.0.2.10:8080/", ctx: ctx})
	}
	requests := func(task string) (n int) {
		if err := d.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1`, task).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	decide := func(task string, allow bool) {
		var id int64
		if err := d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND status='pending'`, task).Scan(&id); err != nil {
			t.Fatalf("no request to decide: %v", err)
		}
		if err := ic.Decide(id, allow, "tester", "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	denied, deniedID := gated()
	allowed, allowedID := gated()
	late, lateID := gated()
	probe(9, allowed)
	decide(allowedID, true)

	probe(1, denied)
	decide(deniedID, false)
	for range 10 {
		probe(1, denied)
	}
	if n := requests(deniedID); n != 1 || hits.Load() != 0 {
		t.Fatalf("refused task: %d requests to the operator, %d connections", n, hits.Load())
	}
	probe(1, allowed)
	if hits.Load() != 1 {
		t.Fatalf("the authorized task was held off: %d connections", hits.Load())
	}

	probe(2, late)
	decide(lateID, true)
	probe(2, late)
	if hits.Load() != 2 {
		t.Fatalf("a target approved after the refusal did not start: %d connections", hits.Load())
	}
}

// Asking whether a refused target was approved opens no request, writes no log
// row and resolves nothing, so a "no" of the operator stays for the cooldown.
func TestRefusedProbeStaysHeld(t *testing.T) {
	url, _ := hangingUpTarget(t)
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	for _, tc := range []struct {
		name           string
		recorder, rule bool
	}{
		{name: "approved name, new address, recording on", recorder: true},
		{name: "approved name, new address, recording off"},
		{name: "asset rule", rule: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ic := intercept.New(d)
			res := &movingResolver{}
			res.ip.Store("192.0.2.10")
			ic.SetResolver(res)
			if tc.recorder {
				ic.SetUpstreamProxyCheck(func() bool { return true })
			}
			var dials atomic.Int32
			ic.SetBaseDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(url, "http://"))
			})
			on := true
			task, err := d.CreateTaskWithOptions("enrich held", "probe", db.TaskCreateOptions{TargetGate: &on})
			if err != nil {
				t.Fatal(err)
			}
			id := strconv.FormatInt(task.ID, 10)
			t.Cleanup(func() {
				_ = d.DeleteTask(task.ID)
				_, _ = d.Exec(`DELETE FROM target_pins WHERE task_id=$1`, task.ID)
				_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, id)
			})
			ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: id, Interceptor: ic,
				Enabled: func() bool { return true }})
			e := New(nil, func() string { return "" }, 1)
			defer e.Close()
			run := func(asset int64) { e.run(job{kind: jobHTTP, id: asset, arg: "http://app.lab.test/", ctx: ctx}) }
			count := func(where string) (n int) {
				if err := d.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND `+where, id).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			decide := func(allow bool) {
				var request int64
				if d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND status='pending'`, id).Scan(&request) == nil {
					if err := ic.Decide(request, allow, "tester", "127.0.0.1"); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.rule {
				rule, err := d.CreateAssetInterceptRule("exact_domain", "app.lab.test", "", true)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(rule.ID) })
			} else {
				run(1)
				decide(true)               // the operator approves the name and its address
				res.ip.Store("192.0.2.99") // then the name answers another one
			}
			cards, logged, lookups := count("target_key IS NOT NULL"), count("target_key IS NULL"), res.n.Load()
			for range 10 {
				run(2)
				decide(false)
			}
			cards = count("target_key IS NOT NULL") - cards
			logged = count("target_key IS NULL") - logged
			// The first attempt is a real one: it asks, or logs the block, once.
			if cards > 1 || logged > 1 || res.n.Load()-lookups > 1 || dials.Load() != 0 {
				t.Fatalf("10 refused probes: %d requests, %d log rows, %d lookups, %d connections", cards, logged, res.n.Load()-lookups, dials.Load())
			}
		})
	}
}

// movingResolver answers the address it holds and counts the lookups.
type movingResolver struct {
	ip atomic.Value
	n  atomic.Int32
}

func (r *movingResolver) Name() string { return "moving" }

func (r *movingResolver) LookupIPs(context.Context, string) ([]netip.Addr, error) {
	r.n.Add(1)
	return []netip.Addr{netip.MustParseAddr(r.ip.Load().(string))}, nil
}

func TestRefusedLookupTakesNoCooldown(t *testing.T) {
	e := New(nil, nil, 1)
	defer e.Close()
	e.resolv = nil                                                                      // doDNS does nothing
	refused := job{kind: jobDNS, id: 1, arg: "app.lab.test", ctx: context.Background()} // no target scope
	e.run(refused)
	if _, ok := e.reserve(refused); !ok {
		t.Fatal("a refused lookup took the cooldown")
	}
}

// Of many workers that reserve one asset at the same moment, one passes.
func TestReserveLetsOneOfManyPass(t *testing.T) {
	e := New(nil, nil, 1)
	defer e.Close()
	for round := range 500 {
		var passed atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, ok := e.reserve(job{kind: jobHTTP, id: int64(round + 1)}); ok {
					passed.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if n := passed.Load(); n != 1 {
			t.Fatalf("round %d: %d reservations, want 1", round, n)
		}
	}
}

// Twenty workers with the same asset make one probe.
func TestConcurrentProbesOfOneAsset(t *testing.T) {
	url, hits := hangingUpTarget(t)
	e := New(nil, func() string { return "" }, 1)
	defer e.Close()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			e.run(job{kind: jobHTTP, id: 1, arg: url, ctx: gateScope(false)})
		}()
	}
	close(start)
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("%d probes, want 1", hits.Load())
	}
}
