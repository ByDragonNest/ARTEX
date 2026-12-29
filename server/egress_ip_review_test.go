package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/sandbox"
)

// The command really run: no argument of any process holds the token, and curl
// still gets the address, quotes and backslashes included.
func TestEgressIPTokenIsNotAnArgumentOfCurl(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	f := newIPFixture(t)
	var query string
	var shown []string
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		for _, p := range files {
			if line, _ := os.ReadFile(p); bytes.Contains(line, []byte("TOKENSECRET")) {
				shown = append(shown, string(bytes.ReplaceAll(line, []byte{0}, []byte(" "))))
			}
		}
		_, _ = w.Write([]byte("198.51.100.7"))
	}))
	defer echo.Close()
	f.runner.mu.Lock()
	f.runner.execFn = func(ctx context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "NETCHECK_URL=" + req.Env["NETCHECK_URL"]}
		out, err := cmd.Output()
		return sandbox.ExecResponse{Stdout: string(out)}, err
	}
	f.runner.mu.Unlock()
	service, err := url.Parse(echo.URL + `/ip?token=TOKENSECRET&q="a\b`)
	if err != nil {
		t.Fatal(err)
	}
	got := f.s.sandboxIP(context.Background(), service, nil, func() bool { return true })
	if got.IP != "198.51.100.7" || query != "token=TOKENSECRET&q=%22a%5Cb" {
		t.Fatalf("%+v, query %q", got, query)
	}
	if len(shown) != 0 {
		t.Errorf("the token is an argument of: %q", shown)
	}
}

// The Kubernetes runner puts the environment in the arguments of its API call:
// it declares no proxy route feature, and nothing runs on it.
func TestEgressIPRunnerWithoutProxyRoutesRunsNothing(t *testing.T) {
	f := newIPFixture(t)
	f.runner.mu2.Lock()
	f.runner.features = []string{sandbox.FeatureEgressSpec, sandbox.FeatureEgressUpdate}
	f.runner.mu2.Unlock()
	_, res, raw := f.measure()
	f.runner.mu.Lock()
	deletes := len(f.runner.deletes)
	f.runner.mu.Unlock()
	if res.Sandbox.Reason != ipRunnerUnsupported || len(f.execs()) != 0 || deletes != 0 {
		t.Errorf("%s: %d commands, %d removals", raw, len(f.execs()), deletes)
	}
}

// setRouteUnnoticed changes the route without the notification that cancels, as
// in the moment between the two: only the check before the contact sees it.
func (f *ipFixture) setRouteUnnoticed(proxy string) {
	f.m.mu.Lock()
	f.m.globalProxy = proxy
	f.m.mu.Unlock()
}

func TestEgressIPNoDirectConnectionOnceAProxyIsSet(t *testing.T) {
	f := newIPFixture(t)
	t.Cleanup(func() { f.setRouteUnnoticed("") })
	netcheckLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		f.lookups.Add(1)
		f.setRouteUnnoticed("http://192.0.2.10:3128")
		return f.answers, nil
	}
	if code, _, raw := f.measure(); code != 409 || f.lookups.Load() != 1 || f.dials.Load() != 0 {
		t.Errorf("during the lookup: %d %s, %d connections", code, raw, f.dials.Load())
	}
}

// The route changes while the measurement waits for its pacing slot: not even
// the lookup runs, and a proxy that was replaced is not contacted.
func TestEgressIPRouteCheckedAfterThePacingWait(t *testing.T) {
	f := newIPFixture(t)
	old := egress.CurrentProfile()
	egress.SetProfile(egress.Profile{Name: "test", RPS: 1, Burst: 1, MaxGlobal: 8, MaxPerHost: 8})
	t.Cleanup(func() { egress.SetProfile(old); f.setRouteUnnoticed("") })
	service, _ := url.Parse(f.service)
	during := func(next string) int {
		t.Helper()
		if _, err := egress.Do(egress.Current(), context.Background(), service, func() (bool, error) { return true, nil }); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			time.Sleep(300 * time.Millisecond)
			f.setRouteUnnoticed(next)
		}()
		code, _, _ := f.measure()
		<-done
		return code
	}
	if code := during("http://192.0.2.10:3128"); code != 409 || f.lookups.Load() != 0 {
		t.Errorf("direct side: %d, %d lookups", code, f.lookups.Load())
	}

	var hits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("198.51.100.7"))
	}))
	defer proxy.Close()
	f.setRouteUnnoticed(proxy.URL)
	if code := during(""); code != 409 || hits.Load() != 0 {
		t.Errorf("proxy side: %d, %d requests to the old proxy", code, hits.Load())
	}
}

// A change of route cancels as soon as it is applied, not when its request ends.
func TestEgressIPRouteChangeCancelsAtOnce(t *testing.T) {
	f := newIPFixture(t)
	var cancelled error
	f.runner.mu.Lock()
	f.runner.execFn = func(ctx context.Context, _ string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		_ = f.m.SetGlobalProxy("http://192.0.2.10:3128")
		cancelled = ctx.Err()
		return sandbox.ExecResponse{Stdout: "198.51.100.7\n200"}, nil
	}
	f.runner.mu.Unlock()
	if code, _, raw := f.measure(); code != 409 || cancelled == nil {
		t.Errorf("%d %s, context %v", code, raw, cancelled)
	}
}

type deleteHook struct {
	*egressRunner
	hook func(context.Context)
}

func (d deleteHook) Delete(ctx context.Context, id string) (sandbox.DeleteResponse, error) {
	if id == netcheckTask {
		d.hook(ctx)
	}
	return d.egressRunner.Delete(ctx, id)
}

// The sandbox is asked only if the route still holds once it is ready.
func TestEgressIPRouteCheckedBeforeTheCommand(t *testing.T) {
	f := newIPFixture(t)
	t.Cleanup(func() { f.setRouteUnnoticed("") })
	var once sync.Once
	f.s.sandboxClient = deleteHook{f.runner, func(context.Context) {
		once.Do(func() { f.setRouteUnnoticed("http://192.0.2.10:3128") })
	}}
	if code, _, raw := f.measure(); code != 409 || len(f.execs()) != 0 {
		t.Errorf("%d %s, %d commands", code, raw, len(f.execs()))
	}
}

// A removal of the measurement sandbox that hangs holds back no revocation.
func TestEgressIPSlowRemovalDoesNotDelayRevocations(t *testing.T) {
	f := newIPFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	f.runner.mu2.Lock()
	f.runner.live = []string{netcheckTask, task.ID}
	f.runner.mu2.Unlock()
	release := make(chan struct{})
	f.s.sandboxClient = deleteHook{f.runner, func(context.Context) { <-release }}
	defer close(release)
	f.s.startEgressReconcile()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, n := f.runner.last(task.ID); n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the task got no policy while the removal hung")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestEgressIPIntervalCountsFromTheEnd(t *testing.T) {
	f := newIPFixture(t)
	netcheckMinInterval = 300 * time.Millisecond
	f.runner.mu.Lock()
	f.runner.execFn = func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		time.Sleep(500 * time.Millisecond)
		return sandbox.ExecResponse{Stdout: "198.51.100.7\n200"}, nil
	}
	f.runner.mu.Unlock()
	if code, _, raw := f.measure(); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if code, _, raw := f.measure(); code != 429 {
		t.Errorf("right after a long measurement: %d %s", code, raw)
	}
}

// A revocation never waits for a read of the measurement.
func TestEgressIPCancelDoesNotWaitForTheDatabase(t *testing.T) {
	f := newIPFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	f.runner.mu.Lock()
	f.runner.execFn = func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		close(entered)
		<-release
		return sandbox.ExecResponse{Stdout: "198.51.100.7\n200"}, nil
	}
	f.runner.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.measure()
	}()
	<-entered
	tx, err := f.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`LOCK TABLE settings IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	close(release)
	time.Sleep(500 * time.Millisecond) // the measurement now waits for the table
	unlock := time.AfterFunc(3*time.Second, func() { _ = tx.Rollback() })
	start := time.Now()
	f.s.cancelNetcheck()
	if took := time.Since(start); took > time.Second {
		t.Errorf("cancelNetcheck waited %s", took)
	}
	if unlock.Stop() {
		_ = tx.Rollback()
	}
	<-done
}

// The direct side follows no redirect.
func TestEgressIPDirectSideFollowsNoRedirect(t *testing.T) {
	f := newIPFixture(t)
	var mu sync.Mutex
	var paths []string
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/ip" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("198.51.100.7"))
	}))
	defer echo.Close()
	netcheckDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, echo.Listener.Addr().String())
	}
	_, res, raw := f.measure()
	mu.Lock()
	defer mu.Unlock()
	if res.Panel.IP != "" || res.Panel.Reason != ipFailed || !slices.Equal(paths, []string{"/ip"}) {
		t.Errorf("%s, requests %v", raw, paths)
	}
}

// Revoking a pin that is no longer active stops nothing.
func TestRevokingAgainStopsNothing(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("")
	pin := f.pin(db.TargetScopeRef{TaskID: taskNum(task)}, "a-"+f.suffix+".test", 443)
	f.revokePin(task, pin)
	f.s.browser = browserOn("task-" + task.ID)
	f.revokePin(task, pin)
	if !f.s.browser.Running() {
		t.Error("the browser was stopped again")
	}
}

func (f *revFixture) keepExemptions() {
	previous, _, err := f.pg.TargetExemptions()
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.pg.ReplaceTargetExemptions(previous, "test", "test") })
}

// With the sandbox on, removing an exemption closes the shared browser.
func TestRemovedExemptionClosesTheBrowser(t *testing.T) {
	f := newRevFixture(t)
	f.gate()
	f.keepExemptions()
	entry := db.TargetExemption{Host: "e-" + f.suffix + ".test", Port: 443}
	if _, _, err := f.s.m.interceptor.SetExemptions([]db.TargetExemption{entry}, "test"); err != nil {
		t.Fatal(err)
	}
	f.s.browser = browserOn("task-1")
	code, raw, _ := f.call(f.s.targetGateSetExemptions, "PUT", "/x", map[string]any{"exemptions": []db.TargetExemption{}})
	if code != 200 || f.s.browser.Running() {
		t.Errorf("%d %s, browser running %v", code, raw, f.s.browser.Running())
	}
}

// Without a digest, an exemption added between the request and its write is
// still seen as removed: the old list is the one of the write's transaction.
func TestExemptionAddedMeanwhileStopsWhatUsesIt(t *testing.T) {
	f := newRevFixture(t)
	f.gate()
	f.keepExemptions()
	if _, _, err := f.s.m.interceptor.SetExemptions(nil, "test"); err != nil {
		t.Fatal(err)
	}
	f.s.browser = browserOn("task-1")
	tx, err := f.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1))`, db.SettingTargetExemptHosts); err != nil {
		t.Fatal(err)
	}
	done := make(chan int)
	go func() {
		code, _, _ := f.call(f.s.targetGateSetExemptions, "PUT", "/x", map[string]any{"exemptions": []db.TargetExemption{}})
		done <- code
	}()
	time.Sleep(500 * time.Millisecond) // the request now waits for the lock
	added, _ := json.Marshal([]db.TargetExemption{{Host: "late-" + f.suffix + ".test", Port: 443}})
	if _, err := tx.Exec(`UPDATE settings SET value=$2 WHERE key=$1`, db.SettingTargetExemptHosts, string(added)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != 200 || f.s.browser.Running() {
		t.Errorf("%d, browser running %v", code, f.s.browser.Running())
	}
}

// With a proxy the card says where names are still resolved.
func TestPreflightSaysWhereNamesAreResolved(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("")
	if got, _ := f.preflightRows(preflightReq{Task: task.ID}); got["dns"].Code != "" {
		t.Errorf("direct route: %+v", got["dns"])
	}
	if err := f.m.SetGlobalProxy("http://192.0.2.10:3128"); err != nil {
		t.Fatal(err)
	}
	got, _ := f.preflightRows(preflightReq{Task: task.ID})
	wantRows(t, got, map[string]string{"dns": "info:dns_from_pc"})
	f.s.sandboxMode, f.s.sandboxClient = sandbox.ModeOff, nil
	if got, _ := f.preflightRows(preflightReq{Task: task.ID}); strings.Contains(got["dns"].Code, "dns") {
		t.Errorf("sandbox off: %+v", got["dns"])
	}
}
