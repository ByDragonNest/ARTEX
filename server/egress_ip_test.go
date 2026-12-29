package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

type ipFixture struct {
	*revFixture
	host, service  string
	lookups, dials atomic.Int64
	answers        []netip.Addr
	panelIP        string
}

// newIPFixture fakes everything outside: the runner, the name lookup and the
// connection of the direct side. Nothing reaches the Internet.
func newIPFixture(t *testing.T) *ipFixture {
	t.Helper()
	f := &ipFixture{revFixture: newRevFixture(t), panelIP: "198.51.100.7",
		answers: []netip.Addr{netip.MustParseAddr("93.184.215.14")}}
	f.host = "echo-" + f.suffix + ".test"
	f.service = "http://" + f.host + "/ip?token=TOKENSECRET"
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(f.panelIP + "\n"))
	}))
	t.Cleanup(echo.Close)
	oldLookup, oldDial, oldWait := netcheckLookup, netcheckDial, netcheckMinInterval
	netcheckLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		f.lookups.Add(1)
		return f.answers, nil
	}
	netcheckDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		f.dials.Add(1)
		if addr != "93.184.215.14:80" {
			t.Errorf("the direct side dialled %s, not the checked address", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, echo.Listener.Addr().String())
	}
	netcheckMinInterval = 0
	if err := f.pg.SetSetting(settingProxyCheckURL, f.service); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		netcheckLookup, netcheckDial, netcheckMinInterval = oldLookup, oldDial, oldWait
		_ = f.pg.SetSetting(settingProxyCheckURL, "")
	})
	f.answer("198.51.100.7\n200")
	return f
}

func (f *ipFixture) answer(stdout string) {
	f.runner.mu.Lock()
	defer f.runner.mu.Unlock()
	f.runner.execFn = func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{Stdout: stdout}, nil
	}
}

func (f *ipFixture) execs() []sandbox.ExecRequest {
	f.runner.mu.Lock()
	defer f.runner.mu.Unlock()
	return slices.Clone(f.runner.execs)
}

func (f *ipFixture) measure() (int, egressIPResult, string) {
	f.t.Helper()
	code, raw, _ := f.call(f.s.measureEgressIP, "POST", "/api/egress-ip/measure", nil)
	var res egressIPResult
	_ = json.Unmarshal(raw, &res)
	return code, res, string(raw)
}

func TestEgressIPMeasureAndNetwork(t *testing.T) {
	f := newIPFixture(t)
	rule := "blocked-" + f.suffix + ".test"
	r, err := f.pg.CreateAssetInterceptRule("exact_domain", rule, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteAssetInterceptRule(r.ID) })
	task := f.task("scope-" + f.suffix + ".test")
	scope := func() (rows string) {
		if err := f.pg.QueryRow(`SELECT COALESCE(string_agg(to_jsonb(task_scope)::text, ',' ORDER BY id), '') FROM task_scope WHERE task_id=$1`, taskNum(task)).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := scope()

	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	code, res, raw := f.measure()
	log.SetOutput(old)
	if code != 200 || res.Verdict != ipSame || res.Panel.IP != "198.51.100.7" || res.Sandbox.IP != "198.51.100.7" {
		t.Fatalf("%d %s", code, raw)
	}

	execs := f.execs()
	if len(execs) != 1 {
		t.Fatalf("%d commands", len(execs))
	}
	req := execs[0]
	// The network is the one host, behind the block rules and the route.
	spec := *req.Egress
	if spec.Revision == 0 || spec.Boot != "boot-1" || spec.Route == nil || spec.Route.Mode != sandbox.EgressModeDirect ||
		!slices.Equal(spec.ExactDomains, []string{f.host}) || spec.Domains != nil || spec.CIDRs != nil ||
		!slices.Contains(spec.DenyRules, sandbox.DenyRule{Kind: "exact_domain", Pattern: rule}) {
		t.Errorf("spec sent: %+v", spec)
	}
	if req.Capture != nil || req.ScopeDomains != nil || req.ScopeCIDRs != nil || len(req.PathGrants) != 0 ||
		len(req.Env) != 1 || req.Env["NETCHECK_URL"] != f.service {
		t.Errorf("request: %+v", req)
	}
	// The command is fixed: the address is in the environment alone.
	line := strings.Join(req.Argv, " ")
	if !slices.Equal(req.Argv, []string{"sh", "-c", netcheckScript}) || strings.Contains(line, f.host) ||
		strings.Contains(line, " -L") || strings.Contains(line, " -k") || !strings.Contains(line, "curl -q ") {
		t.Errorf("command: %s", line)
	}
	for _, out := range []string{raw, logs.String()} {
		if strings.Contains(out, "TOKENSECRET") {
			t.Errorf("the token shows: %s", out)
		}
	}
	if strings.Contains(logs.String(), "198.51.100.7") {
		t.Errorf("the address is in the log: %s", logs.String())
	}
	if after := scope(); before == "" || before != after {
		t.Errorf("the scope of a task changed: %s -> %s", before, after)
	}
	f.runner.mu.Lock()
	deletes := slices.Clone(f.runner.deletes)
	f.runner.mu.Unlock()
	if !slices.Equal(deletes, []string{netcheckTask, netcheckTask}) {
		t.Errorf("sandbox removed %v, want before and after", deletes)
	}
	if got := f.s.lastEgressIP(f.service); got == nil || got.Verdict != ipSame {
		t.Errorf("not kept: %+v", got)
	}

	for stdout, verdict := range map[string]string{"198.51.100.9\n200": ipDifferent, "2001:db8::9\n200": ipNotComparable} {
		f.answer(stdout)
		if _, res, raw := f.measure(); res.Verdict != verdict {
			t.Errorf("%s: %s", stdout, raw)
		}
	}
}

// Nothing the far end or the runner says is shown unless it is an address.
func TestEgressIPHostileOutput(t *testing.T) {
	f := newIPFixture(t)
	for name, fn := range map[string]func() (sandbox.ExecResponse, error){
		"markup": func() (sandbox.ExecResponse, error) { return sandbox.ExecResponse{Stdout: "<script>\n200"}, nil },
		"huge": func() (sandbox.ExecResponse, error) {
			return sandbox.ExecResponse{Stdout: strings.Repeat("1", 100000) + "\n200"}, nil
		},
		"redirect": func() (sandbox.ExecResponse, error) { return sandbox.ExecResponse{Stdout: "198.51.100.7\n302"}, nil },
		"stderr": func() (sandbox.ExecResponse, error) {
			return sandbox.ExecResponse{ExitCode: 6, Stderr: "curl: TOKENSECRET"}, nil
		},
		"error": func() (sandbox.ExecResponse, error) {
			return sandbox.ExecResponse{}, errors.New("exec TOKENSECRET failed")
		},
	} {
		f.runner.mu.Lock()
		f.runner.deletes = nil
		f.runner.execFn = func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) { return fn() }
		f.runner.mu.Unlock()
		code, res, raw := f.measure()
		if code != 200 || res.Sandbox.IP != "" || res.Sandbox.Reason != ipFailed || res.Verdict != ipUnknown ||
			strings.Contains(raw, "TOKENSECRET") || strings.Contains(raw, "script") {
			t.Errorf("%s: %d %s", name, code, raw)
		}
		f.runner.mu.Lock()
		if len(f.runner.deletes) != 2 {
			t.Errorf("%s: sandbox removed %v", name, f.runner.deletes)
		}
		f.runner.mu.Unlock()
	}
}

// No direct connection when the route is a proxy or is not usable, none to a
// private address, none when a block rule covers the service.
func TestEgressIPNeverFallsBackToDirect(t *testing.T) {
	f := newIPFixture(t)
	none := func(what, reason string) {
		t.Helper()
		code, res, raw := f.measure()
		if code != 200 || res.Panel.IP != "" || res.Panel.Reason != reason || f.dials.Load() != 0 {
			t.Errorf("%s: %d %s, %d direct connections", what, code, raw, f.dials.Load())
		}
	}

	// A broken proxy.
	if err := f.m.SetGlobalProxy("http://u:p@host.docker.internal:1"); err != nil {
		t.Fatal(err)
	}
	none("broken proxy", ipFailed)
	if f.lookups.Load() != 0 {
		t.Error("the panel resolved the service although the route is a proxy")
	}
	if execs := f.execs(); len(execs) != 1 || execs[0].Egress.Route.Mode != sandbox.EgressModeProxy {
		t.Errorf("sandbox side of a proxy route: %+v", execs)
	}

	// A route that cannot be used: nothing at all runs.
	f.m.mu.Lock()
	f.m.globalProxy = "ftp://nope"
	f.m.mu.Unlock()
	if f.m.EgressRoute().Mode() == agent.EgressRouteBlocked {
		none("blocked route", ipRouteBlocked)
		if len(f.execs()) != 1 {
			t.Error("a command ran on a blocked route")
		}
	} else {
		t.Error("the route should be blocked")
	}
	if err := f.m.SetGlobalProxy(""); err != nil {
		t.Fatal(err)
	}

	// A name that points inside: nothing is dialled.
	f.answers = []netip.Addr{netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("169.254.169.254")}
	commandsBefore := len(f.execs())
	none("private address", ipPrivateAddress)
	if len(f.execs()) != commandsBefore {
		t.Error("the sandbox asked a service at a private address")
	}
	f.answers = []netip.Addr{netip.MustParseAddr("93.184.215.14")}

	// A block rule on the service: no lookup, no command.
	r, err := f.pg.CreateAssetInterceptRule("exact_domain", f.host, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteAssetInterceptRule(r.ID) })
	lookups, commands := f.lookups.Load(), len(f.execs())
	none("block rule", ipBlockedByRule)
	if f.lookups.Load() != lookups || len(f.execs()) != commands {
		t.Error("a blocked service was looked up or asked from the sandbox")
	}
}

func TestEgressIPSandboxSideRefuses(t *testing.T) {
	f := newIPFixture(t)
	check := func(what, reason, verdict string) {
		t.Helper()
		_, res, raw := f.measure()
		if res.Sandbox.Reason != reason || res.Verdict != verdict || len(f.execs()) != 0 {
			t.Errorf("%s: %s", what, raw)
		}
	}
	f.runner.mu2.Lock()
	f.runner.features = nil
	f.runner.mu2.Unlock()
	check("old runner", ipRunnerUnsupported, ipUnknown)
	f.runner.mu2.Lock()
	f.runner.down = true
	f.runner.mu2.Unlock()
	check("runner down", ipRunnerUnknown, ipUnknown)
	f.s.sandboxMode, f.s.sandboxClient = sandbox.ModeOff, nil
	check("sandbox off", ipSandboxOff, ipPanelOnly)
}

// A measurement is kept only if nothing changed while it ran; one at a time.
func TestEgressIPOnlyOneAndOnlyIfNothingChanged(t *testing.T) {
	f := newIPFixture(t)
	during := func(change func()) {
		t.Helper()
		f.runner.mu.Lock()
		f.runner.execFn = func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			change()
			return sandbox.ExecResponse{Stdout: "198.51.100.7\n200"}, nil
		}
		f.runner.mu.Unlock()
		code, _, raw := f.measure()
		if code != 409 || f.s.lastEgressIP(f.service) != nil || strings.Contains(raw, "198.51.100.7") {
			t.Errorf("kept a stale measurement: %d %s", code, raw)
		}
	}
	during(func() { _ = f.m.SetGlobalProxy("http://192.0.2.10:3128") })
	if err := f.m.SetGlobalProxy(""); err != nil {
		t.Fatal(err)
	}
	during(func() { f.s.revokeAllEgress("test", "block rules changed") })
	during(func() { _ = f.pg.SetSetting(settingProxyCheckURL, "http://other.test/") })
	if err := f.pg.SetSetting(settingProxyCheckURL, f.service); err != nil {
		t.Fatal(err)
	}

	release, entered := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.runner.mu.Lock()
	f.runner.execFn = func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		once.Do(func() { close(entered) })
		<-release
		return sandbox.ExecResponse{Stdout: "198.51.100.7\n200"}, nil
	}
	f.runner.mu.Unlock()
	first := make(chan int)
	go func() {
		code, _, _ := f.measure()
		first <- code
	}()
	<-entered
	commands := len(f.execs())
	if code, _, raw := f.measure(); code != 409 || len(f.execs()) != commands {
		t.Errorf("second click: %d %s", code, raw)
	}
	close(release)
	if code := <-first; code != 200 {
		t.Errorf("first click: %d", code)
	}
	netcheckMinInterval = time.Hour
	if code, _, raw := f.measure(); code != 429 {
		t.Errorf("too soon: %d %s", code, raw)
	}

	// No service: nothing to measure with.
	netcheckMinInterval = 0
	if err := f.pg.SetSetting(settingProxyCheckURL, ""); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := f.measure(); code != 409 {
		t.Error("measured without a service")
	}
}

// The measurement sandbox is not a task: reconciliation sends it no policy and
// removes what is left of it.
func TestEgressIPSandboxIsNoTask(t *testing.T) {
	f := newIPFixture(t)
	f.runner.mu2.Lock()
	f.runner.live = []string{netcheckTask}
	f.runner.mu2.Unlock()
	for _, all := range []bool{true, false} {
		if ids := f.s.revocationTargets([]string{netcheckTask}, all); slices.Contains(ids, netcheckTask) {
			t.Errorf("all=%v: revocation targets %v", all, ids)
		}
	}
	f.s.startEgressReconcile()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.runner.mu.Lock()
		removed := slices.Contains(f.runner.deletes, netcheckTask)
		f.runner.mu.Unlock()
		if removed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the orphan sandbox was not removed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, n := f.runner.last(netcheckTask); n != 0 {
		t.Errorf("%d policies sent to it", n)
	}
}

// With a service of the operator, the proxy test contacts nothing else, follows
// no redirect and shows no text of the far end.
func TestTestGlobalProxyUsesOnlyTheOperatorService(t *testing.T) {
	f := newRevFixture(t)
	var mu sync.Mutex
	var seen []string
	status := 200
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.RequestURI)
		code := status
		mu.Unlock()
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if code == 302 {
			w.Header().Set("Location", "http://api.ipify.org/")
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte("203.0.113.7"))
	}))
	defer proxy.Close()
	oldURL, oldHost := globalProxyTestURL, proxyTestConnectHost
	globalProxyTestURL, proxyTestConnectHost = "http://api.ipify.test/", "api.ipify.test:80"
	defer func() { globalProxyTestURL, proxyTestConnectHost = oldURL, oldHost }()
	t.Cleanup(func() { _ = f.pg.SetSetting(settingProxyCheckURL, "") })
	call := func() map[string]any {
		mu.Lock()
		seen = nil
		mu.Unlock()
		_, raw, _ := f.call(f.s.testGlobalProxy, "POST", "/x", map[string]string{"global_proxy": proxy.URL})
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(strings.Join(seen, " "), "ipify") {
			t.Errorf("the built-in service was contacted: %v", seen)
		}
		return out
	}

	if err := f.pg.SetSetting(settingProxyCheckURL, "http://mine.test/ip"); err != nil {
		t.Fatal(err)
	}
	out := call()
	if _, has := out["connect_ip_port"]; out["ok"] != true || has {
		t.Errorf("custom service: %v", out)
	}
	for _, code := range []int{302, 500} {
		mu.Lock()
		status = code
		mu.Unlock()
		if out := call(); out["ok"] != false || !strings.HasSuffix(out["error"].(string), "HTTP "+strconv.Itoa(code)) {
			t.Errorf("status %d: %v", code, out)
		}
		mu.Lock()
		if len(seen) != 1 {
			t.Errorf("status %d: requests %v", code, seen)
		}
		mu.Unlock()
	}

	// An unusable setting is an error, never the built-in service.
	if err := f.pg.SetSetting(settingProxyCheckURL, "ftp://mine.test/"); err != nil {
		t.Fatal(err)
	}
	if out := call(); out["ok"] != false || len(seen) != 0 {
		t.Errorf("bad setting: %v %v", out, seen)
	}
}
