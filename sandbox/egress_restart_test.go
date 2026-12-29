package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egressroute"
)

// Until the containers of the previous run are taken over, no command runs and
// no policy is applied; Kill and Delete work.
func TestRunnerRefusesWorkUntilRecovered(t *testing.T) {
	f := newEgressDocker()
	first := newEgressBackend(t, f)
	mustExec(t, first, "t1", proxySpec(1, testProxySecret))
	mustExec(t, first, "t2", directSpec(1, "a.example"))
	proxy := ProxyName("t1")
	f.mu.Lock()
	f.failRemove[proxy] = true
	f.mu.Unlock()

	b := newEgressBackend(t, f)
	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	rs.recoverWait = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rs.StartRecovery(ctx)
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	c := NewClient(srv.URL, "token")

	health, err := c.Health(ctx)
	if err != nil || !health.Recovering || health.Boot != testBoot || health.RecoveryBlocker != "cannot remove "+proxy {
		t.Fatalf("health = %+v %v", health, err)
	}
	req := ExecRequest{Argv: []string{"true"}, Egress: directSpec(2, "a.example")}
	_, execErr := c.Exec(ctx, "t1", req)
	_, putErr := c.UpdateEgress(ctx, "t1", directSpec(3, "a.example"))
	for what, err := range map[string]error{"exec": execErr, "update": putErr} {
		if !errors.Is(err, ErrRecovering) || !IsUnavailable(err) {
			t.Errorf("%s while recovering = %v", what, err)
		}
	}
	resp, err := http.DefaultClient.Do(mustRequest(t, http.MethodPost, srv.URL+"/v1/tasks/t1/mcp", "token", `{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("mcp while recovering = %d", resp.StatusCode)
	}
	if _, err := c.Kill(ctx, "t1"); err != nil {
		t.Errorf("kill while recovering: %v", err)
	}
	if _, err := c.Delete(ctx, "t2"); err != nil || f.running(ProxyName("t2")) {
		t.Errorf("delete while recovering: %v", err)
	}

	f.mu.Lock()
	delete(f.failRemove, proxy)
	f.mu.Unlock()
	for range 500 {
		if health, _ = c.Health(ctx); !health.Recovering {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if health.Recovering || health.RecoveryBlocker != "" || f.running(proxy) {
		t.Fatalf("recovering = %v, old proxy running %v", health.Recovering, f.running(proxy))
	}
	if _, err := c.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
}

func mustRequest(t *testing.T, method, url, token, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

// stuckBackend is one whose Docker does not answer.
type stuckBackend struct{ Backend }

func (stuckBackend) Recover(ctx context.Context) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func TestFirstRecoveryAttemptIsShort(t *testing.T) {
	rs, err := NewRunnerServer("token", "test", stuckBackend{})
	if err != nil {
		t.Fatal(err)
	}
	if rs.recoverFirst != 10*time.Second {
		t.Fatalf("first attempt = %v", rs.recoverFirst)
	}
	rs.recoverFirst = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { rs.StartRecovery(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the first attempt held up the start")
	}
	if !rs.recovering.Load() || rs.blocker.Load() == nil {
		t.Fatal("not reported as recovering")
	}
}

// A request built for an earlier run of the runner, such as one the panel
// repeats after a restart, opens nothing.
func TestRequestOfAnEarlierRunIsRefused(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	b.revisions.boot = "" // a random one, as in production
	other := newEgressBackend(t, f)
	other.revisions.boot = ""
	if b.Boot() == "" || b.Boot() == other.Boot() {
		t.Fatalf("boot ids %q and %q", b.Boot(), other.Boot())
	}
	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	c := NewClient(srv.URL, "token")
	ctx := context.Background()

	for _, boot := range []string{"", other.Boot()} {
		spec := directSpec(9, "a.example")
		spec.Boot = boot
		_, execErr := c.Exec(ctx, "t1", ExecRequest{Argv: []string{"true"}, Egress: spec})
		_, putErr := c.UpdateEgress(ctx, "t1", spec)
		for what, err := range map[string]error{"exec": execErr, "update": putErr} {
			var stale *StalePolicyError
			if !errors.As(err, &stale) || stale.Boot != b.Boot() || stale.Revision != 0 {
				t.Fatalf("%s with boot %q = %v", what, boot, err)
			}
		}
	}
	if len(f.eventLog()) != 0 {
		t.Fatalf("a refused request changed containers: %v", f.eventLog())
	}
	spec := directSpec(9, "a.example")
	spec.Boot = b.Boot()
	if _, err := c.Exec(ctx, "t1", ExecRequest{Argv: []string{"true"}, Egress: spec}); err != nil {
		t.Fatal(err)
	}
}

// An untracked task that has containers is looked up before anything is
// created for it, so they stay visible to Kill and Delete.
func TestSetupNeverHidesExistingContainers(t *testing.T) {
	f := newEgressDocker()
	mustExec(t, newEgressBackend(t, f), "t1", directSpec(1, "a.example"))
	b := newEgressBackend(t, f, func(c *DockerConfig) {
		c.MCPProfiles = map[string]MCPProfile{"m": {Image: "i", Command: "/c", MemoryMiB: 128}}
	})
	f.failList = true
	if _, err := b.Recover(context.Background()); err == nil {
		t.Fatal("recovery succeeded without the container list")
	}
	if _, err := runExec(t, b, "t1", directSpec(1, "a.example")); err == nil {
		t.Fatal("exec ran without knowing the task's containers")
	}
	mcp := MCPRequest{Server: "m", Method: "list", TimeoutMS: 1000, Egress: directSpec(1, "a.example")}
	if _, err := b.MCP(context.Background(), "t1", mcp); err == nil {
		t.Fatal("MCP ran without knowing the task's containers")
	}
	if b.lookup("t1") != nil {
		t.Fatal("an empty state hides the task's containers")
	}
	f.failList = false
	if _, err := b.MCP(context.Background(), "t1", mcp); err != nil {
		t.Fatal(err)
	}
	if tc := b.lookup("t1"); tc == nil || tc.workerID == "" || tc.netName == "" {
		t.Fatalf("state = %+v, want the existing worker adopted", tc)
	}
}

// A change applied while the worker is being created waits for it and wins.
func TestUpdateWhileTheWorkerIsCreated(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	gate, seen := make(chan struct{}), make(chan struct{})
	f.createGate, f.createSeen, f.createGateName = gate, seen, "artex-worker-t1"
	exec := make(chan error, 1)
	go func() {
		_, err := runExec(t, b, "t1", directSpec(1, "a.example"))
		exec <- err
	}()
	<-seen
	type result struct {
		out EgressUpdateResponse
		err error
	}
	put := make(chan result, 1)
	go func() {
		out, err := b.UpdateEgress(context.Background(), "t1", directSpec(2, "b.example"))
		put <- result{out, err}
	}()
	select {
	case r := <-put:
		t.Fatalf("update did not wait: %+v %v", r.out, r.err)
	case <-time.After(100 * time.Millisecond):
	}
	close(gate)
	if err := <-exec; err != nil {
		t.Fatal(err)
	}
	if r := <-put; r.err != nil || r.out.Outcome != EgressReplaced {
		t.Fatalf("update = %+v %v", r.out, r.err)
	}
	proxies := f.proxies("t1")
	if got := envValue(proxies[len(proxies)-1].Env, "ARTEX_SCOPE_DOMAINS"); got != "b.example" {
		t.Fatalf("last proxy scope = %q", got)
	}
}

// A revocation kills the old proxy, which cuts its open connections, before the
// new one starts.
func TestRevocationKillsTheOldProxy(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	mustExec(t, b, "t1", directSpec(1, "a.example", "b.example"))
	before := len(f.eventLog())
	update(t, b, "t1", directSpec(2, "a.example"))
	if got := f.eventLog()[before:]; !slices.Equal(got, []string{"remove " + ProxyName("t1"), "create " + ProxyName("t1")}) {
		t.Fatalf("events = %v", got)
	}
}

func TestDockerErrorsDoNotQuoteTheProxy(t *testing.T) {
	var logged strings.Builder
	captureLog(t, &logged)
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	mustExec(t, b, "t1", directSpec(1, "a.example"))
	f.echoEnv = true
	out := update(t, b, "t1", proxySpec(2, testProxySecret))
	_, err := runExec(t, b, "t1", proxySpec(2, testProxySecret))
	if out.Outcome != EgressClosed || err == nil || !strings.Contains(out.Detail, "bad environment") {
		t.Fatalf("update = %+v, exec = %v: the fake did not quote the env", out, err)
	}
	for what, s := range map[string]string{"detail": out.Detail, "error": err.Error(), "log": logged.String()} {
		if strings.Contains(s, testProxySecret) || strings.Contains(s, "10.9.9.9") {
			t.Errorf("%s holds the proxy: %s", what, s)
		}
	}
}

func TestEgressWidens(t *testing.T) {
	policy := func(mod func(*EgressSpec)) *taskPolicy {
		t.Helper()
		s := proxySpec(1, "p")
		s.Domains, s.CIDRs = []string{"app.example"}, []string{"10.1.0.0/16"}
		s.ExactDomains = []string{"one.example"}
		s.Route.Exceptions = []string{"10.2.0.0/16"}
		mod(s)
		p, err := requestPolicy(s, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := policy(func(*EgressSpec) {})
	for name, c := range map[string]struct {
		mod    func(*EgressSpec)
		widens bool
	}{
		"same":              {func(*EgressSpec) {}, true},
		"new domain":        {func(s *EgressSpec) { s.Domains = append(s.Domains, "two.example") }, true},
		"exact to suffix":   {func(s *EgressSpec) { s.ExactDomains, s.Domains = nil, []string{"app.example", "one.example"} }, true},
		"wider CIDR":        {func(s *EgressSpec) { s.CIDRs = []string{"10.0.0.0/8"} }, true},
		"suffix to exact":   {func(s *EgressSpec) { s.Domains, s.ExactDomains = nil, []string{"app.example", "one.example"} }, false},
		"narrower CIDR":     {func(s *EgressSpec) { s.CIDRs = []string{"10.1.2.0/24"} }, false},
		"new block rule":    {func(s *EgressSpec) { s.DenyRules = []DenyRule{{Kind: "exact_domain", Pattern: "app.example"}} }, false},
		"other password":    {func(s *EgressSpec) { s.Route.ProxyURL = "http://op:q@10.9.9.9:3128" }, false},
		"route to direct":   {func(s *EgressSpec) { s.Route = &EgressRouteSpec{Mode: EgressModeDirect} }, false},
		"exception added":   {func(s *EgressSpec) { s.Route.Exceptions = []string{"10.2.0.0/16", "10.3.0.0/16"} }, false},
		"exception removed": {func(s *EgressSpec) { s.Route.Exceptions = nil }, false},
	} {
		if got := policy(c.mod).widens(old); got != c.widens {
			t.Errorf("%s: widens = %v", name, got)
		}
	}
}

// The proxy is refused as a target however its address is written, after its
// name moved to another one, and by its name.
func TestGlobalProxyIsNeverATarget(t *testing.T) {
	answer := "10.9.9.9"
	for name, c := range map[string]struct {
		proxy, host string
		cidr        string
	}{
		"IPv6":                 {"http://[fd00::9]:3128", "fd00::9", "fd00::/8"},
		"NAT64 target":         {"http://8.8.4.4:3128", "64:ff9b::808:404", "64:ff9b::/96"},
		"NAT64 proxy":          {"http://[64:ff9b::808:404]:3128", "8.8.4.4", "8.8.4.4/32"},
		"an earlier address":   {"http://rotating.example:3128", "10.9.9.9", "10.9.9.9/32"},
		"the name of the host": {"http://proxy.app.example:3128", "Proxy.App.Example.", "203.0.113.0/24"},
	} {
		log := &lockedBuffer{}
		p, err := NewEgressPolicy("t1", []string{"app.example"}, []string{c.cidr}, NewEgressLogger("t1", "", log))
		if err != nil {
			t.Fatal(err)
		}
		route, err := egressroute.New(c.proxy, nil)
		if err != nil {
			t.Fatal(err)
		}
		p.Route = &route
		p.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "rotating.example" {
				return []netip.Addr{netip.MustParseAddr(answer)}, nil
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
		}
		unreachable := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unreachable") }
		p.Dialer, p.ProxyHop = unreachable, unreachable
		if name == "an earlier address" {
			_, _, _ = p.DialPinned(context.Background(), "app.example", 80, "socks5")
			answer = "10.8.8.8"
		}
		if _, _, err := p.DialPinned(context.Background(), c.host, 3128, "socks5"); !errors.Is(err, errProxyTarget) {
			t.Errorf("%s: %v", name, err)
		}
		if !strings.Contains(log.String(), `"decision":"deny_proxy"`) {
			t.Errorf("%s: log %s", name, log.String())
		}
	}
	if !forbiddenProxyAddr(netip.MustParseAddr("64:ff9b::7f00:1"), nil) {
		t.Error("loopback written as NAT64 is accepted as a proxy")
	}
}

func TestSilentGlobalProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	r := newRoutedProxy(t, "http://10.9.9.9:3128", nil, ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, _, err = r.policy.DialPinned(ctx, "app.example", 80, "socks5")
	if !errors.Is(err, egressroute.ErrProxy) || !strings.Contains(r.log.String(), `"decision":"proxy_error"`) || len(r.directDials()) != 0 {
		t.Fatalf("err = %v, direct %v, log %s", err, r.directDials(), r.log.String())
	}
	// A server context with a deadline stands in for the 15 s of the dial.
	sln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sln.Close()
	short, stop := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer stop()
	go func() { _ = NewEgressProxy(r.policy).ServeSOCKS5(short, sln) }()
	r.socks = sln.Addr().String()
	if _, code := r.socksConnect(t, "app.example", 80); code != 0x01 {
		t.Fatalf("SOCKS reply = %#x, want general failure", code)
	}
}

// A proxy name with several addresses is not lost to one that hangs.
func TestHangingProxyAddressLeavesTimeForTheNext(t *testing.T) {
	gp := newFakeGlobalProxy(t, "http", halfCloseTarget(t))
	r := newRoutedProxy(t, "http://10.9.9.9:3128", nil, gp.ln.Addr().String())
	route, err := egressroute.New("http://proxy.example:3128", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.policy.Route = &route
	r.policy.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "proxy.example" {
			return []netip.Addr{netip.MustParseAddr("10.9.9.8"), netip.MustParseAddr("10.9.9.9")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
	}
	r.policy.ProxyHop = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "10.9.9.9:3128" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, gp.ln.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, _, err := r.policy.DialPinned(ctx, "app.example", 80, "socks5")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

// An error of the request through the global proxy does not name it.
func TestPlainHTTPErrorDoesNotNameTheProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, "not HTTP\r\n\r\n")
				_ = c.Close()
			}()
		}
	}()
	r := newRoutedProxy(t, "http://10.9.9.9:3128", nil, ln.Addr().String())
	client := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		return &url.URL{Scheme: "http", Host: r.http}, nil
	}}}
	resp, err := client.Get("http://app.example/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway || strings.TrimSpace(string(body)) != "egress: upstream request failed" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestEgressRouteFromEnv(t *testing.T) {
	const u = "http://u:p@10.0.0.1:3128"
	for name, c := range map[string]struct {
		env          map[string]string
		proxied, bad bool
	}{
		"old variables only":   {env: map[string]string{"ARTEX_SCOPE_DOMAINS": "a.example"}},
		"direct":               {env: map[string]string{EnvEgressRoute: "direct", EnvEgressExactDomains: "a.example"}},
		"proxy":                {env: map[string]string{EnvEgressRoute: "proxy", EnvEgressProxyURL: u}, proxied: true},
		"no route":             {env: map[string]string{EnvEgressProxyURL: u}, bad: true},
		"no route, domains":    {env: map[string]string{EnvEgressDomains: ""}, bad: true},
		"unknown route":        {env: map[string]string{EnvEgressRoute: "Proxy", EnvEgressProxyURL: u}, bad: true},
		"proxy without URL":    {env: map[string]string{EnvEgressRoute: "proxy"}, bad: true},
		"proxy with blank URL": {env: map[string]string{EnvEgressRoute: "proxy", EnvEgressProxyURL: " "}, bad: true},
		"direct with URL":      {env: map[string]string{EnvEgressRoute: "direct", EnvEgressProxyURL: u}, bad: true},
	} {
		route, err := EgressRouteFromEnv(func(k string) (string, bool) { v, ok := c.env[k]; return v, ok })
		if (err != nil) != c.bad || (route != nil) != c.proxied {
			t.Errorf("%s: route %v, err %v", name, route != nil, err)
		}
	}
	// What the runner writes is what the proxy reads.
	for _, spec := range []*EgressSpec{proxySpec(1, "p"), {Revision: 1, ExactDomains: []string{"a.example"}, Route: &EgressRouteSpec{Mode: EgressModeDirect}}} {
		pol, err := requestPolicy(spec, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		env := map[string]string{}
		for _, kv := range pol.scopeEnv() {
			env[kv[0]] = kv[1]
		}
		route, err := EgressRouteFromEnv(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		if err != nil || (route != nil) != pol.proxied() {
			t.Fatalf("env %v: %v %v", env, route != nil, err)
		}
	}
}

// A Kill while a command is running ends what it may have started since.
func TestKubeKillDuringExec(t *testing.T) {
	f, _ := newFakeKubeAPI(t)
	var b *KubernetesBackend
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/exec") && strings.Contains(r.URL.RawQuery, "MARK") {
			if err := b.Kill(context.Background(), "t1"); err != nil {
				t.Error(err)
			}
		}
		f.serve(w, r)
	}))
	defer srv.Close()
	b = newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	kills := func() (n int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, e := range f.execs {
			raw, _ := json.Marshal(e)
			n += strings.Count(string(raw), "--kill-uid")
		}
		return n
	}
	before := kills()
	if _, err := b.Exec(ctx, "t1", execReq("MARK")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("exec = %v", err)
	}
	if got := kills() - before; got != 2 {
		t.Fatalf("%d kill-uid runs, want the Kill's and one after the command", got)
	}
}

func TestOrphanNetworkDockerError(t *testing.T) {
	f := newEgressDocker()
	b := newFakeDockerBackendWithConfig(t, DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/networks/") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.ServeHTTP(w, r)
	}))
	if err := b.Delete(context.Background(), "gone"); !errors.Is(err, ErrDockerUnavailable) || errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete = %v", err)
	}
}
