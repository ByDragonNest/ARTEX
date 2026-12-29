package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// egressDocker is a Docker API fake that keeps containers by name, with their
// env and labels, so tests can follow what happens to a task's proxy.
type egressDocker struct {
	mu         sync.Mutex
	next       int
	containers map[string]*egressContainer
	events     []string // "create <name>", "remove <name>"
	creates    map[string][]*egressContainer
	execBodies []string

	failRemove   map[string]bool // by name
	failList     bool
	failNetworks bool
	// execGate, when set, blocks the exec create until it is closed; execSeen
	// is closed when that call arrives.
	execGate, execSeen chan struct{}
	started            int // exec starts

	// createGate, when set, blocks the creation of createGateName.
	createGate, createSeen chan struct{}
	createGateName         string
	echoEnv                bool // a proxy create fails and quotes its env
}

type egressContainer struct {
	ID         string
	Env        []string
	Labels     map[string]string
	ExtraHosts []string
}

func newEgressDocker() *egressDocker {
	return &egressDocker{containers: map[string]*egressContainer{}, creates: map[string][]*egressContainer{}, failRemove: map[string]bool{}}
}

func (f *egressDocker) find(idOrName string) (string, *egressContainer) {
	for name, c := range f.containers {
		if name == idOrName || c.ID == idOrName {
			return name, c
		}
	}
	return "", nil
}

func (f *egressDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	f.mu.Lock()
	gate, seen := f.execGate, f.execSeen
	f.mu.Unlock()
	if gate != nil && r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec") {
		f.mu.Lock()
		f.execGate = nil
		f.mu.Unlock()
		close(seen)
		<-gate
	}
	f.mu.Lock()
	if cg, cs := f.createGate, f.createSeen; cg != nil && p == "/containers/create" && r.URL.Query().Get("name") == f.createGateName {
		f.createGate = nil
		f.mu.Unlock()
		close(cs)
		<-cg
	} else {
		f.mu.Unlock()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case p == "/_ping":
	case r.Method == http.MethodGet && p == "/networks":
		if f.failNetworks {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		ipam := func(subnet, gw string) map[string]any {
			return map[string]any{"Config": []map[string]string{{"Subnet": subnet, "Gateway": gw}}}
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Name": "egress-net", "Driver": "bridge", "IPAM": ipam("172.30.0.0/24", "172.30.0.1")},
			{"Name": "artex-task-t1", "Driver": "bridge", "IPAM": ipam("172.31.9.0/24", "")},
			{"Name": "bridge", "Driver": "bridge", "IPAM": ipam("172.17.0.0/16", "172.17.0.1")},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(),
			"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: strings.TrimPrefix(p, "/networks/artex-task-")},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/connect"):
	case r.Method == http.MethodPost && p == "/containers/create":
		var spec struct {
			Env        []string
			Labels     map[string]string
			HostConfig struct{ ExtraHosts []string }
		}
		_ = json.NewDecoder(r.Body).Decode(&spec)
		name := r.URL.Query().Get("name")
		if f.echoEnv && strings.HasPrefix(name, ProxyName("")) {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "bad environment " + strings.Join(spec.Env, " ")})
			return
		}
		if f.containers[name] != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.next++
		c := &egressContainer{ID: name + "-" + strings.Repeat("i", f.next), Env: spec.Env, Labels: spec.Labels, ExtraHosts: spec.HostConfig.ExtraHosts}
		f.containers[name] = c
		f.creates[name] = append(f.creates[name], c)
		f.events = append(f.events, "create "+name)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": c.ID})
	case r.Method == http.MethodGet && p == "/containers/json":
		if f.failList {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		list := []map[string]any{}
		for _, c := range f.containers {
			list = append(list, map[string]any{"Id": c.ID, "Labels": c.Labels})
		}
		_ = json.NewEncoder(w).Encode(list)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/"):
		_, c := f.find(strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json"))
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": c.ID, "Config": map[string]any{"Labels": c.Labels}, "HostConfig": map[string]any{"ExtraHosts": c.ExtraHosts}})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		name, c := f.find(strings.TrimPrefix(p, "/containers/"))
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if f.failRemove[name] {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		delete(f.containers, name)
		if r.URL.Query().Get("force") == "true" {
			f.events = append(f.events, "remove "+name)
		} else {
			f.events = append(f.events, "stop "+name)
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/networks/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		raw, _ := io.ReadAll(r.Body)
		f.execBodies = append(f.execBodies, string(raw))
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/"):
		f.started++
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *egressDocker) proxies(task string) []*egressContainer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.creates[ProxyName(task)])
}

func (f *egressDocker) running(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.containers[name] != nil
}

func (f *egressDocker) eventLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.events)
}

func newEgressBackend(t *testing.T, f *egressDocker, mods ...func(*DockerConfig)) *DockerBackend {
	t.Helper()
	cfg := DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()}
	for _, m := range mods {
		m(&cfg)
	}
	b := newFakeDockerBackendWithConfig(t, cfg, f)
	b.revisions.boot = testBoot
	return b
}

const (
	testProxySecret = "s3cret-pass"
	testBoot        = "test-boot"
)

func proxySpec(rev uint64, pass string) *EgressSpec {
	return &EgressSpec{
		Revision: rev, Boot: testBoot, Domains: []string{"app.example"},
		Route: &EgressRouteSpec{Mode: EgressModeProxy, ProxyURL: "http://op:" + pass + "@10.9.9.9:3128"},
	}
}

func directSpec(rev uint64, domains ...string) *EgressSpec {
	return &EgressSpec{Revision: rev, Boot: testBoot, Domains: domains, Route: &EgressRouteSpec{Mode: EgressModeDirect}}
}

func runExec(t *testing.T, b *DockerBackend, task string, spec *EgressSpec) (ExecResponse, error) {
	t.Helper()
	req := ExecRequest{Argv: []string{"true"}, Egress: spec}
	if spec == nil {
		req.ScopeDomains = []string{"app.example"}
	}
	if err := ValidateExecRequest(&req); err != nil {
		return ExecResponse{}, err
	}
	return b.Exec(context.Background(), task, req)
}

func mustExec(t *testing.T, b *DockerBackend, task string, spec *EgressSpec) ExecResponse {
	t.Helper()
	res, err := runExec(t, b, task, spec)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func update(t *testing.T, b *DockerBackend, task string, spec *EgressSpec) EgressUpdateResponse {
	t.Helper()
	out, err := b.UpdateEgress(context.Background(), task, spec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEgressSpecValidation(t *testing.T) {
	route := func(mode, u string, exc ...string) *EgressRouteSpec {
		return &EgressRouteSpec{Mode: mode, ProxyURL: u, Exceptions: exc}
	}
	for name, req := range map[string]ExecRequest{
		"revision zero":        {Egress: &EgressSpec{Route: route("direct", "")}},
		"no route":             {Egress: &EgressSpec{Revision: 1}},
		"unknown mode":         {Egress: &EgressSpec{Revision: 1, Route: route("blocked", "")}},
		"direct with url":      {Egress: &EgressSpec{Revision: 1, Route: route("direct", "http://10.0.0.1:1")}},
		"proxy without url":    {Egress: &EgressSpec{Revision: 1, Route: route("proxy", "")}},
		"bad scheme":           {Egress: &EgressSpec{Revision: 1, Route: route("proxy", "ftp://u:"+testProxySecret+"@10.0.0.1:1")}},
		"public exception":     {Egress: &EgressSpec{Revision: 1, Route: route("proxy", "http://10.0.0.1:1", "0.0.0.0/0")}},
		"loopback proxy":       {Egress: &EgressSpec{Revision: 1, Route: route("proxy", "http://u:"+testProxySecret+"@127.0.0.1:8080")}},
		"localhost proxy":      {Egress: &EgressSpec{Revision: 1, Route: route("proxy", "http://localhost:8080")}},
		"metadata proxy":       {Egress: &EgressSpec{Revision: 1, Route: route("proxy", "http://169.254.169.254:80")}},
		"old scope and egress": {ScopeDomains: []string{"a.example"}, Egress: directSpec(1)},
		"bad deny rule":        {Egress: &EgressSpec{Revision: 1, Route: route("direct", ""), DenyRules: []DenyRule{{Kind: "nope", Pattern: "x"}}}},
	} {
		req.Argv = []string{"true"}
		err := ValidateExecRequest(&req)
		if !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: %v, want ErrBadRequest", name, err)
		} else if strings.Contains(err.Error(), testProxySecret) {
			t.Errorf("%s: error quotes the password: %v", name, err)
		}
	}

	spec := &EgressSpec{Revision: 1, ExactDomains: []string{"a.example", "*.b.example", ".c.example"}, Route: route("direct", "", "10.0.0.0/8")}
	req := ExecRequest{Argv: []string{"true"}, Egress: spec}
	if err := ValidateExecRequest(&req); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(req.Egress.ExactDomains, []string{"a.example"}) || req.Egress.Route.Exceptions != nil {
		t.Fatalf("normalized = %+v %+v", req.Egress, req.Egress.Route)
	}
	if len(spec.ExactDomains) != 3 || spec.Route.Exceptions == nil {
		t.Fatal("the caller's spec was modified")
	}
}

func TestExactDomainsInPolicy(t *testing.T) {
	p, err := NewEgressPolicy("t", []string{"suffix.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.ExactDomains = []string{"A.Example.", "*.wild.example", "suffix.example"}
	for host, want := range map[string]bool{
		"a.example": true, "A.EXAMPLE.": true, "b.a.example": false, "example": false,
		"wild.example": false, "x.wild.example": false,
		// A suffix entry on the same name wins.
		"suffix.example": true, "www.suffix.example": true,
	} {
		if got := p.HostInScope(host); got != want {
			t.Errorf("HostInScope(%q) = %v, want %v", host, got, want)
		}
		if got := p.AllowsDomain(host); got != want {
			t.Errorf("AllowsDomain(%q) = %v, want %v", host, got, want)
		}
	}
	if err := p.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: "a.example"}}); err != nil {
		t.Fatal(err)
	}
	if p.HostInScope("a.example") {
		t.Error("a block rule must win over an exact entry")
	}
	// Reload keeps the exact list of the fresh policy.
	panel := &EgressPolicy{Reload: func(context.Context) (*EgressPolicy, error) {
		return &EgressPolicy{ExactDomains: []string{"only.example"}}, nil
	}}
	if !panel.AllowsDomain("only.example") || panel.AllowsDomain("www.only.example") {
		t.Error("refreshed policy lost the exact list")
	}
}

// Runner, older image: the parts it does not know are in variables it ignores
// and the ones it knows are empty.
func TestOldProxyImageDeniesEverything(t *testing.T) {
	for name, spec := range map[string]*EgressSpec{
		"proxy": proxySpec(1, testProxySecret),
		"exact": {Revision: 1, Boot: testBoot, Domains: []string{"app.example"}, ExactDomains: []string{"one.example"}, CIDRs: []string{"10.1.0.0/16"}, Route: &EgressRouteSpec{Mode: "direct"}},
	} {
		f := newEgressDocker()
		b := newEgressBackend(t, f)
		mustExec(t, b, "t1", spec)
		env := f.proxies("t1")[0].Env
		old, err := NewEgressPolicy("t1", ParseCSV(envValue(env, "ARTEX_SCOPE_DOMAINS")), ParseCSV(envValue(env, "ARTEX_SCOPE_CIDRS")), nil)
		if err != nil {
			t.Fatal(err)
		}
		if old.HostInScope("app.example") || old.HostInScope("one.example") || old.HostInScope("10.1.2.3") {
			t.Fatalf("%s: an older image would open the scope: %v", name, env)
		}
		if envValue(env, EnvEgressDomains) != "app.example" {
			t.Fatalf("%s: new variables = %v", name, env)
		}
	}
	// Without proxy and exact domains the environment is the original one.
	f := newEgressDocker()
	mustExec(t, newEgressBackend(t, f), "t1", directSpec(1, "app.example"))
	env := f.proxies("t1")[0].Env
	if envValue(env, "ARTEX_SCOPE_DOMAINS") != "app.example" || hasEnv(env, "ARTEX_EGRESS_DOMAINS") || hasEnv(env, EnvEgressProxyURL) {
		t.Fatalf("direct env = %v", env)
	}
}

// A runner that does not know EgressSpec sees an empty scope and has no update
// route.
func TestOldRunner(t *testing.T) {
	var execScope []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec") {
			var old struct {
				ScopeDomains []string `json:"scope_domains"`
				ScopeCIDRs   []string `json:"scope_cidrs"`
			}
			_ = json.NewDecoder(r.Body).Decode(&old)
			execScope = append(old.ScopeDomains, old.ScopeCIDRs...)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "token")
	if _, err := c.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, Egress: proxySpec(1, "x")}); err != nil {
		t.Fatal(err)
	}
	if len(execScope) != 0 {
		t.Fatalf("old runner got scope %v", execScope)
	}
	_, err := c.UpdateEgress(context.Background(), "t1", directSpec(2))
	if !errors.Is(err, ErrUnsupported) || errors.Is(err, ErrNotFound) {
		t.Fatalf("update on an old runner = %v, want ErrUnsupported and not ErrNotFound", err)
	}
}

func TestRevisions(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	mustExec(t, b, "t1", nil) // no revision seen: the old fields are accepted
	if res := mustExec(t, b, "t1", directSpec(10, "app.example")); res.EgressRevision != 10 {
		t.Fatalf("applied revision = %d", res.EgressRevision)
	}
	stale := func(what string, err error, want uint64) {
		t.Helper()
		var s *StalePolicyError
		if !errors.As(err, &s) || !errors.Is(err, ErrStalePolicy) || s.Revision != want {
			t.Fatalf("%s = %v, want stale with revision %d", what, err, want)
		}
	}
	mustExec(t, b, "t1", directSpec(10, "app.example")) // the same revision is accepted
	_, err := runExec(t, b, "t1", nil)
	stale("old fields after a revision", err, 10)

	if out := update(t, b, "t1", directSpec(20)); out.Outcome != EgressReplaced {
		t.Fatalf("narrowing update = %+v", out)
	}
	creates := len(f.proxies("t1"))
	_, err = runExec(t, b, "t1", directSpec(19, "app.example"))
	stale("exec read before the revocation", err, 20)
	_, err = b.UpdateEgress(context.Background(), "t1", directSpec(19, "app.example"))
	stale("update out of order", err, 20)
	b.cfg.MCPProfiles = map[string]MCPProfile{"m": {Image: "i", Command: "/c", MemoryMiB: 128}}
	_, err = b.MCP(context.Background(), "t1", MCPRequest{Server: "m", Method: "list", TimeoutMS: 1000, Egress: directSpec(19, "app.example")})
	stale("MCP call", err, 20)
	if len(f.proxies("t1")) != creates {
		t.Fatal("a stale request rebuilt the proxy")
	}
	// The revision outlives the containers.
	if err := b.Delete(context.Background(), "t1"); err != nil {
		t.Fatal(err)
	}
	_, err = runExec(t, b, "t1", directSpec(19, "app.example"))
	stale("after delete", err, 20)
}

func TestUpdateEgressOutcomes(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	// Before the first command: recorded, nothing created.
	if out := update(t, b, "t1", directSpec(1, "a.example")); out.Outcome != EgressRecorded {
		t.Fatalf("before the first command = %+v", out)
	}
	if len(f.eventLog()) != 0 {
		t.Fatalf("update touched Docker: %v", f.eventLog())
	}
	mustExec(t, b, "t1", directSpec(1, "a.example", "b.example"))
	mark := len(f.eventLog())
	if out := update(t, b, "t1", directSpec(2, "b.example", "a.example")); out.Outcome != EgressUnchanged {
		t.Fatalf("same policy = %+v", out)
	}
	wider := directSpec(3, "a.example", "b.example", "c.example")
	wider.CIDRs = []string{"198.51.100.0/24"}
	if out := update(t, b, "t1", wider); out.Outcome != EgressWidened {
		t.Fatalf("wider policy = %+v", out)
	}
	if len(f.eventLog()) != mark {
		t.Fatalf("an unchanged or wider policy touched containers: %v", f.eventLog()[mark:])
	}
	narrow := directSpec(4, "a.example", "b.example")
	narrow.DenyRules = []DenyRule{{Kind: "exact_domain", Pattern: "b.example"}}
	if out := update(t, b, "t1", narrow); out.Outcome != EgressReplaced || out.Revision != 4 {
		t.Fatalf("new block rule = %+v", out)
	}
	proxy := ProxyName("t1")
	if got := f.eventLog()[mark:]; !slices.Equal(got, []string{"remove " + proxy, "create " + proxy}) {
		t.Fatalf("events = %v, want the old proxy gone before the new one, and no worker", got)
	}
}

func TestUpdateEgressNeverCreatesAWorker(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	mustExec(t, b, "t1", directSpec(1, "a.example"))
	f.mu.Lock()
	delete(f.containers, "artex-worker-t1")
	f.mu.Unlock()
	b.tasks["t1"].workerID = ""
	update(t, b, "t1", directSpec(2))
	if f.running("artex-worker-t1") {
		t.Fatal("update created a worker")
	}
}

func TestUpdateEgressRemovalAndRebuildFailures(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	mustExec(t, b, "t1", directSpec(1, "a.example"))
	id := b.tasks["t1"].proxyID
	f.failRemove[ProxyName("t1")] = true
	_, err := b.UpdateEgress(context.Background(), "t1", directSpec(2))
	if !errors.Is(err, ErrEgressOpen) || b.tasks["t1"].proxyID != id {
		t.Fatalf("failed removal = %v, proxy ID %q want %q kept", err, b.tasks["t1"].proxyID, id)
	}
	// A command must not run under the old proxy either.
	if _, err := runExec(t, b, "t1", directSpec(2)); err == nil {
		t.Fatal("exec succeeded with the old proxy still running")
	}
	f.failRemove[ProxyName("t1")] = false
	// The never-list cannot be built: the old proxy is gone all the same.
	f.failNetworks = true
	out := update(t, b, "t1", directSpec(3))
	if out.Outcome != EgressClosed || out.Detail == "" || f.running(ProxyName("t1")) {
		t.Fatalf("failed rebuild = %+v, proxy running %v", out, f.running(ProxyName("t1")))
	}
}

// The update goes on when the caller gives up.
func TestUpdateEgressIgnoresCallerCancellation(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	mustExec(t, b, "t1", directSpec(1, "a.example"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, err := b.UpdateEgress(ctx, "t1", directSpec(2))
	if err != nil || out.Outcome != EgressReplaced {
		t.Fatalf("update = %+v, %v", out, err)
	}
}

func TestProxyCredentialsStayInTheProxyContainer(t *testing.T) {
	var logged strings.Builder
	captureLog(t, &logged)
	f := newEgressDocker()
	b := newEgressBackend(t, f, func(c *DockerConfig) {
		c.MCPProfiles = map[string]MCPProfile{"m": {Image: "i", Command: "/c", MemoryMiB: 128}}
	})
	res := mustExec(t, b, "t1", proxySpec(1, testProxySecret))
	mcp := MCPRequest{Server: "m", Method: "list", TimeoutMS: 1000, Egress: proxySpec(1, testProxySecret)}
	out, err := b.MCP(context.Background(), "t1", mcp)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, b, "t1", proxySpec(1, testProxySecret))
	if n := len(f.proxies("t1")); n != 1 {
		t.Fatalf("exec, MCP, exec created %d proxies, want 1", n)
	}
	proxy := f.proxies("t1")[0]
	if !strings.Contains(envValue(proxy.Env, EnvEgressProxyURL), testProxySecret) {
		t.Fatalf("proxy env = %v", proxy.Env)
	}
	forbidden := envValue(proxy.Env, EnvEgressProxyForbidden)
	if !strings.Contains(forbidden, "172.30.0.0/24") || !strings.Contains(forbidden, "172.31.9.0/24") || strings.Contains(forbidden, "172.17.0.1") {
		t.Fatalf("forbidden proxy networks = %q, want ARTEX subnets and no gateway", forbidden)
	}
	if proxy.ExtraHosts != nil {
		t.Fatalf("extra hosts = %v for a proxy by address", proxy.ExtraHosts)
	}

	seen := map[string]any{"response": res, "mcp response": out, "exec bodies": f.execBodies, "labels": proxy.Labels, "log": logged.String()}
	f.mu.Lock()
	for name, c := range f.containers {
		if name != ProxyName("t1") {
			seen["env of "+name] = c.Env
		}
	}
	f.mu.Unlock()
	// The MCP payload travels base64 encoded in the exec command.
	for _, body := range f.execBodies {
		var spec struct{ Cmd []string }
		_ = json.Unmarshal([]byte(body), &spec)
		if i := slices.Index(spec.Cmd, "--call"); i >= 0 {
			raw, err := base64.RawURLEncoding.DecodeString(strings.Join(spec.Cmd[i+1:], ""))
			if err != nil {
				t.Fatal(err)
			}
			seen["mcp payload"] = string(raw)
		}
	}
	if seen["mcp payload"] == nil {
		t.Fatal("no MCP payload captured")
	}
	for what, v := range seen {
		raw, _ := json.Marshal(v)
		if strings.Contains(string(raw), testProxySecret) || strings.Contains(string(raw), "10.9.9.9") {
			t.Errorf("%s holds the proxy address or password: %s", what, raw)
		}
	}

	// A new password replaces the proxy.
	mustExec(t, b, "t1", proxySpec(2, "other-pass"))
	if n := len(f.proxies("t1")); n != 2 {
		t.Fatalf("password change: %d proxy creates, want 2", n)
	}
}

func TestHostGatewayOnlyOnTheProxy(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	spec := proxySpec(1, "p")
	spec.Route.ProxyURL = "socks5://host.docker.internal:1080"
	mustExec(t, b, "t1", spec)
	if got := f.proxies("t1")[0].ExtraHosts; !slices.Equal(got, []string{"host.docker.internal:host-gateway"}) {
		t.Fatalf("proxy extra hosts = %v", got)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if got := f.containers["artex-worker-t1"].ExtraHosts; got != nil {
		t.Fatalf("worker extra hosts = %v", got)
	}
}

func TestLostIDsAreFoundByLabel(t *testing.T) {
	worker, proxy := "artex-worker-t1", ProxyName("t1")
	setup := func(t *testing.T) (*egressDocker, *DockerBackend) {
		f := newEgressDocker()
		mustExec(t, newEgressBackend(t, f), "t1", directSpec(1, "a.example"))
		return f, newEgressBackend(t, f) // a runner whose recovery failed
	}
	t.Run("kill", func(t *testing.T) {
		f, b := setup(t)
		if err := b.Kill(context.Background(), "t1"); err != nil {
			t.Fatal(err)
		}
		// The adopted worker is stopped by the /proc scan.
		if f.started < 1 {
			t.Fatal("no kill was run")
		}
	})
	t.Run("kill with a lost worker ID", func(t *testing.T) {
		f, b := setup(t)
		seedTask(b, "t1", "", "", "artex-task-t1")
		if err := b.Kill(context.Background(), "t1"); err != nil || f.running(worker) {
			t.Fatalf("Kill = %v, worker running %v", err, f.running(worker))
		}
	})
	t.Run("kill when Docker cannot list", func(t *testing.T) {
		f, b := setup(t)
		f.failList = true
		if err := b.Kill(context.Background(), "t1"); err == nil || errors.Is(err, ErrNotFound) {
			t.Fatalf("Kill = %v, want an error that is not ErrNotFound", err)
		}
	})
	t.Run("delete", func(t *testing.T) {
		f, b := setup(t)
		seedTask(b, "t1", "", "", "artex-task-t1")
		if err := b.Delete(context.Background(), "t1"); err != nil || f.running(worker) || f.running(proxy) {
			t.Fatalf("Delete = %v, events %v", err, f.eventLog())
		}
	})
	t.Run("update", func(t *testing.T) {
		f, b := setup(t)
		if out := update(t, b, "t1", directSpec(2)); out.Outcome != EgressReplaced {
			t.Fatalf("update = %+v, events %v", out, f.eventLog())
		}
	})
	t.Run("foreign container", func(t *testing.T) {
		f, b := setup(t)
		f.containers[proxy].Labels = nil
		seedTask(b, "t1", "", "", "artex-task-t1")
		if _, err := b.UpdateEgress(context.Background(), "t1", directSpec(2)); !errors.Is(err, ErrEgressOpen) {
			t.Fatalf("update = %v, want the egress reported as maybe open", err)
		}
		if !f.running(proxy) {
			t.Fatal("a container without the runner's labels was removed")
		}
	})
}

// A command still being set up when the task is killed does not run, and one
// already past the setup is not started.
func TestKillStopsAWaitingExec(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	mustExec(t, b, "t1", directSpec(1, "a.example"))
	tc := b.tasks["t1"]
	killed := func(before uint64) {
		t.Helper()
		for range 500 {
			b.mu.Lock()
			now := tc.mcpEpoch
			b.mu.Unlock()
			if now != before {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("Kill did not mark the task")
	}
	starts := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.started
	}
	run := func(rev uint64) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := runExec(t, b, "t1", directSpec(rev, "b.example"))
			done <- err
		}()
		return done
	}
	kill := func() chan error {
		done := make(chan error, 1)
		go func() { done <- b.Kill(context.Background(), "t1") }()
		return done
	}

	// The exec holds the lifecycle lock, creating the proxy of a new scope.
	gate, seen := make(chan struct{}), make(chan struct{})
	f.mu.Lock()
	f.createGate, f.createSeen, f.createGateName = gate, seen, ProxyName("t1")
	f.mu.Unlock()
	before, epoch := starts(), tc.mcpEpoch
	exec := run(2)
	<-seen
	stop := kill()
	killed(epoch)
	close(gate)
	if err := <-exec; !errors.Is(err, ErrNotFound) {
		t.Fatalf("exec during setup = %v", err)
	}
	if err := <-stop; err != nil {
		t.Fatal(err)
	}
	if got := starts(); got != before+1 {
		t.Fatalf("%d exec starts, want only the one of Kill", got-before)
	}

	// The same for a command past the lock, about to be started.
	gate, seen = make(chan struct{}), make(chan struct{})
	f.mu.Lock()
	f.execGate, f.execSeen = gate, seen
	f.mu.Unlock()
	before = starts()
	exec = run(2)
	<-seen
	if err := b.Kill(context.Background(), "t1"); err != nil {
		t.Fatal(err)
	}
	close(gate)
	if err := <-exec; !errors.Is(err, ErrNotFound) {
		t.Fatalf("exec past the lock = %v", err)
	}
	if got := starts(); got != before+1 {
		t.Fatalf("%d exec starts, want only the one of Kill", got-before)
	}
}

// The runner's error codes reach the panel as distinct errors.
func TestEgressErrorsOverHTTP(t *testing.T) {
	f := newEgressDocker()
	b := newEgressBackend(t, f)
	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	c := NewClient(srv.URL, "token")
	ctx := context.Background()

	health, err := c.Health(ctx)
	if err != nil || !slices.Equal(health.Features, []string{FeatureEgressSpec, FeatureEgressProxy, FeatureEgressUpdate}) {
		t.Fatalf("health = %v %v", health.Features, err)
	}
	res, err := c.Exec(ctx, "t1", ExecRequest{Argv: []string{"true"}, Egress: directSpec(5, "a.example")})
	if err != nil || res.EgressRevision != 5 {
		t.Fatalf("exec = %+v %v", res, err)
	}
	_, err = c.Exec(ctx, "t1", ExecRequest{Argv: []string{"true"}, Egress: directSpec(4, "a.example")})
	var stale *StalePolicyError
	if !errors.As(err, &stale) || stale.Revision != 5 || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDockerUnavailable) || IsUnavailable(err) {
		t.Fatalf("stale exec = %v", err)
	}
	if _, err := c.UpdateEgress(ctx, "t1", &EgressSpec{Revision: 6}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("no route = %v", err)
	}
	f.failRemove[ProxyName("t1")] = true
	_, err = c.UpdateEgress(ctx, "t1", directSpec(7))
	if !errors.Is(err, ErrEgressOpen) || IsUnavailable(err) {
		t.Fatalf("failed removal = %v", err)
	}
}

// captureLog sends the standard logger to w for the test.
func captureLog(t *testing.T, w io.Writer) {
	t.Helper()
	old := log.Writer()
	log.SetOutput(w)
	t.Cleanup(func() { log.SetOutput(old) })
}

func TestKubeEgress(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.revisions.boot = testBoot
	ctx := context.Background()
	if got := b.Features(); !slices.Equal(got, []string{FeatureEgressSpec, FeatureEgressUpdate}) {
		t.Fatalf("features = %v", got)
	}
	exec := func(spec *EgressSpec) (ExecResponse, error) {
		req := execReq("true")
		req.Egress = spec
		return b.Exec(ctx, "t1", req)
	}
	excepted := directSpec(1, "a.example")
	excepted.Route = &EgressRouteSpec{Mode: EgressModeProxy, ProxyURL: "http://10.0.0.1:1", Exceptions: []string{"10.0.0.0/8"}}
	for _, spec := range []*EgressSpec{proxySpec(1, "p"), excepted} {
		if _, err := exec(spec); !errors.Is(err, ErrUnsupported) || !errors.Is(err, ErrBadRequest) {
			t.Fatalf("proxy route = %v", err)
		}
	}
	if f.count("pods") != 0 {
		t.Fatal("a refused request created pods")
	}

	spec := directSpec(2, "a.example")
	spec.ExactDomains = []string{"one.example"}
	if res, err := exec(spec); err != nil || res.EgressRevision != 2 {
		t.Fatalf("exec = %+v %v", res, err)
	}
	env := envOf(dig(f.pod("artex-p-"+kubeTaskHash("t1")), "spec", "containers", 0))
	if env["ARTEX_SCOPE_DOMAINS"] != "" || env[EnvEgressDomains] != "a.example" || env[EnvEgressExactDomains] != "one.example" {
		t.Fatalf("proxy env = %v", env)
	}

	wider := *spec
	wider.Revision, wider.Domains = 3, []string{"a.example", "b.example"}
	if out, err := b.UpdateEgress(ctx, "t1", &wider); err != nil || out.Outcome != EgressWidened || f.count("pods") != 2 {
		t.Fatalf("wider = %+v %v, pods %d", out, err, f.count("pods"))
	}
	// A revocation deletes the task's pods.
	if out, err := b.UpdateEgress(ctx, "t1", directSpec(4)); err != nil || out.Outcome != EgressClosed || f.count("pods") != 0 {
		t.Fatalf("revoke = %+v %v, pods %d", out, err, f.count("pods"))
	}
	if _, err := exec(spec); !errors.Is(err, ErrStalePolicy) {
		t.Fatalf("old exec = %v", err)
	}
	if out, err := b.UpdateEgress(ctx, "t2", directSpec(1)); err != nil || out.Outcome != EgressRecorded {
		t.Fatalf("unknown task = %+v %v", out, err)
	}

	// Kill on a runner that does not track the task finds its worker.
	if _, err := exec(directSpec(5, "a.example")); err != nil {
		t.Fatal(err)
	}
	fresh := newTestKubeBackend(t, f, srv)
	if err := fresh.Kill(ctx, "t1"); err != nil || f.count("pods") != 1 {
		t.Fatalf("kill = %v, pods %d, want only the proxy left", err, f.count("pods"))
	}
	if err := fresh.Kill(ctx, "none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("kill of an unknown task = %v", err)
	}
}
