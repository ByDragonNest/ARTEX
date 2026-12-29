package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/testnet"
	"github.com/Autumn-27/artex/sandbox"
)

var proxyStates = []string{"valid", "down", "invalid"}

// routed is a manager with the global proxy in state, installed as the source
// of the route as NewManager installs it.
func routed(t *testing.T, state string) (*Manager, func() int32) {
	t.Helper()
	proxy, connects := testnet.ConnectProxy(t)
	m := &Manager{globalProxy: map[string]string{"valid": proxy, "down": testnet.DeadProxy, "invalid": testnet.BadProxy}[state]}
	intercept.SetEgressRoute(m.EgressRoute)
	t.Cleanup(func() { intercept.SetEgressRoute(nil) })
	return m, connects.Load
}

func wantRoute(t *testing.T, state string, hits, connects int32, out string) {
	t.Helper()
	if state == "valid" {
		if hits == 0 || connects == 0 {
			t.Fatalf("hits=%d connects=%d, want the target through the proxy: %s", hits, connects, out)
		}
	} else if hits != 0 {
		t.Fatalf("the target was reached with the proxy %s: %s", state, out)
	}
}

// Custom HTTP tools (with and without use_recording_proxy) and the fingerprint
// probe follow the global proxy.
func TestPanelServerToolsFollowTheGlobalProxy(t *testing.T) {
	for _, state := range proxyStates {
		for _, recording := range []bool{false, true} {
			name := "http tool/" + state
			if recording {
				name += "/use_recording_proxy, capture off"
			}
			t.Run(name, func(t *testing.T) {
				m, connects := routed(t, state)
				target, hits := testnet.Target(t)
				spec, _ := json.Marshal(httpExec{URL: target, UseRecordingProxy: recording})
				res, err := (&Server{m: m}).runHTTPTool(context.Background(), "probe", spec, nil, &actool.ToolContext{})
				if err != nil {
					t.Fatal(err)
				}
				wantRoute(t, state, hits.Load(), connects(), res.Flatten())
			})
		}
		t.Run("fingerprint/"+state, func(t *testing.T) {
			m, connects := routed(t, state)
			target, hits := testnet.Target(t)
			ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7", Enabled: func() bool { return false }})
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := (&Server{m: m}).fingerprintTransport("7", nil).RoundTrip(req)
			if resp != nil {
				resp.Body.Close()
			}
			out := ""
			if err != nil {
				out = err.Error()
			}
			wantRoute(t, state, hits.Load(), connects(), out)
		})
	}
}

// A tool's own proxy that cannot be used is an error, never a direct call; a
// banned URL is not handed to a proxy either.
func TestHTTPToolOwnProxyNeverFallsBackToDirect(t *testing.T) {
	target, hits := testnet.Target(t)
	for _, proxy := range []string{"ftp://user:s3cret@127.0.0.1:21", "http://user:s3cret@[bad", testnet.DeadProxy} {
		spec, _ := json.Marshal(httpExec{URL: target, Proxy: proxy})
		res, err := (&Server{m: &Manager{}}).runHTTPTool(context.Background(), "probe", spec, nil, &actool.ToolContext{})
		if err != nil || !res.IsError || strings.Contains(res.Flatten(), "s3cret") {
			t.Fatalf("own proxy %q: err=%v res=%s", proxy, err, res.Flatten())
		}
	}
	proxy, connects := testnet.ConnectProxy(t)
	spec, _ := json.Marshal(httpExec{URL: "http://169.254.169.254/latest/", Proxy: proxy})
	res, err := (&Server{m: &Manager{}}).runHTTPTool(context.Background(), "probe", spec, nil, &actool.ToolContext{})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), intercept.TargetRuleBlocked) {
		t.Fatalf("metadata through the own proxy: err=%v res=%s", err, res.Flatten())
	}
	if hits.Load() != 0 || connects.Load() != 0 {
		t.Fatalf("hits=%d connects=%d, want none", hits.Load(), connects.Load())
	}
}

// What gets a proxy address (Bash outside the sandbox, the browser MCP) never
// gets "" or the unusable value while the setting is invalid.
func TestProxyAddrWithAnInvalidProxyIsAClosedPort(t *testing.T) {
	for _, m := range []*Manager{
		{globalProxy: testnet.BadProxy},
		{globalProxy: "http://proxy.corp:3128", proxyExceptions: []string{"8.8.8.0/24"}},
	} {
		if m.EgressRoute().Mode() != egressroute.ModeBlocked || m.ProxyAddr() != blockedProxyAddr {
			t.Errorf("proxy %q %v: mode=%s addr=%q", m.globalProxy, m.proxyExceptions, m.EgressRoute().Mode(), m.ProxyAddr())
		}
	}
}

// The connection test asks the proxy for an IP and a port other than 443, and
// warns about a proxy that accepts a closed address.
func TestProbeProxyConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	oldHost, oldClosed := proxyTestConnectHost, proxyTestClosedAddr
	proxyTestConnectHost, proxyTestClosedAddr = ln.Addr().String(), testnet.DeadProxy[len("http://"):]
	defer func() { proxyTestConnectHost, proxyTestClosedAddr = oldHost, oldClosed }()

	probe := func(raw string) (bool, string) {
		u, err := egressroute.ParseProxyURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		return probeProxyConnect(t.Context(), u)
	}
	honest, _ := testnet.ConnectProxy(t)
	if ok, warning := probe(honest); !ok || warning != "" {
		t.Errorf("honest proxy: ok=%v warning=%q", ok, warning)
	}
	liar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer liar.Close()
	if ok, warning := probe(liar.URL); !ok || warning == "" {
		t.Errorf("proxy that accepts anything: ok=%v warning=%q", ok, warning)
	}
	if ok, warning := probe(testnet.DeadProxy); ok || warning == "" {
		t.Errorf("proxy down: ok=%v warning=%q", ok, warning)
	}
}

// The exceptions are validated, saved and returned; the browser MCP never
// leaves directly while the proxy setting is unusable.
func TestProxyExceptionsSettingAndBrowserMCP(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	defer func() {
		_ = m.SetGlobalProxy("")
		_ = m.SetProxyExceptions("")
	}()
	s := &Server{m: m}
	put := func(body string) int {
		rec := httptest.NewRecorder()
		s.putSettings(rec, httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body)))
		return rec.Code
	}
	if code := put(`{"global_proxy_exceptions":"10.20.0.0/16\r\n\n192.168.5.0/24"}`); code != 200 {
		t.Fatalf("valid exceptions: %d", code)
	}
	for _, bad := range []string{"0.0.0.0/0", "127.0.0.0/8", "example.com", "8.8.8.0/24"} {
		if code := put(`{"global_proxy_exceptions":"` + bad + `","global_proxy":"http://proxy.corp:3128"}`); code != 400 {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
	if got := s.settingsPayload()["global_proxy_exceptions"]; got != "10.20.0.0/16\n192.168.5.0/24" || m.GlobalProxy() != "" {
		t.Fatalf("exceptions=%q proxy=%q", got, m.GlobalProxy())
	}

	if err := m.pg.SetSetting(settingGlobalProxy, testnet.BadProxy); err != nil {
		t.Fatal(err)
	}
	if err := m.loadGlobalProxy(m.pg); err != nil {
		t.Fatal(err)
	}
	if synced, err := m.syncBrowserMCPProxy(); err != nil {
		t.Fatal(err)
	} else if !synced {
		t.Fatalf("no %q MCP row to sync", browserMCPName)
	}
	args := decodeStrSlice(listMCPByName(t, m.pg, browserMCPName).Args)
	want := []string{"--proxy-server", blockedProxyAddr, "--proxy-bypass", "<-loopback>"}
	if len(args) < len(want) || !slices.Equal(args[len(args)-len(want):], want) {
		t.Fatalf("browser MCP args = %v, want the closed proxy with no bypass", args)
	}
}

// The operator sets a tool's own proxy; an agent may only keep or clear it.
func TestAgentCannotSetAProxy(t *testing.T) {
	stored := json.RawMessage(`{"url":"http://a.example","proxy":"http://p:1"}`)
	for _, c := range []struct {
		kind, stored, exec string
		ok                 bool
	}{
		{"", "", `{"url":"http://a.example"}`, true},
		{"", "", `{"proxy":""}`, true},
		{"", "", `{"proxy":"http://evil:1"}`, false},
		{"", "", `{"Proxy":"http://evil:1"}`, false},
		{"http", string(stored), `{"proxy":"http://p:1"}`, true},
		{"http", string(stored), `{"url":"http://a.example"}`, true},
		{"http", string(stored), `{"proxy":"http://evil:1"}`, false},
		{"http", string(stored), `{"proxy":"http://p:1","PROXY":"http://evil:1"}`, false},
		{"command", string(stored), `{"proxy":"http://p:1"}`, false},
	} {
		err := refuseToolProxyChange(c.kind, json.RawMessage(c.stored), json.RawMessage(c.exec))
		if (err == nil) != c.ok {
			t.Errorf("%s %s: %v", c.kind, c.exec, err)
		}
	}
	for _, m := range []*db.MCPServer{
		{Env: json.RawMessage(`{"HTTPS_PROXY":"http://evil:1"}`)},
		{Env: json.RawMessage(`{"npm_config_proxy":"http://evil:1"}`)},
		{Args: json.RawMessage(`["x","--proxy-server","http://evil:1"]`)},
		{Args: json.RawMessage(`["x","--proxy=http://evil:1"]`)},
	} {
		if err := (&Server{}).refuseMCPProxyChange(m); err == nil {
			t.Errorf("%s %s accepted", m.Env, m.Args)
		}
	}
	if err := (&Server{}).refuseMCPProxyChange(&db.MCPServer{Args: json.RawMessage(`["x","--port","1"]`)}); err != nil {
		t.Error(err)
	}
}

// Panel tools go through a SOCKS5 or an https global proxy. The certificate of
// an https proxy is not verified (egressroute), so a self-signed one carries them.
func TestPanelToolsWithSOCKSAndHTTPSProxies(t *testing.T) {
	socks, asked := testnet.SOCKSProxy(t)
	secure, connects := testnet.TLSConnectProxy(t)
	for _, c := range []struct {
		proxy string
		asked *atomic.Int32
	}{{socks, asked}, {secure, connects}} {
		proxy := c.proxy
		m := &Manager{globalProxy: proxy}
		intercept.SetEgressRoute(m.EgressRoute)
		t.Cleanup(func() { intercept.SetEgressRoute(nil) })
		target, hits := testnet.Target(t)
		spec, _ := json.Marshal(httpExec{URL: target})
		res, err := (&Server{m: m}).runHTTPTool(context.Background(), "probe", spec, nil, &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError || hits.Load() == 0 || c.asked.Load() == 0 {
			t.Fatalf("%s: hits=%d asked=%d: %s", proxy, hits.Load(), c.asked.Load(), res.Flatten())
		}
	}
}

// Closing a Manager never turns the route direct, and leaves another's alone.
func TestManagerCloseKeepsTheRoute(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer intercept.SetEgressRoute(nil)
	m.mu.Lock()
	m.globalProxy = testnet.DeadProxy
	m.mu.Unlock()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if got := intercept.EgressRoute().Mode(); got != egressroute.ModeProxy {
		t.Fatalf("route after Close = %s", got)
	}

	other := &Manager{globalProxy: testnet.BadProxy}
	intercept.SetEgressRoute(other.EgressRoute)
	second, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	intercept.SetEgressRoute(other.EgressRoute)
	_ = second.Close()
	if got := intercept.EgressRoute().Mode(); got != egressroute.ModeBlocked {
		t.Fatalf("another route after Close = %s", got)
	}
}

// A change of the route stops what keeps the old one.
func TestRouteChangeRunsTheStopHook(t *testing.T) {
	m := &Manager{}
	stopped := 0
	m.OnEgressRouteChange(func() { stopped++ })
	m.stopOnRouteChange()
	if stopped != 1 {
		t.Fatalf("stopped %d times", stopped)
	}
}

// A range that is banned as a whole is not shown as reachable.
func TestPanelReachesSkipsBannedRanges(t *testing.T) {
	linkLocal := netip.MustParsePrefix("169.254.0.0/16")
	v := egressView{panel: &sandbox.EgressPolicy{CIDRs: []netip.Prefix{linkLocal}, Never: intercept.PanelNever()}}
	if v.panelReaches(true, linkLocal.String()) {
		t.Fatal("a banned range is reported reachable")
	}
}
