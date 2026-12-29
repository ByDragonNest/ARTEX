package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/traffic"
)

// Each way a request leaves a run records it for the task the server knows
// (D-21). WebFetch, the http custom tools, RawHTTP/RaceHTTP and Bash all take
// the owner from TrafficTaskID; a sandbox takes it from SandboxRunInfo.
func TestTrafficOwnerComesFromTheServerContext(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	SetSandboxRecordingProxy(tr.ProxyAddr(), tr.PinUpstream)
	SetRecordingProxyTaskURL(tr.TaskProxyURL)
	t.Cleanup(func() { SetSandboxRecordingProxy("", nil) })

	base := context.Background()
	chat := WithRunInfo(base, RunInfo{SessionID: "conv-9"})
	for name, c := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"task run":              {WithRunInfo(base, RunInfo{TaskID: 7}), "7"},
		"retest, sandbox off":   {WithTrafficTask(chat, "retest-9"), "retest-9"},
		"retest, sandbox":       {WithSandboxRunInfo(chat, SandboxRunInfo{TaskID: "retest-9"}), "retest-9"},
		"chat of one trigger":   {WithTrafficTask(chat, "7"), "7"},
		"task run is not moved": {WithTrafficTask(WithRunInfo(base, RunInfo{TaskID: 7}), "8"), "7"},
		"operator chat":         {chat, ""},
	} {
		if got := wireTaskID(c.ctx); got != c.want {
			t.Errorf("%s: wire and HTTP tools record %q, want %q", name, got, c.want)
		}
		// Bash, sandbox off.
		var proxy string
		for _, kv := range proxyEnvForOwner(tr.ProxyAddr(), "ca.pem", TrafficTaskID(c.ctx)) {
			if v, ok := strings.CutPrefix(kv, "HTTP_PROXY="); ok {
				proxy = v
			}
		}
		u, err := url.Parse(proxy)
		if err != nil || u.User == nil {
			t.Fatalf("%s: proxy %q %v", name, proxy, err)
		}
		pass, _ := u.User.Password()
		got, _, signed := strings.Cut(pass, ".")
		if !signed {
			got = "" // the pace marker alone
		}
		if c.want != "" && got != c.want || c.want == "" && got != "" {
			t.Errorf("%s: Bash records %q, want %q", name, got, c.want)
		}
	}
}

// End to end into the store: what WebFetch (sandbox off and on) and a command
// using the Bash proxy variables send is archived under the run's task.
func TestTrafficArchivesTheRunsTask(t *testing.T) {
	pinNoiseOff(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	go func() { _ = tr.Start() }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	SetSandboxRecordingProxy(tr.ProxyAddr(), tr.PinUpstream)
	SetRecordingProxyTaskURL(tr.TaskProxyURL)
	t.Cleanup(func() { SetSandboxRecordingProxy("", nil) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	t.Cleanup(srv.Close)

	owner := func(t *testing.T, path string) string {
		t.Helper()
		var got string
		var err error
		for range 100 {
			if err = tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE url=?`, srv.URL+path).Scan(&got); err == nil {
				return got
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no exchange for %s: %v", path, err)
		return ""
	}
	t.Run("bash", func(t *testing.T) {
		var proxy string
		for _, kv := range proxyEnvForOwner(tr.ProxyAddr(), "ca.pem", "7") {
			if v, ok := strings.CutPrefix(kv, "HTTP_PROXY="); ok {
				proxy = v
			}
		}
		u, err := url.Parse(proxy)
		if err != nil {
			t.Fatal(err)
		}
		res, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}).Get(srv.URL + "/bash")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if got := owner(t, "/bash"); got != "7" {
			t.Errorf("Bash archived under %q, want 7", got)
		}
	})
	t.Run("webfetch, sandbox off", func(t *testing.T) {
		ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7})
		tools := withWebFetch(ctx, nil, tr.ProxyAddr(), tr.CACertPath())
		res, err := tools[0].Call(ctx, json.RawMessage(fetchInputJSON(srv.URL+"/off")), &actool.ToolContext{})
		if err != nil || res.IsError {
			t.Fatalf("WebFetch: %v %s", err, res.Flatten())
		}
		if got := owner(t, "/off"); got != "7" {
			t.Errorf("WebFetch archived under %q, want 7", got)
		}
	})
	t.Run("webfetch, sandbox on", func(t *testing.T) {
		requireSandboxForTest(t)
		ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"127.0.0.1/32"}})
		tools := withWebFetch(ctx, nil, tr.ProxyAddr(), tr.CACertPath())
		res, err := tools[0].Call(ctx, json.RawMessage(fetchInputJSON(srv.URL+"/on")), &actool.ToolContext{})
		if err != nil || res.IsError {
			t.Fatalf("WebFetch: %v %s", err, res.Flatten())
		}
		if got := owner(t, "/on"); got != "7" {
			t.Errorf("sandboxed WebFetch archived under %q, want 7", got)
		}
	})
}
