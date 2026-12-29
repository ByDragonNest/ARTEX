package server

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/testnet"
)

func TestPassthroughExceptionAPI(t *testing.T) {
	g := newGateServerWithProxy(t, "127.0.0.1:0")
	task := g.newTask(t, db.TaskCreateOptions{})
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	path := "/api/tasks/" + task.ID + "/passthrough-exceptions"

	for _, body := range []string{
		`{"host":"*.example.test","reason":"r"}`, `{"host":"example.test:443","reason":"r"}`,
		`{"host":"https://example.test","reason":"r"}`, `{"host":"","reason":"r"}`,
		`{"host":"example.test","reason":" "}`, `{"host":"example.test","reason":"r","expires_at":"2000-01-01T00:00:00Z"}`,
	} {
		if code, out := g.do(t, "POST", path, body); code != 400 {
			t.Errorf("%s: %d %v, want 400", body, code, out)
		}
	}
	code, out := g.do(t, "POST", path, `{"host":"Example.TEST.","reason":"breaks under interception"}`)
	if code != 200 || out["host"] != "example.test" || out["created_by"] != "ARTEX" || out["expires_at"] != nil {
		t.Fatalf("create: %d %v", code, out)
	}
	eid := strconv.Itoa(int(out["id"].(float64)))
	if code, out := g.do(t, "POST", path, `{"host":"example.test","reason":"again"}`); code != 409 {
		t.Fatalf("duplicate: %d %v", code, out)
	}
	// The recorder's lookup: this host of this task and nothing else.
	for _, c := range []struct {
		task, host string
		want       bool
	}{{task.ID, "example.test", true}, {task.ID, "a.example.test", false}, {"999999999", "example.test", false}, {"retest-1", "example.test", false}} {
		if ok, _, err := g.m.passthroughException(c.task, c.host); err != nil || ok != c.want {
			t.Errorf("exception(%s, %s) = %v, %v; want %v", c.task, c.host, ok, err, c.want)
		}
	}
	// An exception widens nothing: the task scope gains no row.
	var scope int
	if err := g.m.pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, id).Scan(&scope); err != nil || scope != 0 {
		t.Fatalf("task scope has %d rows (%v)", scope, err)
	}

	if code, out := g.do(t, "GET", path, ""); code != 200 || out["note"] != passthroughRetestNote {
		t.Fatalf("list: %d %v, want the retest note", code, out)
	}
	code, out = g.do(t, "DELETE", path+"/"+eid, "")
	if code != 200 || out["revoked_by"] != "ARTEX" || out["revoked_at"] == nil {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if ok, _, err := g.m.passthroughException(task.ID, "example.test"); err != nil || ok {
		t.Fatalf("revoked exception still in force: %v %v", ok, err)
	}
	if code, out := g.do(t, "GET", path, ""); code != 200 || len(out["exceptions"].([]any)) != 1 {
		t.Fatalf("list: %d %v, want the revoked one kept", code, out)
	}
	for _, p := range []string{"/api/tasks/" + task.ID + "/passthrough-windows", "/api/traffic/passthrough-windows"} {
		if code, out := g.do(t, "GET", p, ""); code != 200 || out["windows"] == nil {
			t.Errorf("%s: %d %v", p, code, out)
		}
	}

	// Without a panel session nothing is created, over HTTP or on the handler.
	for _, h := range []http.Handler{g.s.Handler(), http.HandlerFunc(g.s.createPassthroughException)} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", path, strings.NewReader(`{"host":"x.test","reason":"r"}`)))
		if rec.Code != 401 {
			t.Errorf("no session: %d, want 401", rec.Code)
		}
	}
}

// Only the panel writes exceptions: no agent tool, MCP command or chat bot. In
// server, where the platform tools live, only the HTTP handlers and their
// routes name the write.
func TestPassthroughExceptionsAreNotATool(t *testing.T) {
	served, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range served {
		if strings.HasSuffix(path, "_test.go") || path == "passthrough_exceptions.go" || path == "server.go" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"passthrough-exceptions", "CreatePassthroughException", "createPassthroughException", "traffic_passthrough"} {
			if strings.Contains(string(data), name) {
				t.Errorf("%s mentions %s", path, name)
			}
		}
	}
	for _, dir := range []string{"../agent", "../cmd", "../chatbridge", "../intercept", "../mcphttp"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, name := range []string{"passthrough-exceptions", "PassthroughException", "traffic_passthrough"} {
				if strings.Contains(string(data), name) {
					t.Errorf("%s mentions %s", path, name)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// Revoking through the API closes the tunnel the exception holds open.
func TestPassthroughRevokeClosesTheTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	g := newGateServerWithProxy(t, addr)
	testnet.WaitListening(t, addr)
	task := g.newTask(t, db.TaskCreateOptions{})
	path := "/api/tasks/" + task.ID + "/passthrough-exceptions"
	// A documentation address reached through a stand-in global proxy, so that
	// no ban on loopback targets is in the way.
	upstream, connects := testnet.ConnectProxy(t)
	route, err := egressroute.New(upstream, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.m.traffic.SetEgressRoute(route)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	host := "localhost"
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	code, out := g.do(t, "POST", path, `{"host":"`+host+`","reason":"r"}`)
	if code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	pu, _ := url.Parse(g.m.traffic.TaskProxyURL("http://"+addr, task.ID, false))
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	password, _ := pu.User.Password()
	basic := base64.StdEncoding.EncodeToString([]byte(pu.User.Username() + ":" + password))
	_, _ = fmt.Fprintf(conn, "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nProxy-Authorization: Basic %s\r\n\r\n", host, port, host, port, basic)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v (global proxy connects %d)", resp, err, connects.Load())
	}
	ws, err := g.m.traffic.PassthroughWindows(task.ID, 10)
	if err != nil || len(ws) != 1 || ws[0].EndsAt != 0 {
		t.Fatalf("no open tunnel: %+v %v", ws, err)
	}
	if code, out := g.do(t, "DELETE", path+"/"+strconv.Itoa(int(out["id"].(float64))), ""); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = br.ReadByte()
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("the tunnel is still open after the revocation: %v", err)
	}
}

// A stuck database does not hold the recorder's lookup.
func TestPassthroughLookupTimesOut(t *testing.T) {
	g := newGateServer(t)
	tx, err := g.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`LOCK TABLE traffic_passthrough_exceptions IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := g.m.passthroughException("1", "example.test")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error from a lookup that could not read")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the lookup is still waiting")
	}
}
