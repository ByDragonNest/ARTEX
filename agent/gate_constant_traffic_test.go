package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

const gateTestTaskID = 7

// startGateProxy runs a real recording proxy over a fresh traffic archive.
func startGateProxy(t *testing.T) *traffic.Traffic {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	go func() { _ = tr.Start() }()
	for range 200 {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()
			return tr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("recording proxy did not start")
	return nil
}

// gateTestTarget answers /items with a different body per id and everything
// else with the same refusal.
func gateTestTarget(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/items" {
			fmt.Fprintf(w, `{"id":%q,"owner":%q}`, r.URL.Query().Get("id"), r.URL.Query().Get("id")+r.Header.Get("X-Peer"))
			return
		}
		if location := map[string]string{"/download": "/files/" + r.URL.Query().Get("id"), "/private": "/login"}[r.URL.Path]; location != "" {
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"forbidden"}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fetchAs sends one request through the recording proxy attributed to taskID and
// returns what curl -si would print. header is a name and a value; an empty name
// makes the value the body of a POST.
func fetchAs(t *testing.T, tr *traffic.Traffic, taskID int, rawURL string, header ...string) (head, body string) {
	t.Helper()
	proxy, err := url.Parse(tr.TaskProxyURL(tr.ProxyAddr(), fmt.Sprint(taskID), false))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	method, payload := http.MethodGet, ""
	if len(header) == 2 && header[0] == "" {
		method, payload = http.MethodPost, header[1]
	}
	req, err := http.NewRequest(method, rawURL, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if len(header) == 2 && header[0] != "" {
		req.Header.Set(header[0], header[1])
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("HTTP/1.1 %s\r\n\r\n", resp.Status), string(b)
}

func gateBash(command string) string {
	b, _ := json.Marshal(map[string]string{"command": command})
	return string(b)
}

// runLoop plays one Bash call looping over ids 1..8 whose output carries the
// bodies only, so it cannot be split per request.
func runLoop(t *testing.T, det *gateConstantDetector, tr *traffic.Traffic, taskID int, base, query string) []GateConstantRecord {
	t.Helper()
	det.onToolUse("loop", "Bash", gateBash(`for i in 1 2 3 4 5 6 7 8; do curl -s "`+base+query+`$i"; done`))
	var out strings.Builder
	for i := 1; i <= 8; i++ {
		_, body := fetchAs(t, tr, taskID, base+query+fmt.Sprint(i))
		out.WriteString(body)
	}
	recs, _ := det.onToolResultMulti("loop", out.String(), false)
	return recs
}

func gateHooksFor(tr *traffic.Traffic) GateConstantHooks {
	return GateConstantHooks{Traffic: tr, TaskID: gateTestTaskID}
}

func TestGateConstantWithRealTrafficArchive(t *testing.T) {
	tr := startGateProxy(t)
	srv := gateTestTarget(t)

	for name, query := range map[string]string{"plain": "/items?id=", "after ampersand": "/items?v=1&id="} {
		t.Run("different answer per id "+name, func(t *testing.T) {
			det := newGateConstantDetector(gateHooksFor(tr))
			if recs := runLoop(t, det, tr, gateTestTaskID, srv.URL, query); len(recs) != 0 {
				t.Fatalf("eight different answers must not be a constant gate, got %+v", recs)
			}
		})
	}

	t.Run("identical answer per id", func(t *testing.T) {
		det := newGateConstantDetector(gateHooksFor(tr))
		recs := runLoop(t, det, tr, gateTestTaskID, srv.URL, "/admin?id=")
		if len(recs) != 1 || recs[0].Status != http.StatusForbidden || recs[0].Path != "/admin" {
			t.Fatalf("want one gate on /admin, got %+v", recs)
		}
	})

	t.Run("exchanges of another task", func(t *testing.T) {
		det := newGateConstantDetector(gateHooksFor(tr))
		if recs := runLoop(t, det, tr, gateTestTaskID+1, srv.URL, "/other-task?id="); len(recs) != 0 {
			t.Fatalf("another task's exchanges must be ignored, got %+v", recs)
		}
	})

	// One URL requested eight times: the store holds every answer, whatever the
	// command printed.
	sameURL := func(det *gateConstantDetector, target, flags string) []GateConstantRecord {
		det.onToolUse("same", "Bash", gateBash(`for p in 1 2 3 4 5 6 7 8; do curl `+flags+` -H "X-Peer: $p" "`+target+`"; done`))
		var out strings.Builder
		for i := 1; i <= 8; i++ {
			head, body := fetchAs(t, tr, gateTestTaskID, target, "X-Peer", fmt.Sprint(i))
			switch flags {
			case "-si":
				out.WriteString(head + body + "\n")
			case "-s":
				out.WriteString(body)
			default: // status code only
				out.WriteString(strings.Fields(head)[1] + "\n")
			}
		}
		recs, _ := det.onToolResultMulti("same", out.String(), false)
		return recs
	}

	for _, flags := range []string{"-si", "-s", `-s -o /dev/null -w "%{http_code}\n"`} {
		t.Run("same URL, different answers "+flags, func(t *testing.T) {
			det := newGateConstantDetector(gateHooksFor(tr))
			if recs := sameURL(det, srv.URL+"/items?id=1", flags); len(recs) != 0 {
				t.Fatalf("eight different answers on one URL must not be a constant gate, got %+v", recs)
			}
		})

		t.Run("same URL, identical answers "+flags, func(t *testing.T) {
			det := newGateConstantDetector(gateHooksFor(tr))
			if recs := sameURL(det, srv.URL+"/admin?id=1", flags); len(recs) != 1 {
				t.Fatalf("want one gate, got %+v", recs)
			}
		})
	}

	// A loop variable that never reaches the request does not make it differ.
	t.Run("identical requests in one command", func(t *testing.T) {
		det := newGateConstantDetector(gateHooksFor(tr))
		target := srv.URL + "/admin/health"
		det.onToolUse("retry", "Bash", gateBash(`for i in 1 2 3 4 5 6 7 8; do echo "try $i"; curl -s "`+target+`"; done`))
		var out strings.Builder
		for i := 1; i <= 8; i++ {
			_, body := fetchAs(t, tr, gateTestTaskID, target)
			fmt.Fprintf(&out, "try %d\n%s", i, body)
		}
		if recs, sweep := det.onToolResultMulti("retry", out.String(), false); len(recs) != 0 || sweep {
			t.Fatalf("one request repeated is one input, got %+v sweep=%v", recs, sweep)
		}
	})

	t.Run("identical requests across commands", func(t *testing.T) {
		det := newGateConstantDetector(gateHooksFor(tr))
		target := srv.URL + "/admin/again"
		for i := range 8 {
			id := fmt.Sprintf("again%d", i)
			det.onToolUse(id, "Bash", gateBash(fmt.Sprintf("echo 'attempt %d'; curl -s '%s'", i, target)))
			_, body := fetchAs(t, tr, gateTestTaskID, target)
			if rec, sweep := det.onToolResult(id, body, false); rec != nil || sweep {
				t.Fatalf("one request repeated is one input, got %+v sweep=%v", rec, sweep)
			}
		}
	})

	t.Run("one command with a rotating cookie", func(t *testing.T) {
		det := newGateConstantDetector(gateHooksFor(tr))
		target := srv.URL + "/admin/job"
		for i := range 8 {
			id := fmt.Sprintf("job%d", i)
			det.onToolUse(id, "Bash", gateBash("curl -s -b jar -c jar '"+target+"'"))
			_, body := fetchAs(t, tr, gateTestTaskID, target, "Cookie", fmt.Sprintf("session=%d", i))
			if rec, sweep := det.onToolResult(id, body, false); rec != nil || sweep {
				t.Fatalf("one command repeated is one input, got %+v sweep=%v", rec, sweep)
			}
		}
	})

	t.Run("redirects to a different place per id", func(t *testing.T) {
		det := newGateConstantDetector(gateHooksFor(tr))
		if recs := runLoop(t, det, tr, gateTestTaskID, srv.URL, "/download?id="); len(recs) != 0 {
			t.Fatalf("eight different redirects must not be a constant gate, got %+v", recs)
		}
	})

	t.Run("redirects to one place", func(t *testing.T) {
		det := newGateConstantDetector(gateHooksFor(tr))
		recs := runLoop(t, det, tr, gateTestTaskID, srv.URL, "/private?id=")
		if len(recs) != 1 || recs[0].Status != http.StatusFound {
			t.Fatalf("want one gate on the redirect, got %+v", recs)
		}
	})

	t.Run("different bodies, identical answers", func(t *testing.T) {
		det := newGateConstantDetector(gateHooksFor(tr))
		target := srv.URL + "/admin/order"
		det.onToolUse("body", "Bash", gateBash(`for id in 1 2 3 4 5 6 7 8; do curl -s -d "id=$id" "`+target+`"; done`))
		var out strings.Builder
		for i := 1; i <= 8; i++ {
			_, body := fetchAs(t, tr, gateTestTaskID, target, "", fmt.Sprintf("id=%d", i))
			out.WriteString(body)
		}
		if recs, _ := det.onToolResultMulti("body", out.String(), false); len(recs) != 1 {
			t.Fatalf("want one gate, got %+v", recs)
		}
	})

	t.Run("earlier commands are not reused", func(t *testing.T) {
		det := newGateConstantDetector(gateHooksFor(tr))
		target := srv.URL + "/stale?id=1"
		fetchAs(t, tr, gateTestTaskID, target)
		for i := range 8 {
			// These calls reach the target around the proxy: nothing is recorded.
			id := fmt.Sprintf("stale%d", i)
			det.onToolUse(id, "Bash", gateBash(fmt.Sprintf("curl -s --noproxy '*' -H 'X-Peer: %d' '%s'", i, target)))
			if rec, _ := det.onToolResult(id, `{"owner":"someone"}`, false); rec != nil {
				t.Fatalf("an old exchange was counted for a new command: %+v", rec)
			}
		}
	})
}

// A gate on "/" closes only the hypotheses that name the root of that host.
func TestGateConstantRootRouteMatching(t *testing.T) {
	for text, want := range map[string]bool{
		"Forge headers on https://edge.lab.local/":            true,
		"replay (http://EDGE.lab.local:8443/?debug=1) again":  true,
		"SQL injection on https://edge.lab.local/api/search":  false,
		"sweep the read/write ACL of edge.lab.local":          false,
		"try /admin on edge.lab.local":                        false,
		"probe https://other.lab.local/":                      false,
		"probe https://edge.lab.local without a trailing one": false,
	} {
		if got := routeMatchesText(text, "edge.lab.local", "/"); got != want {
			t.Errorf("routeMatchesText(%q) = %v, want %v", text, got, want)
		}
	}
}
