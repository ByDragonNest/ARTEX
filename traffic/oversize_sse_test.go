package traffic

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An event stream is evidence only when its recorded events are all of it.
func TestEventStreamCoverage(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	release := make(chan struct{})
	page := "<html>secret page</html>\n"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		send := func(s string) {
			_, _ = io.WriteString(w, s)
			w.(http.Flusher).Flush()
		}
		switch r.URL.Path {
		case "/page":
			send(page)
		case "/big-page":
			send(strings.Repeat("x", 1<<20))
		case "/mixed":
			send("data: ok\n\n<html>secret page</html>\n\n")
		case "/comment":
			send(": " + page + "\ndata: ok\n\n")
		case "/good", "/upload":
			send(": ping\n\nretry: 10\nid: 1\nevent: greet\ndata: hello\n\n")
			send(":\n\ndata: bye\n\n")
		case "/live":
			send("data: first\n\n")
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "/empty":
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	client := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "7", false))
	get := func(method, path string, body []byte) string {
		req, _ := http.NewRequest(method, localhostURL(srv.URL)+path, bytes.NewReader(body))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	evidence := func(e storedExchange) bool {
		t.Helper()
		ok, err := tr.ExchangeExistsForTask(t.Context(), 7, e.id)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	for path, length := range map[string]int{"/page": len(page), "/big-page": 1 << 20, "/mixed": 36, "/comment": 0} {
		sent := get("GET", path, nil)
		e := lastExchange(t, tr, path)
		if e.incomplete != 1 || e.respLen != len(sent) || length != 0 && len(sent) != length || e.respStored != min(len(sent), fingerprintRecordBodyLimit) || evidence(e) {
			t.Errorf("%s: %+v, client got %d bytes, evidence=%v", path, e, len(sent), evidence(e))
		}
	}

	sent := get("GET", "/good", nil)
	e := lastExchange(t, tr, "/good")
	if e.incomplete != 0 || e.wireErr != "" || e.respLen != len(sent) || e.respStored != 0 || !evidence(e) {
		t.Errorf("/good: %+v, client got %d bytes", e, len(sent))
	}
	get("GET", "/empty", nil)
	if e := lastExchange(t, tr, "/empty"); e.respLen != 0 {
		t.Errorf("/empty: %+v", e)
	}

	// A large upload answered by a good stream is still cut.
	get("POST", "/upload", make([]byte, 6<<20))
	e = lastExchange(t, tr, "/upload")
	if e.incomplete != 1 || e.reqLen != 6<<20 || e.reqStored != fingerprintRecordBodyLimit || evidence(e) {
		t.Errorf("/upload: %+v", e)
	}

	// Events arrive as they are sent, and an open stream proves nothing yet.
	req, _ := http.NewRequest("GET", localhostURL(srv.URL)+"/live", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	line := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(resp.Body).ReadString('\n')
		line <- s
	}()
	select {
	case s := <-line:
		if s != "data: first\n" {
			t.Fatalf("first line %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the event was held back")
	}
	if e := lastExchange(t, tr, "/live"); e.incomplete != 1 || evidence(e) {
		t.Errorf("open stream: %+v", e)
	}
	// The client goes away: the stream did not end.
	resp.Body.Close()
}

// Revoking or adding a rule closes every tunnel at once, whatever the index is
// doing, and their ends are still written.
func TestTunnelsCloseWhileTheIndexIsBusy(t *testing.T) {
	tr, _, proxyURL := startProxy(t)
	addr, name := localTLS(t)
	tr.SetPassthroughExceptions(exceptAll(time.Time{}))
	var conns []net.Conn
	for range 3 {
		c, tunneled := connect(t, tr, proxyURL, "7", addr)
		if !tunneled {
			t.Fatal("not tunneled")
		}
		conns = append(conns, c)
	}
	time.Sleep(1100 * time.Millisecond)
	stage, err := tr.StageDeleteHostsExact([]string{"gone.test"}) // holds the index
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	tr.ClosePassthroughExceptions("7", name)
	for _, c := range conns {
		_ = c.SetReadDeadline(start.Add(time.Second))
		_, err := c.Read(make([]byte, 1))
		var ne net.Error
		if err == nil || errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("tunnel still open after %v: %v", time.Since(start), err)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("closing took %v", d)
	}
	time.Sleep(6 * time.Second) // longer than the index's busy timeout
	_ = stage.Rollback()
	waitFor(t, "the end of the window", func() bool {
		ws, err := tr.PassthroughWindows("7", 10)
		return err == nil && len(ws) == 1 && ws[0].EndsAt > ws[0].StartedAt
	})
}

// A tunnel still open at shutdown gets its end written.
func TestShutdownWritesTunnelEnds(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w, err := tr.insertWindow(passKey{"a.test", "7"}, passthroughException)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`UPDATE passthrough_windows SET started_at = started_at - 10, ends_at = started_at - 10`); err != nil {
		t.Fatal(err)
	}
	// Closed already, so that its ClientDisconnected is not going to run.
	conn, _ := net.Pipe()
	_ = conn.Close()
	tr.tunnels.Store("x", &tunnel{window: w.id, conn: conn})
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	ws, err := tr.PassthroughWindows("7", 10)
	if err != nil || len(ws) != 1 || ws[0].EndsAt <= ws[0].StartedAt || !strings.HasPrefix(ws[0].Host, "a.") {
		t.Fatalf("windows %+v %v", ws, err)
	}
}
