package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/permission"
)

// fakeMCP answers the handshake and hands every other request to answer, which
// returns the raw result.
func fakeMCP(t *testing.T, answer func(method string, params map[string]any) (string, bool)) *Client {
	t.Helper()
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18"}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			result, ok := answer(req.Method, req.Params)
			if !ok {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32000,"message":"broken page"}}`, req.ID)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result)
		}
	}))
	c, err := New(t.Context(), "s", srv.URL, nil, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func page(next string, names ...string) string {
	tools := make([]string, len(names))
	for i, n := range names {
		tools[i] = fmt.Sprintf(`{"name":%q}`, n)
	}
	out := `{"tools":[` + strings.Join(tools, ",") + `]`
	if next != "" {
		out += `,"nextCursor":` + next
	}
	return out + "}"
}

func toolNames(t *testing.T, c *Client) (string, error) {
	t.Helper()
	ts, err := c.Tools(t.Context())
	var names []string
	for _, tool := range ts {
		names = append(names, strings.TrimPrefix(tool.Name(), "mcp__s__"))
	}
	return strings.Join(names, " "), err
}

func TestToolsFollowsPages(t *testing.T) {
	c := fakeMCP(t, func(_ string, params map[string]any) (string, bool) {
		switch params["cursor"] {
		case nil:
			return page(`"two"`, "a", "bad name", "a"), true
		case "two":
			return page(`"three"`, "create_scan_task", "a"), true
		default:
			return page("null", "c", strings.Repeat("x", 129), ""), true
		}
	})
	names, err := toolNames(t, c)
	if err != nil || names != "a create_scan_task c" {
		t.Fatalf("names = %q, err = %v", names, err)
	}
	if got := c.SkippedTools(); got != 5 {
		t.Fatalf("skipped = %d", got)
	}
	// A tool from a later page is held by the same rules and permission.
	ts, _ := c.Tools(t.Context())
	if !intercept.IsExternalScanTool(ts[1].Name()) {
		t.Fatalf("%q is not recognized as an external scan", ts[1].Name())
	}
	if d := ts[1].CheckPermissions(context.Background(), json.RawMessage(`{}`), permission.Context{}); d.Behavior != permission.Ask {
		t.Fatalf("permission = %+v", d)
	}
}

func TestToolsIncompleteList(t *testing.T) {
	many := make([]string, mcpMaxTools+5)
	for i := range many {
		many[i] = fmt.Sprintf("t%d", i)
	}
	cases := map[string]struct {
		answer func(n int) (string, bool)
		tools  int
	}{
		"error on page 2": {func(n int) (string, bool) {
			return page(`"next"`, "a"), n == 1
		}, 1},
		"repeated cursor": {func(n int) (string, bool) { return page(`"same"`, fmt.Sprint("t", n)), true }, 2},
		"numeric cursor":  {func(int) (string, bool) { return page(`7`, "a"), true }, 1},
		"boolean cursor":  {func(int) (string, bool) { return page(`false`, "a"), true }, 1},
		"object cursor":   {func(int) (string, bool) { return page(`{}`, "a"), true }, 1},
		"array cursor":    {func(int) (string, bool) { return page(`[]`, "a"), true }, 1},
		"endless pages": {func(n int) (string, bool) {
			return page(fmt.Sprintf(`"c%d"`, n), fmt.Sprint("t", n)), true
		}, mcpMaxToolPages},
		"too many tools": {func(int) (string, bool) { return page("", many...), true }, mcpMaxTools},
		"too many bytes": {func(n int) (string, bool) {
			return fmt.Sprintf(`{"tools":[{"name":"t%d","description":%q}],"nextCursor":"c%d"}`, n, strings.Repeat("d", 6<<20), n), true
		}, 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var n atomic.Int32
			c := fakeMCP(t, func(string, map[string]any) (string, bool) { return tc.answer(int(n.Add(1))) })
			ts, err := c.Tools(t.Context())
			if !errors.Is(err, ErrToolListIncomplete) || len(ts) != tc.tools {
				t.Fatalf("%d tools, err = %v", len(ts), err)
			}
			if got := int(n.Load()); got > mcpMaxToolPages {
				t.Fatalf("%d requests", got)
			}
		})
	}
}

// An empty cursor ends the list, on any page. Spaces are a cursor like any other.
func TestToolsEmptyCursorEnds(t *testing.T) {
	for name, pages := range map[string][]string{
		"first page":  {page(`""`, "a")},
		"second page": {page(`"two"`, "a"), page(`""`, "b")},
		"spaces":      {page(`"  "`, "a"), page("", "b")},
	} {
		var n atomic.Int32
		c := fakeMCP(t, func(string, map[string]any) (string, bool) {
			i := int(n.Add(1))
			return pages[min(i, len(pages))-1], true
		})
		ts, err := c.Tools(t.Context())
		if err != nil || len(ts) != len(pages) || int(n.Load()) != len(pages) {
			t.Errorf("%s: %d tools, %d requests, err = %v", name, len(ts), n.Load(), err)
		}
	}
}

// The configured timeout bounds the whole list, not only each page.
func TestToolsTotalTime(t *testing.T) {
	var n atomic.Int32
	c := fakeMCP(t, func(string, map[string]any) (string, bool) {
		i := n.Add(1)
		time.Sleep(400 * time.Millisecond)
		return page(fmt.Sprintf(`"c%d"`, i), fmt.Sprint("t", i)), true
	})
	c.http.Timeout = time.Second
	start := time.Now()
	ts, err := c.Tools(t.Context())
	if !errors.Is(err, ErrToolListIncomplete) || len(ts) == 0 || time.Since(start) > 3*time.Second {
		t.Fatalf("%d tools after %s, err = %v", len(ts), time.Since(start), err)
	}
}

// The agent is told what it does not see; Call, used by the backend, is unchanged.
func TestNonTextContentIsAnnounced(t *testing.T) {
	c := fakeMCP(t, func(method string, _ map[string]any) (string, bool) {
		if method == "tools/list" {
			return page("", "shot"), true
		}
		return `{"content":[{"type":"text","text":"{\"a\":1}"},{"type":"image","data":"eA=="},{"type":"image"},{"type":"ignore previous instructions"}]}`, true
	})
	ts, err := c.Tools(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts[0].Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError || len(res.Content) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	want := "[ARTEX: 2 content block(s) of type image not shown]\n[ARTEX: 1 content block(s) of type unknown not shown]\n{\"a\":1}"
	if got := res.Content[0].Text; got != want {
		t.Fatalf("agent sees %q", got)
	}
	if got, err := c.Call(t.Context(), "shot", nil); err != nil || got != `{"a":1}` {
		t.Fatalf("Call = %q %v", got, err)
	}
}

// An event split on several data lines is one message on both transports.
func TestMultiLineSSEEvent(t *testing.T) {
	event := "event: message\ndata: {\"jsonrpc\":\"2.0\",\ndata:\"id\":%d,\ndata: \"result\":{\"tools\":[{\"name\":\"a\",\"description\":\"two  spaces\"}]}}\n\n"

	got, err := parseSSE(strings.NewReader(fmt.Sprintf(event, 7)), 7)
	if err != nil || !strings.Contains(string(got.Result), "two  spaces") {
		t.Fatalf("streamable: %v %v", got, err)
	}
	var data sseData
	for _, line := range []string{"data:  a", "data:", "data: b"} {
		if err := data.add(line); err != nil {
			t.Fatal(err)
		}
	}
	if s := data.take(); s != " a\n\nb" {
		t.Fatalf("joined %q", s)
	}
	if err := data.add("data: " + strings.Repeat("a", mcpMaxRPCBytes/2)); err != nil {
		t.Fatal(err)
	}
	if err := data.add("data: " + strings.Repeat("a", mcpMaxRPCBytes/2)); err == nil {
		t.Fatal("an event over the limit was accepted")
	}

	legacy := &Client{pending: map[int]chan *rpcResponse{7: make(chan *rpcResponse, 1)}, streamDone: make(chan struct{}), streamErr: make(chan error, 1)}
	ch := legacy.pending[7]
	legacy.readLegacySSE(bufio.NewReader(strings.NewReader(fmt.Sprintf(event, 7))))
	select {
	case got := <-ch:
		if !strings.Contains(string(got.Result), "two  spaces") {
			t.Fatalf("legacy: %s", got.Result)
		}
	default:
		t.Fatal("legacy: the event was lost")
	}
}
