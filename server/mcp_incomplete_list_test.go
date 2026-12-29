package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/mcphttp"
	actool "github.com/Autumn-27/norma/tool"
)

type listingMCP struct {
	tools []actool.CoreTool
	err   error
}

func (l listingMCP) Tools(context.Context) ([]actool.CoreTool, error) { return l.tools, l.err }
func (listingMCP) Close() error                                       { return nil }

// An incomplete list serves the run, is noted in the health and never replaces
// the cached one.
func TestIncompleteMCPListKeepsCache(t *testing.T) {
	tool := actool.Build(actool.Spec{Name: "mcp__s__a"})
	m := &db.MCPServer{ID: 1, Name: "s", Tools: []string{"mcp__s__a", "mcp__s__b"}}
	for _, tc := range []struct {
		err             error
		tools           int
		used, saved, ok bool
	}{
		{nil, 1, true, true, true},
		{fmt.Errorf("%w: page 2", mcphttp.ErrToolListIncomplete), 1, true, false, true},
		{errors.New("no answer"), 0, false, false, false},
	} {
		saved, healthy := false, false
		cl := listingMCP{err: tc.err}
		if tc.tools > 0 {
			cl.tools = []actool.CoreTool{tool}
		}
		ts, used := listMCPTools(context.Background(), cl, m,
			func(_ int64, ok bool, _ string) error { healthy = ok; return nil },
			func(int64, []db.MCPTool) error { saved = true; return nil }, false)
		if used != tc.used || len(ts) != tc.tools || saved != tc.saved || healthy != tc.ok {
			t.Errorf("err %v: used=%v tools=%d saved=%v healthy=%v", tc.err, used, len(ts), saved, healthy)
		}
	}
}

// The panel's discovery keeps the cache on an incomplete list and says the
// server works. A tool that leaves a complete list takes no block rule with it.
func TestMCPDiscoveryIncompleteAndBlockRules(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	s, _, _ := bridgeCommandServer(t)
	pg := s.m.PG()
	var page atomic.Value // the result of tools/list
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		result := `{"protocolVersion":"2025-06-18"}`
		switch req.Method {
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			result = page.Load().(string)
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result)
	}))
	defer srv.Close()

	name := fmt.Sprintf("x%d", time.Now().UnixNano())
	m := &db.MCPServer{Name: name, Transport: "http", URL: srv.URL, Enabled: true}
	id, err := pg.SaveMCP(m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })
	deleteTool := "mcp__" + name + "__delete"
	rule, err := pg.CreateInterceptRule("block "+deleteTool, "tool_name", "string", deleteTool, "deny", "", 1000000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteInterceptRule(rule.ID); s.m.interceptor.Invalidate() })
	// Rules look at the tools on the gate's list: MCP tools arrive through
	// ExecuteExtraTool, and a directly visible one is listed by name.
	prior, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.interceptor.SetEnabledTools(prior) })
	if err := s.m.interceptor.SetEnabledTools([]string{"ExecuteExtraTool", deleteTool}); err != nil {
		t.Fatal(err)
	}
	s.m.interceptor.Invalidate()

	current := func() *db.MCPServer {
		t.Helper()
		all, err := pg.ListMCP()
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range all {
			if row.ID == id {
				return row
			}
		}
		t.Fatal("no row")
		return nil
	}
	discover := func(result string) error {
		page.Store(result)
		return s.discoverAndCacheMCP(t.Context(), current())
	}
	if err := discover(`{"tools":[{"name":"delete"},{"name":"read"}],"nextCursor":""}`); err != nil {
		t.Fatal(err)
	}

	// Incomplete: a repeated cursor after one tool.
	if err := discover(`{"tools":[{"name":"read"}],"nextCursor":"again"}`); !errors.Is(err, mcphttp.ErrToolListIncomplete) {
		t.Fatalf("err = %v", err)
	}
	row := current()
	if len(row.Tools) != 2 || row.LastConnectOK == nil || !*row.LastConnectOK ||
		row.LastConnectErr == nil || !strings.HasPrefix(*row.LastConnectErr, "incomplete list, 1 usable tools") {
		t.Fatalf("after an incomplete list: %+v", row)
	}
	if status := formatMCPStatus([]*db.MCPServer{row}); strings.Contains(status, "DOWN:") || !strings.Contains(status, "connected ok (incomplete list, 1 usable tools") {
		t.Fatalf("status = %q", status)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.SetPathValue("id", fmt.Sprint(id))
	s.pgRefreshMCP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "incomplete list") {
		t.Fatalf("refresh: %d %s", rec.Code, rec.Body)
	}

	// Complete, without "delete": the cache follows, the rule does not.
	if err := discover(`{"tools":[{"name":"read"}]}`); err != nil {
		t.Fatal(err)
	}
	if row := current(); len(row.Tools) != 1 || row.LastConnectErr != nil {
		t.Fatalf("after a complete list: %+v", row)
	}
	rules, err := pg.ListInterceptRules()
	if err != nil || !slices.ContainsFunc(rules, func(r db.InterceptRule) bool {
		return r.ID == rule.ID && r.Enabled && r.Pattern == deleteTool && r.Action == "deny" && r.UpdatedAt.Equal(rule.UpdatedAt)
	}) {
		t.Fatalf("the rule changed: %v", err)
	}

	// "delete" is back: still blocked, also through ExecuteExtraTool.
	if err := discover(`{"tools":[{"name":"delete"},{"name":"read"}]}`); err != nil {
		t.Fatal(err)
	}
	for tool, input := range map[string]string{
		deleteTool:         `{}`,
		"ExecuteExtraTool": `{"tool_name":"` + deleteTool + `","params":{}}`,
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		blocked, _, _ := guard.NewWithInterceptor(s.m.interceptor).Hooks().PreToolUse(ctx, tool, json.RawMessage(input))
		if !blocked || ctx.Err() != nil {
			t.Errorf("%s: blocked = %v", tool, blocked)
		}
		cancel()
	}
}
