package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// R8B-4: a header line with its token taken as a name would be shown unmasked.
func TestMCPEnvNameWithSpacesOrColonIsRefused(t *testing.T) {
	s, id, read := mcpUpdateServer(t, nil)
	const bad = `{"Authorization: Bearer secretname":""}`
	before := mcpState(read(), read())

	rr := postJSON(t, s.pgSaveMCP, "/api/mcp", map[string]any{"id": id, "name": read().Name, "transport": "http",
		"url": read().URL, "env": json.RawMessage(bad)})
	if msg := fmt.Sprint(rr["error"]); !strings.Contains(msg, errBadMCPEnvName.Error()) || strings.Contains(msg, "secretname") {
		t.Fatalf("panel: %v", rr)
	}
	err := s.updateMCP(mcpCall(id, `,"env":`+bad))
	if err == nil || strings.Contains(err.Error(), "secretname") {
		t.Fatalf("update_mcp: %v", err)
	}
	res, err := s.toolCreateMCP().Call(context.Background(),
		json.RawMessage(`{"name":"upd_bad","transport":"http","url":"https://mcp.example.com/mcp","env":`+bad+`}`), nil)
	if err != nil || !res.IsError || strings.Contains(fmt.Sprint(res), "secretname") {
		t.Fatalf("create_mcp: %v %v", res, err)
	}
	if mcpState(read(), read()) != before {
		t.Fatal("the row changed")
	}

	// A name stored before the check does not block editing its server.
	s2, id2, read2 := mcpUpdateServer(t, nil)
	if _, err := s2.m.pg.Exec(`UPDATE mcp_servers SET env = '{"Old: name":"v"}' WHERE id = $1`, id2); err != nil {
		t.Fatal(err)
	}
	rr = postJSON(t, s2.pgSaveMCP, "/api/mcp", map[string]any{"id": id2, "name": read2().Name, "transport": "http",
		"url": read2().URL, "env": map[string]any{"Old: name": "w"}})
	if rr["error"] != nil || !strings.Contains(string(read2().Env), `"w"`) {
		t.Fatalf("stored name: %v %s", rr, read2().Env)
	}
}
