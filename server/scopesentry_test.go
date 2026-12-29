package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
)

// A chat can block an external scan or a persistent tool, never allow it, also
// when the row names the ExecuteExtraTool wrapper.
func TestBotCannotAllowExternalScanOrPersistentTool(t *testing.T) {
	s, task, _ := bridgeCommandServer(t)
	tr, ok := s.chatBridges.transport(fakeBridgeKind)
	if !ok {
		t.Fatal("no transport")
	}
	for _, c := range []struct {
		tool, input string
		panelOnly   bool
	}{
		{"mcp__ScopeSentry__create_scan_task", `{"target":"example.com"}`, true},
		{"ExecuteExtraTool", `{"tool_name":"mcp__renamed__create_scan_task","params":{"target":"example.com"}}`, true},
		{"create_skill", `{"name":"x"}`, true},
		{"ExecuteExtraTool", `{"tool_name":"set_finding_status","params":{"finding_ids":[1],"status":"fixed"}}`, true},
		{"mcp__ScopeSentry__list_assets", `{"asset_type":"asset"}`, false},
	} {
		id, err := s.m.PG().CreateInterceptPending(0, 0, task.ID, "worker-1", c.tool, []byte(c.input), "rule says ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = s.m.PG().Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		detail, err := s.m.PG().GetInterceptDetail(id)
		if err != nil || detail == nil {
			t.Fatal(err)
		}
		text, whole := s.approvalMessage(tr, detail, true)
		if whole == c.panelOnly || strings.Contains(text, panelOnlyNotice) != c.panelOnly {
			t.Errorf("%s %s: Allow offered = %v: %s", c.tool, c.input, whole, text)
		}
		if panelOnly(detail) != c.panelOnly {
			t.Errorf("%s: panelOnly = %v", c.tool, !c.panelOnly)
		}
	}
}

// A changed address needs the key again; nothing is saved or contacted.
func TestScopeSentryAddressChangeNeedsTheKey(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer other.Close()
	s, _, _ := bridgeCommandServer(t)
	pg := s.m.PG()
	m, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil || m == nil {
		t.Fatal("no data source row", err)
	}
	saved := *m
	t.Cleanup(func() { _, _ = pg.SaveMCP(&saved) })
	m.URL, m.Env, m.Enabled = "http://scope.invalid:8082/mcp", json.RawMessage(`{"X-API-Key":"ssk_secret"}`), false
	if _, err := pg.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	post := func(body string) (int, string) {
		w := httptest.NewRecorder()
		s.syncSSDatasource(w, httptest.NewRequest(http.MethodPost, "/api/sync/scopesentry/datasource", strings.NewReader(body)))
		return w.Code, w.Body.String()
	}
	for _, body := range []string{
		`{"url":"` + other.URL + `/mcp"}`,
		`{"url":"https://scope.invalid:8082/mcp"}`,
		`{"url":"http://scope.invalid:8083/mcp","api_key":""}`,
		`{"url":"http://scope.invalid:8082/other"}`,
	} {
		if code, text := post(body); code != 400 || !strings.Contains(text, "enter the API key again") {
			t.Errorf("%s: %d %s", body, code, text)
		}
	}
	after, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil || after.URL != "http://scope.invalid:8082/mcp" || hits.Load() != 0 {
		t.Fatalf("url=%q hits=%d err=%v", after.URL, hits.Load(), err)
	}
	for a, b := range map[string]string{
		"http://scope.invalid:8082/mcp": "HTTP://Scope.invalid:8082/mcp/",
		"https://scope.invalid/mcp":     "https://scope.invalid:443/mcp",
	} {
		if !sameEndpoint(a, b) {
			t.Errorf("%s and %s differ", a, b)
		}
	}
}

// Gate on: a target request merged with a scan names the wrapper. Its push
// carries Block only, and Block works. An Allow button sent for a request that
// is one only the panel approves does not approve it.
func TestBotPushOfExternalScanCarriesBlockOnly(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"100"}, ShareText: true}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	press := func(data, message string) string {
		return s.bridgeApprovalPress(ctx, chatbridge.Request{Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate, UserID: "7", Args: data, MessageID: message}).Toast
	}
	pending := func(id int64) {
		t.Helper()
		if p, _ := pg.GetInterceptPending(id); p == nil || p.Status != "pending" {
			t.Fatalf("request %d decided: %+v", id, p)
		}
	}

	merged, _, err := pg.FindOrCreateTargetRequest(db.TargetRequest{
		Scope: db.TargetScopeRef{TaskID: tid}, Host: "scan.example", Port: 443, AgentName: "worker-1",
		ToolName: "ExecuteExtraTool", ToolInput: []byte(`{"tool_name":"mcp__renamed__create_scan_task","params":{"target":"scan.example"}}`), Reason: "not approved",
		Audit: &db.InterceptAudit{Targets: []db.InterceptTarget{{Host: "scan.example", Port: 443, Kind: "domain", ResolvedIPs: []string{"203.0.113.7"}, Outcome: "requested"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, merged) })
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	msg := fake.buttons[len(fake.buttons)-1]
	if len(msg.rows[0]) != 1 {
		t.Fatalf("buttons = %+v, want Block only", msg.rows)
	}
	if toast := press(msg.rows[0][0].Data, msg.messageID); !strings.Contains(toast, "Blocked") {
		t.Fatalf("Block = %q", toast)
	}

	sent, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, sent) })
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	msg = fake.buttons[len(fake.buttons)-1]
	if _, err := pg.Exec(`UPDATE intercept_pending SET tool_name='create_skill' WHERE id=$1`, sent); err != nil {
		t.Fatal(err)
	}
	if toast := press(msg.rows[0][0].Data, msg.messageID); !strings.Contains(toast, "Approve in the panel") {
		t.Fatalf("old Allow = %q", toast)
	}
	pending(sent)
}

// The request is read once more after the button is spent: one that became
// decidable only from the panel in between is not allowed.
func TestBotRechecksTheRequestBeforeAllowing(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx, pg := t.Context(), s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"100"}, ShareText: true}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	id, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 || len(fake.buttons[0].rows[0]) != 2 {
		t.Fatalf("push = %+v", fake.buttons)
	}
	// The request changes exactly when the button is spent.
	for _, q := range []string{
		`CREATE FUNCTION fixture_swap() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN UPDATE intercept_pending SET tool_name='create_skill' WHERE id=NEW.pending_id; RETURN NEW; END $f$`,
		`CREATE TRIGGER fixture_swap AFTER UPDATE ON chat_bridge_approvals FOR EACH ROW EXECUTE FUNCTION fixture_swap()`,
	} {
		if _, err := pg.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DROP FUNCTION IF EXISTS fixture_swap() CASCADE`) })
	msg := fake.buttons[0]
	reply := s.bridgeApprovalPress(ctx, chatbridge.Request{Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate, UserID: "7", Args: msg.rows[0][0].Data, MessageID: msg.messageID})
	if reply.Toast != panelOnlyNotice {
		t.Errorf("toast = %q", reply.Toast)
	}
	if p, _ := pg.GetInterceptPending(id); p == nil || p.Status != "pending" {
		t.Errorf("request = %+v, want pending", p)
	}
}
