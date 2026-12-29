package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
)

func TestChatBridgeApprovals(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.UpsertTaskCredential(tid, db.TaskCredentialInput{Domain: "app.example", Username: "admin", Password: "Demo-Secret-4242", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	// Chat 100 (private) and group -100 select the task. The group has no
	// allowed user, so nobody there could press: it gets no push.
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"100", "-100"}, ShareText: true}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "-100", "supergroup", tid); err != nil {
		t.Fatal(err)
	}
	newPending := func() int64 {
		t.Helper()
		id, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"cat /etc/shadow"}`), "rule says ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}

	first := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 || fake.buttons[0].chatID != "100" {
		t.Fatalf("pushes = %+v, want one to chat 100", fake.buttons)
	}
	msg := fake.buttons[0]
	if !strings.Contains(msg.text, "Approval needed · task #"+task.ID) || !strings.Contains(msg.text, "Tool: bash · worker-1") || !strings.Contains(msg.text, "Risk: ") {
		t.Fatalf("push text = %q", msg.text)
	}
	if !strings.Contains(msg.text, `Request: {"command": "cat /etc/shadow"}`) || !strings.Contains(msg.text, "Reason: rule says ask") {
		t.Fatalf("push does not show the whole request: %q", msg.text)
	}
	if len(msg.rows) != 1 || len(msg.rows[0]) != 2 || msg.rows[0][0].Text != "Allow" || msg.rows[0][1].Text != "Block" {
		t.Fatalf("buttons = %+v", msg.rows)
	}
	allowData, blockData := msg.rows[0][0].Data, msg.rows[0][1].Data
	if len(allowData) > 64 || !strings.HasPrefix(allowData, "ap2:") || allowData[:len(allowData)-1] != blockData[:len(blockData)-1] {
		t.Fatalf("callback data = %q / %q", allowData, blockData)
	}
	// The nonce is not stored, only its hash.
	var stored string
	if err := pg.QueryRow(`SELECT nonce_hash FROM chat_bridge_approvals WHERE pending_id=$1`, first).Scan(&stored); err != nil || strings.Contains(allowData, stored) || strings.Contains(stored, strings.Split(allowData, ":")[1]) {
		t.Fatalf("stored nonce = %q, %v", stored, err)
	}
	// The next tick sends nothing new.
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 {
		t.Fatalf("pushed twice: %+v", fake.buttons)
	}

	// Allow, pressed through the poller like a real update.
	press := func(data, chat, messageID string) {
		t.Helper()
		fake.updates = []chatbridge.Update{{ID: time.Now().UnixNano(), ChatID: chat, ChatType: chatbridge.ChatTypePrivate, UserID: "7", UserName: "op", CallbackID: "cb", CallbackData: data, MessageID: messageID}}
		s.chatBridges.step(ctx, fakeBridgeKind)
	}
	press(allowData, "100", msg.messageID)
	if p, _ := pg.GetInterceptPending(first); p == nil || p.Status != "allowed" {
		t.Fatalf("pending after Allow = %+v", p)
	}
	if last := fake.toasts[len(fake.toasts)-1]; !strings.Contains(last, "Allowed by @op") {
		t.Fatalf("toast = %q", last)
	}
	if edit := fake.edits[msg.messageID]; !strings.HasPrefix(edit, msg.text) || !strings.Contains(edit, "Allowed by @op") {
		t.Fatalf("edit = %q", edit)
	}
	// The nonce works once: Block on the same message does nothing.
	press(blockData, "100", msg.messageID)
	if last := fake.toasts[len(fake.toasts)-1]; !strings.Contains(last, "no longer works") {
		t.Fatalf("second press toast = %q", last)
	}
	if p, _ := pg.GetInterceptPending(first); p.Status != "allowed" {
		t.Fatalf("second press changed the decision: %+v", p)
	}

	// A second request: its buttons are bound to their chat and message.
	second := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 2 {
		t.Fatalf("second push = %+v", fake.buttons)
	}
	msg2 := fake.buttons[1]
	reply := s.bridgeApprovalPress(ctx, chatbridge.Request{Kind: fakeBridgeKind, ChatID: "-100", ChatType: "supergroup", UserID: "7", Args: msg2.rows[0][0].Data, MessageID: msg2.messageID})
	if !strings.Contains(reply.Toast, "no longer works") {
		t.Fatalf("press from another chat = %+v", reply)
	}
	reply = s.bridgeApprovalPress(ctx, chatbridge.Request{Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate, UserID: "7", Args: msg2.rows[0][0].Data, MessageID: msg.messageID})
	if !strings.Contains(reply.Toast, "no longer works") {
		t.Fatalf("press on another message = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(second); p.Status != "pending" {
		t.Fatalf("a refused press decided the request: %+v", p)
	}
	// Decided in the web UI: the next tick removes the buttons.
	if err := s.m.interceptor.Decide(second, false, "admin", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if edit := fake.edits[msg2.messageID]; !strings.Contains(edit, "Decided in ARTEX: blocked") {
		t.Fatalf("edit after a web decision = %q", edit)
	}
	press(msg2.rows[0][0].Data, "100", msg2.messageID)
	if last := fake.toasts[len(fake.toasts)-1]; !strings.Contains(last, "no longer works") {
		t.Fatalf("press after a web decision = %q", last)
	}

	// Excerpts off: the request and the reason stay in ARTEX, and no Allow.
	setBridgeShareText(t, s, false)
	newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	last := fake.buttons[len(fake.buttons)-1]
	if strings.Contains(last.text, "shadow") || strings.Contains(last.text, "rule says") {
		t.Fatalf("push text leaked the request: %q", last.text)
	}
	if !strings.Contains(last.text, "Request not shown in full: approve in the panel.") || !strings.Contains(last.text, "Decide in ARTEX.") {
		t.Fatalf("push without the request = %q", last.text)
	}
	if len(last.rows) != 1 || len(last.rows[0]) != 1 || last.rows[0][0].Text != "Block" {
		t.Fatalf("buttons without the request = %+v", last.rows)
	}
}

// TestChatBridgeApprovalWholeRequest covers when a message may carry Allow.
func TestChatBridgeApprovalWholeRequest(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.UpsertTaskCredential(tid, db.TaskCredentialInput{Domain: "app.example", Username: "admin", Password: "Demo-Secret-4242", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`), AllowedChats: []string{"100"}, ShareText: true}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	cleanup := func(id int64) {
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
	}
	newPending := func(input, reason string) int64 {
		t.Helper()
		id, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(input), reason)
		if err != nil {
			t.Fatal(err)
		}
		cleanup(id)
		return id
	}
	message := func(id int64) (string, bool) {
		t.Helper()
		d, err := pg.GetInterceptDetail(id)
		if err != nil || d == nil {
			t.Fatalf("detail = %+v %v", d, err)
		}
		return s.approvalMessage(fake, d, true)
	}

	for name, c := range map[string]struct{ input, reason string }{
		"masked secret": {`{"command":"login Demo-Secret-4242"}`, "ask"},
		"masked header": {`{"header":"Authorization: Bearer abcdefgh12345678"}`, "ask"},
		"code block":    {`{"command":"id"}`, "look:\n```\nrm -rf /\n```"},
		"bidi mark":     {"{\"command\":\"echo \u202e cod.exe\"}", "ask"},
		"zero width":    {`{"command":"id"}`, "as\u200bk"},
		"too long":      {`{"command":"` + strings.Repeat("a", 4000) + `"}`, "ask"},
		"tab":           {`{"command":"id"}`, "ask\t"},
	} {
		text, whole := message(newPending(c.input, c.reason))
		if whole || !strings.Contains(text, "Request not shown in full") || strings.Contains(text, "Demo-Secret") || strings.ContainsRune(text, '\u202e') {
			t.Errorf("%s: whole=%v text=%q", name, whole, text)
		}
	}

	// The limit counts the whole message in UTF-16 units, outcome line included.
	sized := newPending(`{"command":"id"}`, "x")
	base, whole := message(sized)
	if !whole {
		t.Fatalf("short request not whole: %q", base)
	}
	units := func(v string) int { return len(utf16.Encode([]rune(v))) }
	for _, size := range []int{3999, 4000, 4001} {
		pad := size - units(base+approvalOutcomeRoom)
		reason := "x" + strings.Repeat("\U0001F600", pad/2) + strings.Repeat("y", pad%2)
		if _, err := pg.Exec(`UPDATE intercept_pending SET reason=$2 WHERE id=$1`, sized, reason); err != nil {
			t.Fatal(err)
		}
		if text, whole := message(sized); whole != (size <= 4000) {
			t.Errorf("%d units: whole=%v (%d)", size, whole, units(text))
		}
	}

	// A target request shows the addresses the approval pins, or has no Allow.
	target := func(host string, ips []string) int64 {
		t.Helper()
		id, _, err := pg.FindOrCreateTargetRequest(db.TargetRequest{
			Scope: db.TargetScopeRef{TaskID: tid}, Host: host, Port: 443, AgentName: "worker-1",
			ToolName: "bash", ToolInput: []byte(`{"command":"id"}`), Reason: "not approved",
			Audit: &db.InterceptAudit{Targets: []db.InterceptTarget{{Host: host, Port: 443, Kind: "domain", ResolvedIPs: ips, Outcome: "requested"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		cleanup(id)
		return id
	}
	if text, whole := message(target("a.example", []string{"203.0.113.7", "203.0.113.8"})); !whole ||
		!strings.Contains(text, "Allow pins: 203.0.113.7, 203.0.113.8") || !strings.Contains(text, "stays valid for task #"+task.ID+" after this call") {
		t.Errorf("target with addresses: whole=%v text=%q", whole, text)
	}
	if text, whole := message(target("b.example", nil)); whole {
		t.Errorf("target without addresses: %q", text)
	}
}

// TestChatBridgeApprovalPressRechecks covers Allow presses that must not count
// and leave the buttons open for Block.
func TestChatBridgeApprovalPressRechecks(t *testing.T) {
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
	for name, c := range map[string]struct {
		input  string // "target" for a target request
		change func(id int64)
		data   func(allow string) string
	}{
		"old Allow button": {
			change: func(int64) {},
			data:   func(allow string) string { return "ap:" + strings.TrimPrefix(allow, "ap2:") },
		},
		"share_text off": {
			change: func(int64) { setBridgeShareText(t, s, false) },
			data:   func(allow string) string { return allow },
		},
		"addresses changed": {
			input: "target",
			change: func(id int64) {
				if _, err := pg.Exec(`UPDATE intercept_pending SET audit=jsonb_set(audit,'{targets,0,resolved_ips}','["203.0.113.99"]') WHERE id=$1`, id); err != nil {
					t.Fatal(err)
				}
			},
			data: func(allow string) string { return allow },
		},
		"request changed": {
			change: func(id int64) {
				if _, err := pg.Exec(`UPDATE intercept_pending SET tool_input='{"command":"rm -rf /"}' WHERE id=$1`, id); err != nil {
					t.Fatal(err)
				}
			},
			data: func(allow string) string { return allow },
		},
	} {
		setBridgeShareText(t, s, true)
		var id int64
		var err error
		if c.input == "target" {
			id, _, err = pg.FindOrCreateTargetRequest(db.TargetRequest{
				Scope: db.TargetScopeRef{TaskID: tid}, Host: "c.example", Port: 443, AgentName: "worker-1",
				ToolName: "bash", ToolInput: []byte(`{"command":"id"}`), Reason: "not approved",
				Audit: &db.InterceptAudit{Targets: []db.InterceptTarget{{Host: "c.example", Port: 443, Kind: "domain", ResolvedIPs: []string{"203.0.113.7"}, Outcome: "requested"}}},
			})
		} else {
			id, err = pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
		msg := fake.buttons[len(fake.buttons)-1]
		if len(msg.rows[0]) != 2 {
			t.Fatalf("%s: buttons = %+v", name, msg.rows)
		}
		press := func(data string) string {
			return s.bridgeApprovalPress(ctx, chatbridge.Request{Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate, UserID: "7", Args: data, MessageID: msg.messageID}).Toast
		}
		c.change(id)
		if toast := press(c.data(msg.rows[0][0].Data)); !strings.Contains(toast, "Approve in the panel") {
			t.Errorf("%s: Allow toast = %q", name, toast)
		}
		if p, _ := pg.GetInterceptPending(id); p == nil || p.Status != "pending" {
			t.Fatalf("%s: refused Allow decided the request: %+v", name, p)
		}
		// The nonce is not spent: Block, in the old format too, still works, once.
		block := "ap:" + strings.TrimPrefix(msg.rows[0][1].Data, "ap2:")
		if toast := press(block); !strings.Contains(toast, "Blocked") {
			t.Errorf("%s: Block toast = %q", name, toast)
		}
		if toast := press(block); !strings.Contains(toast, "no longer works") {
			t.Errorf("%s: second Block toast = %q", name, toast)
		}
	}
}

func TestParseApprovalData(t *testing.T) {
	nonce, err := newApprovalNonce()
	if err != nil {
		t.Fatal(err)
	}
	for _, allow := range []bool{true, false} {
		n, a, legacy, ok := parseApprovalData(approvalData(nonce, allow))
		if !ok || legacy || n != nonce || a != allow {
			t.Fatalf("round trip %v = %q %v %v", allow, n, a, ok)
		}
	}
	for _, bad := range []string{"", "ap", "ap:" + nonce, "ap:" + nonce + ":x", "xx:" + nonce + ":a", "ap:short:a", "ap2:" + nonce + ":a:extra"} {
		if _, _, _, ok := parseApprovalData(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
	if _, allow, legacy, ok := parseApprovalData("ap:" + nonce + ":a"); !ok || !allow || !legacy {
		t.Errorf("old Allow = %v %v %v", allow, legacy, ok)
	}
}

// TestChatBridgeApprovalRechecksAccess covers the batch-dispatch race: the
// poller authorized the button with the allowlist it loaded, and the sender is
// removed before the queued press is handled. The handler must re-read the
// bridge, refuse the press, and leave the button open for the current members.
func TestChatBridgeApprovalRechecksAccess(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"-100"}, AllowedUsers: []string{"7"}, ShareText: true,
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "-100", "supergroup", tid); err != nil {
		t.Fatal(err)
	}
	pending, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })

	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 || fake.buttons[0].chatID != "-100" {
		t.Fatalf("pushes = %+v, want one to the group", fake.buttons)
	}
	msg := fake.buttons[0]
	allowData := msg.rows[0][0].Data

	// The member is removed while the update is queued. The stale dispatcher
	// still reaches the handler; the handler must not spend the button.
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"-100"}, AllowedUsers: []string{}, ShareText: true,
	}, false); err != nil {
		t.Fatal(err)
	}
	reply := s.bridgeApprovalPress(ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: "-100", ChatType: "supergroup", UserID: "7",
		Args: allowData, MessageID: msg.messageID,
	})
	if !strings.Contains(reply.Toast, "no longer works") {
		t.Fatalf("removed member press = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(pending); p == nil || p.Status != "pending" {
		t.Fatalf("removed member decided the request: %+v", p)
	}
	var open bool
	if err := pg.QueryRow(`SELECT closed_at IS NULL FROM chat_bridge_approvals WHERE pending_id=$1`, pending).Scan(&open); err != nil || !open {
		t.Fatalf("button after removed member press: open=%v err=%v", open, err)
	}

	// A current member can still use the same button.
	if _, err := pg.SaveChatBridge(ctx, &db.ChatBridge{
		Kind: fakeBridgeKind, Enabled: true, Config: json.RawMessage(`{"bot_token":"x"}`),
		AllowedChats: []string{"-100"}, AllowedUsers: []string{"7"}, ShareText: true,
	}, false); err != nil {
		t.Fatal(err)
	}
	reply = s.bridgeApprovalPress(ctx, chatbridge.Request{
		Kind: fakeBridgeKind, ChatID: "-100", ChatType: "supergroup", UserID: "7",
		Args: allowData, MessageID: msg.messageID,
	})
	if !strings.Contains(reply.Toast, "Allowed") {
		t.Fatalf("current member press = %+v", reply)
	}
	if p, _ := pg.GetInterceptPending(pending); p == nil || p.Status != "allowed" {
		t.Fatalf("current member did not decide: %+v", p)
	}
}

// TestChatBridgeApprovalText covers what the message shows and masks.
func TestChatBridgeApprovalText(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	const password = `Pw"q\z<9&x`
	for domain, secret := range map[string]string{"app.example": password, "db.example": "Demo-Secret-4242"} {
		if _, err := pg.UpsertTaskCredential(tid, db.TaskCredentialInput{Domain: domain, Username: "admin", Password: secret, Source: "user"}); err != nil {
			t.Fatal(err)
		}
	}
	prevLink := notifyPublicBaseURL(pg)
	if err := pg.SetSetting(settingNotifyPublicBaseURL, "https://artex.example/"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetSetting(settingNotifyPublicBaseURL, prevLink) })

	detail := func(id int64) *db.InterceptDetail {
		t.Helper()
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		d, err := pg.GetInterceptDetail(id)
		if err != nil || d == nil {
			t.Fatalf("detail = %+v %v", d, err)
		}
		return d
	}
	ask := func(input []byte, reason string) *db.InterceptDetail {
		t.Helper()
		id, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", input, reason)
		if err != nil {
			t.Fatal(err)
		}
		return detail(id)
	}

	// A secret is masked in every JSON form of the request.
	for _, html := range []bool{true, false} {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(html)
		if err := enc.Encode(map[string]string{"command": "login " + password}); err != nil {
			t.Fatal(err)
		}
		// As is, nested in a string (an HTTP body), and quoted in the reason.
		nested, _ := json.Marshal(map[string]string{"body": b.String()})
		for _, d := range []*db.InterceptDetail{
			ask([]byte(b.String()), "ask"),
			ask(nested, "ask"),
			ask([]byte(`{}`), "refused: "+b.String()),
		} {
			text, whole := s.approvalMessage(fake, d, true)
			if whole || strings.Contains(text, "Pw") || !strings.Contains(text, chatbridge.Redacted) {
				t.Errorf("escaped secret (html=%v): whole=%v text=%q", html, whole, text)
			}
		}
	}

	// Further lines of the reason are marked.
	text, whole := s.approvalMessage(fake, ask([]byte(`{"command":"id"}`), "rule\n\nDetails: https://evil.example"), true)
	if !whole || !strings.Contains(text, "Reason: rule\n│ \n│ Details: https://evil.example") {
		t.Errorf("reason lines: whole=%v text=%q", whole, text)
	}
	if !strings.Contains(text, "\nDetails: https://artex.example/system/intercept/approvals\n") {
		t.Errorf("public link: %q", text)
	}
	if text, whole := s.approvalMessage(fake, ask([]byte(`{"command":"id"}`), "judge: ask credentials_acl=unknown"), true); !whole || !strings.Contains(text, "credentials_acl=unknown") {
		t.Errorf("judge answer: whole=%v text=%q", whole, text)
	}
	spaces := func(n int) []byte { return []byte(`{"command":"id` + strings.Repeat(" ", n) + `x"}`) }
	for name, c := range map[string]struct {
		d     *db.InterceptDetail
		whole bool
	}{
		"20 spaces":          {ask(spaces(20), "ask"), true},
		"21 spaces":          {ask(spaces(21), "ask"), false},
		"blank lines":        {ask([]byte(`{}`), "a\n\n\nb"), false},
		"blank spaced lines": {ask([]byte(`{}`), "a\n  \n \nb"), false},
		"spaces in reason":   {ask([]byte(`{}`), "a"+strings.Repeat(" ", 21)+"b"), false},
		"mark in request":    {ask([]byte("{\"command\":\"r\u0336m\"}"), "ask"), false},
		"marks in reason":    {ask([]byte(`{}`), "a\u0336\u0333"), false},
	} {
		if _, whole := s.approvalMessage(fake, c.d, true); whole != c.whole {
			t.Errorf("%s: whole=%v", name, whole)
		}
	}

	// A host that looks like a "key: value" pair keeps its port; an
	// undeclared port is said; the extended pin's addresses are listed.
	target := func(host string, port int) *db.InterceptDetail {
		t.Helper()
		id, _, err := pg.FindOrCreateTargetRequest(db.TargetRequest{
			Scope: db.TargetScopeRef{TaskID: tid}, Host: host, Port: port, AgentName: "worker-1",
			ToolName: "bash", ToolInput: []byte(`{"command":"id"}`), Reason: fmt.Sprintf("Target %s:%d is not approved for task 1. It resolves to 203.0.113.9.", host, port),
			Audit: &db.InterceptAudit{Targets: []db.InterceptTarget{{Host: host, Port: port, Kind: "domain",
				ResolvedIPs: []string{"203.0.113.9"}, PinnedIPs: []string{"203.0.113.7", "203.0.113.9"}, NameOnlyEffective: true, Outcome: "requested"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return detail(id)
	}
	auth := target("auth.example.com", 443)
	for _, share := range []bool{true, false} {
		if text, whole := s.approvalMessage(fake, auth, share); whole != share || !strings.Contains(text, "Target: auth.example.com:443\n") {
			t.Errorf("auth host share=%v: whole=%v text=%q", share, whole, text)
		}
	}
	if text, whole := s.approvalMessage(fake, target("any.example", 0), true); !whole ||
		!strings.Contains(text, "Port not declared: every port.") ||
		!strings.Contains(text, "Allow pins: 203.0.113.7, 203.0.113.9\n") || !strings.Contains(text, "by name only") {
		t.Errorf("port and pins: whole=%v text=%q", whole, text)
	}

	// Credentials that cannot be read: no free text at all, and a log line.
	d := ask([]byte(`{"command":"login Demo-Secret-4242"}`), "because Demo-Secret-4242")
	bad := "not-a-task"
	d.TaskID = &bad
	var logged strings.Builder
	out := log.Writer()
	log.SetOutput(&logged)
	text, whole = s.approvalMessage(fake, d, true)
	log.SetOutput(out)
	if whole || strings.Contains(text, "Demo-Secret") || strings.Contains(text, "Request:") || strings.Contains(text, "Reason:") {
		t.Errorf("unread credentials: whole=%v text=%q", whole, text)
	}
	if !strings.Contains(logged.String(), "read credentials of task not-a-task") {
		t.Errorf("log = %q", logged.String())
	}
}
