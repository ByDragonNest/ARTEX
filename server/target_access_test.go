package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

func (f *revFixture) gate() {
	f.s.m.interceptor = intercept.New(f.pg)
}

// pin approves host:port for the task, the way an approval in the panel does.
func (f *revFixture) pin(scope db.TargetScopeRef, host string, port int) *db.TargetPin {
	f.t.Helper()
	var id int64
	taskID, convID := "", scope.ConversationID
	if scope.TaskID > 0 {
		taskID = strconv.FormatInt(scope.TaskID, 10)
	}
	err := f.pg.QueryRow(`INSERT INTO target_pins(task_id, conversation_id, host, port, version, pinned_ips, resolver, resolved_at, decided_by, decided_from)
VALUES (NULLIF($1,'')::bigint, NULLIF($2::bigint,0), $3, $4, 1, ARRAY['203.0.113.9'], 'test', now(), 'alice', '192.0.2.1') RETURNING id`,
		taskID, convID, host, port).Scan(&id)
	if err != nil {
		f.t.Fatal(err)
	}
	pins, err := f.pg.ListTargetPins(scope)
	if err != nil {
		f.t.Fatal(err)
	}
	i := slices.IndexFunc(pins, func(p *db.TargetPin) bool { return p.ID == id })
	return pins[i]
}

func (f *revFixture) revokePin(t *Task, pin *db.TargetPin) targetRemaining {
	f.t.Helper()
	code, raw, _ := f.call(f.s.taskRevokeTargetPin, "POST", "/x", nil, "id", t.ID, "pid", strconv.FormatInt(pin.ID, 10))
	var out struct {
		Status    string          `json:"status"`
		Remaining targetRemaining `json:"remaining"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || code != 200 || out.Status != db.TargetPinRevoked {
		f.t.Fatalf("revoke: %d %s %v", code, raw, err)
	}
	return out.Remaining
}

// A second pin of the host is named before and after the revocation.
func TestRevokedPinNamesWhatRemains(t *testing.T) {
	f := newRevFixture(t)
	f.gate()
	host := "p-" + f.suffix + ".test"
	task := f.task("")
	scope := db.TargetScopeRef{TaskID: taskNum(task)}
	pin443 := f.pin(scope, host, 443)
	f.pin(scope, host, 0)

	code, raw, _ := f.call(f.s.taskTargetPinRemaining, "GET", "/x", nil, "id", task.ID, "pid", strconv.FormatInt(pin443.ID, 10))
	var preview targetRemaining
	if err := json.Unmarshal(raw, &preview); err != nil || code != 200 || !slices.Equal(preview.PinPorts, []int{0}) {
		t.Fatalf("preview: %d %s", code, raw)
	}
	got := f.revokePin(task, pin443)
	if !slices.Equal(got.PinPorts, []int{0}) || got.Scope || got.Exemption || got.Network || len(got.Unread) != 0 {
		t.Fatalf("remaining: %+v", got)
	}
}

// Out of scope the next WebFetch waits for a person again; in scope it passes,
// and the answer had said so.
func TestRevokedPinAndTheNextCall(t *testing.T) {
	f := newRevFixture(t)
	f.gate()
	out, in := "out-"+f.suffix+".test", "in-"+f.suffix+".test"
	task := f.task(in)
	if _, err := f.pg.Exec(`UPDATE tasks SET target_gate=TRUE WHERE id=$1`, taskNum(task)); err != nil {
		t.Fatal(err)
	}
	scope := db.TargetScopeRef{TaskID: taskNum(task)}
	gate := intercept.TargetScope{TaskID: task.ID, Enabled: func() bool { return true }}
	asks := func(host string) int {
		input, _ := json.Marshal(map[string]any{"url": "http://" + host + "/"})
		reqs, res := f.s.m.interceptor.CheckTargets(context.Background(), gate, "WebFetch", input)
		if res.Code != "" && res.Code != intercept.TargetResolveFailed {
			t.Fatalf("%s blocked: %+v", host, res)
		}
		return len(reqs)
	}

	got := f.revokePin(task, f.pin(scope, out, 80))
	if got.Scope || got.Network || got.GateOff || asks(out) != 1 {
		t.Fatalf("out of scope: %+v", got)
	}
	got = f.revokePin(task, f.pin(scope, in, 80))
	if !got.Scope || !got.Network {
		t.Fatalf("in scope: %+v", got)
	}
	input, _ := json.Marshal(map[string]any{"url": "http://" + in + "/"})
	if reqs, _ := f.s.m.interceptor.CheckTargets(context.Background(), gate, "WebFetch", input); len(reqs) != 0 {
		t.Fatalf("a granted host asked again: %+v", reqs)
	}
}

func browserOn(scope string) *sharedBrowser {
	b := fakeRunning()
	pr, pw := io.Pipe()
	_ = pr.Close() // every write fails, so closing the browser waits for nothing
	b.conn = newPipeCDP(pw, io.NopCloser(pr), nil)
	b.profileScope = scope
	return b
}

// A pin opens no network in the sandbox: nothing is stopped there but the
// browser, and only when it is the one of that task or chat.
func TestRevokedPinStopsItsBrowserOnly(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("")
	scope := db.TargetScopeRef{TaskID: taskNum(task)}

	f.s.browser = browserOn("task-" + task.ID + "9")
	f.revokePin(task, f.pin(scope, "a-"+f.suffix+".test", 443))
	if !f.s.browser.Running() {
		t.Fatal("the browser of another task was stopped")
	}
	f.s.browser = browserOn("task-" + task.ID)
	f.revokePin(task, f.pin(scope, "b-"+f.suffix+".test", 443))
	if f.s.browser.Running() {
		t.Fatal("the browser of the task still runs")
	}

	f.s.browser = browserOn(browserProfileScope(agent.RunInfo{SessionID: f.s.convBusyKey(7)}))
	f.s.stopRevokedAccess("test", db.TargetScopeRef{ConversationID: 7})
	if f.s.browser.Running() {
		t.Fatal("the browser of the chat still runs")
	}
}

// Without a sandbox no proxy closes the network: the running commands are
// cancelled, for a pin as for a removed exemption.
func TestRevocationWithoutSandboxStopsLocalCommands(t *testing.T) {
	f := newRevFixture(t)
	f.gate()
	f.s.sandboxMode, f.s.sandboxClient = sandbox.ModeOff, nil
	f.s.engine.SetSandbox(nil, sandbox.ModeOff, f.m.dir)
	var killed []string
	f.s.engine.localCleanup = func(dir string, _ ExecPrivilege) error { killed = append(killed, dir); return nil }
	task := f.task("")
	scope := db.TargetScopeRef{TaskID: taskNum(task)}

	running := f.s.engine.execContextFor(context.Background(), task.ID)
	f.revokePin(task, f.pin(scope, "a-"+f.suffix+".test", 443))
	if !errors.Is(context.Cause(running), agent.AbortNetworkRestricted) || len(killed) == 0 {
		t.Fatalf("command not stopped: %v %v", context.Cause(running), killed)
	}

	chat, cancel := context.WithCancelCause(context.Background())
	f.s.chatCancel[f.s.convBusyKey(5)] = cancel
	f.s.stopRevokedAccess("test", db.TargetScopeRef{ConversationID: 5})
	if chat.Err() == nil {
		t.Fatal("the chat command was not cancelled")
	}

	previous, _, err := f.pg.TargetExemptions()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.ReplaceTargetExemptions(previous, "test", "test") })
	entry := db.TargetExemption{Host: "e-" + f.suffix + ".test", Port: 443}
	if _, _, err := f.s.m.interceptor.SetExemptions([]db.TargetExemption{entry}, "test"); err != nil {
		t.Fatal(err)
	}
	running = f.s.engine.execContextFor(context.Background(), task.ID)
	chat, cancel = context.WithCancelCause(context.Background())
	f.s.chatCancel[f.s.convBusyKey(5)] = cancel
	_, digest, _ := f.s.m.interceptor.Exemptions()
	put := func(list []db.TargetExemption, digest string) int {
		code, _, _ := f.call(f.s.targetGateSetExemptions, "PUT", "/x", map[string]any{"exemptions": list, "digest": digest})
		return code
	}
	if code := put([]db.TargetExemption{}, "old"); code != http.StatusConflict || running.Err() != nil {
		t.Fatalf("stale digest: %d, %v", code, running.Err())
	}
	if list, _, _ := f.pg.TargetExemptions(); len(list) != 1 {
		t.Fatalf("a refused write changed the list: %v", list)
	}
	if code := put([]db.TargetExemption{}, digest); code != 200 || running.Err() == nil || chat.Err() == nil {
		t.Fatalf("removal: %d, task %v, chat %v", code, running.Err(), chat.Err())
	}
}

// C-14: after a revocation in a chat the page must not promise a new approval
// while the gate of that chat is off, nor when it could not be read.
func TestRemainingAccessReadsTheChatGate(t *testing.T) {
	f := newRevFixture(t)
	pin := &db.TargetPin{Host: "c14-" + f.suffix + ".test", Port: 443}
	for _, gate := range []bool{true, false} {
		c, err := f.pg.CreateConversationGated("main", "c14", nil, gate)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID) })
		got := f.s.remainingAccess(db.TargetScopeRef{ConversationID: c.ID}, pin)
		if got.GateOff == gate || slices.Contains(got.Unread, "gate") {
			t.Errorf("gate %v: %+v", gate, got)
		}
	}
	if got := f.s.remainingAccess(db.TargetScopeRef{ConversationID: 1 << 60}, pin); !slices.Contains(got.Unread, "gate") {
		t.Errorf("missing chat: %+v", got)
	}
}
