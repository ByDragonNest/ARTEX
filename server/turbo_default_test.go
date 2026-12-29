package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// A merged run has Turbo only when every fire in it has.
func TestMergedTriggerTurbo(t *testing.T) {
	on := triggeredRun{taskID: 1, turbo: true, mergeable: true, sourceTaskIDs: []int64{1}}
	off := triggeredRun{taskID: 2, mergeable: true, sourceTaskIDs: []int64{2}}
	interval := triggeredRun{message: "interval trigger body"}
	for name, tc := range map[string]struct {
		run  triggeredRun
		want bool
	}{
		"same task, all on":     {mergeTriggeredRuns([]triggeredRun{on, on}), true},
		"all, every task on":    {mergeAllRuns([]triggeredRun{on, on}), true},
		"all, one task off":     {mergeAllRuns([]triggeredRun{on, off}), false},
		"all, with an interval": {mergeAllRuns([]triggeredRun{on, interval}), false},
		"interval alone":        {interval, false},
	} {
		if tc.run.turbo != tc.want {
			t.Errorf("%s: turbo = %v, want %v", name, tc.run.turbo, tc.want)
		}
	}
}

// A retest follows the Turbo of a live task; a deleted one gives Turbo off and
// the gate on, whatever the task had.
func TestRetestTurboFollowsTheLiveTask(t *testing.T) {
	g := newGateServer(t)
	for _, deleted := range []bool{false, true} {
		off := false
		task := g.newTask(t, db.TaskCreateOptions{Turbo: true, TargetGate: &off})
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		finding, err := g.m.pg.AddFinding(id, 0, "retest-turbo", "finding", "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = g.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, finding)
			_, _ = g.m.pg.DeleteFinding(finding)
		})
		if deleted {
			if _, err := g.m.pg.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = g.m.pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, id) })
		}
		_, conv, _, err := g.m.pg.CreateFindingRetest(t.Context(), finding, "")
		if err != nil || conv == nil || conv.Turbo == deleted || conv.TargetGate != deleted {
			t.Fatalf("retest, task deleted=%v: conv=%+v err=%v", deleted, conv, err)
		}
	}
}

// In a chat created without Turbo a request with no timeout waits for a person,
// and a trigger queue behind it is reported.
func TestDefaultChatWaitsAndStalledTriggerIsReported(t *testing.T) {
	g := newGateServer(t)
	conv, err := g.m.pg.CreateConversation("auto", "unattended", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`DELETE FROM intercept_pending WHERE conversation_id=$1`, conv.ID)
		_ = g.m.pg.DeleteConversation(conv.ID)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = intercept.WithTargetScope(ctx, intercept.TargetScope{
		ConversationID: conv.ID, Turbo: func() bool { return g.m.pg.ConversationTurbo(conv.ID) }, Interceptor: g.m.interceptor,
	})
	done := make(chan bool, 1)
	go func() {
		done <- g.m.interceptor.HandleAsk(ctx, conv.ID, intercept.Decision{Action: "ask", Message: "wait"}, "Bash", []byte(`{"command":"id"}`))
	}()
	select {
	case allowed := <-done:
		t.Fatalf("the request was decided without a person: allowed=%v", allowed)
	case <-time.After(3 * time.Second):
	}

	// A row left pending by a call that gave up does not stop anything.
	idle, err := g.m.pg.CreateConversation("auto", "gave up", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`DELETE FROM intercept_pending WHERE conversation_id=$1`, idle.ID)
		_ = g.m.pg.DeleteConversation(idle.ID)
	})
	if _, err := g.m.pg.CreateInterceptPending(0, idle.ID, "", "auto", "Bash", []byte(`{"command":"id"}`), "ask",
		&db.InterceptAudit{Correlation: "unavailable", InitialAction: "ask", ExecutionStatus: "not_started"}); err != nil {
		t.Fatal(err)
	}
	stalled := func(active int, convs ...int64) string {
		t.Helper()
		g.s.queueMu.Lock()
		g.s.triggerConvs = map[int64]string{}
		for _, id := range convs {
			g.s.triggerConvs[id] = "auto"
		}
		g.s.triggerActive["auto"] = active
		g.s.triggerQ["auto"] = []triggeredRun{{}, {}}
		g.s.queueMu.Unlock()
		code, body := g.do(t, "GET", "/api/intercept/pending", "")
		if code != 200 {
			t.Fatalf("pending: %d %v", code, body)
		}
		got, _ := json.Marshal(body["stalled_triggers"])
		return string(got)
	}
	want := `[{"agent_key":"auto","conversation_id":` + strconv.FormatInt(conv.ID, 10) + `,"queued":2}]`
	if got := stalled(1, conv.ID); got != want {
		t.Fatalf("stalled_triggers = %s, want %s", got, want)
	}
	if got := stalled(1, idle.ID); got != "[]" {
		t.Fatalf("a request nobody waits on is reported: %s", got)
	}
	if got := stalled(2, conv.ID, idle.ID); got != "[]" {
		t.Fatalf("a queue with a run still working is reported: %s", got)
	}
	cancel()
	<-done
}

// spawn_task refuses a parameter of the wrong type and creates nothing.
func TestSpawnTaskRefusesWrongTypes(t *testing.T) {
	g := newGateServer(t)
	for _, bad := range []string{
		`"timeout_seconds":"60"`,
		`"seed_first_intent":"true"`,
		`"company_ids":["1"]`,
		`"source_task_ids":[1]`,
		`"parent_ref":7`,
		`"llm_profile_id":"two"`,
		`"llm_profile_id":true`,
	} {
		in := json.RawMessage(`{"description":"wrong type","goal":"` + gateTestGoal + `",` + bad + `}`)
		res, err := g.s.toolSpawnTask().Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "invalid parameters") {
			t.Errorf("%s: %q, want a refusal", bad, res.Flatten())
		}
		if id, ok := strings.CutPrefix(res.Flatten(), "task created: "); ok {
			g.cleanupTask(t, id)
		}
	}
}

// The forms spawn_task accepts stay accepted.
func TestSpawnTaskAcceptsValidForms(t *testing.T) {
	g := newGateServer(t)
	for _, field := range []string{``, `,"llm_profile_id":null`, `,"llm_profile_id":""`, `,"timeout_seconds":null,"parent_ref":null`, `,"llm_profile_id":"3"`} {
		in := json.RawMessage(`{"description":"valid form","goal":"` + gateTestGoal + `"` + field + `}`)
		res, err := g.s.toolSpawnTask().Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		out := res.Flatten()
		if id, ok := strings.CutPrefix(out, "task created: "); ok {
			g.cleanupTask(t, id)
		} else if field != `,"llm_profile_id":"3"` || !strings.Contains(out, "LLM profile #3") {
			// A numeric string is read as a profile id; only its existence may fail.
			t.Errorf("%q: %q", field, out)
		}
	}
}

// End to end: a triggered chat is born with Turbo only when every task behind it
// has it, read again as the queued run starts.
func TestTriggeredConversationTurbo(t *testing.T) {
	g := newGateServer(t)
	g.s.cfgMu.Lock()
	g.s.chatAgent = agent.NewChatAgent(newScopeProbeProvider(), "test-model", g.m.dir, nil, 10000)
	g.s.cfgMu.Unlock()
	taskWith := func(turbo bool) int64 {
		id, _ := strconv.ParseInt(g.newTask(t, db.TaskCreateOptions{Turbo: turbo}).ID, 10, 64)
		return id
	}
	on, off := taskWith(true), taskWith(false)
	sameCustomer(t, g.m, on, off) // only such tasks share a chat (D-21)

	for i, tc := range []struct {
		name      string
		mode      string
		tasks     []int64
		switchOff int64
		born      bool
	}{
		{"turbo task", "none", []int64{on}, 0, true},
		{"merged, both on", "all", []int64{on, on}, 0, true},
		{"turbo-off task", "none", []int64{off}, 0, false},
		{"merged with a turbo-off task", "all", []int64{on, off}, 0, false},
		{"no task", "none", []int64{0}, 0, false},
		{"switched off while queued", "none", []int64{on}, on, false},
	} {
		key := fmt.Sprintf("turbo-trigger-%d-%d", i, time.Now().UnixNano())
		for _, id := range tc.tasks {
			g.s.StartTriggeredRun(key, "trigger", "event body", id, id > 0, "desc", "goal")
		}
		g.s.queueMu.Lock()
		item := g.s.nextTriggerRun(key, triggerBehavior{runMode: "serial", mergeMode: tc.mode})
		delete(g.s.triggerQ, key)
		delete(g.s.triggerCfg, key)
		g.s.queueMu.Unlock()
		if tc.switchOff > 0 {
			no := false
			if _, err := g.m.pg.UpdateTask(tc.switchOff, db.TaskPatch{Turbo: &no}); err != nil {
				t.Fatal(err)
			}
		}
		item.title = key
		g.s.runTriggeredRun(item)
		var id int64
		var turbo bool
		if err := g.m.pg.QueryRow(`SELECT id, turbo FROM conversations WHERE title=$1`, key).Scan(&id, &turbo); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		t.Cleanup(func() { _ = g.m.pg.DeleteConversation(id) })
		var born int
		if err := g.m.pg.QueryRow(`SELECT count(*) FROM conversation_activities
			WHERE conversation_id=$1 AND kind='turbo_changed' AND detail::jsonb->>'after'='true'`, id).Scan(&born); err != nil {
			t.Fatal(err)
		}
		if (born == 1) != tc.born {
			t.Errorf("%s: born with Turbo = %v, want %v", tc.name, born == 1, tc.born)
		}
		if turbo {
			t.Errorf("%s: inherited Turbo stayed on after the run", tc.name)
		}
	}
}

// Inherited Turbo ends with its source (switch off, delete) and at a restart. A
// switch a person made in the chat is left alone.
func TestInheritedTurboIsRevoked(t *testing.T) {
	g := newGateServer(t)
	yes, no := true, false
	taskWith := func() int64 {
		id, _ := strconv.ParseInt(g.newTask(t, db.TaskCreateOptions{Turbo: true}).ID, 10, 64)
		return id
	}
	cleanup := func(id int64) {
		t.Cleanup(func() {
			_, _ = g.m.pg.Exec(`DELETE FROM intercept_pending WHERE conversation_id=$1`, id)
			_ = g.m.pg.DeleteConversation(id)
		})
	}
	born := func(source int64) int64 {
		t.Helper()
		c, err := g.m.pg.CreateTriggeredConversation("auto", "inherits", false, true, []int64{source})
		if err != nil || !c.Turbo {
			t.Fatalf("triggered chat: %+v, %v", c, err)
		}
		cleanup(c.ID)
		return c.ID
	}
	retest := func(source int64) int64 {
		t.Helper()
		finding, err := g.m.pg.AddFinding(source, 0, "revoke-turbo", "finding", "high", "summary", "evidence", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, c, _, err := g.m.pg.CreateFindingRetest(t.Context(), finding, "")
		if err != nil || !c.Turbo {
			t.Fatalf("retest chat: %+v, %v", c, err)
		}
		cleanup(c.ID)
		t.Cleanup(func() { _, _ = g.m.pg.DeleteFinding(finding) })
		return c.ID
	}

	source := taskWith()
	triggered, retested, chosen := born(source), retest(source), born(source)
	for _, turbo := range []*bool{&no, &yes} {
		if _, err := g.m.pg.UpdateConversation(chosen, db.ConversationPatch{Turbo: turbo, ChangedBy: "ARTEX"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.m.pg.UpdateTask(source, db.TaskPatch{Turbo: &no, ChangedBy: "carol"}); err != nil {
		t.Fatal(err)
	}
	if g.m.pg.ConversationTurbo(triggered) || g.m.pg.ConversationTurbo(retested) {
		t.Fatal("a chat kept the Turbo of a task that was switched off")
	}
	if !g.m.pg.ConversationTurbo(chosen) {
		t.Fatal("the Turbo a person switched on was taken away")
	}
	var by string
	if err := g.m.pg.QueryRow(`SELECT detail::jsonb->>'changed_by' FROM conversation_activities
		WHERE conversation_id=$1 AND kind='turbo_changed' ORDER BY id DESC LIMIT 1`, triggered).Scan(&by); err != nil || by != "carol" {
		t.Fatalf("revocation recorded as %q, %v", by, err)
	}
	// The next request of the run waits for a person.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ctx = intercept.WithTargetScope(ctx, intercept.TargetScope{
		ConversationID: triggered, Turbo: func() bool { return g.m.pg.ConversationTurbo(triggered) }, Interceptor: g.m.interceptor,
	})
	if g.m.interceptor.HandleAsk(ctx, triggered, intercept.Decision{Action: "ask", Message: "wait"}, "Bash", []byte(`{"command":"id"}`)) {
		t.Fatal("a request of a revoked chat was allowed")
	}

	source = taskWith()
	deleted := born(source)
	if _, err := g.m.pg.DeleteTaskCascade(source, false, false); err != nil {
		t.Fatal(err)
	}
	if g.m.pg.ConversationTurbo(deleted) {
		t.Fatal("a chat kept the Turbo of a deleted task")
	}

	cut := born(taskWith())
	if err := g.m.pg.EndInheritedTurbo(0); err != nil {
		t.Fatal(err)
	}
	if g.m.pg.ConversationTurbo(cut) || !g.m.pg.ConversationTurbo(chosen) {
		t.Fatal("a restart must end inherited Turbo and keep a person's choice")
	}
}

// A worker's unanswered question keeps a goalless task open; answering, resuming
// or cancelling it lets the task end, and timeout and manual closing still work.
// An intent a person paused settles the task as before.
func TestGoallessTaskWaitsForAWorkersQuestion(t *testing.T) {
	f := newTargetScopeFixture(t)
	f.usePlanner(newScopeProbeProvider())
	start := func(handoff bool) (*Task, int64) {
		t.Helper()
		task := f.newTaskWithMetGoal(t, db.TaskCreateOptions{})
		intent, err := task.Store.AddIntent(map[string]any{"summary": "injected"}, 5, nil, "human")
		if err != nil {
			t.Fatal(err)
		}
		token, err := task.Store.ClaimIntentToken(intent, "work#1")
		if err != nil || token == "" {
			t.Fatalf("claim: %q %v", token, err)
		}
		if handoff {
			err = task.Store.SettleIntentHandoff(intent, token)
		} else {
			err = task.Store.SettleIntentClaim(intent, token, "paused")
		}
		if err != nil {
			t.Fatal(err)
		}
		f.runPlannerLoop(t, task)
		task.Notify()
		return task, intent
	}
	done := func(task *Task) bool { return f.m.TaskStatus(task.ID) == "done" }
	waits := func(task *Task) {
		t.Helper()
		time.Sleep(f.e.debounce + 1500*time.Millisecond)
		if done(task) {
			t.Fatal("the task settled with a worker's question unanswered")
		}
	}

	paused, _ := start(false)
	waitUntil(t, "a task with an intent a person paused to settle", func() bool { return done(paused) })

	// Answered: paused -> running -> done.
	task, intent := start(true)
	waits(task)
	token, err := task.Store.ClaimPausedIntentToken(intent)
	if err != nil || token == "" {
		t.Fatalf("reply claim: %q %v", token, err)
	}
	if err := task.Store.SettleIntentClaim(intent, token, "done"); err != nil {
		t.Fatal(err)
	}
	task.Notify()
	waitUntil(t, "the answered task to settle", func() bool { return done(task) })

	// Resumed: paused -> open, then run by a worker.
	task, intent = start(true)
	waits(task)
	if ok, err := task.Store.CompareAndSetIntentState(intent, "paused", "open"); err != nil || !ok {
		t.Fatalf("resume: %v %v", ok, err)
	}
	if ok, err := task.Store.CompareAndSetIntentState(intent, "open", "done"); err != nil || !ok {
		t.Fatalf("finish: %v %v", ok, err)
	}
	task.Notify()
	waitUntil(t, "the resumed task to settle", func() bool { return done(task) })

	// Cancelled.
	task, intent = start(true)
	waits(task)
	if _, err := task.Store.SoftDeleteIntent(intent, "not needed"); err != nil {
		t.Fatal(err)
	}
	task.Notify()
	waitUntil(t, "the cancelled task to settle", func() bool { return done(task) })

	// Closed by hand.
	task, _ = start(true)
	if won, err := f.m.SetTaskStatusGuarded(task.ID, "done", ""); err != nil || !won {
		t.Fatalf("manual close: %v %v", won, err)
	}

	// Timed out.
	task, _ = start(true)
	f.e.settleTask(context.Background(), task, false)
	waitUntil(t, "the timed out task to settle", func() bool { return isTerminalStatus(f.m.TaskStatus(task.ID)) })
}

// A restart ends the Turbo a cut run inherited.
func TestNewManagerEndsInheritedTurbo(t *testing.T) {
	g := newGateServer(t)
	task, _ := strconv.ParseInt(g.newTask(t, db.TaskCreateOptions{Turbo: true}).ID, 10, 64)
	c, err := g.m.pg.CreateTriggeredConversation("auto", "cut by a restart", false, true, []int64{task})
	if err != nil || !c.Turbo {
		t.Fatalf("triggered chat: %+v, %v", c, err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(c.ID) })
	restarted, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	if g.m.pg.ConversationTurbo(c.ID) {
		t.Fatal("inherited Turbo survived a restart")
	}
}

// The pause of an ask_operator question carries the operator_handoff mark, so a
// goalless task waits for the answer.
func TestAskOperatorPauseIsMarkedAsHandoff(t *testing.T) {
	skipWithoutDSN(t)
	var turn atomic.Int64
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		message, finish := map[string]any{"role": "assistant", "content": "done"}, "stop"
		if turn.Add(1) == 1 {
			message, finish = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{
				"id": "t1", "type": "function",
				"function": map[string]any{"name": "ask_operator", "arguments": `{"question":"Which account should I use?"}`},
			}}}, "tool_calls"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "c", "object": "chat.completion", "model": "mock-worker",
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
		})
	}))
	defer mockLLM.Close()

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	s.allowLoopbackModels = true // the mock LLM listens on loopback
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	pid, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "mock-ask-worker", Format: "openai", BaseURL: mockLLM.URL + "/v1", Model: "mock-worker", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(pid) })
	task, err := m.CreateTaskWithOptions("ask operator", "ask the operator", db.TaskCreateOptions{LLMProfileIDs: []int64{pid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "log in"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimIntentToken(intentID, "work#1")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("intent: %v %v", intent, err)
	}
	_, worker := s.engine.snapshotFor(task)
	if worker == nil || !s.engine.beginTaskOperation(task.ID) {
		t.Fatal("no worker or no task operation")
	}
	s.engine.runIntent(ctx, task, "work#1", worker, intent, token, time.Now(), "", "")
	s.engine.decInflight(task.ID)

	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "paused" || node.BlockedReason != db.IntentPausedOperatorHandoff {
		acts, _, _ := task.Store.ActivityList(&intentID, 0, 100)
		t.Fatalf("intent after ask_operator: %+v, %v; activity %+v", node, err, acts)
	}
}
