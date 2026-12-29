package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

// heldRunProvider answers a triggered run only when its context ends, or at once
// for a message that contains "quick". One with "lingers" goes on after the stop,
// until release is closed, as a slow tool would.
type heldRunProvider struct {
	started chan string
	ended   chan error
	release chan struct{}
	slow    *atomic.Bool // hold every message
}

func (p heldRunProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	raw, _ := json.Marshal(req.Messages)
	p.started <- string(raw)
	if p.slow.Load() || !strings.Contains(string(raw), "quick") {
		<-ctx.Done()
		p.ended <- context.Cause(ctx)
		if strings.Contains(string(raw), "lingers") {
			<-p.release
		}
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	return planningText("done"), "end_turn", llm.Usage{}, nil
}

func (p heldRunProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, context.Canceled) }
}

func (p heldRunProvider) wantStart(t *testing.T, parts ...string) {
	t.Helper()
	select {
	case got := <-p.started:
		for _, part := range parts {
			if !strings.Contains(got, part) {
				t.Fatalf("run without %q: %s", part, got)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("no run started, want %v", parts)
	}
}

func (p heldRunProvider) wantEnd(t *testing.T, want error) {
	t.Helper()
	select {
	case got := <-p.ended:
		if !errors.Is(got, want) {
			t.Fatalf("the run ended with %v, want %v", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run went on")
	}
}

func (p heldRunProvider) wantQuiet(t *testing.T, s *Server) {
	t.Helper()
	s.pumpTriggers()
	select {
	case got := <-p.started:
		t.Fatalf("a run started: %s", got)
	case <-time.After(200 * time.Millisecond):
	}
}

type heldRunFixture struct {
	m   *Manager
	s   *Server
	p   heldRunProvider
	key string // a trigger agent of its own
}

func newHeldRunFixture(t *testing.T, mode, merge string, limit int) *heldRunFixture {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	key := fmt.Sprintf("held%d", time.Now().UnixNano())
	if _, err := m.pg.CreateAgent(key, "held runs", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetAgentTriggerBehavior(key, mode, merge, limit); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSchedState(schedKeyHeldTriggers, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM conversations WHERE agent_key=$1`, key)
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, schedKeyHeldTriggers)
		_ = m.pg.DeleteAgent(key)
	})
	f := &heldRunFixture{m: m, key: key, p: heldRunProvider{make(chan string, 16), make(chan error, 16), make(chan struct{}), new(atomic.Bool)}}
	f.s = f.server(t)
	return f
}

// server is a process on the fixture's database; a second one stands for a restart.
func (f *heldRunFixture) server(t *testing.T) *Server {
	t.Helper()
	s := newAdmissionTestServer(f.m, func(*Task) bool { return false }) // no planner, no worker
	s.taskAgents = map[string]*taskAgentBundle{}
	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	s.triggerQ, s.triggerActive, s.triggerCfg = map[string][]triggeredRun{}, map[string]int{}, map[string]triggerBehavior{}
	s.chatAgent = agent.NewChatAgent(f.p, "held", f.m.dir, nil, 1_000_000)
	s.chatAgent.SetNonStreaming(func() bool { return true })
	t.Cleanup(func() { cancel(); s.conversationWG.Wait() })
	s.pumpTriggers()
	return s
}

func (f *heldRunFixture) task(t *testing.T) *Task {
	t.Helper()
	task, err := f.m.CreateTaskWithOptions("held runs", "stop with the task", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if _, err := task.Store.AddGoal(map[string]any{"text": "held"}, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err := f.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	return task
}

func (f *heldRunFixture) fire(t *testing.T, task *Task, message string) {
	t.Helper()
	f.s.StartTriggeredRun(f.key, "report", message, mustTaskID(t, task.ID), true, "", "")
}

func (f *heldRunFixture) control(t *testing.T, s *Server, task *Task, action string) {
	t.Helper()
	if _, err := s.applyTaskControl(task, action); err != nil {
		t.Fatalf("%s: %v", action, err)
	}
}

func (f *heldRunFixture) saved(t *testing.T) string {
	t.Helper()
	f.s.saveHeldTriggers()
	raw, err := f.m.pg.GetSchedState(schedKeyHeldTriggers)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// stopChats is the operator's stop button on every running chat.
func (f *heldRunFixture) stopChats() (ids []int64) {
	f.s.queueMu.Lock()
	defer f.s.queueMu.Unlock()
	for id := range f.s.triggerConvs {
		f.s.cancelConversation(id)
		ids = append(ids, id)
	}
	return ids
}

func (f *heldRunFixture) idle(t *testing.T, s *Server) {
	t.Helper()
	waitPlanning(t, 10*time.Second, func() bool {
		s.queueMu.Lock()
		defer s.queueMu.Unlock()
		return len(s.triggerRuns) == 0
	})
}

func TestPauseHoldsTheReportsAndResumeStartsThemAgain(t *testing.T) {
	f := newHeldRunFixture(t, "parallel", "none", 1)
	paused, other := f.task(t), f.task(t)
	f.fire(t, paused, "report one")
	f.p.wantStart(t, "report one")
	f.fire(t, paused, "report two")
	f.fire(t, other, "quick report of the other task")

	f.control(t, f.s, paused, "pause")
	f.p.wantEnd(t, agent.AbortTriggerHeld)
	f.p.wantStart(t, "quick report of the other task") // the freed slot is not kept
	f.idle(t, f.s)
	f.p.wantQuiet(t, f.s)
	if raw := f.saved(t); strings.Count(raw, `"agent_key"`) != 2 || strings.Index(raw, "report one") > strings.Index(raw, "report two") {
		t.Fatalf("saved fires = %s, want one and two in order", raw)
	}

	// The process ends while the task is paused.
	f.s = f.server(t)
	f.p.wantQuiet(t, f.s)
	f.control(t, f.s, paused, "resume")
	f.s.pumpTriggers()
	f.p.wantStart(t, "report one")
	if raw := f.saved(t); raw != "[]" {
		t.Fatalf("still saved after the resume: %s", raw)
	}

	// An operator who stops the chat ends that report only.
	f.stopChats()
	f.p.wantEnd(t, agent.AbortChatStoppedByUser)
	f.p.wantStart(t, "report two")
}

func TestDeletingATaskDropsItsReports(t *testing.T) {
	f := newHeldRunFixture(t, "parallel", "none", 1)
	task := f.task(t)
	if err := f.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	f.fire(t, task, "report one") // a finished task still gets its reports
	f.p.wantStart(t, "report one")
	f.s.pumpTriggers()
	if !f.s.triggersPending(mustTaskID(t, task.ID), false) {
		t.Fatal("the end of the task stopped its report")
	}
	refused := func(why string) {
		t.Helper()
		if err := f.s.archiveTask(&db.TaskArchive{TaskID: mustTaskID(t, task.ID)}); err == nil || !strings.Contains(err.Error(), "still running") {
			t.Fatalf("archived with a %s report: %v", why, err)
		}
	}
	refused("running")
	// Another task takes the only place: the report is in the queue.
	other := f.task(t)
	f.fire(t, other, "report of the other task")
	f.fire(t, task, "report two")
	f.stopChats()
	f.p.wantEnd(t, agent.AbortChatStoppedByUser)
	f.p.wantStart(t, "report of the other task")
	refused("queued")
	f.stopChats()
	f.p.wantEnd(t, agent.AbortChatStoppedByUser)
	f.p.wantStart(t, "report two")
	f.fire(t, task, "report three")

	req := httptest.NewRequest("DELETE", "/api/tasks/"+task.ID, strings.NewReader("{}"))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	f.s.pgDeleteTask(rec, req)
	if rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	f.p.wantEnd(t, agent.AbortTaskDeleted)
	f.p.wantQuiet(t, f.s)
	if raw := f.saved(t); raw != "[]" || len(f.s.triggerQ) != 0 {
		t.Fatalf("fires of the deleted task are kept: %s %v", raw, f.s.triggerQ)
	}
}

func TestFailedDeletionStartsTheReportAgain(t *testing.T) {
	f := newHeldRunFixture(t, "parallel", "none", 1)
	task := f.task(t)
	f.fire(t, task, "report one")
	f.p.wantStart(t, "report one")
	if !f.s.beginTaskDelete(task.ID) {
		t.Fatal("no deletion")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := f.s.drainTriggeredRuns(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	f.p.wantEnd(t, agent.AbortTaskDeleted)
	f.p.wantQuiet(t, f.s)
	f.s.abortTaskDelete(task.ID)
	f.s.pumpTriggers()
	f.p.wantStart(t, "report one")
}

func TestPauseSplitsAMergedRun(t *testing.T) {
	f := newHeldRunFixture(t, "serial", "all", 0)
	paused, other := f.task(t), f.task(t)
	sameCustomer(t, f.m, mustTaskID(t, paused.ID), mustTaskID(t, other.ID))
	f.fire(t, other, "event zero")
	f.p.wantStart(t, "event zero")
	f.fire(t, paused, "event of the paused task")
	f.fire(t, other, "event of the other task")
	f.stopChats()
	f.p.wantEnd(t, agent.AbortChatStoppedByUser)
	f.p.wantStart(t, "event of the paused task", "event of the other task")

	f.control(t, f.s, paused, "pause")
	f.p.wantEnd(t, agent.AbortTriggerHeld)
	select {
	case got := <-f.p.started:
		if !strings.Contains(got, "event of the other task") || strings.Contains(got, "event of the paused task") {
			t.Fatalf("wrong run after the pause: %s", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the other task lost its event")
	}
	if raw := f.saved(t); strings.Count(raw, `"agent_key"`) != 1 || !strings.Contains(raw, "event of the paused task") {
		t.Fatalf("saved fires = %s", raw)
	}
}

// A pause must not repeat a run that is over: stopped by the operator but still
// closing, or stopped by its own pause_task call.
func TestPauseDoesNotRepeatAFinishedRun(t *testing.T) {
	f := newHeldRunFixture(t, "parallel", "none", 1)
	task := f.task(t)
	f.fire(t, task, "report that lingers")
	f.p.wantStart(t, "lingers")
	f.stopChats()
	f.p.wantEnd(t, agent.AbortChatStoppedByUser)
	f.control(t, f.s, task, "pause")
	close(f.p.release)
	f.idle(t, f.s)
	if raw := f.saved(t); raw != "[]" {
		t.Fatalf("a report stopped by hand waits to start again: %s", raw)
	}
	f.control(t, f.s, task, "resume")
	f.p.wantQuiet(t, f.s)

	f.fire(t, task, "critical finding, pause the task")
	f.p.wantStart(t, "critical finding")
	f.s.queueMu.Lock()
	var conv int64
	for conv = range f.s.triggerConvs {
	}
	f.s.queueMu.Unlock()
	ctx := agent.WithSourceTasks(intercept.WithConvID(t.Context(), conv), []int64{mustTaskID(t, task.ID)})
	if res, err := f.s.toolPauseTask().Call(ctx, json.RawMessage(`{"task_id":"`+task.ID+`"}`), nil); err != nil || res.IsError {
		t.Fatalf("pause_task: %+v %v", res, err)
	}
	f.p.wantEnd(t, agent.AbortTriggerHeld)
	f.idle(t, f.s)
	f.control(t, f.s, task, "resume")
	f.p.wantQuiet(t, f.s)
}

// Until the database says that a task was deleted, its reports are kept: it may
// not be loaded yet, or be archived.
func TestReportsOfATaskNotInMemoryAreKept(t *testing.T) {
	f := newHeldRunFixture(t, "parallel", "none", 1)
	task := f.task(t)
	f.control(t, f.s, task, "pause")
	f.fire(t, task, "report one")
	f.saved(t)
	f.m.mu.Lock()
	delete(f.m.tasks, task.ID)
	f.m.mu.Unlock()
	f.s = f.server(t)
	f.p.wantQuiet(t, f.s)
	if raw := f.saved(t); !strings.Contains(raw, "report one") {
		t.Fatalf("the report of a task not loaded yet is lost: %s", raw)
	}
	mark := func(value string) {
		t.Helper()
		if _, err := f.m.pg.Exec(`UPDATE tasks SET archived_at=`+value+`, deleted_at=`+value+` WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
			t.Fatal(err)
		}
	}
	mark("now()") // what archiving leaves
	f.p.wantQuiet(t, f.s)
	if raw := f.saved(t); !strings.Contains(raw, "report one") {
		t.Fatalf("the report of an archived task is lost: %s", raw)
	}
	mark("NULL")
	f.m.mu.Lock()
	f.m.tasks[task.ID] = task
	f.m.mu.Unlock()
	f.control(t, f.s, task, "resume")
	f.s.pumpTriggers()
	f.p.wantStart(t, "report one")

	// A deleted agent does not run any more.
	f.control(t, f.s, task, "pause")
	f.p.wantEnd(t, agent.AbortTriggerHeld)
	f.idle(t, f.s)
	if err := f.m.pg.DeleteAgent(f.key); err != nil {
		t.Fatal(err)
	}
	f.control(t, f.s, task, "resume")
	f.p.wantQuiet(t, f.s)
	if raw := f.saved(t); raw != "[]" {
		t.Fatalf("the report of a deleted agent still waits: %s", raw)
	}
}

func TestPauseOfAQueuedTaskStopsItsRunAtOnce(t *testing.T) {
	f := newHeldRunFixture(t, "parallel", "none", 1)
	task := f.task(t)
	task.updateLifecycle(func(state *taskLifecycleState) { state.Queued = true })
	f.fire(t, task, "task created")
	f.p.wantStart(t, "task created")
	f.control(t, f.s, task, "pause")
	f.p.wantEnd(t, agent.AbortTriggerHeld)
}

// The gate switched on during the pause applies to the report.
func TestHeldReportTakesTheGateOfTheResume(t *testing.T) {
	f := newHeldRunFixture(t, "parallel", "none", 1)
	task := f.task(t)
	task.targetGate.Store(false)
	f.fire(t, task, "report one")
	f.p.wantStart(t, "report one")
	f.control(t, f.s, task, "pause")
	f.p.wantEnd(t, agent.AbortTriggerHeld)
	f.idle(t, f.s)
	task.targetGate.Store(true)
	f.control(t, f.s, task, "resume")
	f.s.pumpTriggers()
	f.p.wantStart(t, "report one")
	var gated bool
	if err := f.m.pg.QueryRow(`SELECT target_gate FROM conversations WHERE agent_key=$1 ORDER BY id DESC LIMIT 1`, f.key).Scan(&gated); err != nil || !gated {
		t.Fatalf("the report started again without the gate: %v %v", gated, err)
	}
}

// say writes a message in the conversation as a person does and returns the answer.
func (f *heldRunFixture) say(t *testing.T, conv int64, message string, want int) string {
	t.Helper()
	w := retestRequest(f.s.pgSendConversationMessage, "POST", conv, `{"message":"`+message+`"}`)
	if w.Code != want {
		t.Fatalf("message: %d %s, want %d", w.Code, w.Body, want)
	}
	return w.Body.String()
}

// What a person asks in the conversation of a report stops with the task as well,
// and is not repeated.
func TestHandWrittenTurnStopsWithTheTask(t *testing.T) {
	f := newHeldRunFixture(t, "parallel", "none", 1)
	task := f.task(t)
	f.fire(t, task, "quick report")
	f.p.wantStart(t, "quick report")
	f.idle(t, f.s)
	var conv int64
	if err := f.m.pg.QueryRow(`SELECT id FROM conversations WHERE agent_key=$1`, f.key).Scan(&conv); err != nil {
		t.Fatal(err)
	}
	rows := func() (n int) {
		t.Helper()
		if err := f.m.pg.QueryRow(`SELECT count(*) FROM conversation_activities WHERE conversation_id=$1 AND kind='user'`, conv).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The history holds "quick report": only a message of its own is told apart.
	f.p.slow.Store(true)
	f.say(t, conv, "explain it", 202)
	f.p.wantStart(t, "explain it")
	f.control(t, f.s, task, "pause")
	f.p.wantEnd(t, agent.AbortTaskTurnPaused)
	f.idle(t, f.s)
	before := rows()
	if got := f.say(t, conv, "and now", 409); !strings.Contains(got, "is paused") {
		t.Fatalf("refusal = %s", got)
	}
	if rows() != before {
		t.Fatal("a refused message was written in the conversation")
	}
	f.p.wantQuiet(t, f.s)
	if raw := f.saved(t); raw != "[]" {
		t.Fatalf("the answer waits to start again: %s", raw)
	}
	f.control(t, f.s, task, "resume")
	f.p.wantQuiet(t, f.s)
	f.say(t, conv, "again", 202)
	f.p.wantStart(t, "again")

	if err := f.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.archiveTask(&db.TaskArchive{TaskID: mustTaskID(t, task.ID)}); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("archived with an answer in progress: %v", err)
	}
	f.s.cancelConversation(conv)
	f.p.wantEnd(t, agent.AbortChatStoppedByUser)
	f.idle(t, f.s)
	task.updateLifecycle(func(state *taskLifecycleState) { state.Stopping = true })
	if got := f.say(t, conv, "too early", 409); !strings.Contains(got, "still being stopped") {
		t.Fatalf("refusal = %s", got)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.Stopping = false })
	// Stopped between the message and the agent's start: the chat says why.
	c, err := f.m.pg.GetConversation(conv)
	if err != nil {
		t.Fatal(err)
	}
	turnCtx, turnCancel := f.s.conversationRunContext(conv, f.s.convBusyKey(conv))
	turnCancel(agent.AbortTaskTurnPaused)
	if cause := f.s.runConversationTurn(turnCtx, turnCancel, c, "x", f.s.convBusyKey(conv)); !errors.Is(cause, agent.AbortTaskTurnPaused) {
		t.Fatalf("cause = %v", cause)
	}
	var told int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM conversation_activities WHERE conversation_id=$1 AND summary='Stopped with the pause of its task'`, conv).Scan(&told); err != nil || told != 1 {
		t.Fatalf("the chat does not say why it stopped: %d %v", told, err)
	}
	f.say(t, conv, "once more", 202)
	f.p.wantStart(t, "once more")
	req := httptest.NewRequest("DELETE", "/api/tasks/"+task.ID, strings.NewReader("{}"))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	f.s.pgDeleteTask(rec, req)
	if rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	f.p.wantEnd(t, agent.AbortTaskDeleted)
	// The conversation outlives the task: a person may still write in it.
	f.say(t, conv, "after the deletion", 202)
	f.p.wantStart(t, "after the deletion")
	f.s.pumpTriggers()
	if !f.s.triggersPending(mustTaskID(t, task.ID), false) {
		t.Fatal("the answer was stopped by a task that is no longer there")
	}
}
