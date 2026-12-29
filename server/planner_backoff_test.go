package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// With work in flight a failing model is retried after each wait, not at every
// event, and an operator message tries again at once.
func TestQuietFailuresWaitWithWorkInFlightPG(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	intent, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "in-flight probe"}, 1, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	task.PlanQuietMode = true
	e.retryDelay = func(n int) (time.Duration, bool) { return time.Second, n <= pgdb.MaxPlanningFailures }
	model := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", errors.New("fixture: model unavailable")
	}}
	quietPlanner(t, e, model)
	events := func(n int, pause time.Duration) {
		for range n {
			task.NotifyDone(intent)
			time.Sleep(pause)
		}
	}
	e.Run(t.Context(), task)
	task.Notify() // the first round
	waitPlanning(t, 10*time.Second, func() bool { return model.calls.Load() == 1 })
	events(10, 30*time.Millisecond)
	if n := model.calls.Load(); n != 1 {
		t.Fatalf("%d calls inside the first wait, want 1", n)
	}
	// One attempt per wait, then only the heartbeat.
	waitPlanning(t, 15*time.Second, func() bool { return model.calls.Load() == 1+pgdb.MaxPlanningFailures })
	events(10, 200*time.Millisecond)
	if n := model.calls.Load(); n != 1+pgdb.MaxPlanningFailures {
		t.Fatalf("%d calls after the waits, want %d", n, 1+pgdb.MaxPlanningFailures)
	}
	task.operatorSpoke()
	waitPlanning(t, 5*time.Second, func() bool { return model.calls.Load() == 2+pgdb.MaxPlanningFailures })
	e.StopTask(task.ID)
}

// A recovery recorded while the task was idle does not call the model again and
// again once work has started: its deadline is past and nothing moves it.
func TestPastRecoveryDeadlineIsNotRetriedEverySecondPG(t *testing.T) {
	for _, quiet := range []bool{true, false} {
		t.Run(fmt.Sprintf("quiet=%t", quiet), func(t *testing.T) { testPastRecoveryDeadline(t, quiet) })
	}
}

func testPastRecoveryDeadline(t *testing.T, quiet bool) {
	_, task, e := planningLoopFixture(t)
	task.PlanQuietMode = quiet
	model := failingModel()
	quietPlanner(t, e, model)
	e.Run(t.Context(), task) // no intent: the first round starts at once
	waitPlanning(t, 10*time.Second, func() bool {
		p, err := task.Store.PlanningProgress(t.Context())
		return err == nil && p.Failures == 1
	})
	if _, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "work"}, 1, "running", "planner", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.pg.Exec(`UPDATE planner_progress SET next_check_at=now() WHERE exploration_id=$1`, task.ExpID); err != nil {
		t.Fatal(err)
	}
	before := model.calls.Load()
	task.Notify()
	time.Sleep(4 * time.Second)
	if n := model.calls.Load() - before; n > 1 {
		t.Fatalf("%d calls in 4 s without any event, want at most 1", n)
	}
	e.StopTask(task.ID)
}

// Once the waits are used up the heartbeat still tries.
func TestHeartbeatRetriesAfterTheLastWaitPG(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	if _, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "work"}, 1, "running", "planner", nil); err != nil {
		t.Fatal(err)
	}
	task.PlanQuietMode = true
	e.retryDelay = func(int) (time.Duration, bool) { return 0, false }
	e.heartbeatEvery = 500 * time.Millisecond
	model := failingModel()
	quietPlanner(t, e, model)
	e.Run(t.Context(), task)
	task.Notify()
	waitPlanning(t, 10*time.Second, func() bool { return model.calls.Load() >= 3 })
	e.StopTask(task.ID)
}

// Goals and hints written by agents wait like any other event, a goal changed by
// an agent included, and reach the model at the next attempt.
func TestAgentWritesDoNotEndTheWaitPG(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	if _, err := task.Store.AddNode(pgdb.KindIntent, map[string]any{"summary": "work"}, 1, "running", "planner", nil); err != nil {
		t.Fatal(err)
	}
	task.PlanQuietMode = true
	e.retryDelay = func(int) (time.Duration, bool) { return time.Hour, true }
	var seen atomic.Value
	model := &planningLoopProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		raw, _ := json.Marshal(req.Messages)
		seen.Store(string(raw))
		return llm.Message{}, "", errors.New("fixture: model unavailable")
	}}
	quietPlanner(t, e, model)
	e.Run(t.Context(), task)
	task.Notify()
	waitPlanning(t, 10*time.Second, func() bool { return model.calls.Load() == 1 })
	if _, err := task.Store.AddGoal(map[string]any{"text": "AGENT_GOAL"}, "orchestrator"); err != nil {
		t.Fatal(err)
	}
	task.NotifyGoal([]string{"AGENT_GOAL"})
	for _, origin := range []string{"mainagent", "orchestrator", "jepa"} {
		task.NotifyHint(origin, []string{"HINT_OF_" + origin})
		time.Sleep(200 * time.Millisecond)
	}
	if n := model.calls.Load(); n != 1 {
		t.Fatalf("%d calls after agent writes, want 1", n)
	}
	task.operatorSpoke()
	waitPlanning(t, 5*time.Second, func() bool { return model.calls.Load() == 2 })
	prompt, _ := seen.Load().(string)
	for _, want := range []string{"AGENT_GOAL", "HINT_OF_mainagent", "HINT_OF_orchestrator", "HINT_OF_jepa"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("%s did not reach the model", want)
		}
	}
	e.StopTask(task.ID)
}

// The interface's goal command and a chat message are gestures of the operator.
func TestOperatorGesturesAreCountedPG(t *testing.T) {
	m, s := runtimeGuardServer(t)
	task, err := m.CreateTaskWithOptions("gestures", "goal", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.engine.StopTask(task.ID); _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	counted := func(step string, want uint64, act func()) {
		t.Helper()
		before := task.operatorSignals.Load()
		act()
		if n := task.operatorSignals.Load() - before; n != want {
			t.Fatalf("%s: %d operator gestures, want %d", step, n, want)
		}
	}
	counted("agent writes", 0, func() {
		task.NotifyGoal([]string{"g"})
		task.NotifyHint(agent.MainAgentHintOrigin, []string{"h"})
		task.NotifyHint("orchestrator", []string{"h"})
	})
	counted("goal added in the interface", 1, func() {
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"text":"operator goal","confirm_direct_egress":true}`))
		r.SetPathValue("id", task.ID)
		w := httptest.NewRecorder()
		s.addGoal(w, r)
		if w.Code != 200 {
			t.Fatalf("addGoal: %d %s", w.Code, w.Body)
		}
	})
	counted("chat message", 1, func() {
		if _, _, err := s.startTaskChat(task, taskChatTurn{Message: "status"}); err != nil {
			t.Fatal(err)
		}
	})
}

func failingModel() *planningLoopProvider {
	return &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return llm.Message{}, "", errors.New("fixture: model unavailable")
	}}
}

// The queue has a limit: the oldest events are summarised, the operator's are
// kept and every finding stays named.
func TestQueuedTriggersAreBounded(t *testing.T) {
	task := &Task{}
	var evs []agent.TriggerEvent
	evs = append(evs, agent.TriggerEvent{Kind: "hint", HintOrigin: "human", Hints: []string{"STOP"}},
		agent.TriggerEvent{Kind: "goal_waived", Detail: "waived"})
	for i := range 40 {
		evs = append(evs, agent.TriggerEvent{Kind: "finding", FindingNodeID: int64(1000 + i)},
			agent.TriggerEvent{Kind: "done", IntentID: int64(i + 1)},
			agent.TriggerEvent{Kind: "hint", HintOrigin: "orchestrator", Hints: []string{"note"}})
	}
	// One at a time, as during a wait: the operator's events are the oldest.
	for _, ev := range evs {
		task.pendingTriggers = append(task.pendingTriggers, ev)
		task.capQueuedTriggers()
	}
	got := task.drainTriggers()
	if len(got) > maxQueuedTriggers {
		t.Fatalf("%d events queued, limit %d", len(got), maxQueuedTriggers)
	}
	if got[0].Kind != "omitted" || got[0].Omitted == nil {
		t.Fatalf("no summary at the head: %+v", got[0])
	}
	findings := map[int64]bool{}
	for _, id := range got[0].Omitted.Findings {
		findings[id] = true
	}
	operator := 0
	for _, ev := range got[1:] {
		switch {
		case ev.Kind == "omitted":
			t.Fatal("two summaries")
		case ev.Kind == "finding":
			findings[ev.FindingNodeID] = true
		case neverSummarised(ev):
			operator++
		}
	}
	if len(findings) != 40 || operator != 2 {
		t.Fatalf("%d findings and %d operator events left, want 40 and 2", len(findings), operator)
	}
	o := got[0].Omitted
	if total := len(got) - 1 + len(o.Intents) + len(o.Findings) + o.Callbacks + o.Other; total != len(evs) {
		t.Fatalf("%d events accounted for, want %d", total, len(evs))
	}
}
