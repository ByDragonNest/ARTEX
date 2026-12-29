package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/harness"
	actool "github.com/Autumn-27/norma/tool"
)

// killSandbox is a runner whose kill fails a given number of times, or blocks.
type killSandbox struct {
	stubSandboxClient
	killMu   sync.Mutex
	failures int
	block    chan struct{}
}

func (k *killSandbox) Kill(ctx context.Context, _ string) (sandbox.KillResponse, error) {
	k.killMu.Lock()
	block, fail := k.block, k.failures > 0
	if fail {
		k.failures--
	}
	k.killMu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return sandbox.KillResponse{}, ctx.Err()
		}
	}
	if fail {
		return sandbox.KillResponse{}, sandbox.ErrRunnerUnavailable
	}
	return sandbox.KillResponse{Killed: true}, nil
}

func pauseOwnerFixture(t *testing.T) (*Server, *Task) {
	t.Helper()
	m, s, task := newSandboxPauseTestTask(t)
	t.Cleanup(restoreConcurrencySetting(t, m))
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	s.engine.localCleanup = func(string, ExecPrivilege) error { return nil }
	return s, task
}

// liveServer lets background retries run, with short delays. The returned stop
// cancels the server again, so a resume afterwards starts no engine loop.
func liveServer(t *testing.T, s *Server) (stop context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	prevMin, prevMax := stopRetryMin, stopRetryMax
	stopRetryMin, stopRetryMax = 300*time.Millisecond, 300*time.Millisecond
	s.ctx = ctx
	t.Cleanup(func() {
		cancel()
		stopRetryMin, stopRetryMax = prevMin, prevMax
	})
	return cancel
}

// reload replaces the live handle with one read back from the database.
func reload(t *testing.T, s *Server, task *Task) *Task {
	t.Helper()
	row, err := s.m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || row == nil {
		t.Fatalf("read task: %v", err)
	}
	restored := s.m.taskFromPG(row)
	s.m.mu.Lock()
	s.m.tasks[restored.ID] = restored
	s.m.mu.Unlock()
	return restored
}

func waitStopped(t *testing.T, task *Task) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); task.lifecycleSnapshot().Stopping; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("task is still stopping")
		}
	}
}

func storedPause(t *testing.T, s *Server, task *Task) (paused bool, owner string) {
	t.Helper()
	row, err := s.m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || row == nil {
		t.Fatalf("read task: %v", err)
	}
	return row.Paused, row.EndReason
}

func toolOutput(t *testing.T, tool actool.CoreTool, in string) string {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(in), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res)
	return string(raw)
}

func chatTool(t *testing.T, s *Server, task *Task, name string) actool.CoreTool {
	t.Helper()
	tsx := agent.NewToolSet(task.Store, "human")
	tsx.SetResumeTask(func() string { return s.reviveTaskFromChat(task) })
	for _, tool := range tsx.MainAgentTools() {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("no tool %s", name)
	return nil
}

func TestOperatorPauseSurvivesEveryAgentPath(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	const note = "the task stays paused by the operator's decision"
	orchestrator, err := s.delegateToTask(context.Background(),
		json.RawMessage(`{"task_id":"`+task.ID+`","text":"orchestrator goal"}`), (*agent.ToolSet).SetGoalsTool)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(orchestrator)
	results := map[string]string{
		"orchestrator set_goals": string(raw),
		"chat set_goals":         toolOutput(t, chatTool(t, s, task, "set_goals"), `{"text":"chat goal"}`),
		"chat add_intent":        toolOutput(t, chatTool(t, s, task, "add_intent"), `{"summary":"probe the login"}`),
	}
	for path, got := range results {
		if !strings.Contains(got, note) {
			t.Errorf("%s did not tell the agent why: %s", path, got)
		}
	}
	if paused, owner := storedPause(t, s, task); !paused || owner != "" || !s.engine.IsPaused(task.ID) {
		t.Fatalf("an agent lifted the operator's pause: paused=%v owner=%q", paused, owner)
	}
	// The same goal added by the operator resumes it.
	s.reviveTask(task)
	if paused, _ := storedPause(t, s, task); paused {
		t.Fatal("the operator's own goal did not resume the task")
	}
}

func TestAgentPauseIsLiftedByGoalUntilOperatorTakesOver(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	orchestratorPause := func() {
		t.Helper()
		if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortPausedByOrchestrator); err != nil {
			t.Fatal(err)
		}
	}
	orchestratorPause()
	if _, owner := storedPause(t, s, task); owner != db.PauseOwnerAgent {
		t.Fatalf("owner = %q", owner)
	}
	if dto := taskDTO(task, s.resolvedTaskStatus(task)); dto.PauseOwner != "agent" || dto.Stopping {
		t.Fatalf("dto = %q stopping=%v", dto.PauseOwner, dto.Stopping)
	}
	if note := s.reviveTaskFromAgent(task); note != "" {
		t.Fatalf("agent pause held against an agent: %s", note)
	}
	if paused, _ := storedPause(t, s, task); paused {
		t.Fatal("goal did not resume an agent pause")
	}

	orchestratorPause()
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatalf("take over: %v", err)
	}
	// Neither an agent nor the sandbox can take it back.
	if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortPausedByOrchestrator); err == nil {
		t.Fatal("agent paused an already paused task")
	}
	s.pauseTaskForSandboxFailure(task.ID, sandbox.ErrRunnerUnavailable)
	if note := s.reviveTaskFromAgent(task); note == "" {
		t.Fatal("agent lifted a pause the operator took over")
	}
	if paused, owner := storedPause(t, s, task); !paused || owner != "" {
		t.Fatalf("paused=%v owner=%q", paused, owner)
	}
}

func TestUnmarkedPauseIsTheOperators(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	for _, reason := range []string{"", "budget", "something else"} {
		if _, err := s.m.pg.Exec(`UPDATE tasks SET paused=true, end_reason=$2 WHERE id=$1`, task.ID, reason); err != nil {
			t.Fatal(err)
		}
		reloaded := reload(t, s, task)
		if note := s.reviveTaskFromAgent(reloaded); note != errHeldByOperator.Error() {
			t.Fatalf("end_reason %q: note = %q", reason, note)
		}
	}
}

func TestPauseIsStoppingUntilKillIsConfirmed(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	stop := liveServer(t, s)
	// The first attempt and one retry fail, the next one succeeds.
	s.engine.SetSandbox(&killSandbox{failures: 2}, sandbox.ModeRequired, t.TempDir())
	result, err := s.applyTaskControlWithCause(task, "pause", agent.AbortPausedByOrchestrator)
	if !errors.Is(err, sandbox.ErrRunnerUnavailable) || !result.Paused {
		t.Fatalf("pause = %+v, %v; want an unconfirmed stop", result, err)
	}
	dto := taskDTO(task, s.resolvedTaskStatus(task))
	if !dto.Stopping || dto.StopError == "" || dto.Status != "paused" {
		t.Fatalf("dto = %+v", dto)
	}
	if _, err := s.applyTaskControl(task, "resume"); !errors.Is(err, errLocalPauseIncomplete) {
		t.Fatalf("resume while stopping: %v", err)
	}
	if note := s.reviveTaskFromAgent(task); note != errHeldStopping.Error() {
		t.Fatalf("agent note while stopping = %q", note)
	}
	waitStopped(t, task)
	if state := task.lifecycleSnapshot(); state.StopError != "" || !state.Paused {
		t.Fatalf("state = %+v", state)
	}
	stop()
	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
}

func TestSafetyPauseIsTheOperatorsToLift(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	stop := liveServer(t, s)
	kill := &killSandbox{failures: 1000}
	s.engine.SetSandbox(kill, sandbox.ModeRequired, t.TempDir())
	if err := s.holdForSafety(task, "revocation not confirmed"); err != nil {
		t.Fatal(err)
	}
	if !task.lifecycleSnapshot().Stopping {
		t.Fatal("safety pause not stopping with the kill failing")
	}
	if note := s.reviveTaskFromAgent(task); note != errHeldForSafety.Error() {
		t.Fatalf("note = %q", note)
	}
	if _, err := s.applyTaskControl(task, "resume"); !errors.Is(err, errLocalPauseIncomplete) {
		t.Fatalf("resume before the stop is confirmed: %v", err)
	}
	kill.killMu.Lock()
	kill.failures = 0
	kill.killMu.Unlock()
	waitStopped(t, task)
	if _, owner := storedPause(t, s, task); owner != db.PauseOwnerSafety {
		t.Fatalf("owner = %q", owner)
	}
	if note := s.reviveTaskFromAgent(task); note != errHeldForSafety.Error() {
		t.Fatalf("note after the stop = %q", note)
	}
	stop()
	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
}

func TestRestoredPauseIsStoppingWithoutBlockingStartup(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortPausedByOrchestrator); err != nil {
		t.Fatal(err)
	}
	liveServer(t, s)
	kill := &killSandbox{block: make(chan struct{})}
	s.engine.SetSandbox(kill, sandbox.ModeRequired, t.TempDir())
	restored := reload(t, s, task)

	started := time.Now()
	s.restorePause(restored)
	if time.Since(started) > time.Second {
		t.Fatal("restoring the pause waited for the runner")
	}
	if state := restored.lifecycleSnapshot(); !state.Stopping || state.PauseOwner != db.PauseOwnerAgent || !s.engine.IsPaused(restored.ID) {
		t.Fatalf("state = %+v", state)
	}
	if _, err := s.applyTaskControl(restored, "resume"); !errors.Is(err, errLocalPauseIncomplete) {
		t.Fatalf("resume while stopping: %v", err)
	}
	close(kill.block)
	waitStopped(t, restored)
}

func TestUnsupportedLocalStopIsNotSuccess(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	s.engine.localCleanup = func(string, ExecPrivilege) error { return errLocalStopUnsupported }
	result, err := s.applyTaskControl(task, "pause")
	if !errors.Is(err, errLocalStopUnsupported) || !result.Paused {
		t.Fatalf("pause = %+v, %v", result, err)
	}
	if state := task.lifecycleSnapshot(); state.Stopping || state.StopError == "" {
		t.Fatalf("state = %+v", state)
	}
	// Nothing can ever confirm it, so the operator is warned and may resume.
	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
	if dto := taskDTO(task, s.resolvedTaskStatus(task)); dto.StopError != "" || dto.Stopping {
		t.Fatalf("stale stop error after resume: %+v", dto)
	}
}

type allowHooks struct{ harness.HookRunner }

func (allowHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}

func TestPausedTaskChatRunsNoCommand(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	hooks := s.pausedChatGuard(task, allowHooks{})
	blocked := func(name string) bool {
		block, _, _ := hooks.PreToolUse(context.Background(), name, nil)
		return block
	}
	if blocked("Bash") {
		t.Fatal("running task restricted")
	}
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Bash", "WebFetch", "RawHTTP", "mcp__browser__navigate", "my_custom_tool"} {
		if !blocked(name) {
			t.Errorf("paused chat may call %s", name)
		}
	}
	for _, name := range []string{"graph_overview", "set_goals", "add_hint", "Skill"} {
		if blocked(name) {
			t.Errorf("paused chat cannot call %s", name)
		}
	}
	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
	if blocked("Bash") {
		t.Fatal("resumed task still restricted")
	}
}
