package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// funcSandbox is a runner whose kill is scripted by the test.
type funcSandbox struct {
	stubSandboxClient
	calls atomic.Int64
	kill  func(ctx context.Context, n int64, id string) error
}

func (f *funcSandbox) Kill(ctx context.Context, id string) (sandbox.KillResponse, error) {
	if err := f.kill(ctx, f.calls.Add(1), id); err != nil {
		return sandbox.KillResponse{}, err
	}
	return sandbox.KillResponse{Killed: true}, nil
}

func useKill(s *Server, kill func(context.Context, int64, string) error) *funcSandbox {
	f := &funcSandbox{kill: kill}
	s.engine.SetSandbox(f, sandbox.ModeRequired, "")
	return f
}

func TestSecondPauseDuringARetryKeepsRetrying(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	liveServer(t, s)
	inRetry, release := make(chan struct{}), make(chan struct{})
	useKill(s, func(_ context.Context, n int64, _ string) error {
		switch n {
		case 1:
			return sandbox.ErrRunnerUnavailable
		case 2:
			close(inRetry)
			<-release
			return sandbox.ErrRunnerUnavailable
		}
		return nil
	})
	_, _ = s.applyTaskControl(task, "pause")
	<-inRetry
	if _, err := s.applyTaskControl(task, "pause"); !errors.Is(err, errLocalPauseIncomplete) {
		t.Fatalf("pause during an attempt = %v", err)
	}
	close(release)
	waitStopped(t, task)
}

func TestChatIsCancelledBeforeTheKill(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	chat, cancel := context.WithCancelCause(context.Background())
	s.chatCancel[task.ID] = cancel
	useKill(s, func(context.Context, int64, string) error {
		if chat.Err() == nil {
			return errors.New("chat still running during the kill")
		}
		return nil
	})
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
}

// A pause whose write failed is retried, and until it is saved the queue must
// not start the task.
func TestUnsavedSafetyPauseIsSavedBeforeItCounts(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	stop := liveServer(t, s)
	if err := s.m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	setHidden := func(hidden bool) {
		t.Helper()
		if _, err := s.m.pg.Exec("UPDATE tasks SET deleted_at=CASE WHEN $1 THEN now() END WHERE id=$2", hidden, task.ID); err != nil {
			t.Fatal(err)
		}
	}
	setHidden(true) // the pause write now matches no row
	if err := s.holdForSafety(task, "test"); err == nil {
		t.Fatal("unsaved pause reported success")
	}
	time.Sleep(2 * stopRetryMin)
	s.reconcileConcurrency()
	if !task.lifecycleSnapshot().Queued || !s.engine.IsPaused(task.ID) {
		t.Fatal("queue admitted a task whose safety pause is not saved")
	}
	if dto := taskDTO(task, s.resolvedTaskStatus(task)); !dto.Stopping || dto.StopError == "" {
		t.Fatalf("dto = %+v", dto)
	}
	setHidden(false)
	for deadline := time.Now().Add(5 * time.Second); task.lifecycleSnapshot().incomplete(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("pause never saved")
		}
	}
	if paused, owner := storedPause(t, s, task); !paused || owner != db.PauseOwnerSafety {
		t.Fatalf("paused=%v owner=%q", paused, owner)
	}
	stop()
}

func TestBatchPauseHaltsEveryTaskBeforeTheFirstKill(t *testing.T) {
	s, first := pauseOwnerFixture(t)
	second, err := s.m.CreateTask("second batch task", "test lifecycle only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(mustTaskID(t, second.ID)) })
	useKill(s, func(context.Context, int64, string) error {
		if !s.engine.IsPaused(first.ID) || !s.engine.IsPaused(second.ID) {
			return errors.New("another task still running")
		}
		// A restart now must find both pauses saved.
		for _, id := range []string{first.ID, second.ID} {
			var paused bool
			if err := s.m.pg.QueryRow("SELECT paused FROM tasks WHERE id=$1", id).Scan(&paused); err != nil || !paused {
				return errors.New("pause not saved before the kills")
			}
		}
		return nil
	})
	rec := httptest.NewRecorder()
	s.controlTasksBatch(rec, httptest.NewRequest(http.MethodPost, "/",
		strings.NewReader(`{"task_ids":["`+first.ID+`","`+second.ID+`"],"action":"pause"}`)))
	if strings.Contains(rec.Body.String(), "error") {
		t.Fatal(rec.Body.String())
	}
}

func TestDeletionCutsAStopAttemptShort(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	liveServer(t, s)
	inRetry := make(chan struct{})
	useKill(s, func(ctx context.Context, n int64, _ string) error {
		if n == 2 {
			close(inRetry)
			<-ctx.Done()
		}
		return sandbox.ErrRunnerUnavailable
	})
	_, _ = s.applyTaskControl(task, "pause")
	<-inRetry
	if !s.beginTaskDelete(task.ID) {
		t.Fatal("delete barrier")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.waitTaskQuiescent(ctx, task.ID); err != nil {
		t.Fatalf("deletion waited for the kill: %v", err)
	}
	// A failed deletion keeps the unfinished pause.
	s.abortTaskDelete(task.ID)
	if !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().incomplete() {
		t.Fatal("unfinished pause lost by the failed deletion")
	}
}

func TestSafetyPauseStopsLeftoversOfAFinishedTask(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	stop := liveServer(t, s)
	if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	f := useKill(s, func(_ context.Context, n int64, _ string) error {
		if n == 1 {
			return sandbox.ErrRunnerUnavailable
		}
		return nil
	})
	if err := s.holdForSafety(task, "test"); err != nil {
		t.Fatal(err)
	}
	if !task.lifecycleSnapshot().Stopping {
		t.Fatal("leftovers not being stopped")
	}
	if note := s.reviveTaskFromAgent(task); note != errHeldForSafety.Error() {
		t.Fatalf("note = %q", note)
	}
	waitStopped(t, task)
	stop()
	if f.calls.Load() < 2 || s.engine.IsPaused(task.ID) || task.lifecycleSnapshot().Status != "done" {
		t.Fatalf("calls=%d engine paused=%v", f.calls.Load(), s.engine.IsPaused(task.ID))
	}
}

func TestTaskPauseStopsItsRetestsAndAsksBeforeANewOne(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	liveServer(t, s)
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	s.chatAgent = agent.NewChatAgent(&toolScript{results: make(chan string, 8)}, "test", s.m.dir, nil, 10000)
	pg := s.m.pg
	finding, err := pg.AddFinding(mustTaskID(t, task.ID), 0, "pause-retest", "retest", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		waitRetestIdle(t, s)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, finding)
		_, _ = pg.DeleteFinding(finding)
	})
	_, conv, _, err := pg.CreateFindingRetest(context.Background(), finding, "")
	if err != nil {
		t.Fatal(err)
	}
	run, cancel := context.WithCancelCause(context.Background())
	s.chatCancel[s.convBusyKey(conv.ID)] = cancel
	killed := map[string]bool{}
	useKill(s, func(_ context.Context, _ int64, id string) error { killed[id] = true; return nil })

	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	box := "retest-" + strconv.FormatInt(conv.ID, 10)
	if run.Err() == nil || !killed[box] || !killed[task.ID] {
		t.Fatalf("running retest not stopped: cancelled=%v killed=%v", run.Err() != nil, killed)
	}
	delete(s.chatCancel, s.convBusyKey(conv.ID))
	w := retestRequest(s.startFindingRetest, http.MethodPost, finding, `{}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the source task is paused") {
		t.Fatalf("unconfirmed retest of a paused task: %d %s", w.Code, w.Body)
	}
	if err := s.m.SetTaskPauseOwner(task.ID, db.PauseOwnerAgent); err != nil {
		t.Fatal(err)
	}
	if w = retestRequest(s.startFindingRetest, http.MethodPost, finding, `{}`); w.Code != http.StatusConflict {
		t.Fatalf("unconfirmed retest of an agent-paused task: %d %s", w.Code, w.Body)
	}
	w = retestRequest(s.startFindingRetest, http.MethodPost, finding, `{"confirm_paused":true}`)
	if w.Code != http.StatusOK && w.Code != http.StatusAccepted {
		t.Fatalf("operator's confirmed retest: %d %s", w.Code, w.Body)
	}
}

// A retest is cancelled before the task's kill, which may use up all its time.
func TestRetestIsCancelledBeforeAHangingKill(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	pg := s.m.pg
	finding, err := pg.AddFinding(mustTaskID(t, task.ID), 0, "hanging-kill", "retest", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, finding)
		_, _ = pg.DeleteFinding(finding)
	})
	_, conv, _, err := pg.CreateFindingRetest(context.Background(), finding, "")
	if err != nil {
		t.Fatal(err)
	}
	run, cancel := context.WithCancelCause(context.Background())
	s.chatCancel[s.convBusyKey(conv.ID)] = cancel
	var cancelledFirst atomic.Bool
	useKill(s, func(ctx context.Context, _ int64, id string) error {
		if id != task.ID {
			return ctx.Err()
		}
		cancelledFirst.Store(run.Err() != nil)
		<-ctx.Done()
		return ctx.Err()
	})
	if _, err := s.applyTaskControl(task, "pause"); err == nil {
		t.Fatal("unconfirmed stop reported success")
	}
	if !cancelledFirst.Load() || run.Err() == nil {
		t.Fatalf("retest cancelled before the kill: %v, after it: %v", cancelledFirst.Load(), run.Err() != nil)
	}
}

// A write whose answer was lost left the row paused: the next pause accepts it,
// and never weakens the owner stored there.
func TestPauseAlreadyStoredIsAccepted(t *testing.T) {
	for _, tc := range []struct {
		stored, want string
		cause        error
	}{
		{"", "", agent.AbortPausedByOrchestrator},
		{db.PauseOwnerSafety, db.PauseOwnerSafety, agent.AbortPausedByOrchestrator},
		{db.PauseOwnerAgent, "", agent.AbortPausedByUser},
		{db.PauseOwnerAgent, db.PauseOwnerSafety, agent.AbortPausedForSafety},
		{"", "", agent.AbortPausedForSafety},
	} {
		s, task := pauseOwnerFixture(t)
		if _, err := s.m.pg.Exec("UPDATE tasks SET paused=true, paused_at=now(), end_reason=$2 WHERE id=$1", task.ID, tc.stored); err != nil {
			t.Fatal(err)
		}
		pause := func() error {
			_, err := s.applyTaskControlWithCause(task, "pause", tc.cause)
			return err
		}
		if errors.Is(tc.cause, agent.AbortPausedForSafety) {
			liveServer(t, s)
			pause = func() error { return s.holdForSafety(task, "test") }
		}
		if err := pause(); err != nil {
			t.Fatalf("%q then %v: %v", tc.stored, tc.cause, err)
		}
		waitStopped(t, task)
		state := task.lifecycleSnapshot()
		if paused, owner := storedPause(t, s, task); !paused || owner != tc.want || state.PauseOwner != tc.want || !state.Paused || state.incomplete() {
			t.Fatalf("%q then %v: paused=%v owner=%q state=%+v", tc.stored, tc.cause, paused, owner, state)
		}
	}
}

// chatTurn runs one real startTaskChat turn and returns the tool results.
func chatTurn(t *testing.T, s *Server, task *Task, script *toolScript) []string {
	t.Helper()
	s.cfgMu.Lock()
	s.llmOn, s.llmProv = true, script
	s.cfgMu.Unlock()
	s.taskAgentMu.Lock()
	if s.taskAgents == nil {
		s.taskAgents = map[string]*taskAgentBundle{}
	}
	s.taskAgents[task.ID] = &taskAgentBundle{main: agent.NewMainAgent(script, "test-model", s.m.dir, nil, 0, len(script.calls)+1)}
	s.taskAgentMu.Unlock()
	done := make(chan error, 1)
	mode, _, err := s.startTaskChat(task, taskChatTurn{Message: "go", Done: func(_ string, err error) { done <- err }})
	if err != nil || mode != "llm" {
		t.Fatalf("startTaskChat: mode=%q err=%v", mode, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("chat turn did not end")
	}
	var results []string
	for len(script.results) > 0 {
		results = append(results, <-script.results)
	}
	return results
}

func TestStartTaskChatKeepsAnOperatorPause(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	liveServer(t, s)
	var ran atomic.Int64
	previous, resolve := agent.ToolAugment(), agent.ToolResolve()
	t.Cleanup(func() { agent.SetToolAugment(previous); agent.SetToolResolve(resolve) })
	agent.SetToolResolve(nil)
	agent.SetToolAugment(func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		custom := roTool("send_probe", "sends traffic", objSchema(map[string]any{}),
			func(context.Context, json.RawMessage) (actool.Result, error) {
				ran.Add(1)
				return actool.Text("sent"), nil
			})
		return []actool.CoreTool{custom}, agent.DeferredInfo{}, func() {}
	})
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	results := chatTurn(t, s, task, &toolScript{results: make(chan string, 8), calls: []scriptedCall{
		{"set_goals", `{"text":"chat goal"}`}, {"send_probe", `{}`},
	}})
	all := strings.Join(results, "\n")
	if !strings.Contains(all, errHeldByOperator.Error()) || !strings.Contains(all, "This task is paused") || ran.Load() != 0 {
		t.Fatalf("probe runs=%d results=%s", ran.Load(), all)
	}
	if paused, _ := storedPause(t, s, task); !paused {
		t.Fatal("the chat lifted the operator's pause")
	}
}

func TestPausedTaskChatStartsNoMCPServer(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	liveServer(t, s)
	previous, resolve := agent.ToolAugment(), agent.ToolResolve()
	t.Cleanup(func() { agent.SetToolAugment(previous); agent.SetToolResolve(resolve) })
	agent.SetToolResolve(nil)
	pg := s.m.pg
	started := filepath.Join(t.TempDir(), "started")
	id, err := pg.SaveMCP(&db.MCPServer{Name: "pause-probe-" + task.ID, Transport: "stdio", Command: "sh",
		Args: []byte(`["-c","echo x >> ` + started + `"]`), Enabled: true, TimeoutSeconds: 5})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	main, err := pg.GetAgentByKey("mainagent")
	if err != nil || main == nil {
		t.Fatalf("mainagent: %v", err)
	}
	if err := pg.ToggleVisibility(main.ID, "mcp", id, true); err != nil {
		t.Fatal(err)
	}
	wireAgentAugment(pg, t.TempDir(), nil, ExecPrivilege{}, nil)
	turn := func() { chatTurn(t, s, task, &toolScript{results: make(chan string, 8)}) }

	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	turn()
	if _, err := os.Stat(started); err == nil {
		t.Fatal("a paused task's chat started the MCP server")
	}
	s.reviveTask(task)
	turn()
	if _, err := os.Stat(started); err != nil {
		t.Fatalf("control: the running task did not start the MCP server: %v", err)
	}
}
