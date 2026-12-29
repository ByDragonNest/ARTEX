package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The operator reopens a met goal; goals closed before proofs were recorded show
// as "legacy"; nothing an agent or a bot can call does the reopening.
func TestReopenGoalIsForTheOperator(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	task, err := m.CreateTaskWithOptions("reopen handler test", "Reopen a goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	gid, err := task.Store.AddGoal(map[string]any{"text": "get admin"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(gid, "met"); err != nil {
		t.Fatal(err)
	}
	node, _ := task.Store.GetNode(gid)
	if p := goalDTO(node).Proof; p == nil || p.Kind != "legacy" {
		t.Fatalf("a goal closed without proof = %+v, want legacy", p)
	}

	send := func(operator bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/goals/"+i64s(gid)+"/reopen", strings.NewReader(`{"confirm_direct_egress":true}`))
		req.SetPathValue("id", i64s(gid))
		if operator {
			req = withPrincipal(req, Principal{Username: "admin"})
		}
		rec := httptest.NewRecorder()
		s.reopenGoal(rec, req)
		return rec
	}
	if rec := send(false); rec.Code != 403 {
		t.Fatalf("without a console session: %d %s", rec.Code, rec.Body)
	}
	rec := send(true)
	var got GoalDTO
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.State != "open" || got.Proof != nil {
		t.Fatalf("reopen: %d %s", rec.Code, rec.Body)
	}
	if rec := send(true); rec.Code != 409 {
		t.Fatalf("reopening an open goal: %d %s", rec.Code, rec.Body)
	}

	names := []string{}
	for _, tool := range append(s.orchestrationTools(), s.platformTools()...) {
		names = append(names, tool.Name())
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		names = append(names, seed.Key)
	}
	for _, name := range names {
		if strings.Contains(name, "reopen") {
			t.Fatalf("tool %q lets an agent reopen", name)
		}
	}
	for _, file := range []string{"../cmd/artex-mcp-server/main.go", "../chatbridge/bridge.go"} {
		src, err := os.ReadFile(file)
		if err != nil || strings.Contains(string(src), "/reopen") {
			t.Fatalf("%s reaches the reopen route (%v)", file, err)
		}
	}

	// An installation that still holds the seeded description gets the new one;
	// an edited one stays.
	if _, err := m.pg.Exec(`UPDATE tools SET description=$1 WHERE key='prove_goal' AND system`, oldProveGoalDescription); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tools SET description='mine' WHERE key='record_capability' AND system`); err != nil {
		t.Fatal(err)
	}
	s.seedGoalProofDescriptions()
	for key, want := range map[string]string{"prove_goal": "A capability never proves a goal by itself", "record_capability": "mine"} {
		row, err := m.pg.GetTool(key)
		if err != nil || row == nil || !strings.Contains(row.Description, want) {
			t.Fatalf("%s description = %v %v, want %q", key, row, err, want)
		}
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == "record_capability" {
			_, _ = m.pg.Exec(`UPDATE tools SET description=$1 WHERE key='record_capability' AND system`, seed.Desc)
		}
	}
}

// Reviewing a proof does not lift the operator's pause, and a task that cannot
// restart says why.
func TestReopenGoalKeepsThePauseAndWarns(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	met := func() int64 {
		gid, err := task.Store.AddGoal(map[string]any{"text": "get admin"}, "human")
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SetNodeState(gid, "met"); err != nil {
			t.Fatal(err)
		}
		return gid
	}
	reopen := func(gid int64) (int, string) {
		req := httptest.NewRequest(http.MethodPost, "/api/goals/"+i64s(gid)+"/reopen", strings.NewReader(`{"confirm_direct_egress":true}`))
		req.SetPathValue("id", i64s(gid))
		rec := httptest.NewRecorder()
		s.reopenGoal(rec, withPrincipal(req, Principal{Username: "admin"}))
		var out struct {
			Warning string `json:"warning"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.Warning
	}
	gid := met()
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	code, warning := reopen(gid)
	if paused, _ := storedPause(t, s, task); code != 200 || !paused || !s.engine.IsPaused(task.ID) || !strings.Contains(warning, errHeldByOperator.Error()) {
		t.Fatalf("reopen on a paused task: code=%d paused=%v warning=%q", code, paused, warning)
	}
}

// A goal reopened while the round ran keeps the task from concluding.
func TestConcludeGoalsMetRereadsTheGoals(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	gid, err := task.Store.AddGoal(map[string]any{"text": "get admin"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	s.engine.concludeGoalsMet(task)
	if status := task.lifecycleSnapshot().Status; status == "done" {
		t.Fatal("a task with an open goal was concluded")
	}
	if err := task.Store.SetNodeState(gid, "met"); err != nil {
		t.Fatal(err)
	}
	s.engine.concludeGoalsMet(task)
	if status := task.lifecycleSnapshot().Status; status != "done" {
		t.Fatalf("status = %q, want done", status)
	}
}

// The final round of a timed out or over budget task does not end it as
// completed while a goal is open.
func TestSettledStatusRereadsTheGoals(t *testing.T) {
	s, task := pauseOwnerFixture(t)
	gid, err := task.Store.AddGoal(map[string]any{"text": "get admin"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.engine.settledStatus(task, true); got != "timeout" {
		t.Fatalf("status with an open goal = %q, want timeout", got)
	}
	if err := task.Store.SetNodeState(gid, "met"); err != nil {
		t.Fatal(err)
	}
	if got := s.engine.settledStatus(task, true); got != "done" {
		t.Fatalf("status with every goal met = %q, want done", got)
	}
	if got := s.engine.settledStatus(task, false); got != "timeout" {
		t.Fatalf("status without a met judgment = %q, want timeout", got)
	}
}
