package server

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func reserveEnv(t *testing.T, tokens string) {
	for _, k := range []string{"ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS"} {
		t.Setenv(k, "")
	}
	t.Setenv("ARTEX_TASK_BUDGET_TOKENS", tokens)
}

// Three workers with 115k calls: the run settles early enough that the final
// planner round is still attempted.
func TestReserveKeepsTheFinalPlannerRound(t *testing.T) {
	reserveEnv(t, "3000000")
	e := NewEngine(nil)
	resolves := 0
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		resolves++
		return nil, nil
	})
	task := &Task{ID: "5501"}
	l := testBudgetLedger(t, e, task.ID)
	call := llm.Usage{InputTokens: 115_000}
	var workers []*agent.IntentMeter
	for range 3 {
		_, m := budgetIntent(context.Background(), l)
		workers = append(workers, m)
	}
	l.Record(call)
	for !workers[0].Exhausted() {
		for _, m := range workers {
			m.Record(call)
		}
	}
	if !e.budgetBlocksClaim(task.ID) || !e.budgetSettleDue(task.ID) {
		t.Fatal("at the reserve: claims and planning must stop")
	}
	for _, m := range workers {
		m.Record(call)
		m.Finish()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, stop := e.budgetStop(ctx, task); !stop || resolves != 1 {
		t.Fatalf("stop=%v final round attempts=%d, want the wrap-up round", stop, resolves)
	}
}

// provenFindingFixture records a finding with bound proof traffic in the task.
func provenFindingFixture(t *testing.T, m *Manager, task *Task, name string) *pgdb.RecordedFinding {
	t.Helper()
	tid := mustTaskID(t, task.ID)
	host := "proof-" + name + "-" + task.ID + ".example.test"
	asset, err := m.pg.Assets().UpsertHTTPService(pgdb.UpsertHTTPServiceReq{URL: "https://" + host + "/", TaskID: tid})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := task.Store.RecordFinding(t.Context(), pgdb.RecordFindingInput{TaskID: tid, VulnClass: "x", Name: name, Severity: "low", Summary: name, AssetIDs: []int64{asset}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.DeleteFindingsByTask(tid)
		_, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, asset)
	})
	snap := pgdb.TrafficEvidenceSnapshot{SourceTrafficID: name + task.ID, URL: "https://" + host + "/a", Method: "GET"}
	snap.ID = pgdb.TrafficSnapshotID(snap)
	if err := m.pg.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
		return pgdb.AddFindingTrafficTx(tx, rec.FindingID, []pgdb.PreparedTrafficEvidence{{Ref: pgdb.TrafficRef{TrafficID: snap.SourceTrafficID, Role: "proof"}, Snapshot: snap}})
	}); err != nil {
		t.Fatal(err)
	}
	return rec
}

// Past the hard ceiling the final round is skipped, and the notice says when a
// proven finding is waiting for a larger budget.
func TestHardExhaustedNoticeNamesAProvenFinding(t *testing.T) {
	reserveEnv(t, "250000")
	for _, proven := range []bool{true, false} {
		m, task, e := planningLoopFixture(t)
		provenFindingFixture(t, m, task, "notice")
		e.proofCheck = func(context.Context, string, []string) (bool, error) { return proven, nil }
		testBudgetLedger(t, e, task.ID).RestoreSpend(agent.Spend{Tokens: 400_000, Turns: 1})
		e.settleTask(t.Context(), task, true)
		acts, _, err := task.Store.ActivityList(nil, 0, 50)
		if err != nil {
			t.Fatal(err)
		}
		var notice string
		for _, a := range acts {
			if strings.Contains(a.Summary, "skipped final planner round") {
				notice = a.Summary
			}
		}
		if notice == "" || strings.Contains(notice, "raise ARTEX_TASK_BUDGET_TOKENS") != proven {
			t.Fatalf("proven=%v notice=%q", proven, notice)
		}
	}
}
