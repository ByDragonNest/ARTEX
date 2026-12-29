package server

import (
	"database/sql"
	"database/sql/driver"
	"maps"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// triggerRow is one agent_triggers row in the column order of db.triggerCols.
func triggerRow(interval int64, onFinding, onGoal, onTool, onTimeout, onCreate bool) []driver.Value {
	return []driver.Value{
		int64(1), "agent", true, interval,
		onFinding, onGoal, onTool, onTimeout, onCreate,
		"tick", "finding", "goal", "tool", "timeout", "created",
		"report_finding", nil,
		nil, nil, nil, nil, nil,
	}
}

func recordingScheduler(t *testing.T, store *fakeSchedStore) (*Scheduler, *[]string) {
	t.Helper()
	sqlDB := sql.OpenDB(store)
	t.Cleanup(func() { _ = sqlDB.Close() })
	fired := &[]string{}
	sc := &Scheduler{pg: &db.DB{DB: sqlDB}, start: func(_, title, _ string, _ int64, _ bool, _, _ string) {
		*fired = append(*fired, title)
	}}
	return sc, fired
}

// A read that fails is not an empty watermark: nothing fires, the stored state
// stays, and the next tick fires only what is new.
func TestSchedulerReadFailureFiresNothing(t *testing.T) {
	state := map[string]string{
		schedKeyLastFinding: "41", schedKeyLastTaskCreate: "41", schedKeyLastToolCall: "0",
		schedKeyFiredGoals: "[]", schedKeyFiredTimeouts: "[]",
	}
	store := &fakeSchedStore{
		state:          maps.Clone(state),
		findings:       []int64{41, 42},
		tasks:          []fakeSchedTask{{id: 41}, {id: 42}},
		triggers:       [][]driver.Value{triggerRow(0, true, true, true, true, true)},
		failStateReads: true,
	}
	sc, fired := recordingScheduler(t, store)
	sc.init()
	sc.step()
	if len(*fired) != 0 || !maps.Equal(store.state, state) {
		t.Fatalf("fired %v, state %v", *fired, store.state)
	}
	store.failStateReads = false
	sc.step()
	if len(*fired) != 2 {
		t.Fatalf("after recovery fired %v, want the new finding and the new task", *fired)
	}
}

// An unreadable stored value is left as it is.
func TestSchedulerUnreadableStateIsKept(t *testing.T) {
	store := &fakeSchedStore{
		state:    map[string]string{schedKeyLastFinding: "x", schedKeyFiredGoals: "{"},
		findings: []int64{41},
		triggers: [][]driver.Value{triggerRow(0, true, false, false, false, false)},
	}
	sc, fired := recordingScheduler(t, store)
	sc.init()
	sc.step()
	if len(*fired) != 0 || store.state[schedKeyLastFinding] != "x" || store.state[schedKeyFiredGoals] != "{" {
		t.Fatalf("fired %v, state %v", *fired, store.state)
	}
}

// A key never written is seeded with what exists instead of firing it.
func TestSchedulerNeverWrittenStateConsumesTheBacklog(t *testing.T) {
	store := &fakeSchedStore{
		state:    map[string]string{},
		findings: []int64{41, 42},
		triggers: [][]driver.Value{triggerRow(0, true, false, false, false, false)},
	}
	sc, fired := recordingScheduler(t, store)
	sc.step()
	store.findings = append(store.findings, 43)
	sc.step()
	if len(*fired) != 1 || store.state[schedKeyLastFinding] != "43" {
		t.Fatalf("fired %v, state %v", *fired, store.state)
	}
}

func TestSchedulerWriteFailureDoesNotRepeat(t *testing.T) {
	store := &fakeSchedStore{
		state:      map[string]string{schedKeyLastFinding: "40"},
		findings:   []int64{41},
		triggers:   [][]driver.Value{triggerRow(3600, true, false, false, false, false)},
		failWrites: true,
	}
	sc, fired := recordingScheduler(t, store)
	for range 10 {
		sc.step()
	}
	// One run for the finding and one for the interval.
	if len(*fired) != 2 {
		t.Fatalf("fired %d runs in ten ticks: %v", len(*fired), *fired)
	}
	store.failWrites = false
	sc.step()
	if store.state[schedKeyLastFinding] != "41" || len(*fired) != 2 {
		t.Fatalf("state %v, fired %v", store.state, *fired)
	}
	sc.lastFire[1] = time.Now().Add(-2 * time.Hour)
	sc.step()
	if len(*fired) != 3 {
		t.Fatalf("the interval trigger did not fire when due: %v", *fired)
	}
}
