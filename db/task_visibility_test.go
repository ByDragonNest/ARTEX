package db

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

// A restored link keeps its value: confirmed, to be confirmed, or older than
// the column (NULL).
func TestRestoreTaskRelationsKeepsTrust(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	newTask := func() int64 {
		task, err := d.CreateTask("trust restore", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task.ID
	}
	owner, yes, no, old := newTask(), newTask(), newTask(), newTask()
	raw := json.RawMessage(fmt.Sprintf(`[{"source_task_id":%d,"trusted":true,"trusted_by":"op","trusted_at":"2026-01-02T03:04:05Z"},
{"source_task_id":%d,"trusted":false,"trusted_by":""},{"source_task_id":%d}]`, yes, no, old))
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := restoreTaskRelations(tx, owner, raw); err != nil {
		t.Fatal(err)
	}
	for source, want := range map[int64]string{yes: "true op", no: "false ", old: "NULL "} {
		var got string
		if err := tx.QueryRow(`SELECT COALESCE(trusted::text,'NULL')||' '||trusted_by FROM task_relations WHERE task_id=$1 AND source_task_id=$2`, owner, source).Scan(&got); err != nil || got != want {
			t.Fatalf("source %d restored as %q, want %q (%v)", source, got, want, err)
		}
	}
}

// T reads U only when every approved company of U is also one of T's.
func TestVisibilityNeedsEveryCompanyOfTheOtherTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	var tasks, companies [2]int64
	for i := range tasks {
		task, err := d.CreateTask("all companies", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		tasks[i] = task.ID
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES($1,$1) RETURNING id`, fmt.Sprintf("d21-all-%d-%d", task.ID, time.Now().UnixNano())).Scan(&companies[i]); err != nil {
			t.Fatal(err)
		}
	}
	scope := func(task, company int64) {
		if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,company_id,source,approved_by_operator) VALUES($1,'company',$2,'manual',true)`, task, company); err != nil {
			t.Fatal(err)
		}
	}
	one, both := tasks[0], tasks[1]
	scope(one, companies[0])
	scope(both, companies[0])
	scope(both, companies[1])
	for task, want := range map[int64][]int64{one: {one}, both: {one, both}} {
		got, err := d.VisibleTaskIDs(context.Background(), task)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("task %d sees %v, want %v (%v)", task, got, want, err)
		}
	}
}
