package db

import (
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"
)

// D-45: the filter takes a task id, and a tool_use_id shared by two tasks pairs
// each call with its own output only.
func TestCommandsByTaskKeepOutputsApart(t *testing.T) {
	d := openTargetDB(t)
	// Keep task and exploration ids apart: equal ones would hide a filter that
	// reads the task id as an exploration id.
	if _, err := d.Exec(`SELECT setval(pg_get_serial_sequence('explorations','id'),
GREATEST(nextval(pg_get_serial_sequence('explorations','id')), nextval(pg_get_serial_sequence('tasks','id'))) + 1000)`); err != nil {
		t.Fatal(err)
	}
	use := "d45-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	var tasks []*Task
	for _, out := range []string{"first output", "second output"} {
		task, err := d.CreateTask("d45 "+out, "commands", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		if task.ID == task.ExplorationID {
			t.Fatalf("task and exploration share id %d", task.ID)
		}
		for _, row := range [][2]string{{"tool_use", "in"}, {"tool_result", out}} {
			if _, err := d.Exec(`INSERT INTO activity(exploration_id, kind, tool, tool_use_id, detail) VALUES ($1,$2,$3,$4,$5)`,
				task.ExplorationID, row[0], use, use, row[1]); err != nil {
				t.Fatal(err)
			}
		}
		tasks = append(tasks, task)
	}
	all, total, err := d.ListCommands(nil, use, 0, 10)
	if err != nil || total != 2 || len(all) != 2 {
		t.Fatalf("both tasks: total=%d rows=%+v err=%v", total, all, err)
	}
	stats, err := d.ToolStats(nil, use)
	if err != nil || len(stats) != 1 || stats[0].Total != 2 {
		t.Fatalf("stats = %+v %v", stats, err)
	}
	for i, want := range []string{"first output", "second output"} {
		id := tasks[i].ID
		rows, total, err := d.ListCommands(&id, use, 0, 10)
		if err != nil || total != 1 || len(rows) != 1 || rows[0].Output != want || rows[0].TaskID == nil || *rows[0].TaskID != id {
			t.Fatalf("task %d: total=%d rows=%+v err=%v", id, total, rows, err)
		}
		stats, err := d.ToolStats(&id, use)
		if err != nil || len(stats) != 1 || stats[0].Total != 1 {
			t.Fatalf("task %d stats = %+v %v", id, stats, err)
		}
	}
	unknown := int64(1) << 62
	if rows, total, err := d.ListCommands(&unknown, "", 0, 10); err != nil || total != 0 || len(rows) != 0 {
		t.Fatalf("unknown task: total=%d rows=%d err=%v", total, len(rows), err)
	}
}

// One task reusing a tool_use_id: a call gets its own result or none. A call
// made while another one under the id was still open gets none.
func TestCommandsReusedToolUseID(t *testing.T) {
	d := openTargetDB(t)
	use := "d45r-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := d.CreateTask("d45 reused id", "commands", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	for _, row := range [][3]string{
		{"w1", "tool_use", "one"}, {"w1", "tool_result", "out one"},
		{"w1", "tool_use", "never answered"},
		{"w1", "tool_use", "three"},
		{"w2", "tool_use", "other worker"},
		{"w1", "tool_result", "out three"}, {"w2", "tool_result", "out other"},
		{"w1", "tool_use", "four"}, {"w1", "tool_result", "out four"},
	} {
		if _, err := d.Exec(`INSERT INTO activity(exploration_id, worker, kind, tool, tool_use_id, detail, is_error) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			task.ExplorationID, row[0], row[1], use, use, row[2], row[2] == "out three"); err != nil {
			t.Fatal(err)
		}
	}
	rows, total, err := d.ListCommands(nil, use, 0, 20)
	if err != nil || total != 5 || len(rows) != 5 {
		t.Fatalf("total=%d rows=%+v err=%v", total, rows, err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Command] = r.Output
		if r.OutputAmbiguous {
			got[r.Command] = "ambiguous " + r.Output
		}
	}
	want := map[string]string{"one": "out one", "never answered": "ambiguous ", "three": "ambiguous ",
		"four": "out four", "other worker": "out other"}
	if !maps.Equal(got, want) {
		t.Fatalf("outputs = %v, want %v", got, want)
	}
	stats, err := d.ToolStats(nil, use)
	if err != nil || len(stats) != 1 || stats[0].Total != 5 || stats[0].Errors != 0 {
		t.Fatalf("stats = %+v %v", stats, err)
	}
}

// Two calls of one turn under one id, then their results: nothing says which is
// whose, so neither the list nor the tool-call trigger attributes them. Two
// workers under one id are told apart, with one event per result.
func TestReusedToolUseIDIsNotGuessed(t *testing.T) {
	d := openTargetDB(t)
	task, err := d.CreateTask("reused id", "commands", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	base := "reused-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	insert := func(use string, rows ...[3]string) (first int64) {
		for _, row := range rows {
			var id int64
			if err := d.QueryRow(`INSERT INTO activity(exploration_id, worker, kind, tool, tool_use_id, detail) VALUES ($1,$2,$3,$4,$4,$5) RETURNING id`,
				task.ExplorationID, row[0], row[1], use, row[2]).Scan(&id); err != nil {
				t.Fatal(err)
			}
			if first == 0 {
				first = id
			}
		}
		return first
	}
	events := func(use string, first int64) []string {
		all, err := d.NewToolCallsSince(first - 1)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range all {
			if e.Tool == use {
				got = append(got, e.ToolInput+" -> "+e.ToolOutput)
			}
		}
		return got
	}

	turn := base + "-turn"
	first := insert(turn, [3]string{"w1", "tool_use", "one"}, [3]string{"w1", "tool_use", "two"},
		[3]string{"w1", "tool_result", "out one"}, [3]string{"w1", "tool_result", "out two"})
	rows, _, err := d.ListCommands(nil, turn, 0, 20)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows = %+v %v", rows, err)
	}
	for _, r := range rows {
		if r.Output != "" || !r.OutputAmbiguous {
			t.Errorf("same turn: %q was given %q", r.Command, r.Output)
		}
	}
	want := []string{unknownCallInput + " -> out one", unknownCallInput + " -> out two"}
	if got := events(turn, first); !slices.Equal(got, want) {
		t.Errorf("same turn events = %q", got)
	}

	two := base + "-two"
	first = insert(two, [3]string{"w1", "tool_use", "in one"}, [3]string{"w2", "tool_use", "in two"},
		[3]string{"w1", "tool_result", "out one"}, [3]string{"w2", "tool_result", "out two"})
	want = []string{"in one -> out one", "in two -> out two"}
	if got := events(two, first); !slices.Equal(got, want) {
		t.Errorf("two workers events = %q", got)
	}

	// A goal proof reads the call of its result by the same rule.
	inputs := func(use string) (got []string) {
		rows, err := d.Query(`SELECT id FROM activity WHERE exploration_id=$1 AND tool_use_id=$2 AND kind='tool_result' ORDER BY id`, task.ExplorationID, use)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			_, input, err := d.Exploration(task.ExplorationID).ActivityToolCall(id)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, input)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := inputs(two); !slices.Equal(got, []string{"in one", "in two"}) {
		t.Errorf("two workers inputs = %q", got)
	}
	if got := inputs(turn); !slices.Equal(got, []string{"", ""}) {
		t.Errorf("same turn inputs = %q", got)
	}
}
