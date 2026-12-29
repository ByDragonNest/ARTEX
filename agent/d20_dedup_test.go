package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A finding of a task reached through a link nobody trusted is offered to
// neither duplicate check.
func TestDuplicateChecksSkipUnseenLinkedTask(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	source := p43BenchTask(t, d, "dedup-unseen-source")
	mine := p43BenchTask(t, d, "dedup-unseen-mine")
	if _, err := d.Exec(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, mine.ID, source.ID); err != nil {
		t.Fatal(err)
	}
	in := db.RecordFindingInput{TaskID: source.ID, VulnClass: "sqli", Name: "n", Severity: "high",
		Summary: "GET https://unseen.example.test/rest/search?q= is concatenated into SQL"}
	rec, err := d.Exploration(source.ExplorationID).RecordFinding(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(mine.ExplorationID), "worker-1")
	ts.SetTaskID(mine.ID)
	ts.SetTriageClient(dupTriageClient{target: rec.FindingID})
	in.TaskID = mine.ID
	if FindingFingerprint(in) == "" {
		t.Fatal("fixture has no fingerprint")
	}
	if m, ok := ts.fingerprintDuplicate(in); ok {
		t.Fatalf("fingerprint check matched an unseen finding: %+v", m)
	}
	if ans, ok := ts.triageDuplicate(t.Context(), in); ok {
		t.Fatalf("triage check was offered an unseen finding: %+v", ans)
	}
}

type refusingRecorder struct{}

func (refusingRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("traffic old-1 is not valid proof of this finding")
}

// An old hint whose references no longer bind refuses the finding, and the
// answer says so and how to register it.
func TestStaleHintRefusalSaysWhatToDo(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task := p43BenchTask(t, d, "stale-hint")
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetFindingRecorder(refusingRecorder{})
	policy := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(policy) })
	hint := addGuardNode(t, d.Exploration(task.ExplorationID), db.KindHint,
		map[string]any{"text": "h", "traffic_refs": []db.TrafficRef{{TrafficID: "old-1"}}}, "active")
	res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"sqli","severity":"high","summary":"s","evidence_hint_id":%d}`, hint))
	out := res.Flatten()
	if !res.IsError || !strings.Contains(out, "NOT registered") || !strings.Contains(out, "without evidence_hint_id") {
		t.Fatalf("answer = %v %s", res.IsError, out)
	}
}
