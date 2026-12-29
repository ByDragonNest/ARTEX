package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A duplicate owned by another task of the same customer is named by number
// only, with the one way forward that works; a task of another customer is never
// mentioned (D-53).
func TestReportFindingDuplicateOfAnotherTask(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	stamp := time.Now().UnixNano()
	company := func(name string) int64 {
		id, _, err := d.Companies().UpsertCompany(fmt.Sprintf("%s %d", name, stamp), "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, id) })
		return id
	}
	a, b := company("DupA"), company("DupB")
	task := func(companyID int64) (int64, *ToolSet) {
		created, err := d.CreateTaskWithOptions("dup", "goal", db.TaskCreateOptions{CompanyIDs: []int64{companyID}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(created.ID); _ = d.DeleteTask(created.ID) })
		ts := NewToolSet(d.Exploration(created.ExplorationID), "worker-1")
		ts.SetTaskID(created.ID)
		return created.ID, ts
	}
	_, foreign := task(b)
	sameID, same := task(a)
	_, me := task(a)
	asset, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: fmt.Sprintf("dup-%d.example", stamp), TaskID: sameID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{asset}) })

	report := func(ts *ToolSet, extra string) string {
		res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"sqli","severity":"high","name":"SECRET-TITLE","summary":"GET /api/items?id= is injectable","asset_ids":[%d]%s}`, asset, extra))
		if res.IsError {
			t.Fatal(res.Flatten())
		}
		return res.Flatten()
	}
	report(foreign, "")
	if got := report(same, ""); !strings.HasPrefix(got, "finding recorded:") {
		t.Fatalf("a finding of another customer must not suppress this one: %s", got)
	}

	// Deterministic fingerprint, then the decision model.
	check := func(got string) {
		t.Helper()
		for _, want := range []string{fmt.Sprintf("task #%d", sameID), "read-only", "force_register=true"} {
			if !strings.Contains(got, want) {
				t.Fatalf("answer lacks %q: %s", want, got)
			}
		}
		for _, banned := range []string{"update_finding_report with", "SECRET-TITLE"} {
			if strings.Contains(got, banned) {
				t.Fatalf("answer must not contain %q: %s", banned, got)
			}
		}
	}
	check(report(me, ""))
	sameNodes := findingNodes(t, same)
	if len(sameNodes) != 1 {
		t.Fatalf("findings of the other task = %d", len(sameNodes))
	}
	// The decision model is asked about other tasks only once this one has a
	// finding of its own; force_register records it.
	if got := report(me, `,"force_register":true`); !strings.HasPrefix(got, "finding recorded:") {
		t.Fatalf("force_register must record: %s", got)
	}
	me.SetTriageClient(dupTriageClient{target: sameNodes[0].FindingID})
	res := callGuardTool(t, me.addFinding(), fmt.Sprintf(`{"vulnclass":"xss","severity":"high","summary":"reflected script","asset_ids":[%d]}`, asset))
	check(res.Flatten())
}

func TestReportFindingWarnsOnUnrecognizedSeverity(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("severity warning", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	for severity, warned := range map[string]bool{"boh": true, "High (CVSS 8.1)": false, "Info": false} {
		res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"x","severity":%q,"summary":"finding %s"}`, severity, severity))
		if res.IsError || !strings.HasPrefix(res.Flatten(), "finding recorded:") {
			t.Fatalf("%q: the finding must always be recorded: %s", severity, res.Flatten())
		}
		if got := strings.Contains(res.Flatten(), "severity_note"); got != warned {
			t.Fatalf("%q: warning = %v, want %v: %s", severity, got, warned, res.Flatten())
		}
	}
}
