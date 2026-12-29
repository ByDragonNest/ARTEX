package db

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// twoClients is a task for client "a", with one asset of a, one of b and one
// that nobody owns. Only a is approved for the task.
func twoClients(t *testing.T) (l *attributionLab, task *Task, a, b, ofA, ofB, free int64) {
	t.Helper()
	l = newAttributionLab(t)
	task, err := l.d.CreateTask("two clients", "two clients", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = l.d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	a = l.company("client a", true, "a."+l.zone)
	b = l.company("client b", true, "b."+l.zone)
	ofA = l.sub("www.a." + l.zone)
	ofB = l.sub("secret.b." + l.zone)
	free = l.sub("free." + l.zone)
	if _, err := l.assets.AddOperatorScope(task.ID, "company", fmt.Sprint(a), "test"); err != nil {
		t.Fatal(err)
	}
	return l, task, a, b, ofA, ofB, free
}

func TestAnchorsAndLinksDoNotOpenAnotherClient(t *testing.T) {
	l, task, _, _, ofA, ofB, free := twoClients(t)
	// The agent registered b's asset on the task and anchored a fact to it.
	if _, err := l.d.Exec(`UPDATE assets SET task_ids=array_append(task_ids,$1) WHERE id=$2`, task.ID, ofB); err != nil {
		t.Fatal(err)
	}
	ts := l.d.Exploration(task.ExplorationID)
	if _, err := ts.AddNode(KindFact, map[string]any{"summary": "seen"}, 1, "confirmed", "worker", []int64{ofB, free}); err != nil {
		t.Fatal(err)
	}
	read := func() (hosts string, ids []int64, coverage int) {
		t.Helper()
		names, err := l.assets.HostsByTaskWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		visible, err := l.assets.GetVisibleByIDs(task.ID, []int64{ofA, ofB, free})
		if err != nil {
			t.Fatal(err)
		}
		for _, asset := range visible {
			ids = append(ids, asset.ID)
		}
		slices.Sort(ids)
		cov, err := l.assets.TaskCoverageWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, " "), ids, cov.Denominator
	}

	hosts, ids, coverage := read()
	if strings.Contains(hosts, "secret.b.") || !strings.Contains(hosts, "free.") {
		t.Errorf("hosts: %s", hosts)
	}
	if !slices.Equal(ids, []int64{ofA, free}) {
		t.Errorf("visible %v, want %v", ids, []int64{ofA, free})
	}
	if coverage != 2 {
		t.Errorf("coverage counts %d assets, want 2", coverage)
	}

	// The operator attaching it by hand opens it, and an agent registering it
	// again does not take that back.
	if _, err := l.assets.AttachAssetsToTask(task.ID, []int64{ofB}, "agreed with both"); err != nil {
		t.Fatal(err)
	}
	if err := l.assets.SetTaskAssetSource(task.ID, ofB, "agent", "registered again", nil); err != nil {
		t.Fatal(err)
	}
	hosts, ids, coverage = read()
	if !strings.Contains(hosts, "secret.b.") || len(ids) != 3 || coverage != 3 {
		t.Errorf("after a manual attach: hosts %s, visible %v, coverage %d", hosts, ids, coverage)
	}
}

func TestTaskDeleteKeepsCompanyAssets(t *testing.T) {
	l, task, a, b, ofA, ofB, free := twoClients(t)
	anchored := l.sub("anchored.b." + l.zone)
	if _, err := l.d.Exec(`UPDATE assets SET task_ids=ARRAY[$1::bigint] WHERE id=ANY($2::bigint[])`, task.ID, []int64{ofA, ofB, free}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.d.Exploration(task.ExplorationID).AddNode(KindFact, map[string]any{"summary": "seen"}, 1, "confirmed", "worker", []int64{anchored}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.d.DeleteTaskCascade(task.ID, true, false); err != nil {
		t.Fatal(err)
	}
	for _, kept := range []struct{ id, company int64 }{{ofA, a}, {ofB, b}, {anchored, b}} {
		var owner int64
		var tasks int
		if err := l.d.QueryRow(`SELECT company_id, cardinality(task_ids) FROM assets WHERE id=$1`, kept.id).Scan(&owner, &tasks); err != nil {
			t.Errorf("company asset %d: %v", kept.id, err)
		} else if owner != kept.company || tasks != 0 {
			t.Errorf("company asset %d: company %d, %d tasks", kept.id, owner, tasks)
		}
	}
	var left int
	if err := l.d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, free).Scan(&left); err != nil || left != 0 {
		t.Errorf("the task's own asset was kept: %d %v", left, err)
	}
}

func TestRewritingAnAppDoesNotChangeItsCompany(t *testing.T) {
	l, _, a, b, _, _, _ := twoClients(t)
	for _, req := range []UpsertAppReq{
		{Name: "app " + l.zone, BundleID: "test." + l.zone},
		{Name: "app without bundle " + l.zone},
	} {
		req.CompanyID = &b
		id, err := l.assets.UpsertApp(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = l.d.Exec(`DELETE FROM assets WHERE id=$1`, id) })
		if _, err := l.d.Exec(`UPDATE assets SET company_source='scope' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		req.CompanyID = &a
		again, err := l.assets.UpsertApp(req)
		if err != nil || again != id {
			t.Fatalf("rewrite: %d %v", again, err)
		}
		var owner int64
		var source string
		if err := l.d.QueryRow(`SELECT company_id, company_source FROM assets WHERE id=$1`, id).Scan(&owner, &source); err != nil {
			t.Fatal(err)
		}
		if owner != b || source != "scope" {
			t.Errorf("%s: company %d (%s), want %d (scope)", req.Name, owner, source, b)
		}
	}
}

// What the task recorded itself stays in its coverage even when the company is
// not linked to it, by id, type and label; nothing else about it opens.
func TestRecordedAssetsOfAnUnlinkedCompanyAreIdentifiedOnly(t *testing.T) {
	l, task, _, _, _, ofB, free := twoClients(t)
	old := l.sub("old.b." + l.zone)
	if _, err := l.d.Exec(`UPDATE assets SET task_ids=array_append(task_ids,$1) WHERE id=ANY($2::bigint[])`, task.ID, []int64{ofB, old, free}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.assets.AddAgentScope(task.ID, "root_domain", l.zone, "found", "agent"); err != nil {
		t.Fatal(err)
	}
	// Links an earlier version wrote do not count.
	for _, source := range []string{"system", "company", "legacy", "api"} {
		if err := l.assets.SetTaskAssetSource(task.ID, old, source, "earlier", nil); err != nil {
			t.Fatal(err)
		}
		if known, err := l.assets.AssetIdentities(task.ID, []int64{old}); err != nil || len(known) != 0 {
			t.Errorf("%s: %v %v", source, known, err)
		}
	}
	untested := func(id int64) string {
		t.Helper()
		list, _, err := l.assets.ListUntestedAssetsWithSources(id, "", 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		var labels []string
		for _, a := range list {
			labels = append(labels, a.Label)
		}
		return strings.Join(labels, " ")
	}
	excluded := func() int {
		t.Helper()
		list, err := l.assets.ExcludedAssetsWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range list {
			if e.Company != "client b "+l.zone {
				t.Errorf("excluded company %q", e.Company)
			}
			n += e.Count
		}
		return n
	}
	if got := untested(task.ID); strings.Contains(got, "secret.b.") {
		t.Errorf("before the task recorded it: %s", got)
	}
	// ofB and old, and the root domains of the fixture are nobody's.
	before := excluded()
	if before < 2 {
		t.Fatalf("excluded %d", before)
	}
	for _, source := range []string{"agent", "task"} {
		if err := l.assets.SetTaskAssetSource(task.ID, ofB, source, "recorded", nil); err != nil {
			t.Fatal(err)
		}
		if got := untested(task.ID); !strings.Contains(got, "secret.b.") || strings.Contains(got, "old.b.") {
			t.Errorf("%s: untested %s", source, got)
		}
		cov, err := l.assets.TaskCoverage(task.ID, task.ExplorationID)
		if err != nil {
			t.Fatal(err)
		}
		withSources, err := l.assets.TaskCoverageWithSources(task.ID)
		if err != nil || cov.Denominator != withSources.Denominator {
			t.Errorf("coverage %d and %+v, %v", cov.Denominator, withSources, err)
		}
		hosts, err := l.assets.HostsByTaskWithSources(task.ID)
		if err != nil || !slices.Contains(hosts, "secret.b."+l.zone) || slices.Contains(hosts, "old.b."+l.zone) {
			t.Errorf("counted hosts %v %v", hosts, err)
		}
		visible, err := l.assets.GetVisibleByIDs(task.ID, []int64{ofB, old})
		if err != nil || len(visible) != 0 {
			t.Errorf("%s: the record opened: %v %v", source, visible, err)
		}
		known, err := l.assets.AssetIdentities(task.ID, []int64{ofB, old, free})
		if err != nil || len(known) != 1 || known[0].ID != ofB || known[0].Label != "secret.b."+l.zone {
			t.Errorf("%s: identities %v %v", source, known, err)
		}
		if got := excluded(); got != before-1 {
			t.Errorf("%s: excluded %d, want %d", source, got, before-1)
		}
	}
	ledger, err := l.assets.CoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Excluded) != 1 || ledger.Completeness.Complete || strings.Contains(ledger.Completeness.Caveat, "client b") {
		t.Errorf("ledger %+v %+v", ledger.Excluded, ledger.Completeness)
	}
	// A finished run with assets left out is not a complete scan.
	if err := l.d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if ledger, err = l.assets.CoverageLedger(task.ID); err != nil {
		t.Fatal(err)
	}
	if ledger.Completeness.Complete || ledger.Completeness.State != "partial" {
		t.Errorf("finished with assets left out: %+v", ledger.Completeness)
	}
	// A second task on the same domain gets nothing from the first one's record.
	second, err := l.d.CreateTask("second", "second", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = l.d.Exec(`DELETE FROM tasks WHERE id=$1`, second.ID) })
	if _, err := l.assets.AddAgentScope(second.ID, "root_domain", l.zone, "found", "agent"); err != nil {
		t.Fatal(err)
	}
	if got := untested(second.ID); strings.Contains(got, "secret.b.") || !strings.Contains(got, "free.") {
		t.Errorf("second task: %s", got)
	}
}

// A company row the operator did not approve counts nothing, not even an asset
// the task recorded itself.
func TestUnapprovedCompanyRowCountsNoRecordedAsset(t *testing.T) {
	l, task, _, b, _, ofB, _ := twoClients(t)
	if _, err := l.d.Exec(`UPDATE assets SET task_ids=array_append(task_ids,$1) WHERE id=$2`, task.ID, ofB); err != nil {
		t.Fatal(err)
	}
	if err := l.assets.SetTaskAssetSource(task.ID, ofB, "agent", "recorded", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.assets.AddAgentScope(task.ID, "company", fmt.Sprint(b), "found", "agent"); err != nil {
		t.Fatal(err)
	}
	list, _, err := l.assets.ListUntestedAssetsWithSources(task.ID, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.ID == ofB {
			t.Errorf("counted through an unapproved company row: %+v", a)
		}
	}
}

// A retest, and a finding cited in chat, carry an asset's record only when the
// finding's task may read it.
func TestFindingAssetsForModelKeepOtherClientsOut(t *testing.T) {
	l, task, _, _, ofA, ofB, free := twoClients(t)
	secret := "title-" + l.zone
	if _, err := l.d.Exec(`UPDATE assets SET page_title=$1 WHERE id=ANY($2::bigint[])`, secret, []int64{ofB}); err != nil {
		t.Fatal(err)
	}
	node, err := l.d.Exploration(task.ExplorationID).AddNode(KindFact, map[string]any{"summary": "finding"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := l.d.AddFinding(task.ID, node, "two-clients", "title", SeverityHigh, "summary", "evidence", "worker", []int64{ofA, ofB, free})
	if err != nil {
		t.Fatal(err)
	}
	var conversations []int64
	t.Cleanup(func() {
		_, _ = l.d.DeleteFindingsByTask(task.ID)
		for _, id := range conversations {
			_ = l.d.DeleteConversation(id)
		}
	})
	keys := func(raw []byte) map[int64][]string {
		t.Helper()
		var assets []map[string]any
		if err := json.Unmarshal(raw, &assets); err != nil {
			t.Fatal(err)
		}
		out := map[int64][]string{}
		for _, a := range assets {
			id := int64(a["id"].(float64))
			out[id] = slices.Sorted(maps.Keys(a))
		}
		return out
	}
	retest := func() []byte {
		t.Helper()
		_, c, _, err := l.d.CreateFindingRetest(t.Context(), fid, "")
		if err != nil {
			t.Fatal(err)
		}
		conversations = append(conversations, c.ID)
		r, err := l.d.FindingRetestForConversation(t.Context(), c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.d.Exec(`UPDATE finding_retests SET status='failed' WHERE id=$1`, r.ID); err != nil {
			t.Fatal(err)
		}
		var snapshot struct {
			Assets  json.RawMessage `json:"assets"`
			Finding struct {
				Evidence string `json:"evidence"`
			} `json:"finding"`
		}
		if err := json.Unmarshal(r.Snapshot, &snapshot); err != nil {
			t.Fatal(err)
		}
		if snapshot.Finding.Evidence != "evidence" {
			t.Errorf("the finding's evidence is gone: %s", r.Snapshot)
		}
		if strings.Contains(string(r.Snapshot), secret) {
			t.Errorf("another client's record is in the snapshot")
		}
		return snapshot.Assets
	}
	got := keys(retest())
	if len(got[ofA]) < 5 || len(got[free]) < 5 || !slices.Equal(got[ofB], []string{"id"}) {
		t.Errorf("snapshot fields: %v", got)
	}
	if err := func() error {
		if _, err := l.d.Exec(`UPDATE assets SET task_ids=array_append(task_ids,$1) WHERE id=$2`, task.ID, ofB); err != nil {
			return err
		}
		return l.assets.SetTaskAssetSource(task.ID, ofB, "agent", "recorded", nil)
	}(); err != nil {
		t.Fatal(err)
	}
	if got := keys(retest())[ofB]; !slices.Equal(got, []string{"id", "label", "type"}) {
		t.Errorf("a recorded asset carries %v", got)
	}
	// With no live task, only what belongs to no company is whole.
	if _, err := l.d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	raw, err := l.d.FindingAssetsForModel(t.Context(), fid)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(raw); !slices.Equal(got[ofA], []string{"id"}) || !slices.Equal(got[ofB], []string{"id"}) || len(got[free]) < 5 {
		t.Errorf("without a live task: %v", got)
	}
}
