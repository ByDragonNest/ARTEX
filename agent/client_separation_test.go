package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

// An intent may name any asset id. Another client's asset must reach neither
// the worker's prompt, the task scope, nor the refusal the planner reads.
func TestIntentAssetsOfAnotherClientStayOut(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	as := d.Assets()
	zone := fmt.Sprintf("z%d.test", time.Now().UnixNano())
	secret := "credential-" + zone
	task, err := d.CreateTask("Offline fixture: two clients.", "Check the supplied assets", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	var companies []int64
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = as.DeleteByIDs(ids)
		for _, id := range companies {
			_, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, id)
		}
	})
	company := func(name string) int64 {
		t.Helper()
		id, _, err := d.Companies().UpsertCompany(name+" "+zone, "")
		if err != nil {
			t.Fatal(err)
		}
		companies = append(companies, id)
		return id
	}
	a, b := company("client a"), company("client b")
	service := func(name, ip string, owner int64) int64 {
		t.Helper()
		id, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: "https://" + name + "." + zone + "/", IP: ip,
			Auth: []map[string]any{{"password": name + "-" + secret}},
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		if owner != 0 {
			if _, err := d.Exec(`UPDATE assets SET company_id=$1 WHERE id=$2`, owner, id); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	free := service("free", "192.0.2.10", 0)
	ofA := service("alpha", "192.0.2.11", a)
	ofB := service("bravo", "192.0.2.12", b)
	if _, err := as.AddOperatorScope(task.ID, "company", fmt.Sprint(a), "test"); err != nil {
		t.Fatal(err)
	}
	const missing = int64(999999999999)

	ts := d.Exploration(task.ExplorationID)
	intentID, err := ts.AddIntent(map[string]any{"summary": "check the supplied assets", "asset_ids": []int64{free, ofA, ofB, missing}}, 0, []int64{free, ofA, ofB}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := ts.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	var sent strings.Builder
	provider := &progressProbeProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		sent.WriteString(strings.Join(req.System, "\n\n"))
		for _, m := range req.Messages {
			for _, block := range m.Content {
				sent.WriteString("\n" + block.Text)
			}
		}
		return progressText("done"), "end_turn", nil
	}}
	worker := NewWorker(provider, "fixture", t.TempDir(), nil, 100000, 2)
	worker.SetNonStreaming(func() bool { return true })
	if _, _, err := worker.Execute(t.Context(), "fixture-worker", task.ID, as, ts, intent, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	prompt := sent.String()
	for _, leak := range []string{"bravo-" + secret, "bravo." + zone, "192.0.2.12"} {
		if strings.Contains(prompt, leak) {
			t.Errorf("the prompt carries %q of another client", leak)
		}
	}
	for _, want := range []string{"free-" + secret, "alpha-" + secret, fmt.Sprintf("not available to this task: %d, %d]", ofB, missing)} {
		if !strings.Contains(prompt, want) {
			t.Errorf("the prompt misses %q", want)
		}
	}
	var auto, foreign int
	if err := d.QueryRow(`SELECT count(*), count(*) FILTER (WHERE domain LIKE 'bravo.%' OR net >>= '192.0.2.12'::inet)
		FROM task_scope WHERE task_id=$1 AND source='auto'`, task.ID).Scan(&auto, &foreign); err != nil {
		t.Fatal(err)
	}
	if auto == 0 || foreign != 0 {
		t.Errorf("auto scope rows %d, of another client %d", auto, foreign)
	}

	// Once the task has recorded b's asset itself, the worker gets id, type and
	// label and nothing else of the record; linking the company opens the rest.
	title := "title-" + secret
	if _, err := d.Exec(`UPDATE assets SET page_title=$1, technologies=ARRAY[$1], task_ids=array_append(task_ids,$2) WHERE id=$3`, title, task.ID, ofB); err != nil {
		t.Fatal(err)
	}
	if err := as.SetTaskAssetSource(task.ID, ofB, "agent", "recorded", nil); err != nil {
		t.Fatal(err)
	}
	run := func() string {
		t.Helper()
		id, err := ts.AddIntent(map[string]any{"summary": "check it again", "asset_ids": []int64{ofB}}, 0, nil, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		node, err := ts.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		sent.Reset()
		if _, _, err := worker.Execute(t.Context(), "fixture-worker", task.ID, as, ts, node, nil, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		return sent.String()
	}
	prompt = run()
	if !strings.Contains(prompt, "bravo."+zone) || !strings.Contains(prompt, "known only by id, type and label") {
		t.Error("the recorded asset is not named")
	}
	for _, leak := range []string{"bravo-" + secret, title, "192.0.2.12"} {
		if strings.Contains(prompt, leak) {
			t.Errorf("the identity level carries %q", leak)
		}
	}
	notes := NewToolSet(ts, "planner")
	notes.SetAssetStore(as, d.Companies())
	notes.SetTaskID(task.ID)
	other := service("charlie", "192.0.2.13", b)
	if _, err := d.Exec(`UPDATE assets SET task_ids=array_append(task_ids,$1) WHERE id=$2`, task.ID, other); err != nil {
		t.Fatal(err)
	}
	listed := callReadJSON(t, notes.listUntestedAssets(), `{}`)
	overview, _ := json.Marshal(notes.graphOverviewData()["coverage"])
	for name, got := range map[string]string{"list": fmt.Sprint(listed), "overview": string(overview)} {
		if !strings.Contains(got, "excluded_note") || strings.Contains(got, "client b") || strings.Contains(got, "charlie") {
			t.Errorf("%s: %s", name, got)
		}
	}
	if _, err := as.AddOperatorScope(task.ID, "company", fmt.Sprint(b), "test"); err != nil {
		t.Fatal(err)
	}
	if prompt = run(); !strings.Contains(prompt, "bravo-"+secret) || !strings.Contains(prompt, title) {
		t.Error("the linked company's record is still withheld")
	}
	if _, err := d.Exec(`DELETE FROM task_scope WHERE task_id=$1 AND company_id=$2`, task.ID, b); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, task.ID, ofB); err != nil {
		t.Fatal(err)
	}

	// The lease check reads every anchored asset, b's included.
	guard := intercept.NewStatefulTargetGuard()
	if ok, _ := guard.AcquireMutationLease(fmt.Sprint(task.ID), "bravo."+zone, intentID); !ok {
		t.Fatal("lease not acquired")
	}
	leased := NewToolSet(ts, "planner")
	leased.SetAssetStore(as, d.Companies())
	leased.SetTaskID(task.ID)
	leased.SetStatefulGuard(guard)
	rawB, _ := json.Marshal(ofB)
	if _, err := leased.addOneIntent(intentItem{Summary: "POST a payload to change the record", AssetIDs: []json.RawMessage{rawB}}); err == nil || !strings.Contains(err.Error(), "active mutation lease") {
		t.Errorf("the lease on an asset the task cannot read was missed: %v", err)
	}

	// An agent does not give an app to a company not linked to its task.
	for company, want := range map[int64]int64{a: a, b: 0} {
		out := callReadJSON(t, notes.insertAssets(), fmt.Sprintf(`{"assets":[{"type":"app","app_name":"app %d %s","company_id":%d}]}`, company, zone, company))
		var owner, appID int64
		if err := d.QueryRow(`SELECT id, COALESCE(company_id,0) FROM assets WHERE app_name=$1`, fmt.Sprintf("app %d %s", company, zone)).Scan(&appID, &owner); err != nil {
			t.Fatal(err, out)
		}
		ids = append(ids, appID)
		if owner != want || strings.Contains(fmt.Sprint(out), "company_id ignored") != (want == 0) {
			t.Errorf("app for company %d: owner %d, %v", company, owner, out)
		}
	}

	// The interception check still covers every asset, and names b's only by id.
	for _, host := range []string{"free." + zone, "bravo." + zone} {
		if _, err := as.CreateTaskInterceptRule(task.ID, "block", "exact_domain", host, "", true); err != nil {
			t.Fatal(err)
		}
	}
	tools := NewToolSet(ts, "planner")
	tools.SetAssetStore(as, d.Companies())
	tools.SetTaskID(task.ID)
	var anchors []json.RawMessage
	for _, id := range []int64{free, ofB} {
		raw, _ := json.Marshal(id)
		anchors = append(anchors, raw)
	}
	_, err = tools.addOneIntent(intentItem{Summary: "test the assets", AssetIDs: anchors})
	if err == nil {
		t.Fatal("an intercepted asset was accepted")
	}
	if got := err.Error(); strings.Contains(got, "bravo") || !strings.Contains(got, fmt.Sprintf("asset id %d", ofB)) || !strings.Contains(got, "free."+zone) {
		t.Errorf("refusal: %s", got)
	}
}
