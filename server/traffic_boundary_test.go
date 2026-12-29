package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	"github.com/google/uuid"
)

// boundaryFixture is the finding's task and the helpers to make others.
type boundaryFixture struct {
	t         *testing.T
	s         *Server
	owner     int64
	finding   int64
	ownerGoal string
}

func newBoundaryFixture(t *testing.T) *boundaryFixture {
	t.Helper()
	s, finding, _ := trafficEvidenceServer(t)
	s.ctx = context.Background()
	s.m.traffic.SetScopeResolver(s.m.trafficScope)
	f, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetBool(settingAgentTrafficBinding, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.SetBool(settingAgentTrafficBinding, false) })
	return &boundaryFixture{t: t, s: s, owner: *f.TaskID, finding: finding.FindingID}
}

func (f *boundaryFixture) task(name string, opts db.TaskCreateOptions) int64 {
	f.t.Helper()
	created, err := f.s.m.CreateTaskWithOptions(name, "GOAL-"+name, opts)
	if err != nil {
		f.t.Fatal(err)
	}
	id := mustTaskID(f.t, created.ID)
	f.t.Cleanup(func() {
		_, _ = f.s.m.pg.DeleteFindingsByTask(id)
		_ = f.s.m.pg.DeleteTask(id)
	})
	return id
}

func (f *boundaryFixture) findingOf(taskID int64, summary string) int64 {
	f.t.Helper()
	task := f.s.m.ResolveTask(i64s(taskID))
	got, err := f.s.evidenceStore().Record(context.Background(), db.RecordFindingInput{TaskID: taskID, ExplorationID: task.ExpID, Worker: "test", VulnClass: "TEST", Summary: summary, Severity: "low"}, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return got.FindingID
}

// call runs an orchestration or platform tool and returns its text.
func (f *boundaryFixture) call(ctx context.Context, name string, in any) (string, bool) {
	f.t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, tool := range append(f.s.orchestrationTools(), f.s.platformTools()...) {
		if tool.Name() == name {
			res, err := tool.Call(ctx, raw, nil)
			if err != nil {
				f.t.Fatal(name, err)
			}
			return res.Flatten(), res.IsError
		}
	}
	f.t.Fatal("missing tool", name)
	return "", false
}

func asRun(id int64) context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: id})
}

func idArg(id int64) map[string]any { return map[string]any{"task_id": i64s(id)} }

// probeLLM hands the context of each chat turn to probe, as the tools get it.
type probeLLM struct{ probe func(context.Context) }

func (p probeLLM) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.probe(ctx)
	return func(yield func(llm.StreamEvent, error) bool) {
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}
}

func (p probeLLM) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

func (f *boundaryFixture) useProbe(probe func(context.Context)) {
	f.s.cfgMu.Lock()
	f.s.chatAgent = agent.NewChatAgent(probeLLM{probe}, "test-model", f.s.m.dir, nil, 10000)
	f.s.cfgMu.Unlock()
}

// turn runs a later turn of a chat, as an operator's message does.
func (f *boundaryFixture) turn(conv int64, probe func(context.Context)) {
	f.t.Helper()
	c, err := f.s.m.pg.GetConversation(conv)
	if err != nil || c == nil {
		f.t.Fatal(c, err)
	}
	ran := false
	f.useProbe(func(ctx context.Context) { ran = true; probe(ctx) })
	busy := f.s.convBusyKey(conv)
	ctx, cancel := f.s.conversationRunContext(conv, busy)
	f.s.runConversationTurn(ctx, cancel, c, "and now?", busy)
	if !ran {
		f.t.Fatal("the turn did not reach the model")
	}
}

func (f *boundaryFixture) listCompanies(ctx context.Context) string {
	f.t.Helper()
	ts := agent.NewToolSet(f.s.m.ResolveTask(i64s(f.owner)).Store, "planner")
	ts.SetAssetStore(f.s.m.Assets(), f.s.m.Assets().Companies())
	for _, tool := range ts.PlannerTools() {
		if tool.Name() == "list_companies" {
			res, err := tool.Call(ctx, json.RawMessage(`{}`), nil)
			if err != nil || res.IsError {
				f.t.Fatal(res, err)
			}
			return res.Flatten()
		}
	}
	f.t.Fatal("no list_companies")
	return ""
}

func (f *boundaryFixture) company(name string, approved bool, taskIDs ...int64) {
	f.t.Helper()
	id, _, err := f.s.m.Assets().Companies().UpsertCompany(name, "")
	if err != nil {
		f.t.Fatal(err)
	}
	for _, task := range taskIDs {
		if _, err := f.s.m.pg.Exec(`INSERT INTO task_scope(task_id,kind,company_id,source,approved_by_operator) VALUES($1,'company',$2,'manual',$3)`, task, id, approved); err != nil {
			f.t.Fatal(err)
		}
	}
}

func TestOrchestratorToolsNameOnlyVisibleTasks(t *testing.T) {
	f := newBoundaryFixture(t)
	stranger := f.task("STRANGER-"+uuid.NewString(), db.TaskCreateOptions{})
	strangerName := f.s.m.ResolveTask(i64s(stranger)).Description
	sibling := f.task("sibling", db.TaskCreateOptions{})
	sameCustomer(t, f.s.m, f.owner, sibling)
	strangerFinding := f.findingOf(stranger, "STRANGER-FINDING")
	f.s.m.ResolveTask(i64s(sibling)).ParentRef = i64s(stranger)

	list, isErr := f.call(asRun(f.owner), "list_tasks", map[string]any{})
	if isErr || strings.Contains(list, strangerName) || strings.Contains(list, "parent_ref") || !strings.Contains(list, "GOAL-sibling") || !strings.Contains(list, "traffic evidence API") {
		t.Fatalf("list_tasks of a task run = %s", list)
	}
	if got, isErr := f.call(asRun(f.owner), "pause_task", idArg(stranger)); !isErr || !strings.Contains(got, "task not found") {
		t.Fatalf("pause_task on a foreign task = %s", got)
	}
	if paused, err := f.s.m.pg.GetTask(stranger); err != nil || paused.Paused {
		t.Fatal("the foreign task was paused", err)
	}
	if got, isErr := f.call(asRun(f.owner), "spawn_task", map[string]any{"description": "kid", "goal": "g", "parent_ref": i64s(stranger)}); !isErr || !strings.Contains(got, "not found") {
		t.Fatalf("spawn_task under a foreign parent = %s", got)
	}
	f.call(asRun(f.owner), "set_finding_status", map[string]any{"finding_id": strangerFinding, "status": db.FindingIgnored})
	if got, err := f.s.m.pg.GetFinding(strangerFinding); err != nil || got.Status == db.FindingIgnored {
		t.Fatal("a task run triaged another customer's finding", err)
	}
	for _, name := range []string{"get_task_graph", "list_task_findings", "list_task_worker_traces", "get_task_node_detail", "add_task_hint", "search_task_worker_traces", "get_task_worker_trace"} {
		args := map[string]any{"task_id": i64s(stranger), "id": 1, "q": "x", "text": "x", "intent_id": 1}
		if got, isErr := f.call(asRun(f.owner), name, args); !isErr || !strings.Contains(got, "task not found") {
			t.Fatalf("%s on a foreign task = %s", name, got)
		}
	}
}

// Every turn of a chat a trigger started works for the trigger's task, not only
// the first one.
func TestTriggeredChatKeepsItsTask(t *testing.T) {
	f := newBoundaryFixture(t)
	stranger := f.task("stranger", db.TaskCreateOptions{})
	mine, theirs := "d21-mine-"+uuid.NewString(), "d21-theirs-"+uuid.NewString()
	f.company(mine, true, f.owner)
	f.company(theirs, true, stranger)

	check := func(t *testing.T, ctx context.Context) {
		t.Helper()
		if got := agent.TrafficTaskID(ctx); got != i64s(f.owner) {
			t.Errorf("traffic is recorded for %q, want %d", got, f.owner)
		}
		if got, isErr := f.call(ctx, "get_task_graph", idArg(stranger)); !isErr {
			t.Errorf("the chat reads another customer's graph: %s", got)
		}
		if got, isErr := f.call(ctx, "get_finding_traffic", map[string]any{"finding_id": i64s(f.finding)}); isErr {
			t.Errorf("the chat cannot read its own evidence: %s", got)
		}
		if got := f.listCompanies(ctx); !strings.Contains(got, mine) || strings.Contains(got, theirs) {
			t.Errorf("list_companies = %s", got)
		}
	}
	key := "d21-trigger-" + uuid.NewString()
	f.useProbe(func(ctx context.Context) { check(t, ctx) })
	f.s.runTriggeredRun(triggeredRun{agentKey: key, title: key, message: "event", taskID: f.owner, sourceTaskIDs: []int64{f.owner}})
	convs, err := f.s.m.pg.ListConversations()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(convs, func(c *db.Conversation) bool { return c.Title == key })
	if i < 0 {
		t.Fatal("no conversation")
	}
	t.Cleanup(func() { _ = f.s.m.pg.DeleteConversation(convs[i].ID) })
	f.turn(convs[i].ID, func(ctx context.Context) { check(t, ctx) })
}

// A trigger chat from before its tasks were saved reads no task data: it is not
// the operator's chat.
func TestOldTriggerChatReadsNoTaskData(t *testing.T) {
	f := newBoundaryFixture(t)
	mine := "d21-mine-" + uuid.NewString()
	f.company(mine, true, f.owner)
	for name, c := range map[string]struct {
		title, first string
		old, reads   bool
	}{
		"by title":     {"Finding trigger · task#1", "event", true, false},
		"by message":   {"renamed by the operator", "[Task #1 a task (goal: g)]\nevent", true, false},
		"merged":       {"renamed too", "[This conversation merges task #1's 2 trigger events; handle them together]", true, false},
		"operator":     {"my own chat", "show me the tasks", true, true},
		"new operator": {"Finding trigger · why?", "[Task #1 what is it?", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			conv, err := f.s.m.pg.CreateConversation("auto", c.title, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.s.m.pg.DeleteConversation(conv.ID) })
			if c.old { // before the column
				if _, err := f.s.m.pg.Exec(`UPDATE conversations SET source_task_ids=NULL WHERE id=$1`, conv.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.s.m.pg.AppendConvActivity(conv.ID, db.Activity{Worker: "auto", Kind: "user", Summary: firstLine(c.first, 200), Detail: c.first}); err != nil {
				t.Fatal(err)
			}
			f.turn(conv.ID, func(ctx context.Context) {
				_, denied := f.call(ctx, "get_task_graph", idArg(f.owner))
				if denied == c.reads {
					t.Errorf("graph refused = %v", denied)
				}
				list, _ := f.call(ctx, "list_tasks", map[string]any{})
				if strings.Contains(list, "traffic evidence API") != c.reads {
					t.Errorf("list_tasks = %s", list)
				}
				if got := f.listCompanies(ctx); strings.Contains(got, mine) != c.reads {
					t.Errorf("list_companies = %s", got)
				}
				if !c.reads {
					f.call(ctx, "set_finding_status", map[string]any{"finding_id": f.finding, "status": db.FindingIgnored})
					if got, err := f.s.m.pg.GetFinding(f.finding); err != nil || got.Status == db.FindingIgnored {
						t.Error("the chat triaged a finding", err)
					}
				}
			})
		})
	}
}

// A retest records under its own name, and its chat reads nothing once the
// finding, and with it the retest, is gone.
func TestRetestChatBoundary(t *testing.T) {
	f := newBoundaryFixture(t)
	stranger := f.task("stranger", db.TaskCreateOptions{})
	_, conv, _, err := f.s.m.pg.CreateFindingRetest(context.Background(), f.finding, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.s.m.pg.DeleteConversation(conv.ID) })
	f.turn(conv.ID, func(ctx context.Context) {
		if got := agent.TrafficTaskID(ctx); got != "retest-"+i64s(conv.ID) {
			t.Errorf("a retest records for %q", got)
		}
	})
	rctx := intercept.WithConvID(context.Background(), conv.ID)
	if _, isErr := f.call(rctx, "get_task_graph", idArg(f.owner)); isErr {
		t.Fatal("a retest cannot read its task")
	}
	if _, err := f.s.m.pg.DeleteFindingsByTask(f.owner); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{f.owner, stranger} {
		if got, isErr := f.call(rctx, "get_task_graph", idArg(id)); !isErr {
			t.Errorf("after the finding is deleted the retest chat reads %d: %s", id, got)
		}
	}
}

// Reading evidence follows the rule of list_task_findings; writing still needs
// the finding's own task, wherever it stands among a merged chat's tasks.
func TestFindingTrafficFollowsTaskVisibility(t *testing.T) {
	f := newBoundaryFixture(t)
	sibling := f.task("sibling", db.TaskCreateOptions{})
	linked := f.task("linked", db.TaskCreateOptions{SourceTaskIDs: []int64{f.owner}, SourcesTrustedBy: "op"})
	sameCustomer(t, f.s.m, f.owner, sibling, linked)
	read := map[string]any{"finding_id": i64s(f.finding)}
	if got, isErr := f.call(asRun(sibling), "get_finding_traffic", read); isErr {
		t.Fatalf("same customer: %s", got)
	}
	evidenceTask = i64s(f.owner)
	seedServerEvidenceFlow(t, f.s, "own-"+uuid.NewString(), []byte("x"))
	var id string
	if err := f.s.m.traffic.DB().QueryRow(`SELECT id FROM exchanges WHERE task_id=?`, evidenceTask).Scan(&id); err != nil {
		t.Fatal(err)
	}
	bind := map[string]any{"finding_id": f.finding, "traffic_refs": []map[string]any{{"traffic_id": id, "role": "proof"}}}
	merged := agent.WithSourceTasks(context.Background(), []int64{linked, f.owner})
	if got, isErr := f.call(merged, "bind_finding_traffic", bind); isErr {
		t.Fatalf("merged chat with the finding's task second: %s", got)
	}
	if got, isErr := f.call(asRun(linked), "bind_finding_traffic", bind); !isErr || !strings.Contains(got, "read-only") {
		t.Fatalf("an inherited finding was written: %s", got)
	}
}

// A finding takes only traffic its caller may see.
func TestEvidenceRefsAreCheckedAgainstTheCaller(t *testing.T) {
	f := newBoundaryFixture(t)
	stranger := f.task("stranger", db.TaskCreateOptions{})
	foreign := recordOwned(t, f.s, i64s(stranger), "/foreign", "SECRET")
	refs := []db.TrafficRef{{TrafficID: foreign, Role: "proof"}}
	task := f.s.m.ResolveTask(i64s(f.owner))
	if _, err := f.s.agentEvidence().Record(asRun(f.owner), db.RecordFindingInput{TaskID: f.owner, ExplorationID: task.ExpID, Worker: "test", VulnClass: "TEST", Summary: "s", Severity: "low"}, refs); err == nil || !strings.Contains(err.Error(), "traffic record not found") {
		t.Fatalf("recording with another customer's traffic = %v", err)
	}
	bind := map[string]any{"finding_id": f.finding, "traffic_refs": []map[string]any{{"traffic_id": foreign, "role": "proof"}}}
	if got, isErr := f.call(asRun(f.owner), "bind_finding_traffic", bind); !isErr || !strings.Contains(got, "not found") {
		t.Fatalf("bind of another customer's traffic = %s", got)
	}
}

// The sources of a task the caller may read show only what the caller sees.
func TestGraphOfAVisibleTaskHidesItsForeignSources(t *testing.T) {
	f := newBoundaryFixture(t)
	hidden := f.task("hidden", db.TaskCreateOptions{})
	f.findingOf(hidden, "HIDDEN-SOURCE-FINDING")
	between := f.task("between", db.TaskCreateOptions{SourceTaskIDs: []int64{hidden}, SourcesTrustedBy: "op"})
	sameCustomer(t, f.s.m, f.owner, between)
	got, isErr := f.call(asRun(f.owner), "list_task_findings", idArg(between))
	if isErr || strings.Contains(got, "HIDDEN-SOURCE-FINDING") {
		t.Fatalf("findings of the source of a visible task = %s", got)
	}
}

// The planner is handed only the leads of traffic its task may read, and a host
// cut by the time budget is logged.
func TestPassiveSignalsAreScopedAndTimeoutsLogged(t *testing.T) {
	f := newBoundaryFixture(t)
	stranger := f.task("stranger", db.TaskCreateOptions{})
	if _, err := f.s.m.assets.AddOperatorScope(f.owner, "subdomain", "evidence.local", "test"); err != nil {
		t.Fatal(err)
	}
	recordOwned(t, f.s, i64s(f.owner), "/mine/config.txt", "key=AKIAIOSFODNN7EXAMPLE")
	recordOwned(t, f.s, i64s(stranger), "/theirs/config.txt", "key=AKIAIOSFODNN7EXAMPLE")
	got := fmt.Sprintf("%+v", f.s.taskPassiveTrafficSignals(f.owner))
	if !strings.Contains(got, "/mine") || strings.Contains(got, "/theirs") {
		t.Fatalf("leads = %s", got)
	}

	var logged bytes.Buffer
	prevOut, prevBudget := log.Writer(), passiveSignalTotalBudget
	log.SetOutput(&logged)
	passiveSignalTotalBudget = time.Nanosecond
	defer func() { log.SetOutput(prevOut); passiveSignalTotalBudget = prevBudget }()
	f.s.taskPassiveTrafficSignals(f.owner)
	if !strings.Contains(logged.String(), fmt.Sprintf("[signals] task %d", f.owner)) {
		t.Fatalf("a signal read cut by the time budget left no trace: %q", logged.String())
	}
}

// The operator routes refuse a request without a signed-in operator, whatever
// lets it reach them.
func TestTrafficAccessNeedsASignedInOperator(t *testing.T) {
	f := newBoundaryFixture(t)
	linked := f.task("linked", db.TaskCreateOptions{SourceTaskIDs: []int64{f.owner}})
	loose := recordOwned(t, f.s, "", "/loose", "x")
	conv, err := f.s.m.pg.CreateConversation("auto", "chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.s.m.pg.DeleteConversation(conv.ID) })
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		values  map[string]string
		body    string
	}{
		"delete": {f.s.deleteTrafficExchange, map[string]string{"exchange": loose}, ""},
		"trust":  {f.s.trustTaskSource, map[string]string{"id": i64s(linked), "sid": i64s(f.owner)}, ""},
		"assign": {f.s.assignTraffic, map[string]string{"exchange": loose}, `{"task_id":"` + i64s(f.owner) + `"}`},
		"wide":   {f.s.setConversationTrafficWide, map[string]string{"id": i64s(conv.ID)}, `{"enabled":true}`},
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(c.body))
		for k, v := range c.values {
			r.SetPathValue(k, v)
		}
		w := httptest.NewRecorder()
		c.handler(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s without a session = %d %s", name, w.Code, w.Body.String())
		}
	}
	var owner string
	if err := f.s.m.traffic.DB().QueryRow(`SELECT task_id FROM exchanges WHERE id=?`, loose).Scan(&owner); err != nil || owner != "" {
		t.Fatal("assigned without a session", owner, err)
	}
	if c, err := f.s.m.pg.GetConversation(conv.ID); err != nil || c.TrafficWide {
		t.Fatal("opened without a session", err)
	}
}

// The archive of a task carries the exchanges of its findings' retests.
func TestTaskArchiveCarriesItsRetestTraffic(t *testing.T) {
	f := newBoundaryFixture(t)
	ctx := context.Background()
	_, conv, _, err := f.s.m.pg.CreateFindingRetest(ctx, f.finding, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.s.m.pg.DeleteConversation(conv.ID) })
	if err := f.s.m.pg.FailPendingRetestForConversation(conv.ID, "done"); err != nil {
		t.Fatal(err)
	}
	id := recordOwned(t, f.s, "retest-"+i64s(conv.ID), "/retest", "x")
	if err := f.s.m.SetTaskPaused(i64s(f.owner), true); err != nil {
		t.Fatal(err)
	}
	job, err := f.s.m.pg.QueueTaskArchive(f.owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	// Whatever the archive left in the hot store goes: only the package restores.
	for _, q := range []string{`DELETE FROM exchanges WHERE id=?`, `DELETE FROM exchange_bodies WHERE id=?`, `DELETE FROM blob_refs WHERE exchange_id=?`} {
		if _, err := f.s.m.traffic.DB().Exec(q, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.s.m.traffic.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id=? AND task_id=?`, id, "retest-"+i64s(conv.ID)).Scan(&n); err != nil || n != 1 {
		t.Fatal("the retest exchange is not in the archive", n, err)
	}
}

// Deleting a task takes the exchanges of its findings' retests too, and no one
// else's: not another task's, nor another retest's, nor those with no task.
func TestDeleteTaskTakesItsRetestTraffic(t *testing.T) {
	f := newBoundaryFixture(t)
	_, conv, _, err := f.s.m.pg.CreateFindingRetest(context.Background(), f.finding, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.s.m.pg.DeleteConversation(conv.ID) })
	if err := f.s.m.pg.FailPendingRetestForConversation(conv.ID, "done"); err != nil {
		t.Fatal(err)
	}
	const host = "retest-delete.local"
	if _, err := f.s.m.pg.Exec(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES('subdomain',$1,$1,ARRAY[$2]::bigint[])`, host, f.owner); err != nil {
		t.Fatal(err)
	}
	other := f.task("other", db.TaskCreateOptions{})
	for id, owner := range map[string]string{"own": i64s(f.owner), "retest": "retest-" + i64s(conv.ID),
		"retest-other": "retest-999999", "other": i64s(other), "none": ""} {
		if _, err := f.s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id)
VALUES(?,1,?,'GET','/','retest-delete',200,'',0,0,'',?)`, id, host, owner); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.s.m.SetTaskPaused(i64s(f.owner), true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.m.DeleteTask(i64s(f.owner), DeleteTaskOptions{DeleteTraffic: true, DeleteFindings: true, DeleteAssets: true}); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := f.s.m.traffic.DB().QueryRow(`SELECT group_concat(id) FROM (SELECT id FROM exchanges WHERE url='retest-delete' ORDER BY id)`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != "none,other,retest-other" {
		t.Fatalf("rows left = %q", left)
	}
}

// A package that does not read back stops the whole archive: the job fails, the
// traffic stays and no package is left.
func TestTaskArchiveWithADamagedPackageKeepsTheOriginals(t *testing.T) {
	f := newBoundaryFixture(t)
	if _, err := f.s.m.pg.Exec(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES('subdomain','evidence.local','evidence.local',ARRAY[$1]::bigint[])`, f.owner); err != nil {
		t.Fatal(err)
	}
	id := recordOwned(t, f.s, i64s(f.owner), "/large", strings.Repeat("large body ", 40000))
	var hash string
	if err := f.s.m.traffic.DB().QueryRow(`SELECT resp_blob FROM exchange_bodies WHERE id=?`, id).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	// The export copies the blob as it finds it; only reading the package tells.
	blob := filepath.Join(f.s.m.dir, "traffic", "_blobs", "sha256", hash[:2], hash+".bin")
	matches, err := filepath.Glob(blob)
	if err != nil || len(matches) != 1 {
		t.Fatalf("blob %s: %v %v", blob, matches, err)
	}
	if err := os.WriteFile(blob, []byte("damaged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.s.m.SetTaskPaused(i64s(f.owner), true); err != nil {
		t.Fatal(err)
	}
	job, err := f.s.m.pg.QueueTaskArchive(f.owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.runOneTaskArchiveJob(); err == nil || !strings.Contains(err.Error(), "verify the archived traffic") {
		t.Fatalf("archive of a damaged package = %v", err)
	}
	var n int
	if err := f.s.m.traffic.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id=?`, id).Scan(&n); err != nil || n != 1 {
		t.Fatal("the original traffic is gone", n, err)
	}
	if _, err := os.Stat(taskArchivePath(f.s.m.dir, job.ID, i64s(f.owner))); !os.IsNotExist(err) {
		t.Fatalf("the damaged package stayed: %v", err)
	}
}
