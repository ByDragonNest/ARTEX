package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

func recordOwned(t *testing.T, s *Server, owner, path, secret string) string {
	t.Helper()
	url := "http://evidence.local" + path
	if err := s.m.traffic.RecordExternal(traffic.ExternalExchange{URL: url, Method: "GET", Status: 200,
		ResponseHeaders: map[string]string{"Content-Type": "text/plain"}, ResponseBody: secret}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET task_id=? WHERE url=?`, owner, url); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.m.traffic.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, url).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestTrafficBetweenTasks(t *testing.T) {
	s, finding, request := trafficEvidenceServer(t)
	m, pg := s.m, s.m.pg
	m.traffic.SetScopeResolver(m.trafficScope)
	ctx := context.Background()
	f, err := pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	owner := *f.TaskID

	task := func(name string, opts db.TaskCreateOptions) int64 {
		t.Helper()
		created, err := m.CreateTaskWithOptions(name, "fixture", opts)
		if err != nil {
			t.Fatal(err)
		}
		id := mustTaskID(t, created.ID)
		t.Cleanup(func() { _ = pg.DeleteTask(id) })
		return id
	}
	company, _, err := m.Assets().Companies().UpsertCompany("d21-"+uuid.NewString(), "")
	if err != nil {
		t.Fatal(err)
	}
	companyScope := func(taskID int64, approved bool) {
		t.Helper()
		if _, err := pg.Exec(`INSERT INTO task_scope(task_id,kind,company_id,source,approved_by_operator) VALUES($1,'company',$2,'manual',$3)`, taskID, company, approved); err != nil {
			t.Fatal(err)
		}
	}
	stranger := task("another customer", db.TaskCreateOptions{})
	linked := task("linked by the operator", db.TaskCreateOptions{SourceTaskIDs: []int64{owner}, SourcesTrustedBy: "op"})
	pending := task("link to be confirmed", db.TaskCreateOptions{SourceTaskIDs: []int64{owner}})
	sibling := task("same customer", db.TaskCreateOptions{})
	other := task("same customer, other side", db.TaskCreateOptions{})
	unapproved := task("unapproved company", db.TaskCreateOptions{})
	companyScope(sibling, true)
	companyScope(other, true)
	companyScope(unapproved, false)

	visible := func(taskID int64) []int64 {
		t.Helper()
		ids, err := pg.VisibleTaskIDs(ctx, taskID)
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	for id, want := range map[int64][]int64{
		stranger: {stranger}, pending: {pending}, unapproved: {unapproved},
		linked: {owner, linked}, sibling: {sibling, other},
	} {
		slices.Sort(want)
		if got := visible(id); !slices.Equal(got, want) {
			t.Fatalf("task %d sees %v, want %v", id, got, want)
		}
	}

	mine := recordOwned(t, s, i64s(owner), "/owner", "SECRET-OWNER")
	foreign := recordOwned(t, s, i64s(stranger), "/stranger", "SECRET-STRANGER")
	run := func(taskID int64) context.Context { return agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskID}) }
	chat, err := pg.CreateConversation("auto", "d21", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, chat.ID) })
	chatCtx := intercept.WithConvID(ctx, chat.ID)

	search := func(ctx context.Context) string {
		t.Helper()
		return workflowCall(t, ctx, workflowTool(t, m.traffic.Tools(), "traffic_search"), map[string]any{"host": "evidence.local", "limit": 10}, false)
	}
	reads := func(ctx context.Context, wantOwner, wantStranger bool) {
		t.Helper()
		got := search(ctx)
		if strings.Contains(got, "/owner") != wantOwner || strings.Contains(got, "/stranger") != wantStranger {
			t.Fatalf("search = %s, want owner=%v stranger=%v", got, wantOwner, wantStranger)
		}
	}
	reads(run(owner), true, false)
	reads(run(stranger), false, true)
	reads(run(linked), true, false)
	reads(run(pending), false, false)
	reads(ctx, false, false)     // no context at all
	reads(chatCtx, false, false) // the operator's chat
	reads(agent.WithSourceTasks(chatCtx, []int64{owner}), true, false)
	// Merged triggers: only what every one of them sees.
	reads(agent.WithSourceTasks(chatCtx, []int64{owner, stranger}), false, false)

	// The finding's evidence follows the same rule.
	get := s.toolGetFindingTraffic()
	id := map[string]any{"finding_id": finding.FindingID}
	workflowCall(t, run(owner), get, id, false)
	workflowCall(t, run(linked), get, id, false)
	workflowCall(t, run(pending), get, id, true)
	workflowCall(t, run(stranger), get, id, true)
	workflowCall(t, chatCtx, get, id, true)
	if err := m.checkTrafficRefs(run(stranger), []db.TrafficRef{{TrafficID: mine}}); err == nil {
		t.Fatal("a finding could copy another task's traffic")
	}
	if err := m.checkTrafficRefs(run(owner), []db.TrafficRef{{TrafficID: mine}}); err != nil {
		t.Fatal(err)
	}

	// Graph and traces of another task named by id.
	graph := s.toolListTaskFindings()
	target := map[string]any{"task_id": i64s(owner)}
	workflowCall(t, run(stranger), graph, target, true)
	workflowCall(t, run(pending), graph, target, true)
	workflowCall(t, run(linked), graph, target, false)
	workflowCall(t, chatCtx, graph, target, false) // the operator is asking

	// A tool links only sources its caller sees.
	spawn := s.toolSpawnTask()
	args := map[string]any{"description": "child", "goal": "fixture", "source_task_ids": []string{i64s(owner)}}
	workflowCall(t, run(stranger), spawn, args, true)
	child := func(ctx context.Context) (int64, *bool) {
		t.Helper()
		out := workflowCall(t, ctx, spawn, args, false)
		id := mustTaskID(t, strings.Fields(strings.TrimPrefix(out, "task created: "))[0])
		t.Cleanup(func() { _, _ = m.DeleteTask(i64s(id), DeleteTaskOptions{}) })
		var trusted *bool
		if err := pg.QueryRow(`SELECT trusted FROM task_relations WHERE task_id=$1`, id).Scan(&trusted); err != nil {
			t.Fatal(err)
		}
		return id, trusted
	}
	if _, trusted := child(run(linked)); trusted == nil || !*trusted {
		t.Fatal("a source the caller sees was not trusted")
	}
	fromChat, trusted := child(chatCtx)
	if trusted == nil || *trusted {
		t.Fatal("a link made from a chat without a task must wait for the operator")
	}
	reads(run(fromChat), false, false)

	// Inheritance: an unconfirmed source gives its name and nothing else.
	pendingTask := m.ResolveTask(i64s(pending))
	if sources, err := pendingTask.Store.DirectSourceStores(); err != nil || len(sources) != 0 {
		t.Fatalf("unconfirmed source inherited: %v %v", sources, err)
	}
	if links, err := pendingTask.Store.UnconfirmedSources(ctx); err != nil || len(links) != 1 || links[0].SourceID != owner {
		t.Fatalf("unconfirmed source not named: %v %v", links, err)
	}

	// The operator's actions.
	trust := "/api/tasks/" + i64s(pending) + "/sources/" + i64s(owner) + "/trust"
	if r := request("POST", trust, ""); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	reads(run(pending), true, false)
	var detail TaskDTO
	if r := request("GET", "/api/tasks/"+i64s(pending), ""); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &detail) != nil ||
		len(detail.Sources) != 1 || !detail.Sources[0].Trusted || detail.Sources[0].ID != i64s(owner) {
		t.Fatal("sources missing from the task", r.Code, r.Body)
	}

	wide := "/api/conversations/" + i64s(chat.ID) + "/traffic-wide"
	if r := request("PUT", wide, `{"enabled":true}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	reads(chatCtx, true, true)
	workflowCall(t, chatCtx, get, id, false)
	// Not inherited by a run that works for a task.
	reads(agent.WithSourceTasks(chatCtx, []int64{owner}), true, false)
	if r := request("PUT", wide, `{"enabled":false}`); r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	reads(chatCtx, false, false)

	loose := recordOwned(t, s, "", "/loose", "SECRET-LOOSE")
	assign := func(exchange string, taskID int64) int {
		return request("POST", "/api/traffic/"+exchange+"/assign", `{"task_id":`+i64s(taskID)+`}`).Code
	}
	if got := assign(loose, stranger); got != 200 {
		t.Fatal("assign", got)
	}
	if got := assign(loose, owner); got != 409 {
		t.Fatal("reassign", got)
	}
	if got := assign(foreign, owner); got != 409 {
		t.Fatal("moving another task's traffic", got)
	}
	if got := assign("no-such-id", owner); got != 404 {
		t.Fatal("unknown exchange", got)
	}

	// A retest reads its finding's task and its own exchanges.
	retest, conv, _, err := pg.CreateFindingRetest(ctx, finding.FindingID, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM finding_retests WHERE id=$1`, retest.ID)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
	})
	recordOwned(t, s, "retest-"+i64s(conv.ID), "/retest", "SECRET-RETEST")
	retestCtx := intercept.WithConvID(ctx, conv.ID)
	reads(retestCtx, true, false)
	if got := search(retestCtx); !strings.Contains(got, "/retest") {
		t.Fatalf("a retest does not read its own exchanges: %s", got)
	}
	workflowCall(t, retestCtx, get, id, false)
	if r := request("PUT", "/api/conversations/"+i64s(conv.ID)+"/traffic-wide", `{"enabled":true}`); r.Code != 400 {
		t.Fatal("broad search on a retest", r.Code)
	}
	fired, err := pg.CreateTriggeredConversation("auto", "trigger", false, false, []int64{owner})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(fired.ID) })
	if r := request("PUT", "/api/conversations/"+i64s(fired.ID)+"/traffic-wide", `{"enabled":true}`); r.Code != 400 {
		t.Fatal("broad search on a trigger's chat", r.Code)
	}

	// The routes exist; who may use them: TestTrafficAccessNeedsASignedInOperator.
	for method, path := range map[string]string{"POST": trust, "PUT": wide} {
		r := request(method, path, "")
		if r.Code == 404 || r.Code == 405 {
			t.Fatal("route missing", path, r.Code)
		}
	}
}

// Events of tasks that do not see each other never share a chat.
func TestTriggerMergeKeepsCustomersApart(t *testing.T) {
	s := &Server{triggerQ: map[string][]triggeredRun{}}
	fire := func(taskID int64, visible ...int64) triggeredRun {
		return triggeredRun{agentKey: "a", taskID: taskID, sourceTaskIDs: []int64{taskID}, visible: visible, mergeable: true, message: "event of " + strconv.FormatInt(taskID, 10)}
	}
	s.triggerQ["a"] = []triggeredRun{fire(1, 1, 2), fire(3, 3), fire(2, 1, 2), fire(4, 1, 2, 4), {agentKey: "a", message: "interval"}, fire(5)}
	var got [][]int64
	for len(s.triggerQ["a"]) > 0 {
		got = append(got, s.nextTriggerRun("a", triggerBehavior{runMode: "serial", mergeMode: "all"}).sourceTaskIDs)
	}
	// 4 sees 1 and 2 but they do not see it: one direction is not enough.
	want := [][]int64{{1, 2}, {3}, {4}, {5}}
	if len(got) != len(want) {
		t.Fatalf("chats = %v, want %v", got, want)
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Fatalf("chats = %v, want %v", got, want)
		}
	}
}

// The operator's choices are no command of the MCP server or of the chat bots.
func TestOperatorTrafficActionsStayOperatorOnly(t *testing.T) {
	for _, dir := range []string{"../cmd/artex-mcp-server", "../chatbridge", "../agent"} {
		files, err := filepath.Glob(dir + "/*.go")
		if err != nil || len(files) == 0 {
			t.Fatal(dir, err)
		}
		for _, file := range files {
			src, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, needle := range []string{"/assign", "traffic-wide", "/trust", "TrustTaskSource", "AssignTask", "SetConversationTrafficWide", "DeleteExchange"} {
				if strings.Contains(string(src), needle) {
					t.Errorf("%s reaches %q", file, needle)
				}
			}
		}
	}
}

// sameCustomer links the tasks to one new approved company.
func sameCustomer(t *testing.T, m *Manager, taskIDs ...int64) {
	t.Helper()
	company, _, err := m.Assets().Companies().UpsertCompany("d21-"+uuid.NewString(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range taskIDs {
		if _, err := m.pg.Exec(`INSERT INTO task_scope(task_id,kind,company_id,source,approved_by_operator) VALUES($1,'company',$2,'manual',true)`, id, company); err != nil {
			t.Fatal(err)
		}
	}
}

// A custom http tool that records its traffic archives it under the run's task,
// with the sandbox off and on (D-21).
func TestCustomHTTPToolArchivesTheRunsTask(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	oldTraffic, oldOn := s.m.traffic, s.m.trafficOn
	s.m.traffic, s.m.trafficOn = tr, true
	t.Cleanup(func() {
		s.m.traffic, s.m.trafficOn = oldTraffic, oldOn
		agent.SetSandboxRecordingProxy("", nil)
		_ = tr.Close()
	})
	agent.SetSandboxRecordingProxy(tr.ProxyAddr(), tr.PinUpstream)
	agent.SetRecordingProxyTaskURL(tr.TaskProxyURL)
	go func() { _ = tr.Start() }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	t.Cleanup(srv.Close)

	call := func(t *testing.T, ctx context.Context, path string) {
		t.Helper()
		spec, _ := json.Marshal(map[string]any{"url": srv.URL + path, "use_recording_proxy": true})
		res, err := s.runHTTPTool(ctx, "probe", spec, nil, &actool.ToolContext{})
		if err != nil || res.IsError {
			t.Fatalf("http tool: %v %s", err, res.Flatten())
		}
		var got string
		for range 100 {
			if err = tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE url=?`, srv.URL+path).Scan(&got); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if got != "7" {
			t.Errorf("%s archived under %q (%v), want 7", path, got, err)
		}
	}
	t.Run("sandbox off", func(t *testing.T) {
		call(t, agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7}), "/off")
	})
	t.Run("sandbox on", func(t *testing.T) {
		sandboxRequired(t)
		call(t, agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"127.0.0.1/32"}}), "/on")
	})
}
