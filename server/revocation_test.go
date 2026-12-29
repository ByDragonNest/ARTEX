package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// egressRunner is a runner that records updates and stops.
type egressRunner struct {
	stubSandboxClient
	mu2      sync.Mutex
	puts     map[string][]sandbox.EgressSpec
	putErr   func(id string, spec *sandbox.EgressSpec) error
	killErr  map[string]error
	features []string
	boot     string
	live     []string
	down     bool
	healths  int
	hang     chan struct{} // an update waits here
	killFn   func(context.Context, string) (sandbox.KillResponse, error)
}

var allEgressFeatures = []string{sandbox.FeatureEgressSpec, sandbox.FeatureEgressProxy, sandbox.FeatureEgressUpdate}

func (r *egressRunner) Health(context.Context) (sandbox.HealthResponse, error) {
	r.mu2.Lock()
	defer r.mu2.Unlock()
	r.healths++
	if r.down {
		return sandbox.HealthResponse{}, sandbox.ErrRunnerUnavailable
	}
	return sandbox.HealthResponse{OK: true, Docker: true, Features: r.features, Boot: r.boot, TaskIDs: r.live}, nil
}

func (r *egressRunner) UpdateEgress(_ context.Context, id string, spec *sandbox.EgressSpec) (sandbox.EgressUpdateResponse, error) {
	r.mu2.Lock()
	hang := r.hang
	r.mu2.Unlock()
	if hang != nil {
		<-hang
	}
	r.mu2.Lock()
	defer r.mu2.Unlock()
	if r.putErr != nil {
		if err := r.putErr(id, spec); err != nil {
			return sandbox.EgressUpdateResponse{}, err
		}
	}
	if r.puts == nil {
		r.puts = map[string][]sandbox.EgressSpec{}
	}
	r.puts[id] = append(r.puts[id], *spec)
	return sandbox.EgressUpdateResponse{Outcome: sandbox.EgressReplaced, Revision: spec.Revision}, nil
}

func (r *egressRunner) Kill(ctx context.Context, id string) (sandbox.KillResponse, error) {
	r.mu2.Lock()
	err, fn := r.killErr[id], r.killFn
	r.mu2.Unlock()
	if fn != nil {
		return fn(ctx, id)
	}
	if err != nil {
		return sandbox.KillResponse{}, err
	}
	return r.stubSandboxClient.Kill(ctx, id)
}

func (r *egressRunner) last(id string) (sandbox.EgressSpec, int) {
	r.mu2.Lock()
	defer r.mu2.Unlock()
	n := len(r.puts[id])
	if n == 0 {
		return sandbox.EgressSpec{}, 0
	}
	return r.puts[id][n-1], n
}

type revFixture struct {
	*companyEgressFixture
	runner *egressRunner
	suffix string
}

func newRevFixture(t *testing.T) *revFixture {
	t.Helper()
	f := newCompanyEgressFixture(t)
	runner := &egressRunner{features: allEgressFeatures, boot: "boot-1"}
	ctx, cancel := context.WithCancel(context.Background())
	f.s = &Server{ctx: ctx, m: f.m, engine: NewEngine(f.m), chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, sandboxMode: sandbox.ModeRequired, sandboxClient: runner}
	f.s.engine.SetSandbox(runner, sandbox.ModeRequired, f.m.dir)
	f.m.setRunner(runner)
	t.Cleanup(func() {
		cancel()
		f.s.conversationWG.Wait()
		// Tests change the shared settings.
		_ = f.m.SetGlobalProxy("")
		_ = f.m.SetProxyExceptions("")
	})
	return &revFixture{companyEgressFixture: f, runner: runner, suffix: strconv.FormatInt(time.Now().UnixNano(), 36)}
}

// task is a task the manager knows, with one approved domain row.
func (f *revFixture) task(domain string) *Task {
	f.t.Helper()
	t, err := f.m.CreateTaskWithOptions("rev-"+f.suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _ = f.m.DeleteTask(t.ID, DeleteTaskOptions{}) })
	if domain != "" {
		if _, err := f.as.AddOperatorScope(taskNum(t), "root_domain", domain, "test"); err != nil {
			f.t.Fatal(err)
		}
	}
	return t
}

func taskNum(t *Task) int64 {
	n, _ := strconv.ParseInt(t.ID, 10, 64)
	return n
}

type revReply struct {
	Revocation *revocation `json:"revocation"`
}

// call runs a handler; path values come in pairs.
func (f *revFixture) call(h http.HandlerFunc, method, target string, body any, values ...string) (int, []byte, *revocation) {
	f.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, rd)
	for i := 0; i < len(values); i += 2 {
		req.SetPathValue(values[i], values[i+1])
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	var out revReply
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, rec.Body.Bytes(), out.Revocation
}

// revoked runs a restricting operation and returns the policy the task's proxy
// was sent because of it.
func (f *revFixture) revoked(t *Task, h http.HandlerFunc, method string, body any, values ...string) sandbox.EgressSpec {
	f.t.Helper()
	_, before := f.runner.last(t.ID)
	code, raw, rev := f.call(h, method, "/x", body, values...)
	if code != 200 || rev == nil {
		f.t.Fatalf("status=%d body=%s: no revocation", code, raw)
	}
	spec, after := f.runner.last(t.ID)
	if after != before+1 || spec.Route == nil || spec.Revision == 0 || spec.Boot != "boot-1" {
		f.t.Fatalf("update not sent as expected: %d -> %d, %+v", before, after, spec)
	}
	i := slices.IndexFunc(rev.Tasks, func(r revocationTask) bool { return r.TaskID == t.ID })
	if i < 0 || rev.Tasks[i].Status != revApplied {
		f.t.Fatalf("outcome of task %s: %+v", t.ID, rev.Tasks)
	}
	return spec
}

func (f *revFixture) scopeRow(t *Task, value string) string {
	f.t.Helper()
	rows, err := f.as.ListTaskScope(taskNum(t))
	if err != nil {
		f.t.Fatal(err)
	}
	for _, r := range rows {
		if r.Domain == value || r.Value == value {
			return strconv.FormatInt(r.ID, 10)
		}
	}
	f.t.Fatalf("no scope row %q in %+v", value, rows)
	return ""
}

func denies(spec sandbox.EgressSpec, pattern string) bool {
	return slices.ContainsFunc(spec.DenyRules, func(r sandbox.DenyRule) bool { return r.Pattern == pattern })
}

func TestRevocationOnTaskScopeAssetsAndRetarget(t *testing.T) {
	f := newRevFixture(t)
	a, b := "a-"+f.suffix+".test", "b-"+f.suffix+".test"
	task := f.task(a)
	id := task.ID

	// Scope row removed.
	if _, err := f.as.AddOperatorScope(taskNum(task), "root_domain", b, "test"); err != nil {
		t.Fatal(err)
	}
	spec := f.revoked(task, f.s.taskScopeDelete, "DELETE", nil, "id", id, "sid", f.scopeRow(task, a))
	if slices.Contains(spec.Domains, a) || !slices.Contains(spec.Domains, b) {
		t.Fatalf("after row removal: %v", spec.Domains)
	}

	// Remove an asset and close its network.
	assetID, err := f.as.UpsertIP(db.UpsertIPReq{IP: "198.51.100.77", TaskID: taskNum(task)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.as.AttachAssetsToTask(taskNum(task), []int64{assetID}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.as.AddOperatorScope(taskNum(task), "ip", "198.51.100.77", "test"); err != nil {
		t.Fatal(err)
	}
	_, before := f.runner.last(id)
	code, raw, rev := f.call(f.s.detachTaskAsset, "DELETE", "/x?close_network=true", nil, "id", id, "assetID", strconv.FormatInt(assetID, 10))
	spec, after := f.runner.last(id)
	if code != 200 || rev == nil || after != before+1 || slices.Contains(spec.CIDRs, "198.51.100.77/32") {
		t.Fatalf("close network: %d %s %+v", code, raw, spec)
	}

	// Retarget drops the old host.
	old, next := "old-"+f.suffix+".test", "new-"+f.suffix+".test"
	if _, err := f.as.AddOperatorScope(taskNum(task), "root_domain", old, "test"); err != nil {
		t.Fatal(err)
	}
	spec = f.revoked(task, f.s.retargetTaskHandler, "POST", map[string]string{"old_host": old, "new_base_url": "https://" + next}, "id", id)
	if slices.Contains(spec.Domains, old) {
		t.Fatalf("retarget kept the old host: %v", spec.Domains)
	}
}

func TestRevocationOnTaskAndGlobalRules(t *testing.T) {
	f := newRevFixture(t)
	a := "a-" + f.suffix + ".test"
	task := f.task(a)
	id := task.ID
	block := "blocked." + a

	spec := f.revoked(task, f.s.taskInterceptCreateRule, "POST", map[string]any{"enabled": true, "action": "block", "kind": "exact_domain", "pattern": block}, "id", id)
	if !denies(spec, block) {
		t.Fatalf("block rule missing: %+v", spec.DenyRules)
	}
	allow, err := f.as.CreateTaskInterceptRule(taskNum(task), "allow", "exact_domain", "x-"+a, "", true)
	if err != nil {
		t.Fatal(err)
	}
	rid := strconv.FormatInt(allow.ID, 10)
	spec = f.revoked(task, f.s.taskInterceptUpdateRule, "PUT", map[string]any{"enabled": true, "action": "allow", "kind": "exact_domain", "pattern": "y-" + a}, "id", id, "rid", rid)
	if !slices.Contains(spec.ExactDomains, "y-"+a) || slices.Contains(spec.ExactDomains, "x-"+a) || slices.Contains(spec.Domains, "y-"+a) {
		t.Fatalf("edited exact rule: %+v", spec)
	}
	spec = f.revoked(task, f.s.taskInterceptToggleRule, "POST", map[string]any{"enabled": false}, "id", id, "rid", rid)
	if len(spec.ExactDomains) != 0 {
		t.Fatalf("switched off rule still opens: %v", spec.ExactDomains)
	}
	if err := f.as.ToggleTaskInterceptRule(taskNum(task), allow.ID, true); err != nil {
		t.Fatal(err)
	}
	spec = f.revoked(task, f.s.taskInterceptDeleteRule, "DELETE", nil, "id", id, "rid", rid)
	if len(spec.ExactDomains) != 0 {
		t.Fatalf("deleted rule still opens: %v", spec.ExactDomains)
	}

	// Global block rules.
	global := "global-" + f.suffix + ".test"
	spec = f.revoked(task, f.s.assetInterceptCreateRule, "POST", map[string]any{"enabled": true, "kind": "domain_suffix", "pattern": global})
	if !denies(spec, global) {
		t.Fatalf("global rule missing: %+v", spec.DenyRules)
	}
	rules, err := f.pg.ListAssetInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	var gid string
	for _, r := range rules {
		if r.Pattern == global {
			gid = strconv.FormatInt(r.ID, 10)
			t.Cleanup(func() { _ = f.pg.DeleteAssetInterceptRule(r.ID) })
		}
	}
	spec = f.revoked(task, f.s.assetInterceptUpdateRule, "PUT", map[string]any{"enabled": true, "kind": "domain_suffix", "pattern": "2" + global}, "id", gid)
	if !denies(spec, "2"+global) {
		t.Fatalf("edited global rule missing: %+v", spec.DenyRules)
	}
	f.call(f.s.assetInterceptToggleRule, "POST", "/x", map[string]any{"enabled": false}, "id", gid)
	spec = f.revoked(task, f.s.assetInterceptToggleRule, "POST", map[string]any{"enabled": true}, "id", gid)
	if !denies(spec, "2"+global) {
		t.Fatalf("switched on rule missing: %+v", spec.DenyRules)
	}
}

func TestRevocationOnCompanyChanges(t *testing.T) {
	f := newRevFixture(t)
	a, b := "ca-"+f.suffix+".test", "cb-"+f.suffix+".test"
	cid := f.operatorCreateCompany("Rev-"+f.suffix, []map[string]string{{"kind": "domain", "value": a}, {"kind": "domain", "value": b}})
	company := strconv.FormatInt(cid, 10)
	task := f.task("")
	f.operatorApproveCompany(taskNum(task), cid)

	// Company edited, with the rule removed from the task too.
	spec := f.revoked(task, f.s.addCompanyScope, "POST", map[string]any{"scope": []map[string]string{{"kind": "domain", "value": b}},
		"reason": "op", "reset": true, "base_version": f.companyVersion(cid), "remove_task_ids": []int64{taskNum(task)}}, "id", company)
	if slices.Contains(spec.Domains, a) || !slices.Contains(spec.Domains, b) {
		t.Fatalf("after company edit: %v", spec.Domains)
	}

	// A rule removed from the company only reaches the task when it is approved
	// again: the re-approval must narrow the running network.
	c := "cc-" + f.suffix + ".test"
	f.operatorAddScope(cid, []map[string]string{{"kind": "domain", "value": c}})
	grantC, _, err := f.s.loadCompanyGrant(company)
	if err != nil {
		t.Fatal(err)
	}
	spec = f.revoked(task, f.s.taskScopeAdd, "POST", map[string]any{"kind": "company", "value": company, "reason": "op", "version": grantC.Version}, "id", task.ID)
	if !slices.Contains(spec.Domains, c) {
		t.Fatalf("approval did not add the new rule: %v", spec.Domains)
	}
	f.call(f.s.addCompanyScope, "POST", "/x", map[string]any{"scope": []map[string]string{{"kind": "domain", "value": b}},
		"reason": "op", "reset": true, "base_version": f.companyVersion(cid)}, "id", company)

	// Approving the company again replaces the frozen entries.
	grant, _, err := f.s.loadCompanyGrant(company)
	if err != nil {
		t.Fatal(err)
	}
	spec = f.revoked(task, f.s.taskScopeAdd, "POST", map[string]any{"kind": "company", "value": company, "reason": "op", "version": grant.Version}, "id", task.ID)
	if !slices.Contains(spec.Domains, b) {
		t.Fatalf("after re-approval: %v", spec.Domains)
	}
	if slices.Contains(spec.Domains, c) {
		t.Fatalf("re-approval kept the removed rule: %v", spec.Domains)
	}

	// Company deleted: its rows disappear in cascade.
	spec = f.revoked(task, f.s.deleteCompany, "DELETE", nil, "id", company)
	if len(spec.Domains) != 0 {
		t.Fatalf("after company delete: %v", spec.Domains)
	}
}

// companyVersion is the base_version a replacement of the scope needs.
func (f *revFixture) companyVersion(cid int64) string {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.SetPathValue("id", strconv.FormatInt(cid, 10))
	rec := httptest.NewRecorder()
	f.s.getCompany(rec, req)
	var out struct {
		Version string `json:"scope_version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Version == "" {
		f.t.Fatalf("no scope version in %s", rec.Body.String())
	}
	return out.Version
}

func TestRevocationOnProxyChanges(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	proxy := "http://user:secretpw@192.0.2.10:3128"

	spec := f.revoked(task, f.s.putSettings, "PUT", map[string]any{"global_proxy": proxy})
	if spec.Route.Mode != sandbox.EgressModeProxy || spec.Route.ProxyURL != proxy {
		t.Fatalf("route after setting the proxy: %s", spec.Route.Mode)
	}
	spec = f.revoked(task, f.s.putSettings, "PUT", map[string]any{"global_proxy_exceptions": "10.1.0.0/16"})
	if !slices.Equal(spec.Route.Exceptions, []string{"10.1.0.0/16"}) {
		t.Fatalf("exceptions: %v", spec.Route.Exceptions)
	}
	spec = f.revoked(task, f.s.putSettings, "PUT", map[string]any{"global_proxy_exceptions": ""})
	if len(spec.Route.Exceptions) != 0 {
		t.Fatalf("removed exception still sent: %v", spec.Route.Exceptions)
	}

	entry, err := f.pg.CreateProxyPoolEntry("rev-"+f.suffix, "http://192.0.2.11:3128", true)
	if err != nil {
		t.Fatal(err)
	}
	eid := strconv.FormatInt(entry.ID, 10)
	t.Cleanup(func() {
		_ = f.m.SetGlobalProxy("")
		_ = f.pg.DeleteProxyPoolEntry(entry.ID)
	})
	spec = f.revoked(task, f.s.proxyPoolActivate, "POST", nil, "id", eid)
	if spec.Route.ProxyURL != "http://192.0.2.11:3128" {
		t.Fatalf("activated entry: %s", spec.Route.ProxyURL)
	}
	spec = f.revoked(task, f.s.proxyPoolUpdate, "PATCH", map[string]any{"address": "http://192.0.2.12:3128"}, "id", eid)
	if spec.Route.ProxyURL != "http://192.0.2.12:3128" {
		t.Fatalf("edited active entry: %s", spec.Route.ProxyURL)
	}
	// The active entry cannot be deleted, so deleting it moves no route.
	if code, _, _ := f.call(f.s.proxyPoolDelete, "DELETE", "/x", nil, "id", eid); code != http.StatusConflict {
		t.Fatalf("delete of the active entry: %d", code)
	}
	spec = f.revoked(task, f.s.putSettings, "PUT", map[string]any{"global_proxy": ""})
	if spec.Route.Mode != sandbox.EgressModeDirect {
		t.Fatalf("route after clearing: %s", spec.Route.Mode)
	}
}

func TestRevocationInvalidRuleClosesTheProxy(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	if _, err := f.pg.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1, true, 'block', 'cidr', 'not-a-cidr', '')`, taskNum(task)); err != nil {
		t.Fatal(err)
	}
	rev := f.s.revokeEgress("test", "bad rule", task.ID)
	spec, n := f.runner.last(task.ID)
	if n != 1 || len(spec.Domains) != 0 || len(spec.CIDRs) != 0 || rev.Tasks[0].Status != revClosed {
		t.Fatalf("policy with a bad rule: %+v %+v", spec, rev)
	}
	if st := f.s.taskEgressPolicy(task.ID); st.Status != revClosed || !strings.Contains(st.ClosedBy, "deny rule") {
		t.Fatalf("egress_policy = %+v", st)
	}
}

func TestRevocationFailuresStopOrPause(t *testing.T) {
	f := newRevFixture(t)
	good := f.task("good-" + f.suffix + ".test")
	bad := f.task("bad-" + f.suffix + ".test")
	worse := f.task("worse-" + f.suffix + ".test")
	f.runner.putErr = func(id string, _ *sandbox.EgressSpec) error {
		if id == good.ID {
			return nil
		}
		return sandbox.ErrEgressOpen
	}
	f.runner.killErr = map[string]error{worse.ID: sandbox.ErrRunnerUnavailable}

	rev := f.s.revokeEgress("test", "restriction", good.ID, bad.ID, worse.ID)
	status := map[string]string{}
	for _, r := range rev.Tasks {
		status[r.TaskID] = r.Status
	}
	if status[good.ID] != revApplied || status[bad.ID] != revPending || status[worse.ID] != revFailed {
		t.Fatalf("outcomes: %+v", rev.Tasks)
	}
	state := worse.lifecycleSnapshot()
	if state.PauseOwner != db.PauseOwnerSafety || (!state.Paused && !state.Stopping) {
		t.Fatalf("not paused for safety: %+v", state)
	}
	if _, err := f.s.applyTaskControl(worse, "resume"); err == nil {
		t.Fatal("resume allowed while the stop is not confirmed")
	}
	acts, _, err := worse.Store.ActivityList(nil, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(acts)
	for _, want := range []string{"Safety pause", "may still be reachable", "Network revocation by test"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("activity lacks %q: %s", want, raw)
		}
	}
	// Let the retry of the pause end.
	f.runner.mu2.Lock()
	f.runner.killErr = nil
	f.runner.mu2.Unlock()
}

func TestRevocationOldRunnerStopsCommands(t *testing.T) {
	f := newRevFixture(t)
	f.runner.features, f.runner.boot = nil, ""
	live := f.task("a-" + f.suffix + ".test")
	idle := f.task("b-" + f.suffix + ".test")
	lost := f.task("c-" + f.suffix + ".test")
	f.runner.live = []string{live.ID, lost.ID}
	// An old runner does not know a task that never ran.
	f.runner.killErr = map[string]error{lost.ID: sandbox.ErrNotFound, idle.ID: sandbox.ErrNotFound}

	rev := f.s.revokeEgress("test", "restriction", live.ID, idle.ID, lost.ID)
	status := map[string]string{}
	for _, r := range rev.Tasks {
		status[r.TaskID] = r.Status
	}
	// "Not found" from a runner without the update confirms nothing.
	if status[live.ID] != revStopped || status[idle.ID] != revPending || status[lost.ID] != revPending {
		t.Fatalf("outcomes: %+v", rev.Tasks)
	}
	// "Not found" is never a confirmation: what may run is paused, what cannot
	// is only pending, and the operator is told what to do.
	if state := lost.lifecycleSnapshot(); state.PauseOwner != db.PauseOwnerSafety {
		t.Errorf("a task that may run was not paused: %+v", state)
	}
	if state := idle.lifecycleSnapshot(); state.Paused || state.Stopping {
		t.Errorf("a task with nothing to run was paused: %+v", state)
	}
	for _, r := range rev.Tasks {
		if r.TaskID != live.ID && (!strings.Contains(r.Detail, "update artex-runner") || r.MaybeOpen != (r.TaskID == lost.ID)) {
			t.Errorf("outcome: %+v", r)
		}
	}
	if _, n := f.runner.last(live.ID); n != 0 {
		t.Fatal("update sent to a runner without it")
	}
	f.runner.mu2.Lock()
	f.runner.killErr = nil
	f.runner.mu2.Unlock()
}

func TestRevocationIncludesRetestsStartupAndRestart(t *testing.T) {
	f := newRevFixture(t)
	a, block := "a-"+f.suffix+".test", "no.a-"+f.suffix+".test"
	task := f.task(a)
	fid, err := f.pg.AddFinding(taskNum(task), 0, "rev-"+f.suffix, "t", "high", "s", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	r, _, _, err := f.pg.CreateFindingRetest(context.Background(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	retest := retestTaskPrefix + strconv.FormatInt(*r.ConversationID, 10)
	f.runner.live = []string{retest}

	if _, err := f.as.CreateTaskInterceptRule(taskNum(task), "block", "exact_domain", block, "", true); err != nil {
		t.Fatal(err)
	}
	f.s.revokeEgress("test", "block", task.ID)
	spec, _ := f.runner.last(retest)
	if !slices.Contains(spec.Domains, a) || !denies(spec, block) {
		t.Fatalf("retest policy: %+v", spec)
	}

	// Startup reconciliation, after a crash between commit and update.
	_, before := f.runner.last(retest)
	f.s.startEgressReconcile()
	waitFor(t, func() bool { _, n := f.runner.last(retest); return n > before })

	// A new boot id means the runner lost what it was told.
	f.s.wireEgress()
	f.m.runnerStatus(0)
	_, before = f.runner.last(task.ID)
	f.runner.mu2.Lock()
	f.runner.boot = "boot-2"
	f.runner.mu2.Unlock()
	f.m.runnerStatus(0)
	waitFor(t, func() bool { s, n := f.runner.last(task.ID); return n > before && s.Boot == "boot-2" })
}

// shortWaits makes the waits for the runner short for one test.
func shortWaits(t *testing.T) {
	t.Helper()
	wait, step, stop, answer := egressRunnerWait, egressRetryStep, egressStopAfter, revocationWait
	egressRunnerWait, egressRetryStep = 100*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() {
		egressRunnerWait, egressRetryStep, egressStopAfter, revocationWait = wait, step, stop, answer
	})
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
	}
}

// A runner that is unreachable or recovering may keep the old proxy: the
// commands are stopped and the policy is sent again later.
func TestRevocationStaysPendingUntilThePolicyArrives(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	f.runner.live = []string{task.ID}
	shortWaits(t)
	f.runner.putErr = func(string, *sandbox.EgressSpec) error { return sandbox.ErrRunnerUnavailable }
	rev := f.s.revokeEgress("test", "restriction", task.ID)
	if rev.Pending != 1 || rev.Tasks[0].Status != revPending || len(f.runner.kills) == 0 {
		t.Fatalf("outcome: %+v", rev)
	}
	if !f.m.runnerConfirmsNotFound() {
		t.Error("not found from a runner with egress_update must count")
	}
	f.runner.mu2.Lock()
	f.runner.putErr = nil
	f.runner.mu2.Unlock()
	f.s.retryRevocations()
	if _, n := f.runner.last(task.ID); n != 1 || f.s.taskEgressPolicy(task.ID).Status != revApplied {
		t.Fatalf("not sent again: %d %+v", n, f.s.taskEgressPolicy(task.ID))
	}
	f.runner.features = nil
	f.m.runnerStatus(0)
	if f.m.runnerConfirmsNotFound() {
		t.Error("not found from an old runner must not count")
	}
}

// A stale answer is retried with the newer revision, and a command refused as
// stale is sent once more with the policy read again.
func TestStalePolicyIsReadAgainAndSentOnce(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	newer := f.m.egressRevision() + 1000
	refused := false
	f.runner.putErr = func(string, *sandbox.EgressSpec) error {
		if refused {
			return nil
		}
		refused = true
		return &sandbox.StalePolicyError{Revision: newer, Boot: "boot-1"}
	}
	rev := f.s.revokeEgress("test", "restriction", task.ID)
	if spec, n := f.runner.last(task.ID); n != 1 || spec.Revision <= newer || rev.Tasks[0].Status != revApplied {
		t.Fatalf("retry: %+v %+v", spec, rev)
	}

	execs := 0
	f.runner.execFn = func(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		execs++
		if req.Egress == nil || len(req.ScopeDomains)+len(req.ScopeCIDRs) != 0 {
			t.Errorf("request without egress, or with the old fields: %+v", req)
		}
		return sandbox.ExecResponse{}, &sandbox.StalePolicyError{Revision: newer + 5000, Boot: "boot-1"}
	}
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: f.runner, OnStalePolicy: f.m.observeStalePolicy})
	_, err := agent.ExecInSandbox(f.s.engine.withTaskSandbox(context.Background(), task.ID), []string{"true"}, "", 1000, nil)
	if !errors.Is(err, sandbox.ErrStalePolicy) || execs != 2 {
		t.Fatalf("err=%v execs=%d", err, execs)
	}
}

// Without the features of the contract, a command that needs them is refused and
// the run is reported so that the task pauses; a blocked route runs nothing.
func TestExecRefusesWhatTheRunnerCannotEnforce(t *testing.T) {
	f := newRevFixture(t)
	f.runner.features, f.runner.boot = nil, ""
	task := f.task("a-" + f.suffix + ".test")
	var paused error
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: f.runner,
		OnUnavailable: func(_ string, err error) { paused = err }})
	ctx := f.s.engine.withTaskSandbox(context.Background(), task.ID)
	run := func() error {
		_, err := agent.ExecInSandbox(ctx, []string{"true"}, "", 1000, nil)
		return err
	}
	if err := run(); err != nil || f.runner.execs[0].Egress != nil || len(f.runner.execs[0].ScopeDomains) != 1 {
		t.Fatalf("old runner, direct route: %v %+v", err, f.runner.execs)
	}
	if err := f.m.SetGlobalProxy("http://192.0.2.10:3128"); err != nil {
		t.Fatal(err)
	}
	if err := run(); !errors.Is(err, sandbox.ErrUnsupported) || !errors.Is(paused, sandbox.ErrUnsupported) || len(f.runner.execs) != 1 {
		t.Fatalf("old runner, proxy: %v paused=%v", err, paused)
	}
	if err := f.s.checkSandboxReady(context.Background()); !errors.Is(err, sandbox.ErrUnsupported) {
		t.Fatalf("start allowed: %v", err)
	}
	if _, err := f.pg.Exec(`UPDATE settings SET value='ftp://bad' WHERE key=$1`, settingGlobalProxy); err != nil {
		t.Fatal(err)
	}
	if err := f.m.loadGlobalProxy(f.pg); err != nil {
		t.Fatal(err)
	}
	if err := run(); err == nil || !strings.Contains(err.Error(), "global proxy setting is not usable") || len(f.runner.execs) != 1 {
		t.Fatalf("blocked route: %v", err)
	}
}

// An exact allow rule opens one name, in any order with a suffix rule, and never
// counts as covering a scope row or a company.
func TestExactDomainRuleIsExact(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("")
	exact, both := "exact-"+f.suffix+".test", "both-"+f.suffix+".test"
	for _, r := range [][2]string{{"exact_domain", exact}, {"domain_suffix", both}, {"exact_domain", both}} {
		if _, err := f.as.CreateTaskInterceptRule(taskNum(task), "allow", r[0], r[1], "", true); err != nil {
			t.Fatal(err)
		}
	}
	info := taskSandboxRunInfo(f.pg, t.TempDir(), task.ID)
	if !slices.Equal(info.ExactDomains, []string{exact}) || !slices.Equal(info.ScopeDomains, []string{both}) {
		t.Fatalf("domains=%v exact=%v", info.ScopeDomains, info.ExactDomains)
	}
	policy := agent.SandboxEgressPolicy(agent.WithSandboxRunInfo(context.Background(), info))
	for host, want := range map[string]bool{exact: true, strings.ToUpper(exact) + ".": true, "b." + exact: false, "b." + both: true} {
		if policy.AllowsDomain(host) != want {
			t.Errorf("AllowsDomain(%q) = %v", host, !want)
		}
	}
	if !egressGranted(exact, []db.ScopeEgress{{Kind: grantExactDomain, Value: exact}}) ||
		egressGranted("b."+exact, []db.ScopeEgress{{Kind: grantExactDomain, Value: exact}}) {
		t.Error("denial report: an exact grant covers its name only")
	}
	view := loadEgressView(f.pg, f.m.dir, task.ID)
	if len(view.reach(false, exact)) != 1 || len(view.reach(false, "b."+exact)) != 0 {
		t.Errorf("scope state: %v / %v", view.reach(false, exact), view.reach(false, "b."+exact))
	}
	export, err := ExportEgressGuardScope(f.pg, []int64{taskNum(task)})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(export.Domains, exact) || !strings.Contains(strings.Join(export.Skipped, "\n"), "exact domain") {
		t.Errorf("export: %v skipped %v", export.Domains, export.Skipped)
	}
	if grants, err := f.pg.TaskEgressGrants(taskNum(task)); err != nil || len(grants) != 0 {
		t.Errorf("an allow rule counts as approved scope: %v %v", grants, err)
	}
}

func TestEgressStateAndDirectEgressConfirmation(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("")
	check := func(mode string, notes ...string) {
		t.Helper()
		st := f.s.taskEgressState(task.ID)
		if st.Mode != mode {
			t.Fatalf("mode = %s, want %s (%v)", st.Mode, mode, st.Notes)
		}
		for _, n := range notes {
			if !slices.Contains(st.Notes, n) {
				t.Errorf("%s: note %q missing in %v", mode, n, st.Notes)
			}
		}
	}
	set := func(proxy string) {
		t.Helper()
		if err := f.m.SetGlobalProxy(proxy); err != nil {
			t.Fatal(err)
		}
	}
	check(egressDirect)
	set("https://192.0.2.10:3128")
	check(egressProxy, "dns_local", "adb_direct", "proxy_https_unverified")
	set("http://127.0.0.1:3128")
	check(egressBlockedProxy, "loopback_proxy")
	set("http://192.0.2.10:3128")
	f.runner.features = []string{sandbox.FeatureEgressSpec, sandbox.FeatureEgressUpdate}
	f.m.runnerStatus(0)
	check(egressBlockedRunner, "kube_unsupported")
	f.runner.features = nil
	f.m.runnerStatus(0)
	check(egressBlockedRunner)
	if f.s.egressState().ExactDomains {
		t.Error("exact_domains with an old runner")
	}

	f.s.sandboxMode = sandbox.ModeOff
	check(egressPartial, "sandbox_off")
	for _, tc := range []struct {
		h    http.HandlerFunc
		body map[string]any
	}{
		{f.s.createTask, map[string]any{"description": "d", "goal": "g"}},
		{f.s.control, map[string]any{"action": "resume"}},
		{f.s.controlTasksBatch, map[string]any{"action": "resume", "task_ids": []string{task.ID}}},
	} {
		code, raw, _ := f.call(tc.h, "POST", "/x", tc.body, "id", task.ID)
		if code != http.StatusPreconditionRequired || !strings.Contains(string(raw), `"direct_egress"`) {
			t.Errorf("unconfirmed start: %d %s", code, raw)
		}
	}
	code, raw, _ := f.call(f.s.control, "POST", "/x", map[string]any{"action": "resume", "confirm_direct_egress": true}, "id", task.ID)
	if code == http.StatusPreconditionRequired {
		t.Errorf("confirmed resume refused: %s", raw)
	}
	// A task nobody can confirm records the warning.
	f.s.warnDirectEgress(task)
	acts, _, _ := task.Store.ActivityList(nil, 0, 500)
	if raw, _ := json.Marshal(acts); !strings.Contains(string(raw), "do not use the global proxy") {
		t.Errorf("warning missing: %s", raw)
	}
}
