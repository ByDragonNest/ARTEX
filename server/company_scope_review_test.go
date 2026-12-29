package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A replacement ("Edit scope") changes approved rules only; proposals move only
// through approve_ids and discard_ids.

type scopeReply struct {
	Added         int                   `json:"added"`
	Approved      int                   `json:"approved"`
	Discarded     int                   `json:"discarded"`
	Removed       []db.ScopeRule        `json:"removed"`
	StillProposed []db.ScopeRule        `json:"still_proposed"`
	Frozen        []db.FrozenScopeEntry `json:"frozen"`
	RemovedFrom   []db.FrozenScopeEntry `json:"removed_from_tasks"`
	KeptIn        []db.FrozenScopeEntry `json:"kept_in_tasks"`
}

func (f *companyEgressFixture) postScope(companyID int64, preview bool, body map[string]any) (int, scopeReply) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/companies/x/scope", bytes.NewReader(raw))
	req.SetPathValue("id", strconv.FormatInt(companyID, 10))
	rec := httptest.NewRecorder()
	if preview {
		f.s.previewCompanyScope(rec, req)
	} else {
		f.s.addCompanyScope(rec, req)
	}
	var out scopeReply
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			f.t.Fatalf("scope reply: %v body=%s", err, rec.Body.String())
		}
	}
	return rec.Code, out
}

// loaded is the scope as the edit form reads it.
func (f *companyEgressFixture) loaded(companyID int64) (rules map[string]db.ScopeRule, version string) {
	f.t.Helper()
	list, err := f.pg.Companies().GetScope(companyID)
	if err != nil {
		f.t.Fatalf("GetScope: %v", err)
	}
	rules = map[string]db.ScopeRule{}
	for _, r := range list {
		rules[r.Domain+r.Net+r.Value] = r
	}
	return rules, db.ScopeVersion(list)
}

func domainRules(domains ...string) []map[string]string {
	out := []map[string]string{}
	for _, d := range domains {
		out = append(out, map[string]string{"kind": "domain", "value": d})
	}
	return out
}

func (f *companyEgressFixture) propose(company, scope string) {
	f.t.Helper()
	f.agentTool("planner", "add_company_scope", 0, map[string]any{"company": company, "scope": scope, "reason": "whois"})
}

func TestCompanyScopeReplaceKeepsProposals(t *testing.T) {
	f := newCompanyEgressFixture(t)
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "ReviewCo-" + sfx
	a, b, c := "a-"+sfx+".test", "b-"+sfx+".test", "c-"+sfx+".test"
	proposed, later := "prop-"+sfx+".test", "later-"+sfx+".test"
	companyID := f.operatorCreateCompany(name, domainRules(a, b))
	f.propose(name, proposed)
	rules, version := f.loaded(companyID)
	// Added while the form is open: proposals are not part of the version.
	f.propose(name, later)

	// The proposal is sent back, as an old textarea would, without approve_ids.
	code, out := f.postScope(companyID, false, map[string]any{
		"reset": true, "base_version": version, "scope": domainRules(a, c, proposed),
	})
	if code != http.StatusOK || out.Added != 1 || out.Approved != 0 || len(out.Removed) != 1 || out.Removed[0].Domain != b {
		t.Fatalf("replace: code=%d out=%+v", code, out)
	}
	if len(out.StillProposed) != 1 || out.StillProposed[0].Domain != proposed {
		t.Fatalf("still_proposed=%+v", out.StillProposed)
	}
	after, _ := f.loaded(companyID)
	if after[a].ID != rules[a].ID || !after[c].Approved {
		t.Fatalf("approved rules: %+v", after)
	}
	for _, d := range []string{proposed, later} {
		if r, ok := after[d]; !ok || r.Approved {
			t.Fatalf("proposal %s: present=%v rule=%+v", d, ok, r)
		}
	}
	taskID := f.newTask("review-"+sfx, companyID)
	if frozen, proxy := f.egress(taskID, companyID); egressHasAny(frozen, proposed, later, b) != "" ||
		egressHasAny(proxy, proposed, later, b) != "" || egressHasAny(proxy, c) == "" {
		t.Fatalf("egress after replace: frozen=%v proxy=%v", frozen, proxy)
	}
}

func TestCompanyScopeReplaceVersionAndReviewIDs(t *testing.T) {
	f := newCompanyEgressFixture(t)
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "ReviewIDsCo-" + sfx
	a, b := "a-"+sfx+".test", "b-"+sfx+".test"
	p1, p2, other := "p1-"+sfx+".test", "p2-"+sfx+".test", "other-"+sfx+".test"
	companyID := f.operatorCreateCompany(name, domainRules(a, b))
	otherID := f.operatorCreateCompany(name+"-other", nil)
	f.propose(name, p1+"\n"+p2)
	f.propose(name+"-other", other)
	rules, version := f.loaded(companyID)
	otherRules, _ := f.loaded(otherID)

	unchanged := func(step string, want int) {
		t.Helper()
		now, _ := f.loaded(companyID)
		if len(now) != want || !now[a].Approved {
			t.Fatalf("%s: scope changed: %+v", step, now)
		}
	}
	code, _ := f.postScope(companyID, false, map[string]any{"reset": true, "scope": domainRules()})
	if code != http.StatusPreconditionRequired {
		t.Fatalf("no version: %d", code)
	}
	unchanged("428", 4)
	code, _ = f.postScope(companyID, false, map[string]any{"reset": true, "base_version": "stale", "scope": domainRules()})
	if code != http.StatusConflict {
		t.Fatalf("stale version: %d", code)
	}
	unchanged("409", 4)
	// A bad id aborts the valid approval and the removal sent with it.
	code, _ = f.postScope(companyID, false, map[string]any{
		"reset": true, "base_version": version, "scope": domainRules(),
		"approve_ids": []int64{rules[p1].ID, otherRules[other].ID},
	})
	if code != http.StatusConflict {
		t.Fatalf("foreign id: %d", code)
	}
	unchanged("foreign id", 4)
	if now, _ := f.loaded(companyID); now[p1].Approved || !now[b].Approved {
		t.Fatalf("partial write: %+v", now)
	}
	if now, _ := f.loaded(otherID); now[other].Approved {
		t.Fatalf("other company's proposal approved: %+v", now)
	}

	code, out := f.postScope(companyID, false, map[string]any{
		"reset": true, "base_version": version, "scope": domainRules(a, b),
		"approve_ids": []int64{rules[p1].ID}, "discard_ids": []int64{rules[p2].ID},
	})
	if code != http.StatusOK || out.Approved != 1 || out.Discarded != 1 || len(out.Removed) != 0 {
		t.Fatalf("review: code=%d out=%+v", code, out)
	}
	rules, newVersion := f.loaded(companyID)
	if !rules[p1].Approved || len(rules) != 3 {
		t.Fatalf("after review: %+v", rules)
	}
	code, _ = f.postScope(companyID, false, map[string]any{
		"reset": true, "base_version": newVersion, "scope": domainRules(), "approve_ids": []int64{rules[p1].ID + 1},
	})
	if code != http.StatusConflict {
		t.Fatalf("discarded id: %d", code)
	}
	unchanged("discarded id", 3)

	// B removes a rule; A, still on the old form, cannot bring it back.
	if code, _ = f.postScope(companyID, false, map[string]any{"reset": true, "base_version": newVersion, "scope": domainRules(a, p1)}); code != http.StatusOK {
		t.Fatalf("B removes: %d", code)
	}
	code, _ = f.postScope(companyID, false, map[string]any{"reset": true, "base_version": newVersion, "scope": domainRules(a, p1, b)})
	if code != http.StatusConflict {
		t.Fatalf("A saves old form: %d", code)
	}
	if now, _ := f.loaded(companyID); len(now) != 2 {
		t.Fatalf("removed rule came back: %+v", now)
	}
}

func TestCompanyScopeApprovalRewritesRaw(t *testing.T) {
	f := newCompanyEgressFixture(t)
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "RawCo-" + sfx
	evil, evil2 := "evil-"+sfx+".test", "evil2-"+sfx+".test"
	companyID := f.operatorCreateCompany(name, nil)
	f.propose(name, "https://bank.test@"+evil+"\nhttps://bank.test@"+evil2+"\n203.0.113.9")
	rules, version := f.loaded(companyID)
	if r := rules[evil]; r.Approved || r.Raw != "https://bank.test@"+evil {
		t.Fatalf("proposal: %+v", r)
	}
	code, _ := f.postScope(companyID, false, map[string]any{
		"reset": true, "base_version": version, "scope": domainRules(),
		"approve_ids": []int64{rules[evil].ID, rules["203.0.113.9/32"].ID},
	})
	if code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	// "Append" approves an equal proposal too, and says so.
	code, out := f.postScope(companyID, false, map[string]any{"scope": domainRules(evil2)})
	if code != http.StatusOK || out.Approved != 1 {
		t.Fatalf("append: code=%d out=%+v", code, out)
	}
	rules, _ = f.loaded(companyID)
	for key, want := range map[string]string{evil: evil, evil2: evil2, "203.0.113.9/32": "203.0.113.9"} {
		if r := rules[key]; !r.Approved || r.Raw != want {
			t.Fatalf("approved %s: %+v", key, r)
		}
	}
	if code, _ := f.postScope(companyID, false, map[string]any{"scope": domainRules(), "approve_ids": []int64{1}}); code != http.StatusBadRequest {
		t.Fatalf("append with approve_ids: %d", code)
	}
}

func TestCompanyScopeRemovalFromTasks(t *testing.T) {
	f := newCompanyEgressFixture(t)
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	keep, gone := "keep-"+sfx+".test", "gone-"+sfx+".test"
	cidr := "198.51.100.192/26"
	companyID := f.operatorCreateCompany("RemoveCo-"+sfx,
		append(domainRules(keep, gone), map[string]string{"kind": "cidr", "value": cidr}))
	f.operatorCreateCompany("SharedCo-"+sfx, domainRules(gone))
	open := f.newTask("open-"+sfx, companyID)
	finished := f.newTask("finished-"+sfx, companyID)
	kept := f.newTask("kept-"+sfx, companyID)
	if _, err := f.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, finished); err != nil {
		t.Fatal(err)
	}
	_, version := f.loaded(companyID)
	body := map[string]any{"reset": true, "base_version": version, "scope": domainRules(keep)}

	code, preview := f.postScope(companyID, true, body)
	if code != http.StatusOK || len(preview.Removed) != 2 {
		t.Fatalf("preview: code=%d out=%+v", code, preview)
	}
	var tasks []int64
	for _, e := range preview.Frozen {
		if !slices.Contains(tasks, e.TaskID) {
			tasks = append(tasks, e.TaskID)
		}
		if e.Finished != (e.TaskID == finished) {
			t.Fatalf("finished flag: %+v", e)
		}
	}
	if !slices.Equal(tasks, []int64{open, finished, kept}) || len(preview.Frozen) != 6 {
		t.Fatalf("frozen: %+v", preview.Frozen)
	}
	if rules, v := f.loaded(companyID); v != version || len(rules) != 3 {
		t.Fatalf("preview wrote: %+v", rules)
	}
	if _, proxy := f.egress(open, companyID); egressHasAny(proxy, gone) == "" {
		t.Fatalf("preview closed the task: %v", proxy)
	}

	body["remove_task_ids"] = []int64{open, finished}
	code, out := f.postScope(companyID, false, body)
	if code != http.StatusOK || len(out.RemovedFrom) != 4 || len(out.KeptIn) != 2 {
		t.Fatalf("remove: code=%d out=%+v", code, out)
	}
	for _, id := range []int64{open, finished} {
		frozen, proxy := f.egress(id, companyID)
		if egressHasAny(frozen, gone, cidr) != "" || egressHasAny(proxy, gone, cidr) != "" || egressHasAny(proxy, keep) == "" {
			t.Fatalf("task %d: frozen=%v proxy=%v", id, frozen, proxy)
		}
	}
	if _, proxy := f.egress(kept, companyID); egressHasAny(proxy, gone) == "" {
		t.Fatalf("unchosen task lost the entry: %v", proxy)
	}
}

// Two companies granted to one task share a single frozen row per value.
func TestCompanyScopeRemovalNamesSharingCompany(t *testing.T) {
	f := newCompanyEgressFixture(t)
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	shared := "shared-" + sfx + ".test"
	first := f.operatorCreateCompany("FirstCo-"+sfx, domainRules(shared))
	second := f.operatorCreateCompany("SecondCo-"+sfx, domainRules(shared))
	f.newTask("both-"+sfx, first, second)
	_, v1 := f.loaded(first)
	_, v2 := f.loaded(second)
	_, a := f.postScope(first, true, map[string]any{"reset": true, "base_version": v1, "scope": domainRules()})
	_, b := f.postScope(second, true, map[string]any{"reset": true, "base_version": v2, "scope": domainRules()})
	all := append(a.Frozen, b.Frozen...)
	if len(all) != 1 || len(all[0].AlsoIn) != 1 {
		t.Fatalf("frozen: first=%+v second=%+v", a.Frozen, b.Frozen)
	}
	// The single row belongs to one of the two; removing it there closes it for both.
	owner, ownerVersion := first, v1
	if len(b.Frozen) == 1 {
		owner, ownerVersion = second, v2
	}
	taskID := all[0].TaskID
	code, out := f.postScope(owner, false, map[string]any{
		"reset": true, "base_version": ownerVersion, "scope": domainRules(), "remove_task_ids": []int64{taskID},
	})
	if code != http.StatusOK || len(out.RemovedFrom) != 1 {
		t.Fatalf("remove: code=%d out=%+v", code, out)
	}
	for _, company := range []int64{first, second} {
		if frozen, proxy := f.egress(taskID, company); egressHasAny(frozen, shared) != "" || egressHasAny(proxy, shared) != "" {
			t.Fatalf("shared domain still open: frozen=%v proxy=%v", frozen, proxy)
		}
	}
}

func TestCompanyScopeContradictoryReviewWritesNothing(t *testing.T) {
	f := newCompanyEgressFixture(t)
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "ContradictCo-" + sfx
	kept, evil := "kept-"+sfx+".test", "evil-"+sfx+".test"
	companyID := f.operatorCreateCompany(name, domainRules(kept))
	f.propose(name, evil)
	rules, version := f.loaded(companyID)
	for label, body := range map[string]map[string]any{
		"discarded and sent back": {"scope": domainRules(kept, "https://"+evil+"/"), "discard_ids": []int64{rules[evil].ID}},
		"approved and discarded": {"scope": domainRules(kept), "approve_ids": []int64{rules[evil].ID},
			"discard_ids": []int64{rules[evil].ID}},
	} {
		body["reset"], body["base_version"] = true, version
		if code, _ := f.postScope(companyID, false, body); code != http.StatusBadRequest {
			t.Fatalf("%s: %d", label, code)
		}
		after, v := f.loaded(companyID)
		if v != version || len(after) != 2 || after[evil].Approved {
			t.Fatalf("%s wrote: %+v", label, after)
		}
	}
}

// Two saves started on the same version wait for the scope lock; only one wins.
func TestCompanyScopeParallelSaves(t *testing.T) {
	f := newCompanyEgressFixture(t)
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	a := "a-" + sfx + ".test"
	companyID := f.operatorCreateCompany("ParallelCo-"+sfx, domainRules(a))
	_, version := f.loaded(companyID)

	holder, err := f.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback() //nolint:errcheck
	// companyScopeMutationLock in the db package.
	const lock = 7337741003
	if _, err := holder.Exec(`SELECT pg_advisory_xact_lock($1)`, int64(lock)); err != nil {
		t.Fatal(err)
	}
	codes := make(chan int, 2)
	for _, d := range []string{"b-" + sfx + ".test", "c-" + sfx + ".test"} {
		go func() {
			raw, _ := json.Marshal(map[string]any{"reset": true, "base_version": version, "scope": domainRules(a, d)})
			req := httptest.NewRequest(http.MethodPost, "/api/companies/x/scope", bytes.NewReader(raw))
			req.SetPathValue("id", strconv.FormatInt(companyID, 10))
			rec := httptest.NewRecorder()
			f.s.addCompanyScope(rec, req)
			codes <- rec.Code
		}()
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var waiting int
		if err := f.pg.QueryRow(`
SELECT count(*) FROM pg_locks
WHERE locktype='advisory' AND NOT granted AND (classid::bigint << 32) | objid::bigint = $1
  AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`,
			int64(lock)).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("saves did not wait for the scope lock: waiting=%d finished=%d", waiting, len(codes))
		}
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	got := []int{<-codes, <-codes}
	slices.Sort(got)
	if !slices.Equal(got, []int{http.StatusOK, http.StatusConflict}) {
		t.Fatalf("codes=%v", got)
	}
	if rules, _ := f.loaded(companyID); len(rules) != 2 {
		t.Fatalf("both saves wrote: %+v", rules)
	}
}

// A removal touches only the rows of the edited company, even when another task
// is named and holds the same value through another company.
func TestCompanyScopeRemovalFiltersByCompany(t *testing.T) {
	f := newCompanyEgressFixture(t)
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	shared := "shared-" + sfx + ".test"
	first := f.operatorCreateCompany("FirstOnlyCo-"+sfx, domainRules(shared))
	second := f.operatorCreateCompany("SecondOnlyCo-"+sfx, domainRules(shared))
	mine := f.newTask("mine-"+sfx, first)
	theirs := f.newTask("theirs-"+sfx, second)
	_, version := f.loaded(first)
	code, out := f.postScope(first, false, map[string]any{
		"reset": true, "base_version": version, "scope": domainRules(), "remove_task_ids": []int64{mine, theirs},
	})
	if code != http.StatusOK || len(out.RemovedFrom) != 1 || out.RemovedFrom[0].TaskID != mine || len(out.KeptIn) != 0 {
		t.Fatalf("remove: code=%d out=%+v", code, out)
	}
	if _, proxy := f.egress(mine, first); egressHasAny(proxy, shared) != "" {
		t.Fatalf("own task keeps the entry: %v", proxy)
	}
	if frozen, _ := f.egress(theirs, second); egressHasAny(frozen, shared) == "" {
		t.Fatalf("other company's task lost the entry: %v", frozen)
	}
}
