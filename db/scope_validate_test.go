package db

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestValidScopeDomain(t *testing.T) {
	for _, raw := range []string{
		"com", "co.uk", "*.com", ".co.uk", "com..", "*.*.com", "COM。", "ck",
		"https://example.com", "example.com/path", "user@example.com", "exa mple.com",
		"example.com‮", "example​.com", "a..example.com", "10.0.0", "",
	} {
		if d, _, err := ValidScopeDomain(raw); !errors.Is(err, ErrScopeRejected) {
			t.Errorf("ValidScopeDomain(%q) = %q, %v; want rejected", raw, d, err)
		}
	}
	for raw, want := range map[string]struct {
		domain string
		broad  bool
	}{
		"*.Example.COM.":  {"example.com", false},
		"example.com:443": {"example.com", false},
		"lab":             {"lab", false},
		"my_box":          {"my_box", false},
		"h.lab":           {"h.lab", false},
		"bücher.example":  {"xn--bcher-kva.example", false},
		"github.io":       {"github.io", true},
		"me.github.io":    {"me.github.io", false},
		"203.0.113.7":     {"203.0.113.7", false},
	} {
		d, broad, err := ValidScopeDomain(raw)
		if err != nil || d != want.domain || (broad != "") != want.broad {
			t.Errorf("ValidScopeDomain(%q) = %q, %q, %v; want %q broad=%v", raw, d, broad, err, want.domain, want.broad)
		}
	}
}

// Every way into a task scope refuses the same values: agents for good, an
// operator until the normalized value is confirmed.
func TestScopeEntriesRefuseBroadValues(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_validate"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("validate", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	for _, in := range []struct {
		kind, value string
		confirmable bool
	}{
		{"root_domain", "co.uk", false},
		{"subdomain", "*.com", false},
		{"subdomain", "https://example.com", false},
		{"subdomain", "github.io", true},
		{"cidr", "0.0.0.0/0", true},
		{"cidr", "10.0.0.0/8", true},
		{"cidr", "2001:db8::/16", true},
		{"cidr", "::/64", true},
	} {
		// AddAutoScope takes host names only.
		if err := as.AddAutoScope(task.ID, in.kind, in.value, "", ""); in.kind != "cidr" && !errors.Is(err, ErrScopeRejected) {
			t.Errorf("auto %s %s: %v, want rejected", in.kind, in.value, err)
		}
		if _, err := as.AddAgentScope(task.ID, in.kind, in.value, "agent", "agent"); !errors.Is(err, ErrScopeRejected) {
			t.Errorf("agent %s %s: %v, want rejected", in.kind, in.value, err)
		}
		_, err := as.AddOperatorScope(task.ID, in.kind, in.value, "operator")
		var broad *ScopeConfirmError
		if errors.As(err, &broad) != in.confirmable || err == nil {
			t.Errorf("operator %s %s: %v, confirmable want %v", in.kind, in.value, err, in.confirmable)
			continue
		}
		if !in.confirmable {
			continue
		}
		if _, err := as.AddConfirmedOperatorScope(task.ID, in.kind, in.value, "operator", "something else"); !errors.As(err, &broad) {
			t.Errorf("operator %s %s with a wrong confirmation: %v", in.kind, in.value, err)
		}
		if ts, err := as.AddConfirmedOperatorScope(task.ID, in.kind, in.value, "operator", broad.Value); err != nil || !ts.ApprovedByOperator {
			t.Errorf("operator %s %s confirmed: %+v, %v", in.kind, in.value, ts, err)
		}
	}
	for _, c := range []struct{ kind, pattern string }{{"domain_suffix", "co.uk"}, {"cidr", "0.0.0.0/0"}} {
		if _, err := as.CreateTaskInterceptRule(task.ID, "allow", c.kind, c.pattern, "", true); err == nil {
			t.Errorf("allow %s %s accepted", c.kind, c.pattern)
		}
		if _, err := as.CreateTaskInterceptRule(task.ID, "block", c.kind, c.pattern, "", true); err != nil {
			t.Errorf("block %s %s: %v", c.kind, c.pattern, err)
		}
	}
	if _, err := d.CreateTaskWithOptions("broad allow", "goal", TaskCreateOptions{
		InterceptRules: []TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "github.io"}},
	}); err == nil {
		t.Error("task created with an unconfirmed broad allow rule")
	}
	if _, err := d.RetargetTask(context.Background(), task.ID, "old.example.com", "https://github.io"); err == nil {
		t.Error("retarget to a shared suffix without confirmation")
	}
	if _, err := d.RetargetTask(context.Background(), task.ID, "old.example.com", "https://github.io", "github.io"); err != nil {
		t.Errorf("confirmed retarget: %v", err)
	}
}

// Approving a company again replaces what was frozen: a rule removed from the
// company since does not stay open.
func TestCompanyReapprovalReplacesFrozenEgress(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_reapprove"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Refreeze Co", "",
		[]ScopeInput{{Kind: "domain", Value: "keep.example.net"}, {Kind: "domain", Value: "drop.example.net"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("refreeze", "goal", TaskCreateOptions{CompanyIDs: []int64{coID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM company_scope WHERE company_id=$1 AND domain='drop.example.net'`, coID); err != nil {
		t.Fatal(err)
	}
	if preview, err := d.CompanyEgressPreview(coID); err != nil || len(preview) != 1 || preview[0].Value != "keep.example.net" {
		t.Fatalf("preview = %+v, %v", preview, err)
	}
	if _, err := d.Assets().AddOperatorScope(task.ID, "company", strconv.FormatInt(coID, 10), "again"); err != nil {
		t.Fatal(err)
	}
	got, err := d.CompanyEgressForTask(task.ID, coID)
	if err != nil || len(got) != 1 || got[0].Value != "keep.example.net" {
		t.Fatalf("frozen = %+v, %v; want keep.example.net only", got, err)
	}
}

// An old allow rule on a broad value is confirmed to be switched back on;
// switching it off never is.
func TestToggleBroadAllowRuleNeedsConfirmation(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_toggle"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("toggle", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	var id int64
	if err := d.QueryRow(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
VALUES ($1, FALSE, 'allow', 'cidr', '0.0.0.0/0', '') RETURNING id`, task.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var broad *ScopeConfirmError
	if err := as.ToggleTaskInterceptRule(task.ID, id, true); !errors.As(err, &broad) || broad.Value != "0.0.0.0/0" {
		t.Fatalf("enable without confirmation: %v", err)
	}
	if err := as.ToggleTaskInterceptRule(task.ID, id, true, broad.Value); err != nil {
		t.Fatalf("enable confirmed: %v", err)
	}
	if err := as.ToggleTaskInterceptRule(task.ID, id, false); err != nil {
		t.Fatalf("disable: %v", err)
	}
}

// Company scope confirms a shared suffix like task scope does, on every write
// of an operator; agents and syncs cannot propose it.
func TestCompanyScopeConfirmsSharedSuffix(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_company_suffix"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	cs := d.Companies()
	shared := []ScopeInput{{Kind: "domain", Value: "github.io"}}
	var broad *ScopeConfirmError
	if _, _, _, _, _, err := cs.CreateCompanyWithScope("Suffix Co", "", shared, "test", true); !errors.As(err, &broad) || broad.Value != "github.io" {
		t.Fatalf("create: %v", err)
	}
	co, _, _, _, _, err := cs.CreateCompanyWithScope("Suffix Co", "", nil, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	added, _, invalid, errs := cs.AddScope(co, []string{"github.io", "own.example.net"}, "sync", false)
	if added != 1 || invalid != 1 || len(errs) != 1 {
		t.Fatalf("agent write = added %d, invalid %d, %v", added, invalid, errs)
	}
	if _, _, _, _, _, err := cs.AppendOperatorScope(co, shared, "op"); !errors.As(err, &broad) {
		t.Fatalf("append: %v", err)
	}
	// A proposal stored by an older version needs the confirmation to be approved.
	var proposal int64
	if err := d.QueryRow(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator)
VALUES ($1, 'domain', 'github.io', 'github.io', FALSE) RETURNING id`, co).Scan(&proposal); err != nil {
		t.Fatal(err)
	}
	rules, err := cs.GetScope(co)
	if err != nil {
		t.Fatal(err)
	}
	req := ScopeReplacement{BaseVersion: ScopeVersion(rules), ApproveIDs: []int64{proposal}}
	if _, _, _, err := cs.ReplaceOperatorScope(co, req, true); err != nil {
		t.Fatalf("preview: %v", err)
	}
	if _, _, _, err := cs.ReplaceOperatorScope(co, req, false); !errors.As(err, &broad) {
		t.Fatalf("approve proposal: %v", err)
	}
	req.Confirm = "github.io"
	res, _, _, err := cs.ReplaceOperatorScope(co, req, false)
	if err != nil || res.Approved != 1 {
		t.Fatalf("approve confirmed = %+v, %v", res, err)
	}
	// Once approved it is saved again without asking.
	req = ScopeReplacement{BaseVersion: res.Version, Inputs: shared}
	if _, _, _, err := cs.ReplaceOperatorScope(co, req, false); err != nil {
		t.Fatalf("saving an approved rule: %v", err)
	}
}

// A company approval waits for the company scope lock, and replaces the frozen
// rows of that company only.
func TestCompanyReapprovalLocksAndKeepsOtherCompanies(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_reapprove_two"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var ids []int64
	for name, domain := range map[string]string{"First Co": "first.example.net", "Second Co": "second.example.net"} {
		id, _, _, _, _, err := d.Companies().CreateCompanyWithScope(name, "", []ScopeInput{{Kind: "domain", Value: domain}}, "test", true)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	task, err := d.CreateTaskWithOptions("two companies", "goal", TaskCreateOptions{CompanyIDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	before, err := d.CompanyEgressForTask(task.ID, ids[1])
	if err != nil || len(before) != 1 {
		t.Fatalf("second company = %+v, %v", before, err)
	}
	holder, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(holder); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := d.Assets().AddOperatorScope(task.ID, "company", strconv.FormatInt(ids[0], 10), "again")
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("approval did not wait for the company scope lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	after, err := d.CompanyEgressForTask(task.ID, ids[1])
	if err != nil || len(after) != 1 || after[0].Value != before[0].Value {
		t.Fatalf("second company after the reapproval = %+v, %v", after, err)
	}
}

// D-10: an agent repeating an address does not turn a Turbo row into an
// operator's one through a twin no person approved.
func TestUnapprovedHostTwinIsNotMerged(t *testing.T) {
	d, err := Open(scratchDSN(t, "scope_twin"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("twin", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES
($1, 'cidr', '198.51.100.9/32', 'manual', FALSE), ($1, 'ip', '198.51.100.9/32', 'turbo', TRUE)`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddAgentScope(task.ID, "ip", "198.51.100.9", "again", "agent"); err != nil {
		t.Fatal(err)
	}
	var source string
	if err := d.QueryRow(`SELECT source FROM task_scope WHERE task_id=$1 AND kind='ip'`, task.ID).Scan(&source); err != nil || source != "turbo" {
		t.Fatalf("ip row source = %q, %v; want turbo", source, err)
	}
}
