package db

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type attributionLab struct {
	d      *DB
	assets *AssetStore
	cs     *CompanyStore
	t      *testing.T
	zone   string // a domain no other test uses
}

func newAttributionLab(t *testing.T) *attributionLab {
	t.Helper()
	d, assets, cs := testSetup(t)
	l := &attributionLab{d: d, assets: assets, cs: cs, t: t, zone: fmt.Sprintf("z%d.test", time.Now().UnixNano())}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE $1 OR root_domain LIKE $1 OR url LIKE $1`, "%"+l.zone+"%")
		_, _ = d.Exec(`DELETE FROM companies WHERE name LIKE $1`, "%"+l.zone)
		_ = d.Close()
	})
	return l
}

// confirmed repeats a write with every value the server asks to confirm.
func confirmed(write func(confirm string) error) error {
	var values []string
	for {
		err := write(strings.Join(values, " "))
		var ask *ScopeConfirmError
		if !errors.As(err, &ask) || slices.Contains(values, ask.Value) {
			return err
		}
		values = append(values, ask.Value)
	}
}

// addApproved is AddScopeInputs by an operator who confirms what is asked.
func addApproved(cs *CompanyStore, id int64, inputs []ScopeInput, reason string) (added, skipped, invalid int, errs []string) {
	if err := confirmed(func(confirm string) (err error) {
		added, skipped, invalid, _, errs, err = cs.appendScopeInputs(id, inputs, reason, true, confirm)
		return err
	}); err != nil {
		errs = append(errs, err.Error())
	}
	return added, skipped, invalid, errs
}

func (l *attributionLab) company(name string, approved bool, rules ...string) int64 {
	l.t.Helper()
	inputs := make([]ScopeInput, len(rules))
	for i, r := range rules {
		inputs[i] = ScopeInput{Value: r}
	}
	var id int64
	if err := confirmed(func(confirm string) (err error) {
		id, _, _, _, _, err = l.cs.CreateCompanyWithScope(name+" "+l.zone, "", inputs, "test", approved, confirm)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	return id
}

func (l *attributionLab) sub(host string) int64 {
	l.t.Helper()
	id, err := l.assets.UpsertSubdomain(UpsertSubdomainReq{Domain: host})
	if err != nil {
		l.t.Fatal(err)
	}
	return id
}

func (l *attributionLab) owner(asset int64) int64 {
	l.t.Helper()
	var id int64
	if err := l.d.QueryRow(`SELECT COALESCE(company_id,0) FROM assets WHERE id=$1`, asset).Scan(&id); err != nil {
		l.t.Fatal(err)
	}
	return id
}

func (l *attributionLab) want(label string, asset, company int64) {
	l.t.Helper()
	if got := l.owner(asset); got != company {
		l.t.Errorf("%s: company %d, want %d", label, got, company)
	}
}

func TestSubdomainRuleAttributesHostAndChildren(t *testing.T) {
	l := newAttributionLab(t)
	// Before the rule: the recompute has to link these.
	host, child := l.sub("api-x."+l.zone), l.sub("v2.api-x."+l.zone)
	sibling, lookalike := l.sub("www."+l.zone), l.sub("notapi-x."+l.zone)
	a := l.company("a", true, "API-x."+strings.ToUpper(l.zone)+".")
	later := l.sub("v3.api-x." + l.zone)
	underscore := l.sub("_sip._tcp.api-x." + l.zone)
	var urlOnly int64
	if err := l.d.QueryRow(`INSERT INTO assets(type, url, method) VALUES ('endpoint', $1, 'GET') RETURNING id`,
		"http://u@Deep.Api-x."+l.zone+".:8080/p").Scan(&urlOnly); err != nil {
		t.Fatal(err)
	}
	if err := confirmed(func(c string) error { return l.cs.RecomputeAttributionConfirmed(c) }); err != nil {
		t.Fatal(err)
	}
	for label, id := range map[string]int64{"host": host, "child": child, "added later": later, "url only": urlOnly, "underscore": underscore} {
		l.want(label, id, a)
	}
	l.want("sibling", sibling, 0)
	l.want("lookalike", lookalike, 0)

	// A longer rule of another company wins, before and after it is written.
	b := l.company("b", true, "v2.api-x."+l.zone)
	l.want("nested", child, b)
	l.want("outer", host, a)
	l.want("nested at insert", l.sub("x.v2.api-x."+l.zone), b)
}

func TestSharedSuffixRuleStaysExact(t *testing.T) {
	l := newAttributionLab(t)
	name := strings.ReplaceAll(l.zone, ".", "-")
	before := l.sub(name + ".github.io")
	t.Cleanup(func() { _, _ = l.d.Exec(`DELETE FROM assets WHERE domain LIKE $1`, "%"+name+"%") })
	a := l.company("suffix", true, "github.io")
	after := l.sub("two-" + name + ".github.io")
	l.want("recompute", before, 0)
	l.want("insert", after, 0)
	exact, err := l.assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "github.io"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteAsset(l.d, exact) })
	l.want("exact host", exact, a)
}

func TestProposalAndManualLinkDoNotMoveAssets(t *testing.T) {
	l := newAttributionLab(t)
	task, err := l.d.CreateTask("attribution", "attribution", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = l.d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	// With a rule of its own the network of the task is not empty.
	a := l.company("mine", true, "keep."+l.zone)
	if _, err := l.assets.AddOperatorScope(task.ID, "company", fmt.Sprint(a), "test"); err != nil {
		t.Fatal(err)
	}
	other := l.sub("third." + l.zone)
	manual := l.sub("manual." + l.zone)
	if _, err := l.d.Exec(`UPDATE assets SET company_id=$2, company_source='explicit' WHERE id=$1`, manual, a); err != nil {
		t.Fatal(err)
	}
	reads := func() (seen int) {
		t.Helper()
		hosts, err := l.assets.HostsByTaskWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		cov, err := l.assets.TaskCoverageWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		direct, err := l.assets.TaskCoverage(task.ID, task.ExplorationID)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(hosts, "third."+l.zone) {
			seen++
		}
		// The manual link is one asset of each.
		return seen + (cov.Denominator - 1) + (direct.Denominator - 1)
	}
	network := func() any {
		t.Helper()
		grants, err := l.d.TaskEgressGrants(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		visible, err := l.d.VisibleTaskIDs(t.Context(), task.ID)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := l.d.TaskEgressSnapshot(t.Context(), task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(grants) == 0 {
			t.Fatal("no network to compare")
		}
		return []any{grants, visible, policy}
	}
	netBefore := network()
	_, _, _, refused := l.cs.AddScope(a, []string{"third." + l.zone}, "agent", false)
	if len(refused) != 0 {
		t.Fatal(refused)
	}
	l.want("proposal", other, 0)
	if n := reads(); n != 0 {
		t.Fatalf("a proposal is read: %d", n)
	}
	if err := confirmed(func(c string) error {
		_, _, _, _, _, err := l.cs.AppendOperatorScope(a, []ScopeInput{{Value: "third." + l.zone}}, "ok", c)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	l.want("approved", other, a)
	l.want("manual link", manual, a)
	if n := reads(); n != 3 {
		t.Fatalf("after approval the three reads see %d", n)
	}
	// Attribution is inventory: the network of the task is the same.
	if got := network(); !reflect.DeepEqual(got, netBefore) {
		t.Fatalf("network changed: %v -> %v", netBefore, got)
	}
}

func TestMoveBetweenCompaniesNeedsConfirmation(t *testing.T) {
	l := newAttributionLab(t)
	b := l.company("by address", true, "203.0.113.77")
	asset, err := l.assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "www." + l.zone, RecordType: "A", RecordValue: []string{"203.0.113.77"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = l.d.Exec(`DELETE FROM assets WHERE ip='203.0.113.77'`) })
	l.want("by address", asset, b)
	a := l.company("by domain", true)
	scope, err := l.cs.GetScope(a)
	if err != nil {
		t.Fatal(err)
	}
	req := ScopeReplacement{BaseVersion: ScopeVersion(scope), Inputs: []ScopeInput{{Value: l.zone}}}
	preview, _, _, err := l.cs.ReplaceOperatorScope(a, req, true)
	if err != nil {
		t.Fatal(err)
	}
	moved := AttributionMove{From: "by address " + l.zone, To: "by domain " + l.zone, Assets: 1}
	if !slices.Contains(preview.Moves, moved) {
		t.Fatalf("preview moves %+v", preview.Moves)
	}
	_, _, _, err = l.cs.ReplaceOperatorScope(a, req, false)
	var ask *ScopeConfirmError
	if !errors.As(err, &ask) || !strings.Contains(ask.Reason, moved.From) {
		t.Fatalf("save without confirmation: %v", err)
	}
	l.want("unconfirmed", asset, b)
	if got, err := l.cs.GetScope(a); err != nil || len(got) != 0 {
		t.Fatalf("unconfirmed save stored %v %v", got, err)
	}
	req.Confirm = ask.Value
	if _, _, _, err := l.cs.ReplaceOperatorScope(a, req, false); err != nil {
		t.Fatal(err)
	}
	l.want("confirmed", asset, a)
}

// A failing side effect is reported as itself and changes no ownership.
func TestAttributionSideEffectErrorsAreReported(t *testing.T) {
	l := newAttributionLab(t)
	a := l.company("err", true, l.zone)
	asset := l.sub("www." + l.zone)
	if _, err := l.d.ExecContext(context.Background(), `CREATE OR REPLACE FUNCTION artex_test_fail() RETURNS trigger AS $$
BEGIN IF NEW.type IN ('root_domain','ip') THEN RAISE EXCEPTION 'injected side failure'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql;
CREATE TRIGGER artex_test_fail BEFORE INSERT ON assets FOR EACH ROW EXECUTE FUNCTION artex_test_fail()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = l.d.Exec(`DROP TRIGGER IF EXISTS artex_test_fail ON assets; DROP FUNCTION IF EXISTS artex_test_fail()`)
	})
	for name, write := range map[string]func() (int64, error){
		"subdomain": func() (int64, error) { return l.assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "www." + l.zone}) },
		"service": func() (int64, error) {
			return l.assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://www." + l.zone})
		},
		"other": func() (int64, error) {
			return l.assets.UpsertOtherService(UpsertOtherServiceReq{Domain: "www." + l.zone, Port: 22, ServiceName: "ssh"})
		},
		"endpoint": func() (int64, error) {
			return l.assets.UpsertEndpoint(UpsertEndpointReq{URL: "http://www." + l.zone + "/a", Method: "GET"})
		},
	} {
		if _, err := write(); err == nil || !strings.Contains(err.Error(), "injected side failure") {
			t.Errorf("%s: %v", name, err)
		}
	}
	l.want("unchanged", asset, a)
}

// A rule above a shared suffix takes no host other people hold under it.
func TestRuleAboveSharedSuffixTakesNoOthers(t *testing.T) {
	l := newAttributionLab(t)
	name := strings.ReplaceAll(l.zone, ".", "-")
	t.Cleanup(func() { _, _ = l.d.Exec(`DELETE FROM assets WHERE domain LIKE $1`, "%"+name+"%") })
	before := l.sub(name + ".s3.amazonaws.com")
	a := l.company("cloud", true, "amazonaws.com")
	later := l.sub("two." + name + ".s3.amazonaws.com")
	own := l.sub(name + ".amazonaws.com")
	if err := confirmed(func(c string) error { return l.cs.RecomputeAttributionConfirmed(c) }); err != nil {
		t.Fatal(err)
	}
	l.want("recompute", before, 0)
	l.want("insert", later, 0)
	l.want("same registrable domain", own, a)
}

// After an upgrade a saved rule may say otherwise than the company on record:
// only a confirmed save moves the asset.
func TestAttributedAssetMovesOnlyWithConfirmation(t *testing.T) {
	l := newAttributionLab(t)
	b := l.company("by address", true, "203.0.113.78")
	req := UpsertSubdomainReq{Domain: "www." + l.zone, RecordType: "A", RecordValue: []string{"203.0.113.78"}}
	asset, err := l.assets.UpsertSubdomain(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = l.d.Exec(`DELETE FROM assets WHERE ip='203.0.113.78'`) })
	l.want("by address", asset, b)
	a, other := l.company("by domain", true), l.company("other", true)
	// A rule that was saved before it counted for this host.
	if _, err := l.d.Exec(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator) VALUES ($1,'domain',$2,$2,TRUE)`, a, l.zone); err != nil {
		t.Fatal(err)
	}
	if _, err := l.assets.UpsertSubdomain(req); err != nil {
		t.Fatal(err)
	}
	l.want("written again", asset, b)
	if err := l.cs.DeleteCompany(other); err != nil {
		t.Fatal(err)
	}
	l.want("after another company is deleted", asset, b)
	err = l.cs.RecomputeAttributionConfirmed("")
	var ask *ScopeConfirmError
	if !errors.As(err, &ask) {
		t.Fatalf("recompute without confirmation: %v", err)
	}
	l.want("unconfirmed", asset, b)
	if err := l.cs.RecomputeAttributionConfirmed(ask.Value); err != nil {
		t.Fatal(err)
	}
	l.want("confirmed", asset, a)
}

// Rows an agent declared do not read the assets of a client the operator did
// not put in the task; its other rows still make the coverage.
func TestUnapprovedRowsDoNotReadAnotherClient(t *testing.T) {
	l := newAttributionLab(t)
	task, err := l.d.CreateTask("two clients", "two clients", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = l.d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	a := l.company("client a", true, "a."+l.zone)
	b := l.company("client b", true, "b."+l.zone)
	l.sub("www.a." + l.zone)
	l.sub("secret.b." + l.zone)
	l.sub("free." + l.zone)
	if _, err := l.assets.AddOperatorScope(task.ID, "company", fmt.Sprint(a), "test"); err != nil {
		t.Fatal(err)
	}
	for _, row := range [][2]string{{"company", fmt.Sprint(b)}, {"subdomain", "secret.b." + l.zone}, {"root_domain", l.zone}, {"subdomain", "free." + l.zone}} {
		if _, err := l.assets.AddAgentScope(task.ID, row[0], row[1], "found", "agent"); err != nil {
			t.Fatal(row, err)
		}
	}
	hosts, err := l.assets.HostsByTaskWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	untested, total, err := l.assets.ListUntestedAssetsWithSources(task.ID, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := l.assets.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	seen := strings.Join(hosts, " ")
	for _, asset := range untested {
		seen += " " + asset.Label
	}
	if strings.Contains(seen, "secret.b.") {
		t.Errorf("another client's asset is read: %s", seen)
	}
	for _, want := range []string{"www.a.", "free."} {
		if !strings.Contains(seen, want) {
			t.Errorf("%s is missing from %s", want, seen)
		}
	}
	// www.a, free and the root domain asset nobody owns.
	if total != 3 || direct.Denominator != 3 {
		t.Errorf("counts: untested %d, coverage %d, want 3", total, direct.Denominator)
	}
	// A company an agent picked for a task it spawns is not attached to it.
	tx, err := l.d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM task_scope WHERE task_id=$1 AND company_id=$2`, task.ID, b); err != nil {
		t.Fatal(err)
	}
	if err := insertTaskCompanies(tx, task.ID, []int64{b}, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var linked int
	if err := l.d.QueryRow(`SELECT count(*) FROM assets WHERE company_id=$1 AND $2 = ANY(task_ids)`, b, task.ID).Scan(&linked); err != nil || linked != 0 {
		t.Errorf("assets of another client attached: %d %v", linked, err)
	}
}
