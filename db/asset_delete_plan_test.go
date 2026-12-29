package db

import (
	"strconv"
	"testing"
	"time"
)

// D-43: a planned deletion removes the planned IDs, not whatever is under the
// host by then, and reports the rows it removed itself.
func TestDeletePlannedRemovesOnlyThePlannedAssets(t *testing.T) {
	as := openTargetDB(t).Assets()
	root := "d43db-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ".example"
	t.Cleanup(func() { _, _ = as.DeleteByHost(root) })
	add := func(domain string) {
		if _, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: domain}); err != nil {
			t.Fatal(err)
		}
	}
	add("a." + root)
	plan, err := as.PlanHostDeletion(root)
	if err != nil || len(plan.IDs) == 0 {
		t.Fatalf("plan = %+v %v", plan, err)
	}
	add("late." + root)
	sum := func(counts map[string]int64) (n int64) {
		for _, c := range counts {
			n += c
		}
		return n
	}
	counts, err := as.DeletePlanned(plan)
	if err != nil || sum(counts) != int64(len(plan.IDs)) {
		t.Fatalf("deleted %v (%v), planned %d", counts, err, len(plan.IDs))
	}
	left, err := as.PlanHostDeletion(root)
	if err != nil || len(left.IDs) != 1 || len(left.Names) != 1 || left.Names[0] != "late."+root {
		t.Fatalf("left = %+v %v, want the late asset only", left, err)
	}
	if counts, err = as.DeletePlanned(plan); err != nil || sum(counts) != 0 {
		t.Fatalf("second run deleted %v (%v), want nothing", counts, err)
	}
}

// The card names the companies, so assets that change owner need a new one.
func TestHostDeletionFingerprintCoversCompanies(t *testing.T) {
	p := HostDeletion{Host: "a.example", IDs: []int64{1, 2}, Tasks: 1, Companies: []string{"One"}}
	q := p
	q.Companies = []string{"Two"}
	if p.Fingerprint() == q.Fingerprint() {
		t.Error("another owner, same fingerprint")
	}
	q = p
	q.Tasks = 3
	if p.Fingerprint() != q.Fingerprint() {
		t.Error("the task count changed the fingerprint")
	}
}
