package traffic

import (
	"errors"
	"testing"
)

// D-42: the confirmation counts exactly what an exact-host deletion removes,
// across tasks, and takes "_" literally.
func TestDeleteImpactCountsTasksAndMatchesLiterally(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, u := range []string{"http://a_b.example/1", "http://a_b.example/2", "http://a_b.example/3", "http://axb.example/1"} {
		if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: u, Status: 200}); err != nil {
			t.Fatal(err)
		}
	}
	for owner, path := range map[string]string{"7": "1", "8": "2", "retest-3": "3"} {
		if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id=? WHERE url=?`, owner, "http://a_b.example/"+path); err != nil {
			t.Fatal(err)
		}
	}
	impact, err := tr.DeleteImpact([]string{"a_b.example", "A_B.example"})
	if err != nil {
		t.Fatal(err)
	}
	if len(impact.Hosts) != 1 || impact.Exchanges != 3 || impact.Tasks != 2 || impact.RetestExchanges != 1 {
		t.Fatalf("impact = %+v, want one host, 3 exchanges, 2 tasks, 1 from a retest", impact)
	}
	if n, err := tr.DeleteHostsExact([]string{"a_b.example"}); err != nil || n != 3 {
		t.Fatalf("DeleteHostsExact = (%d, %v), want 3", n, err)
	}
	if n, err := tr.Count(); err != nil || n != 1 {
		t.Fatalf("left %d exchanges (%v), want axb.example's", n, err)
	}
}

// D-42: rows that are gone are reported as gone when blob collection fails.
func TestDeletionReportsIncompleteCleanup(t *testing.T) {
	tr, _ := openTraffic(t)
	record := func() {
		if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "http://c.example/", Status: 200}); err != nil {
			t.Fatal(err)
		}
	}
	tr.gcFault = errors.New("disk")
	for name, run := range map[string]func() (int64, error){
		"exact":  func() (int64, error) { return tr.DeleteHostsExact([]string{"c.example"}) },
		"filter": func() (int64, error) { return tr.DeleteHost("c.example") },
		"all":    func() (int64, error) { n, _, err := tr.DeleteAll(); return n, err },
	} {
		record()
		n, err := run()
		if n != 1 || !errors.Is(err, ErrCleanupIncomplete) {
			t.Fatalf("%s: (%d, %v), want 1 deleted and ErrCleanupIncomplete", name, n, err)
		}
		if left, err := tr.Count(); err != nil || left != 0 {
			t.Fatalf("%s: %d exchanges left (%v)", name, left, err)
		}
	}
}
