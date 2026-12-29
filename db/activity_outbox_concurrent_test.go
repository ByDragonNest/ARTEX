package db

import (
	"fmt"
	"sync"
	"testing"
)

// Two flushes at once store each activity once; a payload that cannot be read
// is counted.
func TestFlushActivityOutboxConcurrentAndUnreadable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("outbox", "concurrent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)
	const n = 30
	for range n {
		if err := es.EnqueueActivity(Activity{Worker: "w", Kind: "text", Summary: "one"}, "x"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`INSERT INTO activity_outbox (exploration_id, payload) VALUES ($1, '"not an activity"')`, expID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make([]OutboxFlush, 4)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := es.FlushActivityOutboxReport()
			if err != nil {
				t.Error(err)
			}
			results[i] = out
		}()
	}
	wg.Wait()
	stored, discarded := 0, 0
	for _, r := range results {
		stored, discarded = stored+r.Stored, discarded+r.Discarded
	}
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1`, expID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != n || stored != n || discarded != 1 {
		t.Fatalf("rows=%d stored=%d discarded=%d", rows, stored, discarded)
	}
}

// A failure that says nothing about the row uses up no attempt; a row of a
// deleted task is dropped at once.
func TestFlushActivityOutboxCountsOnlyRefusedRows(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("outbox", "attempts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DROP TRIGGER IF EXISTS artex_test_lost ON activity; DROP FUNCTION IF EXISTS artex_test_lost()`)
		_, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)
	if err := es.EnqueueActivity(Activity{Worker: "w", Kind: "text", Summary: "one"}, "x"); err != nil {
		t.Fatal(err)
	}
	// connection_failure raised by the insert itself.
	if _, err := d.Exec(fmt.Sprintf(`CREATE OR REPLACE FUNCTION artex_test_lost() RETURNS trigger AS $$
BEGIN IF NEW.exploration_id = %d THEN RAISE EXCEPTION 'lost' USING ERRCODE='08006'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql;
CREATE TRIGGER artex_test_lost BEFORE INSERT ON activity FOR EACH ROW EXECUTE FUNCTION artex_test_lost()`, expID)); err != nil {
		t.Fatal(err)
	}
	for range activityOutboxMaxAttempts + 1 {
		if out, err := es.FlushActivityOutboxReport(); err == nil || out.Discarded != 0 {
			t.Fatalf("flush = %+v, %v", out, err)
		}
	}
	var attempts int
	if err := d.QueryRow(`SELECT attempts FROM activity_outbox WHERE exploration_id=$1`, expID).Scan(&attempts); err != nil || attempts != 0 {
		t.Fatalf("attempts=%d %v", attempts, err)
	}
	if _, err := d.Exec(`DROP TRIGGER artex_test_lost ON activity; DELETE FROM explorations WHERE id=` + itoa(expID)); err != nil {
		t.Fatal(err)
	}
	if out, err := es.FlushActivityOutboxReport(); err != nil || out.Discarded != 1 || out.Remaining != 0 {
		t.Fatalf("deleted task: %+v, %v", out, err)
	}
}
