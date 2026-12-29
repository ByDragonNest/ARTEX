package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A NUL byte from the target must not lose the record that quotes it.
func TestNULTextIsStoredCleaned(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("nul", "nul", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	es := d.Exploration(task.ExplorationID)
	text := func(query string, args ...any) string {
		t.Helper()
		var out string
		if err := d.QueryRow(query, args...).Scan(&out); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return out
	}

	t.Run("node", func(t *testing.T) {
		id, err := es.AddNode(KindFact, map[string]any{"summary": "a\x00b", "literal": `\u0000`}, 0, "confirmed", "wo\x00rker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := text(`SELECT payload->>'summary' || ' ' || (payload->>'literal') || ' ' || origin FROM exploration_nodes WHERE id=$1`, id); got != `ab \u0000 worker` {
			t.Fatalf("stored %q", got)
		}
	})

	t.Run("finding", func(t *testing.T) {
		ch := newTestChannel(t, d, "webhook", "realtime", "")
		out, err := es.RecordFinding(context.Background(), RecordFindingInput{TaskID: task.ID, Worker: "w", VulnClass: "XSS",
			Name: "ti\x00tle", Severity: "high", Summary: "sum\x00mary", Evidence: "pro\x00of"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, out.FindingID) })
		if got := text(`SELECT name || '|' || summary || '|' || evidence FROM findings WHERE id=$1`, out.FindingID); got != "title|summary|proof" {
			t.Fatalf("row %q", got)
		}
		if got := text(`SELECT (payload->>'name') || '|' || (payload->>'summary') || '|' || (payload->'evidence'->>'poc') FROM exploration_nodes WHERE id=$1`, out.NodeID); got != "title|summary|proof" {
			t.Fatalf("node %q", got)
		}
		// The notification is written on a savepoint, so a failure there is silent.
		if got := text(`SELECT (snapshot->>'name') || '|' || (snapshot->>'summary') FROM notification_events WHERE finding_id=$1`, out.FindingID); got != "title|summary" {
			t.Fatalf("notification %q", got)
		}
		_ = ch
		if _, err := d.SetFindingReportByNodeID(out.NodeID, "rep\x00ort"); err != nil {
			t.Fatal(err)
		}
		if got := text(`SELECT report FROM findings WHERE id=$1`, out.FindingID); got != "report" {
			t.Fatalf("report %q", got)
		}
	})

	t.Run("digest", func(t *testing.T) {
		id, err := es.AddDigest(map[string]any{"body": "di\x00gest"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := text(`SELECT payload->>'body' FROM exploration_nodes WHERE id=$1`, id); got != "digest" {
			t.Fatalf("digest %q", got)
		}
	})

	t.Run("outbox", func(t *testing.T) {
		if err := es.EnqueueActivity(Activity{Worker: "w", Kind: "text", Summary: "qu\x00eued"}, "ca\x00use"); err != nil {
			t.Fatal(err)
		}
		if n, err := es.FlushActivityOutbox(); err != nil || n != 1 {
			t.Fatalf("flush n=%d err=%v", n, err)
		}
	})

	t.Run("goals", func(t *testing.T) {
		goal := func() int64 {
			id, err := es.AddNode(KindGoal, map[string]any{"text": "g"}, 0, "open", "system", nil)
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		g := goal()
		if err := es.UpdateGoalPayload(g, "new\x00 text", "x\x00ss"); err != nil {
			t.Fatal(err)
		}
		if waived, err := es.WaiveGoal(g, "no\x00 reason", "op\x00"); err != nil || waived != "new text" {
			t.Fatalf("waive %q %v", waived, err)
		}
		fact, err := es.AddNode(KindFact, map[string]any{"summary": "s"}, 0, "confirmed", "w", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := es.ProveGoal(context.Background(), goal(), GoalProof{EvidenceID: "1", Kind: "fact", Note: "no\x00te"}, fact); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("assets", func(t *testing.T) {
		count := func() string { return text(`SELECT count(*)::text FROM assets WHERE $1 = ANY(task_ids)`, task.ID) }
		for name, write := range map[string]func() (int64, error){
			"root": func() (int64, error) {
				return assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "exa\x00mple.com", TaskID: task.ID})
			},
			"sub": func() (int64, error) {
				return assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "a.exa\x00mple.com", TaskID: task.ID})
			},
			"ip": func() (int64, error) { return assets.UpsertIP(UpsertIPReq{IP: "10.0.0.\x001", TaskID: task.ID}) },
			"url": func() (int64, error) {
				return assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://exa\x00mple.com/", TaskID: task.ID})
			},
			"endpoint": func() (int64, error) {
				return assets.UpsertEndpoint(UpsertEndpointReq{URL: "http://example.com/\x00", Method: "GET", TaskID: task.ID})
			},
		} {
			if _, err := write(); err == nil {
				t.Errorf("%s: a NUL in an identity field was accepted", name)
			} else if name != "ip" && !errors.Is(err, ErrNULIdentity) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if n := count(); n != "0" {
			t.Fatalf("refused writes left %s rows", n)
		}
		id, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://nul-text.example/", PageTitle: "ti\x00tle", Technologies: []string{"ng\x00inx"}, TaskID: task.ID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM assets WHERE domain='nul-text.example' OR root_domain='nul-text.example'`)
		})
		if got := text(`SELECT page_title || '|' || technologies[1] FROM assets WHERE id=$1`, id); !strings.HasPrefix(got, "title|nginx") {
			t.Fatalf("asset %q", got)
		}
		app, err := assets.UpsertApp(UpsertAppReq{Name: "nul-app", Description: "de\x00sc", TaskID: task.ID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { deleteAsset(d, app) })
	})
}
