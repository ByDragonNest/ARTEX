package traffic

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The analyses read bodies only for the page of rows they keep: picked by id
// first, so the scope filter never sorts whole bodies.
func TestAnalysisQueriesPageIDsBeforeBodies(t *testing.T) {
	tr, _ := openTraffic(t)
	cond, args := scopeSQL(WithScope(context.Background(), Scope{TaskIDs: []string{"1"}}), "e.task_id")
	q := pageWithBodies("e.id, b.resp_body", "lower(e.host)=? AND "+cond, "e.ts DESC, e.rowid DESC")
	rows, err := tr.db.Query("EXPLAIN QUERY PLAN "+q, append(append([]any{"h"}, args...), 10)...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var a, b, c int
		var d string
		if err := rows.Scan(&a, &b, &c, &d); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, d)
	}
	text := strings.Join(plan, " | ")
	page, bodies := strings.Index(text, " p"), strings.Index(text, "SEARCH b ")
	if !(strings.Contains(text, "CO-ROUTINE p") || strings.Contains(text, "MATERIALIZE p")) || page < 0 || bodies < page {
		t.Fatalf("plan = %s", text)
	}
}

func TestSurfaceAnalysesReadOnlyTheCallersScope(t *testing.T) {
	tr, _ := openTraffic(t)
	seedAISurfaceExchange(t, tr, "POST", "https://api.scope.test/v1/chat/completions", nil,
		[]byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`), 200, nil, []byte(`{"choices":[]}`))
	seedFlowExchange(t, tr, "POST", "https://api.scope.test/v1/orders", http.Header{"Authorization": {"Bearer alice"}},
		[]byte(`{}`), 201, nil, []byte(`{"order_id":"ord_88421"}`), 1)
	seedFlowExchange(t, tr, "GET", "https://api.scope.test/v1/orders/ord_88421", http.Header{"Authorization": {"Bearer bob"}},
		nil, 200, nil, []byte(`{"order_id":"ord_88421"}`), 1)
	for owner, want := range map[string]bool{"1": true, "2": false} {
		ctx := WithScope(context.Background(), Scope{TaskIDs: []string{owner}})
		ai, err := tr.AISurface(ctx, "scope.test", 10)
		if err != nil || (ai.Scanned > 0) != want || (len(ai.ObservedModels) > 0) != want {
			t.Fatalf("AI surface of task %s = %+v, %v", owner, ai, err)
		}
		flow, err := tr.ObjectFlow(ctx, "scope.test", 10)
		if err != nil || (flow.Scanned > 0) != want || (len(flow.ObservedActors) > 0) != want {
			t.Fatalf("object flow of task %s = %+v, %v", owner, flow, err)
		}
	}
}

// Two scopes with the same newest row and row count still differ.
func TestSignalCacheKeyNamesTheScope(t *testing.T) {
	tr, _ := openTraffic(t)
	const host = "key.example"
	for i, body := range []string{"panic: runtime error: invalid memory address\ngoroutine 1 [running]:", "fine", "fine"} {
		if err := tr.RecordExternal(ExternalExchange{URL: "http://" + host + "/" + string(rune('a'+i)), Method: "GET", Status: 500 - 300*min(i, 1),
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"}, ResponseBody: body}); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.db.Exec(`UPDATE exchanges SET task_id=? WHERE url=?`, string(rune('1'+i)), "http://"+host+"/"+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		ids  []string
		want bool
	}{{[]string{"1", "3"}, true}, {[]string{"2", "3"}, false}} {
		rep, err := tr.Signals(WithScope(context.Background(), Scope{TaskIDs: c.ids}), host, 10)
		if err != nil || (len(rep.Signals) > 0) != c.want {
			t.Fatalf("signals for %v = %+v, %v", c.ids, rep.Signals, err)
		}
	}
}

// Unowned exchanges on a host in scope are named even when the task has its own.
func TestUnownedNoteBesideOwnTraffic(t *testing.T) {
	tr, _ := openTraffic(t)
	ownedExchange(t, tr, "1", "note.example", "/mine", "one")
	ownedExchange(t, tr, "", "note.example", "/browser", "two")
	tr.SetScopeResolver(func(context.Context) (Scope, error) {
		return Scope{TaskIDs: []string{"1"}, HostInScope: func(string) bool { return true }}, nil
	})
	const note = "1 recorded exchange(s)"
	missed := callTool(t, tr, "traffic_search", map[string]any{"host": "note.example", "contains": "/browser"}).Flatten()
	if !strings.Contains(missed, "No matching traffic") || !strings.Contains(missed, note) {
		t.Fatalf("empty result = %s", missed)
	}
	found := callTool(t, tr, "traffic_search", map[string]any{"host": "note.example"}).Flatten()
	if !strings.Contains(found, "/mine") || strings.Contains(found, "/browser") || !strings.Contains(found, note) {
		t.Fatalf("result = %s", found)
	}
}

// The recovery of an interrupted archive removes the task's exchanges only.
func TestRecoverDeleteStageKeepsOtherOwners(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const host = "shared.example"
	insertArchiveRecoveryExchange(t, tr, "mine", host, "23")
	insertArchiveRecoveryExchange(t, tr, "theirs", host, "24")
	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, []string{"23"}, 10, 23, inventoryOf(t, tr, []string{"23"}))
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	if err := tr.RecoverHostDeleteStages(func(int64, int64) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := tr.DB().QueryRow("SELECT group_concat(id) FROM exchanges WHERE host=?", host).Scan(&left); err != nil || left != "theirs" {
		t.Fatalf("left = %q, %v", left, err)
	}
}

// The legacy tree of a host stays while the host keeps another owner's rows.
func TestArchiveDeleteKeepsSharedLegacyTree(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	for host, shared := range map[string]bool{"legacy-shared.example": true, "legacy-own.example": false} {
		if err := os.Mkdir(filepath.Join(dir, host), 0o700); err != nil {
			t.Fatal(err)
		}
		insertArchiveRecoveryExchange(t, tr, "mine-"+host, host, "23")
		if shared {
			insertArchiveRecoveryExchange(t, tr, "theirs-"+host, host, "24")
		}
		stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, []string{"23"}, 11, 23, inventoryOf(t, tr, []string{"23"}))
		if err != nil {
			t.Fatal(err)
		}
		if err := stage.Commit(); err != nil {
			t.Fatal(err)
		}
		tr.reaping.Wait()
		if _, err := os.Stat(filepath.Join(dir, host)); (err == nil) != shared {
			t.Fatalf("%s: tree present = %v, want %v", host, err == nil, shared)
		}
	}
}
