package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// asTask1 gives everything recorded so far to task 1 and makes the agent tools
// work for it: they read nothing without a scope (D-21).
func asTask1(t *testing.T, tr *Traffic) {
	t.Helper()
	if _, err := tr.db.Exec(`UPDATE exchanges SET task_id='1'`); err != nil {
		t.Fatal(err)
	}
	tr.SetScopeResolver(func(context.Context) (Scope, error) { return Scope{TaskIDs: []string{"1"}}, nil })
}

func callTool(t *testing.T, tr *Traffic, name string, args map[string]any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tr.Tools() {
		if tool.Name() == name {
			res, err := tool.Call(context.Background(), raw, nil)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return res
		}
	}
	t.Fatalf("tool %s not found", name)
	return actool.Result{}
}

// ownedExchange records one exchange with a large response body for owner and
// returns its id and the body's blob hash.
func ownedExchange(t *testing.T, tr *Traffic, owner, host, path, secret string) (id, blob string) {
	t.Helper()
	url := "http://" + host + path
	err := tr.RecordExternal(ExternalExchange{
		URL: url, Method: "GET", Status: 200,
		RequestHeaders:  map[string]string{"Authorization": "Bearer " + secret},
		ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
		ResponseBody:    secret + strings.Repeat(" filler", 60000),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE url=?`, url).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET task_id=? WHERE id=?`, owner, id); err != nil {
		t.Fatal(err)
	}
	if err := tr.db.QueryRow(`SELECT COALESCE(MAX(hash),'') FROM blob_refs WHERE exchange_id=?`, id).Scan(&blob); err != nil || blob == "" {
		t.Fatalf("blob of %s = %q, %v", id, blob, err)
	}
	return id, blob
}

func TestTrafficToolsReadOnlyTheCallersScope(t *testing.T) {
	tr, _ := openTraffic(t)
	const host = "shared.example"
	mine, mineBlob := ownedExchange(t, tr, "1", host, "/api/mine/1", "SECRET-MINE")
	theirs, theirsBlob := ownedExchange(t, tr, "2", host, "/api/theirs/2", "SECRET-THEIRS")
	ownedExchange(t, tr, "", host, "/api/unowned/3", "SECRET-UNOWNED")

	hostTools := []string{"traffic_search", "traffic_surface", "traffic_object_flow", "traffic_ai_surface", "traffic_signals"}
	idCalls := func(id, blob, other string) map[string]map[string]any {
		return map[string]map[string]any{
			"traffic_get":        {"id": id},
			"traffic_blob":       {"hash": blob},
			"traffic_messages":   {"id": id},
			"diff_identity":      {"baseline_id": mine, "comparison_id": other},
			"traffic_blind_diff": {"baseline_ids": []string{mine}, "probe_ids": []string{other}},
		}
	}
	leaks := func(text string) bool {
		return strings.Contains(text, "SECRET-THEIRS") || strings.Contains(text, "/api/theirs") ||
			strings.Contains(text, "/api/unowned") || strings.Contains(text, theirs)
	}

	// Without a resolver, and with an empty scope, nothing is read.
	for _, scope := range []func(context.Context) (Scope, error){nil, func(context.Context) (Scope, error) { return Scope{}, nil }} {
		tr.SetScopeResolver(scope)
		for _, name := range hostTools {
			if res := callTool(t, tr, name, map[string]any{"host": host}); strings.Contains(res.Flatten(), "/api/") {
				t.Fatalf("%s without a scope = %s", name, res.Flatten())
			}
		}
		if res := callTool(t, tr, "traffic_get", map[string]any{"id": mine}); !res.IsError {
			t.Fatalf("traffic_get without a scope = %s", res.Flatten())
		}
	}
	// A scope that cannot be determined is an error, not an empty answer.
	tr.SetScopeResolver(func(context.Context) (Scope, error) { return Scope{}, errors.New("database down") })
	if res := callTool(t, tr, "traffic_search", map[string]any{"host": host}); !res.IsError || !strings.Contains(res.Flatten(), "database down") {
		t.Fatalf("unreadable scope = %s", res.Flatten())
	}

	tr.SetScopeResolver(func(context.Context) (Scope, error) { return Scope{TaskIDs: []string{"1", ""}}, nil })
	for _, name := range hostTools {
		if res := callTool(t, tr, name, map[string]any{"host": host}); res.IsError || leaks(res.Flatten()) {
			t.Fatalf("%s = %s", name, res.Flatten())
		}
	}
	// The filter comes before the page: one row per page still finds only mine.
	if res := callTool(t, tr, "traffic_search", map[string]any{"host": host, "limit": 1, "page": 1}); !strings.Contains(res.Flatten(), "No matching") {
		t.Fatalf("second page = %s", res.Flatten())
	}
	// A foreign id answers exactly like one that does not exist.
	for name, args := range idCalls(theirs, theirsBlob, theirs) {
		absent := idCalls("no-such-id", strings.Repeat("0", 64), "no-such-id")[name]
		got, want := callTool(t, tr, name, args), callTool(t, tr, name, absent)
		if !got.IsError || strings.Contains(got.Flatten(), "SECRET") ||
			strings.ReplaceAll(got.Flatten(), theirs, "no-such-id") != want.Flatten() {
			t.Fatalf("%s foreign = %q, absent = %q", name, got.Flatten(), want.Flatten())
		}
	}
	for name, args := range map[string]map[string]any{"traffic_get": {"id": mine}, "traffic_blob": {"hash": mineBlob}} {
		if res := callTool(t, tr, name, args); res.IsError || !strings.Contains(res.Flatten(), "SECRET-MINE") {
			t.Fatalf("%s of its own = %s", name, res.Flatten())
		}
	}

	// The operator's broad search reads every owned exchange, never an unowned one.
	tr.SetScopeResolver(func(context.Context) (Scope, error) { return Scope{AllTasks: true}, nil })
	all := callTool(t, tr, "traffic_search", map[string]any{"host": host, "limit": 10}).Flatten()
	if !strings.Contains(all, "/api/mine") || !strings.Contains(all, "/api/theirs") || strings.Contains(all, "/api/unowned") {
		t.Fatalf("broad search = %s", all)
	}
	// The operator's own path is complete.
	if rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10); err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("operator page = %d rows, total %d, %v", len(rows), total, err)
	}
}

func TestTrafficToolsNameOnlyUnownedTraffic(t *testing.T) {
	tr, _ := openTraffic(t)
	ownedExchange(t, tr, "", "scoped.example", "/a", "one")
	ownedExchange(t, tr, "", "scoped.example", "/b", "two")
	ownedExchange(t, tr, "2", "scoped.example", "/c", "three")
	ownedExchange(t, tr, "2", "other.example", "/d", "four")
	ownedExchange(t, tr, "", "outside.example", "/e", "five")
	tr.SetScopeResolver(func(context.Context) (Scope, error) {
		return Scope{TaskIDs: []string{"1"}, HostInScope: func(h string) bool { return slices.Contains([]string{"scoped.example", "other.example"}, h) }}, nil
	})
	got := callTool(t, tr, "traffic_search", map[string]any{"host": "scoped.example"}).Flatten()
	if !strings.Contains(got, "2 recorded exchange(s)") || !strings.Contains(got, "assign") {
		t.Fatalf("unowned note = %s", got)
	}
	// Another task's traffic, or a host outside the scope, is never mentioned.
	for _, host := range []string{"other.example", "outside.example"} {
		if got := callTool(t, tr, "traffic_search", map[string]any{"host": host}).Flatten(); !strings.Contains(got, "No matching traffic") {
			t.Fatalf("%s = %s", host, got)
		}
	}
}

func TestSignalCacheIsPerScope(t *testing.T) {
	tr, _ := openTraffic(t)
	if err := tr.RecordExternal(ExternalExchange{URL: "http://cache.example/err", Method: "GET", Status: 500,
		ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
		ResponseBody:    "panic: runtime error: invalid memory address\ngoroutine 1 [running]:"}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET task_id='2'`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		owner string
		want  bool
	}{{"2", true}, {"1", false}, {"2", true}} {
		rep, err := tr.Signals(WithScope(context.Background(), Scope{TaskIDs: []string{c.owner}}), "cache.example", 10)
		if err != nil || (len(rep.Signals) > 0) != c.want {
			t.Fatalf("signals for %s = %+v, %v", c.owner, rep.Signals, err)
		}
	}
}

func TestAssignTask(t *testing.T) {
	tr, _ := openTraffic(t)
	id, _ := ownedExchange(t, tr, "", "assign.example", "/a", "one")
	if err := tr.AssignTask(id, 7); err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 7, id); err != nil || !ok {
		t.Fatalf("assigned = %v, %v", ok, err)
	}
	if err := tr.AssignTask(id, 8); !errors.Is(err, ErrExchangeOwned) {
		t.Fatalf("reassigning = %v", err)
	}
	if err := tr.AssignTask("no-such-id", 8); err == nil || errors.Is(err, ErrExchangeOwned) {
		t.Fatalf("unknown id = %v", err)
	}
}

func TestTaskArchiveCarriesOnlyItsOwnTraffic(t *testing.T) {
	src, _ := openTraffic(t)
	const host = "arch.example"
	mine, _ := ownedExchange(t, src, "5", host, "/mine", "one")
	retest, _ := ownedExchange(t, src, "retest-9", "elsewhere.example", "/retest", "two")
	ownedExchange(t, src, "6", host, "/theirs", "three")
	ownedExchange(t, src, "", host, "/unowned", "four")
	if _, err := src.db.Exec(`UPDATE exchanges SET incomplete=1 WHERE id=?`, mine); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if n, err := src.ExportTasks([]string{"5", "retest-9"}, dir); err != nil || n != 2 {
		t.Fatalf("export = %d, %v", n, err)
	}
	stage, err := src.StageDeleteHostsExactForArchive([]string{host, "elsewhere.example"}, []string{"5", "retest-9"}, 1, 5, inventoryOf(t, src, []string{"5", "retest-9"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := src.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&left); err != nil || left != 2 {
		t.Fatalf("kept exchanges = %d, %v; another task's and unowned traffic must stay", left, err)
	}
	dst, _ := openTraffic(t)
	if n, err := dst.ImportArchive(dir); err != nil || n != 2 {
		t.Fatalf("import = %d, %v", n, err)
	}
	for id, want := range map[string]struct {
		owner      string
		incomplete int
	}{mine: {"5", 1}, retest: {"retest-9", 0}} {
		var owner string
		var incomplete int
		if err := dst.db.QueryRow(`SELECT task_id, incomplete FROM exchanges WHERE id=?`, id).Scan(&owner, &incomplete); err != nil ||
			owner != want.owner || incomplete != want.incomplete {
			t.Fatalf("%s restored as %q incomplete=%d, %v", id, owner, incomplete, err)
		}
	}
}
