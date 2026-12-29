package traffic

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func insertHostRow(t *testing.T, tr *Traffic, id, host, owner string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id)
VALUES(?,1,?,'GET','/',?,200,'text/plain',0,0,'',?)`, id, host, "https://"+host+"/", owner); err != nil {
		t.Fatal(err)
	}
}

func idsLeft(t *testing.T, tr *Traffic) string {
	t.Helper()
	var ids string
	if err := tr.DB().QueryRow(`SELECT COALESCE(group_concat(id),'') FROM (SELECT id FROM exchanges ORDER BY id)`).Scan(&ids); err != nil {
		t.Fatal(err)
	}
	return ids
}

func openCaseStore(t *testing.T) *Traffic {
	t.Helper()
	tr, err := Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	insertHostRow(t, tr, "a1", "Example.com", "1")
	insertHostRow(t, tr, "a2", "example.com", "1")
	insertHostRow(t, tr, "b1", "EXAMPLE.com", "2")
	insertHostRow(t, tr, "n1", "example.org", "1")
	return tr
}

func TestHostCaseDeleteAndFilters(t *testing.T) {
	tr := openCaseStore(t)
	rows, total, err := tr.Page(PageQuery{Hosts: []string{"eXample.com"}, RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("page filter: total=%d rows=%d err=%v", total, len(rows), err)
	}
	if found, err := tr.Search("example.COM", 0, 10); err != nil || len(found) != 3 {
		t.Fatalf("search: %d err=%v", len(found), err)
	}
	hosts, err := tr.Hosts()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, h := range hosts {
		counts[h.Host] = h.Count
	}
	if len(counts) != 2 || counts["example.com"] != 3 {
		t.Fatalf("hosts = %v", counts)
	}
	stage, err := tr.StageDeleteHostsExactForTask([]string{"example.com"}, []string{"1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := idsLeft(t, tr); got != "b1,n1" {
		t.Fatalf("left = %q", got)
	}
	if n, err := tr.DeleteHostsExact([]string{"Example.com"}); err != nil || n != 1 {
		t.Fatalf("delete = %d err=%v", n, err)
	}
}

// A deletion staged by an older build matched the exact host: resuming it must
// not remove the other spellings.
func TestHostCaseOldJournalResumesExact(t *testing.T) {
	for version, want := range map[int]string{1: "a1,b1,n1", hostDeleteJournalVersion: "n1"} {
		tr := openCaseStore(t)
		stage := filepath.Join(tr.dir, hostDeleteStageParent, "hosts-old")
		if err := os.MkdirAll(stage, 0o700); err != nil {
			t.Fatal(err)
		}
		journal := hostDeleteStageJournal{Version: version, ArchiveID: 1, TaskID: 1, Hosts: []string{"example.com"}}
		if err := writeHostDeleteStageJournal(filepath.Join(stage, hostDeleteStageJournalName), journal); err != nil {
			t.Fatal(err)
		}
		if err := tr.RecoverHostDeleteStages(func(int64, int64) (bool, error) { return true, nil }); err != nil {
			t.Fatal(err)
		}
		if got := idsLeft(t, tr); got != want {
			t.Errorf("version %d: left = %q, want %q", version, got, want)
		}
	}
}

// Every writer stores the host in lower case; the address stays as sent.
func TestHostCaseWritersStoreLowercase(t *testing.T) {
	tr := openCaseStore(t)
	if _, err := tr.DB().Exec(`DELETE FROM exchanges`); err != nil {
		t.Fatal(err)
	}
	if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "https://Ext.Example/a", Status: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordWireExchange(WireExchange{Method: "GET", URL: "https://Wire.Example/a", Status: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.insertHARExchange(parsedHARExchange{id: "h1", ts: time.Now().Unix(), host: "Har.Example", method: "GET", rawURL: "https://Har.Example/", status: 200}); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://Flow.Example/a")
	tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{}}, nil, "", 0)
	s, _ := url.Parse("https://Stream.Example/a")
	if _, err := tr.recordStreamStart(requestView{method: "GET", url: s, proto: "HTTP/1.1", header: http.Header{}},
		responseView{status: 200, header: http.Header{}}, "sse", nil, ""); err != nil {
		t.Fatal(err)
	}
	var upper int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host<>lower(host)`).Scan(&upper); err != nil {
		t.Fatal(err)
	}
	var total int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE url LIKE '%.Example/%'`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if upper != 0 || total != 5 {
		t.Fatalf("rows with upper case host = %d, rows = %d", upper, total)
	}
}

// A task deletion committed and then interrupted before its trees are reaped:
// recovery counts the task's rows only, not those another task records meanwhile.
func TestRecoverDeleteStageCountsItsOwnersOnly(t *testing.T) {
	tr := openArchiveStore(t)
	insertHostRow(t, tr, "a1", "example.com", "1")
	tree := filepath.Join(tr.dir, "example.com")
	if err := os.MkdirAll(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExactForTask([]string{"example.com"}, []string{"1"})
	if err != nil {
		t.Fatal(err)
	}
	// The process stops here: the rows are gone, the staged tree is still there.
	if err := stage.tx.Commit(); err != nil {
		t.Fatal(err)
	}
	stage.done = true
	tr.wmu.Unlock()
	insertHostRow(t, tr, "b1", "example.com", "2")
	if err := tr.RecoverHostDeleteStages(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tree); !os.IsNotExist(err) {
		t.Fatalf("the deleted task's tree came back: %v", err)
	}
	if got := idsLeft(t, tr); got != "b1" {
		t.Fatalf("rows left = %q", got)
	}
}
