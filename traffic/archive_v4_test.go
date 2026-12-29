package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

// inventoryOf describes the rows of owners as they are now, for the tests of the
// deletion stage whose fixtures have no bodies to export.
func inventoryOf(t *testing.T, tr *Traffic, owners []string) *ArchiveInventory {
	t.Helper()
	inventory := &ArchiveInventory{exchanges: map[string]*archivedExchange{}}
	for _, owner := range owners {
		rows, err := tr.db.Query(`SELECT id,incomplete,wire_error,req_len,resp_len,
  COALESCE((SELECT CAST(payload AS TEXT) FROM stream_messages m WHERE m.exchange_id=exchanges.id AND m.direction='meta'),''),
  (SELECT COUNT(*) FROM stream_messages m WHERE m.exchange_id=exchanges.id),
  (SELECT COUNT(*) FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id)
FROM exchanges WHERE task_id=?`, owner)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id string
			e := &archivedExchange{}
			if err := rows.Scan(&id, &e.incomplete, &e.wireError, &e.reqLen, &e.respLen, &e.marker, &e.messages, &e.rewrites); err != nil {
				t.Fatal(err)
			}
			inventory.exchanges[id] = e
		}
		_ = rows.Close()
	}
	return inventory
}

func openArchiveStore(t *testing.T) *Traffic {
	t.Helper()
	tr, err := Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// seedStreams records an SSE exchange of task 7 with a binary payload, a large
// one shared by two exchanges, a truncated one, the limit marker, an incomplete
// exchange and a rewrite trace.
func seedStreams(t *testing.T, tr *Traffic) []string {
	t.Helper()
	u, _ := url.Parse("https://stream.example/events")
	var ids []string
	for range 2 {
		id, err := tr.recordStreamStart(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: map[string][]string{}},
			responseView{status: 200, header: map[string][]string{}}, "sse",
			[]rewrite.TraceLine{{Phase: "request", RuleID: 3, Outcome: "applied", Reason: "r", After: []byte(strings.Repeat("after", 60000))}}, "7")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	big := []byte(strings.Repeat("shared payload ", 1000))
	stored := tr.spillAt(big, "text/plain", maxStreamInline)
	if stored.hash == "" {
		t.Fatal("payload was not spilled")
	}
	for _, id := range ids {
		for seq, row := range [][]any{
			{"s2c", 2, []byte{0, 1, 0xff}, nil, 0},
			{"s2c", 1, stored.inline, stored.hash, 0},
			{"c2s", 1, []byte("cut"), nil, 1},
			{"meta", 0, []byte(`{"dropped_messages":4}`), nil, 0},
		} {
			if _, err := tr.db.Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated)
VALUES(?,?,5,?,?,'ev','9',1,20000,?,?,?)`, id, seq+1, row[0], row[1], row[2], row[3], row[4]); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tr.db.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, stored.hash, id); err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

// dump lists everything an archive must bring back.
func dump(t *testing.T, tr *Traffic) string {
	t.Helper()
	var out []any
	for _, q := range []string{
		`SELECT id,task_id,incomplete,wire_error FROM exchanges ORDER BY id`,
		`SELECT ` + archiveStreamColumns + ` FROM stream_messages ORDER BY exchange_id,seq`,
		`SELECT ` + archiveRewriteColumns + ` FROM exchange_rewrites ORDER BY exchange_id,seq`,
		`SELECT hash,exchange_id FROM blob_refs ORDER BY hash,exchange_id`,
	} {
		rows, err := tr.db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			values := make([]any, len(cols))
			refs := make([]any, len(cols))
			for i := range values {
				refs[i] = &values[i]
			}
			if err := rows.Scan(refs...); err != nil {
				t.Fatal(err)
			}
			out = append(out, values)
		}
		_ = rows.Close()
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestArchiveV4KeepsStreamsTraceAndReason(t *testing.T) {
	tr := openArchiveStore(t)
	ids := seedStreams(t, tr)
	before := dump(t, tr)
	dir := t.TempDir()
	if _, err := tr.ExportTasks([]string{"7"}, dir); err != nil {
		t.Fatal(err)
	}
	inventory, err := VerifyArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExactForArchive([]string{"stream.example"}, []string{"7"}, 1, 7, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.ImportArchive(dir); err != nil || n != 2 {
		t.Fatalf("import = %d err=%v", n, err)
	}
	if err := tr.gcBlobs(); err != nil {
		t.Fatal(err)
	}
	if after := dump(t, tr); !reflect.DeepEqual(before, after) {
		t.Fatalf("restored traffic differs:\n%s\n%s", before, after)
	}
	var hashes []string
	rows, err := tr.db.Query(`SELECT payload_blob FROM stream_messages WHERE payload_blob IS NOT NULL UNION SELECT after_blob FROM exchange_rewrites WHERE after_blob IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h)
	}
	_ = rows.Close()
	if len(hashes) != 2 {
		t.Fatalf("blobs = %v", hashes)
	}
	for _, h := range hashes {
		f, _, err := tr.Blob(h)
		if err != nil {
			t.Fatalf("blob %s lost after collection: %v", h, err)
		}
		_ = f.Close()
	}

	// An exchange already in the store gets no rows mixed into its own.
	if _, err := tr.db.Exec(`DELETE FROM stream_messages WHERE exchange_id=?`, ids[0]); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.ImportArchive(dir); err != nil || n != 0 {
		t.Fatalf("second import = %d err=%v", n, err)
	}
	var count int
	if err := tr.db.QueryRow(`SELECT COUNT(*) FROM stream_messages WHERE exchange_id=?`, ids[0]).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rows mixed into an existing exchange: %d %v", count, err)
	}
}

func TestArchiveDeletionStopsOnLateTraffic(t *testing.T) {
	for name, change := range map[string]string{
		"message":  `INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size) SELECT id,99,6,'s2c',1,0 FROM exchanges LIMIT 1`,
		"exchange": `INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES('late',9,'stream.example','GET','/','u',200,'',0,0,'','7')`,
		"state":    `UPDATE exchanges SET incomplete=0, wire_error=''`,
	} {
		t.Run(name, func(t *testing.T) {
			tr := openArchiveStore(t)
			seedStreams(t, tr)
			dir := t.TempDir()
			if _, err := tr.ExportTasks([]string{"7"}, dir); err != nil {
				t.Fatal(err)
			}
			inventory, err := VerifyArchive(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tr.db.Exec(change); err != nil {
				t.Fatal(err)
			}
			before := dump(t, tr)
			if stage, err := tr.StageDeleteHostsExactForArchive([]string{"stream.example"}, []string{"7"}, 1, 7, inventory); err == nil {
				_ = stage.Rollback()
				t.Fatal("deletion accepted traffic the archive does not hold")
			}
			if dump(t, tr) != before {
				t.Fatal("originals changed")
			}
		})
	}
}

func TestArchiveV4DamageIsRefused(t *testing.T) {
	tr := openArchiveStore(t)
	seedStreams(t, tr)
	for name, damage := range map[string]func(dir string) error{
		"truncated rows": func(dir string) error { return os.Truncate(filepath.Join(dir, archiveStreamsFile), 0) },
		"missing rows":   func(dir string) error { return os.Remove(filepath.Join(dir, archiveRewritesFile)) },
		"missing blob":   func(dir string) error { return os.RemoveAll(filepath.Join(dir, "blobs")) },
		"newer version": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(`{"version":5,"exchanges":[]}`), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := tr.ExportTasks([]string{"7"}, dir); err != nil {
				t.Fatal(err)
			}
			if err := damage(dir); err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyArchive(dir); err == nil {
				t.Fatal("damaged archive passed verification")
			}
			other := openArchiveStore(t)
			if _, err := other.ImportArchive(dir); err == nil {
				t.Fatal("damaged archive was imported")
			}
			var n int
			if err := other.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("partial import: %d rows, err=%v", n, err)
			}
		})
	}
}

// Versions 2 and 3 carry no rows files and must stay readable.
func TestArchiveOlderVersionsStillImport(t *testing.T) {
	for _, version := range []string{"2", "3"} {
		dir := t.TempDir()
		raw := `{"version":` + version + `,"exchanges":[{"id":"old","ts":1,"host":"old.example","method":"GET","url_template":"/","url":"https://old.example/","status":200,"content_type":"","req_len":0,"resp_len":0,"req_head":"GET / HTTP/1.1","resp_head":"HTTP/1.1 200","rewritten":true,"rewrite_rule_ids":[4],"task_id":"7"}],"blobs":[]}`
		if err := os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		tr := openArchiveStore(t)
		if n, err := tr.ImportArchive(dir); err != nil || n != 1 {
			t.Fatalf("version %s: import = %d err=%v", version, n, err)
		}
		var rules int
		if err := tr.db.QueryRow(`SELECT COUNT(*) FROM exchange_rewrites WHERE exchange_id='old' AND rule_id=4`).Scan(&rules); err != nil || rules != 1 {
			t.Fatalf("version %s: provenance = %d err=%v", version, rules, err)
		}
	}
}

// A HAR exported with cookies and tokens keeps the ids. Imported before the task
// is restored it leaves copies with no owner, which the restore takes over, on a
// host other tasks share as well.
func TestArchiveRestoreAdoptsItsOwnHARCopy(t *testing.T) {
	tr := openArchiveStore(t)
	seedStreams(t, tr)
	if _, err := tr.RecordWireExchange(WireExchange{Method: "POST", URL: "https://stream.example/large", Status: 201, TaskID: "7",
		RequestHead: []byte("POST /large HTTP/1.1\r\nHost: stream.example\r\n"), RequestBody: []byte("small"),
		ResponseHead: []byte("HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\n"), ResponseBody: []byte(strings.Repeat("large body ", 40000))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordWireExchange(WireExchange{Method: "GET", URL: "https://stream.example/theirs", Status: 200, TaskID: "8",
		RequestHead: []byte("GET /theirs HTTP/1.1\r\nHost: stream.example\r\n"), ResponseHead: []byte("HTTP/1.1 200 OK\r\n")}); err != nil {
		t.Fatal(err)
	}
	before := dump(t, tr)
	full := exportSecrets(t, tr, true)
	dir := t.TempDir()
	if _, err := tr.ExportTasks([]string{"7"}, dir); err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExactForTask([]string{"stream.example"}, []string{"7"})
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ImportHAR([]byte(full), HARImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.ImportArchive(dir); err != nil || n != 3 {
		t.Fatalf("restore over the HAR copies = (%d, %v)", n, err)
	}
	if got := dump(t, tr); got != before {
		t.Fatalf("restored %s, want %s", got, before)
	}
	// A retry after an interruption finds its own rows.
	if n, err := tr.ImportArchive(dir); err != nil || n != 0 {
		t.Fatalf("retry = (%d, %v)", n, err)
	}
}

// A row of another task, or one with no task that is not a copy of the archived
// exchange, is left alone: the error names it and nothing is restored.
func TestArchiveRestoreNamesTheExchangesInTheWay(t *testing.T) {
	tr := openArchiveStore(t)
	ids := seedStreams(t, tr)
	dir := t.TempDir()
	if _, err := tr.ExportTasks([]string{"7"}, dir); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]string{
		"another task":   `UPDATE exchanges SET task_id='9'`,
		"other address":  `UPDATE exchanges SET task_id='', url=url||'x'`,
		"other method":   `UPDATE exchanges SET method=method||'X'`,
		"other time":     `UPDATE exchanges SET ts=ts+1`,
		"other status":   `UPDATE exchanges SET status=status+1`,
		"other body":     `UPDATE exchange_bodies SET resp_body=CAST('other' AS BLOB)`,
		"other messages": `UPDATE exchanges SET task_id=''`,
	} {
		// Without messages and owner, only the changed field tells them apart.
		if name == "other body" || name == "other method" || name == "other time" || name == "other status" {
			for _, q := range []string{`DELETE FROM stream_messages`, `DELETE FROM exchange_rewrites`, `UPDATE exchanges SET task_id=''`} {
				if _, err := tr.db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := tr.db.Exec(change); err != nil {
			t.Fatal(err)
		}
		before := dump(t, tr)
		n, err := tr.ImportArchive(dir)
		if n != 0 || err == nil || !strings.Contains(err.Error(), ids[0]) || !strings.Contains(err.Error(), "stream.example") {
			t.Fatalf("%s: ImportArchive = (%d, %v)", name, n, err)
		}
		if got := dump(t, tr); got != before {
			t.Fatalf("%s: the store changed", name)
		}
		if _, err := tr.DeleteHostsExact([]string{"stream.example"}); err != nil {
			t.Fatal(err)
		}
		if n, err := tr.ImportArchive(dir); err != nil || n != 2 {
			t.Fatalf("%s: restore after removing them = (%d, %v)", name, n, err)
		}
	}
}

// The restore error is stored with the job: it must not carry the password of an address.
func TestArchiveRestoreErrorHidesURLPassword(t *testing.T) {
	tr := openArchiveStore(t)
	seedStreams(t, tr)
	if _, err := tr.db.Exec(`UPDATE exchanges SET url='https://user:hunter2@stream.example/ui?k=v'`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := tr.ExportTasks([]string{"7"}, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET task_id='9'`); err != nil {
		t.Fatal(err)
	}
	_, err := tr.ImportArchive(dir)
	if err == nil || strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "https://stream.example/ui") {
		t.Fatalf("ImportArchive error = %v", err)
	}
}

// Deleting one exchange removes the files an old version kept for it, and
// nothing else whatever its row says.
func TestDeleteExchangeRemovesOnlyItsOwnFolder(t *testing.T) {
	tr := openArchiveStore(t)
	ids := seedStreams(t, tr)
	own := filepath.Join("stream.example", "api", "GET", ids[0])
	other := filepath.Join("stream.example", "api", "GET", "other")
	for _, dir := range []string{own, other} {
		if err := os.MkdirAll(filepath.Join(tr.dir, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"_index", "_blobs", "_ca", "_index/" + ids[0], "stream.example", other, "../" + ids[0], ids[0]} {
		if legacyExchangeDir(path, ids[0]) {
			t.Errorf("%q accepted", path)
		}
	}
	for id, path := range map[string]string{ids[0]: own, ids[1]: "_blobs"} {
		if _, err := tr.db.Exec(`UPDATE exchanges SET path=? WHERE id=?`, path, id); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := tr.DeleteExchange(ids[0]); n != 1 || err != nil {
		t.Fatalf("DeleteExchange = (%d, %v)", n, err)
	}
	if n, err := tr.DeleteExchange(ids[1]); n != 1 || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("DeleteExchange with a foreign folder = (%d, %v)", n, err)
	}
	for dir, want := range map[string]bool{own: false, other: true, "_blobs": true} {
		if _, err := os.Stat(filepath.Join(tr.dir, dir)); (err == nil) != want {
			t.Errorf("%s: %v", dir, err)
		}
	}
}

// What a stream writes when it closes, after the export.
func TestArchiveDeletionStopsOnAStreamClosedAfterExport(t *testing.T) {
	for _, change := range []string{
		`UPDATE exchanges SET req_len=777`,
		`UPDATE exchanges SET resp_len=777777`,
		`UPDATE stream_messages SET payload=CAST('{"dropped_messages":9999}' AS BLOB) WHERE direction='meta'`,
	} {
		tr := openArchiveStore(t)
		seedStreams(t, tr)
		dir := t.TempDir()
		if _, err := tr.ExportTasks([]string{"7"}, dir); err != nil {
			t.Fatal(err)
		}
		inventory, err := VerifyArchive(dir)
		if err != nil {
			t.Fatal(err)
		}
		unchanged, err := tr.StageDeleteHostsExactForArchive([]string{"stream.example"}, []string{"7"}, 1, 7, inventory)
		if err != nil {
			t.Fatalf("untouched traffic: %v", err)
		}
		if err := unchanged.Rollback(); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.db.Exec(change); err != nil {
			t.Fatal(err)
		}
		if stage, err := tr.StageDeleteHostsExactForArchive([]string{"stream.example"}, []string{"7"}, 1, 7, inventory); err == nil {
			_ = stage.Rollback()
			t.Errorf("deletion went on after %s", change)
		}
	}
}

// A restore that runs out of disk leaves neither rows nor blobs, and can be run
// again.
func TestArchiveRestoreOnAFullDiskLeavesNothing(t *testing.T) {
	src := openArchiveStore(t)
	seedStreams(t, src)
	dir := t.TempDir()
	if _, err := src.ExportTasks([]string{"7"}, dir); err != nil {
		t.Fatal(err)
	}
	dst := openArchiveStore(t)
	dst.db.SetMaxOpenConns(1)
	var pages int
	if err := dst.db.QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.db.Exec(fmt.Sprintf(`PRAGMA max_page_count=%d`, pages+3)); err != nil {
		t.Fatal(err)
	}
	if n, err := dst.ImportArchive(dir); err == nil || n != 0 && dump(t, dst) != dump(t, openArchiveStore(t)) {
		t.Fatalf("restore on a full disk = (%d, %v)", n, err)
	}
	if got, empty := dump(t, dst), dump(t, openArchiveStore(t)); got != empty {
		t.Fatalf("rows left behind: %s", got)
	}
	blobs := 0
	_ = filepath.WalkDir(filepath.Join(dst.dir, "_blobs"), func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			blobs++
		}
		return nil
	})
	if blobs != 0 {
		t.Fatalf("%d blobs left behind", blobs)
	}
	if _, err := dst.db.Exec(`PRAGMA max_page_count=1000000`); err != nil {
		t.Fatal(err)
	}
	if n, err := dst.ImportArchive(dir); err != nil || n != 2 || dump(t, dst) != dump(t, src) {
		t.Fatalf("second attempt = (%d, %v)", n, err)
	}
}
