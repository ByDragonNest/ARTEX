package traffic

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func seedSecretExchange(t *testing.T, tr *Traffic) string {
	t.Helper()
	id, err := tr.RecordWireExchange(WireExchange{
		Method: "POST", URL: "https://secrets.example/login?q=in-query", Status: 302,
		RequestHead: []byte("POST /login HTTP/1.1\nHost: secrets.example\nCookie: s1\ncookie: s2\nAuthorization: Bearer s3\n" +
			"X-API-Key: s4\nX-Auth-Token: s5\nX-Client-Secret: s6\nX-Session-Id: s7\nX-Password: s8\nX-Jwt: s9\n" +
			"X-CSRF: s10\nX-Credential: s11\nSec-WebSocket-Protocol: s12\nProxy-Authorization: s13\n" +
			"Referer: https://user:s14@secrets.example/a\nAccept: text/kept\n"),
		RequestBody:  []byte("password=in-body"),
		ResponseHead: []byte("HTTP/1.1 302 Found\nSet-Cookie: s15\nLocation: https://user:s16@secrets.example/b\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func exportSecrets(t *testing.T, tr *Traffic, include bool) string {
	t.Helper()
	doc, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{IncludeSecrets: include})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestHARExportRemovesHeaderSecretsByDefault(t *testing.T) {
	tr, err := Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	id := seedSecretExchange(t, tr)

	clean := exportSecrets(t, tr, false)
	for i := 1; i <= 16; i++ {
		value := "s" + string(rune('0'+i%10))
		if i > 9 {
			value = "s1" + string(rune('0'+i-10))
		}
		if strings.Contains(clean, value+`"`) || strings.Contains(clean, value+"@") || strings.Contains(clean, "Bearer "+value) {
			t.Errorf("cleaned export still holds %s", value)
		}
	}
	// What cannot be recognized stays, and the file does not claim otherwise.
	for _, want := range []string{"Authorization", "text/kept", "in-body", "in-query", `"_headerSecretsRemoved":true`, `"_artexExchangeId":"redacted-` + id + `"`} {
		if !strings.Contains(clean, want) {
			t.Errorf("cleaned export lacks %q", want)
		}
	}
	full := exportSecrets(t, tr, true)
	for _, want := range []string{`"s1"`, "Bearer s3", "user:s16@", `"_artexExchangeId":"` + id + `"`} {
		if !strings.Contains(full, want) {
			t.Errorf("full export lacks %q", want)
		}
	}
	if strings.Contains(full, "_headerSecretsRemoved") || strings.Contains(full, harRemovedValue) {
		t.Errorf("full export is marked as cleaned: %s", full)
	}
	for name, doc := range map[string]string{"clean": clean, "full": full} {
		other, err := Open(filepath.Join(t.TempDir(), name), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if res, err := other.ImportHAR([]byte(doc), HARImportOptions{}); err != nil || res.Imported != 1 {
			t.Errorf("%s: import = %+v err=%v", name, res, err)
		}
		_ = other.Close()
	}
}

// Archive a task, import the cleaned file, restore: the original comes back
// whole instead of being shadowed by its cleaned copy.
func TestCleanedHARNeverTakesTheOriginalID(t *testing.T) {
	tr, err := Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	id := seedSecretExchange(t, tr)
	if err := tr.AssignTask(id, 7); err != nil {
		t.Fatal(err)
	}
	clean := exportSecrets(t, tr, false)
	dir := t.TempDir()
	if _, err := tr.ExportTasks([]string{"7"}, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DeleteHostsExact([]string{"secrets.example"}); err != nil {
		t.Fatal(err)
	}
	if res, err := tr.ImportHAR([]byte(clean), HARImportOptions{}); err != nil || res.Imported != 1 {
		t.Fatalf("import = %+v err=%v", res, err)
	}
	if n, err := tr.ImportArchive(dir); err != nil || n != 1 {
		t.Fatalf("restore = %d err=%v", n, err)
	}
	req, _, err := tr.Get(id)
	if err != nil || !strings.Contains(req, "Bearer s3") {
		t.Fatalf("original = %q err=%v", req, err)
	}
}

// Secrets an address or a signature header can carry.
func TestHARExportRemovesSecretsFromHeaderAddresses(t *testing.T) {
	tr := openArchiveStore(t)
	heads := []string{"Location: https://user:LEAK1/x@h.example/b", "Refresh: 0; url=https://user:LEAK2@h.example/",
		"Link: <https://h.example/a>; rel=prev, <https://user:LEAK3@h.example/>; rel=next", "X-Amz-Signature: LEAK4",
		"X-Hub-Signature-256: LEAK5", "X-Pwd: LEAK6", "X-Otp: LEAK7", "Ticket: LEAK8", "Origin: https://user:LEAK9@h.example",
		"Destination: https://u:p'LEAK10@h.example/", "Location: https://user:LEAK11?@h.example/",
		"Uri: https://h.example/go?next=https://user:LEAK12@h.example/", "Content-Location: //user:LEAK13@h.example/",
		// A password that starts with digits reads as a port: in doubt it goes.
		"Location: https://user:123/LEAK14@h.example/", "Refresh: 0; url=https://user:12 LEAK15@h.example/",
		"Link: <https://u@x:1/LEAK16@h.example/>"}
	kept := []string{"https://h.example/kept", "0; url=https://h.example/kept", "<https://h.example/kept>; rel=next, <https://h.example/too>; rel=last",
		"default-src https://*.cdn.example:* https://b.example"}
	all := append([]string{"X-Kept-One: " + kept[0], "Refresh: " + kept[1], "Link: " + kept[2], "Content-Security-Policy: " + kept[3]}, heads...)
	head := strings.Join(all, "\r\n") + "\r\n"
	if _, err := tr.RecordWireExchange(WireExchange{Method: "GET", URL: "https://h.example/", Status: 200,
		RequestHead: []byte("GET / HTTP/1.1\r\nHost: h.example\r\n" + head), ResponseHead: []byte("HTTP/1.1 200 OK\r\n" + head)}); err != nil {
		t.Fatal(err)
	}
	doc, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]bool{}
	for _, h := range append(doc.Log.Entries[0].Request.Headers, doc.Log.Entries[0].Response.Headers...) {
		values[h.Value] = true
		if strings.Contains(h.Value, "LEAK") {
			t.Errorf("cleaned export still holds %s: %s", h.Name, h.Value)
		}
	}
	for _, v := range kept {
		if !values[v] {
			t.Errorf("%q was changed: %v", v, values)
		}
	}
}

// The target writes its headers: a long one must not stall the export.
func TestHARExportReadsAHostileHeaderInOnePass(t *testing.T) {
	for _, value := range []string{strings.Repeat("a://u@b/", 32<<10), strings.Repeat("://", 85<<10) + "@"} {
		headers := []HARHeader{{Name: "Link", Value: value}}
		done := make(chan struct{})
		go func() { removeHARHeaderSecrets(headers); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("a header of %d bytes is still being read", len(value))
		}
		if strings.Contains(headers[0].Value, "@") {
			t.Fatal("the user names stayed")
		}
	}
}
