package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/ghidra"
	"github.com/Autumn-27/artex/notify"
)

// After startup the Ghidra key is out of the environment, so shells and local
// MCP servers cannot read it, and the Ghidra client still sends it.
func TestGhidraKeyScrubbedAndStillSent(t *testing.T) {
	skipWithoutDSN(t)
	for _, key := range secretEnv {
		t.Setenv(key, os.Getenv(key))
	}
	var sent atomic.Value
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Store(r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{}`))
	}))
	defer sidecar.Close()
	t.Setenv("ARTEX_GHIDRA_URL", sidecar.URL)
	t.Setenv("ARTEX_GHIDRA_API_KEY", "ghidra-fixture-key")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), WithSecretScrub())
	s.archiveWG.Wait()
	if _, present := os.LookupEnv("ARTEX_GHIDRA_API_KEY"); present {
		t.Fatal("ARTEX_GHIDRA_API_KEY remains in the environment")
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		out, err := exec.Command(sh, "-c", "env").Output()
		if err != nil || strings.Contains(string(out), "ghidra-fixture-key") {
			t.Fatalf("the key reaches child processes (err %v)", err)
		}
	}
	requestCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	if _, err := ghidra.FromEnv().Health(requestCtx); err != nil {
		t.Fatal(err)
	}
	if got := sent.Load(); got != "Bearer ghidra-fixture-key" {
		t.Fatalf("Authorization = %v", got)
	}
}

// When a task's credentials cannot be read, none of the four places that send
// free text of the task does.
func TestChatBridgeNoTextWithoutCredentials(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	s.ctx = t.Context()
	setBridgeShareText(t, s, true)
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := s.m.PG().AddFinding(tid, 0, "xss", "Reflected XSS with Correct-Horse-9", "Correct-Horse-9", "", "", "w1", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.PG().UpsertTaskCredential(tid, db.TaskCredentialInput{Domain: "app.example", Username: "admin", Password: "Correct-Horse-9", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	// A password that no longer decrypts makes the whole list unreadable.
	if _, err := s.m.PG().Exec(`UPDATE task_credentials SET password='enc:v1:broken' WHERE task_id=$1`, tid); err != nil {
		t.Fatal(err)
	}

	// The unnamed task would be shown by its description, the named one by name.
	for _, got := range []string{
		runBridgeCommand(t, s, "tasks", ""),
		runBridgeCommand(t, s, "task", task.ID),
	} {
		if strings.Contains(got, "login form") || strings.Contains(got, "fixture") || !strings.Contains(got, "#"+task.ID) {
			t.Errorf("title sent: %q", got)
		}
	}
	findings := runBridgeCommand(t, s, "findings", "")
	if strings.Contains(findings, "XSS") || strings.Contains(strings.ToLower(findings), "correct-horse") || !strings.Contains(findings, "[unrated] finding #") {
		t.Errorf("findings = %q", findings)
	}
	rule := runBridgeCommand(t, s, "", "what have you found?")
	if !strings.HasPrefix(rule, "The answer for task #"+task.ID+" is ready") {
		t.Errorf("rule reply = %q", rule)
	}
	fake.sent = nil
	s.bridgeRelayAnswer(chatbridge.Request{Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate, UserID: "7"},
		task.ID, "Logged in with Correct-Horse-9", nil)
	if got := fake.sent["100"]; len(got) != 1 || strings.Contains(got[0], "Correct-Horse") || !strings.Contains(got[0], "is ready: open it in ARTEX") {
		t.Errorf("relay = %q", got)
	}
}

// A severity is text an agent wrote: chats and notifications get the level it
// names, never the text.
func TestChatSeverityIsALevelOnly(t *testing.T) {
	s, task, _ := bridgeCommandServer(t)
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	for _, severity := range []string{"All-Lower-Secret", "all-lower-secret", "High (CVSS 8.1)", "critical all-lower-secret"} {
		if _, err := s.m.PG().AddFinding(tid, 0, "xss", "title", severity, "", "", "w1", nil); err != nil {
			t.Fatal(err)
		}
		// AddFinding normalizes; an older row can hold the text as written.
		if _, err := s.m.PG().Exec(`UPDATE findings SET severity=$1 WHERE id=(SELECT max(id) FROM findings WHERE task_id=$2)`, severity, tid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.m.PG().UpsertTaskCredential(tid, db.TaskCredentialInput{Domain: "app.example", Username: "admin", Password: "all-lower-secret", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	got := runBridgeCommand(t, s, "findings", task.ID)
	if strings.Contains(strings.ToLower(got), "secret") || !strings.Contains(got, "[unrated] ") || !strings.Contains(got, "[high] ") {
		t.Fatalf("findings = %q", got)
	}
	for severity, want := range map[string]string{"all-lower-secret": "unrated", "High (CVSS 8.1)": "high", "info": "info", "": ""} {
		item, err := (&Notifier{s: s, pg: s.m.PG()}).itemFor(context.Background(), notify.Snapshot{Severity: severity}, "")
		if err != nil || item.Severity != want {
			t.Errorf("notification severity of %q = %q %v, want %q", severity, item.Severity, err, want)
		}
	}
}
