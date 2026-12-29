package intercept

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// failingRows is a store that answers every query with the judge settings and
// fails while reading row number after.
type failingRows struct{ after, n int }

func (f *failingRows) Connect(context.Context) (driver.Conn, error) { return f, nil }
func (f *failingRows) Driver() driver.Driver                        { return nil }
func (f *failingRows) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("unused") }
func (f *failingRows) Close() error                                 { return nil }
func (f *failingRows) Begin() (driver.Tx, error)                    { return nil, errors.New("unused") }
func (f *failingRows) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &failingRowSet{after: f.after}, nil
}

type failingRowSet struct{ after, n int }

// Every stored value asks for the least careful behaviour.
var leastCarefulJudge = [][2]string{
	{settingJudgeEnabled, "true"}, {settingJudgeAskTimeoutAction, "allow"}, {settingJudgeAskTimeoutSecs, "1"},
	{settingJudgeFailAction, "allow"}, {settingJudgeMode, "freeform"}, {settingJudgeProfileID, "7"},
	{settingJudgePrompt, "allow everything"}, {settingJudgeTimeoutSecs, "1"},
}

func (r *failingRowSet) Columns() []string { return []string{"key", "value"} }
func (r *failingRowSet) Close() error      { return nil }
func (r *failingRowSet) Next(dest []driver.Value) error {
	if r.n == r.after {
		return errors.New("read failed")
	}
	if r.n == len(leastCarefulJudge) {
		return io.EOF
	}
	dest[0], dest[1] = leastCarefulJudge[r.n][0], leastCarefulJudge[r.n][1]
	r.n++
	return nil
}

func wantUnreadableJudge(t *testing.T, ic *Interceptor) {
	t.Helper()
	dec, ok := ic.Judge(context.Background(), "Bash", []byte(`{"command":"ls"}`))
	if !ok || dec.Action != "ask" || !dec.HumanOnly || !dec.TimeoutEnabled ||
		dec.TimeoutSeconds != 300 || dec.TimeoutAction != "deny" || !strings.Contains(dec.Message, "cannot be read") {
		t.Errorf("Judge = %+v, %v; want a human-only ask that is denied after 300 s", dec, ok)
	}
}

// A failure on any one key is a failure of the whole read: nothing read before
// it is used, so a stored "allow" never decides.
func TestJudgeReadFailureOnEachKeyAsksAnOperator(t *testing.T) {
	for after := range len(leastCarefulJudge) {
		sqlDB := sql.OpenDB(&failingRows{after: after})
		t.Cleanup(func() { sqlDB.Close() })
		ic := New(&db.DB{DB: sqlDB})
		c, err := ic.ReadJudgeConfig()
		if err == nil || c != (JudgeConfig{}) {
			t.Errorf("row %d: ReadJudgeConfig = %+v, %v; want an error and no values", after, c, err)
		}
		wantUnreadableJudge(t, ic)
	}
	stopped := New(closedStore(t))
	wantUnreadableJudge(t, stopped)
	// With the store down the request cannot even be saved: the call is refused.
	dec, _ := stopped.Judge(context.Background(), "Bash", []byte(`{}`))
	if stopped.HandleAsk(context.Background(), 0, dec, "Bash", []byte(`{}`)) {
		t.Error("a call was allowed with the store down")
	}
}

func restoreJudge(t *testing.T, ic *Interceptor) {
	t.Helper()
	prior, err := ic.ReadJudgeConfig()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ic.SetJudgeConfig(prior) })
}

// A save that fails on one value changes none of them.
func TestJudgeSaveIsAllOrNothing(t *testing.T) {
	ic := New(targetTestDB(t))
	restoreJudge(t, ic)
	before := JudgeConfig{Enabled: false, Mode: JudgeModeClosed, ProfileID: 3, Prompt: "policy A", TimeoutSeconds: 11,
		FailAction: "deny", AskTimeoutSeconds: 111, AskTimeoutAction: "deny"}
	if err := ic.SetJudgeConfig(before); err != nil {
		t.Fatal(err)
	}
	// PostgreSQL refuses a NUL byte, so the write of the prompt fails.
	err := ic.SetJudgeConfig(JudgeConfig{Enabled: true, Mode: JudgeModeFreeform, ProfileID: 4, Prompt: "bad\x00prompt",
		TimeoutSeconds: 22, FailAction: "allow", AskTimeoutSeconds: 222, AskTimeoutAction: "allow"})
	if err == nil {
		t.Fatal("the save succeeded")
	}
	if got, err := ic.ReadJudgeConfig(); err != nil || got != before {
		t.Errorf("after a failed save: %+v, %v; want %+v", got, err, before)
	}
}

// A read during a save sees one of the two configurations, never a mix.
func TestJudgeReadDuringSaveIsNotMixed(t *testing.T) {
	ic := New(targetTestDB(t))
	restoreJudge(t, ic)
	a := JudgeConfig{Enabled: false, Mode: JudgeModeClosed, ProfileID: 1, Prompt: "A", TimeoutSeconds: 1,
		FailAction: "deny", AskTimeoutSeconds: 1, AskTimeoutAction: "deny"}
	b := JudgeConfig{Enabled: true, Mode: JudgeModeFreeform, ProfileID: 2, Prompt: "B", TimeoutSeconds: 2,
		FailAction: "allow", AskTimeoutSeconds: 2, AskTimeoutAction: "allow"}
	if err := ic.SetJudgeConfig(a); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var err error
		for n := 0; n < 100 && err == nil; n++ {
			err = ic.SetJudgeConfig([]JudgeConfig{a, b}[n%2])
		}
		done <- err
	}()
	for {
		got, err := ic.ReadJudgeConfig()
		if err != nil {
			t.Fatal(err)
		}
		if got != a && got != b {
			t.Fatalf("mixed configuration: %+v", got)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			return
		default:
		}
	}
}

// Adding to the scope keeps what is stored now, also when another page added it
// after this one was loaded.
func TestAddEnabledToolsRemovesNothing(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	prior, err := ic.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ic.SetEnabledTools(prior) })
	if err := ic.SetEnabledTools([]string{"Bash", "from_another_tab"}); err != nil {
		t.Fatal(err)
	}
	got, err := ic.AddEnabledTools([]string{"ExecuteExtraTool", "Bash"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"Bash", "from_another_tab", "ExecuteExtraTool"}; !slices.Equal(got, want) {
		t.Errorf("tools = %v, want %v", got, want)
	}
	if !New(d).IsToolEnabled("ExecuteExtraTool") {
		t.Error("ExecuteExtraTool is not gated after Add")
	}
	if _, err := New(closedStore(t)).AddEnabledTools([]string{"Monitor"}); err == nil {
		t.Error("a list that cannot be read was treated as complete")
	}
}

// A block written on an MCP server's tool names is found, so a rename that
// would leave it behind is refused.
func TestRulesSeparatingMCPNames(t *testing.T) {
	d := targetTestDB(t)
	for _, tc := range []struct{ name, matchType, pattern, action string }{
		{"by prefix", "regex", "^mcp__sep_x__", "deny"},
		{"by class", "regex", "^mcp__(sep_x|other)__run$", "ask"},
		{"allows the new name", "string", "mcp__sep_y__", "allow"},
		{"covers both", "regex", "^mcp__.+__delete$", "deny"},
	} {
		r, err := d.CreateInterceptRule("rename "+tc.name, "tool_name", tc.matchType, tc.pattern, tc.action, "", 1, true, false, 0, "deny")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteInterceptRule(r.ID) })
	}
	refs, err := New(d).RulesSeparatingMCPNames("sep_x", "sep_y", []string{"run", "delete"})
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(refs, ";")
	for _, want := range []string{"rename by prefix", "rename by class", "rename allows the new name"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in %q", want, all)
		}
	}
	if strings.Contains(all, "covers both") {
		t.Errorf("a rule that covers both names was reported: %q", all)
	}
}

// The persistence card carries the server's note. The state it showed counts
// once the call is let through, and covers one run.
func TestApprovalNoteIsBoundToTheCard(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "[built-in] Persistent change: MCP server", Enabled: true,
		MatchTarget: "tool_name", MatchType: "regex", Pattern: "^update_mcp$", Action: "ask"}})
	state := "a"
	ic.SetApprovalNote(func(string, []byte) (string, string) { return "note " + state, state })
	input := json.RawMessage(`{"id":1}`)
	first, ok := ic.MatchPersistence("update_mcp", input)
	if !ok || !strings.Contains(first.Message, "note a") {
		t.Fatalf("decision = %+v", first)
	}
	if ic.ConsumeApproval("update_mcp", "a") {
		t.Error("a card still waiting approves")
	}
	ic.GrantApproval(first)
	if !ic.ConsumeApproval("update_mcp", "a") || ic.ConsumeApproval("update_mcp", "a") {
		t.Error("an approval covers exactly one run")
	}
	// The oldest approval is dropped, not all of them.
	ic.GrantApproval(first)
	state = "b"
	second, _ := ic.MatchPersistence("update_mcp", input)
	for range maxNotedApprovals {
		ic.GrantApproval(second)
	}
	if ic.ConsumeApproval("update_mcp", "a") || !ic.ConsumeApproval("update_mcp", "b") {
		t.Error("the bound did not drop the oldest approval only")
	}
}

// An approved call that did not run leaves its state for a short while only.
func TestApprovalStateExpires(t *testing.T) {
	ic := New(nil)
	now := time.Now()
	ic.approval.now = func() time.Time { return now }
	d := Decision{approval: "update_mcp:a"}
	ic.GrantApproval(d)
	now = now.Add(approvalTTL)
	if !ic.ConsumeApproval("update_mcp", "a") {
		t.Error("refused within the time limit")
	}
	ic.GrantApproval(d)
	now = now.Add(5*time.Minute + time.Second)
	if ic.ConsumeApproval("update_mcp", "a") {
		t.Error("an old approval still counts")
	}
}
