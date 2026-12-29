package intercept

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMCPFieldsNameTargets(t *testing.T) {
	in := []byte(`{"name":"x","target":"example.com\nfoo.com, *.bar.com","options":{"targets":["a.example.com"],"host":"b.example.com"},"note":"c.example.com","node":["node-1"]}`)
	var got []string
	for _, x := range ExtractTargets("mcp__ScopeSentry__create_scan_task", in) {
		got = append(got, x.String())
	}
	if want := "example.com foo.com bar.com a.example.com b.example.com"; strings.Join(got, " ") != want {
		t.Errorf("targets %q, want %q", strings.Join(got, " "), want)
	}
	// Through the wrapper of deferred tools, and only for MCP tools.
	wantTargets(t, "wrapped", ExtractTargets("ExecuteExtraTool", []byte(`{"tool_name":"mcp__x__y","params":{"domain":"evil.com"}}`)),
		Target{TargetDomain, "evil.com", 0})
	wantTargets(t, "not MCP", ExtractTargets("some_tool", []byte(`{"host":"evil.com"}`)))
	// A duplicated key: both values are read.
	wantTargets(t, "duplicate", ExtractTargets("mcp__x__y", []byte(`{"host":"a.com","host":"b.com"}`)),
		Target{TargetDomain, "a.com", 0}, Target{TargetDomain, "b.com", 0})
}

func TestMatchExternalScan(t *testing.T) {
	i := New(nil)
	i.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "allow all", Enabled: true, MatchTarget: "tool_name", MatchType: "regex", Pattern: ".*", Action: "allow"},
		{ID: 2, Name: "[built-in] External scan", Enabled: true, MatchTarget: "tool_name", MatchType: "regex",
			Pattern: `(?i)^mcp__.+__(?:create_scan_task|create_project)$`, Action: "ask", Message: "Approval needed."},
	})
	for _, name := range []string{"mcp__ScopeSentry__create_scan_task", "mcp__renamed server__Create_Scan_Task", "mcp__scopesentry__create_project"} {
		d, ok := i.MatchExternalScan(name, []byte(`{"targetSource":"general","target":"example.com\nfoo.com"}`))
		if !ok || d.Action != "ask" || !d.HumanOnly {
			t.Fatalf("%s: %+v %v", name, d, ok)
		}
		for _, want := range []string{"example.com, foo.com", "ScopeSentry's nodes", "opens ARTEX's own network"} {
			if !strings.Contains(d.Message, want) {
				t.Errorf("%s: card misses %q: %s", name, want, d.Message)
			}
		}
		if strings.Contains(d.Message, "does not know them") {
			t.Errorf("direct targets reported unknown: %s", d.Message)
		}
	}
	for _, in := range []string{`{"targetSource":"project","project":["id"]}`, `{"search":"task==\"a\""}`, `{"targetIds":["1"]}`} {
		if d, _ := i.MatchExternalScan("mcp__s__create_scan_task", []byte(in)); !strings.Contains(d.Message, "ARTEX does not know them") {
			t.Errorf("%s: %s", in, d.Message)
		}
	}
	for _, name := range []string{"mcp__s__list_assets", "create_scan_task", "mcp__s__create_scan_template", "mcp__s__add_asset_tag"} {
		if _, ok := i.MatchExternalScan(name, []byte(`{}`)); ok {
			t.Errorf("%s: decided", name)
		}
	}
}
