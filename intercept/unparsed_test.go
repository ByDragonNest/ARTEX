package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func argvTestRule(id int64, action string, priority int, timeoutAction string) db.InterceptRule {
	return db.InterceptRule{ID: id, Name: action + " nmap", Enabled: true, Priority: priority, MatchTarget: "tool_input",
		MatchType: "argv", Pattern: `["nmap"]`, Action: action, TimeoutEnabled: true, TimeoutSeconds: 30, TimeoutAction: timeoutAction}
}

func textTestRule(id int64, action string, priority int) db.InterceptRule {
	return db.InterceptRule{ID: id, Name: action + " text", Enabled: true, Priority: priority, MatchTarget: "tool_input",
		MatchType: "string", Pattern: "nmap", Action: action, TimeoutEnabled: true, TimeoutSeconds: 30, TimeoutAction: "allow"}
}

// Bash runs the lines before the one it cannot read, so a command that does
// not parse may match a deny or ask argv rule.
func TestArgvUnparsableCommandAsks(t *testing.T) {
	match := func(cmd string, rules ...db.InterceptRule) (Decision, bool) {
		ic := New(nil)
		ic.SetRulesForTest(rules)
		return ic.Match("Bash", bashInput(cmd))
	}
	for _, cmd := range []string{"nmap x\n)", `bash -c "if then"`, `eval "((("`, `trap 'if' EXIT`} {
		dec, ok := match(cmd, argvTestRule(1, "deny", 100, "allow"))
		if !ok || dec.Action != "ask" || dec.TimeoutAction != "deny" || !dec.HumanOnly {
			t.Errorf("deny rule on %q: got (%+v, %v), want a human-only ask timing out to deny", cmd, dec, ok)
		}
		if want := "intercept rule [deny nmap] may match this command: the command, or a command line inside it, cannot be parsed, manual approval required"; dec.Message != want {
			t.Errorf("deny rule on %q: message %q", cmd, dec.Message)
		}
		dec, ok = match(cmd, argvTestRule(2, "ask", 100, "allow"))
		if !ok || dec.Action != "ask" || dec.TimeoutAction != "allow" || dec.HumanOnly {
			t.Errorf("ask rule on %q: got (%+v, %v), want its own timeout policy", cmd, dec, ok)
		}
	}

	// An allow rule never meets a command that does not parse. whois and not
	// nmap: the always-allow denylist would refuse nmap whatever the command.
	allow := argvTestRule(3, "allow", 100, "allow")
	allow.Pattern = `["whois"]`
	if dec, ok := match("whois x", allow); !ok || dec.Action != "allow" {
		t.Errorf("allow rule on a parsable command: got (%+v, %v), want allow", dec, ok)
	}
	if dec, ok := match("whois x\n)", allow); ok {
		t.Errorf("allow rule on an unparsable command: got %+v, want no match", dec)
	}

	// An ask that comes first, textual or argv, keeps the deny rule's policy
	// on timeout, whether the deny rule matches or only may match.
	for name, ask := range map[string]db.InterceptRule{
		"textual ask": textTestRule(4, "ask", 200),
		"argv ask":    argvTestRule(4, "ask", 200, "allow"),
	} {
		for _, cmd := range []string{"nmap x", "nmap x\n)"} {
			dec, ok := match(cmd, ask, argvTestRule(1, "deny", 100, "deny"))
			if !ok || dec.Action != "ask" || dec.RuleID != 4 || !dec.HumanOnly || dec.TimeoutAction != "deny" {
				t.Errorf("%s over a deny rule on %q: got (%+v, %v)", name, cmd, dec, ok)
			}
		}
	}

	dec, ok := match("nmap x\n)", argvTestRule(1, "deny", 200, "deny"), textTestRule(5, "deny", 100))
	if !ok || dec.Action != "deny" || dec.RuleID != 5 {
		t.Errorf("unparsable and a textual deny rule: got (%+v, %v), want that deny", dec, ok)
	}
	if dec, ok := match("curl x\n)", textTestRule(5, "deny", 100)); ok {
		t.Errorf("unparsable with no argv rule: got %+v, want no match", dec)
	}
}

// Only a Bash call with a command may match: an argv rule must not ask for
// other tools, nor refuse the persistence tools.
func TestArgvUnparsableIsBashOnly(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{argvTestRule(1, "deny", 100, "deny")})
	for _, c := range []struct{ tool, input string }{
		{"Write", `{"file_path":"/tmp/x","content":")"}`},
		{"WebFetch", `{"url":"https://h.lab/"}`},
		{"shell_open", `{"command":")"}`},
		{"create_mcp", `{"command":")"}`},
		{"Bash", `{}`},
		{"Bash", `not json`},
		{"Bash", `{"command":""}`},
		{"Bash", `{"command":"  "}`},
	} {
		if dec, ok := ic.Match(c.tool, []byte(c.input)); ok {
			t.Errorf("%s %s: got %+v, want no match", c.tool, c.input, dec)
		}
	}
	if dec, ok := ic.MatchPersistence("create_mcp", []byte(`{"command":")"}`)); ok {
		t.Errorf("MatchPersistence: got %+v, want no match", dec)
	}
}
