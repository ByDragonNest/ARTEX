package guard

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// wireCalls are one RawHTTP and one RaceHTTP call, made directly and through
// ExecuteExtraTool.
var wireCalls = []struct{ tool, input string }{
	{"RawHTTP", `{"url":"http://app.example.com/"}`},
	{"RaceHTTP", `{"single":{"url":"http://app.example.com/"},"count":2}`},
	{"ExecuteExtraTool", `{"tool_name":"RawHTTP","params":{"url":"http://app.example.com/"}}`},
}

// A deny rule reaches the raw HTTP tools under the default interception scope.
func TestDenyRuleBlocksRawHTTPTools(t *testing.T) {
	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "no raw", Enabled: true, MatchTarget: "tool_name",
		MatchType: "regex", Pattern: `^(RawHTTP|RaceHTTP)$`, Action: "deny",
	}})
	g := NewWithInterceptor(ic)
	for _, c := range wireCalls {
		if block, _, _ := g.Hooks().PreToolUse(context.Background(), c.tool, []byte(c.input)); !block {
			t.Errorf("%s %s: not blocked", c.tool, c.input)
		}
	}
}
