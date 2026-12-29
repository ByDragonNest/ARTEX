package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// The confirmation of a second request in a body does not depend on the
// enabled-tools list, on the gate or on Turbo, is direct or through
// ExecuteExtraTool, and is remembered by nothing.
func TestSecondRequestInBodyAsksAHuman(t *testing.T) {
	g := newGateDB(t)
	guard := NewWithInterceptor(g.ic)
	params := `{"url":"http://app.example.com/","body":"0\r\n\r\nGET / HTTP/1.1\r\nHost: evil.test\r\n\r\n"}`
	if !json.Valid([]byte(params)) {
		t.Fatal("bad fixture")
	}
	plain := intercept.WithTaskContext(context.Background(), g.task, "worker", nil)
	rows := 0
	run := func(name string, ctx context.Context, tool, input string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		block, _ := pre(guard, ctx, tool, input)
		all := g.rows()
		if !block || len(all) != rows+1 {
			t.Fatalf("%s: block=%v rows=%d, want a new confirmation after %d", name, block, len(all), rows)
		}
		rows = len(all)
		var message string
		if err := g.d.QueryRow(`SELECT reason FROM intercept_pending WHERE id=$1`, all[rows-1].id).Scan(&message); err != nil {
			t.Fatal(err)
		}
		if all[rows-1].decidedBy == db.DecidedByTurbo || all[rows-1].status == "allowed" || !strings.Contains(message, "evil.test") {
			t.Fatalf("%s: row %+v", name, all[rows-1])
		}
	}
	if err := g.ic.SetEnabledTools([]string{"Bash"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.d.Exec(`DELETE FROM settings WHERE key='intercept_enabled_tools'`) })
	run("gate off, tool not enabled", plain, "RawHTTP", params)
	run("again: nothing is remembered", plain, "RawHTTP", params)
	run("wrapped", plain, "ExecuteExtraTool", `{"tool_name":"RawHTTP","params":`+params+`}`)
	foreign := strings.TrimSuffix(params, "}")
	run("RawHTTP with a field of RaceHTTP", plain, "RawHTTP", foreign+`,"single":"x"}`)
	run("RawHTTP with another one", plain, "RawHTTP", foreign+`,"requests":0}`)
	run("RaceHTTP with a field of RawHTTP", plain, "RaceHTTP", `{"single":`+params+`,"url":1}`)
	run("gate and Turbo on", g.turboCtx(time.Minute), "RaceHTTP", `{"single":`+params+`,"count":2}`)

	// A body without a second request asks nothing.
	if block, msg := pre(guard, context.Background(), "RawHTTP", `{"url":"http://app.example.com/","body":"Host: evil.test"}`); block {
		t.Fatalf("plain body blocked: %s", strings.TrimSpace(msg))
	}
}
