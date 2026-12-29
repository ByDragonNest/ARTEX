package server

import (
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// A connection that was cut keeps its "open" record; it must not take the end
// of a later one.
func TestDropFinishedOpensKeepsTheCutConnection(t *testing.T) {
	row := func(decision string, bytes int64) sandbox.EgressLogEntry {
		return sandbox.EgressLogEntry{Host: "a.example", Port: 443, ResolvedIP: "192.0.2.1", Protocol: "http", Decision: decision, Bytes: bytes}
	}
	got := dropFinishedOpens([]sandbox.EgressLogEntry{row("open", 1), row("open", 2), row("allow", 3), row("open", 4), row("allow", 5)})
	if len(got) != 3 || got[0].Bytes != 1 || got[1].Bytes != 3 || got[2].Bytes != 5 {
		t.Fatalf("rows = %+v", got)
	}
}
