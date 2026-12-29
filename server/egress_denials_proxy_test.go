package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// The global proxy's own address refused as a target says nothing about scope.
func TestEgressDenialsIgnoreTheGlobalProxy(t *testing.T) {
	got := egressDenials([]sandbox.EgressLogEntry{
		{TS: "1", Host: "a.example", Decision: "deny"},
		{TS: "2", Host: "a.example", Decision: sandbox.EgressDecisionDenyProxy},
		{TS: "3", Host: "proxy.example", Decision: sandbox.EgressDecisionDenyProxy},
	}, nil)
	if len(got) != 1 || got[0].Host != "a.example" || got[0].LastDeny != "1" {
		t.Fatalf("denials = %+v", got)
	}
}

func TestEgressTailListsEachConnectionOnce(t *testing.T) {
	dir := t.TempDir()
	audit := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(audit, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(audit, "egress.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, e := range []struct{ host, protocol, decision string }{
		{"a", "socks5", "open"}, {"b", "capture-http", "open"}, {"a", "socks5", "open"}, {"a", "socks5", "allow"},
		{"b", "capture-http", "error"}, {"c", "https-connect", "open"}, {"c", "https-connect", "error"},
	} {
		_ = enc.Encode(sandbox.EgressLogEntry{Host: e.host, Port: 443, Protocol: e.protocol, Decision: e.decision})
	}
	_ = f.Close()
	_, _, _, entries, _ := tailEgressLog(dir, "7")
	var got []string
	for _, e := range entries {
		got = append(got, e.Host+" "+e.Decision)
	}
	want := []string{"a open", "a allow", "b error", "c open", "c error"}
	if len(got) != len(want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entries = %v, want %v", got, want)
		}
	}
}
