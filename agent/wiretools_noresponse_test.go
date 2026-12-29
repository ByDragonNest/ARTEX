package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

// silentTarget reads everything and never answers.
func silentTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	return "http://" + ln.Addr().String() + "/"
}

// A request that left and got no answer is recorded, and proves nothing.
func TestWireToolsRecordUnansweredRequest(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	target := silentTarget(t)
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, tr)
	ts := NewToolSet(nil, "worker")

	res := callWire(t, ctx, ts.rawHTTPTool(), map[string]any{"url": target, "timeout_ms": 200})
	var out struct {
		ID    string `json:"exchange_id"`
		Note  string `json:"note"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("%v: %s", err, res.Flatten())
	}
	if !res.IsError || out.ID == "" || out.Note != noResponseNote || !strings.HasPrefix(out.Error, "sent, no response") {
		t.Fatalf("result: %s", res.Flatten())
	}
	race := callWire(t, ctx, ts.raceHTTPTool(), map[string]any{"single": map[string]any{"url": target, "timeout_ms": 200}})
	var summary struct {
		IDs []string `json:"exchange_ids"`
	}
	if err := json.Unmarshal([]byte(race.Flatten()), &summary); err != nil {
		t.Fatalf("%v: %s", err, race.Flatten())
	}
	if !race.IsError || len(summary.IDs) != 2 {
		t.Fatalf("race result: %s", race.Flatten())
	}
	for _, id := range append(summary.IDs, out.ID) {
		owner, complete, found, err := tr.ExchangeOwner(context.Background(), id)
		if err != nil || !found || complete || owner != "" {
			t.Errorf("%s: owner=%q complete=%v found=%v err=%v", id, owner, complete, found, err)
		}
		// What record_coverage and the proof of a finding ask.
		if ok, err := tr.ExchangeExistsForTask(context.Background(), 7, id); ok || err != nil {
			t.Errorf("%s accepted as task coverage evidence: %v %v", id, ok, err)
		}
		if ok, err := tr.ExchangeOwnedBy(context.Background(), id, []string{"7"}); ok || err != nil {
			t.Errorf("%s accepted as finding proof: %v %v", id, ok, err)
		}
	}
}

// Nothing left, nothing recorded: a connection that was never opened.
func TestWireToolsRecordNothingWithoutASend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := "http://" + ln.Addr().String() + "/"
	ln.Close()
	rec := &fakeWireRecorder{}
	ctx := wireTestContext("7", []string{"127.0.0.1/32"}, rec)
	ts := NewToolSet(nil, "worker")
	for _, res := range []string{
		callWire(t, ctx, ts.rawHTTPTool(), map[string]any{"url": target}).Flatten(),
		callWire(t, ctx, ts.raceHTTPTool(), map[string]any{"single": map[string]any{"url": target}}).Flatten(),
	} {
		if strings.Contains(res, "sent, no response") {
			t.Errorf("result claims a send: %s", res)
		}
	}
	if len(rec.exchanges) != 0 {
		t.Fatalf("recorded %+v", rec.exchanges)
	}
}
