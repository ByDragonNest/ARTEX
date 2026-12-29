package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// One entry that cannot be read does not lose the others, wherever it sits, and
// never counts as a callback (D-56).
func TestDNSLogUnreadableEntryKeepsTheOthers(t *testing.T) {
	for _, bad := range []string{`SECRET-GARBAGE`, `{"protocol":"dns","raw-request":"SECRET-GARBAGE"}`} {
		for position := range 3 {
			stub, cfg := newEncryptedDNSLogStub(t)
			var svc dnslogService
			alloc, err := svc.CreateWithAttribution(t.Context(), "task:42", cfg, dnslogAttribution{TaskID: 42})
			if err != nil {
				t.Fatal(err)
			}
			uid := strings.SplitN(alloc.Domain, ".", 2)[0]
			queue := func() {
				for i := range 3 {
					if i == position {
						stub.mu.Lock()
						stub.queued[alloc.ID] = append(stub.queued[alloc.ID], json.RawMessage(bad))
						stub.mu.Unlock()
						continue
					}
					stub.enqueue(alloc.ID, map[string]any{"protocol": "dns", "unique-id": uid, "remote-address": "198.51.100.1", "timestamp": i})
				}
			}
			queue()
			events, err := svc.Poll(t.Context(), "task:42", alloc.ID, cfg)
			if err != nil || len(events) != 2 || svc.Unreadable(alloc.ID) != 1 {
				t.Fatalf("manual, bad at %d: %d events, %d unreadable, %v", position, len(events), svc.Unreadable(alloc.ID), err)
			}
			for _, e := range events {
				if strings.Contains(string(e), "SECRET-GARBAGE") {
					t.Fatal("the unreadable entry was delivered")
				}
			}
			queue()
			handle, novel, err := svc.PollBackground(t.Context(), "task:42", alloc.ID, cfg)
			if err != nil || len(novel) == 0 || handle.Unreadable != 2 {
				t.Fatalf("background, bad at %d: %d events, handle %+v, %v", position, len(novel), handle, err)
			}
		}
	}
}

// Another allocation's entry is ignored without a warning; a batch in which
// nothing can be read is still an error.
func TestDNSLogUnreadableBatch(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	var svc dnslogService
	alloc, err := svc.CreateWithAttribution(t.Context(), "task:42", cfg, dnslogAttribution{TaskID: 42})
	if err != nil {
		t.Fatal(err)
	}
	stub.enqueue(alloc.ID, map[string]any{"protocol": "dns", "unique-id": "other-allocation"})
	if events, err := svc.Poll(t.Context(), "task:42", alloc.ID, cfg); err != nil || len(events) != 0 || svc.Unreadable(alloc.ID) != 0 {
		t.Fatalf("foreign entry: %d events, %d unreadable, %v", len(events), svc.Unreadable(alloc.ID), err)
	}
	stub.enqueue(alloc.ID, map[string]any{"protocol": "dns"})
	if _, err := svc.Poll(t.Context(), "task:42", alloc.ID, cfg); err == nil {
		t.Fatal("a batch with nothing readable must fail")
	}
}
