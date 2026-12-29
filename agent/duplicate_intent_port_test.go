package agent

import (
	"maps"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestExplicitPorts(t *testing.T) {
	for in, want := range map[string][]int{
		"scan host:8080":                         {8080},
		"GET http://app.example.test:8443/a":     {8443},
		"probe 10.0.0.5:22, then :9000":          {22, 9000},
		"open [::1]:8080":                        {8080},
		"check port 8080.":                       {8080},
		"check ports 80, 443 and 8080":           {80, 443, 8080},
		"banner of 22/tcp and 53/udp":            {22, 53},
		"run at 12:30 and 09:00:15":              nil,
		"since 2024-01-02T12:30":                 nil,
		"exploit v8.0:80 and 1.2.3:45":           nil,
		"reach [::1], fe80::1 and 2001:db8::443": nil,
		"CVE-2026-99477 on host 10.0.0.5":        nil,
		"report 5 findings, version 1.5/tcpdump": nil,
	} {
		if got := slices.Sorted(maps.Keys(explicitPorts(in))); !slices.Equal(got, want) {
			t.Errorf("explicitPorts(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestDuplicateIntentKeepsDifferentPortsApart(t *testing.T) {
	dup := func(existing, summary string) bool {
		n := testIntentNode(1, "running", existing, []int64{7})
		return findDuplicateIntent(summary, []int64{7}, nil, []*db.Node{n}, nil) != nil
	}
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"Fingerprint app.test:8080", "Fingerprint app.test:8443", false},
		{"Check port 8080", "Check port 8443", false},
		{"Check ports 80 and 443", "Check ports 443 and 80", true}, // same ports in another order
		{"Check app.test:8080", "Check app.test:8080", true},
		{"Check app.test", "Check app.test:8080", false}, // as before: the texts differ
		{"Retry at 12:30", "Retry at 13:45", true},
	} {
		if got := dup(tc.a, tc.b); got != tc.want {
			t.Errorf("%q / %q: duplicate = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}

	// The stagnation detector still groups them: its fingerprint did not change.
	done := []*db.Node{}
	for i, s := range []string{"Fingerprint app.test:8080", "Fingerprint app.test:8443", "Fingerprint app.test:9000"} {
		done = append(done, testIntentNode(int64(i+1), "done", s, nil))
	}
	if got := detectStagnation(done, nil); len(got) != 1 {
		t.Fatalf("stagnation entries = %v, want 1", got)
	}
}
