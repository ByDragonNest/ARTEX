package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func bodyHosts(body string) []string {
	var out []string
	for _, h := range scanEmbedded(body).hosts {
		out = append(out, showHost(h))
	}
	return out
}

func TestScanEmbeddedRequests(t *testing.T) {
	chunk := func(parts ...string) string {
		var b strings.Builder
		for _, p := range parts {
			b.WriteString(strings.ToUpper(strconv.FormatInt(int64(len(p)), 16)) + "\r\n" + p + "\r\n")
		}
		return b.String() + "0\r\n\r\n"
	}
	for _, c := range []struct {
		name, body string
		want       []string
	}{
		{"smuggled after the last chunk", "0\r\n\r\nGET /admin HTTP/1.1\r\nHost: evil.com\r\n\r\n", []string{"evil.com"}},
		{"request line glued to other bytes", "aaaGPOST / HTTP/1.1\r\nhost : evil.com\r\n", []string{"evil.com"}},
		{"absolute URI and CONNECT", "GET http://u@Evil.com:8080/x HTTP/1.1\r\n\r\nCONNECT other.com:443 HTTP/1.1\r\n", []string{"u", "evil.com:8080", "other.com:443"}},
		{"every duplicate Host", "GET / HTTP/1.1\r\nHost: app.example.com\r\nHOST: evil.com\r\n", []string{"app.example.com", "evil.com"}},
		{"bare LF, tabs", "GET\t/\tHTTP/1.0\nHost:\tevil.com\n", []string{"evil.com"}},
		{"bare CR", "x\rGET / http/1.1\rHost: evil.com\r", []string{"evil.com"}},
		{"folded header", "GET / HTTP/1.1\r\nHost:\r\n  evil.com\r\n", []string{"evil.com"}},
		{"request line split between chunks", chunk("GET / HT", "TP/1.1\r\nHo", "st: evil.com\r\n\r\n"), []string{"evil.com"}},
		{"Host word without a request line", `{"Host: evil.com": "Host: evil.com"}` + "\nHost: evil.com", nil},
		{"space in the target", "GET http://evil.com/ x HTTP/1.1\r\n\r\nCONNECT other.com:443 x HTTP/1.1\r\n", []string{"evil.com", "other.com:443"}},
		{"both sides of an @", "GET / HTTP/1.1\r\nHost: evil.com@app.example.com\r\n", []string{"evil.com", "app.example.com"}},
		{"@ after the authority", "GET http://evil.com/@app.example.com HTTP/1.1\r\n", []string{"evil.com"}},
		{"@ after a fragment", "GET http://app.example.com#@evil.com/ HTTP/1.1\r\n", []string{"app.example.com", "evil.com"}},
		{"path in a Host header", "GET / HTTP/1.1\r\nHost: app.example.com/@evil.com\r\n", []string{"app.example.com", "evil.com"}},
		{"NUL before Host", "GET / HTTP/1.1\r\n\x00Host: evil.com\r\n", []string{"evil.com"}},
		{"at sign for a path", "GET @evil.com/ HTTP/1.1\r\n", []string{"evil.com"}},
		{"two slashes", "GET //evil.com/ HTTP/1.1\r\n", []string{"evil.com"}},
		{"one slash after the scheme", "GET http:/evil.com/ HTTP/1.1\r\nGET http:\\\\evil.org/ HTTP/1.1\r\n", []string{"evil.com", "evil.org"}},
		{"three slashes after the scheme", "GET http:///evil.com/ HTTP/1.1\r\n", []string{"evil.com"}},
		{"authority without CONNECT", "GET evil.com:443 HTTP/1.1\r\n", []string{"evil.com:443"}},
		{"another version", "GET / HTTP/2.0\r\nHost: evil.com\r\n", []string{"evil.com"}},
		{"asterisk", "OPTIONS * HTTP/1.1\r\n", nil},
		{"URL in the query", "GET /r?u=http://evil.com/ HTTP/1.1\r\n", nil},
		{"request line without a host", "GET /admin HTTP/1.1\r\nX: y\r\n", nil},
	} {
		if got := bodyHosts(c.body); !slices.Equal(got, c.want) {
			t.Errorf("%s: hosts %q, want %q", c.name, got, c.want)
		}
	}
}

// A large body is read in bounded time and, past the cap, counts as unchecked.
func TestScanEmbeddedIsBounded(t *testing.T) {
	start := time.Now()
	for _, c := range []struct {
		body      string
		truncated bool
	}{
		{"GET / HTTP/1.1\n" + strings.Repeat(" Host: a\n", 100000), true},
		{strings.Repeat("a", embeddedMaxBody+1), true},
		{strings.Repeat("x HTTP/1.1 ", 90000), false},
		{strings.Repeat("1\n", embeddedMaxBody/2), false},
	} {
		if got := scanEmbedded(c.body).truncated; got != c.truncated {
			t.Errorf("%.20q...: truncated=%v, want %v", c.body, got, c.truncated)
		}
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("scans took %v", d)
	}
}

func embeddedInput(t *testing.T, url, body string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"url": url, "body": body})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The input is read as the tool reads it: a field the tool ignores changes
// nothing, and an input that cannot be read is refused.
func TestMatchEmbeddedRequestsForeignFields(t *testing.T) {
	i := New(nil)
	i.targets = &fakeStore{}
	const call = `"url":"http://app.example.com/","body":"0\r\n\r\nGET / HTTP/1.1\r\nHost: evil.com\r\n"`
	for _, c := range []struct{ tool, input, action string }{
		{"RawHTTP", `{` + call + `,"single":"x"}`, "ask"},
		{"RawHTTP", `{` + call + `,"requests":0}`, "ask"},
		{"RaceHTTP", `{"single":{` + call + `},"url":1,"body":[]}`, "ask"},
		{"RaceHTTP", `{"requests":[{` + call + `,"single":3}]}`, "ask"},
		{"RawHTTP", `{"url":1,"body":"x"}`, "deny"},
		{"RaceHTTP", `{"requests":{}}`, "deny"},
	} {
		if dec, ok := i.MatchEmbeddedRequests(context.Background(), c.tool, []byte(c.input), false); !ok || dec.Action != c.action {
			t.Errorf("%s %s: action %q, want %q", c.tool, c.input, dec.Action, c.action)
		}
	}
}

// Many hosts in a large body do not multiply the reading of the whole input.
func TestMatchEmbeddedRequestsGatedCost(t *testing.T) {
	i := New(nil)
	i.targets = &fakeStore{}
	body := "GET / HTTP/1.1\r\n"
	for n := range embeddedMaxHosts {
		body += "Host: h" + strconv.Itoa(n) + ".evil.com:81\r\n"
	}
	body += strings.Repeat("a=1&b=2;", 100_000/8)
	start := time.Now()
	i.MatchEmbeddedRequests(context.Background(), "RawHTTP", embeddedInput(t, "http://app.example.com/", body), true)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if dec, _ := i.MatchEmbeddedRequests(ctx, "RawHTTP", embeddedInput(t, "http://app.example.com/", body), true); dec.Action != "deny" {
		t.Errorf("cancelled call: %+v", dec)
	}
}

func TestMatchEmbeddedRequests(t *testing.T) {
	store := &fakeStore{
		rules:  []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.com"}},
		grants: []db.ScopeEgress{{Kind: "domain", Value: "granted.com"}},
	}
	i := New(nil)
	i.targets = store
	second := func(host string) string { return "0\r\n\r\nGET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n" }
	for _, c := range []struct {
		host   string
		gated  bool
		action string
	}{
		{"app.example.com", false, ""},
		{"APP.example.com:443", true, ""},
		{"app.example.com:8443", false, "ask"},
		{"blocked.com", false, "deny"},
		{"blocked.com", true, "deny"},
		{"granted.com", false, ""},
		{"api.granted.com:9000", true, ""},
		{"evil.com", false, "ask"},
		{"evil.com", true, "ask"},
		{"evil.com:8080", true, ""}, // host:port the gate reads in this call
		{"evil.com:8080", false, "ask"},
		{"localhost", true, "ask"},
		{"intranet", false, "ask"},
	} {
		dec, ok := i.MatchEmbeddedRequests(context.Background(), "RawHTTP", embeddedInput(t, "https://app.example.com/", second(c.host)), c.gated)
		if ok != (c.action != "") || dec.Action != c.action {
			t.Errorf("Host %s gated=%v: ok=%v action=%q, want %q (%s)", c.host, c.gated, ok, dec.Action, c.action, dec.Message)
			continue
		}
		if dec.Action == "ask" && (!dec.HumanOnly || dec.TimeoutAction != "deny" || !strings.Contains(dec.Message, "app.example.com")) {
			t.Errorf("Host %s: decision %+v", c.host, dec)
		}
	}
	// An absolute URI a URL rule blocks is refused.
	store.rules = append(store.rules, db.AssetInterceptRule{Enabled: true, Kind: "fuzzy_url", Pattern: "/secret"})
	if dec, _ := i.MatchEmbeddedRequests(context.Background(), "RawHTTP",
		embeddedInput(t, "http://app.example.com/", "GET http://app.example.com/secret HTTP/1.1\r\n"), false); dec.Action != "deny" {
		t.Errorf("URL rule: %+v", dec)
	}
	// RaceHTTP: one decision for single and every request, naming each host.
	race, _ := json.Marshal(map[string]any{"requests": []any{
		map[string]any{"url": "http://app.example.com/", "body": second("one.com")},
		map[string]any{"url": "http://app.example.com/", "body": second("two.com")},
	}})
	dec, ok := i.MatchEmbeddedRequests(context.Background(), "RaceHTTP", race, false)
	if !ok || !strings.Contains(dec.Message, "one.com, two.com") {
		t.Errorf("race: %+v", dec)
	}
	single, _ := json.Marshal(map[string]any{"single": map[string]any{"url": "http://app.example.com/", "body": second("one.com")}, "count": 3})
	if _, ok := i.MatchEmbeddedRequests(context.Background(), "RaceHTTP", single, false); !ok {
		t.Error("single: no decision")
	}
	// Calls without a second request, and other tools, read nothing.
	store.fail = map[string]error{"BlockRules": errors.New("down")}
	for _, input := range [][]byte{embeddedInput(t, "http://app.example.com/", "a=1"), embeddedInput(t, "http://app.example.com/", second("app.example.com"))} {
		if _, ok := i.MatchEmbeddedRequests(context.Background(), "RawHTTP", input, false); ok {
			t.Errorf("%s: a decision", input)
		}
	}
	if _, ok := i.MatchEmbeddedRequests(context.Background(), "WebFetch", embeddedInput(t, "http://a.com/", second("evil.com")), false); ok {
		t.Error("WebFetch: a decision")
	}
	for _, method := range []string{"BlockRules", "EgressGrants"} {
		store.fail = map[string]error{method: errors.New("down")}
		if dec, _ := i.MatchEmbeddedRequests(context.Background(), "RawHTTP", embeddedInput(t, "http://app.example.com/", second("evil.com")), false); dec.Action != "deny" {
			t.Errorf("%s unreadable: %+v, want deny", method, dec)
		}
	}
}
