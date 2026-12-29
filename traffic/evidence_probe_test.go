package traffic

import (
	"net/http"
	"net/url"
	"testing"
)

// ProbeResponse answers only when the task's exchanges for the probed URL,
// recorded after the mark, are as many as the requests and answered alike.
func TestProbeResponseNeverGuesses(t *testing.T) {
	tr, _ := openTraffic(t)
	record := func(taskID, rawURL, body string) {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		tr.recordViews(requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{}},
			responseView{status: 200, header: http.Header{}, body: []byte(body)}, nil, taskID, 0)
	}
	mark := func() int64 {
		m, err := tr.ProbeMark()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	found := func(taskID int64, rawURL string, after int64) bool {
		_, _, _, inputs, err := tr.ProbeResponse(taskID, rawURL, 1, after)
		if err != nil {
			t.Fatal(err)
		}
		return inputs != nil
	}
	const probed = "https://app.example/a?id=1&v=2"

	record("7", probed, "old")
	after := mark()
	if found(7, probed, after) {
		t.Fatal("an exchange recorded before the mark was returned")
	}
	record("8", probed, "other task")
	record("", probed, "unattributed")
	record("7", "https://app.example/a?id=2&v=2", "other parameters")
	record("7", "http://app.example/a?id=1&v=2", "other scheme")
	record("7", "https://app.example:8443/a?id=1&v=2", "other port")
	if found(7, probed, after) {
		t.Fatal("another request's exchange was returned")
	}
	record("7", "https://APP.example:443/a?id=1&v=2", "mine")
	status, length, hash, inputs, err := tr.ProbeResponse(7, probed, 1, after)
	if err != nil || len(inputs) != 1 || status != 200 || length != 4 || len(hash) != 64 {
		t.Fatalf("ProbeResponse = %d %d %q %v %v", status, length, hash, inputs, err)
	}
	if found(0, probed, after) {
		t.Fatal("an unknown task matched")
	}
	record("7", probed, "again")
	if found(7, probed, after) {
		t.Fatal("two exchanges for one request are ambiguous")
	}
	both := func() bool {
		_, _, _, inputs, err := tr.ProbeResponse(7, probed, 2, after)
		if err != nil {
			t.Fatal(err)
		}
		return inputs != nil
	}
	if both() {
		t.Fatal("two different answers were reported as one")
	}
	after = mark()
	record("7", probed, "same")
	record("7", probed, "same")
	if !both() {
		t.Fatal("two identical answers to two requests were not reported")
	}
}

// Requests that differ only in what changes on its own share one fingerprint.
func TestProbeResponseRequestFingerprint(t *testing.T) {
	tr, _ := openTraffic(t)
	u, err := url.Parse("https://app.example/upload")
	if err != nil {
		t.Fatal(err)
	}
	send := func(boundary, field, peer, date string) string {
		mark, err := tr.ProbeMark()
		if err != nil {
			t.Fatal(err)
		}
		header := http.Header{
			"Content-Type": {"multipart/form-data; boundary=" + boundary},
			"User-Agent":   {"curl/8"}, "Accept": {"*/*"}, "X-Peer": {peer}, "Date": {date},
		}
		body := "--" + boundary + "\r\n\r\n" + field + "\r\n--" + boundary + "--\r\n"
		tr.recordViews(requestView{method: "POST", url: u, proto: "HTTP/1.1", header: header, body: []byte(body)},
			responseView{status: 200, header: http.Header{}, body: []byte("ok")}, nil, "7", 0)
		_, _, _, inputs, err := tr.ProbeResponse(7, u.String(), 1, mark)
		if err != nil || len(inputs) != 1 {
			t.Fatalf("ProbeResponse: %v %v", inputs, err)
		}
		return inputs[0]
	}
	first := send("aaaa1111", "id=1", "a", "Mon")
	// Header lines are recorded in map order: several sends cover it.
	for range 8 {
		if got := send("bbbb2222", "id=1", "a", "Tue"); got != first {
			t.Fatal("the same request got another fingerprint")
		}
	}
	if send("aaaa1111", "id=2", "a", "Mon") == first {
		t.Fatal("another body got the same fingerprint")
	}
	if send("aaaa1111", "id=1", "b", "Mon") == first {
		t.Fatal("another header got the same fingerprint")
	}
}
