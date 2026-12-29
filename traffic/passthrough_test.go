package traffic

import (
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http2"
)

func TestHostOnly(t *testing.T) {
	cases := map[string]string{
		"example.com:443": "example.com",
		"example.com":     "example.com",
		"10.0.0.1:8080":   "10.0.0.1",
	}
	for in, want := range cases {
		if got := hostOnly(in); got != want {
			t.Errorf("hostOnly(%q)=%q want %q", in, got, want)
		}
	}
}

// openRecorder is a recorder that is not started.
func openRecorder(t *testing.T) *Traffic {
	t.Helper()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// protocolErr is what a client sees when a target resets an HTTP/2 stream.
var protocolErr = &url.Error{Op: "Get", URL: "https://target.test/", Err: http2.StreamError{StreamID: 1, Code: http2.ErrCodeProtocol}}

func TestPassthroughClass(t *testing.T) {
	for _, err := range []error{
		protocolErr,
		http2.ConnectionError(http2.ErrCodeProtocol),
		errors.New(`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug="x"`),
		errors.New("http2: client connection lost"),
	} {
		if _, ok := passthroughClass(err); !ok {
			t.Errorf("expected an HTTP/2 error: %q", err)
		}
	}
	for _, err := range []error{
		errors.New("malformed HTTP response"),
		errors.New(`net/http: HTTP/1.x transport connection broken: malformed HTTP response "http2: protocol error"`),
		errors.New(`unsupported transfer encoding: "protocol_error http/2"`),
		http2.StreamError{StreamID: 1, Code: http2.ErrCodeProtocol, Cause: errors.New("malformed response from server: missing status pseudo header")},
		http2.StreamError{StreamID: 1, Code: http2.ErrCodeCancel},
		&url.Error{Op: "Get", URL: "https://t.test/http2/protocol_error/malformed/head request", Err: errors.New("EOF")},
		errors.New("dial tcp 1.2.3.4:443: connect: connection refused"),
		errors.New("context deadline exceeded"),
	} {
		if class, ok := passthroughClass(err); ok {
			t.Errorf("expected no passthrough for %q, got %s", err, class)
		}
	}
}

func TestMaybePassthroughFlagsHostOnce(t *testing.T) {
	tr := openRecorder(t)
	f := &mproxy.Flow{Request: &mproxy.Request{URL: &url.URL{Scheme: "https", Host: "target.test:443"}}}

	// Target-caused error → do NOT flag (keep MITM + recording).
	tr.maybePassthrough(f, "target.test", "1", errors.New("connection refused"))
	if tr.tunneling("target.test", "1") {
		t.Fatal("target-caused error must not flag passthrough")
	}

	tr.maybePassthrough(f, "target.test", "1", protocolErr)
	tr.maybePassthrough(f, "target.test", "1", protocolErr)
	// The CONNECT form with port is the same host; another task is not.
	if !tr.tunneling("Target.test:443", "1") {
		t.Fatal("an HTTP/2 error must flag the host, port form included")
	}
	if tr.tunneling("target.test", "2") || tr.tunneling("target.test", "") {
		t.Fatal("a window leaked to another task")
	}
	if ws, err := tr.PassthroughWindows("1", 10); err != nil || len(ws) != 1 || ws[0].ErrorClass != "h2_protocol_error" || ws[0].EndsAt-ws[0].StartedAt != 60 {
		t.Fatalf("windows = %+v, %v; want one of 60 s", ws, err)
	}
}

func TestFingerprintFailureDoesNotMarkHostForPassthrough(t *testing.T) {
	tr := &Traffic{}
	cc := &mproxy.ClientConn{Id: uuid.New()}
	wantErr := errors.New("http2: client connection lost")
	reported := make(chan error, 1)
	tr.routes.Store(cc.Id, &upstreamRoute{bypassRewrites: true, reportOriginFailure: func(err error) { reported <- err }})
	u, _ := url.Parse("https://target.test/")
	f := &mproxy.Flow{
		Id:          uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: cc},
		Request:     &mproxy.Request{Method: http.MethodGet, URL: u, Header: http.Header{}},
	}

	s := &sink{t: tr}
	s.Requestheaders(f)
	tr.connClosed(cc)
	s.RequestError(f, wantErr)
	select {
	case got := <-reported:
		if !errors.Is(got, wantErr) {
			t.Fatalf("reported fingerprint failure = %v, want %v", got, wantErr)
		}
	default:
		t.Fatal("late fingerprint failure was not reported after disconnect")
	}
	if tr.tunneling("target.test", "") {
		t.Fatal("fingerprint origin failure marked the host for shared passthrough")
	}
	if _, ok := tr.fingerprintFlows.Load(keyOf(f)); ok {
		t.Fatal("fingerprint flow marker leaked after RequestError")
	}
}

func TestPassthroughMarkExpires(t *testing.T) {
	tr := &Traffic{}
	key := passKey{host: "expired.example"}
	tr.pass.Store(key, passWindow{until: time.Now().Add(-time.Second)})
	if tr.tunneling(key.host, "") {
		t.Fatal("expired passthrough mark still tunnels")
	}
	if _, ok := tr.pass.Load(key); ok {
		t.Fatal("expired mark was kept")
	}
	tr.pass.Store(key, passWindow{until: time.Now().Add(time.Minute)})
	if !tr.tunneling(key.host, "") {
		t.Fatal("fresh passthrough mark should tunnel")
	}
}
