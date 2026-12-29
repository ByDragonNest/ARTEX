package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

const inFlightBody = `{"error":{"message":"This request would exceed your available credits given your current in-flight requests. Retry after in-flight requests settle, or add credits.","code":402,"metadata":{"reason":"in_flight_budget_exhausted","limit_source":"openrouter_in_flight_budget","headers":{"Retry-After":"120"},"provider_name":null}},"user_id":"user_xxx"}`

// stubInFlightSleep records the requested waits instead of sleeping.
func stubInFlightSleep(t *testing.T, during func()) *time.Duration {
	t.Helper()
	sleep, jitter := inFlightSleep, inFlightJitter
	t.Cleanup(func() { inFlightSleep, inFlightJitter = sleep, jitter })
	var slept time.Duration
	inFlightSleep = func(ctx context.Context, d time.Duration) error {
		slept += d
		if during != nil {
			during()
		}
		return ctx.Err()
	}
	inFlightJitter = func() time.Duration { return 0 }
	return &slept
}

type scriptedAnswer struct {
	status     int
	body       string
	retryAfter string
}

// scripted answers in order, repeating the last one, and records request bodies.
func scripted(sent *[]string, answers ...scriptedAnswer) http.RoundTripper {
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		var body []byte
		if req.Body != nil {
			body, _ = io.ReadAll(req.Body)
		}
		a := answers[min(len(*sent), len(answers)-1)]
		*sent = append(*sent, string(body))
		h := http.Header{}
		if a.retryAfter != "" {
			h.Set("Retry-After", a.retryAfter)
		}
		return &http.Response{StatusCode: a.status, Header: h, Body: io.NopCloser(strings.NewReader(a.body))}, nil
	})
}

func inFlightRoundTrip(t *testing.T, ctx context.Context, base http.RoundTripper) (int, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.invalid/v1", strings.NewReader(`{"q":1}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := quotaAwareTransport{base: base}.RoundTrip(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body), nil
}

func TestInFlight402WaitsAndResendsTheSameRequest(t *testing.T) {
	slept := stubInFlightSleep(t, nil)
	var sent []string
	var noticed []time.Duration
	ctx, capt := llmrec.NewCapture(context.Background())
	ctx = llmpolicy.WithWaitNotice(ctx, func(d time.Duration) { noticed = append(noticed, d) })
	status, body, err := inFlightRoundTrip(t, ctx, scripted(&sent, scriptedAnswer{status: 402, body: inFlightBody}, scriptedAnswer{status: 200, body: "ok"}))
	if err != nil || status != 200 || body != "ok" {
		t.Fatalf("status=%d body=%q err=%v", status, body, err)
	}
	if len(sent) != 2 || sent[0] != `{"q":1}` || sent[1] != sent[0] {
		t.Fatalf("sent = %q", sent)
	}
	if *slept != 120*time.Second || len(noticed) != 1 {
		t.Fatalf("slept=%v noticed=%v", *slept, noticed)
	}
	attempts := capt.Attempts()
	if len(attempts) != 2 || attempts[0].Status != 402 || attempts[0].Body != inFlightBody || attempts[1].Body != "ok" || capt.RawRequest() != `{"q":1}` {
		t.Fatalf("capture = %+v", attempts)
	}
}

func TestInFlightRetryAfter(t *testing.T) {
	noHeaders := `{"error":{"metadata":{"reason":"in_flight_budget_exhausted"}}}`
	for _, tc := range []struct {
		header, body string
		want         time.Duration
	}{
		{"45", inFlightBody, 45 * time.Second},
		{"", inFlightBody, 120 * time.Second},
		{"", noHeaders, 30 * time.Second},
		{"soon", noHeaders, 30 * time.Second},
		{"-4", noHeaders, 30 * time.Second},
		{"1", noHeaders, 5 * time.Second},
		{"999999999999", noHeaders, 120 * time.Second},
		{"Mon, 02 Jan 2006 15:04:05 GMT", noHeaders, 5 * time.Second},
	} {
		slept := stubInFlightSleep(t, nil)
		var sent []string
		inFlightRoundTrip(t, context.Background(), scripted(&sent, scriptedAnswer{402, tc.body, tc.header}, scriptedAnswer{status: 200}))
		if *slept != tc.want {
			t.Errorf("Retry-After %q: slept %v, want %v", tc.header, *slept, tc.want)
		}
	}
}

func TestInFlightOnlyExactRefusalWaits(t *testing.T) {
	slept := stubInFlightSleep(t, nil)
	large := `{"error":{"metadata":{"reason":"in_flight_budget_exhausted"}},"pad":"` + strings.Repeat("x", inFlightBodyLimit) + `"}`
	for _, tc := range []struct {
		name         string
		status, want int
		body         string
	}{
		{"out of credit", 402, 402, `{"error":{"code":402,"message":"Insufficient credits"}}`},
		{"reason in free text", 402, 402, `{"error":{"message":"in_flight_budget_exhausted"}}`},
		{"other field case", 402, 402, `{"Error":{"Metadata":{"Reason":"in_flight_budget_exhausted"}}}`},
		{"not json", 402, 402, `in_flight_budget_exhausted`},
		{"over the read limit", 402, 402, large},
		{"unauthorized", 401, 401, inFlightBody},
		{"forbidden", 403, 403, inFlightBody},
		{"429 rewritten to 402", 429, 402, `{"code":"insufficient_quota","error":{"metadata":{"reason":"in_flight_budget_exhausted"}}}`},
	} {
		var sent []string
		status, body, err := inFlightRoundTrip(t, context.Background(), scripted(&sent, scriptedAnswer{status: tc.status, body: tc.body}))
		if err != nil || status != tc.want || body != tc.body || len(sent) != 1 {
			t.Errorf("%s: status=%d calls=%d body kept=%t err=%v", tc.name, status, len(sent), body == tc.body, err)
		}
	}
	if *slept != 0 {
		t.Fatalf("slept %v", *slept)
	}
}

func TestInFlightLimits(t *testing.T) {
	bg := context.Background()
	deadline, cancel := context.WithDeadline(bg, time.Now().Add(time.Minute))
	defer cancel()
	for _, tc := range []struct {
		name       string
		ctx        context.Context
		retryAfter string
		calls      int
	}{
		{"three waits", bg, "10", 4},
		{"five minutes in all", bg, "120", 3},
		{"a fallback profile", llmpolicy.WithFallback(bg), "10", 1},
		{"past the call deadline", deadline, "90", 1},
		{"past the task deadline", WithTaskClock(bg, TaskClock{DeadlineUnix: time.Now().Unix() + 60}), "90", 1},
		{"final round ignores the passed deadline", WithTaskClock(bg, TaskClock{DeadlineUnix: 1, Final: true}), "10", 4},
		{"no wait allowed", llmpolicy.WithWaitLimit(bg, 0, nil), "10", 1},
		{"one wait allowed", llmpolicy.WithWaitLimit(bg, 1, nil), "10", 2},
		{"already paused", llmpolicy.WithWaitLimit(bg, 1, func() bool { return true }), "10", 1},
	} {
		stubInFlightSleep(t, nil)
		var sent []string
		status, body, err := inFlightRoundTrip(t, tc.ctx, scripted(&sent, scriptedAnswer{402, inFlightBody, tc.retryAfter}))
		if err != nil || status != 402 || body != inFlightBody || len(sent) != tc.calls {
			t.Errorf("%s: status=%d calls=%d want %d, err=%v", tc.name, status, len(sent), tc.calls, err)
		}
	}
}

func TestInFlightWaitIsInterruptible(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	slept := stubInFlightSleep(t, cancel)
	var sent []string
	_, _, err := inFlightRoundTrip(t, ctx, scripted(&sent, scriptedAnswer{status: 402, body: inFlightBody}))
	if !errors.Is(err, context.Canceled) || len(sent) != 1 || *slept != time.Second {
		t.Fatalf("cancel: err=%v calls=%d slept=%v", err, len(sent), *slept)
	}

	var paused atomic.Bool
	slept = stubInFlightSleep(t, func() { paused.Store(true) })
	sent = nil
	status, body, err := inFlightRoundTrip(t, llmpolicy.WithWaitLimit(context.Background(), 1, paused.Load),
		scripted(&sent, scriptedAnswer{status: 402, body: inFlightBody}))
	if err != nil || status != 402 || body != inFlightBody || len(sent) != 1 || *slept != time.Second {
		t.Fatalf("pause: status=%d err=%v calls=%d slept=%v", status, err, len(sent), *slept)
	}
}

func TestInFlightWithoutGetBodyDoesNotWait(t *testing.T) {
	stubInFlightSleep(t, nil)
	var sent []string
	req, _ := http.NewRequest(http.MethodPost, "https://example.invalid", io.NopCloser(strings.NewReader("x")))
	resp, err := quotaAwareTransport{base: scripted(&sent, scriptedAnswer{status: 402, body: inFlightBody})}.RoundTrip(req)
	if err != nil || resp.StatusCode != 402 || len(sent) != 1 {
		t.Fatalf("resp=%v err=%v calls=%d", resp, err, len(sent))
	}
}

// The real provider adapter behind a one-member pool: the call completes after
// the wait and the profile breaker never sees the refusal.
func TestInFlightProviderCallCompletes(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusPaymentRequired)
			io.WriteString(w, inFlightBody)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	}))
	defer server.Close()
	health := llmpool.NewRegistry(nil, nil)
	stubInFlightSleep(t, func() {
		if st := health.Get(1); st.Fails != 0 || st.Open() {
			t.Errorf("breaker touched during the wait: %+v", st)
		}
	})
	prov, err := (Config{Format: llm.FormatOpenAI, BaseURL: server.URL + "/v1", Model: "m", APIKey: "k"}).NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	pool := llmpool.New([]*llmpool.Member{{ID: 1, Name: "only", Prov: prov}}, health)
	if _, _, _, err := pool.Complete(context.Background(), llm.CompletionRequest{}); err != nil || calls.Load() != 2 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}

func TestInFlightConnectionTestReportsThe402(t *testing.T) {
	slept := stubInFlightSleep(t, nil)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		io.WriteString(w, inFlightBody)
	}))
	defer server.Close()
	_, _, err := TestConnection(context.Background(), Config{Format: llm.FormatOpenAI, BaseURL: server.URL + "/v1", Model: "m", APIKey: "k"})
	if err == nil || !strings.Contains(err.Error(), "402") || *slept != 0 {
		t.Fatalf("err=%v slept=%v", err, *slept)
	}
}
