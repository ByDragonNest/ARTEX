package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/artex/llmrec"
)

// OpenRouter answers 402 with error.metadata.reason "in_flight_budget_exhausted"
// when the requests already in flight reserve the whole balance. It clears when
// they settle, so the same request is sent again after a pause.
const (
	inFlightReason       = "in_flight_budget_exhausted"
	inFlightMaxWaits     = 3
	inFlightMaxTotal     = 5 * time.Minute
	inFlightMinDelay     = 5 * time.Second
	inFlightMaxDelay     = 120 * time.Second
	inFlightDefaultDelay = 30 * time.Second
	inFlightBodyLimit    = 64 << 10
)

// Replaced by tests, which must not sleep.
var (
	inFlightSleep = func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	inFlightJitter = func() time.Duration { return rand.N(3 * time.Second) }
)

// roundTripWaiting sends req and, while the answer is the in-flight 402 and
// waiting is allowed, sends it again. Every other answer is returned as is.
func roundTripWaiting(base http.RoundTripper, req *http.Request, capt *llmrec.Capture) (*http.Response, error) {
	ctx := req.Context()
	out := req
	var total time.Duration
	for waits := 0; ; waits++ {
		resp, err := base.RoundTrip(out)
		if err != nil || resp == nil {
			return resp, err
		}
		// Tee rather than read: a 200 is an SSE stream that must keep streaming.
		// Reads below go through this wrapper, so they land in the capture.
		resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)
		if resp.StatusCode != http.StatusPaymentRequired {
			return resp, nil
		}
		delay, ok := inFlightDelay(resp)
		if !ok || waits >= inFlightMaxWaits || req.GetBody == nil || llmpolicy.HasFallback(ctx) {
			return resp, nil
		}
		delay += inFlightJitter()
		if total+delay > inFlightMaxTotal || outlives(ctx, delay) || llmpolicy.WaitStopped(ctx) || !llmpolicy.TakeWait(ctx) {
			return resp, nil
		}
		body, err := req.GetBody()
		if err != nil {
			return resp, nil
		}
		_ = resp.Body.Close() // already buffered by inFlightDelay
		slog.Warn("[llm] provider has too many requests in flight, waiting before retry",
			"wait", delay.Round(time.Second), "attempt", waits+1, "task", llmrec.TaskIDFrom(ctx), "host", req.URL.Host)
		llmpolicy.NotifyWait(ctx, delay)
		for left := delay; left > 0; left -= time.Second {
			if err := inFlightSleep(ctx, min(left, time.Second)); err != nil {
				_ = body.Close()
				return nil, err
			}
			if llmpolicy.WaitStopped(ctx) {
				_ = body.Close()
				return resp, nil
			}
		}
		total += delay
		out = req.Clone(ctx)
		out.Body = body
	}
}

// outlives reports whether a wait of d would end after the call's deadline or
// after the task's. The final round runs past the task deadline by design.
func outlives(ctx context.Context, d time.Duration) bool {
	if dl, ok := ctx.Deadline(); ok && d >= time.Until(dl) {
		return true
	}
	tc := taskClockFrom(ctx)
	return !tc.Final && tc.DeadlineUnix > 0 && d >= time.Until(time.Unix(tc.DeadlineUnix, 0))
}

// inFlightDelay reads a 402 body, leaving resp.Body whole for later readers,
// and reports how long to wait when it is the in-flight refusal.
func inFlightDelay(resp *http.Response) (time.Duration, bool) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, inFlightBodyLimit+1))
	if err != nil || len(raw) > inFlightBodyLimit {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
		return 0, false
	}
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))

	// Maps, not structs: struct decoding would match field names in any case.
	var top, apiErr, meta, headers map[string]json.RawMessage
	var reason string
	if json.Unmarshal(raw, &top) != nil || json.Unmarshal(top["error"], &apiErr) != nil ||
		json.Unmarshal(apiErr["metadata"], &meta) != nil || json.Unmarshal(meta["reason"], &reason) != nil ||
		reason != inFlightReason {
		return 0, false
	}
	after := resp.Header.Get("Retry-After")
	if after == "" && json.Unmarshal(meta["headers"], &headers) == nil {
		for name, value := range headers {
			if strings.EqualFold(name, "Retry-After") {
				after = strings.Trim(string(value), `"`)
			}
		}
	}
	return retryAfterDelay(after), true
}

func retryAfterDelay(v string) time.Duration {
	v = strings.TrimSpace(v)
	d := inFlightDefaultDelay
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		d = time.Duration(min(n, int(inFlightMaxDelay/time.Second))) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		d = time.Until(at)
	}
	return min(max(d, inFlightMinDelay), inFlightMaxDelay)
}
