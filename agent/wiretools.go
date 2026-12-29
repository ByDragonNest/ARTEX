package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// WireRecorder stores a raw HTTP exchange in the task traffic store.
type WireRecorder interface {
	RecordWireExchange(traffic.WireExchange) (string, error)
}

// withWireTools adds RawHTTP and RaceHTTP to an agent's tool list when they can
// work: a task traffic recorder is attached to the run and the run carries a
// sandbox egress policy, without which every call is refused. Like WebFetch
// they are execution tools, not domain tools, so they are assembled per run
// instead of living in the domain tool catalog.
func withWireTools(ctx context.Context, tsx *ToolSet, tools []actool.CoreTool) []actool.CoreTool {
	if !wireToolsUsable(ctx) {
		return tools
	}
	return append(tools, tsx.rawHTTPTool(), tsx.raceHTTPTool())
}

// wireToolsUsable reports whether a raw HTTP tool of this run could send and
// record anything.
func wireToolsUsable(ctx context.Context) bool {
	_, sandboxed := SandboxRunInfoFromContext(ctx)
	return sandboxed && WireRecorderFrom(ctx) != nil
}

type wireRecorderKey struct{}
type wireRuntimeKey struct{}

// WireRuntime resolves the live recorder and global proxy for wire-enabled runs.
// Returning nil from Recorder revokes wire tools when capture is switched off.
type WireRuntime interface {
	Recorder() WireRecorder
}

// WithWireRuntime attaches a live runtime resolver to ctx.
func WithWireRuntime(ctx context.Context, rt WireRuntime) context.Context {
	return context.WithValue(ctx, wireRuntimeKey{}, rt)
}

func wireRuntimeFrom(ctx context.Context) WireRuntime {
	rt, _ := ctx.Value(wireRuntimeKey{}).(WireRuntime)
	return rt
}

// WithWireRecorder attaches the task traffic store to a run context.
func WithWireRecorder(ctx context.Context, r WireRecorder) context.Context {
	return context.WithValue(ctx, wireRecorderKey{}, r)
}

// WireRecorderFrom returns the traffic recorder attached to ctx, if any.
func WireRecorderFrom(ctx context.Context) WireRecorder {
	if rt := wireRuntimeFrom(ctx); rt != nil {
		return rt.Recorder()
	}
	r, _ := ctx.Value(wireRecorderKey{}).(WireRecorder)
	return r
}

type rawHTTPInput struct {
	Method        string        `json:"method"`
	URL           string        `json:"url"`
	Headers       []wire.Header `json:"headers"`
	Body          string        `json:"body"`
	TLSServerName string        `json:"tls_server_name"`
	TimeoutMS     int           `json:"timeout_ms"`
}

func (in rawHTTPInput) toRequest() wire.RawHTTPRequest {
	return wire.RawHTTPRequest{
		Method: in.Method, URL: in.URL, Headers: in.Headers, Body: []byte(in.Body),
		TLSServerName: in.TLSServerName, TimeoutMS: in.TimeoutMS,
	}
}

type raceHTTPInput struct {
	Requests []rawHTTPInput `json:"requests"`
	Single   *rawHTTPInput  `json:"single"`
	Count    int            `json:"count"`
	Mode     string         `json:"mode"`
}

func rawHTTPInputSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"method": map[string]any{"type": "string", "description": "HTTP method (default GET)"},
			"url":    map[string]any{"type": "string", "description": "absolute http:// or https:// URL"},
			"headers": map[string]any{
				"type":        "array",
				"description": "ordered raw header lines; casing, order and duplicates are preserved",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"name":  map[string]any{"type": "string"},
						"value": map[string]any{"type": "string"},
					},
					"required": []any{"name", "value"},
				},
			},
			"body":            map[string]any{"type": "string", "description": "raw request body bytes as text"},
			"tls_server_name": map[string]any{"type": "string", "description": "optional TLS SNI override"},
			"timeout_ms":      map[string]any{"type": "integer", "description": "per-request timeout in milliseconds (default 5000)"},
		},
		"required": []any{"url"},
	}
}

func wireTaskID(ctx context.Context) string {
	if info, ok := SandboxRunInfoFromContext(ctx); ok && strings.TrimSpace(info.TaskID) != "" {
		return strings.TrimSpace(info.TaskID)
	}
	return TrafficTaskID(ctx)
}

func validateWireRequests(ctx context.Context, toolName string, reqs []wire.RawHTTPRequest) error {
	for i, req := range reqs {
		if strings.TrimSpace(req.URL) == "" {
			return fmt.Errorf("request %d: url is required", i)
		}
		if res := intercept.GateRenderedURL(ctx, toolName, req.URL); res.Code != "" {
			msg := guard.TargetBlockMessage(res)
			hookRefusalTrackerFromContext(ctx).recordPlatformRefusal(toolName, msg)
			return errors.New(msg)
		}
		pol := SandboxEgressPolicy(ctx)
		if pol == nil {
			return fmt.Errorf("sandbox %s blocked: missing task egress policy", toolName)
		}
		if err := pol.CheckURL(ctx, req.URL); err != nil {
			return fmt.Errorf("sandbox %s blocked: %w", toolName, err)
		}
	}
	return nil
}

// requestURLs are the URLs of already validated requests, for the noise
// governor.
func requestURLs(reqs ...wire.RawHTTPRequest) []*url.URL {
	out := make([]*url.URL, len(reqs))
	for i, r := range reqs {
		u, err := url.Parse(strings.TrimSpace(r.URL))
		if err != nil {
			u = &url.URL{}
		}
		out[i] = u
	}
	return out
}

// noResponseNote tells the model what the id of an unanswered request is worth.
const noResponseNote = "request sent, no response: the exchange is recorded as incomplete and is not evidence of anything"

// noResponse marks the failure of a request whose bytes left and got no answer.
func noResponse(cause string) string {
	const mark = "sent, no response"
	if cause == "" || cause == mark {
		return mark
	}
	return mark + ": " + cause
}

func wirePolicyDial(ctx context.Context, toolName string) wire.DialContext {
	_, scoped := intercept.TargetScopeFromContext(ctx)
	return func(dctx context.Context, network, addr string) (net.Conn, error) {
		// The pinned dialer resolves and checks the target, then opens that
		// exact address over the global proxy route.
		gateDial := intercept.PinnedDialer(toolName, scoped)
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid target %q: %w", addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q", portStr)
		}
		pol := SandboxEgressPolicy(dctx)
		if pol == nil {
			pol = SandboxEgressPolicy(ctx)
		}
		if pol == nil {
			return nil, fmt.Errorf("sandbox %s blocked: missing task egress policy", toolName)
		}
		pinned, err := pol.Check(dctx, host, port, strings.ToLower(toolName))
		if err != nil {
			if pinned.IsValid() && intercept.PanelBanned(pinned) {
				err = intercept.BannedTargetError(addr)
			}
			return nil, fmt.Errorf("sandbox %s blocked: %w", toolName, err)
		}
		dctx = intercept.WithSandboxIdentity(dctx, host, pinned)
		conn, err := gateDial(dctx, network, net.JoinHostPort(pinned.String(), strconv.Itoa(port)))
		if err != nil {
			// Recorded so that a block at the connection is known to be the
			// platform's; anything without its banner is ignored.
			hookRefusalTrackerFromContext(ctx).recordPlatformRefusal(toolName, err.Error())
		}
		return conn, err
	}
}

func recordWireExchange(ctx context.Context, req wire.RawHTTPRequest, res wire.RawHTTPResult, failure string) (string, error) {
	rec := WireRecorderFrom(ctx)
	if rec == nil {
		return "", errors.New("wire recorder is not configured for this run")
	}
	head, body := res.RequestHead, res.RequestBody
	if len(head) == 0 {
		h, b, _, err := req.BuildRequest()
		if err != nil {
			return "", err
		}
		head, body = h, b
	}
	method := strings.TrimSpace(req.Method)
	if method == "" {
		method = "GET"
	}
	wireErr := strings.TrimSpace(res.Error)
	if wireErr == "" {
		wireErr = strings.TrimSpace(failure)
	}
	if wireErr == "" && res.Truncated {
		wireErr = "response truncated"
	}
	incomplete := res.Truncated || wireErr != ""
	return rec.RecordWireExchange(traffic.WireExchange{
		TaskID:       wireTaskID(ctx),
		Method:       method,
		URL:          req.URL,
		Status:       res.StatusCode,
		RequestHead:  append([]byte(nil), head...),
		RequestBody:  append([]byte(nil), body...),
		ResponseHead: append([]byte(nil), res.ResponseHead...),
		ResponseBody: append([]byte(nil), res.ResponseBody...),
		DurationMS:   res.DurationMS,
		Incomplete:   incomplete,
		Error:        wireErr,
	})
}

// embeddedRequestNote tells the model about the confirmation of a second
// request written in a body, and its limits.
const embeddedRequestNote = "A request written inside a body that names another host waits for the operator's confirmation. " +
	"Compressed or encoded bodies, HTTP/2 and pieces sent in separate calls are not recognized."

func (t *ToolSet) rawHTTPTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "RawHTTP",
		Description: "Send one raw HTTP/1.1 request without net/http normalization: header order, casing and duplicates " +
			"(including duplicate Content-Length / Transfer-Encoding) and the exact body bytes are preserved. " +
			"Follows no redirects and never uses the recording proxy; when the operator configured a Global Proxy, the " +
			"validated target address is reached through that proxy. Validates every target through the task egress policy " +
			"and records the raw request/response in task traffic; returns the exchange_id, status and response. " +
			embeddedRequestNote,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"method":          map[string]any{"type": "string", "description": "HTTP method (default GET)"},
				"url":             map[string]any{"type": "string", "description": "absolute http:// or https:// URL"},
				"headers":         rawHTTPInputSchema()["properties"].(map[string]any)["headers"],
				"body":            map[string]any{"type": "string", "description": "raw request body bytes as text"},
				"tls_server_name": map[string]any{"type": "string", "description": "optional TLS SNI override"},
				"timeout_ms":      map[string]any{"type": "integer", "description": "timeout in milliseconds (default 5000)"},
			},
			"required": []any{"url"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in rawHTTPInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid RawHTTP input: " + err.Error()), nil
			}
			req := in.toRequest()
			if err := validateWireRequests(ctx, "RawHTTP", []wire.RawHTTPRequest{req}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if WireRecorderFrom(ctx) == nil {
				return actool.Errorf("RawHTTP requires task traffic recording"), nil
			}
			// Lease acquisition happens only after input, target and egress
			// validation, so a rejected call never holds the host mutex lease.
			if err := intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", ""); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
			defer stopHeartbeat()
			req.SendCheck = func() error {
				return intercept.CheckStatefulTool(ctx, "RawHTTP", input, "", "")
			}
			// The pace of the noise profile, after every check and before the
			// request's own deadline starts; a stop or pause ends the wait.
			res, err := egress.Do(egressGovernor(), ctx, requestURLs(req)[0], func() (wire.RawHTTPResult, error) {
				return wire.DoRawHTTP(ctx, req, wirePolicyDial(ctx, "RawHTTP"))
			})
			if err != nil && len(res.RequestHead) == 0 {
				return actool.Errorf(err.Error()), nil
			}
			failure := ""
			if err != nil {
				failure = err.Error()
			} else if res.Error != "" {
				failure = res.Error
			}
			var id string
			var rerr error
			answered := len(res.ResponseHead) > 0 && res.StatusCode > 0
			if answered || res.MaybeSent {
				if !answered {
					failure = noResponse(failure)
					res.Error = noResponse(res.Error)
				}
				id, rerr = recordWireExchange(ctx, req, res, failure)
				if rerr == nil {
					res.ExchangeID = id
				}
			}
			out := map[string]any{
				"status":      res.StatusCode,
				"status_line": res.StatusLine,
				"headers":     res.Headers,
				"body":        string(res.Body),
				"duration_ms": res.DurationMS,
				"truncated":   res.Truncated,
			}
			if res.RequestBytesSent > 0 {
				out["request_bytes_sent"] = res.RequestBytesSent
			}
			if res.MaybeSent {
				out["maybe_sent"] = true
			}
			if id != "" {
				out["exchange_id"] = id
				if !answered {
					out["note"] = noResponseNote
				}
			}
			if rerr != nil {
				out["recording_error"] = rerr.Error()
			}
			if err != nil {
				msg := err.Error()
				if res.Error != "" {
					msg = res.Error
				}
				out["error"] = msg
			} else if res.Error != "" {
				out["error"] = res.Error
			}
			b, _ := json.Marshal(out)
			if err != nil || res.Truncated || res.Error != "" {
				// Keep the diagnostic JSON, but mark failed/incomplete reads
				// as errors so the post-tool baseline hook never credits a
				// host with a completed read that did not happen.
				return actool.Errorf(string(b)), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}

func (t *ToolSet) raceHTTPTool() actool.CoreTool {
	raw := rawHTTPInputSchema()
	return actool.Build(actool.Spec{
		Name: "RaceHTTP",
		Description: "Release 2..32 raw HTTP requests together after shared setup. last_byte_h1 pre-connects one socket per " +
			"request (TCP_NODELAY + TLS), writes every byte except the last, waits at a barrier and sends the final byte of " +
			"all requests together; requests may target different endpoints. h2_single_packet sends all requests as HTTP/2 " +
			"streams on one TLS/H2 connection, initial frames without END_STREAM and final END_STREAM frames in one write; " +
			"all requests must share one scheme://host:port and equal timeout_ms. Follows no redirects, never uses the " +
			"recording proxy; when the operator configured a Global Proxy, the validated target addresses are reached through " +
			"that proxy. Validates every request through the task egress policy, records each exchange in task traffic and " +
			"returns a compact status/header/time summary. " + embeddedRequestNote,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"requests": map[string]any{
					"type": "array", "minItems": 2, "maxItems": 32,
					"description": "2..32 distinct raw requests released on one barrier",
					"items":       raw,
				},
				"single": map[string]any{
					"type":        "object",
					"description": "one raw request copied count times",
					"properties":  raw["properties"],
					"required":    raw["required"],
				},
				"count": map[string]any{"type": "integer", "minimum": 2, "maximum": 32, "description": "number of identical requests when single is used"},
				"mode": map[string]any{
					"type": "string", "enum": []any{wire.ModeLastByteH1, wire.ModeH2SinglePacket},
					"description": "synchronization mode (default last_byte_h1)",
				},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in raceHTTPInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid RaceHTTP input: " + err.Error()), nil
			}
			rr := wire.RaceHTTPRequest{Count: in.Count, Mode: in.Mode}
			for _, r := range in.Requests {
				rr.Requests = append(rr.Requests, r.toRequest())
			}
			if in.Single != nil {
				s := in.Single.toRequest()
				rr.Single = &s
			}
			reqs, err := wire.ExpandRaceRequests(rr)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := validateWireRequests(ctx, "RaceHTTP", reqs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if WireRecorderFrom(ctx) == nil {
				return actool.Errorf("RaceHTTP requires task traffic recording"), nil
			}
			// Lease acquisition happens only after batch-shape, target and
			// egress validation, so a rejected batch never holds host leases.
			if err := intercept.CheckStatefulTool(ctx, "RaceHTTP", input, "", ""); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			stopHeartbeat := intercept.StartStatefulHeartbeat(ctx)
			defer stopHeartbeat()
			rr.SendCheck = func() error {
				return intercept.CheckStatefulTool(ctx, "RaceHTTP", input, "", "")
			}
			release, err := egressGovernor().Group(ctx, requestURLs(reqs...))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer release()
			res, err := wire.RaceHTTP(ctx, rr, wirePolicyDial(ctx, "RaceHTTP"))
			release()
			if err != nil && len(res.Attempts) == 0 {
				return actool.Errorf(err.Error()), nil
			}
			recordingErrors := []string{}
			perAttemptRecording := make([]string, len(res.Attempts))
			for i := range res.Attempts {
				a := &res.Attempts[i]
				if len(a.ResponseHead) == 0 || a.StatusCode == 0 {
					if !a.MaybeSent {
						continue // nothing of it left this host
					}
					a.Error = noResponse(a.Error)
				}
				id, rerr := recordWireExchange(ctx, reqs[i], *a, a.Error)
				if rerr != nil {
					perAttemptRecording[i] = rerr.Error()
					recordingErrors = append(recordingErrors, fmt.Sprintf("attempt %d: %v", i, rerr))
					continue
				}
				a.ExchangeID = id
				res.ExchangeIDs = append(res.ExchangeIDs, id)
			}
			type attemptSummary struct {
				Index          int    `json:"index"`
				Status         int    `json:"status"`
				ExchangeID     string `json:"exchange_id"`
				DurationMS     int64  `json:"duration_ms"`
				Truncated      bool   `json:"truncated"`
				Error          string `json:"error,omitempty"`
				RecordingError string `json:"recording_error,omitempty"`
			}
			attempts := make([]attemptSummary, 0, len(res.Attempts))
			incomplete := err != nil
			for i, a := range res.Attempts {
				if a.Error != "" || a.Truncated {
					incomplete = true
				}
				attempts = append(attempts, attemptSummary{
					Index: i, Status: a.StatusCode, ExchangeID: a.ExchangeID, DurationMS: a.DurationMS,
					Truncated: a.Truncated, Error: a.Error, RecordingError: perAttemptRecording[i],
				})
			}
			out := map[string]any{
				"mode":                res.Mode,
				"count":               res.Count,
				"status_distribution": res.StatusDistribution,
				"header_signatures":   res.HeaderSignatures,
				"time_window_ms":      res.TimeWindowMS,
				"exchange_ids":        res.ExchangeIDs,
				"attempts":            attempts,
			}
			if err != nil {
				out["error"] = err.Error()
			}
			if len(recordingErrors) > 0 {
				out["recording_errors"] = recordingErrors
			}
			b, _ := json.Marshal(out)
			if incomplete {
				return actool.Errorf(string(b)), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}
