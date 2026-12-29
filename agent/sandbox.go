package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// SandboxRunner is the minimal execution interface the agent package needs from
// the runner client (*sandbox.Client in production, fakes in unit tests).
type SandboxRunner interface {
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
}

// SandboxExecutor wires the panel's sandbox mode and runner client into agent tools.
type SandboxExecutor struct {
	Mode          string
	Runner        SandboxRunner
	OnUnavailable func(taskID string, err error)
	// OnStalePolicy takes the revision and boot of a runner that refused a
	// policy as stale, before the request is read again and sent once more.
	OnStalePolicy func(*sandbox.StalePolicyError)
	// OnSend records that a command is about to reach the runner, and
	// OnPolicyApplied takes the revision a command ran under.
	OnSend func(taskID string)
	// RunnerReached reports that the runner has answered a health, asking it
	// now if it never did: unknown features must not read as "too old".
	RunnerReached   func() bool
	OnPolicyApplied func(taskID string, revision uint64)
	// CaptureCACert returns the recording proxy's CA certificate path while
	// traffic capture is on, "" while it is off (Manager.ProxyCACert). Each
	// exec request then carries the CA, so the runner can record the task's
	// proxied traffic and the worker can trust the re-signed certificates.
	CaptureCACert func() string
	// CaptureToken returns the recording proxy's capture token
	// (Manager.ProxyCaptureToken). Each exec request with a capture state
	// carries it to the task's egress proxy, the only client the recording
	// proxy opens the capture chain for.
	CaptureToken func() string
}

var activeSandboxExecutor atomic.Pointer[SandboxExecutor]

// SetSandboxExecutor installs (or clears when nil) the process-wide sandbox executor.
func SetSandboxExecutor(ex *SandboxExecutor) {
	activeSandboxExecutor.Store(ex)
}

// CurrentSandboxExecutor returns the installed sandbox executor, if any.
func CurrentSandboxExecutor() *SandboxExecutor {
	return activeSandboxExecutor.Load()
}

// SandboxRequired reports whether the process-wide sandbox executor is in required mode.
func SandboxRequired() bool {
	ex := activeSandboxExecutor.Load()
	return ex != nil && ex.Mode == sandbox.ModeRequired
}

// SandboxContextMissing reports a required-mode run with no task sandbox to execute in, such as a standalone chat (#805).
func SandboxContextMissing(ctx context.Context) bool {
	_, ok := SandboxRunInfoFromContext(ctx)
	return SandboxRequired() && !ok
}

// SandboxRunInfo carries per-task sandbox metadata on context.Context.
type SandboxRunInfo struct {
	TaskID       string
	TaskDir      string // panel host path for /app/data/tasks/<id>
	ScopeDomains []string
	// ExactDomains open one name each, without its subdomains.
	ExactDomains []string
	ScopeCIDRs   []string
	// Route, Revision and Boot are the rest of the runner's EgressSpec. A zero
	// Revision is a runner that does not know it: only the scope and block
	// fields are sent, and only if they say the whole policy.
	Route    *sandbox.EgressRouteSpec
	Revision uint64
	Boot     string
	// RefreshScope reads the whole policy again before each command and policy
	// check, so approvals and revocations apply inside a running intent or
	// round. An error means it could not be read: the run info is then
	// unavailable, never the last policy read.
	RefreshScope func(context.Context) (sandbox.EgressSpec, error)
	// NetworkAccessRules only checks declarations. Existing target gates still enforce block rules.
	NetworkAccessRules NetworkAccessRuleReader
	// DenyRules are the block rules layered over the allowlists.
	DenyRules []sandbox.DenyRule
}

type sandboxCtxKey struct{}

// WithSandboxRunInfo attaches per-task sandbox metadata to ctx.
func WithSandboxRunInfo(ctx context.Context, info SandboxRunInfo) context.Context {
	if SandboxRequired() && info.TaskID != "" {
		ctx = intercept.WithRuntimeEgress(ctx, info.TaskID)
		recordSandboxProxyName(info.TaskID, sandbox.ProxyName(info.TaskID))
	}
	return context.WithValue(ctx, sandboxCtxKey{}, info)
}

// CurrentSandboxRunInfo never falls back to a stale grant after a refresh error.
func CurrentSandboxRunInfo(ctx context.Context) (SandboxRunInfo, error) {
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok {
		return info, errors.New("missing task sandbox context")
	}
	if info.RefreshScope != nil {
		spec, err := info.RefreshScope(ctx)
		if err != nil {
			return SandboxRunInfo{}, fmt.Errorf("NETWORK_POLICY_UNAVAILABLE: cannot read task scope: %w", err)
		}
		info.apply(spec)
	}
	return info, nil
}

func (info *SandboxRunInfo) apply(spec sandbox.EgressSpec) {
	info.ScopeDomains, info.ExactDomains, info.ScopeCIDRs = spec.Domains, spec.ExactDomains, spec.CIDRs
	info.DenyRules = spec.DenyRules
	info.Route, info.Revision, info.Boot = spec.Route, spec.Revision, spec.Boot
}

// Spec is the run's policy in the shape of the runner contract.
func (info SandboxRunInfo) Spec() sandbox.EgressSpec {
	return sandbox.EgressSpec{Revision: info.Revision, Boot: info.Boot, Domains: info.ScopeDomains,
		ExactDomains: info.ExactDomains, CIDRs: info.ScopeCIDRs, DenyRules: info.DenyRules, Route: info.Route}
}

// EgressRouteBlocked is the route of a run while the global proxy setting is not
// usable. It is never sent: such a run has no commands.
const EgressRouteBlocked = "blocked"

// RunnerPolicy is the policy part of an exec or MCP request.
type RunnerPolicy struct {
	ScopeDomains []string
	ScopeCIDRs   []string
	DenyRules    []sandbox.DenyRule
	Egress       *sandbox.EgressSpec
}

// RunnerPolicy refuses what the runner cannot be told in full.
func (info SandboxRunInfo) RunnerPolicy() (RunnerPolicy, error) {
	mode := ""
	if info.Route != nil {
		mode = info.Route.Mode
	}
	if mode == EgressRouteBlocked {
		return RunnerPolicy{}, fmt.Errorf("%w: NETWORK_POLICY_UNAVAILABLE: the global proxy setting is not usable by the sandbox (a proxy on 127.0.0.1 must be written host.docker.internal), so no command runs until it is fixed in Settings", sandbox.ErrUnsupported)
	}
	if info.Revision == 0 {
		if mode == sandbox.EgressModeProxy || len(info.ExactDomains) > 0 {
			return RunnerPolicy{}, fmt.Errorf("%w: the sandbox runner is out of date: update artex-runner to use the global proxy or exact domains", sandbox.ErrUnsupported)
		}
		return RunnerPolicy{ScopeDomains: info.ScopeDomains, ScopeCIDRs: info.ScopeCIDRs, DenyRules: info.DenyRules}, nil
	}
	spec := info.Spec()
	if spec.Route == nil {
		spec.Route = &sandbox.EgressRouteSpec{Mode: sandbox.EgressModeDirect}
	}
	return RunnerPolicy{DenyRules: info.DenyRules, Egress: &spec}, nil
}

// SendWithPolicy reads the run's policy and sends it. A runner that refuses it
// as stale is answered once more with the policy read again.
func SendWithPolicy(ctx context.Context, ex *SandboxExecutor, send func(SandboxRunInfo, RunnerPolicy) error) error {
	if ex != nil && ex.RunnerReached != nil && !ex.RunnerReached() {
		return fmt.Errorf("%w: the sandbox runner has not answered yet", sandbox.ErrRunnerUnavailable)
	}
	for attempt := 0; ; attempt++ {
		info, err := CurrentSandboxRunInfo(ctx)
		if err != nil {
			return err
		}
		policy, err := info.RunnerPolicy()
		if err != nil {
			return err
		}
		if ex != nil && ex.OnSend != nil {
			ex.OnSend(info.TaskID)
		}
		err = send(info, policy)
		var stale *sandbox.StalePolicyError
		if attempt == 0 && errors.As(err, &stale) && ex != nil && ex.OnStalePolicy != nil {
			ex.OnStalePolicy(stale)
			continue
		}
		return err
	}
}

// SandboxRunInfoFromContext retrieves per-task sandbox metadata from ctx.
func SandboxRunInfoFromContext(ctx context.Context) (SandboxRunInfo, bool) {
	if ctx == nil {
		return SandboxRunInfo{}, false
	}
	v, ok := ctx.Value(sandboxCtxKey{}).(SandboxRunInfo)
	return v, ok && v.TaskID != ""
}

// ResolveSandboxRunInfo retrieves per-task sandbox metadata from ctx and, when
// RefreshScope is set, reads the policy again. A read error never returns stale
// grants.
func ResolveSandboxRunInfo(ctx context.Context) (SandboxRunInfo, bool) {
	info, err := CurrentSandboxRunInfo(ctx)
	return info, err == nil
}

// containerWorkdir maps a panel WorkingDir under TaskDir onto /workspace inside the worker.
func containerWorkdir(taskDir, workingDir string) string {
	if strings.TrimSpace(workingDir) == "" || strings.TrimSpace(taskDir) == "" {
		return "/workspace"
	}
	rel, err := filepath.Rel(filepath.Clean(taskDir), filepath.Clean(workingDir))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "/workspace"
	}
	return path.Clean("/workspace/" + filepath.ToSlash(rel))
}

// ExecInSandbox runs argv inside the task's worker container via the configured runner.
// In ARTEX_SANDBOX=required mode it fails closed (no local fallback) and notifies
// OnUnavailable when the runner cannot be reached so the engine pauses the task.
func ExecInSandbox(ctx context.Context, argv []string, workingDir string, timeoutMS int, env []string) (sandbox.ExecResponse, error) {
	if err := ctx.Err(); err != nil {
		return sandbox.ExecResponse{}, err
	}
	ex := activeSandboxExecutor.Load()
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return sandbox.ExecResponse{}, errors.New("sandbox executor not in required mode")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return sandbox.ExecResponse{}, fmt.Errorf("%w: no task sandbox run info in context (no local fallback)", sandbox.ErrMissingSandboxContext)
	}
	var resp sandbox.ExecResponse
	err := SendWithPolicy(ctx, ex, func(info SandboxRunInfo, p RunnerPolicy) error {
		if ex.Runner == nil {
			return fmt.Errorf("%w: runner client is not configured", sandbox.ErrRunnerUnavailable)
		}
		var err error
		resp, err = ex.Runner.Exec(ctx, info.TaskID, sandbox.ExecRequest{
			Argv:         argv,
			Workdir:      containerWorkdir(info.TaskDir, workingDir),
			TimeoutMS:    timeoutMS,
			Env:          sandbox.FilterPanelEnv(env),
			ScopeDomains: p.ScopeDomains,
			ScopeCIDRs:   p.ScopeCIDRs,
			DenyRules:    p.DenyRules,
			Egress:       p.Egress,
			Capture:      sandboxCapture(ex),
		})
		return err
	})
	if err == nil && resp.EgressRevision > 0 && ex.OnPolicyApplied != nil {
		ex.OnPolicyApplied(info.TaskID, resp.EgressRevision)
	}
	if err == nil {
		recordSandboxProxy(info.TaskID, resp.ProxyHosts...)
	}
	// A run deadline or task cancellation says nothing about runner health.
	// Keep this guard even for runner implementations that wrap cancellation.
	if err != nil && ctx.Err() == nil && RunnerFailureStopsTask(err) && ex.OnUnavailable != nil {
		ex.OnUnavailable(info.TaskID, err)
	}
	return resp, err
}

// RunnerFailureStopsTask reports a failure after which the task must not go on:
// no runner, a policy it cannot honour, or an old proxy that may still be open.
func RunnerFailureStopsTask(err error) bool {
	return sandbox.IsUnavailable(err) || errors.Is(err, sandbox.ErrUnsupported) || errors.Is(err, sandbox.ErrEgressOpen)
}

// sandboxCapture is the capture state of an exec request: nil while capture is
// off. A CA that cannot be read, or a missing capture token, sends no capture
// state, so the runner keeps the proxy unchained instead of failing the
// command.
func sandboxCapture(ex *SandboxExecutor) *sandbox.ExecCapture {
	if ex.CaptureCACert == nil || ex.CaptureToken == nil {
		return nil
	}
	path, token := ex.CaptureCACert(), ex.CaptureToken()
	if path == "" || token == "" {
		return nil
	}
	pem, err := os.ReadFile(path)
	if err != nil || len(pem) == 0 || len(pem) > sandbox.MaxCaptureCAPEMBytes {
		return nil
	}
	return &sandbox.ExecCapture{CACertPEM: string(pem), Token: token}
}

// sandboxBashTool wraps the SDK Bash tool so all Bash invocations route through
// artex-runner when ARTEX_SANDBOX=required (CONTRACT.md §§3, 6).
type sandboxBashTool struct {
	actool.CoreTool
}

func (t *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !SandboxRequired() {
		return t.CoreTool.Call(ctx, input, tc)
	}
	var in struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid Bash arguments: %v", err)), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	resp, err := ExecInSandbox(ctx, []string{"bash", "-c", in.Command}, workDir, in.TimeoutMS, env)
	if err != nil {
		if errors.Is(err, sandbox.ErrMissingSandboxContext) {
			// Standalone chat agents carry no task sandbox context (#805): say so,
			// name the supported workflow, and stop the model from retrying Bash
			// (the retry loop only burns LLM turns).
			return actool.Errorf("Error: Bash cannot run here: this standalone conversation has no sandbox execution context, and ARTEX_SANDBOX=required allows no local fallback. Do not retry Bash in this conversation; ask the operator to run this work as a task (or set ARTEX_SANDBOX=off)."), nil
		}
		return actool.Errorf(fmt.Sprintf("Error: sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): %v", err)), nil
	}
	return formatSandboxExecResult(resp, tc), nil
}

func formatSandboxExecResult(resp sandbox.ExecResponse, tc *actool.ToolContext) actool.Result {
	var b strings.Builder
	if resp.Stdout != "" {
		b.WriteString(resp.Stdout)
	}
	if resp.Stderr != "" {
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(resp.Stderr)
	}
	if resp.Truncated {
		b.WriteString("\n[output truncated at 1 MiB]")
	}
	out := b.String()
	if tc != nil {
		out = actool.Capture(tc, out)
	}
	if resp.TimedOut {
		return actool.Errorf(fmt.Sprintf("%s\n\n[command timed out (exit code %d)]", out, resp.ExitCode))
	}
	if resp.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, resp.ExitCode))
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out)
}

// SandboxEgressPolicy is the task's sandbox.EgressPolicy for ctx, the one
// WebFetch enforces in ARTEX_SANDBOX=required mode: the scope domains and CIDRs
// of the run, or, when they do not parse or the run carries none, a policy that
// allows nothing.
func SandboxEgressPolicy(ctx context.Context) *sandbox.EgressPolicy {
	info, _ := SandboxRunInfoFromContext(ctx)
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err == nil {
		pol.ExactDomains = info.ExactDomains
	}
	if err != nil {
		pol, _ = sandbox.NewEgressPolicy(info.TaskID, nil, nil, nil)
	} else if err := pol.SetDeny(info.DenyRules); err != nil {
		// A block rule that cannot be parsed must not widen egress: an empty
		// policy allows nothing. Reload stays wired, so a corrected scope or
		// rule set is picked up without a new run.
		pol, _ = sandbox.NewEgressPolicy(info.TaskID, nil, nil, nil)
	}
	// Kept across Reload: a task scope never opens what the panel always refuses.
	pol.Never = intercept.PanelNever()
	if info.RefreshScope != nil {
		pol.Reload = func(ctx context.Context) (*sandbox.EgressPolicy, error) {
			fresh, err := CurrentSandboxRunInfo(context.WithValue(ctx, sandboxCtxKey{}, info))
			if err != nil {
				return nil, err
			}
			current, err := sandbox.NewEgressPolicy(fresh.TaskID, fresh.ScopeDomains, fresh.ScopeCIDRs, nil)
			if err != nil {
				return nil, err
			}
			current.ExactDomains = fresh.ExactDomains
			// A refresh must carry the block rules too: without this a policy
			// rebuilt mid-task would silently drop every block rule it had.
			if err := current.SetDeny(fresh.DenyRules); err != nil {
				return nil, fmt.Errorf("refresh deny rules: %w", err)
			}
			return current, nil
		}
	}
	return pol
}

// RecordingProxyPin makes dial open every upstream connection of the client
// connection the caller has just opened to the recording proxy from local
// RecordingProxyPin is the upstream pin callback of the recording proxy
// (traffic.Traffic.PinUpstream). taskID attributes every exchange recorded on
// the pinned connection ("" when unknown). dial checks target and opens the
// address it approves with open, the proxy's own way out of this host (its
// global egress proxy when one is set). release ends the pin.
type RecordingProxyPin func(ctx context.Context, local net.Addr, taskID string, dial func(ctx context.Context, network, target string, open func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error)) (release func(), err error)

// RecordingProxyTaskURL mints a per-task HMAC-attributed proxy URL for
// non-sandbox connections to the recording proxy (traffic.Traffic.TaskProxyURL).
type RecordingProxyTaskURL func(rawURL, taskID string, paced bool) string

// recordingProxy is the traffic recording proxy registered by
// SetSandboxRecordingProxy: its host:port, the only proxy hop the sandbox
// dialer opens without checking it as a target (see SandboxProxyHop), and the
// pin that hands the proxy's own upstream dials to the task egress policy.
type recordingProxyRegistration struct {
	hop string
	pin RecordingProxyPin
}

var (
	recordingProxy        atomic.Pointer[recordingProxyRegistration]
	recordingProxyTaskURL atomic.Pointer[RecordingProxyTaskURL]
)

// SetSandboxRecordingProxy registers the address of the panel's traffic
// recording proxy (traffic.ProxyAddr, "http://127.0.0.1:8788" by default) and
// its pin. In ARTEX_SANDBOX=required mode a panel tool that goes through this
// proxy while capture is on dials it, not the target: the dial is a proxy hop,
// and the sandbox dialer opens it for this exact host:port only. The proxy
// would then resolve and dial the target itself, with no policy: the dialer
// pins each such connection, so the proxy's upstream dials are made by the
// task egress policy instead (sandboxScopeDialContextDynamic). "" or a nil pin
// clears the registration: without a pin there is no hop.
func SetSandboxRecordingProxy(proxyURL string, pin RecordingProxyPin) {
	recordingProxy.Store(&recordingProxyRegistration{hop: proxyHostPort(proxyURL), pin: pin})
	if proxyURL == "" || pin == nil {
		recordingProxyTaskURL.Store(nil)
	}
}

// SetRecordingProxyTaskURL registers the callback that mints per-task
// authenticated proxy URLs for non-sandbox connections to the recording proxy.
// Passing nil clears the registration.
func SetRecordingProxyTaskURL(fn RecordingProxyTaskURL) {
	if fn == nil {
		recordingProxyTaskURL.Store(nil)
		return
	}
	recordingProxyTaskURL.Store(&fn)
}

// RecordingProxyTaskURLFor returns proxyURL carrying per-task attribution
// credentials when proxyURL matches the registered recording proxy, taskID is
// non-empty, and a task URL signer is registered; otherwise it returns proxyURL
// unchanged.
func RecordingProxyTaskURLFor(proxyURL, taskID string, paced bool) string {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" || SandboxProxyHop(proxyURL) == "" {
		return proxyURL
	}
	fn := recordingProxyTaskURL.Load()
	if fn == nil || *fn == nil {
		return proxyURL
	}
	return (*fn)(proxyURL, taskID, paced)
}

// TrafficTaskID is who the server records the traffic of ctx's run for, "" when
// it cannot tell.
func TrafficTaskID(ctx context.Context) string { return recordingProxyTaskID(ctx, nil) }

// recordingProxyTaskID extracts the owning task id for traffic attribution from
// ctx (RunInfo, TargetScope, SandboxRunInfo) or falls back to policy.TaskID.
func recordingProxyTaskID(ctx context.Context, policy *sandbox.EgressPolicy) string {
	if ctx != nil {
		if ri := RunInfoFrom(ctx); ri.TaskID > 0 {
			return strconv.FormatInt(ri.TaskID, 10)
		}
		if owner, ok := ctx.Value(trafficTaskKey{}).(string); ok && owner != "" {
			return owner
		}
		if scope, ok := intercept.TargetScopeFromContext(ctx); ok {
			if id := strings.TrimSpace(scope.TaskID); id != "" {
				return id
			}
		}
		if info, ok := SandboxRunInfoFromContext(ctx); ok {
			if id := strings.TrimSpace(info.TaskID); id != "" {
				return id
			}
		}
	}
	if policy != nil {
		if id := strings.TrimSpace(policy.TaskID); id != "" {
			return id
		}
	}
	return ""
}

// SandboxProxyHop returns the host:port the sandbox dialer opens as a proxy
// hop for a tool whose transport uses proxy: proxy's own address when it is
// the registered recording proxy, "" for any other proxy or none. The target
// URL and every redirect hop are checked against the task egress policy before
// the request is sent (sandboxScopeWebFetchTool, sandboxRedirectCheck), as
// they are behind any proxy, and the connection the proxy opens for them is
// checked and pinned by the same policy.
func SandboxProxyHop(proxy string) string {
	reg := recordingProxy.Load()
	if reg == nil || reg.hop == "" || reg.pin == nil {
		return ""
	}
	if hop := proxyHostPort(proxy); hop == reg.hop {
		return hop
	}
	return ""
}

// dialRecordingProxyHop opens the recording proxy for a panel tool and pins
// the connection: every upstream connection the proxy opens for it is dialled
// by the policy policyFn returns at that time (resolved, checked and pinned in
// one place), under the values of the tool's own dial context. Without a
// registered pin for hop the dial is refused, so a tool never reaches a proxy
// that would dial unchecked.
func dialRecordingProxyHop(ctx context.Context, label string, policy *sandbox.EgressPolicy, policyFn func(context.Context) *sandbox.EgressPolicy, hop, network string, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error) {
	reg := recordingProxy.Load()
	if reg == nil || reg.pin == nil || reg.hop != hop {
		return nil, fmt.Errorf("sandbox %s blocked: the recording proxy %s cannot pin its upstream connections", label, hop)
	}
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	conn, err := baseDial(intercept.WithPanelHop(ctx, hop), network, hop)
	if err != nil {
		return nil, err
	}
	values := context.WithoutCancel(ctx)
	taskID := recordingProxyTaskID(ctx, policy)
	release, err := reg.pin(ctx, conn.LocalAddr(), taskID, func(legCtx context.Context, network, target string, open func(ctx context.Context, network, addr string) (net.Conn, error)) (net.Conn, error) {
		dialCtx, cancel := context.WithCancel(values)
		defer cancel()
		defer context.AfterFunc(legCtx, cancel)()
		return sandboxScopeDialContextDynamic(label, policyFn, "", open)(dialCtx, network, target)
	})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("sandbox %s blocked: %w", label, err)
	}
	return &pinnedHopConn{Conn: conn, release: release}, nil
}

// pinnedHopConn ends the upstream pin of a recording proxy connection when
// the connection closes.
type pinnedHopConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *pinnedHopConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// proxyHostPort is the host:port net/http dials for an http proxy URL (a bare
// host:port is read as http), or "" when raw is empty, is not http, carries
// credentials or names no port.
func proxyHostPort(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.User != nil || u.Hostname() == "" || u.Port() == "" {
		return ""
	}
	return net.JoinHostPort(u.Hostname(), u.Port())
}

// SandboxScopeDialContext wraps baseDial so every TCP connection a panel tool
// makes in ARTEX_SANDBOX=required mode validates and pins the target IP via the
// task's sandbox.EgressPolicy (blocking non-scope IPs, IMDS, loopback, RFC1918,
// and IPv6). It sees each hop on a direct connection; through a proxy it only
// sees the proxy, and sandboxRedirectCheck checks the hop. label names the tool
// in a refusal.
func SandboxScopeDialContext(label string, policy *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return SandboxScopeDialContextVia(label, policy, "", baseDial)
}

// SandboxScopeDialContextVia is SandboxScopeDialContext for a transport whose
// proxy is hop (SandboxProxyHop): a connection to exactly hop is opened through
// baseDial as a pinned proxy hop (dialRecordingProxyHop), every other one is
// checked as before.
func SandboxScopeDialContextVia(label string, policy *sandbox.EgressPolicy, hop string, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return sandboxScopeDialContextDynamic(label, func(context.Context) *sandbox.EgressPolicy { return policy }, hop, baseDial)
}

func sandboxScopeDialContextDynamic(label string, policyFn func(context.Context) *sandbox.EgressPolicy, hop string, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var policy *sandbox.EgressPolicy
		if policyFn != nil {
			policy = policyFn(ctx)
		}
		if policy == nil {
			return nil, fmt.Errorf("sandbox %s blocked: missing task egress policy", label)
		}
		if hop != "" && addr == hop {
			// The recording proxy itself, not a target: the proxy connects to
			// the target, and the pin makes that connection one of policy's.
			return dialRecordingProxyHop(ctx, label, policy, policyFn, hop, network, baseDial)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked invalid target %q: %w", label, addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox %s blocked invalid port %q", label, portStr)
		}
		pinnedIP, err := policy.ResolveAndCheck(ctx, host)
		if err != nil {
			if pinnedIP.IsValid() && intercept.PanelBanned(pinnedIP) {
				return nil, fmt.Errorf("sandbox %s blocked: %w", label, intercept.BannedTargetError(addr))
			}
			return nil, fmt.Errorf("sandbox %s blocked: %w", label, err)
		}
		pinnedAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
		// Record the real hostname this already-validated address stands for,
		// so a target-identity gate further down the dial (intercept.PinnedDialer)
		// checks and pins the connection on the hostname an operator actually
		// approves, instead of only ever seeing the resolved address. This adds
		// no second resolution and does not change what address is dialed: the
		// policy-checked pinnedAddr below is unchanged from before.
		ctx = intercept.WithSandboxIdentity(ctx, host, pinnedIP)
		if baseDial != nil {
			return baseDial(ctx, network, pinnedAddr)
		}
		return intercept.PinnedDialer(label, false)(ctx, network, pinnedAddr)
	}
}

// sandboxRedirectCheck refuses a WebFetch redirect hop to a URL the task's
// egress policy does not allow, before check runs. Through a proxy the sandbox
// dialer only sees the proxy, so this is where each hop is checked. A nil
// policy refuses every hop.
func sandboxRedirectCheck(policy *sandbox.EgressPolicy, check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	if policy == nil {
		return sandboxRedirectCheckDynamic(nil, check)
	}
	return sandboxRedirectCheckDynamic(func(context.Context) *sandbox.EgressPolicy { return policy }, check)
}

func sandboxRedirectCheckDynamic(policyFn func(context.Context) *sandbox.EgressPolicy, check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		var policy *sandbox.EgressPolicy
		if policyFn != nil {
			policy = policyFn(req.Context())
		}
		if policy == nil {
			return errors.New("sandbox WebFetch blocked redirect: missing task egress policy")
		}
		if err := policy.CheckURL(req.Context(), req.URL.String()); err != nil {
			return fmt.Errorf("sandbox WebFetch blocked redirect: %w", err)
		}
		return check(req, via)
	}
}

// sandboxScopeWebFetchTool gates WebFetch inputs against the task's
// sandbox.EgressPolicy before Norma issues any HTTP request.
type sandboxScopeWebFetchTool struct {
	actool.CoreTool
	policy   *sandbox.EgressPolicy
	policyFn func(context.Context) *sandbox.EgressPolicy
}

func (t *sandboxScopeWebFetchTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if SandboxRequired() {
		var in struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: invalid WebFetch arguments: %v", err)), nil
		}
		pol := t.policy
		if t.policyFn != nil {
			pol = t.policyFn(ctx)
		}
		if pol == nil {
			return actool.Errorf("Error: sandbox WebFetch blocked: missing task egress policy"), nil
		}
		if err := pol.CheckURL(ctx, in.URL); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: sandbox WebFetch blocked: %v", err)), nil
		}
	}
	return t.CoreTool.Call(ctx, input, tc)
}
