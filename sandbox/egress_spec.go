package sandbox

// EgressSpec is the whole network policy of one task as the panel sends it. An
// exec, an MCP call and an egress update carry the same structure, so none of
// them can rebuild the task's proxy with part of the policy missing.
type EgressSpec struct {
	// Revision orders policies: the runner refuses one older than the last it
	// accepted for the task (ErrCodeStalePolicy), so a request that was already
	// on its way cannot bring back a revoked scope or an old route.
	Revision uint64 `json:"revision"`
	// Boot is the HealthResponse.Boot of the runner the request is meant for.
	// Revisions are lost when the runner restarts, so a request built for an
	// earlier run is refused (ErrCodeStalePolicy) and cannot reopen anything.
	Boot string `json:"boot"`
	// Domains open the name and its subdomains; ExactDomains the name only.
	Domains      []string   `json:"domains,omitempty"`
	ExactDomains []string   `json:"exact_domains,omitempty"`
	CIDRs        []string   `json:"cidrs,omitempty"`
	DenyRules    []DenyRule `json:"deny_rules,omitempty"`
	// Route is how approved traffic leaves. It is required: a spec without one
	// is refused, never read as "direct" or "as before".
	Route *EgressRouteSpec `json:"route"`
}

// EgressRouteSpec is the route of approved traffic. Mode is "direct" or
// "proxy". The panel sends no request at all while its global proxy setting is
// not usable.
type EgressRouteSpec struct {
	Mode string `json:"mode"`
	// ProxyURL carries the proxy's credentials. It goes to the task's egress
	// proxy container only: never to a worker, a label, a log or an error.
	ProxyURL string `json:"proxy_url,omitempty"`
	// Exceptions are private networks reached without the proxy. They choose
	// the way out of an address already in scope; they allow nothing.
	Exceptions []string `json:"exceptions,omitempty"`
}

// Features a runner reports in HealthResponse.
const (
	// FeatureEgressSpec: exec and MCP requests honour EgressSpec, with exact
	// domains and revisions.
	FeatureEgressSpec = "egress_spec"
	// FeatureEgressProxy: EgressSpec.Route may be a proxy.
	FeatureEgressProxy = "egress_proxy"
	// FeatureEgressUpdate: PUT /v1/tasks/{id}/egress applies a policy to a
	// running task.
	FeatureEgressUpdate = "egress_update"
)

// Codes of a runner error body ({"error": …, "code": …}), for the cases the
// panel must tell apart whatever the status.
const (
	// ErrCodeStalePolicy (412): the runner accepted a newer revision, or the
	// request's boot is not this run's. The body carries the current "boot" and
	// "revision" (0 after a restart). Read the policy again and retry.
	ErrCodeStalePolicy = "stale_policy"
	// ErrCodeUnsupported (400): this backend cannot honour the policy.
	ErrCodeUnsupported = "unsupported"
	// ErrCodeEgressOpen (502): the old proxy could not be confirmed gone, so
	// the task may still reach what was revoked. Stop its commands.
	ErrCodeEgressOpen = "egress_maybe_open"
	// ErrCodeRecovering (503): the runner runs no command and applies no policy
	// until it has taken over the containers of its previous run. Kill and
	// Delete work. Old egress proxies may still be running.
	ErrCodeRecovering = "recovering"
)

// EgressUpdateRequest is the body of PUT /v1/tasks/{id}/egress. It never
// creates a worker.
type EgressUpdateRequest struct {
	Egress *EgressSpec `json:"egress"`
}

// Outcomes of an egress update that left nothing revoked reachable.
const (
	EgressRecorded  = "recorded"  // no proxy runs for the task: the revision is kept for the next command
	EgressUnchanged = "unchanged" // the running proxy already enforces this policy
	EgressWidened   = "widened"   // it only opens more, and applies from the next command: nothing was cut
	EgressReplaced  = "replaced"  // the old proxy is gone and a new one enforces the policy
	EgressClosed    = "closed"    // the old proxy is gone and no new one runs: no network until the next command
)

// EgressUpdateResponse is the answer to an egress update.
type EgressUpdateResponse struct {
	Outcome  string `json:"outcome"`
	Revision uint64 `json:"revision"`
	// Detail says why the proxy was not rebuilt (EgressClosed).
	Detail string `json:"detail,omitempty"`
}
