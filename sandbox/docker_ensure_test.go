package sandbox

import "context"

// Shorthands for tests that set a task up from the original scope fields.

func (b *DockerBackend) ensureTask(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string, denyRules []DenyRule) (*taskContainers, error) {
	return b.ensureTaskCapture(ctx, taskID, scopeDomains, scopeCIDRs, denyRules, nil)
}

// ensureTaskCapture is ensureTask that also sets the task's capture state;
// nil keeps the state of the last request that set it.
func (b *DockerBackend) ensureTaskCapture(ctx context.Context, taskID string, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, capture *captureRequest) (*taskContainers, error) {
	tc, _, err := b.taskForSetup(ctx, taskID)
	if err != nil {
		return nil, err
	}
	return b.ensureTaskStateCapture(ctx, tc, scopeDomains, scopeCIDRs, denyRules, nil, capture)
}

// MCP callers pin a lifecycle epoch so a pause/delete cannot revive task resources.
func (b *DockerBackend) ensureTaskState(ctx context.Context, tc *taskContainers, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, epoch *uint64) (*taskContainers, error) {
	return b.ensureTaskStateCapture(ctx, tc, scopeDomains, scopeCIDRs, denyRules, epoch, nil)
}

func (b *DockerBackend) ensureTaskStateCapture(ctx context.Context, tc *taskContainers, scopeDomains, scopeCIDRs []string, denyRules []DenyRule, epoch *uint64, capture *captureRequest) (*taskContainers, error) {
	pol, err := requestPolicy(nil, scopeDomains, scopeCIDRs, denyRules)
	if err != nil {
		return nil, err
	}
	return b.ensureTaskPolicy(ctx, tc, pol, epoch, capture)
}
