package server

import (
	"context"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/harness"
)

// While a task is paused its main-agent chat still answers, but runs no command
// and no tool that sends traffic. To lift the restriction, pass the task hooks to
// the chat directly in startTaskChat.

const pausedChatRefusal = "This task is paused: the chat can answer and update the task graph, but it runs no command and no tool that sends traffic until the operator resumes the task. Tell the operator; do not retry."

type heldChatKey struct{}

// withoutExternalTools marks a turn of a paused task: no MCP server or shared
// browser is started for it (they run processes of their own, and a sandboxed
// one outlives the turn). A task resumed meanwhile gets them on the next turn.
func withoutExternalTools(ctx context.Context) context.Context {
	return context.WithValue(ctx, heldChatKey{}, true)
}

func externalToolsWithheld(ctx context.Context) bool {
	held, _ := ctx.Value(heldChatKey{}).(bool)
	return held
}

// pausedChatTools lists what stays usable: the main agent's own graph tools and
// its two local helpers. Anything else, MCP and custom tools included, is refused.
func pausedChatTools() map[string]bool {
	allowed := map[string]bool{"Skill": true, "TodoWrite": true}
	for _, tool := range agent.NewToolSet(nil, "human").MainAgentTools() {
		allowed[tool.Name()] = true
	}
	return allowed
}

type pausedChatHooks struct {
	harness.HookRunner
	held    func() bool
	allowed map[string]bool
}

func (h pausedChatHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	// Asked on every call: a pause or a resume applies to the turn in flight.
	if !h.allowed[name] && h.held() {
		return true, pausedChatRefusal, nil
	}
	return h.HookRunner.PreToolUse(ctx, name, input)
}

func (s *Server) pausedChatGuard(t *Task, hooks harness.HookRunner) harness.HookRunner {
	return pausedChatHooks{HookRunner: hooks, held: func() bool { return s.taskHeld(t) }, allowed: pausedChatTools()}
}
