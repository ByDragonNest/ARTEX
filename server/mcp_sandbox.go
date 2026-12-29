package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	mcpUnconfiguredProfilePrefix = "unconfigured: "
	mcpUnconfiguredProfileMsg    = "no administrator runtime profile configured on runner"
)

func isMCPNoRuntimeProfileErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "has no administrator runtime profile")
}

func isMCPUnconfiguredErr(errStr string) bool {
	s := strings.TrimSpace(errStr)
	return strings.HasPrefix(s, mcpUnconfiguredProfilePrefix) ||
		strings.Contains(s, "has no administrator runtime profile")
}

// syncMCPToolCache persists discovered tool names/descriptions to mcp_tools_cache
// when the live tool set differs from the cached list, so task-scoped stdio MCPs
// (which cannot be discovered on the panel under ARTEX_SANDBOX=required) report
// their real tool count in mcp_status and the UI.
func syncMCPToolCache(save func(int64, []db.MCPTool) error, m *db.MCPServer, ts []actool.CoreTool) bool {
	if save == nil || m == nil || m.ID <= 0 {
		return false
	}
	tools := make([]db.MCPTool, 0, len(ts))
	liveNames := make([]string, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
		liveNames = append(liveNames, t.Name())
	}
	slices.Sort(liveNames)
	cachedNames := append([]string(nil), m.Tools...)
	slices.Sort(cachedNames)
	if slices.Equal(cachedNames, liveNames) {
		return false
	}
	logRemovedMCPTools(m, ts)
	_ = save(m.ID, tools)
	return true
}

// mcpListNote is what the health of a connected server says beside "ok": the
// tools work, but the list is not all the server has. The MCP page reads the
// two counts from it.
func mcpListNote(cl mcpClient, usable int, err error) string {
	var notes []string
	if errors.Is(err, mcphttp.ErrToolListIncomplete) {
		notes = append(notes, fmt.Sprintf("incomplete list, %d usable tools (%v)", usable, err))
	}
	if s, ok := cl.(interface{ SkippedTools() int }); ok && s.SkippedTools() > 0 {
		notes = append(notes, fmt.Sprintf("%d tools skipped: repeated or invalid name", s.SkippedTools()))
	}
	return strings.Join(notes, "; ")
}

// logRemovedMCPTools says which cached tools a complete list no longer has.
// Rules that name them stay as they are.
func logRemovedMCPTools(m *db.MCPServer, live []actool.CoreTool) {
	names := make(map[string]bool, len(live))
	for _, t := range live {
		names[t.Name()] = true
	}
	var removed []string
	for _, name := range m.Tools {
		if !names[name] {
			removed = append(removed, name)
		}
	}
	if len(removed) > 0 {
		log.Printf("[mcp] %q no longer lists %d tools: %q", m.Name, len(removed), removed)
	}
}

// listMCPTools returns the tools of a connected server for one agent run, and
// records its health and tool cache. An incomplete list is used as far as it
// goes and noted in the health, but never saved over the cached one.
func listMCPTools(
	ctx context.Context,
	cl mcpClient,
	m *db.MCPServer,
	updateHealth func(int64, bool, string) error,
	save func(int64, []db.MCPTool) error,
	shared bool,
) ([]actool.CoreTool, bool) {
	ts, err := cl.Tools(ctx)
	incomplete := errors.Is(err, mcphttp.ErrToolListIncomplete)
	if err != nil && !incomplete {
		handleMCPToolsListError(m, err, updateHealth, logMCPFailure, log.Printf)
		return nil, false
	}
	if incomplete {
		logMCPFailure(m.Name, "tools/list", err)
	}
	_ = updateHealth(m.ID, true, mcpListNote(cl, len(ts), err))
	if shared {
		ts = filterSharedBrowserTools(ts)
	}
	if !incomplete {
		syncMCPToolCache(save, m, ts)
	}
	return ts, true
}

// handleMCPToolsListError records a tools/list error without spamming repeated
// runtime failure logs for stdio MCPs that simply have no administrator runtime
// profile configured on the sandbox runner.
func handleMCPToolsListError(
	m *db.MCPServer,
	err error,
	updateHealth func(int64, bool, string) error,
	logFail func(name, stage string, err error),
	logSkip func(format string, args ...any),
) {
	if m == nil || err == nil {
		return
	}
	if isMCPNoRuntimeProfileErr(err) {
		alreadyUnconfigured := m.LastConnectErr != nil && isMCPUnconfiguredErr(*m.LastConnectErr)
		if !alreadyUnconfigured && logSkip != nil {
			logSkip("[mcp] %s skipped: %s (ARTEX_SANDBOX=required)", m.Name, mcpUnconfiguredProfileMsg)
		}
		if updateHealth != nil {
			_ = updateHealth(m.ID, false, mcpUnconfiguredProfilePrefix+mcpUnconfiguredProfileMsg)
		}
		return
	}
	if logFail != nil {
		logFail(m.Name, "tools/list", err)
	}
	if updateHealth != nil {
		_ = updateHealth(m.ID, false, "tools/list: "+err.Error())
	}
}

type taskMCPClient struct {
	runner        sandbox.MCPRunner
	taskID        string
	name          string
	timeout       int
	onUnavailable func(string, error)
}

func connectTaskMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok {
		return nil, fmt.Errorf("task-scoped stdio MCP requires task context (no panel fallback)")
	}
	ex := agent.CurrentSandboxExecutor()
	if ex == nil {
		return nil, fmt.Errorf("MCP runner is not configured")
	}
	r, ok := ex.Runner.(sandbox.MCPRunner)
	if !ok {
		return nil, fmt.Errorf("runner does not support task-scoped stdio MCP")
	}
	timeout := m.TimeoutSeconds * 1000
	if timeout <= 0 {
		timeout = 120000
	}
	if timeout > sandbox.MaxTimeoutMS-10000 {
		timeout = sandbox.MaxTimeoutMS - 10000
	}
	return &taskMCPClient{runner: r, taskID: info.TaskID, name: m.Name, timeout: timeout, onUnavailable: ex.OnUnavailable}, nil
}

// The runner owns the persistent container; an individual agent run cannot
// close a session still used by another agent in the same task.
func (c *taskMCPClient) Close() error { return nil }

func (c *taskMCPClient) request(ctx context.Context, req sandbox.MCPRequest) (sandbox.MCPResponse, error) {
	info, ok := agent.ResolveSandboxRunInfo(ctx)
	if !ok || info.TaskID != c.taskID {
		return sandbox.MCPResponse{}, fmt.Errorf("MCP client cannot cross task boundary")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.timeout)*time.Millisecond)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return sandbox.MCPResponse{}, err
	}
	req.Server, req.TimeoutMS = c.name, c.timeout
	var out sandbox.MCPResponse
	err := agent.SendWithPolicy(ctx, agent.CurrentSandboxExecutor(), func(_ agent.SandboxRunInfo, p agent.RunnerPolicy) error {
		req.ScopeDomains, req.ScopeCIDRs, req.DenyRules, req.Egress = p.ScopeDomains, p.ScopeCIDRs, p.DenyRules, p.Egress
		var err error
		out, err = c.runner.MCP(ctx, c.taskID, req)
		return err
	})
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if agent.RunnerFailureStopsTask(err) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && c.onUnavailable != nil {
		c.onUnavailable(c.taskID, err)
	}
	if err == nil && out.Error != "" {
		err = fmt.Errorf("MCP: %s", out.Error)
	}
	return out, err
}

func (c *taskMCPClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	out, err := c.request(ctx, sandbox.MCPRequest{Method: "list"})
	if err != nil {
		return nil, err
	}
	var tools []actool.CoreTool
	seen := map[string]bool{}
	for _, d := range out.Tools {
		if !strings.HasPrefix(d.Name, "mcp__"+c.name+"__") || seen[d.Name] {
			return nil, fmt.Errorf("invalid MCP tool name")
		}
		seen[d.Name] = true
		tools = append(tools, actool.Build(actool.Spec{Name: d.Name, Description: d.Description, Schema: d.Schema,
			Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
				return permission.AskUser("call MCP tool " + d.Name + "?")
			},
			Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				out, err := c.request(ctx, sandbox.MCPRequest{Method: "call", Name: d.Name, Input: input})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				var result actool.Result
				if json.Unmarshal(out.Result, &result) != nil {
					return actool.Errorf("invalid MCP result"), nil
				}
				result.Extra = nil // remote output never becomes a privileged host message
				return result, nil
			}}))
	}
	return tools, nil
}
