package server

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

// callerView is what the agent behind one tool call may see (D-21).
type callerView struct {
	tasks   []int64 // the task(s) it works for
	visible []int64 // the tasks whose traffic, graph and findings it may read
	retest  *db.FindingRetest
	wide    bool // the operator opened the whole traffic to this chat
	// denied: a chat that works for tasks the server can no longer tell. It
	// reads no task data, and is not the operator's chat.
	denied bool
}

// bound reports a caller that works for a task: the rule between tasks applies
// to it. A chat the operator opened without a task has none.
func (v callerView) bound() bool { return len(v.tasks) > 0 || v.retest != nil || v.denied }

// names reports a task the caller's tools may name: any one for the operator's
// own chat, a visible one for a caller that works for a task.
func (v callerView) names(taskID string) bool {
	if !v.bound() {
		return true
	}
	id, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64)
	return err == nil && slices.Contains(v.visible, id)
}

// caller is the one function that decides what an agent sees, from the server's
// context only: a retest conversation, a task run, the trigger that started the
// chat, or the operator's own chat. An error means "nothing", never "all".
func (m *Manager) caller(ctx context.Context) (v callerView, err error) {
	conv := intercept.ConvIDFromContext(ctx)
	var c *db.Conversation
	if conv > 0 {
		if v.retest, err = m.pg.FindingRetestForConversation(ctx, conv); err != nil {
			return callerView{}, err
		}
		if c, err = m.pg.GetConversation(conv); err != nil {
			return callerView{}, err
		}
	}
	switch ri := agent.RunInfoFrom(ctx); {
	case v.retest != nil:
		f, err := m.pg.GetFinding(v.retest.FindingID)
		if err != nil {
			return callerView{}, err
		}
		if f != nil && f.TaskID != nil {
			v.tasks = []int64{*f.TaskID}
		}
	case ri.TaskID > 0:
		v.tasks = []int64{ri.TaskID}
	case c != nil && c.AgentKey == db.FindingRetestAgentKey:
		v.denied = true // its retest went with the finding
	default:
		if c != nil {
			v.tasks = c.SourceTaskIDs
		}
		if len(v.tasks) == 0 {
			v.tasks = agent.SourceTasksFrom(ctx)
		}
		if len(v.tasks) == 0 && c != nil && c.SourceTaskIDs == nil {
			if v.denied, err = m.pg.TriggerChatWithoutSources(ctx, conv); err != nil {
				return callerView{}, err
			}
		}
	}
	// Several tasks (merged triggers): only what every one of them sees.
	for i, id := range v.tasks {
		ids, err := m.pg.VisibleTaskIDs(ctx, id)
		if err != nil {
			return callerView{}, err
		}
		if i == 0 {
			v.visible = ids
		} else {
			v.visible = slices.DeleteFunc(v.visible, func(other int64) bool { return !slices.Contains(ids, other) })
		}
	}
	v.wide = !v.bound() && c != nil && c.TrafficWide
	return v, nil
}

func trafficOwners(ids []int64) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strconv.FormatInt(id, 10)
	}
	return out
}

// trafficScope is the traffic store's resolver for the agent tools.
func (m *Manager) trafficScope(ctx context.Context) (traffic.Scope, error) {
	v, err := m.caller(ctx)
	if err != nil {
		return traffic.Scope{}, err
	}
	scope := traffic.Scope{TaskIDs: trafficOwners(v.visible), AllTasks: v.wide}
	if v.retest != nil && v.retest.ConversationID != nil {
		scope.TaskIDs = append(scope.TaskIDs, "retest-"+strconv.FormatInt(*v.retest.ConversationID, 10))
	}
	if len(v.tasks) > 0 {
		var targets []declaredSignalTarget
		for _, id := range v.tasks {
			t, err := m.declaredScopeTargets(id)
			if err != nil {
				return traffic.Scope{}, err
			}
			targets = append(targets, t...)
		}
		scope.HostInScope = func(host string) bool {
			return slices.ContainsFunc(targets, func(t declaredSignalTarget) bool {
				return host == t.Host || t.IncludeSubdomains && strings.HasSuffix(host, "."+t.Host)
			})
		}
	}
	return scope, nil
}

func (m *Manager) declaredScopeTargets(taskID int64) ([]declaredSignalTarget, error) {
	grants, err := m.pg.TaskEgressGrants(taskID)
	if err != nil {
		return nil, err
	}
	var rows []db.TaskScope
	if m.assets != nil {
		if rows, err = m.assets.ListTaskScope(taskID); err != nil {
			return nil, err
		}
	}
	return extractDeclaredSignalTargets(grants, rows), nil
}

// agentTraffic is the evidence store as the agents get it: a finding can only
// carry traffic the caller may see, or a foreign ID would copy it into its task.
type agentTraffic struct {
	*evidence.Store
	m *Manager
}

func (a agentTraffic) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	if err := a.m.checkTrafficRefs(ctx, refs); err != nil {
		return nil, err
	}
	return a.Store.Record(ctx, in, refs)
}

func (m *Manager) checkTrafficRefs(ctx context.Context, refs []db.TrafficRef) error {
	if len(refs) == 0 {
		return nil
	}
	if m.traffic == nil {
		return errors.New("traffic recording store unavailable")
	}
	scope, err := m.trafficScope(ctx)
	if err != nil {
		return err
	}
	ids := make([]string, len(refs))
	for i, ref := range refs {
		ids[i] = strings.TrimSpace(ref.TrafficID)
	}
	return m.traffic.Visible(traffic.WithScope(ctx, scope), ids...)
}

func (s *Server) agentEvidence() agentTraffic { return agentTraffic{Store: s.evidenceStore(), m: s.m} }
