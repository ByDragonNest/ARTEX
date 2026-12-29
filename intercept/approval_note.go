package intercept

import (
	"slices"
	"sync"
	"time"
)

// ApprovalNote describes, for the approval card, what a persistence call would
// change. state fingerprints what the note describes; the tool compares it with
// the state it finds when it runs. Both are empty when there is nothing to add.
type ApprovalNote func(tool string, input []byte) (note, state string)

// maxNotedApprovals bounds the states of approved calls that have not run yet;
// past it the oldest is dropped, and its call is refused.
const maxNotedApprovals = 256

// approvalTTL bounds how long an approved state waits for its call, which runs
// right after the guard: one that never ran leaves nothing to reuse later.
const approvalTTL = 5 * time.Minute

type approvalNotes struct {
	mu     sync.Mutex
	f      ApprovalNote
	states []grantedState   // approved calls that have not run, oldest first
	now    func() time.Time // nil: time.Now
}

type grantedState struct {
	key string // tool and state shown
	at  time.Time
}

func (a *approvalNotes) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// SetApprovalNote installs the server's description of persistence calls.
func (i *Interceptor) SetApprovalNote(f ApprovalNote) {
	i.approval.mu.Lock()
	defer i.approval.mu.Unlock()
	i.approval.f = f
}

// noteApproval adds the note to an ask and keeps, on the decision, the state it
// showed. The state counts only once GrantApproval records it.
func (i *Interceptor) noteApproval(d *Decision, tool string, input []byte) {
	i.approval.mu.Lock()
	f := i.approval.f
	i.approval.mu.Unlock()
	if f == nil || d.Action != "ask" {
		return
	}
	note, state := f(tool, input)
	if note != "" {
		d.Message += "\n" + note
	}
	if state != "" {
		d.approval = tool + ":" + state
	}
}

// GrantApproval records the state the card of this decision showed. The guard
// calls it for a call it lets through, so that a card still waiting, refused,
// expired or blocked by a later check approves nothing.
func (i *Interceptor) GrantApproval(d Decision) {
	if i == nil || d.approval == "" {
		return
	}
	i.approval.mu.Lock()
	defer i.approval.mu.Unlock()
	if len(i.approval.states) >= maxNotedApprovals {
		i.approval.states = i.approval.states[1:]
	}
	i.approval.states = append(i.approval.states, grantedState{d.approval, i.approval.clock()})
}

// ConsumeApproval reports whether an approved card showed this state for tool,
// and forgets that approval: each one covers one run, within approvalTTL.
func (i *Interceptor) ConsumeApproval(tool, state string) bool {
	if i == nil {
		return false
	}
	i.approval.mu.Lock()
	defer i.approval.mu.Unlock()
	now := i.approval.clock()
	i.approval.states = slices.DeleteFunc(i.approval.states, func(g grantedState) bool { return now.Sub(g.at) > approvalTTL })
	n := slices.IndexFunc(i.approval.states, func(g grantedState) bool { return g.key == tool+":"+state })
	if n < 0 {
		return false
	}
	i.approval.states = slices.Delete(i.approval.states, n, n+1)
	return true
}
