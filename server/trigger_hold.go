package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// What a task's triggers start (mostly the reports of its findings) is paid work
// of that task. A pause stops the runs in flight and sets the queued fires aside;
// they run from the beginning once the task resumes. A deletion stops and drops
// them. What is set aside is saved, so that a restart does not lose it.

// schedKeyHeldTriggers is the scheduler_state key of the saved fires.
const schedKeyHeldTriggers = "held_triggers"

// triggerRun is one fire (or merged group) in flight, or one answer to a message
// a person wrote in the conversation of a fire. Guarded by queueMu, except
// ctx, which never changes.
type triggerRun struct {
	item    triggeredRun
	ctx     context.Context // ends the run together with its task
	cancel  context.CancelCauseFunc
	conv    int64
	stopped bool // by a pause or a deletion
	manual  bool // a person's message: once stopped, it does not start again
	// ownPause is the task this run paused with the pause_task tool: its events
	// were handled, and starting them again would pause it again after each resume.
	ownPause int64
}

// fires are the queued events that start again after the run was stopped.
func (r *triggerRun) fires() []triggeredRun {
	if r.manual {
		return nil
	}
	parts := r.item.parts
	if len(parts) == 0 {
		parts = []triggeredRun{r.item}
	}
	var out []triggeredRun
	for _, it := range parts {
		if it.run = nil; r.ownPause == 0 || it.taskID != r.ownPause {
			out = append(out, it)
		}
	}
	return out
}

// triggerHold reports whether a fire of this task has to wait. It reads the saved
// or announced state only: the engine's barrier is also up for a moment while a
// task is admitted. A task missing from memory (not loaded yet, archived) holds
// too; dropGoneTriggers forgets the fires of those that no longer exist. A
// finished task holds nothing: its reports are written after its end.
func (s *Server) triggerHold(taskID int64) bool {
	if taskID <= 0 || s.m == nil || s.engine == nil {
		return false
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return true
	}
	state := t.lifecycleSnapshot()
	return s.engine.IsDeleting(t.ID) || state.incomplete() || (state.Paused && !isTerminalStatus(state.Status))
}

// stops reports whether the state of a task it works for ends this run. A person
// may go on writing in the conversation of a task that is no longer there.
func (s *Server) stops(run *triggerRun, taskID int64) (t *Task, stop bool) {
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	return t, (ok || !run.manual) && s.triggerHold(taskID)
}

// takeHeldLocked moves the fires that have to wait out of an agent's queue.
func (s *Server) takeHeldLocked(agentKey string) {
	ready := s.triggerQ[agentKey][:0:0]
	for _, it := range s.triggerQ[agentKey] {
		if s.triggerHold(it.taskID) {
			s.triggerHeld = append(s.triggerHeld, it)
		} else {
			ready = append(ready, it)
		}
	}
	s.triggerQ[agentKey] = ready
}

// holdTriggers cancels the runs in flight of tasks that were paused or deleted,
// and sets their queued fires aside. A run merged from several tasks stops if one
// of them did; the fires of the others start again at once.
func (s *Server) holdTriggers() {
	type stop struct {
		task  *Task
		agent string
	}
	var stops []stop
	s.queueMu.Lock()
	for run := range s.triggerRuns {
		if run.stopped {
			continue
		}
		for _, id := range run.item.sourceTaskIDs {
			t, held := s.stops(run, id)
			if !held {
				continue
			}
			cause := agent.AbortTaskDeleted
			if t != nil && !s.engine.IsDeleting(t.ID) {
				cause = agent.AbortTriggerHeld
				if run.manual {
					cause = agent.AbortTaskTurnPaused
				} else if run.ownPause != id {
					stops = append(stops, stop{t, run.item.agentKey})
				}
			}
			run.stopped = true
			run.cancel(cause)
			break
		}
	}
	for agentKey := range s.triggerQ {
		s.settleQueueLocked(agentKey)
	}
	s.queueMu.Unlock()
	for _, x := range stops {
		s.engine.emitActivity(x.task, db.Activity{Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("Run of agent %s for this task stopped with the pause; it starts again from the beginning once the pause is over", x.agent)})
	}
	s.saveHeldTriggers()
}

// releaseHeldTriggers queues the fires that no longer have to wait. They enter as
// new ones, so the gate, Turbo, the visible tasks and the agent's policy are read
// again.
func (s *Server) releaseHeldTriggers() {
	if s.chatAgentRef() == nil || s.ctx.Err() != nil {
		return
	}
	var ready, waiting []triggeredRun
	s.queueMu.Lock()
	for _, it := range s.triggerHeld {
		if s.triggerHold(it.taskID) {
			waiting = append(waiting, it)
		} else {
			ready = append(ready, it)
		}
	}
	s.triggerHeld = waiting
	s.queueMu.Unlock()
	for _, it := range ready {
		s.StartTriggeredRun(it.agentKey, it.title, it.message, it.taskID, it.mergeable, it.taskDesc, it.taskGoal)
	}
}

// dropGoneTriggers forgets the held fires of tasks and agents that were deleted.
// An archived task keeps its own until it is restored. A failed read keeps
// everything.
func (s *Server) dropGoneTriggers() {
	missing, agents := map[int64]bool{}, map[string]bool{}
	s.queueMu.Lock()
	for _, it := range s.triggerHeld {
		agents[it.agentKey] = true
		if _, ok := s.m.Task(strconv.FormatInt(it.taskID, 10)); !ok && it.taskID > 0 {
			missing[it.taskID] = true
		}
	}
	s.queueMu.Unlock()
	for id := range missing {
		exists, err := s.m.pg.TaskExists(id)
		if err != nil || exists {
			delete(missing, id)
		}
	}
	for key := range agents {
		if exists, err := s.m.pg.AgentExists(key); err != nil || exists {
			delete(agents, key)
		}
	}
	if len(missing) == 0 && len(agents) == 0 {
		return
	}
	s.queueMu.Lock()
	s.triggerHeld = slices.DeleteFunc(s.triggerHeld, func(it triggeredRun) bool {
		gone := missing[it.taskID] || agents[it.agentKey]
		if gone {
			log.Printf("[trigger] waiting run of %s for task %d dropped: one of the two was deleted", it.agentKey, it.taskID)
		}
		return gone
	})
	s.queueMu.Unlock()
}

// pumpTriggers is the scheduler's periodic pass over the trigger runs: it stops
// what must not run, starts what no longer waits and saves what still does.
func (s *Server) pumpTriggers() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	s.loadHeldTriggers()
	s.dropGoneTriggers()
	s.holdTriggers()
	s.releaseHeldTriggers()
	s.saveHeldTriggers()
}

// pausesOwnTask notes that the trigger run making this tool call pauses a task it
// works for. undo takes it back when the pause failed.
func (s *Server) pausesOwnTask(ctx context.Context, taskID string) (undo func()) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	conv := intercept.ConvIDFromContext(ctx)
	if err != nil || conv == 0 {
		return func() {}
	}
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	for run := range s.triggerRuns {
		if run.conv == conv && slices.Contains(run.item.sourceTaskIDs, id) {
			run.ownPause = id
			return func() {
				s.queueMu.Lock()
				defer s.queueMu.Unlock()
				if !run.stopped {
					run.ownPause = 0
				}
			}
		}
	}
	return func() {}
}

// beginTaskTurn registers the answer to a person's message in the conversation of
// a fire, so that a pause or a deletion of its tasks ends it too. It is refused
// while one of them is held. A conversation without tasks has no such turn.
func (s *Server) beginTaskTurn(c *db.Conversation) (*triggerRun, error) {
	if len(c.SourceTaskIDs) == 0 {
		return nil, nil
	}
	run := &triggerRun{manual: true, conv: c.ID, item: triggeredRun{agentKey: c.AgentKey, sourceTaskIDs: c.SourceTaskIDs}}
	run.ctx, run.cancel = context.WithCancelCause(context.Background())
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	for _, id := range c.SourceTaskIDs {
		if t, held := s.stops(run, id); held {
			run.cancel(nil)
			if s.engine.IsDeleting(t.ID) {
				return nil, fmt.Errorf("task #%d, which this conversation works for, is being deleted or archived", id)
			}
			if isTerminalStatus(t.lifecycleSnapshot().Status) {
				return nil, fmt.Errorf("task #%d, which this conversation works for, is still being stopped: try again shortly", id)
			}
			return nil, fmt.Errorf("task #%d, which this conversation works for, is paused: resume it, then send the message again", id)
		}
	}
	if s.triggerRuns == nil {
		s.triggerRuns = map[*triggerRun]struct{}{}
	}
	s.triggerRuns[run] = struct{}{}
	return run, nil
}

func (s *Server) endTaskTurn(run *triggerRun) {
	if run == nil {
		return
	}
	run.cancel(nil)
	s.queueMu.Lock()
	delete(s.triggerRuns, run)
	s.queueMu.Unlock()
}

// triggersPending reports whether a run of this task is in flight or, with
// queued, about to start.
func (s *Server) triggersPending(taskID int64, queued bool) bool {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	for run := range s.triggerRuns {
		if slices.Contains(run.item.sourceTaskIDs, taskID) {
			return true
		}
	}
	if queued {
		for _, items := range s.triggerQ {
			if slices.ContainsFunc(items, func(it triggeredRun) bool { return it.taskID == taskID }) {
				return true
			}
		}
	}
	return false
}

// drainTriggeredRuns stops the runs of a task being deleted or archived and waits
// for them, so that none writes about a task that is no longer there.
func (s *Server) drainTriggeredRuns(ctx context.Context, taskID string) error {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return err
	}
	s.holdTriggers()
	for s.triggersPending(id, false) {
		select {
		case <-ctx.Done():
			return errors.New("a conversation of the task is still stopping; try again")
		case <-time.After(10 * time.Millisecond):
		}
	}
	return nil
}

// heldFire is a saved fire. What it may do is not saved: it is read again when the
// fire is released.
type heldFire struct {
	AgentKey  string `json:"agent_key"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	TaskID    int64  `json:"task_id"`
	TaskDesc  string `json:"task_desc,omitempty"`
	TaskGoal  string `json:"task_goal,omitempty"`
	Mergeable bool   `json:"mergeable,omitempty"`
}

// saveHeldTriggers stores the fires that wait, if they changed.
func (s *Server) saveHeldTriggers() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	if !s.heldLoaded {
		return // would overwrite what is still to be read
	}
	held := []heldFire{}
	add := func(items []triggeredRun) {
		for _, it := range items {
			held = append(held, heldFire{it.agentKey, it.title, it.message, it.taskID, it.taskDesc, it.taskGoal, it.mergeable})
		}
	}
	s.queueMu.Lock()
	for run := range s.triggerRuns {
		if run.stopped { // about to be set aside, except what can start again at once
			add(slices.DeleteFunc(run.fires(), func(it triggeredRun) bool { return !s.triggerHold(it.taskID) }))
		}
	}
	add(s.triggerHeld)
	s.queueMu.Unlock()
	raw, err := json.Marshal(held)
	if err != nil || string(raw) == s.heldSaved {
		return
	}
	if err := s.m.pg.SetSchedState(schedKeyHeldTriggers, string(raw)); err != nil {
		log.Printf("[trigger] save the waiting runs failed: %v", err)
		return // the next pass tries again
	}
	s.heldSaved = string(raw)
}

// loadHeldTriggers reads the saved fires, once, after a start.
func (s *Server) loadHeldTriggers() {
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	if s.heldLoaded {
		return
	}
	raw, err := s.m.pg.GetSchedState(schedKeyHeldTriggers)
	if err != nil {
		log.Printf("[trigger] read the waiting runs failed: %v", err)
		return
	}
	var saved []heldFire
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &saved); err != nil {
			log.Printf("[trigger] the saved waiting runs cannot be read and are dropped: %v", err)
		}
	}
	s.heldLoaded, s.heldSaved = true, raw
	var held []triggeredRun
	for _, f := range saved {
		it := triggeredRun{agentKey: f.AgentKey, title: f.Title, message: f.Message, taskID: f.TaskID, taskDesc: f.TaskDesc, taskGoal: f.TaskGoal, mergeable: f.Mergeable}
		held = append(held, it)
	}
	s.queueMu.Lock()
	s.triggerHeld = append(held, s.triggerHeld...)
	s.queueMu.Unlock()
}
