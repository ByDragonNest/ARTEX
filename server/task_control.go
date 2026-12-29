package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const maxBatchControlIDs = 100

var errLocalPauseIncomplete = errors.New("the pause is not complete: processes of the task are still being stopped; wait or retry pause before resuming")

type taskControlResult struct {
	ID     string `json:"id"`
	Paused bool   `json:"paused"`
	Queued bool   `json:"queued"`
	Status string `json:"status"`
}

type intentControlResult struct {
	ID      int64             `json:"id"`
	State   string            `json:"state"`
	Deleted *db.IntentCleanup `json:"deleted,omitempty"`
}

// parsedTaskID carries one requested batch id together with whether it parsed.
// Invalid ids are kept rather than dropped so the response can name them.
type parsedTaskID struct {
	id    string
	valid bool
}

// normalizeBatchTaskIDs trims, canonicalizes and de-duplicates the ids of one
// batch request while preserving the caller's order. Shared by every batch
// endpoint so they agree on what counts as a duplicate.
func normalizeBatchTaskIDs(raw []string) []parsedTaskID {
	seen := map[string]bool{}
	seenInvalid := map[string]bool{}
	taskIDs := make([]parsedTaskID, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		id, valid := canonicalTaskID(trimmed)
		if !valid {
			if seenInvalid[trimmed] {
				continue
			}
			seenInvalid[trimmed] = true
			taskIDs = append(taskIDs, parsedTaskID{id: trimmed})
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		taskIDs = append(taskIDs, parsedTaskID{id: id, valid: true})
	}
	return taskIDs
}

type batchControlItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Status string `json:"status,omitempty"`
	Queued bool   `json:"queued,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (s *Server) resumeAdmissionMode(t *Task) string {
	if t == nil {
		return "resume"
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.QueueMode == "bootstrap" {
		return "bootstrap"
	}
	if lifecycle.FirstRunAt == 0 {
		goals, err := t.Store.ListByKind(db.KindGoal, 1)
		if err == nil && len(goals) == 0 {
			return "bootstrap"
		}
	}
	return "resume"
}

// errPauseTerminal: a finished task has no pause.
var errPauseTerminal = errors.New("cannot pause a task in a terminal state")

// applyTaskControl is shared by the single and batch endpoints. Task resume is
// deliberately limited to paused tasks; reruns and finding follow-ups use
// admitTask directly when they need to revive a terminal task.
func (s *Server) applyTaskControl(t *Task, action string) (taskControlResult, error) {
	return s.applyTaskControlWithCause(t, action, agent.AbortPausedByUser)
}

func (s *Server) applyTaskControlWithCause(t *Task, action string, pauseCause error) (taskControlResult, error) {
	if t == nil {
		return taskControlResult{}, fmt.Errorf("task not found")
	}
	out := taskControlResult{ID: t.ID}
	if err := s.engine.heldError(t.ID); err != nil {
		return out, err
	}
	switch action {
	case "pause":
		s.concMu.Lock()
		defer s.concMu.Unlock()
		current, exists := s.m.Task(t.ID)
		if !exists || current != t || s.engine.IsDeleting(t.ID) {
			return out, fmt.Errorf("task is being deleted, control unavailable")
		}
		if !s.engine.beginTaskOperation(t.ID) {
			return out, fmt.Errorf("task is being deleted, control unavailable")
		}
		defer s.engine.decInflight(t.ID)
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			return out, errPauseTerminal
		}
		if pauseCause == nil {
			pauseCause = agent.AbortPausedByUser
		}
		owner := pauseOwnerOf(pauseCause)
		if lifecycle.Paused || lifecycle.incomplete() {
			owner = strictestOwner(lifecycle.PauseOwner, owner)
		}
		// A settled pause is only repeated to take it over.
		if lifecycle.Paused && !lifecycle.incomplete() && owner == lifecycle.PauseOwner {
			return out, fmt.Errorf("task is already paused")
		}
		keep := errors.Is(pauseCause, agent.AbortSandboxUnavailable)
		// Cancel the runs and the independent chat turn before looking for what
		// they left running, so that nothing starts behind the confirmation.
		s.engine.halt(t.ID, pauseCause)
		var chatCause error = agent.AbortChatPausedWithTask
		if keep {
			chatCause = pauseCause
		}
		s.cancelTaskChat(t.ID, chatCause)
		t.cancelRetests.Store(true)
		_ = s.cancelTaskRetests(t) // a failure is retried by stopLocked
		// Saved before the kill, which may wait for the runner: a restart
		// meanwhile must not start the task again.
		var persistErr error
		if !lifecycle.Paused || owner != lifecycle.PauseOwner {
			owner, persistErr = s.persistPause(t, owner)
		}
		cleanupErr := s.beginStop(t, owner)
		if persistErr != nil {
			// A failed or uncertain write never lets the task go on: it stays
			// stopping until the write is confirmed.
			s.keepUnsaved(t, owner)
			return out, errors.Join(persistErr, cleanupErr)
		}
		out.Paused, out.Status = true, "paused"
		if cleanupErr != nil {
			return out, fmt.Errorf("task paused, but its processes are not confirmed stopped: %w", cleanupErr)
		}
		go s.reconcileConcurrency()
	case "resume":
		// Admission lifts the pause through Engine.Resume, or keeps it as the
		// queue barrier until the task is dequeued. Then the operator's resume
		// also clears the planner recovery state.
		queued, err := s.admitPausedTask(t)
		if err != nil {
			return out, err
		}
		if s.engine.beginTaskOperation(t.ID) {
			s.engine.ResumePlanning(t)
			s.engine.decInflight(t.ID)
		}
		out.Queued = queued
		out.Status = map[bool]string{true: "queued", false: "running"}[queued]
	case "resume_planning":
		// A paused task takes the full resume, which clears the planner
		// recovery state as well. Otherwise only planning is resumed.
		if t.lifecycleSnapshot().Paused {
			return s.applyTaskControlWithCause(t, "resume", pauseCause)
		}
		s.concMu.Lock()
		defer s.concMu.Unlock()
		current, exists := s.m.Task(t.ID)
		if !exists || current != t || s.engine.IsDeleting(t.ID) {
			return out, fmt.Errorf("task is being deleted, control unavailable")
		}
		if !s.engine.beginTaskOperation(t.ID) {
			return out, fmt.Errorf("task is being deleted, control unavailable")
		}
		defer s.engine.decInflight(t.ID)
		lifecycle := t.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) {
			return out, fmt.Errorf("a terminal task cannot resume planning")
		}
		if lifecycle.incomplete() {
			return out, errLocalPauseIncomplete
		}
		if lifecycle.Paused {
			return out, fmt.Errorf("task was paused meanwhile, resume it instead")
		}
		// A queued task keeps its Engine pause: it is the admission barrier,
		// lifted when the task is dequeued.
		if !lifecycle.Queued {
			s.engine.Resume(t)
		}
		s.engine.ResumePlanning(t)
		out.Queued = lifecycle.Queued
		out.Status = map[bool]string{true: "queued", false: "running"}[lifecycle.Queued]
	default:
		return out, fmt.Errorf("action must be pause|resume|resume_planning")
	}
	slog.Info("[task] task state changed", "task_id", t.ID, "action", map[string]string{"pause": "paused", "resume": "resumed", "resume_planning": "planning resumed"}[action])
	return out, nil
}

// intentSummaryOf extracts the summary from the intent payload so the deletion notification has a record before the intent node disappears (hard delete).
func intentSummaryOf(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
	}
	return ""
}

func (s *Server) applyIntentControl(ctx context.Context, t *Task, iid int64, action, reason, mode string) (intentControlResult, error) {
	out := intentControlResult{ID: iid}
	node, err := t.Store.GetNode(iid)
	if err != nil {
		return out, err
	}
	if node == nil {
		if inherited, sourceErr := t.Store.GetNodeWithSources(iid); sourceErr == nil && inherited != nil && inherited.Inherited {
			return out, fmt.Errorf("inherited intents are read-only and cannot be controlled")
		}
		return out, fmt.Errorf("intent not found")
	}
	if node.Kind != db.KindIntent {
		return out, fmt.Errorf("node is not an intent")
	}
	switch action {
	case "pause", "pause_handoff":
		if node.State != "running" {
			return out, fmt.Errorf("only running intents can be paused")
		}
		var ctrlErr error
		if action == "pause_handoff" {
			ctrlErr = s.engine.ControlWorkWithCause(ctx, iid, "pause", agent.AbortOperatorHandoff)
		} else {
			ctrlErr = s.engine.ControlWork(ctx, iid, "pause")
		}
		if ctrlErr != nil {
			return out, ctrlErr
		}
		out.State = "paused"
	case "resume":
		if node.State != "paused" {
			return out, fmt.Errorf("only paused intents can be resumed")
		}
		changed, err := t.Store.CompareAndSetIntentState(iid, "paused", "open")
		if err != nil {
			return out, err
		}
		if !changed {
			return out, fmt.Errorf("%w: intent is no longer in the paused state", db.ErrIntentStateConflict)
		}
		t.Notify()
		out.State = "open"
	case "cancel":
		// Deletion supports two modes:
		//   soft (default, soft delete): the intent moves to state='deleted', the deletion
		//     reason goes into the delete_reason field; the intent node and all outputs/lineage are kept, and no extra fact is hung on the graph.
		//   hard (hard delete): physically deletes the intent and the exclusive descendants "supported only by it" (cascading to leaves),
		//     avoiding orphaned data; shared nodes, goals, and the task root fact are kept.
		// Both modes use the cancelled trigger to inform the planner (intent content + deletion reason) so it can replan accordingly.
		if node.State != "running" && node.State != "paused" && node.State != "open" {
			return out, fmt.Errorf("only open/running/paused intents can be deleted")
		}
		reason = strings.TrimSpace(reason)
		if reason == "" {
			return out, fmt.Errorf("a deletion reason is required")
		}
		if node.State == "running" {
			if err := s.engine.ControlWork(ctx, iid, "cancel"); err != nil {
				return out, err
			}
		}
		summary := intentSummaryOf(node)
		if mode == "hard" {
			cleanup, err := t.Store.CancelIntent(iid)
			if err != nil {
				return out, err
			}
			s.cancelWorkerSide(t.ID, t.ExpID, iid)
			t.NotifyCancelled(iid, summary, reason)
			out.Deleted = &cleanup
			out.State = "" // node deleted; the frontend removes it from the list via Deleted
		} else {
			if _, err := t.Store.SoftDeleteIntent(iid, reason); err != nil {
				return out, err
			}
			s.cancelWorkerSide(t.ID, t.ExpID, iid)
			t.NotifyCancelled(iid, summary, reason)
			out.State = db.StateIntentDeleted
		}
	default:
		return out, fmt.Errorf("action must be pause|resume|cancel")
	}
	return out, nil
}

func (s *Server) controlTasksBatch(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req struct {
		TaskIDs []string `json:"task_ids"`
		Action  string   `json:"action"`
		// ConfirmDirectEgress confirms a resume while the sandbox is off and a
		// global proxy is set.
		ConfirmDirectEgress bool `json:"confirm_direct_egress"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	if req.Action == "resume" && s.directEgressRefused(req.ConfirmDirectEgress) {
		writeDirectEgress(w)
		return
	}
	taskIDs := normalizeBatchTaskIDs(req.TaskIDs)
	if len(taskIDs) == 0 || len(taskIDs) > maxBatchControlIDs {
		writeErr(w, 400, fmt.Sprintf("task_ids count must be 1-%d", maxBatchControlIDs))
		return
	}
	if req.Action == "pause" {
		s.haltTasks(taskIDs)
	}
	items := make([]batchControlItem, 0, len(taskIDs))
	for _, parsed := range taskIDs {
		item := batchControlItem{ID: parsed.id}
		if !parsed.valid {
			item.Error = "bad task id"
			items = append(items, item)
			continue
		}
		t, ok := s.m.Task(parsed.id)
		if !ok {
			item.Error = "task not found"
			items = append(items, item)
			continue
		}
		result, err := s.applyTaskControl(t, req.Action)
		if err != nil {
			item.Error = err.Error()
		} else {
			item.OK, item.Status, item.Queued = true, result.Status, result.Queued
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// haltTasks stops and saves the pause of every task of a batch before the
// per-task kills, which are sequential and may each wait for the runner. The
// task stays "stopping" until its turn; should that never come, the delayed
// retry stops it.
func (s *Server) haltTasks(ids []parsedTaskID) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	owner := pauseOwnerOf(agent.AbortPausedByUser)
	for _, parsed := range ids {
		t, ok := s.m.Task(parsed.id)
		if !parsed.valid || !ok || s.engine.IsDeleting(t.ID) {
			continue
		}
		state := t.lifecycleSnapshot()
		if state.Paused || isTerminalStatus(state.Status) {
			continue
		}
		s.engine.halt(t.ID, agent.AbortPausedByUser)
		s.cancelTaskChat(t.ID, agent.AbortChatPausedWithTask)
		t.cancelRetests.Store(true)
		_ = s.cancelTaskRetests(t)
		saved, err := s.persistPause(t, owner)
		seq := markStopping(t, saved)
		s.holdTriggers()
		if err != nil {
			log.Printf("[pause] task %s: %v", t.ID, err)
			s.keepUnsaved(t, saved)
			continue
		}
		go s.retryStop(t, seq, stopRetryMax, false)
	}
}
