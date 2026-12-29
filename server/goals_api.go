package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// maxWaiverReasonRunes caps an operator sign-off reason. The reason is stored in
// the goal payload and rendered into the planner prompt (agent/planner.go), so an
// unbounded value would be copied into every plan for that task.
const maxWaiverReasonRunes = 500

// waiverReason validates an operator sign-off reason: non-empty after trimming,
// bounded, and free of control characters. A NUL byte in particular is rejected
// here because PostgreSQL text cannot store it (the write would fail with a raw
// storage error instead of a 400).
func waiverReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if reason == "" {
		return "", fmt.Errorf("waiving a goal requires a reason")
	}
	if n := utf8.RuneCountInString(reason); n > maxWaiverReasonRunes {
		return "", fmt.Errorf("waiver reason is %d characters; the maximum is %d", n, maxWaiverReasonRunes)
	}
	for _, r := range reason {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("waiver reason must not contain control characters")
		}
	}
	return reason, nil
}

// Human CRUD endpoints for the overview "Goal Management" card. They write the same goal nodes
// as the agent-side set_goals tool, but the entry point here is a human editing in the UI;
// add/edit reuse the "revive task" logic (admitTask resume: terminal→running, lift the pause,
// queue when needed), delete does not revive (product decision). Each handler uses beginTaskOperation/decInflight to avoid racing task deletion (matching intent CRUD).

// listGoals returns all goals of this task (text/vulnclass/state split out) for the goal-management card to render.
func (s *Server) listGoals(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"goals": goalDTOs(goals)})
}

// addGoal manually adds one goal: persist it (under the task root's spawns edge) → record
// a "goal added" trigger to wake the planner → revive the task so it re-judges completion against the new goal.
func (s *Server) addGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot add goal")
		return
	}
	defer s.engine.decInflight(t.ID)

	var body struct {
		// ConfirmDirectEgress: see directEgressRefused.
		ConfirmDirectEgress bool   `json:"confirm_direct_egress"`
		Text                string `json:"text"`
		VulnClass           string `json:"vulnclass"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if s.directEgressRefused(body.ConfirmDirectEgress) {
		writeDirectEgress(w)
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "Goal text cannot be empty")
		return
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(body.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	id, err := t.Store.AddGoal(payload, "human")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if of, _ := t.Store.OriginFactID(); of > 0 && id > 0 {
		_ = t.Store.Link(of, db.RelSpawns, id) // goal descends from the task root (origin fact)
	}
	t.NotifyGoal([]string{text}) // record a "human added a goal: …" trigger and wake the planner
	t.operatorSpoke()            // agents add goals through NotifyGoal too: only this request is the operator
	s.reviveTask(t)              // pull a completed/paused task back to running
	node, _ := t.Store.GetNode(id)
	if node == nil {
		writeErr(w, 500, "failed to read the goal back after writing")
		return
	}
	writeJSON(w, 200, goalDTO(node))
}

// editGoal manually edits a goal's text (and vulnclass), or — with
// {"state":"abandoned","reason":"…"} — waives the goal: an operator sign-off that
// the goal is settled without verified agent evidence (the prove_goal verification
// gate stays untouched for agents). Update the store → record a trigger to wake
// the planner → revive the task so it re-judges completion against the remaining goals.
func (s *Server) editGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot edit goal")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	var body struct {
		// ConfirmDirectEgress: see directEgressRefused.
		ConfirmDirectEgress bool   `json:"confirm_direct_egress"`
		Text                string `json:"text"`
		VulnClass           string `json:"vulnclass"`
		State               string `json:"state"`
		Reason              string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if s.directEgressRefused(body.ConfirmDirectEgress) {
		writeDirectEgress(w)
		return
	}
	// Operator waiver: settle the goal as abandoned with a recorded reason,
	// preserving the goal record and its audit trail (unlike delete). The
	// prove_goal verification gate is not involved — this is an explicit human
	// sign-off, and only an open goal can be waived.
	if body.State == "abandoned" {
		reason, err := waiverReason(body.Reason)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if strings.TrimSpace(body.Text) != "" || strings.TrimSpace(body.VulnClass) != "" {
			writeErr(w, 400, "a waiver cannot also edit text or vulnclass; use a separate request")
			return
		}
		node, err := t.Store.GetNode(gid)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if node == nil || node.Kind != db.KindGoal {
			writeErr(w, 404, "goal not found")
			return
		}
		if node.State != "open" {
			writeErr(w, 409, fmt.Sprintf("only an open goal can be waived (goal is %q)", node.State))
			return
		}
		// Notify with the text the store actually waived: a concurrent edit can
		// change the goal between reading it above and the atomic update, and the
		// planner must be told about the goal that really closed.
		waivedText, err := t.Store.WaiveGoal(gid, reason, s.approver(r))
		if err != nil {
			// A concurrent edit or settle can slip between the state check above and
			// the atomic update. That is a conflict, not a server error.
			if cur, gerr := t.Store.GetNode(gid); gerr == nil && cur != nil && cur.Kind == db.KindGoal && cur.State != "open" {
				writeErr(w, 409, fmt.Sprintf("only an open goal can be waived (goal is %q)", cur.State))
				return
			}
			writeErr(w, 500, err.Error())
			return
		}
		t.NotifyGoalWaived(waivedText, reason) // record an "operator signed off goal" trigger and wake the planner
		s.reviveTask(t)                        // same as add: revive the task to re-judge the remaining goals
		updated, _ := t.Store.GetNode(gid)
		if updated == nil {
			writeErr(w, 500, "failed to read the goal back after waiver")
			return
		}
		writeJSON(w, 200, goalDTO(updated))
		return
	}
	if body.State != "" {
		writeErr(w, 400, "state must be \"abandoned\" (operator waiver with a reason); editing text/vulnclass uses a request without state")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "Goal text cannot be empty")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "goal not found")
		return
	}
	// Only an open goal has an editable payload. A settled goal (met or waived)
	// carries its sign-off inside that payload and the update replaces the whole
	// payload, so editing it here would silently erase who settled it, when, and
	// why. The store enforces the same guard for a request that races this check.
	if node.State != "open" {
		writeErr(w, 409, fmt.Sprintf("only an open goal can be edited (goal is %q); a settled goal keeps its sign-off", node.State))
		return
	}
	oldText := goalDTO(node).Text
	if err := t.Store.UpdateGoalPayload(gid, text, strings.TrimSpace(body.VulnClass)); err != nil {
		if cur, _ := t.Store.GetNode(gid); cur != nil && cur.Kind == db.KindGoal && cur.State != "open" {
			writeErr(w, 409, fmt.Sprintf("only an open goal can be edited (goal is %q); a settled goal keeps its sign-off", cur.State))
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	t.NotifyGoalEdited(oldText, text) // record a "human changed the goal from old to new" trigger and wake the planner
	s.reviveTask(t)                   // same as add: revive the task to re-judge the new goal
	updated, _ := t.Store.GetNode(gid)
	if updated == nil {
		writeErr(w, 500, "failed to read the goal back after update")
		return
	}
	writeJSON(w, 200, goalDTO(updated))
}

// deleteGoal manually deletes one goal (hard delete, cascades edges/anchors): delete from
// the store → record a "user deleted goal X" trigger to wake the planner to re-judge the remaining goals. Per product decision, deleting does [not] revive the task.
func (s *Server) deleteGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot delete goal")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "goal not found")
		return
	}
	text := goalDTO(node).Text
	if err := t.Store.DeleteGoal(gid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.NotifyGoalDeleted(text) // record a "human deleted the goal: …" trigger and wake the planner (task not revived)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// reopenGoal is the operator taking back a met goal whose proof they do not
// accept: the goal is open again, the planner is woken and the task revived. It
// is a console action only, never a tool of the agents or the bots.
func (s *Server) reopenGoal(w http.ResponseWriter, r *http.Request) {
	if _, ok := requestPrincipal(r); !ok {
		writeErr(w, 403, "only an operator can reopen a goal")
		return
	}
	gid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	taskID, err := s.m.pg.GoalTaskID(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		writeErr(w, 404, "goal not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot reopen goal")
		return
	}
	defer s.engine.decInflight(t.ID)
	if s.directEgressRefused(confirmedDirectEgress(r)) {
		writeDirectEgress(w)
		return
	}
	text, rejected, err := t.Store.ReopenGoal(r.Context(), gid)
	if errors.Is(err, db.ErrGoalNotMet) {
		writeErr(w, 409, "only a met goal can be reopened")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.NotifyGoalReopened(text, rejected)
	// As reviveTaskFromChat: reviewing a proof does not lift anybody's pause.
	// The error is kept to tell the operator why the task did not start.
	_, reviveErr := s.admit(t, "resume", false, false, true)
	updated, err := t.Store.GetNode(gid)
	if err != nil || updated == nil {
		writeErr(w, 500, "failed to read the goal back after reopening")
		return
	}
	out := struct {
		GoalDTO
		Warning string `json:"warning,omitempty"`
	}{GoalDTO: goalDTO(updated)}
	if reviveErr != nil {
		out.Warning = "the goal is open again, but the task was not resumed: " + reviveErr.Error()
	}
	writeJSON(w, 200, out)
}

// The descriptions prove_goal and record_capability were seeded with before a
// capability stopped proving a goal by itself.
const (
	oldProveGoalDescription        = "Call when you judge that a finding/fact proves a goal met: links the evidence node to the goal node and marks the goal met. Evidence must belong to this task (facts or findings from linked tasks cannot close this task's goals). A finding closes a goal ONLY when it has at least one server-verified bound traffic_ref whose host matches the finding's asset (recomputed from current bindings, so a later bind_finding_traffic counts); an unbound finding stays recorded and visible but cannot close a goal. Non-HTTP goals (TCP, DNS, cloud without packets) can close with an observed task-scoped tool_output fact tied to a recorded tool_result activity in this task, or an observed operator_input fact that quotes a human message in this task. Facts with missing, unverified, or legacy provenance fail closed. A finding whose triage status is false_positive, duplicate, or ignored is refused. Any other evidence is refused and the goal stays open. A goal the operator has waived (abandoned) is already settled and cannot be proven met."
	oldRecordCapabilityDescription = "Record an exploitation capability (held, required by an open goal, or closed/unreachable) in the exploitation capability ledger. A capability is a power the operator has obtained over the target (an actor can now do an action on an object), not a permission granted to this agent: scope, constraints and the intercept gate remain the agent's permission model. Evidence and confidence are mandatory; held capabilities without a proving finding/fact/traffic reference are stored as unverified and cannot satisfy a goal."
)

// seedGoalProofDescriptions brings the two descriptions of existing databases to
// the code text. Only a system row still holding the old seeded text is
// replaced, so an operator-edited one stays.
func (s *Server) seedGoalProofDescriptions() {
	old := map[string]string{"prove_goal": oldProveGoalDescription, "record_capability": oldRecordCapabilityDescription}
	for _, seed := range agent.BuiltinToolSeeds() {
		if old[seed.Key] == "" {
			continue
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now() WHERE key=$2 AND system AND description=$3`,
			seed.Desc, seed.Key, old[seed.Key]); err != nil {
			log.Printf("[tools] upgrade %s description: %v", seed.Key, err)
		}
	}
}
