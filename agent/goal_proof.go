package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// goalEvidence is the fact or finding that proves a goal, and what the operator
// should know about how much it shows.
type goalEvidence struct {
	node int64
	kind string // "fact" | "finding"
	note string
}

// commandOutputNote marks a goal proved by a command's output: the server knows
// the command printed it, not that it says what the goal asks.
const commandOutputNote = "command output; relevance not verified"

// rejectedProof is the refusal of what the operator already rejected.
func rejectedProof(goal, id int64) string {
	return fmt.Sprintf("prove_goal refused: #%d is the proof the operator rejected when reopening goal %d (the same node, the same output, or a finding with no traffic it did not already have). It stays open: get different evidence, or bind new traffic that shows the result.", id, goal)
}

// goalProofFrom returns what evidenceNode proves the goal with, or why it does
// not. A capability proves nothing by itself: one of its proving facts or
// findings, of this task, has to pass the gate now. Its own "verified" flag is
// not trusted.
func (t *ToolSet) goalProofFrom(ctx context.Context, goalNode, evidenceNode *db.Node) (goalEvidence, string) {
	goal := goalNode.ID
	rejected, err := db.RejectedProofs(goalNode.Payload)
	if err != nil {
		return goalEvidence{}, fmt.Sprintf("prove_goal failed: the rejected proofs of goal %d could not be read (%v); it stays open", goal, err)
	}
	cp, isCap := isCapabilityNode(evidenceNode)
	if !isCap {
		return t.checkGoalEvidence(ctx, goal, evidenceNode, rejected)
	}
	refuse := func(why string) (goalEvidence, string) {
		return goalEvidence{}, fmt.Sprintf("prove_goal refused: capability #%d is unverified as a proof (%s). A capability never proves a goal by itself. Goal %d stays open: give it a proving_id that is a finding of this task with verified bound traffic, or an observed tool_output/operator_input fact of this task.", evidenceNode.ID, why, goal)
	}
	if cp.Status != "held" {
		return refuse("its status is " + cp.Status + ", not held")
	}
	reasons := make([]string, 0, len(cp.ProvingIDs))
	for _, id := range cp.ProvingIDs {
		n, err := t.ts.GetNode(id)
		switch {
		case err != nil:
			reasons = append(reasons, fmt.Sprintf("#%d could not be read: %v", id, err))
		case n == nil || (n.Kind != db.KindFact && n.Kind != db.KindFinding):
			reasons = append(reasons, fmt.Sprintf("#%d is not a fact or finding of this task", id))
		default:
			if _, nested := isCapabilityNode(n); nested {
				reasons = append(reasons, fmt.Sprintf("#%d is a capability, which never proves another", id))
				continue
			}
			proof, refusal := t.checkGoalEvidence(ctx, goal, n, rejected)
			if refusal == "" {
				return proof, ""
			}
			reasons = append(reasons, refusal)
		}
	}
	if len(reasons) == 0 {
		return refuse("it cites no proving fact or finding, and traffic_refs alone show a request, not its outcome")
	}
	return refuse(strings.Join(reasons, "; "))
}

// checkGoalEvidence is the gate a fact or finding of this task passes to prove
// a goal. A non-empty refusal says why it does not.
func (t *ToolSet) checkGoalEvidence(ctx context.Context, goal int64, n *db.Node, rejected []db.RejectedProof) (goalEvidence, string) {
	refuse := func(why string) (goalEvidence, string) { return goalEvidence{}, why }
	proof := goalEvidence{node: n.ID, kind: n.Kind}
	var supporting []string // the traffic that proves a finding
	// accept is the last step of the gate: what the operator rejected stays out.
	accept := func() (goalEvidence, string) {
		refused, err := t.ts.ProofRejected(ctx, rejected, n.ID, supporting)
		if err != nil {
			return refuse(fmt.Sprintf("prove_goal refused (fail-closed): the rejected proofs of goal %d could not be checked (%v). It stays open.", goal, err))
		}
		if refused {
			return refuse(rejectedProof(goal, n.ID))
		}
		return proof, ""
	}
	if n.Kind == db.KindFact {
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		provRaw, _ := fp["provenance"].(string)
		prov := strings.ToLower(strings.TrimSpace(provRaw))
		switch prov {
		case factProvenanceOperator, factProvenanceRecorded:
			// Allowed provenances; validated against source and task activity below.
		case factProvenanceUnverified:
			note, _ := fp["provenance_note"].(string)
			if note == "" {
				note = "its evidence is not tied to a recorded activity"
			}
			return refuse(fmt.Sprintf("prove_goal refused: fact %d is unverified (%s). Goal %d stays open: use a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or a fact backed by a recorded operator message.", n.ID, note, goal))
		default:
			return refuse(fmt.Sprintf("prove_goal refused (fail-closed): fact %d has missing or unverified provenance %q. Goal %d stays open: prove it with a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or an operator_input fact.", n.ID, provRaw, goal))
		}
		confidence, _ := fp["confidence"].(string)
		if strings.ToLower(strings.TrimSpace(confidence)) != "observed" {
			if confidence == "" {
				confidence = "none"
			}
			return refuse(fmt.Sprintf("prove_goal refused: fact %d has confidence %q, and a fact proves a goal only when its confidence is \"observed\". Goal %d stays open: prove it with a finding backed by verified bound traffic, a task-scoped observed tool_output fact, or an operator_input fact.", n.ID, confidence, goal))
		}
		sourceRaw, _ := fp["source"].(string)
		source := strings.ToLower(strings.TrimSpace(sourceRaw))
		// A fact whose declared source is the target's own response is not
		// authoritative (#124, F4): the target could have planted it.
		if source == factSourceTargetResponse {
			return refuse(fmt.Sprintf("prove_goal refused: fact %d has source \"target_response\" (its content comes from the target, which could have planted it), and such a fact never proves a goal. Goal %d stays open: prove it with a finding backed by verified bound traffic or with a verified task-scoped tool_output/operator_input fact.", n.ID, goal))
		}
		// Verify source matches provenance and references an actual activity of THIS task.
		var wantOperator bool
		switch {
		case source == factSourceOperatorInput && prov == factProvenanceOperator:
			wantOperator = true
		case source == factSourceToolOutput && prov == factProvenanceRecorded:
			wantOperator = false
		default:
			return refuse(fmt.Sprintf("prove_goal refused (fail-closed): fact %d source %q with provenance %q cannot prove a goal. Goal %d stays open: use a verified finding, a task-scoped recorded tool_output fact, or an operator_input fact.", n.ID, sourceRaw, provRaw, goal))
		}
		var actID int64
		if rawID, ok := fp["provenance_activity_id"].(float64); ok && rawID > 0 {
			actID = int64(rawID)
		}
		okAct, err := t.ts.ActivityMatchesProvenance(actID, wantOperator)
		if err != nil {
			return refuse(fmt.Sprintf("prove_goal refused (fail-closed): fact %d activity verification unavailable (%v). Goal %d stays open.", n.ID, err, goal))
		}
		if !okAct {
			return refuse(fmt.Sprintf("prove_goal refused (fail-closed): fact %d is not backed by a matching recorded activity in this task. Goal %d stays open.", n.ID, goal))
		}
		if !wantOperator {
			tool, err := t.activityTool(actID)
			allowed := false
			if err == nil {
				allowed, err = t.canProveFrom(tool)
			}
			if err != nil {
				return refuse(fmt.Sprintf("prove_goal refused (fail-closed): the tool fact %d quotes could not be read (%v). Goal %d stays open.", n.ID, err, goal))
			}
			if !allowed {
				if tool == "" {
					tool = "an unidentified tool"
				}
				return refuse(fmt.Sprintf("prove_goal refused: fact %d quotes the output of %s, which can carry content written by the target whatever source the fact declares. Goal %d stays open. It can be proved by: a finding with verified bound traffic (report_finding, then bind the traffic); a fact quoting the output of a command (Bash, the interactive shell, ghidra_*, ingest_scan_output, a custom command or script tool); or a fact backed by a recorded operator message.", n.ID, tool, goal))
			}
		}
		// Every evidence line of a tool_output fact must be in the tool
		// result it is tied to, checked again here so a fact stored
		// before that rule, or by any other path, cannot carry free text.
		if !wantOperator {
			evidenceRaw, _ := fp["evidence"].(string)
			quoted, fits := factQuotedLines(evidenceRaw)
			holds, err := t.ts.ToolResultContainsQuotedLines(actID, quoted)
			if err != nil {
				return refuse(fmt.Sprintf("prove_goal refused (fail-closed): fact %d evidence verification unavailable (%v). Goal %d stays open.", n.ID, err, goal))
			}
			if !fits || len(quoted) == 0 || !holds {
				return refuse(fmt.Sprintf("prove_goal refused (fail-closed): a line of fact %d's evidence is not in the tool result it is tied to. Goal %d stays open: record a fact whose every evidence line quotes that tool output verbatim.", n.ID, goal))
			}
		}
		// For operator_input facts, prevent a benign real operator quote in
		// evidence from smuggling an unrelated summary claim (e.g. "admin access
		// granted"): the normalized summary must appear inside the verified
		// operator evidence quote. tool_output paths stay unchanged.
		if source == factSourceOperatorInput {
			summaryRaw, _ := fp["summary"].(string)
			evidenceRaw, _ := fp["evidence"].(string)
			normSummary := normalizeOperatorMatchText(summaryRaw)
			normEvidence := normalizeOperatorMatchText(evidenceRaw)
			if normSummary == "" || normEvidence == "" || !strings.Contains(normEvidence, normSummary) {
				return refuse(fmt.Sprintf("prove_goal refused (fail-closed): operator_input fact %d summary %q is not contained in its verified operator evidence quote. Goal %d stays open: quote the operator's actual statement in summary without extrapolating.", n.ID, summaryRaw, goal))
			}
		}
		if source == factSourceToolOutput {
			proof.note = commandOutputNote
		}
		return accept()
	}
	triage := findingPayloadStatus(n)
	if findingTriageBlocksGoal(triage) {
		return refuse(fmt.Sprintf("prove_goal refused: finding %d has status %q, and a false_positive, duplicate, or ignored finding never proves a goal. Goal %d stays open: prove it with a confirmed finding or with an observed fact.", n.ID, triage, goal))
	}
	// A finding closes a goal only when server-side verification confirms at least
	// one bound traffic_ref matching the finding's asset host (#124, P4.3).
	// Lookup errors fail closed; unbound findings remain saved and visible.
	check, err := t.ts.VerifyFindingProofForNode(ctx, n.ID, t.trafficProofChecker)
	if err != nil {
		return refuse(fmt.Sprintf("prove_goal refused (fail-closed): finding %d proof verification unavailable (%v). Goal %d stays open.", n.ID, err, goal))
	}
	if !check.Proven {
		bind := "bind at least one verified traffic_ref matching the finding's asset via bind_finding_traffic"
		if !findingTrafficBindingEnabled() {
			bind = "have an operator bind the captured traffic matching the finding's asset manually on the finding page"
		}
		return refuse(fmt.Sprintf("prove_goal refused: finding %d cannot close goal %d (%s). The finding remains recorded and visible; %s, or for non-HTTP goals prove with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message. Goal %d stays open.", n.ID, goal, check.Reason, bind, goal))
	}
	supporting = check.MatchedTrafficIDs
	return accept()
}

// bindingOffProofHint tells the agent that a finding needs the operator here.
func bindingOffProofHint() string {
	if findingTrafficBindingEnabled() {
		return ""
	}
	return " Automatic traffic binding is OFF on this server: a finding gets bound traffic only when an operator binds it manually on the finding page."
}

// activityTool returns the tool the server recorded for a tool_result. A
// wrapped call is the tool it ran; "" when that cannot be told.
func (t *ToolSet) activityTool(activityID int64) (string, error) {
	tool, input, err := t.ts.ActivityToolCall(activityID)
	if err != nil {
		return "", err
	}
	if tool == executeExtraToolName {
		tool, _, _ = unwrapExecuteExtraTool(tool, input)
	}
	return tool, nil
}

// canProveFrom reports whether a tool's output can prove a goal. A custom tool
// is judged on the kind the server holds for it, never on its name.
func (t *ToolSet) canProveFrom(tool string) (bool, error) {
	system, kind, found, err := t.ts.ToolKind(tool)
	if err != nil {
		return false, err
	}
	if found && !system {
		return kind == "command" || kind == "script", nil
	}
	return slices.Contains(db.GoalProofTools, tool), nil
}
