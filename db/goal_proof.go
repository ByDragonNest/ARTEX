package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// GoalProofTools are the built-in tools whose output can prove a goal: they
// print what a command or an analysis found. Every other source is refused, an
// unknown one included, because it may hand back what the target wrote
// (WebFetch, the traffic and graph tools, a browser, any MCP server). A custom
// tool counts when its kind is command or script.
var GoalProofTools = []string{
	"Bash", "shell_open", "shell_send", "shell_read", "ingest_scan_output",
	"ghidra_status", "ghidra_analyze", "ghidra_job", "ghidra_functions",
	"ghidra_decompile", "ghidra_strings", "ghidra_attack_surface",
}

// RejectedProof is what the operator refused as proof of a goal, kept in the
// goal's payload under "rejected_proofs" as it was when refused.
type RejectedProof struct {
	ID int64 `json:"id"`
	// A finding: the traffic bound to it then. Only other traffic lifts the refusal.
	Traffic []string `json:"traffic,omitempty"`
	// A fact: the recorded activity it quotes, and that call with the quoted
	// text, which the same command run again reproduces.
	Activity int64  `json:"activity,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Input    string `json:"input,omitempty"` // hash: a command can hold secrets
	Quote    string `json:"quote,omitempty"`
	// proof is the part of Traffic that can support a finding now. A baseline
	// shows how things were, so it is no new proof.
	proof []string
}

type rowQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// proofOf reads what nodeID proves with now, and its kind ("" when gone).
func (s *ExplorationStore) proofOf(ctx context.Context, q rowQuerier, nodeID int64) (kind string, p RejectedProof, err error) {
	p.ID = nodeID
	var raw []byte
	err = q.QueryRowContext(ctx, `SELECT kind, payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, nodeID, s.expID).Scan(&kind, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", p, nil
	}
	if err != nil {
		return "", p, err
	}
	switch kind {
	case KindFinding:
		rows, err := q.QueryContext(ctx, `SELECT s.source_traffic_id, b.role <> 'baseline'
FROM findings f
JOIN finding_traffic_bindings b ON b.finding_id = f.id
JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
WHERE f.node_id=$1 AND COALESCE(s.source_traffic_id,'') <> ''`, nodeID)
		if err != nil {
			return "", p, err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var proves bool
			if err := rows.Scan(&id, &proves); err != nil {
				return "", p, err
			}
			id = strings.TrimSpace(id)
			p.Traffic = append(p.Traffic, id)
			if proves {
				p.proof = append(p.proof, id)
			}
		}
		return kind, p, rows.Err()
	case KindFact:
		var fact struct {
			Activity json.Number `json:"provenance_activity_id"`
			Evidence string      `json:"evidence"`
		}
		_ = json.Unmarshal(raw, &fact)
		p.Activity, _ = fact.Activity.Int64()
		p.Quote = strings.Join(strings.Fields(strings.ToLower(fact.Evidence)), " ")
		if p.Activity > 0 {
			tool, input, err := s.activityToolCall(ctx, q, p.Activity)
			if errors.Is(err, sql.ErrNoRows) {
				return kind, p, nil
			}
			if err != nil {
				return "", p, err
			}
			p.Tool, p.Input = tool, callInput(input)
		}
	}
	return kind, p, nil
}

// callInput is the hash of a tool input without what does not change what the
// call does.
func callInput(input string) string {
	out := []byte(input)
	var m map[string]any
	if json.Unmarshal(out, &m) == nil {
		delete(m, "description")
		delete(m, "timeout")
		if b, err := json.Marshal(m); err == nil {
			out = b
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256(out))
}

// ProofRejected reports whether the operator already refused what nodeID would
// prove the goal with. A fact is the same proof when it quotes the same
// activity, or the same text of the same call. A refused finding proves again
// only with traffic it did not have; traffic is what supports it now, nil for
// all that is bound.
func (s *ExplorationStore) ProofRejected(ctx context.Context, rejected []RejectedProof, nodeID int64, traffic []string) (bool, error) {
	return s.proofRejected(ctx, s.db, rejected, nodeID, traffic)
}

func (s *ExplorationStore) proofRejected(ctx context.Context, q rowQuerier, rejected []RejectedProof, nodeID int64, traffic []string) (bool, error) {
	if len(rejected) == 0 {
		return false, nil
	}
	kind, now, err := s.proofOf(ctx, q, nodeID)
	if err != nil {
		return false, err
	}
	var had []string
	refused := false
	for _, r := range rejected {
		if r.ID == nodeID {
			refused = true
			had = append(had, r.Traffic...)
		}
		if kind == KindFact && (r.Activity > 0 && r.Activity == now.Activity ||
			r.Tool != "" && r.Quote != "" && r.Tool == now.Tool && r.Input == now.Input && r.Quote == now.Quote) {
			return true, nil
		}
	}
	if !refused || kind != KindFinding {
		return refused, nil
	}
	for _, id := range now.proof {
		if !slices.Contains(had, id) && (traffic == nil || slices.Contains(traffic, id)) {
			return false, nil
		}
	}
	return true, nil
}

// RejectedProofs reads them from a goal node's payload.
func RejectedProofs(payload []byte) ([]RejectedProof, error) {
	var p struct {
		Rejected []RejectedProof `json:"rejected_proofs"`
	}
	err := json.Unmarshal(payload, &p)
	return p.Rejected, err
}
