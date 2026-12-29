package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const FindingRetestAgentKey = "retester"

// retestNoteSummaryRunes caps the retest summary copied into verification_note.
const retestNoteSummaryRunes = 200

// truncateRunes returns s trimmed to at most n runes, with an ellipsis when cut.
func truncateRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

var ErrRetestNotRunning = errors.New("this retest has ended or has not started; please start a new retest from the finding details")

// FindingRetest is an immutable historical test once its conversation turn ends.
// Snapshot is only loaded for the agent, never sent with the history list.
type FindingRetest struct {
	ID             int64           `json:"id"`
	FindingID      int64           `json:"finding_id"`
	ConversationID *int64          `json:"conversation_id"`
	Status         string          `json:"status"`
	Verdict        string          `json:"verdict"`
	Notes          string          `json:"notes"`
	Snapshot       json.RawMessage `json:"snapshot,omitempty"`
	Summary        string          `json:"summary"`
	Evidence       string          `json:"evidence"`
	Error          string          `json:"error"`
	CreatedAt      time.Time       `json:"created_at"`
	StartedAt      *time.Time      `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
	// The operator's answer to a "fixed" verdict.
	Decision  string     `json:"decision,omitempty"`
	DecidedBy string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
}

const retestCols = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at, COALESCE(decision,''), decided_by, decided_at`

// ActiveFindingRetest is the small status payload polled by the findings list.
// Finding IDs use the same string representation as the findings API.
type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

func (d *DB) ListActiveFindingRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, conversation_id, status FROM finding_retests
	WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ActiveFindingRetest{}
	for rows.Next() {
		var item ActiveFindingRetest
		if err := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ActiveTaskRetestConversations returns the conversations of the retests that
// are running, or about to, for the findings of one task.
func (d *DB) ActiveTaskRetestConversations(ctx context.Context, taskID int64) ([]int64, error) {
	rows, err := d.QueryContext(ctx, `SELECT r.conversation_id FROM finding_retests r JOIN findings f ON f.id=r.finding_id
	WHERE f.task_id=$1 AND r.status IN ('pending','running') AND r.conversation_id IS NOT NULL`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
	r := &FindingRetest{}
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Notes,
		&r.Summary, &r.Evidence, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt,
		&r.Decision, &r.DecidedBy, &r.DecidedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// CreateFindingRetest atomically snapshots the source, creates its conversation
// and persists the first message. A finding row lock deduplicates simultaneous
// clicks across clients; an existing active run is returned without dispatching.
func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes string) (*FindingRetest, *Conversation, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()
	// The task is locked before the finding, the order of a delete, an archive and
	// an evidence write. The share lock makes a switch of Turbo off wait for this
	// chat, then reach it.
	var boundTask sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&boundTask); err != nil {
		return nil, nil, false, err
	}
	gate, turbo := true, false
	err = tx.QueryRowContext(ctx, `SELECT target_gate, turbo FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR SHARE`, boundTask).Scan(&gate, &turbo)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, false, err
	}
	var title string
	var snapshot []byte
	var taskID sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
	jsonb_build_object('finding', to_jsonb(f),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb)),
	f.task_id
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &snapshot, &taskID)
	if err != nil {
		return nil, nil, false, err
	}
	assets, err := findingAssetsForModel(ctx, tx, findingID, taskID)
	if err != nil {
		return nil, nil, false, err
	}
	r, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if r != nil {
		return r, nil, false, nil
	}
	// Keep the title within the same limit as ordinary conversations.
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	// The retest conversation takes the target gate and Turbo of the finding's
	// task. Without a live task (none, deleted or archived) nothing says what was
	// approved: Turbo stays off and the gate is on.
	// Pins are never copied: a pin belongs to the scope it was approved in.
	if taskID != boundTask {
		gate, turbo = true, false // the finding moved between the two reads
	}
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,target_gate,turbo) VALUES ($1,$2,$3,$4) RETURNING `+convCols,
		FindingRetestAgentKey, fmt.Sprintf("Retest #%d · %s", findingID, title), gate, turbo))
	if err != nil {
		return nil, nil, false, err
	}
	if c.Turbo {
		if err := recordConversationTurbo(tx, c.ID, false, true, "system", "", []int64{taskID.Int64}); err != nil {
			return nil, nil, false, err
		}
	}
	r, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot)
	VALUES ($1,$2,$3,$4::jsonb || jsonb_build_object('assets',$6::jsonb,'proof_owner',$5::text,'bindings',
	 COALESCE((SELECT jsonb_agg(jsonb_build_object('snapshot_id',snapshot_id,'role',role)) FROM finding_traffic_bindings WHERE finding_id=$1), '[]'::jsonb)))
	RETURNING `+retestCols,
		findingID, c.ID, strings.TrimSpace(utf8Clean(notes)), snapshot, "retest-"+strconv.FormatInt(c.ID, 10), []byte(assets)))
	if err != nil {
		return nil, nil, false, err
	}
	msg := r.InitialMessage()
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingRetestAgentKey, fmt.Sprintf("Please retest vulnerability #%d", findingID), msg)
	if err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return r, &c, true, nil
}

// findingAssetsSQL reads a finding's assets as its task may read them: the
// record when assetVisibleSQL allows it, id, type and label when the task only
// identifies the asset, the id otherwise. An asset with no company is always
// whole, also when the finding has no live task. $1 is that task (may be NULL),
// $2 the finding.
var findingAssetsSQL = `WITH ` + directTaskContextCTE + `
SELECT COALESCE(jsonb_agg(CASE
    WHEN a.company_id IS NULL OR ` + visibleInContextSQL + ` THEN to_jsonb(a)
    WHEN ` + foundInContextSQL + ` THEN jsonb_build_object('id', a.id, 'type', a.type,
      'label', COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, ''))
    ELSE jsonb_build_object('id', a.id) END ORDER BY a.id), '[]'::jsonb)
FROM assets a JOIN findings f ON f.asset_ids @> to_jsonb(ARRAY[a.id])
WHERE f.id=$2`

func findingAssetsForModel(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, findingID int64, taskID sql.NullInt64) (json.RawMessage, error) {
	// A finding with no asset reads no scope: nothing there could stop it.
	var anchored bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM assets a JOIN findings f ON f.asset_ids @> to_jsonb(ARRAY[a.id]) WHERE f.id=$1)`, findingID).Scan(&anchored); err != nil {
		return nil, err
	}
	if !anchored {
		return json.RawMessage(`[]`), nil
	}
	var assets []byte
	err := q.QueryRowContext(ctx, findingAssetsSQL, taskID, findingID).Scan(&assets)
	return assets, err
}

// FindingAssetsForModel is the finding's assets for text a model reads.
func (d *DB) FindingAssetsForModel(ctx context.Context, findingID int64) (json.RawMessage, error) {
	var taskID sql.NullInt64
	if err := d.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		return nil, err
	}
	return findingAssetsForModel(ctx, d, findingID, taskID)
}

func (r *FindingRetest) InitialMessage() string {
	msg := fmt.Sprintf("Please retest vulnerability #%d. First call get_finding_retest_context to read the original evidence and constraints associated with this conversation, then perform targeted verification, and finally call record_finding_retest_result to save the conclusion.", r.FindingID)
	if r.Notes != "" {
		msg += "\n\nAdditional notes for this retest:\n" + r.Notes
	}
	return msg
}

func (d *DB) ListFindingRetests(findingID int64) ([]*FindingRetest, error) {
	rows, err := d.Query(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingRetest{}
	for rows.Next() {
		r, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) FindingRetestForConversation(ctx context.Context, conversationID int64) (*FindingRetest, error) {
	r, err := scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE conversation_id=$1`, conversationID))
	if err != nil || r == nil {
		return r, err
	}
	err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_retests WHERE id=$1`, r.ID).Scan(&r.Snapshot)
	return r, err
}

// FailPendingRetestForConversation seals a conversation's unfinished retest when
// the runner could not even load it — the retest ID is unknown on that path, so
// the conversation ID is the only handle. Without it a transient read error
// leaves the row 'pending' forever: the findings list keeps showing "retesting"
// and every later retest launch is deduped against a run that is not happening,
// with only a process restart (RecoverFindingRetests) able to clear it.
func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, utf8Clean(reason))
	return err
}

func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingRetestResult never accepts a finding ID: ownership comes from the
// runtime conversation. Identical retries are safe; a second verdict is refused.
func (d *DB) RecordFindingRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	if verdict != "reproduced" && verdict != "fixed" && verdict != "inconclusive" {
		return errors.New("verdict must be reproduced / fixed / inconclusive")
	}
	summary, evidence = strings.TrimSpace(utf8Clean(summary)), strings.TrimSpace(utf8Clean(evidence))
	if summary == "" || evidence == "" {
		return errors.New("summary and evidence must not be empty; when the result cannot be confirmed, describe the actual checks and the blocking reason")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("retest conclusion is too long (summary ≤ 16KB, evidence ≤ 128KB)")
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4
	WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`, conversationID, verdict, summary, evidence)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrRetestNotRunning
	}
	return nil
}

// FinishFindingRetest seals the result. Cancellation/failure takes precedence
// over a staged verdict so an interrupted test cannot appear successfully fixed.
// It never changes the finding's status: a completed fixed verdict is only a
// proposal, which the operator confirms or rejects (DecideFindingRetest).
func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal retest status")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock the finding before the retest, matching creation and cascading deletion.
	var findingID int64
	err = tx.QueryRow(`SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Finding/retest already deleted.
	}
	if err != nil {
		return err
	}
	var finalStatus, verdict, summary string
	err = tx.QueryRow(`UPDATE finding_retests SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save the retest conclusion; please review the conversation and retest again' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict,summary`, id, status, utf8Clean(reason)).Scan(&finalStatus, &verdict, &summary)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // A replay must not overwrite a later manual triage decision.
	}
	if err != nil {
		return err
	}
	// A completed reproduced/fixed retest is not S1 proof and must not move
	// verification. The retest record carries no bound proof traffic, no POE
	// level and no verbatim evidence quotes, so the S1 gate in
	// assessFindingVerification cannot run on it: a verdict plus a short
	// summary is not a receipt. Verification stays with update_finding_report,
	// which is the only path that runs the gate. The verdict stays recorded in
	// finding_retests; when the finding is not already verified the note
	// records why the status did not move. An inconclusive, failed or stopped
	// retest never downgrades anything. The human disposition (status) is not
	// touched here.
	if finalStatus == "completed" && (verdict == "reproduced" || verdict == "fixed") {
		note := fmt.Sprintf("retest #%d: %s (%s); verification unchanged: a retest verdict alone is not S1 proof (no bound proof traffic, POE level or verbatim quote recorded), verify with update_finding_report", id, verdict, truncateRunes(summary, retestNoteSummaryRunes))
		if _, err := tx.Exec(`UPDATE findings SET verification_note=$2
			WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked')`, findingID, note); err != nil {
			return err
		}
	}
	if finalStatus == "completed" {
		if err := syncLessonsForFindingTx(context.Background(), tx, findingID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

// RetestProposal is a completed "fixed" retest waiting for the operator.
type RetestProposal struct {
	RetestID   int64      `json:"retest_id"`
	Summary    string     `json:"summary"`
	Evidence   string     `json:"evidence"`
	FinishedAt *time.Time `json:"finished_at"`
	// The retest recorded no equivalent negative control.
	MissingNegativeControl bool `json:"missing_negative_control,omitempty"`
}

// retestProposalQ selects the proposals still valid among the findings $1. A
// proposal stands while its retest is the last completed one and no other is
// pending or running, its verdict is fixed and undecided, and the finding's
// status, evidence text and bound traffic are those the retest started from:
// every binding of then with its role, plus at most what the retest itself
// captured. Notes and order do not matter. A NULL decision is a retest of before
// this rule and proposes nothing.
const retestProposalQ = `SELECT f.id, r.id, r.summary, r.evidence, r.finished_at,
  position('### Equivalent negative control' in r.evidence)=0
FROM findings f
JOIN LATERAL (SELECT * FROM finding_retests WHERE finding_id=f.id AND status='completed' ORDER BY id DESC LIMIT 1) r ON true
WHERE f.id=ANY($1::bigint[]) AND r.verdict='fixed' AND r.decision='' AND f.status<>'fixed'
  AND NOT EXISTS (SELECT 1 FROM finding_retests WHERE finding_id=f.id AND status IN ('pending','running'))
  AND f.status = r.snapshot->'finding'->>'status'
  AND f.evidence = r.snapshot->'finding'->>'evidence'
  AND r.snapshot->'bindings' IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM jsonb_to_recordset(r.snapshot->'bindings') AS was(snapshot_id text, role text)
    WHERE NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=f.id AND b.snapshot_id=was.snapshot_id AND b.role=was.role))
  AND NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=f.id
    AND b.proof_owner IS DISTINCT FROM r.snapshot->>'proof_owner'
    AND NOT EXISTS (SELECT 1 FROM jsonb_to_recordset(r.snapshot->'bindings') AS was(snapshot_id text) WHERE was.snapshot_id=b.snapshot_id))`

func retestProposals(ctx context.Context, q sqlExecQuerier, findingIDs []int64) (map[int64]*RetestProposal, error) {
	out := map[int64]*RetestProposal{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	rows, err := q.QueryContext(ctx, retestProposalQ, findingIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var findingID int64
		p := &RetestProposal{}
		if err := rows.Scan(&findingID, &p.RetestID, &p.Summary, &p.Evidence, &p.FinishedAt, &p.MissingNegativeControl); err != nil {
			return nil, err
		}
		out[findingID] = p
	}
	return out, rows.Err()
}

// RetestProposals returns the valid proposals, keyed by finding id.
func (d *DB) RetestProposals(ctx context.Context, findingIDs []int64) (map[int64]*RetestProposal, error) {
	return retestProposals(ctx, d.DB, findingIDs)
}

const (
	RetestConfirmed = "confirmed"
	RetestRejected  = "rejected"
)

var (
	ErrRetestNotFound    = errors.New("retest not found")
	ErrRetestNotProposed = errors.New("this retest is no longer waiting for a decision: it was already decided, another retest is pending, running or completed later, or the finding changed")
)

// DecideFindingRetest records the operator's answer to a proposal. Confirming
// sets the finding to fixed and registers the status notification in the same
// transaction. by is the operator's user name. It must only be reached from an
// operator's panel request, never from an agent, a bot or an MCP command.
func (d *DB) DecideFindingRetest(ctx context.Context, retestID int64, decision, by string) error {
	if decision != RetestConfirmed && decision != RetestRejected {
		return errors.New("decision must be confirmed / rejected")
	}
	if strings.TrimSpace(by) == "" {
		return errors.New("a retest decision needs its author")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The finding is locked first, as when a retest is created or finished.
	var findingID int64
	err = tx.QueryRowContext(ctx, `SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, retestID).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRetestNotFound
	}
	if err != nil {
		return err
	}
	proposals, err := retestProposals(ctx, tx, []int64{findingID})
	if err != nil {
		return err
	}
	if p := proposals[findingID]; p == nil || p.RetestID != retestID {
		return ErrRetestNotProposed
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_retests SET decision=$2, decided_by=$3, decided_at=now() WHERE id=$1`, retestID, decision, by); err != nil {
		return err
	}
	if decision == RetestConfirmed {
		if _, _, _, _, err := SetFindingStatusTx(ctx, tx, findingID, FindingFixed); err != nil {
			return err
		}
		if err := syncLessonsForFindingTx(ctx, tx, findingID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) RecoverFindingRetests() error {
	_, err := d.Exec(`UPDATE finding_retests SET status='stopped', error='Server restarted; the retest was interrupted, please start it again', finished_at=now() WHERE status IN ('pending','running')`)
	return err
}
