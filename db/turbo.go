package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// DecidedByTurbo is the actor class of a decision taken for a task or
// conversation in Turbo mode: the request was accepted automatically, no
// operator clicked. It is written by the functions of this file only, never
// from a request.
const DecidedByTurbo = "turbo"

// ErrTurboNotApplied reports a request Turbo did not decide: its task or
// conversation is not in Turbo mode (or no longer is), the request belongs to
// neither, or it is one only an operator decides. The request is left exactly
// as it was.
var ErrTurboNotApplied = errors.New("turbo does not decide this request")

// turboReason is the decision reason recorded on a classic ask Turbo accepted.
const turboReason = "Turbo approved execution"

// TurboCovers reports whether Turbo would decide the open request id right
// now: it belongs to a task or conversation in Turbo mode, is not marked
// human-only and is not a target request. A target request opens the network,
// so only a person decides it: Turbo never pins and never approves scope. It
// takes no lock and decides nothing; ResolveInterceptTurbo checks again under
// the lock of the owning row.
func (d *DB) TurboCovers(id int64) (bool, error) {
	var covers bool
	err := d.QueryRow(`SELECT (
	(ip.task_id IS NOT NULL AND COALESCE(t.turbo, false))
	OR (ip.task_id IS NULL AND ip.conversation_id IS NOT NULL AND COALESCE(c.turbo, false))
) AND COALESCE(ip.audit->>'human_only','') <> 'true' AND ip.target_key IS NULL
FROM intercept_pending ip
LEFT JOIN tasks t ON ip.task_id IS NOT NULL AND t.id::text = ip.task_id AND t.deleted_at IS NULL
LEFT JOIN conversations c ON ip.task_id IS NULL AND c.id = ip.conversation_id
WHERE ip.id=$1 AND ip.status='pending'`, id).Scan(&covers)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return covers, err
}

// ResolveInterceptTurbo accepts the open classic ask id on behalf of Turbo and
// records it as decided by turbo, with no approver. The owning task or
// conversation row is locked first, as a switch of the mode locks it, so an
// acceptance never commits after the switch off did. ok is false when the row
// is not open; a row Turbo may not decide returns ErrTurboNotApplied and stays
// as it was.
func (d *DB) ResolveInterceptTurbo(id int64) (ok bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var taskID sql.NullString
	var convID sql.NullInt64
	err = tx.QueryRow(`SELECT task_id, conversation_id FROM intercept_pending
WHERE id=$1 AND status='pending' AND target_key IS NULL`, id).Scan(&taskID, &convID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if taskID.Valid && taskID.String != "" {
		taskIDValue, err := strconv.ParseInt(taskID.String, 10, 64)
		if err != nil {
			return false, fmt.Errorf("approval request %d: task id %q: %w", id, taskID.String, err)
		}
		// Lock task before pending, matching task deletion's lock order.
		var turbo bool
		err = tx.QueryRow(`SELECT turbo FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskIDValue).Scan(&turbo)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !turbo) {
			return false, ErrTurboNotApplied
		}
		if err != nil {
			return false, err
		}
	} else if convID.Valid && convID.Int64 > 0 {
		// Lock conversation before pending, matching conversation deletion's lock order.
		var turbo bool
		err = tx.QueryRow(`SELECT turbo FROM conversations WHERE id=$1 FOR UPDATE`, convID.Int64).Scan(&turbo)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !turbo) {
			return false, ErrTurboNotApplied
		}
		if err != nil {
			return false, err
		}
	} else {
		return false, ErrTurboNotApplied
	}
	var humanOnly bool
	err = tx.QueryRow(`SELECT COALESCE(audit->>'human_only','') = 'true' FROM intercept_pending
WHERE id=$1 AND status='pending' AND target_key IS NULL FOR UPDATE`, id).Scan(&humanOnly)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if humanOnly {
		return false, ErrTurboNotApplied
	}
	if ok, err = resolveIntercept(tx, id, "allowed", "allow", turboReason, DecidedByTurbo, "", ""); err != nil || !ok {
		return false, err
	}
	return true, tx.Commit()
}

func (s *AssetStore) execer() egressExecer {
	if s.tx != nil {
		return s.tx
	}
	return s.db
}

// promoteSingleHostIP collapses a legacy single-host cidr row into its ip twin
// and marks the host approved. Operator path only.
func promoteSingleHostIP(ex egressExecer, taskID int64, netStr string) (bool, error) {
	// Before deleting a legacy single-host cidr twin when an ip row already exists,
	// preserve manual provenance (and its reason) on the surviving ip row.
	if _, err := ex.Exec(`UPDATE task_scope i
		SET source = 'manual',
		    reason = CASE
		        WHEN i.source = 'manual' THEN COALESCE(NULLIF(i.reason, ''), c.reason)
		        ELSE COALESCE(NULLIF(c.reason, ''), i.reason)
		    END
		FROM task_scope c
		WHERE i.task_id=$1 AND i.net=$2::cidr AND i.kind='ip'
		  AND c.task_id=$1 AND c.net=$2::cidr AND c.kind='cidr'
		  AND c.source = 'manual'`, taskID, netStr); err != nil {
		return false, err
	}
	if _, err := ex.Exec(`DELETE FROM task_scope c
		WHERE c.task_id=$1 AND c.net=$2::cidr AND c.kind='cidr'
		  AND EXISTS (SELECT 1 FROM task_scope i
		              WHERE i.task_id=$1 AND i.net=$2::cidr AND i.kind='ip')`, taskID, netStr); err != nil {
		return false, err
	}
	res, err := ex.Exec(`UPDATE task_scope
		SET kind = 'ip', approved_by_operator = TRUE, source = 'manual', expanded = FALSE
		WHERE task_id=$1 AND net=$2::cidr AND kind IN ('ip','cidr')`, taskID, netStr)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// mergeManualHostTwin folds an operator's legacy single-host cidr row into the
// ip row of the same host. It moves a person's approval between two spellings
// of one address: a twin no person approved is left alone, so an agent repeating
// the address cannot turn a Turbo row into an operator's one.
func mergeManualHostTwin(ex egressExecer, taskID int64, netStr string) error {
	if _, err := ex.Exec(`UPDATE task_scope i
		SET source = 'manual',
		    reason = COALESCE(NULLIF(c.reason, ''), i.reason),
		    approved_by_operator = TRUE,
		    expanded = FALSE
		FROM task_scope c
		WHERE i.task_id=$1 AND i.net=$2::cidr AND i.kind='ip'
		  AND c.task_id=$1 AND c.net=$2::cidr AND c.kind='cidr' AND c.source = 'manual'
		  AND c.approved_by_operator AND NOT COALESCE(c.expanded, false)`, taskID, netStr); err != nil {
		return err
	}
	_, err := ex.Exec(`DELETE FROM task_scope c
		WHERE c.task_id=$1 AND c.net=$2::cidr AND c.kind='cidr' AND c.source = 'manual'
		  AND c.approved_by_operator AND NOT COALESCE(c.expanded, false)
		  AND EXISTS (SELECT 1 FROM task_scope i
		              WHERE i.task_id=$1 AND i.net=$2::cidr AND i.kind='ip')`, taskID, netStr)
	return err
}
