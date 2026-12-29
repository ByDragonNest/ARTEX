package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
)

// A chat born from a trigger or a retest holds Turbo on behalf of its source
// tasks. Its latest turbo_changed row says so (source_task_ids); once a person
// switches Turbo in that chat, the latest row is theirs and the choice is left
// alone. The state is all in the database, so it survives a restart.

// ErrChatTurboNotRevoked means a task's Turbo is off but the chats that
// inherited it could not all be switched off.
var ErrChatTurboNotRevoked = errors.New("Turbo is off on the task, but it could not be switched off in the chats that inherited it; check the chat page")

// EndInheritedTurbo switches inherited Turbo off in one chat, when its run is
// over, or in every chat (convID 0), when the server starts.
func (d *DB) EndInheritedTurbo(convID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := revokeInheritedTurbo(tx, convID, 0, "system", ""); err != nil {
		return err
	}
	return tx.Commit()
}

// revokeTaskChatTurbo switches Turbo off, in its own transaction, in the chats
// that hold it on behalf of taskID.
func (d *DB) revokeTaskChatTurbo(taskID int64, changedBy, clientIP string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := revokeInheritedTurbo(tx, 0, taskID, changedBy, clientIP); err != nil {
		return err
	}
	return tx.Commit()
}

// revokeInheritedTurbo switches inherited Turbo off in the given chat (0 = any),
// in the caller's transaction, for the source task taskID (0 = any): one source
// of several is enough, as at birth all of them are needed. It locks only the
// chats it is about to change, in id order, and no task, so it cannot deadlock
// with an operation on another task.
func revokeInheritedTurbo(tx *sql.Tx, convID, taskID int64, changedBy, clientIP string) error {
	rows, err := tx.Query(`SELECT id FROM conversations WHERE turbo AND ($1::bigint=0 OR id=$1) ORDER BY id`, convID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		sources, err := inheritedTurboSources(tx, id, taskID)
		if err != nil {
			return err
		}
		if sources == nil {
			continue
		}
		var turbo bool
		err = tx.QueryRow(`SELECT turbo FROM conversations WHERE id=$1 FOR UPDATE`, id).Scan(&turbo)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !turbo) {
			continue
		}
		if err != nil {
			return err
		}
		// Read again under the lock: a person may have switched it meanwhile.
		if sources, err = inheritedTurboSources(tx, id, taskID); err != nil {
			return err
		}
		if sources == nil {
			continue
		}
		if _, err := tx.Exec(`UPDATE conversations SET turbo=false WHERE id=$1`, id); err != nil {
			return err
		}
		if err := recordConversationTurbo(tx, id, true, false, changedBy, clientIP, sources); err != nil {
			return err
		}
	}
	return nil
}

// inheritedTurboSources returns the source tasks of a chat's inherited Turbo, nil
// when its Turbo is not inherited or taskID (unless 0) is not one of them.
func inheritedTurboSources(tx *sql.Tx, convID, taskID int64) ([]int64, error) {
	var detail string
	err := tx.QueryRow(`SELECT COALESCE(detail,'') FROM conversation_activities
		WHERE conversation_id=$1 AND kind='turbo_changed' ORDER BY id DESC LIMIT 1`, convID).Scan(&detail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var change struct {
		Sources []int64 `json:"source_task_ids"`
	}
	if json.Unmarshal([]byte(detail), &change) != nil || len(change.Sources) == 0 ||
		(taskID != 0 && !slices.Contains(change.Sources, taskID)) {
		return nil, nil
	}
	return change.Sources, nil
}

// tasksInTurbo reports whether every task is alive and in Turbo mode. It holds a
// share lock on them until the transaction ends, so a switch off or a delete
// waits and then sees what this transaction wrote.
func tasksInTurbo(tx *sql.Tx, ids []int64) (bool, error) {
	all := len(ids) > 0
	for _, id := range slices.Sorted(slices.Values(ids)) {
		var turbo bool
		err := tx.QueryRow(`SELECT turbo FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR SHARE`, id).Scan(&turbo)
		if errors.Is(err, sql.ErrNoRows) {
			turbo = false
		} else if err != nil {
			return false, err
		}
		all = all && turbo
	}
	return all, nil
}
