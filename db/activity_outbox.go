package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// activityOutboxMaxAttempts is how many times a row may fail AppendActivity
// before it is dropped. One stuck row must not sit at the head of the queue
// and keep every later row from being replayed.
const activityOutboxMaxAttempts = 5

// activityOutboxPayload is Activity plus Detail. Activity.Detail is omitted
// from ordinary JSON (the list payload stays small); the outbox has to keep it
// so a replayed row is the same step that failed to store.
type activityOutboxPayload struct {
	Activity
	Detail string `json:"detail,omitempty"`
}

func marshalActivity(a Activity) ([]byte, error) {
	return json.Marshal(activityOutboxPayload{Activity: a, Detail: a.Detail})
}

func unmarshalActivity(raw []byte) (Activity, error) {
	var payload activityOutboxPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return Activity{}, err
	}
	a := payload.Activity
	a.Detail = payload.Detail
	return a, nil
}

// EnqueueActivity keeps one activity that AppendActivity could not store.
func (s *ExplorationStore) EnqueueActivity(a Activity, cause string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("activity outbox: no store")
	}
	raw, err := marshalActivity(a)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO activity_outbox (exploration_id, payload, last_error) VALUES ($1, $2::jsonb, $3)`, s.expID, string(jsonbClean(raw)), utf8Clean(cause))
	return err
}

// OutboxFlush reports one FlushActivityOutboxReport.
type OutboxFlush struct {
	Stored int
	// Discarded counts the rows given up for good: unreadable payloads and rows
	// that reached activityOutboxMaxAttempts.
	Discarded int
	// Remaining counts the rows still queued.
	Remaining int
}

// refusedByData reports an insert PostgreSQL refused because of the row itself
// (bad value, missing task). Anything else, a lost connection first of all, says
// nothing about the row and must not use up its attempts.
func refusedByData(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "22") || strings.HasPrefix(pg.Code, "23") || strings.HasPrefix(pg.Code, "54"))
}

func isForeignKeyViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23503"
}

// FlushActivityOutbox is FlushActivityOutboxReport for callers that only need
// the number of rows stored.
func (s *ExplorationStore) FlushActivityOutbox() (int, error) {
	out, err := s.FlushActivityOutboxReport()
	return out.Stored, err
}

// FlushActivityOutboxReport inserts queued activities in order and deletes each row
// that lands. The insert and the delete commit together, so a crash cannot
// leave the activity stored and the outbox row still queued. The row is locked
// first, so two flushes never store it twice. A row the database refuses stays,
// with its attempt count increased, and the flush continues with the next row;
// any other failure stops the flush without counting. After
// activityOutboxMaxAttempts the row is dropped, logged and counted. A payload
// that cannot be decoded is discarded, logged and counted.
func (s *ExplorationStore) FlushActivityOutboxReport() (out OutboxFlush, err error) {
	if s == nil || s.db == nil {
		return out, fmt.Errorf("activity outbox: no store")
	}
	rows, err := s.db.Query(`SELECT id, payload, attempts FROM activity_outbox WHERE exploration_id=$1 ORDER BY id`, s.expID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	type item struct {
		id       int64
		payload  []byte
		attempts int
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.payload, &it.attempts); err != nil {
			return out, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	out.Remaining = len(items)
	discard := func(id int64) error {
		res, err := s.db.Exec(`DELETE FROM activity_outbox WHERE id=$1`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			out.Discarded++
		}
		out.Remaining--
		return nil
	}
	for _, it := range items {
		a, err := unmarshalActivity(it.payload)
		if err != nil {
			slog.Error("[activity] unreadable outbox entry discarded", "outbox_id", it.id, "exploration_id", s.expID, "err", err)
			if err := discard(it.id); err != nil {
				return out, err
			}
			continue
		}
		tx, err := s.db.Begin()
		if err != nil {
			return out, err
		}
		var locked int64
		err = tx.QueryRow(`SELECT id FROM activity_outbox WHERE id=$1 FOR UPDATE`, it.id).Scan(&locked)
		if errors.Is(err, sql.ErrNoRows) {
			// Another flush stored it.
			_ = tx.Rollback()
			out.Remaining--
			continue
		}
		if err != nil {
			_ = tx.Rollback()
			return out, err
		}
		if _, err := s.appendActivity(tx, a); err != nil {
			_ = tx.Rollback()
			if !refusedByData(err) {
				return out, err
			}
			next := it.attempts + 1
			// A foreign key violation is a deleted task: no attempt can succeed.
			if next >= activityOutboxMaxAttempts || isForeignKeyViolation(err) {
				slog.Error("[activity] outbox entry dropped", "outbox_id", it.id, "exploration_id", s.expID, "attempts", next, "err", err)
				if err := discard(it.id); err != nil {
					return out, err
				}
				continue
			}
			if _, updErr := s.db.Exec(`UPDATE activity_outbox SET attempts=$2, last_error=$3 WHERE id=$1`, it.id, next, utf8Clean(err.Error())); updErr != nil {
				return out, updErr
			}
			continue
		}
		if _, err := tx.Exec(`DELETE FROM activity_outbox WHERE id=$1`, it.id); err != nil {
			_ = tx.Rollback()
			return out, err
		}
		if err := tx.Commit(); err != nil {
			return out, err
		}
		out.Stored++
		out.Remaining--
	}
	return out, nil
}
