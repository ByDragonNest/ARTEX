package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// PassthroughException is a host the operator lets through the recording proxy
// without interception for one task: its HTTPS traffic is not recorded. It does
// not widen the task's scope. Only the panel creates and revokes one.
type PassthroughException struct {
	ID        int64      `json:"id"`
	TaskID    int64      `json:"task_id"`
	Host      string     `json:"host"`
	Reason    string     `json:"reason"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	RevokedBy string     `json:"revoked_by"`
	RevokedAt *time.Time `json:"revoked_at"`
}

// ErrPassthroughExceptionExists: the task already has an active exception for
// the host.
var ErrPassthroughExceptionExists = errors.New("this task already has an exception for the host")

const passthroughExceptionCols = `id, task_id, host, reason, created_by, created_at, expires_at, revoked_by, revoked_at`

func scanPassthroughException(row interface{ Scan(...any) error }) (PassthroughException, error) {
	var e PassthroughException
	err := row.Scan(&e.ID, &e.TaskID, &e.Host, &e.Reason, &e.CreatedBy, &e.CreatedAt, &e.ExpiresAt, &e.RevokedBy, &e.RevokedAt)
	return e, err
}

// ListPassthroughExceptions returns every exception of a task, newest first.
func (d *DB) ListPassthroughExceptions(taskID int64) ([]PassthroughException, error) {
	rows, err := d.Query(`SELECT `+passthroughExceptionCols+` FROM traffic_passthrough_exceptions WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PassthroughException{}
	for rows.Next() {
		e, err := scanPassthroughException(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CreatePassthroughException adds an exception. An expired one for the same
// host is closed first, so that it does not block the new one.
func (d *DB) CreatePassthroughException(taskID int64, host, reason, by string, expiresAt *time.Time) (PassthroughException, error) {
	if _, err := d.Exec(`UPDATE traffic_passthrough_exceptions SET revoked_at=expires_at, revoked_by='expired'
WHERE task_id=$1 AND host=$2 AND revoked_at IS NULL AND expires_at <= now()`, taskID, host); err != nil {
		return PassthroughException{}, err
	}
	e, err := scanPassthroughException(d.QueryRow(`INSERT INTO traffic_passthrough_exceptions(task_id, host, reason, created_by, expires_at)
VALUES($1,$2,$3,$4,$5) ON CONFLICT (task_id, host) WHERE revoked_at IS NULL DO NOTHING RETURNING `+passthroughExceptionCols,
		taskID, host, reason, by, expiresAt))
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrPassthroughExceptionExists
	}
	return e, err
}

// RevokePassthroughException revokes an exception of a task and returns it as
// it is afterwards, nil when the task has none with this id.
func (d *DB) RevokePassthroughException(taskID, id int64, by string) (*PassthroughException, error) {
	if _, err := d.Exec(`UPDATE traffic_passthrough_exceptions SET revoked_at=now(), revoked_by=$3
WHERE task_id=$1 AND id=$2 AND revoked_at IS NULL`, taskID, id, by); err != nil {
		return nil, err
	}
	e, err := scanPassthroughException(d.QueryRow(`SELECT `+passthroughExceptionCols+` FROM traffic_passthrough_exceptions
WHERE task_id=$1 AND id=$2`, taskID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// ActivePassthroughException reports whether the task has an exception for
// host in force, and when it ends (zero: until revoked).
func (d *DB) ActivePassthroughException(taskID int64, host string) (bool, time.Time, error) {
	var expires sql.NullTime
	// The recording proxy asks on a CONNECT: a stuck database must not hold it.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := d.QueryRowContext(ctx, `SELECT expires_at FROM traffic_passthrough_exceptions
WHERE task_id=$1 AND host=$2 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())`, taskID, host).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, err
	}
	return true, expires.Time, nil
}
