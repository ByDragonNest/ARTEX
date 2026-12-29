package db

import (
	"context"
	"database/sql"
)

// sameCustomerSQL holds when task other has an approved company and every
// approved company of other is also one of task owner (D-21). Unapproved
// companies, hosts and assets never count.
func sameCustomerSQL(owner, other string) string {
	approved := `SELECT 1 FROM task_scope u WHERE u.task_id=` + other + ` AND u.kind='company' AND u.company_id IS NOT NULL AND u.approved_by_operator IS TRUE`
	return `(EXISTS (` + approved + `) AND NOT EXISTS (` + approved + ` AND NOT EXISTS (
SELECT 1 FROM task_scope o WHERE o.task_id=` + owner + ` AND o.kind='company' AND o.company_id=u.company_id AND o.approved_by_operator IS TRUE)))`
}

// sharedRelationSQL holds for a task_relations row, aliased relation, through
// which the owner reads the source: a trusted link, or the same customer.
var sharedRelationSQL = `(relation.trusted IS TRUE OR ` + sameCustomerSQL("relation.task_id", "relation.source_task_id") + `)`

// VisibleTaskIDs returns the tasks whose traffic, graph and findings the agents
// of task taskID may read: itself, the tasks of the same customer and the tasks
// it has a direct trusted link to. A task that does not exist sees nothing.
func (d *DB) VisibleTaskIDs(ctx context.Context, taskID int64) ([]int64, error) {
	return queryListContext(ctx, d, scanInt64, `
SELECT other.id FROM tasks me JOIN tasks other ON other.deleted_at IS NULL
WHERE me.id=$1 AND me.deleted_at IS NULL AND (
  other.id=me.id
  OR `+sameCustomerSQL("me.id", "other.id")+`
  OR EXISTS (SELECT 1 FROM task_relations r WHERE r.task_id=me.id AND r.source_task_id=other.id AND r.trusted IS TRUE))
ORDER BY other.id`, taskID)
}

// TrustTaskSource records that the operator confirmed the link from taskID to
// sourceID. false: there is no such link.
func (d *DB) TrustTaskSource(ctx context.Context, taskID, sourceID int64, by string) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE task_relations SET trusted=true, trusted_by=$3, trusted_at=now() WHERE task_id=$1 AND source_task_id=$2`, taskID, sourceID, by)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// TaskSourceLink is one direct source link of a task.
type TaskSourceLink struct {
	TaskID   int64
	SourceID int64
	Name     string
	Trusted  bool // made or confirmed by someone who could see the source
	Shared   bool // the owner reads the source's content through it
}

// TaskSourceLinks returns the source links of the given tasks.
func (d *DB) TaskSourceLinks(ctx context.Context, taskIDs []int64) ([]TaskSourceLink, error) {
	return queryListContext(ctx, d, func(rows *sql.Rows) (l TaskSourceLink, err error) {
		err = rows.Scan(&l.TaskID, &l.SourceID, &l.Name, &l.Trusted, &l.Shared)
		return l, err
	}, `
SELECT relation.task_id, relation.source_task_id, COALESCE(NULLIF(source.name,''), source.description),
       relation.trusted IS TRUE, `+sharedRelationSQL+`
FROM task_relations relation
JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
WHERE relation.task_id=ANY($1::bigint[])
ORDER BY relation.task_id, relation.created_at, relation.source_task_id`, taskIDs)
}

// RetestTrafficIDs returns the exchange owners ("retest-<conversation>") of the
// retests of the findings of task taskID.
func (d *DB) RetestTrafficIDs(ctx context.Context, taskID int64) ([]string, error) {
	return queryListContext(ctx, d, func(rows *sql.Rows) (id string, err error) {
		err = rows.Scan(&id)
		return id, err
	}, `SELECT 'retest-' || r.conversation_id FROM finding_retests r JOIN findings f ON f.id=r.finding_id
WHERE f.task_id=$1 AND r.conversation_id IS NOT NULL ORDER BY r.id`, taskID)
}
