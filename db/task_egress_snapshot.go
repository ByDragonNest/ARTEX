package db

import (
	"context"
	"database/sql"
	"fmt"
)

// TaskEgressSnapshot is everything a task's network policy is made of.
type TaskEgressSnapshot struct {
	// Scope holds the operator-approved, unexpanded task_scope rows.
	Scope []TaskEgressScopeRow
	// Company holds the frozen company grants, per company.
	Company     map[int64][]ScopeEgress
	TaskRules   []AssetInterceptRule
	GlobalRules []AssetInterceptRule
}

// TaskEgressScopeRow is one approved scope row.
type TaskEgressScopeRow struct {
	Kind, Domain, Net, Value string
	CompanyID                int64
}

// TaskEgressSnapshot reads a task's policy in one snapshot, so that a change
// committed while it is read cannot mix an old part with a new one.
func (d *DB) TaskEgressSnapshot(ctx context.Context, taskID int64) (TaskEgressSnapshot, error) {
	s := TaskEgressSnapshot{Company: map[int64][]ScopeEgress{}}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return s, fmt.Errorf("task egress: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	read := func(table, query string, scan func(*sql.Rows) error, args ...any) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("%s: %w", table, err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return fmt.Errorf("%s: %w", table, err)
			}
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("%s: %w", table, err)
		}
		return nil
	}
	if err := read("task_scope", `SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false`,
		func(rows *sql.Rows) error {
			var r TaskEgressScopeRow
			err := rows.Scan(&r.Kind, &r.Domain, &r.Net, &r.Value, &r.CompanyID)
			s.Scope = append(s.Scope, r)
			return err
		}, taskID); err != nil {
		return s, err
	}
	if err := read("task_scope_egress", `SELECT company_id, kind, value FROM task_scope_egress WHERE task_id=$1 ORDER BY company_id, kind, value`,
		func(rows *sql.Rows) error {
			var id int64
			var kind, value string
			if err := rows.Scan(&id, &kind, &value); err != nil {
				return err
			}
			s.Company[id] = append(s.Company[id], companyEgressEntry(kind, value))
			return nil
		}, taskID); err != nil {
		return s, err
	}
	if err := read("task_intercept_rules", `SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE task_id=$1 ORDER BY action, id`,
		func(rows *sql.Rows) error {
			r, err := scanTaskInterceptRule(rows)
			s.TaskRules = append(s.TaskRules, r)
			return err
		}, taskID); err != nil {
		return s, err
	}
	err = read("asset_intercept_rules", `SELECT `+assetInterceptRuleCols+` FROM asset_intercept_rules ORDER BY builtin DESC, id DESC`,
		func(rows *sql.Rows) error {
			r, err := scanAssetInterceptRule(rows)
			s.GlobalRules = append(s.GlobalRules, r)
			return err
		})
	return s, err
}
