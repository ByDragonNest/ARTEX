package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// Scope is what one agent tool call may read of the recorded traffic (D-21).
// The host builds it from the server's own context, never from tool arguments.
// The zero value reads nothing.
type Scope struct {
	// TaskIDs are the exchange owners the call reads: task ids and
	// "retest-<conversation>".
	TaskIDs []string
	// AllTasks reads every exchange that has an owner: the operator turned it on
	// for one chat. Exchanges without one stay out.
	AllTasks bool
	// HostInScope reports a host in the declared scope of the caller's task; nil
	// for a call without one.
	HostInScope func(host string) bool
}

type scopeKey struct{}

// WithScope limits what the analyzers called with ctx read. Without it they read
// everything: that is the operator's own path. The agent tools always set it.
func WithScope(ctx context.Context, s Scope) context.Context {
	return context.WithValue(ctx, scopeKey{}, s)
}

func scopeFrom(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(scopeKey{}).(Scope)
	return s, ok
}

// SetScopeResolver sets how the agent tools find the Scope of a call. Without it
// they read nothing.
func (t *Traffic) SetScopeResolver(f func(context.Context) (Scope, error)) { t.scopeOf = f }

// scopeSQL is the condition of the caller's scope on the owner column col, to be
// applied before any page or count.
func scopeSQL(ctx context.Context, col string) (string, []any) {
	s, ok := scopeFrom(ctx)
	switch {
	case !ok:
		return "1=1", nil
	case s.AllTasks:
		return col + "<>''", nil
	}
	ids := slices.DeleteFunc(slices.Clone(s.TaskIDs), func(id string) bool { return id == "" })
	raw, err := json.Marshal(ids)
	if err != nil || len(ids) == 0 {
		return "1=0", nil
	}
	return col + " IN (SELECT value FROM json_each(?))", []any{string(raw)}
}

// scopeKeyOf tells apart the cached results of different scopes.
func scopeKeyOf(ctx context.Context) string {
	cond, args := scopeSQL(ctx, "")
	return cond + fmt.Sprint(args...)
}

var errTrafficNotFound = errors.New("traffic record not found")

// Visible returns nil when the caller's scope reads every one of ids. An id of
// another scope and one that does not exist give the same error.
func (t *Traffic) Visible(ctx context.Context, ids ...string) error {
	cond, args := scopeSQL(ctx, "task_id")
	for _, id := range ids {
		var one int
		err := t.db.QueryRowContext(ctx, `SELECT 1 FROM exchanges WHERE id=? AND `+cond, append([]any{id}, args...)...).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%s: %w", id, errTrafficNotFound)
		}
		if err != nil {
			return fmt.Errorf("cannot check traffic %s: %w", id, err)
		}
	}
	return nil
}

// blobVisible returns nil when some exchange of the caller's scope holds hash.
func (t *Traffic) blobVisible(ctx context.Context, hash string) error {
	cond, args := scopeSQL(ctx, "e.task_id")
	var one int
	err := t.db.QueryRowContext(ctx, `SELECT 1 FROM blob_refs r JOIN exchanges e ON e.id=r.exchange_id
WHERE r.hash=? AND `+cond+` LIMIT 1`, append([]any{strings.ToLower(strings.TrimSpace(hash))}, args...)...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("blob not found")
	}
	return err
}

// unownedNote tells, for a host in scope, how many exchanges without a task
// exist; seen reports whether the caller sees anything of that host. It never
// counts other tasks' exchanges.
func (t *Traffic) unownedNote(ctx context.Context, host string) (note string, seen bool, err error) {
	s, _ := scopeFrom(ctx)
	if s.HostInScope == nil {
		return "", false, nil
	}
	name, _, err := normalizeSearchHost(host)
	if err != nil || !s.HostInScope(name) {
		return "", false, nil
	}
	cond, args := scopeSQL(ctx, "task_id")
	var unowned int
	if err := t.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exchanges WHERE lower(host)=? AND task_id=''`, name).Scan(&unowned); err != nil || unowned == 0 {
		return "", false, err
	}
	if err := t.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exchanges WHERE lower(host)=? AND `+cond+`)`,
		append([]any{name}, args...)...).Scan(&seen); err != nil {
		return "", false, err
	}
	note = fmt.Sprintf("%d recorded exchange(s) of this host have no task (imported or captured outside a task): the operator can assign them to this task.", unowned)
	if !seen {
		note = fmt.Sprintf("No traffic of this task for %s. %s", name, note)
	}
	return note, seen, nil
}

// pageWithBodies selects cols of one page of exchanges e, with their bodies b:
// the page is picked by id first (filter, order, limit: the last parameter), so
// the sort under a scope filter never carries bodies.
func pageWithBodies(cols, where, order string) string {
	return `SELECT ` + cols + `
FROM (SELECT e.rowid AS rid FROM exchanges e WHERE ` + where + ` ORDER BY ` + order + ` LIMIT ?) p
CROSS JOIN exchanges e ON e.rowid = p.rid
LEFT JOIN exchange_bodies b ON b.id = e.id
ORDER BY ` + order
}

// buildScoped builds one agent traffic tool: every call runs under the Scope of
// its server context, and fails when that cannot be determined.
func (t *Traffic) buildScoped(spec actool.Spec) actool.CoreTool {
	run := spec.Run
	spec.Run = func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var scope Scope
		if t.scopeOf != nil {
			var err error
			if scope, err = t.scopeOf(ctx); err != nil {
				return actool.Errorf("cannot determine which traffic this run may read: " + err.Error()), nil
			}
		}
		ctx = WithScope(ctx, scope)
		var a struct{ Host string }
		if _ = json.Unmarshal(in, &a); strings.TrimSpace(a.Host) != "" {
			note, seen, err := t.unownedNote(ctx, a.Host)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if note != "" {
				if !seen {
					return actool.Text(note), nil
				}
				res, err := run(ctx, in, tc)
				if err != nil || res.IsError {
					return res, err
				}
				return actool.Text(res.Flatten() + "\n\n" + note), nil
			}
		}
		return run(ctx, in, tc)
	}
	return actool.Build(spec)
}
