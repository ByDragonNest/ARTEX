package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Operator review of company scope. A replacement only ever touches approved
// rules and the proposals the operator named: the server never guesses that a
// rule sent back to it was meant as an approval.

// ErrScopeConflict rejects a replacement built on an outdated scope.
var ErrScopeConflict = errors.New("the company scope changed since it was loaded; reload and try again")

// approveScopeRuleSet approves a stored rule. raw becomes the normalized value,
// so the text an agent chose (https://bank.example@evil.example) is not what the
// operator reads afterwards.
const approveScopeRuleSet = `approved_by_operator = TRUE, raw = CASE company_scope.kind
    WHEN 'domain' THEN company_scope.domain
    WHEN 'ip' THEN host(company_scope.net)
    WHEN 'cidr' THEN company_scope.net::text
    ELSE company_scope.value END`

// ScopeVersion identifies the approved rules of a scope as read from GetScope.
// Rule ids are never reused and an approved row is never rewritten, so the ids
// are enough. Proposals are left out: an agent that keeps adding them must not
// keep the operator from saving.
func ScopeVersion(rules []ScopeRule) string {
	h := sha256.New()
	for _, r := range rules {
		if r.Approved {
			fmt.Fprintf(h, "%d,", r.ID)
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// AppendOperatorScope adds operator-entered rules. approved counts the pending
// proposals that the same text approved.
func (s *CompanyStore) AppendOperatorScope(companyID int64, inputs []ScopeInput, reason string, confirm ...string) (
	added, skipped, invalid, approved int, validationErrors []string, err error,
) {
	return s.appendScopeInputs(companyID, inputs, reason, true, confirm...)
}

func pendingScopeProposals(tx *sql.Tx, companyID int64) (n int, err error) {
	err = tx.QueryRow(`SELECT count(*) FROM company_scope WHERE company_id=$1 AND NOT approved_by_operator`, companyID).Scan(&n)
	return n, err
}

// ScopeReplacement is an operator's edit of one company scope.
type ScopeReplacement struct {
	BaseVersion   string
	Inputs        []ScopeInput // the approved rules, as edited
	Reason        string
	ApproveIDs    []int64 // proposals to approve
	DiscardIDs    []int64 // proposals to delete
	RemoveTaskIDs []int64 // tasks that also lose the removed rules
	Confirm       string  // broad values the operator confirmed
}

// FrozenScopeEntry is a removed rule that a task still holds in task_scope_egress.
type FrozenScopeEntry struct {
	TaskID   int64  `json:"task_id"`
	TaskName string `json:"task_name"`
	Status   string `json:"status"`
	Finished bool   `json:"finished"`
	Kind     string `json:"kind"` // domain|cidr
	Value    string `json:"value"`
	// AlsoIn names the other companies granted to the task that approve the same
	// value: the task holds one row per value, so removing it closes it for them.
	AlsoIn []string `json:"also_in,omitempty"`
}

// ScopeReplaceResult reports what a replacement did, or would do.
type ScopeReplaceResult struct {
	Added, Approved, Discarded int
	Removed                    []ScopeRule
	StillProposed              []ScopeRule // sent in Inputs but left as proposals
	Frozen                     []FrozenScopeEntry
	Moves                      []AttributionMove // assets that change company
	Version                    string
}

// ReplaceOperatorScope replaces the approved rules of a company in one
// transaction: unchanged rules keep their row, new ones are approved, absent
// ones are removed, and proposals change only through ApproveIDs and
// DiscardIDs. With preview it computes the same result and writes nothing.
func (s *CompanyStore) ReplaceOperatorScope(companyID int64, req ScopeReplacement, preview bool) (
	res ScopeReplaceResult, invalid int, validationErrors []string, err error,
) {
	if err := ValidateCompanyScopeInputBounds(req.Inputs); err != nil {
		return res, 0, nil, err
	}
	rules, invalid, validationErrors := parseScopeInputs(req.Inputs, true)
	if invalid > 0 {
		return res, invalid, validationErrors, &CompanyScopeValidationError{Message: fmt.Sprintf(
			"company scope contains %d invalid rules; the existing scope was not overwritten", invalid,
		)}
	}
	if err := validateParsedScopeBounds(rules); err != nil {
		return res, invalid, validationErrors, err
	}
	res, err = s.replaceOperatorScope(companyID, req, rules, preview)
	return res, invalid, validationErrors, err
}

func (s *CompanyStore) replaceOperatorScope(companyID int64, req ScopeReplacement, rules []ParsedScope, preview bool) (
	res ScopeReplaceResult, err error,
) {
	tx, err := s.db.Begin()
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return res, err
	}
	if err := ensureCompanyExistsTx(tx, companyID); err != nil {
		return res, err
	}
	before, err := scopeRules(tx, companyID)
	if err != nil {
		return res, err
	}
	if req.BaseVersion != ScopeVersion(before) {
		return res, ErrScopeConflict
	}
	byID := make(map[int64]ScopeRule, len(before))
	for _, r := range before {
		byID[r.ID] = r
	}

	if err := rejectContradictoryReview(tx, companyID, req, rules); err != nil {
		return res, err
	}

	// A preview writes nothing, so only the save asks for confirmation.
	if !preview {
		added := rules
		for _, id := range req.ApproveIDs {
			if r := byID[id]; r.Kind == "domain" && !r.Approved {
				added = append(slices.Clip(added), ParsedScope{Kind: r.Kind, Domain: r.Domain})
			}
		}
		if err := confirmSharedSuffixes(tx, companyID, added, req.Confirm); err != nil {
			return res, err
		}
	}

	// An id that is not a proposal of this company aborts the whole request.
	review := func(ids []int64, query string) (int, error) {
		for _, id := range ids {
			out, err := tx.Exec(query, id, companyID)
			if err != nil {
				return 0, err
			}
			if n, _ := out.RowsAffected(); n != 1 {
				return 0, ErrScopeConflict
			}
		}
		return len(ids), nil
	}
	if res.Approved, err = review(req.ApproveIDs,
		`UPDATE company_scope SET `+approveScopeRuleSet+` WHERE id=$1 AND company_id=$2 AND NOT approved_by_operator`); err != nil {
		return res, err
	}
	if res.Discarded, err = review(req.DiscardIDs,
		`DELETE FROM company_scope WHERE id=$1 AND company_id=$2 AND NOT approved_by_operator`); err != nil {
		return res, err
	}

	kept := map[int64]bool{}
	for _, rule := range rules {
		id, approved, err := findScopeRuleTx(tx, companyID, rule)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := insertScopeRuleTx(tx, companyID, rule, req.Reason, true); err != nil {
				return res, err
			}
			res.Added++
		case err != nil:
			return res, err
		case approved:
			kept[id] = true
		case !kept[id]:
			kept[id] = true
			res.StillProposed = append(res.StillProposed, byID[id])
		}
	}
	for _, r := range before {
		// Only rules that were approved when the operator loaded them: a proposal
		// is never deleted for being absent, nor is one just approved.
		if !r.Approved || kept[r.ID] {
			continue
		}
		if _, err := tx.Exec(`DELETE FROM company_scope WHERE id=$1`, r.ID); err != nil {
			return res, err
		}
		res.Removed = append(res.Removed, r)
	}

	if res.Frozen, err = frozenScopeEntries(tx, companyID, res.Removed); err != nil {
		return res, err
	}
	// A preview goes on to count the assets that would move; the deferred
	// rollback discards everything it writes.
	for _, e := range res.Frozen {
		if preview {
			break
		}
		if !slices.Contains(req.RemoveTaskIDs, e.TaskID) {
			continue
		}
		if _, err := tx.Exec(`DELETE FROM task_scope_egress WHERE task_id=$1 AND company_id=$2 AND kind=$3 AND value=$4`,
			e.TaskID, companyID, e.Kind, e.Value); err != nil {
			return res, err
		}
	}
	after, err := scopeRules(tx, companyID)
	if err != nil {
		return res, err
	}
	res.Version = ScopeVersion(after)
	moves, moved, warning, err := recomputeAttributionMovesTx(tx)
	if err != nil {
		return res, fmt.Errorf("failed to recompute company attribution: %w", err)
	}
	res.Moves = moves
	if preview {
		return res, nil
	}
	if moved != nil {
		if err := confirmBroadScope(moved.Value, moved.Reason, req.Confirm, true); err != nil {
			return res, err
		}
	}
	logAttributionWarning(warning)
	return res, tx.Commit()
}

// rejectContradictoryReview refuses a request that says two things about one
// proposal. Deleting it and then finding its rule in Inputs would otherwise
// store that rule again, approved.
func rejectContradictoryReview(tx *sql.Tx, companyID int64, req ScopeReplacement, rules []ParsedScope) error {
	for _, id := range req.DiscardIDs {
		if slices.Contains(req.ApproveIDs, id) {
			return &CompanyScopeValidationError{Message: fmt.Sprintf("proposal %d is both approved and discarded", id)}
		}
	}
	if len(req.DiscardIDs) == 0 {
		return nil
	}
	for _, rule := range rules {
		id, approved, err := findScopeRuleTx(tx, companyID, rule)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if !approved && slices.Contains(req.DiscardIDs, id) {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"%q is both discarded and in the scope to save; remove it from one of the two", rule.Raw)}
		}
	}
	return nil
}

// findScopeRuleTx looks a rule up the way its unique constraint sees it, so
// networks compare as cidr and not as text.
func findScopeRuleTx(tx *sql.Tx, companyID int64, rule ParsedScope) (id int64, approved bool, err error) {
	var query string
	args := []any{companyID}
	switch rule.Kind {
	case "domain":
		query, args = `domain=$2`, append(args, rule.Domain)
	case "ip", "cidr":
		query, args = `net=$2::cidr`, append(args, rule.Net)
	default:
		query, args = `kind=$2 AND value=$3`, append(args, rule.Kind, rule.Value)
	}
	err = tx.QueryRow(`SELECT id, approved_by_operator FROM company_scope WHERE company_id=$1 AND `+query, args...).
		Scan(&id, &approved)
	return id, approved, err
}

// frozenScopeEntries lists every task, running or finished, that holds one of
// the removed rules in its frozen egress: a finished task can be resumed from
// chat or retested. The values are normalized as snapshotCompanyEgressSQL does.
func frozenScopeEntries(tx *sql.Tx, companyID int64, removed []ScopeRule) ([]FrozenScopeEntry, error) {
	var domains, nets []string
	for _, r := range removed {
		switch r.Kind {
		case "domain":
			domains = append(domains, strings.ToLower(strings.TrimSpace(r.Domain)))
		case "ip", "cidr":
			nets = append(nets, r.Net)
		}
	}
	if len(domains)+len(nets) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(`
SELECT e.task_id, t.name, t.status, e.kind, e.value, c.name
FROM task_scope_egress e
JOIN tasks t ON t.id = e.task_id
LEFT JOIN task_scope ts ON ts.task_id = e.task_id AND ts.kind = 'company'
     AND ts.company_id <> e.company_id AND ts.approved_by_operator
     AND EXISTS (SELECT 1 FROM company_scope cs
         WHERE cs.company_id = ts.company_id AND cs.approved_by_operator
           AND CASE WHEN e.kind = 'domain' THEN lower(trim(cs.domain)) = e.value ELSE cs.net::text = e.value END)
LEFT JOIN companies c ON c.id = ts.company_id
WHERE e.company_id = $1
  AND ((e.kind = 'domain' AND e.value = ANY($2::text[])) OR (e.kind = 'cidr' AND e.value = ANY($3::text[])))
ORDER BY e.task_id, e.kind, e.value, c.name`, companyID, domains, nets)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FrozenScopeEntry
	for rows.Next() {
		var e FrozenScopeEntry
		var other sql.NullString
		if err := rows.Scan(&e.TaskID, &e.TaskName, &e.Status, &e.Kind, &e.Value, &other); err != nil {
			return nil, err
		}
		e.Finished = e.Status == "done" || e.Status == "failed" || e.Status == "timeout"
		if n := len(out); n == 0 || out[n-1].TaskID != e.TaskID || out[n-1].Kind != e.Kind || out[n-1].Value != e.Value {
			out = append(out, e)
		}
		if other.Valid {
			last := &out[len(out)-1]
			last.AlsoIn = append(last.AlsoIn, other.String)
		}
	}
	return out, rows.Err()
}
