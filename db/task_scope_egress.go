package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
)

// egressExecer is satisfied by *DB, *sql.DB and *sql.Tx.
type egressExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// ScopeEgress is one materialized egress entry an operator approval granted.
type ScopeEgress struct {
	Kind  string `json:"kind"` // domain|cidr
	Value string `json:"value"`
	// Warning is PublicSuffixWarning of a company domain, shown before approval.
	Warning string `json:"warning,omitempty"`
}

func companyEgressEntry(kind, value string) ScopeEgress {
	e := ScopeEgress{Kind: kind, Value: value}
	if kind == "domain" {
		e.Warning = PublicSuffixWarning(value)
	}
	return e
}

// ErrCompanyPreviewChanged refuses a company approval whose entries are no
// longer the ones the operator was shown.
var ErrCompanyPreviewChanged = errors.New("the company rules changed since they were listed; nothing was saved")

// CompanyEgressVersion identifies a list returned by CompanyEgressPreview.
func CompanyEgressVersion(entries []ScopeEgress) string {
	h := sha256.New()
	for _, e := range entries {
		h.Write([]byte(e.Kind + "\x00" + e.Value + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// snapshotCompanyEgressSQL freezes the domains and CIDRs a company grant covers
// right now: its operator-approved company_scope domain and IP/CIDR rules. The
// sandbox proxy reads task_scope_egress, so inventory written after this point
// cannot widen an approved task. Assets and agent-written company_scope rows
// (add_company_scope, ScopeSentry sync) are never copied: a worker controls
// both, and the next operator approval would otherwise promote them.
const snapshotCompanyEgressSQL = `
INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT $1, e.kind, e.value, e.company_id
` + companyEgressSource + `
ON CONFLICT DO NOTHING`

// companyEgressSource selects what an approval of the companies $2 freezes.
const companyEgressSource = `FROM (
    SELECT 'domain' AS kind, lower(trim(cs.domain)) AS value, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind = 'domain' AND COALESCE(cs.domain, '') <> ''
      AND cs.approved_by_operator = TRUE
    UNION ALL
    SELECT 'cidr', cs.net::text, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL
      AND cs.approved_by_operator = TRUE
) e
WHERE e.value <> ''`

// CompanyEgressPreview returns what approving the company on a task would freeze
// now, so an operator can read it before approving.
func (d *DB) CompanyEgressPreview(companyID int64) ([]ScopeEgress, error) {
	return companyEgressPreview(d, companyID)
}

func companyEgressPreview(q interface {
	Query(query string, args ...any) (*sql.Rows, error)
}, companyID int64) ([]ScopeEgress, error) {
	// $1 is unused here; it keeps the placeholders of the shared source.
	rows, err := q.Query(`SELECT DISTINCT e.kind, e.value `+companyEgressSource+` AND $1::bigint = 0 ORDER BY 1, 2`,
		int64(0), []int64{companyID})
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScopeEgress{}
	for rows.Next() {
		var kind, value string
		if err := rows.Scan(&kind, &value); err != nil {
			return nil, err
		}
		out = append(out, companyEgressEntry(kind, value))
	}
	return out, rows.Err()
}

// snapshotCompanyEgress records the current inventory of every given company as
// task egress. Call it only from an operator-approval path.
func snapshotCompanyEgress(ex egressExecer, taskID int64, companyIDs []int64) error {
	if taskID <= 0 || len(companyIDs) == 0 {
		return nil
	}
	_, err := ex.Exec(snapshotCompanyEgressSQL, taskID, companyIDs)
	return err
}

// CompanyEgressForTask returns the frozen entries one operator-approved company
// grant gave this task. A company without entries grants no egress.
func (d *DB) CompanyEgressForTask(taskID, companyID int64) ([]ScopeEgress, error) {
	rows, err := d.Query(`
SELECT kind, value FROM task_scope_egress
WHERE task_id=$1 AND company_id=$2
ORDER BY kind, value`, taskID, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScopeEgress
	for rows.Next() {
		var kind, value string
		if err := rows.Scan(&kind, &value); err != nil {
			return nil, err
		}
		out = append(out, companyEgressEntry(kind, value))
	}
	return out, rows.Err()
}

// TaskEgressGrants returns the normalized egress entries an operator approved
// for this task: the task's own approved, unexpanded task_scope rows and the
// entries frozen into task_scope_egress by approved company grants (the same
// rows, normalized the same way, that feed the sandbox proxy's allowlist).
// Unapproved rows (agent-written, expanded) grant nothing, and task allow
// interception rules play no role here either: they satisfy neither the
// network nor the gate (TestAllowRuleDoesNotSatisfyGate). The target gate
// consults this set so it cannot demand an approval for a target whose
// address space the operator already granted.
func (d *DB) TaskEgressGrants(taskID int64) ([]ScopeEgress, error) {
	if taskID <= 0 {
		return nil, nil
	}
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	var out []ScopeEgress
	add := func(kind, value string) {
		if kind == "domain" {
			value = strings.ToLower(strings.TrimSpace(value))
			value = strings.TrimPrefix(value, "*.")
			value = strings.TrimPrefix(value, ".")
		} else {
			value = strings.TrimSpace(value)
		}
		if value == "" {
			return
		}
		seen := seenCIDR
		if kind == "domain" {
			seen = seenDom
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, ScopeEgress{Kind: kind, Value: value})
		}
	}
	rows, err := d.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false`, taskID)
	if err != nil {
		return nil, err
	}
	var companyIDs []int64
	seenComp := map[int64]bool{}
	for rows.Next() {
		var kind, dom, netStr, val string
		var compID int64
		if rows.Scan(&kind, &dom, &netStr, &val, &compID) != nil {
			continue
		}
		switch kind {
		case "company":
			if compID > 0 && !seenComp[compID] {
				seenComp[compID] = true
				companyIDs = append(companyIDs, compID)
			}
		case "domain", "root_domain", "subdomain":
			if dom != "" {
				add("domain", dom)
			} else {
				add("domain", val)
			}
		case "cidr", "ip", "ip_range":
			if netStr != "" {
				add("cidr", netStr)
			} else {
				add("cidr", val)
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, cid := range companyIDs {
		entries, err := d.CompanyEgressForTask(taskID, cid)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			add(e.Kind, e.Value)
		}
	}
	return out, nil
}
