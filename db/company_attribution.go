package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
)

// Domain attribution: an asset belongs to a company rule when its host is the
// rule domain, or sits under it at a label boundary and the rule is not above
// the registrable domain of the host: a public or shared suffix (github.io,
// co.uk) and a domain over one (amazonaws.com over s3.amazonaws.com) match
// their own host only, never the names other people hold under them. The
// registrable domain of the asset keeps matching as before. Attribution is inventory: it opens no network.

// assetHostSQL is the host of asset a as DomainKey would spell it, taken from
// the URL when the asset has no domain of its own.
const assetHostSQL = `rtrim(lower(btrim(COALESCE(NULLIF(a.domain,''),
    substring(a.url from '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@]*@)?([^/?#:]+)'),
    a.root_domain, ''))), '.')`

// ruleDomainSQL is the domain of rule cs in the same form.
const ruleDomainSQL = `rtrim(lower(cs.domain), '.')`

// domainRuleCovers reports whether rule takes a host that sits under it. Both
// are in DomainKey form.
func domainRuleCovers(rule, host string) bool {
	root, _ := RootDomain(host)
	return strings.HasSuffix(host, "."+rule) && len(rule) >= len(root)
}

// attributeByDomainTx assigns the still unowned assets by approved domain rule,
// the most specific rule first.
func attributeByDomainTx(tx *sql.Tx) error {
	// Each asset is expanded into its own suffixes so the match stays an
	// equality join.
	rows, err := tx.Query(`
WITH hosts AS (
    SELECT a.id, a.root_domain, string_to_array(` + assetHostSQL + `, '.') AS labels
    FROM assets a
    WHERE a.company_id IS NULL
      AND a.type IN ('root_domain','subdomain','service','endpoint')
), names AS (
    SELECT h.id, array_to_string(h.labels, '.') AS host, array_to_string(h.labels[i:], '.') AS name, i = 1 AS whole
    FROM hosts h CROSS JOIN LATERAL generate_series(1, COALESCE(array_length(h.labels, 1), 0)) i
    UNION ALL
    SELECT id, '', root_domain, TRUE FROM hosts WHERE root_domain IS NOT NULL
)
SELECT n.id, n.host, n.name, n.whole, cs.company_id
FROM names n
JOIN company_scope cs ON cs.approved_by_operator AND cs.kind = 'domain' AND ` + ruleDomainSQL + ` = n.name
ORDER BY n.id, length(cs.domain) DESC, cs.company_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var assets, companies []int64
	for rows.Next() {
		var asset, company int64
		var host, rule string
		var whole bool
		if err := rows.Scan(&asset, &host, &rule, &whole, &company); err != nil {
			return err
		}
		if (len(assets) > 0 && assets[len(assets)-1] == asset) || (!whole && !domainRuleCovers(rule, host)) {
			continue
		}
		assets, companies = append(assets, asset), append(companies, company)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	_, err = tx.Exec(`
UPDATE assets a
SET company_id = m.company_id, company_source = 'scope'
FROM (SELECT unnest($1::bigint[]) AS asset_id, unnest($2::bigint[]) AS company_id) m
WHERE a.id = m.asset_id`, assets, companies)
	return err
}

// domainRuleCompany is attributeByDomainTx for one asset being written.
func domainRuleCompany(q companyScopeQueryer, rootDomain, host string) (*int64, error) {
	rootDomain, host = DomainKey(rootDomain), DomainKey(host)
	if host == "" {
		host = rootDomain
	}
	if host == "" {
		return nil, nil
	}
	rows, err := q.Query(`
SELECT cs.company_id, `+ruleDomainSQL+`
FROM company_scope cs
WHERE cs.approved_by_operator AND cs.kind = 'domain'
  AND (`+ruleDomainSQL+` = $1 OR `+ruleDomainSQL+` = $2
       OR right($2, length(`+ruleDomainSQL+`)+1) = '.' || `+ruleDomainSQL+`)
ORDER BY length(cs.domain) DESC, cs.company_id`, rootDomain, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out *int64
	for rows.Next() {
		var id int64
		var rule string
		if err := rows.Scan(&id, &rule); err != nil {
			return nil, err
		}
		if out == nil && (rule == rootDomain || rule == host || domainRuleCovers(rule, host)) {
			out = &id
		}
	}
	return out, rows.Err()
}

// AttributionMove counts the assets a change of the rules takes from one company
// to another. An empty name means no company.
type AttributionMove struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Assets int    `json:"assets"`
}

// assetMovePrefix starts the confirmation value of an asset move; the rest
// identifies exactly which assets go where.
const assetMovePrefix = "move-assets:"

// recomputeAttributionMovesTx is recomputeAttributionTx that also reports which
// derived ownerships changed. moved is nil when none did. Links set by hand are
// never touched.
func recomputeAttributionMovesTx(tx *sql.Tx) (moves []AttributionMove, moved *ScopeConfirmError, warning string, err error) {
	if _, err = tx.Exec(`CREATE TEMP TABLE attribution_before ON COMMIT DROP AS
SELECT id, company_id FROM assets WHERE company_source = 'scope'`); err != nil {
		return
	}
	if warning, err = recomputeAttributionTx(tx); err != nil {
		return
	}
	rows, err := tx.Query(`
SELECT COALESCE(f.name,''), COALESCE(t.name,''), count(*), md5(string_agg(b.id::text, ',' ORDER BY b.id))
FROM attribution_before b
JOIN assets a ON a.id = b.id
LEFT JOIN companies f ON f.id = b.company_id
LEFT JOIN companies t ON t.id = a.company_id
WHERE a.company_id IS DISTINCT FROM b.company_id
GROUP BY 1, 2 ORDER BY 1, 2`)
	if err != nil {
		return
	}
	defer rows.Close()
	h := sha256.New()
	var said []string
	for rows.Next() {
		var m AttributionMove
		var ids string
		if err = rows.Scan(&m.From, &m.To, &m.Assets, &ids); err != nil {
			return
		}
		moves = append(moves, m)
		fmt.Fprintf(h, "%q %q %s;", m.From, m.To, ids)
		name := func(s string) string {
			if s == "" {
				return "no company"
			}
			return s
		}
		said = append(said, fmt.Sprintf("%d from %s to %s", m.Assets, name(m.From), name(m.To)))
	}
	if err = rows.Err(); err != nil || len(moves) == 0 {
		return
	}
	moved = &ScopeConfirmError{
		Value:  assetMovePrefix + hex.EncodeToString(h.Sum(nil)[:12]),
		Reason: "changes the company of existing assets: " + strings.Join(said, "; "),
	}
	return
}

// recomputeConfirmedTx recomputes for an operator write: when assets would
// change company it refuses with a *ScopeConfirmError until confirm repeats it.
func recomputeConfirmedTx(tx *sql.Tx, confirm string) error {
	_, moved, warning, err := recomputeAttributionMovesTx(tx)
	if err != nil {
		return fmt.Errorf("failed to recompute company attribution: %w", err)
	}
	if moved != nil {
		if err := confirmBroadScope(moved.Value, moved.Reason, confirm, true); err != nil {
			return err
		}
	}
	logAttributionWarning(warning)
	return nil
}

// RecomputeAttributionConfirmed is RecomputeAttribution asked for by an
// operator, who confirms the assets that change company.
func (s *CompanyStore) RecomputeAttributionConfirmed(confirm string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	if err := recomputeConfirmedTx(tx, confirm); err != nil {
		return err
	}
	return tx.Commit()
}
