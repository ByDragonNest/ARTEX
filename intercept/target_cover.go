package intercept

import "github.com/Autumn-27/artex/db"

// GrantCovers reports whether an operator-approved egress grant covers host, a
// name or an IP literal, by the rule the target gate applies.
func GrantCovers(grants []db.ScopeEgress, host string) bool {
	kind, h, ok := normalizeHost(host, true)
	return ok && scopeGrantCover(grants, &checkedTarget{Target: Target{Host: h, Kind: kind}})
}
