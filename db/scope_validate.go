package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"
)

// Validation of the domains and networks of a task scope: scope rows, retargets
// and task allow rules. Company scope has its own parser (ParseScopeLine); its
// domains on a shared suffix are confirmed like the ones here.

const sharedSuffixReason = "is a public suffix shared by third parties"

// ErrScopeRejected marks a scope value that is refused: a caller mistake, not a
// storage failure.
var ErrScopeRejected = errors.New("scope value rejected")

// ScopeConfirmError reports a value an operator may approve only by repeating
// the request with Value as explicit confirmation.
type ScopeConfirmError struct {
	Value, Reason string
	// Narrower is the value as typed, when Value is wider than it: it can be
	// approved instead, as a subdomain row.
	Narrower string
}

func (e *ScopeConfirmError) Error() string {
	return fmt.Sprintf("%s %s: confirm this exact value to approve it", e.Value, e.Reason)
}

// confirmBroadScope refuses a broad value (reason not empty): to an agent for
// good, to an operator until confirm repeats it.
func confirmBroadScope(value, reason, confirm string, operator bool) error {
	switch {
	case reason == "" || (operator && slices.Contains(strings.Fields(confirm), value)):
		return nil
	case operator:
		return &ScopeConfirmError{Value: value, Reason: reason}
	}
	return fmt.Errorf("%w: %s %s", ErrScopeRejected, value, reason)
}

// trimScopeDomain drops what the sandbox drops from a scope domain (a leading
// "*." or ".", trailing dots), repeatedly, so no spelling of a suffix survives
// the check and is read as that suffix later.
func trimScopeDomain(d string) string {
	for {
		t := strings.TrimRight(strings.TrimPrefix(strings.TrimPrefix(d, "*."), "."), ".")
		if t == d {
			return d
		}
		d = t
	}
}

// ValidScopeDomain returns the canonical (lower-case, punycode) form of a host
// name entered as task scope. It refuses URLs, whitespace, control and format
// characters and ICANN public suffixes. broad is not empty for a private public
// suffix such as github.io, whose subdomains belong to third parties. An IP
// literal is returned in canonical form. Single-label names that are no public
// suffix are valid: labs use them.
func ValidScopeDomain(raw string) (domain, broad string, err error) {
	reject := func(why string) (string, string, error) {
		return "", "", fmt.Errorf("%w: %q %s", ErrScopeRejected, raw, why)
	}
	s := strings.TrimSpace(raw)
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return reject("contains whitespace or a control character")
		}
	}
	if strings.ContainsAny(s, `/\?#@`) {
		return reject("is a URL, not a host name")
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			s = host
		}
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String(), "", nil
	}
	// Trimmed again after the IDNA mapping, which turns other dot characters
	// into ".".
	d := trimScopeDomain(CanonicalInterceptDomain(trimScopeDomain(s)))
	if d == "" || len(d) > 253 {
		return reject("is not a host name")
	}
	labels := strings.Split(d, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return reject("is not a host name")
		}
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return reject("looks like an incomplete IP address")
	}
	// Asked of a name under d, so that a wildcard suffix rule (*.ck) counts d.
	suffix, icann := publicsuffix.PublicSuffix("zz0probe." + d)
	if len(suffix) >= len(d) {
		if icann {
			return reject("is a public suffix")
		}
		if strings.Contains(suffix, ".") {
			broad = sharedSuffixReason
		}
	}
	return d, broad, nil
}

// PublicSuffixWarning says why a stored scope domain is far wider than it looks:
// it is a public suffix, which older versions accepted. Empty when it is not.
func PublicSuffixWarning(domain string) string {
	d := trimScopeDomain(CanonicalInterceptDomain(trimScopeDomain(domain)))
	if d == "" {
		return ""
	}
	suffix, icann := publicsuffix.PublicSuffix("zz0probe." + d)
	switch {
	case len(suffix) < len(d):
		return ""
	case icann:
		return "public_suffix"
	case strings.Contains(suffix, "."):
		return "shared_suffix"
	}
	return ""
}

// BroadScopeNetwork says why a network is too wide to approve without
// confirmation: wider than IPv4 /16 or IPv6 /32, the floors of company scope.
// Empty when it is not.
func BroadScopeNetwork(p netip.Prefix) string {
	p = p.Masked()
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	switch {
	case p.Addr().Is4() && p.Bits() < 16:
		return "is wider than IPv4 /16"
	case p.Addr().Is6() && p.Bits() < 32:
		return "is wider than IPv6 /32"
	case p.Addr().Is6() && p.Bits() < 96 && p.Contains(netip.MustParseAddr("::ffff:0.0.0.0")):
		return "covers the whole IPv4-mapped space"
	}
	return ""
}

// checkAllowRule applies the scope limits to a task allow rule, which opens the
// sandbox egress like a scope row. Only operators write allow rules. Block
// rules may be as broad as the operator wants.
func checkAllowRule(action, kind, pattern, confirm string) error {
	if normalizeRuleAction(action) != "allow" {
		return nil
	}
	switch kind {
	case "exact_domain", "domain_suffix":
		d, broad, err := ValidScopeDomain(pattern)
		if err != nil {
			return err
		}
		return confirmBroadScope(d, broad, confirm, true)
	case "cidr":
		p, err := netip.ParsePrefix(strings.TrimSpace(pattern))
		if err != nil {
			return fmt.Errorf("%w: %q is not a network", ErrScopeRejected, pattern)
		}
		return confirmBroadScope(p.Masked().String(), BroadScopeNetwork(p), confirm, true)
	}
	return nil
}

// confirmSharedSuffixes refuses to approve company domain rules on a suffix
// shared by third parties until confirm repeats them. A rule the company has
// already approved is left as it is.
func confirmSharedSuffixes(tx *sql.Tx, companyID int64, rules []ParsedScope, confirm string) error {
	for _, rule := range rules {
		if rule.Kind != "domain" || PublicSuffixWarning(rule.Domain) == "" {
			continue
		}
		_, approved, err := findScopeRuleTx(tx, companyID, rule)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if approved {
			continue
		}
		if err := confirmBroadScope(rule.Domain, sharedSuffixReason, confirm, true); err != nil {
			return err
		}
	}
	return nil
}
