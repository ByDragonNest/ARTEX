package server

import (
	"context"
	"log"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// What each scope row does to the task's sandbox network, computed from the
// request the runner would receive for the next command. Anything that cannot be
// established is reported closed, never open.
const (
	egressOpen     = "open"
	egressPending  = "pending"
	egressCoverage = "coverage"
	egressClosed   = "closed"
)

// egressSource is one grant of the runner request and where it comes from.
type egressSource struct {
	cidr  bool
	value string
	via   egressVia
	exact bool // the name only, without its subdomains
}

// egressVia names what opens a value: a scope row, a company grant or a task
// allow rule. Value is the entry itself.
type egressVia struct {
	Type      string `json:"type"` // scope|company|allow
	Value     string `json:"value"`
	Name      string `json:"name,omitempty"`
	CompanyID int64  `json:"-"`
}

// frozenEntry is one network entry of a company. Via names what else opens it
// when the row itself does not.
type frozenEntry struct {
	db.ScopeEgress
	Open       bool        `json:"open"`
	Via        []egressVia `json:"via,omitempty"`
	PanelTools bool        `json:"panel_tools,omitempty"`
}

type scopeRowState struct {
	db.TaskScope
	// Display is the punycode form of a domain stored in another one.
	Display string `json:"display,omitempty"`
	// State is empty for a network row while the sandbox is off.
	State        string      `json:"egress_state,omitempty"`
	Reason       string      `json:"egress_reason,omitempty"`
	ExceptBlocks bool        `json:"egress_except_blocks,omitempty"`
	Via          []egressVia `json:"egress_via,omitempty"`
	Warning      string      `json:"egress_warning,omitempty"`
	// PanelTools is set when commands do not reach the value but the panel tools
	// (WebFetch, RawHTTP, RaceHTTP, custom HTTP tools) still do: they have
	// neither the runner's fixed bans nor its limits.
	PanelTools bool `json:"egress_panel_tools,omitempty"`
	// Frozen is the network a company row holds; NotFrozen and Stale are its
	// differences from the company rules approved now.
	Frozen    []frozenEntry    `json:"frozen,omitempty"`
	NotFrozen []frozenEntry    `json:"not_frozen,omitempty"`
	Stale     []db.ScopeEgress `json:"stale,omitempty"`
}

// egressView is the policy the runner would build for the task's next command.
type egressView struct {
	policy  *sandbox.EgressPolicy
	domains map[string]bool // entries the runner keeps
	sources []egressSource
	blocks  bool
	// panel is the policy the panel tools build from the same run info.
	panel *sandbox.EgressPolicy
	err   error
}

func loadEgressView(pg *db.DB, dataDir, taskID string) egressView {
	var v egressView
	info, err := taskSandboxRunInfoTraced(pg, dataDir, taskID, func(src egressSource) {
		v.sources = append(v.sources, src)
	})
	// ValidateExecRequest is the runner's own filter: it drops the entries it
	// does not accept and fails the whole command on a bad rule or list.
	req := sandbox.ExecRequest{
		Argv:         []string{"true"},
		ScopeDomains: slices.Clone(info.ScopeDomains),
		ScopeCIDRs:   slices.Clone(info.ScopeCIDRs),
		DenyRules:    info.DenyRules,
	}
	panel := agent.SandboxEgressPolicy(agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		ScopeDomains: info.ScopeDomains, ExactDomains: info.ExactDomains, ScopeCIDRs: info.ScopeCIDRs, DenyRules: info.DenyRules}))
	if err == nil {
		err = sandbox.ValidateExecRequest(&req)
	}
	if err == nil {
		v.policy, err = sandbox.NewEgressPolicy(taskID, req.ScopeDomains, req.ScopeCIDRs, nil)
	}
	if err == nil {
		err = v.policy.SetDeny(req.DenyRules)
	}
	if err != nil {
		log.Printf("[task %s] scope state: %v", taskID, err)
		return egressView{err: err, panel: panel}
	}
	v.panel = panel
	v.domains = map[string]bool{}
	for _, d := range v.policy.Domains {
		v.domains[d] = true
	}
	v.policy.ExactDomains = info.ExactDomains
	for _, d := range info.ExactDomains {
		v.domains[d] = true
	}
	v.blocks = len(req.DenyRules) > 0
	return v
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII })
}

// domainReason is "" when the next command reaches d or a name under it.
func (v egressView) domainReason(d string) string {
	d = strings.TrimSuffix(d, ".")
	// The proxy asks for ASCII names, and checks an address against the
	// networks only.
	if _, err := netip.ParseAddr(d); err == nil || !isASCII(d) {
		return "invalid_name"
	}
	if !v.domains[d] {
		return "invalid_name"
	}
	if v.policy.DeniesDomainTree(d) {
		return "blocked"
	}
	return ""
}

func parseEgressPrefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

func (v egressView) cidrReason(s string) string {
	p, ok := parseEgressPrefix(s)
	if !ok || !slices.Contains(v.policy.CIDRs, p) {
		return "invalid_address"
	}
	if v.policy.DeniesPrefix(p) {
		return "blocked"
	}
	return ""
}

func (v egressView) valueReason(cidr bool, value string) string {
	switch {
	case v.err != nil:
		return "policy_error"
	case cidr:
		return v.cidrReason(value)
	}
	return v.domainReason(value)
}

func domainUnder(d, parent string) bool { return d == parent || strings.HasSuffix(d, "."+parent) }

// reach lists the grants that open value or part of it on the next command.
func (v egressView) reach(cidr bool, value string) []egressVia {
	if v.err != nil || value == "" {
		return nil
	}
	var target netip.Prefix
	if cidr {
		var ok bool
		if target, ok = parseEgressPrefix(value); !ok {
			return nil
		}
	}
	var out []egressVia
	for _, src := range v.sources {
		if src.cidr != cidr {
			continue
		}
		shared := value // the narrower of the two
		if cidr {
			p, ok := parseEgressPrefix(src.value)
			if !ok || !p.Overlaps(target) {
				continue
			}
			if p.Bits() > target.Bits() {
				shared = src.value
			}
		} else if !domainUnder(value, src.value) {
			if !domainUnder(src.value, value) {
				continue
			}
			shared = src.value
		}
		// An exact rule opens its name only, never the names under it.
		if src.exact && shared != src.value {
			continue
		}
		// The source itself must be kept by the runner, and the shared part not
		// wholly blocked.
		if v.valueReason(cidr, src.value) == "invalid_name" || v.valueReason(cidr, src.value) == "invalid_address" {
			continue
		}
		if cidr {
			if p, ok := parseEgressPrefix(shared); !ok || v.policy.DeniesPrefix(p) {
				continue
			}
		} else if v.policy.DeniesDomainTree(shared) {
			continue
		}
		via := src.via
		via.Value = src.value
		if !slices.ContainsFunc(out, func(o egressVia) bool { return o.Type == via.Type && o.Value == via.Value }) {
			out = append(out, via)
		}
	}
	return out
}

// panelReaches reports whether the panel tools' policy opens value or part of it.
func (v egressView) panelReaches(cidr bool, value string) bool {
	if v.panel == nil || value == "" {
		return false
	}
	if !cidr {
		// An address is checked against the networks, never as a name.
		if _, err := netip.ParseAddr(value); err == nil {
			return false
		}
		return slices.ContainsFunc(v.panel.Domains, func(d string) bool {
			switch {
			case domainUnder(value, d):
				return !v.panel.DeniesDomainTree(value)
			case domainUnder(d, value):
				return !v.panel.DeniesDomainTree(d)
			}
			return false
		})
	}
	target, ok := parseEgressPrefix(value)
	return ok && slices.ContainsFunc(v.panel.CIDRs, func(p netip.Prefix) bool {
		if !p.Overlaps(target) {
			return false
		}
		if p.Bits() < target.Bits() {
			p = target
		}
		// A range that is banned as a whole is not reachable.
		if slices.ContainsFunc(v.panel.Never, func(n netip.Prefix) bool { return n.Bits() <= p.Bits() && n.Contains(p.Addr()) }) {
			return false
		}
		if p.IsSingleIP() {
			return v.panel.HostInScope(p.Addr().String())
		}
		return !v.panel.RulesDenyPrefix(p)
	})
}

// probeValue is the form the network is asked for: punycode for a domain stored
// in another one.
func probeValue(cidr bool, value string) string {
	if !cidr {
		if ascii := db.CanonicalInterceptDomain(value); ascii != "" {
			return ascii
		}
	}
	return value
}

// elsewhere is what opens a value a row does not open itself: the grants that
// reach it on the next command or, with none, whether the panel tools do.
func (v egressView) elsewhere(cidr bool, value string) ([]egressVia, bool) {
	value = probeValue(cidr, value)
	via := v.reach(cidr, value)
	return via, len(via) == 0 && v.panelReaches(cidr, value)
}

// companyElsewhere fills the entries a company row does not open, and adds what
// opens them to the row.
func (v egressView) companyElsewhere(pg *db.DB, st *scopeRowState, entries []frozenEntry) {
	for i := range entries {
		e := &entries[i]
		if e.Open {
			continue
		}
		e.Via, e.PanelTools = v.elsewhere(e.Kind == "cidr", e.Value)
		e.Via = nameCompanies(pg, e.Via)
		st.PanelTools = st.PanelTools || e.PanelTools
		for _, via := range e.Via {
			if !slices.ContainsFunc(st.Via, func(o egressVia) bool { return o.Type == via.Type && o.Value == via.Value }) {
				st.Via = append(st.Via, via)
			}
		}
	}
}

// nameCompanies labels the company grants of a list of sources.
func nameCompanies(pg *db.DB, via []egressVia) []egressVia {
	for i := range via {
		if via[i].Type == "company" {
			if c, err := pg.Companies().GetCompany(via[i].CompanyID); err == nil && c != nil {
				via[i].Name = c.Name
			}
		}
	}
	return via
}

// scopeValueOf returns the network value of a row; ok is false for the kinds
// that only count for coverage.
func scopeValueOf(row db.TaskScope) (cidr bool, value string, ok bool) {
	switch row.Kind {
	case "domain", "root_domain", "subdomain":
		d := row.Domain
		if d == "" {
			d = row.Value
		}
		d = strings.ToLower(strings.TrimSpace(d))
		return false, strings.TrimPrefix(strings.TrimPrefix(d, "*."), "."), true
	case "ip", "cidr", "ip_range":
		n := row.Net
		if n == "" {
			n = row.Value
		}
		return true, strings.TrimSpace(n), true
	}
	return false, "", false
}

// scopeRowStates annotates the scope rows of a task, inherited ones included.
func (s *Server) scopeRowStates(taskID int64, rows []db.TaskScope) []scopeRowState {
	pg := s.m.PG()
	sandboxOff := s.sandboxMode == sandbox.ModeOff
	v := loadEgressView(pg, s.m.dir, strconv.FormatInt(taskID, 10))
	out := make([]scopeRowState, 0, len(rows))
	for _, row := range rows {
		st := scopeRowState{TaskScope: row}
		own := row.TaskID == taskID
		approved := row.ApprovedByOperator && !row.Expanded
		cidr, value, network := scopeValueOf(row)
		switch {
		case row.Kind == "company" && row.CompanyID != nil:
			s.companyRowState(&st, v, taskID, own && approved)
		case !network:
			st.State = egressCoverage
		default:
			if !cidr {
				if ascii := db.CanonicalInterceptDomain(value); ascii != "" && ascii != value {
					st.Display = ascii
				}
				st.Warning = db.PublicSuffixWarning(value)
			} else if p, ok := parseEgressPrefix(value); ok && db.BroadScopeNetwork(p) != "" {
				st.Warning = "broad_network"
			}
			switch {
			case own && approved:
				st.Reason = v.valueReason(cidr, value)
				st.State = egressOpen
				if st.Reason != "" {
					st.State = egressClosed
				} else {
					st.ExceptBlocks = v.blocks
				}
			case v.err != nil:
				st.State, st.Reason = egressClosed, "policy_error"
			case own:
				st.State = egressPending
			default:
				st.State, st.Reason = egressClosed, "inherited"
			}
			if st.State != egressOpen {
				st.Via, st.PanelTools = v.elsewhere(cidr, value)
				st.Via = nameCompanies(pg, st.Via)
			}
		}
		if sandboxOff && st.State != egressCoverage {
			st.State, st.Reason, st.Via, st.ExceptBlocks, st.PanelTools = "", "", nil, false, false
			for _, entries := range [][]frozenEntry{st.Frozen, st.NotFrozen} {
				for i := range entries {
					entries[i].Via, entries[i].PanelTools = nil, false
				}
			}
		}
		out = append(out, st)
	}
	return out
}

func (s *Server) companyRowState(st *scopeRowState, v egressView, taskID int64, granted bool) {
	pg := s.m.PG()
	if st.TaskID != taskID || !granted {
		st.State = egressPending
		switch {
		case st.TaskID != taskID:
			st.State, st.Reason = egressClosed, "inherited"
		case v.err != nil:
			st.State, st.Reason = egressClosed, "policy_error"
		}
		// What approving it would open, if something else opens that already.
		current, err := pg.CompanyEgressPreview(*st.CompanyID)
		if err != nil {
			log.Printf("[task %d] scope state: company %d rules: %v", taskID, *st.CompanyID, err)
			return
		}
		entries := make([]frozenEntry, len(current))
		for i, e := range current {
			entries[i].ScopeEgress = e
		}
		v.companyElsewhere(pg, st, entries)
		return
	}
	entries, err := pg.CompanyEgressForTask(taskID, *st.CompanyID)
	if err != nil {
		st.State, st.Reason = egressClosed, "policy_error"
		return
	}
	st.State, st.Reason = egressClosed, "no_frozen_entries"
	for _, e := range entries {
		reason := v.valueReason(e.Kind == "cidr", e.Value)
		st.Frozen = append(st.Frozen, frozenEntry{ScopeEgress: e, Open: reason == ""})
		if st.State != egressOpen {
			st.Reason = reason
			if reason == "" {
				st.State = egressOpen
			}
		}
		if e.Warning != "" {
			st.Warning = e.Warning
		}
	}
	if st.State == egressOpen {
		st.ExceptBlocks = v.blocks
	}
	if v.err != nil {
		st.Reason = "policy_error"
	}
	current, err := pg.CompanyEgressPreview(*st.CompanyID)
	if err != nil {
		log.Printf("[task %d] scope state: company %d rules: %v", taskID, *st.CompanyID, err)
	} else {
		for _, e := range current {
			if !slices.Contains(entries, e) {
				st.NotFrozen = append(st.NotFrozen, frozenEntry{ScopeEgress: e})
			}
		}
		for _, e := range entries {
			if !slices.Contains(current, e) {
				st.Stale = append(st.Stale, e)
			}
		}
	}
	v.companyElsewhere(pg, st, st.Frozen)
	v.companyElsewhere(pg, st, st.NotFrozen)
}
