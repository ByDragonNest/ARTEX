package server

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// companyGrant is what approving a company on a task would freeze now.
type companyGrant struct {
	CompanyID int64            `json:"company_id"`
	Name      string           `json:"name"`
	Egress    []db.ScopeEgress `json:"egress"`
	Version   string           `json:"version"`
}

// loadCompanyGrant takes a company name or id; code is the HTTP status of err.
func (s *Server) loadCompanyGrant(value string) (grant companyGrant, code int, err error) {
	pg := s.m.PG()
	value = strings.TrimSpace(value)
	var company *db.Company
	if id, e := strconv.ParseInt(value, 10, 64); e == nil {
		company, err = pg.Companies().GetCompany(id)
	} else {
		company, err = pg.Companies().GetCompanyByName(value)
	}
	if err != nil || company == nil {
		return grant, http.StatusBadRequest, errors.New("company does not exist: " + value)
	}
	egress, err := pg.CompanyEgressPreview(company.ID)
	if err != nil {
		return grant, http.StatusInternalServerError, err
	}
	return companyGrant{CompanyID: company.ID, Name: company.Name, Egress: egress,
		Version: db.CompanyEgressVersion(egress)}, http.StatusOK, nil
}

// previewCompanyGrant answers what approving a company on a task would freeze.
func (s *Server) previewCompanyGrant(w http.ResponseWriter, kind, value string) {
	if kind != "company" {
		writeErr(w, 400, "only a company row has a preview")
		return
	}
	grant, code, err := s.loadCompanyGrant(value)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, code, grant)
}

// companyPreviewChanged answers a refused company approval with the list to read
// now. Unlike the broad-value 409 it carries no confirm_value.
func (s *Server) companyPreviewChanged(w http.ResponseWriter, value string, cause error) {
	grant, code, err := s.loadCompanyGrant(value)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusConflict, map[string]any{"error": cause.Error(), "company_preview": grant})
}

func companyPreviewVersions(preview map[string][]db.ScopeEgress) map[string]string {
	out := map[string]string{}
	for id, entries := range preview {
		out[id] = db.CompanyEgressVersion(entries)
	}
	return out
}

type previewEntry struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Warning string `json:"warning,omitempty"`
}

// previewTaskAssetScopes lists, as they would be stored, the entries that open
// the network apart from those that only count for coverage.
func (s *Server) previewTaskAssetScopes(w http.ResponseWriter, inputs []db.ScopeInput) {
	rules, err := db.ParseTaskAssetScopes(inputs)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	network, coverage := []previewEntry{}, []previewEntry{}
	for _, r := range rules {
		switch r.Kind {
		case "domain":
			network = append(network, previewEntry{Kind: r.Kind, Value: r.Domain, Warning: db.PublicSuffixWarning(r.Domain)})
		case "ip", "cidr":
			network = append(network, previewEntry{Kind: r.Kind, Value: r.Net})
		default:
			coverage = append(coverage, previewEntry{Kind: r.Kind, Value: r.Value})
		}
	}
	writeJSON(w, 200, map[string]any{"network": network, "coverage": coverage, "sandbox_mode": s.sandboxMode})
}

// assetNetworkClose reports "remove and close the network" for one asset.
type assetNetworkClose struct {
	Host    string   `json:"host"` // empty when the asset names no host
	Revoked []string `json:"revoked"`
	// StillOpen is what reaches the host on the next command all the same.
	StillOpen   []egressVia `json:"still_open"`
	Unchecked   bool        `json:"unchecked,omitempty"`
	PanelTools  bool        `json:"panel_tools,omitempty"` // see scopeRowState
	SandboxMode string      `json:"sandbox_mode"`
	cidr        bool
}

// assetHost is the host an asset stands for: its domain, else its URL's host,
// else its address.
func assetHost(a *db.Asset) (cidr bool, host string) {
	host = a.Domain
	if host == "" && a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			host = u.Hostname()
		}
	}
	if host == "" || a.Type == "ip" {
		host = a.IP
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return true, netip.PrefixFrom(addr, addr.BitLen()).String()
	}
	return false, db.CanonicalInterceptDomain(host)
}

// revokeAssetScope deletes the task's own scope rows that name exactly the
// asset's host, approved or not. Wider rows stay: reportAssetNetwork names them.
func (s *Server) revokeAssetScope(taskID, assetID int64) (*assetNetworkClose, error) {
	as := s.m.Assets()
	assets, err := as.GetByIDs([]int64{assetID})
	if err != nil {
		return nil, err
	}
	if len(assets) == 0 || !slices.Contains(assets[0].TaskIDs, taskID) {
		return nil, db.ErrTaskAssetAssetNotFound
	}
	out := &assetNetworkClose{Revoked: []string{}, StillOpen: []egressVia{}, SandboxMode: s.sandboxMode}
	out.cidr, out.Host = assetHost(assets[0])
	if out.Host == "" {
		return out, nil
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		cidr, value, network := scopeValueOf(row)
		if !network || cidr != out.cidr {
			continue
		}
		if cidr {
			p, ok := parseEgressPrefix(value)
			if !ok || p.String() != out.Host {
				continue
			}
		} else if db.CanonicalInterceptDomain(value) != out.Host {
			continue
		}
		if _, err := as.DeleteTaskScope(taskID, row.ID); err != nil {
			return nil, err
		}
		out.Revoked = append(out.Revoked, row.Kind+" "+value)
	}
	return out, nil
}

func (s *Server) reportAssetNetwork(taskID int64, c *assetNetworkClose) {
	if c.Host == "" || s.sandboxMode == sandbox.ModeOff {
		return
	}
	pg := s.m.PG()
	v := loadEgressView(pg, s.m.dir, strconv.FormatInt(taskID, 10))
	if v.err != nil {
		c.Unchecked = true
		return
	}
	c.StillOpen = append(c.StillOpen, nameCompanies(pg, v.reach(c.cidr, c.Host))...)
	c.PanelTools = len(c.StillOpen) == 0 && v.panelReaches(c.cidr, c.Host)
}

// frozenReach is a removed company rule held by a task, with what reaches its
// value on the task's next command.
type frozenReach struct {
	db.FrozenScopeEntry
	StillOpen []egressVia `json:"still_open,omitempty"`
	Unchecked bool        `json:"unchecked,omitempty"`
	// PanelTools is set when commands no longer reach the value but panel tools do.
	PanelTools bool `json:"panel_tools,omitempty"`
}

// frozenReach is read after the removal is committed.
func (s *Server) frozenReach(entries []db.FrozenScopeEntry) []frozenReach {
	pg := s.m.PG()
	views := map[int64]egressView{}
	out := make([]frozenReach, 0, len(entries))
	for _, e := range entries {
		r := frozenReach{FrozenScopeEntry: e}
		if s.sandboxMode != sandbox.ModeOff {
			v, ok := views[e.TaskID]
			if !ok {
				v = loadEgressView(pg, s.m.dir, strconv.FormatInt(e.TaskID, 10))
				views[e.TaskID] = v
			}
			r.StillOpen = nameCompanies(pg, v.reach(e.Kind == "cidr", e.Value))
			r.Unchecked = v.err != nil
			r.PanelTools = len(r.StillOpen) == 0 && v.panelReaches(e.Kind == "cidr", e.Value)
		}
		out = append(out, r)
	}
	return out
}
