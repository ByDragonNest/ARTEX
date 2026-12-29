package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// assetDeletionUnreadable is the state of a card that could not show the assets:
// no set of assets matches it.
const assetDeletionUnreadable = "unreadable"

func parseAssetDeletion(in []byte) (string, error) {
	var a struct {
		Host string `json:"host"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return "", fmt.Errorf("invalid input: %w", err)
	}
	if db.DomainKey(a.Host) == "" {
		return "", errors.New("host must not be empty")
	}
	return a.Host, nil
}

// assetDeletionNote writes on the approval card what the call would delete and
// fingerprints that set, so only those assets can be deleted on this approval.
func (s *Server) assetDeletionNote(input []byte) (note, state string) {
	host, err := parseAssetDeletion(input)
	if err != nil {
		return "This call will be refused: " + err.Error(), ""
	}
	as := s.assetStore()
	if as == nil {
		return "The asset library is not available. The call will be refused.", assetDeletionUnreadable
	}
	plan, err := as.PlanHostDeletion(host)
	if err != nil {
		return "The assets could not be read, so the deletion cannot be shown. The call will be refused.", assetDeletionUnreadable
	}
	return describeHostDeletion(plan), plan.Fingerprint()
}

// describeHostDeletion quotes every name: they may come from a target.
func describeHostDeletion(p db.HostDeletion) string {
	byType := make([]string, 0, len(p.ByType))
	for typ, n := range p.ByType {
		byType = append(byType, fmt.Sprintf("%s %d", typ, n))
	}
	slices.Sort(byType)
	list := func(names []string) string {
		shown := make([]string, 0, 10)
		for _, n := range names[:min(len(names), 10)] {
			shown = append(shown, fmt.Sprintf("%+q", n))
		}
		if more := len(names) - len(shown); more > 0 {
			shown = append(shown, fmt.Sprintf("and %d more", more))
		}
		return strings.Join(shown, ", ")
	}
	lines := []string{fmt.Sprintf("Host: %+q. Assets to delete: %d (%s).", p.Host, len(p.IDs), strings.Join(byType, ", "))}
	lines = append(lines, fmt.Sprintf("Tasks affected: %d. Companies affected: %d.", p.Tasks, len(p.Companies)))
	if len(p.Companies) > 0 {
		lines = append(lines, "Companies: "+list(p.Companies)+".")
	}
	if len(p.Names) > 0 {
		lines = append(lines, "Also covers, under that host: "+list(p.Names)+".")
	}
	lines = append(lines, "A root domain takes all its subdomains, with their services and endpoints.")
	return strings.Join(lines, "\n")
}

// deleteAssetsByHost runs one delete_assets_by_host call. While the built-in
// approval is in force it deletes only the set of assets an approval card
// showed, and refuses when the set has changed since.
func (s *Server) deleteAssetsByHost(in json.RawMessage) (map[string]any, error) {
	host, err := parseAssetDeletion(in)
	if err != nil {
		return nil, err
	}
	as := s.assetStore()
	if as == nil {
		return nil, errors.New("asset library not initialized")
	}
	plan, err := as.PlanHostDeletion(host)
	if err != nil {
		return nil, fmt.Errorf("delete failed: %w", err)
	}
	if err := s.checkDeletionApproval(in, plan.Fingerprint()); err != nil {
		return nil, err
	}
	byType, err := as.DeletePlanned(plan)
	if err != nil {
		return nil, fmt.Errorf("delete failed: %w", err)
	}
	var total int64
	for _, n := range byType {
		total += n
	}
	return map[string]any{"host": host, "deleted": total, "deleted_by_type": byType}, nil
}

// checkDeletionApproval refuses a call whose set of assets, state, is not the
// one its approval card showed. It is the only place that reads the approval.
func (s *Server) checkDeletionApproval(in json.RawMessage, state string) error {
	asked := s.m.interceptor.AsksApproval(intercept.AssetDeletionTool, in)
	if !s.m.interceptor.ConsumeApproval(intercept.AssetDeletionTool, state) && asked {
		return errors.New("nothing deleted: no approval card showed exactly these assets (they may have changed after it); call again to get a new one")
	}
	return nil
}
