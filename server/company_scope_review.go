package server

import (
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// companyScopeReview is what a scope replacement carries besides the rules.
type companyScopeReview struct {
	BaseVersion   string  `json:"base_version"`
	ApproveIDs    []int64 `json:"approve_ids"`
	DiscardIDs    []int64 `json:"discard_ids"`
	RemoveTaskIDs []int64 `json:"remove_task_ids"`
	Confirm       string  `json:"confirm"` // broad values, also for an append
}

func writeCompanyScopeError(w http.ResponseWriter, err error) {
	var validationErr *db.CompanyScopeValidationError
	var broad *db.ScopeConfirmError
	switch {
	case errors.As(err, &broad):
		// Unlike the changed-scope 409, this one carries confirm_value.
		writeScopeErr(w, http.StatusConflict, err)
	case errors.Is(err, db.ErrCompanyNotFound):
		writeErr(w, http.StatusNotFound, "company not found")
	case errors.Is(err, db.ErrScopeConflict):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.As(err, &validationErr):
		writeErr(w, http.StatusBadRequest, validationErr.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// runCompanyScopeReplacement applies or previews a replacement; ok is false
// after an error response.
func runCompanyScopeReplacement(w http.ResponseWriter, cs *db.CompanyStore, id int64, scope companyScopeInputs,
	reason string, review companyScopeReview, preview bool) (res db.ScopeReplaceResult, ok bool) {
	// A client that sends no version predates proposals: saving its form could
	// restore as approved a rule another operator removed.
	if review.BaseVersion == "" {
		writeErr(w, http.StatusPreconditionRequired, "base_version is required to replace the company scope; reload and try again")
		return res, false
	}
	res, _, _, err := cs.ReplaceOperatorScope(id, db.ScopeReplacement{
		BaseVersion: review.BaseVersion, Inputs: scope, Reason: reason,
		ApproveIDs: review.ApproveIDs, DiscardIDs: review.DiscardIDs, RemoveTaskIDs: review.RemoveTaskIDs,
		Confirm: review.Confirm,
	}, preview)
	if err != nil {
		writeCompanyScopeError(w, err)
		return res, false
	}
	return res, true
}

// replaceCompanyScope is POST /api/companies/{id}/scope with reset.
func (s *Server) replaceCompanyScope(w http.ResponseWriter, cs *db.CompanyStore, id int64, scope companyScopeInputs,
	reason string, review companyScopeReview, by string) {
	res, ok := runCompanyScopeReplacement(w, cs, id, scope, reason, review, false)
	if !ok {
		return
	}
	var narrowed []string
	for _, e := range res.Frozen {
		if id := strconv.FormatInt(e.TaskID, 10); slices.Contains(review.RemoveTaskIDs, e.TaskID) && !slices.Contains(narrowed, id) {
			narrowed = append(narrowed, id)
		}
	}
	var rev *revocation
	if len(narrowed) > 0 {
		rev = s.revokeEgress(by, "company rules removed from tasks", narrowed...)
	}
	removedFrom, keptIn := []frozenReach{}, []frozenReach{}
	for _, e := range s.frozenReach(res.Frozen) {
		if slices.Contains(review.RemoveTaskIDs, e.TaskID) {
			removedFrom = append(removedFrom, e)
		} else {
			keptIn = append(keptIn, e)
		}
	}
	out := map[string]any{
		"added":              res.Added,
		"skipped":            0,
		"invalid":            0,
		"approved":           res.Approved,
		"discarded":          res.Discarded,
		"removed":            nonNilRules(res.Removed),
		"still_proposed":     nonNilRules(res.StillProposed),
		"removed_from_tasks": removedFrom,
		"kept_in_tasks":      keptIn,
		"scope_version":      res.Version,
	}
	if warning, err := cs.MalformedIPAssetWarning(); err == nil && warning != "" {
		out["warnings"] = []string{warning}
	}
	writeJSON(w, 200, withRevocation(out, rev))
}

// POST /api/companies/{id}/scope/preview takes the body of a replacement and
// reports, without writing, what it would remove and which tasks still hold it.
func (s *Server) previewCompanyScope(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid company id")
		return
	}
	var req struct {
		Scope  companyScopeInputs `json:"scope"`
		Reason string             `json:"reason"`
		companyScopeReview
	}
	if !decodeCompanyMutationRequest(w, r, &req) {
		return
	}
	res, ok := runCompanyScopeReplacement(w, cs, id, req.Scope, req.Reason, req.companyScopeReview, true)
	if !ok {
		return
	}
	frozen := res.Frozen
	if frozen == nil {
		frozen = []db.FrozenScopeEntry{}
	}
	moves := res.Moves
	if moves == nil {
		moves = []db.AttributionMove{}
	}
	writeJSON(w, 200, map[string]any{"removed": nonNilRules(res.Removed), "frozen": frozen, "lines": normalizedScope(req.Scope), "moves": moves})
}

// normalizedScope returns each input rule, in order, as it would be stored, so a
// client can compare typed text with stored rules without its own normalizer.
// Call it only for inputs a replacement accepted: they all parse.
func normalizedScope(inputs companyScopeInputs) []db.ScopeRule {
	out := make([]db.ScopeRule, 0, len(inputs))
	for _, input := range inputs {
		rule, _ := db.ParseScopeInput(input)
		out = append(out, db.ScopeRule{Kind: rule.Kind, Domain: rule.Domain, Net: rule.Net, Value: rule.Value})
	}
	return out
}

func nonNilRules(rules []db.ScopeRule) []db.ScopeRule {
	if rules == nil {
		return []db.ScopeRule{}
	}
	return rules
}
