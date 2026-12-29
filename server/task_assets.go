package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const maxTaskAssetRequestBytes = 512 << 10

func writeTaskAssetError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrTaskAssetInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrTaskAssetTaskNotFound), errors.Is(err, db.ErrTaskAssetAssetNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) attachTaskAssets(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskAssetRequestBytes)
	var request struct {
		AssetIDs      []int64            `json:"asset_ids"`
		SourceSummary string             `json:"source_summary"`
		Scope         companyScopeInputs `json:"scope"`
		// Preview answers what the scope entries would open and writes nothing.
		Preview bool   `json:"preview"`
		Confirm string `json:"confirm"`
	}
	if err := decode(w, r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	request.SourceSummary = strings.TrimSpace(request.SourceSummary)
	taskID, _ := parseTaskID(task.ID)
	if request.Scope != nil && len(request.AssetIDs) > 0 {
		writeErr(w, http.StatusBadRequest, "scope and asset_ids cannot be submitted together")
		return
	}
	if request.Scope != nil {
		if request.Preview {
			s.previewTaskAssetScopes(w, request.Scope)
			return
		}
		mutation, err := s.m.Assets().RegisterTaskAssetScopes(taskID, request.Scope, request.Confirm)
		if errors.As(err, new(*db.ScopeConfirmError)) {
			writeScopeErr(w, http.StatusBadRequest, err)
			return
		}
		if err != nil {
			writeTaskAssetError(w, err)
			return
		}
		task.Notify()
		writeJSON(w, http.StatusOK, mutation)
		return
	}
	mutation, err := s.m.Assets().AttachAssetsToTask(taskID, request.AssetIDs, request.SourceSummary)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	task.Notify()
	writeJSON(w, http.StatusOK, mutation)
}

func (s *Server) detachTaskAsset(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	assetID, ok := pathInt(r, "assetID")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad asset id")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	// close_network revokes the scope of the asset's host first, so that a
	// failure halfway leaves the network closed.
	var closing *assetNetworkClose
	if r.URL.Query().Get("close_network") == "true" {
		var err error
		if closing, err = s.revokeAssetScope(taskID, assetID); err != nil {
			// Some rows may be gone already.
			s.revokeEgress(s.operatorName(r), "network of an asset closed", task.ID)
			writeTaskAssetError(w, err)
			return
		}
	}
	var rev *revocation
	if closing != nil && len(closing.Revoked) > 0 {
		rev = s.revokeEgress(s.operatorName(r), "network of an asset closed", task.ID)
	}
	detached, err := s.m.Assets().DetachAssetFromTask(taskID, assetID)
	if err != nil && closing != nil && len(closing.Revoked) > 0 {
		// The caller must learn that the scope is gone although the asset is not.
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": "scope revoked, but the asset could not be removed: " + err.Error(), "revoked": closing.Revoked})
		return
	}
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	if !detached {
		writeErr(w, http.StatusNotFound, "asset is not associated with this task")
		return
	}
	task.Notify()
	out := map[string]any{"detached": assetID}
	if closing != nil {
		s.reportAssetNetwork(taskID, closing)
		out["network"] = closing
	}
	writeJSON(w, http.StatusOK, withRevocation(out, rev))
}

func (s *Server) taskIntentAssets(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	assets, err := s.m.Assets().IntentAssets(taskID)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assets": assets})
}
