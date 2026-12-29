package server

import (
	"errors"
	"net/http"

	"github.com/Autumn-27/artex/db"
)

// writeScopeErr answers a refused scope value. A broad one an operator may
// approve is a 409 naming the normalized value to send back as "confirm"; any
// other error gets code.
func writeScopeErr(w http.ResponseWriter, code int, err error) {
	var broad *db.ScopeConfirmError
	if errors.As(err, &broad) {
		body := map[string]any{
			"error": broad.Error(), "confirm_value": broad.Value, "confirm_reason": broad.Reason,
		}
		if broad.Narrower != "" {
			body["confirm_narrower"] = broad.Narrower
		}
		writeJSON(w, http.StatusConflict, body)
		return
	}
	if errors.Is(err, db.ErrScopeRejected) {
		code = http.StatusBadRequest
	}
	writeErr(w, code, err.Error())
}
