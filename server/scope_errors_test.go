package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestWriteScopeErr(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int
		body string
	}{
		{fmt.Errorf("wrapped: %w", &db.ScopeConfirmError{Value: "github.io", Reason: "private suffix"}), http.StatusConflict, `"confirm_value":"github.io"`},
		{fmt.Errorf("wrapped: %w", db.ErrScopeRejected), http.StatusBadRequest, "wrapped"},
		{errors.New("boom"), http.StatusInternalServerError, "boom"},
	} {
		w := httptest.NewRecorder()
		writeScopeErr(w, http.StatusInternalServerError, c.err)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.body) {
			t.Fatalf("writeScopeErr(%v) = %d %s, want %d with %s", c.err, w.Code, w.Body, c.code, c.body)
		}
	}
}
