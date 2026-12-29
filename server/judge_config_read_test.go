package server

import (
	"database/sql"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// A configuration that cannot be read is an error, not "judge off": the page
// must not offer to save a form of defaults over the stored values.
func TestJudgeConfigReadFailureIsAnError(t *testing.T) {
	sqlDB, err := sql.Open("pgx", "postgres://u:p@127.0.0.1:1/unreachable")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.Close()
	s := &Server{m: &Manager{interceptor: intercept.New(&db.DB{DB: sqlDB})}}
	w := httptest.NewRecorder()
	s.interceptGetJudgeConfig(w, httptest.NewRequest("GET", "/api/intercept/judge", nil))
	if w.Code != 500 {
		t.Errorf("status = %d, body %s", w.Code, w.Body)
	}
}
