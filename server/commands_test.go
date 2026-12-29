package server

import (
	"net/http/httptest"
	"testing"
)

// D-45: a task filter that cannot be read is refused, never ignored.
func TestCommandTaskFilterNeverWidens(t *testing.T) {
	s := &Server{}
	for _, v := range []string{"abc", "-1", "0", "99999999999999999999", "1.5", "%201"} {
		for _, call := range []struct {
			path string
			h    func(*httptest.ResponseRecorder)
		}{
			{"/api/commands", func(w *httptest.ResponseRecorder) {
				s.pgListCommands(w, httptest.NewRequest("GET", "/api/commands?task="+v, nil))
			}},
			{"/api/commands/stats", func(w *httptest.ResponseRecorder) {
				s.pgToolStats(w, httptest.NewRequest("GET", "/api/commands/stats?task="+v, nil))
			}},
		} {
			w := httptest.NewRecorder()
			call.h(w)
			if w.Code != 400 {
				t.Errorf("%s task=%s: %d %s", call.path, v, w.Code, w.Body)
			}
		}
	}
}
