package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// D-42: an incomplete file cleanup is not answered as a failed deletion.
func TestTrafficDeletionAnswers(t *testing.T) {
	w := httptest.NewRecorder()
	writeTrafficDeleted(w, map[string]any{"deleted": 3}, fmt.Errorf("%w: disk", traffic.ErrCleanupIncomplete))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"cleanup_incomplete":true`) || !strings.Contains(w.Body.String(), `"deleted":3`) {
		t.Fatalf("incomplete cleanup: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	writeTrafficDeleted(w, map[string]any{"deleted": 0}, errors.New("commit failed"))
	if w.Code != 500 {
		t.Fatalf("failed deletion: %d %s", w.Code, w.Body)
	}
}

// One exchange can be deleted, with all that hangs from it; evidence already
// bound to a finding and the other exchanges of the host stay.
func TestDeleteOneTrafficExchange(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	for _, id := range []string{"gone", "kept"} {
		seedServerEvidenceFlow(t, s, id, []byte("proof "+id))
	}
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES('gone',1,1,'s2c',1,1,'x')`); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	w := req("POST", base, `{"traffic_refs":[{"traffic_id":"gone"}]}`)
	var list db.FindingTraffic
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 {
		t.Fatalf("bind: %d %s", w.Code, w.Body)
	}
	if w = req("DELETE", "/api/traffic/exchange?id=gone", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"deleted":1`) {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	var rows int
	if err := s.m.traffic.DB().QueryRow(`SELECT (SELECT COUNT(*) FROM exchanges WHERE id='gone')+(SELECT COUNT(*) FROM exchange_bodies WHERE id='gone')+
(SELECT COUNT(*) FROM stream_messages WHERE exchange_id='gone')`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("rows left behind", rows, err)
	}
	if err := s.m.traffic.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id='kept'`).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("another exchange went too", rows, err)
	}
	if w = req("GET", fmt.Sprintf("%s/%d/body?side=response&download=1", base, list.Bindings[0].ID), ""); w.Code != 200 || w.Body.String() != "proof gone" {
		t.Fatalf("evidence after deletion: %d %s", w.Code, w.Body)
	}
	if w = req("DELETE", "/api/traffic/exchange?id=gone", ""); w.Code != 404 {
		t.Fatalf("delete again: %d %s", w.Code, w.Body)
	}
	if w = req("DELETE", "/api/traffic/exchange", ""); w.Code != 400 {
		t.Fatalf("delete without an id: %d %s", w.Code, w.Body)
	}
}
