package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A finding cited in chat brings only the assets its task may read; an asset the
// operator names is read whole.
func TestFindingMentionKeepsOtherClientsOut(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	zone := fmt.Sprintf("z%d.test", time.Now().UnixNano())
	task, err := m.pg.CreateTask("mention", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	company, _, err := m.pg.Companies().UpsertCompany("client "+zone, "")
	if err != nil {
		t.Fatal(err)
	}
	asset, err := m.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://" + zone + "/", PageTitle: "title-" + zone})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.DeleteFindingsByTask(task.ID)
		_ = m.pg.DeleteTask(task.ID)
		_, _ = m.pg.Assets().DeleteByIDs([]int64{asset})
		_, _ = m.pg.Exec(`DELETE FROM companies WHERE id=$1`, company)
	})
	if _, err := m.pg.Exec(`UPDATE assets SET company_id=$1 WHERE id=$2`, company, asset); err != nil {
		t.Fatal(err)
	}
	node, err := m.pg.Exploration(task.ExplorationID).AddNode(db.KindFact, map[string]any{"summary": "finding"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	finding, err := m.pg.AddFinding(task.ID, node, "mention", "title", db.SeverityHigh, "summary", "evidence", "worker", []int64{asset})
	if err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string]bool{"finding": false, "asset": true} {
		id := finding
		if kind == "asset" {
			id = asset
		}
		data, err := loadChatMention(m.pg, chatMentionRef{Kind: kind, ID: id})
		if err != nil {
			t.Fatal(err)
		}
		text, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(text), "title-"+zone); got != want {
			t.Errorf("%s mention carries the record: %v", kind, got)
		}
	}
}
