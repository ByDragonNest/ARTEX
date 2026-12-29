package evidence

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Only a complete exchange of the finding's task is proof.
func TestEvidenceRefusesForeignTraffic(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	rec, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	for id, owner := range map[string]string{"other-task": "999999999", "unowned": "", "other-retest": "retest-999999999"} {
		seedExchange(t, s, id, []byte("x"), false)
		if _, err := s.Traffic.DB().Exec(`UPDATE exchanges SET task_id=? WHERE id=?`, owner, id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Bind(ctx, rec.FindingID, []db.TrafficRef{{TrafficID: id}}); err == nil {
			t.Errorf("Bind accepted %s traffic", id)
		}
		if _, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: id}}); err == nil {
			t.Errorf("Record accepted %s traffic", id)
		}
	}
}

// A retest's capture proves its own finding only, an incomplete exchange proves
// nothing, and a foreign binding made before stays, marked invalid.
func TestEvidenceRetestAndInvalidBindings(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	rec, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, conv, _, err := s.DB.CreateFindingRetest(ctx, rec.FindingID, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DB.DeleteConversation(conv.ID) })
	for _, id := range []string{"retest", "partial", "later-foreign"} {
		seedExchange(t, s, id, []byte("x"), false)
	}
	set := func(query string, args ...any) {
		t.Helper()
		if _, err := s.Traffic.DB().Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	set(`UPDATE exchanges SET task_id=? WHERE id='retest'`, fmt.Sprintf("retest-%d", conv.ID))
	set(`UPDATE exchanges SET incomplete=1 WHERE id='partial'`)
	if _, err := s.Bind(ctx, other.FindingID, []db.TrafficRef{{TrafficID: "retest"}}); err == nil {
		t.Fatal("another finding's retest traffic accepted")
	}
	if _, err := s.Bind(ctx, rec.FindingID, []db.TrafficRef{{TrafficID: "partial"}}); err == nil {
		t.Fatal("incomplete exchange accepted")
	}
	if _, err := s.Bind(ctx, rec.FindingID, []db.TrafficRef{{TrafficID: "retest"}, {TrafficID: "later-foreign"}}); err != nil {
		t.Fatal(err)
	}
	set(`UPDATE exchanges SET task_id='999999999' WHERE id='later-foreign'`)
	// A binding made before the owner was saved is judged against the capture.
	if _, err := s.DB.Exec(`UPDATE finding_traffic_bindings SET proof_owner=NULL WHERE finding_id=$1`, rec.FindingID); err != nil {
		t.Fatal(err)
	}
	list, err := s.DB.GetFindingTraffic(ctx, rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkInvalid(ctx, list); err != nil {
		t.Fatal(err)
	}
	if len(list.Bindings) != 2 || list.Bindings[0].Invalid != "" || list.Bindings[1].Invalid == "" {
		t.Fatalf("bindings = %+v", list.Bindings)
	}
}

// finishedFixedRetest runs one retest of the finding to a "fixed" verdict.
func finishedFixedRetest(t *testing.T, s *Store, findingID int64) (retestID, convID int64) {
	t.Helper()
	ctx := context.Background()
	r, conv, _, err := s.DB.CreateFindingRetest(ctx, findingID, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DB.DeleteConversation(conv.ID) })
	if _, err := s.DB.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.RecordFindingRetestResult(ctx, conv.ID, "fixed", "s", "e"); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	return r.ID, conv.ID
}

func seedOwned(t *testing.T, s *Store, id, owner string) {
	t.Helper()
	seedExchange(t, s, id, []byte(id), false)
	if _, err := s.Traffic.DB().Exec(`UPDATE exchanges SET task_id=? WHERE id=?`, owner, id); err != nil {
		t.Fatal(err)
	}
}

// What the retest itself captured, notes and order leave a proposal standing;
// new proof from elsewhere, a changed role and a removal end it.
func TestEvidenceChangesAndRetestProposal(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	task := fixtureTask
	for name, change := range map[string]struct {
		standing bool
		apply    func(fid int64, conv int64, b []db.FindingTrafficBinding, version int64) error
	}{
		"own retest exchange": {true, func(fid, conv int64, _ []db.FindingTrafficBinding, _ int64) error {
			seedOwned(t, s, fmt.Sprintf("retest-own-%d", fid), fmt.Sprintf("retest-%d", conv))
			_, err := s.Bind(ctx, fid, []db.TrafficRef{{TrafficID: fmt.Sprintf("retest-own-%d", fid), Role: "verification"}})
			return err
		}},
		"note": {true, func(fid, _ int64, b []db.FindingTrafficBinding, v int64) error {
			note := "edited"
			return s.DB.EditFindingTraffic(ctx, fid, b[0].ID, v, nil, &note, false, nil)
		}},
		"order": {true, func(fid, _ int64, b []db.FindingTrafficBinding, v int64) error {
			return s.DB.EditFindingTraffic(ctx, fid, 0, v, nil, nil, false, []int64{b[1].ID, b[0].ID})
		}},
		"new proof of the task": {false, func(fid, _ int64, _ []db.FindingTrafficBinding, _ int64) error {
			seedOwned(t, s, fmt.Sprintf("late-%d", fid), task)
			_, err := s.Bind(ctx, fid, []db.TrafficRef{{TrafficID: fmt.Sprintf("late-%d", fid)}})
			return err
		}},
		"role": {false, func(fid, _ int64, b []db.FindingTrafficBinding, v int64) error {
			role := "baseline"
			return s.DB.EditFindingTraffic(ctx, fid, b[0].ID, v, &role, nil, false, nil)
		}},
		"removal": {false, func(fid, _ int64, b []db.FindingTrafficBinding, v int64) error {
			return s.DB.EditFindingTraffic(ctx, fid, b[0].ID, v, nil, nil, true, nil)
		}},
	} {
		rec, err := s.Record(ctx, in, nil)
		if err != nil {
			t.Fatal(err)
		}
		fid := rec.FindingID
		var refs []db.TrafficRef
		for i := range 2 {
			id := fmt.Sprintf("before-%d-%d", fid, i)
			seedOwned(t, s, id, task)
			refs = append(refs, db.TrafficRef{TrafficID: id, Role: "proof"})
		}
		if _, err := s.Bind(ctx, fid, refs); err != nil {
			t.Fatal(err)
		}
		retest, conv := finishedFixedRetest(t, s, fid)
		list, err := s.DB.GetFindingTraffic(ctx, fid)
		if err != nil {
			t.Fatal(err)
		}
		if err := change.apply(fid, conv, list.Bindings, list.Version); err != nil {
			t.Fatal(name, err)
		}
		all, err := s.DB.RetestProposals(ctx, []int64{fid})
		if err != nil {
			t.Fatal(err)
		}
		if standing := all[fid] != nil && all[fid].RetestID == retest; standing != change.standing {
			t.Errorf("%s: proposal standing = %v", name, standing)
		}
	}
}

// A binding whose owner was verified when it was made stays valid after the
// capture is cleaned, the retest chat or the task deleted, and without a capture.
func TestSavedOwnerSurvivesTheCapture(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	rec, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, conv := finishedFixedRetest(t, s, rec.FindingID)
	seedOwned(t, s, "kept-task", fixtureTask)
	seedOwned(t, s, "kept-retest", fmt.Sprintf("retest-%d", conv))
	if _, err := s.Bind(ctx, rec.FindingID, []db.TrafficRef{{TrafficID: "kept-task"}, {TrafficID: "kept-retest"}}); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		list, err := s.DB.GetFindingTraffic(ctx, rec.FindingID)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.MarkInvalid(ctx, list); err != nil {
			t.Fatal(when, err)
		}
		for _, b := range list.Bindings {
			if b.Invalid != "" {
				t.Errorf("%s: %s invalid=%q", when, b.Snapshot.SourceTrafficID, b.Invalid)
			}
		}
	}
	if err := s.DB.DeleteConversation(conv); err != nil {
		t.Fatal(err)
	}
	check("retest chat deleted")
	if _, err := s.Traffic.DB().Exec(`DELETE FROM exchanges`); err != nil {
		t.Fatal(err)
	}
	check("capture cleaned")
	if _, err := s.DB.Exec(`UPDATE findings SET task_id=NULL WHERE id=$1`, rec.FindingID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.DB.DeleteFinding(rec.FindingID) })
	check("task gone")
	s.Traffic = nil
	check("no capture store")
}

// The startup pass saves the owner of the old bindings whose exchange is still
// there, marks foreign ones, leaves the gone ones unchecked, and can run again.
func TestStartupSavesProofOwners(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	rec, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	fid := rec.FindingID
	var refs []db.TrafficRef
	for _, id := range []string{"pass-own", "pass-foreign", "pass-gone"} {
		seedOwned(t, s, id, fixtureTask)
		refs = append(refs, db.TrafficRef{TrafficID: id, Role: "proof"})
	}
	if _, err := s.Bind(ctx, fid, refs); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`UPDATE finding_traffic_bindings SET proof_owner=NULL WHERE finding_id=$1`,
		`UPDATE findings SET verification_status='verified', verification_note='' WHERE id=$1`} {
		if _, err := s.DB.Exec(q, fid); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{`UPDATE exchanges SET task_id='999999999' WHERE id='pass-foreign'`, `DELETE FROM exchanges WHERE id='pass-gone'`} {
		if _, err := s.Traffic.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := s.SaveProofOwners(ctx); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.DB.GetFindingTraffic(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkInvalid(ctx, list); err != nil {
		t.Fatal(err)
	}
	for _, b := range list.Bindings {
		saved := "<nil>"
		if b.ProofOwner != nil {
			saved = *b.ProofOwner
		}
		got := fmt.Sprintf("%s invalid=%t unchecked=%t", saved, b.Invalid != "", b.Unchecked != "")
		want := map[string]string{"pass-own": fixtureTask + " invalid=false unchecked=false",
			"pass-foreign": " invalid=true unchecked=false", "pass-gone": "<nil> invalid=false unchecked=true"}[b.Snapshot.SourceTrafficID]
		if got != want {
			t.Errorf("%s: %q, want %q", b.Snapshot.SourceTrafficID, got, want)
		}
	}
	var status, note string
	if err := s.DB.QueryRow(`SELECT verification_status, verification_note FROM findings WHERE id=$1`, fid).Scan(&status, &note); err != nil {
		t.Fatal(err)
	}
	if status != db.VerificationVerified || strings.Count(note, "warning:") != 1 {
		t.Errorf("finding = %s %q", status, note)
	}
	s.Traffic = nil
	if err := s.SaveProofOwners(ctx); err != nil {
		t.Errorf("without a capture: %v", err)
	}
}

// Only the retest of another finding makes a retest capture foreign: a chat
// that was deleted, or one whose retest record is gone, can no longer tell.
func TestLegacyRetestCaptureIsForeignOnlyWhenAnothers(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	rec, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, deleted := finishedFixedRetest(t, s, rec.FindingID)
	_, lost := finishedFixedRetest(t, s, rec.FindingID)
	_, others := finishedFixedRetest(t, s, other.FindingID)
	want := map[string]string{}
	var refs []db.TrafficRef
	for id, state := range map[string]string{"r-deleted": "unchecked", "r-lost": "unchecked", "r-others": "foreign"} {
		seedOwned(t, s, id, fixtureTask)
		refs = append(refs, db.TrafficRef{TrafficID: id, Role: "proof"})
		want[id] = state
	}
	if _, err := s.Bind(ctx, rec.FindingID, refs); err != nil {
		t.Fatal(err)
	}
	for id, conv := range map[string]int64{"r-deleted": deleted, "r-lost": lost, "r-others": others} {
		if _, err := s.Traffic.DB().Exec(`UPDATE exchanges SET task_id=? WHERE id=?`, fmt.Sprintf("retest-%d", conv), id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DB.Exec(`DELETE FROM finding_retests WHERE conversation_id=$1`, lost); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.DeleteConversation(deleted); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE finding_traffic_bindings SET proof_owner=NULL WHERE finding_id=$1`, rec.FindingID); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveProofOwners(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := s.DB.GetFindingTraffic(ctx, rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkInvalid(ctx, list); err != nil {
		t.Fatal(err)
	}
	for _, b := range list.Bindings {
		got := "good"
		if b.Invalid != "" {
			got = "foreign"
		} else if b.Unchecked != "" {
			got = "unchecked"
		}
		if got != want[b.Snapshot.SourceTrafficID] {
			t.Errorf("%s: %s", b.Snapshot.SourceTrafficID, got)
		}
	}
}
