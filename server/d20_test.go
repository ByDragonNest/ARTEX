package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence/exportverify"
	"github.com/Autumn-27/artex/intercept"
)

// Only a panel session decides a proposal; the finding carries it while valid.
func TestRetestDecisionRoute(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	fid, err := pg.AddFinding(0, 0, "d20-route", "n", "high", "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	r, c, _, err := pg.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(c.ID); _, _ = pg.DeleteFinding(fid) })
	if _, err := pg.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	if err := pg.RecordFindingRetestResult(t.Context(), c.ID, "fixed", "gone", "proof"); err != nil {
		t.Fatal(err)
	}
	if err := pg.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	finding := "/api/exploration/findings/" + strconv.FormatInt(fid, 10)
	decide := "/api/finding-retests/" + strconv.FormatInt(r.ID, 10) + "/decision"
	var dto FindingDTO
	if w := request("GET", finding, ""); json.Unmarshal(w.Body.Bytes(), &dto) != nil || dto.RetestProposal == nil || dto.RetestProposal.RetestID != r.ID {
		t.Fatalf("get = %d %s", w.Code, w.Body)
	}
	bare := httptest.NewRecorder()
	req := httptest.NewRequest("POST", decide, strings.NewReader(`{"decision":"confirmed"}`))
	req.SetPathValue("id", strconv.FormatInt(r.ID, 10))
	s.decideFindingRetest(bare, req)
	noToken := httptest.NewRecorder()
	s.Handler().ServeHTTP(noToken, httptest.NewRequest("POST", decide, strings.NewReader(`{"decision":"confirmed"}`)))
	if bare.Code != http.StatusForbidden || noToken.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d %d", bare.Code, noToken.Code)
	}
	if w := request("POST", decide, `{"decision":"maybe"}`); w.Code != 400 {
		t.Fatal(w.Code, w.Body)
	}
	if w := request("POST", decide, `{"decision":"confirmed"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := request("POST", decide, `{"decision":"confirmed"}`); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	w := request("GET", finding, "")
	if strings.Contains(w.Body.String(), "retest_proposal") || !strings.Contains(w.Body.String(), `"status":"fixed"`) {
		t.Fatal(w.Body)
	}
	// No chat command and no agent tool decides.
	for _, cmd := range s.chatBridgeHandlers("telegram").Commands {
		if name := strings.ToLower(cmd.Name); strings.Contains(name, "confirm") || strings.Contains(name, "retest") || strings.Contains(name, "decision") {
			t.Fatal("chat command", cmd.Name)
		}
	}
	tools, err := pg.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools {
		if strings.Contains(tool.Key, "retest_decision") || strings.Contains(tool.Key, "confirm_finding") || strings.Contains(tool.Key, "decide_finding") {
			t.Fatal("agent tool", tool.Key)
		}
	}
}

func TestRetestTextUpgradeAndReachability(t *testing.T) {
	s, fid := newRetestServer(t)
	pg := s.m.pg
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil || a == nil {
		t.Fatal(err)
	}
	const flag = "finding_retester_prompt_means_v3"
	current := func() string {
		t.Helper()
		p, err := pg.CurrentPrompt(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Cleanup(func() { _, _ = pg.SavePrompt(a.ID, agent.RetesterDefaultPrompt, "built-in default", "system") })
	for _, tc := range []struct{ by, want string }{{"ui", "OLD ui"}, {"system", agent.RetesterDefaultPrompt}} {
		if _, err := pg.SavePrompt(a.ID, "OLD "+tc.by, "n", tc.by); err != nil {
			t.Fatal(err)
		}
		if err := pg.SetSetting(flag, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Exec(`UPDATE tools SET description=$1 WHERE key='record_finding_retest_result'`, legacyRetestResultDescription); err != nil {
			t.Fatal(err)
		}
		if err := s.seedFindingRetester(); err != nil {
			t.Fatal(err)
		}
		if got := current(); got != tc.want {
			t.Fatalf("prompt saved by %s = %.60q", tc.by, got)
		}
		row, err := pg.GetTool("record_finding_retest_result")
		if err != nil || row.Description != retestResultDescription || !strings.Contains(string(row.Schema), "target_reachability") {
			t.Fatalf("tool not upgraded: %v %+v", err, row)
		}
	}
	r, c, _, err := pg.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithConvID(context.Background(), c.ID)
	record := s.findingRetestTools()[1]
	res, _ := record.Call(ctx, json.RawMessage(`{"verdict":"fixed","summary":"s","evidence":"e"}`), nil)
	if !res.IsError {
		t.Fatal("fixed without target_reachability accepted")
	}
	res, _ = record.Call(ctx, json.RawMessage(`{"verdict":"fixed","summary":"s","evidence":"e","target_reachability":"GET / answered 200"}`), nil)
	full, err := pg.FindingRetestForConversation(t.Context(), c.ID)
	if res.IsError || err != nil || !strings.Contains(full.Evidence, "### Target reachability\nGET / answered 200") {
		t.Fatal(res, err, full)
	}
}

func TestBotCannotAllowFixed(t *testing.T) {
	for input, fixed := range map[string]bool{
		`{"finding_id":1,"status":"fixed"}`:      true,
		`{"finding_ids":[1,2],"status":"fixed"}`: true,
		`{"finding_ids":[1],"Status":"fixed"}`:   true,
		`{"finding_id":1,"status":"confirmed"}`:  false,
		`not json`:                               true,
	} {
		d := &db.InterceptDetail{}
		d.ToolName, d.ToolInput = intercept.FindingStatusTool, []byte(input)
		if setsFindingsFixed(d) != fixed {
			t.Errorf("setsFindingsFixed(%s) = %v", input, !fixed)
		}
	}
}

// The push of a request that declares findings fixed carries no Allow.
func TestBotPushOfFixedIsNotWhole(t *testing.T) {
	s, task, _ := bridgeCommandServer(t)
	tr, ok := s.chatBridges.transport(fakeBridgeKind)
	if !ok {
		t.Fatal("no transport")
	}
	for status, want := range map[string]bool{"confirmed": true, "fixed": false} {
		id, err := s.m.PG().CreateInterceptPending(0, 0, task.ID, "worker-1", intercept.FindingStatusTool, []byte(`{"finding_ids":[1],"status":"`+status+`"}`), "rule says ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = s.m.PG().Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		detail, err := s.m.PG().GetInterceptDetail(id)
		if err != nil || detail == nil {
			t.Fatal(err)
		}
		if _, whole := s.approvalMessage(tr, detail, true); whole != want {
			t.Errorf("%s: Allow offered = %v", status, whole)
		}
	}
}

// legacyBinding turns the finding's bindings into ones made before the owner
// was saved, then gives their exchanges to owner.
func legacyBinding(t *testing.T, s *Server, findingID int64, owner string) {
	t.Helper()
	_, _ = s.m.pg.Exec(`UPDATE finding_traffic_bindings SET proof_owner=NULL WHERE finding_id=$1`, findingID)
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET task_id=?`, owner); err != nil {
		t.Fatal(err)
	}
}

// Cleaning the capture, or having none, takes nothing from a verified proof.
func TestVerifiedSurvivesCaptureCleanup(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	quote := `,"poe_level":3,"evidence_quotes":["user admin: x7"]`
	verify := func(when string) {
		t.Helper()
		msg, isErr := updateReport(t, s, f.NodeID, quote)
		if status, _, note, _ := storedVerification(t, s, f.FindingID); isErr || status != db.VerificationVerified {
			t.Fatalf("%s: %s %q %s", when, status, note, msg)
		}
	}
	verify("capture present")
	if _, err := s.m.traffic.DB().Exec(`DELETE FROM exchanges`); err != nil {
		t.Fatal(err)
	}
	verify("capture cleaned")
	path := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	tr := s.m.traffic
	s.m.traffic = nil
	defer func() { s.m.traffic = tr }()
	if w := req("GET", path, ""); w.Code != 200 || strings.Contains(w.Body.String(), `"invalid"`) {
		t.Fatalf("without a capture: %d %s", w.Code, w.Body)
	}
}

// Another task's traffic bound before: the operator sees it, marked; the agent
// and the exports get none of it, and it proves nothing.
func TestForeignBindingContentStaysWithTheOperator(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	legacyBinding(t, s, f.FindingID, "999999999")
	list, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	if w := req("GET", base, ""); !strings.Contains(w.Body.String(), `"invalid"`) || !strings.Contains(w.Body.String(), "evidence.local") {
		t.Fatalf("operator list: %s", w.Body)
	}
	ctx := findingTaskContext(t, s, f.NodeID)
	res, _ := s.toolGetFindingTraffic().Call(ctx, json.RawMessage(fmt.Sprintf(`{"finding_id":"%d"}`, f.FindingID)), nil)
	if out := res.Flatten(); res.IsError || strings.Contains(out, "evidence.local") || !strings.Contains(out, `"invalid"`) {
		t.Errorf("agent list: %s", out)
	}
	res, _ = s.toolGetFindingTraffic().Call(ctx, json.RawMessage(fmt.Sprintf(`{"finding_id":"%d","binding_id":"%d"}`, f.FindingID, list.Bindings[0].ID)), nil)
	if out := res.Flatten(); !res.IsError || strings.Contains(out, "x7") {
		t.Errorf("agent body: %s", out)
	}
	export := "/api/exploration/findings/export?scope=selected&ids=" + strconv.FormatInt(f.FindingID, 10) + "&format="
	for _, format := range []string{"json", "md-single", "md-zip"} {
		w := req("GET", export+format, "")
		content := w.Body.String()
		if format == "md-zip" {
			zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
			if err != nil {
				t.Fatal(w.Code, err)
			}
			content = ""
			for _, entry := range zr.File {
				r, err := entry.Open()
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := io.ReadAll(r)
				r.Close()
				content += entry.Name + "\n" + string(raw) + "\n"
			}
		}
		if format == "md-zip" {
			verifyZip(t, w.Body.Bytes())
		}
		if w.Code != 200 || strings.Contains(content, "evidence.local") || strings.Contains(content, ".http") || !strings.Contains(content, "not a complete exchange") {
			t.Errorf("%s export: %d %s", format, w.Code, content)
		}
	}
	msg, _ := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin: x7"]`)
	if status, _, note, _ := storedVerification(t, s, f.FindingID); status == db.VerificationVerified {
		t.Errorf("foreign traffic verified the finding: %q %s", note, msg)
	}
}

// A proof made before the owner was saved, whose exchange is gone, verifies no
// finding anew and takes nothing from a verified one.
func TestUncheckedProof(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	legacyBinding(t, s, f.FindingID, "")
	if _, err := s.m.traffic.DB().Exec(`DELETE FROM exchanges`); err != nil {
		t.Fatal(err)
	}
	quote := `,"poe_level":3,"evidence_quotes":["user admin: x7"]`
	updateReport(t, s, f.NodeID, quote)
	if status, _, note, _ := storedVerification(t, s, f.FindingID); status == db.VerificationVerified || !strings.Contains(note, "can no longer be checked") {
		t.Fatalf("unchecked proof: %s %q", status, note)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET verification_status='verified' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	updateReport(t, s, f.NodeID, quote)
	if status, _, note, _ := storedVerification(t, s, f.FindingID); status != db.VerificationVerified {
		t.Fatalf("verified finding lost it: %s %q", status, note)
	}
	// The agent cannot read them, so it has nothing to quote.
	msg, _ := updateReport(t, s, f.NodeID, "")
	if status, poe, note, _ := storedVerification(t, s, f.FindingID); status != db.VerificationVerified || !strings.Contains(msg, "verification: verified") {
		t.Fatalf("verified finding lost it without quotes: %s L%d %q %s", status, poe, note, msg)
	}
	w := req("GET", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), "")
	if !strings.Contains(w.Body.String(), `"unchecked"`) {
		t.Fatalf("list: %s", w.Body)
	}
}

func verifyZip(t *testing.T, raw []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "export.zip")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if res := exportverify.VerifyFile(path, "", exportverify.DefaultLimits()); res.Outcome == exportverify.OutcomeFail || res.Outcome == exportverify.OutcomeRefused {
		got, _ := json.Marshal(res)
		t.Errorf("export does not verify: %s", got)
	}
}

// agentBody reads the response of the finding's first binding as an agent does.
func agentBody(t *testing.T, s *Server, f *db.RecordedFinding) (string, bool) {
	t.Helper()
	list, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.toolGetFindingTraffic().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(fmt.Sprintf(`{"finding_id":"%d","binding_id":"%d"}`, f.FindingID, list.Bindings[0].ID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

func agentList(t *testing.T, s *Server, f *db.RecordedFinding) string {
	t.Helper()
	res, err := s.toolGetFindingTraffic().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(fmt.Sprintf(`{"finding_id":"%d"}`, f.FindingID)), nil)
	if err != nil || res.IsError {
		t.Fatal(err, res.Flatten())
	}
	return res.Flatten()
}

// What can no longer be checked is not given to agents, in the capture or not,
// until the operator assigns the exchange; the operator sees it, marked.
func TestUncheckedContentStaysFromAgents(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	legacyBinding(t, s, f.FindingID, "")
	hidden := func(when string) {
		t.Helper()
		if out := agentList(t, s, f); strings.Contains(out, "evidence.local") || !strings.Contains(out, "can no longer be checked") || !strings.Contains(out, "operator can assign") {
			t.Errorf("%s list: %s", when, out)
		}
		if out, refused := agentBody(t, s, f); !refused || strings.Contains(out, "x7") {
			t.Errorf("%s body: %s", when, out)
		}
	}
	hidden("unassigned")
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	if w := req("GET", base, ""); !strings.Contains(w.Body.String(), "evidence.local") {
		t.Errorf("operator list: %s", w.Body)
	}
	export := "/api/exploration/findings/export?scope=selected&ids=" + strconv.FormatInt(f.FindingID, 10) + "&format="
	if md := req("GET", export+"md-single", "").Body.String(); !strings.Contains(md, "evidence.local") || !strings.Contains(md, "can no longer be checked") {
		t.Errorf("markdown: %s", md)
	}
	verifyZip(t, req("GET", export+"md-zip", "").Body.Bytes())
	tid, _ := strconv.ParseInt(evidenceTask, 10, 64)
	if err := s.m.traffic.AssignTask("a", tid); err != nil {
		t.Fatal(err)
	}
	if out, refused := agentBody(t, s, f); refused || !strings.Contains(out, "x7") {
		t.Errorf("assigned: %s", out)
	}
	if _, err := s.m.traffic.DB().Exec(`DELETE FROM exchanges`); err != nil {
		t.Fatal(err)
	}
	hidden("gone")
}

// An incomplete exchange of the task proves nothing, but it is nobody else's.
func TestIncompleteExchangeIsNotForeign(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	legacyBinding(t, s, f.FindingID, evidenceTask)
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET incomplete=1`); err != nil {
		t.Fatal(err)
	}
	const reason = "incomplete exchange: it proves nothing"
	if out := agentList(t, s, f); !strings.Contains(out, "evidence.local") || !strings.Contains(out, reason) {
		t.Errorf("list: %s", out)
	}
	if out, refused := agentBody(t, s, f); refused || !strings.Contains(out, "x7") {
		t.Errorf("body: %s", out)
	}
	export := "/api/exploration/findings/export?scope=selected&ids=" + strconv.FormatInt(f.FindingID, 10) + "&format="
	if md := req("GET", export+"md-single", "").Body.String(); !strings.Contains(md, "evidence.local") || !strings.Contains(md, reason) {
		t.Errorf("markdown: %s", md)
	}
	verifyZip(t, req("GET", export+"md-zip", "").Body.Bytes())
	msg, _ := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin: x7"]`)
	if status, _, note, _ := storedVerification(t, s, f.FindingID); status == db.VerificationVerified || !strings.Contains(note, reason) {
		t.Errorf("verification: %s %q %s", status, note, msg)
	}
}

// Binding one more exchange does not show the agent what it may not read.
func TestBindAnswerWithholds(t *testing.T) {
	for name, owner := range map[string]string{"foreign": "999999999", "unchecked": ""} {
		s, f, _ := verificationFixture(t, "proof")
		legacyBinding(t, s, f.FindingID, owner)
		seedServerEvidenceFlow(t, s, "own2", []byte("own"))
		old := s.m.pg.GetBool(settingAgentTrafficBinding, false)
		if err := s.m.pg.SetBool(settingAgentTrafficBinding, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.m.pg.SetBool(settingAgentTrafficBinding, old) })
		if _, err := s.m.pg.Exec(`UPDATE finding_traffic_bindings SET note='secret note' WHERE finding_id=$1`, f.FindingID); err != nil {
			t.Fatal(err)
		}
		res, err := s.toolBindFindingTraffic().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(fmt.Sprintf(`{"finding_id":"%d","traffic_refs":[{"traffic_id":"own2"}]}`, f.FindingID)), nil)
		if err != nil || res.IsError {
			t.Fatal(name, err, res.Flatten())
		}
		// Only the exchange bound now is shown.
		if out := res.Flatten(); strings.Contains(out, "secret note") || strings.Count(out, `"url":"http://evidence.local/"`) != 1 {
			t.Errorf("%s: %s", name, out)
		}
	}
}

// Starting the server saves the owners of the bindings made before.
func TestServerStartSavesProofOwners(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	legacyBinding(t, s, f.FindingID, evidenceTask)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	next := New(ctx, s.m, t.TempDir(), t.TempDir(), t.TempDir())
	defer next.archiveWG.Wait()
	defer cancel()
	var owner string
	for range 100 {
		if err := s.m.pg.QueryRow(`SELECT COALESCE(proof_owner,'') FROM finding_traffic_bindings WHERE finding_id=$1`, f.FindingID).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		if owner == evidenceTask {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("owner = %q", owner)
}
