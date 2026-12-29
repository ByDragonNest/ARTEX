package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// D-43: the card shows what the call deletes; only that set can be deleted on
// its approval, and a chat cannot approve it.
func TestAssetDeletionDeletesOnlyWhatWasShown(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	s.wireInterceptReviewer()
	as := s.assetStore()
	root := "d43-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ".example"
	t.Cleanup(func() { _, _ = as.DeleteByHost(root) })
	add := func(domain string) {
		if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: domain}); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		p, err := as.PlanHostDeletion(root)
		if err != nil {
			t.Fatal(err)
		}
		return len(p.IDs)
	}
	add("a." + root)
	in := json.RawMessage(`{"host":"` + strings.ToUpper(root) + `."}`)
	// A repeated key leaves a usable host behind the decoding error.
	if _, err := s.deleteAssetsByHost(json.RawMessage(`{"host":"` + root + `","host":7}`)); err == nil || !strings.Contains(err.Error(), "invalid input") {
		t.Fatalf("repeated key: %v", err)
	}

	for _, bad := range []string{`{"host":`, `{"host":"  "}`, `{"host":7}`, `{}`} {
		if _, err := s.deleteAssetsByHost(json.RawMessage(bad)); err == nil {
			t.Fatalf("%s: no error", bad)
		}
	}
	if _, err := s.deleteAssetsByHost(in); err == nil || !strings.Contains(err.Error(), "no approval") {
		t.Fatalf("without a card: %v", err)
	}
	card := func() intercept.Decision {
		d, ok := s.m.interceptor.MatchAssetDeletion(intercept.AssetDeletionTool, in)
		if !ok || d.Action != "ask" || !d.HumanOnly {
			t.Fatalf("decision = %+v, %v", d, ok)
		}
		return d
	}
	d := card()
	s.m.interceptor.GrantApproval(d) // the operator approves
	shown := count()
	for _, want := range []string{`Host: "` + root + `"`, "Assets to delete: " + strconv.Itoa(shown), "Tasks affected: 0", `"a.` + root + `"`} {
		if !strings.Contains(d.Message, want) {
			t.Fatalf("card lacks %q:\n%s", want, d.Message)
		}
	}
	add("b." + root)
	before := count()
	if _, err := s.deleteAssetsByHost(in); err == nil || count() != before {
		t.Fatalf("changed set: err=%v left=%d", err, count())
	}
	// A card nobody approved approves nothing, and does not spoil the next one.
	card()
	if _, err := s.deleteAssetsByHost(in); err == nil || count() != before {
		t.Fatalf("after a refusal: err=%v left=%d", err, count())
	}
	s.m.interceptor.GrantApproval(card())
	result, err := s.deleteAssetsByHost(in)
	if err != nil || result["deleted"] != int64(before) || count() != 0 {
		t.Fatalf("approved: %v %v left=%d", result, err, count())
	}

	for tool, input := range map[string]string{
		intercept.AssetDeletionTool: string(in),
		"ExecuteExtraTool":          `{"tool_name":"delete_assets_by_host","params":` + string(in) + `}`,
	} {
		call := &db.InterceptDetail{}
		call.ToolName, call.ToolInput = tool, json.RawMessage(input)
		if !panelOnly(call) {
			t.Fatalf("a chat could approve an asset deletion through %s", tool)
		}
	}
}
