package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
)

// Two calls for one host: the operator approves the first card (small set) and
// never answers the second (larger set). The first call must not delete the
// larger set. Every call goes through the guard, as an agent's does.
func TestAssetDeletionApprovalIsNotBorrowed(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	s.wireInterceptReviewer()
	as := s.assetStore()
	root := "v8bc-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ".example"
	t.Cleanup(func() {
		_, _ = as.DeleteByHost(root)
		_, _ = s.m.pg.Exec(`DELETE FROM intercept_pending WHERE tool_name=$1 AND tool_input::text LIKE '%' || $2 || '%'`, intercept.AssetDeletionTool, root)
	})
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
	in := json.RawMessage(`{"host":"` + root + `"}`)
	type outcome struct {
		blocked bool
		res     map[string]any
		err     error
	}
	call := func() chan outcome {
		ch := make(chan outcome, 1)
		go func() {
			g := guard.NewWithInterceptor(s.m.interceptor)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if block, _, _ := g.Hooks().PreToolUse(ctx, intercept.AssetDeletionTool, in); block {
				ch <- outcome{blocked: true}
				return
			}
			res, err := s.deleteAssetsByHost(in)
			ch <- outcome{res: res, err: err}
		}()
		return ch
	}
	card := func(seen map[int64]bool) int64 {
		for range 100 {
			rows, err := s.m.pg.ListPendingIntercepts()
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				if r.ToolName == intercept.AssetDeletionTool && strings.Contains(string(r.ToolInput), root) && !seen[r.ID] {
					seen[r.ID] = true
					return r.ID
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("no card")
		return 0
	}
	seen := map[int64]bool{}
	add("a." + root)
	small := count()
	first := call()
	firstID := card(seen)
	add("b." + root)
	add("c." + root)
	large := count()
	second := call()
	secondID := card(seen)
	if err := s.m.interceptor.Decide(firstID, true, "op", ""); err != nil {
		t.Fatal(err)
	}
	<-first
	left := count()
	if err := s.m.interceptor.Decide(secondID, false, "op", ""); err != nil {
		t.Fatal(err)
	}
	<-second
	if left != large {
		t.Errorf("the call approved for %d assets deleted %d on a card nobody approved", small, large-left)
	}

	// The usual cases through the real guard.
	third := call()
	if err := s.m.interceptor.Decide(card(seen), false, "op", ""); err != nil {
		t.Fatal(err)
	}
	if o := <-third; !o.blocked {
		t.Errorf("denied: %+v", o)
	}
	add("d." + root)
	n := count()
	fourth := call()
	if err := s.m.interceptor.Decide(card(seen), true, "op", ""); err != nil {
		t.Fatal(err)
	}
	if o := <-fourth; o.blocked || o.err != nil || o.res["deleted"] != int64(n) || count() != 0 {
		t.Errorf("approved after a denial: %+v", o)
	}
	add("e." + root)
	fifth := call()
	id := card(seen)
	add("f." + root)
	n = count()
	if err := s.m.interceptor.Decide(id, true, "op", ""); err != nil {
		t.Fatal(err)
	}
	if o := <-fifth; o.err == nil || count() != n {
		t.Errorf("set changed while waiting: %+v", o)
	}
	if _, err := s.deleteAssetsByHost(in); err == nil {
		t.Error("ran without a card")
	}
}
