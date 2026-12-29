package agent

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// The sandbox identity put on the context is the one the target gate reads: a
// retest names its own proxy freely, another retest's sandbox does not.
func TestSandboxRunInfoCarriesTheRetestIdentity(t *testing.T) {
	requireSandboxForTest(t)
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	conv, err := d.CreateConversation("retester", "sandbox identity", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE conversation_id=$1`, conv.ID)
		_ = d.DeleteConversation(conv.ID)
	})
	scope := intercept.TargetScope{ConversationID: conv.ID, Enabled: func() bool { return true },
		WaitBound: intercept.DefaultTargetWaitBound, Interceptor: intercept.New(d)}
	proxy := fmt.Sprintf("artex-egress-retest-%d", conv.ID)
	input, _ := json.Marshal(map[string]string{"command": "exec 3<>/dev/tcp/" + proxy + "/3128"})
	for _, tc := range []struct {
		sandboxID string
		requests  int
	}{
		{fmt.Sprintf("retest-%d", conv.ID), 0},
		{fmt.Sprintf("retest-%d", conv.ID+1), 1},
	} {
		ctx := WithSandboxRunInfo(intercept.WithTargetScope(t.Context(), scope), SandboxRunInfo{TaskID: tc.sandboxID})
		requests, res := scope.Interceptor.CheckTargets(ctx, scope, "Bash", input)
		if res.Code != "" || len(requests) != tc.requests {
			t.Errorf("sandbox %s: requests=%+v result=%+v, want %d for %s", tc.sandboxID, requests, res, tc.requests, proxy)
		}
	}
}
