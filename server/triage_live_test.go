package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The duplicate check follows the setting while the agent that holds the client
// lives on, and every case that sends nothing still records the finding (D-58).
func TestTriageProfileIsReadAtEveryCheck(t *testing.T) {
	m, s := runtimeGuardServer(t)
	decider := func(h http.HandlerFunc) (*httptest.Server, *atomic.Int64) {
		var hits atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			h(w, r)
		}))
		t.Cleanup(srv.Close)
		return srv, &hits
	}
	distinct := func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"answers":{"duplicate_of":{"choice":"none","confidence":1}}}`))
	}
	a, aHits := decider(distinct)
	b, bHits := decider(distinct)
	redirect, redirectHits := decider(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, a.URL+"/v1/systemone", http.StatusTemporaryRedirect)
	})
	// Named by host, so that building its client goes through the lookup.
	edited, editedHits := decider(distinct)
	_, editedPort, err := net.SplitHostPort(edited.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(LLMPrivateEndpointsEnv, strings.Join([]string{
		a.Listener.Addr().String(), b.Listener.Addr().String(), redirect.Listener.Addr().String(), "localhost:" + editedPort}, ","))

	name := fmt.Sprintf("t-triage-live-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name LIKE $1`, name+"%")
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingTriageProfile)
	})
	profile := func(suffix, base string) string {
		id, err := m.pg.SaveProfile(&db.LLMProfile{Name: name + suffix, Format: "openai", BaseURL: base + "/v1", Model: "decider", APIKey: "k"})
		if err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(id, 10)
	}
	set := func(value string) {
		if err := m.pg.SetSetting(settingTriageProfile, value); err != nil {
			t.Fatal(err)
		}
	}
	profileA, profileB := profile("a", a.URL), profile("b", b.URL)

	task, err := m.pg.CreateTask("live triage", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteFindingsByTask(task.ID); _ = m.pg.DeleteTask(task.ID) })
	ts := agent.NewToolSet(m.pg.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	set(profileA)
	ts.SetTriageClient(s.triageClient()) // once, as an agent bundle does

	n := 0
	report := func(step string, wantA, wantB int64) {
		t.Helper()
		n++
		for _, tool := range ts.WorkerTools() {
			if tool.Name() != "report_finding" {
				continue
			}
			raw := json.RawMessage(fmt.Sprintf(`{"vulnclass":"x","severity":"low","summary":"finding number %d"}`, n))
			res, err := tool.Call(context.Background(), raw, nil)
			if err != nil || res.IsError || !strings.HasPrefix(res.Flatten(), "finding recorded:") {
				t.Fatalf("%s: the finding was not recorded: %v %s", step, err, res.Flatten())
			}
		}
		if aHits.Load() != wantA || bHits.Load() != wantB {
			t.Fatalf("%s: requests A=%d B=%d, want %d %d", step, aHits.Load(), bHits.Load(), wantA, wantB)
		}
	}
	report("first finding, nothing to compare", 0, 0)
	report("profile A", 1, 0)
	set(profileB)
	report("switched to B", 1, 1)
	set("0")
	report("off", 1, 1)
	set("not-a-number")
	report("unreadable setting", 1, 1)
	set("999888777")
	report("deleted profile", 1, 1)
	set(profile("refused", "http://169.254.169.254"))
	report("refused address", 1, 1)
	set(profile("redirect", redirect.URL))
	report("redirect", 1, 1)
	if redirectHits.Load() != 1 {
		t.Fatalf("redirecting endpoint got %d requests, want 1 and no follow", redirectHits.Load())
	}

	// The profile changes its endpoint while the client is being built.
	id := profile("edited", "http://localhost:"+editedPort)
	var change atomic.Bool
	s.modelLookupIP = func(context.Context, string) ([]netip.Addr, error) {
		if change.Swap(false) {
			profileID, _ := strconv.ParseInt(id, 10, 64)
			if _, err := m.pg.SaveProfile(&db.LLMProfile{ID: profileID, Name: name + "edited", Format: "openai", BaseURL: b.URL + "/v1", Model: "decider", APIKey: "k"}); err != nil {
				t.Error(err)
			}
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	set(id)
	report("endpoint by name", 1, 1)
	change.Store(true)
	report("endpoint changed during the build", 1, 1)
	if editedHits.Load() != 1 {
		t.Fatalf("old endpoint got %d requests, want only the one before the change", editedHits.Load())
	}
}
