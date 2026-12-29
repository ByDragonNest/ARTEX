package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/egress"
)

// Condition 32: one bad value, together with good ones for every other field,
// changes nothing, neither stored nor active.
func TestSettingsBadValueChangesNothing(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })

	stored := func() string {
		t.Helper()
		var out string
		if err := s.m.pg.QueryRow(`SELECT coalesce(string_agg(key || '=' || value, ';' ORDER BY key), '') FROM settings`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	state := func() string {
		return fmt.Sprintf("%p %v %v %v %v %v", egress.Current(), s.m.GlobalProxy(), s.m.LLMRecordEnabled(), s.m.TrafficEnabled(), s.m.ProxyExceptions(), s.m.routeGen.Load())
	}
	good := map[string]string{
		"noise_profile": `"aggressive"`, "traffic_retention_days": "7", "constraints_inject_planner": "false",
		"constraints_inject_worker": "false", "triage_min_confidence": "0.5", "triage_profile_id": "0",
		"noa_compaction": "true", "workers": "7", "task_concurrency_enabled": "true", "task_concurrency_limit": "2",
		"python_interpreter": `"/usr/bin/python3"`, "llm_record": "true", "llm_pool_enabled": "true",
		"llm_pool_bind_fallback": "true", "agent_traffic_binding": "true", "traffic_capture": "false",
		"global_proxy_exceptions": `"10.0.0.0/8"`, "global_proxy": `"http://proxy.invalid:8080"`,
		"web_search_enabled": "true", "web_search_backend": `"tavily"`, "web_search_proxy": `"socks5://proxy.invalid:1080"`, "notify_enabled": "true",
		"proxy_check_url": `"https://echo.invalid/"`,
	}
	for field, bad := range map[string]string{
		"noise_profile": `"loud"`, "traffic_retention_days": "-1", "triage_min_confidence": "2",
		"triage_profile_id": "987654321", "workers": "0", "global_proxy": `"ftp://proxy.invalid"`,
		"global_proxy_exceptions": `"not-a-network"`, "proxy_check_url": `"ftp://echo.invalid/"`,
		"notify_digest_interval_min": "0", "web_search_backend": `"nonsense"`,
		"web_search_proxy": `"u:secretpw@127.0.0.1:1080"`, "web_search_enabled": `"yes"`, "task_concurrency_limit": `"many"`,
	} {
		var parts []string
		for k, v := range good {
			if k != field {
				parts = append(parts, fmt.Sprintf("%q:%s", k, v))
			}
		}
		parts = append(parts, fmt.Sprintf("%q:%s", field, bad))
		before, live := stored(), state()
		rr := request("PUT", "/api/settings", "{"+strings.Join(parts, ",")+"}")
		if rr.Code != http.StatusBadRequest || strings.Contains(rr.Body.String(), "secretpw") {
			t.Fatalf("%s: %d %s, want 400", field, rr.Code, rr.Body)
		}
		if after := stored(); after != before {
			t.Fatalf("%s: stored settings changed:\n%s\n%s", field, before, after)
		}
		if got := state(); got != live {
			t.Fatalf("%s: live state changed:\n%s\n%s", field, live, got)
		}
	}
}

// Conditions 33 and 34: the agents cannot be rebuilt. The route is still revoked,
// the settings are saved and the answer is not a plain "saved".
func TestSettingsRebuildFailureIsReported(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	f.s.llmCfg, f.s.llmOn = agent.Config{Format: "no-such-format", Model: "m"}, true
	f.s.invalidateTaskAgents() // the fixture has no task agent map yet
	t.Cleanup(func() { _ = f.m.SetNoaCompaction(false) })

	f.revoked(task, f.s.putSettings, "PUT", map[string]any{"global_proxy": "http://192.0.2.10:3128"})
	agents := f.s.agentsForTask(task)
	for _, body := range []map[string]any{
		{"global_proxy": ""},
		{"llm_pool_bind_fallback": false, "noa_compaction": true},
	} {
		code, raw, _ := f.call(f.s.putSettings, "PUT", "/x", body)
		if code != http.StatusOK || !strings.Contains(string(raw), `"warning":`) {
			t.Fatalf("%v: %d %s, want a warning", body, code, raw)
		}
		// Checked here: a change of the pool settings drops the agents by itself.
		if _, proxy := body["global_proxy"]; proxy && f.s.agentsForTask(task) == agents {
			t.Fatal("the task kept the agents built with the old settings")
		}
	}
	if !f.m.NoaCompactionEnabled() || f.m.GlobalProxy() != "" {
		t.Fatal("the answer's settings were not saved")
	}
}

// Condition 33: a write that fails after the exceptions have changed the route
// still revokes it.
func TestSettingsLaterFailureStillRevokes(t *testing.T) {
	f := newRevFixture(t)
	task := f.task("a-" + f.suffix + ".test")
	drop := func() {
		_, _ = f.m.pg.Exec(`DROP TRIGGER IF EXISTS refuse_global_proxy ON settings; DROP FUNCTION IF EXISTS refuse_global_proxy`)
	}
	t.Cleanup(func() {
		drop()
		_ = f.m.SetProxyExceptions("")
	})
	if _, err := f.m.pg.Exec(`CREATE FUNCTION refuse_global_proxy() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN IF NEW.key = 'global_proxy' THEN RAISE EXCEPTION 'refused'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER refuse_global_proxy BEFORE INSERT OR UPDATE ON settings FOR EACH ROW EXECUTE FUNCTION refuse_global_proxy()`); err != nil {
		t.Fatal(err)
	}
	_, before := f.runner.last(task.ID)
	code, raw, _ := f.call(f.s.putSettings, "PUT", "/x", map[string]any{
		"global_proxy_exceptions": "10.0.0.0/8", "global_proxy": "http://192.0.2.10:3128"})
	if code != http.StatusInternalServerError {
		t.Fatalf("%d %s, want 500", code, raw)
	}
	if _, after := f.runner.last(task.ID); after != before+1 {
		t.Fatalf("not revoked after a later failure: %d -> %d", before, after)
	}
}

// R8B-5: the search settings are part of the one write, so a failure leaves
// neither stored nor active ones behind.
func TestSettingsSearchSavedWithTheRest(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	drop := func() {
		_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS refuse_search_proxy ON settings; DROP FUNCTION IF EXISTS refuse_search_proxy`)
	}
	t.Cleanup(drop)
	if _, err := s.m.pg.Exec(`CREATE FUNCTION refuse_search_proxy() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN IF NEW.key = 'web_search_proxy' THEN RAISE EXCEPTION 'refused'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER refuse_search_proxy BEFORE INSERT OR UPDATE ON settings FOR EACH ROW EXECUTE FUNCTION refuse_search_proxy()`); err != nil {
		t.Fatal(err)
	}
	on, backend, _, _, _, _ := s.m.WebSearch()
	rr := request("PUT", "/api/settings", fmt.Sprintf(`{"web_search_enabled":%v,"web_search_backend":"keenable","web_search_proxy":"socks5://proxy.invalid:1080"}`, !on))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "nothing was changed") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	if nowOn, nowBackend, _, _, _, _ := s.m.WebSearch(); nowOn != on || nowBackend != backend || s.m.pg.GetBool(settingWebSearchOn, false) != on {
		t.Fatal("part of the search settings changed")
	}
}
