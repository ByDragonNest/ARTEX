package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// triageClient is the advisory triage client agents keep. It reads the profile
// and the threshold at every check: an agent bundle lives as long as its task,
// and a profile switched off must stop receiving finding text at once.
func (s *Server) triageClient() agent.TriageClient { return liveTriageClient{s} }

type liveTriageClient struct{ s *Server }

// Off reports that the duplicate check is not set up, so nothing is asked.
func (c liveTriageClient) Off() bool { return c.s.triageProfileID() <= 0 }

func (c liveTriageClient) Duplicate(ctx context.Context, cand agent.TriageCandidate, existing []agent.TriageCandidate) (agent.DuplicateAnswer, error) {
	p := c.s.triageProfile()
	client := c.s.triageClientFor(p)
	c.s.applyTriageThreshold()
	// Building the client resolves the endpoint and may take a while: read the
	// setting and the profile again right before sending.
	if client == nil || !sameTriageEndpoint(p, c.s.triageProfile()) {
		return agent.DuplicateAnswer{}, nil
	}
	return client.Duplicate(ctx, cand, existing)
}

// triageProfile reads the configured profile, nil when triage is off.
func (s *Server) triageProfile() *db.LLMProfile {
	id := s.triageProfileID()
	if id <= 0 {
		return nil
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil {
		return nil
	}
	return p
}

func sameTriageEndpoint(a, b *db.LLMProfile) bool {
	return b != nil && a.ID == b.ID && a.BaseURL == b.BaseURL && a.Model == b.Model && a.APIKey == b.APIKey
}

// triageClientFor builds the client of one profile, or nil when triage is off.
// The profile's base_url must serve the decision-model contract at
// <base_url>/systemone; the model is the profile's model.
//
// Fail-open by design: an unreadable setting, a missing profile or a profile with
// no base_url/model returns nil, and report_finding behaves exactly as before.
func (s *Server) triageClientFor(p *db.LLMProfile) agent.TriageClient {
	if p == nil {
		return nil
	}
	if strings.TrimSpace(p.BaseURL) == "" || strings.TrimSpace(p.Model) == "" {
		return nil
	}
	client := s.triageHTTPClient(p.BaseURL)
	if client == nil {
		return nil
	}
	return &agent.SystemOneClient{BaseURL: p.BaseURL, APIKey: p.APIKey, Model: p.Model, HTTP: client}
}

// triageHTTPClient builds the HTTP client for the decision endpoint under the same
// endpoint guard the model-list path uses (ARTEX_LLM_PRIVATE_ENDPOINTS, private and
// metadata addresses refused, redirects not followed). A triage profile is a stored
// base_url: without the guard, pointing it at an internal host makes the server dial
// that host on every report_finding. A refused base_url returns nil and triage stays
// off — the same fail-open path as every other triage failure.
func (s *Server) triageHTTPClient(baseURL string) *http.Client {
	g := newModelURLGuard(s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := g.validateURL(ctx, baseURL, "triage"); err != nil {
		slog.Warn("[triage] base_url refused, dedup stays off", "err", err)
		return nil
	}
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.DisableKeepAlives = true // one client per check: keep no idle connection behind
	tr.Proxy = nil              // a proxy fetches the target itself and would bypass the dial guard
	tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: g.blockDial}).DialContext
	return &http.Client{
		Transport: tr,
		Timeout:   agent.TriageHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return fmt.Errorf("triage: redirects are not followed")
		},
	}
}

// applyTriageThreshold pushes the stored threshold into the agent package. Called on
// boot and on a settings change; an unreadable or out-of-range value keeps the current
// threshold. 0 is in range and means "back to the default" (SetTriageMinConfidence).
func (s *Server) applyTriageThreshold() {
	if s.m.pg == nil {
		return
	}
	raw, ok, err := s.m.pg.GetSetting(settingTriageMinConfidence)
	if err != nil || !ok {
		return
	}
	if v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil && v >= 0 && v <= 1 {
		agent.SetTriageMinConfidence(v)
	}
}

// triageMinConfidence reports the stored threshold for the settings API (0 = default).
func (s *Server) triageMinConfidence() float64 {
	if s.m.pg == nil {
		return 0
	}
	raw, ok, err := s.m.pg.GetSetting(settingTriageMinConfidence)
	if err != nil || !ok {
		return 0
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil {
		return 0
	}
	return v
}

// triageProfileID returns the configured triage profile id, 0 when off or unreadable.
func (s *Server) triageProfileID() int64 {
	if s.m.pg == nil {
		return 0
	}
	raw, ok, err := s.m.pg.GetSetting(settingTriageProfile)
	if err != nil || !ok {
		return 0
	}
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id < 0 {
		return 0
	}
	return id
}
