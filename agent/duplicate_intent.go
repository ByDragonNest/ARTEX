package agent

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// in-flight intent states: work that is queued, executing, or resumable.
// Finished intents (done/exhausted/blocked/deleted/cancelled) are not
// duplicates: re-dispatching a finished direction is governed by the
// planner's recent_done rules instead.
func isInFlightIntentState(state string) bool {
	switch state {
	case "open", "running", "paused":
		return true
	default:
		return false
	}
}

// intentPayloadAssets extracts the asset ids bound to an intent node,
// mirroring compactIntents: asset_ids first, then the legacy target_ids
// and target_id payload keys.
func intentPayloadAssets(n *db.Node) []int64 {
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return nil
	}
	toIDs := func(v any) []int64 {
		var out []int64
		switch t := v.(type) {
		case []any:
			for _, e := range t {
				if f, ok := e.(float64); ok {
					out = append(out, int64(f))
				}
			}
		case float64:
			out = append(out, int64(t))
		}
		return out
	}
	if v, ok := p["asset_ids"]; ok && v != nil {
		return toIDs(v)
	}
	if v, ok := p["target_ids"]; ok && v != nil {
		return toIDs(v)
	}
	if v, ok := p["target_id"]; ok && v != nil && v != "" {
		return toIDs(v)
	}
	return nil
}

func intentPayloadSummary(n *db.Node) string {
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return ""
	}
	s, _ := p["summary"].(string)
	return s
}

func sharesAny(a, b []int64) bool {
	set := make(map[int64]struct{}, len(a))
	for _, v := range a {
		set[v] = struct{}{}
	}
	for _, v := range b {
		if _, ok := set[v]; ok {
			return true
		}
	}
	return false
}

var (
	portWordRe  = regexp.MustCompile(`(?i)\bports?\b\s*[:=#]?\s*(\d+(?:\s*(?:,|/|&|-|\band\b)\s*\d+)*)`)
	portProtoRe = regexp.MustCompile(`(?i)(?:^|[^\w.])(\d+)/(?:tcp|udp)\b`)
	portColonRe = regexp.MustCompile(`:(\d+)`)
	digitsRe    = regexp.MustCompile(`\d+`)
	// Before a colon, these make the number a time or a version, not a port.
	notAHostRe = regexp.MustCompile(`(?i)^(?:v?\d+(?:\.\d+)*|.*\dt\d\d)$`)
	ipv4Re     = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
)

// explicitPorts returns the ports a direction names: "host:8080", ":8080",
// "port 8080", "8080/tcp". Times, versions and IPv6 groups are not ports.
func explicitPorts(s string) map[int]bool {
	ports := map[int]bool{}
	add := func(digits string) {
		if n, err := strconv.Atoi(digits); err == nil && n > 0 && n <= 65535 {
			ports[n] = true
		}
	}
	for _, m := range portWordRe.FindAllStringSubmatch(s, -1) {
		for _, d := range digitsRe.FindAllString(m[1], -1) {
			add(d)
		}
	}
	for _, m := range portProtoRe.FindAllStringSubmatch(s, -1) {
		add(m[1])
	}
	for _, m := range portColonRe.FindAllStringSubmatchIndex(s, -1) {
		if rest := s[m[1]:]; rest != "" && (isHostByte(rest[0]) && rest[0] != '.' && rest[0] != '-' || rest[0] == ':' ||
			len(rest) > 1 && rest[0] == '.' && rest[1] >= '0' && rest[1] <= '9') {
			continue // "12:30:00", "2001:db8", "8080.5"
		}
		start := m[0]
		for start > 0 && (isHostByte(s[start-1]) || strings.IndexByte("[]:", s[start-1]) >= 0) {
			start--
		}
		host := s[start:m[0]]
		bracketed := strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")
		if host != "" && !bracketed && !ipv4Re.MatchString(host) &&
			(strings.ContainsAny(host, ":[]") || notAHostRe.MatchString(host)) {
			continue
		}
		add(s[m[2]:m[3]])
	}
	return ports
}

func isHostByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
}

// differentPorts reports whether both directions name ports and not the same
// ones: the fingerprint collapses digits, so they would otherwise look alike.
func differentPorts(a, b string) bool {
	pa, pb := explicitPorts(a), explicitPorts(b)
	return len(pa) > 0 && len(pb) > 0 && !maps.Equal(pa, pb)
}

// findDuplicateIntent returns the in-flight intent duplicating a new
// direction, or nil. A duplicate is an in-flight intent whose normalized
// summary fingerprint matches the new one AND which shares the target
// (overlapping asset ids, or a shared upstream parent fact/finding), or
// where neither side binds any assets at all (identical wording with no
// target signal is the same direction). Fingerprint alone never refuses
// when the two sides bind different assets: normalizeDirection collapses
// digits, so "probe 10.0.0.5" and "probe 10.0.0.6" fingerprint the same
// while aiming at different hosts. Pure function over the candidate list
// so it is unit-testable without a store.
func findDuplicateIntent(summary string, assets, parents []int64, existing []*db.Node, parentsOf map[int64][]int64) *db.Node {
	fp := normalizeDirection(summary)
	if fp == "" {
		return nil
	}
	for _, n := range existing {
		if !isInFlightIntentState(n.State) {
			continue
		}
		other := intentPayloadSummary(n)
		if other == "" || normalizeDirection(other) != fp || differentPorts(summary, other) {
			continue
		}
		otherAssets := intentPayloadAssets(n)
		if sharesAny(assets, otherAssets) {
			return n
		}
		if sharesAny(parents, parentsOf[n.ID]) {
			return n
		}
		if len(assets) == 0 && len(otherAssets) == 0 {
			return n
		}
	}
	return nil
}

// checkDuplicateIntent refuses an add_intent direction that duplicates an
// in-flight intent (#1193: the planner dispatched two workers on the same
// PoC because dedup was prompt-only). A read failure fails open with a
// warning: the dedup check must never block planning when the store read
// itself is the problem.
func (t *ToolSet) checkDuplicateIntent(it intentItem) error {
	if t.ts == nil {
		return nil
	}
	// The store is already scoped to this task's exploration graph, so no
	// task id is needed here (unlike the lease check, which keys leases by
	// task id and must stay gated on it).
	ns, err := t.ts.ListAllByKind(db.KindIntent, 100)
	if err != nil {
		slog.Warn("[add_intent] duplicate check skipped: intent list failed", "error", err)
		return nil
	}
	ids := make([]int64, 0, len(ns))
	for _, n := range ns {
		if isInFlightIntentState(n.State) {
			ids = append(ids, n.ID)
		}
	}
	parentsOf := map[int64][]int64{}
	if len(ids) > 0 {
		edges, err := t.ts.EdgesTouching(ids)
		if err != nil {
			slog.Warn("[add_intent] duplicate check skipped: edge list failed", "error", err)
			return nil
		}
		for _, e := range edges {
			if e.Rel == db.RelDerivedFrom {
				parentsOf[e.To] = append(parentsOf[e.To], e.From)
			}
		}
	}
	dup := findDuplicateIntent(it.Summary, pidList(it.AssetIDs), pidList(it.ParentIDs), ns, parentsOf)
	if dup == nil {
		return nil
	}
	return fmt.Errorf("intent duplicates in-flight intent #%d (%q): same direction on the same target; extend intent #%d with steer_work or send_worker_message instead of dispatching a near-duplicate", dup.ID, intentPayloadSummary(dup), dup.ID)
}
