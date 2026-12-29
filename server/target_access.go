package server

import (
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
)

// Approved targets and exemptions (D-27). Revoking an approval only takes away
// the standing answer of the target gate: what else lets the host pass is told,
// and what already runs on the old answer is stopped where it can be.

// targetRemaining says what still lets a host pass without a new approval once
// one pin is revoked.
type targetRemaining struct {
	PinPorts  []int `json:"pin_ports"` // other active pins on the host; 0 = every port
	Scope     bool  `json:"scope"`     // an approved egress grant of the task
	Exemption bool  `json:"exemption"`
	// Network: the task's sandbox allowlist holds the host, so commands reach
	// it whether or not the gate asks.
	Network    bool `json:"network"`
	SandboxOff bool `json:"sandbox_off"` // no network limit at all
	GateOff    bool `json:"gate_off"`    // pins have no effect on the task now
	// Unread names what could not be checked: never "nothing remains".
	Unread []string `json:"unread"`
}

type revokedPin struct {
	*db.TargetPin
	Remaining targetRemaining `json:"remaining"`
}

func (s *Server) remainingAccess(scope db.TargetScopeRef, pin *db.TargetPin) targetRemaining {
	out := targetRemaining{PinPorts: []int{}, Unread: []string{}, SandboxOff: s.sandboxMode == sandbox.ModeOff}
	unread := func(what string, err error) {
		log.Printf("[target-gate] pin %d: %s not read: %v", pin.ID, what, err)
		out.Unread = append(out.Unread, what)
	}
	// A pin on every port is replaced by anything on any port of the host.
	covers := func(port int) bool { return pin.Port == 0 || port == pin.Port || port == 0 }

	pins, err := s.m.pg.ListTargetPins(scope)
	if err != nil {
		unread("pins", err)
	}
	for _, p := range pins {
		if p.ID != pin.ID && p.Status == db.TargetPinActive && p.Host == pin.Host && covers(p.Port) {
			out.PinPorts = append(out.PinPorts, p.Port)
		}
	}

	if ic := s.m.interceptor; ic == nil {
		out.Unread = append(out.Unread, "exemptions")
	} else {
		stored, _, err := ic.Exemptions()
		if err != nil {
			unread("exemptions", err)
		}
		out.Exemption = slices.ContainsFunc(append(stored, ic.DerivedExemptions()...), func(e db.TargetExemption) bool {
			return e.Host == pin.Host && covers(e.Port)
		})
	}

	if scope.TaskID == 0 {
		if conv, err := s.m.pg.GetConversation(scope.ConversationID); err != nil || conv == nil {
			unread("gate", err)
		} else {
			out.GateOff = !conv.TargetGate
		}
		return out
	}
	if task, err := s.m.pg.GetTask(scope.TaskID); err != nil || task == nil {
		unread("gate", err)
	} else {
		out.GateOff = !task.TargetGate
	}
	grants, err := s.m.pg.TaskEgressGrants(scope.TaskID)
	if err != nil {
		unread("scope", err)
	}
	out.Scope = intercept.GrantCovers(grants, pin.Host)
	if out.SandboxOff {
		return out
	}
	info, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, strconv.FormatInt(scope.TaskID, 10))
	if err != nil {
		unread("network", err)
		return out
	}
	var allowed []db.ScopeEgress
	for _, d := range info.ScopeDomains {
		allowed = append(allowed, db.ScopeEgress{Kind: "domain", Value: d})
	}
	for _, c := range info.ScopeCIDRs {
		allowed = append(allowed, db.ScopeEgress{Kind: "cidr", Value: c})
	}
	out.Network = intercept.GrantCovers(allowed, pin.Host) ||
		slices.ContainsFunc(info.ExactDomains, func(d string) bool { return strings.EqualFold(d, pin.Host) })
	return out
}

// taskTargetPinRemaining is what the confirmation of a revocation names.
func (s *Server) taskTargetPinRemaining(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pid, ok := pathInt(r, "pid")
	if !ok {
		writeErr(w, 400, "bad pin id")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	scope := db.TargetScopeRef{TaskID: taskID}
	pins, err := pg.ListTargetPins(scope)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	i := slices.IndexFunc(pins, func(p *db.TargetPin) bool { return p.ID == pid })
	if i < 0 {
		writeErr(w, 404, "pin not found")
		return
	}
	writeJSON(w, 200, s.remainingAccess(scope, pins[i]))
}

// stopRevokedAccess stops what may still use a revoked approval. A pin opens
// no network in the sandbox, so there only the shared browser is stopped; with
// the sandbox off the running commands are too.
func (s *Server) stopRevokedAccess(by string, scope db.TargetScopeRef) *revocation {
	off := s.sandboxMode == sandbox.ModeOff
	if scope.TaskID == 0 {
		if off {
			s.cancelConversation(scope.ConversationID)
		}
		// stopBrowserOf knows a conversation by the id of its retest.
		s.stopBrowserOf(retestTaskPrefix + strconv.FormatInt(scope.ConversationID, 10))
		return nil
	}
	id := strconv.FormatInt(scope.TaskID, 10)
	if off {
		return s.revokeEgress(by, "target approval revoked", id)
	}
	s.stopBrowserOf(id)
	return nil
}

func exemptionRemoved(before, after []db.TargetExemption) bool {
	kept := map[string]bool{}
	for _, e := range after {
		kept[db.TargetKey(e.Host, e.Port)] = true
	}
	return slices.ContainsFunc(before, func(e db.TargetExemption) bool { return !kept[db.TargetKey(e.Host, e.Port)] })
}

// stopRemovedExemption is stopRevokedAccess for an exemption, which counts for
// every task and chat.
func (s *Server) stopRemovedExemption(by string) *revocation {
	if s.sandboxMode != sandbox.ModeOff {
		if s.browser != nil {
			s.browser.StopWithin(browserStopWait)
		}
		return nil
	}
	s.chatMu.Lock()
	var chats []int64
	for key := range s.chatCancel {
		if id, err := strconv.ParseInt(strings.TrimPrefix(key, "conv-"), 10, 64); err == nil && strings.HasPrefix(key, "conv-") {
			chats = append(chats, id)
		}
	}
	s.chatMu.Unlock()
	for _, id := range chats {
		s.cancelConversation(id)
	}
	return s.revokeAllEgress(by, "target exemption removed")
}
