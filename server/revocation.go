package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Revocation (D-16): every committed change that narrows the network goes
// through revokeEgress, which makes running commands obey it too. The commit is
// never undone because the runner did not answer.

var (
	revocationWait       = 10 * time.Second
	egressReconcileEvery = 30 * time.Second
	// A runner that does not answer is waited for this long before the commands
	// of a task are stopped, and a task whose new policy is still unconfirmed at
	// egressStopAfter is paused.
	egressRunnerWait = 20 * time.Second
	egressRetryStep  = 2 * time.Second
	egressStopAfter  = 30 * time.Second
	// A runner that hangs can hold every worker for minutes: a task that waits
	// for one this long is paused too. A healthy runner serves hundreds by then.
	egressQueueStop   = 2 * time.Minute
	revocationWorkers = 8
)

const (
	// The runner may hold a task for two minutes while it replaces a proxy, and
	// a Kill waits for it. The operator's answer does not wait this long.
	egressCallTimeout = 150 * time.Second
)

// Statuses of a revocation, per task.
const (
	revApplied  = "applied"  // the running proxy enforces the new policy
	revRecorded = "recorded" // nothing runs: the next command takes the new policy
	revClosed   = "closed"   // no network until the policy is usable again
	revPending  = "pending"  // still being applied
	revStopped  = "stopped"  // the commands were stopped instead
	revFailed   = "failed"   // not confirmed: the task is paused for safety
)

// egressUpdater is a runner client that can change the egress of a running task.
type egressUpdater interface {
	UpdateEgress(ctx context.Context, taskID string, spec *sandbox.EgressSpec) (sandbox.EgressUpdateResponse, error)
}

type revocationTask struct {
	TaskID string `json:"task_id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	// MaybeOpen: the old policy may still be enforced on something that runs.
	MaybeOpen bool `json:"maybe_open"`
}

type revocation struct {
	Tasks   []revocationTask `json:"tasks"`
	Pending int              `json:"pending"`
}

// egressPolicyState is the egress_policy of a task in the API.
type egressPolicyState struct {
	Revision  uint64     `json:"revision"`
	AppliedAt *time.Time `json:"applied_at"`
	Status    string     `json:"status"`
	Detail    string     `json:"detail"`
	ClosedBy  string     `json:"closed_by,omitempty"`
	MaybeOpen bool       `json:"maybe_open"`
	retry     bool       // the policy still has to reach the runner
	source    string     // the task a retest runs for
}

type revocationCause struct {
	by, what string
	// A restriction is waited for and watched, a widening change is not.
	restricts bool
	deadline  time.Time // how long an unreachable runner is waited for
}

// merge keeps both causes of requests served together: the operator's is never
// hidden by one of the system.
func (c revocationCause) merge(next revocationCause) revocationCause {
	out := c
	switch {
	case c.by == "system":
		out.by = next.by
	case next.by != "system" && !strings.Contains(c.by, next.by):
		out.by += ", " + next.by
	}
	out.restricts = c.restricts || next.restricts
	if !strings.Contains(c.what, next.what) {
		out.what += "; " + next.what
	}
	return out
}

// revoker runs at most revocationWorkers updates, one per task at a time.
// Requests for a task that is waiting are merged into one.
type revoker struct {
	mu      sync.Mutex
	queue   []string
	waiting map[string][]chan revocationTask
	cause   map[string]revocationCause
	busy    map[string]bool
	taken   map[string]func() // ends the watch on a queued task
	workers int
	state   map[string]egressPolicyState
}

func (s *Server) enqueueRevocation(id string, why revocationCause) <-chan revocationTask {
	rev, open := s.m.egressRevision(), s.mayBeOpen(id)
	source, _ := s.egressSourceTask(id)
	watched := why.restricts && s.sandboxMode == sandbox.ModeRequired && s.mayHaveContainers(id)
	r := &s.revocations
	ch := make(chan revocationTask, 1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.waiting == nil {
		r.waiting, r.cause = map[string][]chan revocationTask{}, map[string]revocationCause{}
		r.busy, r.state = map[string]bool{}, map[string]egressPolicyState{}
		r.taken = map[string]func(){}
	}
	if watched && r.taken[id] == nil {
		r.taken[id] = s.watchRevocation(id, egressQueueStop)
	}
	if len(r.waiting[id]) == 0 {
		if !r.busy[id] {
			r.queue = append(r.queue, id)
		}
		r.cause[id] = why
	} else {
		r.cause[id] = r.cause[id].merge(why)
	}
	r.waiting[id] = append(r.waiting[id], ch)
	st := r.state[id]
	st.Status, st.Revision, st.MaybeOpen, st.source = revPending, rev, open, source
	r.state[id] = st
	if r.workers < revocationWorkers {
		r.workers++
		s.conversationWG.Add(1)
		go s.revocationWorker()
	}
	return ch
}

func (s *Server) revocationWorker() {
	defer s.conversationWG.Done()
	r := &s.revocations
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.queue) > 0 {
		id := r.queue[0]
		r.queue = r.queue[1:]
		waiters, why := r.waiting[id], r.cause[id]
		delete(r.waiting, id)
		if taken := r.taken[id]; taken != nil {
			delete(r.taken, id)
			taken()
		}
		r.busy[id] = true
		r.mu.Unlock()
		// Waiting for a free worker is not waiting for the runner.
		confirmed := func() {}
		if why.restricts {
			why.deadline = time.Now().Add(egressRunnerWait)
			if s.sandboxMode == sandbox.ModeRequired && s.mayHaveContainers(id) {
				confirmed = s.watchRevocation(id, egressStopAfter)
			}
		}
		out := s.applyEgress(id, why)
		confirmed()
		rev, open := s.m.egressRevision(), s.mayBeOpen(id)
		r.mu.Lock()
		delete(r.busy, id)
		if len(r.waiting[id]) > 0 {
			r.queue = append(r.queue, id)
			st := r.state[id]
			st.Status, st.Revision, st.MaybeOpen = revPending, rev, open
			r.state[id] = st
		}
		for _, ch := range waiters {
			ch <- out
		}
	}
	r.workers--
}

func (s *Server) revocationEnabled() bool {
	return s.m != nil && s.engine != nil && (s.sandboxMode == sandbox.ModeRequired || s.sandboxMode == sandbox.ModeOff)
}

// revokeEgress is called after the commit of a change that narrows the network
// of the given tasks. It reads their policy again from the database, waits a
// short while and leaves the rest running.
func (s *Server) revokeEgress(by, what string, taskIDs ...string) *revocation {
	return s.revoke(revocationCause{by: by, what: what}, taskIDs, false)
}

// revokeAllEgress is revokeEgress for a change that concerns every task and
// retest: global block rules and the route of the global proxy.
func (s *Server) revokeAllEgress(by, what string) *revocation {
	return s.revoke(revocationCause{by: by, what: what}, nil, true)
}

func (s *Server) revoke(why revocationCause, ids []string, all bool) *revocation {
	if !s.revocationEnabled() {
		return nil
	}
	// The operator's answer takes at most revocationWait, health included.
	timeout := time.After(revocationWait)
	why.restricts = true
	s.m.bumpEgressRevision()
	if all {
		// The route or the block rules of the measurement changed.
		s.cancelNetcheck()
	}
	ids = s.revocationTargets(ids, all)
	if all && s.browser != nil {
		// A global change concerns whatever profile the browser holds.
		go s.browser.StopWithin(browserStopWait)
	}
	out := &revocation{Tasks: []revocationTask{}}
	waits := make([]<-chan revocationTask, len(ids))
	for i, id := range ids {
		if !all {
			s.stopBrowserOf(id)
		}
		waits[i] = s.enqueueRevocation(id, why)
	}
	expired := false
	for i, ch := range waits {
		var res revocationTask
		select {
		case res = <-ch:
		default:
			if !expired {
				select {
				case res = <-ch:
				case <-timeout:
					expired = true
				}
			}
		}
		if res.TaskID == "" {
			res = revocationTask{TaskID: ids[i], Name: s.revocationName(ids[i]), Status: revPending,
				Detail: "still being applied", MaybeOpen: s.mayBeOpen(ids[i])}
			if res.MaybeOpen {
				res.Detail += "; the host may still be reachable"
			}
		}
		if res.Status == revPending {
			out.Pending++
		}
		out.Tasks = append(out.Tasks, res)
	}
	return out
}

// watchRevocation stops a task whose commands may still run on the old policy
// when the runner has not confirmed the new one in time.
func (s *Server) watchRevocation(id string, limit time.Duration) (confirmed func()) {
	answered := make(chan struct{})
	var done <-chan struct{}
	if s.ctx != nil {
		done = s.ctx.Done()
	}
	after := time.After(limit)
	s.conversationWG.Add(1)
	go func() {
		defer s.conversationWG.Done()
		select {
		case <-answered:
		case <-done:
		case <-after:
			s.safetyStop(id, "The sandbox runner has not confirmed the new network policy: the removed hosts may still be reachable.")
		}
	}()
	return func() { close(answered) }
}

// revocationTargets adds the retests of the given tasks, and puts tasks with
// running work first.
func (s *Server) revocationTargets(ids []string, all bool) []string {
	var live []string
	if s.sandboxMode == sandbox.ModeRequired && s.sandboxClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if h, err := s.sandboxClient.Health(ctx); err == nil {
			s.m.observeRunner(h)
			live = h.TaskIDs
		}
		cancel()
	}
	if all {
		for _, t := range s.m.List() {
			ids = append(ids, t.ID)
		}
		ids = append(ids, live...)
	} else {
		for _, id := range live {
			if strings.HasPrefix(id, retestTaskPrefix) {
				if src, err := s.egressSourceTask(id); err != nil || slices.Contains(ids, src) {
					ids = append(ids, id)
				}
			}
		}
	}
	// The retests come from the database too: the list of a runner that is still
	// recovering is incomplete.
	if s.m.pg != nil {
		for _, id := range ids {
			task, err := strconv.ParseInt(id, 10, 64)
			if err != nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			conversations, err := s.m.pg.ActiveTaskRetestConversations(ctx, task)
			cancel()
			if err != nil {
				log.Printf("[egress] task %s: retests: %v", id, err)
				continue
			}
			for _, c := range conversations {
				ids = append(ids, retestTaskPrefix+strconv.FormatInt(c, 10))
			}
		}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, id := range ids {
		// The measurement sandbox is no task: it gets no policy.
		if !seen[id] && id != netcheckTask {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return s.taskActive(out[i]) && !s.taskActive(out[j]) })
	return out
}

const retestTaskPrefix = "retest-"

// egressSourceTask is the task whose scope id runs under: itself, or for a
// retest the task of its finding ("" when there is none).
func (s *Server) egressSourceTask(id string) (string, error) {
	conv, ok := strings.CutPrefix(id, retestTaskPrefix)
	if !ok {
		return id, nil
	}
	n, err := strconv.ParseInt(conv, 10, 64)
	if err != nil || s.m.pg == nil {
		return "", fmt.Errorf("unknown retest %q", id)
	}
	r, err := s.m.pg.FindingRetestForConversation(context.Background(), n)
	if err != nil || r == nil {
		return "", err
	}
	f, err := s.m.pg.GetFinding(r.FindingID)
	if err != nil || f == nil || f.TaskID == nil {
		return "", err
	}
	return strconv.FormatInt(*f.TaskID, 10), nil
}

func (s *Server) taskActive(id string) bool {
	if conv, ok := retestConversation(id); ok {
		s.chatMu.Lock()
		defer s.chatMu.Unlock()
		return s.chatBusy[s.convBusyKey(conv)]
	}
	return s.engine.inflightCount(id) > 0 || s.engine.ActiveLLMCalls(id) > 0 || s.isTaskChatBusy(id)
}

func retestConversation(id string) (int64, bool) {
	conv, ok := strings.CutPrefix(id, retestTaskPrefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(conv, 10, 64)
	return n, err == nil
}

// finished reports a task, or a retest, that starts nothing any more.
func (s *Server) finished(id string) bool {
	if _, ok := retestConversation(id); ok {
		return !s.taskActive(id)
	}
	t, ok := s.m.Task(id)
	return ok && isTerminalStatus(t.lifecycleSnapshot().Status)
}

func (s *Server) revocationTaskOf(id string) *Task {
	src, err := s.egressSourceTask(id)
	if err != nil || src == "" {
		return nil
	}
	t, _ := s.m.Task(src)
	return t
}

func (s *Server) revocationName(id string) string {
	if t := s.revocationTaskOf(id); t != nil {
		if strings.HasPrefix(id, retestTaskPrefix) {
			return "retest of " + taskDTO(t, "").Name
		}
		return taskDTO(t, "").Name
	}
	return ""
}

// stopBrowserOf stops the shared browser while it holds the profile of id: it
// does not go through the task's proxy.
func (s *Server) stopBrowserOf(id string) {
	if s.browser == nil || !s.browser.Running() {
		return
	}
	scope := "task-" + id
	if conv, ok := strings.CutPrefix(id, retestTaskPrefix); ok {
		// A conversation runs as session "conv-<id>" (browserProfileScope).
		scope = "session-conv-" + sanitizeProfileScope(conv)
	}
	if s.browser.Status().ProfileScope == scope {
		s.browser.StopWithin(browserStopWait)
	}
}

// revocationPolicy is the policy to send for id, read from the database now.
// closedBy says why it allows nothing.
func (s *Server) revocationPolicy(id string) (spec sandbox.EgressSpec, closedBy string) {
	spec.Revision = s.m.egressRevision() // before the policy it stamps
	_, spec.Boot, _ = s.m.runnerStatus(-1)
	spec.Route = s.m.routeSpec()
	var info agent.SandboxRunInfo
	src, err := s.egressSourceTask(id)
	if err == nil && src != "" {
		info, err = taskSandboxRunInfoChecked(s.m.pg, s.m.dir, src)
	}
	if spec.Route.Mode == agent.EgressRouteBlocked {
		closedBy = s.m.routeBlockReason()
	}
	if err != nil {
		closedBy = closedByText(id, err)
	}
	if closedBy != "" {
		spec.Route = &sandbox.EgressRouteSpec{Mode: sandbox.EgressModeDirect}
		return spec, closedBy
	}
	spec.Domains, spec.ExactDomains, spec.CIDRs, spec.DenyRules = info.ScopeDomains, info.ExactDomains, info.ScopeCIDRs, info.DenyRules
	return spec, ""
}

// closedByText names a bad rule to the operator; other errors stay in the log.
func closedByText(id string, err error) string {
	if errors.Is(err, errInvalidRule) {
		return err.Error()
	}
	log.Printf("[egress] task %s: policy unreadable: %v", id, err)
	return "the task's policy could not be read; see the server log"
}

// applyEgress makes what runs for id obey the committed policy.
func (s *Server) applyEgress(id string, why revocationCause) revocationTask {
	var rev uint64
	var closedBy string
	out := revocationTask{TaskID: id, Name: s.revocationName(id)}
	if s.sandboxMode == sandbox.ModeOff {
		out.Status, out.Detail = s.stopLocalCommands(id)
	} else {
		out.Status, out.Detail, rev, closedBy, out.MaybeOpen = s.applySandboxEgress(id, why)
		if out.Status == revApplied || out.Status == revClosed || out.Status == revStopped {
			out.Detail = strings.TrimSpace(out.Detail + " Panel tool calls already running may finish within their timeout.")
		}
		// A route nothing can use: the work pauses instead of failing each command.
		if reason := s.m.routeBlockReason(); reason != "" && s.taskActive(id) {
			s.pauseTaskForSandboxFailure(id, fmt.Errorf("%w: %s", sandbox.ErrUnsupported, reason))
		}
	}
	out.MaybeOpen = out.MaybeOpen || out.Status == revFailed
	s.recordRevocation(id, why, out, rev, closedBy)
	return out
}

const updateRunner = "The sandbox runner is out of date: update artex-runner."

// maybeOpen is set when something that runs may still be on the old policy.
func (s *Server) applySandboxEgress(id string, why revocationCause) (status, detail string, rev uint64, closedBy string, maybeOpen bool) {
	may := s.mayHaveContainers(id)
	if _, listed := s.m.hasContainers(id); listed && !may && s.finished(id) {
		return revRecorded, "", 0, "", false
	}
	features, _, known := s.m.runnerStatus(-1)
	updater, ok := s.sandboxClient.(egressUpdater)
	if !ok || (known && !slices.Contains(features, sandbox.FeatureEgressUpdate)) {
		status, detail, maybeOpen = s.stopSandboxCommands(id, updateRunner)
		return status, detail, 0, "", maybeOpen
	}
	var lastErr error
	mayBeUp := false // the runner said so in any of its answers
	// A stale answer is not a failure: the policy is read again and resent.
	for stales, failures := 0, 0; stales < 4 && failures < 2; {
		spec, closed := s.revocationPolicy(id)
		rev, closedBy = spec.Revision, closed
		ctx, cancel := context.WithTimeout(context.Background(), egressCallTimeout)
		resp, err := updater.UpdateEgress(ctx, id, &spec)
		cancel()
		var stale *sandbox.StalePolicyError
		if errors.As(err, &stale) {
			lastErr = err
			stales++
			s.m.observeStalePolicy(stale)
			s.m.bumpEgressRevision()
			continue
		}
		if err != nil {
			lastErr = err
			if errors.Is(err, sandbox.ErrEgressOpen) {
				// The runner itself says the old proxy may be up.
				s.m.markSent(id)
				may, mayBeUp = true, true
			}
			// A hung or too old runner is not asked twice.
			if errors.Is(err, sandbox.ErrUnsupported) || errors.Is(err, context.DeadlineExceeded) {
				break
			}
			if errors.Is(err, sandbox.ErrRunnerUnavailable) {
				// With nothing to stop it is only tried again later.
				if !may || time.Now().Add(egressRetryStep).After(why.deadline) {
					break
				}
				time.Sleep(egressRetryStep)
				continue
			}
			failures++
			continue
		}
		switch {
		case resp.Outcome == sandbox.EgressRecorded:
			return revRecorded, "", rev, closedBy, false
		case closedBy != "":
			return revClosed, "Network closed: " + closedBy + ".", rev, closedBy, false
		case resp.Outcome == sandbox.EgressClosed:
			return revClosed, strings.TrimSpace("Network closed until the next command rebuilds the proxy; commands running in the sandbox may have been interrupted. " + resp.Detail), rev, "", false
		}
		return revApplied, "", rev, "", false
	}
	log.Printf("[egress] task %s: update failed: %v", id, lastErr)
	if !why.restricts && !mayBeUp && errors.Is(lastErr, sandbox.ErrRunnerUnavailable) {
		// The network is closed and only waits to be opened: nothing to stop.
		detail = "The network is still closed: the sandbox runner is not reachable; the policy will be sent again. " + s.m.recoveryNote()
		return revPending, strings.TrimSpace(detail), rev, closedBy, false
	}
	if !may {
		detail = "The network update has not reached the sandbox runner; it will be sent again. " + s.m.recoveryNote()
		return revPending, strings.TrimSpace(detail), rev, closedBy, s.mayBeOpen(id)
	}
	status, detail, maybeOpen = s.stopSandboxCommands(id, "The network update failed: "+lastErr.Error()+".")
	// The old proxy may still be up (runner unreachable or recovering, removal
	// not confirmed): the task stays pending until it takes the policy.
	if status == revStopped && (errors.Is(lastErr, sandbox.ErrRunnerUnavailable) || errors.Is(lastErr, sandbox.ErrEgressOpen)) {
		status, detail = revPending, strings.TrimSpace(detail+" The policy will be sent again. "+s.m.recoveryNote())
	}
	return status, detail, rev, closedBy, maybeOpen
}

// stopSandboxCommands is the fallback when the proxy cannot be updated. A runner
// without the update also answers "not found" for work it has lost track of, so
// from it that is no confirmation.
func (s *Server) stopSandboxCommands(id, cause string) (status, detail string, maybeOpen bool) {
	may := s.mayHaveContainers(id)
	var err error = sandbox.ErrRunnerUnavailable
	if s.sandboxClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), egressCallTimeout)
		_, err = s.sandboxClient.Kill(ctx, id)
		cancel()
	}
	notFound := errors.Is(err, sandbox.ErrNotFound)
	if notFound && s.m.runnerConfirmsNotFound() {
		err = nil
	}
	if err == nil {
		return revStopped, cause + " The commands of the task were stopped.", false
	}
	log.Printf("[egress] task %s: stop failed: %v", id, err)
	if notFound {
		detail = cause
		if cause != updateRunner {
			detail += " " + updateRunner
		}
		detail += ` Its "not found" does not prove that nothing runs.`
		if may {
			s.safetyStop(id, detail+" The removed hosts may still be reachable.")
		}
		return revPending, detail, s.mayBeOpen(id)
	}
	if !may {
		return revPending, cause + " The sandbox runner is not reachable; the policy will be sent again.", s.mayBeOpen(id)
	}
	detail = strings.TrimSpace(cause + " The commands could not be confirmed stopped (" + err.Error() + "): the removed hosts may still be reachable. " + s.m.recoveryNote())
	s.safetyStop(id, detail)
	return revFailed, detail, true
}

// mayHaveContainers reports that something of id runs or may run on the runner:
// it is active, it was named by the runner's last full list, or a command was
// sent to it in this run.
func (s *Server) mayHaveContainers(id string) bool {
	if s.taskActive(id) || s.sandboxClient == nil {
		return true
	}
	may, _ := s.m.hasContainers(id)
	return may
}

// mayBeOpen is what the operator is told, which is more than what is paused for:
// until the runner's list is read, a task of an earlier run of the panel may
// still have containers.
func (s *Server) mayBeOpen(id string) bool {
	return s.mayHaveContainers(id) || s.m.survivorsUnknown(id)
}

// stopLocalCommands is revocation without a sandbox: there is no proxy to
// change, so the running commands are cancelled and their processes killed.
func (s *Server) stopLocalCommands(id string) (status, detail string) {
	active := s.taskActive(id)
	if conv, ok := retestConversation(id); ok {
		s.cancelConversation(conv)
		if active {
			return revStopped, "Without a sandbox the retest was cancelled."
		}
		return revRecorded, ""
	}
	s.engine.cancelExec(id, agent.AbortNetworkRestricted)
	s.cancelTaskChat(id, agent.AbortNetworkRestricted)
	err := s.engine.killLocalTask(id)
	// The cancelled planner round consumed its triggers: without a wake-up the
	// task would wait for the heartbeat.
	if t, ok := s.m.Task(id); ok && !s.engine.IsPaused(id) {
		t.Notify()
	}
	switch {
	case err == nil && active:
		return revStopped, "Without a sandbox the running commands were cancelled."
	case err == nil || (!active && errors.Is(err, errLocalStopUnsupported)):
		return revRecorded, "Without a sandbox commands are checked when they start."
	}
	detail = "Running commands could not be confirmed stopped (" + err.Error() + "): the removed hosts may still be reachable."
	s.safetyStop(id, detail)
	return revFailed, detail
}

// safetyStop ends what may still run on a revoked network: a retest is
// cancelled, a task is paused for safety.
func (s *Server) safetyStop(id, reason string) {
	if _, ok := retestConversation(id); ok {
		s.stopRetest(id, reason)
		return
	}
	t, ok := s.m.Task(id)
	if !ok {
		return
	}
	// Held for safety already, or being stopped under a pause at least as strict.
	state := t.lifecycleSnapshot()
	if (state.Paused || state.Unsaved) && state.PauseOwner == db.PauseOwnerSafety ||
		state.Stopping && ownerRank(state.PauseOwner) >= ownerRank(db.PauseOwnerSafety) {
		return
	}
	if err := s.holdForSafety(t, reason); err != nil {
		log.Printf("[egress] task %s: safety pause: %v", id, err)
		s.warnTask(t, "WARNING: "+reason)
	}
}

func (s *Server) stopRetest(id, reason string) {
	conv, ok := retestConversation(id)
	if !ok {
		return
	}
	s.cancelConversation(conv)
	if t := s.revocationTaskOf(id); t != nil && t.Store != nil {
		s.warnTask(t, "WARNING: a retest of this task was cancelled. "+reason)
	}
}

// holdForSafety installs a safety pause without calling the runner under concMu:
// a stop has just failed or not answered, so it is left to the retries, and the
// task stays "stopping" until one confirms it.
func (s *Server) holdForSafety(t *Task, reason string) error {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if current, ok := s.m.Task(t.ID); !ok || current != t || !s.engine.beginTaskOperation(t.ID) {
		return errors.New("task is being deleted, control unavailable")
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	terminal := isTerminalStatus(lifecycle.Status)
	owner := pauseOwnerOf(agent.AbortPausedForSafety)
	if lifecycle.Paused || lifecycle.incomplete() {
		owner = strictestOwner(lifecycle.PauseOwner, owner)
	}
	// Nothing to announce on an operator's pause, nor the second time on a
	// finished task.
	if owner == db.PauseOwnerSafety && !(terminal && lifecycle.PauseOwner == owner) {
		s.warnTask(t, "Safety pause: "+reason)
	}
	if terminal {
		s.engine.cancelExec(t.ID, agent.AbortPausedForSafety)
	} else {
		s.engine.halt(t.ID, agent.AbortPausedForSafety)
	}
	s.cancelTaskChat(t.ID, agent.AbortPausedForSafety)
	t.cancelRetests.Store(true)
	_ = s.cancelTaskRetests(t) // a failure is retried by stopLocked
	var persistErr error
	// Saved before the stop, and only if it changes what is stored.
	if !terminal && (!lifecycle.Paused || owner != lifecycle.PauseOwner) {
		owner, persistErr = s.persistPause(t, owner)
	}
	seq := markStopping(t, owner)
	s.holdTriggers()
	if persistErr != nil {
		s.keepUnsaved(t, owner)
		return persistErr
	}
	go s.retryStop(t, seq, 0, false)
	return nil
}

// recordRevocation keeps the state of the task and writes the trace in its
// activity: who, what, the revision, the outcome and, from the activity's own
// time, when it was confirmed.
func (s *Server) recordRevocation(id string, why revocationCause, res revocationTask, rev uint64, closedBy string) {
	source, _ := s.egressSourceTask(id)
	r := &s.revocations
	st := egressPolicyState{Revision: rev, Status: res.Status, Detail: res.Detail, ClosedBy: closedBy,
		MaybeOpen: res.MaybeOpen, source: source, retry: res.Status == revFailed || res.Status == revPending}
	if res.Status == revRecorded {
		st.Status = "none"
	} else if !st.retry {
		now := time.Now().UTC()
		st.AppliedAt = &now
	}
	r.mu.Lock()
	quiet := (r.state[id].Detail == st.Detail && why.what == retryCause) ||
		(res.Status == revRecorded && why.by == "system")
	r.state[id] = st
	r.mu.Unlock()
	if t := s.revocationTaskOf(id); !quiet && t != nil && t.Store != nil {
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: res.Status == revFailed,
			Summary: strings.TrimSpace(fmt.Sprintf("Network revocation by %s (%s), %s, revision %d: %s. %s",
				why.by, why.what, id, rev, res.Status, res.Detail))})
	}
}

const retryCause = "retry of an unconfirmed revocation"

// severity orders the states of a task and its retests: the worst is shown.
func (st egressPolicyState) severity() int {
	switch {
	case st.Status == revFailed:
		return 6
	case st.Status == revPending && st.MaybeOpen:
		return 5
	case st.Status == revStopped:
		return 4
	case st.Status == revPending:
		return 3
	case st.Status == revClosed:
		return 2
	case st.Status == revApplied:
		return 1
	}
	return 0
}

// egressMemory is the worst state recorded for a task or one of its retests.
func (s *Server) egressMemory(id string) egressPolicyState {
	s.revocations.mu.Lock()
	defer s.revocations.mu.Unlock()
	out := egressPolicyState{Status: "none"}
	for key, st := range s.revocations.state {
		if (key == id || st.source == id) && st.severity() > out.severity() {
			out = st
		}
	}
	return out
}

// unresolvedEgress is the state the task list carries: nil when nothing is
// open. It reads memory only.
func (s *Server) unresolvedEgress(id string) *egressPolicyState {
	st := s.egressMemory(id)
	if s.sandboxMode == sandbox.ModeOff && st.Status == revFailed {
		st = s.taskEgressPolicy(id) // drops a stop that has since been confirmed
	}
	if st.severity() < 2 {
		return nil
	}
	return &st
}

// policyApplied takes the revision a command ran under: the runner enforces at
// least that policy, so an earlier restriction is in force.
func (s *Server) policyApplied(id string, revision uint64) {
	r := &s.revocations
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.state[id]
	if !ok || st.severity() < 2 || st.Revision == 0 || revision < st.Revision {
		return
	}
	now := time.Now().UTC()
	st.Status, st.Detail, st.ClosedBy, st.MaybeOpen, st.retry, st.AppliedAt = revApplied, "", "", false, false, &now
	r.state[id] = st
}

// reopenClosed sends the policy again to what was closed by a cause that is now
// gone: a widening change revokes nothing by itself.
func (s *Server) reopenClosed() {
	if s.sandboxMode != sandbox.ModeRequired || !s.revocationEnabled() {
		return
	}
	var closed []string
	s.revocations.mu.Lock()
	for id, st := range s.revocations.state {
		if st.ClosedBy != "" && st.Status == revClosed {
			closed = append(closed, id)
		}
	}
	s.revocations.mu.Unlock()
	for _, id := range closed {
		if _, reason := s.revocationPolicy(id); reason == "" {
			s.m.bumpEgressRevision()
			s.enqueueRevocation(id, revocationCause{by: "system", what: "the cause of the closed network was removed"})
		}
	}
}

// taskEgressPolicy is the egress_policy of a task. A bad rule shows even before
// any revocation met it.
func (s *Server) taskEgressPolicy(id string) egressPolicyState {
	st := s.egressMemory(id)
	if s.sandboxMode != sandbox.ModeRequired {
		// Nothing retries here: once the pause is confirmed, or the task runs
		// again, an unconfirmed stop is over.
		if t, ok := s.m.Task(id); ok && st.Status == revFailed && !t.lifecycleSnapshot().incomplete() {
			s.revocations.mu.Lock()
			delete(s.revocations.state, id)
			s.revocations.mu.Unlock()
			return egressPolicyState{Status: "none"}
		}
		return st
	}
	if st.Status == revPending || st.Status == revFailed || st.Status == revStopped {
		return st
	}
	_, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, id)
	reason := s.m.routeBlockReason()
	switch {
	case err != nil:
		st.Status, st.ClosedBy = revClosed, closedByText(id, err)
	case reason != "":
		st.Status, st.ClosedBy = revClosed, reason
	case st.ClosedBy != "":
		// The cause is gone: the next command takes the new policy.
		st.Status, st.ClosedBy, st.Detail = "none", "", ""
	}
	return st
}

// wireEgress connects what the Manager learns about the runner to revocation.
func (s *Server) wireEgress() {
	if s.sandboxMode != sandbox.ModeRequired {
		return
	}
	s.m.setRunner(s.sandboxClient)
	s.m.egress.onRestart = func() { go s.revokeAllEgress("system", "the sandbox runner restarted") }
	s.m.egress.onPolicyError = func(taskID string) { go s.revokeEgress("system", "the policy cannot be applied", taskID) }
}

// startEgressReconcile covers a crash between a commit and its update: once the
// runner answers, every task it holds containers for gets the committed policy
// again (C13). Unconfirmed revocations are retried from the same loop.
func (s *Server) startEgressReconcile() {
	if s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return
	}
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		started := false
		for {
			hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			h, err := s.sandboxClient.Health(hctx)
			cancel()
			if err == nil && h.OK {
				s.m.observeRunner(h)
			}
			// While recovering the runner takes no policy and its list may be
			// incomplete: nothing is reconciled until it is done.
			if err == nil && h.OK && !h.Recovering {
				// What a measurement left behind, a restart included. On its own:
				// a slow removal never holds back the revocations below.
				if !started || slices.Contains(h.TaskIDs, netcheckTask) {
					go s.removeOrphanNetcheck()
				}
				if !started && len(h.TaskIDs) > 0 {
					s.revokeEgress("system", "reconciliation at startup", h.TaskIDs...)
				}
				started = true
				s.retryRevocations()
				s.reopenClosed()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(egressReconcileEvery):
			}
		}
	}()
}

func (s *Server) retryRevocations() {
	var ids []string
	s.revocations.mu.Lock()
	for id, st := range s.revocations.state {
		if st.retry {
			ids = append(ids, id)
		}
	}
	s.revocations.mu.Unlock()
	if len(ids) > 0 {
		sort.Strings(ids)
		s.revokeEgress("system", retryCause, ids...)
	}
}

// withRevocation adds the outcome of a revocation to the answer of an operation.
func withRevocation(v any, r *revocation) any {
	if r == nil {
		return v
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return v
	}
	fields := map[string]json.RawMessage{}
	if json.Unmarshal(raw, &fields) != nil {
		return v
	}
	if fields["revocation"], err = json.Marshal(r); err != nil {
		return v
	}
	return fields
}
