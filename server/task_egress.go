package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Bounds on the audit tail this endpoint reads. The file grows for the whole
// task lifetime, so the reader must not load it whole.
const (
	egressTailBytes  = 512 << 10 // a connection writes two records
	egressMaxEntries = 100
)

// taskEgressScopeErrorLabel is what the card shows when the task scope cannot
// be read (#1066): the raw error text (Postgres messages, table names) goes to
// the server log instead of the response, which the operator's browser reads.
const taskEgressScopeErrorLabel = "The task scope could not be read; see the server log."

type taskEgressResponse struct {
	SandboxMode      string                   `json:"sandbox_mode"`
	Domains          []string                 `json:"domains"`
	ExactDomains     []string                 `json:"exact_domains"`
	CIDRs            []string                 `json:"cidrs"`
	AllowRuleCount   int                      `json:"allow_rule_count"`
	ScopeError       string                   `json:"scope_error"`
	AuditWritten     bool                     `json:"audit_written"`
	AuditSize        int64                    `json:"audit_size"`
	AuditMTime       string                   `json:"audit_mtime"`
	Entries          []sandbox.EgressLogEntry `json:"entries"`
	EntriesTruncated bool                     `json:"entries_truncated"`
}

// GET /api/tasks/{id}/egress exposes why a task's sandbox traffic was blocked:
// the allowlist the egress proxy was started with, the proxy's recent decisions
// from egress.jsonl, and whether that log exists at all. Every failure degrades
// into a field (scope_error, audit_written=false) instead of an error response.
func (s *Server) taskEgress(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	resp := taskEgressResponse{
		SandboxMode:  s.sandboxMode,
		Domains:      []string{},
		ExactDomains: []string{},
		CIDRs:        []string{},
		Entries:      []sandbox.EgressLogEntry{},
	}
	pg := s.m.PG()
	info, scopeErr := taskSandboxRunInfoChecked(pg, s.m.dir, id)
	if scopeErr != nil {
		// Raw error text stays server-side; the card gets the generic label.
		log.Printf("[task %s] egress scope read failed: %v", id, scopeErr)
		resp.ScopeError = taskEgressScopeErrorLabel
	}
	if len(info.ScopeDomains) > 0 {
		resp.Domains = info.ScopeDomains
	}
	if len(info.ExactDomains) > 0 {
		resp.ExactDomains = info.ExactDomains
	}
	if len(info.ScopeCIDRs) > 0 {
		resp.CIDRs = info.ScopeCIDRs
	}
	resp.AllowRuleCount = countTaskAllowRules(pg, tid)
	resp.AuditWritten, resp.AuditSize, resp.AuditMTime, resp.Entries, resp.EntriesTruncated = tailEgressLog(s.m.dir, strconv.FormatInt(tid, 10))
	writeJSON(w, 200, resp)
}

// countTaskAllowRules reports the task's enabled allow rules that actually grant
// egress. Only these kinds are folded into the allowlist (server/sandbox.go);
// exact_url and the fuzzy kinds match tool-call interception, not connections.
// A read error counts as 0: the same error is already in the server log.
func countTaskAllowRules(pg *db.DB, tid int64) int {
	if pg == nil {
		return 0
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM task_intercept_rules WHERE task_id=$1 AND enabled=true AND action='allow' AND kind IN ('exact_domain','domain_suffix','cidr','exact_ip')`, tid).Scan(&n); err != nil {
		return 0
	}
	return n
}

// tailEgressLog reads the newest-last records of <dataDir>/egress-audit/<id>/egress.jsonl,
// the proxy-written audit log (sandbox.DefaultAuditRoot is that same directory
// under the server's data dir). Any error leaves the log reported as unwritten
// so the caller can say the audit trail is missing.
func tailEgressLog(dataDir, taskID string) (written bool, size int64, mtime string, entries []sandbox.EgressLogEntry, truncated bool) {
	return tailEgressLogN(dataDir, taskID, egressMaxEntries)
}

// tailEgressLogN is tailEgressLog keeping at most maxEntries records.
func tailEgressLogN(dataDir, taskID string, maxEntries int) (written bool, size int64, mtime string, entries []sandbox.EgressLogEntry, truncated bool) {
	entries = []sandbox.EgressLogEntry{}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return
	}
	defer root.Close()
	rel := filepath.Join("egress-audit", taskID, "egress.jsonl")
	// The audit subtree is writable by the worker's container user, so a
	// symlink here could point the panel at any other file in the data root.
	// Lstat does not follow the final component: links and non-regular files
	// are not audit logs.
	lfi, err := root.Lstat(rel)
	if err != nil || !lfi.Mode().IsRegular() {
		return
	}
	f, err := root.Open(rel)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	written = true
	size = fi.Size()
	mtime = fi.ModTime().UTC().Format(time.RFC3339)
	off := int64(0)
	if size > egressTailBytes {
		off = size - egressTailBytes
		truncated = true
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return
	}
	buf, err := io.ReadAll(io.LimitReader(f, egressTailBytes))
	if err != nil {
		return
	}
	if off > 0 {
		// The window may start mid-line: drop the partial record before it.
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			return
		}
		buf = buf[i+1:]
	}
	for _, line := range bytes.Split(buf, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e sandbox.EgressLogEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		entries = append(entries, e)
	}
	entries = dropFinishedOpens(entries)
	if len(entries) > maxEntries {
		entries = entries[len(entries)-maxEntries:]
		truncated = true
	}
	return
}

// dropFinishedOpens removes the "open" record of each connection that also has
// its final record, so it is listed once and does not halve the history. What
// stays "open" is still running or was cut.
func dropFinishedOpens(entries []sandbox.EgressLogEntry) []sandbox.EgressLogEntry {
	type conn struct {
		host         string
		port         int
		ip, protocol string
	}
	open := map[conn][]int{}
	finished := make([]bool, len(entries))
	for i, e := range entries {
		k := conn{e.Host, e.Port, e.ResolvedIP, e.Protocol}
		switch e.Decision {
		case sandbox.EgressDecisionOpen:
			open[k] = append(open[k], i)
		case "allow", "allow_adb", "deny_adb", sandbox.EgressDecisionError:
			// Only plain HTTP can fail after "open": CONNECT and SOCKS5 log
			// it once the connection is made.
			if e.Decision == sandbox.EgressDecisionError && !strings.HasSuffix(e.Protocol, "http") {
				continue
			}
			// The latest one: an older record without an end was cut and must
			// not take the end of a newer connection.
			if q := open[k]; len(q) > 0 {
				finished[q[len(q)-1]], open[k] = true, q[:len(q)-1]
			}
		}
	}
	out := entries[:0]
	for i, e := range entries {
		if !finished[i] {
			out = append(out, e)
		}
	}
	return out
}
