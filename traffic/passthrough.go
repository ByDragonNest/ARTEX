package traffic

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http2"
	"golang.org/x/net/publicsuffix"
)

// Passthrough: a host the proxy tunnels without interception. Its HTTPS traffic
// is not recorded, rewritten or paced per request, so it is limited, and every
// window is written to passthrough_windows. Scope, bans, pins and the egress
// proxy still apply: a tunnel is opened like any other upstream connection.
//
// Two things open it: an HTTP/2 error of the interception (a short window, with
// a quota a target cannot raise), and an exception the operator wrote for one
// host and task.

const (
	// passthroughTTL is how long one automatic window lasts.
	passthroughTTL = time.Minute
	// passthroughPerHost windows per host and task, and passthroughPerDomain per
	// task and registrable domain (random subdomains), in a rolling hour.
	passthroughPerHost   = 2
	passthroughPerDomain = 6
	// passthroughException is the error class of the rows that count the
	// connections of an operator exception. They do not use up the quota.
	passthroughException = "operator_exception"
	// maxRefusals bounds the requests remembered as refused (quotaRefusal).
	maxRefusals = 256
)

const passthroughSchema = `
CREATE TABLE IF NOT EXISTS passthrough_windows (
  id          INTEGER PRIMARY KEY,
  host        TEXT NOT NULL,
  domain      TEXT NOT NULL,
  task_id     TEXT NOT NULL DEFAULT '',
  started_at  INTEGER NOT NULL,
  ends_at     INTEGER NOT NULL,
  error_class TEXT NOT NULL,
  connections INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_passthrough_windows_started ON passthrough_windows(started_at);
`

// PassthroughWindow is one stretch of time in which connections to a host were
// not recorded. It holds no text from the target.
type PassthroughWindow struct {
	ID          int64  `json:"id"`
	Host        string `json:"host"`
	TaskID      string `json:"task_id"`
	StartedAt   int64  `json:"started_at"` // unix seconds
	EndsAt      int64  `json:"ends_at"`    // 0 while a tunnel of the window is open
	ErrorClass  string `json:"error_class"`
	Connections int64  `json:"connections"`
}

// PassthroughException reports whether the operator excepted host from
// interception for a task, and when that ends (zero: until revoked).
type PassthroughException func(taskID, host string) (ok bool, expires time.Time, err error)

type passKey struct{ host, task string }

type passWindow struct {
	id    int64
	until time.Time
}

// tunnel is a tunneled client connection. It is closed when what allowed it
// ends.
type tunnel struct {
	key       passKey
	window    int64 // the passthrough_windows row that counts it
	conn      net.Conn
	timer     *time.Timer
	exception bool
}

// passthroughHost is the form of a host name passthrough compares.
func passthroughHost(host string) string {
	h := strings.TrimSuffix(strings.ToLower(hostOnly(host)), ".")
	if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return ip.Unmap().String()
	}
	return h
}

func registrableDomain(host string) string {
	if net.ParseIP(host) == nil {
		if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
			return d
		}
	}
	return host
}

// SetPassthroughExceptions sets the lookup of the operator's exceptions.
func (t *Traffic) SetPassthroughExceptions(f PassthroughException) { t.exceptions.Store(&f) }

// ClosePassthroughExceptions closes the tunnels of a revoked exception.
func (t *Traffic) ClosePassthroughExceptions(taskID, host string) {
	key := passKey{passthroughHost(host), taskID}
	t.tunnels.Range(func(_, v any) bool {
		if tn := v.(*tunnel); tn.exception && tn.key == key {
			go tn.conn.Close() // closing writes to the index, which may be busy
		}
		return true
	})
}

// intercept decides a CONNECT: false tunnels it, after counting it. Anything
// that cannot be decided or counted stays intercepted. No lock that other
// requests take is held while a store is written.
func (t *Traffic) intercept(req *http.Request) bool {
	route, err := t.route(req)
	if err != nil {
		return true
	}
	host := passthroughHost(req.Host)
	// The host really contacted: a request inside the connection names its own
	// (the Host header), which must not choose what goes unrecorded.
	route.connectHost.Store(&host)
	if route.verifyTargetTLS {
		// Fingerprints must remain visible to the recorder. An undecided route
		// also stays intercepted rather than falling into a raw TLS tunnel.
		return true
	}
	id, ok := t.conns.Load(connKey(req.RemoteAddr))
	if !ok {
		return true
	}
	c, ok := t.clientConns.Load(id)
	if !ok {
		return true
	}
	tn := &tunnel{key: passKey{host, route.taskID}, conn: c.(net.Conn)}
	until, excepted := t.exception(tn.key)
	if excepted {
		row, err := t.exceptionWindow(tn.key)
		if err != nil {
			slog.Warn("[traffic] passthrough window not written, connection intercepted", "host", host, "err", err)
			return true
		}
		tn.exception, tn.window = true, row.id
	} else {
		w := t.window(tn.key)
		if w == nil {
			return true
		}
		tn.window, until = w.id, w.until
	}
	if !until.IsZero() {
		tn.timer = time.AfterFunc(time.Until(until), func() { _ = tn.conn.Close() })
	}
	t.tunnels.Store(id, tn)
	// What allowed the tunnel may have ended while it was being registered: a
	// revocation or a new rule that did not find it yet. From here they do.
	var allowed bool
	if tn.exception {
		_, allowed = t.exception(tn.key)
	} else {
		allowed = t.window(tn.key) != nil
	}
	if _, live := t.clientConns.Load(id); !live || !allowed || !t.countConnection(tn.window) {
		t.tunnels.Delete(id)
		if tn.timer != nil {
			tn.timer.Stop()
		}
		return true
	}
	return false
}

// exception reports an operator exception in force for key.
func (t *Traffic) exception(key passKey) (expires time.Time, ok bool) {
	f := t.exceptions.Load()
	if f == nil || *f == nil || key.task == "" {
		return time.Time{}, false
	}
	ok, expires, err := (*f)(key.task, key.host)
	if err != nil {
		slog.Warn("[traffic] passthrough exceptions unavailable, connection intercepted", "host", key.host, "task", key.task, "err", err)
		return time.Time{}, false
	}
	if !ok || !expires.IsZero() && !time.Now().Before(expires) {
		return time.Time{}, false
	}
	return expires, true
}

// exceptionWindow is the row counting the connections of an exception, a new
// one each passthroughTTL.
func (t *Traffic) exceptionWindow(key passKey) (passWindow, error) {
	if v, ok := t.excepted.Load(key); ok && time.Now().Before(v.(passWindow).until) {
		return v.(passWindow), nil
	}
	// Two first connections at once may write two rows; both are counted.
	w, err := t.insertWindow(key, passthroughException)
	if err == nil {
		t.excepted.Store(key, w)
	}
	return w, err
}

// tunnelClosed writes when a tunneled connection ended. It waits for whoever
// holds the index (a deletion, a compaction) rather than lose the end.
func (t *Traffic) tunnelClosed(tn *tunnel) {
	now := time.Now().Unix()
	if tn.timer != nil {
		tn.timer.Stop()
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if _, err := t.db.Exec(`UPDATE passthrough_windows SET ends_at = max(ends_at, ?) WHERE id = ?`, now, tn.window); err != nil {
		slog.Warn("[traffic] passthrough window end not written", "host", tn.key.host, "err", err)
	}
}

// closeRewrittenTunnels closes the automatic tunnels of the hosts that a rule
// or hook can now touch.
func (t *Traffic) closeRewrittenTunnels() {
	t.tunnels.Range(func(_, v any) bool {
		if tn := v.(*tunnel); !tn.exception && t.rewritesHost(tn.key.host) {
			go tn.conn.Close()
		}
		return true
	})
}

// openWindows are the rows that have a tunnel open now.
func (t *Traffic) openWindows() map[int64]bool {
	open := map[int64]bool{}
	t.tunnels.Range(func(_, v any) bool {
		open[v.(*tunnel).window] = true
		return true
	})
	return open
}

// purgeWindows deletes the rows matching where with the traffic being deleted.
// The last hour stays, so that deleting cannot reset the quota, and so do the
// rows of open tunnels.
func (t *Traffic) purgeWindows(tx *sql.Tx, where string, args ...any) error {
	keep := []string{"0"}
	for id := range t.openWindows() {
		keep = append(keep, strconv.FormatInt(id, 10))
	}
	_, err := tx.Exec(`DELETE FROM passthrough_windows WHERE (`+where+`) AND started_at <= ? AND id NOT IN (`+strings.Join(keep, ",")+`)`,
		append(args, time.Now().Add(-time.Hour).Unix())...)
	return err
}

// DeleteTaskPassthroughWindows deletes the rows of a deleted task. Task ids are
// never reused, so no quota depends on them.
func (t *Traffic) DeleteTaskPassthroughWindows(taskID string) error {
	_, err := t.db.Exec(`DELETE FROM passthrough_windows WHERE task_id = ? AND task_id <> ''`, taskID)
	return err
}

// window is the open automatic window of key, nil when there is none. A host
// that meanwhile got a rewrite rule or hook is intercepted again.
func (t *Traffic) window(key passKey) *passWindow {
	v, ok := t.pass.Load(key)
	if !ok {
		return nil
	}
	w := v.(passWindow)
	if !time.Now().Before(w.until) {
		t.pass.CompareAndDelete(key, v)
		return nil
	}
	if t.rewritesHost(key.host) {
		return nil
	}
	return &w
}

// tunneling reports whether host is inside an open automatic window of a task.
func (t *Traffic) tunneling(host, task string) bool {
	return t.window(passKey{passthroughHost(host), task}) != nil
}

// rewritesHost reports an enabled rewrite rule or hook that can touch host.
func (t *Traffic) rewritesHost(host string) bool {
	if t.rewriteRules.Load().MatchesHost(host) {
		return true
	}
	hooks := t.tamperHooks.Load()
	if hooks == nil {
		return false
	}
	for _, list := range [][]*compiledHook{hooks.req, hooks.resp} {
		for _, h := range list {
			if h.matchers.MatchesHost(host) {
				return true
			}
		}
	}
	return false
}

func (t *Traffic) insertWindow(key passKey, class string) (passWindow, error) {
	now := time.Now()
	w := passWindow{until: now.Add(passthroughTTL)}
	res, err := t.db.Exec(`INSERT INTO passthrough_windows(host, domain, task_id, started_at, ends_at, error_class) VALUES(?,?,?,?,?,?)`,
		key.host, registrableDomain(key.host), key.task, now.Unix(), w.until.Unix(), class)
	if err != nil {
		return w, err
	}
	w.id, err = res.LastInsertId()
	return w, err
}

func (t *Traffic) countConnection(id int64) bool {
	if _, err := t.db.Exec(`UPDATE passthrough_windows SET connections = connections + 1 WHERE id = ?`, id); err != nil {
		slog.Warn("[traffic] passthrough connection not counted, connection intercepted", "err", err)
		return false
	}
	return true
}

// PassthroughWindows lists the newest windows, of one task or (task "") of all.
func (t *Traffic) PassthroughWindows(task string, limit int) ([]PassthroughWindow, error) {
	open := t.openWindows()
	rows, err := t.db.Query(`SELECT id, host, task_id, started_at, ends_at, error_class, connections
		FROM passthrough_windows WHERE ?1 = '' OR task_id = ?1 ORDER BY started_at DESC, id DESC LIMIT ?2`, task, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PassthroughWindow{}
	for rows.Next() {
		var w PassthroughWindow
		if err := rows.Scan(&w.ID, &w.Host, &w.TaskID, &w.StartedAt, &w.EndsAt, &w.ErrorClass, &w.Connections); err != nil {
			return nil, err
		}
		if open[w.ID] {
			w.EndsAt = 0
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// passthroughClass names an HTTP/2 error of the interception, the only kind
// that opens a window. It looks at types and at the fixed start of a message,
// never at the URL or at the rest of the text, which a target can choose: an
// HTTP/1 parse error quotes the target's line. A malformed answer never counts.
func passthroughClass(err error) (string, bool) {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var se http2.StreamError // net/http's own HTTP/2 errors convert to it too
	if errors.As(err, &se) {
		if se.Code != http2.ErrCodeProtocol || se.Cause != nil && strings.Contains(se.Cause.Error(), "malformed") {
			return "", false
		}
		return "h2_protocol_error", true
	}
	switch s := err.Error(); {
	case s == "connection error: PROTOCOL_ERROR":
		return "h2_protocol_error", true
	case strings.HasPrefix(s, "http2: server sent GOAWAY"), strings.HasPrefix(s, "http2: Transport received GOAWAY"):
		return "h2_goaway", true
	case strings.HasPrefix(s, "http2: "):
		return "h2_error", true
	}
	return "", false
}

// maybePassthrough opens a window after a failed request, if the error is one
// of HTTP/2 and the quota of the host and task allows it. A target that is down
// or answers garbage stays intercepted. host is the one the connection's
// CONNECT named, "" when there was none.
func (t *Traffic) maybePassthrough(f *mproxy.Flow, host, task string, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || f.Request.URL.Scheme != "https" {
		return
	}
	class, ok := passthroughClass(err)
	if !ok || host == "" {
		return
	}
	if t.rewritesHost(host) || t.rewritesHost(passthroughHost(f.Request.URL.Hostname())) {
		slog.Warn("[traffic] HTTP/2 error on a host with rewrite rules, it stays intercepted", "host", host, "task", task, "class", class)
		return
	}
	key := passKey{host, task}
	t.passMu.Lock() // only failed requests take it
	defer t.passMu.Unlock()
	if t.window(key) != nil {
		return
	}
	var perHost, perDomain int
	if qerr := t.db.QueryRow(`SELECT COALESCE(SUM(host = ?), 0), COALESCE(SUM(domain = ?), 0) FROM passthrough_windows
		WHERE started_at > ? AND task_id = ? AND error_class <> ?`,
		host, registrableDomain(host), time.Now().Add(-time.Hour).Unix(), task, passthroughException).Scan(&perHost, &perDomain); qerr != nil {
		slog.Warn("[traffic] passthrough quota unreadable, host stays intercepted", "host", host, "err", qerr)
		return
	}
	if perHost >= passthroughPerHost || perDomain >= passthroughPerDomain {
		slog.Warn("[traffic] passthrough quota used up, host stays intercepted; the operator can add an exception", "host", host, "task", task, "class", class)
		t.refuse(f, task, host)
		return
	}
	w, werr := t.insertWindow(key, class)
	if werr != nil {
		slog.Warn("[traffic] passthrough window not written, host stays intercepted", "host", host, "err", werr)
		return
	}
	t.pass.Range(func(k, v any) bool { // drop what expired unused
		if !time.Now().Before(v.(passWindow).until) {
			t.pass.CompareAndDelete(k, v)
		}
		return true
	})
	t.pass.Store(key, w)
	slog.Warn("[traffic] MITM failed, falling back to passthrough", "host", host, "task", task, "ttl", passthroughTTL, "class", class)
}

func refusalKey(f *mproxy.Flow, task string) string {
	return fmt.Sprintf("%s %s %s %x", task, f.Request.Method, f.Request.URL.String(), sha256.Sum256(f.Request.Body))
}

// refuse remembers a request that failed with the quota used up. go-mitmproxy
// answers that failure with an empty 502 and lets no addon write it, so the
// next identical request is answered with the reason instead, once.
func (t *Traffic) refuse(f *mproxy.Flow, task, host string) {
	key := refusalKey(f, task)
	t.refusedMu.Lock()
	defer t.refusedMu.Unlock()
	if t.refused == nil || len(t.refused) >= maxRefusals {
		t.refused = map[string]refusal{}
	}
	t.refused[key] = refusal{until: time.Now().Add(passthroughTTL), message: "[ARTEX platform control, not target defense] passthrough_quota_exhausted: this request was not sent. " +
		"HTTP/2 interception of " + host + " failed and its unrecorded-passthrough quota is used up; the operator can add a passthrough exception for this host.\n"}
}

type refusal struct {
	until   time.Time
	message string
}

// quotaRefusal is the reason to answer f with instead of sending it, "" when
// there is none. Every request passes here: refusedMu guards only the map.
func (t *Traffic) quotaRefusal(f *mproxy.Flow) string {
	t.refusedMu.Lock()
	n := len(t.refused)
	t.refusedMu.Unlock()
	if n == 0 {
		return ""
	}
	key := refusalKey(f, t.taskIDForConn(flowClientConn(f)))
	t.refusedMu.Lock()
	defer t.refusedMu.Unlock()
	r, ok := t.refused[key]
	delete(t.refused, key)
	if !ok || !time.Now().Before(r.until) {
		return ""
	}
	return r.message
}
