package server

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Operator exceptions to the recording proxy's interception, and the windows in
// which traffic was not recorded (traffic/passthrough.go). Creating and
// revoking an exception is an operator action of the panel: no agent tool, MCP
// command or chat bot does it.

// passthroughException is the traffic.PassthroughException of the store. A task
// label that is not a task id (a retest, unknown traffic) has no exception.
func (m *Manager) passthroughException(taskID, host string) (bool, time.Time, error) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || m.pg == nil {
		return false, time.Time{}, nil
	}
	return m.pg.ActivePassthroughException(id, host)
}

// passthroughRetestNote tells the operator where an exception does not reach.
const passthroughRetestNote = "Exceptions do not apply to finding retests: a retest of a host that only works through one fails, which does not show a fix."

// validPassthroughHost accepts one exact host name or IP: no scheme, port,
// path or wildcard.
func validPassthroughHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	return host != "" && len(host) <= 253 && httpguts.ValidHostHeader(host) && !strings.ContainsAny(host, "*:/@[] ")
}

// passthroughTask is the task of the path, when it exists.
func (s *Server) passthroughTask(w http.ResponseWriter, r *http.Request) (*db.DB, int64, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, 0, false
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad task id")
		return nil, 0, false
	}
	task, err := pg.GetTask(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, 0, false
	}
	if task == nil {
		writeErr(w, 404, "task not found")
		return nil, 0, false
	}
	return pg, id, true
}

func (s *Server) listPassthroughExceptions(w http.ResponseWriter, r *http.Request) {
	pg, taskID, ok := s.passthroughTask(w, r)
	if !ok {
		return
	}
	list, err := pg.ListPassthroughExceptions(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"exceptions": list, "note": passthroughRetestNote})
}

func (s *Server) createPassthroughException(w http.ResponseWriter, r *http.Request) {
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	pg, taskID, ok := s.passthroughTask(w, r)
	if !ok {
		return
	}
	var req struct {
		Host      string     `json:"host"`
		Reason    string     `json:"reason"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad request body")
		return
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req.Host)), ".")
	reason := strings.TrimSpace(req.Reason)
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String() // the form the recorder compares
	}
	switch {
	case !validPassthroughHost(host):
		writeErr(w, 400, "host must be one exact host name or IP address, without scheme, port or wildcard; write an international name in its xn-- form")
		return
	case reason == "":
		writeErr(w, 400, "reason is required")
		return
	case req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()):
		writeErr(w, 400, "expires_at must be in the future")
		return
	}
	e, err := pg.CreatePassthroughException(taskID, host, reason, p.Username, req.ExpiresAt)
	if errors.Is(err, db.ErrPassthroughExceptionExists) {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, e)
}

func (s *Server) revokePassthroughException(w http.ResponseWriter, r *http.Request) {
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	pg, taskID, ok := s.passthroughTask(w, r)
	if !ok {
		return
	}
	eid, ok := pathInt(r, "eid")
	if !ok {
		writeErr(w, 400, "bad exception id")
		return
	}
	e, err := pg.RevokePassthroughException(taskID, eid, p.Username)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if e == nil {
		writeErr(w, 404, "exception not found")
		return
	}
	if s.m.traffic != nil {
		s.m.traffic.ClosePassthroughExceptions(strconv.FormatInt(taskID, 10), e.Host)
	}
	writeJSON(w, 200, e)
}

func (s *Server) taskPassthroughWindows(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.passthroughTask(w, r)
	if ok {
		s.writePassthroughWindows(w, strconv.FormatInt(taskID, 10))
	}
}

func (s *Server) trafficPassthroughWindows(w http.ResponseWriter, _ *http.Request) {
	s.writePassthroughWindows(w, "")
}

func (s *Server) writePassthroughWindows(w http.ResponseWriter, task string) {
	list := []traffic.PassthroughWindow{}
	if tr := s.m.traffic; tr != nil {
		var err error
		if list, err = tr.PassthroughWindows(task, 500); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"windows": list})
}
