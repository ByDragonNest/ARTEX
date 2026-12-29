package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/artex/traffic"
)

// The operator's side of D-21: who may read whose traffic. None of these is an
// agent tool, a command of artex-mcp-server or of the chat bots.

func (s *Server) registerTrafficAccess(mux *apiMux) {
	s.handle(mux, "POST /api/tasks/{id}/sources/{sid}/trust", perm.Authenticated, s.trustTaskSource)
	s.handle(mux, "POST /api/traffic/{exchange}/assign", perm.Authenticated, s.assignTraffic)
	s.handle(mux, "DELETE /api/traffic/exchange", perm.Authenticated, s.deleteTrafficExchange)
	s.handle(mux, "PUT /api/conversations/{id}/traffic-wide", perm.Authenticated, s.setConversationTrafficWide)
}

// operatorName is the signed-in operator of r, "" without a session.
func operatorName(r *http.Request) string {
	p, _ := requestPrincipal(r)
	return p.Username
}

func requireOperator(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := operatorName(r)
	if name == "" {
		writeErr(w, http.StatusForbidden, "only a signed-in operator can do this")
	}
	return name, name != ""
}

// TaskSourceDTO is one source link of a task. Trusted false: the operator has
// not confirmed it, so it shares nothing beyond the same company.
type TaskSourceDTO struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Trusted bool   `json:"trusted"`
}

// fillTaskSources sets the sources of the DTOs. A read error leaves them empty.
func (s *Server) fillTaskSources(r *http.Request, dtos []TaskDTO) {
	ids := make([]int64, 0, len(dtos))
	for i := range dtos {
		dtos[i].Sources = []TaskSourceDTO{}
		if id, err := strconv.ParseInt(dtos[i].ID, 10, 64); err == nil && len(dtos[i].SourceTaskIDs) > 0 {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	links, err := s.m.pg.TaskSourceLinks(r.Context(), ids)
	if err != nil {
		log.Printf("[tasks] source links: %v", err)
		return
	}
	for _, l := range links {
		for i := range dtos {
			if dtos[i].ID == i64s(l.TaskID) {
				dtos[i].Sources = append(dtos[i].Sources, TaskSourceDTO{ID: i64s(l.SourceID), Name: l.Name, Trusted: l.Trusted})
			}
		}
	}
}

// noteOperator leaves a trace of an operator's choice on the task's record.
func (s *Server) noteOperator(t *Task, summary string) {
	log.Printf("[operator] task %s: %s", t.ID, summary)
	if _, err := t.Store.AppendActivity(db.Activity{Worker: "system", Kind: "system", Summary: summary}); err != nil {
		log.Printf("[operator] task %s: record: %v", t.ID, err)
	}
}

func (s *Server) trustTaskSource(w http.ResponseWriter, r *http.Request) {
	name, ok := requireOperator(w, r)
	if !ok {
		return
	}
	t, found := s.m.Task(r.PathValue("id"))
	sourceID, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if !found || err != nil {
		writeErr(w, http.StatusNotFound, "task or source not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	done, err := s.m.pg.TrustTaskSource(r.Context(), taskID, sourceID, name)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "task or source not found")
		return
	}
	s.noteOperator(t, fmt.Sprintf("%s confirmed the link to source task #%d", name, sourceID))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) assignTraffic(w http.ResponseWriter, r *http.Request) {
	name, ok := requireOperator(w, r)
	if !ok {
		return
	}
	var body struct {
		TaskID json.RawMessage `json:"task_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	taskID := parseProfileID(body.TaskID)
	t, found := s.m.Task(strconv.FormatInt(taskID, 10))
	if taskID <= 0 || !found {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic recording store unavailable")
		return
	}
	exchange := r.PathValue("exchange")
	switch err := tr.AssignTask(exchange, taskID); {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, http.StatusNotFound, "traffic record not found")
	case errors.Is(err, traffic.ErrExchangeOwned):
		writeErr(w, http.StatusConflict, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		s.noteOperator(t, fmt.Sprintf("%s assigned traffic record %s to this task", name, exchange))
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}

func (s *Server) setConversationTrafficWide(w http.ResponseWriter, r *http.Request) {
	name, ok := requireOperator(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err != nil || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body) != nil || body.Enabled == nil {
		writeErr(w, 400, "a conversation id and {enabled} are required")
		return
	}
	c, err := s.m.pg.GetConversation(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, http.StatusNotFound, "conversation not found")
		return
	}
	if c.AgentKey == db.FindingRetestAgentKey {
		writeErr(w, 400, "a retest reads only its task's traffic and its own")
		return
	}
	if *body.Enabled && len(c.SourceTaskIDs) > 0 {
		writeErr(w, 400, "a chat a trigger started reads only the traffic its task can see")
		return
	}
	if _, err := s.m.pg.SetConversationTrafficWide(id, *body.Enabled, name); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	state := "off"
	if *body.Enabled {
		state = "on"
	}
	if _, err := s.m.pg.AppendConvActivity(id, db.Activity{Worker: "system", Kind: "system",
		Summary: name + " turned the search of every task's traffic " + state + " for this chat"}); err != nil {
		log.Printf("[conv %d] record traffic-wide: %v", id, err)
	}
	writeJSON(w, 200, map[string]any{"enabled": *body.Enabled})
}

// deleteTrafficExchange removes one exchange, the one an operator has open.
func (s *Server) deleteTrafficExchange(w http.ResponseWriter, r *http.Request) {
	operator, ok := requireOperator(w, r)
	if !ok {
		return
	}
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	n, err := tr.DeleteExchange(id)
	if n == 0 && err == nil {
		writeErr(w, 404, "no such exchange")
		return
	}
	if n > 0 {
		log.Printf("[operator] %q deleted traffic exchange %q", operator, id)
	}
	writeTrafficDeleted(w, map[string]any{"deleted": n}, err)
}
