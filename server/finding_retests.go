package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		// ConfirmDirectEgress: see directEgressRefused.
		ConfirmDirectEgress bool   `json:"confirm_direct_egress"`
		Notes               string `json:"notes"`
		// ConfirmPaused is the operator's "start anyway" for a paused task.
		ConfirmPaused bool `json:"confirm_paused"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if s.directEgressRefused(req.ConfirmDirectEgress) {
		writeDirectEgress(w)
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "retest notes are limited to 4000 characters")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || !a.Enabled {
		writeErr(w, 409, "the vulnerability retest agent does not exist or is not enabled; configure retester under Agent management")
		return
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			writeErr(w, 409, "enable and bind the tool for the retest agent: "+key)
			return
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "server is shutting down")
		return
	}
	// A retest sends traffic to the task's targets. The lock is held until it is
	// registered, so that a pause either refuses it or finds it and stops it.
	s.concMu.Lock()
	unlock := sync.OnceFunc(s.concMu.Unlock)
	defer unlock()
	if f.TaskID != nil {
		if t, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
			// Whoever paused the task, only an explicit confirmation passes:
			// agents do not send one.
			if !req.ConfirmPaused {
				if s.taskHeld(t) {
					writeErr(w, 409, "the source task is paused: confirm to start the retest anyway")
					return
				}
			} else if err := s.cancelTaskRetests(t); err != nil {
				// A cancellation still owed by the pause must not reach the new retest.
				writeErr(w, 503, err.Error())
				return
			}
		}
	}
	// The row lock on the task may be waited for, and no task can be paused
	// while concMu is held.
	createCtx, cancelCreate := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancelCreate()
	retest, conv, created, err := pg.CreateFindingRetest(createCtx, id, req.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, retest.InitialMessage(), busyKey, nil)
	}
	unlock()
	if created && f.TaskID != nil {
		if t, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
			s.warnDirectEgress(t)
		}
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// decideFindingRetest is the operator's answer to a "fixed" proposal. It needs a
// panel session and is deliberately not an agent tool, a chat command or an MCP
// server command.
func (s *Server) decideFindingRetest(w http.ResponseWriter, r *http.Request) {
	operator, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 403, "Forbidden")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad retest id")
		return
	}
	var req struct {
		Decision string `json:"decision"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.Decision != db.RetestConfirmed && req.Decision != db.RetestRejected {
		writeErr(w, 400, "decision must be confirmed / rejected")
		return
	}
	switch err := pg.DecideFindingRetest(r.Context(), id, req.Decision, operator.Username); {
	case errors.Is(err, db.ErrRetestNotFound):
		writeErr(w, 404, err.Error())
	case errors.Is(err, db.ErrRetestNotProposed):
		writeErr(w, 409, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 200, map[string]any{"decision": req.Decision})
	}
}

// attachRetestProposals sets retest_proposal on the findings that have one.
func (s *Server) attachRetestProposals(ctx context.Context, items []FindingDTO) error {
	ids := make([]int64, 0, len(items))
	for _, item := range items {
		if id, err := strconv.ParseInt(item.FindingID, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	proposals, err := s.m.pg.RetestProposals(ctx, ids)
	if err != nil {
		return err
	}
	for i := range items {
		if id, err := strconv.ParseInt(items[i].FindingID, 10, 64); err == nil {
			items[i].RetestProposal = proposals[id]
		}
	}
	return nil
}

const retestResultDescription = "Save the single conclusion for the current retest session; the original vulnerability evidence and report stay unchanged. A retest never changes the vulnerability status: a fixed verdict is only a proposal that the operator confirms or rejects. Evidence from this actual check is required; when it cannot be confirmed, state the blocking reason. Include negative_control for reproduced and fixed verdicts to record the equivalent benign/baseline check. State in target_reachability whether the target answered during this run; a fixed verdict is refused without it. A target that is down, unreachable or blocking the requests (WAF) is inconclusive, never fixed."

// constraintsGone tells the retester that an empty list is not "no constraints".
const constraintsGone = "This finding has no task, or its task no longer exists, so no constraints can be read. Do not conclude that there were none: follow the notes of this retest and ask the operator when an action could be outside what was allowed."

// legacyRetestResultDescription is the built-in text of before; only a tool row
// that still carries it is rewritten.
const legacyRetestResultDescription = "Save the single conclusion for the current retest session; the original vulnerability evidence and report stay unchanged. When the session ends successfully with a fixed verdict, the system automatically sets the vulnerability status to Fixed; other verdicts keep the original status. Evidence from this actual check is required; when it cannot be confirmed, state the blocking reason. Include negative_control for reproduced and fixed verdicts to record the equivalent benign/baseline check."

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "Read the vulnerability evidence snapshot, retest status, supplementary notes, and current task constraints associated with the current retest session. No parameters; only the current session can be read.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("the current session is not associated with a retest record; start a retest from the finding details"), nil
				}
				var constraints []db.Constraint
				out := map[string]any{"retest": r}
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
					} else if pt, terr := s.m.pg.GetTask(*f.TaskID); terr != nil {
						err = terr
					} else if pt != nil { // in the database, not loaded
						constraints, err = s.m.pg.Exploration(pt.ExplorationID).ListConstraints()
					} else {
						out["constraints_unavailable"] = constraintsGone
					}
					if err != nil {
						return actool.Errorf(err.Error()), nil
					}
				} else {
					out["constraints_unavailable"] = constraintsGone
				}
				out["current_constraints"] = constraints
				return jsonResult(out)
			}),
		wrTool("record_finding_retest_result", retestResultDescription,
			objSchema(map[string]any{
				"verdict":             map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive"}},
				"summary":             strParam("summary of this retest conclusion"),
				"evidence":            strParam("Markdown: actual steps, observations, comparisons, and basis for the conclusion of this run; if unconfirmable, list what was checked and the blocking reason"),
				"negative_control":    strParam("optional (recommended for reproduced/fixed): exact equivalent benign/control request or command and its observed output distinguishing the vulnerability from a generic error or static response (max 4000 chars)"),
				"target_reachability": strParam("required for fixed: whether the target answered during this run, with the request and response that show it; say so if it was down, unreachable or blocked by a WAF (max 4000 chars)"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict         string `json:"verdict"`
					Summary         string `json:"summary"`
					Evidence        string `json:"evidence"`
					NegativeControl string `json:"negative_control"`
					Reachability    string `json:"target_reachability"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if strings.TrimSpace(a.Evidence) == "" {
					return actool.Errorf("evidence is required"), nil
				}
				neg := strings.TrimSpace(a.NegativeControl)
				if len([]rune(neg)) > 4000 {
					return actool.Errorf("negative_control exceeds maximum length of 4000 characters"), nil
				}
				reach := strings.TrimSpace(a.Reachability)
				if len([]rune(reach)) > 4000 {
					return actool.Errorf("target_reachability exceeds maximum length of 4000 characters"), nil
				}
				if a.Verdict == "fixed" && reach == "" {
					return actool.Errorf("a fixed verdict needs target_reachability: state whether the target answered during this run and what shows it; if it did not, the verdict is inconclusive"), nil
				}
				evidence := a.Evidence
				if neg != "" {
					evidence = strings.TrimRight(evidence, "\r\n") + "\n\n### Equivalent negative control\n" + neg
				}
				if reach != "" {
					evidence = strings.TrimRight(evidence, "\r\n") + "\n\n### Target reachability\n" + reach
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"saved":                     true,
					"verdict":                   a.Verdict,
					"negative_control_recorded": neg != "",
				})
			}),
	}
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
func (s *Server) seedFindingRetester() error {
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
		if t.Name() == "record_finding_retest_result" {
			s.upgradeFindingRetestResultSchema(schema)
			// A description edited by hand does not match and is kept.
			if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now() WHERE key=$2 AND system AND description=$3`,
				retestResultDescription, t.Name(), legacyRetestResultDescription); err != nil {
				return err
			}
		}
	}
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock this migration, including concurrent server initialization.
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		if err := upgradeRetesterPrompt(tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,'Vulnerability Retest','Started manually from finding details; reads the original evidence and saves an independent retest conclusion.','assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'built-in default','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

// upgradeRetesterPrompt replaces, once, a retester prompt that is still a
// built-in text (written by the seed or by "restore default") with the current
// one. A prompt saved by a person is left alone.
func upgradeRetesterPrompt(tx *sql.Tx) error {
	const flag = "finding_retester_prompt_means_v3"
	var done string
	err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var agentID int64
	err = tx.QueryRow(`SELECT a.id FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id
		WHERE a.key=$1 AND p.updated_by='system' AND p.template_text<>$2 FOR UPDATE OF a`, db.FindingRetestAgentKey, agent.RetesterDefaultPrompt).Scan(&agentID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		var promptID int64
		if err := tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
			SELECT $1,COALESCE(MAX(version),0)+1,$2,'built-in default','system' FROM agent_prompts WHERE agent_id=$1 RETURNING id`,
			agentID, agent.RetesterDefaultPrompt).Scan(&promptID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, promptID, agentID); err != nil {
			return err
		}
	}
	_, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag)
	return err
}

func (s *Server) finishRetest(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[retest %d] finish: %v", id, err)
	}
}

// upgradeFindingRetestResultSchema adds optional properties introduced after
// initial seeding (such as negative_control) to existing databases without
// overwriting operator customizations.
func (s *Server) upgradeFindingRetestResultSchema(raw []byte) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return
	}
	var properties map[string]json.RawMessage
	if err := json.Unmarshal(obj["properties"], &properties); err != nil {
		return
	}
	for _, name := range []string{"negative_control", "target_reachability"} {
		prop := properties[name]
		if len(prop) == 0 {
			continue
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$1::jsonb,true),updated_at=now()
WHERE key='record_finding_retest_result' AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2::text)`, string(prop), name); err != nil {
			log.Printf("[retest] upgrade record_finding_retest_result.%s: %v", name, err)
		}
	}
}
