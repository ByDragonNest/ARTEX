package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ConvTokenSummary is one conversation's token total (sum of its kind='result'
// rows) with its profile + created_at, used to merge conversation usage into the
// dashboard's per-profile / daily token stats (which otherwise cover only tasks).
type ConvTokenSummary struct {
	LLMProfileID     *int64 `json:"llm_profile_id"`
	CreatedAt        string `json:"created_at"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// ConversationTokenSummaries returns one row per conversation with its summed
// result-row token usage (0 for conversations with no completed run yet).
func (d *DB) ConversationTokenSummaries() ([]ConvTokenSummary, error) {
	rows, err := d.Query(`
SELECT c.llm_profile_id, c.created_at::text,
       COALESCE(sum(ca.input_tokens),0), COALESCE(sum(ca.output_tokens),0),
       COALESCE(sum(ca.cache_read_tokens),0), COALESCE(sum(ca.cache_write_tokens),0)
FROM conversations c
LEFT JOIN conversation_activities ca ON ca.conversation_id = c.id AND ca.kind = 'result'
GROUP BY c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConvTokenSummary{}
	for rows.Next() {
		var s ConvTokenSummary
		var pid sql.NullInt64
		if err := rows.Scan(&pid, &s.CreatedAt, &s.InputTokens, &s.OutputTokens, &s.CacheReadTokens, &s.CacheWriteTokens); err != nil {
			return nil, err
		}
		if pid.Valid {
			v := pid.Int64
			s.LLMProfileID = &v
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Conversation is one ChatGPT-style chat thread bound to an agent key. It lives
// independent of the pentest exploration graph — see schema.sql §I.
type Conversation struct {
	ID           int64      `json:"id"`
	AgentKey     string     `json:"agent_key"`
	Title        string     `json:"title"`
	LLMProfileID *int64     `json:"llm_profile_id,omitempty"`
	Pinned       bool       `json:"pinned"`
	PinnedAt     *time.Time `json:"pinned_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	// TargetGate is the per-conversation opt-in of the approval gate for asset
	// targets (a chat has no task). false (default) = no gate.
	TargetGate bool `json:"target_gate"`
	// TrafficWide: the operator let the agents of this chat search the traffic
	// of every task. Off by default.
	TrafficWide bool `json:"traffic_wide"`
	// SourceTaskIDs are the tasks whose trigger started the chat: empty for the
	// operator's chat and a trigger without a task, nil in a chat older than it.
	SourceTaskIDs []int64 `json:"-"`
	// Turbo is the per-conversation Turbo mode (off by default): while on,
	// approval requests of the conversation are accepted automatically and
	// recorded as decided by turbo. Block rules and human-only asks still apply.
	Turbo bool `json:"turbo"`
}

// ConversationPatch updates only the fields whose pointers are non-nil.
type ConversationPatch struct {
	Title      *string
	Pinned     *bool
	TargetGate *bool
	Turbo      *bool
	// ChangedBy and ClientIP say who switched Turbo, for the chat's history.
	ChangedBy string
	ClientIP  string
}

const convCols = `id, agent_key, title, llm_profile_id, pinned_at, created_at, updated_at, target_gate, turbo, traffic_wide, COALESCE(to_jsonb(source_task_ids),'null'::jsonb)`

func scanConv(row interface{ Scan(...any) error }) (Conversation, error) {
	var c Conversation
	var pinnedAt sql.NullTime
	var sources []byte
	err := row.Scan(&c.ID, &c.AgentKey, &c.Title, &c.LLMProfileID, &pinnedAt, &c.CreatedAt, &c.UpdatedAt, &c.TargetGate, &c.Turbo, &c.TrafficWide, &sources)
	if err == nil {
		err = json.Unmarshal(sources, &c.SourceTaskIDs)
	}
	if pinnedAt.Valid {
		c.Pinned = true
		c.PinnedAt = &pinnedAt.Time
	}
	return c, err
}

// CreateConversation opens a new chat thread for agentKey with an initial title.
// llmProfileID may be nil to use the globally active profile.
func (d *DB) CreateConversation(agentKey, title string, llmProfileID *int64) (*Conversation, error) {
	return d.CreateConversationGated(agentKey, title, llmProfileID, false)
}

// CreateConversationGated is CreateConversation with the target-gate opt-in set
// at creation (Turbo is off).
func (d *DB) CreateConversationGated(agentKey, title string, llmProfileID *int64, targetGate bool) (*Conversation, error) {
	return d.CreateConversationWithOptions(agentKey, title, llmProfileID, targetGate, false)
}

// CreateConversationWithOptions opens a new chat thread with explicit
// target_gate and turbo settings.
func (d *DB) CreateConversationWithOptions(agentKey, title string, llmProfileID *int64, targetGate, turbo bool) (*Conversation, error) {
	return d.CreateConversationBy(agentKey, title, llmProfileID, targetGate, turbo, "system", "")
}

// CreateConversationBy is CreateConversationWithOptions recording who asked for
// a chat that starts in Turbo mode.
func (d *DB) CreateConversationBy(agentKey, title string, llmProfileID *int64, targetGate, turbo bool, changedBy, clientIP string) (*Conversation, error) {
	return d.createConversation(agentKey, title, llmProfileID, targetGate, turbo, nil, changedBy, clientIP)
}

// CreateTriggeredConversation opens the chat of a trigger fire and saves the
// tasks that fired it. turbo asks for Turbo: the chat has it only when every
// source task is alive and in Turbo mode as the row is written, and holds it on
// their behalf (see EndInheritedTurbo).
func (d *DB) CreateTriggeredConversation(agentKey, title string, targetGate, turbo bool, sourceTaskIDs []int64) (*Conversation, error) {
	return d.createConversation(agentKey, title, nil, targetGate, turbo && len(sourceTaskIDs) > 0, sourceTaskIDs, "system", "")
}

// TriggerChatWithoutSources reports a chat a trigger started before its tasks
// were saved, told by the title or by the first message a trigger writes.
func (d *DB) TriggerChatWithoutSources(ctx context.Context, id int64) (bool, error) {
	var old bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM conversations c WHERE c.id=$1 AND c.source_task_ids IS NULL AND (
  c.title ~ '^((Finding|Goal|Timeout|Task-create|Tool) trigger · |Merged triggers · )'
  OR (SELECT a.summary ~ '^\[(Task #[0-9]|This conversation merges )' FROM conversation_activities a
      WHERE a.conversation_id=c.id AND a.kind='user' ORDER BY a.id LIMIT 1) IS TRUE))`, id).Scan(&old)
	return old, err
}

func (d *DB) createConversation(agentKey, title string, llmProfileID *int64, targetGate, turbo bool, sourceTaskIDs []int64, changedBy, clientIP string) (*Conversation, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if turbo && len(sourceTaskIDs) > 0 {
		if turbo, err = tasksInTurbo(tx, sourceTaskIDs); err != nil {
			return nil, err
		}
	}

	// Insert the child without a profile first. The new row is exclusively owned
	// by this transaction before it takes a profile lock, matching DeleteProfile's
	// child-row -> profile-row protocol.
	c, err := scanConv(tx.QueryRow(`
INSERT INTO conversations(agent_key, title, llm_profile_id, target_gate, turbo, source_task_ids) VALUES ($1, $2, NULL, $3, $4, $5::bigint[])
RETURNING `+convCols, agentKey, title, targetGate, turbo, append([]int64{}, sourceTaskIDs...)))
	if err != nil {
		return nil, err
	}
	if err := lockLLMProfileForReference(tx, llmProfileID); err != nil {
		return nil, err
	}
	if llmProfileID != nil {
		c, err = scanConv(tx.QueryRow(`UPDATE conversations SET llm_profile_id=$2
WHERE id=$1 RETURNING `+convCols, c.ID, llmProfileID))
		if err != nil {
			return nil, err
		}
	}
	if turbo {
		if err := recordConversationTurbo(tx, c.ID, false, true, changedBy, clientIP, sourceTaskIDs); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateConversationProfile sets (or clears) the LLM profile override for a conversation.
func (d *DB) UpdateConversationProfile(id int64, llmProfileID *int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, id).Scan(&lockedID); err != nil {
		if err == sql.ErrNoRows {
			// Preserve the previous UPDATE semantics: an unknown id is a no-op.
			return tx.Commit()
		}
		return err
	}
	if err := lockLLMProfileForReference(tx, llmProfileID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE conversations SET llm_profile_id=$2 WHERE id=$1`, id, llmProfileID); err != nil {
		return err
	}
	return tx.Commit()
}

// ListConversations returns all threads, most-recently-updated first.
func (d *DB) ListConversations() ([]*Conversation, error) {
	rows, err := d.Query(`SELECT ` + convCols + ` FROM conversations
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Conversation{}
	for rows.Next() {
		c, err := scanConv(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// GetConversation returns one thread (nil, nil if absent).
func (d *DB) GetConversation(id int64) (*Conversation, error) {
	c, err := scanConv(d.QueryRow(`SELECT `+convCols+` FROM conversations WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ConversationTurbo returns the live Turbo flag for conversation id (false if
// absent or unreadable).
func (d *DB) ConversationTurbo(id int64) bool {
	if d == nil || id <= 0 {
		return false
	}
	var turbo bool
	if err := d.QueryRow(`SELECT turbo FROM conversations WHERE id=$1`, id).Scan(&turbo); err != nil {
		return false
	}
	return turbo
}

// UpdateConversation applies a partial title/pin/target-gate/turbo mutation and returns the updated
// row. Pinning an already-pinned conversation preserves its original pin order.
func (d *DB) UpdateConversation(id int64, patch ConversationPatch) (*Conversation, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var turboBefore bool
	if patch.Turbo != nil {
		err := tx.QueryRow(`SELECT turbo FROM conversations WHERE id=$1 FOR UPDATE`, id).Scan(&turboBefore)
		if err == sql.ErrNoRows {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	c, err := scanConv(tx.QueryRow(`UPDATE conversations SET
	title = CASE WHEN $2::boolean THEN $3 ELSE title END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END,
	target_gate = CASE WHEN $5::boolean THEN $6 ELSE target_gate END,
	turbo = CASE WHEN $7::boolean THEN $8 ELSE turbo END
WHERE id=$1
RETURNING `+convCols, id, patch.Title != nil, patch.Title, patch.Pinned, patch.TargetGate != nil, patch.TargetGate, patch.Turbo != nil, patch.Turbo))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if patch.Turbo != nil && turboBefore != c.Turbo {
		if err := recordConversationTurbo(tx, id, turboBefore, c.Turbo, patch.ChangedBy, patch.ClientIP, nil); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &c, nil
}

// recordConversationTurbo appends a Turbo mode switch to the chat's history, in
// the transaction that commits it, like recordTurboChange does for a task.
// sourceTaskIDs marks Turbo held on behalf of tasks; nil for a person's switch.
func recordConversationTurbo(tx *sql.Tx, convID int64, before, after bool, changedBy, clientIP string, sourceTaskIDs []int64) error {
	change := map[string]any{
		"conversation_id": convID, "changed_by": changedBy, "client_ip": clientIP,
		"before": before, "after": after,
	}
	if len(sourceTaskIDs) > 0 {
		change["source_task_ids"] = sourceTaskIDs
	}
	metadata, err := json.Marshal(change)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO conversation_activities(conversation_id, worker, kind, summary, detail) VALUES ($1,'system','turbo_changed',$2,$3)`,
		convID, fmt.Sprintf("Turbo mode changed from %t to %t", before, after), string(metadata))
	return err
}

// UpdateConversationTurbo flips a conversation's Turbo flag and returns the updated row.
func (d *DB) UpdateConversationTurbo(id int64, turbo bool) (*Conversation, error) {
	return d.UpdateConversation(id, ConversationPatch{Turbo: &turbo})
}

// RenameConversation sets a thread's title. Kept for automatic first-message
// titles and compatibility with existing callers.
func (d *DB) RenameConversation(id int64, title string) error {
	_, err := d.UpdateConversation(id, ConversationPatch{Title: &title})
	return err
}

// TouchConversation bumps updated_at so the thread floats to the top of the list.
func (d *DB) TouchConversation(id int64) error {
	_, err := d.Exec(`UPDATE conversations SET updated_at=now() WHERE id=$1`, id)
	return err
}

// DeleteConversation removes a thread; its activities cascade via FK. Its
// target pins are not rows of the thread: they are revoked in the same
// transaction and stay as history. Locks conversations before target_pins to
// match ResolveInterceptTurbo's lock order and prevent deadlocks.
func (d *DB) DeleteConversation(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, id).Scan(&lockedID); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err := revokeConversationPins(tx, []int64{id}); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM conversations WHERE id=$1`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteConversations removes existing threads in one statement and returns the
// ids that were actually present. Child activities and trigger runs cascade. The
// target pins of the removed threads are revoked in the same transaction.
func (d *DB) DeleteConversations(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return []int64{}, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`DELETE FROM conversations WHERE id=ANY($1::bigint[]) RETURNING id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	deleted := make([]int64, 0, len(ids))
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		deleted = append(deleted, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := revokeConversationPins(tx, deleted); err != nil {
		return nil, err
	}
	return deleted, tx.Commit()
}

// AppendConvActivity records one step of a conversation (human message or an agent
// execution step) and returns its id. Mirrors ExplorationStore.AppendActivity but
// keyed by conversation_id. Reuses the Activity struct (NodeID is ignored here).
func (d *DB) AppendConvActivity(convID int64, a Activity) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),$9,$10,$11,$12)
RETURNING id`, convID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError,
		utf8Clean(a.Summary), utf8Clean(a.Detail), a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens).Scan(&id)
	return id, err
}

// ConvActivityList returns a conversation's steps after sinceID (exclusive) with
// the summary-only column set (detail is lazy-loaded via ConvActivityDetail).
func (d *DB) ConvActivityList(convID, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 500
	}
	const cols = `id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`
	rows, err := d.Query(`SELECT `+cols+`
FROM conversation_activities WHERE conversation_id=$1 AND id>$2 ORDER BY id LIMIT $3`, convID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	defer rows.Close()
	out := []Activity{}
	cursor := sinceID
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, sinceID, err
		}
		if a.ID > cursor {
			cursor = a.ID
		}
		out = append(out, a)
	}
	return out, cursor, rows.Err()
}

// ConvActivityPage returns one page for reverse (newest-first) pagination: up to
// `limit` steps ending before id `before` (exclusive; before<=0 = the latest
// page), returned in ASCENDING id order. hasMore reports whether still-older steps
// exist before the returned window, so the client can stop loading earlier history
// on scroll-up. Summary-only columns (detail is lazy-loaded via ConvActivityDetail).
func (d *DB) ConvActivityPage(convID, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	const cols = `id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`
	// fetch one extra row to detect whether older history remains before this window.
	rows, err := d.Query(`SELECT `+cols+`
FROM conversation_activities
WHERE conversation_id=$1 AND ($2 <= 0 OR id < $2)
ORDER BY id DESC LIMIT $3`, convID, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	desc := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, false, err
		}
		desc = append(desc, a)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(desc) > limit
	if hasMore {
		desc = desc[:limit]
	}
	// reverse the newest-first window into ascending id order for display.
	out := make([]Activity, len(desc))
	for i, a := range desc {
		out[len(desc)-1-i] = a
	}
	return out, hasMore, nil
}

// ConvActivityDetail lazily returns the full detail blob for one step.
func (d *DB) ConvActivityDetail(convID, id int64) (string, error) {
	var s sql.NullString
	err := d.QueryRow(`SELECT detail FROM conversation_activities WHERE id=$1 AND conversation_id=$2`, id, convID).Scan(&s)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return s.String, err
}

// SetConversationTrafficWide records the operator's choice to let the agents of
// one chat search the traffic of every task. false: no such conversation.
func (d *DB) SetConversationTrafficWide(id int64, wide bool, by string) (bool, error) {
	res, err := d.Exec(`UPDATE conversations SET traffic_wide=$2, traffic_wide_by=$3, traffic_wide_at=now() WHERE id=$1`, id, wide, by)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
