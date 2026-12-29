package traffic

// Archive version 4 carries, next to traffic.json, the WebSocket messages and
// SSE events of the stream exchanges and the full rewrite trace. Both can be
// large, so each is a file of one JSON row per line, written and read row by row.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	archiveStreamsFile  = "streams.jsonl"
	archiveRewritesFile = "rewrites.jsonl"
)

// ArchiveRows describes one rows file of a version 4 archive.
type ArchiveRows struct {
	Count  int64  `json:"count"`
	SHA256 string `json:"sha256"`
}

type archiveStreamMessage struct {
	ExchangeID  string  `json:"exchange_id"`
	Seq         int64   `json:"seq"`
	TS          int64   `json:"ts"`
	Direction   string  `json:"direction"`
	Kind        int64   `json:"kind"`
	Event       string  `json:"event"`
	EventID     string  `json:"event_id"`
	Retry       int64   `json:"retry"`
	Size        int64   `json:"size"`
	Payload     []byte  `json:"payload"`
	PayloadBlob *string `json:"payload_blob"`
	Truncated   int64   `json:"truncated"`
}

func (m *archiveStreamMessage) columns() []any {
	return []any{&m.ExchangeID, &m.Seq, &m.TS, &m.Direction, &m.Kind, &m.Event, &m.EventID,
		&m.Retry, &m.Size, &m.Payload, &m.PayloadBlob, &m.Truncated}
}

const archiveStreamColumns = `exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated`

type archiveRewrite struct {
	ExchangeID   string  `json:"exchange_id"`
	Seq          int64   `json:"seq"`
	Phase        string  `json:"phase"`
	SourceKind   string  `json:"source_kind"`
	RuleID       *int64  `json:"rule_id"`
	HookID       *int64  `json:"hook_id"`
	HookVersion  *int64  `json:"hook_version"`
	RuleSnapshot *string `json:"rule_snapshot"`
	Action       *string `json:"action"`
	Field        *string `json:"field"`
	Outcome      string  `json:"outcome"`
	Reason       string  `json:"reason"`
	BeforeHash   *string `json:"before_hash"`
	AfterHash    *string `json:"after_hash"`
	AfterInline  []byte  `json:"after_inline"`
	AfterBlob    *string `json:"after_blob"`
}

func (r *archiveRewrite) columns() []any {
	return []any{&r.ExchangeID, &r.Seq, &r.Phase, &r.SourceKind, &r.RuleID, &r.HookID, &r.HookVersion,
		&r.RuleSnapshot, &r.Action, &r.Field, &r.Outcome, &r.Reason, &r.BeforeHash, &r.AfterHash,
		&r.AfterInline, &r.AfterBlob}
}

const archiveRewriteColumns = `exchange_id,seq,phase,source_kind,rule_id,hook_id,hook_version,rule_snapshot,action,field,outcome,reason,before_hash,after_hash,after_inline,after_blob`

// exportRows writes the rows of query to path, one JSON object per line, and
// reports the blobs they point at.
func exportRows[T any](db *sql.DB, path, query string, args []any, columns func(*T) []any, blob func(*T) *string, blobs map[string]struct{}) (*ArchiveRows, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hash := sha256.New()
	enc := json.NewEncoder(io.MultiWriter(f, hash))
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &ArchiveRows{}
	for rows.Next() {
		var item T
		if err := rows.Scan(columns(&item)...); err != nil {
			return nil, err
		}
		if h := blob(&item); h != nil && *h != "" {
			blobs[*h] = struct{}{}
		}
		if err := enc.Encode(&item); err != nil {
			return nil, err
		}
		out.Count++
	}
	if err := errors.Join(rows.Err(), f.Close()); err != nil {
		return nil, err
	}
	out.SHA256 = hex.EncodeToString(hash.Sum(nil))
	return out, nil
}

// eachRow reads a rows file and fails unless it is exactly the one described.
func eachRow[T any](dir, name string, want *ArchiveRows, use func(*T) error) error {
	if want == nil {
		return fmt.Errorf("traffic archive does not describe %s", name)
	}
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	dec := json.NewDecoder(io.TeeReader(f, hash))
	var count int64
	for {
		var item T
		if err := dec.Decode(&item); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		count++
		if err := use(&item); err != nil {
			return err
		}
	}
	if count != want.Count || hex.EncodeToString(hash.Sum(nil)) != want.SHA256 {
		return fmt.Errorf("traffic archive %s does not match its manifest: %d rows of %d", name, count, want.Count)
	}
	return nil
}

// importRows restores the trace and the messages of the exchanges in imported,
// inside their transaction. An exchange already in the store keeps its own.
func importRows(tx *sql.Tx, dir string, snapshot *ArchiveSnapshot, imported map[string]bool) error {
	ref := func(hash *string, id string) error {
		if hash == nil || *hash == "" {
			return nil
		}
		_, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, *hash, id)
		return err
	}
	if err := eachRow(dir, archiveStreamsFile, snapshot.Streams, func(m *archiveStreamMessage) error {
		if !imported[m.ExchangeID] {
			return nil
		}
		if _, err := tx.Exec(`INSERT INTO stream_messages(`+archiveStreamColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
			m.ExchangeID, m.Seq, m.TS, m.Direction, m.Kind, m.Event, m.EventID, m.Retry, m.Size, m.Payload, m.PayloadBlob, m.Truncated); err != nil {
			return err
		}
		return ref(m.PayloadBlob, m.ExchangeID)
	}); err != nil {
		return err
	}
	return eachRow(dir, archiveRewritesFile, snapshot.Rewrites, func(r *archiveRewrite) error {
		if !imported[r.ExchangeID] {
			return nil
		}
		if _, err := tx.Exec(`INSERT INTO exchange_rewrites(`+archiveRewriteColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.ExchangeID, r.Seq, r.Phase, r.SourceKind, r.RuleID, r.HookID, r.HookVersion, r.RuleSnapshot, r.Action,
			r.Field, r.Outcome, r.Reason, r.BeforeHash, r.AfterHash, r.AfterInline, r.AfterBlob); err != nil {
			return err
		}
		return ref(r.AfterBlob, r.ExchangeID)
	})
}

// archivedExchange is what the archive holds of one exchange and could have
// changed in the store since it was written.
type archivedExchange struct {
	messages, rewrites int64
	reqLen, respLen    int64
	incomplete         bool
	wireError          string
	// marker is the payload of the stream's limit row, rewritten when it closes.
	marker string
}

// ArchiveInventory is the content of a verified archive.
type ArchiveInventory struct{ exchanges map[string]*archivedExchange }

// Exchanges is the number of exchanges the archive holds.
func (i *ArchiveInventory) Exchanges() int64 {
	if i == nil {
		return 0
	}
	return int64(len(i.exchanges))
}

// VerifyArchive reads back a version 4 archive unpacked in dir: every row file
// and blob must be there and match. Nothing may be deleted on a failure.
func VerifyArchive(dir string) (*ArchiveInventory, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		return nil, err
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return nil, err
	}
	if snapshot.Version != archiveVersionV4 {
		return nil, fmt.Errorf("unexpected traffic archive version %d", snapshot.Version)
	}
	inventory := &ArchiveInventory{exchanges: make(map[string]*archivedExchange, len(snapshot.Exchanges))}
	blobs := make(map[string]bool, len(snapshot.Blobs))
	for _, hash := range snapshot.Blobs {
		if !blobHashRe.MatchString(hash) {
			return nil, fmt.Errorf("invalid archived traffic blob %q", hash)
		}
		f, err := os.Open(filepath.Join(dir, "blobs", hash+".bin"))
		if err != nil {
			return nil, err
		}
		sum := sha256.New()
		_, err = io.Copy(sum, f)
		if err := errors.Join(err, f.Close()); err != nil {
			return nil, err
		}
		if hex.EncodeToString(sum.Sum(nil)) != hash {
			return nil, fmt.Errorf("traffic blob checksum mismatch: %s", hash)
		}
		blobs[hash] = true
	}
	listed := func(hash string) error {
		if hash != "" && !blobs[hash] {
			return fmt.Errorf("traffic archive lacks blob %q", hash)
		}
		return nil
	}
	for _, item := range snapshot.Exchanges {
		if err := errors.Join(listed(item.ReqBlob), listed(item.RespBlob)); err != nil {
			return nil, err
		}
		inventory.exchanges[item.ID] = &archivedExchange{incomplete: item.Incomplete, wireError: item.WireError,
			reqLen: int64(item.ReqLen), respLen: int64(item.RespLen)}
	}
	row := func(id string, blob *string) (*archivedExchange, error) {
		e := inventory.exchanges[id]
		if e == nil {
			return nil, fmt.Errorf("traffic archive holds a row of unknown exchange %q", id)
		}
		if blob != nil {
			return e, listed(*blob)
		}
		return e, nil
	}
	if err := eachRow(dir, archiveStreamsFile, snapshot.Streams, func(m *archiveStreamMessage) error {
		e, err := row(m.ExchangeID, m.PayloadBlob)
		if err == nil {
			e.messages++
			if m.Direction == "meta" {
				e.marker = string(m.Payload)
			}
		}
		return err
	}); err != nil {
		return nil, err
	}
	if err := eachRow(dir, archiveRewritesFile, snapshot.Rewrites, func(r *archiveRewrite) error {
		e, err := row(r.ExchangeID, r.AfterBlob)
		if err == nil {
			e.rewrites++
		}
		return err
	}); err != nil {
		return nil, err
	}
	return inventory, nil
}

// covers fails when the deletion of hosts and owners would remove something the
// archive does not hold: an exchange, a message or a final state recorded after
// the export. Callers hold wmu.
func (t *Traffic) covers(inventory *ArchiveInventory, hosts, owners []string) error {
	for _, host := range hosts {
		where, args := ownedHostSQL(host, owners, true)
		rows, err := t.db.Query(`SELECT id,incomplete,wire_error,req_len,resp_len,
  (SELECT payload FROM stream_messages m WHERE m.exchange_id=exchanges.id AND m.direction='meta' ORDER BY seq DESC LIMIT 1),
  (SELECT COUNT(*) FROM stream_messages m WHERE m.exchange_id=exchanges.id),
  (SELECT COUNT(*) FROM exchange_rewrites r WHERE r.exchange_id=exchanges.id)
FROM exchanges WHERE `+where, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var now archivedExchange
			var marker []byte
			if err := rows.Scan(&id, &now.incomplete, &now.wireError, &now.reqLen, &now.respLen, &marker, &now.messages, &now.rewrites); err != nil {
				rows.Close()
				return err
			}
			now.marker = string(marker)
			if was := inventory.exchanges[id]; was == nil || *was != now {
				rows.Close()
				return errors.New("the task's traffic changed after it was archived; nothing was deleted, archive the task again")
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
	}
	return nil
}
