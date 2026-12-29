// Package evidence preserves finding evidence independently of disposable traffic.
package evidence

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

type Store struct {
	DB      *db.DB
	Traffic *traffic.Traffic
	Dir     string
}

func New(pg *db.DB, tr *traffic.Traffic, dir string) *Store {
	return &Store{DB: pg, Traffic: tr, Dir: dir}
}

func hashPath(dir, hash string) (string, error) {
	if len(hash) != 64 {
		return "", errors.New("invalid evidence hash")
	}
	if _, err := hex.DecodeString(hash); err != nil || strings.ToLower(hash) != hash {
		return "", errors.New("invalid evidence hash")
	}
	return filepath.Join(dir, "blobs", hash[:2], hash+".bin"), nil
}

func verifyFile(path, hash string, length int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != length || hex.EncodeToString(h.Sum(nil)) != hash {
		return fmt.Errorf("evidence body verification failed: %s", hash)
	}
	return nil
}

// A new body becomes visible only after a durable write. Failed SQL commits may
// leave unreferenced files; GC reaps those after a full day's grace period.
func (s *Store) writeBody(r io.Reader, expectedLength int64, expectedHash string) (hash string, err error) {
	stage := filepath.Join(s.Dir, ".staging")
	if err = os.MkdirAll(stage, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(stage, "body-")
	if err != nil {
		return "", err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		return "", err
	}
	hash = hex.EncodeToString(h.Sum(nil))
	if n != expectedLength {
		return "", fmt.Errorf("incomplete body: expected %d bytes, read %d bytes", expectedLength, n)
	}
	if expectedHash != "" && expectedHash != hash {
		return "", errors.New("original traffic body hash mismatch")
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		return "", err
	}
	if _, err = os.Stat(path); err == nil {
		if err = verifyFile(path, hash, n); err != nil {
			return "", err
		}
		// Refresh the grace period for a restored but not-yet-committed body.
		now := time.Now()
		return hash, os.Chtimes(path, now, now)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return "", err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer d.Close()
	return hash, d.Sync()
}

// StageFindingsExport freezes bindings/report versions and makes private body
// copies before the HTTP response is started. The caller owns and removes dest.
func (s *Store) StageFindingsExport(ctx context.Context, findings []*db.DBFinding, dest string, copyBodies bool) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var snapshots []db.TrafficEvidenceSnapshot
		for _, f := range findings {
			list, err := db.FindingTrafficTx(tx, f.ID)
			if err != nil {
				return err
			}
			// An export never carries the content of someone else's exchange.
			if err = s.markInvalid(ctx, tx, list); err != nil {
				return err
			}
			f.TrafficBindings = list.Bindings
			f.TrafficCount = len(list.Bindings)
			f.EvidenceVersion = list.Version
			f.ReportEvidenceVersion = list.ReportVersion
			if err = tx.QueryRow(`SELECT report FROM findings WHERE id=$1`, f.ID).Scan(&f.Report); err != nil {
				return err
			}
			for i := range list.Bindings {
				if b := &list.Bindings[i]; b.Foreign {
					b.Withhold()
				} else {
					snapshots = append(snapshots, b.Snapshot)
				}
			}
		}
		if copyBodies {
			return s.copySnapshots(snapshots, dest)
		}
		return nil
	})
}

// prepare copies the referenced exchanges, refusing any that is not a complete
// one of owners.
func (s *Store) prepare(ctx context.Context, refs []db.TrafficRef, owners []string) ([]db.PreparedTrafficEvidence, error) {
	refs, err := db.NormalizeTrafficRefs(refs)
	if err != nil {
		return nil, err
	}
	verified := map[string]string{}
	for _, ref := range refs {
		owner, complete, _, err := s.Traffic.ExchangeOwner(ctx, ref.TrafficID)
		if err != nil {
			return nil, err
		}
		if verified[ref.TrafficID] = owner; !complete || owner == "" || owner == "0" || !slices.Contains(owners, owner) {
			return nil, fmt.Errorf("traffic %s is not valid proof of this finding: only a complete exchange captured by the finding's task, or by a retest of this finding, can be bound", ref.TrafficID)
		}
	}
	out := make([]db.PreparedTrafficEvidence, 0, len(refs))
	if len(refs) == 0 {
		return out, nil
	}
	ids := make([]string, len(refs))
	byID := map[string]db.TrafficRef{}
	for i, ref := range refs {
		ids[i] = ref.TrafficID
		byID[ref.TrafficID] = ref
	}
	err = s.Traffic.ReadEvidence(ctx, ids, func(e traffic.EvidenceExchange) error {
		rh, err := s.writeBody(e.Request, e.ReqLen, e.ReqHash)
		if err != nil {
			return err
		}
		ph, err := s.writeBody(e.Response, e.RespLen, e.RespHash)
		if err != nil {
			return err
		}
		v := db.TrafficEvidenceSnapshot{SourceTrafficID: e.ID, CapturedAt: e.TS, URL: e.URL, Method: e.Method, Status: e.Status, ContentType: e.ContentType,
			ReqHead: e.ReqHead, RespHead: e.RespHead, ReqHash: rh, RespHash: ph, ReqLen: e.ReqLen, RespLen: e.RespLen}
		// Raw wire bytes: normalize once here so the ID, the stored row and every
		// downstream consumer (archive, API responses) all see the same text.
		v = v.Normalize()
		v.ID = db.TrafficSnapshotID(v)
		out = append(out, db.PreparedTrafficEvidence{Ref: byID[e.ID], Snapshot: v, Owner: verified[e.ID]})
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Enrich after ReadEvidence returns so RewriteInfo is never called while
	// ReadEvidence holds the traffic writer lock.
	for i := range out {
		rewritten, ruleIDs, err := s.Traffic.RewriteInfo(out[i].Snapshot.SourceTrafficID)
		if err != nil {
			return nil, fmt.Errorf("read rewrite provenance for %s: %w", out[i].Snapshot.SourceTrafficID, err)
		}
		if rewritten {
			out[i].Snapshot.Rewritten = true
			if len(ruleIDs) > 0 {
				ids := slices.Clone(ruleIDs)
				slices.Sort(ids)
				out[i].Snapshot.RewriteRuleIDs = slices.Compact(ids)
			}
		}
	}
	return out, nil
}

// TrafficOwnedBy is the db.ProofChecker of this store's live capture.
// prove_goal uses it through the planner's finding recorder; a missing capture
// store is an error, so the proof is refused rather than accepted.
func (s *Store) TrafficOwnedBy(ctx context.Context, trafficID string, owners []string) (bool, error) {
	if s == nil {
		return false, errors.New("evidence store unavailable")
	}
	return s.Traffic.ExchangeOwnedBy(ctx, trafficID, owners)
}

const (
	foreignOrigin    = "not a complete exchange of this finding's task or of its retests"
	incompleteOrigin = "incomplete exchange: it proves nothing"
	uncheckedOrigin  = "origin can no longer be checked: bound before its owner was saved, and the capture no longer tells"
)

type querier interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// MarkInvalid sets Invalid (and Foreign) on the bindings of list that are not
// proof of their finding, and Unchecked on those whose origin can no longer be told. A binding
// whose owner was saved stays good whatever happens to the capture.
func (s *Store) MarkInvalid(ctx context.Context, list *db.FindingTraffic) error {
	if len(list.Bindings) == 0 {
		return nil
	}
	return s.markInvalid(ctx, s.DB, list)
}

func (s *Store) markInvalid(ctx context.Context, q querier, list *db.FindingTraffic) error {
	var taskID int64
	var owners []string
	for i := range list.Bindings {
		b := &list.Bindings[i]
		owner, incomplete := b.ProofOwner, false
		if owner == nil {
			if owners == nil {
				if err := q.QueryRowContext(ctx, `SELECT COALESCE(task_id,0) FROM findings WHERE id=$1`, list.FindingID).Scan(&taskID); err != nil {
					return err
				}
				var err error
				if owners, err = db.FindingProofOwners(ctx, q, taskID, list.FindingID); err != nil {
					return err
				}
			}
			var err error
			if owner, incomplete, err = s.liveOrigin(ctx, q, list.FindingID, owners, taskID, b.Snapshot.SourceTrafficID); err != nil {
				return err
			}
		}
		switch {
		case incomplete:
			b.Invalid = incompleteOrigin
		case owner == nil:
			b.Unchecked = uncheckedOrigin
		case *owner == "":
			b.Invalid, b.Foreign = foreignOrigin, true
		}
	}
	return nil
}

// liveOrigin looks up in the capture a binding made before its owner was saved.
// It returns the owner to save, "" when the exchange is someone else's, or nil
// when nothing is to be saved: the capture can no longer tell, or the exchange
// is the finding's but incomplete.
func (s *Store) liveOrigin(ctx context.Context, q querier, findingID int64, owners []string, taskID int64, trafficID string) (*string, bool, error) {
	if s.Traffic == nil {
		return nil, false, nil
	}
	owner, complete, found, err := s.Traffic.ExchangeOwner(ctx, trafficID)
	if err != nil || !found || owner == "" || owner == "0" {
		return nil, false, err
	}
	if slices.Contains(owners, owner) {
		if complete {
			return &owner, false, nil
		}
		return nil, true, nil
	}
	foreign := ""
	chat, retest := strings.CutPrefix(owner, "retest-")
	if !retest {
		if taskID == 0 {
			return nil, false, nil // the finding's task is gone: its id is not known
		}
		return &foreign, false, nil
	}
	// A retest capture is someone else's only when its chat is the retest of
	// another finding: a deleted chat or a lost retest record cannot tell.
	var another bool
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM finding_retests WHERE conversation_id::text=$2 AND finding_id<>$1)`, findingID, chat).Scan(&another)
	if err != nil || !another {
		return nil, false, err
	}
	return &foreign, false, nil
}

// SaveProofOwners is the startup pass over the bindings made before the owner
// was saved. It can run again: what the capture can no longer tell stays as it
// is. A verified finding holding foreign proof keeps its status and gets a
// warning in its verification note.
func (s *Store) SaveProofOwners(ctx context.Context) error {
	if s.Traffic == nil {
		return nil
	}
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		type legacy struct {
			id, findingID, taskID int64
			trafficID             string
		}
		rows, err := tx.QueryContext(ctx, `SELECT b.id,b.finding_id,COALESCE(f.task_id,0),s.source_traffic_id
			FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id
			JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.proof_owner IS NULL ORDER BY b.id`)
		if err != nil {
			return err
		}
		var pending []legacy
		for rows.Next() {
			var l legacy
			if err := rows.Scan(&l.id, &l.findingID, &l.taskID, &l.trafficID); err != nil {
				rows.Close()
				return err
			}
			pending = append(pending, l)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		ownersOf := map[int64][]string{} // read once per finding
		for _, l := range pending {
			owners, ok := ownersOf[l.findingID]
			if !ok {
				if owners, err = db.FindingProofOwners(ctx, tx, l.taskID, l.findingID); err != nil {
					return err
				}
				ownersOf[l.findingID] = owners
			}
			owner, _, err := s.liveOrigin(ctx, tx, l.findingID, owners, l.taskID, l.trafficID)
			if err != nil {
				return err
			}
			if owner == nil {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE finding_traffic_bindings SET proof_owner=$2 WHERE id=$1`, l.id, *owner); err != nil {
				return err
			}
		}
		const warning = "warning: proof traffic bound to this finding is " + foreignOrigin + "; status left as it was"
		_, err = tx.ExecContext(ctx, `UPDATE findings f SET verification_note=concat_ws('; ', NULLIF(f.verification_note,''), $1::text)
			WHERE f.verification_status=$2 AND position($1::text in f.verification_note)=0
			AND EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=f.id AND b.proof_owner='' AND b.role IN ('proof','verification'))`,
			warning, db.VerificationVerified)
		return err
	})
}

// TrafficExistsForTask reports whether trafficID exists in the live capture and
// is owned by taskID. Unowned and cross-task exchanges return false.
func (s *Store) TrafficExistsForTask(ctx context.Context, taskID int64, trafficID string) (bool, error) {
	if s == nil {
		return false, errors.New("evidence store unavailable")
	}
	return s.Traffic.ExchangeExistsForTask(ctx, taskID, trafficID)
}

func (s *Store) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (out *db.RecordedFinding, err error) {
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return err
		}
		owners, err := db.FindingProofOwners(ctx, tx, in.TaskID, 0)
		if err != nil {
			return err
		}
		prepared, err := s.prepare(ctx, refs, owners)
		if err != nil {
			return err
		}
		out, err = db.RecordFindingTx(ctx, tx, in, prepared)
		return err
	})
	return
}

func (s *Store) Bind(ctx context.Context, findingID int64, refs []db.TrafficRef) (out *db.FindingTraffic, err error) {
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		var taskID int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(task_id,0) FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
			return err
		}
		owners, err := db.FindingProofOwners(ctx, tx, taskID, findingID)
		if err != nil {
			return err
		}
		prepared, err := s.prepare(ctx, refs, owners)
		if err != nil {
			return err
		}
		if err = db.AddFindingTrafficTx(tx, findingID, prepared); err != nil {
			return err
		}
		out, err = db.FindingTrafficTx(tx, findingID)
		return err
	})
	return
}

func (s *Store) WithBinding(ctx context.Context, findingID, bindingID int64, fn func(db.FindingTrafficBinding) error) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		list, err := db.FindingTrafficTx(tx, findingID)
		if err != nil {
			return err
		}
		for _, b := range list.Bindings {
			if b.ID == bindingID {
				return fn(b)
			}
		}
		return db.ErrEvidenceNotFound
	})
}

// Binding resolves one binding's metadata under the evidence lock and releases
// the lock before returning. Callers that then stream a body to a client must
// use this instead of WithBinding: verifyFile+io.Copy is O(body size), so a
// large download (or a slow client) holding WithEvidenceTx would block every
// evidence write process-wide. Reading the blob afterwards is safe — blobs are
// content-addressed and GC only reaps unreferenced files after a 24h grace
// period, and an already-open fd survives an unlink regardless.
func (s *Store) Binding(ctx context.Context, findingID, bindingID int64) (db.FindingTrafficBinding, error) {
	var out db.FindingTrafficBinding
	err := s.WithBinding(ctx, findingID, bindingID, func(b db.FindingTrafficBinding) error {
		out = b
		return nil
	})
	return out, err
}

// OpenBody may be called without holding the evidence lock; see Binding.
func (s *Store) OpenBody(snapshot db.TrafficEvidenceSnapshot, side string) (*os.File, int64, error) {
	hash, length := snapshot.ReqHash, snapshot.ReqLen
	if side == "response" {
		hash, length = snapshot.RespHash, snapshot.RespLen
	} else if side != "request" {
		return nil, 0, errors.New("side must be request or response")
	}
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		return nil, 0, err
	}
	if err = verifyFile(path, hash, length); err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	return f, length, err
}

// CopySnapshots is used by both report downloads and portable task archives.
// The destination owns real copies, never links into either disposable store.
func (s *Store) CopySnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	return s.DB.WithEvidenceTx(ctx, func(*sql.Tx) error { return s.copySnapshots(snapshots, dest) })
}

func (s *Store) copySnapshots(snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	for _, v := range snapshots {
		for _, side := range []string{"request", "response"} {
			if err := func() error {
				f, length, err := s.OpenBody(v, side)
				if err != nil {
					return err
				}
				defer f.Close()
				hash := v.ReqHash
				if side == "response" {
					hash = v.RespHash
				}
				target, err := hashPath(dest, hash)
				if err != nil {
					return err
				}
				if err = os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
					return err
				}
				out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
				if os.IsExist(err) {
					return verifyFile(target, hash, length)
				}
				if err != nil {
					return err
				}
				_, copyErr := io.Copy(out, f)
				syncErr := out.Sync()
				closeErr := out.Close()
				return errors.Join(copyErr, syncErr, closeErr)
			}(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) InstallSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string) error {
	return s.WithInstalledSnapshots(ctx, snapshots, source, func() error { return nil })
}

// WithInstalledSnapshots pins installed bodies until the metadata restore finishes.
// The callback must not acquire another evidence advisory lock.
func (s *Store) WithInstalledSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string, restore func() error) error {
	return s.DB.WithEvidenceTx(ctx, func(*sql.Tx) error {
		for _, v := range snapshots {
			if v.ID != db.TrafficSnapshotID(v) {
				return errors.New("archived evidence snapshot metadata hash mismatch")
			}
			for _, body := range []struct {
				hash   string
				length int64
			}{{v.ReqHash, v.ReqLen}, {v.RespHash, v.RespLen}} {
				if err := func() error {
					path, err := hashPath(source, body.hash)
					if err != nil {
						return err
					}
					f, err := os.Open(path)
					if err != nil {
						return err
					}
					defer f.Close()
					_, err = s.writeBody(f, body.length, body.hash)
					return err
				}(); err != nil {
					return err
				}
			}
		}
		return restore()
	})
}

func (s *Store) Collect(ctx context.Context, now time.Time) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots s SET unreferenced_at=$1
WHERE unreferenced_at IS NULL AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM traffic_evidence_snapshots s WHERE unreferenced_at<$1
AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now.Add(-24*time.Hour)); err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT req_hash FROM traffic_evidence_snapshots UNION SELECT resp_hash FROM traffic_evidence_snapshots`)
		if err != nil {
			return err
		}
		refs := map[string]bool{}
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				rows.Close()
				return err
			}
			refs[hash] = true
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, root := range []string{filepath.Join(s.Dir, "blobs"), filepath.Join(s.Dir, ".staging")} {
			err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
				if os.IsNotExist(err) {
					return nil
				}
				if err != nil {
					return err
				}
				if entry.IsDir() {
					return nil
				}
				if refs[strings.TrimSuffix(entry.Name(), ".bin")] {
					return nil
				}
				info, err := entry.Info()
				if err != nil {
					return err
				}
				if now.Sub(info.ModTime()) < 24*time.Hour {
					return nil
				}
				return os.Remove(path)
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) RunGC(ctx context.Context) {
	timer := time.NewTicker(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			if err := s.Collect(ctx, now); err != nil && !errors.Is(err, context.Canceled) {
				slog.Error("[evidence] evidence cleanup failed", "err", err)
			}
		}
	}
}
