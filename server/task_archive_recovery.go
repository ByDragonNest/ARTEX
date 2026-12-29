package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"

	pgdb "github.com/Autumn-27/artex/db"
)

var (
	errTaskHeld               = errors.New("the task is blocked because its archive files are damaged")
	errArchiveRecoveryPending = errors.New("task archives are unavailable until startup recovery completes")
)

// archiveRecovery is what startup recovery of the task archive has found.
type archiveRecovery struct {
	mu      sync.Mutex
	done    bool
	pending bool
	notices map[string]bool
}

func (r *archiveRecovery) attempted() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.done
}

func (r *archiveRecovery) isPending() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pending
}

func (r *archiveRecovery) finish(pending bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.done, r.pending = true, pending
}

func (r *archiveRecovery) notice(text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.notices == nil {
		r.notices = map[string]bool{}
	}
	r.notices[text] = true
}

func (r *archiveRecovery) warnings() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Sorted(maps.Keys(r.notices))
}

// recoverTaskArchives resolves what an interrupted run left behind, one file at
// a time. A damaged file stays where it is and holds its task; the others go on.
// A database error leaves recovery pending, and it is tried again.
func (s *Server) recoverTaskArchives() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	var failures []error
	for _, recoverFiles := range []func(string, *pgdb.DB) error{
		recoverTaskArchiveStages, recoverTaskArchiveRestoreStages, recoverTaskArchiveDeletePackages,
	} {
		if err := recoverFiles(s.m.dir, s.m.pg); err != nil {
			if joined, ok := err.(interface{ Unwrap() []error }); ok {
				failures = append(failures, joined.Unwrap()...)
			} else {
				failures = append(failures, err)
			}
		}
	}
	pending := false
	for _, err := range failures {
		log.Printf("[task-archive] recovery: %v", err)
		var broken *brokenArchiveFile
		if !errors.As(err, &broken) {
			pending = true
		} else if err := s.holdBrokenArchive(broken); err != nil {
			log.Printf("[task-archive] recovery: %v", err)
			pending = true
		}
	}
	s.holdStagedTasks(pending)
	// Only now: a held job has left the states that are queued again here.
	if !pending {
		if err := s.m.pg.RecoverTaskArchiveJobs(); err != nil {
			log.Printf("[task-archive] recover jobs: %v", err)
			pending = true
			s.holdStagedTasks(pending)
		}
	}
	s.archiveRecovery.finish(pending)
}

func (s *Server) holdBrokenArchive(broken *brokenArchiveFile) error {
	reason := fmt.Sprintf("damaged archive files at %s: delete nothing there, it may be the only copy of the task's files; repair the damaged file and restart ARTEX", broken.path)
	taskID := broken.taskID
	if broken.archiveID > 0 {
		archive, err := s.m.pg.GetTaskArchive(broken.archiveID)
		if err != nil {
			return err
		}
		if archive != nil {
			taskID = archive.TaskID
			if err := s.m.pg.BlockTaskArchiveJob(archive.ID, reason); err != nil {
				return err
			}
		}
	}
	if taskID <= 0 {
		s.archiveRecovery.notice(reason)
		return nil
	}
	s.engine.held.Store(strconv.FormatInt(taskID, 10), reason)
	s.archiveRecovery.notice(fmt.Sprintf("task %d: %s", taskID, reason))
	return nil
}

const stagedReason = "its files are still in archive staging and recovery has not completed"

// holdStagedTasks holds, while recovery is pending, every task with files in
// staging: started without them, it would also keep the restore from putting
// them back. The tasks a completed recovery releases are started again.
func (s *Server) holdStagedTasks(pending bool) {
	if s.engine == nil {
		return
	}
	staged := map[string]bool{}
	if pending {
		for _, id := range stagedTaskIDs(s.m.dir) {
			staged[id] = true
			s.engine.waiting.Store(id, stagedReason)
		}
	}
	s.engine.waiting.Range(func(key, _ any) bool {
		if id := key.(string); !staged[id] {
			s.engine.waiting.Delete(id)
			s.startReleasedTask(id)
		}
		return true
	})
}

func (s *Server) startReleasedTask(taskID string) {
	t, ok := s.m.Task(taskID)
	if !ok {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if _, held := s.engine.Held(taskID); held || lifecycle.Queued || isTerminalStatus(lifecycle.Status) {
		return
	}
	if !lifecycle.Paused {
		s.engine.paused.Delete(taskID)
	}
	s.engine.Run(s.ctx, t)
}

// Held reports why a task may neither run nor be deleted.
func (e *Engine) Held(taskID string) (string, bool) {
	if reason, ok := e.held.Load(taskID); ok {
		return reason.(string), true
	}
	if reason, ok := e.waiting.Load(taskID); ok {
		return reason.(string), true
	}
	return "", false
}

// heldError is Held as the error a refused start gives.
func (e *Engine) heldError(taskID string) error {
	reason, held := e.Held(taskID)
	switch {
	case !held:
		return nil
	case reason == stagedReason:
		return fmt.Errorf("%w: %s", errArchiveRecoveryPending, reason)
	}
	return fmt.Errorf("%w: %s", errTaskHeld, reason)
}

func (s *Server) archiveRefusal(taskID int64) error {
	if s.archiveRecovery.isPending() {
		return errArchiveRecoveryPending
	}
	if s.engine != nil {
		return s.engine.heldError(strconv.FormatInt(taskID, 10))
	}
	return nil
}

func (s *Server) archiveRefusalByArchive(archiveID int64) error {
	if s.archiveRecovery.isPending() {
		return errArchiveRecoveryPending
	}
	archive, err := s.m.pg.GetTaskArchive(archiveID)
	if err != nil || archive == nil {
		return err // a missing archive is reported by the queueing call
	}
	return s.archiveRefusal(archive.TaskID)
}

// verifyArchivedTables reads the finished package back before the originals are
// deleted: the manifest, and the streamed tables, must hold every row counted.
func verifyArchivedTables(archivePath, checksum string, snapshot *pgdb.TaskArchiveSnapshot) error {
	dir, err := newVerifyDir(archivePath)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := extractTaskArchiveSubtree(archivePath, checksum, dir, "manifest.json"); err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	var manifest pgdb.TaskArchiveSnapshot
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return err
	}
	if manifest.TaskID != snapshot.TaskID || manifest.FormatVersion != snapshot.FormatVersion ||
		!maps.Equal(manifest.DataCounts, snapshot.DataCounts) {
		return errors.New("the manifest differs from the snapshot")
	}
	if len(manifest.StreamedTables) > 0 {
		if err := extractTaskArchiveSubtree(archivePath, checksum, dir, "database"); err != nil {
			return err
		}
	}
	for table := range snapshot.Tables {
		var count int64
		if relative, streamed := manifest.StreamedTables[table]; streamed {
			count, err = countArchivedRecords(filepath.Join(dir, filepath.FromSlash(relative)))
		} else {
			var rows []json.RawMessage
			err = json.Unmarshal(manifest.Tables[table], &rows)
			count = int64(len(rows))
		}
		if err != nil {
			return fmt.Errorf("table %s: %w", table, err)
		}
		if count != snapshot.DataCounts[table] {
			return fmt.Errorf("table %s holds %d rows of %d", table, count, snapshot.DataCounts[table])
		}
	}
	return nil
}

func countArchivedRecords(path string) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	var count int64
	for {
		var record json.RawMessage
		if err := decoder.Decode(&record); errors.Is(err, io.EOF) {
			return count, nil
		} else if err != nil {
			return 0, err
		}
		count++
	}
}
