//go:build linux

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func permissionFixture(t *testing.T) (*execRootFixture, string) {
	t.Helper()
	f := newExecRootFixture(t)
	file := filepath.Join(f.work, "nested", "private.txt")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
		t.Fatal(err)
	}
	assertSharedPermissionFile(t, file, DefaultExecGID)
	return f, file
}

func assertSharedPermissionFile(t *testing.T, file string, gid uint32) {
	t.Helper()
	fi, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o660 || fi.Sys().(*syscall.Stat_t).Gid != gid {
		t.Fatalf("%s: mode %v gid %d, want 0660 gid %d", file, fi.Mode(), fi.Sys().(*syscall.Stat_t).Gid, gid)
	}
}

func TestPermissionMigrationWarmStartDoesNotOpenDescendantsAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	// Watch below the run directory: a repeated recursive repair would open/read
	// this directory and chmod its contents, even if the modes already matched.
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if _, err := syscall.InotifyAddWatch(fd, filepath.Dir(file), syscall.IN_OPEN|syscall.IN_ACCESS|syscall.IN_ATTRIB); err != nil {
		t.Fatal(err)
	}
	if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
		t.Fatal(err)
	}
	var events [4096]byte
	if n, err := syscall.Read(fd, events[:]); !errors.Is(err, syscall.EAGAIN) {
		t.Fatalf("warm startup accessed descendants: %d event bytes, err=%v", n, err)
	}
	checkDir(t, filepath.Join(f.data, "tasks"), 0, parentDirMode)
	checkDir(t, filepath.Dir(f.work), 0, parentDirMode)
	checkDir(t, f.work, DefaultExecGID, leafDirMode)
}

// A completed migration is not an audit of subsequent nested writes. Operators
// can invalidate it explicitly to repair an external, in-place import.
func TestPermissionMigrationNestedAdditionsRequireInvalidationAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	late := filepath.Join(filepath.Dir(file), "imported", "private.txt")
	if err := os.Mkdir(filepath.Dir(late), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(late, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{late: 0o600, filepath.Dir(late): 0o700} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("warm start changed nested import %s: %v %v", path, info, err)
		}
	}
	if err := os.RemoveAll(filepath.Join(f.data, execPermissionCacheDir)); err != nil {
		t.Fatal(err)
	}
	if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
		t.Fatal(err)
	}
	assertSharedPermissionFile(t, late, DefaultExecGID)
}

func TestPermissionMigrationLegacyAndSessionDirectoriesAsRoot(t *testing.T) {
	f := newExecRootFixture(t)
	for _, dir := range []string{filepath.Join(f.data, "tasks", "1", "uploads"), filepath.Join(f.data, "sessions", "chat-1")} {
		file := filepath.Join(dir, "nested", "old.txt")
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
			t.Fatal(err)
		}
		assertSharedPermissionFile(t, file, DefaultExecGID)
		before, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
			t.Fatal(err)
		}
		after, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if before.Sys().(*syscall.Stat_t).Ctim != after.Sys().(*syscall.Stat_t).Ctim {
			t.Fatalf("warm startup rewrote nested legacy/session file %s", file)
		}
	}
}

func TestPermissionMigrationRecordsAreProtectedAsRoot(t *testing.T) {
	f, _ := permissionFixture(t)
	dir := filepath.Join(f.data, execPermissionCacheDir)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("records: %v, %v", entries, err)
	}
	c := exec.Command("sh", "-c", `test ! -r "$1" && test ! -w "$2"`, "probe", filepath.Join(dir, entries[0].Name()), dir)
	applyExecCredential(c, f.priv)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("executor can access migration state: %v %s", err, out)
	}
}

func TestPermissionMigrationInvalidationAsRoot(t *testing.T) {
	for _, reason := range []string{"group", "replacement", "new-entry", "root-mode", "missing-record", "corrupt-record", "record-symlink", "record-hardlink", "record-owner"} {
		t.Run(reason, func(t *testing.T) {
			f, file := permissionFixture(t)
			if err := os.Chmod(file, 0o600); err != nil {
				t.Fatal(err)
			}
			gid := int(DefaultExecGID)
			cacheDir := filepath.Join(f.data, execPermissionCacheDir)
			records, err := os.ReadDir(cacheDir)
			if err != nil || len(records) != 1 {
				t.Fatalf("records: %v, %v", records, err)
			}
			record := filepath.Join(cacheDir, records[0].Name())
			switch reason {
			case "group":
				gid++
			case "replacement":
				err = os.Rename(f.work, f.work+"-old")
				if err == nil {
					err = os.MkdirAll(filepath.Dir(file), 0o700)
				}
				if err == nil {
					err = os.WriteFile(file, []byte("restored"), 0o600)
				}
			case "new-entry":
				err = os.WriteFile(filepath.Join(f.work, "new"), nil, 0o600)
			case "root-mode":
				err = os.Chmod(f.work, 0o700)
			case "missing-record":
				err = os.Remove(record)
			case "corrupt-record":
				err = os.WriteFile(record, []byte("incomplete"), 0o600)
			case "record-owner":
				err = os.Chown(record, DefaultExecUID, DefaultExecGID)
			case "record-symlink", "record-hardlink":
				err = os.Rename(record, filepath.Join(f.data, "saved-record"))
				if err == nil {
					if reason == "record-symlink" {
						err = os.Symlink(filepath.Join(f.data, "saved-record"), record)
					} else {
						err = os.Link(filepath.Join(f.data, "saved-record"), record)
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := shareRunDirs(f.data, DefaultExecUID, gid); err != nil {
				t.Fatal(err)
			}
			assertSharedPermissionFile(t, file, uint32(gid))
		})
	}
}

func TestPermissionMigrationHardLinkIsSkippedAndNotCompletedAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	alias := filepath.Join(f.work, "nested", "hardlink")
	if err := os.Link(f.secret, alias); err != nil {
		t.Fatal(err)
	}
	// Files next to the link, and a run directory visited after its own.
	sibling := filepath.Join(f.work, "nested", "sibling")
	later := filepath.Join(f.data, "sessions", "later", "file")
	if err := os.MkdirAll(filepath.Dir(later), 0o700); err != nil {
		t.Fatal(err)
	}
	// A file where a run directory is expected, listed after the old entry that is
	// a hard link: it must not repeat that entry's count.
	task := filepath.Dir(f.work)
	oldAlias := filepath.Join(task, "alias")
	if err := os.Link(f.secret, oldAlias); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(task, "i99"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The link is nested: without this the recorded directory is not walked again.
	if err := os.Chmod(f.work, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{sibling, later} {
		if err := os.WriteFile(p, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	assertSecretUntouched := func() {
		t.Helper()
		fi, err := os.Stat(f.secret)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 || fi.Sys().(*syscall.Stat_t).Gid != 0 {
			t.Fatalf("secret changed: mode %v gid %d", fi.Mode(), fi.Sys().(*syscall.Stat_t).Gid)
		}
	}

	// Twice: the directory with the link stays uncompleted and is walked again.
	for range 2 {
		priv := f.priv
		if err := PrepareExecPrivilege(&priv, f.data, "", ""); err != nil {
			t.Fatalf("a hard link stopped the start: %v", err)
		}
		got := priv.SkippedHardLinks
		wantDirs := []string{"tasks/1", "tasks/1/main"}
		if got == nil || got.Count != 2 || !slices.Equal(got.Paths, []string{oldAlias, alias}) || !slices.Equal(got.Dirs, wantDirs) {
			t.Fatalf("skipped = %+v, want %s and %s in %q", got, oldAlias, alias, wantDirs)
		}
		assertSecretUntouched()
		assertSharedPermissionFile(t, file, DefaultExecGID)
		assertSharedPermissionFile(t, sibling, DefaultExecGID)
		assertSharedPermissionFile(t, later, DefaultExecGID)
		// Only the clean run directory is recorded.
		entries, err := os.ReadDir(filepath.Join(f.data, execPermissionCacheDir))
		if err != nil || len(entries) != 1 {
			t.Fatalf("completion records: %v, %v", entries, err)
		}
	}

	// Restores stay strict.
	if err := shareRestoredTaskDir(f.priv, filepath.Dir(f.work)); !errors.Is(err, errExecHardLink) {
		t.Fatalf("restore error = %v, want %v", err, errExecHardLink)
	}
	assertSecretUntouched()

	for _, p := range []string{alias, oldAlias} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	priv := f.priv
	if err := PrepareExecPrivilege(&priv, f.data, "", ""); err != nil {
		t.Fatal(err)
	}
	if priv.SkippedHardLinks != nil {
		t.Fatalf("skipped = %+v, want none", priv.SkippedHardLinks)
	}
	assertSecretUntouched()
}

func TestPermissionMigrationSharedHardLinkNeedsNothingAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	other := filepath.Join(filepath.Dir(file), "other-name")
	if err := os.Link(file, other); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.work, 0o700); err != nil { // Force another walk.
		t.Fatal(err)
	}
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	priv := f.priv
	if err := PrepareExecPrivilege(&priv, f.data, "", ""); err != nil {
		t.Fatal(err)
	}
	if priv.SkippedHardLinks != nil {
		t.Fatalf("reported a file that needs no change: %+v", priv.SkippedHardLinks)
	}
	if n := completionRecords(t, f.data); n != 1 {
		t.Fatalf("completion records = %d, want 1", n)
	}
	assertSharedPermissionFile(t, other, DefaultExecGID)
	after, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	// The change time moves on any chown or chmod, even to the same values.
	if before.Sys().(*syscall.Stat_t).Ctim != after.Sys().(*syscall.Stat_t).Ctim {
		t.Fatal("the hard-linked file was touched")
	}
}

// completionRecords counts the run directories recorded as migrated.
func completionRecords(t *testing.T, data string) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(data, execPermissionCacheDir))
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestPermissionMigrationSocketsDoNotStopStartAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	// In the run directory, below it, and as an older entry of the task directory.
	for _, dir := range []string{f.work, filepath.Dir(file), filepath.Dir(f.work)} {
		if err := syscall.Mknod(filepath.Join(dir, "sock"), syscall.S_IFSOCK|0o600, 0); err != nil {
			t.Fatal(err)
		}
	}
	added := filepath.Join(filepath.Dir(file), "z-added")
	if err := os.WriteFile(added, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.work, 0o700); err != nil { // Force another walk.
		t.Fatal(err)
	}
	priv := f.priv
	if err := PrepareExecPrivilege(&priv, f.data, "", ""); err != nil {
		t.Fatalf("a socket stopped the start: %v", err)
	}
	assertSharedPermissionFile(t, added, DefaultExecGID)
	if priv.SkippedHardLinks != nil {
		t.Fatalf("sockets reported as hard links: %+v", priv.SkippedHardLinks)
	}
	if n := completionRecords(t, f.data); n != 1 {
		t.Fatalf("completion records = %d, want 1", n)
	}
}

func TestPermissionMigrationDeepTreeIsNotCompletedAsRoot(t *testing.T) {
	f, _ := permissionFixture(t)
	dir := filepath.Join(f.data, "sessions", "deep")
	within := ""
	for level := range 300 {
		dir = filepath.Join(dir, "d")
		if level == 200 {
			within = filepath.Join(dir, "file")
		}
	}
	beyond := filepath.Join(dir, "file")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{within, beyond} {
		if err := os.WriteFile(p, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	priv := f.priv
	if err := PrepareExecPrivilege(&priv, f.data, "", ""); err != nil {
		t.Fatalf("a deep tree stopped the start: %v", err)
	}
	assertSharedPermissionFile(t, within, DefaultExecGID)
	fi, err := os.Stat(beyond)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("walked past %d levels: %v, %v", maxShareDepth, fi, err)
	}
	// Only the fixture's run directory is recorded.
	if n := completionRecords(t, f.data); n != 1 {
		t.Fatalf("completion records = %d, want 1", n)
	}
}

func TestPermissionMigrationToleratesVanishingEntriesAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		dir := filepath.Join(f.work, "churn")
		for {
			select {
			case <-stop:
				return
			default:
			}
			// Errors are irrelevant: only the walk under test matters.
			for i := range 20 {
				sub := filepath.Join(dir, strconv.Itoa(i))
				_ = os.MkdirAll(sub, 0o700)
				_ = os.WriteFile(filepath.Join(sub, "file"), nil, 0o600)
			}
			_ = os.RemoveAll(dir)
		}
	}()
	defer func() {
		close(stop)
		<-done
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
			t.Fatalf("a vanishing entry stopped the start: %v", err)
		}
	}
	assertSharedPermissionFile(t, file, DefaultExecGID)
}

// File names are the agent's: they reach the log, quoted, and never the API.
func TestPermissionMigrationSkippedNameStaysOutOfHealthAsRoot(t *testing.T) {
	f, _ := permissionFixture(t)
	if err := os.Link(f.secret, filepath.Join(f.work, "x\n\u202ey")); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })
	priv := f.priv
	if err := PrepareExecPrivilege(&priv, f.data, "", ""); err != nil {
		t.Fatal(err)
	}
	if got := logs.String(); !strings.Contains(got, `x\n\u202ey"`) || strings.Contains(got, "\u202e") {
		t.Fatalf("name not quoted in the log: %q", got)
	}
	body, err := json.Marshal(priv.SkippedHardLinks)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"count":1,"dirs":["tasks/1/main"]}`; string(body) != want {
		t.Fatalf("health field = %s, want %s", body, want)
	}
}

// An error that is not the agent's doing still stops the start, also when a hard
// link was skipped on the way.
func TestPermissionMigrationOtherErrorStillFailsAsRoot(t *testing.T) {
	f, _ := permissionFixture(t)
	if err := os.Link(f.secret, filepath.Join(f.work, "hardlink")); err != nil {
		t.Fatal(err)
	}
	sessions := filepath.Join(f.data, "sessions")
	if err := os.RemoveAll(sessions); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sessions, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	priv := f.priv
	if err := PrepareExecPrivilege(&priv, f.data, "", ""); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("start error = %v, want %v", err, syscall.ENOTDIR)
	}
}

func TestPermissionMigrationRestoreBypassesCacheAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := shareRestoredTaskDir(f.priv, filepath.Dir(f.work)); err != nil {
		t.Fatal(err)
	}
	assertSharedPermissionFile(t, file, DefaultExecGID)
}

func TestPermissionMigrationChangedGroupCannotReuseOldRecordAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID+1); err != nil {
		t.Fatal(err)
	}
	// Recreating/reopening the run directory can restore only its top-level GID.
	// An old completion for that group must not mask the still-different children.
	if err := setDirOwner(f.work, DefaultExecGID, runDirMode); err != nil {
		t.Fatal(err)
	}
	if err := shareRunDirs(f.data, DefaultExecUID, DefaultExecGID); err != nil {
		t.Fatal(err)
	}
	assertSharedPermissionFile(t, file, DefaultExecGID)
}

func TestPermissionMigrationChangedUIDWithSameGroupAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	if err := os.Chown(file, DefaultExecUID, DefaultExecGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	priv := f.priv
	priv.UID++
	if err := PrepareExecPrivilege(&priv, f.data, "", ""); err != nil {
		t.Fatal(err)
	}
	assertSharedPermissionFile(t, file, DefaultExecGID)
	c := exec.Command("cat", file)
	applyExecCredential(c, priv)
	if out, err := c.CombinedOutput(); err != nil || string(out) != "fixture" {
		t.Fatalf("new executor cannot read old executor's file: %v %s", err, out)
	}
}

func TestPermissionMigrationDirectoryChangesDuringWalkAsRoot(t *testing.T) {
	for _, change := range []string{"new-entry", "replacement"} {
		t.Run(change, func(t *testing.T) {
			f, _ := permissionFixture(t)
			if err := os.Chmod(f.work, 0o700); err != nil { // Force a migration.
				t.Fatal(err)
			}
			cache, err := openExecPermissionCache(f.data)
			if err != nil || cache == nil {
				t.Fatalf("cache: %v %v", cache, err)
			}
			defer cache.root.Close()
			late := filepath.Join(f.work, "late.txt")
			err = cache.share(f.work, DefaultExecGID, func() error {
				if err := shareRunDir(f.work, DefaultExecGID); err != nil {
					return err
				}
				// Model a concurrent writer arriving after the walk's directory
				// snapshot. The resulting tree has not been fully migrated.
				if change == "replacement" {
					if err := os.Rename(f.work, f.work+"-old"); err != nil {
						return err
					}
					if err := os.Mkdir(f.work, 0o700); err != nil {
						return err
					}
				}
				return os.WriteFile(late, nil, 0o600)
			})
			if (change == "replacement") != (err != nil) {
				t.Fatalf("migration after %s: %v", change, err)
			}
			if err := cache.share(f.work, DefaultExecGID, func() error {
				return shareRunDir(f.work, DefaultExecGID)
			}); err != nil {
				t.Fatal(err)
			}
			assertSharedPermissionFile(t, late, DefaultExecGID)
		})
	}
}

func duringPermissionDirectoryWrites(t *testing.T, nested string, migrate func() error) {
	t.Helper()
	for i := range 2000 {
		if err := os.WriteFile(filepath.Join(nested, fmt.Sprint(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stop, started := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for n := int64(1); ; n++ {
			// Change nested-directory metadata without removing entries the walk
			// opens. This isolates incomplete snapshots from ordinary ENOENT races.
			stamp := time.Unix(1800000000, n)
			err := os.Chtimes(nested, stamp, stamp)
			if n == 1 {
				close(started)
			}
			if err != nil {
				done <- err
				return
			}
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
		}
	}()
	<-started
	err := migrate()
	close(stop)
	if writerErr := <-done; writerErr != nil {
		t.Fatal(writerErr)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestPermissionMigrationNestedChangesDoNotCreateCompletionAsRoot(t *testing.T) {
	f, file := permissionFixture(t)
	if err := os.Chmod(f.work, 0o700); err != nil {
		t.Fatal(err)
	}
	cache, err := openExecPermissionCache(f.data)
	if err != nil || cache == nil {
		t.Fatalf("cache: %v %v", cache, err)
	}
	defer cache.root.Close()
	duringPermissionDirectoryWrites(t, filepath.Dir(file), func() error {
		return cache.share(f.work, DefaultExecGID, func() error { return shareRunDir(f.work, DefaultExecGID) })
	})
	entries, err := os.ReadDir(filepath.Join(f.data, execPermissionCacheDir))
	if err != nil || len(entries) != 0 {
		t.Fatalf("unstable nested tree received a completion record: %v %v", entries, err)
	}
	if err := cache.share(f.work, DefaultExecGID, func() error { return shareRunDir(f.work, DefaultExecGID) }); err != nil {
		t.Fatal(err)
	}
	assertSharedPermissionFile(t, file, DefaultExecGID)
}

func TestPermissionMigrationUncachedConcurrentChangesAsRoot(t *testing.T) {
	for _, mode := range []string{"startup", "restore"} {
		t.Run(mode, func(t *testing.T) {
			f, file := permissionFixture(t)
			if err := os.Chmod(f.data, 0o777); err != nil { // Cache unavailable.
				t.Fatal(err)
			}
			duringPermissionDirectoryWrites(t, filepath.Dir(file), func() error {
				if mode == "restore" {
					return shareRestoredTaskDir(f.priv, filepath.Dir(f.work))
				}
				return shareRunDirs(f.data, DefaultExecUID, DefaultExecGID)
			})
			assertSharedPermissionFile(t, file, DefaultExecGID)
		})
	}
}

func TestPermissionMigrationCacheMustBeProtectedAsRoot(t *testing.T) {
	for _, kind := range []string{"symlink", "writable-cache", "executor-owned-cache", "writable-data"} {
		t.Run(kind, func(t *testing.T) {
			f, file := permissionFixture(t)
			cache := filepath.Join(f.data, execPermissionCacheDir)
			var err error
			switch kind {
			case "symlink":
				err = os.Rename(cache, cache+"-old")
				if err == nil {
					err = os.Symlink(cache+"-old", cache)
				}
			case "writable-cache":
				err = os.Chmod(cache, 0o777)
			case "executor-owned-cache":
				err = os.Chown(cache, DefaultExecUID, DefaultExecGID)
			case "writable-data":
				err = os.Chmod(f.data, 0o777)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(file, 0o600); err != nil {
				t.Fatal(err)
			}
			err = shareRunDirs(f.data, DefaultExecUID, DefaultExecGID)
			if kind == "writable-data" {
				if err != nil {
					t.Fatal(err)
				}
				assertSharedPermissionFile(t, file, DefaultExecGID)
			} else if err == nil {
				t.Fatal("accepted unprotected migration cache")
			}
		})
	}
}

func BenchmarkRunPermissionStartup(b *testing.B) {
	if os.Geteuid() != 0 {
		b.Skip("needs root")
	}
	data := b.TempDir()
	task := filepath.Join(data, "tasks", "1")
	dir := filepath.Join(task, "main", "nested")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		b.Fatal(err)
	}
	for i := range 10000 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file-%d", i)), nil, 0o600); err != nil {
			b.Fatal(err)
		}
	}
	if err := shareRunDirs(data, DefaultExecUID, DefaultExecGID); err != nil {
		b.Fatal(err)
	}
	b.Run("full-walk-10000-files", func(b *testing.B) {
		for b.Loop() {
			if err := shareTaskDir(task, DefaultExecGID); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("warm-start-10000-files", func(b *testing.B) {
		for b.Loop() {
			if err := shareRunDirs(data, DefaultExecUID, DefaultExecGID); err != nil {
				b.Fatal(err)
			}
		}
	})
}
