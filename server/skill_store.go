package server

// The one write path of the skill directory. Skills are agent instructions, so
// every writer (the skills page, the platform tools) goes through here: a lock per
// skill, confinement checked right before the change, and new content that becomes
// visible only through a rename.
//
// Staging files and replaced skills live in <skillDir>/.work. They have to be on
// the same filesystem as the skills (the skill directory is often a mount point, so
// its parent is not), and no loader reads them: .work has no SKILL.md of its own and
// loadSkillsConfined ignores dot entries.

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const skillWorkDir = ".work"

var (
	errSkillExists   = errors.New("skill already exists")
	errSkillNotFound = errors.New("skill not found")
	errFileExists    = errors.New("file already exists")
)

var (
	skillLocks  sync.Map // skill directory + lower-cased name -> *sync.Mutex
	skillWorkMu sync.Mutex
	// skillRename is os.Rename; tests make a single step fail.
	skillRename = os.Rename
	// skillLstat is os.Lstat; tests make a check fail.
	skillLstat = os.Lstat
)

// lockSkill serialises the writers of one skill. Names differing only in case share
// a lock: on a case-insensitive filesystem they are the same directory.
func lockSkill(skillDir, name string) (unlock func()) {
	v, _ := skillLocks.LoadOrStore(filepath.Clean(skillDir)+"\x00"+strings.ToLower(name), &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// newSkillStage returns a private directory under <skillDir>/.work and the function
// that removes it (and .work itself once nothing else is in it).
func newSkillStage(skillDir, prefix string) (string, func() error, error) {
	work := filepath.Join(skillDir, skillWorkDir)
	skillWorkMu.Lock()
	defer skillWorkMu.Unlock()
	if err := os.MkdirAll(work, 0o700); err != nil {
		return "", nil, err
	}
	// A link planted as .work would move the staging area out of the skill directory.
	if fi, err := os.Lstat(work); err != nil || !fi.IsDir() {
		return "", nil, errPathEscape
	}
	dir, err := os.MkdirTemp(work, prefix+"*")
	if err != nil {
		return "", nil, err
	}
	return dir, func() error {
		err := os.RemoveAll(dir)
		skillWorkMu.Lock()
		_ = os.Remove(work) // fails while another writer is staging
		skillWorkMu.Unlock()
		return err
	}, nil
}

// nameTaken reports an entry of dir equal to name ignoring case.
func nameTaken(dir, name string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if strings.EqualFold(e.Name(), name) {
			return true, nil
		}
	}
	return false, nil
}

// createSkill installs a new skill holding only SKILL.md. verify (optional) checks
// the staged directory before it becomes visible. An existing skill is never
// touched: errSkillExists.
func createSkill(skillDir, name string, skillMD []byte, verify func(staged string) error) error {
	defer lockSkill(skillDir, name)()
	dirCP, err := resolveSkillDir(skillDir, name)
	if err != nil {
		return errPathEscape
	}
	if taken, err := nameTaken(skillDir, name); err != nil {
		return err
	} else if taken || dirCP.exists {
		return errSkillExists
	}
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		return err
	}
	stage, done, err := newSkillStage(skillDir, "new-")
	if err != nil {
		return err
	}
	defer func() { _ = done() }()
	staged := filepath.Join(stage, name)
	if err := os.Mkdir(staged, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staged, "SKILL.md"), skillMD, 0o644); err != nil {
		return err
	}
	if verify != nil {
		if err := verify(staged); err != nil {
			return err
		}
	}
	if err := skillRename(staged, filepath.Join(skillDir, name)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return errSkillExists
		}
		return err
	}
	return nil
}

// installSkill moves a fully prepared directory (from newSkillStage) into place.
// With overwrite, the old skill is set aside first and put back if the new one
// cannot be installed. warning is set when the install worked but the old copy
// could not be removed.
func installSkill(skillDir, name, staged string, overwrite bool) (warning string, err error) {
	defer lockSkill(skillDir, name)()
	if _, err := resolveSkillDir(skillDir, name); err != nil {
		return "", errPathEscape
	}
	dst := filepath.Join(skillDir, name)
	_, statErr := os.Lstat(dst)
	if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return "", statErr
	}
	if err := os.Chmod(staged, 0o755); err != nil {
		return "", err
	}
	if statErr != nil { // nothing to replace
		return "", skillRename(staged, dst)
	}
	if !overwrite {
		return "", errSkillExists
	}
	aside, err := setAsideSkill(skillDir, name)
	if err != nil {
		return "", err
	}
	backup := filepath.Join(aside, name)
	if err := skillRename(staged, dst); err != nil {
		if back := restoreSkill(backup, dst); back != nil {
			slog.Error("[skills] could not restore the previous skill", "skill", name, "copy", backup, "err", back)
			return "", errors.Join(err, errKeptInWork)
		}
		_ = os.RemoveAll(aside)
		removeSkillWork(skillDir)
		return "", err
	}
	// Renamed before removal, so a copy that cannot be deleted is never restored
	// over a later delete of the skill.
	trash := filepath.Join(skillDir, skillWorkDir, "trash-"+filepath.Base(aside))
	err = skillRename(aside, trash)
	if err != nil {
		trash = aside // cannot be renamed: remove it where it is
	}
	if err = os.RemoveAll(trash); err == nil {
		removeSkillWork(skillDir)
	} else {
		slog.Warn("[skills] previous version not removed", "skill", name, "err", err)
		warning = "installed, but the previous version could not be removed from " + skillWorkDir
	}
	return warning, nil
}

var errKeptInWork = errors.New("the previous version is kept in " + skillWorkDir + " and restored at the next start")

// setAsideSkill takes the installed skill out of its place and returns the stage
// directory that now holds it, as <aside>/<name>. recoverSkillBackups reads the
// prefix of that directory:
//
//   - "old-": the directory was moved, and is restored if its place is empty.
//   - "over-": it could not be renamed (EXDEV: it lives in a lower layer of the
//     image), so it was copied and then removed. The copy is complete and is
//     restored over whatever is in its place, which may be half removed. It is
//     copied under "copy-" first, so that a partial copy is never restored.
func setAsideSkill(skillDir, name string) (aside string, err error) {
	dst := filepath.Join(skillDir, name)
	aside, done, err := newSkillStage(skillDir, "old-")
	if err != nil {
		return "", err
	}
	if err = skillRename(dst, filepath.Join(aside, name)); err == nil {
		return aside, nil
	}
	_ = done()
	if !errors.Is(err, syscall.EXDEV) {
		return "", err
	}
	partial, donePartial, err := newSkillStage(skillDir, "copy-")
	if err != nil {
		return "", err
	}
	defer func() { _ = donePartial() }()
	if err := os.CopyFS(partial, os.DirFS(dst)); err != nil {
		return "", err
	}
	if err := os.Chmod(partial, 0o755); err != nil {
		return "", err
	}
	aside, done, err = newSkillStage(skillDir, "over-")
	if err != nil {
		return "", err
	}
	backup := filepath.Join(aside, name)
	if err := skillRename(partial, backup); err != nil {
		_ = done()
		return "", err
	}
	if err := os.RemoveAll(dst); err != nil {
		if back := restoreSkill(backup, dst); back != nil {
			slog.Error("[skills] could not restore the previous skill", "skill", name, "copy", backup, "err", back)
			return "", errors.Join(err, errKeptInWork)
		}
		_ = done()
		return "", err
	}
	// Its place is empty now: from here on the copy is only restored if it stays
	// so, never over a version installed later.
	old := filepath.Join(filepath.Dir(aside), "old-"+strings.TrimPrefix(filepath.Base(aside), "over-"))
	if err := skillRename(aside, old); err != nil {
		if back := restoreSkill(backup, dst); back != nil {
			return "", errors.Join(err, errKeptInWork)
		}
		_ = done()
		return "", err
	}
	return old, nil
}

// removeSkillWork removes .work once nothing is in it.
func removeSkillWork(skillDir string) {
	skillWorkMu.Lock()
	defer skillWorkMu.Unlock()
	_ = os.Remove(filepath.Join(skillDir, skillWorkDir))
}

// restoreSkill puts a set-aside skill back in its place, replacing what is left there.
func restoreSkill(backup, dst string) error {
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	return skillRename(backup, dst)
}

// recoverSkillBackups puts back a skill whose replacement was interrupted and empties
// the staging area. Only for startup, when no writer is running.
func recoverSkillBackups(skillDir string) {
	work := filepath.Join(skillDir, skillWorkDir)
	if fi, err := os.Lstat(work); err != nil || !fi.IsDir() {
		return
	}
	entries, err := os.ReadDir(work)
	if err != nil {
		slog.Warn("[skills] cannot read the staging area", "err", safeFSErr(err))
		return
	}
	for _, e := range entries {
		dir := filepath.Join(work, e.Name())
		over := strings.HasPrefix(e.Name(), "over-")
		if over || strings.HasPrefix(e.Name(), "old-") {
			copies, err := os.ReadDir(dir)
			if err != nil {
				slog.Warn("[skills] cannot read a set-aside skill", "err", safeFSErr(err))
				continue
			}
			kept := false
			for _, c := range copies {
				dst := filepath.Join(skillDir, c.Name())
				if !over {
					// Only a clean "not there" or "there" decides: on any other
					// error this may be the only copy.
					if _, err := skillLstat(dst); err == nil {
						continue
					} else if !errors.Is(err, fs.ErrNotExist) {
						slog.Error("[skills] cannot check a skill, keeping its copy", "skill", c.Name(), "err", safeFSErr(err))
						kept = true
						continue
					}
				}
				if err := restoreSkill(filepath.Join(dir, c.Name()), dst); err != nil {
					slog.Error("[skills] could not restore a skill", "skill", c.Name(), "err", safeFSErr(err))
					kept = true
					continue
				}
				slog.Warn("[skills] restored a skill whose replacement was interrupted", "skill", c.Name())
			}
			if kept {
				continue
			}
		}
		if err := os.RemoveAll(dir); err != nil {
			slog.Warn("[skills] cannot empty the staging area", "err", safeFSErr(err))
		}
	}
	_ = os.Remove(work)
}

// writeSkillFile writes one file of a skill. file is a path already cleaned by
// skillRelPath. With createOnly an existing file is left alone: errFileExists.
func writeSkillFile(skillDir, name, file string, content []byte, createOnly bool) error {
	defer lockSkill(skillDir, name)()
	return writeSkillFileLocked(skillDir, name, file, content, createOnly)
}

// editSkillFile is a read-modify-write of one existing file under the skill lock.
func editSkillFile(skillDir, name, file string, edit func([]byte) ([]byte, error)) error {
	defer lockSkill(skillDir, name)()
	exists, cp, err := resolveSkillFile(skillDir, name, file)
	if err != nil {
		return errPathEscape
	}
	if !exists || !cp.exists {
		return errSkillNotFound
	}
	raw, err := os.ReadFile(cp.realPath)
	if errors.Is(err, fs.ErrNotExist) {
		return errSkillNotFound
	}
	if err != nil {
		return err
	}
	updated, err := edit(raw)
	if err != nil {
		return err
	}
	return writeSkillFileLocked(skillDir, name, file, updated, false)
}

func writeSkillFileLocked(skillDir, name, file string, content []byte, createOnly bool) error {
	if exists, _, err := resolveSkillFile(skillDir, name, file); err != nil {
		return errPathEscape
	} else if !exists {
		return errSkillNotFound
	}
	stage, done, err := newSkillStage(skillDir, "file-")
	if err != nil {
		return err
	}
	defer func() { _ = done() }()
	tmp := filepath.Join(stage, "content")
	if err := os.WriteFile(tmp, content, 0o644); err != nil {
		return err
	}
	// Confinement again, right before the change.
	exists, cp, err := resolveSkillFile(skillDir, name, file)
	if err != nil || !exists || cp.realPath == cp.realRoot {
		return errPathEscape
	}
	// entryPath: a link as the last component is replaced, never written through.
	dst := cp.entryPath
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if createOnly {
		if taken, err := nameTaken(filepath.Dir(dst), filepath.Base(dst)); err != nil {
			return err
		} else if taken {
			return errFileExists
		}
		return createFileExclusive(tmp, dst, content)
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(dst); err == nil {
		mode = fi.Mode().Perm() // keeps a script executable
		keepOwner(tmp, fi)      // an edit does not hand the file to the server user
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return skillRename(tmp, dst)
}

// createFileExclusive publishes tmp as dst only if dst does not exist. A hard link
// does that with the content already complete; filesystems without hard links get
// an exclusive create.
func createFileExclusive(tmp, dst string, content []byte) error {
	err := os.Link(tmp, dst)
	if err == nil {
		return nil
	}
	if !errors.Is(err, fs.ErrExist) {
		var f *os.File
		if f, err = os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644); err == nil {
			_, werr := f.Write(content)
			if err = errors.Join(werr, f.Close()); err != nil {
				_ = os.Remove(dst)
			}
			return err
		}
	}
	if errors.Is(err, fs.ErrExist) {
		return errFileExists
	}
	return err
}

func createSkillSubdir(skillDir, name, dir string) error {
	defer lockSkill(skillDir, name)()
	exists, cp, err := resolveSkillFile(skillDir, name, dir)
	if err != nil {
		return errPathEscape
	}
	if !exists {
		return errSkillNotFound
	}
	if cp.realPath == cp.realRoot {
		return errPathEscape
	}
	return os.MkdirAll(cp.realPath, 0o755)
}

func deleteSkillEntry(skillDir, name, file string) error {
	defer lockSkill(skillDir, name)()
	exists, cp, err := resolveSkillFile(skillDir, name, file)
	if err != nil {
		return errPathEscape
	}
	if !exists || !cp.exists {
		return errSkillNotFound
	}
	if cp.realPath == cp.realRoot {
		return errPathEscape
	}
	return os.RemoveAll(cp.entryPath)
}

func deleteSkillTree(skillDir, name string) error {
	defer lockSkill(skillDir, name)()
	dirCP, err := resolveSkillDir(skillDir, name)
	if err != nil {
		return errPathEscape
	}
	if !dirCP.exists {
		return nil
	}
	return os.RemoveAll(dirCP.entryPath)
}
