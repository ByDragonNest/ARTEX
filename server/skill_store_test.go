package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const demoSkill = "---\nname: demo\ndescription: real\n---\nreal instructions\n"

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeReq(s *Server, file, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/skills/demo/files/x", strings.NewReader(body))
	r.SetPathValue("name", "demo")
	r.SetPathValue("file", file)
	rr := httptest.NewRecorder()
	s.fsWriteFile(rr, r)
	return rr
}

// Condition 26: copies left in the skill directory are never loaded or listed.
func TestSkillLoaderIgnoresStagingAndCopies(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "demo", "SKILL.md"), demoSkill)
	put(t, filepath.Join(dir, ".upload-x", "SKILL.md"), "---\nname: demo\n---\nstale\n")
	put(t, filepath.Join(dir, ".upload-y", "SKILL.md"), "---\nname: ghost\n---\nstale\n")
	put(t, filepath.Join(dir, ".ghost.md"), "---\nname: ghost2\n---\nstale\n")
	put(t, filepath.Join(dir, skillWorkDir, "old-1", "demo", "SKILL.md"), "---\nname: demo\n---\nstale\n")

	reg, err := loadSkillsConfined(dir)
	if err != nil {
		t.Fatal(err)
	}
	list := reg.List()
	if len(list) != 1 || list[0].Instructions != "real instructions" || list[0].Dir != filepath.Join(dir, "demo") {
		t.Fatalf("loaded %+v, want only the real skill", list)
	}

	rr := httptest.NewRecorder()
	(&Server{skillDir: dir, m: &Manager{}}).fsListSkills(rr, httptest.NewRequest(http.MethodGet, "/api/skills", nil))
	var out struct{ Skills []skillFileNode }
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || len(out.Skills) != 1 || out.Skills[0].Name != "demo" {
		t.Fatalf("listed %s", rr.Body)
	}
}

// Condition 27: "create" is atomic.
func TestSkillCreateIsExclusive(t *testing.T) {
	dir := t.TempDir()
	s := &Server{skillDir: dir}
	put(t, filepath.Join(dir, "demo", "SKILL.md"), demoSkill)

	for round := range 20 {
		file := "n" + strings.Repeat("x", round) + ".md"
		var wg sync.WaitGroup
		codes := make([]int, 2)
		for i := range codes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				codes[i] = writeReq(s, file, `{"content":"writer`+string(rune('0'+i))+`","create":true}`).Code
			}()
		}
		wg.Wait()
		winner := 0
		if codes[1] == 200 {
			winner = 1
		}
		if codes[winner] != 200 || codes[1-winner] != 409 {
			t.Fatalf("round %d: codes = %v, want one 200 and one 409", round, codes)
		}
		if got := get(t, filepath.Join(dir, "demo", file)); got != "writer"+string(rune('0'+winner)) {
			t.Fatalf("content = %q", got)
		}
	}

	for _, file := range []string{"SKILL.md", "skill.md"} {
		if rr := writeReq(s, file, `{"content":"","create":true}`); rr.Code != 409 {
			t.Fatalf("create %s: %d %s, want 409", file, rr.Code, rr.Body)
		}
	}
	if get(t, filepath.Join(dir, "demo", "SKILL.md")) != demoSkill {
		t.Fatal("SKILL.md changed")
	}
	// Without "create" the API overwrites as before.
	const rewritten = "---\nname: demo\ndescription: new\n---\nnew\n"
	body, _ := json.Marshal(map[string]string{"content": rewritten})
	if rr := writeReq(s, "SKILL.md", string(body)); rr.Code != 200 || get(t, filepath.Join(dir, "demo", "SKILL.md")) != rewritten {
		t.Fatalf("overwrite: %d %s", rr.Code, rr.Body)
	}

	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = createSkill(dir, "fresh", []byte("---\nname: fresh\n---\n"), nil)
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, errSkillExists):
			t.Fatal(err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d creations succeeded, want 1", ok)
	}
	if _, err := os.Stat(filepath.Join(dir, skillWorkDir)); !os.IsNotExist(err) {
		t.Fatalf("staging area left behind: %v", err)
	}
}

// Condition 28: a failure at any step leaves the previous version.
func TestSkillReplaceKeepsOldOnFailure(t *testing.T) {
	t.Cleanup(func() { skillRename = os.Rename })
	dir := t.TempDir()
	skill := filepath.Join(dir, "demo", "SKILL.md")
	put(t, skill, demoSkill)
	zipped := func() []byte {
		return buildZip(t, zipFile{name: "demo/SKILL.md", body: "---\nname: demo\ndescription: new\n---\nreplacement\n"})
	}
	failAt := func(step int) {
		n := 0
		skillRename = func(a, b string) error {
			if n++; n == step {
				return errors.New("injected")
			}
			return os.Rename(a, b)
		}
	}
	for step := 1; step <= 2; step++ { // set the old one aside, install the new one
		failAt(step)
		stage, done, err := newSkillStage(dir, "upload-")
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(stage, "SKILL.md"), "replacement")
		if _, err := installSkill(dir, "demo", stage, true); err == nil {
			t.Fatalf("step %d: no error", step)
		}
		_ = done()
		if get(t, skill) != demoSkill {
			t.Fatalf("step %d: the old skill is gone", step)
		}
	}
	failAt(1)
	if err := writeSkillFile(dir, "demo", "SKILL.md", []byte("half"), false); err == nil || get(t, skill) != demoSkill {
		t.Fatalf("failed write changed the file (err %v)", err)
	}

	skillRename = os.Rename
	data := zipped()
	req, _ := uploadZip(t, dir, "demo.zip", data)
	if req.Code != 409 || get(t, skill) != demoSkill {
		t.Fatalf("upload without overwrite: %d %s", req.Code, req.Body)
	}
}

// Condition 28: an interrupted replacement is restored at the next start.
func TestRecoverSkillBackups(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, skillWorkDir, "old-1", "gone", "SKILL.md"), "previous")
	put(t, filepath.Join(dir, skillWorkDir, "old-2", "kept", "SKILL.md"), "previous")
	put(t, filepath.Join(dir, "kept", "SKILL.md"), "current")
	put(t, filepath.Join(dir, skillWorkDir, "trash-old-3", "deleted", "SKILL.md"), "removed")
	recoverSkillBackups(dir)
	if get(t, filepath.Join(dir, "gone", "SKILL.md")) != "previous" || get(t, filepath.Join(dir, "kept", "SKILL.md")) != "current" {
		t.Fatal("wrong recovery")
	}
	for _, p := range []string{skillWorkDir, "deleted"} {
		if _, err := os.Stat(filepath.Join(dir, p)); !os.IsNotExist(err) {
			t.Fatalf("%s left behind", p)
		}
	}
}

// Condition 28: writes never follow a link, and a script stays executable.
func TestSkillWriteDoesNotFollowLinks(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "demo", "SKILL.md"), demoSkill)
	outside := filepath.Join(t.TempDir(), "victim")
	put(t, outside, "outside")
	if err := os.Symlink(outside, filepath.Join(dir, "demo", "out.md")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := writeSkillFile(dir, "demo", "out.md", []byte("x"), false); !errors.Is(err, errPathEscape) || get(t, outside) != "outside" {
		t.Fatalf("link out of the skill: %v", err)
	}
	if err := os.Symlink("SKILL.md", filepath.Join(dir, "demo", "alias.md")); err != nil {
		t.Fatal(err)
	}
	if err := writeSkillFile(dir, "demo", "alias.md", []byte("x"), false); err != nil {
		t.Fatal(err)
	}
	if get(t, filepath.Join(dir, "demo", "SKILL.md")) != demoSkill {
		t.Fatal("the write went through the link")
	}
	script := filepath.Join(dir, "demo", "run.sh")
	put(t, script, "old")
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeSkillFile(dir, "demo", "run.sh", []byte("new"), false); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(script); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %v, %v", fi.Mode(), err)
	}
}

// Condition 29: the page and the agent tools share one write path and its lock.
func TestSkillWritersShareTheLock(t *testing.T) {
	dir := t.TempDir()
	s := &Server{skillDir: dir}
	skill := filepath.Join(dir, "demo", "SKILL.md")
	put(t, skill, demoSkill)

	unlock := lockSkill(dir, "Demo")
	done := make(chan string, 4)
	go func() { writeReq(s, "a.md", `{"content":"x"}`); done <- "page write" }()
	go func() {
		_, _ = s.toolUpdateSkillFile().Call(context.Background(), json.RawMessage(`{"name":"demo","file":"b.md","content":"x"}`), nil)
		done <- "update_skill_file"
	}()
	go func() {
		r := httptest.NewRequest(http.MethodPut, "/api/skills/demo/meta", strings.NewReader(`{"license":"x"}`))
		r.SetPathValue("name", "demo")
		s.fsUpdateSkillMeta(httptest.NewRecorder(), r)
		done <- "meta"
	}()
	select {
	case who := <-done:
		t.Fatalf("%s did not wait for the skill lock", who)
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	for range 3 {
		<-done
	}

	// Readers only ever see one whole version.
	a, b := strings.Repeat("a", 1<<20), strings.Repeat("b", 1<<20)
	put(t, skill, a)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, content := range []string{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 30 {
				if err := writeSkillFile(dir, "demo", "SKILL.md", []byte(content), false); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	go func() { wg.Wait(); close(stop) }()
	for {
		if got := get(t, skill); got != a && got != b {
			t.Fatalf("mixed or partial file: %d bytes", len(got))
		}
		select {
		case <-stop:
			return
		default:
		}
	}
}

// Condition 30: names a URL would cut are refused by the server too.
func TestSkillWriteRefusesURLCharacters(t *testing.T) {
	dir := t.TempDir()
	s := &Server{skillDir: dir}
	put(t, filepath.Join(dir, "demo", "SKILL.md"), demoSkill)
	for _, file := range []string{"SKILL.md#v2", "a?b", "a%2Fb"} {
		if rr := writeReq(s, file, `{"content":""}`); rr.Code != 400 {
			t.Errorf("%q: %d %s, want 400", file, rr.Code, rr.Body)
		}
	}
	if rr := writeReq(s, "with space.md", `{"content":"x"}`); rr.Code != 200 {
		t.Errorf("space: %d %s", rr.Code, rr.Body)
	}
	if get(t, filepath.Join(dir, "demo", "SKILL.md")) != demoSkill {
		t.Fatal("SKILL.md changed")
	}
}

// crossDevice makes a rename of the installed skill fail as it does for a
// directory in a lower layer of the image; then runs next for every other one.
func crossDevice(t *testing.T, installed string, next func(a, b string) error) {
	t.Cleanup(func() { skillRename = os.Rename })
	skillRename = func(a, b string) error {
		if a == installed {
			return &os.LinkError{Op: "rename", Old: a, New: b, Err: syscall.EXDEV}
		}
		return next(a, b)
	}
}

// R8B-1: a skill that cannot be renamed is copied aside, and at every point of an
// interruption one complete version can be recovered.
func TestSkillReplaceAcrossLayers(t *testing.T) {
	setup := func() (dir, skill, stage string) {
		dir = t.TempDir()
		skill = filepath.Join(dir, "demo")
		put(t, filepath.Join(skill, "SKILL.md"), demoSkill)
		put(t, filepath.Join(skill, "scripts", "run.sh"), "old script")
		if err := os.Chmod(filepath.Join(skill, "scripts", "run.sh"), 0o755); err != nil {
			t.Fatal(err)
		}
		stage, _, err := newSkillStage(dir, "upload-")
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(stage, "SKILL.md"), "replacement")
		return dir, skill, stage
	}
	complete := func(dir, skill string) {
		t.Helper()
		fi, err := os.Stat(filepath.Join(skill, "scripts", "run.sh"))
		if err != nil || fi.Mode().Perm()&0o100 == 0 || get(t, filepath.Join(skill, "SKILL.md")) != demoSkill {
			t.Fatalf("the old skill is not whole: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, skillWorkDir, "trash-x")); !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}

	dir, skill, stage := setup()
	crossDevice(t, skill, os.Rename)
	if warning, err := installSkill(dir, "demo", stage, true); err != nil || warning != "" {
		t.Fatal(warning, err)
	}
	if _, err := os.Stat(filepath.Join(skill, "scripts")); !os.IsNotExist(err) || get(t, filepath.Join(skill, "SKILL.md")) != "replacement" {
		t.Fatal("not replaced")
	}
	if _, err := os.Stat(filepath.Join(dir, skillWorkDir)); !os.IsNotExist(err) {
		t.Fatal("copies left behind")
	}

	dir, skill, stage = setup()
	crossDevice(t, skill, func(a, b string) error {
		if a == stage {
			return errors.New("injected")
		}
		return os.Rename(a, b)
	})
	if _, err := installSkill(dir, "demo", stage, true); err == nil {
		t.Fatal("no error")
	}
	complete(dir, skill)

	// Stopped while the old one is removed, part of which is left.
	dir, skill, stage = setup()
	crossDevice(t, skill, func(a, b string) error {
		if strings.HasPrefix(filepath.Base(a), "over-") {
			panic("stopped")
		}
		return os.Rename(a, b)
	})
	func() {
		defer func() { _ = recover() }()
		_, _ = installSkill(dir, "demo", stage, true)
	}()
	put(t, filepath.Join(skill, "SKILL.md"), "half")
	skillRename = os.Rename
	recoverSkillBackups(dir)
	complete(dir, skill)
	if _, err := os.Stat(filepath.Join(dir, skillWorkDir)); !os.IsNotExist(err) {
		t.Fatal("copies left behind")
	}
}

// R8B-8: a replaced copy never brings a deleted skill back, and a copy that
// cannot be checked is kept.
func TestSkillRecoverDeletedStaysDeleted(t *testing.T) {
	t.Cleanup(func() { skillRename = os.Rename })
	dir := t.TempDir()
	put(t, filepath.Join(dir, "demo", "SKILL.md"), demoSkill)
	stage, _, err := newSkillStage(dir, "upload-")
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(stage, "SKILL.md"), "replacement")
	skillRename = func(a, b string) error {
		if strings.HasPrefix(filepath.Base(b), "trash-") {
			return errors.New("injected")
		}
		return os.Rename(a, b)
	}
	if _, err := installSkill(dir, "demo", stage, true); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "demo")); err != nil {
		t.Fatal(err)
	}
	recoverSkillBackups(dir)
	if _, err := os.Stat(filepath.Join(dir, "demo")); !os.IsNotExist(err) {
		t.Fatal("a deleted skill came back")
	}

}

func TestSkillRecoverKeepsUncheckedCopy(t *testing.T) {
	t.Cleanup(func() { skillLstat = os.Lstat })
	dir := t.TempDir()
	only := filepath.Join(dir, skillWorkDir, "old-1", "other", "SKILL.md")
	put(t, only, "only copy")
	skillLstat = func(string) (os.FileInfo, error) { return nil, errors.New("injected") }
	recoverSkillBackups(dir)
	if get(t, only) != "only copy" {
		t.Fatal("the only copy is gone")
	}
}

// replaceSetup makes an installed skill and returns a function that stages a new
// version of it.
func replaceSetup(t *testing.T) (dir, skill string, stage func(string) string) {
	t.Helper()
	t.Cleanup(func() { skillRename = os.Rename })
	dir = t.TempDir()
	skill = filepath.Join(dir, "demo")
	put(t, filepath.Join(skill, "SKILL.md"), demoSkill)
	return dir, skill, func(content string) string {
		st, _, err := newSkillStage(dir, "upload-")
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(st, "SKILL.md"), content)
		return st
	}
}

// R8B-11: install and restore fail once, the next upload succeeds; a restart
// keeps that upload.
func TestSkillOldCopyDoesNotReturnAfterRetry(t *testing.T) {
	dir, skill, stage := replaceSetup(t)
	crossDevice(t, skill, func(a, b string) error {
		if b == skill {
			return errors.New("injected")
		}
		return os.Rename(a, b)
	})
	if _, err := installSkill(dir, "demo", stage("v2"), true); err == nil {
		t.Fatal("no error")
	}
	skillRename = os.Rename
	if _, err := installSkill(dir, "demo", stage("v3"), true); err != nil {
		t.Fatal(err)
	}
	recoverSkillBackups(dir)
	if got := get(t, filepath.Join(skill, "SKILL.md")); got != "v3" {
		t.Fatalf("after a restart the skill is %q", got)
	}
}

// R8B-11: stopped right after the new version is in place.
func TestSkillStoppedAfterInstallKeepsNewVersion(t *testing.T) {
	dir, skill, stage := replaceSetup(t)
	crossDevice(t, skill, func(a, b string) error {
		if strings.HasPrefix(filepath.Base(b), "trash-") {
			panic("stopped")
		}
		return os.Rename(a, b)
	})
	staged := stage("v2")
	func() {
		defer func() { _ = recover() }()
		_, _ = installSkill(dir, "demo", staged, true)
	}()
	recoverSkillBackups(dir)
	if got := get(t, filepath.Join(skill, "SKILL.md")); got != "v2" {
		t.Fatalf("the installed version was reverted: %q", got)
	}
}

// R8B-12: replacing one skill does not make a write to another one fail.
func TestSkillReplaceDoesNotBreakOtherWrites(t *testing.T) {
	dir, _, _ := replaceSetup(t)
	put(t, filepath.Join(dir, "other", "SKILL.md"), demoSkill)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			st, _, err := newSkillStage(dir, "upload-")
			if err != nil {
				continue
			}
			_ = os.WriteFile(filepath.Join(st, "SKILL.md"), []byte("x"), 0o644)
			_, _ = installSkill(dir, "demo", st, true)
		}
	}()
	defer func() { close(stop); <-done }()
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end); {
		if err := writeSkillFile(dir, "other", "SKILL.md", []byte("y"), false); err != nil {
			t.Fatal(err)
		}
	}
}
