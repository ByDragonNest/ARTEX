//go:build unix

package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// R8B-7: an edit replaces the file but not its owner.
func TestSkillWriteKeepsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give a file to another user")
	}
	s := &Server{skillDir: t.TempDir()}
	md := filepath.Join(s.skillDir, "demo", "SKILL.md")
	put(t, md, demoSkill)
	if err := os.Chown(md, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	edited := demoSkill + "\nedited\n"
	body, err := json.Marshal(map[string]string{"content": edited})
	if err != nil {
		t.Fatal(err)
	}
	if rr := writeReq(s, "SKILL.md", string(body)); rr.Code != 200 {
		t.Fatal(rr.Code, rr.Body)
	}
	fi, err := os.Stat(md)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != 1000 || st.Gid != 1000 || get(t, md) != edited {
		t.Fatalf("owner %d:%d, content %q", st.Uid, st.Gid, get(t, md))
	}
}
