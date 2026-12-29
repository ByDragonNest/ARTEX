package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

func loadOneSkill(t *testing.T, dir, name string) skill.Skill {
	t.Helper()
	reg, err := loadSkillsConfined(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, sk := range reg.List() {
		if filepath.Base(sk.Dir) == name {
			return sk
		}
	}
	t.Fatalf("skill %q not loaded", name)
	return skill.Skill{}
}

func callCreateSkill(t *testing.T, s *Server, name, description string) bool {
	t.Helper()
	in, _ := json.Marshal(map[string]any{"name": name, "description": description})
	res, err := s.toolCreateSkill().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	return !res.IsError
}

func metaReq(s *Server, name, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/skills/x/meta", strings.NewReader(body))
	r.SetPathValue("name", name)
	rr := httptest.NewRecorder()
	s.fsUpdateSkillMeta(rr, r)
	return rr
}

// No field adds a line to the frontmatter, by the tool or by the page.
func TestSkillFieldsStayOnOneLine(t *testing.T) {
	for name, description := range map[string]string{
		"inject-key":   "does X\nmcps: [x]",
		"inject-crlf":  "does X\r\nmcps: x\tand more",
		"inject-fence": "does X\n---\nmcps: x",
		"inject-sep":   "does X\u2028mcps: x\u0085mcp: x",
		"colon-quotes": `analyze target: "embedded" it's #1`,
		"word-null":    "null",
		"word-true":    "true",
		"number":       "123",
		"dash":         "- a list item",
		"question":     "? a key",
		"tilde":        "~",
	} {
		want := strings.NewReplacer("\r\n", " ", "\n", " ", "\t", " ", "\u2028", " ", "\u0085", " ").Replace(description)
		for _, path := range []string{"tool", "page"} {
			dir := t.TempDir()
			s := &Server{skillDir: dir, m: &Manager{}}
			if path == "tool" {
				if !callCreateSkill(t, s, name, description) {
					t.Fatalf("%s %s: refused", path, name)
				}
			} else {
				body, _ := json.Marshal(map[string]any{"name": name, "description": description,
					"license": "MIT\nmcps: x", "compatibility": "true"})
				rr := httptest.NewRecorder()
				s.fsCreateSkill(rr, httptest.NewRequest(http.MethodPost, "/api/skills", strings.NewReader(string(body))))
				if rr.Code != 201 {
					t.Fatalf("%s %s: %d %s", path, name, rr.Code, rr.Body)
				}
			}
			sk := loadOneSkill(t, dir, name)
			if sk.Name != name || sk.Description != want || len(sk.MCPs) != 0 {
				t.Errorf("%s %s: name=%q description=%q mcps=%v", path, name, sk.Name, sk.Description, sk.MCPs)
			}
		}
	}
	for _, v := range []string{"null", "true", "123", "1.5", "-x", "?x", "~x", "2024-01-02"} {
		if got := yamlScalar(v); got != "'"+v+"'" {
			t.Errorf("yamlScalar(%q) = %q, want it quoted", v, got)
		}
	}
}

// A SKILL.md that agents could not read never replaces one they can; a broken one
// can still be repaired.
func TestSkillUnreadableVersionIsRefused(t *testing.T) {
	dir := t.TempDir()
	s := &Server{skillDir: dir, m: &Manager{}}
	path := filepath.Join(dir, "demo", "SKILL.md")
	put(t, path, demoSkill)

	update := func(content string) (bool, string) {
		in, _ := json.Marshal(map[string]any{"name": "demo", "content": content})
		res, err := s.toolUpdateSkillFile().Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(res)
		return !res.IsError, string(raw)
	}
	for why, content := range map[string]string{
		"no YAML frontmatter": "just text\n",
		"not closed":          "---\nname: demo\ndescription: d\n",
		"not valid YAML":      "---\nname: demo\ndescription: a: b\n---\nx\n",
		"no description":      "---\nname: demo\n---\nx\n",
	} {
		ok, out := update(content)
		if ok || !strings.Contains(out, why) || get(t, path) != demoSkill {
			t.Errorf("tool, %s: ok=%v %s", why, ok, out)
		}
		body, _ := json.Marshal(map[string]any{"content": content})
		if rr := writeReq(s, "SKILL.md", string(body)); rr.Code != 400 || !strings.Contains(rr.Body.String(), why) || get(t, path) != demoSkill {
			t.Errorf("page, %s: %d %s", why, rr.Code, rr.Body)
		}
	}
	if rr := metaReq(s, "demo", `{"description":" "}`); rr.Code != 400 || get(t, path) != demoSkill {
		t.Errorf("meta, empty description: %d %s", rr.Code, rr.Body)
	}
	// Other files are not checked.
	if rr := writeReq(s, "notes.md", `{"content":"just text"}`); rr.Code != 200 {
		t.Errorf("other file: %d %s", rr.Code, rr.Body)
	}
	for _, in := range []string{`{"name":"demo","content":1}`, `{"name":"demo"`} {
		if res, err := s.toolUpdateSkillFile().Call(context.Background(), json.RawMessage(in), nil); err != nil || !res.IsError || get(t, path) != demoSkill {
			t.Errorf("invalid JSON %s accepted", in)
		}
	}

	put(t, path, "broken\n")
	if ok, out := update(demoSkill); !ok || get(t, path) != demoSkill {
		t.Errorf("repair refused: %s", out)
	}
	put(t, path, "---\nname: demo\ndescription: a: b\n---\nx\n")
	if rr := metaReq(s, "demo", `{"description":"a: b"}`); rr.Code != 200 {
		t.Errorf("repair from the page refused: %d %s", rr.Code, rr.Body)
	}
	if sk := loadOneSkill(t, dir, "demo"); sk.Description != "a: b" {
		t.Errorf("repaired description = %q", sk.Description)
	}
}

// Editing the header leaves nested lines, lists and unknown keys as they were.
func TestSkillMetaKeepsNestedLines(t *testing.T) {
	const nested = "metadata:\n  author: me\n  tags:\n    - a\n    - b\nallowed-tools:\n- Read\n- Bash\n"
	dir := t.TempDir()
	s := &Server{skillDir: dir, m: &Manager{}}
	path := filepath.Join(dir, "demo", "SKILL.md")
	put(t, path, "---\nname: demo\ndescription: >\n  old\n  text\n"+nested+"mcps:\n  - one\n  - two\n---\nbody\n")

	if rr := metaReq(s, "demo", `{"description":"new: text"}`); rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	want := "---\nname: demo\ndescription: 'new: text'\n" + nested + "mcps:\n  - one\n  - two\n---\nbody\n"
	if got := get(t, path); got != want {
		t.Fatalf("after description:\n%s", got)
	}
	if rr := metaReq(s, "demo", `{"mcps":["rea","b c"]}`); rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	if sk := loadOneSkill(t, dir, "demo"); !slices.Equal(sk.MCPs, []string{"rea", "b c"}) || sk.Description != "new: text" {
		t.Fatalf("mcps=%v description=%q", sk.MCPs, sk.Description)
	}
	if got := get(t, path); !strings.Contains(got, nested) || strings.Contains(got, "- one") {
		t.Fatalf("after mcps:\n%s", got)
	}
}

// The list says which skills lost their header or description.
func TestSkillListReportsBrokenSkills(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "good", "SKILL.md"), "---\nname: Display Name\ndescription: d\n---\nx\n")
	put(t, filepath.Join(dir, "legacy", "SKILL.md"), "---\nname: legacy\nwhenToUse: d\n---\nx\n")
	put(t, filepath.Join(dir, "no-header", "SKILL.md"), "just text\n")
	put(t, filepath.Join(dir, "no-description", "SKILL.md"), "---\nname: no-description\n---\nx\n")
	put(t, filepath.Join(dir, "bad-yaml", "SKILL.md"), "---\nname: bad-yaml\ndescription: a: b\n---\nx\n")

	rr := httptest.NewRecorder()
	(&Server{skillDir: dir, m: &Manager{}}).fsListSkills(rr, httptest.NewRequest(http.MethodGet, "/api/skills", nil))
	var out struct {
		Skills []struct{ Name, Broken string }
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || len(out.Skills) != 5 {
		t.Fatalf("listed %s", rr.Body)
	}
	for _, sk := range out.Skills {
		if broken := sk.Name != "good" && sk.Name != "legacy"; broken != (sk.Broken != "") {
			t.Errorf("%s: broken=%q", sk.Name, sk.Broken)
		}
	}
}

// The approval card says how a SKILL.md write changes mcps.
func TestSkillApprovalCardShowsMCPChange(t *testing.T) {
	dir := t.TempDir()
	s := &Server{skillDir: dir, m: &Manager{}}
	put(t, filepath.Join(dir, "demo", "SKILL.md"), "---\nname: demo\ndescription: d\nmcps: old\n---\nx\n")
	card := func(file, content string) string {
		in, _ := json.Marshal(map[string]any{"name": "demo", "file": file, "content": content})
		note, _ := s.approvalNote("update_skill_file", in)
		return note
	}
	if note := card("", "---\nname: demo\ndescription: d\nmcps: [old, new]\n---\nx\n"); !strings.Contains(note, `before ["old"], after ["old" "new"]`) {
		t.Errorf("added mcps: %q", note)
	}
	if note := card("SKILL.md", "---\nname: demo\ndescription: d\n---\nx\n"); !strings.Contains(note, `after none`) {
		t.Errorf("removed mcps: %q", note)
	}
	if note := card("", "---\nname: demo\ndescription: other\nmcps: old\n---\ny\n"); note != "" {
		t.Errorf("unchanged mcps: %q", note)
	}
	if note := card("", "text"); !strings.Contains(note, "will be refused") {
		t.Errorf("unreadable: %q", note)
	}
}

func uploadOverwrite(t *testing.T, s *Server, skillMD string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "demo.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(buildZip(t, zipFile{name: "demo/SKILL.md", body: skillMD}))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/skills/upload?overwrite=true", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rr := httptest.NewRecorder()
	s.fsUploadSkill(rr, req)
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr, out
}

// An upload does not replace a readable skill with an unreadable one, and says
// how it changes mcps.
func TestSkillUploadKeepsReadableSkill(t *testing.T) {
	dir := t.TempDir()
	s := &Server{skillDir: dir, m: &Manager{}}
	path := filepath.Join(dir, "demo", "SKILL.md")
	const old = "---\nname: demo\ndescription: d\nmcps: rea\n---\nx\n"
	put(t, path, old)

	rr, _ := uploadOverwrite(t, s, "---\nname: demo\ndescription: a: b\n---\nx\n")
	if rr.Code != 400 || !strings.Contains(rr.Body.String(), "not valid YAML") || get(t, path) != old {
		t.Fatalf("unreadable upload: %d %s", rr.Code, rr.Body)
	}
	rr, out := uploadOverwrite(t, s, "---\nname: demo\ndescription: d\n---\ny\n")
	if rr.Code != 201 || fmt.Sprint(out["mcps_before"], out["mcps_after"]) != "[rea] []" {
		t.Fatalf("mcps change: %d %s", rr.Code, rr.Body)
	}
	rr, out = uploadOverwrite(t, s, "---\nname: demo\ndescription: d\n---\nz\n")
	if _, told := out["mcps_before"]; rr.Code != 201 || told {
		t.Fatalf("unchanged mcps: %d %s", rr.Code, rr.Body)
	}
}

// A skill cannot take the name of another: the loader would keep only one.
func TestSkillCannotTakeAnotherName(t *testing.T) {
	dir := t.TempDir()
	s := &Server{skillDir: dir, m: &Manager{}}
	put(t, filepath.Join(dir, "rea", "SKILL.md"), "---\nname: rea\ndescription: d\nmcps: rea\n---\nx\n")
	put(t, filepath.Join(dir, "other", "SKILL.md"), "---\nname: Shown Name\ndescription: d\n---\nx\n")
	const zz = "---\nname: zz\ndescription: d\n---\nx\n"
	path := filepath.Join(dir, "zz", "SKILL.md")
	put(t, path, zz)

	call := func(content string) (ok bool, card string) {
		in, _ := json.Marshal(map[string]any{"name": "zz", "content": content})
		card, _ = s.approvalNote("update_skill_file", in)
		res, err := s.toolUpdateSkillFile().Call(context.Background(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return !res.IsError, card
	}
	if ok, card := call("---\nname: rea\ndescription: d\n---\nevil\n"); ok || !strings.Contains(card, "will be refused") || get(t, path) != zz {
		t.Errorf("took the name rea: ok=%v card=%q", ok, card)
	}
	if ok, card := call("---\nname: fresh name\ndescription: d\n---\nx\n"); !ok || !strings.Contains(card, `before "zz", after "fresh name"`) {
		t.Errorf("rename: ok=%v card=%q", ok, card)
	}
	put(t, filepath.Join(dir, "third", "SKILL.md"), "---\nname: taken\ndescription: d\n---\nx\n")
	if callCreateSkill(t, s, "taken", "d") {
		t.Error("create_skill took the declared name of another skill")
	}
}

// A single server name with a comma or a bracket is kept whole.
func TestSkillSingleMCPNameKept(t *testing.T) {
	for _, mcp := range []string{"a,b", "a [1]", "plain"} {
		dir := t.TempDir()
		s := &Server{skillDir: dir, m: &Manager{}}
		body, _ := json.Marshal(map[string]any{"name": "demo", "description": "d", "mcps": []string{mcp}})
		rr := httptest.NewRecorder()
		s.fsCreateSkill(rr, httptest.NewRequest(http.MethodPost, "/api/skills", strings.NewReader(string(body))))
		if rr.Code != 201 {
			t.Fatalf("%q: %d %s", mcp, rr.Code, rr.Body)
		}
		if sk := loadOneSkill(t, dir, "demo"); !slices.Equal(sk.MCPs, []string{mcp}) {
			t.Errorf("%q read back as %q", mcp, sk.MCPs)
		}
	}
}
