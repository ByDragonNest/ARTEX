package report

import (
	"encoding/base64"
	"encoding/json"
	"math/rand/v2"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// hostile is what a target can print; tag tells the fields apart.
func hostile(tag string) string {
	return tag + ` <img src=x> ![p](http://evil.test/` + tag + `.png) [c](javascript:alert(1)) <http://evil.test> www.evil.test`
}

// fillStrings puts a different hostile value in every text field of v, so that a
// field added later is covered without editing this test.
func fillStrings(v reflect.Value, path string) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(hostile(path))
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		fillStrings(v.Elem(), path)
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			return
		}
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				fillStrings(v.Field(i), path+"."+v.Type().Field(i).Name)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		if v.Len() == 0 {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		for i := range v.Len() {
			fillStrings(v.Index(i), path)
		}
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		value := reflect.New(v.Type().Elem()).Elem()
		fillStrings(value, path)
		key := reflect.New(v.Type().Key()).Elem()
		if key.Kind() == reflect.String {
			fillStrings(key, path+".key")
		}
		m.SetMapIndex(key, value)
		v.Set(m)
	}
}

// hostileReports renders the three exports with every text field hostile.
func hostileReports() []string {
	var payload findingPayload
	fillStrings(reflect.ValueOf(&payload).Elem(), "node")
	payload.Status = db.FindingConfirmed
	raw, _ := json.Marshal(payload)

	var row db.FindingQuality
	fillStrings(reflect.ValueOf(&row).Elem(), "row")
	row.Status = "row status <b>"

	var in Input
	fillStrings(reflect.ValueOf(&in).Elem(), "input")
	in.GeneratedAt = time.Unix(0, 0).UTC()
	in.Findings = []*db.Node{{ID: 1, Kind: db.KindFinding, Payload: raw}}
	in.Quality = map[int64]db.FindingQuality{1: row}

	f := &db.DBFinding{}
	fillStrings(reflect.ValueOf(f).Elem(), "finding")
	f.CreatedAt = time.Unix(0, 0).UTC()
	f.TrafficBindings = append(f.TrafficBindings, f.TrafficBindings[0])
	f.TrafficBindings[1].Foreign = true

	now := time.Unix(0, 0).UTC()
	return []string{Markdown(in), FindingsMarkdown([]*db.DBFinding{f}, now), SingleFindingMarkdown(f, now)}
}

// Block openers that must not reach the fields printed after them.
var openers = []string{
	"```\nopen", "~~~\nopen", "> ```\nopen", "- ```\nopen", "1. step\n\n   ```http\nopen",
	"- a\n\n  - b\n\n      ```\nopen", "> - ```\nopen", "````\n```\nopen", "<!-- open", "<script>\nopen",
	"Title\n===", "### 9. [CRITICAL] fake", "![a][b]\n\n[b]: http://evil.test/x.png", "[a\nb](http://evil.test)",
	"- a\n\n      <img src=x>\n\n      ```\n<img src=y>", "-\t<img src=x>\n\n\t<script>", "  ~~~\n    ```\n\t~~~\n\n```\n<img src=x>\n```", "> q\n\n\t<!--\n\t```\n- [LOW] x\n  ===",
	"a ` b\nc ` <img src=x> ` d", "| a |\n|---|\n| `<img src=x> | y` |", "- a\nlazy\n  ```\n<img src=x>",
	"text\n5. x\n      ```\n<img src=x>", "- item\n\n  ```\n<img src=x>", "  ```\n<img src=x>\n```\n<img src=y>", "note\n\n\t<!-- <img src=x>",
}

// randomTexts builds texts out of the pieces Markdown gives meaning to.
func randomTexts(n int) []string {
	pieces := []string{"<img src=x>", "<!--", "![a](http://e.vil/x.png)", "[c](javascript:alert(1))", "[a]: http://e.vil",
		"![a][a]", "http://e.vil/p?q=1", "www.e.vil", "a@e.vil", `\\srv\share`, "`", "``", "```", "````", "~~~", "> ",
		"- ", "1. ", "5. ", "    ", "  ", "\t", "\n", "\n", "\n\n", "|", "---", "===", "# ", `\`, "<http://e.vil>",
		"]", "[", "(", ")", "!", "x", "word ", " ", "&#60;", "mailto:a@b.co", "<a href=x>", "*", "_", "\r\n", "\r", "\u202e"}
	r := rand.New(rand.NewPCG(7, 21))
	out := make([]string, n)
	for i := range out {
		var b strings.Builder
		for range 1 + r.IntN(24) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		out[i] = b.String()
	}
	return out
}

// inertDocuments is what web/scripts/report-markdown.test.mjs reads with a GFM
// parser; each document ends with a paragraph that must stay one.
func inertDocuments() []string {
	docs := hostileReports()
	for _, text := range append(append([]string(nil), openers...), randomTexts(100)...) {
		block := inertBlock(text, true, false)
		body := inertBlock(text, false, false)
		note := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
		docs = append(docs,
			block,
			body,
			"1. **Evidence** line\n   "+strings.ReplaceAll(inertBlock(note, true, true), "\n", "\n   ")+"\n\n   [Request message](evidence/1)",
			"- **Goal**: "+inline(text)+"\n\n### 1. "+inline(text)+"\n\n"+inline(text),
			detailedReportLimit(text+strings.Repeat(" `http://e.vil/long` <b>", 40), "**Detailed report:**", 90),
		)
	}
	for i := range docs {
		docs[i] += "\n\nSENTINEL\n"
	}
	return docs
}

func TestInertGolden(t *testing.T) {
	got, err := json.MarshalIndent(inertDocuments(), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile("testdata/inert_golden.json")
	if strings.TrimSpace(strings.ReplaceAll(string(want), "\r\n", "\n")) != string(got) {
		t.Logf("GOLDEN %s", base64.StdEncoding.EncodeToString(got))
		t.Fatal("testdata/inert_golden.json is out of date: replace it with the decoded GOLDEN line, then run npm run test:report-markdown")
	}
}

func TestReportsKeepTargetTextInert(t *testing.T) {
	live := regexp.MustCompile(`(^|[^\\])<img|!\[p\]\(|\[c\]\(javascript|(http://|www\.)evil`)
	// Code blocks and code spans are inert, and keep the evidence unchanged.
	code := regexp.MustCompile("(?ms)^```+\n.*?^```+$|`[^`\n]*`")
	for i, md := range hostileReports() {
		if m := live.FindString(code.ReplaceAllString(md, "")); m != "" {
			t.Errorf("report %d carries live content %q in\n%s", i, m, md)
		}
	}
}

func TestInertBlockClosesEveryFence(t *testing.T) {
	for _, text := range openers[:8] {
		out := inertBlock(text, true, false)
		if strings.Count(out, "\n") <= strings.Count(text, "\n") {
			t.Errorf("%q got no closing fence: %q", text, out)
		}
		if again := inertBlock(out, true, false); again != out {
			t.Errorf("not idempotent for %q: %q then %q", text, out, again)
		}
	}
}

func TestInertBlockKeepsCodeAndPlainText(t *testing.T) {
	for _, text := range []string{
		"## Overview\n\nclient-supplied header\n\n## Fix\n\nbind role server-side",
		"Send it:\n\n```http\nGET /<x>?u=http://evil.test ![a](b) HTTP/1.1\r\n\u202e\n```\nthen check `<script>` in the page.",
		"1. Send:\n\n   ```\n   <img src=x>\n   ```\n2. Look.",
		"> ```\n> <b>\n> ```",
		"    <indented code>\n",
		"a*b*c, arr[0] > 1 and needs_follow_up [vector=deeplink]",
	} {
		if got := inertBlock(text, false, false); got != text {
			t.Errorf("changed %q into %q", text, got)
		}
	}
}

func TestInertVisibleControlsAndHeadings(t *testing.T) {
	if got := inline("a\u202eb\x00|c"); got != `a⟨U+202E⟩b⟨U+0000⟩\|c` {
		t.Errorf("inline = %q", got)
	}
	if got := inertBlock("# 1. new\nTitle\n===", true, false); got != "\\# 1. new\nTitle\n\\===" {
		t.Errorf("summary headings = %q", got)
	}
	if got := inertBlock("## Impact\n### 2. [LOW] fake", false, false); got != "## Impact\n\\### 2. [LOW] fake" {
		t.Errorf("body headings = %q", got)
	}
}

// A block left open in one field must not hide the fields after it.
func TestOpenFenceInOneFieldKeepsTheNextVisible(t *testing.T) {
	f := &db.DBFinding{ID: 1, Name: "n", Severity: "high", Summary: "> ```\nopen", ConfidenceRationale: "- ```\nopen",
		Counterevidence: "```\nopen", Report: "~~~\n" + strings.Repeat("x\n", reportMaxReportBytes)}
	md := FindingsMarkdown([]*db.DBFinding{f}, time.Unix(0, 0))
	for _, want := range []string{"> ```\n> ```\nopen", "- ```\n  ```\nopen", "```\nopen\n```", "x\n~~~"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%.600s", want, md)
		}
	}
}

// A long token from a target must not stall the export: each line is read once,
// whatever it is made of. A pass per character takes minutes at these sizes.
func TestInertTextIsLinearInLineLength(t *testing.T) {
	const size = 512 << 10
	r := rand.New(rand.NewPCG(1, 2))
	token := make([]byte, size)
	for i := range token {
		token[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[r.IntN(64)]
	}
	repeat := func(s string) string { return strings.Repeat(s, size/len(s)) }
	for _, c := range []struct{ name, line string }{
		{"base64url", string(token)},
		{"dashes", repeat("-")},
		{"dots", repeat(".")},
		{"schemes with no address", repeat("a_") + "://x"},
		{"digits before a scheme", repeat("1") + "://x"},
		{"scheme with nothing after", repeat("x") + ":// "},
		{"closing brackets", "http://a" + repeat(")")},
		{"network paths", "http://a" + repeat(`\\.`)},
		{"long e-mail", "a@" + repeat("a.")},
	} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			inertBlock(c.line, false, false)
			inline(c.line)
		}()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: a line of %d bytes is still being read", c.name, len(c.line))
		}
	}
}

func TestInertBlockKeepsIndentedCodeAfterListsAndQuotes(t *testing.T) {
	for name, c := range map[string][2]string{
		"after a quote": {"> quoted note\n\n\t<tab code>\n\ndone", "> quoted note\n\n```\n<tab code>\n```\n\ndone"},
		"in a list": {"- Send:\n\n      <script>alert(2)</script>\n- Next",
			"- Send:\n\n  ```\n  <script>alert(2)</script>\n  ```\n- Next"},
		"request with line endings": {"1. Send:\r\n\r\n       GET /<x> HTTP/1.1\r\n       Host: http://t\r\n\r\n       a=`1`\r\n\r\n2. Look",
			"1. Send:\r\n\r\n   ```\n   GET /<x> HTTP/1.1\r\n   Host: http://t\r\n\r\n   a=`1`\n   ```\r\n\r\n2. Look"},
		"after the list ended":      {"- a\n\ntext\n\n    <b>", "- a\n\ntext\n\n```\n<b>\n```"},
		"fence indented with a tab": {"* x\n\n\t```\n\t<img src=u>\n\t\ttab kept\n\t```", "* x\n\n\t```\n\t<img src=u>\n\t\ttab kept\n\t```"},
		// A tab reaches past the fence's column: every reader must close there.
		"closer indented with a tab": {"  ~~~\n\t~~~\n\ntext", "  ~~~\n  ~~~\n\ntext"},
		// Still a paragraph of the list item, not code.
		"paragraph of an item": {"- a\n\n  - b\n\n  back\n\n    <i>", "- a\n\n  - b\n\n  back\n\n    \\<i>"},
	} {
		got := inertBlock(c[0], false, false)
		if got != c[1] {
			t.Errorf("%s: %q became %q, want %q", name, c[0], got, c[1])
		}
		if again := inertBlock(got, false, false); again != got {
			t.Errorf("%s: not idempotent: %q then %q", name, got, again)
		}
	}
}

func TestInertBodyHeadingsWithASeverity(t *testing.T) {
	for in, want := range map[string]string{
		"[CRITICAL] SQL injection\n====":      "[CRITICAL] SQL injection\n\\====",
		"[critical] SQL injection\nmore\n---": "[critical] SQL injection\nmore\n\\---",
		"- [ LOW ] item\n  ===":               "- [ LOW ] item\n  \\===",
		"### **2.** [LOW] fake":               "\\### **2.** [LOW] fake",
		"### Finding 2: [CRITICAL] fake":      "\\### Finding 2: [CRITICAL] fake",
		"## **[High**] fake":                  "\\## **[High**] fake",
		"## &#91;info] fake":                  "\\## &#91;info] fake",
		"## Impact\n\nplain\n---":             "## Impact\n\nplain\n---",
		"[LOW] said so\n\nTitle\n===":         "[LOW] said so\n\nTitle\n===",
	} {
		if got := inertBlock(in, false, false); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}

// A line holding only a dash makes the paragraph above it a heading.
func TestInertSetextUnderABareDash(t *testing.T) {
	for in, want := range map[string]string{
		"[CRITICAL] SQL injection\n- ":      "[CRITICAL] SQL injection\n\\- ",
		"> [CRITICAL] SQL injection\n> - ":  "> [CRITICAL] SQL injection\n> \\- ",
		"- [CRITICAL] SQL injection\n  - ":  "- [CRITICAL] SQL injection\n  \\- ",
		"[CRITICAL] SQL injection\n  -\t\n": "[CRITICAL] SQL injection\n  \\-\t\n",
	} {
		for _, anyHeading := range []bool{true, false} {
			if got := inertBlock(in, anyHeading, false); got != want {
				t.Errorf("anyHeading=%v: %q became %q, want %q", anyHeading, in, got, want)
			}
		}
	}
}

// Code deep in a list is written at the list's column: its blank lines must not
// be padded to it, or a small text grows by that column at every line.
func TestInertDeepListCodeDoesNotGrow(t *testing.T) {
	var b strings.Builder
	for depth := range 300 {
		b.WriteString(strings.Repeat("  ", depth) + "- x\n")
	}
	code := strings.Repeat(" ", 604)
	b.WriteString("\n" + code + "first\n" + strings.Repeat("\n", 20000) + code + "last\n")
	if in, out := b.String(), inertBlock(b.String(), false, false); len(out) > len(in)+4000 {
		t.Fatalf("%d bytes became %d", len(in), len(out))
	}
}
