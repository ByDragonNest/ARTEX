package db

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The schema defaults Turbo to true for conversations (changing it would take a
// migration), so every INSERT must name the column. Only the Go and SQL sources
// of the program are read; test fixtures may rely on the default.
func TestConversationAndTaskInsertsNameTurbo(t *testing.T) {
	insert := regexp.MustCompile(`(?i)INSERT\s+INTO\s+(?:public\.)?(conversations|tasks)\b\s*(\([^)]*\))?`)
	column := regexp.MustCompile(`\bturbo\b`)
	found := map[string]int{}
	root := os.DirFS("..")
	err := fs.WalkDir(root, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name == "node_modules" || (name != "." && strings.HasPrefix(name, ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, "_test.go") || (!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
			return nil
		}
		src, err := fs.ReadFile(root, path)
		if err != nil {
			return err
		}
		for _, m := range insert.FindAllStringSubmatch(string(src), -1) {
			found[strings.ToLower(m[1])]++
			if !column.MatchString(m[2]) {
				t.Errorf("%s: %q does not name turbo", path, m[0])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Guards the pattern itself: a search that matches nothing would pass.
	if found["conversations"] < 2 || found["tasks"] < 1 {
		t.Fatalf("INSERT statements found: %v; the search no longer sees them", found)
	}
}
