package db

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Older images must still open the database: the file only adds.
func TestForkSchemaOnlyAdds(t *testing.T) {
	sql := regexp.MustCompile(`(?m)--.*$`).ReplaceAllString(forkSchemaSQL, "")
	for _, stmt := range strings.Split(sql, ";") {
		stmt = strings.Join(strings.Fields(stmt), " ")
		switch {
		case stmt == "",
			strings.HasPrefix(stmt, "CREATE TABLE IF NOT EXISTS "),
			strings.HasPrefix(stmt, "CREATE INDEX IF NOT EXISTS "),
			strings.HasPrefix(stmt, "CREATE UNIQUE INDEX IF NOT EXISTS "):
		case strings.HasPrefix(stmt, "ALTER TABLE ") && strings.Contains(stmt, " ADD COLUMN IF NOT EXISTS "):
			if strings.Contains(stmt, "NOT NULL") && !strings.Contains(stmt, "DEFAULT") {
				t.Errorf("an older image could not insert: %s", stmt)
			}
		case strings.HasPrefix(stmt, "ALTER TABLE ") && strings.Contains(stmt, " SET DEFAULT "):
		default:
			t.Errorf("not an addition: %s", stmt)
		}
	}
}

func TestForkSchemaRunsTwice(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	d, err := Open(os.Getenv("ARTEX_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(forkSchemaSQL); err != nil {
		t.Fatal(err)
	}
}
