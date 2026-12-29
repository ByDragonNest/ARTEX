package db

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/config"
)

// preserveTestDatabaseEnv restores what setupTestDatabase changes: the
// environment (through t.Setenv) and the package variables of the suite.
func preserveTestDatabaseEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"ARTEX_PG_DSN", "ARTEX_PG_HOST", "ARTEX_PG_PORT", "ARTEX_PG_USER", "ARTEX_PG_PASSWORD",
		"ARTEX_PG_DBNAME", "ARTEX_PG_SSLMODE", "ARTEX_CONFIG", requirePGEnv,
	} {
		t.Setenv(k, "")
	}
	dsn, require := suffixedTestDSN, testRequirePG
	t.Cleanup(func() { suffixedTestDSN, testRequirePG = dsn, require })
}

func TestSuffixTestDatabaseWithoutDSNIgnoresOtherSources(t *testing.T) {
	preserveTestDatabaseEnv(t)
	t.Setenv("ARTEX_PG_HOST", "real-database.internal")
	t.Setenv("ARTEX_PG_DBNAME", "artex")
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"database":{"dsn":"postgres://real-database.internal/artex"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfg)

	if err := setupTestDatabase("x"); err != nil {
		t.Fatal(err)
	}
	if dsn, source, err := DSN(); err == nil {
		t.Fatalf("a database is still configured: %s from %s", config.Redact(dsn), source)
	}
}

func TestSuffixTestDatabaseAppliesSuffix(t *testing.T) {
	preserveTestDatabaseEnv(t)
	t.Setenv("ARTEX_PG_DSN", "postgres://u:p@h:5432/artex?sslmode=disable")
	if err := setupTestDatabase("x"); err != nil {
		t.Fatal(err)
	}
	if got, want := os.Getenv("ARTEX_PG_DSN"), "postgres://u:p@h:5432/artex_x?sslmode=disable"; got != want {
		t.Fatalf("ARTEX_PG_DSN = %q, want %q", got, want)
	}
}

func TestSuffixTestDatabaseRejectsDSNItCannotSuffix(t *testing.T) {
	for name, dsn := range map[string]string{
		"no database":      "postgres://u:hunter2@h:5432",
		"empty path":       "postgres://u:hunter2@h:5432/?sslmode=disable",
		"keyword form":     "host=h user=u password=hunter2 dbname=artex",
		"dbname parameter": "postgres://u:hunter2@h/artex?dbname=artex",
		"database param":   "postgres://u:hunter2@h/artex?database=artex",
		"unparseable":      "postgres://u:hunter2@h/art\nex",
		"other scheme":     "mysql://u:hunter2@h/artex",
	} {
		t.Run(name, func(t *testing.T) {
			preserveTestDatabaseEnv(t)
			t.Setenv("ARTEX_PG_DSN", dsn)
			err := setupTestDatabase("x")
			if err == nil {
				t.Fatalf("accepted; ARTEX_PG_DSN is now %q", os.Getenv("ARTEX_PG_DSN"))
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("the error shows the password: %v", err)
			}
		})
	}
}

func TestSuffixTestDatabaseRequirePG(t *testing.T) {
	for name, dsn := range map[string]string{
		"unset":       "",
		"unreachable": "postgres://artex@127.0.0.1:1/none?sslmode=disable&connect_timeout=2",
	} {
		t.Run(name, func(t *testing.T) {
			preserveTestDatabaseEnv(t)
			t.Setenv(requirePGEnv, "1")
			t.Setenv("ARTEX_PG_DSN", dsn)
			if err := setupTestDatabase("x"); err == nil {
				t.Fatal("no error without a usable database")
			}
			if os.Getenv(requirePGEnv) != "" {
				t.Fatal(requirePGEnv + " is still set for child processes")
			}
		})
	}
}
