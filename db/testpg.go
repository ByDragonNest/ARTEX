package db

import (
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/config"
)

// requirePGEnv set to 1 turns "the test database is missing or unreachable"
// from a skip into a failure (scripts/test-docker-inner.sh sets it).
const requirePGEnv = "ARTEX_TEST_REQUIRE_PG"

var testRequirePG bool

// SuffixTestDatabase isolates the database of one test package. Every package
// whose tests open PostgreSQL calls it from TestMain. During tests only
// ARTEX_PG_DSN counts:
//
//   - its database name gets the given suffix (artex -> artex_agent), so parallel
//     package processes do not contend on the same tables (the under-load
//     deadlock family, #80). Open creates the suffixed database automatically
//     (ensureDatabase) and builds its schema only on the first Open of the process;
//   - the ARTEX_PG_HOST family is removed and ARTEX_CONFIG points at a file that
//     does not exist, so without ARTEX_PG_DSN the PostgreSQL tests skip instead of
//     finding, and writing to, the database of a real install.
//
// It ends the test process when the suffix cannot be applied to a set DSN and,
// with ARTEX_TEST_REQUIRE_PG=1, when the database is unset or cannot be opened.
// Production code does not call it.
func SuffixTestDatabase(suffix string) {
	if err := setupTestDatabase(suffix); err != nil {
		log.Fatalf("test database: %v", err)
	}
}

func setupTestDatabase(suffix string) error {
	require := os.Getenv(requirePGEnv) == "1"
	// Not inherited: tests re-execute their own binary as a helper process, some
	// with a database that is unreachable on purpose.
	_ = os.Unsetenv(requirePGEnv)
	testRequirePG = testRequirePG || require
	if err := isolateTestDatabase(suffix); err != nil {
		return err
	}
	if !require {
		return nil
	}
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		return errors.New(requirePGEnv + "=1 but ARTEX_PG_DSN is not set")
	}
	// A full Open, not a ping: it also reports a failed schema or migration,
	// which many tests would otherwise turn into a skip.
	d, err := Open(dsn)
	if err != nil {
		return fmt.Errorf("%s=1: %w", requirePGEnv, err)
	}
	return d.Close()
}

// isolateTestDatabase leaves ARTEX_PG_DSN, suffixed, as the only database the
// process can resolve.
func isolateTestDatabase(suffix string) error {
	noConfig := filepath.Join(os.TempDir(), "artex-test-no-config", "config.json")
	var ignored []string
	for _, k := range []string{"ARTEX_PG_HOST", "ARTEX_PG_PORT", "ARTEX_PG_USER", "ARTEX_PG_PASSWORD", "ARTEX_PG_DBNAME", "ARTEX_PG_SSLMODE"} {
		if os.Getenv(k) != "" {
			ignored = append(ignored, k)
		}
		_ = os.Unsetenv(k)
	}
	// A helper process inherits the path its parent set: nothing to report.
	if v := os.Getenv("ARTEX_CONFIG"); v != "" && filepath.Base(filepath.Dir(v)) != "artex-test-no-config" {
		ignored = append(ignored, "ARTEX_CONFIG")
	}
	if err := os.Setenv("ARTEX_CONFIG", noConfig); err != nil {
		return err
	}
	if len(ignored) > 0 {
		log.Printf("test database: ignoring %s; tests use only ARTEX_PG_DSN", strings.Join(ignored, ", "))
	}

	v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if v == "" {
		return os.Unsetenv("ARTEX_PG_DSN")
	}
	u, err := url.Parse(v)
	// The url.Parse error quotes the whole DSN, password included: never print it.
	if err != nil || !slices.Contains([]string{"postgres", "postgresql"}, u.Scheme) || strings.Trim(u.Path, "/") == "" {
		return fmt.Errorf("ARTEX_PG_DSN must be a postgres:// URL with a database name, got %q", config.Redact(v))
	}
	// pgx lets these query parameters override the path, suffix included.
	if q := u.Query(); q.Has("dbname") || q.Has("database") {
		return errors.New("ARTEX_PG_DSN must name the database in the URL path, not in a dbname or database parameter")
	}
	u.Path = "/" + strings.TrimPrefix(u.Path, "/") + "_" + suffix
	suffixedTestDSN = u.String()
	return os.Setenv("ARTEX_PG_DSN", suffixedTestDSN)
}

// skipper is the part of testing.TB used by the PostgreSQL test helpers below.
// A local interface keeps the production package from importing "testing":
// *testing.T, *testing.B and the test-only wrappers all satisfy it.
type skipper interface {
	Helper()
	Skip(args ...any)
	Skipf(format string, args ...any)
}

// failRequiredPG stops the test instead of letting it skip when
// ARTEX_TEST_REQUIRE_PG=1 was set.
func failRequiredPG(t skipper, reason any) {
	t.Helper()
	if !testRequirePG {
		return
	}
	msg := fmt.Sprintf("postgres unavailable and %s=1 (%v)", requirePGEnv, reason)
	if f, ok := t.(interface{ Fatal(args ...any) }); ok {
		f.Fatal(msg)
	}
	panic(msg)
}

// SkipPGUnavailable skips the calling test with one uniform reason when err
// reports that the test database could not be configured or opened.
//
// Every PostgreSQL-dependent test uses this instead of spelling the skip text
// inline (the old variants differed by package: "no database config",
// "database unavailable", "postgres unavailable — skipping", ...). Call it
// with the err returned by DSN(), Open() or NewManager(). With
// ARTEX_TEST_REQUIRE_PG=1 it fails the test instead.
func SkipPGUnavailable(t skipper, err error) {
	t.Helper()
	if err != nil {
		failRequiredPG(t, err)
		t.Skipf("postgres unavailable (%v)", err)
	}
}

// SkipNoPG skips with the same uniform reason when a store is unexpectedly nil
// after a successful open (for example Manager.pg when only some backends are
// configured). It carries no error because there is none to report.
func SkipNoPG(t skipper) {
	t.Helper()
	failRequiredPG(t, "no store")
	t.Skip("postgres unavailable")
}
