package enrich

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestMain(m *testing.M) {
	// The tests serve their targets on loopback, which the panel tools refuse.
	intercept.AllowLoopbackTargetsForTest(true)
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
