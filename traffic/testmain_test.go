package traffic

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestMain(m *testing.M) {
	// The tests serve their targets on loopback, which the panel tools refuse.
	intercept.AllowLoopbackTargetsForTest(true)
	os.Exit(m.Run())
}
