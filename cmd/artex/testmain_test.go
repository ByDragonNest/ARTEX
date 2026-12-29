package main

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMain(m *testing.M) {
	// Own database per package (#80), and never the database of a real install.
	db.SuffixTestDatabase("cmd")
	os.Exit(m.Run())
}
