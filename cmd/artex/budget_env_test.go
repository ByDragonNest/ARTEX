package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A normal start refuses a budget it cannot read, before opening the database.
func TestStartRefusesAnInvalidBudget(t *testing.T) {
	if dir := os.Getenv("ARTEX_TEST_BUDGET_DATA"); dir != "" {
		os.Args = []string{"artex", "-data", dir, "-proxy", "", "-addr", "127.0.0.1:0"}
		os.Exit(run())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStartRefusesAnInvalidBudget$")
	// The DSN points nowhere: without the check the child fails later, on it.
	cmd.Env = append(os.Environ(), "ARTEX_TEST_BUDGET_DATA="+t.TempDir(),
		"ARTEX_TASK_BUDGET_TOKENS=3.000.000", "ARTEX_PG_DSN=postgres://x:x@127.0.0.1:1/x?sslmode=disable")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "ARTEX_TASK_BUDGET_TOKENS=3.000.000 is not valid") {
		t.Fatalf("err=%v output:\n%s", err, out)
	}
	if strings.Contains(string(out), "127.0.0.1:1:") {
		t.Fatalf("the start went on to the database:\n%s", out)
	}
}
