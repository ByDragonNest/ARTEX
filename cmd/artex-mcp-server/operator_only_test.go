package main

import (
	"os"
	"strings"
	"testing"
)

// Confirming a "fixed" retest is the operator's action in the panel: no command
// of this server reaches it.
func TestNoRetestDecisionCommand(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "/api/finding-retests") {
		t.Fatal("the MCP server must not decide retest proposals")
	}
	for _, tool := range newMCPServer(nil).tools {
		if strings.Contains(tool.Name, "decision") || strings.Contains(tool.Name, "confirm") {
			t.Fatal("unexpected command", tool.Name)
		}
	}
}
