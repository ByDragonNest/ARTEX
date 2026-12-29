package db

import (
	"encoding/json"
	"testing"
	"time"
)

// The row stays locked between the read and the write: a change from the panel
// waits instead of being overwritten unseen.
func TestUpdateMCPLocksTheRow(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	id, err := d.SaveMCP(&MCPServer{Name: "lock_probe", Transport: "http", URL: "https://a.example", Env: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteMCP(id) }()
	done := make(chan error, 1)
	err = d.UpdateMCP(id, func(cur *MCPServer) (*MCPServer, error) {
		go func() {
			_, err := d.Exec(`UPDATE mcp_servers SET url='https://panel.example' WHERE id=$1`, id)
			done <- err
		}()
		select {
		case err := <-done:
			t.Error("another writer changed the locked row")
			done <- err
		case <-time.After(time.Second):
		}
		return cur, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, err := d.GetMCP(id); err != nil || got.URL != "https://panel.example" {
		t.Errorf("the waiting change was lost: %+v, %v", got, err)
	}
}
