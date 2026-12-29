package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrMCPNotFound reports an MCP server id with no row.
var ErrMCPNotFound = errors.New("no MCP server with that id")

const mcpRowQuery = `SELECT id,name,transport,COALESCE(command,''),args,env,COALESCE(url,''),enabled,insecure,COALESCE(timeout_seconds,120) FROM mcp_servers WHERE id=$1`

func scanMCPRow(row *sql.Row) (*MCPServer, error) {
	var m MCPServer
	var args, env []byte
	err := row.Scan(&m.ID, &m.Name, &m.Transport, &m.Command, &args, &env, &m.URL, &m.Enabled, &m.Insecure, &m.TimeoutSeconds)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMCPNotFound
	}
	if err != nil {
		return nil, err
	}
	plain, err := openSecret(colMCPEnv, string(env))
	if err != nil {
		return nil, err
	}
	m.Args, m.Env = json.RawMessage(args), json.RawMessage(plain)
	return &m, nil
}

// GetMCP returns one MCP server, without its cached tools.
func (d *DB) GetMCP(id int64) (*MCPServer, error) {
	return scanMCPRow(d.QueryRow(mcpRowQuery, id))
}

// UpdateMCP reads one MCP server, lets change build the new row from it and
// writes it, in one transaction with the row locked. An error from change
// writes nothing; a row that is not there is ErrMCPNotFound.
func (d *DB) UpdateMCP(id int64, change func(cur *MCPServer) (*MCPServer, error)) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cur, err := scanMCPRow(tx.QueryRow(mcpRowQuery+` FOR UPDATE`, id))
	if err != nil {
		return err
	}
	m, err := change(cur)
	if err != nil {
		return err
	}
	env, err := sealSecret(colMCPEnv, string(m.Env))
	if err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE mcp_servers SET name=$1,transport=$2,command=NULLIF($3,''),args=$4,env=$5,url=NULLIF($6,''),enabled=$7,insecure=$8,timeout_seconds=$9 WHERE id=$10`,
		m.Name, m.Transport, m.Command, string(m.Args), env, m.URL, m.Enabled, m.Insecure, m.TimeoutSeconds, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return fmt.Errorf("%w: nothing was written", ErrMCPNotFound)
	}
	return tx.Commit()
}
