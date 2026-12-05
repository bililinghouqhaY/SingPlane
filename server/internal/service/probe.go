package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"singplane/server/internal/db"
)

const ProbeSchemaSQL = `CREATE TABLE IF NOT EXISTS node_probe_results (
	node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	service TEXT NOT NULL, status TEXT NOT NULL, region TEXT NOT NULL DEFAULT '',
	latency_ms INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
	checked_at INTEGER NOT NULL, PRIMARY KEY(node_id, service)
) STRICT;`

func EnsureProbeSchema(ctx context.Context, d *sql.DB) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, ProbeSchemaSQL); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "ALTER TABLE nodes ADD COLUMN probe_requested_at INTEGER NOT NULL DEFAULT 0"); err != nil && !strings.Contains(err.Error(), "duplicate column name: probe_requested_at") {
		return err
	}
	return tx.Commit()
}

var ProbeServices = []string{"openai", "claude", "gemini", "netflix", "youtube", "google"}

type ProbeConfig struct {
	Enabled      bool  `json:"enabled"`
	IntervalSecs int64 `json:"interval_secs"`
	TimeoutSecs  int64 `json:"timeout_secs"`
}

func CurrentProbeConfig(ctx context.Context, q db.Querier) (*ProbeConfig, error) {
	cfg := &ProbeConfig{Enabled: true, IntervalSecs: 21600, TimeoutSecs: 6}
	rows, err := q.QueryContext(ctx, `SELECT key, value FROM system_settings
		WHERE key IN ('probe_enabled','probe_interval_minutes','probe_timeout_secs')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		switch k {
		case "probe_enabled":
			cfg.Enabled = v != "false"
		case "probe_interval_minutes":
			if mins, err := strconv.ParseInt(v, 10, 64); err == nil {
				mins = min(max(mins, 5), 1440)
				cfg.IntervalSecs = mins * 60
			}
		case "probe_timeout_secs":
			if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
				cfg.TimeoutSecs = min(max(secs, 2), 15)
			}
		}
	}
	return cfg, rows.Err()
}

type BoundedProbeResults []ProbeResult

func (b *BoundedProbeResults) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*b = nil
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return errors.New("probe_results must be a JSON array")
	}
	out := make([]ProbeResult, 0, 6)
	for dec.More() {
		if len(out) >= 16 {
			return errors.New("probe_results exceeds 16 items")
		}
		var item ProbeResult
		if err := dec.Decode(&item); err != nil {
			return err
		}
		out = append(out, item)
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	*b = out
	return nil
}

type ProbeResult struct {
	Service   string `json:"service"`
	Status    string `json:"status"`
	Region    string `json:"region"`
	LatencyMS int64  `json:"latency_ms"`
	Detail    string `json:"detail"`
	CheckedAt int64  `json:"checked_at"`
}

func cleanProbeText(s string, limit int, region bool) string {
	var clean strings.Builder
	for _, r := range s {
		if region {
			if r >= 'a' && r <= 'z' {
				r -= 'a' - 'A'
			}
			if r < 'A' || r > 'Z' {
				continue
			}
		} else if unicode.IsControl(r) {
			continue
		}
		clean.WriteRune(r)
		limit--
		if limit == 0 {
			break
		}
	}
	return clean.String()
}

func SaveNodeProbes(ctx context.Context, tx *sql.Tx, nodeID int64, results []ProbeResult, now int64) error {
	for _, p := range results[:min(len(results), 16)] {
		if !slices.Contains(ProbeServices, p.Service) {
			continue
		}
		switch p.Status {
		case "ok", "restricted", "blocked", "error":
		default:
			continue
		}
		if p.CheckedAt <= 0 {
			p.CheckedAt = now
		} else if p.CheckedAt > now+60 {
			p.CheckedAt = now
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO node_probe_results
			(node_id,service,status,region,latency_ms,detail,checked_at) VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(node_id,service) DO UPDATE SET status=excluded.status,region=excluded.region,
			latency_ms=excluded.latency_ms,detail=excluded.detail,checked_at=excluded.checked_at
			WHERE excluded.checked_at >= node_probe_results.checked_at`,
			nodeID, p.Service, p.Status, cleanProbeText(p.Region, 16, true), max(0, p.LatencyMS), cleanProbeText(p.Detail, 160, false), p.CheckedAt)
		if err != nil {
			return err
		}
	}
	return nil
}

func NodeProbesMap(ctx context.Context, q db.Querier) (map[int64]map[string]ProbeResult, error) {
	rows, err := q.QueryContext(ctx, "SELECT node_id, service, status, region, latency_ms, detail, checked_at FROM node_probe_results")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[int64]map[string]ProbeResult)
	for rows.Next() {
		var id int64
		var p ProbeResult
		if err := rows.Scan(&id, &p.Service, &p.Status, &p.Region, &p.LatencyMS, &p.Detail, &p.CheckedAt); err != nil {
			return nil, err
		}
		if result[id] == nil {
			result[id] = make(map[string]ProbeResult)
		}
		result[id][p.Service] = p
	}
	return result, rows.Err()
}

type NodeProbeMatrixItem struct {
	NodeID           int64                  `json:"node_id"`
	Code             string                 `json:"code"`
	Name             string                 `json:"name"`
	Region           string                 `json:"region"`
	Status           string                 `json:"status"`
	Online           bool                   `json:"online"`
	ProbeRequestedAt int64                  `json:"probe_requested_at"`
	Probes           map[string]ProbeResult `json:"probes"`
}

type ProbeMatrix struct {
	GeneratedAt int64                     `json:"generated_at"`
	Services    []string                  `json:"services"`
	Summary     map[string]map[string]int `json:"summary"`
	Nodes       []NodeProbeMatrixItem     `json:"nodes"`
}

func GetProbeMatrix(ctx context.Context, d *sql.DB, now int64) (ProbeMatrix, error) {
	matrix := ProbeMatrix{now, slices.Clone(ProbeServices), make(map[string]map[string]int), []NodeProbeMatrixItem{}}
	for _, service := range matrix.Services {
		matrix.Summary[service] = map[string]int{"ok": 0, "restricted": 0, "blocked": 0, "error": 0, "pending": 0}
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return matrix, err
	}
	defer tx.Rollback()
	probes, err := NodeProbesMap(ctx, tx)
	if err != nil {
		return matrix, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT n.id,n.code,n.name,n.region,n.status,(`+healthyNode+`),n.probe_requested_at
		FROM nodes n ORDER BY n.sort_order,n.id`, now)
	if err != nil {
		return matrix, err
	}
	defer rows.Close()
	for rows.Next() {
		var node NodeProbeMatrixItem
		if err := rows.Scan(&node.NodeID, &node.Code, &node.Name, &node.Region, &node.Status, &node.Online, &node.ProbeRequestedAt); err != nil {
			return matrix, err
		}
		node.Probes = probes[node.NodeID]
		if node.Probes == nil {
			node.Probes = make(map[string]ProbeResult)
		}
		for _, service := range matrix.Services {
			status := "pending"
			if p, ok := node.Probes[service]; ok {
				status = p.Status
			}
			matrix.Summary[service][status]++
		}
		matrix.Nodes = append(matrix.Nodes, node)
	}
	if err := rows.Err(); err != nil {
		return matrix, err
	}
	return matrix, tx.Commit()
}

// Make a request distinguishable from the last saved batch even when the
// trigger and check fall in the same second or the agent clock runs ahead.
const requestProbeSQL = `UPDATE nodes SET probe_requested_at=max(?,probe_requested_at,
	coalesce((SELECT CAST(max(checked_at)+1 AS INTEGER) FROM node_probe_results WHERE node_id=nodes.id),0))`

func RequestNodeProbe(ctx context.Context, d *sql.DB, nodeID int64, now int64) error {
	r, err := d.ExecContext(ctx, requestProbeSQL+" WHERE id=?", now, nodeID)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

func RequestAllProbes(ctx context.Context, d *sql.DB, now int64) (int64, error) {
	r, err := d.ExecContext(ctx, requestProbeSQL+" WHERE status='active'", now)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}
