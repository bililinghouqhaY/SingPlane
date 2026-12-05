package service_test

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"

	"singplane/server/internal/service"
)

func probeFixture(t *testing.T) *sql.DB {
	t.Helper()
	d := fixture(t)
	for range 2 {
		if err := service.EnsureProbeSchema(context.Background(), d); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func saveProbes(t *testing.T, d *sql.DB, nodeID int64, results []service.ProbeResult, now int64) {
	t.Helper()
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := service.SaveNodeProbes(context.Background(), tx, nodeID, results, now); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestSaveNodeProbes(t *testing.T) {
	d := probeFixture(t)
	results := []service.ProbeResult{
		{Service: "unknown", Status: "ok"}, {Service: "claude", Status: "unknown"},
		{Service: "google", Status: "ok", Region: " ja界" + strings.Repeat("p", 20), Detail: "\n测\t" + strings.Repeat("界", 161), LatencyMS: -2},
		{Service: "openai", Status: "blocked", CheckedAt: 80, LatencyMS: 31},
	}
	results = append(results, make([]service.ProbeResult, 12)...)
	results = append(results, service.ProbeResult{Service: "youtube", Status: "ok"})
	saveProbes(t, d, 1, results, 90)
	saveProbes(t, d, 1, []service.ProbeResult{
		{Service: "openai", Status: "restricted", CheckedAt: 81},
		{Service: "openai", Status: "error", CheckedAt: 79},
	}, 91)
	m, err := service.NodeProbesMap(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	p := m[1]["google"]
	if len(m) != 1 || len(m[1]) != 2 || p.Region != "JA"+strings.Repeat("P", 14) || p.CheckedAt != 90 ||
		p.LatencyMS != 0 || p.Detail != "测"+strings.Repeat("界", 159) || m[1]["openai"].Status != "restricted" {
		t.Fatal(m)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := service.SaveNodeProbes(context.Background(), tx, 2, results, 92); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT COUNT(*) FROM node_probe_results WHERE node_id=2") != 0 {
		t.Fatal("saved outside transaction")
	}
	execSQL(t, d, "DELETE FROM endpoints")
	execSQL(t, d, "DELETE FROM nodes WHERE id=1")
	if integer(t, d, "SELECT COUNT(*) FROM node_probe_results") != 0 {
		t.Fatal("orphaned probe result")
	}
}

func TestProbeMatrixAndRequests(t *testing.T) {
	d := probeFixture(t)
	ctx := context.Background()
	execSQL(t, d, "UPDATE nodes SET last_seen_at=1000,core_alive=1,region='JP'")
	execSQL(t, d, "UPDATE nodes SET sort_order=5,status='disabled' WHERE id=2")
	if err := service.RequestNodeProbe(ctx, d, 2, 999); err != nil {
		t.Fatal(err)
	}
	if err := service.RequestNodeProbe(ctx, d, 999, 1000); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	n, err := service.RequestAllProbes(ctx, d, 1100)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	states := []string{"ok", "restricted", "blocked", "error"}
	results := []service.ProbeResult{}
	for i, s := range states {
		results = append(results, service.ProbeResult{Service: service.ProbeServices[i], Status: s})
	}
	saveProbes(t, d, 1, results, 1101)
	m, err := service.GetProbeMatrix(ctx, d, 1110)
	if err != nil {
		t.Fatal(err)
	}
	if m.GeneratedAt != 1110 || !reflect.DeepEqual(m.Services, service.ProbeServices) || len(m.Nodes) != 2 {
		t.Fatal(m)
	}
	disabled, active := m.Nodes[0], m.Nodes[1]
	if disabled.NodeID != 2 || disabled.Online || disabled.ProbeRequestedAt != 999 || disabled.Probes == nil ||
		active.NodeID != 1 || !active.Online || active.ProbeRequestedAt != 1100 || len(active.Probes) != 4 || active.Region != "JP" {
		t.Fatal(m.Nodes)
	}
	for i, s := range m.Services {
		want := map[string]int{"ok": 0, "restricted": 0, "blocked": 0, "error": 0, "pending": 2}
		if i < len(states) {
			want[states[i]]++
			want["pending"]--
		}
		if !reflect.DeepEqual(m.Summary[s], want) {
			t.Fatal(s, m.Summary[s], want)
		}
	}
	if err := service.RequestNodeProbe(ctx, d, 1, 1101); err != nil {
		t.Fatal(err)
	}
	if got := integer(t, d, "SELECT probe_requested_at FROM nodes WHERE id=1"); got != 1102 {
		t.Fatalf("trigger in last check's second got %d, want 1102", got)
	}
}
