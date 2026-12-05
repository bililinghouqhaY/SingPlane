package service_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"singplane/server/internal/service"
)

func TestBoundedActiveClients(t *testing.T) {
	full := "[" + strings.Repeat("{},", 511) + "{}"
	var clients service.BoundedActiveClients
	if err := json.Unmarshal([]byte(full+"]"), &clients); err != nil || len(clients) != 512 {
		t.Fatal(len(clients), err)
	}
	// The 513th object is invalid. The limit must fire before decoding it.
	if err := clients.UnmarshalJSON([]byte(full + `,{"conn_count":"invalid"}]`)); err == nil || !strings.Contains(err.Error(), "512") || len(clients) != 512 {
		t.Fatal(len(clients), err)
	}
	for _, raw := range []string{`{}`, `[1]`, `[{},]`} {
		if err := json.Unmarshal([]byte(raw), &clients); err == nil {
			t.Fatal("accepted", raw)
		}
	}
	if err := json.Unmarshal([]byte("null"), &clients); err != nil || clients != nil {
		t.Fatal(clients, err)
	}
}

func activeTx(t *testing.T, d *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	return tx
}

func activeEventFixture(t *testing.T, d *sql.DB) {
	t.Helper()
	if err := service.EnsureSecurityDefenseSchema(context.Background(), d); err != nil {
		t.Fatal(err)
	}
}

func TestActiveClientsCrossNode(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	if err := service.EnsureActiveClientsSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	activeEventFixture(t, d)
	execSQL(t, d, `UPDATE endpoints SET relay_node_id=NULL WHERE id=1`)
	execSQL(t, d, `INSERT OR REPLACE INTO system_settings VALUES ('active_ip_limit','1'),('active_ip_window_minutes','999')`)
	execSQL(t, d, `INSERT INTO endpoints(name,protocol,physical_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port)
		VALUES('edge-b','vless',2,'edge-b','edge-b',443,'jp.test',443)`)
	const now = int64(1700000000)
	tx := activeTx(t, d)
	obs := service.ActiveClientObservation{TagSuffix: "edge-a", UID: "user-z", IPPrefix: "192.0.2.15/24", IPMasked: "192.0.2.15", IPHash: "ABCD", ConnCount: 2, SeenAt: now - 1}
	save := func(node int64, rows ...service.ActiveClientObservation) []service.Alert {
		t.Helper()
		alerts, err := service.SaveActiveClients(ctx, tx, node, rows, now)
		if err != nil {
			t.Fatal(err)
		}
		return alerts
	}
	if alerts := save(1, obs); len(alerts) != 0 {
		t.Fatal(alerts)
	}
	obs.TagSuffix = "edge-b"
	obs.IPPrefix = "::ffff:192.0.2.78/120"
	if alerts := save(2, obs); len(alerts) != 0 {
		t.Fatal("same network counted twice", alerts)
	}
	obs.IPPrefix = "198.51.100.89/24"
	alerts := save(2, obs)
	if len(alerts) != 1 || alerts[0].Key != "active-ip-share:1" {
		t.Fatal(alerts)
	}
	for _, want := range []string{"用户 #1", "2 个公网网段", "2 个节点"} {
		if !strings.Contains(alerts[0].Message, want) {
			t.Fatal(alerts)
		}
	}
	for _, private := range []string{"Alice", "192.0.2", "198.51.100", "user-z", "sub1", "ABCD"} {
		if strings.Contains(alerts[0].Message, private) {
			t.Fatal(alerts)
		}
	}
	obs.SeenAt++
	obs.ConnCount = 5
	save(2, obs)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT count(*) FROM security_events WHERE category='concurrent_ip_sharing' AND user_id=1") != 1 {
		t.Fatal("unexpected event count")
	}
	res, err := service.QueryActiveDevices(ctx, d, now)
	if err != nil || res.WindowMinutes != 120 || res.IPLimit != 2 || res.Summary.ActiveUsers != 1 || res.Summary.FlaggedUsers != 1 || res.Summary.TotalPrefixes != 2 {
		t.Fatal(res, err)
	}
	u := res.Users[0]
	if !u.Exceeded || u.ActiveNodes != 2 || u.ActivePrefixes != 2 || u.TotalConns != 9 || len(u.Sessions) != 3 || u.Sessions[0].IPMasked != "198.51.100.*" || u.Sessions[0].IPPrefix != "198.51.100.0/24" {
		t.Fatal(u)
	}
}

func TestActiveClientsValidationAndPruning(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	if err := service.EnsureActiveClientsSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	activeEventFixture(t, d)
	execSQL(t, d, `UPDATE endpoints SET relay_node_id=NULL WHERE id=1`)
	execSQL(t, d, "INSERT OR REPLACE INTO system_settings VALUES('active_ip_limit','2')")
	const now = int64(1700000000)
	tx := activeTx(t, d)
	base := service.ActiveClientObservation{TagSuffix: "edge-a", UID: "user-z", IPPrefix: "2001:db8:abcd:1234::5/64", IPMasked: "[2001:db8:abcd:1234::5]:443", IPHash: "invalid", ConnCount: 200000, SeenAt: math.MaxInt64}
	old := base
	old.ConnCount, old.SeenAt = 77, now
	past := base
	past.IPPrefix, past.ConnCount, past.SeenAt = "198.51.100.77/32", -1, math.MinInt64
	badPrefix, badTag, longTag, unknown := base, base, base, base
	badPrefix.IPPrefix = "192.0.2.6"
	badTag.TagSuffix = "\n"
	longTag.TagSuffix = strings.Repeat("界", 65)
	unknown.UID = "deleted"
	fresh := base
	fresh.IPPrefix, fresh.SeenAt = "192.0.2.76/25", now
	placeholder := base
	placeholder.IPPrefix, placeholder.ConnCount = "unknown", -1
	broad4, broad6 := base, base
	broad4.IPPrefix, broad6.IPPrefix = "10.0.0.0/7", "2000::/15"
	rows := []service.ActiveClientObservation{base, old, past, badPrefix, badTag, longTag, unknown, fresh, placeholder, broad4, broad6}
	alerts, err := service.SaveActiveClients(ctx, tx, 1, rows, now)
	if err != nil || len(alerts) != 1 {
		t.Fatal(alerts, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT count(*) FROM user_active_sessions") != 3 {
		t.Fatal("invalid rows stored")
	}
	if integer(t, d, `SELECT last_seen_at FROM user_active_sessions WHERE ip_prefix='2001:db8:abcd::/48' AND ip_masked LIKE '%::*' AND ip_hash='' AND tag_suffix='edge-a' AND conn_count=100000`) != now {
		t.Fatal("future timestamp or private fields")
	}
	if integer(t, d, `SELECT last_seen_at FROM user_active_sessions WHERE ip_prefix='unknown' AND ip_masked='unknown' AND conn_count=1`) != now {
		t.Fatal("past timestamp")
	}
	execSQL(t, d, `UPDATE user_active_sessions SET last_seen_at=? WHERE ip_prefix='unknown'`, now-86401)
	execSQL(t, d, `UPDATE user_active_sessions SET last_seen_at=? WHERE ip_prefix='192.0.2.0/24'`, now-86400)
	tx = activeTx(t, d)
	if err := service.PruneActiveSessions(ctx, tx, time.Unix(now, 0)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT count(*) FROM user_active_sessions") != 2 || integer(t, d, "SELECT min(last_seen_at) FROM user_active_sessions") != now-86400 {
		t.Fatal("24-hour retention boundary")
	}
	execSQL(t, d, "DROP TABLE user_active_sessions")
	if err := service.PruneActiveSessions(ctx, activeTx(t, d), time.Unix(now, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestTrafficSpikeHourly(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	now := time.Unix(1700000000, 0)
	hour := now.Truncate(time.Hour).Unix()
	const gib = int64(1 << 30)
	activeEventFixture(t, d)
	execSQL(t, d, `INSERT INTO endpoints(id,name,protocol,physical_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port)
		VALUES(2,'direct','vless',2,'direct','direct',443,'jp.test',443)`)
	execSQL(t, d, `INSERT INTO traffic_hourly VALUES(?,1,1,?,?),(?,1,2,?,?),(?,1,2,?,0)`, hour, 10*gib-1, 1, hour, 20*gib-2, 1, hour-3600, 100*gib)
	tx := activeTx(t, d)
	check := func(want bool) {
		t.Helper()
		alert, err := service.CheckHourlyTrafficSpike(ctx, tx, 1, now)
		if err != nil || (alert != nil) != want {
			t.Fatal(alert, err)
		}
		if want && alert.Key != fmt.Sprintf("traffic-spike:1:%d", hour) {
			t.Fatal(alert)
		}
	}
	check(false)
	if _, err := tx.Exec("UPDATE traffic_hourly SET down_bytes=down_bytes+1 WHERE endpoint_id=2 AND hour_ts=?", hour); err != nil {
		t.Fatal(err)
	}
	check(true)
	check(false)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT count(*) FROM security_events WHERE category='traffic_spike' AND user_id=1") != 1 {
		t.Fatal("hourly event count")
	}
	execSQL(t, d, "DROP TABLE security_events")
	tx = activeTx(t, d)
	if alert, err := service.CheckHourlyTrafficSpike(ctx, tx, 1, now); err == nil || alert != nil {
		t.Fatal("missing event storage must suppress alert and surface error", alert, err)
	}
	if _, err := tx.Exec("INSERT OR REPLACE INTO system_settings VALUES('hourly_traffic_spike_gb','0')"); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestActiveClientAssignmentsAndPolicy(t *testing.T) {
	d := fixture(t)
	ctx := t.Context()
	now := time.Unix(1700000000, 0)
	report := service.Report{ID: "active", ActiveClients: []service.ActiveClientObservation{
		{UID: "user-z", TagSuffix: "edge-a", IPPrefix: "192.0.2.0/28", SeenAt: now.Unix()},
		{UID: "user-z", TagSuffix: "edge-a", IPPrefix: "unknown", SeenAt: now.Unix()},
	}}
	report.Stats.TCPConns, report.Stats.UDPConns = math.MaxInt64, -1
	execSQL(t, d, `UPDATE endpoints SET relay_node_id=NULL WHERE id=1`)
	execSQL(t, d, `UPDATE system_settings SET value='false' WHERE key='sec_track_active_ips'`)
	billing := service.Billing{DB: d}
	if _, err := billing.Sync(ctx, "landing-atoken", report, now); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT count(*) FROM user_active_sessions") != 0 || integer(t, d, "SELECT count(*) FROM security_events") != 0 {
		t.Fatal("tracking disabled")
	}
	if integer(t, d, "SELECT last_tcp_conns FROM nodes WHERE id=1") != 10_000_000 || integer(t, d, "SELECT last_udp_conns FROM nodes WHERE id=1") != 0 {
		t.Fatal("unbounded connection counts")
	}
	execSQL(t, d, "UPDATE system_settings SET value='true' WHERE key='sec_track_active_ips'")
	execSQL(t, d, "UPDATE system_settings SET value='2' WHERE key='active_ip_limit'")
	report.ID = "enabled"
	if _, err := billing.Sync(ctx, "landing-atoken", report, now); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT count(*) FROM user_active_sessions") != 2 || integer(t, d, "SELECT count(*) FROM security_events") != 0 {
		t.Fatal("known network plus unknown triggered sharing")
	}
	out, err := service.QueryActiveDevices(ctx, d, now.Unix())
	if err != nil || len(out.Users) != 1 || out.Users[0].ActivePrefixes != 1 || out.Users[0].Exceeded {
		t.Fatal(out, err)
	}

	execSQL(t, d, `UPDATE endpoints SET relay_node_id=2 WHERE id=1`)
	for _, test := range []struct {
		update string
		node   int64
		suffix string
	}{
		{"", 2, "edge-a"}, {"", 1, "other"},
		{"UPDATE users SET tier='silver'", 1, "edge-a"},
		{"UPDATE users SET expire_at=1700000000", 1, "edge-a"},
		{"UPDATE users SET status='disabled'", 1, "edge-a"},
		{"UPDATE endpoints SET enabled=0", 1, "edge-a"},
		{"UPDATE nodes SET status='disabled' WHERE id=1", 1, "edge-a"},
		{"UPDATE nodes SET status='disabled' WHERE id=2", 1, "edge-a"},
	} {
		tx := activeTx(t, d)
		if _, err := tx.Exec("DELETE FROM user_active_sessions"); err != nil {
			t.Fatal(err)
		}
		if test.update != "" {
			if _, err := tx.Exec(test.update); err != nil {
				t.Fatal(err)
			}
		}
		obs := report.ActiveClients[0]
		obs.TagSuffix = test.suffix
		if _, err := service.SaveActiveClients(ctx, tx, test.node, []service.ActiveClientObservation{obs}, now.Unix()); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := tx.QueryRow("SELECT count(*) FROM user_active_sessions").Scan(&count); err != nil || count != 0 {
			t.Fatal(test, count, err)
		}
		tx.Rollback()
	}
}

func TestActiveClientsPerNodeRetention(t *testing.T) {
	d := fixture(t)
	now := int64(1700000000)
	execSQL(t, d, `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<2048)
		INSERT INTO user_active_sessions(user_id,node_id,tag_suffix,ip_prefix,ip_masked,last_seen_at)
		SELECT 1,1,'edge-a',printf('10.%d.%d.0/24',i/256,i%256),printf('10.%d.%d.*',i/256,i%256),?+i FROM n`, now-4096)
	execSQL(t, d, `INSERT INTO user_active_sessions(user_id,node_id,ip_prefix,ip_masked,last_seen_at) VALUES(1,2,'unknown','unknown',?)`, now-5000)
	tx := activeTx(t, d)
	_, err := service.SaveActiveClients(t.Context(), tx, 1, []service.ActiveClientObservation{{UID: "user-z", TagSuffix: "edge-a", IPPrefix: "192.0.2.99/32", SeenAt: now}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT count(*) FROM user_active_sessions WHERE node_id=1") != 2048 || integer(t, d, "SELECT min(last_seen_at) FROM user_active_sessions WHERE node_id=1") != now-4094 || integer(t, d, "SELECT count(*) FROM user_active_sessions WHERE node_id=2") != 1 {
		t.Fatal("incorrect per-node retention")
	}
}

func TestActiveClientsExcludesRelayAndPrivatePrefixes(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	if err := service.EnsureActiveClientsSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	activeEventFixture(t, d)
	execSQL(t, d, `UPDATE endpoints SET relay_node_id=NULL WHERE id=1`)
	execSQL(t, d, `INSERT OR REPLACE INTO system_settings VALUES ('active_ip_limit','2'),('active_ip_window_minutes','10')`)
	execSQL(t, d, `INSERT INTO endpoints(name,protocol,physical_node_id,relay_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port)
		VALUES('edge-a-relay','vless',1,2,'edge-a-relay','edge-b',444,'jp.test',444)`)
	const now = int64(1700000000)
	tx := activeTx(t, d)
	alerts, err := service.SaveActiveClients(ctx, tx, 1, []service.ActiveClientObservation{
		{TagSuffix: "edge-a", UID: "user-z", IPPrefix: "198.51.100.10/24", ConnCount: 5, SeenAt: now},
		{TagSuffix: "edge-a", UID: "user-z", IPPrefix: "10.0.0.1/24", ConnCount: 2, SeenAt: now},
		{TagSuffix: "edge-b", UID: "user-z", IPPrefix: "203.0.113.9/24", ConnCount: 9, SeenAt: now},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 0 {
		t.Fatalf("relay/private prefixes should not trigger sharing alert: %+v", alerts)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	out, err := service.QueryActiveDevices(ctx, d, now)
	if err != nil || len(out.Users) != 1 || out.Users[0].ActivePrefixes != 1 || out.Users[0].Exceeded {
		t.Fatalf("expected 1 public prefix without alert, got %+v err=%v", out, err)
	}
}
