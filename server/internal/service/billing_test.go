package service_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
	"sync"
	"testing"
	"time"
)

func execSQL(t *testing.T, d *sql.DB, s string, args ...any) {
	t.Helper()
	if _, err := d.Exec(s, args...); err != nil {
		t.Fatal(err)
	}
}
func integer(t *testing.T, d *sql.DB, s string) int64 {
	t.Helper()
	var v int64
	if err := d.QueryRow(s).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}
func fixture(t *testing.T) *sql.DB {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "test.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	execSQL(t, d, `INSERT INTO nodes(id,code,name,node_token,traffic_quota_bytes,overhead_factor) VALUES(1,'landing-a','Landing A','landing-atoken',0,1.2),(2,'edge-a','Relay A','edge-atoken',200,1.1)`)
	execSQL(t, d, `INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password,tier,traffic_limit_bytes) VALUES(1,'user-z','Alice','sub1','11111111-1111-4111-8111-111111111111','secret1','gold',200)`)
	execSQL(t, d, `INSERT INTO endpoints(id,name,protocol,physical_node_id,relay_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,tls_sni,reality_public_key,reality_private_key,reality_short_id,reality_handshake_server,rate_multiplier)
 VALUES(1,'Japan relay','vless',1,2,'v-relay','edge-a',53710,'relay.example',59425,'cdn.example','public','private','a1b2','cdn.example',2)`)
	return d
}
func TestDualLedgerDedupQuotaAndKick(t *testing.T) {
	d := fixture(t)
	b := service.Billing{DB: d}
	ctx := context.Background()
	now := time.Now()
	report := service.Report{ID: "first", Traffic: []service.Traffic{{UID: "user-z", TagSuffix: "edge-a", Up: 30, Down: 50}}}
	first, err := b.Sync(ctx, "landing-atoken", report, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.State.Inbounds) != 1 {
		t.Fatal("missing eligible user")
	}
	if integer(t, d, "SELECT alert_80_sent FROM users") != 1 {
		t.Fatal("missing user warning")
	}
	report.Hash = first.Hash
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := b.Sync(ctx, "landing-atoken", report, now)
			if e != nil || v.State != nil || v.NeedSync {
				t.Errorf("replay: %+v %v", v, e)
			}
		}()
	}
	wg.Wait()
	for q, want := range map[string]int64{"SELECT upload_bytes FROM users": 60, "SELECT download_bytes FROM users": 100, "SELECT traffic_used_bytes FROM nodes WHERE code='landing-a'": 96, "SELECT traffic_used_bytes FROM nodes WHERE code='edge-a'": 88, "SELECT up_bytes+down_bytes FROM traffic_hourly": 80, "SELECT count(*) FROM agent_reports": 1} {
		if got := integer(t, d, q); got != want {
			t.Fatalf("%s: %d want %d", q, got, want)
		}
	}
	report.ID = "second"
	report.Traffic[0].Down = 0
	report.Traffic[0].Up = 20
	second, err := b.Sync(ctx, "landing-atoken", report, now)
	if err != nil {
		t.Fatal(err)
	}
	if first.Hash == second.Hash || !second.NeedSync || len(second.State.Inbounds) != 0 || integer(t, d, "SELECT count(*) FROM users WHERE status='exceeded' AND alert_100_sent=1") != 1 {
		t.Fatal("exceeded user retained")
	}
	execSQL(t, d, "UPDATE users SET status='active', traffic_limit_bytes=0 WHERE id=1")
	report.ID = "tail"
	report.Traffic[0].Up = 79
	if _, err = b.Sync(ctx, "landing-atoken", report, now); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT traffic_used_bytes FROM nodes WHERE code='edge-a' AND status='paused_quota' AND alert_80_sent=1 AND alert_98_sent=1") != 197 {
		t.Fatal("relay pause")
	}
	if _, err = b.Sync(ctx, "edge-atoken", report, now); !errors.Is(err, service.ErrReport) {
		t.Fatal("cross-node replay accepted", err)
	}
	report.ID = "invalid"
	report.Traffic = append(report.Traffic, service.Traffic{UID: "user-z", TagSuffix: "edge-a", Up: -1})
	if _, err = b.Sync(ctx, "landing-atoken", report, now); !errors.Is(err, service.ErrReport) {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT count(*) FROM agent_reports WHERE report_id='invalid'") != 0 || integer(t, d, "SELECT traffic_used_bytes FROM nodes WHERE code='edge-a'") != 197 {
		t.Fatal("partial transaction committed")
	}
}
func TestMonthlyMaintenance(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()
	before := time.Date(2024, 2, 27, 1, 0, 0, 0, time.UTC)
	after := time.Date(2024, 2, 29, 12, 0, 0, 0, time.UTC)
	execSQL(t, d, "UPDATE system_settings SET value=? WHERE key='_last_maintenance'", before.Unix())
	execSQL(t, d, "UPDATE users SET created_at=?, reset_day=31,status='exceeded',upload_bytes=200,alert_100_sent=1", before.Unix())
	execSQL(t, d, "UPDATE nodes SET created_at=?, billing_reset_day=31,status='paused_quota',traffic_used_bytes=200", before.Unix())
	execSQL(t, d, "INSERT INTO agent_reports VALUES('old',1,?)", before.AddDate(0, 0, -8).Unix())
	execSQL(t, d, "INSERT INTO traffic_hourly VALUES(?,1,1,0,0),(?,1,1,0,0)", after.Add(-90*24*time.Hour).Unix()-3600, after.Add(-90*24*time.Hour).Unix())
	if err := service.Maintenance(ctx, d, after); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT count(*) FROM users WHERE status='active' AND upload_bytes=0 AND alert_100_sent=0") != 1 || integer(t, d, "SELECT count(*) FROM nodes WHERE status='active' AND traffic_used_bytes=0") != 2 || integer(t, d, "SELECT count(*) FROM agent_reports") != 0 {
		t.Fatal("month-end maintenance failed")
	}
	if integer(t, d, "SELECT count(*) FROM traffic_hourly") != 1 || integer(t, d, "SELECT hour_ts FROM traffic_hourly") != after.Add(-90*24*time.Hour).Unix() {
		t.Fatal("90-day retention boundary")
	}
	execSQL(t, d, "UPDATE users SET upload_bytes=1,expire_at=?", after.Unix())
	if err := service.Maintenance(ctx, d, after.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT upload_bytes FROM users WHERE status='expired'") != 1 {
		t.Fatal("reset twice")
	}
	// Separate traffic_reset_day overrides billing_reset_day; 0 inherits billing_reset_day.
	mar31 := time.Date(2024, 3, 31, 12, 0, 0, 0, time.UTC)
	apr01 := time.Date(2024, 4, 1, 12, 0, 0, 0, time.UTC)
	execSQL(t, d, "UPDATE system_settings SET value=? WHERE key='_last_maintenance'", mar31.Unix())
	execSQL(t, d, "UPDATE nodes SET created_at=?, billing_reset_day=15, traffic_reset_day=1, traffic_used_bytes=500, status='paused_quota' WHERE code='landing-a'", mar31.Unix())
	execSQL(t, d, "UPDATE nodes SET created_at=?, billing_reset_day=15, traffic_reset_day=0, traffic_used_bytes=600, status='paused_quota' WHERE code='edge-a'", mar31.Unix())
	if err := service.Maintenance(ctx, d, apr01); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT traffic_used_bytes FROM nodes WHERE code='landing-a' AND status='active'") != 0 {
		t.Fatal("custom traffic_reset_day did not reset on day 1")
	}
	if integer(t, d, "SELECT traffic_used_bytes FROM nodes WHERE code='edge-a' AND status='paused_quota'") != 600 {
		t.Fatal("inherited billing_reset_day=15 reset prematurely on day 1")
	}
}

func TestOrphanTrafficDoesNotBlockRevocation(t *testing.T) {
	for _, table := range []string{"users", "endpoints"} {
		t.Run(table, func(t *testing.T) {
			d := fixture(t)
			b := service.Billing{DB: d}
			ctx := context.Background()
			now := time.Now()
			first, err := b.Sync(ctx, "landing-atoken", service.Report{ID: "before"}, now)
			if err != nil || first.State == nil || len(first.State.Inbounds) != 1 {
				t.Fatal(first, err)
			}
			execSQL(t, d, "DELETE FROM "+table+" WHERE id=1")
			req := service.Report{ID: "tail", Hash: first.Hash, Traffic: []service.Traffic{{UID: "user-z", TagSuffix: "edge-a", Up: 12}, {}}}
			got, err := b.Sync(ctx, "landing-atoken", req, now)
			if err != nil || !got.OK || !got.NeedSync || got.State == nil || len(got.State.Inbounds) != 0 || integer(t, d, "SELECT count(*) FROM agent_reports WHERE report_id='tail'") != 1 {
				t.Fatal(got, err)
			}
			req.Traffic = make([]service.Traffic, 2001)
			if _, err = b.Sync(ctx, "landing-atoken", req, now); !errors.Is(err, service.ErrReport) {
				t.Fatal(err)
			}
			execSQL(t, d, "UPDATE nodes SET status='disabled' WHERE id=1")
			got, err = b.Sync(ctx, "landing-atoken", service.Report{ID: "disabled", Hash: first.Hash}, now)
			if err != nil || got.State == nil || got.State.Inbounds == nil || len(got.State.Inbounds) != 0 || got.Hash == first.Hash {
				t.Fatal(got, err)
			}
			execSQL(t, d, "UPDATE nodes SET status='paused_quota' WHERE id=1")
			got, err = b.Sync(ctx, "landing-atoken", service.Report{ID: "paused"}, now)
			if err != nil || got.State == nil || len(got.State.Inbounds) != 0 {
				t.Fatal(got, err)
			}
		})
	}
}

func TestSyncReceiptLookupAndUnauthorizedCharges(t *testing.T) {
	d := fixture(t)
	b := service.Billing{DB: d}
	ctx := context.Background()
	now := time.Now()
	report := service.Report{ID: "baseline"}
	if result, err := b.Sync(ctx, "landing-atoken", report, now); err != nil || result.ReportAcknowledged != nil {
		t.Fatal(result, err)
	}
	for i, test := range []struct {
		node, lookup string
		want         bool
	}{
		{"landing-atoken", "baseline", true}, {"landing-atoken", "absent", false}, {"edge-atoken", "baseline", false},
	} {
		result, err := b.Sync(ctx, test.node, service.Report{ID: fmt.Sprint(i), LookupReportID: test.lookup}, now)
		if err != nil || result.ReportAcknowledged == nil || *result.ReportAcknowledged != test.want {
			t.Fatal(test, result, err)
		}
	}
	traffic := []service.Traffic{{UID: "user-z", TagSuffix: "edge-a", Up: 1, Down: 2}}
	assertSkipped := func(node, id string) {
		t.Helper()
		if _, err := b.Sync(ctx, node, service.Report{ID: id, Traffic: traffic}, now); err != nil {
			t.Fatal(err)
		}
		for _, query := range []string{"SELECT sum(upload_bytes+download_bytes) FROM users", "SELECT sum(traffic_used_bytes) FROM nodes", "SELECT count(*) FROM traffic_hourly"} {
			if integer(t, d, query) != 0 {
				t.Fatal("unauthorized charge", id)
			}
		}
	}
	assertSkipped("edge-atoken", "wrong-owner")
	execSQL(t, d, "UPDATE endpoints SET allow_gold=0")
	assertSkipped("landing-atoken", "wrong-tier")
	execSQL(t, d, "UPDATE endpoints SET allow_gold=1")
	execSQL(t, d, "UPDATE users SET status='disabled'")
	assertSkipped("landing-atoken", "disabled-member")
	execSQL(t, d, "UPDATE users SET status='active',expire_at=?", now.Unix())
	assertSkipped("landing-atoken", "expired-member")
}

func TestAssignedBatchIsIndependentOfThresholdOrder(t *testing.T) {
	d := fixture(t)
	addHy2(t, d)
	input := service.Report{ID: "cross-threshold", Traffic: []service.Traffic{
		{UID: "user-z", TagSuffix: "edge-a", Up: 100},
		{UID: "user-z", TagSuffix: "direct", Up: 10},
	}}
	if _, err := (service.Billing{DB: d}).Sync(context.Background(), "landing-atoken", input, time.Now()); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT upload_bytes FROM users") != 210 || integer(t, d, "SELECT count(*) FROM traffic_hourly") != 2 {
		t.Fatal("partial legitimate batch")
	}
}
