package service_test

import (
	"context"
	"math"
	"testing"

	"singplane/server/internal/service"
)

func TestUptimeSamplesAndWindows(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()
	const now int64 = 20000*86400 + 4*3600 + 120
	hour := now - now%3600
	execSQL(t, d, "UPDATE nodes SET last_seen_at=?,core_alive=1", now-120)
	execSQL(t, d, "INSERT INTO nodes(code,name,node_token,status) VALUES('off','off','off','disabled')")
	execSQL(t, d, "INSERT INTO node_uptime_buckets VALUES(1,?,3,4)", now-96*86400)
	check := func(node, relay int64) service.Uptime {
		t.Helper()
		up, err := service.EndpointUptime(ctx, d, node, relay, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(up.Bars60h) != 60 || len(up.Bars30d) != 30 || up.Bars60h[0].TS != hour-59*3600 || up.Bars60h[59].TS != hour || up.Bars30d[29].TS != now-now%86400 || up.Bars30d[0].TS != now-now%86400-29*86400 {
			t.Fatalf("incorrect slots: %+v %+v", up.Bars60h[0], up.Bars30d[0])
		}
		return up
	}
	if up := check(1, 2); !up.Online || up.Uptime60h != 100 || up.Uptime30d != 100 || up.Bars60h[59].Status != "none" {
		t.Fatal(up)
	}
	sample := func(at int64) {
		t.Helper()
		if err := service.RecordNodeUptimeSample(ctx, d, at); err != nil {
			t.Fatal(err)
		}
	}
	sample(now)
	execSQL(t, d, "UPDATE nodes SET last_seen_at=? WHERE id=1", now)
	sample(now + 1) // The relay heartbeat is now 121 seconds old.
	if integer(t, d, "SELECT count(*) FROM node_uptime_buckets") != 2 {
		t.Fatal("pruning, active node filtering, or hour bucketing failed")
	}
	if up := check(1, 0); up.Bars60h[59].OK != 2 || up.Uptime60h != 100 {
		t.Fatal(up)
	}
	if up := check(1, 2); up.Bars60h[59].OK != 1 || up.Bars60h[59].Fail != 1 || up.Uptime30d != 50 || up.Bars30d[29].Status != "down" {
		t.Fatal(up)
	}
	execSQL(t, d, "UPDATE nodes SET last_error='fault' WHERE id=1")
	execSQL(t, d, "UPDATE nodes SET core_alive=0 WHERE id=2")
	sample(now + 2)
	execSQL(t, d, "INSERT INTO node_uptime_buckets VALUES(1,?,90,10),(2,?,99,1),(1,?,4,0),(1,?,1,1)", hour-3600, hour-3600, hour-7200, hour-61*3600)
	up := check(1, 2)
	if up.Online || up.Bars60h[58].Status != "degraded" || up.Bars60h[57].Status != "none" || math.Abs(up.Bars60h[58].Pct-89.1) > 1e-8 || math.Abs(up.Uptime60h-100*(89.1+2.0/3)/103) > 1e-8 || up.Bars30d[29].OK != 90 || up.Bars30d[29].Fail != 13 || up.Uptime30d >= up.Uptime60h {
		t.Fatal(up)
	}
	execSQL(t, d, "DELETE FROM node_uptime_buckets")
	if up := check(1, 2); up.Online || up.Uptime60h != 0 || up.Uptime30d != 0 {
		t.Fatal(up)
	}
}

func TestUptimeThresholdsAndCurrentHealth(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()
	const now int64 = 1440000000
	for i, c := range []struct {
		ok, fail int
		want     string
	}{{199, 1, "up"}, {95, 5, "minor"}, {80, 20, "degraded"}, {79, 21, "down"}, {0, 0, "none"}} {
		execSQL(t, d, "INSERT INTO node_uptime_buckets VALUES(1,?,?,?)", now-int64(i)*3600, c.ok, c.fail)
		up, err := service.EndpointUptime(ctx, d, 1, 0, now)
		if err != nil || up.Bars60h[59-i].Status != c.want {
			t.Fatal(c, err, up)
		}
	}
	for _, s := range []struct {
		seen, alive int64
		problem     string
		ok          bool
	}{{0, 1, "", false}, {now - 121, 1, "", false}, {now - 120, 1, "", true}, {now, 0, "", false}, {now, 1, "error", false}} {
		execSQL(t, d, "UPDATE nodes SET last_seen_at=?,core_alive=?,last_error=? WHERE id=1", s.seen, s.alive, s.problem)
		up, err := service.EndpointUptime(ctx, d, 1, 0, now)
		if err != nil || up.Online != s.ok {
			t.Fatal(s, up.Online, err)
		}
	}
}
