package service_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"singplane/server/internal/service"
)

func defenseDB(t *testing.T) *sql.DB {
	t.Helper()
	d := fixture(t)
	if err := service.EnsureSecurityDefenseSchema(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	execSQL(t, d, "UPDATE system_settings SET value='10' WHERE key='token_bruteforce_threshold'")
	return d
}

func defenseRecord(t *testing.T, g *service.SecurityGuard, ev service.SecurityEventInput, now time.Time) {
	t.Helper()
	if err := g.RecordEvent(context.Background(), ev, now); err != nil {
		t.Fatal(err)
	}
}

func requireDefenseBan(t *testing.T, g *service.SecurityGuard, ip string, now time.Time, want bool, seconds int64) {
	t.Helper()
	got, retry := g.IsBanned(context.Background(), ip, now)
	if got != want || retry != seconds {
		t.Fatalf("%s: banned=%t retry=%d, want %t/%d", ip, got, retry, want, seconds)
	}
}

func TestTokenBruteforceProgressionAndAlertPrivacy(t *testing.T) {
	ctx := context.Background()
	d := defenseDB(t)
	execSQL(t, d, `UPDATE system_settings SET value=CASE key WHEN 'tg_enabled' THEN 'true' WHEN 'tg_bot_token' THEN '123:test' ELSE '1' END
	WHERE key IN ('tg_enabled','tg_bot_token','tg_chat_id')`)
	alerts := make(chan string, 8)
	n := &service.Notifier{DB: d, Client: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		alerts <- r.FormValue("text")
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	})}}
	g := service.NewSecurityGuard(d, n)
	now := time.Now()
	ev := service.SecurityEventInput{Category: service.SecCatTokenBruteforce, ClientIP: "203.0.113.91", Path: "/sub/secret-link", Severity: "high", UserID: 1, NodeID: 1}
	for range 9 {
		defenseRecord(t, g, ev, now)
	}
	requireDefenseBan(t, g, ev.ClientIP, now, false, 0)
	defenseRecord(t, g, ev, now)
	requireDefenseBan(t, g, ev.ClientIP, now, true, 1800)
	requireDefenseBan(t, g, "203.0.113.92", now, false, 0)
	defenseRecord(t, g, ev, now)
	out, err := service.QuerySecurityOverview(ctx, d, 24, ev.Category, "high")
	if err != nil {
		t.Fatal(err)
	}
	if out.Summary.TotalEvents != 11 || out.Summary.HighEvents != 11 || out.Summary.ActiveBans != 1 || out.Summary.TokenBruteforceEvents != 11 || len(out.ByCategory) != 1 ||
		len(out.Events) != 11 || out.Events[1].ActionTaken != "auto_banned" || out.Events[1].Username != "Alice" || out.Events[1].NodeCode != "landing-a" || len(out.Bans) != 1 || out.Bans[0].HitCount != 1 {
		t.Fatalf("invalid overview: %+v", out)
	}
	var key, hash string
	if err = d.QueryRow("SELECT value FROM system_settings WHERE key='_sub_audit_key'").Scan(&key); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow("SELECT ip_hash FROM ip_bans").Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash != service.HashClientIP(key, ev.ClientIP) {
		t.Fatal("unexpected ban hash")
	}
	body, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	leaks := []string{ev.ClientIP, "secret-link", "ip_hash", key, hash}
	for _, secret := range leaks {
		if strings.Contains(string(body), secret) {
			t.Fatal("private data in overview")
		}
	}
	select {
	case msg := <-alerts:
		if !strings.Contains(msg, "203.0.113.*") {
			t.Fatal(msg)
		}
		for _, secret := range leaks {
			if strings.Contains(msg, secret) {
				t.Fatal("private data in alert")
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing ban alert")
	}
	for _, minutes := range []int64{60, 120, 240, 480, 960, 1440, 1440} {
		var end int64
		if err = d.QueryRow("SELECT expires_at FROM ip_bans").Scan(&end); err != nil {
			t.Fatal(err)
		}
		now = time.Unix(end, 0)
		requireDefenseBan(t, g, ev.ClientIP, now, false, 0)
		for range 9 {
			defenseRecord(t, g, ev, now)
		}
		requireDefenseBan(t, g, ev.ClientIP, now, false, 0)
		defenseRecord(t, g, ev, now)
		requireDefenseBan(t, g, ev.ClientIP, now, true, minutes*60)
	}
	ev.ClientIP = "203.0.113.92"
	for range 10 {
		defenseRecord(t, g, ev, now)
	}
	requireDefenseBan(t, g, ev.ClientIP, now, true, 1800)
	select {
	case msg := <-alerts:
		t.Fatal("duplicate prefix alert", msg)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestSecurityDefenseRedactionAndRollingWindow(t *testing.T) {
	d := defenseDB(t)
	g := service.NewSecurityGuard(d, nil)
	now := time.Now()
	ev := service.SecurityEventInput{ClientIP: "2001:db8::1234", Category: service.SecCatAuthFailure}
	for i, tc := range []struct{ path, want string }{
		{"/sub/secret-a?extra=secret-a", "/sub/[redacted]"},
		{"/mrs/secret-a/file", "/mrs/[redacted]"},
		{"/?format=raw&%74oken=secret-a", "/?token=[redacted]"},
		{"/api/v1/agent/sync?other=secret-a", "/api/v1/agent/sync"},
		{"/sub%2fsecret-a", "/sub/[redacted]"},
		{"/" + strings.Repeat("页", 150), "/" + strings.Repeat("页", 119)},
	} {
		ev.Path = tc.path
		ev.Detail = "private username or credential"
		ev.ActionTaken = "free-form user input"

		defenseRecord(t, g, ev, now.Add(time.Duration(i)*time.Minute))
		var path, detail string
		if err := d.QueryRow("SELECT path,detail FROM security_events ORDER BY id DESC LIMIT 1").Scan(&path, &detail); err != nil {
			t.Fatal(err)
		}
		if path != tc.want || strings.Contains(detail, "secret-a") || strings.Contains(detail, ev.ClientIP) || strings.ContainsAny(detail, "\r\n") || detail != "authentication failed" {
			t.Fatal(path, detail)
		}
	}
	later := now.Add(20 * time.Minute)
	for range 9 {
		defenseRecord(t, g, ev, later)
	}
	requireDefenseBan(t, g, ev.ClientIP, later, false, 0)
	defenseRecord(t, g, ev, later)
	requireDefenseBan(t, g, ev.ClientIP, later, true, 1800)
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "unknown"} {
		ev.ClientIP = ip
		for range 10 {
			defenseRecord(t, g, ev, later)
		}
		requireDefenseBan(t, g, ip, later, false, 0)
	}
	if integer(t, d, "SELECT count(*) FROM ip_bans") != 1 {
		t.Fatal("non-client IP was banned")
	}
}

func TestSecurityGuardManualBanUnbanAndCache(t *testing.T) {
	ctx := context.Background()
	d := defenseDB(t)
	g := service.NewSecurityGuard(d, nil)
	now := time.Now()
	for _, ip := range []string{"invalid", "127.0.0.1", "127.1.0.1/16", "::1", "::/0", "0.0.0.0/1", "::ffff:127.0.0.1/128"} {
		if _, err := g.ManualBan(ctx, ip, "test", 1, now); !errors.Is(err, service.ErrSecurityInput) {
			t.Fatal(ip, err)
		}
	}
	for _, tc := range []struct{ input, other, outside string }{
		{"192.0.2.111/24", "192.0.2.16", "203.0.113.16"},
		{"2001:db8:8:9::fe/64", "2001:db8:8:9::1", "2001:db8:8:11::1"},
		{"::ffff:198.51.100.45/128", "198.51.100.45", "198.51.100.44"},
	} {
		b, err := g.ManualBan(ctx, tc.input, "manual "+tc.input+" /mrs/secret-a", 0, now)
		if err != nil || b.Source != "manual" || b.ExpiresAt != 0 || strings.Contains(b.Reason, tc.input) || strings.Contains(b.Reason, "secret-a") {
			t.Fatal(b, err)
		}
		restarted := service.NewSecurityGuard(d, nil)
		requireDefenseBan(t, restarted, tc.other, now, true, 0)
		requireDefenseBan(t, restarted, tc.outside, now, false, 0)
		// A warm lookup must work even when the sole SQLite connection is held elsewhere.
		conn, err := d.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		deadline, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		got, _ := restarted.IsBanned(deadline, tc.other, now)
		cancel()
		conn.Close()
		if !got {
			t.Fatal("cache depended on database")
		}
		if err = g.Unban(ctx, b.ID); err != nil {
			t.Fatal(err)
		}
		requireDefenseBan(t, g, tc.other, now, false, 0)
		requireDefenseBan(t, restarted, tc.other, now.Add(time.Minute), false, 0)
		if err = g.Unban(ctx, b.ID); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
	}
}

func TestSecurityDefenseFloodCap(t *testing.T) {
	ctx := context.Background()
	d := defenseDB(t)
	g := service.NewSecurityGuard(d, nil)
	now := time.Now()
	ev := service.SecurityEventInput{Category: service.SecCatOriginViolation, ClientIP: "192.0.2.77"}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if err := g.RecordEvent(ctx, ev, now); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if integer(t, d, "SELECT count(*) FROM security_events") != 120 {
		t.Fatal("per-IP budget")
	}
	// With a full memory budget, even a cancelled context should never reach SQLite.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := g.RecordEvent(cancelled, ev, now); err != nil {
		t.Fatalf("per-IP admission hit SQLite: %v", err)
	}
	defenseRecord(t, service.NewSecurityGuard(d, nil), ev, now.Add(59*time.Second))
	if integer(t, d, "SELECT count(*) FROM security_events") != 120 {
		t.Fatal("persistent per-IP budget")
	}
	later := now.Add(time.Minute)
	defenseRecord(t, g, ev, later)
	// Fill the remaining global window in a single fixture transaction.
	execSQL(t, d, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1999)
	INSERT INTO security_events(category,ip_hash,created_at) SELECT 'origin_violation','fixture'||i,? FROM n`, later.Unix())
	execSQL(t, d, "INSERT INTO security_events(category,created_at) VALUES('traffic_spike',?)", later.Unix())
	if integer(t, d, "SELECT count(*) FROM security_events WHERE category='traffic_spike'") != 0 {
		t.Fatal("direct producer exceeded global budget")
	}
	for i := range 2001 {
		ev.ClientIP = fmt.Sprintf("198.51.%d.%d", i/250, i%250+1)
		defenseRecord(t, g, ev, later)
	}
	if integer(t, d, "SELECT count(*) FROM security_events") != 2120 {
		t.Fatal("global budget exceeded")
	}
	probe := service.SecurityEventInput{Category: service.SecCatAgentTokenProbe, ClientIP: "203.0.113.66"}
	for range 9 {
		defenseRecord(t, g, probe, later)
	}
	defenseRecord(t, g, service.SecurityEventInput{Category: service.SecCatAuthFailure, ClientIP: probe.ClientIP}, later)
	requireDefenseBan(t, g, probe.ClientIP, later, false, 0)
	defenseRecord(t, g, probe, later)
	requireDefenseBan(t, g, probe.ClientIP, later, true, 1800)
	if integer(t, d, "SELECT count(*) FROM security_events") != 2120 {
		t.Fatal("strike consumed a database admission")
	}
	ev.ClientIP = "198.18.0.123"
	if err := g.RecordEvent(cancelled, ev, later); err != nil {
		t.Fatalf("global admission hit SQLite: %v", err)
	}
	defenseRecord(t, g, ev, later.Add(time.Minute))
	if integer(t, d, "SELECT count(*) FROM security_events") != 2121 {
		t.Fatal("global budget did not reopen")
	}
}

func TestSecurityDefensePruning(t *testing.T) {
	ctx := context.Background()
	d := defenseDB(t)
	now := time.Now()
	execSQL(t, d, `INSERT INTO security_events(category,created_at) VALUES ('rate_limit',?),('rate_limit',?)`, now.Unix()-30*86400-1, now.Unix()-30*86400)
	execSQL(t, d, `INSERT INTO ip_bans(ip_hash,expires_at) VALUES ('permanent',0),('stale',?),('boundary',?)`, now.Unix()-86401, now.Unix()-86400)
	prune := func() {
		t.Helper()
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err = service.PruneSecurityDefense(ctx, tx, now); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	prune()
	if integer(t, d, "SELECT count(*) FROM security_events") != 1 || integer(t, d, "SELECT count(*) FROM ip_bans") != 2 {
		t.Fatal("prune boundary")
	}
	execSQL(t, d, "DROP TABLE security_events")
	execSQL(t, d, "INSERT INTO ip_bans(ip_hash,expires_at) VALUES ('old',1)")
	prune()
	if integer(t, d, "SELECT count(*) FROM ip_bans") != 2 {
		t.Fatal("missing events table prevented ban pruning")
	}
	execSQL(t, d, "DROP TABLE ip_bans")
	prune()
}

func TestSecurityGuardCacheOverflow(t *testing.T) {
	ctx := context.Background()
	d := defenseDB(t)
	now := time.Now()
	// Include both old and new bans in a population larger than the in-memory cache.
	var key string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='_sub_audit_key'").Scan(&key); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	insert, err := tx.Prepare("INSERT INTO ip_bans(ip_hash,expires_at) VALUES(?,?)")
	if err != nil {
		t.Fatal(err)
	}
	defer insert.Close()
	address := func(i int) string { return fmt.Sprintf("198.18.%d.%d", i/256, i%256) }
	for i := range 4100 {
		if _, err = insert.Exec(service.HashClientIP(key, address(i)), now.Unix()+600); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	g := service.NewSecurityGuard(d, nil)
	for i := range 4100 {
		requireDefenseBan(t, g, address(i), now, true, 600)
	}
	requireDefenseBan(t, g, "192.0.2.18", now, false, 0)
	if err = g.Unban(ctx, 1); err != nil {
		t.Fatal(err)
	}
	requireDefenseBan(t, g, address(0), now, false, 0)
}

func TestSecurityGuardConfiguredCategories(t *testing.T) {
	d := defenseDB(t)
	execSQL(t, d, "UPDATE system_settings SET value='3' WHERE key='token_bruteforce_threshold'")
	execSQL(t, d, "UPDATE system_settings SET value='5' WHERE key='auto_ban_minutes'")
	g := service.NewSecurityGuard(d, nil)
	now := time.Now()
	for i, cat := range []string{service.SecCatTokenBruteforce, service.SecCatAuthFailure, service.SecCatAgentTokenProbe, service.SecCatRateLimit, service.SecCatOversizedBody, service.SecCatOriginViolation, service.SecCatConcurrentSharing, service.SecCatTrafficSpike} {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		ev := service.SecurityEventInput{ClientIP: ip, Category: cat}
		for range 3 {
			defenseRecord(t, g, ev, now)
		}
		if i < 5 {
			requireDefenseBan(t, g, ip, now, true, 300)
		} else {
			requireDefenseBan(t, g, ip, now, false, 0)
		}
	}
}

func TestSecurityDefenseIPv6Slash64AndUnbanClearsStrikes(t *testing.T) {
	d := defenseDB(t)
	execSQL(t, d, "UPDATE system_settings SET value='3' WHERE key='token_bruteforce_threshold'")
	execSQL(t, d, "UPDATE system_settings SET value='5' WHERE key='auto_ban_minutes'")
	g := service.NewSecurityGuard(d, nil)
	now := time.Now()
	for i := 1; i <= 3; i++ {
		defenseRecord(t, g, service.SecurityEventInput{
			ClientIP: fmt.Sprintf("2001:db8:beef:cafe::%x", i),
			Category: service.SecCatTokenBruteforce,
		}, now.Add(time.Duration(i)*time.Second))
	}
	requireDefenseBan(t, g, "2001:db8:beef:cafe::ffff", now.Add(10*time.Second), true, 293)
	requireDefenseBan(t, g, "2001:db8:beef:9999::1", now.Add(10*time.Second), false, 0)

	// Unban must clear in-memory strikes so one subsequent failure does not immediately re-ban.
	var banID int64
	if err := d.QueryRow("SELECT id FROM ip_bans LIMIT 1").Scan(&banID); err != nil {
		t.Fatal(err)
	}
	if err := g.Unban(t.Context(), banID); err != nil {
		t.Fatal(err)
	}
	defenseRecord(t, g, service.SecurityEventInput{
		ClientIP: "2001:db8:beef:cafe::aaaa",
		Category: service.SecCatTokenBruteforce,
	}, now.Add(15*time.Second))
	requireDefenseBan(t, g, "2001:db8:beef:cafe::aaaa", now.Add(16*time.Second), false, 0)
}

func TestRelayAndRealityHandshakeHostValidation(t *testing.T) {
	for _, bad := range []string{
		"127.0.0.1", "127.0.0.2", "::1", "0.0.0.1", "169.254.169.254",
		"100.100.100.200", "fd00:ec2::254", "64:ff9b::127.0.0.1",
		"224.0.0.1", "255.255.255.255", "10.0.0.1", "192.168.1.1", "100.64.0.1",
		"localhost", "metadata.google.internal", "metadata.goog", "instance-data",
	} {
		if _, err := service.NormalizeRealityHandshakeServer(bad); err == nil {
			t.Fatalf("expected reality_handshake_server %q to be rejected", bad)
		}
	}
	if host, err := service.NormalizeRealityHandshakeServer("autopatchhk.yuanshen.com"); err != nil || host != "autopatchhk.yuanshen.com" {
		t.Fatalf("expected valid decoy hostname, got %q, %v", host, err)
	}
	for _, bad := range []string{"0.0.0.1", "100.100.100.200", "fd00:ec2::254", "64:ff9b::169.254.169.254", "224.0.0.1", "255.255.255.255", "metadata.goog"} {
		if _, err := service.NormalizeRelayTargetHost(bad); err == nil {
			t.Fatalf("expected relay_target_host %q to be rejected", bad)
		}
	}
}
