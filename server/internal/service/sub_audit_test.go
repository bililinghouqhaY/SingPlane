package service_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"singplane/server/internal/service"
)

func TestExtractClientIP(t *testing.T) {
	for _, tc := range []struct{ peer, cf, real, xff, want string }{
		{"192.0.2.7:55", "1.1.1.1", "198.51.100.2", "203.0.113.3", "192.0.2.7"},
		{"[2001:db8::7]:55", "1.1.1.1", "", "", "2001:db8::7"},
		{"127.0.0.1:80", "1.1.1.1", "198.51.100.2", "203.0.113.3", "198.51.100.2"},
		{"[::1]:80", "invalid", "198.51.100.2", "203.0.113.3", "198.51.100.2"},
		{"::1", "", "", "bad, 2001:db8::1, 203.0.113.3", "::1"},
		{"127.0.0.1", "1.1.1.1", "invalid", "", "127.0.0.1"},
		{"bad", "1.1.1.1", "", "", "unknown"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.peer
		r.Header.Set("CF-Connecting-IP", tc.cf)
		r.Header.Set("X-Real-IP", tc.real)
		r.Header.Set("X-Forwarded-For", tc.xff)
		if got := service.ExtractClientIP(r); got != tc.want {
			t.Errorf("peer %s returned %s, want %s", tc.peer, got, tc.want)
		}
	}
}

func TestMaskAndPrefixIP(t *testing.T) {
	for _, tc := range []struct{ ip, mask, prefix string }{
		{"192.0.2.123", "192.0.2.*", "192.0.2.0/24"},
		{"::ffff:192.0.2.123", "192.0.2.*", "192.0.2.0/24"},
		{"2001:db8:10::abcd", "2001:0db8:0010::*", "2001:db8:10::/48"},
		{"::1", "0000:0000:0000::*", "::/48"},
		{"", "unknown", "unknown"}, {"invalid", "unknown", "unknown"},
	} {
		mask, prefix := service.MaskAndPrefixIP(tc.ip)
		if mask != tc.mask || prefix != tc.prefix {
			t.Errorf("%q: %s %s", tc.ip, mask, prefix)
		}
	}
}

func TestClassifyClientUA(t *testing.T) {
	for ua, want := range map[string]string{
		"clash.meta (MiHoMo/1.0)": "mihomo", "ClashForWindows": "clash", "sing-box/1": "sing-box",
		"Shadowrocket/1": "shadowrocket", "v2rayN/7": "v2rayn", "Hiddify/3": "hiddify", "curl/8": "curl",
		"Mozilla/5.0 AppleWebKit/537.36": "browser", "": "other", "custom app": "other",
	} {
		if got := service.ClassifyClientUA(ua); got != want {
			t.Errorf("%q: %s", ua, got)
		}
	}
}

func TestSubAuditRecordingAndPrivacy(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	if err := service.EnsureSubAuditSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	var key string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='_sub_audit_key'").Scan(&key); err != nil || key == "" {
		t.Fatal("missing key", err)
	}
	execSQL(t, d, "UPDATE system_settings SET value='2' WHERE key='sub_leak_ip_threshold'")
	if err := service.EnsureSubAuditSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	execSQL(t, d, `UPDATE system_settings SET value=CASE key WHEN 'tg_enabled' THEN 'true' WHEN 'tg_bot_token' THEN '123:test' ELSE '1' END
		WHERE key IN ('tg_enabled','tg_bot_token','tg_chat_id')`)
	messages := make(chan string, 1)
	notifier := &service.Notifier{DB: d, Client: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		messages <- r.FormValue("text")
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	})}}
	ev := service.SubAccessEvent{UserID: 1, Kind: "sub", ClientIP: "192.0.2.24", UserAgent: "curl\r\n/8" + strings.Repeat("宽", 230)}
	record := func() {
		t.Helper()
		if err := service.RecordSubAccess(ctx, d, notifier, ev); err != nil {
			t.Fatal(err)
		}
	}
	record()
	var hash, ua string
	if err := d.QueryRow("SELECT client_ip_hash,user_agent FROM subscription_access_logs").Scan(&hash, &ua); err != nil {
		t.Fatal(err)
	}
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(ev.ClientIP))
	if hash != hex.EncodeToString(h.Sum(nil)) || utf8.RuneCountInString(ua) != 200 || strings.ContainsAny(ua, "\r\n") {
		t.Fatal("incorrect hash or UA")
	}
	ev.ClientIP = "192.0.2.76"
	record()
	ev.Kind, ev.Format, ev.UserAgent, ev.ClientIP = "mrs", "mihomo", "Mihomo/1", "198.51.100.17"
	record()
	select {
	case msg := <-messages:
		for _, part := range []string{"用户 1", "2 个网段", "3 次拉取", "mihomo"} {
			if !strings.Contains(msg, part) {
				t.Error(msg)
			}
		}
		for _, secret := range []string{"198.51.100", "192.0.2", "sub1", key} {
			if strings.Contains(msg, secret) {
				t.Error("leaked alert data")
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing alert")
	}
	res, err := service.QueryUserSubAudit(ctx, d, 1, 24)
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary != (service.SubAuditSummary{TotalPulls: 3, UniqueUsers: 1, UniqueIPPrefixes: 2, AnomalyEvents: 1, SuspectedUsers: 1}) {
		t.Fatal(res.Summary)
	}
	if len(res.Logs) != 3 || res.Logs[0].AnomalyReason != "distinct_ips:2/60m" || res.Logs[2].Format != "mihomo" || res.Logs[2].StatusCode != 200 {
		t.Fatal(res.Logs)
	}
	if len(res.Users) != 1 || res.Users[0].LastIPMasked != "198.51.100.*" || res.Users[0].DistinctUAsWindow != 2 || res.Users[0].RiskLevel != "watch" {
		t.Fatal(res.Users)
	}
	body, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{ev.ClientIP, key, hash, "sub1", "client_ip_hash", "ip_prefix\""} {
		if strings.Contains(string(body), secret) {
			t.Error("sensitive data in audit response")
		}
	}
	record()
	res, err = service.QuerySubAudit(ctx, d, service.SubAuditFilter{UserID: 1, Kind: "mrs", AnomalyOnly: true})
	if err != nil || res.Summary.TotalPulls != 2 || len(res.Users) != 1 || res.Users[0].RiskLevel != "high" {
		t.Fatal(res, err)
	}
	execSQL(t, d, "UPDATE system_settings SET value='false' WHERE key='sub_audit_enabled'")
	record()
	if integer(t, d, "SELECT count(*) FROM subscription_access_logs") != 4 {
		t.Fatal("disabled audit inserted row")
	}
}

func TestSubAuditFrequencyWindowAndPruning(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	if err := service.EnsureSubAuditSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	execSQL(t, d, "UPDATE system_settings SET value='5' WHERE key IN ('sub_leak_req_threshold','sub_leak_window_minutes')")
	ev := service.SubAccessEvent{UserID: 1, Kind: "legacy", ClientIP: "192.0.2.100", UserAgent: "Clash"}
	record := func() {
		t.Helper()
		if err := service.RecordSubAccess(ctx, d, nil, ev); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	record()
	record()
	execSQL(t, d, "UPDATE subscription_access_logs SET created_at=? WHERE id=1", now.Add(-30*24*time.Hour-time.Second).Unix())
	execSQL(t, d, "UPDATE subscription_access_logs SET created_at=? WHERE id=2", now.Add(-30*24*time.Hour).Unix())
	for i := 0; i < 5; i++ {
		record()
	}
	res, err := service.QuerySubAudit(ctx, d, service.SubAuditFilter{})
	if err != nil || res.Summary.TotalPulls != 5 || res.Summary.AnomalyEvents != 1 || res.Logs[0].AnomalyReason != "high_freq:5/5m" {
		t.Fatal(res, err)
	}
	prune := func() {
		t.Helper()
		tx, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := service.PruneSubAudit(ctx, tx, now); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	prune()
	if integer(t, d, "SELECT min(id) FROM subscription_access_logs") != 2 {
		t.Fatal("retention boundary")
	}
	execSQL(t, d, "DELETE FROM users WHERE id=1")
	res, err = service.QuerySubAudit(ctx, d, service.SubAuditFilter{})
	if err != nil || len(res.Users) != 0 || res.Logs == nil || res.Users == nil || res.Summary.TotalPulls != 0 {
		t.Fatal(res, err)
	}
	execSQL(t, d, "DROP TABLE subscription_access_logs")
	prune()
}
