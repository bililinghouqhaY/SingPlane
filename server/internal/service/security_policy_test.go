package service_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"strconv"
	"testing"

	"singplane/server/internal/service"
)

func TestSecurityPolicyLoad(t *testing.T) {
	d, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	execSQL(t, d, "CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
	want := service.FullSecurityPolicy{
		NodeSecurityPolicy: service.NodeSecurityPolicy{
			BlockPrivateEgress: true, BlockSMTPEgress: true, BlockBTEgress: true, TrackActiveIPs: true,
		},
		ActiveIPWindowMinutes: 10, ActiveIPLimit: 4, TokenBruteforceWindowMinutes: 10,
		TokenBruteforceThreshold: 25, AutoBanMinutes: 30, HourlyTrafficSpikeGB: 30,
	}
	check := func(want service.FullSecurityPolicy) {
		t.Helper()
		got, err := service.CurrentSecurityPolicy(context.Background(), d)
		if err != nil || got != want {
			t.Fatalf("got %+v, %v; want %+v", got, err, want)
		}
	}
	check(want)

	execSQL(t, d, `INSERT INTO system_settings VALUES
		('sec_block_private_egress','false'), ('sec_block_smtp_egress','false'),
		('sec_block_bt_egress','false'), ('sec_track_active_ips','false'),
		('active_ip_window_minutes','63'), ('active_ip_limit','13'),
		('token_bruteforce_window_minutes','42'), ('token_bruteforce_threshold','128'),
		('auto_ban_minutes','355'), ('hourly_traffic_spike_gb','0')`)
	check(service.FullSecurityPolicy{
		ActiveIPWindowMinutes: 63, ActiveIPLimit: 13, TokenBruteforceWindowMinutes: 42,
		TokenBruteforceThreshold: 128, AutoBanMinutes: 355, HourlyTrafficSpikeGB: 0,
	})

	execSQL(t, d, `UPDATE system_settings SET value = CASE key
		WHEN 'sec_block_smtp_egress' THEN 'false'
		WHEN 'active_ip_window_minutes' THEN '-50'
		WHEN 'active_ip_limit' THEN 'not a number'
		WHEN 'token_bruteforce_window_minutes' THEN '500'
		WHEN 'token_bruteforce_threshold' THEN '0'
		WHEN 'auto_ban_minutes' THEN '9999'
		WHEN 'hourly_traffic_spike_gb' THEN '00'
		ELSE 'FALSE' END`)
	want.BlockSMTPEgress = false
	want.ActiveIPWindowMinutes = 1
	want.TokenBruteforceWindowMinutes = 120
	want.TokenBruteforceThreshold = 3
	want.AutoBanMinutes = 1440
	check(want)

	execSQL(t, d, "UPDATE system_settings SET value='200' WHERE key='token_bruteforce_threshold'")
	execSQL(t, d, "UPDATE system_settings SET value='1' WHERE key='token_bruteforce_window_minutes'")
	want.TokenBruteforceThreshold, want.TokenBruteforceWindowMinutes = 120, 1
	check(want)
	execSQL(t, d, "DROP TABLE system_settings")
	execSQL(t, d, "CREATE TABLE nodes (id INTEGER,base_config_json TEXT,status TEXT)")
	execSQL(t, d, "INSERT INTO nodes VALUES(1,'{}','disabled')")
	if _, hash, err := service.Config(t.Context(), d, 1, 1); err == nil || hash != "" {
		t.Fatalf("config emitted with unreadable policy: hash=%q err=%v", hash, err)
	}
	if _, err := service.CurrentSecurityPolicy(context.Background(), d); err == nil {
		t.Fatal("expected a database error")
	}
}

func TestSecurityPolicySettingsValidation(t *testing.T) {
	check := func(key, value string, valid bool) {
		t.Helper()
		err := service.ValidateSecurityPolicySetting(key, value)
		if (err == nil) != valid {
			t.Errorf("validate %s=%q: got %v, want valid=%t", key, value, err, valid)
		}
	}
	for _, key := range []string{"sec_block_private_egress", "sec_block_smtp_egress", "sec_block_bt_egress", "sec_track_active_ips"} {
		check(key, "true", true)
		check(key, "false", true)
		for _, value := range []string{"", "1", "0", "True", "FALSE", " false"} {
			check(key, value, false)
		}
	}
	for key, bounds := range map[string][2]int{
		"active_ip_window_minutes": {1, 120}, "active_ip_limit": {2, 50},
		"token_bruteforce_window_minutes": {1, 120}, "token_bruteforce_threshold": {3, 200},
		"auto_ban_minutes": {5, 1440}, "hourly_traffic_spike_gb": {0, 10000},
	} {
		lo := strconv.Itoa(bounds[0])
		check(key, lo, true)
		check(key, strconv.Itoa(bounds[1]), true)
		check(key, strconv.Itoa(bounds[0]-1), false)
		check(key, strconv.Itoa(bounds[1]+1), false)
		for _, value := range []string{"", "0" + lo, "+" + lo, lo + " ", lo + ".0"} {
			check(key, value, false)
		}
	}
	check("unknown", "true", false)
}

func TestSecurityPolicyNodeJSON(t *testing.T) {
	wire, err := json.Marshal(service.NodeSecurityPolicy{BlockSMTPEgress: true, TrackActiveIPs: true})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]bool
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"block_private_egress": false, "block_smtp_egress": true, "block_bt_egress": false, "track_active_ips": true}
	if !maps.Equal(got, want) {
		t.Fatalf("node policy JSON: got %s, want %v", wire, want)
	}
}
