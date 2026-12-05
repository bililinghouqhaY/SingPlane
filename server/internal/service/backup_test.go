package service_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"singplane/server/internal/service"
)

func TestBackupManagedRelayAndLegacyDefaults(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()
	execSQL(t, d, "UPDATE endpoints SET relay_managed=1, relay_listen_port=8444, relay_target_host='landing.example', relay_target_port=8443 WHERE id=1")
	data, _, err := service.ExportBackup(ctx, d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := service.DecodeBackup(ctx, data, "")
	if err != nil {
		t.Fatal(err)
	}
	e := b.Endpoints[0]
	if e["relay_managed"] != json.Number("1") || e["relay_listen_port"] != json.Number("8444") || e["relay_target_host"] != "landing.example" || e["relay_target_port"] != json.Number("8443") {
		t.Fatal("export did not preserve managed relay fields")
	}
	restore := func(wantManaged, wantListen int, wantHost string, wantPort int) {
		t.Helper()
		if _, err := service.RestoreBackup(ctx, d, b, "full", "admin"); err != nil {
			t.Fatal(err)
		}
		var managed, listen, port, relay int
		var host string
		err := d.QueryRow("SELECT relay_node_id,relay_managed,relay_listen_port,relay_target_host,relay_target_port FROM endpoints WHERE id=1").Scan(&relay, &managed, &listen, &host, &port)
		if err != nil || relay != 2 || managed != wantManaged || listen != wantListen || host != wantHost || port != wantPort {
			t.Fatalf("restored relay = %d %d %d %q %d, %v", relay, managed, listen, host, port, err)
		}
	}
	execSQL(t, d, "DELETE FROM endpoints")
	restore(1, 8444, "landing.example", 8443)

	readLegacy := func(missing ...string) {
		t.Helper()
		for _, key := range missing {
			delete(b.Endpoints[0], key)
		}
		b.SHA256 = ""
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		b.SHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
		raw, err = json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		b, _, err = service.DecodeBackup(ctx, raw, "")
		if err != nil {
			t.Fatal(err)
		}
	}
	readLegacy("relay_listen_port")
	restore(1, 0, "landing.example", 8443)
	readLegacy("relay_managed", "relay_target_host", "relay_target_port")
	restore(0, 0, "", 0)
}

func gunzipBackupData(t *testing.T, gz []byte) []byte {
	t.Helper()
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func resignBackup(t *testing.T, b *service.Backup) []byte {
	t.Helper()
	b.SHA256 = ""
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	b.SHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	raw, err = json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBackupMRSScopeIsolationAndLegacyRestore(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()

	mrsGlobal := service.DefaultGlobalMRSConfig()
	mrsGlobal.ProxyProviders = []service.MRSProxyProvider{
		{Name: "mrs_prov", Enabled: true, URL: "https://mrs-only.example/p", Interval: 3600, Proxy: "DIRECT"},
	}
	rawMRSGlobal, err := json.Marshal(mrsGlobal)
	if err != nil {
		t.Fatal(err)
	}
	subGlobal := service.DefaultGlobalSubConfig()
	subGlobal.ProxyProviders = []service.MRSProxyProvider{
		{Name: "sub_priv", Enabled: true, URL: "https://private-sub.example/secret-provider", Interval: 3600, Proxy: "DIRECT"},
	}
	rawSubGlobal, err := json.Marshal(subGlobal)
	if err != nil {
		t.Fatal(err)
	}

	execSQL(t, d, "INSERT OR REPLACE INTO system_settings(key,value) VALUES('mrs_global_config',?),('mrs_global_updated_at','100'),('sub_global_config',?),('sub_global_updated_at','200')", string(rawMRSGlobal), string(rawSubGlobal))
	execSQL(t, d, "INSERT INTO user_mrs_configs(user_id,enabled,mode,node_prefix,config_json,updated_at) VALUES(1,1,'inherit','MRS-SAVED','{}',100)")
	execSQL(t, d, "INSERT INTO user_sub_configs(user_id,enabled,mode,node_prefix,config_json,updated_at) VALUES(1,0,'inherit','SUB-SECRET','{}',200)")

	gz, scope, err := service.ExportBackup(ctx, d, 0, "mrs")
	if err != nil || scope != "mrs" {
		t.Fatalf("ExportBackup(mrs) = %q, %v", scope, err)
	}
	plain := gunzipBackupData(t, gz)
	for _, leaked := range []string{"sub_global_config", "sub_global_updated_at", "user_sub_configs", "private-sub.example", "SUB-SECRET"} {
		if bytes.Contains(plain, []byte(leaked)) {
			t.Fatalf("MRS export leaked %q: %s", leaked, plain)
		}
	}

	b, info, err := service.DecodeBackup(ctx, gz, "")
	if err != nil || !info.Valid || info.Scope != "mrs" {
		t.Fatalf("DecodeBackup(mrs) = %+v, %v", info, err)
	}
	if stats := b.Stats(); stats.Overrides != 1 || stats.SubOverrides != 0 || info.Stats.Overrides != 1 || info.Stats.SubOverrides != 0 {
		t.Fatalf("unexpected MRS backup stats: %+v / %+v", stats, info.Stats)
	}
	// Scope compatibility: MRS backup cannot restore full or sub scope.
	for _, badScope := range []string{"full", "sub"} {
		if _, err := service.RestoreBackup(ctx, d, b, badScope, "admin"); !errors.Is(err, service.ErrBackup) {
			t.Fatalf("expected MRS backup restore to %q to fail with ErrBackup, got %v", badScope, err)
		}
	}

	// Mutate MRS state while leaving user_sub_configs disabled.
	execSQL(t, d, "DELETE FROM user_mrs_configs; UPDATE system_settings SET value='' WHERE key='mrs_global_config'")
	res, err := service.RestoreBackup(ctx, d, b, "mrs", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Overrides != 1 || res.Stats.SubOverrides != 0 {
		t.Fatalf("unexpected MRS restore stats: %+v", res.Stats)
	}
	if integer(t, d, "SELECT enabled FROM user_sub_configs WHERE user_id=1") != 0 {
		t.Fatal("MRS restore cleared or re-enabled disabled user_sub_configs")
	}
	var gotSubGlobal, gotMRSPrefix string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='sub_global_config'").Scan(&gotSubGlobal); err != nil || !strings.Contains(gotSubGlobal, "private-sub.example") {
		t.Fatalf("MRS restore altered sub_global_config: %q, %v", gotSubGlobal, err)
	}
	if err := d.QueryRow("SELECT node_prefix FROM user_mrs_configs WHERE user_id=1").Scan(&gotMRSPrefix); err != nil || gotMRSPrefix != "MRS-SAVED" {
		t.Fatalf("MRS restore did not restore user_mrs_configs: %q, %v", gotMRSPrefix, err)
	}
	// Standard subscription must remain blocked after MRS restore.
	if _, err := service.SubscriptionFormatted(ctx, d, "sub1", "mihomo", 10); !errors.Is(err, service.ErrSubscription) {
		t.Fatalf("disabled standard subscription reopened after MRS restore: %v", err)
	}

	// Legacy MRS backup omitting user_sub_configs also preserves disabled user_sub_configs.
	b.SubOverrides = nil
	legacyRaw := resignBackup(t, b)
	legacyMRS, _, err := service.DecodeBackup(ctx, legacyRaw, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RestoreBackup(ctx, d, legacyMRS, "", "admin"); err != nil {
		t.Fatal(err)
	}
	if integer(t, d, "SELECT enabled FROM user_sub_configs WHERE user_id=1") != 0 {
		t.Fatal("legacy MRS restore cleared disabled user_sub_configs")
	}

	// Crafted MRS backup carrying sub_global_config must be rejected.
	tampered := *b
	tampered.Settings = map[string]string{"sub_global_config": string(rawSubGlobal)}
	if _, _, err := service.DecodeBackup(ctx, resignBackup(t, &tampered), ""); !errors.Is(err, service.ErrBackup) {
		t.Fatalf("expected MRS backup with sub_global_config to be rejected, got %v", err)
	}
}

func TestBackupSubScopeIsolation(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()

	mrsGlobal := service.DefaultGlobalMRSConfig()
	mrsGlobal.ProxyProviders = []service.MRSProxyProvider{
		{Name: "mrs_p", Enabled: true, URL: "https://mrs-only.example/p", Interval: 3600, Proxy: "DIRECT"},
	}
	rawMRSGlobal, err := json.Marshal(mrsGlobal)
	if err != nil {
		t.Fatal(err)
	}
	subGlobal := service.DefaultGlobalSubConfig()
	subGlobal.ProxyProviders = []service.MRSProxyProvider{
		{Name: "sub_p", Enabled: true, URL: "https://sub-only.example/p", Interval: 3600, Proxy: "DIRECT"},
	}
	rawSubGlobal, err := json.Marshal(subGlobal)
	if err != nil {
		t.Fatal(err)
	}

	execSQL(t, d, "INSERT OR REPLACE INTO system_settings(key,value) VALUES('mrs_global_config',?),('mrs_global_updated_at','10'),('sub_global_config',?),('sub_global_updated_at','20'),('sub_enable_ipv6','true')", string(rawMRSGlobal), string(rawSubGlobal))
	execSQL(t, d, "INSERT INTO user_mrs_configs(user_id,enabled,mode,node_prefix,config_json,updated_at) VALUES(1,1,'inherit','MRS-ORIG','{}',10)")
	execSQL(t, d, "INSERT INTO user_sub_configs(user_id,enabled,mode,node_prefix,config_json,updated_at) VALUES(1,0,'inherit','SUB-SAVED','{}',20)")

	gz, scope, err := service.ExportBackup(ctx, d, 0, "sub")
	if err != nil || scope != "sub" {
		t.Fatalf("ExportBackup(sub) = %q, %v", scope, err)
	}
	plain := gunzipBackupData(t, gz)
	for _, leaked := range []string{"mrs_global_config", "mrs_global_updated_at", "mrs-only.example", "MRS-ORIG"} {
		if bytes.Contains(plain, []byte(leaked)) {
			t.Fatalf("sub export leaked %q: %s", leaked, plain)
		}
	}

	b, info, err := service.DecodeBackup(ctx, gz, "")
	if err != nil || !info.Valid || info.Scope != "sub" {
		t.Fatalf("DecodeBackup(sub) = %+v, %v", info, err)
	}
	if stats := b.Stats(); stats.Overrides != 0 || stats.SubOverrides != 1 || info.Stats.Overrides != 0 || info.Stats.SubOverrides != 1 {
		t.Fatalf("unexpected sub backup stats: %+v / %+v", stats, info.Stats)
	}
	for _, badScope := range []string{"full", "mrs"} {
		if _, err := service.RestoreBackup(ctx, d, b, badScope, "admin"); !errors.Is(err, service.ErrBackup) {
			t.Fatalf("expected sub backup restore to %q to fail with ErrBackup, got %v", badScope, err)
		}
	}

	// Mutate both sub and MRS state; restoring "sub" must restore sub only and leave live MRS untouched.
	execSQL(t, d, `DELETE FROM user_sub_configs;
		UPDATE system_settings SET value='' WHERE key='sub_global_config';
		UPDATE system_settings SET value='false' WHERE key='sub_enable_ipv6';
		UPDATE user_mrs_configs SET node_prefix='MRS-LIVE' WHERE user_id=1;
		UPDATE system_settings SET value='live-mrs-marker' WHERE key='mrs_global_config'`)

	res, err := service.RestoreBackup(ctx, d, b, "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Overrides != 0 || res.Stats.SubOverrides != 1 {
		t.Fatalf("unexpected sub restore stats: %+v", res.Stats)
	}
	var gotSubPrefix, gotMRSPrefix, gotMRSGlobal, gotIPv6 string
	var gotSubEnabled int
	if err := d.QueryRow("SELECT enabled,node_prefix FROM user_sub_configs WHERE user_id=1").Scan(&gotSubEnabled, &gotSubPrefix); err != nil || gotSubEnabled != 0 || gotSubPrefix != "SUB-SAVED" {
		t.Fatalf("sub override not restored: enabled=%d prefix=%q err=%v", gotSubEnabled, gotSubPrefix, err)
	}
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='sub_enable_ipv6'").Scan(&gotIPv6); err != nil || gotIPv6 != "true" {
		t.Fatalf("sub_enable_ipv6 not restored: %q, %v", gotIPv6, err)
	}
	if err := d.QueryRow("SELECT node_prefix FROM user_mrs_configs WHERE user_id=1").Scan(&gotMRSPrefix); err != nil || gotMRSPrefix != "MRS-LIVE" {
		t.Fatalf("sub restore touched user_mrs_configs: %q, %v", gotMRSPrefix, err)
	}
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='mrs_global_config'").Scan(&gotMRSGlobal); err != nil || gotMRSGlobal != "live-mrs-marker" {
		t.Fatalf("sub restore touched mrs_global_config: %q, %v", gotMRSGlobal, err)
	}

	// Crafted sub backup carrying mrs_global_config must be rejected.
	tampered := *b
	tampered.Settings = map[string]string{"mrs_global_config": string(rawMRSGlobal)}
	if _, _, err := service.DecodeBackup(ctx, resignBackup(t, &tampered), ""); !errors.Is(err, service.ErrBackup) {
		t.Fatalf("expected sub backup with mrs_global_config to be rejected, got %v", err)
	}
}

func TestBackupFullStatsAndLegacySubOverridesPreservation(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()

	execSQL(t, d, "INSERT INTO user_mrs_configs(user_id,enabled,mode,node_prefix,config_json) VALUES(1,1,'inherit','MRS1','{}')")
	execSQL(t, d, "INSERT INTO user_sub_configs(user_id,enabled,mode,node_prefix,config_json) VALUES(1,0,'inherit','SUB1','{}')")

	gz, _, err := service.ExportBackup(ctx, d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	b, info, err := service.DecodeBackup(ctx, gz, "")
	if err != nil {
		t.Fatal(err)
	}
	if stats := b.Stats(); stats.Overrides != 1 || stats.SubOverrides != 1 || info.Stats.Overrides != 1 || info.Stats.SubOverrides != 1 {
		t.Fatalf("full backup stats mismatch: %+v / %+v", stats, info.Stats)
	}
	res, err := service.RestoreBackup(ctx, d, b, "full", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Overrides != 1 || res.Stats.SubOverrides != 1 {
		t.Fatalf("full restore stats mismatch: %+v", res.Stats)
	}

	// Legacy full backup that completely omits user_sub_configs must NOT wipe existing user_sub_configs.
	b.SubOverrides = nil
	legacyRaw := resignBackup(t, b)
	if bytes.Contains(legacyRaw, []byte("user_sub_configs")) {
		t.Fatalf("expected legacy full backup JSON to omit user_sub_configs: %s", legacyRaw)
	}
	legacyFull, legacyInfo, err := service.DecodeBackup(ctx, legacyRaw, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyInfo.Warnings) == 0 {
		t.Fatal("expected inspection warning for legacy full backup omitting user_sub_configs")
	}
	legacyRes, err := service.RestoreBackup(ctx, d, legacyFull, "full", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyRes.Warnings) == 0 {
		t.Fatal("expected restore warning for legacy full backup omitting user_sub_configs")
	}
	if integer(t, d, "SELECT enabled FROM user_sub_configs WHERE user_id=1") != 0 {
		t.Fatal("legacy full backup restore wiped existing disabled user_sub_configs")
	}

	// New full backup exported when user_sub_configs is explicitly empty ({}) DOES clear user_sub_configs.
	execSQL(t, d, "DELETE FROM user_sub_configs")
	emptySubGZ, _, err := service.ExportBackup(ctx, d, 0, "full")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(gunzipBackupData(t, emptySubGZ), []byte(`"user_sub_configs":{}`)) {
		t.Fatalf("new full backup with empty user_sub_configs should serialize explicit empty map")
	}
	execSQL(t, d, "INSERT INTO user_sub_configs(user_id,enabled,mode,node_prefix,config_json) VALUES(1,0,'inherit','SUB-TEMP','{}')")
	emptySubBackup, emptyInfo, err := service.DecodeBackup(ctx, emptySubGZ, "")
	if err != nil || len(emptyInfo.Warnings) != 0 {
		t.Fatalf("DecodeBackup(new empty sub) = %+v, %v", emptyInfo, err)
	}
	emptyRes, err := service.RestoreBackup(ctx, d, emptySubBackup, "full", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(emptyRes.Warnings) != 0 || integer(t, d, "SELECT count(*) FROM user_sub_configs") != 0 {
		t.Fatalf("new full backup with explicit empty user_sub_configs should clear rows without warning: warnings=%v count=%d", emptyRes.Warnings, integer(t, d, "SELECT count(*) FROM user_sub_configs"))
	}
}
