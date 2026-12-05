package db_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"singplane/server/internal/db"
	"strings"
	"testing"
)

func TestLegacyNodeMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	d, err := db.Open(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Exec(`ALTER TABLE users DROP COLUMN init_password_hash;
		DROP INDEX idx_users_mrs_token;
		ALTER TABLE users DROP COLUMN mrs_token;
		INSERT INTO users(uid,username,sub_token,proxy_uuid,hy2_password) VALUES('u','legacy','old-sub','uuid','pw');
		ALTER TABLE users DROP COLUMN init_password_expires_at;
		ALTER TABLE users DROP COLUMN must_enroll_passkey;
		DROP TABLE user_passkey_credentials;
		ALTER TABLE singbox_releases DROP COLUMN signature_amd64;
		ALTER TABLE singbox_releases DROP COLUMN signature_arm64;
		INSERT INTO singbox_releases(version,arch,sha256) VALUES('legacy','arm64','legacy-digest');
		DROP TABLE node_uptime_buckets;
		DROP TABLE config_snapshots;
		DROP TABLE user_mrs_configs;
		DELETE FROM system_settings WHERE key='panel_node_filter';
		ALTER TABLE nodes DROP COLUMN core_version;
		ALTER TABLE nodes DROP COLUMN desired_core_version;
		ALTER TABLE nodes DROP COLUMN sort_order;
		INSERT INTO nodes(code,name,node_token,traffic_used_bytes) VALUES('edge-b','Germany','existing',123);
		DELETE FROM system_settings WHERE key LIKE 'singbox_%';`)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	var firstMRS string
	for pass := 0; pass < 2; pass++ {
		d, err := db.Open(path, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		var signatureAMD, signatureARM, digest string
		if err := d.QueryRow("SELECT signature_amd64,signature_arm64,sha256 FROM singbox_releases WHERE version='legacy'").Scan(&signatureAMD, &signatureARM, &digest); err != nil || signatureAMD != "" || signatureARM != "" || digest != "legacy-digest" {
			t.Fatal("legacy manifest migration", err)
		}
		var migrated int
		var subToken, mrsToken string
		if err := d.QueryRow("SELECT sub_token,mrs_token FROM users WHERE uid='u'").Scan(&subToken, &mrsToken); err != nil || subToken != "old-sub" || mrsToken == "" || mrsToken == subToken {
			t.Fatal("legacy user token backfill", err)
		}
		if pass == 0 {
			firstMRS = mrsToken
		} else if mrsToken != firstMRS {
			t.Fatal("reopening the database rotated an existing credential")
		}
		if err := d.QueryRow("SELECT count(*) FROM users JOIN user_passkey_credentials JOIN singbox_releases WHERE must_enroll_passkey=0 AND init_password_hash='' AND init_password_expires_at=0").Scan(&migrated); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow("SELECT count(*) FROM user_mrs_configs JOIN node_uptime_buckets JOIN config_snapshots").Scan(&migrated); err != nil {
			t.Fatal(err)
		}
		var filter string
		if err := d.QueryRow("SELECT value FROM system_settings WHERE key='panel_node_filter'").Scan(&filter); err != nil || filter != db.Defaults["panel_node_filter"] {
			t.Fatal(filter, err)
		}
		var core, desired string
		var traffic, sortOrder int
		wantOrder := 100
		if pass == 1 {
			wantOrder = 10
		}
		err = d.QueryRow("SELECT core_version,desired_core_version,traffic_used_bytes,sort_order FROM nodes WHERE node_token='existing'").Scan(&core, &desired, &traffic, &sortOrder)
		if err != nil || core != "" || desired != "" || traffic != 123 || sortOrder != wantOrder {
			t.Fatalf("migrated row = %q %q %d %d, %v", core, desired, traffic, sortOrder, err)
		}
		if pass == 0 {
			if _, err := d.Exec("UPDATE nodes SET sort_order=10 WHERE node_token='existing'"); err != nil {
				t.Fatal(err)
			}
		}
		wantBase := "https://sub.example.com/downloads"
		if pass == 1 {
			wantBase = "https://custom.example/releases"
		}
		for key, want := range map[string]string{"singbox_target_version": "", "singbox_release_base": wantBase, "singbox_sha256_amd64": "", "singbox_sha256_arm64": ""} {
			var value string
			if err := d.QueryRow("SELECT value FROM system_settings WHERE key=?", key).Scan(&value); err != nil || value != want {
				t.Fatalf("setting %s = %q, %v", key, value, err)
			}
		}
		if _, err := d.Exec("UPDATE system_settings SET value='https://custom.example/releases' WHERE key='singbox_release_base'"); err != nil {
			t.Fatal(err)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLegacyManagedRelayMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-relay.db")
	d, err := db.Open(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Exec(`ALTER TABLE endpoints DROP COLUMN relay_managed;
		ALTER TABLE endpoints DROP COLUMN relay_listen_port;
		ALTER TABLE endpoints DROP COLUMN relay_target_host;
		ALTER TABLE endpoints DROP COLUMN relay_target_port;
		INSERT INTO nodes(id,code,name,node_token) VALUES(7,'landing','Landing','a'),(8,'relay','Relay','b');
		INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password) VALUES(2,'u','user','sub','uuid','pw');
		INSERT INTO endpoints(id,name,protocol,physical_node_id,relay_node_id,inbound_tag,listen_port,client_host,client_port)
		VALUES(23,'existing','vless',7,8,'in',443,'relay.example',9443);
		INSERT INTO traffic_hourly(hour_ts,user_id,endpoint_id,up_bytes,down_bytes) VALUES(3600,2,23,33,44)`)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 2; pass++ {
		d, err := db.Open(path, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		var managed, listenPort, targetPort int
		var host string
		err = d.QueryRow(`SELECT relay_managed,relay_listen_port,relay_target_host,relay_target_port
			FROM endpoints e JOIN traffic_hourly t ON t.endpoint_id=e.id
			WHERE e.id=23 AND e.name='existing' AND physical_node_id=7 AND relay_node_id=8
			AND client_port=9443 AND t.up_bytes=33 AND t.down_bytes=44`).Scan(&managed, &listenPort, &host, &targetPort)
		if err != nil || managed != pass || (pass == 0 && (listenPort != 0 || host != "" || targetPort != 0)) ||
			(pass == 1 && (listenPort != 8444 || host != "landing.example" || targetPort != 8443)) {
			t.Fatalf("pass %d: managed=%d listen=%d host=%q target=%d err=%v", pass, managed, listenPort, host, targetPort, err)
		}
		if pass == 0 {
			for _, stmt := range []string{"UPDATE endpoints SET relay_managed=2", "UPDATE endpoints SET relay_target_port=65536", "UPDATE endpoints SET relay_listen_port=-1", "UPDATE endpoints SET relay_listen_port=65536"} {
				if _, err := d.Exec(stmt); err == nil {
					t.Fatalf("missing constraint: %s", stmt)
				}
			}
			if _, err := d.Exec("UPDATE endpoints SET relay_managed=1, relay_listen_port=8444, relay_target_host='landing.example', relay_target_port=8443"); err != nil {
				t.Fatal(err)
			}
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRepairSharedMRSTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "partial.db")
	d, err := db.Open(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Exec(`INSERT INTO users(uid,username,sub_token,mrs_token,proxy_uuid,hy2_password) VALUES
		('a','A','sub-a','sub-a','a','a'),('b','B','sub-b','','b','b'),('c','C','sub-c','stable','c','c');
		UPDATE system_settings SET value='(?i)my-custom-filter' WHERE key='panel_node_filter'`)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d, err = db.Open(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var valid int
	if err := d.QueryRow(`SELECT count(DISTINCT mrs_token) FROM users WHERE mrs_token<>'' AND mrs_token NOT IN (SELECT sub_token FROM users) AND (uid<>'c' OR mrs_token='stable')`).Scan(&valid); err != nil || valid != 3 {
		t.Fatal("partial migration did not preserve separate credentials", valid, err)
	}
	if _, err := d.Exec("UPDATE users SET mrs_token='stable' WHERE uid='a'"); err == nil {
		t.Fatal("duplicate MRS credential accepted")
	}
	var filter string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='panel_node_filter'").Scan(&filter); err != nil || filter != "(?i)my-custom-filter" {
		t.Fatal("custom panel filter changed during migration", filter, err)
	}
}

func TestSchemaPragmasAndFirstBoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db #1.sqlite")
	// A stale, world-readable pathname must never determine the new token's mode.
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), ".initial_recovery_token"), []byte("obsolete"), 0644); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	d, err := db.Open(path, &b)
	if err != nil {
		t.Fatal(err)
	}
	var mode string
	for k, want := range map[string]string{"journal_mode": "wal", "synchronous": "1", "busy_timeout": "5000", "foreign_keys": "1", "temp_store": "2"} {
		if err = d.QueryRow("PRAGMA " + k).Scan(&mode); err != nil || mode != want {
			t.Fatalf("%s=%q, %v", k, mode, err)
		}
	}
	if d.Stats().MaxOpenConnections != 1 {
		t.Fatal("connection pool")
	}
	var count int
	if err = d.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table'").Scan(&count); err != nil || count != 19 {
		t.Fatal(count, err)
	}
	secretPath := filepath.Join(filepath.Dir(path), ".initial_recovery_token")
	if strings.TrimSpace(b.String()) != secretPath {
		t.Fatal("bootstrap output must contain only the token path")
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("token mode %v", info.Mode())
	}
	token := strings.TrimSpace(string(data))
	var hash string
	if err = d.QueryRow("SELECT recovery_token_hash FROM admins WHERE username='admin'").Scan(&hash); err != nil || hash != fmt.Sprintf("%x", sha256.Sum256([]byte(token))) {
		t.Fatal("token digest")
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	d, err = db.Open(path, &b)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if b.Len() != 0 {
		t.Fatal("repeated initial credential")
	}
}
