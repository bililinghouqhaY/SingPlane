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
		INSERT INTO nodes(code,name,node_token,traffic_used_bytes) VALUES('de2','Germany','existing',123);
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

func TestRepairSharedMRSTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "partial.db")
	d, err := db.Open(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Exec(`INSERT INTO users(uid,username,sub_token,mrs_token,proxy_uuid,hy2_password) VALUES
		('a','A','sub-a','sub-a','a','a'),('b','B','sub-b','','b','b'),('c','C','sub-c','stable','c','c');
		UPDATE system_settings SET value='(?i)德国-2|DE2' WHERE key='panel_node_filter'`)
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
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='panel_node_filter'").Scan(&filter); err != nil || filter != "(?i)panel|control|edge-1" {
		t.Fatal("panel filter migration", filter, err)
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
	if err = d.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table'").Scan(&count); err != nil || count != 13 {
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
