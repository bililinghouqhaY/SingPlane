package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

// BackupValidationDB supplies the production constraints without opening or
// initializing a panel database. Each caller gets its own private connection.
func BackupValidationDB(ctx context.Context) (*sql.DB, error) {
	d, err := sql.Open("sqlite", ":memory:?_pragma=foreign_keys(ON)")
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(1)
	if _, err = d.ExecContext(ctx, schema); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

const Template = `dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [1.1.1.1, 8.8.8.8]
proxies: []
proxy-groups:
  - name: SingPlane
    type: select
    proxies: [DIRECT]
rule-providers: {}
rules: ['MATCH,SingPlane']
`

var Defaults = map[string]string{
	"sub_domain": "", "panel_domain": "", "mrs_domain": "", "mrs_global_config": "",
	"panel_proxy_group": "SingPlane 面板专线", "panel_node_filter": "(?i)panel|control|edge-1", "panel_group_hidden": "true",
	"tg_bot_token": "", "tg_chat_id": "", "tg_enabled": "false", "clash_template_yaml": Template,
	"sub_enable_ipv6": "false", "sub_enable_fakeip": "true", "sub_base_url": "https://sub.example.com",
	"panel_base_url": "https://panel.example.com", "legacy_tier_tokens": "{}",
	"singbox_target_version": "", "singbox_release_base": "https://sub.example.com/downloads",
	"singbox_sha256_amd64": "", "singbox_sha256_arm64": "",
	"agent_target_version": "", "agent_release_base": "https://sub.example.com/downloads",
	"agent_sha256_amd64": "", "agent_sha256_arm64": "",
	"sub_audit_enabled": "true", "sub_leak_window_minutes": "60",
	"sub_leak_ip_threshold": "5", "sub_leak_req_threshold": "30",
	"probe_enabled": "true", "probe_interval_minutes": "360", "probe_timeout_secs": "6",
	"sec_block_private_egress": "true", "sec_block_smtp_egress": "true",
	"sec_block_bt_egress": "true", "sec_track_active_ips": "true",
	"active_ip_window_minutes": "10", "active_ip_limit": "4",
	"token_bruteforce_window_minutes": "10", "token_bruteforce_threshold": "25",
	"auto_ban_minutes": "30", "hourly_traffic_spike_gb": "30",
}

func Token() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

var ErrUserIdentityChanged = errors.New("user identity has changed")

// UserUID reads the member identity in the transaction that will mutate the row.
func UserUID(ctx context.Context, tx *sql.Tx, id any, expected string) (string, error) {
	var uid string
	if err := tx.QueryRowContext(ctx, "SELECT uid FROM users WHERE id=?", id).Scan(&uid); err != nil {
		return "", err
	}
	if expected != "" && expected != uid {
		return "", ErrUserIdentityChanged
	}
	return uid, nil
}

func UserTokenInUse(ctx context.Context, tx *sql.Tx, token string) (bool, error) {
	var used bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE sub_token=?1 OR (mrs_token<>'' AND mrs_token=?1))
		OR EXISTS(SELECT 1 FROM json_each((SELECT value FROM system_settings WHERE key='legacy_tier_tokens')) WHERE key=?1)`, token).Scan(&used)
	return used, err
}

// FreshUserToken generates a token unused by either subscription endpoint or legacy aliases.
func FreshUserToken(ctx context.Context, tx *sql.Tx) (string, error) {
	for {
		token := Token()
		used, err := UserTokenInUse(ctx, tx, token)
		if err != nil {
			return "", err
		}
		if !used {
			return token, nil
		}
	}
}

func RotateMRSToken(ctx context.Context, tx *sql.Tx, id any) (string, error) {
	token, err := FreshUserToken(ctx, tx)
	if err != nil {
		return "", err
	}
	var updatedID int64
	err = tx.QueryRowContext(ctx, "UPDATE users SET mrs_token=?,updated_at=unixepoch() WHERE id=? RETURNING id", token, id).Scan(&updatedID)
	return token, err
}

func Open(path string, output io.Writer) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(abs); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("database path cannot be a symlink")
	}
	file, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	_ = os.Chmod(abs, 0600)
	params := url.Values{}
	for _, v := range []string{"journal_mode(WAL)", "synchronous(NORMAL)", "busy_timeout(5000)", "foreign_keys(ON)", "temp_store(MEMORY)"} {
		params.Add("_pragma", v)
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: params.Encode()}
	if filepath.VolumeName(abs) != "" {
		uri.Path = "/" + uri.Path
	}
	conn, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	if err = initialize(conn, filepath.Dir(abs), output); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
func initialize(conn *sql.DB, dir string, output io.Writer) error {
	tx, err := conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(schema); err != nil {
		return err
	}
	for _, column := range []string{"signature_amd64", "signature_arm64"} {
		if _, err := tx.Exec("ALTER TABLE singbox_releases ADD COLUMN " + column + " TEXT NOT NULL DEFAULT ''"); err != nil && !strings.Contains(err.Error(), "duplicate column name: "+column) {
			return err
		}
	}
	for _, column := range []string{"core_version", "desired_core_version", "desired_agent_version"} {
		_, err := tx.Exec("ALTER TABLE nodes ADD COLUMN " + column + " TEXT NOT NULL DEFAULT ''")
		if err != nil && !strings.Contains(err.Error(), "duplicate column name: "+column) {
			return err
		}
	}
	if _, err := tx.Exec("ALTER TABLE nodes ADD COLUMN probe_requested_at INTEGER NOT NULL DEFAULT 0"); err != nil && !strings.Contains(err.Error(), "duplicate column name: probe_requested_at") {
		return err
	}
	for _, column := range []string{"last_tcp_conns", "last_udp_conns"} {
		if _, err := tx.Exec("ALTER TABLE nodes ADD COLUMN " + column + " INTEGER NOT NULL DEFAULT 0"); err != nil && !strings.Contains(err.Error(), "duplicate column name: "+column) {
			return err
		}
	}
	if _, err := tx.Exec("ALTER TABLE nodes ADD COLUMN traffic_reset_day INTEGER NOT NULL DEFAULT 0 CHECK(traffic_reset_day BETWEEN 0 AND 31)"); err != nil && !strings.Contains(err.Error(), "duplicate column name: traffic_reset_day") {
		return err
	}
	if _, err := tx.Exec("ALTER TABLE nodes ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 100"); err != nil && !strings.Contains(err.Error(), "duplicate column name: sort_order") {
		return err
	}
	if _, err := tx.Exec("ALTER TABLE nodes ADD COLUMN retiring_at INTEGER NOT NULL DEFAULT 0"); err != nil && !strings.Contains(err.Error(), "duplicate column name: retiring_at") {
		return err
	}
	for _, field := range []string{
		"anytls_padding_scheme TEXT NOT NULL DEFAULT ''",
		"relay_managed INTEGER NOT NULL DEFAULT 0 CHECK(relay_managed IN (0,1))",
		"relay_listen_port INTEGER NOT NULL DEFAULT 0 CHECK(relay_listen_port BETWEEN 0 AND 65535)",
		"relay_target_host TEXT NOT NULL DEFAULT ''",
		"relay_target_port INTEGER NOT NULL DEFAULT 0 CHECK(relay_target_port BETWEEN 0 AND 65535)",
	} {
		column, _, _ := strings.Cut(field, " ")
		if _, err := tx.Exec("ALTER TABLE endpoints ADD COLUMN " + field); err != nil && !strings.Contains(err.Error(), "duplicate column name: "+column) {
			return err
		}
	}
	for _, field := range []string{"init_password_hash TEXT NOT NULL DEFAULT ''", "init_password_expires_at INTEGER NOT NULL DEFAULT 0", "must_enroll_passkey INTEGER NOT NULL DEFAULT 0", "mrs_token TEXT NOT NULL DEFAULT ''", "anytls_password TEXT NOT NULL DEFAULT ''"} {
		column, _, _ := strings.Cut(field, " ")
		if _, err := tx.Exec("ALTER TABLE users ADD COLUMN " + field); err != nil && !strings.Contains(err.Error(), "duplicate column name: "+column) {
			return err
		}
	}
	if _, err := tx.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_anytls_password ON users(anytls_password) WHERE anytls_password <> ''"); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE users SET mrs_token='' WHERE mrs_token<>'' AND mrs_token IN (SELECT sub_token FROM users)"); err != nil {
		return err
	}
	if _, err := tx.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_mrs_token ON users(mrs_token) WHERE mrs_token <> ''"); err != nil {
		return err
	}
	ctx := context.Background()
	missing, err := Rows(ctx, tx, "SELECT id FROM users WHERE mrs_token=''")
	if err != nil {
		return err
	}
	for _, row := range missing {
		if _, err := RotateMRSToken(ctx, tx, row["id"]); err != nil {
			return err
		}
	}
	missingAnyTLS, err := Rows(ctx, tx, "SELECT id FROM users WHERE anytls_password=''")
	if err != nil {
		return err
	}
	for _, row := range missingAnyTLS {
		if _, err := tx.Exec("UPDATE users SET anytls_password=? WHERE id=?", Token(), row["id"]); err != nil {
			return err
		}
	}
	for k, v := range Defaults {
		if _, err = tx.Exec("INSERT OR IGNORE INTO system_settings VALUES(?,?)", k, v); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("INSERT OR IGNORE INTO system_settings VALUES('_last_maintenance',unixepoch())"); err != nil {
		return err
	}
	if _, err := tx.Exec("ALTER TABLE admins ADD COLUMN auth_revision INTEGER NOT NULL DEFAULT 0"); err != nil && !strings.Contains(err.Error(), "duplicate column name: auth_revision") {
		return err
	}
	if _, err := tx.Exec(`CREATE TRIGGER IF NOT EXISTS admin_recovery_revision AFTER UPDATE OF recovery_token_hash ON admins
	WHEN NEW.recovery_token_hash!=OLD.recovery_token_hash BEGIN
	UPDATE admins SET auth_revision=auth_revision+1 WHERE id=NEW.id; END;
	CREATE TRIGGER IF NOT EXISTS admin_enroll_revision AFTER INSERT ON passkey_credentials BEGIN
	UPDATE admins SET auth_revision=auth_revision+1 WHERE id=NEW.admin_id; END;
	CREATE TRIGGER IF NOT EXISTS admin_remove_revision AFTER DELETE ON passkey_credentials BEGIN
	UPDATE admins SET auth_revision=auth_revision+1 WHERE id=OLD.admin_id; END`); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO system_settings VALUES('_member_descriptor_key',?)", Token()); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO system_settings VALUES('_sub_audit_key',?)", Token()); err != nil {
		return err
	}
	var snapDDL string
	if err := tx.QueryRow("SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='table' AND name='config_snapshots'").Scan(&snapDDL); err != nil {
		return err
	}
	if snapDDL != "" && !strings.Contains(snapDDL, "'sub'") {
		for _, stmt := range []string{
			`CREATE TABLE config_snapshots_v2 (
 id INTEGER PRIMARY KEY,
 label TEXT NOT NULL,
 kind TEXT NOT NULL DEFAULT 'manual' CHECK(kind IN ('manual','auto_pre_restore','scheduled')),
 scope TEXT NOT NULL DEFAULT 'full' CHECK(scope IN ('full','mrs','sub')),
 sha256 TEXT NOT NULL,
 size_bytes INTEGER NOT NULL,
 stats_json TEXT NOT NULL DEFAULT '{}',
 payload_gz BLOB NOT NULL,
 created_by TEXT NOT NULL DEFAULT 'admin',
 created_at INTEGER NOT NULL DEFAULT (unixepoch())
)`,
			`INSERT INTO config_snapshots_v2(id,label,kind,scope,sha256,size_bytes,stats_json,payload_gz,created_by,created_at)
 SELECT id,label,kind,scope,sha256,size_bytes,stats_json,payload_gz,created_by,created_at FROM config_snapshots`,
			`DROP TABLE config_snapshots`,
			`ALTER TABLE config_snapshots_v2 RENAME TO config_snapshots`,
			`CREATE INDEX IF NOT EXISTS idx_config_snapshots_created ON config_snapshots(created_at DESC)`,
		} {
			if _, err := tx.Exec(stmt); err != nil {
				return err
			}
		}
	}
	// Upgraded installations may already have both a passkey and a live bootstrap secret.
	if _, err := tx.Exec("UPDATE admins SET recovery_token_hash='' WHERE recovery_token_hash!='' AND EXISTS(SELECT 1 FROM passkey_credentials WHERE admin_id=admins.id)"); err != nil {
		return err
	}
	// Preserve the known fleet manifest when opening a legacy database.
	if _, err := tx.Exec(`INSERT OR IGNORE INTO singbox_releases(version,arch,sha256)
		SELECT CASE WHEN substr(v.value,1,1)='v' THEN substr(v.value,2) ELSE v.value END,
		       substr(s.key,length('singbox_sha256_')+1), lower(s.value)
		FROM system_settings v JOIN system_settings s ON s.key IN ('singbox_sha256_amd64','singbox_sha256_arm64')
		WHERE v.key='singbox_target_version' AND v.value!='' AND length(s.value)=64 AND s.value NOT GLOB '*[^a-fA-F0-9]*'`); err != nil {
		return err
	}
	token := Token()
	digest := sha256.Sum256([]byte(token))
	result, err := tx.Exec("INSERT INTO admins(username,display_name,recovery_token_hash) SELECT 'admin','Administrator',? WHERE NOT EXISTS (SELECT 1 FROM admins)", hex.EncodeToString(digest[:]))
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return tx.Commit()
	}
	path := filepath.Join(dir, ".initial_recovery_token")
	// Publish a complete, private file before committing the only usable hash.
	secret, err := os.CreateTemp(dir, ".recovery-*")
	if err != nil {
		return err
	}
	defer os.Remove(secret.Name())
	if err = secret.Chmod(0600); err == nil {
		_, err = fmt.Fprintln(secret, token)
	}
	if err == nil {
		err = secret.Sync()
	}
	closeErr := secret.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(secret.Name(), path); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, path)
	return err
}

type Querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}
type Record = map[string]any

func Rows(ctx context.Context, q Querier, stmt string, args ...any) ([]Record, error) {
	rows, err := q.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := []Record{}
	for rows.Next() {
		v := make([]any, len(cols))
		ptr := make([]any, len(cols))
		for i := range v {
			ptr[i] = &v[i]
		}
		if err = rows.Scan(ptr...); err != nil {
			return nil, err
		}
		row := Record{}
		for i, k := range cols {
			row[k] = v[i]
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
