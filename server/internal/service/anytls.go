package service

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"singplane/server/internal/db"
)

var legacyProtocolCheck = regexp.MustCompile(`(?i)\bcheck\s*\(\s*protocol\s+in\s*\(\s*'vless'\s*,\s*'hysteria2'\s*\)\s*\)`)

const endpointDDLQuery = "SELECT sql FROM sqlite_master WHERE type='table' AND name='endpoints'"

// MigrateAnyTLSSchema must run outside the startup schema transaction.
func MigrateAnyTLSSchema(ctx context.Context, conn *sql.DB) (err error) {
	c, err := conn.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	var ddl string
	if err := c.QueryRowContext(ctx, endpointDDLQuery).Scan(&ddl); err != nil {
		return err
	}
	if !strings.Contains(strings.ToLower(ddl), "'anytls'") {
		// PRAGMA foreign_keys is connection-local and ignored inside a transaction.
		defer func() {
			if _, resetErr := c.ExecContext(context.WithoutCancel(ctx), "PRAGMA foreign_keys=ON"); resetErr != nil {
				_ = c.Raw(func(any) error { return driver.ErrBadConn })
				err = errors.Join(err, fmt.Errorf("restore foreign keys: %w", resetErr))
			}
		}()
		if _, err := c.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
			return err
		}
	}
	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ensureAnyTLSColumn(ctx, tx, "users", "anytls_password"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_users_anytls_password ON users(anytls_password) WHERE anytls_password <> ''`); err != nil {
		return err
	}
	missing, err := db.Rows(ctx, tx, "SELECT id FROM users WHERE anytls_password=''")
	if err != nil {
		return err
	}
	for _, row := range missing {
		if _, err := tx.ExecContext(ctx, "UPDATE users SET anytls_password=? WHERE id=?", db.Token(), row["id"]); err != nil {
			return err
		}
	}
	if err := tx.QueryRowContext(ctx, endpointDDLQuery).Scan(&ddl); err != nil {
		return err
	}
	if !strings.Contains(strings.ToLower(ddl), "'anytls'") {
		if err := rebuildAnyTLSEndpoints(ctx, tx, ddl); err != nil {
			return err
		}
	}
	if err := ensureAnyTLSColumn(ctx, tx, "endpoints", "anytls_padding_scheme"); err != nil {
		return err
	}
	// Check before commit too so a broken reference rolls back the entire migration.
	if err := checkAnyTLSForeignKeys(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if _, err := c.ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		return err
	}
	return checkAnyTLSForeignKeys(ctx, c)
}

func ensureAnyTLSColumn(ctx context.Context, tx *sql.Tx, table, column string) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)", table, column).Scan(&exists); err != nil || exists {
		return err
	}
	_, err := tx.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN "+column+" TEXT NOT NULL DEFAULT ''")
	return err
}

func rebuildAnyTLSEndpoints(ctx context.Context, tx *sql.Tx, ddl string) error {
	// Retain deployed columns, defaults, constraints and STRICT mode verbatim.
	start := strings.IndexByte(ddl, '(')
	if start < 0 || len(legacyProtocolCheck.FindAllStringIndex(ddl, -1)) != 1 {
		return errors.New("unrecognized endpoints protocol constraint")
	}
	create := "CREATE TABLE endpoints_new " + legacyProtocolCheck.ReplaceAllString(ddl[start:], "CHECK(protocol IN ('vless','hysteria2','anytls'))")
	objects, err := db.Rows(ctx, tx, `SELECT sql FROM sqlite_master WHERE tbl_name='endpoints' AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type, name`)
	if err != nil {
		return err
	}
	for _, stmt := range []string{create, "INSERT INTO endpoints_new SELECT * FROM endpoints", "DROP TABLE endpoints", "ALTER TABLE endpoints_new RENAME TO endpoints"} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	for _, obj := range objects {
		if _, err := tx.ExecContext(ctx, obj["sql"].(string)); err != nil {
			return err
		}
	}
	return nil
}

func checkAnyTLSForeignKeys(ctx context.Context, q db.Querier) error {
	var table, parent string
	var rowID sql.NullInt64
	var fkID int
	err := q.QueryRowContext(ctx, "PRAGMA foreign_key_check").Scan(&table, &rowID, &parent, &fkID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("foreign key violation in %s row %v referencing %s (constraint %d)", table, rowID, parent, fkID)
}

func ParseAnyTLSPaddingScheme(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var lines []string
	if err := json.Unmarshal([]byte(raw), &lines); err != nil || lines == nil {
		return nil, errors.New("AnyTLS padding scheme must be a JSON array of strings")
	}
	if len(lines) > 32 {
		return nil, errors.New("AnyTLS padding scheme exceeds 32 entries")
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "" || utf8.RuneCountInString(line) > 256 || strings.IndexFunc(line, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("invalid AnyTLS padding scheme entry %d", i+1)
		}
	}
	return lines, nil
}

func DefaultAnyTLSPaddingScheme() []string {
	return []string{"stop=8", "0=30-30", "1=100-400", "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000", "3=9-9,500-1000", "4=500-1000", "5=500-1000", "6=500-1000", "7=500-1000"}
}

func anyTLSALPN(e db.Record) []string {
	raw, _ := e["tls_alpn"].(string)
	var values []string
	if json.Unmarshal([]byte(raw), &values) != nil {
		values = strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	}
	var names []string
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			names = append(names, v)
		}
	}
	return names
}

func anyTLSFlag(v any) bool {
	return v == int64(1) || v == 1 || v == true
}

func BuildAnyTLSInboundRecord(e db.Record, users []db.Record) (db.Record, error) {
	raw, _ := e["anytls_padding_scheme"].(string)
	lines, err := ParseAnyTLSPaddingScheme(raw)
	if err != nil {
		return nil, err
	}
	in := db.Record{"protocol": "anytls", "tag": e["inbound_tag"], "tag_suffix": e["tag_suffix"], "listen": e["listen_addr"], "listen_port": e["listen_port"], "tls_sni": e["tls_sni"], "tls_cert_pem": e["tls_cert_pem"], "tls_key_pem": e["tls_key_pem"]}
	if len(lines) > 0 {
		in["anytls_padding_scheme"] = lines
	}
	if names := anyTLSALPN(e); len(names) > 0 {
		in["tls_alpn"] = names
	}
	members := make([]db.Record, 0, len(users))
	for _, u := range users {
		tier, ok := u["tier"].(string)
		if !ok || !anyTLSFlag(e["allow_"+tier]) {
			continue
		}
		password, _ := u["anytls_password"].(string)
		if password == "" {
			password, _ = u["hy2_password"].(string)
		}
		members = append(members, db.Record{"uid": u["uid"], "password": password})
	}
	in["users"] = members
	return in, nil
}

func BuildAnyTLSMihomoProxy(e db.Record, password string) map[string]any {
	p := map[string]any{
		"name": e["name"], "type": "anytls", "server": e["client_host"], "port": e["client_port"], "password": password,
		"skip-cert-verify": anyTLSFlag(e["skip_cert_verify"]), "udp": true, "client-fingerprint": "chrome",
		"idle-session-check-interval": 30, "idle-session-timeout": 30, "min-idle-session": 0,
	}
	if sni, _ := e["tls_sni"].(string); sni != "" {
		p["sni"] = sni
	}
	if names := anyTLSALPN(e); len(names) > 0 {
		p["alpn"] = names
	}
	raw, _ := e["tls_cert_pem"].(string)
	if block, _ := pem.Decode([]byte(raw)); block != nil && block.Type == "CERTIFICATE" {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			digest := sha256.Sum256(cert.Raw)
			p["fingerprint"] = hex.EncodeToString(digest[:])
			p["skip-cert-verify"] = false
		}
	}
	return p
}
