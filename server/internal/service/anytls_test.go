package service

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"singplane/server/internal/db"
)

// This is intentionally independent of the current bootstrap schema. The traffic
// FK uses ON DELETE CASCADE, as on the deployed database.
const legacyAnyTLSFixture = `
CREATE TABLE nodes(id INTEGER PRIMARY KEY);
CREATE TABLE users(id INTEGER PRIMARY KEY, uid TEXT NOT NULL UNIQUE);
CREATE TABLE endpoints(
 id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,
 protocol TEXT NOT NULL CHECK(protocol IN ('vless', 'hysteria2')),
 physical_node_id INTEGER NOT NULL REFERENCES nodes,
 relay_node_id INTEGER REFERENCES nodes CHECK(relay_node_id IS NULL OR relay_node_id!=physical_node_id),
 tag_suffix TEXT NOT NULL, inbound_tag TEXT NOT NULL, listen_port INTEGER NOT NULL CHECK(listen_port BETWEEN 1 AND 65535),
 tls_cert_pem TEXT NOT NULL DEFAULT '', UNIQUE(physical_node_id,tag_suffix), UNIQUE(physical_node_id,inbound_tag)
) STRICT;
CREATE INDEX idx_custom_endpoints ON endpoints(listen_port);
CREATE TABLE traffic_hourly(hour_ts INTEGER NOT NULL, user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
 endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE, up_bytes INTEGER NOT NULL, down_bytes INTEGER NOT NULL,
 PRIMARY KEY(hour_ts,user_id,endpoint_id)) STRICT;
INSERT INTO nodes VALUES (5),(8);
INSERT INTO users VALUES (12,'alice'),(15,'bob');
INSERT INTO endpoints VALUES (37,'Direct','vless',5,NULL,'a','in-a',443,''),(94,'Relay','hysteria2',5,8,'b','in-b',445,'original');
INSERT INTO traffic_hourly VALUES (3600,12,37,11,22),(7200,15,94,44,55);
`

func anyTLSFixture(t *testing.T, schema string) *sql.DB {
	t.Helper()
	d, err := sql.Open("sqlite", ":memory:?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	d.SetMaxOpenConns(1)
	t.Cleanup(func() { d.Close() })
	if _, err := d.Exec(schema); err != nil {
		t.Fatal(err)
	}
	return d
}

func anyTLSRows(t *testing.T, d *sql.DB, query string) []db.Record {
	t.Helper()
	result, err := db.Rows(context.Background(), d, query)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestMigrateAnyTLSLegacy(t *testing.T) {
	ctx := context.Background()
	d := anyTLSFixture(t, legacyAnyTLSFixture)
	const endpoints = "SELECT id,name,protocol,physical_node_id,relay_node_id,tag_suffix,inbound_tag,listen_port,tls_cert_pem FROM endpoints ORDER BY id"
	const traffic = "SELECT * FROM traffic_hourly ORDER BY hour_ts"
	oldEndpoints, oldTraffic := anyTLSRows(t, d, endpoints), anyTLSRows(t, d, traffic)
	if err := MigrateAnyTLSSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(oldEndpoints, anyTLSRows(t, d, endpoints)) || !reflect.DeepEqual(oldTraffic, anyTLSRows(t, d, traffic)) {
		t.Fatal("legacy endpoints or traffic changed")
	}
	const credentials = "SELECT id,anytls_password FROM users ORDER BY id"
	passwords := anyTLSRows(t, d, credentials)
	if len(passwords) != 2 || passwords[0]["anytls_password"] == "" || passwords[1]["anytls_password"] == "" || passwords[0]["anytls_password"] == passwords[1]["anytls_password"] {
		t.Fatal("credentials were not uniquely backfilled")
	}
	if _, err := d.Exec("INSERT INTO endpoints(id,name,protocol,physical_node_id,tag_suffix,inbound_tag,listen_port) VALUES(100,'TLS','anytls',8,'a','tls',8443)"); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAnyTLSSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(passwords, anyTLSRows(t, d, credentials)) {
		t.Fatal("repeat migration rotated credentials")
	}
	if issues := anyTLSRows(t, d, "PRAGMA foreign_key_check"); len(issues) != 0 {
		t.Fatalf("unexpected FK issues: %v", issues)
	}
	for _, query := range []string{
		"INSERT INTO traffic_hourly VALUES(0,12,999,0,0)",
		"UPDATE endpoints SET protocol='unknown' WHERE id=100",
		"UPDATE endpoints SET tag_suffix='a' WHERE id=94",
		"UPDATE endpoints SET inbound_tag='in-a' WHERE id=94",
		"UPDATE endpoints SET listen_port=0 WHERE id=37",
		"UPDATE users SET anytls_password=(SELECT anytls_password FROM users WHERE id=12) WHERE id=15",
	} {
		if _, err := d.Exec(query); err == nil {
			t.Fatalf("constraint was lost: %s", query)
		}
	}
	if result := anyTLSRows(t, d, "SELECT anytls_padding_scheme FROM endpoints INDEXED BY idx_custom_endpoints ORDER BY listen_port"); len(result) != 3 || result[0]["anytls_padding_scheme"] != "" {
		t.Fatal("missing endpoint or padding default")
	}
}

func TestMigrateAnyTLSExistingCheck(t *testing.T) {
	d := anyTLSFixture(t, strings.Replace(legacyAnyTLSFixture, "'hysteria2'))", "'hysteria2', 'anytls'))", 1))
	if _, err := d.Exec("ALTER TABLE users ADD COLUMN anytls_password TEXT NOT NULL DEFAULT ''; UPDATE users SET anytls_password='keep' WHERE id=12"); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAnyTLSSchema(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if row := anyTLSRows(t, d, "SELECT anytls_password,anytls_padding_scheme FROM users,endpoints WHERE users.id=12 LIMIT 1")[0]; row["anytls_password"] != "keep" || row["anytls_padding_scheme"] != "" {
		t.Fatal("partial upgrade was not preserved")
	}
}

func TestMigrateAnyTLSRollsBackAndRestoresFK(t *testing.T) {
	d := anyTLSFixture(t, legacyAnyTLSFixture)
	if _, err := d.Exec("PRAGMA foreign_keys=OFF; INSERT INTO traffic_hourly VALUES(1,12,900,0,0); PRAGMA foreign_keys=ON"); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAnyTLSSchema(context.Background(), d); err == nil || !strings.Contains(err.Error(), "traffic_hourly") {
		t.Fatalf("expected broken FK error, got %v", err)
	}
	if result := anyTLSRows(t, d, "PRAGMA foreign_keys")[0]["foreign_keys"]; result != int64(1) {
		t.Fatal("foreign key enforcement was not restored")
	}
	if ddl := anyTLSRows(t, d, endpointDDLQuery)[0]["sql"].(string); strings.Contains(ddl, "'anytls'") {
		t.Fatal("broken migration committed")
	}
	if len(anyTLSRows(t, d, "SELECT * FROM pragma_table_info('users') WHERE name='anytls_password'")) != 0 {
		t.Fatal("partial user migration committed")
	}
}

func TestAnyTLSPadding(t *testing.T) {
	encode := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	recommended := DefaultAnyTLSPaddingScheme()
	for _, lines := range [][]string{{}, recommended, {strings.Repeat("界", 256)}} {
		parsed, err := ParseAnyTLSPaddingScheme(encode(lines))
		if err != nil || !reflect.DeepEqual(parsed, lines) {
			t.Fatalf("unexpected result %v, %v", parsed, err)
		}
	}
	if got, err := ParseAnyTLSPaddingScheme(" \t\n"); got != nil || err != nil {
		t.Fatal("blank scheme is not a default")
	}
	for _, raw := range []string{"null", "{}", "[", "[1]", "[null]", `[""]`, `["   "]`, `["a\nb"]`, `["a\u0085b"]`, encode([]string{strings.Repeat("x", 257)}), encode(strings.Split(strings.Repeat("x,", 32)+"x", ","))} {
		if _, err := ParseAnyTLSPaddingScheme(raw); err == nil {
			t.Fatalf("invalid scheme accepted: %q", raw)
		}
	}
}

func TestAnyTLSRecords(t *testing.T) {
	e := db.Record{"protocol": "anytls", "name": "TLS", "inbound_tag": "in", "tag_suffix": "tls", "listen_addr": "::", "listen_port": 8443, "client_host": "example.org", "client_port": 443, "tls_sni": "tls.example", "tls_cert_pem": "cert", "tls_key_pem": "key", "allow_gold": int64(1), "skip_cert_verify": int64(1)}
	users := []db.Record{{"uid": "one", "tier": "gold", "anytls_password": "new", "hy2_password": "old"}, {"uid": "two", "tier": "gold", "hy2_password": "fallback"}, {"uid": "three", "tier": "normal"}}
	want := db.Record{"protocol": "anytls", "tag": "in", "tag_suffix": "tls", "listen": "::", "listen_port": 8443, "tls_sni": "tls.example", "tls_cert_pem": "cert", "tls_key_pem": "key", "users": []db.Record{{"uid": "one", "password": "new"}, {"uid": "two", "password": "fallback"}}}
	in, err := BuildAnyTLSInboundRecord(e, users)
	if err != nil || !reflect.DeepEqual(in, want) {
		t.Fatalf("inbound = %#v, %v", in, err)
	}
	wantProxy := db.Record{"name": "TLS", "type": "anytls", "server": "example.org", "port": 443, "password": "new", "sni": "tls.example", "skip-cert-verify": true, "udp": true, "client-fingerprint": "chrome", "idle-session-check-interval": 30, "idle-session-timeout": 30, "min-idle-session": 0}
	if p := BuildAnyTLSMihomoProxy(e, "new"); !reflect.DeepEqual(p, wantProxy) {
		t.Fatalf("proxy = %#v", p)
	}
	e["anytls_padding_scheme"] = `["stop=8"]`
	for _, raw := range []string{"h2, http/1.1", `["h2","http/1.1"]`} {
		e["tls_alpn"] = raw
		in, err := BuildAnyTLSInboundRecord(e, users)
		if err != nil || !reflect.DeepEqual(in["anytls_padding_scheme"], []string{"stop=8"}) || !reflect.DeepEqual(in["tls_alpn"], []string{"h2", "http/1.1"}) {
			t.Fatalf("explicit options = %#v, %v", in, err)
		}
		if p := BuildAnyTLSMihomoProxy(e, "new"); !reflect.DeepEqual(p["alpn"], in["tls_alpn"]) {
			t.Fatal("client and server ALPN differ")
		}
	}
	e["anytls_padding_scheme"] = "{}"
	if _, err := BuildAnyTLSInboundRecord(e, users); err == nil {
		t.Fatal("invalid padding passed generation")
	}
	e["tls_sni"], e["tls_alpn"], e["skip_cert_verify"] = "", "[]", int64(0)
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	cert := srv.Certificate().Raw
	e["tls_cert_pem"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
	p := BuildAnyTLSMihomoProxy(e, "fallback")
	digest := sha256.Sum256(cert)
	if p["sni"] != nil || p["alpn"] != nil || p["skip-cert-verify"] != false || p["fingerprint"] != hex.EncodeToString(digest[:]) {
		t.Fatal("unexpected TLS options for a self-signed endpoint")
	}
	// Even when skip_cert_verify=1, valid tls_cert_pem must still pin fingerprint and enforce verification.
	e["skip_cert_verify"] = int64(1)
	pPinned := BuildAnyTLSMihomoProxy(e, "fallback")
	if pPinned["skip-cert-verify"] != false || pPinned["fingerprint"] != hex.EncodeToString(digest[:]) {
		t.Fatalf("expected AnyTLS with valid tls_cert_pem to pin fingerprint and force skip-cert-verify=false: %#v", pPinned)
	}
	// Fail-closed when user record omits tier.
	e["anytls_padding_scheme"] = ""
	e["allow_gold"] = int64(0)
	inNoTier, err := BuildAnyTLSInboundRecord(e, []db.Record{{"uid": "missing-tier", "anytls_password": "pw"}})
	if err != nil || len(inNoTier["users"].([]db.Record)) != 0 {
		t.Fatalf("expected missing tier user to be excluded, got %#v (%v)", inNoTier, err)
	}
}
