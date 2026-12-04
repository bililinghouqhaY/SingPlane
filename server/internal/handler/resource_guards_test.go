package handler_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
)

func TestUserLegacyAliasLifecycle(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	const users = "/api/v1/admin/users"
	const aliases = `{"old":{"uid":"alice","tier":"gold"},"silver":{"uid":"alice","tier":"silver"},"other":{"uid":"bob","tier":"gold","label":"imported"}}`
	setting := "SELECT value FROM system_settings WHERE key='legacy_tier_tokens'"
	if _, err := d.Exec("UPDATE system_settings SET value=? WHERE key='legacy_tier_tokens'", aliases); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"sub_token", "mrs_token"} {
		c.call("POST", users, fmt.Sprintf(`{"username":"Alice","%s":"old"}`, field), 409)
	}
	c.call("POST", users, `{"username":"Alice","sub_token":"same","mrs_token":"same"}`, 409)
	u := jsonObject(t, c.call("POST", users, `{"username":"Alice","uid":"alice","sub_token":"personal","mrs_token":"personal-mrs"}`, 200))
	if u["sub_token"] != "personal" || u["mrs_token"] != "personal-mrs" {
		t.Fatal("user import did not preserve distinct supplied tokens")
	}
	c.call("POST", users, `{"username":"Bob","mrs_token":"personal"}`, 409)
	c.call("DELETE", users+"/1?expected_uid=bob", "", 409)
	if _, err := d.Exec(`CREATE TRIGGER prevent_prune BEFORE UPDATE ON system_settings WHEN OLD.key='legacy_tier_tokens'
		BEGIN SELECT RAISE(ABORT,'test prune failure'); END`); err != nil {
		t.Fatal(err)
	}
	c.call("DELETE", users+"/1?expected_uid=alice", "", 500)
	var raw string
	if err := d.QueryRow(setting).Scan(&raw); err != nil || raw != aliases {
		t.Fatalf("aliases changed after rejected deletion: %v", err)
	}
	if _, err := d.Exec("DROP TRIGGER prevent_prune"); err != nil {
		t.Fatal(err)
	}
	c.call("DELETE", users+"/1?expected_uid=alice", "", 200)
	if err := d.QueryRow(setting).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var remaining map[string]map[string]string
	if err := json.Unmarshal([]byte(raw), &remaining); err != nil || len(remaining) != 1 || !maps.Equal(remaining["other"], map[string]string{"uid": "bob", "tier": "gold", "label": "imported"}) {
		t.Fatalf("unexpected surviving aliases: %s", raw)
	}
	c.call("DELETE", users+"/1", "", 404)
}

func TestAdminUserIdentityGuards(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	const users = "/api/v1/admin/users"
	const mrs = "/api/v1/admin/mrs/users/1"
	u := jsonObject(t, c.call("POST", users, `{"uid":"current","username":"Current","upload_bytes":42,"download_bytes":7}`, 200))
	password := jsonObject(t, c.call("POST", users+"/1/init-password", "", 200))["init_password"]
	member := &client{t: t, app: c.app, cookies: map[string]*http.Cookie{}}
	member.call("POST", "/api/v1/user-auth/init-login", fmt.Sprintf(`{"username":"Current","password":%q}`, password), 200)

	detail := c.call("GET", mrs+"?expected_uid=stale", "", 409).Body.String()
	for _, private := range []string{"sub_url", "mrs_url", "override", u["sub_token"].(string), u["mrs_token"].(string)} {
		if strings.Contains(detail, private) {
			t.Fatal("MRS conflict disclosed detail")
		}
	}
	save := `{"mode":"inherit","enabled":false,"override":{},"expected_updated_at":0,"expected_uid":%q}`
	c.call("PUT", mrs, fmt.Sprintf(save, "stale"), 409)
	current := jsonObject(t, c.call("GET", mrs+"?expected_uid=current", "", 200))
	if current["enabled"] != true || current["updated_at"] != float64(0) {
		t.Fatal("MRS conflict altered settings")
	}
	c.call("PUT", mrs, fmt.Sprintf(save, "current"), 200)

	c.call("POST", users+"/1/init-password", `{"expected_uid":"stale"}`, 409)
	if status := jsonObject(t, member.call("GET", "/api/v1/user-auth/status", "", 200)); status["authenticated"] != true {
		t.Fatal("password conflict invalidated existing session or password proof")
	}
	c.call("POST", users+"/1/init-password", `{"expected_uid":"current"}`, 200)
	if status := jsonObject(t, member.call("GET", "/api/v1/user-auth/status", "", 200)); status["authenticated"] != false {
		t.Fatal("successful password reissue did not retire existing session")
	}

	for _, tc := range []struct {
		uid                      string
		status, upload, download int
	}{{"stale", 409, 42, 7}, {"current", 200, 0, 0}} {
		c.call("POST", users+"/1/reset-traffic?expected_uid="+tc.uid, "", tc.status)
		var up, down int
		if err := d.QueryRow("SELECT upload_bytes,download_bytes FROM users WHERE id=1").Scan(&up, &down); err != nil || up != tc.upload || down != tc.download {
			t.Fatalf("reset for %s: got (%d, %d), err %v", tc.uid, up, down, err)
		}
	}
}

func TestInstallCommandExpectedCode(t *testing.T) {
	c, _, recovery := setup(t)
	login(c, recovery)
	const nodes = "/api/v1/admin/nodes"
	u := jsonObject(t, c.call("POST", nodes, `{"name":"Current","code":"current"}`, 200))
	const cmd = nodes + "/1/install-cmd?expected_code="
	body := c.call("GET", cmd+"stale", "", 409).Body.String()
	if strings.Contains(body, u["node_token"].(string)) || strings.Contains(body, "command") {
		t.Fatal("node conflict disclosed installer details")
	}
	if current := jsonObject(t, c.call("GET", cmd+"current", "", 200)); current["node_token"] != u["node_token"] {
		t.Fatal("wrong installer token for current node")
	}
}

func TestEndpointCertificateValidation(t *testing.T) {
	c, _, recovery := setup(t)
	login(c, recovery)
	c.call("POST", "/api/v1/admin/nodes", `{"name":"HY2","code":"hy2"}`, 200)
	const endpoints = "/api/v1/admin/endpoints"
	const endpoint = `{"name":"HY2","physical_node_id":1,"inbound_tag":"hy","protocol":"hysteria2","listen_port":443,"client_port":443,"client_host":"example.test","tls_cert_pem":%q}`
	c.call("POST", endpoints, fmt.Sprintf(endpoint, "not a PEM"), 400)
	cert := jsonObject(t, c.call("POST", "/api/v1/admin/tools/generate-hy2-cert", "{}", 200))["tls_cert_pem"].(string)
	c.call("POST", endpoints, fmt.Sprintf(endpoint, cert), 200)
	const patch = `{"tls_cert_pem":%q}`
	for _, invalid := range []string{" ", "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----",
		"junk\n" + cert, cert + "junk", strings.ReplaceAll(cert, "CERTIFICATE", "PUBLIC KEY")} {
		c.call("PUT", endpoints+"/1", fmt.Sprintf(patch, invalid), 400)
	}
	stored := jsonObject(t, c.call("GET", endpoints, "", 200))["items"].([]any)[0].(map[string]any)
	if stored["tls_cert_pem"] != cert {
		t.Fatal("rejected update changed the stored certificate")
	}
	c.call("PUT", endpoints+"/1", fmt.Sprintf(patch, cert+cert), 200)
	c.call("PUT", endpoints+"/1", fmt.Sprintf(patch, ""), 200)
}
