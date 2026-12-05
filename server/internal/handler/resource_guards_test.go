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
	for _, edit := range []string{`{"remark":"Updated"}`, `{"traffic_limit_bytes":1000}`} {
		c.call("PUT", users+"/1?expected_uid=stale", edit, 409)
		c.call("PUT", users+"/99?expected_uid=current", edit, 404)
		c.call("PUT", users+"/1?expected_uid=current", edit, 200)
	}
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

func TestManagedRelayEndpointValidation(t *testing.T) {
	c, _, recovery := setup(t)
	login(c, recovery)
	const nodes = "/api/v1/admin/nodes"
	const endpoints = "/api/v1/admin/endpoints"
	c.call("POST", nodes, `{"code":"landing","name":"Landing"}`, 200)
	c.call("POST", nodes, `{"code":"relay","name":"Relay"}`, 200)
	const newEndpoint = `{"name":"example","protocol":"vless","inbound_tag":"v","physical_node_id":1,"listen_port":443,"client_host":"relay.example","client_port":7443,"relay_managed":true,"relay_target_host":"old.example","relay_target_port":8443,"relay_listen_port":8444}`
	checkCleared := func(row map[string]any) {
		t.Helper()
		if row["relay_node_id"] != nil || row["relay_listen_port"] != float64(0) || row["relay_managed"] != float64(0) || row["relay_target_host"] != "" || row["relay_target_port"] != float64(0) {
			t.Fatalf("expected cleared relay fields, got %+v", row)
		}
	}
	checkCleared(jsonObject(t, c.call("POST", endpoints, newEndpoint, 200)))
	const path = endpoints + "/1"
	c.call("PUT", path, `{"relay_node_id":2,"relay_managed":true}`, 400)
	c.call("PUT", path, `{"relay_node_id":1,"relay_managed":true,"relay_target_host":"landing.example"}`, 400)
	row := jsonObject(t, c.call("PUT", path, `{"relay_node_id":2,"relay_managed":true,"relay_target_host":" [2001:db8::10] ","relay_target_port":65535,"relay_listen_port":65535}`, 200))
	if row["relay_managed"] != float64(1) || row["relay_listen_port"] != float64(65535) || row["relay_target_host"] != "2001:db8::10" {
		t.Fatal("managed flag or bracketed IPv6 was not normalized")
	}
	for _, host := range []string{
		"", " ", "https://host.example", "host/path", "a b", "a\tb", "a\n", "host:443", "[2001:db8::1]:443", "[example]", "[192.0.2.1]",
		"127.2.3.4", "::1", "0.0.0.0", "::", "::ffff:127.9.8.7", "169.254.42.42", "fe9f::1", "fe80::1%eth0",
		"LOCALHOST.", "www.LocalHost", "Metadata.Google.Internal.", "127.1", "2130706433", "0x7f000001", "127.0.0.1.",
		"a..example", "-a.example", "a-.example", "bad_name", strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 127) + "b",
	} {
		c.call("PUT", path, string(encodeJSON(t, map[string]any{"relay_target_host": host})), 400)
	}
	for _, body := range []string{`{"relay_target_port":-1}`, `{"relay_target_port":65536}`, `{"relay_target_port":0.5}`, `{"relay_target_port":true}`,
		`{"relay_listen_port":-1}`, `{"relay_listen_port":65536}`, `{"relay_listen_port":0.5}`, `{"relay_listen_port":true}`, `{"relay_listen_port":"8444"}`, `{"relay_listen_port":null}`,
		`{"relay_target_host":42}`, `{"relay_managed":2}`, `{"relay_managed":"1"}`, `{"relay_managed":null}`} {
		c.call("PUT", path, body, 400)
	}
	for _, host := range []string{"10.0.0.1", "fd00::1", "my-landing.example", "single-label", "landing.example."} {
		row = jsonObject(t, c.call("PUT", path, fmt.Sprintf(`{"relay_managed":1,"relay_target_port":0,"relay_target_host":%q}`, host), 200))
		if row["relay_target_host"] != host || row["relay_target_port"] != float64(0) {
			t.Fatal(row)
		}
	}
	c.call("PUT", path, `{"relay_managed":false}`, 200)
	c.call("PUT", path, `{"relay_managed":0}`, 200)
	c.call("PUT", path, `{"relay_managed":1}`, 200)
	checkCleared(jsonObject(t, c.call("PUT", path, `{"relay_node_id":null}`, 200)))
}

func TestManagedRelayListenerConflicts(t *testing.T) {
	c, _, recovery := setup(t)
	login(c, recovery)
	const nodes = "/api/v1/admin/nodes"
	const endpoints = "/api/v1/admin/endpoints"
	for _, name := range []string{"one", "two", "three"} {
		c.call("POST", nodes, fmt.Sprintf(`{"code":%q,"name":%q}`, name, name), 200)
	}
	const physical = `{"name":"physical","protocol":"vless","inbound_tag":"p","physical_node_id":2,"listen_port":7443,"client_host":"relay.example","client_port":1443}`
	const relay = `{"name":"forward","protocol":"vless","inbound_tag":"r","physical_node_id":1,"listen_port":443,"client_host":"relay.example","client_port":7443,"relay_node_id":2,"relay_managed":1,"relay_target_host":"landing.example"}`
	c.call("POST", endpoints, physical, 200)
	c.call("POST", endpoints, relay, 400)
	c.call("PUT", endpoints+"/1", `{"enabled":false}`, 200)
	c.call("POST", endpoints, relay, 200)
	c.call("POST", endpoints, strings.Replace(relay, `"forward"`, `"same listener"`, 1), 400)
	c.call("PUT", endpoints+"/1", `{"enabled":true}`, 400)
	c.call("PUT", endpoints+"/2", `{"name":"updated forward"}`, 200)
	c.call("DELETE", endpoints+"/1", "", 200)
	c.call("POST", endpoints, physical, 400)
	c.call("POST", endpoints, strings.Replace(physical, "vless", "hysteria2", 1), 200)
	second := strings.ReplaceAll(strings.Replace(relay, `"physical_node_id":1`, `"physical_node_id":3`, 1), `"forward"`, `"second"`)
	c.call("POST", endpoints, second, 400)
	c.call("POST", endpoints, strings.Replace(second, `"relay_managed":1`, `"relay_managed":0`, 1), 200)
	c.call("PUT", endpoints+"/4", `{"relay_managed":true}`, 400)
	c.call("PUT", endpoints+"/2", `{"protocol":"hysteria2"}`, 400)
	c.call("PUT", endpoints+"/2", `{"enabled":false}`, 200)
	c.call("PUT", endpoints+"/4", `{"relay_managed":1}`, 200)
	c.call("PUT", endpoints+"/2", `{"enabled":1}`, 400)
}

func TestManagedRelayNATListenerConflicts(t *testing.T) {
	c, _, recovery := setup(t)
	login(c, recovery)
	const endpoints = "/api/v1/admin/endpoints"
	for _, name := range []string{"landing1", "relay", "landing2"} {
		c.call("POST", "/api/v1/admin/nodes", fmt.Sprintf(`{"code":%q,"name":%q}`, name, name), 200)
	}
	const physical = `{"name":"physical","protocol":"vless","inbound_tag":"p","physical_node_id":2,"listen_port":8444,"client_host":"relay.example","client_port":443}`
	managed := func(landing, clientPort, localPort int) string {
		return fmt.Sprintf(`{"name":"forward%d","protocol":"vless","inbound_tag":"r","physical_node_id":%d,"listen_port":443,"client_host":"relay.example","client_port":%d,"relay_node_id":2,"relay_managed":1,"relay_listen_port":%d,"relay_target_host":"landing.example"}`, landing, landing, clientPort, localPort)
	}
	c.call("POST", endpoints, physical, 200)
	c.call("POST", endpoints, managed(1, 59425, 8444), 400)
	c.call("PUT", endpoints+"/1", `{"listen_port":59425}`, 200)
	c.call("POST", endpoints, managed(1, 59425, 8444), 200)
	c.call("PUT", endpoints+"/1", `{"listen_port":8444}`, 400)
	c.call("PUT", endpoints+"/2", `{"relay_listen_port":0}`, 400)
	c.call("POST", endpoints, managed(3, 5443, 8444), 400)
	c.call("POST", endpoints, managed(3, 8444, 0), 400)
	c.call("POST", endpoints, managed(3, 59425, 8445), 200)
	c.call("PUT", endpoints+"/3", `{"relay_listen_port":8444}`, 400)
	c.call("PUT", endpoints+"/2", `{"client_port":8445}`, 200)
	c.call("PUT", endpoints+"/2", `{"relay_listen_port":0}`, 400)
	c.call("PUT", endpoints+"/3", `{"enabled":false}`, 200)
	c.call("PUT", endpoints+"/2", `{"relay_listen_port":0}`, 200)
	c.call("PUT", endpoints+"/3", `{"enabled":true}`, 400)
	c.call("PUT", endpoints+"/1", `{"listen_port":8444}`, 200)
	c.call("PUT", endpoints+"/1", `{"listen_port":8445}`, 400)
}
