package handler_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"singplane/server/internal/config"
	"singplane/server/internal/db"
	"singplane/server/internal/handler"
	"strings"
	"testing"
)

type client struct {
	t       *testing.T
	app     http.Handler
	cookies map[string]*http.Cookie
	remote  string
}

func (c *client) call(method, path, body string, status int) *httptest.ResponseRecorder {
	c.t.Helper()
	r := httptest.NewRequest(method, "http://localhost:3002"+path, strings.NewReader(body))
	r.Header.Set("Origin", "http://localhost:3002")
	if c.remote != "" {
		r.RemoteAddr = c.remote
	}
	for _, v := range c.cookies {
		r.AddCookie(v)
	}
	w := httptest.NewRecorder()
	c.app.ServeHTTP(w, r)
	if w.Code != status {
		c.t.Fatalf("%s %s -> %d want %d: %s", method, path, w.Code, status, w.Body)
	}
	for _, k := range w.Result().Cookies() {
		if k.MaxAge < 0 {
			delete(c.cookies, k.Name)
		} else {
			c.cookies[k.Name] = k
		}
	}
	return w
}
func jsonObject(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}
func setup(t *testing.T) (*client, *sql.DB, string) {
	t.Helper()
	var out bytes.Buffer
	d, err := db.Open(filepath.Join(t.TempDir(), "api.db"), &out)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	h, err := handler.New(d, config.Config{RPID: "localhost", RPOrigins: []string{"http://localhost:3002"}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatal(err)
	}
	return &client{t: t, app: h, cookies: map[string]*http.Cookie{}}, d, strings.TrimSpace(string(data))
}
func login(c *client, token string) {
	c.call("POST", "/api/v1/auth/recovery/login", `{"username":"admin","recovery_token":"`+token+`"}`, 200)
}

func TestManualTrafficCalibration(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	const nodes = "/api/v1/admin/nodes"
	const users = "/api/v1/admin/users"
	check := func(method, path, body string, want map[string]any) {
		t.Helper()
		got := jsonObject(t, c.call(method, path, body, 200))
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s %s %s: %s = %v, want %v", method, path, body, k, got[k], v)
			}
		}
	}
	exec := func(stmt string) {
		t.Helper()
		if _, err := d.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, invalid := range []string{"-1", "0.5", `"1"`, "true", "null", "9223372036854775808"} {
		c.call("POST", nodes, `{"name":"Test","code":"test","traffic_used_bytes":`+invalid+"}", 400)
		for _, key := range []string{"upload_bytes", "download_bytes"} {
			c.call("POST", users, `{"username":"Test","`+key+`":`+invalid+"}", 400)
		}
	}
	check("POST", nodes, `{"code":"test","name":"Test","traffic_used_bytes":1000,"traffic_quota_bytes":1000}`,
		map[string]any{"traffic_used_bytes": 1000.0, "status": "paused_quota"})
	check("PUT", nodes+"/1", `{"status":"active"}`, map[string]any{"status": "paused_quota"})
	exec("UPDATE nodes SET alert_80_sent=1,alert_98_sent=1 WHERE id=1")
	node := nodes + "/1"
	c.call("PUT", node, `{"traffic_used_bytes":-1}`, 400)
	check("PUT", node, `{"auto_pause_percent":90,"traffic_used_bytes":900}`,
		map[string]any{"status": "paused_quota", "alert_80_sent": 1.0, "alert_98_sent": 1.0})
	check("PUT", node, `{"traffic_used_bytes":800,"status":"paused_quota"}`,
		map[string]any{"status": "paused_quota", "alert_80_sent": 1.0, "alert_98_sent": 0.0})
	check("PUT", node, `{"traffic_used_bytes":799}`,
		map[string]any{"status": "active", "alert_80_sent": 0.0, "traffic_used_bytes": 799.0})

	check("POST", users, `{"username":"Test","upload_bytes":120,"download_bytes":380,"traffic_limit_bytes":500}`,
		map[string]any{"upload_bytes": 120.0, "download_bytes": 380.0, "status": "exceeded"})
	check("PUT", users+"/1", `{"status":"active"}`, map[string]any{"status": "exceeded"})
	exec("UPDATE users SET alert_80_sent=1,alert_100_sent=1 WHERE id=1")
	user := users + "/1"
	c.call("PUT", user, `{"upload_bytes":-1}`, 400)
	c.call("PUT", user, `{"upload_bytes":0,"download_bytes":-1}`, 400)
	check("PUT", user, `{"download_bytes":380}`,
		map[string]any{"status": "exceeded", "alert_80_sent": 1.0, "alert_100_sent": 1.0, "upload_bytes": 120.0})
	check("PUT", user, `{"upload_bytes":20}`,
		map[string]any{"status": "active", "alert_80_sent": 1.0, "alert_100_sent": 0.0, "download_bytes": 380.0})
	check("PUT", user, `{"upload_bytes":10,"download_bytes":180}`,
		map[string]any{"status": "active", "alert_80_sent": 0.0, "upload_bytes": 10.0, "download_bytes": 180.0})
	check("PUT", user, `{"traffic_limit_bytes":190}`, map[string]any{"status": "exceeded"})
	check("PUT", user, `{"traffic_limit_bytes":191}`, map[string]any{"status": "active"})
	check("PUT", node, `{"traffic_quota_bytes":800}`, map[string]any{"status": "paused_quota"})
	check("PUT", node, `{"auto_pause_percent":100}`, map[string]any{"status": "active"})
	check("PUT", node, `{"auto_pause_percent":90}`, map[string]any{"status": "paused_quota"})
	check("PUT", node, `{"traffic_quota_bytes":0}`, map[string]any{"status": "active"})

}

func TestAdminAndAuthRoutes(t *testing.T) {
	c, _, token := setup(t)
	base := "/api/v1/admin"
	c.call("GET", "/healthz", "", 200)
	c.call("GET", "/dashboard", "", 200)
	c.call("GET", "/api/v1/wrong", "", 404)
	if j := jsonObject(t, c.call("GET", "/api/v1/auth/status", "", 200)); j["authenticated"] != false || j["admin"] != nil || j["initialized"] != true {
		t.Fatal(j)
	}
	c.call("GET", base+"/users", "", 401)
	c.call("POST", "/api/v1/auth/passkey/register/begin", "", 401)
	c.call("POST", "/api/v1/auth/recovery/login", `{"username":"admin","recovery_token":"wrong"}`, 401)
	login(c, token)
	session := c.cookies["singplane_session"]
	if session == nil || !session.HttpOnly || session.SameSite != http.SameSiteStrictMode {
		t.Fatal("session flags")
	}
	c.call("GET", base+"/passkeys", "", 200)
	c.call("DELETE", base+"/passkeys/missing", "", 404)
	if j := jsonObject(t, c.call("GET", "/api/v1/auth/status", "", 200)); j["authenticated"] != true {
		t.Fatal(j)
	}
	u := jsonObject(t, c.call("POST", base+"/users", `{"username":"Alice","tier":"gold"}`, 200))
	for _, k := range []string{"uid", "sub_token", "mrs_token", "proxy_uuid", "hy2_password"} {
		if u[k] == nil || u[k] == "" {
			t.Fatal(k)
		}
	}
	if u["sub_token"] == u["mrs_token"] {
		t.Fatal("user created with shared tokens")
	}
	c.call("PUT", base+"/users/1", `{"traffic_limit_bytes":1000,"reset_day":2}`, 200)
	c.call("POST", base+"/users/1/reset-traffic", "", 200)
	rotated := jsonObject(t, c.call("POST", base+"/users/1/rotate-token", "", 200))
	if rotated["sub_token"] == u["sub_token"] || rotated["mrs_token"] == u["mrs_token"] || rotated["sub_token"] == rotated["mrs_token"] {
		t.Fatal("rotation")
	}
	c.call("GET", "/sub/"+u["sub_token"].(string), "", 404)
	node := jsonObject(t, c.call("POST", base+"/nodes", `{"code":"edge-b","name":"Germany"}`, 200))
	if node["node_token"] == "" {
		t.Fatal("missing node token")
	}
	c.call("PUT", base+"/nodes/1", `{"traffic_quota_bytes":1000}`, 200)
	c.call("POST", base+"/endpoints", `{"name":"Edge-B","physical_node_id":1,"inbound_tag":"v-de","protocol":"vless","listen_port":443,"client_port":8443,"client_host":"de.example"}`, 200)
	c.call("PUT", base+"/endpoints/1", `{"allow_normal":true}`, 200)
	nodes := jsonObject(t, c.call("GET", base+"/nodes", "", 200))["items"].([]any)
	nodeInfo := nodes[0].(map[string]any)
	if nodeInfo["online"] != false || nodeInfo["endpoint_count"] != float64(1) {
		t.Fatal(nodeInfo)
	}
	c.call("GET", base+"/users", "", 200)
	endpoints := jsonObject(t, c.call("GET", base+"/endpoints", "", 200))["items"].([]any)
	if endpoints[0].(map[string]any)["physical_node_code"] != "edge-b" {
		t.Fatal("endpoint join")
	}
	c.call("GET", base+"/nodes/1/install-cmd", "", 200)
	c.call("POST", base+"/nodes/1/reset-traffic", "", 200)
	c.call("POST", "/api/v1/agent/sync", `{"report_id":"first"}`, 401)
	req := httptest.NewRequest("POST", "/api/v1/agent/sync", strings.NewReader(`{"report_id":"first","sys_stats":{"mem_rss_kb":4200,"core_alive":true},"traffic":[]}`))
	req.Header.Set("Authorization", "Bearer "+node["node_token"].(string))
	w := httptest.NewRecorder()
	c.app.ServeHTTP(w, req)
	if w.Code != 200 || jsonObject(t, w)["need_sync"] != true {
		t.Fatal("agent sync", w.Body)
	}
	dash := jsonObject(t, c.call("GET", base+"/dashboard", "", 200))
	if dash["summary"].(map[string]any)["online_nodes"] != float64(1) {
		t.Fatal(dash)
	}
	c.call("GET", base+"/settings", "", 200)
	c.call("PUT", base+"/settings", `{"sub_enable_fakeip":"false"}`, 200)
	c.call("PUT", base+"/settings", `{"_last_maintenance":"1"}`, 400)
	if j := jsonObject(t, c.call("POST", base+"/settings/test-telegram", "", 200)); j["ok"] != false || j["error"] == "" {
		t.Fatal("test telegram", j)
	}
	c.call("DELETE", base+"/nodes/1", "", 409)
	c.call("DELETE", base+"/endpoints/1", "", 200)
	c.call("DELETE", base+"/nodes/1", "", 200)
	c.call("DELETE", base+"/users/1", "", 200)
	c.call("POST", "/api/v1/auth/logout", "", 200)
	c.cookies["singplane_session"] = session
	c.call("GET", base+"/dashboard", "", 401)
}
