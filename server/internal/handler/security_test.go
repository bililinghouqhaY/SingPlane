package handler_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHeadersOriginAndRateLimits(t *testing.T) {
	c, _, token := setup(t)
	login(c, token)
	request := func(method, path, origin, ref string, session bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://panel.example"+path, nil)
		if session {
			secure := *c.cookies["singplane_session"]
			secure.Name = "__Host-singplane_session"
			r.AddCookie(&secure)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if ref != "" {
			r.Header.Set("Referer", ref)
		}
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/", "/admin", "/admin/settings", "/api/v1/missing", "/api/v1/admin/missing", "/sub/missing"} {
		resp := request("GET", path, "", "", false)
		for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy", "Content-Security-Policy", "Strict-Transport-Security"} {
			if resp.Header().Get(h) == "" {
				t.Fatalf("%s missing %s", path, h)
			}
		}
		switch {
		case strings.HasPrefix(path, "/api"):
			if resp.Code != 404 || jsonObject(t, resp)["error"] == nil {
				t.Fatal(path, resp.Code)
			}
		case !strings.HasPrefix(path, "/sub"):
			if resp.Code != 200 || !strings.Contains(resp.Header().Get("Content-Type"), "text/html") {
				t.Fatal(path, resp.Code)
			}
		}
	}
	const rotate = "/api/v1/admin/users/1/rotate-token"
	for _, ref := range []string{"", "https://foreign.example/"} {
		if request("POST", rotate, "", ref, true).Code != 403 {
			t.Fatal("accepted missing or foreign origin")
		}
	}
	if request("POST", rotate, "https://foreign.example", "http://localhost:3002/admin", true).Code != 403 {
		t.Fatal("ignored explicit Origin")
	}
	if request("POST", rotate, "", "http://localhost:3002/admin/users", true).Code != 404 {
		t.Fatal("trusted Referer rejected")
	}
	// Different realms, normalized member names, and signed sessions have separate budgets.
	for i := 0; i < 10; i++ {
		c.call("POST", "/api/v1/user-auth/init-login", `{"username":"Alice","password":"wrong"}`, 401)
	}
	c.call("POST", "/api/v1/user-auth/init-login", `{"username":"  aLiCe  ","password":"wrong"}`, 429)
	c.call("POST", "/api/v1/user-auth/init-login", `{"username":"Bob","password":"wrong"}`, 401)
	c.call("GET", "/api/v1/auth/status", "", 200)
	for i := 0; i < 19; i++ {
		c.call("GET", "/?token=absent", "", 404)
	}
	c.call("GET", "/sub/absent", "", 429)
	c.remote = "192.0.2.11:1000"
	c.call("GET", "/api/v1/auth/status", "", 200)
}

func TestAdminSecretRedactionAndPreservation(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	const root = "/api/v1/admin/"
	node := jsonObject(t, c.call("POST", root+"nodes", `{"name":"Test","code":"n"}`, 200))
	if node["node_token"] == nil || node["node_token"] == "" {
		t.Fatal("missing provisioning token")
	}
	list := func(resource string) map[string]any {
		return jsonObject(t, c.call("GET", root+resource, "", 200))["items"].([]any)[0].(map[string]any)
	}
	if _, ok := list("nodes")["node_token"]; ok {
		t.Fatal("listed node token")
	}
	if _, ok := jsonObject(t, c.call("PUT", root+"nodes/1", `{"region":"JP"}`, 200))["node_token"]; ok {
		t.Fatal("returned node token on update")
	}
	c.call("POST", root+"endpoints", `{"name":"Line","protocol":"vless","physical_node_id":1,"inbound_tag":"t","listen_port":443,"client_host":"n.example","client_port":443,"reality_private_key":"one","tls_key_pem":"two","hy2_obfs_password":"three"}`, 200)
	c.call("PUT", root+"endpoints/1", `{"tls_key_pem":"","hy2_obfs_password":""}`, 200)
	ep := list("endpoints")
	for _, k := range []string{"reality_private_key", "tls_key_pem", "hy2_obfs_password"} {
		if ep[k] != "" || ep["has_"+k] != true {
			t.Fatal(k)
		}
	}
	var intact bool
	if err := d.QueryRow("SELECT reality_private_key='one' AND tls_key_pem='two' AND hy2_obfs_password='three' FROM endpoints").Scan(&intact); err != nil || !intact {
		t.Fatal("secret overwritten", err)
	}
	for _, rate := range []string{"0.009", "100.1", "true"} {
		c.call("PUT", root+"endpoints/1", `{"rate_multiplier":`+rate+"}", 400)
	}
	for _, rate := range []string{"0.01", "100"} {
		c.call("PUT", root+"endpoints/1", `{"rate_multiplier":`+rate+"}", 200)
	}
	c.call("PUT", root+"settings", `{"tg_bot_token":"redact-test"}`, 200)
	c.call("PUT", root+"settings", `{"tg_bot_token":""}`, 200)
	settings := jsonObject(t, c.call("GET", root+"settings", "", 200))
	if settings["tg_bot_token"] != "" || settings["tg_bot_token_configured"] != "true" {
		t.Fatal("telegram redaction or preservation failed")
	}
	for _, k := range []string{"panel_base_url", "sub_base_url", "singbox_release_base"} {
		for _, u := range []string{"", "http://remote.example", "https://localhost@remote.example", "http://localhost.example"} {
			c.call("PUT", root+"settings", fmt.Sprintf(`{%q:%q}`, k, u), 400)
		}
		c.call("PUT", root+"settings", fmt.Sprintf(`{%q:"http://127.0.0.1:3002"}`, k), 200)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/agent/sync", strings.NewReader("invalid-json"))
	r.Header.Set("Authorization", "Bearer wrong")
	w := httptest.NewRecorder()
	c.app.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("agent parsed payload before checking token")
	}
}

func TestSignedSessionsHaveIndependentLoopbackBudgets(t *testing.T) {
	a, _, token := setup(t)
	a.remote = "127.0.0.1:1001"
	b := &client{t: t, app: a.app, cookies: map[string]*http.Cookie{}, remote: "127.0.0.1:1002"}
	login(a, token)
	login(b, token)
	for i := 0; i < 10; i++ {
		a.call("GET", "/api/v1/auth/status", "", 200)
	}
	a.call("GET", "/api/v1/auth/status", "", 429)
	b.call("GET", "/api/v1/auth/status", "", 200)
	for i := 0; i < 10; i++ {
		b.call("POST", "/api/v1/user-auth/init-login", `{"username":"admin","password":"wrong"}`, 401)
	}
	b.call("POST", "/api/v1/user-auth/init-login", `{"username":"ADMIN","password":"wrong"}`, 429)
	b.cookies = map[string]*http.Cookie{}
	login(b, token)
}
