package handler_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"singplane/server/internal/config"
	"singplane/server/internal/handler"
	"singplane/server/internal/service"
)

func TestMRSAdminAndHostRoutes(t *testing.T) {
	c, d, recovery := setup(t)
	const base = "/api/v1/admin/mrs"
	c.call("GET", base+"/global", "", 401)
	login(c, recovery)
	get := func(path string) map[string]any { return jsonObject(t, c.call("GET", base+path, "", 200)) }
	before := get("/global")
	if before["mrs_domain"] != "" || before["panel_proxy_group"] != "SingPlane 面板专线" {
		t.Fatal(before)
	}
	input := map[string]any{"config": before["config"], "mrs_domain": "mrs.example.com", "panel_domain": "panel.example.com"}
	c.call("PUT", base+"/global", string(encodeJSON(t, input)), 200)
	input["panel_node_filter"] = "("
	c.call("PUT", base+"/global", string(encodeJSON(t, input)), 400)
	if j := get("/global"); j["mrs_domain"] != "mrs.example.com" || j["panel_node_filter"] == "(" {
		t.Fatal(j)
	}
	c.call("PUT", "/api/v1/admin/settings", `{"sub_domain":"sub.example","panel_node_filter":"(?i)Edge-B"}`, 200)
	c.call("PUT", "/api/v1/admin/settings", `{"panel_domain":"temp/a"}`, 400)
	user := jsonObject(t, c.call("POST", "/api/v1/admin/users", `{"username":"Alice"}`, 200))
	token := user["sub_token"].(string)
	mrsToken := user["mrs_token"].(string)
	c.call("POST", "/api/v1/admin/users", `{"username":"Bob"}`, 200)
	detail := get("/users/1")
	if len(detail) != 10 || detail["mode"] != "inherit" || detail["enabled"] != true || detail["sub_url"] != "https://sub.example/sub/"+token || detail["mrs_url"] != "https://sub.example/mrs/"+mrsToken || detail["override"].(map[string]any)["extra_rules"] == nil {
		t.Fatal(detail)
	}
	c.call("GET", base+"/users/99", "", 404)
	body := `{"enabled":true,"mode":"inherit","node_prefix":"mine","override":{"extra_rules":[{"enabled":true,"category":"direct","rule":"DOMAIN,me.test,DIRECT"}]}}`
	c.call("PUT", base+"/users/1", body, 200)
	items := get("/users")["items"].([]any)
	summary := items[0].(map[string]any)
	if summary["mrs_url"] != nil || len(items) != 2 || len(summary) != 13 || summary["extra_groups_count"] != 0.0 || summary["extra_rules_count"] != 1.0 || summary["node_prefix"] != "mine" {
		t.Fatal(items)
	}
	imported := jsonObject(t, c.call("POST", base+"/import-yaml", `{"yaml":"proxy-groups: []\nrules: [\"MATCH,DIRECT\"]"}`, 200))
	if imported["config"] == nil || imported["warnings"] == nil {
		t.Fatal(imported)
	}
	c.call("POST", base+"/import-yaml", `{"yaml":"*unknown"}`, 400)
	preview := func(body string) map[string]any { return jsonObject(t, c.call("POST", base+"/preview", body, 200)) }
	p := preview(`{"user_id":1,"redact_token":true}`)
	out := p["yaml"].(string)
	if !strings.Contains(out, "<USER_SUB_TOKEN>") || strings.Contains(out, token) || !strings.Contains(out, "me.test") || p["stats"].(map[string]any)["providers"] != 1.0 {
		t.Fatal("preview contract", p["stats"])
	}
	if s := preview(`{"user_id":1,"redact_token":false}`)["yaml"].(string); !strings.Contains(s, token) {
		t.Fatal("live preview")
	}
	c.call("GET", "/mrs/"+token, "", 404)
	c.call("GET", "/sub/"+mrsToken, "", 404)
	c.call("GET", "/?token="+mrsToken+"&format=mrs", "", 404)
	if w := c.call("GET", "/mrs/"+mrsToken, "", 200); !strings.Contains(w.Body.String(), "singplane_nodes:") || !strings.Contains(w.Body.String(), "https://sub.example/sub/"+token) || !strings.Contains(w.Header().Get("Subscription-Userinfo"), "total=109951162777600;") {
		t.Fatal("MRS response", w.Header())
	}
	standard := c.call("GET", "/sub/"+token, "", 200).Body.String()
	for _, path := range []string{"/sub/" + token + "?format=mrs", "/?token=" + token + "&format=mrs"} {
		if w := c.call("GET", path, "", 200); w.Body.String() != standard || strings.Contains(standard, "singplane_nodes:") {
			t.Fatal("standard subscription changed with format query")
		}
	}
	for _, path := range []string{"/sub/" + token, "/?token=" + token} {
		for _, v := range []struct {
			host string
			mrs  bool
		}{{"MRS.EXAMPLE.COM:9443", false}, {"sub.example", false}, {"fake-mrs.example.com", false}} {
			r := httptest.NewRequest("GET", path, nil)
			r.Host = v.host
			w := httptest.NewRecorder()
			c.app.ServeHTTP(w, r)
			if w.Code != 200 || strings.Contains(w.Body.String(), "proxy-providers:") != v.mrs {
				t.Fatal(path, v, w.Code)
			}
		}
	}
	c.call("PUT", base+"/users/1", strings.Replace(body, "true", "false", 1), 200)
	c.call("GET", "/mrs/"+mrsToken, "", 404)
	c.call("GET", "/sub/"+token+"?format=mrs", "", 200)
	c.call("GET", "/sub/"+token, "", 200)
	c.call("PUT", base+"/users/1", body, 200)
	if _, err := d.Exec("UPDATE users SET status='disabled' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	c.call("GET", "/mrs/"+mrsToken, "", 404)
}

func TestMRSPortalStatusAndRotation(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	listen := func(stmt string, args ...any) {
		t.Helper()
		if _, err := d.Exec(stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	user := jsonObject(t, c.call("POST", "/api/v1/admin/users", `{"username":"Alice","tier":"gold"}`, 200))
	token := user["sub_token"].(string)
	mrsToken := user["mrs_token"].(string)
	c.call("PUT", "/api/v1/admin/settings", `{"sub_domain":"sub.example"}`, 200)
	listen("DELETE FROM system_settings WHERE key='mrs_domain'")
	for _, name := range []string{"A", "B"} {
		c.call("POST", "/api/v1/admin/nodes", fmt.Sprintf(`{"code":%q,"name":%q,"region":"DE"}`, name, name), 200)
	}
	c.call("POST", "/api/v1/admin/endpoints", `{"name":"A","protocol":"vless","physical_node_id":1,"inbound_tag":"a","listen_port":443,"client_host":"a.example","client_port":443}`, 200)
	c.call("POST", "/api/v1/admin/endpoints", `{"name":"B","protocol":"vless","physical_node_id":1,"relay_node_id":2,"inbound_tag":"b","tag_suffix":"relay","listen_port":444,"client_host":"b.example","client_port":443}`, 200)
	now := time.Now().Unix()
	listen("UPDATE nodes SET core_alive=1,last_seen_at=?", now)
	sample := func() {
		t.Helper()
		if err := service.RecordNodeUptimeSample(context.Background(), d, now); err != nil {
			t.Fatal(err)
		}
	}
	sample()
	listen("UPDATE nodes SET last_error='fault' WHERE id=2")
	sample()
	alice := &client{t: t, app: c.app, cookies: map[string]*http.Cookie{}, remote: "192.0.2.15:1234"}
	pw := jsonObject(t, c.call("POST", "/api/v1/admin/users/1/init-password", "", 200))["init_password"]
	const auth = "/api/v1/user-auth/"
	alice.call("POST", auth+"init-login", fmt.Sprintf(`{"username":"Alice","password":%q}`, pw), 200)
	key := authenticator(t, "Alice")
	alice.call("POST", auth+"passkey/register/finish?name=Key", key.register(challenge(t, alice, auth+"passkey/", "register", "")), 200)
	me := func() map[string]any { return jsonObject(t, alice.call("GET", "/api/v1/portal/me", "", 200)) }
	checkLinks := func(data map[string]any, token, mrsToken string) {
		t.Helper()
		for k, path := range map[string]string{"sub_url": "sub", "mrs_url": "mrs"} {
			link := "https://sub.example/" + path + "/" + token
			imp := "clash_import_url"
			if k == "mrs_url" {
				imp = "mrs_clash_import_url"
				link = "https://sub.example/mrs/" + mrsToken
			}
			if data[k] != link || data[imp] != "clash://install-config?url="+url.QueryEscape(link) {
				t.Fatal(k, data[k], data[imp])
			}
		}
		if data["mrs_enabled"] != true {
			t.Fatal("MRS unexpectedly disabled")
		}
	}
	j := me()
	checkLinks(j, token, mrsToken)
	member := j["user"].(map[string]any)
	if len(j) != 15 || j["sub_enabled"] != true || len(member) != 7 || member["username"] != "Alice" || len(j["passkeys"].([]any)) != 1 {
		t.Fatal("portal projections")
	}
	var summary struct {
		State  string
		Online int     `json:"online_count"`
		Total  int     `json:"total_count"`
		Hourly float64 `json:"overall_uptime_60h"`
		Daily  float64 `json:"overall_uptime_30d"`
	}
	if err := json.Unmarshal(encodeJSON(t, j["status_summary"]), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.State != "degraded" || summary.Online != 1 || summary.Total != 2 || summary.Hourly != 75 || summary.Daily != 75 {
		t.Fatal(summary)
	}
	items := j["endpoints"].([]any)
	direct, relay := items[0].(map[string]any), items[1].(map[string]any)
	if len(relay) != 9 || direct["online"] != true || relay["online"] != false || relay["uptime_60h"] != 50.0 || relay["uptime_30d"] != 50.0 || len(relay["bars_60h"].([]any)) != 60 || len(relay["bars_30d"].([]any)) != 30 {
		t.Fatal("endpoint health")
	}
	bars := relay["bars_60h"].([]any)
	var found bool
	for _, raw := range bars {
		bar := raw.(map[string]any)
		if bar["ts"] == float64(now-now%3600) {
			found = bar["ok"] == 1.0 && bar["fail"] == 1.0 && bar["pct"] == 50.0 && bar["status"] == "down"
		}
	}
	if !found {
		t.Fatal("relay sample")
	}
	listen(`UPDATE system_settings SET value=json_object('old-alias',json_object('uid',?1,'tier','gold'), 'previous-tier',json_object('uid',?1,'tier','silver'), 'other',json_object('uid','another','tier','gold')) WHERE key='legacy_tier_tokens'`, user["uid"])
	c.call("GET", "/?token=old-alias", "", 200)
	alice.call("POST", "/api/v1/portal/rotate-token", `{"expected_uid":"other-member"}`, 409)
	alice.call("POST", "/api/v1/portal/rotate-token", `{"scope":"invalid"}`, 400)
	c.call("GET", "/sub/"+token, "", 200)
	rotateScoped := func(scope string) (string, string) {
		t.Helper()
		updated := jsonObject(t, alice.call("POST", "/api/v1/portal/rotate-token", fmt.Sprintf(`{"scope":%q}`, scope), 200))
		var sub, mrs string
		if err := d.QueryRow("SELECT sub_token,mrs_token FROM users WHERE id=1").Scan(&sub, &mrs); err != nil {
			t.Fatal(err)
		}
		checkLinks(updated, sub, mrs)
		return sub, mrs
	}
	sub, mrs := rotateScoped("mrs")
	if sub != token || mrs == mrsToken {
		t.Fatal("MRS-only rotation changed the wrong credentials")
	}
	c.call("GET", "/?token=old-alias", "", 200)
	c.call("GET", "/mrs/"+mrsToken, "", 404)
	mrsToken = mrs
	sub, mrs = rotateScoped("sub")
	if sub == token || mrs != mrsToken {
		t.Fatal("sub-only rotation changed the wrong credentials")
	}
	c.call("GET", "/?token=old-alias", "", 404)
	c.call("GET", "/sub/"+token, "", 404)
	if w := c.call("GET", "/mrs/"+mrsToken, "", 200); !strings.Contains(w.Body.String(), "https://sub.example/sub/"+sub) {
		t.Fatal("MRS did not follow the rotated sub URL")
	}
	token = sub
	rot := jsonObject(t, alice.call("POST", "/api/v1/portal/rotate-token", string(encodeJSON(t, map[string]any{"expected_uid": user["uid"]})), 200))
	var remaining string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	var entries map[string]any
	if err := json.Unmarshal([]byte(remaining), &entries); err != nil || len(entries) != 1 || entries["other"] == nil {
		t.Fatal("rotation left unexpected aliases", err)
	}
	var next, nextMRS string
	if err := d.QueryRow("SELECT sub_token,mrs_token FROM users WHERE id=1").Scan(&next, &nextMRS); err != nil {
		t.Fatal(err)
	}
	if len(rot) != 11 || rot["sub_enabled"] != true || next == token || nextMRS == mrsToken || next == nextMRS {
		t.Fatal("rotation")
	}
	checkLinks(rot, next, nextMRS)
	c.call("GET", "/?token=old-alias", "", 404)
	c.call("GET", "/mrs/"+mrsToken, "", 404)
	c.call("GET", "/sub/"+token, "", 404)
	c.call("GET", "/mrs/"+nextMRS, "", 200)
	listen("INSERT INTO user_mrs_configs(user_id,enabled) VALUES(1,0)")
	j = me()
	if j["mrs_enabled"] != false || j["mrs_url"] != "" || j["mrs_clash_import_url"] != "" {
		t.Fatal("disabled MRS links")
	}
}

func TestMultipleConfiguredOrigins(t *testing.T) {
	_, d, _ := setup(t)
	t.Setenv("SINGPLANE_RP_ORIGINS", "https://panel.example, https://members.example")
	app, err := handler.New(d, config.Load())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		origin string
		code   int
	}{{"https://panel.example", 401}, {"https://members.example", 401}, {"https://unlisted.example", 403}} {
		req := httptest.NewRequest("PUT", "/api/v1/admin/mrs/global", strings.NewReader("{}"))
		req.Header.Set("Origin", test.origin)
		w := httptest.NewRecorder()
		app.ServeHTTP(w, req)
		if w.Code != test.code {
			t.Fatal(test, w.Code)
		}
	}
}

func TestMRSGuardsAndPreviewOverrides(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	const mrs = "/api/v1/admin/mrs"
	c.call("POST", "/api/v1/admin/users", `{"username":"Alice"}`, 200)
	global := jsonObject(t, c.call("GET", mrs+"/global", "", 200))["config"]
	if _, err := d.Exec("UPDATE system_settings SET value=? WHERE key='legacy_tier_tokens'", `{"hidden":{"uid":"alice","tier":"gold"}}`); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"legacy_tier_tokens", "mrs_global_config"} {
		c.call("PUT", "/api/v1/admin/settings", fmt.Sprintf(`{%q:"{}"}`, key), 400)
	}
	settings := jsonObject(t, c.call("GET", "/api/v1/admin/settings", "", 200))
	if settings["mrs_global_config"] != nil || settings["legacy_tier_tokens"] != "" {
		t.Fatal("private settings exposed")
	}
	body := map[string]any{"enabled": false, "mode": "inherit", "node_prefix": "test", "override": map[string]any{}, "expected_updated_at": 0}
	save := func(status int) map[string]any {
		return jsonObject(t, c.call("PUT", mrs+"/users/1", string(encodeJSON(t, body)), status))
	}
	v1 := save(200)["updated_at"].(float64)
	body["enabled"] = true
	save(409)
	if j := jsonObject(t, c.call("GET", mrs+"/users/1", "", 200)); j["enabled"] != false || j["updated_at"] != v1 {
		t.Fatal("stale update persisted")
	}
	body["expected_updated_at"] = v1
	if v2 := save(200)["updated_at"].(float64); v2 <= v1 {
		t.Fatal("version did not advance")
	}
	save(409)
	req := map[string]any{"global_config": global, "panel_domain": "draft.example", "panel_proxy_group": "PreviewOnly", "panel_node_filter": "draft-filter"}
	preview := jsonObject(t, c.call("POST", mrs+"/preview", string(encodeJSON(t, req)), 200))["yaml"].(string)
	for _, want := range []string{"DOMAIN,draft.example,PreviewOnly", "DOMAIN,draft.example,fake-ip", "filter: draft-filter"} {
		if !strings.Contains(preview, want) {
			t.Fatal("missing preview override", want)
		}
	}
	if saved := jsonObject(t, c.call("GET", mrs+"/global", "", 200)); saved["panel_domain"] == "draft.example" {
		t.Fatal("preview persisted draft")
	}
	req["panel_node_filter"] = "["
	c.call("POST", mrs+"/preview", string(encodeJSON(t, req)), 400)
	for _, field := range []string{"proxy_providers", "rule_providers"} {
		providers := []any{map[string]any{"name": "remote", "enabled": true, "url": "http://provider.example/path"}}
		cfg := map[string]any{field: providers}
		c.call("PUT", mrs+"/global", string(encodeJSON(t, map[string]any{"config": cfg})), 400)
		overrideField := field
		if field == "rule_providers" {
			overrideField = "extra_rule_providers"
		}
		delete(body, "expected_updated_at")
		body["override"] = map[string]any{overrideField: providers}
		save(400)
	}
}

func TestSubscriptionStudioSharedRoutingRevision(t *testing.T) {
	c, _, recovery := setup(t)
	login(c, recovery)
	const standard = "/api/v1/admin/sub-config/global"
	const mrs = "/api/v1/admin/mrs/global"
	get := func(path string) map[string]any {
		return jsonObject(t, c.call("GET", path, "", 200))
	}
	save := func(path string, draft map[string]any, domain string, status int) {
		body := map[string]any{"config": draft["config"], "expected_updated_at": draft["updated_at"], "panel_domain": domain}
		c.call("PUT", path, string(encodeJSON(t, body)), status)
	}
	subDraft, mrsDraft := get(standard), get(mrs)
	save(standard, subDraft, "first.example", 200)
	save(mrs, mrsDraft, "stale.example", 409)
	subDraft = get(standard)
	save(mrs, get(mrs), "second.example", 200)
	save(standard, subDraft, "stale.example", 409)
	subDraft = get(standard)
	save(mrs, get(mrs), "second.example", 200)
	save(standard, subDraft, "second.example", 200)
}

func TestMRSYAMLRequestLimits(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	user := jsonObject(t, c.call("POST", "/api/v1/admin/users", `{"username":"tester"}`, 200))
	var wide strings.Builder
	for i := 0; i < 1025; i++ {
		fmt.Fprintf(&wide, "key%d: 1\n", i)
	}
	for name, raw := range map[string]string{
		"mapping width":   wide.String(),
		"bytes":           "type: direct\nnote: " + strings.Repeat("x", 512<<10),
		"depth":           "type: direct\nx: " + strings.Repeat("[", 25) + "0" + strings.Repeat("]", 25),
		"nodes":           "type: direct\nx: [" + strings.Repeat("0,", 20000) + "]",
		"expanded-scalar": "type: direct\nx: &x " + strings.Repeat("a", 256<<10) + "\ny: *x",
		"aliases":         "type: direct\nx: &x 0\ny: [" + strings.Repeat("*x,", 65) + "]",
		"duplicate":       "type: direct\nx: 0\nx: 1",
	} {
		t.Run(name, func(t *testing.T) {
			c.call("PUT", "/api/v1/admin/settings", string(encodeJSON(t, map[string]string{"clash_template_yaml": raw})), 400)
			if _, err := d.Exec("UPDATE system_settings SET value=? WHERE key='clash_template_yaml'", raw); err != nil {
				t.Fatal(err)
			}
			if _, err := service.SubscriptionFor(context.Background(), d, user["sub_token"].(string), 0); err == nil {
				t.Fatal("unsafe stored template rendered")
			}
			c.call("POST", "/api/v1/admin/mrs/import-yaml", string(encodeJSON(t, map[string]string{"yaml": raw})), 400)
			proxies := []service.MRSCustomProxy{{Name: "one", Enabled: true, YAML: raw}}
			req := service.MRSPreviewRequest{GlobalConfig: &service.MRSConfig{CustomProxies: proxies}}
			c.call("POST", "/api/v1/admin/mrs/preview", string(encodeJSON(t, req)), 400)
		})
	}
}

func TestAdminSubscriptionLinkDisclosure(t *testing.T) {
	c, d, recovery := setup(t)
	const root = "/api/v1/admin/users"
	c.call("GET", root+"/1/subscription-links", "", 401)
	login(c, recovery)
	c.call("PUT", "/api/v1/admin/settings", `{"sub_domain":"sub.example"}`, 200)
	u := jsonObject(t, c.call("POST", root, `{"username":"Alice","uid":"alice","tier":"gold"}`, 200))
	token := u["sub_token"].(string)
	mrsToken := u["mrs_token"].(string)
	c.call("POST", root, fmt.Sprintf(`{"username":"Bob","sub_token":%q}`, mrsToken), 409)
	for _, path := range []string{root, "/api/v1/admin/mrs/users"} {
		w := c.call("GET", path, "", 200)
		item := jsonObject(t, w)["items"].([]any)[0].(map[string]any)
		for _, k := range []string{"sub_token", "mrs_token", "proxy_uuid", "hy2_password"} {
			if item[k] != nil || strings.Contains(w.Body.String(), u[k].(string)) {
				t.Fatal("bulk disclosure", path, k)
			}
		}
	}
	links := func() map[string]any { return jsonObject(t, c.call("GET", root+"/1/subscription-links", "", 200)) }
	c.call("GET", root+"/1/subscription-links?expected_uid=bob", "", 409)
	c.call("GET", root+"/1/subscription-links?expected_uid=alice", "", 200)
	j := links()
	if len(j) != 4 || j["sub_url"] != "https://sub.example/sub/"+token || j["sub_enabled"] != true || j["mrs_url"] != "https://sub.example/mrs/"+mrsToken || j["mrs_enabled"] != true {
		t.Fatal("wrong subscription links")
	}
	c.call("GET", root+"/99/subscription-links", "", 404)
	if _, err := d.Exec("INSERT INTO user_mrs_configs(user_id,enabled) VALUES(1,0)"); err != nil {
		t.Fatal(err)
	}
	if j := links(); j["mrs_url"] != "" || j["mrs_enabled"] != false || j["sub_url"] != "https://sub.example/sub/"+token {
		t.Fatal("disabled links")
	}
	if _, err := d.Exec(`UPDATE system_settings SET value='{"a":{"uid":"alice","tier":"gold"},"b":{"uid":"alice","tier":"silver"},"c":{"uid":"bob","tier":"gold"}}' WHERE key='legacy_tier_tokens'`); err != nil {
		t.Fatal(err)
	}
	rotate := root + "/1/rotate-token"
	for _, body := range []string{`{"scope":"unknown"}`, `{"scope":null}`, `{"scope":3}`, `null`} {
		c.call("POST", rotate, body, 400)
	}
	if current := links(); current["sub_url"] != j["sub_url"] {
		t.Fatal("invalid rotation changed sub token")
	}
	j = jsonObject(t, c.call("POST", rotate, `{"scope":"mrs"}`, 200))
	nextMRS, ok := j["mrs_token"].(string)
	if !ok || nextMRS == "" || nextMRS == mrsToken || j["sub_token"] != nil || j["ok"] != true || j["sub_url"] != "https://sub.example/sub/"+token || j["mrs_enabled"] != false || j["mrs_url"] != "" {
		t.Fatal("admin MRS-only rotation")
	}
	c.call("GET", "/?token=a", "", 200)
	if _, err := d.Exec("UPDATE user_mrs_configs SET enabled=1 WHERE user_id=1"); err != nil {
		t.Fatal(err)
	}
	j = jsonObject(t, c.call("POST", rotate, `{"scope":"sub"}`, 200))
	nextSub, ok := j["sub_token"].(string)
	if !ok || nextSub == "" || nextSub == token || j["mrs_token"] != nil || j["sub_url"] != "https://sub.example/sub/"+nextSub || j["mrs_url"] != "https://sub.example/mrs/"+nextMRS || j["mrs_enabled"] != true {
		t.Fatal("admin sub-only rotation")
	}
	var raw string
	if err := d.QueryRow("SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var aliases map[string]any
	if err := json.Unmarshal([]byte(raw), &aliases); err != nil || len(aliases) != 1 || aliases["c"] == nil {
		t.Fatal("rotation removed incorrect aliases")
	}
}

func TestMRSCollectionLimits(t *testing.T) {
	c, _, token := setup(t)
	login(c, token)
	const mrs = "/api/v1/admin/mrs"
	c.call("POST", "/api/v1/admin/users", `{"username":"limits"}`, 200)
	for _, tc := range []struct {
		config, override string
		count            int
		value            any
	}{
		{"rules", "extra_rules", 5001, map[string]any{}},
		{"proxy_groups", "extra_groups", 257, map[string]any{}},
		{"proxy_providers", "proxy_providers", 129, map[string]any{"url": "https://provider.test"}},
		{"rule_providers", "extra_rule_providers", 129, map[string]any{"url": "https://provider.test"}},
		{"custom_proxies", "custom_proxies", 129, map[string]any{}},
		{"", "disabled_rules", 5001, "MATCH,DIRECT"},
		{"", "disabled_groups", 257, "test"},
	} {
		t.Run(tc.override, func(t *testing.T) {
			items := make([]any, tc.count)
			for i := range items {
				items[i] = tc.value
			}
			if tc.config != "" {
				cfg := map[string]any{tc.config: items}
				c.call("PUT", mrs+"/global", string(encodeJSON(t, map[string]any{"config": cfg})), 400)
			}
			override := map[string]any{tc.override: items}
			c.call("POST", mrs+"/preview", string(encodeJSON(t, map[string]any{"user_override": override})), 400)
			c.call("PUT", mrs+"/users/1", string(encodeJSON(t, map[string]any{"enabled": true, "mode": "inherit", "override": override})), 400)
		})
	}
}

func TestMRSPublicationChecksFullDocument(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	const mrs = "/api/v1/admin/mrs"
	c.call("POST", "/api/v1/admin/users", `{"username":"publisher"}`, 200)
	cfg := service.DefaultGlobalMRSConfig()
	for _, name := range []string{"first", "second"} {
		cfg.ProxyProviders = append(cfg.ProxyProviders, service.MRSProxyProvider{Name: name, Enabled: true, URL: "https://example.test/" + strings.Repeat("a", 256<<10)})
	}
	c.call("POST", mrs+"/preview", string(encodeJSON(t, map[string]any{"global_config": cfg})), 200)
	c.call("PUT", mrs+"/global", string(encodeJSON(t, map[string]any{"config": cfg, "panel_domain": "changed.test"})), 400)
	c.call("PUT", mrs+"/users/1", string(encodeJSON(t, map[string]any{"enabled": true, "mode": "custom", "override": map[string]any{"custom_config": cfg}})), 400)
	var rows int
	if err := d.QueryRow("SELECT (SELECT count(*) FROM user_mrs_configs)+(SELECT count(*) FROM system_settings WHERE key IN ('panel_domain','mrs_global_config') AND value!='')").Scan(&rows); err != nil || rows != 0 {
		t.Fatal("rejected MRS save modified database", err)
	}
}

func TestGlobalMRSRevisionAndSettingsProjection(t *testing.T) {
	c, _, token := setup(t)
	login(c, token)
	const global = "/api/v1/admin/mrs/global"
	const settings = "/api/v1/admin/settings"
	read := func() map[string]any { return jsonObject(t, c.call("GET", global, "", 200)) }
	first := read()
	if first["updated_at"] != 0.0 {
		t.Fatal("expected initial revision 0")
	}
	body := map[string]any{"config": first["config"], "expected_updated_at": 0}
	save := func(status int) map[string]any {
		return jsonObject(t, c.call("PUT", global, string(encodeJSON(t, body)), status))
	}
	prev := save(200)["updated_at"].(float64)
	if prev <= 0 || read()["updated_at"] != prev {
		t.Fatal("global save did not advance revision")
	}
	save(409)
	for key, value := range map[string]string{"panel_domain": "panel.test", "panel_proxy_group": "Panel", "panel_node_filter": "node"} {
		update := string(encodeJSON(t, map[string]string{key: value}))
		c.call("PUT", settings, update, 200)
		next := read()["updated_at"].(float64)
		if next <= prev {
			t.Fatalf("%s did not advance revision", key)
		}
		c.call("PUT", settings, update, 200)
		if read()["updated_at"] != next {
			t.Fatalf("%s bumped revision on unchanged value", key)
		}
		body["expected_updated_at"] = prev
		save(409)
		prev = next
	}
	body["expected_updated_at"] = prev
	if save(200)["updated_at"].(float64) <= prev {
		t.Fatal("fresh revision rejected")
	}
	c.call("PUT", settings, `{"tg_bot_token":"test-secret"}`, 200)
	projected := jsonObject(t, c.call("GET", settings+"?fields=panel_domain,tg_bot_token,tg_bot_token_configured,_member_descriptor_key,legacy_tier_tokens,mrs_global_config,unknown", "", 200))
	if len(projected) != 2 || projected["panel_domain"] != "panel.test" || projected["tg_bot_token_configured"] != "true" {
		t.Fatal("incorrect projected settings keys")
	}
	if empty := jsonObject(t, c.call("GET", settings+"?fields=", "", 200)); len(empty) != 0 {
		t.Fatal("empty projection returned settings")
	}
}
