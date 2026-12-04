package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"gopkg.in/yaml.v3"
	"net/http"
	"net/http/httptest"
	"reflect"
	"singplane/server/internal/config"
	"singplane/server/internal/handler"
	"singplane/server/internal/service"
	"strings"
	"testing"
)

func TestStandardPanelAndUnlimitedQuota(t *testing.T) {
	d := fixture(t)
	addHy2(t, d)
	execSQL(t, d, "UPDATE users SET traffic_limit_bytes=0")
	execSQL(t, d, "UPDATE endpoints SET name='Edge-1 Frankfurt' WHERE id=1")
	for k, v := range map[string]string{"panel_domain": "panel.example", "sub_domain": "sub.example", "sub_enable_fakeip": "false", "mrs_domain": "",
		"clash_template_yaml": `dns: {enable: false, fake-ip-filter-mode: rule, fake-ip-filter: ['MATCH,real-ip','DOMAIN,panel.example,fake-ip']}
proxy-groups: [{name: SingPlane 面板专线,type: select}, {name: Main,type: select}]
rules: ['DOMAIN,sub.example,DIRECT','DOMAIN,mrs.example.com,DIRECT','MATCH,Main']`} {
		execSQL(t, d, "UPDATE system_settings SET value=? WHERE key=?", v, k)
	}
	for _, test := range []struct {
		pattern string
		want    []string
		limit   int
		header  string
	}{{"", []string{"Edge-1 Frankfurt"}, 0, "109951162777600"}, {"missing", []string{"Edge-1 Frankfurt", "Japan Hysteria"}, 123, "123"}} {
		execSQL(t, d, "UPDATE system_settings SET value=? WHERE key='panel_node_filter'", test.pattern)
		execSQL(t, d, "UPDATE users SET traffic_limit_bytes=?", test.limit)
		result, err := service.SubscriptionFor(context.Background(), d, "sub1", 12345)
		if err != nil {
			t.Fatal(err)
		}
		if result.Headers.Get("Subscription-Userinfo") != "upload=0; download=0; total="+test.header+"; expire=0" {
			t.Fatal(result.Headers)
		}
		var doc struct {
			Groups []struct {
				Name, Type string
				Hidden     bool
				Proxies    []string
			} `yaml:"proxy-groups"`
			Rules []string
			DNS   struct {
				Enable   bool
				Enhanced string   `yaml:"enhanced-mode"`
				Filter   []string `yaml:"fake-ip-filter"`
			}
		}
		if err = yaml.Unmarshal(result.YAML, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Groups) != 2 || doc.Groups[1].Name != "SingPlane 面板专线" || !doc.Groups[1].Hidden || doc.Groups[1].Type != "fallback" || !reflect.DeepEqual(doc.Groups[1].Proxies, test.want) {
			t.Fatal(doc.Groups)
		}
		if !doc.DNS.Enable || doc.DNS.Enhanced != "fake-ip" || !reflect.DeepEqual(doc.Rules, []string{"DOMAIN,panel.example,SingPlane 面板专线", "DOMAIN,sub.example,DIRECT", "MATCH,Main"}) || !reflect.DeepEqual(doc.DNS.Filter, []string{"DOMAIN,panel.example,fake-ip", "MATCH,real-ip"}) {
			t.Fatal(doc)
		}
	}
}

func TestSubscriptionURLsHeadersAndTemplate(t *testing.T) {
	d := fixture(t)
	addHy2(t, d)
	cfg := config.Config{RPID: "localhost", RPOrigins: []string{"http://localhost:3002"}}
	app, err := handler.New(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, d, `UPDATE system_settings SET value='{"legacy":{"uid":"user-z","tier":"gold"}}' WHERE key='legacy_tier_tokens'`)
	execSQL(t, d, "UPDATE system_settings SET value=? WHERE key='clash_template_yaml'", `dns: {enable: true}
proxies: [{name: retired}]
proxy-groups:
  - {name: Main, type: select, proxies: [retired, DIRECT, Other]}
  - {name: Other, type: select, proxies: [retired]}
rules: ['MATCH,Main']
`)
	execSQL(t, d, "UPDATE system_settings SET value='true' WHERE key='sub_enable_ipv6'")
	execSQL(t, d, "UPDATE system_settings SET value='false' WHERE key='sub_enable_fakeip'")
	execSQL(t, d, "UPDATE users SET upload_bytes=3,download_bytes=7")
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	primary := get("/sub/sub1")
	legacy := get("/?token=legacy")
	if primary.Code != 200 || legacy.Code != 200 || primary.Body.String() != legacy.Body.String() {
		t.Fatalf("routes %d/%d: %s", primary.Code, legacy.Code, primary.Body)
	}
	for k, want := range map[string]string{"Content-Type": "text/yaml; charset=utf-8", "Cache-Control": "no-store, no-cache, must-revalidate", "Profile-Update-Interval": "12", "Subscription-Userinfo": "upload=3; download=7; total=200; expire=0", "Content-Disposition": "attachment; filename*=UTF-8''SingPlane-gold.yaml"} {
		if primary.Header().Get(k) != want {
			t.Error(k, primary.Header().Get(k))
		}
	}
	var doc struct {
		IPv6    bool
		DNS     map[string]any
		Proxies []map[string]any
		Groups  []struct{ Proxies []string } `yaml:"proxy-groups"`
		Rules   []string
	}
	if err = yaml.Unmarshal(primary.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.IPv6 || doc.DNS["enhanced-mode"] != "redir-host" || len(doc.Proxies) != 2 || !reflect.DeepEqual(doc.Rules, []string{"MATCH,Main"}) {
		t.Fatal("template", doc)
	}
	v, h := doc.Proxies[0], doc.Proxies[1]
	if v["type"] != "vless" || v["port"] != 59425 || v["client-fingerprint"] != "chrome" || v["reality-opts"].(map[string]any)["public-key"] != "public" {
		t.Fatal(v)
	}
	if h["type"] != "hysteria2" || h["port"] != 49568 || h["skip-cert-verify"] != true || h["obfs-password"] != "obfs-secret" || h["down"] != 80 {
		t.Fatal(h)
	}
	if !reflect.DeepEqual(doc.Groups[0].Proxies, []string{"DIRECT", "Other", "Japan relay", "Japan Hysteria"}) {
		t.Fatal("group", doc.Groups)
	}
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(cert.Close)
	raw := cert.Certificate().Raw
	fingerprint := sha256.Sum256(raw)
	execSQL(t, d, "UPDATE endpoints SET tls_cert_pem=? WHERE protocol='hysteria2'", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})))
	if err = yaml.Unmarshal(get("/sub/sub1").Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	h = doc.Proxies[1]
	if h["fingerprint"] != hex.EncodeToString(fingerprint[:]) || h["skip-cert-verify"] != false {
		t.Fatal("missing HY2 certificate pin", h)
	}
	execSQL(t, d, "UPDATE nodes SET status='paused_quota' WHERE id=2")
	if strings.Contains(get("/sub/sub1").Body.String(), "Japan relay") {
		t.Fatal("paused relay exposed")
	}
	execSQL(t, d, "UPDATE nodes SET status='active' WHERE id=2")
	execSQL(t, d, "UPDATE users SET tier='normal'")
	if s := get("/?token=sub1").Body.String(); strings.Contains(s, "Japan relay") || !strings.Contains(s, "Japan Hysteria") {
		t.Fatal("tier filter")
	}
	execSQL(t, d, "UPDATE nodes SET status='paused_quota' WHERE id=1")
	if strings.Contains(get("/sub/sub1").Body.String(), "Japan Hysteria") {
		t.Fatal("paused physical node exposed")
	}
	execSQL(t, d, "UPDATE users SET status='disabled'")
	if get("/sub/sub1").Code != 404 || get("/?token=unknown").Code != 404 || get("/?token=").Code != 404 {
		t.Fatal("invalid token or disabled user accepted")
	}
}
