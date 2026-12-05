package service_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"singplane/server/internal/service"
)

func TestStandardSubStudioRenderOrderingAndDisables(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	execSQL(t, d, "UPDATE system_settings SET value='panel.example' WHERE key='panel_domain'")
	execSQL(t, d, "UPDATE system_settings SET value='sub.example' WHERE key='sub_domain'")
	execSQL(t, d, "UPDATE system_settings SET value='Japan' WHERE key='panel_node_filter'")

	global := service.DefaultGlobalSubConfig()
	global.ProxyProviders = []service.MRSProxyProvider{
		{Name: "ext_a", Enabled: true, URL: "https://a.example/sub", Interval: 3600, Proxy: "DIRECT"},
		{Name: "ext_b", Enabled: true, URL: "https://b.example/sub", Interval: 3600, Proxy: "DIRECT"},
	}
	global.CustomProxies = []service.MRSCustomProxy{
		{Name: "GlobalStatic", Enabled: true, YAML: "type: direct"},
	}
	rawGlobal, err := json.Marshal(global)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, d, "INSERT OR REPLACE INTO system_settings(key,value) VALUES('sub_global_config',?)", string(rawGlobal))

	override := service.EmptyMRSOverride()
	override.DisabledProviders = []string{"ext_a"}
	override.DisabledRuleProviders = []string{"openai"}
	override.CustomProxies = []service.MRSCustomProxy{
		{Name: "UserPrivate", Enabled: true, YAML: "type: direct"},
	}
	override.CustomProxyOrder = []string{"UserPrivate", "GlobalStatic"}
	override.ExtraGroups = []service.MRSProxyGroup{
		{Name: "我的专线", Enabled: true, Type: "select", Proxies: []string{"UserPrivate", "DIRECT"}},
	}
	override.GroupOrder = []string{"我的专线", "默认"}
	rawOverride, err := json.Marshal(override)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, d, "INSERT OR REPLACE INTO user_sub_configs(user_id,enabled,mode,node_prefix,config_json) VALUES(1,1,'inherit','',?)", string(rawOverride))

	sub, err := service.SubscriptionFor(ctx, d, "sub1", 100)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Providers     map[string]any `yaml:"proxy-providers"`
		RuleProviders map[string]any `yaml:"rule-providers"`
		Proxies       []struct{ Name string }
		Groups        []struct{ Name string } `yaml:"proxy-groups"`
		Rules         []string
	}
	if err := yaml.Unmarshal(sub.YAML, &doc); err != nil {
		t.Fatal(err)
	}
	if _, hasSelf := doc.Providers["singplane_nodes"]; hasSelf {
		t.Fatal("standard subscription must embed SingPlane nodes inline instead of emitting a self-referencing provider")
	}
	if _, ok := doc.Providers["ext_a"]; ok {
		t.Fatal("disabled external provider ext_a should be omitted")
	}
	if _, ok := doc.Providers["ext_b"]; !ok {
		t.Fatal("enabled external provider ext_b should be present")
	}
	if _, ok := doc.RuleProviders["openai"]; ok {
		t.Fatal("disabled rule provider openai should be omitted")
	}
	for _, r := range doc.Rules {
		if strings.HasPrefix(r, "RULE-SET,openai,") {
			t.Fatalf("RULE-SET referencing disabled provider should be omitted: %s", r)
		}
	}
	var proxyNames []string
	for _, p := range doc.Proxies {
		proxyNames = append(proxyNames, p.Name)
	}
	if !slices.Contains(proxyNames, "UserPrivate") || !slices.Contains(proxyNames, "GlobalStatic") {
		t.Fatalf("missing custom proxies in inline list: %v", proxyNames)
	}
	if slices.Index(proxyNames, "UserPrivate") > slices.Index(proxyNames, "GlobalStatic") {
		t.Fatalf("custom_proxy_order was not respected: %v", proxyNames)
	}
	if len(doc.Groups) < 2 || doc.Groups[0].Name != "我的专线" || doc.Groups[1].Name != "默认" {
		t.Fatalf("group_order was not respected: %+v", doc.Groups)
	}
	if !slices.Contains(doc.Rules, "DOMAIN,panel.example,SingPlane 面板专线") {
		t.Fatalf("expected panel route in standard subscription rules: %v", doc.Rules[:min(5, len(doc.Rules))])
	}

	// Verify singbox format also receives panel_domain routing.
	sb, err := service.SubscriptionFormatted(ctx, d, "sub1", "singbox", 100)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sb.Body), "panel.example") || !strings.Contains(string(sb.Body), "sub.example") {
		t.Fatalf("expected singbox profile to include panel_domain and sub_domain rules: %s", string(sb.Body))
	}
}

func TestMRSDNSExtendedFieldsAndLogLevelRoundTrip(t *testing.T) {
	const raw = `mixed-port: 7890
allow-lan: true
bind-address: '*'
ipv6: true
log-level: info
mode: rule
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 192.0.2.0/24
  fake-ip-range6: 2001:db8:1::/64
  fake-ip-filter-mode: rule
  fake-ip-filter:
    - GEOSITE,cn,real-ip
    - MATCH,fake-ip
  cache-algorithm: arc
  prefer-h3: false
  respect-rules: true
  use-hosts: true
  use-system-hosts: true
  rebind: false
  default-nameserver:
    - tls://192.0.2.53
  nameserver:
    - https://198.51.100.53/dns-query#Proxy&h3=true
proxy-groups:
  - name: Auto
    type: url-test
    url: http://cp.cloudflare.com
    interval: 15
    tolerance: 50
    include-all: true
  - name: Proxy
    type: select
    proxies: [Auto, DIRECT]
rule-providers:
  apple:
    type: http
    behavior: domain
    interval: 86400
    url: https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/apple.txt
  mrs_geolocation_not_cn:
    type: http
    behavior: domain
    format: mrs
    interval: 86400
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/geolocation-!cn.mrs
rules:
  - RULE-SET,apple,DIRECT
  - RULE-SET,mrs_geolocation_not_cn,Proxy
  - MATCH,Proxy
`
	cfg, warnings, err := service.ParseMRSYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"log-level", "cache-algorithm", "prefer-h3", "respect-rules", "use-hosts", "use-system-hosts", "rebind"} {
		for _, w := range warnings {
			if strings.Contains(w, field) {
				t.Fatalf("unexpected unmodeled warning for %s: %v", field, warnings)
			}
		}
	}
	if !cfg.Basic.AllowLAN || cfg.Basic.LogLevel != "info" {
		t.Fatalf("unexpected basic config: %+v", cfg.Basic)
	}
	if cfg.DNS.CacheAlgorithm != "arc" ||
		cfg.DNS.PreferH3 == nil || *cfg.DNS.PreferH3 != false ||
		cfg.DNS.RespectRules == nil || *cfg.DNS.RespectRules != true ||
		cfg.DNS.UseHosts == nil || *cfg.DNS.UseHosts != true ||
		cfg.DNS.UseSystemHosts == nil || *cfg.DNS.UseSystemHosts != true ||
		cfg.DNS.Rebind == nil || *cfg.DNS.Rebind != false {
		t.Fatalf("extended DNS fields did not parse cleanly: %+v", cfg.DNS)
	}
	if cfg.CDNMirror != "github" {
		t.Fatalf("expected CDNMirror github for raw.githubusercontent.com providers, got %q", cfg.CDNMirror)
	}

	d := fixture(t)
	reveal := false
	preview, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{
		GlobalConfig: &cfg,
		RedactToken:  &reveal,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := yaml.Unmarshal([]byte(preview.YAML), &out); err != nil {
		t.Fatal(err)
	}
	if out["log-level"] != "info" {
		t.Fatalf("expected log-level info, got %v", out["log-level"])
	}
	dnsOut, _ := out["dns"].(map[string]any)
	if dnsOut["cache-algorithm"] != "arc" ||
		dnsOut["prefer-h3"] != false ||
		dnsOut["respect-rules"] != true ||
		dnsOut["use-hosts"] != true ||
		dnsOut["use-system-hosts"] != true ||
		dnsOut["rebind"] != false {
		t.Fatalf("extended DNS fields did not round-trip to YAML: %+v", dnsOut)
	}
	rpOut, _ := out["rule-providers"].(map[string]any)
	appleRP, _ := rpOut["apple"].(map[string]any)
	if _, hasFormat := appleRP["format"]; hasFormat {
		t.Fatalf("rule-provider without format should omit format key, got %v", appleRP)
	}
	geoRP, _ := rpOut["mrs_geolocation_not_cn"].(map[string]any)
	if geoRP["format"] != "mrs" || geoRP["url"] != "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/geolocation-!cn.mrs" {
		t.Fatalf("unexpected mrs_geolocation_not_cn rule-provider: %v", geoRP)
	}

	// Unset optional fields in DefaultGlobalMRSConfig must NOT emit unexpected keys.
	def := service.DefaultGlobalMRSConfig()
	defPreview, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &def})
	if err != nil {
		t.Fatal(err)
	}
	var defOut map[string]any
	if err := yaml.Unmarshal([]byte(defPreview.YAML), &defOut); err != nil {
		t.Fatal(err)
	}
	if _, hasLog := defOut["log-level"]; hasLog {
		t.Fatalf("unset log-level should be omitted: %v", defOut["log-level"])
	}
	defDNS, _ := defOut["dns"].(map[string]any)
	for _, key := range []string{"cache-algorithm", "prefer-h3", "respect-rules", "use-hosts", "use-system-hosts", "rebind"} {
		if _, exists := defDNS[key]; exists {
			t.Fatalf("unset DNS key %q should be omitted from default config", key)
		}
	}

	// Probe URL validation still blocks localhost/private SSRF targets.
	badProbe := service.DefaultGlobalMRSConfig()
	badProbe.ProxyGroups[1].URL = "http://127.0.0.1/generate_204"
	if _, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &badProbe}); err == nil {
		t.Fatal("expected loopback proxy-group probe URL to be rejected")
	}
}

func TestGlobalSubConfigAutoImportFromClashTemplate(t *testing.T) {
	const curatedTemplate = `x-singplane-curated: true
mixed-port: 7890
allow-lan: true
bind-address: '*'
ipv6: true
log-level: info
mode: rule
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 192.0.2.0/24
  fake-ip-range6: 2001:db8:1::/64
  fake-ip-filter-mode: rule
  fake-ip-filter:
    - GEOSITE,cn,real-ip
    - MATCH,fake-ip
  cache-algorithm: arc
  prefer-h3: false
  respect-rules: true
  use-hosts: true
  use-system-hosts: true
  rebind: false
  nameserver:
    - https://203.0.113.53/dns-query#🔰 选择节点&h3=true
proxies: []
proxy-groups:
  - name: 🔰 选择节点
    type: select
    proxies:
      - 自动选择
      - 🇯🇵 自动
      - DIRECT
      - __ALL_PROXIES__
  - name: 🎮 Steam 商店
    type: select
    proxies:
      - 🔰 选择节点
      - DIRECT
  - name: 🇯🇵 自动
    type: url-test
    url: http://cp.cloudflare.com
    interval: 15
    tolerance: 50
    proxies:
      - 🇯🇵 日本直连-1
      - 🇯🇵 日本精品直连-4
  - name: 自动选择
    type: url-test
    url: http://cp.cloudflare.com
    interval: 15
    tolerance: 50
    proxies:
      - __ALL_PROXIES__
rule-providers:
  apple:
    type: http
    behavior: domain
    interval: 86400
    url: https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/apple.txt
  mrs_cn_domain:
    type: http
    behavior: domain
    format: mrs
    interval: 86400
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs
rules:
  - RULE-SET,apple,DIRECT
  - RULE-SET,mrs_cn_domain,DIRECT
  - MATCH,🔰 选择节点
`
	cfg, err := service.GlobalSubConfig(map[string]string{
		"sub_global_config":   "",
		"clash_template_yaml": curatedTemplate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.BuiltinProvider.Enabled || cfg.BuiltinProvider.Name != "singplane_nodes" || cfg.BuiltinProvider.Prefix != "" {
		t.Fatalf("unexpected BuiltinProvider: %+v", cfg.BuiltinProvider)
	}
	if !cfg.Basic.AllowLAN || cfg.Basic.LogLevel != "info" || cfg.DNS.CacheAlgorithm != "arc" {
		t.Fatalf("unexpected basic/dns import: %+v %+v", cfg.Basic, cfg.DNS)
	}
	if len(cfg.ProxyGroups) != 4 || len(cfg.RuleProviders) != 2 || len(cfg.Rules) != 3 {
		t.Fatalf("unexpected imported counts: groups=%d rp=%d rules=%d", len(cfg.ProxyGroups), len(cfg.RuleProviders), len(cfg.Rules))
	}
	for _, g := range cfg.ProxyGroups {
		if g.Name == "🎮 Steam 商店" && slices.Contains(g.Proxies, "__ALL_PROXIES__") {
			t.Fatalf("curated group should not get __ALL_PROXIES__ appended: %+v", g.Proxies)
		}
	}

	// Uncurated template (e.g. default db.Template) appends __ALL_PROXIES__ to groups without explicit proxies.
	uncuratedCfg, err := service.GlobalSubConfig(map[string]string{
		"clash_template_yaml": `dns: {enable: true, enhanced-mode: fake-ip, nameserver: [198.51.100.53]}
proxies: []
proxy-groups:
  - name: SingPlane
    type: select
    proxies: [DIRECT]
rules: ['MATCH,SingPlane']`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(uncuratedCfg.ProxyGroups) != 1 || !slices.Contains(uncuratedCfg.ProxyGroups[0].Proxies, "__ALL_PROXIES__") {
		t.Fatalf("expected uncurated template group to receive __ALL_PROXIES__: %+v", uncuratedCfg.ProxyGroups)
	}

	saved, err := service.GlobalSubConfig(map[string]string{
		"sub_global_config":   `{"proxy_groups":[{"name":"saved"}],"custom_proxies":null}`,
		"clash_template_yaml": curatedTemplate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.ProxyGroups) != 1 || saved.ProxyGroups[0].Name != "saved" {
		t.Fatalf("saved profile should take precedence over the template: %+v", saved.ProxyGroups)
	}
	if saved.CustomProxies == nil || saved.ProxyGroups[0].Proxies == nil || saved.ProxyGroups[0].Use == nil {
		t.Fatalf("sparse saved profile should expose empty Studio collections: %+v", saved)
	}

	// Empty or invalid clash_template_yaml falls back to DefaultGlobalSubConfig().
	for _, tpl := range []string{"", "   ", "not: [valid: yaml"} {
		fb, err := service.GlobalSubConfig(map[string]string{"clash_template_yaml": tpl})
		if err != nil {
			t.Fatal(err)
		}
		if len(fb.ProxyGroups) != len(service.DefaultGlobalSubConfig().ProxyGroups) {
			t.Fatalf("expected fallback to DefaultGlobalSubConfig for %q, got %d groups", tpl, len(fb.ProxyGroups))
		}
	}
}

func TestStandardSubCuratedGroupExpansionAndLowerTierPruning(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	execSQL(t, d, "DELETE FROM endpoints")
	execSQL(t, d, `INSERT INTO endpoints(id,name,protocol,physical_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,tls_sni,reality_public_key,reality_private_key,reality_short_id,reality_handshake_server,allow_normal,allow_silver,allow_gold,sort_order) VALUES
		(1,'🇯🇵 日本直连-1','vless',1,'v-jp1','jp1',10001,'jp1.example',443,'sni.example','pub','priv','01','sni.example',1,1,1,1),
		(2,'🇭🇰 香港直连-3','vless',1,'v-hk3','hk3',10002,'hk3.example',443,'sni.example','pub','priv','02','sni.example',1,1,1,2),
		(3,'🇯🇵 日本精品直连-4','vless',1,'v-jp4','jp4',10003,'jp4.example',443,'sni.example','pub','priv','03','sni.example',0,0,1,3),
		(4,'🇩🇪 德国直连-2','vless',2,'v-de2','de2',10004,'de2.example',443,'sni.example','pub','priv','04','sni.example',0,0,1,4)`)
	execSQL(t, d, `INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password,tier,traffic_limit_bytes) VALUES
		(2,'user-s','SilverUser','sub-silver','22222222-2222-4222-8222-222222222222','secret2','silver',200)`)

	const prodTemplate = `x-singplane-curated: true
mixed-port: 7890
allow-lan: true
bind-address: '*'
ipv6: true
log-level: info
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  cache-algorithm: arc
  prefer-h3: false
  respect-rules: true
  use-hosts: true
  use-system-hosts: true
  rebind: false
  nameserver: [https://198.51.100.53/dns-query]
proxies: []
proxy-groups:
  - name: 🔰 选择节点
    type: select
    proxies:
      - 自动选择
      - 🇯🇵 自动
      - 🇩🇪 自动
      - DIRECT
      - __ALL_PROXIES__
  - name: 🎮 Steam 商店
    type: select
    proxies:
      - 🔰 选择节点
      - DIRECT
  - name: 🇯🇵 自动
    type: url-test
    url: http://cp.cloudflare.com
    interval: 15
    tolerance: 50
    proxies:
      - 🇯🇵 日本直连-1
      - 🇯🇵 日本精品直连-4
  - name: 🇩🇪 自动
    type: url-test
    url: http://cp.cloudflare.com
    interval: 15
    tolerance: 50
    proxies:
      - 🇩🇪 德国直连-2
  - name: 🇩🇪 专属选择
    type: select
    proxies:
      - 🇩🇪 德国直连-2
  - name: 自动选择
    type: url-test
    url: http://cp.cloudflare.com
    interval: 15
    tolerance: 50
    proxies:
      - __ALL_PROXIES__
rule-providers:
  apple:
    type: http
    behavior: domain
    interval: 86400
    url: https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/apple.txt
rules:
  - RULE-SET,apple,DIRECT
  - MATCH,🔰 选择节点
`
	execSQL(t, d, "UPDATE system_settings SET value=? WHERE key='clash_template_yaml'", prodTemplate)
	// Enable user_sub_configs for both gold (id=1) and silver (id=2) while sub_global_config remains empty so GlobalSubConfig auto-imports clash_template_yaml.
	execSQL(t, d, "INSERT INTO user_sub_configs(user_id,enabled,mode,node_prefix,config_json) VALUES(1,1,'inherit','','{}'),(2,1,'inherit','','{}')")

	type renderedDoc struct {
		LogLevel string         `yaml:"log-level"`
		DNS      map[string]any `yaml:"dns"`
		Proxies  []struct {
			Name string `yaml:"name"`
		} `yaml:"proxies"`
		Groups []struct {
			Name    string   `yaml:"name"`
			Type    string   `yaml:"type"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	renderAndCheck := func(token string) (renderedDoc, map[string][]string) {
		t.Helper()
		sub, err := service.SubscriptionFor(ctx, d, token, 100)
		if err != nil {
			t.Fatalf("SubscriptionFor(%s): %v", token, err)
		}
		var doc renderedDoc
		if err := yaml.Unmarshal(sub.YAML, &doc); err != nil {
			t.Fatal(err)
		}
		valid := map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "COMPATIBLE": true}
		for _, p := range doc.Proxies {
			valid[p.Name] = true
		}
		byGroup := map[string][]string{}
		for _, g := range doc.Groups {
			valid[g.Name] = true
			byGroup[g.Name] = g.Proxies
		}
		for _, g := range doc.Groups {
			if len(g.Proxies) == 0 {
				t.Fatalf("%s: group %q has empty proxies", token, g.Name)
			}
			for _, member := range g.Proxies {
				if !valid[member] {
					t.Fatalf("%s: group %q references missing proxy %q (would fail in Mihomo)", token, g.Name, member)
				}
			}
		}
		return doc, byGroup
	}

	goldDoc, goldGroups := renderAndCheck("sub1")
	if goldDoc.LogLevel != "info" || goldDoc.DNS["cache-algorithm"] != "arc" || goldDoc.DNS["prefer-h3"] != false || goldDoc.DNS["rebind"] != false {
		t.Fatalf("gold subscription lost basic/dns fields: log=%q dns=%+v", goldDoc.LogLevel, goldDoc.DNS)
	}
	if !slices.Equal(goldGroups["🇯🇵 自动"], []string{"🇯🇵 日本直连-1", "🇯🇵 日本精品直连-4"}) {
		t.Fatalf("gold 🇯🇵 自动 mismatch: %v", goldGroups["🇯🇵 自动"])
	}
	if !slices.Equal(goldGroups["🇩🇪 自动"], []string{"🇩🇪 德国直连-2"}) {
		t.Fatalf("gold 🇩🇪 自动 mismatch: %v", goldGroups["🇩🇪 自动"])
	}
	if !slices.Equal(goldGroups["🎮 Steam 商店"], []string{"🔰 选择节点", "DIRECT"}) {
		t.Fatalf("gold 🎮 Steam 商店 should stay curated: %v", goldGroups["🎮 Steam 商店"])
	}
	if !slices.Equal(goldGroups["自动选择"], []string{"🇯🇵 日本直连-1", "🇭🇰 香港直连-3", "🇯🇵 日本精品直连-4", "🇩🇪 德国直连-2"}) {
		t.Fatalf("gold 自动选择 __ALL_PROXIES__ mismatch: %v", goldGroups["自动选择"])
	}

	_, silverGroups := renderAndCheck("sub-silver")
	if !slices.Equal(silverGroups["🔰 选择节点"], []string{"自动选择", "🇯🇵 自动", "🇩🇪 自动", "DIRECT", "🇯🇵 日本直连-1", "🇭🇰 香港直连-3"}) {
		t.Fatalf("silver 🔰 选择节点 mismatch: %v", silverGroups["🔰 选择节点"])
	}
	if !slices.Equal(silverGroups["🇯🇵 自动"], []string{"🇯🇵 日本直连-1"}) {
		t.Fatalf("silver 🇯🇵 自动 should prune gold-only endpoint: %v", silverGroups["🇯🇵 自动"])
	}
	if !slices.Equal(silverGroups["🇩🇪 自动"], []string{"🇯🇵 日本直连-1", "🇭🇰 香港直连-3"}) {
		t.Fatalf("silver empty url-test 🇩🇪 自动 should fall back to inlineNames: %v", silverGroups["🇩🇪 自动"])
	}
	if !slices.Equal(silverGroups["🇩🇪 专属选择"], []string{"DIRECT"}) {
		t.Fatalf("silver empty select 🇩🇪 专属选择 should fall back to DIRECT: %v", silverGroups["🇩🇪 专属选择"])
	}
}
