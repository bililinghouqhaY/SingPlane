package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"singplane/server/internal/service"
)

func TestMRSStudioSparseCollections(t *testing.T) {
	sparse := `{"custom_proxies":null,"proxy_groups":[{"name":"g"}],"dns":{"nameserver_policy":[{"key":"example.com"}]}}`
	global, err := service.GlobalMRSConfig(map[string]string{"mrs_global_config": sparse})
	if err != nil {
		t.Fatal(err)
	}
	imported, _, err := service.ParseMRSYAML("proxy-groups: [{name: g, type: select}]")
	if err != nil {
		t.Fatal(err)
	}
	var override service.UserMRSOverride
	if err := json.Unmarshal([]byte(`{"extra_groups":[{"name":"g"}],"extra_nameserver_policy":[{}],"custom_config":`+sparse+`}`), &override); err != nil {
		t.Fatal(err)
	}
	override.Normalize()
	for _, model := range []any{global, imported, override} {
		data, err := json.Marshal(model)
		if err != nil || strings.Contains(string(data), ":null") {
			t.Fatalf("unexpected null in editor response: %s (%v)", data, err)
		}
	}
}

func TestParseMRSYAMLAnchors(t *testing.T) {
	const raw = `mixed-port: 7891
allow-lan: true
rule-anchor:
  domain: &domain {type: http, interval: 1200, behavior: domain, format: mrs}
rule-providers:
  imported: {<<: *domain, url: https://example.test/import.mrs}
proxy-providers:
  singplane_nodes: {type: http, url: https://example.test/sub/old-token, proxy: Remote, override: {additional-prefix: DEMO}}
  private: {type: http, url: https://example.test/private, health-check: {enable: true, interval: 60}}
proxies: [{name: LAN, type: direct, interface-name: tun0}]
proxy-groups: [{name: All, type: select, use: [private], proxies: [LAN]}]
rules: ['RULE-SET,imported,All', 'MATCH,DIRECT']
hosts: {internal.test: 192.0.2.1}
dns:
  fake-ip-filter-mode: rule
  fake-ip-filter: ['MATCH,real-ip']
  nameserver-policy: {'geosite:cn': https://dns.example/dns-query, '+.example': [1.1.1.1]}
ntp: {enable: true, port: 123, server: ntp.example}
profile: {store-selected: true}
sniffer: {enable: true, skip-domain: ['+.apple.com']}
`
	c, w, err := service.ParseMRSYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	if c.Basic.MixedPort != 7891 || c.Basic.NTPServer != "ntp.example" || !c.Basic.StoreSelected || !c.Basic.SnifferEnable || c.BuiltinProvider.Prefix != "DEMO" || c.BuiltinProvider.Proxy != "DIRECT" || len(c.ProxyProviders) != 1 || c.ProxyProviders[0].Name != "private" || len(c.CustomProxies) != 1 || !strings.Contains(c.CustomProxies[0].YAML, "interface-name: tun0") {
		t.Fatal(c)
	}
	if len(c.RuleProviders) != 1 || c.RuleProviders[0].Format != "mrs" || c.RuleProviders[0].Behavior != "domain" || c.RuleProviders[0].Interval != 1200 || len(c.DNS.NameserverPolicy) != 2 || len(c.DNS.Hosts) != 1 {
		t.Fatal(c.RuleProviders, c.DNS, w)
	}
	preview, err := service.RenderMRSPreview(context.Background(), fixture(t), service.MRSPreviewRequest{GlobalConfig: &c})
	if err != nil || strings.Contains(preview.YAML, "old-token") || !strings.Contains(preview.YAML, "<USER_SUB_TOKEN>") || preview.Stats.Providers != 2 || preview.Stats.Groups != 1 || preview.Stats.RuleProviders != 1 {
		t.Fatal(preview, err)
	}
	if _, _, err = service.ParseMRSYAML("rule-providers: [*absent]"); err == nil {
		t.Fatal("invalid YAML accepted")
	}
}

func TestMRSPanelLegacyDNSFilter(t *testing.T) {
	d := fixture(t)
	execSQL(t, d, "UPDATE system_settings SET value='panel.example' WHERE key='panel_domain'")
	config := service.DefaultGlobalMRSConfig()
	config.DNS.Enable = false
	config.DNS.EnhancedMode = "redir-host"
	config.DNS.FakeIPFilter = []string{"geosite:cn", "+.lan", "*.example", "localhost"}
	for _, mode := range []string{"blacklist", "whitelist", ""} {
		config.DNS.FakeIPFilterMode = mode
		result, err := service.RenderMRSPreview(context.Background(), d, service.MRSPreviewRequest{GlobalConfig: &config})
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			DNS struct {
				Enable   bool
				Enhanced string   `yaml:"enhanced-mode"`
				Mode     string   `yaml:"fake-ip-filter-mode"`
				Filter   []string `yaml:"fake-ip-filter"`
			}
		}
		if err = yaml.Unmarshal([]byte(result.YAML), &doc); err != nil {
			t.Fatal(err)
		}
		match, otherwise := "real-ip", "fake-ip"
		if mode == "whitelist" {
			match, otherwise = otherwise, match
		}
		want := []string{"DOMAIN,panel.example,fake-ip", "GEOSITE,cn," + match, "DOMAIN-SUFFIX,lan," + match, `DOMAIN-REGEX,(?i)^[^.]+\.example$,` + match, "DOMAIN,localhost," + match, "MATCH," + otherwise}
		if !doc.DNS.Enable || doc.DNS.Enhanced != "fake-ip" || doc.DNS.Mode != "rule" || !reflect.DeepEqual(doc.DNS.Filter, want) {
			t.Fatal(mode, doc)
		}
	}
}

func TestMRSInheritanceIsolationPanelAndCustomMode(t *testing.T) {
	ctx := context.Background()
	d := fixture(t)
	execSQL(t, d, "UPDATE users SET mrs_token='mrs1' WHERE sub_token='sub1'")
	execSQL(t, d, "INSERT INTO users(uid,username,sub_token,mrs_token,proxy_uuid,hy2_password,tier) VALUES('user-b','Bob','sub2','mrs2','uuid2','pw2','gold')")
	for k, v := range map[string]string{"sub_domain": "sub.example", "panel_domain": "panel.example", "mrs_domain": "mrs.example", "panel_node_filter": "Japan"} {
		execSQL(t, d, "UPDATE system_settings SET value=? WHERE key=?", v, k)
	}
	override := service.UserMRSOverride{
		ProxyProviders: []service.MRSProxyProvider{{Name: "jf", Enabled: true, URL: "https://private.example/secret", Proxy: "DIRECT"}},
		CustomProxies:  []service.MRSCustomProxy{{Name: "EasyTier", Enabled: true, YAML: "type: direct\ninterface-name: private-interface"}},
		ExtraGroups:    []service.MRSProxyGroup{{Name: "Private", Enabled: true, Type: "select", Use: []string{"jf"}, Proxies: []string{"EasyTier"}}},
		ExtraRules:     []service.MRSRuleItem{{Enabled: true, Rule: "DOMAIN,private.example,Private"}},
		DisabledGroups: []string{"香港"}, DisabledRules: []string{"RULE-SET,cn_domain,DIRECT"},
		ExtraRuleProviders: []service.MRSRuleProvider{{Name: "private_rules", Enabled: true, URL: "https://private.example/list.mrs", Behavior: "domain", Format: "mrs"}},
		ExtraFakeIPFilter:  []string{"DOMAIN,private.example,real-ip"}, ExtraNameserverPolicy: []service.MRSDnsPolicy{{Key: "private.example", Servers: []string{"192.0.2.1"}}},
		ExtraHosts: []service.MRSHostEntry{{Domain: "private.example", Value: "192.0.2.7"}},
	}
	save := func(mode string) {
		data, err := json.Marshal(override)
		if err != nil {
			t.Fatal(err)
		}
		execSQL(t, d, "INSERT OR REPLACE INTO user_mrs_configs(user_id,node_prefix,mode,config_json) VALUES(1,'ALICE',?,?)", mode, string(data))
	}
	save("inherit")
	type group struct {
		Name, Type, Filter string
		Hidden             bool
		Use                []string
		Proxies            []string
	}
	type doc struct {
		Providers map[string]struct {
			URL, Proxy string
			Override   map[string]string
		} `yaml:"proxy-providers"`
		Groups []group `yaml:"proxy-groups"`
		Rules  []string
		DNS    struct {
			Filter []string `yaml:"fake-ip-filter"`
		}
	}
	read := func(token, total string) (doc, string) {
		t.Helper()
		result, err := service.MRSFor(ctx, d, token, 12345)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result.Headers.Get("Subscription-Userinfo"), "total="+total+";") {
			t.Fatal(result.Headers)
		}
		var x doc
		if err = yaml.Unmarshal(result.YAML, &x); err != nil {
			t.Fatal(err)
		}
		return x, string(result.YAML)
	}
	a, raw := read("mrs1", "200")
	b, public := read("mrs2", "109951162777600")
	for _, secret := range []string{"EasyTier", "private.example", "private-interface", "private_rules", "192.0.2.7", "jf", "sub1", "ALICE"} {
		if !strings.Contains(raw, secret) || strings.Contains(public, secret) {
			t.Fatalf("private field %q isolation failed", secret)
		}
	}
	if b.Providers["singplane_nodes"].URL != "https://sub.example/sub/sub2" || a.Providers["singplane_nodes"].URL != "https://sub.example/sub/sub1" || a.Providers["singplane_nodes"].Proxy != "DIRECT" || a.Providers["singplane_nodes"].Override["additional-prefix"] != "ALICE" {
		t.Fatal(a.Providers, b.Providers)
	}
	if !reflect.DeepEqual(a.Rules[:3], []string{"DOMAIN,panel.example,SingPlane 面板专线", "DOMAIN,sub.example,DIRECT", "DOMAIN,private.example,Private"}) || slices.Contains(a.Rules, "RULE-SET,cn_domain,DIRECT") || !reflect.DeepEqual(a.DNS.Filter[:2], []string{"DOMAIN,panel.example,fake-ip", "DOMAIN,private.example,real-ip"}) {
		t.Fatal(a.Rules, a.DNS)
	}
	panel := a.Groups[len(a.Groups)-1]
	if panel.Name != "SingPlane 面板专线" || !panel.Hidden || panel.Type != "fallback" || panel.Filter != "Japan" || !reflect.DeepEqual(panel.Use, []string{"singplane_nodes"}) {
		t.Fatal(panel)
	}
	for _, g := range a.Groups {
		if g.Name == "香港" || slices.Contains(g.Proxies, "香港") {
			t.Fatal("disabled group", g)
		}
	}
	override.CustomConfig = &service.MRSConfig{BuiltinProvider: service.MRSBuiltinProvider{Name: "personal", Enabled: true, Proxy: "BAD"}, Rules: []service.MRSRuleItem{{Enabled: true, Rule: "MATCH,DIRECT"}}}
	save("custom")
	a, raw = read("mrs1", "200")
	if len(a.Providers) != 1 || a.Providers["personal"].URL != "https://sub.example/sub/sub1" || a.Providers["personal"].Proxy != "DIRECT" || strings.Contains(raw, "private-interface") {
		t.Fatal(a.Providers)
	}
	execSQL(t, d, "UPDATE user_mrs_configs SET enabled=0 WHERE user_id=1")
	if _, err := service.MRSFor(ctx, d, "mrs1", 12345); !errors.Is(err, service.ErrSubscription) {
		t.Fatal(err)
	}
	execSQL(t, d, "UPDATE users SET expire_at=12345 WHERE id=2")
	if _, err := service.MRSFor(ctx, d, "mrs2", 12345); !errors.Is(err, service.ErrSubscription) {
		t.Fatal(err)
	}
}

func TestMRSImportListenerRestrictions(t *testing.T) {
	if service.DefaultGlobalMRSConfig().Basic.AllowLAN {
		t.Fatal("LAN enabled by default")
	}
	for _, field := range []string{"authentication: []", "lan-allowed-ips: null", "lan-disallowed-ips: []", "<<: {bind-address: 127.0.0.1}", "bind-address: null", "<<: {authentication: [test]}"} {
		cfg, warnings, err := service.ParseMRSYAML("allow-lan: true\n" + field)
		if err != nil || cfg.Basic.AllowLAN || !slices.Contains(warnings, "allow-lan disabled on import because listener authentication/IP restrictions are not represented") {
			t.Fatal(field, warnings, err)
		}
	}
	for _, field := range []string{"", "bind-address: '*'", "bind-address: ''"} {
		cfg, _, err := service.ParseMRSYAML("allow-lan: true\n" + field)
		if err != nil || !cfg.Basic.AllowLAN {
			t.Fatal("explicit unrestricted LAN flag lost", field, err)
		}
	}
}

func TestMRSPreviewSecretsAndPanelIsolation(t *testing.T) {
	d := fixture(t)
	panel, filter := "panel.test", "no-such-node"
	cfg := service.DefaultGlobalMRSConfig()
	cfg.ProxyProviders = []service.MRSProxyProvider{{Name: "airport", Enabled: true, URL: "https://external.test/path-secret?key=query-secret", HealthCheckURL: "https://external.test/ping?health-secret"}}
	cfg.RuleProviders = []service.MRSRuleProvider{{Name: "rules", Enabled: true, URL: "https://rule-login@rules.test/path?rule-secret"}}
	cfg.BuiltinProvider.HealthCheckURL = "https://health-login@health.test/?singplane-secret"
	keys := []string{"password", "obfs-password", "uuid", "private-key", "psk", "token", "auth", "Authorization", "Cookie", "Proxy-Authorization", "X-Api-Key"}
	lines := []string{"type: direct", "nested:", "  - headers:"}
	for _, k := range keys {
		lines = append(lines, "      "+k+": secret-"+k+"-value")
	}
	cfg.CustomProxies = []service.MRSCustomProxy{{Name: "external", Enabled: true, YAML: strings.Join(lines, "\n")}}
	req := service.MRSPreviewRequest{GlobalConfig: &cfg, UserID: 1, PanelDomain: &panel, PanelNodeFilter: &filter}
	preview := func() string {
		t.Helper()
		p, err := service.RenderMRSPreview(context.Background(), d, req)
		if err != nil {
			t.Fatal(err)
		}
		return p.YAML
	}
	masked := preview()
	reveal := false
	req.RedactToken = &reveal
	raw := preview()
	secrets := []string{"path-secret", "query-secret", "rule-login", "rule-secret", "health-secret", "health-login", "singplane-secret"}
	for _, k := range keys {
		secrets = append(secrets, "secret-"+k+"-value")
	}
	for _, secret := range secrets {
		if strings.Contains(masked, secret) || !strings.Contains(raw, secret) {
			t.Fatal("preview redaction failed", secret)
		}
	}
	if strings.Count(masked, "<REDACTED>") != 4+len(keys) {
		t.Fatal("incorrect placeholder count")
	}
	cfg.Rules = append(cfg.Rules, service.MRSRuleItem{Enabled: true, Rule: "DOMAIN,mrs.example.com,DIRECT"})
	if strings.Contains(preview(), "DOMAIN,mrs.example.com,DIRECT") {
		t.Fatal("retired route survived an imported config")
	}
	for _, enabled := range []bool{true, false} {
		cfg.BuiltinProvider.Enabled = enabled
		var doc struct {
			Groups []struct {
				Name         string
				Use, Proxies []string
				IncludeAll   bool `yaml:"include-all"`
			} `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal([]byte(preview()), &doc); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, g := range doc.Groups {
			if g.Name != "SingPlane 面板专线" {
				continue
			}
			found = true
			if g.IncludeAll || (enabled && (!slices.Equal(g.Use, []string{cfg.BuiltinProvider.Name}) || len(g.Proxies) != 0)) || (!enabled && (!slices.Equal(g.Proxies, []string{"REJECT"}) || len(g.Use) != 0)) {
				t.Fatal(g)
			}
		}
		if !found {
			t.Fatal("panel group missing")
		}
	}
}

func TestPanelGroupExplicitVisibility(t *testing.T) {
	d := fixture(t)
	execSQL(t, d, `INSERT OR REPLACE INTO system_settings VALUES('panel_domain','panel.example'),('panel_proxy_group','Tunnel'),('panel_group_hidden','true')`)
	config, _, err := service.ParseMRSYAML(`proxy-groups: [{name: Tunnel, type: select, proxies: [DIRECT], hidden: false}]
rules: ['MATCH,DIRECT']`)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &config})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []service.MRSProxyGroup `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(result.YAML), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Groups) != 1 || doc.Groups[0].Name != "Tunnel" || doc.Groups[0].Hidden == nil || *doc.Groups[0].Hidden {
		t.Fatal(doc.Groups)
	}
}

func TestMRSInheritOrdering(t *testing.T) {
	d := fixture(t)
	global := service.DefaultGlobalMRSConfig()
	global.CustomProxies = []service.MRSCustomProxy{
		{Name: "GlobalA", Enabled: true, YAML: "type: direct"},
		{Name: "GlobalB", Enabled: true, YAML: "type: direct"},
	}
	override := service.EmptyMRSOverride()
	override.CustomProxies = []service.MRSCustomProxy{
		{Name: "PrivateTW", Enabled: true, YAML: "type: direct"},
	}
	override.CustomProxyOrder = []string{"PrivateTW", "StaleMissing", "PrivateTW", "GlobalB"}
	override.ExtraGroups = []service.MRSProxyGroup{
		{Name: "私有家宽", Enabled: true, Type: "select", Proxies: []string{"PrivateTW", "DIRECT"}},
	}
	override.GroupOrder = []string{"私有家宽", "日本", "StaleGroup", "默认", "日本"}
	result, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{
		GlobalConfig: &global,
		UserOverride: &override,
		Mode:         "inherit",
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Proxies []struct{ Name string } `yaml:"proxies"`
		Groups  []struct{ Name string } `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(result.YAML), &doc); err != nil {
		t.Fatal(err)
	}
	proxyNames := make([]string, 0, len(doc.Proxies))
	for _, p := range doc.Proxies {
		proxyNames = append(proxyNames, p.Name)
	}
	if !slices.Equal(proxyNames, []string{"PrivateTW", "GlobalB", "GlobalA"}) {
		t.Fatalf("unexpected proxy order: %v", proxyNames)
	}
	groupNames := make([]string, 0, len(doc.Groups))
	for _, g := range doc.Groups {
		groupNames = append(groupNames, g.Name)
	}
	if len(groupNames) < 4 || !slices.Equal(groupNames[:3], []string{"私有家宽", "日本", "默认"}) {
		t.Fatalf("unexpected group order prefix: %v", groupNames)
	}
	if !slices.Contains(groupNames[3:], "香港") || !slices.Contains(groupNames[3:], "OpenAI") {
		t.Fatalf("unlisted global groups should be preserved after ordered items: %v", groupNames)
	}
}

func TestMRSInheritDisableProvidersCustomProxiesAndRuleProviders(t *testing.T) {
	d := fixture(t)
	global := service.DefaultGlobalMRSConfig()
	global.ProxyProviders = []service.MRSProxyProvider{
		{Name: "ext_a", Enabled: true, URL: "https://a.example/sub", Interval: 3600, Proxy: "DIRECT"},
		{Name: "ext_b", Enabled: true, URL: "https://b.example/sub", Interval: 3600, Proxy: "DIRECT"},
	}
	global.CustomProxies = []service.MRSCustomProxy{
		{Name: "StaticA", Enabled: true, YAML: "type: direct"},
		{Name: "StaticB", Enabled: true, YAML: "type: direct"},
	}
	global.ProxyGroups = append(global.ProxyGroups, service.MRSProxyGroup{
		Name: "MixGroup", Enabled: true, Type: "select", Use: []string{"ext_a", "ext_b"}, Proxies: []string{"StaticA", "StaticB", "DIRECT"},
	})
	override := service.EmptyMRSOverride()
	override.DisabledProviders = []string{"ext_a"}
	override.DisabledCustomProxies = []string{"StaticA"}
	override.DisabledRuleProviders = []string{"openai"}

	res, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{
		GlobalConfig: &global,
		UserOverride: &override,
		Mode:         "inherit",
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Providers     map[string]any `yaml:"proxy-providers"`
		RuleProviders map[string]any `yaml:"rule-providers"`
		Proxies       []struct{ Name string }
		Groups        []struct {
			Name    string
			Use     []string
			Proxies []string
		} `yaml:"proxy-groups"`
		Rules []string
	}
	if err := yaml.Unmarshal([]byte(res.YAML), &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Providers["ext_a"]; ok {
		t.Fatal("disabled global external provider ext_a should be omitted")
	}
	if _, ok := doc.Providers["ext_b"]; !ok {
		t.Fatal("enabled global external provider ext_b should remain")
	}
	if _, ok := doc.RuleProviders["openai"]; ok {
		t.Fatal("disabled global rule provider openai should be omitted")
	}
	for _, r := range doc.Rules {
		if strings.HasPrefix(r, "RULE-SET,openai,") {
			t.Fatalf("RULE-SET referencing disabled provider should be omitted: %s", r)
		}
	}
	for _, p := range doc.Proxies {
		if p.Name == "StaticA" {
			t.Fatal("disabled global static proxy StaticA should be omitted")
		}
	}
	for _, g := range doc.Groups {
		if g.Name == "MixGroup" {
			if slices.Contains(g.Use, "ext_a") || !slices.Contains(g.Use, "ext_b") {
				t.Fatalf("unexpected MixGroup use: %v", g.Use)
			}
			if slices.Contains(g.Proxies, "StaticA") || !slices.Contains(g.Proxies, "StaticB") {
				t.Fatalf("unexpected MixGroup proxies: %v", g.Proxies)
			}
		}
	}
}

func TestMRSSecurityHardeningURLsRedactionAndHosts(t *testing.T) {
	d := fixture(t)
	if err := service.ValidateMRSSetting("panel_proxy_group", "DIRECT"); err == nil {
		t.Fatal("expected reserved panel_proxy_group DIRECT to be rejected")
	}
	if err := service.ValidateMRSSetting("panel_proxy_group", "REJECT"); err == nil {
		t.Fatal("expected reserved panel_proxy_group REJECT to be rejected")
	}
	global := service.DefaultGlobalMRSConfig()
	global.Basic.GeoxMMDB = "http://insecure.example/Country.mmdb"
	if _, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &global}); err == nil {
		t.Fatal("expected plaintext http geox_mmdb to be rejected")
	}
	global = service.DefaultGlobalMRSConfig()
	global.ProxyProviders = []service.MRSProxyProvider{
		{Name: "bad", Enabled: true, URL: "https://127.0.0.1/sub", Proxy: "DIRECT"},
	}
	if _, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &global}); err == nil {
		t.Fatal("expected loopback provider URL to be rejected")
	}
	// Verify WireGuard pre-shared-key redaction and panel_domain hosts stripping
	execSQL(t, d, "UPDATE system_settings SET value='panel.example' WHERE key='panel_domain'")
	global = service.DefaultGlobalMRSConfig()
	global.CustomProxies = []service.MRSCustomProxy{
		{Name: "WG", Enabled: true, YAML: "type: wireguard\npre-shared-key: super-secret-psk\nauth-str: hy1-secret"},
	}
	global.DNS.Hosts = []service.MRSHostEntry{
		{Domain: "panel.example", Value: "192.0.2.99"},
		{Domain: "+.example", Value: "192.0.2.88"},
		{Domain: "keep.internal", Value: "192.0.2.10"},
	}
	res, err := service.RenderMRSPreview(t.Context(), d, service.MRSPreviewRequest{GlobalConfig: &global})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.YAML, "super-secret-psk") || strings.Contains(res.YAML, "hy1-secret") {
		t.Fatalf("expected sensitive proxy secrets to be redacted: %s", res.YAML)
	}
	var doc struct {
		Hosts map[string]any `yaml:"hosts"`
	}
	if err := yaml.Unmarshal([]byte(res.YAML), &doc); err != nil {
		t.Fatal(err)
	}
	if _, exists := doc.Hosts["panel.example"]; exists {
		t.Fatal("hosts entry matching panel_domain must be stripped")
	}
	if _, exists := doc.Hosts["+.example"]; exists {
		t.Fatal("wildcard hosts entry matching panel_domain must be stripped")
	}
	if doc.Hosts["keep.internal"] != "192.0.2.10" {
		t.Fatalf("unrelated hosts entry should remain: %v", doc.Hosts)
	}
}
