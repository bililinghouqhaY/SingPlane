package service

const healthCheckURL = "https://www.gstatic.com/generate_204"
const ruleBase = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/"

func emptyMRS() MRSConfig {
	return MRSConfig{
		Basic:          MRSBasicConfig{SnifferSkipDomains: []string{}},
		DNS:            MRSDnsConfig{FakeIPFilter: []string{}, DefaultNameserver: []string{}, ProxyServerNameserver: []string{}, Nameserver: []string{}, DirectNameserver: []string{}, NameserverPolicy: []MRSDnsPolicy{}, Hosts: []MRSHostEntry{}},
		ProxyProviders: []MRSProxyProvider{}, CustomProxies: []MRSCustomProxy{}, ProxyGroups: []MRSProxyGroup{}, Rules: []MRSRuleItem{}, RuleProviders: []MRSRuleProvider{}, CDNMirror: "jsdelivr",
	}
}
func EmptyMRSOverride() UserMRSOverride {
	return UserMRSOverride{
		ProxyProviders: []MRSProxyProvider{}, DisabledProviders: []string{},
		CustomProxies: []MRSCustomProxy{}, DisabledCustomProxies: []string{}, CustomProxyOrder: []string{},
		ExtraGroups: []MRSProxyGroup{}, DisabledGroups: []string{}, GroupOrder: []string{},
		ExtraRules: []MRSRuleItem{}, DisabledRules: []string{},
		ExtraRuleProviders: []MRSRuleProvider{}, DisabledRuleProviders: []string{},
		ExtraFakeIPFilter: []string{}, ExtraNameserverPolicy: []MRSDnsPolicy{}, ExtraHosts: []MRSHostEntry{},
	}
}

func dedupNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// The Studio wire schema represents empty collections as JSON arrays, including
// fields omitted by older profiles or absent from an imported Mihomo document.
func ensureMRSArray[T any](items *[]T) {
	if *items == nil {
		*items = []T{}
	}
}

func normalizeMRSGroupMembers(groups []MRSProxyGroup) {
	for i := range groups {
		ensureMRSArray(&groups[i].Proxies)
		ensureMRSArray(&groups[i].Use)
	}
}

func normalizeMRSPolicies(policies []MRSDnsPolicy) {
	for i := range policies {
		ensureMRSArray(&policies[i].Servers)
	}
}

func (c *MRSConfig) normalizeArrays() {
	ensureMRSArray(&c.Basic.SnifferSkipDomains)
	ensureMRSArray(&c.DNS.FakeIPFilter)
	ensureMRSArray(&c.DNS.DefaultNameserver)
	ensureMRSArray(&c.DNS.ProxyServerNameserver)
	ensureMRSArray(&c.DNS.NameserverPolicy)
	ensureMRSArray(&c.DNS.Nameserver)
	ensureMRSArray(&c.DNS.DirectNameserver)
	ensureMRSArray(&c.DNS.Hosts)
	ensureMRSArray(&c.ProxyProviders)
	ensureMRSArray(&c.CustomProxies)
	ensureMRSArray(&c.ProxyGroups)
	ensureMRSArray(&c.Rules)
	ensureMRSArray(&c.RuleProviders)
	normalizeMRSGroupMembers(c.ProxyGroups)
	normalizeMRSPolicies(c.DNS.NameserverPolicy)
}

func (o *UserMRSOverride) Normalize() {
	if o == nil {
		return
	}
	if o.ProxyProviders == nil {
		o.ProxyProviders = []MRSProxyProvider{}
	}
	o.DisabledProviders = dedupNonEmptyStrings(o.DisabledProviders)
	if o.CustomProxies == nil {
		o.CustomProxies = []MRSCustomProxy{}
	}
	o.DisabledCustomProxies = dedupNonEmptyStrings(o.DisabledCustomProxies)
	o.CustomProxyOrder = dedupNonEmptyStrings(o.CustomProxyOrder)
	if o.ExtraGroups == nil {
		o.ExtraGroups = []MRSProxyGroup{}
	}
	normalizeMRSGroupMembers(o.ExtraGroups)
	normalizeMRSPolicies(o.ExtraNameserverPolicy)
	if o.CustomConfig != nil {
		o.CustomConfig.normalizeArrays()
	}
	o.DisabledGroups = dedupNonEmptyStrings(o.DisabledGroups)
	o.GroupOrder = dedupNonEmptyStrings(o.GroupOrder)
	if o.ExtraRules == nil {
		o.ExtraRules = []MRSRuleItem{}
	}
	if o.DisabledRules == nil {
		o.DisabledRules = []string{}
	}
	if o.ExtraRuleProviders == nil {
		o.ExtraRuleProviders = []MRSRuleProvider{}
	}
	o.DisabledRuleProviders = dedupNonEmptyStrings(o.DisabledRuleProviders)
	if o.ExtraFakeIPFilter == nil {
		o.ExtraFakeIPFilter = []string{}
	}
	if o.ExtraNameserverPolicy == nil {
		o.ExtraNameserverPolicy = []MRSDnsPolicy{}
	}
	if o.ExtraHosts == nil {
		o.ExtraHosts = []MRSHostEntry{}
	}
}

func DefaultGlobalMRSConfig() MRSConfig {
	c := emptyMRS()
	c.Basic = MRSBasicConfig{MixedPort: 7890, IPv6: true, AllowLAN: false, UnifiedDelay: true, TCPConcurrent: true,
		GeoxMMDB: "https://testingcf.jsdelivr.net/gh/alecthw/mmdb_china_ip_list@release/lite/Country.mmdb", GeoxGeosite: "https://testingcf.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
		NTPEnable: true, NTPServer: "time.apple.com", NTPPort: 123, NTPInterval: 30, StoreSelected: true, StoreFakeIP: true, SnifferEnable: true, SnifferSkipDomains: []string{"Mijia Cloud", "+.push.apple.com"}}
	dns := &c.DNS
	dns.Enable = true
	dns.IPv6 = true
	dns.Listen = "127.0.0.1:1053"
	dns.EnhancedMode = "fake-ip"
	dns.FakeIPRange = "198.18.0.0/16"
	dns.FakeIPRange6 = "2001:2::/48"
	dns.FakeIPFilterMode = "rule"
	dns.FakeIPFilter = []string{"DOMAIN-SUFFIX,lan,real-ip", "DOMAIN-SUFFIX,local,real-ip", "MATCH,fake-ip"}
	dns.DefaultNameserver = []string{"223.5.5.5", "1.1.1.1"}
	dns.ProxyServerNameserver = []string{"https://dns.alidns.com/dns-query"}
	dns.DirectNameserver = []string{"https://dns.alidns.com/dns-query"}
	dns.Nameserver = []string{"https://cloudflare-dns.com/dns-query"}
	c.BuiltinProvider = MRSBuiltinProvider{Enabled: true, Name: "singplane_nodes", Prefix: "SingPlane", Interval: 86400, HealthCheckURL: healthCheckURL, HealthCheckInterval: 300, Proxy: "DIRECT"}
	choices := []string{"自动选择", "DIRECT"}
	c.ProxyGroups = append(c.ProxyGroups, MRSProxyGroup{Name: "自动选择", Category: "base", Enabled: true, Type: "url-test", IncludeAll: true, URL: healthCheckURL, Interval: 300, Tolerance: 50, Proxies: []string{}, Use: []string{}})
	for _, r := range [][2]string{{"香港", "(?i)香港|Hong Kong|HK"}, {"台湾", "(?i)台湾|Taiwan|TW"}, {"日本", "(?i)日本|Japan|JP"}, {"新加坡", "(?i)新加坡|Singapore|SG"}, {"美国", "(?i)美国|United States|US"}, {"德国", "(?i)德国|Germany|DE"}} {
		choices = append(choices, r[0])
		c.ProxyGroups = append(c.ProxyGroups, MRSProxyGroup{Name: r[0], Category: "region", Enabled: true, Type: "url-test", IncludeAll: true, Filter: r[1], URL: healthCheckURL, Interval: 300, Tolerance: 50, Proxies: []string{}, Use: []string{}})
	}
	c.ProxyGroups = append([]MRSProxyGroup{{Name: "默认", Category: "base", Type: "select", Enabled: true, Proxies: choices, Use: []string{}}}, c.ProxyGroups...)
	for _, p := range [][3]string{{"OpenAI", "openai", "ai"}, {"YouTube", "youtube", "media"}, {"Netflix", "netflix", "media"}, {"Telegram", "telegram", "custom"}} {
		c.ProxyGroups = append(c.ProxyGroups, MRSProxyGroup{Name: p[0], Category: "platform", Type: "select", Enabled: true, Proxies: append([]string{"默认"}, choices...), Use: []string{}})
		c.RuleProviders = append(c.RuleProviders, MRSRuleProvider{Name: p[1], Enabled: true, Behavior: "domain", Format: "mrs", URL: ruleBase + "geosite/" + p[1] + ".mrs", Interval: 86400})
		c.Rules = append(c.Rules, MRSRuleItem{Enabled: true, Category: p[2], Rule: "RULE-SET," + p[1] + "," + p[0]})
	}
	c.RuleProviders = append(c.RuleProviders, MRSRuleProvider{Name: "cn_domain", Enabled: true, Behavior: "domain", Format: "mrs", URL: ruleBase + "geosite/cn.mrs", Interval: 86400},
		MRSRuleProvider{Name: "cn_ip", Enabled: true, Behavior: "ipcidr", Format: "mrs", URL: ruleBase + "geoip/cn.mrs", Interval: 86400})
	c.Rules = append(c.Rules, MRSRuleItem{true, "direct", "RULE-SET,cn_domain,DIRECT"}, MRSRuleItem{true, "direct", "RULE-SET,cn_ip,DIRECT,no-resolve"}, MRSRuleItem{true, "fallback", "MATCH,默认"})
	return c
}
