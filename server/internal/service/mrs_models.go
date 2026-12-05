package service

type MRSBasicConfig struct {
	MixedPort          int      `json:"mixed_port" yaml:"mixed-port"`
	IPv6               bool     `json:"ipv6" yaml:"ipv6"`
	AllowLAN           bool     `json:"allow_lan" yaml:"allow-lan"`
	UnifiedDelay       bool     `json:"unified_delay" yaml:"unified-delay"`
	TCPConcurrent      bool     `json:"tcp_concurrent" yaml:"tcp-concurrent"`
	LogLevel           string   `json:"log_level,omitempty" yaml:"log-level,omitempty"`
	GeoxMMDB           string   `json:"geox_mmdb" yaml:"-"`
	GeoxGeosite        string   `json:"geox_geosite" yaml:"-"`
	NTPEnable          bool     `json:"ntp_enable" yaml:"-"`
	NTPServer          string   `json:"ntp_server" yaml:"-"`
	NTPPort            int      `json:"ntp_port" yaml:"-"`
	NTPInterval        int      `json:"ntp_interval" yaml:"-"`
	StoreSelected      bool     `json:"store_selected" yaml:"-"`
	StoreFakeIP        bool     `json:"store_fake_ip" yaml:"-"`
	SnifferEnable      bool     `json:"sniffer_enable" yaml:"-"`
	SnifferSkipDomains []string `json:"sniffer_skip_domains" yaml:"-"`
}

type MRSDnsPolicy struct {
	Key     string   `json:"key" yaml:"key"`
	Servers []string `json:"servers" yaml:"servers"`
}

type MRSHostEntry struct {
	Domain string `json:"domain" yaml:"domain"`
	Value  string `json:"value" yaml:"value"`
}

type MRSDnsConfig struct {
	Enable                bool           `json:"enable" yaml:"enable"`
	IPv6                  bool           `json:"ipv6" yaml:"ipv6"`
	Listen                string         `json:"listen" yaml:"listen,omitempty"`
	EnhancedMode          string         `json:"enhanced_mode" yaml:"enhanced-mode"`
	FakeIPRange           string         `json:"fake_ip_range" yaml:"fake-ip-range"`
	FakeIPRange6          string         `json:"fake_ip_range6" yaml:"fake-ip-range6"`
	FakeIPFilterMode      string         `json:"fake_ip_filter_mode" yaml:"fake-ip-filter-mode"`
	FakeIPFilter          []string       `json:"fake_ip_filter" yaml:"fake-ip-filter"`
	CacheAlgorithm        string         `json:"cache_algorithm" yaml:"cache-algorithm,omitempty"`
	PreferH3              *bool          `json:"prefer_h3,omitempty" yaml:"prefer-h3,omitempty"`
	RespectRules          *bool          `json:"respect_rules,omitempty" yaml:"respect-rules,omitempty"`
	UseHosts              *bool          `json:"use_hosts,omitempty" yaml:"use-hosts,omitempty"`
	UseSystemHosts        *bool          `json:"use_system_hosts,omitempty" yaml:"use-system-hosts,omitempty"`
	Rebind                *bool          `json:"rebind,omitempty" yaml:"rebind,omitempty"`
	DefaultNameserver     []string       `json:"default_nameserver" yaml:"default-nameserver"`
	ProxyServerNameserver []string       `json:"proxy_server_nameserver" yaml:"proxy-server-nameserver"`
	NameserverPolicy      []MRSDnsPolicy `json:"nameserver_policy" yaml:"-"`
	Nameserver            []string       `json:"nameserver" yaml:"nameserver"`
	DirectNameserver      []string       `json:"direct_nameserver" yaml:"direct-nameserver"`
	Hosts                 []MRSHostEntry `json:"hosts" yaml:"-"`
}

type MRSBuiltinProvider struct {
	Enabled             bool   `json:"enabled" yaml:"enabled"`
	Name                string `json:"name" yaml:"name"`
	Prefix              string `json:"prefix" yaml:"prefix"`
	Interval            int    `json:"interval" yaml:"interval"`
	HealthCheckURL      string `json:"health_check_url" yaml:"health_check_url"`
	HealthCheckInterval int    `json:"health_check_interval" yaml:"health_check_interval"`
	Proxy               string `json:"proxy" yaml:"proxy"`
}

type MRSProxyProvider struct {
	Name                string `json:"name" yaml:"name"`
	Enabled             bool   `json:"enabled" yaml:"enabled"`
	URL                 string `json:"url" yaml:"url"`
	Interval            int    `json:"interval" yaml:"interval"`
	HealthCheckEnable   bool   `json:"health_check_enable" yaml:"health_check_enable"`
	HealthCheckURL      string `json:"health_check_url" yaml:"health_check_url"`
	HealthCheckInterval int    `json:"health_check_interval" yaml:"health_check_interval"`
	Prefix              string `json:"prefix" yaml:"prefix"`
	Proxy               string `json:"proxy" yaml:"proxy"`
}

type MRSCustomProxy struct {
	Name    string `json:"name" yaml:"name"`
	Enabled bool   `json:"enabled" yaml:"enabled"`
	YAML    string `json:"yaml" yaml:"yaml"`
}

type MRSProxyGroup struct {
	Name          string   `json:"name" yaml:"name"`
	Category      string   `json:"category" yaml:"-"`
	Enabled       bool     `json:"enabled" yaml:"-"`
	Hidden        *bool    `json:"hidden,omitempty" yaml:"hidden,omitempty"`
	Type          string   `json:"type" yaml:"type"`
	Proxies       []string `json:"proxies" yaml:"proxies,omitempty"`
	IncludeAll    bool     `json:"include_all" yaml:"include-all,omitempty"`
	Use           []string `json:"use" yaml:"use,omitempty"`
	ExcludeType   string   `json:"exclude_type" yaml:"exclude-type,omitempty"`
	Filter        string   `json:"filter" yaml:"filter,omitempty"`
	ExcludeFilter string   `json:"exclude_filter" yaml:"exclude-filter,omitempty"`
	URL           string   `json:"url" yaml:"url,omitempty"`
	Interval      int      `json:"interval" yaml:"interval,omitempty"`
	Tolerance     int      `json:"tolerance" yaml:"tolerance,omitempty"`
}

type MRSRuleItem struct {
	Enabled  bool   `json:"enabled" yaml:"enabled"`
	Category string `json:"category" yaml:"category"`
	Rule     string `json:"rule" yaml:"rule"`
}

type MRSRuleProvider struct {
	Name     string `json:"name" yaml:"-"`
	Enabled  bool   `json:"enabled" yaml:"-"`
	Behavior string `json:"behavior" yaml:"behavior"`
	Format   string `json:"format" yaml:"format,omitempty"`
	Interval int    `json:"interval" yaml:"interval"`
	URL      string `json:"url" yaml:"url"`
}

type MRSConfig struct {
	Basic           MRSBasicConfig     `json:"basic" yaml:"basic"`
	DNS             MRSDnsConfig       `json:"dns" yaml:"dns"`
	BuiltinProvider MRSBuiltinProvider `json:"builtin_provider" yaml:"builtin_provider"`
	ProxyProviders  []MRSProxyProvider `json:"proxy_providers" yaml:"proxy_providers"`
	CustomProxies   []MRSCustomProxy   `json:"custom_proxies" yaml:"custom_proxies"`
	ProxyGroups     []MRSProxyGroup    `json:"proxy_groups" yaml:"proxy_groups"`
	Rules           []MRSRuleItem      `json:"rules" yaml:"rules"`
	RuleProviders   []MRSRuleProvider  `json:"rule_providers" yaml:"rule_providers"`
	CDNMirror       string             `json:"cdn_mirror" yaml:"cdn_mirror"`
}

type UserMRSOverride struct {
	ProxyProviders        []MRSProxyProvider `json:"proxy_providers" yaml:"proxy_providers"`
	DisabledProviders     []string           `json:"disabled_providers" yaml:"disabled_providers"`
	CustomProxies         []MRSCustomProxy   `json:"custom_proxies" yaml:"custom_proxies"`
	DisabledCustomProxies []string           `json:"disabled_custom_proxies" yaml:"disabled_custom_proxies"`
	CustomProxyOrder      []string           `json:"custom_proxy_order" yaml:"custom_proxy_order"`
	ExtraGroups           []MRSProxyGroup    `json:"extra_groups" yaml:"extra_groups"`
	DisabledGroups        []string           `json:"disabled_groups" yaml:"disabled_groups"`
	GroupOrder            []string           `json:"group_order" yaml:"group_order"`
	ExtraRules            []MRSRuleItem      `json:"extra_rules" yaml:"extra_rules"`
	DisabledRules         []string           `json:"disabled_rules" yaml:"disabled_rules"`
	ExtraRuleProviders    []MRSRuleProvider  `json:"extra_rule_providers" yaml:"extra_rule_providers"`
	DisabledRuleProviders []string           `json:"disabled_rule_providers" yaml:"disabled_rule_providers"`
	ExtraFakeIPFilter     []string           `json:"extra_fake_ip_filter" yaml:"extra_fake_ip_filter"`
	ExtraNameserverPolicy []MRSDnsPolicy     `json:"extra_nameserver_policy" yaml:"extra_nameserver_policy"`
	ExtraHosts            []MRSHostEntry     `json:"extra_hosts" yaml:"extra_hosts"`
	CustomConfig          *MRSConfig         `json:"custom_config" yaml:"custom_config"`
}
