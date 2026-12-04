package service

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

type providerHealth struct {
	Enable   bool   `yaml:"enable"`
	URL      string `yaml:"url,omitempty"`
	Interval int    `yaml:"interval,omitempty"`
}
type providerOverride struct {
	Prefix string `yaml:"additional-prefix,omitempty"`
}
type yamlProvider struct {
	Type     string           `yaml:"type"`
	URL      string           `yaml:"url"`
	Interval int              `yaml:"interval,omitempty"`
	Proxy    string           `yaml:"proxy,omitempty"`
	Health   providerHealth   `yaml:"health-check"`
	Override providerOverride `yaml:"override,omitempty"`
}
type yamlRuleProvider struct {
	Type            string `yaml:"type"`
	MRSRuleProvider `yaml:",inline"`
}
type yamlDNS struct {
	MRSDnsConfig `yaml:",inline"`
	Policy       map[string]any `yaml:"nameserver-policy,omitempty"`
}
type yamlProfile struct {
	Selected bool `yaml:"store-selected"`
	FakeIP   bool `yaml:"store-fake-ip"`
}
type yamlSniffer struct {
	Enable bool           `yaml:"enable"`
	Skip   []string       `yaml:"skip-domain,omitempty"`
	Sniff  map[string]any `yaml:"sniff,omitempty"`
}
type yamlGeo struct {
	MMDB    string `yaml:"mmdb,omitempty"`
	Geosite string `yaml:"geosite,omitempty"`
}
type yamlNTP struct {
	Enable   bool
	Server   string
	Port     int
	Interval int
}
type yamlMRS struct {
	MRSBasicConfig `yaml:",inline"`
	Mode           string                      `yaml:"mode"`
	Geo            yamlGeo                     `yaml:"geox-url,omitempty"`
	NTP            yamlNTP                     `yaml:"ntp"`
	Profile        yamlProfile                 `yaml:"profile"`
	Sniffer        yamlSniffer                 `yaml:"sniffer"`
	DNS            yamlDNS                     `yaml:"dns"`
	Hosts          map[string]any              `yaml:"hosts,omitempty"`
	Providers      map[string]yamlProvider     `yaml:"proxy-providers"`
	Proxies        []map[string]any            `yaml:"proxies"`
	Groups         []MRSProxyGroup             `yaml:"proxy-groups"`
	Rules          []string                    `yaml:"rules"`
	RuleProviders  map[string]yamlRuleProvider `yaml:"rule-providers"`
}

func serverList(v any) ([]string, bool) {
	switch v := v.(type) {
	case string:
		return []string{v}, true
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

func ParseMRSYAML(raw string) (MRSConfig, []string, error) {
	c := emptyMRS()
	warnings := []string{}
	var budget yamlBudget
	root, err := budget.parse(raw)
	if err != nil {
		return c, warnings, err
	}
	if len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return c, warnings, errors.New("expected a Mihomo YAML mapping")
	}
	var w yamlMRS
	w.DNS.MRSDnsConfig = c.DNS
	if err := root.Decode(&w); err != nil {
		return c, warnings, err
	}
	b := w.MRSBasicConfig
	b.GeoxMMDB = w.Geo.MMDB
	b.GeoxGeosite = w.Geo.Geosite
	b.NTPEnable = w.NTP.Enable
	b.NTPServer = w.NTP.Server
	b.NTPPort = w.NTP.Port
	b.NTPInterval = w.NTP.Interval
	b.StoreSelected = w.Profile.Selected
	b.StoreFakeIP = w.Profile.FakeIP
	b.SnifferEnable = w.Sniffer.Enable
	b.SnifferSkipDomains = append([]string{}, w.Sniffer.Skip...)
	c.Basic = b
	c.DNS = w.DNS.MRSDnsConfig
	c.DNS.Hosts = []MRSHostEntry{}
	c.DNS.NameserverPolicy = []MRSDnsPolicy{}
	for _, k := range slices.Sorted(maps.Keys(w.Hosts)) {
		if s, ok := w.Hosts[k].(string); ok {
			c.DNS.Hosts = append(c.DNS.Hosts, MRSHostEntry{k, s})
		} else {
			warnings = append(warnings, "Skipped non-scalar host: "+k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(w.DNS.Policy)) {
		if s, ok := serverList(w.DNS.Policy[k]); ok {
			c.DNS.NameserverPolicy = append(c.DNS.NameserverPolicy, MRSDnsPolicy{k, s})
		} else {
			warnings = append(warnings, "Skipped unsupported DNS policy: "+k)
		}
	}
	defaults := DefaultGlobalMRSConfig()
	c.BuiltinProvider = defaults.BuiltinProvider
	boundBuiltin := false
	for _, name := range slices.Sorted(maps.Keys(w.Providers)) {
		p := w.Providers[name]
		if strings.HasPrefix(strings.ToLower(name), "singplane") {
			if boundBuiltin {
				warnings = append(warnings, "Additional SingPlane provider omitted: "+name)
				continue
			}
			boundBuiltin = true
			c.BuiltinProvider = MRSBuiltinProvider{true, name, p.Override.Prefix, p.Interval, p.Health.URL, p.Health.Interval, "DIRECT"}
			continue
		}
		if p.Type != "http" || p.URL == "" {
			warnings = append(warnings, "Skipped non-HTTP proxy provider: "+name)
			continue
		}
		c.ProxyProviders = append(c.ProxyProviders, MRSProxyProvider{Name: name, Enabled: true, URL: p.URL, Interval: p.Interval, Proxy: p.Proxy, Prefix: p.Override.Prefix, HealthCheckEnable: p.Health.Enable, HealthCheckURL: p.Health.URL, HealthCheckInterval: p.Health.Interval})
	}
	for _, p := range w.Proxies {
		name, _ := p["name"].(string)
		if name == "" {
			return c, warnings, errors.New("custom proxy has no name")
		}
		y, err := yaml.Marshal(p)
		if err != nil {
			return c, warnings, err
		}
		c.CustomProxies = append(c.CustomProxies, MRSCustomProxy{name, true, string(y)})
	}
	groupCategories := map[string]string{}
	for _, group := range defaults.ProxyGroups {
		groupCategories[group.Name] = group.Category
	}
	for _, g := range w.Groups {
		g.Enabled = true
		g.Category = "custom"
		if category, known := groupCategories[g.Name]; known {
			g.Category = category
		} else if g.Filter != "" {
			g.Category = "region"
		} else if g.Type == "url-test" || len(c.ProxyGroups) == 0 {
			g.Category = "base"
		}
		if g.Proxies == nil {
			g.Proxies = []string{}
		}
		if g.Use == nil {
			g.Use = []string{}
		}
		c.ProxyGroups = append(c.ProxyGroups, g)
	}
	for _, line := range w.Rules {
		category := "custom"
		switch {
		case strings.HasPrefix(line, "MATCH,"):
			category = "fallback"
		case ruleTarget(line) == "DIRECT":
			category = "direct"
		case strings.HasPrefix(ruleTarget(line), "REJECT"):
			category = "reject"
		case strings.EqualFold(ruleTarget(line), "OpenAI"):
			category = "ai"
		case ruleTarget(line) == "YouTube" || ruleTarget(line) == "Netflix":
			category = "media"
		}
		c.Rules = append(c.Rules, MRSRuleItem{true, category, line})
	}
	for _, name := range slices.Sorted(maps.Keys(w.RuleProviders)) {
		p := w.RuleProviders[name]
		if p.Type != "http" || p.URL == "" {
			warnings = append(warnings, "Skipped non-HTTP rule provider: "+name)
			continue
		}
		item := p.MRSRuleProvider
		item.Name = name
		item.Enabled = true
		c.RuleProviders = append(c.RuleProviders, item)
	}
	// The editor exposes a subset of Mihomo. Warn on fields that cannot round-trip.
	var represented map[string]any
	var original map[string]any
	data, err := yaml.Marshal(w)
	if err != nil {
		return c, warnings, err
	}
	if err = yaml.Unmarshal(data, &represented); err != nil {
		return c, warnings, err
	}
	if err = root.Decode(&original); err != nil {
		return c, warnings, err
	}
	_, hasAuth := original["authentication"]
	_, hasACL := original["lan-allowed-ips"]
	_, hasDeny := original["lan-disallowed-ips"]
	bind, hasBind := original["bind-address"]
	if c.Basic.AllowLAN && (hasAuth || hasACL || hasDeny || (hasBind && bind != "" && bind != "*")) {
		c.Basic.AllowLAN = false
		warnings = append(warnings, "allow-lan disabled on import because listener authentication/IP restrictions are not represented")
	}
	// YAML merges have already expanded these anchor definitions.
	delete(original, "rule-anchor")
	warnings = append(warnings, unrepresented(original, represented, "")...)
	if w.Mode != "" && w.Mode != "rule" {
		warnings = append(warnings, "Imported profiles use rule mode")
	}
	if len(w.Sniffer.Sniff) > 0 {
		warnings = append(warnings, "The editor uses its default sniff protocol settings")
	}
	return c, warnings, nil
}

func unrepresented(original, modeled map[string]any, path string) []string {
	var warnings []string
	for _, k := range slices.Sorted(maps.Keys(original)) {
		next := path + k
		if original[k] == nil {
			continue
		}
		v, exists := modeled[k]
		if !exists {
			warnings = append(warnings, "Unmodeled YAML field omitted: "+next)
			continue
		}
		a, aok := original[k].(map[string]any)
		b, bok := v.(map[string]any)
		if aok && bok {
			warnings = append(warnings, unrepresented(a, b, next+".")...)
		}
		items, list := original[k].([]any)
		modeledItems, _ := v.([]any)
		if list {
			for i := 0; i < min(len(items), len(modeledItems)); i++ {
				a, aok := items[i].(map[string]any)
				b, bok := modeledItems[i].(map[string]any)
				if aok && bok {
					warnings = append(warnings, unrepresented(a, b, fmt.Sprintf("%s[%d].", next, i))...)
				}
			}
		}
	}
	return warnings
}

func ruleTarget(line string) string {
	fields := strings.Split(line, ",")
	i := len(fields) - 1
	if strings.TrimSpace(fields[i]) == "no-resolve" && i > 0 {
		i--
	}
	return strings.TrimSpace(fields[i])
}

var publicMRSPath = regexp.MustCompile(`(?i)^geo/(geosite|geoip)/[a-z0-9_@-][a-z0-9._@-]*\.mrs$`)

func ruleMirror(raw, mirror string) string {
	const github = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/"
	jsdelivr := strings.TrimSuffix(ruleBase, "geo/")
	var source, target string
	switch mirror {
	case "github":
		source, target = jsdelivr, github
	case "jsdelivr":
		source, target = github, jsdelivr
	default:
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return raw
	}
	path, ok := strings.CutPrefix(raw, source)
	if !ok || !publicMRSPath.MatchString(path) {
		return raw
	}
	return target + path
}

const maxMRSYAMLBytes = 512 << 10

type yamlBudget struct{ raw, nodes, aliases, expandedBytes int }

// Inspect the tree before decoding any mapping. Count expanded references too,
// so a small alias graph cannot make the decoder allocate an oversized value.
func (b *yamlBudget) parse(raw string) (*yaml.Node, error) {
	b.raw += len(raw)
	if b.raw > maxMRSYAMLBytes {
		return nil, errors.New("YAML exceeds 512 KiB")
	}
	decoder := yaml.NewDecoder(strings.NewReader(raw))
	var root yaml.Node
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}
	if err := b.walk(&root, 0); err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("expected one YAML document")
	}
	return &root, nil
}
func (b *yamlBudget) walk(n *yaml.Node, depth int) error {
	b.nodes++
	b.expandedBytes += len(n.Value)
	if b.nodes > 20000 || depth > 24 || b.expandedBytes > maxMRSYAMLBytes {
		return errors.New("YAML structure exceeds resource limits")
	}
	if n.Kind == yaml.AliasNode {
		b.aliases++
		if b.aliases > 64 || n.Alias == nil {
			return errors.New("YAML alias limit exceeded")
		}
		return b.walk(n.Alias, depth+1)
	}
	if n.Kind == yaml.MappingNode {
		if len(n.Content) > 2048 {
			return errors.New("YAML mapping too wide")
		}
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || seen[key.Value] {
				return errors.New("invalid or duplicate YAML mapping key")
			}
			seen[key.Value] = true
		}
	}
	for _, child := range n.Content {
		if err := b.walk(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// ParseClashTemplate checks the expanded document budget before decoding mappings.
func ParseClashTemplate(raw string) (map[string]any, error) {
	var budget yamlBudget
	root, err := budget.parse(raw)
	if err != nil {
		return nil, err
	}
	if len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("expected a subscription template mapping")
	}
	var doc map[string]any
	err = root.Decode(&doc)
	return doc, err
}

func validateProviders(proxy []MRSProxyProvider, rules []MRSRuleProvider) error {
	check := func(name, raw string) error {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return fmt.Errorf("provider %q requires an HTTPS URL", name)
		}
		return nil
	}
	for _, p := range proxy {
		if err := check(p.Name, p.URL); err != nil {
			return err
		}
	}
	for _, p := range rules {
		if err := check(p.Name, p.URL); err != nil {
			return err
		}
	}
	return nil
}

func (r MRSPreviewRequest) validateDrafts() error {
	var budget yamlBudget
	check := func(p []MRSProxyProvider, rules []MRSRuleProvider, custom []MRSCustomProxy) error {
		if err := validateProviders(p, rules); err != nil {
			return err
		}
		for _, proxy := range custom {
			if !proxy.Enabled && proxy.YAML == "" {
				continue
			}
			root, err := budget.parse(proxy.YAML)
			if err != nil {
				return err
			}
			if proxy.Enabled {
				var fields map[string]any
				if err := root.Decode(&fields); err != nil || fields["type"] == nil || proxy.Name == "" {
					return fmt.Errorf("invalid custom proxy %q", proxy.Name)
				}
			}
		}
		return nil
	}
	configs := []*MRSConfig{r.GlobalConfig}
	if o := r.UserOverride; o != nil {
		if err := o.checkLimits(); err != nil {
			return err
		}
		if err := check(o.ProxyProviders, o.ExtraRuleProviders, o.CustomProxies); err != nil {
			return err
		}
		configs = append(configs, o.CustomConfig)
	}
	for _, c := range configs {
		if c != nil {
			if err := c.checkLimits(); err != nil {
				return err
			}
			if err := check(c.ProxyProviders, c.RuleProviders, c.CustomProxies); err != nil {
				return err
			}
		}
	}
	return nil
}

func redactProxy(v any) {
	switch value := v.(type) {
	case map[string]any:
		for k, v := range value {
			if sensitiveProxyKey(k) {
				value[k] = "<REDACTED>"
			} else {
				redactProxy(v)
			}
		}
	case []any:
		for _, v := range value {
			redactProxy(v)
		}
	case map[any]any:
		for k, v := range value {
			if name, ok := k.(string); ok && sensitiveProxyKey(name) {
				value[k] = "<REDACTED>"
			} else {
				redactProxy(v)
			}
		}
	}
}
func sensitiveProxyKey(k string) bool {
	switch strings.ToLower(k) {
	case "password", "obfs-password", "uuid", "private-key", "psk", "token", "auth", "authorization", "proxy-authorization", "x-api-key", "cookie":
		return true
	}
	return false
}

func previewURL(raw string, redact bool) string {
	if redact && raw != "" {
		return "<REDACTED>"
	}
	return raw
}

func mrsDocument(c MRSConfig, providerURL string, redact bool) (map[string]any, error) {
	b := c.Basic
	w := yamlMRS{MRSBasicConfig: b, Mode: "rule", Geo: yamlGeo{b.GeoxMMDB, b.GeoxGeosite}, NTP: yamlNTP{b.NTPEnable, b.NTPServer, b.NTPPort, b.NTPInterval},
		Profile: yamlProfile{b.StoreSelected, b.StoreFakeIP}, Sniffer: yamlSniffer{Enable: b.SnifferEnable, Skip: b.SnifferSkipDomains},
		DNS: yamlDNS{c.DNS, map[string]any{}}, Hosts: map[string]any{}, Providers: map[string]yamlProvider{}, RuleProviders: map[string]yamlRuleProvider{}}
	if b.SnifferEnable {
		w.Sniffer.Sniff = map[string]any{"HTTP": map[string]any{"ports": []any{80, "8080-8880"}}, "TLS": map[string]any{"ports": []int{443, 8443}}, "QUIC": map[string]any{"ports": []int{443, 8443}}}
	}
	for _, entry := range c.DNS.Hosts {
		w.Hosts[entry.Domain] = entry.Value
	}
	for _, entry := range c.DNS.NameserverPolicy {
		w.DNS.Policy[entry.Key] = entry.Servers
	}
	for _, p := range c.ProxyProviders {
		if p.Enabled {
			if redact {
				p.URL = "<REDACTED>"
			}
			w.Providers[p.Name] = yamlProvider{"http", p.URL, p.Interval, p.Proxy, providerHealth{p.HealthCheckEnable, previewURL(p.HealthCheckURL, redact), p.HealthCheckInterval}, providerOverride{p.Prefix}}
		}
	}
	if p := c.BuiltinProvider; p.Enabled {
		if p.Name == "" {
			return nil, errors.New("missing SingPlane provider name")
		}
		w.Providers[p.Name] = yamlProvider{"http", providerURL, p.Interval, "DIRECT", providerHealth{true, previewURL(p.HealthCheckURL, redact), p.HealthCheckInterval}, providerOverride{p.Prefix}}
	}
	var budget yamlBudget
	for _, p := range c.CustomProxies {
		if !p.Enabled {
			continue
		}
		var proxy map[string]any
		root, err := budget.parse(p.YAML)
		if err != nil {
			return nil, err
		}
		if err := root.Decode(&proxy); err != nil || proxy == nil || proxy["type"] == nil || p.Name == "" {
			return nil, fmt.Errorf("invalid custom proxy %q", p.Name)
		}
		if redact {
			redactProxy(proxy)
		}
		proxy["name"] = p.Name
		w.Proxies = append(w.Proxies, proxy)
	}
	disabled := map[string]bool{}
	for _, g := range c.ProxyGroups {
		if !g.Enabled {
			disabled[g.Name] = true
		}
	}
	for _, g := range c.ProxyGroups {
		if !g.Enabled {
			continue
		}
		members := []string{}
		for _, n := range g.Proxies {
			if !disabled[n] {
				members = append(members, n)
			}
		}
		g.Proxies = members
		uses := []string{}
		for _, n := range g.Use {
			if _, ok := w.Providers[n]; ok {
				uses = append(uses, n)
			}
		}
		g.Use = uses
		if len(g.Proxies) == 0 && len(g.Use) == 0 && !g.IncludeAll {
			g.Proxies = []string{"REJECT"}
		}
		w.Groups = append(w.Groups, g)
	}
	for _, p := range c.RuleProviders {
		if p.Enabled {
			p.URL = previewURL(ruleMirror(p.URL, c.CDNMirror), redact)
			w.RuleProviders[p.Name] = yamlRuleProvider{"http", p}
		}
	}
	for _, r := range c.Rules {
		if !r.Enabled || disabled[ruleTarget(r.Rule)] {
			continue
		}
		parts := strings.SplitN(r.Rule, ",", 3)
		if len(parts) == 3 && parts[0] == "RULE-SET" {
			if _, present := w.RuleProviders[parts[1]]; !present {
				continue
			}
		}
		w.Rules = append(w.Rules, r.Rule)
	}
	var n yaml.Node
	if err := n.Encode(w); err != nil {
		return nil, err
	}
	var generated yamlBudget
	if err := generated.walk(&n, 0); err != nil {
		return nil, err
	}
	var doc map[string]any
	err := n.Decode(&doc)
	return doc, err
}
