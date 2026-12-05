package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
	"singplane/server/internal/db"
)

var domainName = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

func isReservedMihomoTarget(name string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE":
		return true
	}
	return false
}

func ValidateMRSSetting(key, value string) error {
	switch key {
	case "panel_domain", "sub_domain", "mrs_domain":
		if value != "" && (len(value) > 253 || !domainName.MatchString(value)) {
			return errors.New("invalid " + key)
		}
	case "panel_proxy_group":
		if value == "" {
			return nil
		}
		if len(value) > 128 || strings.TrimSpace(value) != value || strings.ContainsAny(value, ",\r\n") ||
			strings.IndexFunc(value, unicode.IsControl) >= 0 || isReservedMihomoTarget(value) {
			return errors.New("invalid panel proxy group name")
		}
	case "panel_node_filter":
		if _, err := regexp.Compile(value); err != nil {
			return errors.New("invalid panel node filter")
		}
	}
	return nil
}

func GlobalMRSConfig(settings map[string]string) (MRSConfig, error) {
	if settings["mrs_global_config"] == "" {
		return DefaultGlobalMRSConfig(), nil
	}
	c := emptyMRS()
	err := json.Unmarshal([]byte(settings["mrs_global_config"]), &c)
	c.normalizeArrays()
	return c, err
}

func mergedByName[T any](base, extra []T, key func(T) string) []T {
	out := make([]T, 0, len(base)+len(extra))
	index := map[string]int{}
	for _, items := range [][]T{base, extra} {
		for _, v := range items {
			name := key(v)
			if i, ok := index[name]; ok {
				out[i] = v
			} else {
				index[name] = len(out)
				out = append(out, v)
			}
		}
	}
	return out
}

func reorderByName[T any](items []T, order []string, key func(T) string) []T {
	if len(order) == 0 || len(items) <= 1 {
		return items
	}
	byName := make(map[string]T, len(items))
	for _, v := range items {
		byName[key(v)] = v
	}
	out := make([]T, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, name := range order {
		if seen[name] {
			continue
		}
		if v, ok := byName[name]; ok {
			out = append(out, v)
			seen[name] = true
		}
	}
	for _, v := range items {
		if !seen[key(v)] {
			out = append(out, v)
		}
	}
	return out
}

const (
	maxMRSRules     = 5000
	maxMRSGroups    = 256
	maxMRSProviders = 128
)

func (c MRSConfig) checkLimits() error {
	if len(c.Rules) > maxMRSRules || len(c.ProxyGroups) > maxMRSGroups ||
		len(c.ProxyProviders)+len(c.RuleProviders) > maxMRSProviders || len(c.CustomProxies) > maxMRSProviders {
		return errors.New("MRS configuration exceeds rule, group or provider limits")
	}
	return nil
}

func (o UserMRSOverride) checkLimits() error {
	if len(o.DisabledRules) > maxMRSRules || len(o.DisabledGroups) > maxMRSGroups ||
		len(o.DisabledProviders) > maxMRSProviders || len(o.DisabledCustomProxies) > maxMRSProviders ||
		len(o.DisabledRuleProviders) > maxMRSProviders ||
		len(o.GroupOrder) > maxMRSGroups*2 || len(o.CustomProxyOrder) > maxMRSProviders*2 ||
		len(o.ExtraHosts) > maxMRSRules || len(o.ExtraNameserverPolicy) > maxMRSRules || len(o.ExtraFakeIPFilter) > maxMRSRules {
		return errors.New("MRS override exceeds disabled rule or group limits")
	}
	return (MRSConfig{Rules: o.ExtraRules, ProxyGroups: o.ExtraGroups, ProxyProviders: o.ProxyProviders,
		RuleProviders: o.ExtraRuleProviders, CustomProxies: o.CustomProxies}).checkLimits()
}

func effectiveMRS(c MRSConfig, o UserMRSOverride, mode string) (MRSConfig, error) {
	switch mode {
	case "custom":
		if o.CustomConfig == nil {
			return c, errors.New("custom mode requires custom_config")
		}
		return *o.CustomConfig, o.CustomConfig.checkLimits()
	case "inherit", "":
	default:
		return c, errors.New("invalid MRS mode")
	}
	if err := c.checkLimits(); err != nil {
		return c, err
	}
	if err := o.checkLimits(); err != nil {
		return c, err
	}
	c.ProxyProviders = mergedByName(c.ProxyProviders, o.ProxyProviders, func(p MRSProxyProvider) string { return p.Name })
	for i := range c.ProxyProviders {
		if slices.Contains(o.DisabledProviders, c.ProxyProviders[i].Name) {
			c.ProxyProviders[i].Enabled = false
		}
	}
	c.CustomProxies = mergedByName(c.CustomProxies, o.CustomProxies, func(p MRSCustomProxy) string { return p.Name })
	c.CustomProxies = reorderByName(c.CustomProxies, o.CustomProxyOrder, func(p MRSCustomProxy) string { return p.Name })
	for i := range c.CustomProxies {
		if slices.Contains(o.DisabledCustomProxies, c.CustomProxies[i].Name) {
			c.CustomProxies[i].Enabled = false
		}
	}
	c.ProxyGroups = mergedByName(c.ProxyGroups, o.ExtraGroups, func(g MRSProxyGroup) string { return g.Name })
	c.ProxyGroups = reorderByName(c.ProxyGroups, o.GroupOrder, func(g MRSProxyGroup) string { return g.Name })
	for i := range c.ProxyGroups {
		if slices.Contains(o.DisabledGroups, c.ProxyGroups[i].Name) {
			c.ProxyGroups[i].Enabled = false
		}
	}
	c.RuleProviders = mergedByName(c.RuleProviders, o.ExtraRuleProviders, func(p MRSRuleProvider) string { return p.Name })
	for i := range c.RuleProviders {
		if slices.Contains(o.DisabledRuleProviders, c.RuleProviders[i].Name) {
			c.RuleProviders[i].Enabled = false
		}
	}
	c.DNS.Hosts = mergedByName(c.DNS.Hosts, o.ExtraHosts, func(p MRSHostEntry) string { return p.Domain })
	c.DNS.NameserverPolicy = mergedByName(c.DNS.NameserverPolicy, o.ExtraNameserverPolicy, func(p MRSDnsPolicy) string { return p.Key })
	c.DNS.FakeIPFilter = mergedByName(o.ExtraFakeIPFilter, c.DNS.FakeIPFilter, func(s string) string { return s })
	// A member's exceptions must be evaluated before inherited broad rules and MATCH.
	merged := []MRSRuleItem{}
	fallback := []MRSRuleItem{}
	seen := map[string]bool{}
	for _, rule := range o.DisabledRules {
		seen[rule] = true
	}
	for _, rules := range [][]MRSRuleItem{o.ExtraRules, c.Rules} {
		for _, r := range rules {
			if seen[r.Rule] {
				continue
			}
			seen[r.Rule] = true
			if strings.HasPrefix(r.Rule, "MATCH,") {
				fallback = append(fallback, r)
			} else {
				merged = append(merged, r)
			}
		}
	}
	c.Rules = append(merged, fallback...)
	return c, c.checkLimits()
}

type MRSPreviewRequest struct {
	PanelDomain     *string          `json:"panel_domain"`
	PanelProxyGroup *string          `json:"panel_proxy_group"`
	PanelNodeFilter *string          `json:"panel_node_filter"`
	UserID          int64            `json:"user_id"`
	ExpectedUID     string           `json:"expected_uid"`
	GlobalConfig    *MRSConfig       `json:"global_config"`
	UserOverride    *UserMRSOverride `json:"user_override"`
	Mode            string           `json:"mode"`
	NodePrefix      *string          `json:"node_prefix"`
	RedactToken     *bool            `json:"redact_token"`
}

func (r MRSPreviewRequest) PanelOverrides() map[string]*string {
	return map[string]*string{"panel_domain": r.PanelDomain, "panel_proxy_group": r.PanelProxyGroup, "panel_node_filter": r.PanelNodeFilter}
}

type MRSStats struct {
	Providers     int `json:"providers"`
	Proxies       int `json:"proxies"`
	Groups        int `json:"groups"`
	Rules         int `json:"rules"`
	RuleProviders int `json:"rule_providers"`
}
type MRSPreview struct {
	YAML     string   `json:"yaml"`
	Warnings []string `json:"warnings"`
	Stats    MRSStats `json:"stats"`
}
type mrsMember struct {
	ID, Upload, Download, Limit, Expiry    int64
	UID, SubToken, Tier, Status, Mode, Raw string
	Enabled                                bool
	Prefix                                 sql.NullString
}

const mrsMemberQuery = `SELECT u.id,u.uid,u.sub_token,u.tier,u.status,u.upload_bytes,u.download_bytes,u.traffic_limit_bytes,u.expire_at,
 COALESCE(m.enabled,1),COALESCE(m.mode,'inherit'),m.node_prefix,COALESCE(m.config_json,'{}') FROM users u LEFT JOIN user_mrs_configs m ON m.user_id=u.id WHERE `

func readMrsMember(row *sql.Row) (mrsMember, error) {
	var u mrsMember
	err := row.Scan(&u.ID, &u.UID, &u.SubToken, &u.Tier, &u.Status, &u.Upload, &u.Download, &u.Limit, &u.Expiry, &u.Enabled, &u.Mode, &u.Prefix, &u.Raw)
	return u, err
}

// A panel exception needs rule mode. Translate the existing whitelist or
// blacklist so its other domains keep their DNS behavior.
func panelDNSRules(dns *MRSDnsConfig, panel string) {
	dns.Enable = true
	dns.EnhancedMode = "fake-ip"
	normalizeDNSFilter(dns)
	rule := "DOMAIN," + panel + ",fake-ip"
	dns.FakeIPFilter = append([]string{rule}, slices.DeleteFunc(dns.FakeIPFilter, func(entry string) bool { return entry == rule })...)
}

func normalizeDNSFilter(dns *MRSDnsConfig) {
	if dns.FakeIPFilterMode == "rule" {
		return
	}
	match, otherwise := "real-ip", "fake-ip"
	if dns.FakeIPFilterMode == "whitelist" {
		match, otherwise = otherwise, match
	}
	rules := make([]string, 0, len(dns.FakeIPFilter)+1)
	for _, pattern := range dns.FakeIPFilter {
		kind, value, set := strings.Cut(pattern, ":")
		if set && (strings.EqualFold(kind, "geosite") || strings.EqualFold(kind, "rule-set")) {
			for _, name := range strings.Split(value, ",") {
				rules = append(rules, strings.ToUpper(kind)+","+strings.TrimSpace(name)+","+match)
			}
			continue
		}
		switch {
		case strings.HasPrefix(pattern, "+.") && !strings.Contains(pattern[2:], "*"):
			rules = append(rules, "DOMAIN-SUFFIX,"+pattern[2:]+","+match)
		case strings.ContainsAny(pattern, "*+") || strings.HasPrefix(pattern, "."):
			expr := regexp.QuoteMeta(pattern)
			expr = strings.ReplaceAll(expr, `\*`, "[^.]+")
			expr = strings.ReplaceAll(expr, `\+\.`, `([^.]+\.)*`)
			if strings.HasPrefix(pattern, ".") {
				expr = `([^.]+\.)+` + strings.TrimPrefix(expr, `\.`)
			}
			rules = append(rules, "DOMAIN-REGEX,(?i)^"+expr+"$,"+match)
		default:
			rules = append(rules, "DOMAIN,"+pattern+","+match)
		}
	}
	dns.FakeIPFilter = append(rules, "MATCH,"+otherwise)
	dns.FakeIPFilterMode = "rule"
}

type mrsSnapshot struct {
	settings      map[string]string
	endpointNames []string
	member        mrsMember
}

func loadMRSSnapshot(ctx context.Context, q db.Querier, u mrsMember, req MRSPreviewRequest) (mrsSnapshot, error) {
	settings, err := Settings(ctx, q)
	snap := mrsSnapshot{settings: settings, member: u}
	if err != nil {
		return snap, err
	}
	for key, value := range req.PanelOverrides() {
		if value != nil {
			settings[key] = *value
		}
	}
	if u.ID != 0 && settings["panel_domain"] != "" {
		eps, err := db.Rows(ctx, q, "SELECT e.name"+activeEndpoints+" AND e.allow_"+u.Tier+"=1 ORDER BY e.sort_order,e.id")
		if err != nil {
			return snap, err
		}
		snap.endpointNames = make([]string, 0, len(eps))
		for _, ep := range eps {
			snap.endpointNames = append(snap.endpointNames, ep["name"].(string))
		}
	}
	return snap, nil
}

func (snap mrsSnapshot) render(req MRSPreviewRequest, redact bool) (MRSPreview, error) {
	var result MRSPreview
	settings, u := snap.settings, snap.member
	global, err := GlobalMRSConfig(settings)
	if err != nil {
		return result, err
	}
	if req.GlobalConfig != nil {
		global = *req.GlobalConfig
	}
	o := EmptyMRSOverride()
	if req.UserOverride != nil {
		o = *req.UserOverride
	} else if u.Raw != "" {
		if err = json.Unmarshal([]byte(u.Raw), &o); err != nil {
			return result, err
		}
	}
	mode := u.Mode
	if req.Mode != "" {
		mode = req.Mode
	}
	c, err := effectiveMRS(global, o, mode)
	if err != nil {
		return result, err
	}
	if req.NodePrefix != nil {
		c.BuiltinProvider.Prefix = *req.NodePrefix
	} else if u.Prefix.Valid {
		c.BuiltinProvider.Prefix = u.Prefix.String
	}
	base := strings.TrimRight(settings["sub_base_url"], "/")
	if host := settings["sub_domain"]; host != "" {
		base = "https://" + host
	}
	token := url.PathEscape(u.SubToken)
	if redact || token == "" {
		token = "<USER_SUB_TOKEN>"
	}
	doc, err := mrsDocument(c, base+"/sub/"+token, redact)
	if err != nil {
		return result, err
	}
	provider := ""
	var names []string
	if settings["panel_domain"] != "" {
		if c.BuiltinProvider.Enabled {
			provider = c.BuiltinProvider.Name
			if snap.endpointNames != nil {
				names = make([]string, 0, len(snap.endpointNames))
				for _, name := range snap.endpointNames {
					names = append(names, c.BuiltinProvider.Prefix+name)
				}
			}
		}
		for _, p := range c.CustomProxies {
			if p.Enabled && p.Name == panelSetting(settings, "panel_proxy_group") {
				return result, fmt.Errorf("panel group conflicts with custom proxy %q", p.Name)
			}
		}
	}
	if err = injectPanelRoute(doc, settings, names, provider); err != nil {
		return result, err
	}
	data, err := yaml.Marshal(doc)
	if err != nil {
		return result, err
	}
	result.YAML = string(data)
	result.Warnings = []string{}
	result.Stats = MRSStats{len(doc["proxy-providers"].(map[string]any)), len(doc["proxies"].([]any)), len(doc["proxy-groups"].([]any)), len(doc["rules"].([]any)), len(doc["rule-providers"].(map[string]any))}
	return result, nil
}

func loadPreviewSnapshot(ctx context.Context, tx *sql.Tx, req MRSPreviewRequest) (mrsSnapshot, error) {
	var u mrsMember
	if req.UserID != 0 {
		var err error
		u, err = readMrsMember(tx.QueryRowContext(ctx, mrsMemberQuery+"u.id=?", req.UserID))
		if err != nil {
			return mrsSnapshot{}, err
		}
		if req.ExpectedUID != "" && req.ExpectedUID != u.UID {
			return mrsSnapshot{}, db.ErrUserIdentityChanged
		}
	}
	return loadMRSSnapshot(ctx, tx, u, req)
}

func RenderMRSPreview(ctx context.Context, d *sql.DB, req MRSPreviewRequest) (MRSPreview, error) {
	if err := req.validateDrafts(); err != nil {
		return MRSPreview{}, err
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return MRSPreview{}, err
	}
	defer tx.Rollback()
	snap, err := loadPreviewSnapshot(ctx, tx, req)
	if err != nil {
		return MRSPreview{}, err
	}
	if err := tx.Commit(); err != nil {
		return MRSPreview{}, err
	}
	return snap.render(req, req.RedactToken == nil || *req.RedactToken)
}

// Validate publication against the settings and member state of the write transaction.
func ValidateMRSPublication(ctx context.Context, tx *sql.Tx, req MRSPreviewRequest) error {
	if err := req.validateDrafts(); err != nil {
		return err
	}
	snap, err := loadPreviewSnapshot(ctx, tx, req)
	if err != nil {
		return err
	}
	if req.UserID == 0 {
		// Use the encoded length of a generated subscription token for the global draft.
		snap.member.SubToken = strings.Repeat("x", 43)
	}
	_, err = snap.render(req, false)
	return err
}

func MRSFor(ctx context.Context, d *sql.DB, token string, now int64) (Subscription, error) {
	var result Subscription
	if token == "" {
		return result, ErrSubscription
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	u, err := readMrsMember(tx.QueryRowContext(ctx, mrsMemberQuery+"u.mrs_token<>'' AND u.mrs_token=?", token))
	if errors.Is(err, sql.ErrNoRows) {
		return result, ErrSubscription
	}
	if err != nil {
		return result, err
	}
	if !u.Enabled || u.Status != "active" || (u.Expiry > 0 && u.Expiry <= now) {
		return result, ErrSubscription
	}
	snap, err := loadMRSSnapshot(ctx, tx, u, MRSPreviewRequest{})
	if err != nil {
		return result, err
	}
	if err = tx.Commit(); err != nil {
		return result, err
	}
	doc, err := snap.render(MRSPreviewRequest{}, false)
	if err != nil {
		return result, fmt.Errorf("render MRS: %w", err)
	}
	result.YAML = []byte(doc.YAML)
	result.Headers = subscriptionHeaders("SingPlane-MRS-"+u.Tier, u.Upload, u.Download, u.Limit, u.Expiry)
	return result, nil
}
