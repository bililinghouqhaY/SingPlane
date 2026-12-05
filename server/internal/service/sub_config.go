package service

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
	"singplane/server/internal/db"
)

func DefaultGlobalSubConfig() MRSConfig {
	c := DefaultGlobalMRSConfig()
	c.BuiltinProvider.Prefix = ""
	return c
}

func subConfigFromClashTemplate(tpl string, settings map[string]string) (MRSConfig, bool) {
	c, _, err := ParseMRSYAML(tpl)
	if err != nil {
		return MRSConfig{}, false
	}
	rawDoc, err := ParseClashTemplate(tpl)
	if err != nil {
		return MRSConfig{}, false
	}
	if _, hasIPv6 := rawDoc["ipv6"]; !hasIPv6 && settings["sub_enable_ipv6"] == "true" {
		c.Basic.IPv6 = true
		c.DNS.IPv6 = true
	}
	curated, _ := rawDoc["x-singplane-curated"].(bool)
	if !curated {
		groupNames := make(map[string]bool, len(c.ProxyGroups))
		for _, g := range c.ProxyGroups {
			groupNames[g.Name] = true
		}
		for i := range c.ProxyGroups {
			g := &c.ProxyGroups[i]
			if g.IncludeAll || len(g.Use) > 0 || slices.Contains(g.Proxies, "__ALL_PROXIES__") {
				continue
			}
			hasExplicitProxy := false
			for _, name := range g.Proxies {
				if name != "" && !isReservedMihomoTarget(name) && !groupNames[name] {
					hasExplicitProxy = true
					break
				}
			}
			if !hasExplicitProxy {
				g.Proxies = append(g.Proxies, "__ALL_PROXIES__")
			}
		}
	}
	c.BuiltinProvider = DefaultGlobalSubConfig().BuiltinProvider
	return c, true
}

func GlobalSubConfig(settings map[string]string) (MRSConfig, error) {
	if settings["sub_global_config"] != "" {
		c := emptyMRS()
		err := json.Unmarshal([]byte(settings["sub_global_config"]), &c)
		c.normalizeArrays()
		return c, err
	}
	if tpl := strings.TrimSpace(settings["clash_template_yaml"]); tpl != "" {
		if c, ok := subConfigFromClashTemplate(tpl, settings); ok {
			return c, nil
		}
	}
	return DefaultGlobalSubConfig(), nil
}

func resolveStandardSubGroups(cfg *MRSConfig, builtinProviderName string, includeInline bool, inlineNames []string, prefix string) {
	enabledProviders := make(map[string]bool, len(cfg.ProxyProviders))
	for _, p := range cfg.ProxyProviders {
		if p.Enabled {
			enabledProviders[p.Name] = true
		}
	}
	disabled := make(map[string]bool)
	for _, p := range cfg.CustomProxies {
		if !p.Enabled {
			disabled[p.Name] = true
		}
	}
	for _, g := range cfg.ProxyGroups {
		if !g.Enabled {
			disabled[g.Name] = true
		}
	}
	inlineSet := make(map[string]bool, len(inlineNames))
	valid := map[string]bool{
		"DIRECT":      true,
		"REJECT":      true,
		"REJECT-DROP": true,
		"PASS":        true,
		"COMPATIBLE":  true,
	}
	for _, n := range inlineNames {
		inlineSet[n] = true
		valid[n] = true
	}
	for _, p := range cfg.CustomProxies {
		if p.Enabled {
			valid[p.Name] = true
		}
	}
	for _, g := range cfg.ProxyGroups {
		if g.Enabled {
			valid[g.Name] = true
		}
	}

	resolved := make([]MRSProxyGroup, len(cfg.ProxyGroups))
	for i, g := range cfg.ProxyGroups {
		if !g.Enabled {
			resolved[i] = g
			continue
		}
		uses := make([]string, 0, len(g.Use))
		for _, u := range g.Use {
			if includeInline && builtinProviderName != "" && u == builtinProviderName {
				g.IncludeAll = true
				continue
			}
			if enabledProviders[u] {
				uses = append(uses, u)
			}
		}
		pruneUnknown := !g.IncludeAll && len(uses) == 0
		members := make([]string, 0, len(g.Proxies))
		seen := make(map[string]bool, len(g.Proxies)+len(inlineNames))
		for _, n := range g.Proxies {
			if n == "__ALL_PROXIES__" {
				for _, inName := range inlineNames {
					if inName != g.Name && !seen[inName] {
						members = append(members, inName)
						seen[inName] = true
					}
				}
				continue
			}
			if disabled[n] || n == g.Name {
				continue
			}
			target := n
			if pruneUnknown && !valid[target] {
				if prefix != "" && inlineSet[prefix+target] && prefix+target != g.Name {
					target = prefix + target
				} else {
					continue
				}
			}
			if !seen[target] {
				members = append(members, target)
				seen[target] = true
			}
		}
		if len(members) == 0 && len(uses) == 0 && !g.IncludeAll {
			if g.Type == "url-test" || g.Type == "fallback" || g.Type == "load-balance" {
				for _, inName := range inlineNames {
					if inName != g.Name && !seen[inName] {
						members = append(members, inName)
						seen[inName] = true
					}
				}
				if len(members) == 0 {
					members = []string{"DIRECT"}
				}
			} else {
				members = []string{"DIRECT"}
			}
		}
		g.Proxies = members
		g.Use = uses
		resolved[i] = g
	}
	cfg.ProxyGroups = resolved
}

func buildUserEndpointProxies(u db.Record, endpoints []db.Record, prefix string, redact bool) ([]any, []string) {
	proxies := make([]any, 0, len(endpoints))
	names := make([]string, 0, len(endpoints))
	for _, e := range endpoints {
		rawName, _ := e["name"].(string)
		name := prefix + rawName
		names = append(names, name)
		if redact {
			proto, _ := e["protocol"].(string)
			proxies = append(proxies, map[string]any{"name": name, "type": proto})
			continue
		}
		if e["protocol"] == "anytls" {
			pw, _ := u["anytls_password"].(string)
			if pw == "" {
				pw, _ = u["hy2_password"].(string)
			}
			p := BuildAnyTLSMihomoProxy(e, pw)
			p["name"] = name
			proxies = append(proxies, p)
			continue
		}
		p := map[string]any{"name": name, "type": e["protocol"], "server": e["client_host"], "port": e["client_port"]}
		if e["protocol"] == "vless" {
			p["uuid"] = u["proxy_uuid"]
			p["tls"] = true
			p["udp"] = true
			p["servername"] = e["tls_sni"]
			p["client-fingerprint"] = "chrome"
			p["flow"] = e["vless_flow"]
			p["network"] = "tcp"
			if e["reality_public_key"] != "" {
				p["reality-opts"] = map[string]any{"public-key": e["reality_public_key"], "short-id": e["reality_short_id"]}
			}
		} else {
			p["password"] = u["hy2_password"]
			p["sni"] = e["tls_sni"]
			p["skip-cert-verify"] = e["skip_cert_verify"] == int64(1)
			if block, _ := pem.Decode([]byte(e["tls_cert_pem"].(string))); block != nil && block.Type == "CERTIFICATE" {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
					digest := sha256.Sum256(cert.Raw)
					p["fingerprint"] = hex.EncodeToString(digest[:])
					p["skip-cert-verify"] = false
				}
			}
			p["alpn"] = alpn(e["tls_alpn"].(string))
			if e["hy2_obfs"] != "" {
				p["obfs"] = e["hy2_obfs"]
				p["obfs-password"] = e["hy2_obfs_password"]
			}
			if e["hy2_up_mbps"].(int64) > 0 {
				p["up"] = e["hy2_up_mbps"]
			}
			if e["hy2_down_mbps"].(int64) > 0 {
				p["down"] = e["hy2_down_mbps"]
			}
		}
		proxies = append(proxies, p)
	}
	return proxies, names
}

type subMember struct {
	ID, Upload, Download, Limit, Expiry    int64
	UID, SubToken, Tier, Status, Mode, Raw string
	Enabled                                bool
	HasConfigRow                           bool
	Prefix                                 sql.NullString
}

const subMemberQuery = `SELECT u.id,u.uid,u.sub_token,u.tier,u.status,u.upload_bytes,u.download_bytes,u.traffic_limit_bytes,u.expire_at,
 COALESCE(m.enabled,1),COALESCE(m.mode,'inherit'),m.node_prefix,COALESCE(m.config_json,'{}'),m.user_id IS NOT NULL
 FROM users u LEFT JOIN user_sub_configs m ON m.user_id=u.id WHERE `

func readSubMember(row *sql.Row) (subMember, error) {
	var u subMember
	err := row.Scan(&u.ID, &u.UID, &u.SubToken, &u.Tier, &u.Status, &u.Upload, &u.Download, &u.Limit, &u.Expiry, &u.Enabled, &u.Mode, &u.Prefix, &u.Raw, &u.HasConfigRow)
	return u, err
}

type subSnapshot struct {
	settings  map[string]string
	userRow   db.Record
	endpoints []db.Record
	member    subMember
}

func loadSubSnapshot(ctx context.Context, q db.Querier, u subMember, req MRSPreviewRequest) (subSnapshot, error) {
	settings, err := Settings(ctx, q)
	snap := subSnapshot{settings: settings, member: u}
	if err != nil {
		return snap, err
	}
	for key, value := range req.PanelOverrides() {
		if value != nil {
			settings[key] = *value
		}
	}
	if u.ID != 0 {
		users, err := db.Rows(ctx, q, "SELECT id,uid,tier,proxy_uuid,hy2_password,anytls_password FROM users WHERE id=?", u.ID)
		if err != nil {
			return snap, err
		}
		if len(users) > 0 {
			snap.userRow = users[0]
			snap.endpoints, err = db.Rows(ctx, q, "SELECT e.*"+activeEndpoints+" AND e.allow_"+u.Tier+"=1 ORDER BY e.sort_order,e.id")
			if err != nil {
				return snap, err
			}
		}
	} else {
		snap.endpoints, err = db.Rows(ctx, q, "SELECT e.*"+activeEndpoints+" ORDER BY e.sort_order,e.id")
		if err != nil {
			return snap, err
		}
	}
	return snap, nil
}

func (snap subSnapshot) render(req MRSPreviewRequest, redact bool) (MRSPreview, error) {
	var result MRSPreview
	settings, u := snap.settings, snap.member
	global, err := GlobalSubConfig(settings)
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
	includeInline := c.BuiltinProvider.Enabled
	prefix := c.BuiltinProvider.Prefix

	var inlineProxies []any
	var inlineNames []string
	if includeInline {
		inlineProxies, inlineNames = buildUserEndpointProxies(snap.userRow, snap.endpoints, prefix, redact)
	}

	// Standard subscriptions embed SingPlane nodes inline into `proxies:` instead of
	// creating a self-referencing remote `proxy-providers` entry.
	renderCfg := c
	builtinProviderName := renderCfg.BuiltinProvider.Name
	renderCfg.BuiltinProvider.Enabled = false
	resolveStandardSubGroups(&renderCfg, builtinProviderName, includeInline, inlineNames, prefix)
	doc, err := mrsDocument(renderCfg, "https://sub.invalid/unused", redact)
	if err != nil {
		return result, err
	}

	existingProxies, _ := doc["proxies"].([]any)
	combinedProxies := make([]any, 0, len(inlineProxies)+len(existingProxies))
	combinedProxies = append(combinedProxies, inlineProxies...)
	combinedProxies = append(combinedProxies, existingProxies...)
	doc["proxies"] = combinedProxies

	if settings["panel_domain"] != "" {
		panelGroup := panelSetting(settings, "panel_proxy_group")
		for _, p := range c.CustomProxies {
			if p.Enabled && p.Name == panelGroup {
				return result, fmt.Errorf("panel group conflicts with custom proxy %q", p.Name)
			}
		}
	}
	if err = injectPanelRoute(doc, settings, inlineNames, ""); err != nil {
		return result, err
	}
	data, err := yaml.Marshal(doc)
	if err != nil {
		return result, err
	}
	result.YAML = string(data)
	result.Warnings = []string{}
	result.Stats = MRSStats{
		len(doc["proxy-providers"].(map[string]any)),
		len(doc["proxies"].([]any)),
		len(doc["proxy-groups"].([]any)),
		len(doc["rules"].([]any)),
		len(doc["rule-providers"].(map[string]any)),
	}
	return result, nil
}

func loadSubPreviewSnapshot(ctx context.Context, tx *sql.Tx, req MRSPreviewRequest) (subSnapshot, error) {
	var u subMember
	if req.UserID != 0 {
		var err error
		u, err = readSubMember(tx.QueryRowContext(ctx, subMemberQuery+"u.id=?", req.UserID))
		if err != nil {
			return subSnapshot{}, err
		}
		if req.ExpectedUID != "" && req.ExpectedUID != u.UID {
			return subSnapshot{}, db.ErrUserIdentityChanged
		}
	}
	return loadSubSnapshot(ctx, tx, u, req)
}

func RenderSubPreview(ctx context.Context, d *sql.DB, req MRSPreviewRequest) (MRSPreview, error) {
	if err := req.validateDrafts(); err != nil {
		return MRSPreview{}, err
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return MRSPreview{}, err
	}
	defer tx.Rollback()
	snap, err := loadSubPreviewSnapshot(ctx, tx, req)
	if err != nil {
		return MRSPreview{}, err
	}
	if err := tx.Commit(); err != nil {
		return MRSPreview{}, err
	}
	return snap.render(req, req.RedactToken == nil || *req.RedactToken)
}

func ValidateSubPublication(ctx context.Context, tx *sql.Tx, req MRSPreviewRequest) error {
	if err := req.validateDrafts(); err != nil {
		return err
	}
	snap, err := loadSubPreviewSnapshot(ctx, tx, req)
	if err != nil {
		return err
	}
	if req.UserID == 0 {
		snap.member.SubToken = strings.Repeat("x", 43)
	}
	_, err = snap.render(req, true)
	return err
}

func RenderStandardSubscription(settings map[string]string, userRow db.Record, endpoints []db.Record, u subMember) ([]byte, error) {
	snap := subSnapshot{
		settings:  settings,
		userRow:   userRow,
		endpoints: endpoints,
		member:    u,
	}
	res, err := snap.render(MRSPreviewRequest{}, false)
	if err != nil {
		return nil, err
	}
	return []byte(res.YAML), nil
}
