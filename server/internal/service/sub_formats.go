package service

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"singplane/server/internal/db"
)

var ErrSubscriptionFormat = errors.New("invalid subscription format")

func NormalizeSubFormat(raw string) (string, error) {
	switch raw {
	case "", "mihomo", "clash":
		return "mihomo", nil
	case "singbox", "sing-box":
		return "singbox", nil
	case "uri", "uris", "plain":
		return "uri", nil
	case "base64", "b64", "v2ray", "shadowrocket":
		return "base64", nil
	default:
		return "", ErrSubscriptionFormat
	}
}

type FormattedSubscription struct {
	Body        []byte
	ContentType string
	Headers     http.Header
}

func BuildSubscriptionLinks(baseURL, subToken string) map[string]string {
	sub := strings.TrimRight(baseURL, "/") + "/sub/" + url.PathEscape(subToken)
	singbox := sub + "?format=singbox"
	encoded := sub + "?format=base64"
	return map[string]string{
		"sub_url": sub, "sub_singbox_url": singbox, "sub_base64_url": encoded, "sub_uri_url": sub + "?format=uri",
		"clash_import_url":        "clash://install-config?url=" + url.QueryEscape(sub),
		"singbox_import_url":      "sing-box://import-remote-profile?url=" + url.QueryEscape(singbox) + "#SingPlane",
		"shadowrocket_import_url": "sub://" + base64.StdEncoding.EncodeToString([]byte(encoded)) + "?remarks=SingPlane",
	}
}

func SubscriptionFormatted(ctx context.Context, d *sql.DB, token, format string, now int64) (FormattedSubscription, error) {
	var result FormattedSubscription
	format, err := NormalizeSubFormat(format)
	if err != nil {
		return result, err
	}
	if format == "mihomo" {
		sub, err := SubscriptionFor(ctx, d, token, now)
		if err != nil {
			return result, err
		}
		sub.Headers.Set("Profile-Title", "SingPlane")
		return FormattedSubscription{sub.YAML, "text/yaml; charset=utf-8", sub.Headers}, nil
	}
	snap, err := loadStandardSubscription(ctx, d, token, now)
	if err != nil {
		return result, err
	}
	user, endpoints, settings := snap.user, snap.endpoints, snap.settings
	tier := user["tier"].(string)
	if format == "singbox" {
		result.Body, err = singboxProfile(user, endpoints, settings)
		result.ContentType = "application/json; charset=utf-8"
	} else {
		lines := make([]string, 0, len(endpoints))
		for _, e := range endpoints {
			if line, ok := endpointURI(user, e); ok {
				lines = append(lines, line)
			}
		}
		result.Body = []byte(strings.Join(lines, "\n"))
		if format == "base64" {
			result.Body = []byte(base64.StdEncoding.EncodeToString(result.Body))
		}
		result.ContentType = "text/plain; charset=utf-8"
	}
	result.Headers = subscriptionHeaders("SingPlane-"+tier, user["upload_bytes"].(int64), user["download_bytes"].(int64), user["traffic_limit_bytes"].(int64), user["expire_at"].(int64))
	result.Headers.Set("Profile-Title", "SingPlane")
	result.Headers.Set("Content-Type", result.ContentType)
	ext := ".txt"
	if format == "singbox" {
		ext = ".json"
	}
	result.Headers.Set("Content-Disposition", "attachment; filename*=UTF-8''SingPlane-"+tier+ext)
	return result, err
}

func endpointCredential(user, e db.Record) string {
	switch e["protocol"] {
	case "vless":
		return user["proxy_uuid"].(string)
	case "anytls":
		if password, _ := user["anytls_password"].(string); password != "" {
			return password
		}
	}
	return user["hy2_password"].(string)
}

func endpointALPN(e db.Record) []string {
	raw := e["tls_alpn"].(string)
	if raw == "" && e["protocol"] != "hysteria2" {
		return nil
	}
	return alpn(raw)
}

func endpointCertificate(e db.Record) *x509.Certificate {
	raw, _ := e["tls_cert_pem"].(string)
	block, _ := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, _ := x509.ParseCertificate(block.Bytes)
	return cert
}

type endpointTLSPolicy struct {
	cert     *x509.Certificate
	pinSHA   string
	insecure bool
}

func resolveEndpointTLSPolicy(e db.Record) endpointTLSPolicy {
	if cert := endpointCertificate(e); cert != nil {
		digest := sha256.Sum256(cert.Raw)
		return endpointTLSPolicy{
			cert:     cert,
			pinSHA:   hex.EncodeToString(digest[:]),
			insecure: false,
		}
	}
	return endpointTLSPolicy{
		insecure: anyTLSFlag(e["skip_cert_verify"]),
	}
}

// endpointSupportsURIFormat reports whether an endpoint's TLS verification policy
// can be faithfully expressed in plain URI / Base64 exports without weakening
// certificate pinning (e.g. standard anytls:// URIs lack universal cert pinning).
func endpointSupportsURIFormat(e db.Record) bool {
	if e["protocol"] == "anytls" && resolveEndpointTLSPolicy(e).cert != nil {
		return false
	}
	return true
}

func endpointURI(user, e db.Record) (string, bool) {
	if !endpointSupportsURIFormat(e) {
		return "", false
	}
	protocol := e["protocol"].(string)
	policy := resolveEndpointTLSPolicy(e)
	query := url.Values{}
	if sni := e["tls_sni"].(string); sni != "" {
		query.Set("sni", sni)
	}
	if names := endpointALPN(e); len(names) > 0 {
		query.Set("alpn", strings.Join(names, ","))
	}
	if protocol == "vless" {
		query.Set("security", "tls")
		query.Set("encryption", "none")
		query.Set("type", "tcp")
		query.Set("fp", "chrome")
		if flow := e["vless_flow"].(string); flow != "" {
			query.Set("flow", flow)
		}
		if key := e["reality_public_key"].(string); key != "" {
			query.Set("security", "reality")
			query.Set("pbk", key)
			query.Set("sid", e["reality_short_id"].(string))
		} else if e["skip_cert_verify"] == int64(1) {
			query.Set("allowInsecure", "1")
		}
	} else {
		if policy.insecure {
			query.Set("insecure", "1")
		}
		if protocol == "hysteria2" {
			if obfs := e["hy2_obfs"].(string); obfs != "" {
				query.Set("obfs", obfs)
				query.Set("obfs-password", e["hy2_obfs_password"].(string))
			}
			if policy.cert != nil {
				query.Set("pinSHA256", policy.pinSHA)
				query.Del("insecure")
			}
		}
	}
	host := strings.Trim(e["client_host"].(string), "[]")
	uri := url.URL{Scheme: protocol, User: url.User(endpointCredential(user, e)),
		Host: net.JoinHostPort(host, strconv.FormatInt(e["client_port"].(int64), 10)), RawQuery: query.Encode(), Fragment: e["name"].(string)}
	return uri.String(), true
}

func singboxEndpoint(user, e db.Record, tag string) db.Record {
	policy := resolveEndpointTLSPolicy(e)
	tls := db.Record{"enabled": true, "server_name": e["tls_sni"], "insecure": e["skip_cert_verify"] == int64(1)}
	if names := endpointALPN(e); len(names) > 0 {
		tls["alpn"] = names
	}
	out := db.Record{"type": e["protocol"], "tag": tag, "server": strings.Trim(e["client_host"].(string), "[]"), "server_port": e["client_port"], "tls": tls}
	credential := endpointCredential(user, e)
	if e["protocol"] == "vless" {
		out["uuid"], out["flow"] = credential, e["vless_flow"]
		tls["utls"] = db.Record{"enabled": true, "fingerprint": "chrome"}
		if e["reality_public_key"] != "" {
			tls["reality"] = db.Record{"enabled": true, "public_key": e["reality_public_key"], "short_id": e["reality_short_id"]}
			tls["insecure"] = false
		}
		return out
	}
	out["password"] = credential
	tls["insecure"] = policy.insecure
	if policy.cert != nil {
		tls["certificate"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: policy.cert.Raw}))
		tls["insecure"] = false
	}
	if e["protocol"] == "anytls" {
		out["idle_session_check_interval"], out["idle_session_timeout"], out["min_idle_session"] = "30s", "30s", 0
	} else {
		out["up_mbps"], out["down_mbps"] = e["hy2_up_mbps"], e["hy2_down_mbps"]
		if e["hy2_obfs"] != "" {
			out["obfs"] = db.Record{"type": e["hy2_obfs"], "password": e["hy2_obfs_password"]}
		}
	}
	return out
}

func singboxProfile(user db.Record, endpoints []db.Record, settings map[string]string) ([]byte, error) {
	selector := db.Record{"type": "selector", "tag": "SingPlane"}
	auto := db.Record{"type": "urltest", "tag": "auto", "url": healthCheckURL, "interval": "3m"}
	outbounds := []db.Record{selector, auto}
	names := make([]string, 0, len(endpoints))
	used := map[string]bool{"SingPlane": true, "auto": true, "direct": true}
	for _, e := range endpoints {
		name := e["name"].(string)
		tag := name
		for i := 2; used[tag]; i++ {
			tag = fmt.Sprintf("%s (%d)", name, i)
		}
		used[tag] = true
		names = append(names, tag)
		outbounds = append(outbounds, singboxEndpoint(user, e, tag))
	}
	selector["outbounds"] = append(append([]string{"auto"}, names...), "direct")
	if len(names) == 0 {
		names = []string{"direct"}
	}
	auto["outbounds"] = names
	outbounds = append(outbounds, db.Record{"type": "direct", "tag": "direct"})
	rules := []db.Record{
		{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
	}
	if host := settings["sub_domain"]; host != "" {
		rules = append(rules, db.Record{"domain": []string{host}, "action": "route", "outbound": "direct"})
	}
	if panel := settings["panel_domain"]; panel != "" {
		panelOutbound := ""
		if expr, err := regexp.Compile(panelSetting(settings, "panel_node_filter")); err == nil {
			for _, tag := range names {
				if tag != "direct" && expr.MatchString(tag) {
					panelOutbound = tag
					break
				}
			}
		}
		if panelOutbound != "" {
			rules = append(rules, db.Record{"domain": []string{panel}, "action": "route", "outbound": panelOutbound})
		}
	}
	rules = append(rules, db.Record{"ip_is_private": true, "action": "route", "outbound": "direct"})
	return json.MarshalIndent(db.Record{
		"log":       db.Record{"level": "warn"},
		"dns":       db.Record{"servers": []db.Record{{"type": "local", "tag": "local"}}},
		"inbounds":  []db.Record{{"type": "mixed", "listen": "127.0.0.1", "listen_port": 7890}},
		"outbounds": outbounds,
		"route":     db.Record{"default_domain_resolver": "local", "final": "SingPlane", "rules": rules},
	}, "", "  ")
}
