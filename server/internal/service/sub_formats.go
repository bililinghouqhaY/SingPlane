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

// Select the whole user row so older databases can omit the AnyTLS password column.
func formattedSubscriptionUser(ctx context.Context, tx *sql.Tx, token string, now int64) (db.Record, error) {
	users, err := db.Rows(ctx, tx, "SELECT * FROM users WHERE sub_token=?", token)
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		var raw string
		if err := tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&raw); err != nil {
			return nil, err
		}
		var aliases map[string]legacyUser
		if err := json.Unmarshal([]byte(raw), &aliases); err != nil {
			return nil, err
		}
		alias, ok := aliases[token]
		if !ok {
			return nil, ErrSubscription
		}
		users, err = db.Rows(ctx, tx, "SELECT * FROM users WHERE uid=? AND tier=? AND NOT EXISTS(SELECT 1 FROM users WHERE mrs_token<>'' AND mrs_token=?)", alias.UID, alias.Tier, token)
		if err != nil {
			return nil, err
		}
	}
	if len(users) == 0 || users[0]["status"] != "active" {
		return nil, ErrSubscription
	}
	if expiry := users[0]["expire_at"].(int64); expiry > 0 && expiry <= now {
		return nil, ErrSubscription
	}
	return users[0], nil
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
	if token == "" {
		return result, ErrSubscription
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	user, err := formattedSubscriptionUser(ctx, tx, token, now)
	if err != nil {
		return result, err
	}
	tier := user["tier"].(string)
	endpoints, err := db.Rows(ctx, tx, "SELECT e.*"+activeEndpoints+" AND e.allow_"+tier+"=1 ORDER BY e.sort_order,e.id")
	if err != nil {
		return result, err
	}
	if err = tx.Commit(); err != nil {
		return result, err
	}
	if format == "singbox" {
		result.Body, err = singboxProfile(user, endpoints)
		result.ContentType = "application/json; charset=utf-8"
	} else {
		lines := make([]string, 0, len(endpoints))
		for _, e := range endpoints {
			lines = append(lines, endpointURI(user, e))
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
	block, _ := pem.Decode([]byte(e["tls_cert_pem"].(string)))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, _ := x509.ParseCertificate(block.Bytes)
	return cert
}

func endpointURI(user, e db.Record) string {
	protocol := e["protocol"].(string)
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
		if e["skip_cert_verify"] == int64(1) {
			query.Set("insecure", "1")
		}
		if protocol == "hysteria2" {
			if obfs := e["hy2_obfs"].(string); obfs != "" {
				query.Set("obfs", obfs)
				query.Set("obfs-password", e["hy2_obfs_password"].(string))
			}
			if cert := endpointCertificate(e); cert != nil {
				digest := sha256.Sum256(cert.Raw)
				query.Set("pinSHA256", hex.EncodeToString(digest[:]))
				query.Del("insecure")
			}
		}
	}
	host := strings.Trim(e["client_host"].(string), "[]")
	uri := url.URL{Scheme: protocol, User: url.User(endpointCredential(user, e)),
		Host: net.JoinHostPort(host, strconv.FormatInt(e["client_port"].(int64), 10)), RawQuery: query.Encode(), Fragment: e["name"].(string)}
	return uri.String()
}

func singboxEndpoint(user, e db.Record, tag string) db.Record {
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
	if cert := endpointCertificate(e); cert != nil {
		tls["certificate"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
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

func singboxProfile(user db.Record, endpoints []db.Record) ([]byte, error) {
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
	return json.MarshalIndent(db.Record{
		"log":       db.Record{"level": "warn"},
		"dns":       db.Record{"servers": []db.Record{{"type": "local", "tag": "local"}}},
		"inbounds":  []db.Record{{"type": "mixed", "listen": "127.0.0.1", "listen_port": 7890}},
		"outbounds": outbounds,
		"route": db.Record{"default_domain_resolver": "local", "final": "SingPlane", "rules": []db.Record{
			{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
			{"ip_is_private": true, "action": "route", "outbound": "direct"},
		}},
	}, "", "  ")
}
