package handler

import (
	"net/http"
	"net/url"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
	"strconv"
	"strings"
)

const upsertSetting = "INSERT INTO system_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"

func validBaseURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != "" && (u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) && u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.Fragment == ""
}

func (a *API) getSettings(_ http.ResponseWriter, r *http.Request) (any, error) {
	if query := r.URL.Query(); query.Has("fields") {
		return a.selectedSettings(r, strings.Split(query.Get("fields"), ","))
	}
	settings, err := service.Settings(r.Context(), a.db)
	if err != nil {
		return nil, err
	}
	settings["tg_bot_token_configured"] = strconv.FormatBool(settings["tg_bot_token"] != "")
	settings["tg_bot_token"] = ""
	delete(settings, "mrs_global_config")
	delete(settings, "_member_descriptor_key")
	delete(settings, "mrs_global_updated_at")
	settings["legacy_tier_tokens"] = ""
	return settings, nil
}

func (a *API) selectedSettings(r *http.Request, fields []string) (map[string]string, error) {
	result := map[string]string{}
	keys := map[string]bool{}
	var args []any
	for _, field := range fields {
		key := strings.TrimSpace(field)
		switch key {
		case "mrs_global_config", "tg_bot_token", "legacy_tier_tokens", "clash_template_yaml":
			continue
		case "tg_bot_token_configured":
			key = "tg_bot_token"
		default:
			if _, ok := db.Defaults[key]; !ok {
				continue
			}
		}
		if !keys[key] {
			keys[key] = true
			args = append(args, key)
		}
	}
	if len(args) == 0 {
		return result, nil
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	rows, err := a.db.QueryContext(r.Context(), `SELECT key,CASE WHEN key='tg_bot_token' THEN
		CASE WHEN value='' THEN 'false' ELSE 'true' END ELSE value END FROM system_settings WHERE key IN (`+marks+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, v string
		if err := rows.Scan(&key, &v); err != nil {
			return nil, err
		}
		if key == "tg_bot_token" {
			key = "tg_bot_token_configured"
		}
		result[key] = v
	}
	return result, rows.Err()
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request) (any, error) {
	var values map[string]string
	if err := decode(r, &values); err != nil {
		return nil, err
	}
	if template, ok := values["clash_template_yaml"]; ok {
		if _, err := service.ParseClashTemplate(template); err != nil {
			return nil, bad("invalid YAML template: " + err.Error())
		}
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	panelChanged := false
	for k, v := range values {
		if _, ok := db.Defaults[k]; !ok {
			return nil, bad("unknown setting: " + k)
		}
		switch k {
		case "mrs_global_config", "legacy_tier_tokens":
			return nil, bad("protected setting: " + k)
		case "panel_domain", "mrs_domain", "sub_domain", "panel_proxy_group", "panel_node_filter":
			if err := validateMRSSetting(k, v); err != nil {
				return nil, err
			}
		case "tg_bot_token":
			if v == "" {
				continue
			}
		case "tg_enabled", "sub_enable_ipv6", "sub_enable_fakeip":
			if v != "true" && v != "false" {
				return nil, bad(k + " must be true or false")
			}
		case "singbox_sha256_amd64", "singbox_sha256_arm64":
			if v != "" && !service.ValidSHA256(v) {
				return nil, bad(k + " must be 64 hex characters")
			}
		case "singbox_release_base", "sub_base_url", "panel_base_url":
			if !validBaseURL(v) {
				return nil, bad("invalid base URL")
			}
		}
		if strings.HasPrefix(k, "singbox_sha256_") {
			continue
		}
		res, err := tx.ExecContext(r.Context(), upsertSetting+" WHERE value != excluded.value", k, v)
		if err != nil {
			return nil, err
		}
		switch k {
		case "panel_domain", "panel_proxy_group", "panel_node_filter":
			n, err := res.RowsAffected()
			if err != nil {
				return nil, err
			}
			panelChanged = panelChanged || n != 0
		}
	}
	if panelChanged {
		if _, err := advanceGlobalMRSRevision(r.Context(), tx); err != nil {
			return nil, err
		}
	}
	var version string
	if err := tx.QueryRowContext(r.Context(), "SELECT value FROM system_settings WHERE key='singbox_target_version'").Scan(&version); err != nil {
		return nil, err
	}
	if err := saveManifest(r.Context(), tx, version, values, true); err != nil {
		return nil, err
	}
	return db.Record{"ok": true}, tx.Commit()
}
