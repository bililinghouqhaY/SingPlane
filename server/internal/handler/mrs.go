package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func (a *API) mrsRoutes(r chi.Router) {
	r.Get("/global", wrap(a.mrsGlobal))
	r.Put("/global", wrap(a.saveMRSGlobal))
	r.Post("/import-yaml", wrap(a.importMRS))
	r.Post("/preview", wrap(a.previewMRS))
	r.Get("/users", wrap(a.mrsUsers))
	r.Get("/users/{id}", wrap(a.mrsUser))
	r.Put("/users/{id}", wrap(a.saveMRSUser))
}

func mrsURL(domain, token string, enabled bool) string {
	if !enabled || domain == "" || token == "" {
		return ""
	}
	return "https://" + domain + "/mrs/" + url.PathEscape(token)
}

func (a *API) mrsGlobal(_ http.ResponseWriter, r *http.Request) (any, error) {
	settings, err := service.Settings(r.Context(), a.db)
	if err != nil {
		return nil, err
	}
	var updated int64
	if raw, present := settings["mrs_global_updated_at"]; present {
		updated, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, err
		}
	}
	config, err := service.GlobalMRSConfig(settings)
	return db.Record{"updated_at": updated, "config": config, "sub_domain": settings["sub_domain"], "panel_domain": settings["panel_domain"], "mrs_domain": settings["mrs_domain"], "panel_proxy_group": settings["panel_proxy_group"], "panel_node_filter": settings["panel_node_filter"]}, err
}

func validateMRSSetting(key, value string) error {
	if err := service.ValidateMRSSetting(key, value); err != nil {
		return bad(err.Error())
	}
	return nil
}

func advanceGlobalMRSRevision(ctx context.Context, tx *sql.Tx) (int64, error) {
	var revision int64
	err := tx.QueryRowContext(ctx, `INSERT INTO system_settings(key,value) VALUES('mrs_global_updated_at',unixepoch())
		ON CONFLICT(key) DO UPDATE SET value=max(CAST(value AS INTEGER)+1,unixepoch()) RETURNING value`).Scan(&revision)
	return revision, err
}

func (a *API) saveMRSGlobal(_ http.ResponseWriter, r *http.Request) (any, error) {
	var body struct {
		ExpectedUpdatedAt *int64             `json:"expected_updated_at"`
		Config            *service.MRSConfig `json:"config"`
		PanelDomain       *string            `json:"panel_domain"`
		MRSDomain         *string            `json:"mrs_domain"`
		PanelProxyGroup   *string            `json:"panel_proxy_group"`
		PanelNodeFilter   *string            `json:"panel_node_filter"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Config == nil {
		return nil, bad("config required")
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if body.ExpectedUpdatedAt != nil {
		var current int64
		if err := tx.QueryRowContext(ctx, "SELECT coalesce((SELECT value FROM system_settings WHERE key='mrs_global_updated_at'),0)").Scan(&current); err != nil {
			return nil, err
		}
		if current != *body.ExpectedUpdatedAt {
			return nil, apiError{409, "MRS configuration has changed"}
		}
	}
	sharedChanged, err := saveStudioSettings(ctx, tx, map[string]*string{
		"panel_domain": body.PanelDomain, "mrs_domain": body.MRSDomain,
		"panel_proxy_group": body.PanelProxyGroup, "panel_node_filter": body.PanelNodeFilter,
	})
	if err != nil {
		return nil, err
	}
	if sharedChanged {
		if err := service.ValidateSubPublication(ctx, tx, service.MRSPreviewRequest{}); err != nil {
			return nil, previewError(err)
		}
		if _, err := advanceGlobalSubRevision(ctx, tx); err != nil {
			return nil, err
		}
	}
	if err = service.ValidateMRSPublication(ctx, tx, service.MRSPreviewRequest{GlobalConfig: body.Config}); err != nil {
		return nil, previewError(err)
	}
	data, err := json.Marshal(body.Config)
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, upsertSetting, "mrs_global_config", string(data)); err != nil {
		return nil, err
	}
	updated, err := advanceGlobalMRSRevision(ctx, tx)
	if err != nil {
		return nil, err
	}
	return db.Record{"ok": true, "updated_at": updated}, tx.Commit()
}

func (a *API) importMRS(_ http.ResponseWriter, r *http.Request) (any, error) {
	var b struct {
		YAML string `json:"yaml"`
	}
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	c, w, err := service.ParseMRSYAML(b.YAML)
	if err != nil {
		return nil, bad(err.Error())
	}
	return db.Record{"config": c, "warnings": w}, nil
}

func previewError(err error) error {
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, context.Canceled) || errors.Is(err, db.ErrUserIdentityChanged) {
		return err
	}
	return bad(err.Error())
}

func (a *API) previewMRS(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req service.MRSPreviewRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	for key, p := range req.PanelOverrides() {
		if p != nil {
			if err := validateMRSSetting(key, *p); err != nil {
				return nil, err
			}
		}
	}
	preview, err := service.RenderMRSPreview(r.Context(), a.db, req)
	if err != nil {
		return nil, previewError(err)
	}
	return preview, nil
}

func (a *API) mrsUserRecords(r *http.Request, single bool) ([]db.Record, error) {
	stmt := `SELECT u.id AS user_id,u.uid,u.username,u.tier,u.status,
 COALESCE(m.enabled,1) AS enabled,COALESCE(m.mode,'inherit') AS mode,COALESCE(m.node_prefix,'SingPlane') AS node_prefix,
 COALESCE(m.config_json,'{}') AS config_json,COALESCE(m.updated_at,0) AS updated_at`
	if single {
		stmt += `, u.sub_token, u.mrs_token,
 COALESCE((SELECT enabled FROM user_sub_configs WHERE user_id=u.id),1) AS sub_enabled,
 COALESCE((SELECT value FROM system_settings WHERE key='sub_domain'),'') AS domain,
 COALESCE((SELECT value FROM system_settings WHERE key='sub_base_url'),'') AS base_url`
	}
	stmt += ` FROM users u LEFT JOIN user_mrs_configs m ON m.user_id=u.id`
	var args []any
	if single {
		stmt += " WHERE u.id=?"
		args = append(args, chi.URLParam(r, "id"))
	}
	items, err := db.Rows(r.Context(), a.db, stmt+" ORDER BY u.id", args...)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if single {
			if expected := r.URL.Query().Get("expected_uid"); expected != "" && expected != item["uid"] {
				return nil, db.ErrUserIdentityChanged
			}
		}
		enabled := item["enabled"] == int64(1)
		item["enabled"] = enabled
		o := service.EmptyMRSOverride()
		if err = json.Unmarshal([]byte(item["config_json"].(string)), &o); err != nil {
			return nil, err
		}
		o.Normalize()
		delete(item, "config_json")
		if single {
			host := subscriptionHost(item["domain"].(string), item["base_url"].(string), r.Host)
			item["sub_url"] = ""
			if item["sub_enabled"] == int64(1) {
				item["sub_url"] = subURL(host, item["sub_token"].(string))
			}
			delete(item, "sub_enabled")
			item["mrs_url"] = mrsURL(host, item["mrs_token"].(string), enabled)
			delete(item, "domain")
			delete(item, "base_url")
			delete(item, "sub_token")
			delete(item, "mrs_token")
			item["override"] = o
			delete(item, "tier")
			delete(item, "status")
		} else {
			item["extra_providers_count"] = len(o.ProxyProviders)
			item["extra_proxies_count"] = len(o.CustomProxies)
			item["extra_groups_count"] = len(o.ExtraGroups)
			item["extra_rules_count"] = len(o.ExtraRules)
		}
	}
	return items, nil
}
func (a *API) mrsUsers(_ http.ResponseWriter, r *http.Request) (any, error) {
	items, err := a.mrsUserRecords(r, false)
	return db.Record{"items": items}, err
}
func (a *API) mrsUser(_ http.ResponseWriter, r *http.Request) (any, error) {
	items, err := a.mrsUserRecords(r, true)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, sql.ErrNoRows
	}
	return items[0], nil
}
func (a *API) saveMRSUser(_ http.ResponseWriter, r *http.Request) (any, error) {
	var b struct {
		ExpectedUID       string                   `json:"expected_uid"`
		ExpectedUpdatedAt *int64                   `json:"expected_updated_at"`
		Enabled           *bool                    `json:"enabled"`
		Mode              string                   `json:"mode"`
		NodePrefix        string                   `json:"node_prefix"`
		Override          *service.UserMRSOverride `json:"override"`
	}
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	if b.Enabled == nil || b.Override == nil || (b.Mode != "inherit" && b.Mode != "custom") {
		return nil, bad("enabled, mode and override are required")
	}
	if b.Mode == "inherit" {
		b.Override.CustomConfig = nil
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var id, updated int64
	var uid string
	if err = tx.QueryRowContext(ctx, "SELECT u.id,u.uid,COALESCE(m.updated_at,0) FROM users u LEFT JOIN user_mrs_configs m ON u.id=m.user_id WHERE u.id=?", chi.URLParam(r, "id")).Scan(&id, &uid, &updated); err != nil {
		return nil, err
	}
	if expected := r.URL.Query().Get("expected_uid"); (expected != "" && expected != uid) || (b.ExpectedUID != "" && b.ExpectedUID != uid) {
		return nil, db.ErrUserIdentityChanged
	}
	if b.ExpectedUpdatedAt != nil && *b.ExpectedUpdatedAt != updated {
		return nil, apiError{409, "MRS configuration has changed"}
	}
	if err = service.ValidateMRSPublication(ctx, tx, service.MRSPreviewRequest{UserID: id, UserOverride: b.Override, Mode: b.Mode, NodePrefix: &b.NodePrefix}); err != nil {
		return nil, previewError(err)
	}
	b.Override.Normalize()
	data, err := json.Marshal(b.Override)
	if err != nil {
		return nil, err
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO user_mrs_configs(user_id,enabled,mode,node_prefix,config_json) VALUES(?,?,?,?,?)
 ON CONFLICT(user_id) DO UPDATE SET enabled=excluded.enabled,mode=excluded.mode,node_prefix=excluded.node_prefix,config_json=excluded.config_json,updated_at=max(unixepoch(),user_mrs_configs.updated_at+1) RETURNING updated_at`, id, *b.Enabled, b.Mode, b.NodePrefix, string(data)).Scan(&updated)
	if err != nil {
		return nil, err
	}
	return db.Record{"ok": true, "updated_at": updated}, tx.Commit()
}
