package handler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"singplane/server/internal/auth"
	"singplane/server/internal/config"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
	"singplane/server/webdist"
)

type API struct {
	settingsMu sync.Mutex
	db         *sql.DB
	auth       *auth.Auth
	billing    service.Billing
	tg         *service.Notifier
}
type endpoint func(http.ResponseWriter, *http.Request) (any, error)
type apiError struct {
	status  int
	message string
}

func (e apiError) Error() string { return e.message }
func bad(msg string) error       { return apiError{400, msg} }
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func wrap(fn endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := fn(w, r)
		if err == nil {
			write(w, 200, v)
			return
		}
		writeAPIError(w, r, err)
	}
}

func writeAPIError(w http.ResponseWriter, r *http.Request, err error) {
	var e apiError
	var maxErr *http.MaxBytesError
	if b, ok := r.Body.(*limitedRequestBody); ok && b.oversized != nil {
		err = b.oversized
	}
	switch {
	case errors.As(err, &maxErr):
		if g := requestSecGuard(r); g != nil {
			_ = g.RecordEvent(r.Context(), service.SecurityEventInput{
				Category: service.SecCatOversizedBody, ClientIP: clientIP(r), Path: r.URL.Path,
			}, time.Now())
		}
		e = apiError{http.StatusRequestEntityTooLarge, "request body exceeds size limit"}
	case errors.As(err, &e):
	case errors.Is(err, db.ErrUserIdentityChanged):
		e = apiError{409, err.Error()}
	case errors.Is(err, auth.ErrCredentials), errors.Is(err, service.ErrNodeToken):
		if r.Method == http.MethodPost {
			if g := requestSecGuard(r); g != nil {
				cat := service.SecCatAuthFailure
				if errors.Is(err, service.ErrNodeToken) {
					cat = service.SecCatAgentTokenProbe
				}
				_ = g.RecordEvent(r.Context(), service.SecurityEventInput{
					Category: cat,
					Severity: "warn",
					ClientIP: service.ExtractClientIP(r),
					Path:     r.URL.Path,
				}, time.Now())
			}
		}
		e = apiError{401, "authentication required"}
	case errors.Is(err, sql.ErrNoRows):
		e = apiError{404, "record not found"}
	case errors.Is(err, service.ErrReport), errors.Is(err, service.ErrBackup):
		e = apiError{400, err.Error()}
	default:
		log.Printf("API %s %s: %v", r.Method, chi.RouteContext(r.Context()).RoutePattern(), err)
		e = apiError{500, "internal server error"}
	}
	write(w, e.status, db.Record{"error": e.message})
}
func decode(r *http.Request, dst any) error {
	return decodeBody(r, dst, false)
}

func bodyDecodeError(err error, message string) error {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return maxErr
	}
	return bad(message)
}

func decodeBody(r *http.Request, dst any, optional bool) error {
	d := json.NewDecoder(r.Body)
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		if optional && err == io.EOF {
			return nil
		}
		return bodyDecodeError(err, "invalid JSON body")
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return bodyDecodeError(err, "expected a single JSON value")
	}
	return nil
}

type adminKey struct{}

func (a *API) require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := a.auth.Session(r)
		if err != nil {
			write(w, 401, db.Record{"error": "authentication required"})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), adminKey{}, u)))
	})
}
func New(d *sql.DB, c config.Config) (http.Handler, error) {
	authn, err := auth.New(d, c)
	if err != nil {
		return nil, err
	}
	n := &service.Notifier{DB: d}
	a := &API{db: d, auth: authn, billing: service.Billing{DB: d, Notifier: n}, tg: n}
	r := chi.NewRouter()
	r.Use(securityHeaders, middleware.Recoverer, a.ipBanFilter, requestBodyLimit, a.rateLimits)
	r.NotFound(jsonNotFound)
	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("OK\n")) })
	r.Post("/api/v1/agent/sync", wrap(a.sync))
	r.Route("/api/v1/auth", func(r chi.Router) {
		r = r.With(checkOrigin(c.RPOrigins))
		r.Get("/status", wrap(a.status))
		r.Post("/recovery/login", wrap(a.recovery))
		r.Post("/logout", wrap(func(w http.ResponseWriter, r *http.Request) (any, error) {
			a.auth.Logout(w, r)
			return db.Record{"ok": true}, nil
		}))
		a.passkeyRoutes(r, false)
	})
	r.Route("/api/v1/user-auth", func(r chi.Router) {
		r = r.With(checkOrigin(c.RPOrigins))
		r.Get("/status", wrap(a.userStatus))
		r.Post("/init-login", wrap(a.initLogin))
		r.Post("/logout", wrap(func(w http.ResponseWriter, r *http.Request) (any, error) {
			a.auth.UserLogout(w, r)
			return db.Record{"ok": true}, nil
		}))
		a.passkeyRoutes(r, true)
	})
	r.Route("/api/v1/portal", func(r chi.Router) {
		r = r.With(checkOrigin(c.RPOrigins))
		r.Get("/me", a.portal(a.me))
		r.Post("/rotate-token", a.portal(a.rotateMemberToken))
		r.Delete("/passkeys/{id}", a.portal(a.removeMemberPasskey))
	})
	r.Route("/api/v1/admin", func(r chi.Router) {
		r = r.With(checkOrigin(c.RPOrigins), a.require)
		r.Route("/sub-config", a.subConfigRoutes)
		r.Route("/mrs", a.mrsRoutes)
		r.Route("/backups", a.backupRoutes)
		r.Get("/dashboard", wrap(a.dashboard))
		r.Get("/status", wrap(a.adminStatus))
		r.Get("/sub-audit", wrap(a.subAudit))
		r.Get("/users/{id}/sub-audit", wrap(a.userSubAudit))
		r.Get("/security/overview", wrap(a.securityOverview))
		r.Get("/security/bans", wrap(a.listSecurityBans))
		r.Post("/security/bans", wrap(a.createSecurityBan))
		r.Delete("/security/bans/{id}", wrap(a.deleteSecurityBan))
		r.Get("/security/active-devices", wrap(a.activeDevices))
		r.Get("/probes", wrap(a.listProbes))
		r.Post("/probes/run-all", wrap(a.triggerAllProbes))
		r.Get("/agent-releases", wrap(a.listAgentReleases))
		r.Get("/analytics/users/{id}", wrap(a.userAnalytics))
		r.Get("/analytics/endpoints/{id}", wrap(a.endpointAnalytics))
		r.Get("/passkeys", wrap(a.passkeys))
		r.Delete("/passkeys/{id}", wrap(a.removePasskey))
		for table, spec := range resources {
			r.Get("/"+table, wrap(func(w http.ResponseWriter, r *http.Request) (any, error) { return a.list(r, table, spec) }))
			r.Post("/"+table, wrap(func(w http.ResponseWriter, r *http.Request) (any, error) { return a.save(r, table, spec, true) }))
			r.Put("/"+table+"/{id}", wrap(func(w http.ResponseWriter, r *http.Request) (any, error) { return a.save(r, table, spec, false) }))
			r.Delete("/"+table+"/{id}", wrap(func(w http.ResponseWriter, r *http.Request) (any, error) {
				if table == "users" {
					return a.deleteUser(r)
				}
				if table == "nodes" {
					return a.deleteNode(r)
				}
				return a.change(r, "DELETE FROM "+table+" WHERE id=?", chi.URLParam(r, "id"))
			}))
		}
		r.Post("/users/{id}/reset-traffic", wrap(a.resetUserTraffic))
		r.Post("/users/{id}/init-password", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
			var b struct {
				ExpectedUID string `json:"expected_uid"`
			}
			if err := decodeBody(r, &b, true); err != nil {
				return nil, err
			}
			return a.auth.IssueInitPassword(r.Context(), chi.URLParam(r, "id"), b.ExpectedUID)
		}))
		r.Post("/users/{id}/rotate-token", wrap(a.rotate))
		r.Get("/users/{id}/subscription-links", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
			return subscriptionURLs(r, a.db, chi.URLParam(r, "id"), r.URL.Query().Get("expected_uid"))
		}))
		r.Post("/nodes/{id}/reset-traffic", wrap(func(w http.ResponseWriter, r *http.Request) (any, error) {
			return a.change(r, `UPDATE nodes SET traffic_used_bytes=0,alert_80_sent=0,alert_98_sent=0,status=CASE WHEN status='paused_quota' AND retiring_at=0 THEN 'active' ELSE status END WHERE id=?`, chi.URLParam(r, "id"))
		}))
		r.Post("/nodes/{id}/cancel-retire", wrap(a.cancelRetireNode))
		r.Get("/nodes/{id}/install-cmd", wrap(a.install))
		r.Post("/nodes/{id}/upgrade", wrap(a.upgrade))
		r.Post("/nodes/upgrade-all", wrap(a.upgrade))
		r.Post("/nodes/{id}/upgrade-agent", wrap(a.upgradeAgent))
		r.Post("/nodes/upgrade-agent-all", wrap(a.upgradeAgent))
		r.Post("/nodes/{id}/probe", wrap(a.triggerNodeProbe))
		r.Post("/nodes/reorder", wrap(a.reorderNodes))
		r.Post("/endpoints/reorder", wrap(a.reorderEndpoints))
		r.Post("/tools/generate-reality", wrap(generateReality))
		r.Post("/tools/generate-hy2-cert", wrap(generateHY2Cert))
		r.Get("/settings", wrap(a.getSettings))
		r.Put("/settings", wrap(a.updateSettings))
		r.Post("/settings/test-telegram", wrap(func(w http.ResponseWriter, r *http.Request) (any, error) {
			err := n.TestTelegram(r.Context())
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			return db.Record{"ok": err == nil, "error": msg}, nil
		}))
	})
	r.Get("/mrs/{token}", func(w http.ResponseWriter, r *http.Request) { a.subscription(w, r, chi.URLParam(r, "token"), true) })
	r.Get("/sub/{token}", func(w http.ResponseWriter, r *http.Request) { a.subscription(w, r, chi.URLParam(r, "token"), false) })
	assets, err := fs.Sub(webdist.Assets, "dist")
	if err != nil {
		return nil, err
	}
	spa := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sub/") || strings.HasPrefix(r.URL.Path, "/mrs/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Has("token") {
			a.subscription(w, r, r.URL.Query().Get("token"), false)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "" || name == "admin" || strings.HasPrefix(name, "admin/") {
			name = "index.html"
		}
		data, err := fs.ReadFile(assets, name)
		if err != nil && path.Ext(name) == "" {
			name = "index.html"
			data, err = fs.ReadFile(assets, name)
		}
		if err != nil {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
	}
	r.HandleFunc("/api/*", jsonNotFound)
	r.Get("/", spa)
	r.Get("/*", spa)
	return r, nil
}
func (a *API) sync(w http.ResponseWriter, r *http.Request) (any, error) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return nil, service.ErrNodeToken
	}
	if _, err := service.NodeID(r.Context(), a.db, token); err != nil {
		return nil, err
	}
	var body service.Report
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return a.billing.Sync(r.Context(), token, body, time.Now())
}
func (a *API) subscription(w http.ResponseWriter, r *http.Request, token string, mrs bool) {
	now := time.Now().Unix()
	var body []byte
	var headers http.Header
	var contentType string
	formatName := "mihomo"
	if mrs {
		formatName = "mrs"
		result, err := service.MRSFor(r.Context(), a.db, token, now)
		if errors.Is(err, service.ErrSubscription) {
			a.subscriptionNotFound(w, r, token, mrs)
			return
		}
		if err != nil {
			log.Printf("subscription generation: %v", err)
			http.Error(w, "subscription generation failed", 500)
			return
		}
		body, headers = result.YAML, result.Headers
	} else {
		rawFormat := strings.TrimSpace(r.URL.Query().Get("format"))
		if strings.EqualFold(rawFormat, "mrs") {
			// Preserve MRS token/path isolation: ?format=mrs on /sub/ or /?token= never triggers MRS.
			rawFormat = ""
		}
		if norm, err := service.NormalizeSubFormat(rawFormat); err == nil {
			formatName = norm
		}
		result, err := service.SubscriptionFormatted(r.Context(), a.db, token, rawFormat, now)
		if errors.Is(err, service.ErrSubscriptionFormat) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if errors.Is(err, service.ErrSubscription) {
			a.subscriptionNotFound(w, r, token, mrs)
			return
		}
		if err != nil {
			log.Printf("subscription generation: %v", err)
			http.Error(w, "subscription generation failed", 500)
			return
		}
		body, headers, contentType = result.Body, result.Headers, result.ContentType
	}
	if userID, kind, _ := a.resolveSubAuditUser(r.Context(), token, mrs); userID > 0 {
		if err := service.RecordSubAccess(r.Context(), a.db, a.tg, service.SubAccessEvent{
			UserID:     userID,
			Kind:       kind,
			Format:     formatName,
			ClientIP:   service.ExtractClientIP(r),
			UserAgent:  r.UserAgent(),
			StatusCode: http.StatusOK,
		}); err != nil {
			log.Printf("subscription audit: %v", err)
		}
	}
	for k, v := range headers {
		w.Header()[k] = v
	}
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.Write(body)
}

func (a *API) subscriptionNotFound(w http.ResponseWriter, r *http.Request, token string, mrs bool) {
	_, _, err := a.resolveSubAuditUser(r.Context(), token, mrs)
	if errors.Is(err, sql.ErrNoRows) {
		// A member can also paste a known subscription link on the other route.
		_, _, err = a.resolveSubAuditUser(r.Context(), token, !mrs)
	}
	if errors.Is(err, sql.ErrNoRows) {
		_ = a.secGuard().RecordEvent(r.Context(), service.SecurityEventInput{
			Category: service.SecCatTokenBruteforce, ClientIP: clientIP(r), Path: r.URL.Path,
		}, time.Now())
	}
	http.NotFound(w, r)
}

func (a *API) resolveSubAuditUser(ctx context.Context, token string, mrs bool) (int64, string, error) {
	if token == "" {
		return 0, "", sql.ErrNoRows
	}
	var id int64
	if mrs {
		err := a.db.QueryRowContext(ctx, "SELECT id FROM users WHERE mrs_token<>'' AND mrs_token=?", token).Scan(&id)
		return id, "mrs", err
	}
	err := a.db.QueryRowContext(ctx, "SELECT id FROM users WHERE sub_token=?", token).Scan(&id)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, "sub", err
	}
	var raw string
	if err := a.db.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='legacy_tier_tokens'").Scan(&raw); err != nil {
		return 0, "", err
	}
	var aliases map[string]struct {
		UID string `json:"uid"`
	}
	if err := json.Unmarshal([]byte(raw), &aliases); err != nil {
		return 0, "", err
	}
	if alias, ok := aliases[token]; ok {
		err := a.db.QueryRowContext(ctx, "SELECT id FROM users WHERE uid=?", alias.UID).Scan(&id)
		return id, "legacy", err
	}
	return 0, "", sql.ErrNoRows
}

func (a *API) updateSettings(w http.ResponseWriter, r *http.Request) (any, error) {
	var values map[string]string
	if err := decode(r, &values); err != nil {
		return nil, err
	}
	window, setWindow := values["token_bruteforce_window_minutes"]
	threshold, setThreshold := values["token_bruteforce_threshold"]
	if setWindow || setThreshold {
		// Serialize partial edits so both values are validated against the latest write.
		a.settingsMu.Lock()
		defer a.settingsMu.Unlock()
		policy, err := service.CurrentSecurityPolicy(r.Context(), a.db)
		if err != nil {
			return nil, err
		}
		if setWindow {
			if err := service.ValidateSecurityPolicySetting("token_bruteforce_window_minutes", window); err != nil {
				return nil, bad(err.Error())
			}
			policy.TokenBruteforceWindowMinutes, _ = strconv.Atoi(window)
		}
		if setThreshold {
			if err := service.ValidateSecurityPolicySetting("token_bruteforce_threshold", threshold); err != nil {
				return nil, bad(err.Error())
			}
			policy.TokenBruteforceThreshold, _ = strconv.Atoi(threshold)
		}
		if err := service.ValidateStrikeWindow(policy.TokenBruteforceWindowMinutes, policy.TokenBruteforceThreshold); err != nil {
			return nil, bad(err.Error())
		}
	}
	body, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	result, err := a.putSettings(w, r)
	_, setDuration := values["auto_ban_minutes"]
	if err == nil && (setWindow || setThreshold || setDuration) {
		a.secGuard().InvalidateCache()
	}
	return result, err
}

func (a *API) status(w http.ResponseWriter, r *http.Request) (any, error) {
	var initialized bool
	if err := a.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM admins)").Scan(&initialized); err != nil {
		return nil, err
	}
	u, err := a.auth.Session(r)
	if err != nil && !errors.Is(err, auth.ErrCredentials) {
		return nil, err
	}
	return db.Record{"initialized": initialized, "authenticated": u != nil, "admin": u}, nil
}
func (a *API) recovery(w http.ResponseWriter, r *http.Request) (any, error) {
	var b struct {
		Username string `json:"username"`
		Token    string `json:"recovery_token"`
	}
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	return db.Record{"ok": true}, a.auth.Recovery(w, r, b.Username, b.Token)
}
func (a *API) passkeys(w http.ResponseWriter, r *http.Request) (any, error) {
	u := r.Context().Value(adminKey{}).(*auth.Admin)
	items, err := db.Rows(r.Context(), a.db, "SELECT id,name,created_at,last_used_at FROM passkey_credentials WHERE admin_id=? ORDER BY created_at,id", u.ID)
	return db.Record{"items": items}, err
}
func (a *API) removePasskey(w http.ResponseWriter, r *http.Request) (any, error) {
	err := a.auth.ChangeAdminCredentials(w, r, func(tx *sql.Tx, id int64) error {
		return deletePasskey(r, tx, "passkey_credentials", "admin_id", id)
	})
	return db.Record{"ok": true}, err
}

func jsonNotFound(w http.ResponseWriter, _ *http.Request) {
	write(w, 404, db.Record{"error": "not found"})
}

func (a *API) passkeyRoutes(r chi.Router, member bool) {
	for _, kind := range []string{"login", "register"} {
		r.Post("/passkey/"+kind+"/begin", wrap(func(w http.ResponseWriter, r *http.Request) (any, error) {
			var req struct {
				Username string `json:"username"`
			}
			if kind == "login" {
				if err := decode(r, &req); err != nil {
					return nil, err
				}
			}
			return a.auth.Begin(w, r, kind, req.Username, member)
		}))
		r.Post("/passkey/"+kind+"/finish", wrap(func(w http.ResponseWriter, r *http.Request) (any, error) {
			return a.auth.Finish(w, r, kind, r.URL.Query().Get("name"), member)
		}))
	}
}
