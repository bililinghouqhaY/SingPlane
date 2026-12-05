package handler

import (
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/service"
)

// The request middleware and admin endpoints must share the same guard for this database.
var securityGuards sync.Map

func (a *API) secGuard() *service.SecurityGuard {
	if g, ok := securityGuards.Load(a.db); ok {
		return g.(*service.SecurityGuard)
	}
	g, _ := securityGuards.LoadOrStore(a.db, service.NewSecurityGuard(a.db, a.tg))
	return g.(*service.SecurityGuard)
}

func (a *API) securityOverview(_ http.ResponseWriter, r *http.Request) (any, error) {
	hours, err := subAuditHours(r)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	out, err := service.QuerySecurityOverview(r.Context(), a.db, hours, q.Get("category"), q.Get("severity"))
	if errors.Is(err, service.ErrSecurityInput) {
		return nil, bad("invalid category or severity")
	}
	return out, err
}

func (a *API) listSecurityBans(_ http.ResponseWriter, r *http.Request) (any, error) {
	return service.ListSecurityBans(r.Context(), a.db)
}

func (a *API) createSecurityBan(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		IP              string `json:"ip"`
		Reason          string `json:"reason"`
		DurationMinutes *int   `json:"duration_minutes"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.DurationMinutes == nil {
		return nil, bad("duration_minutes is required")
	}
	out, err := a.secGuard().ManualBan(r.Context(), req.IP, req.Reason, *req.DurationMinutes, time.Now())
	if errors.Is(err, service.ErrSecurityInput) {
		return nil, bad("invalid IP, network, or ban duration")
	}
	return out, err
}

func (a *API) deleteSecurityBan(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		return nil, bad("invalid ban id")
	}
	var expected *string
	if q := r.URL.Query(); q.Has("expected_version") {
		v := q.Get("expected_version")
		expected = &v
	}
	if err = a.secGuard().UnbanVersion(r.Context(), id, expected); errors.Is(err, service.ErrBanVersionChanged) {
		return nil, apiError{http.StatusConflict, err.Error()}
	} else if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}
