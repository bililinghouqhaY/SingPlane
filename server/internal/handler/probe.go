package handler

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func (a *API) listProbes(_ http.ResponseWriter, r *http.Request) (any, error) {
	return service.GetProbeMatrix(r.Context(), a.db, time.Now().Unix())
}

func (a *API) triggerNodeProbe(_ http.ResponseWriter, r *http.Request) (any, error) {
	if cfg, err := service.CurrentProbeConfig(r.Context(), a.db); err != nil {
		return nil, err
	} else if !cfg.Enabled {
		return nil, apiError{http.StatusConflict, "outbound probes are disabled in system settings"}
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		return nil, bad("invalid node id")
	}
	now := time.Now().Unix()
	if err := service.RequestNodeProbe(r.Context(), a.db, id, now); err != nil {
		return nil, err
	}
	return db.Record{"ok": true, "accepted_at": now}, nil
}

func (a *API) triggerAllProbes(_ http.ResponseWriter, r *http.Request) (any, error) {
	if cfg, err := service.CurrentProbeConfig(r.Context(), a.db); err != nil {
		return nil, err
	} else if !cfg.Enabled {
		return nil, apiError{http.StatusConflict, "outbound probes are disabled in system settings"}
	}
	now := time.Now().Unix()
	n, err := service.RequestAllProbes(r.Context(), a.db, now)
	if err != nil {
		return nil, err
	}
	return db.Record{"ok": true, "requested": n, "accepted_at": now}, nil
}
