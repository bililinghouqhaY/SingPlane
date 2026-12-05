package handler

import (
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/service"
)

func subAuditHours(r *http.Request) (int, error) {
	if !r.URL.Query().Has("hours") {
		return 24, nil
	}
	hours, err := strconv.Atoi(r.URL.Query().Get("hours"))
	if err != nil || hours < 1 || hours > 720 {
		return 0, bad("hours must be between 1 and 720")
	}
	return hours, nil
}

func subAuditUserID(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id < 1 {
		return 0, bad("invalid user id")
	}
	return id, nil
}

func (a *API) subAudit(_ http.ResponseWriter, r *http.Request) (any, error) {
	hours, err := subAuditHours(r)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	filter := service.SubAuditFilter{Hours: hours, Kind: q.Get("kind")}
	switch filter.Kind {
	case "", "sub", "mrs", "legacy":
	default:
		return nil, bad("invalid subscription kind")
	}
	if q.Has("user_id") {
		filter.UserID, err = subAuditUserID(q.Get("user_id"))
		if err != nil {
			return nil, err
		}
	}
	if q.Has("anomaly_only") {
		filter.AnomalyOnly, err = strconv.ParseBool(q.Get("anomaly_only"))
		if err != nil {
			return nil, bad("invalid anomaly_only flag")
		}
	}
	return service.QuerySubAudit(r.Context(), a.db, filter)
}

func (a *API) userSubAudit(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := subAuditUserID(chi.URLParam(r, "id"))
	if err != nil {
		return nil, err
	}
	hours, err := subAuditHours(r)
	if err != nil {
		return nil, err
	}
	return service.QueryUserSubAudit(r.Context(), a.db, id, hours)
}
