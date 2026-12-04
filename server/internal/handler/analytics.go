package handler

import (
	"context"
	"database/sql"
	"math"
	"net/http"
	"net/url"
	"time"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/db"
)

// All requests include the current (possibly incomplete) hour. Wider buckets
// start at the first hour in the requested window, so no hours are dropped.
type analyticsWindow struct {
	label                   string
	now                     time.Time
	start, end, step, count int64
}

func windowFor(r *http.Request, now time.Time) (analyticsWindow, error) {
	label := "24h"
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return analyticsWindow{}, bad("invalid query string")
	}
	if values, ok := query["range"]; ok {
		if len(values) != 1 {
			return analyticsWindow{}, bad("expected one range")
		}
		label = values[0]
	}
	w := analyticsWindow{label: label, now: now.UTC()}
	switch label {
	case "24h":
		w.step, w.count = 3600, 24
	case "7d":
		w.step, w.count = 21600, 28
	case "30d":
		w.step, w.count = 86400, 30
	default:
		return analyticsWindow{}, bad("range must be 24h, 7d, or 30d")
	}
	w.end = now.Truncate(time.Hour).Add(time.Hour).Unix()
	w.start = w.end - w.step*w.count
	return w, nil
}

type analyticsRead struct {
	analyticsWindow
	ctx context.Context
	tx  *sql.Tx
}

func (a *API) beginAnalytics(r *http.Request) (analyticsRead, error) {
	w, err := windowFor(r, time.Now())
	if err != nil {
		return analyticsRead{}, err
	}
	tx, err := a.db.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
	return analyticsRead{w, r.Context(), tx}, err
}

func (s analyticsRead) rows(query string, args ...any) ([]db.Record, error) {
	return db.Rows(s.ctx, s.tx, query, args...)
}

func (s analyticsRead) one(query string, args ...any) (db.Record, error) {
	rows, err := s.rows(query, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, sql.ErrNoRows
	}
	return rows[0], nil
}

type trafficBucket struct {
	TS   int64 `json:"hour_ts"`
	Up   int64 `json:"up_bytes"`
	Down int64 `json:"down_bytes"`
}

type peakHour struct {
	Hour    int     `json:"hour"`
	Total   int64   `json:"total_bytes"`
	Average float64 `json:"avg_bytes"`
}

type trafficSeries struct {
	buckets                                 []trafficBucket
	hours                                   [24]peakHour
	up, down, peakTS, peakBytes, lastActive int64
}

// SQLite reduces the raw records to at most one row per hour before Go
// fills the missing buckets and folds those hours into the selected interval.
func (s analyticsRead) series(filter string, args ...any) (trafficSeries, error) {
	out := trafficSeries{buckets: make([]trafficBucket, s.count)}
	for i := range out.buckets {
		out.buckets[i].TS = s.start + int64(i)*s.step
	}
	for i := range out.hours {
		out.hours[i].Hour = i
	}
	rows, err := s.tx.QueryContext(s.ctx, `SELECT hour_ts,sum(up_bytes),sum(down_bytes)
		FROM traffic_hourly WHERE hour_ts>=? AND hour_ts<? `+filter+` GROUP BY hour_ts ORDER BY hour_ts`, append([]any{s.start, s.end}, args...)...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var ts, up, down int64
		if err := rows.Scan(&ts, &up, &down); err != nil {
			return out, err
		}
		b := &out.buckets[(ts-s.start)/s.step]
		b.Up += up
		b.Down += down
		out.up += up
		out.down += down
		out.hours[(ts/3600)%24].Total += up + down
		if up+down > 0 {
			out.lastActive = ts
		}
	}
	for _, b := range out.buckets {
		if b.Up+b.Down > out.peakBytes {
			out.peakTS, out.peakBytes = b.TS, b.Up+b.Down
		}
	}
	for i := range out.hours {
		out.hours[i].Average = float64(out.hours[i].Total) / float64(s.days())
	}
	return out, rows.Err()
}

func (s analyticsRead) days() int64 {
	return (s.end - s.start) / 86400
}

func (t trafficSeries) summary() db.Record {
	return db.Record{"period_up_bytes": t.up, "period_down_bytes": t.down, "period_total_bytes": t.up + t.down,
		"peak_bucket_ts": t.peakTS, "peak_bucket_bytes": t.peakBytes}
}

func share(bytes, total int64) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(bytes) / float64(total)
}

func setShares(rows []db.Record, column string, total int64) {
	for _, row := range rows {
		row["share_percent"] = share(row[column].(int64), total)
	}
}

func (s analyticsRead) fleetTotal() (int64, error) {
	var total int64
	err := s.tx.QueryRowContext(s.ctx, `SELECT coalesce(sum(up_bytes+down_bytes),0) FROM traffic_hourly WHERE hour_ts>=? AND hour_ts<?`, s.start, s.end).Scan(&total)
	return total, err
}

const endpointJoins = ` FROM endpoints e JOIN nodes p ON p.id=e.physical_node_id LEFT JOIN nodes r ON r.id=e.relay_node_id `
const endpointFieldsPublic = `e.id,e.name,e.protocol,p.region,p.name AS physical_node_name,r.name AS relay_node_name`

// Use the admin heartbeat threshold on both legs of a relay.
const endpointOnline = `e.enabled<>0 AND p.last_seen_at>=? AND (r.id IS NULL OR r.last_seen_at>=?) AS online`

func endpointFlags(e db.Record) {
	e["is_relay"] = e["relay_node_name"] != nil
	if online, ok := e["online"].(int64); ok {
		e["online"] = online != 0
	}
}

// Match the scheduler's UTC calendar and clamp reset days 29–31 in short months.
func projectedCycleBytes(now time.Time, resetDay int, used float64) float64 {
	now = now.UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	boundary := func(m time.Time) time.Time {
		return m.AddDate(0, 0, min(resetDay, m.AddDate(0, 1, -1).Day())-1)
	}
	if now.Before(boundary(month)) {
		month = month.AddDate(0, -1, 0)
	}
	start := boundary(month)
	cycleDays := boundary(month.AddDate(0, 1, 0)).Sub(start).Hours() / 24
	elapsedDays := max(1.0, now.Sub(start).Hours()/24)
	return math.Round(used * cycleDays / elapsedDays)
}

func (a *API) userAnalytics(_ http.ResponseWriter, r *http.Request) (any, error) {
	s, err := a.beginAnalytics(r)
	if err != nil {
		return nil, err
	}
	defer s.tx.Rollback()
	id := chi.URLParam(r, "id")
	user, err := s.one(`SELECT id,uid,username,tier,status,upload_bytes,download_bytes,traffic_limit_bytes,reset_day,expire_at,remark FROM users WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	history, err := s.series("AND user_id=?", id)
	if err != nil {
		return nil, err
	}
	fleet, err := s.fleetTotal()
	if err != nil {
		return nil, err
	}
	// Each group carries just its public labels and the requesting user's bytes.
	const userTraffic = ` JOIN traffic_hourly t ON t.endpoint_id=e.id
		WHERE t.user_id=? AND t.hour_ts>=? AND t.hour_ts<? AND (t.up_bytes>0 OR t.down_bytes>0) `
	const totalBytes = "sum(t.up_bytes+t.down_bytes) AS total_bytes"
	endpoints, err := s.rows("SELECT "+endpointFieldsPublic+",sum(t.up_bytes) AS up_bytes,sum(t.down_bytes) AS down_bytes,"+totalBytes+",max(t.hour_ts) AS last_active_ts"+
		endpointJoins+userTraffic+"GROUP BY e.id ORDER BY total_bytes DESC,e.sort_order,e.id", id, s.start, s.end)
	if err != nil {
		return nil, err
	}
	groups := func(labels, group string) ([]db.Record, error) {
		return s.rows("SELECT "+labels+","+totalBytes+" FROM endpoints e JOIN nodes p ON p.id=e.physical_node_id"+userTraffic+
			"GROUP BY "+group+" ORDER BY total_bytes DESC,"+group, id, s.start, s.end)
	}
	nodes, err := groups("p.id,p.code,p.name,p.region", "p.id")
	if err != nil {
		return nil, err
	}
	regions, err := groups("p.region", "p.region")
	if err != nil {
		return nil, err
	}
	protocols, err := groups("e.protocol", "e.protocol")
	if err != nil {
		return nil, err
	}
	if err := s.tx.Commit(); err != nil {
		return nil, err
	}

	total := history.up + history.down
	for _, items := range [][]db.Record{endpoints, nodes, regions, protocols} {
		setShares(items, "total_bytes", total)
	}
	for _, e := range endpoints {
		endpointFlags(e)
	}
	projection := projectedCycleBytes(s.now, int(user["reset_day"].(int64)), float64(user["upload_bytes"].(int64))+float64(user["download_bytes"].(int64)))
	limit := user["traffic_limit_bytes"].(int64)
	summary := history.summary()
	summary["share_of_fleet_percent"] = share(total, fleet)
	summary["active_endpoints_count"] = len(endpoints)
	summary["avg_daily_bytes"] = float64(total) / float64(s.days())
	summary["projected_cycle_bytes"] = projection
	summary["will_exceed_quota"] = limit > 0 && projection > float64(limit)
	summary["last_active_ts"] = history.lastActive
	return db.Record{"range": s.label, "bucket_seconds": s.step, "user": user, "summary": summary, "series": history.buckets,
		"endpoints": endpoints, "nodes": nodes, "regions": regions, "protocols": protocols}, nil
}

func (a *API) endpointAnalytics(_ http.ResponseWriter, r *http.Request) (any, error) {
	s, err := a.beginAnalytics(r)
	if err != nil {
		return nil, err
	}
	defer s.tx.Rollback()
	id := chi.URLParam(r, "id")
	threshold := s.now.Unix() - 180
	ep, err := s.one("SELECT "+endpointFieldsPublic+",p.code AS physical_node_code,e.rate_multiplier,"+endpointOnline+
		endpointJoins+" WHERE e.id=?", threshold, threshold, id)
	if err != nil {
		return nil, err
	}
	history, err := s.series("AND endpoint_id=?", id)
	if err != nil {
		return nil, err
	}
	fleet, err := s.fleetTotal()
	if err != nil {
		return nil, err
	}
	users, err := s.rows(`SELECT u.id,u.uid,u.username,u.tier,sum(t.up_bytes) AS up_bytes,sum(t.down_bytes) AS down_bytes,
		sum(t.up_bytes+t.down_bytes) AS total_bytes,max(t.hour_ts) AS last_active_ts FROM traffic_hourly t JOIN users u ON u.id=t.user_id
		WHERE t.endpoint_id=? AND t.hour_ts>=? AND t.hour_ts<? AND (t.up_bytes>0 OR t.down_bytes>0)
		GROUP BY u.id ORDER BY total_bytes DESC,u.id`, id, s.start, s.end)
	if err != nil {
		return nil, err
	}
	if err := s.tx.Commit(); err != nil {
		return nil, err
	}
	total := history.up + history.down
	endpointFlags(ep)
	setShares(users, "total_bytes", total)
	summary := history.summary()
	summary["active_users"] = len(users)
	summary["share_of_fleet_percent"] = share(total, fleet)
	return db.Record{"range": s.label, "bucket_seconds": s.step, "endpoint": ep, "summary": summary, "series": history.buckets, "users": users}, nil
}
