package handler

import (
	"net/http"
	"sort"

	"singplane/server/internal/db"
)

const dashboardSummary = `SELECT
 (SELECT count(*) FROM users) AS total_users,
 (SELECT count(*) FROM users WHERE status='active' AND (expire_at=0 OR expire_at>?1)) AS active_users,
 (SELECT count(*) FROM nodes) AS total_nodes,
 (SELECT count(*) FROM nodes WHERE last_seen_at>=?1-180) AS online_nodes,
 (SELECT count(*) FROM nodes WHERE status='paused_quota') AS paused_nodes,
 (SELECT coalesce(sum(min(max(last_tcp_conns,0),10000000)),0) FROM nodes WHERE last_seen_at>=?1-180) AS total_tcp_conns,
 (SELECT coalesce(sum(min(max(last_udp_conns,0),10000000)),0) FROM nodes WHERE last_seen_at>=?1-180) AS total_udp_conns,
 (SELECT count(*) FROM endpoints) AS total_endpoints,
 (SELECT coalesce(sum(up_bytes+down_bytes),0) FROM traffic_hourly WHERE hour_ts>=unixepoch(?1,'unixepoch','start of day') AND hour_ts<?3) AS traffic_today_bytes,
 (SELECT coalesce(sum(up_bytes+down_bytes),0) FROM traffic_hourly WHERE hour_ts>=unixepoch(?1,'unixepoch','start of month') AND hour_ts<?3) AS traffic_month_bytes,
 count(DISTINCT user_id) AS period_active_users,count(DISTINCT endpoint_id) AS period_active_endpoints
 FROM traffic_hourly WHERE hour_ts>=?2 AND hour_ts<?3 AND (up_bytes>0 OR down_bytes>0)`

const topUsers = `WITH per_endpoint AS (
	SELECT user_id,endpoint_id,sum(up_bytes) AS up,sum(down_bytes) AS down
	FROM traffic_hourly WHERE hour_ts>=? AND hour_ts<? AND (up_bytes>0 OR down_bytes>0)
	GROUP BY user_id,endpoint_id
), ranked AS (
	SELECT *,row_number() OVER (PARTITION BY user_id ORDER BY up+down DESC,endpoint_id) AS rank
	FROM per_endpoint
), totals AS (
	SELECT user_id,sum(up) AS up,sum(down) AS down,count(*) AS active_endpoints_count,
		max(CASE WHEN rank=1 THEN endpoint_id END) AS top_endpoint_id
	FROM ranked GROUP BY user_id
)
SELECT u.id,u.uid,u.username,u.tier,u.status,u.upload_bytes+u.download_bytes AS used_bytes,u.traffic_limit_bytes AS limit_bytes,
	coalesce(t.up,0) AS period_up_bytes,coalesce(t.down,0) AS period_down_bytes,coalesce(t.up+t.down,0) AS period_bytes,
	coalesce(t.active_endpoints_count,0) AS active_endpoints_count,coalesce(e.name,'') AS top_endpoint_name,coalesce(n.region,'') AS top_endpoint_region
FROM users u LEFT JOIN totals t ON u.id=t.user_id LEFT JOIN endpoints e ON e.id=t.top_endpoint_id LEFT JOIN nodes n ON n.id=e.physical_node_id
ORDER BY period_bytes DESC,used_bytes DESC,u.id LIMIT 10`

const endpointTotals = `WITH totals AS (
	SELECT endpoint_id,sum(up_bytes) AS up,sum(down_bytes) AS down,count(DISTINCT user_id) AS active_users
	FROM traffic_hourly WHERE hour_ts>=? AND hour_ts<? AND (up_bytes>0 OR down_bytes>0) GROUP BY endpoint_id
)
SELECT ` + endpointFieldsPublic + `,e.enabled,p.code AS physical_node_code,` + endpointOnline + `,
	coalesce(t.up,0) AS up_bytes,coalesce(t.down,0) AS down_bytes,coalesce(t.up+t.down,0) AS total_bytes,
	coalesce(t.active_users,0) AS active_users` + endpointJoins + `LEFT JOIN totals t ON t.endpoint_id=e.id
WHERE e.enabled<>0 OR t.endpoint_id IS NOT NULL ORDER BY total_bytes DESC,active_users DESC,e.sort_order,e.id`

// Attribute a route's historical traffic to its physical node exactly once.
// Relay-only and idle nodes remain visible in the inventory.
const hotNodes = `WITH totals AS (
	SELECT e.physical_node_id,sum(t.up_bytes+t.down_bytes) AS bytes,count(DISTINCT t.user_id) AS active_users
	FROM traffic_hourly t JOIN endpoints e ON e.id=t.endpoint_id
	WHERE t.hour_ts>=? AND t.hour_ts<? AND (t.up_bytes>0 OR t.down_bytes>0) GROUP BY e.physical_node_id
), inventory AS (SELECT physical_node_id,count(*) AS endpoints FROM endpoints GROUP BY physical_node_id)
SELECT n.id,n.code,n.name,n.region,n.cost_label,n.status,n.last_seen_at>=? AS online,
	coalesce(100.0*n.traffic_used_bytes/nullif(n.traffic_quota_bytes,0),0) AS used_percent,n.traffic_used_bytes,n.traffic_quota_bytes,
	coalesce(t.bytes,0) AS period_bytes,coalesce(t.active_users,0) AS active_users,coalesce(i.endpoints,0) AS endpoint_count
FROM nodes n LEFT JOIN totals t ON t.physical_node_id=n.id LEFT JOIN inventory i ON i.physical_node_id=n.id
ORDER BY period_bytes DESC,n.traffic_used_bytes DESC,n.id`

const regionBreakdown = `SELECT p.region,coalesce(sum(t.up_bytes+t.down_bytes),0) AS total_bytes,
	count(DISTINCT e.id) AS endpoint_count,count(DISTINCT t.user_id) AS active_users
	FROM endpoints e JOIN nodes p ON p.id=e.physical_node_id
	LEFT JOIN traffic_hourly t ON t.endpoint_id=e.id AND t.hour_ts>=? AND t.hour_ts<? AND (t.up_bytes>0 OR t.down_bytes>0)
	WHERE e.enabled<>0 OR t.endpoint_id IS NOT NULL GROUP BY p.region ORDER BY total_bytes DESC,p.region`

// Reuse the endpoint totals for additive breakdowns. Region and node user
// counts require separate distinct-user aggregates across their endpoints.
type endpointGroups map[string]struct{ bytes, count int64 }

func (g endpointGroups) add(key string, bytes int64) {
	group := g[key]
	group.count++
	group.bytes += bytes
	g[key] = group
}

func (g endpointGroups) rows(label string, total int64) []db.Record {
	keys := make([]string, 0, len(g))
	for key := range g {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := g[keys[i]].bytes, g[keys[j]].bytes
		if a == b {
			return keys[i] < keys[j]
		}
		return a > b
	})
	rows := make([]db.Record, 0, len(keys))
	for _, key := range keys {
		v := g[key]
		rows = append(rows, db.Record{label: key, "total_bytes": v.bytes, "endpoint_count": v.count, "share_percent": share(v.bytes, total)})
	}
	return rows
}

func (a *API) dashboard(_ http.ResponseWriter, r *http.Request) (any, error) {
	s, err := a.beginAnalytics(r)
	if err != nil {
		return nil, err
	}
	defer s.tx.Rollback()
	summary, err := s.one(dashboardSummary, s.now.Unix(), s.start, s.end)
	if err != nil {
		return nil, err
	}
	history, err := s.series("")
	if err != nil {
		return nil, err
	}
	users, err := s.rows(topUsers, s.start, s.end)
	if err != nil {
		return nil, err
	}
	threshold := s.now.Unix() - 180
	allEndpoints, err := s.rows(endpointTotals, s.start, s.end, threshold, threshold)
	if err != nil {
		return nil, err
	}
	nodes, err := s.rows(hotNodes, s.start, s.end, threshold)
	if err != nil {
		return nil, err
	}
	regions, err := s.rows(regionBreakdown, s.start, s.end)
	if err != nil {
		return nil, err
	}
	alerts, err := s.rows(`SELECT code,name,coalesce(100.0*traffic_used_bytes/nullif(traffic_quota_bytes,0),0) AS used_percent,status FROM nodes WHERE used_percent>=80 OR status='paused_quota' ORDER BY used_percent DESC,code`)
	if err != nil {
		return nil, err
	}
	if err := s.tx.Commit(); err != nil {
		return nil, err
	}

	for k, v := range history.summary() {
		summary[k] = v
	}
	total := history.up + history.down
	protocols := endpointGroups{}
	routes := endpointGroups{"direct": {}, "relay": {}}
	endpoints := make([]db.Record, 0, len(allEndpoints))
	for _, e := range allEndpoints {
		bytes := e["total_bytes"].(int64)
		kind := "direct"
		if e["relay_node_name"] != nil {
			kind = "relay"
		}
		routes.add(kind, bytes)
		protocols.add(e["protocol"].(string), bytes)
		if e["enabled"].(int64) != 0 {
			delete(e, "enabled")
			endpointFlags(e)
			endpoints = append(endpoints, e)
		}
	}
	setShares(endpoints, "total_bytes", total)
	setShares(regions, "total_bytes", total)
	setShares(users, "period_bytes", total)
	setShares(nodes, "period_bytes", total)
	for _, n := range nodes {
		n["online"] = n["online"].(int64) != 0
	}
	return db.Record{"range": s.label, "bucket_seconds": s.step, "summary": summary, "hourly_traffic": history.buckets,
		"top_users": users, "hot_endpoints": endpoints, "hot_nodes": nodes, "region_breakdown": regions,
		"protocol_breakdown": protocols.rows("protocol", total), "route_breakdown": routes.rows("kind", total), "peak_hours": history.hours, "node_alerts": alerts}, nil
}
