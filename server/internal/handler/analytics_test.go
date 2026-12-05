package handler_test

import (
	"database/sql"
	"math"
	"strings"
	"testing"
	"time"
)

const (
	dashboardURL = "/api/v1/admin/dashboard"
	userURL      = "/api/v1/admin/analytics/users/"
	endpointURL  = "/api/v1/admin/analytics/endpoints/"
)

func analyticsExec(t *testing.T, d *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := d.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func analyticsFixture(t *testing.T) (*client, *sql.DB, int64) {
	t.Helper()
	c, d, token := setup(t)
	login(c, token)
	now := time.Now().UTC()
	h := now.Truncate(time.Hour).Add(-2 * time.Hour).Unix()
	analyticsExec(t, d, `INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password,tier,upload_bytes,download_bytes,traffic_limit_bytes,reset_day,remark)
		VALUES(1,'alpha','Alpha','private-sub','private-uuid','private-hy','gold',200,300,600,?,'member'),
		(2,'beta','Beta','sub2','uuid2','hy2','normal',9000,0,0,1,''),
		(3,'gamma','Gamma','sub3','uuid3','hy3','silver',9000,0,0,1,'')`, now.Day())
	analyticsExec(t, d, `UPDATE users SET mrs_token='private-mrs',init_password_hash='private-hash' WHERE id=1`)
	analyticsExec(t, d, `INSERT INTO nodes(id,code,name,region,node_token,last_seen_at,traffic_used_bytes,traffic_quota_bytes,cost_label) VALUES
		(1,'jp','Tokyo','JP','private-node',unixepoch(),800,1000,'monthly'),
		(2,'fr','Paris','FR','node-b',unixepoch(),50,0,''),
		(3,'hk','Hong Kong','HK','node3',0,9500,10000,'')`)
	analyticsExec(t, d, `INSERT INTO endpoints(id,name,protocol,physical_node_id,relay_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,enabled,sort_order)
		VALUES(1,'direct','vless',1,NULL,'a','a',443,'localhost',443,1,60),
		(2,'relayed','hysteria2',2,3,'b','b',443,'localhost',443,1,10),
		(3,'cold','vless',1,NULL,'c','c',444,'localhost',444,1,3),
		(4,'disabled','vless',1,NULL,'d','d',445,'localhost',445,0,0)`)
	analyticsExec(t, d, `UPDATE endpoints SET reality_private_key='private-reality',tls_key_pem='private-tls'`)
	for _, row := range [][5]int64{
		{h - 3600, 1, 1, 10, 50}, {h, 1, 1, 30, 60}, {h, 1, 2, 20, 30}, {h, 2, 1, 5, 45},
		{h + 3600, 3, 3, 0, 0},
		{h - 2*86400, 1, 1, 100, 200}, {h - 10*86400, 1, 1, 300, 400},
		{h - 31*86400, 1, 1, 8888, 8888}, {h + 86400, 1, 1, 8888, 8888},
	} {
		analyticsExec(t, d, "INSERT INTO traffic_hourly VALUES(?,?,?,?,?)", row[0], row[1], row[2], row[3], row[4])
	}
	return c, d, h
}

func getAnalytics(t *testing.T, c *client, path string) map[string]any {
	t.Helper()
	response := c.call("GET", path, "", 200)
	for _, secret := range []string{"sub_token", "mrs_token", "proxy_uuid", "hy2_password", "init_password_hash", "node_token", "reality_private_key", "tls_key_pem", "private-"} {
		if strings.Contains(response.Body.String(), secret) {
			t.Fatalf("%s leaked %s", path, secret)
		}
	}
	return jsonObject(t, response)
}

func checkFields(t *testing.T, got, want map[string]any) {
	t.Helper()
	for k, v := range want {
		switch n := v.(type) {
		case int:
			v = float64(n)
		case int64:
			v = float64(n)
		}
		if n, ok := v.(float64); ok {
			actual, ok := got[k].(float64)
			if !ok || math.Abs(actual-n) > 1e-7 {
				t.Errorf("%s = %v, want %v", k, got[k], v)
			}
		} else if actual, ok := got[k]; !ok || actual != v {
			t.Errorf("%s = %v, want %v", k, actual, v)
		}
	}
}

func analyticsRows(t *testing.T, payload map[string]any, key string, want int) []map[string]any {
	t.Helper()
	rows, ok := payload[key].([]any)
	if !ok || len(rows) != want {
		t.Fatalf("%s rows = %v, want %d", key, payload[key], want)
	}
	out := make([]map[string]any, len(rows))
	for i, row := range rows {
		out[i] = row.(map[string]any)
	}
	return out
}

func TestAnalyticsRangesAndSeries(t *testing.T) {
	c, _, h := analyticsFixture(t)
	for _, resource := range []struct {
		url, series string
		up, down    int
	}{
		{dashboardURL, "hourly_traffic", 65, 185}, {userURL + "1", "series", 60, 140}, {endpointURL + "1", "series", 45, 155},
	} {
		for _, period := range []struct {
			label                              string
			count, seconds, extraUp, extraDown int
		}{
			{"", 24, 3600, 0, 0}, {"24h", 24, 3600, 0, 0}, {"7d", 28, 21600, 100, 200}, {"30d", 30, 86400, 400, 600},
		} {
			t.Run(resource.url+"/"+period.label, func(t *testing.T) {
				path, label := resource.url, period.label
				if label != "" {
					path += "?range=" + label
				} else {
					label = "24h"
				}
				data := getAnalytics(t, c, path)
				checkFields(t, data, map[string]any{"range": label, "bucket_seconds": period.seconds})
				buckets := analyticsRows(t, data, resource.series, period.count)
				start := int64(buckets[0]["hour_ts"].(float64))
				type bytes struct{ up, down int }
				want := map[int64]bytes{}
				add := func(ts int64, up, down int) {
					key := start + (ts-start)/int64(period.seconds)*int64(period.seconds)
					b := want[key]
					b.up += up
					b.down += down
					want[key] = b
				}
				add(h-3600, 10, 50)
				add(h, resource.up-10, resource.down-50)
				if period.extraUp > 0 {
					add(h-2*86400, 100, 200)
				}
				if label == "30d" {
					add(h-10*86400, 300, 400)
				}
				var peakTS int64
				peak := 0
				for i, b := range buckets {
					ts := start + int64(i*period.seconds)
					traffic := want[ts]
					checkFields(t, b, map[string]any{"hour_ts": ts, "up_bytes": traffic.up, "down_bytes": traffic.down})
					if traffic.up+traffic.down > peak {
						peak, peakTS = traffic.up+traffic.down, ts
					}
				}
				up, down := resource.up+period.extraUp, resource.down+period.extraDown
				checkFields(t, data["summary"].(map[string]any), map[string]any{"period_up_bytes": up, "period_down_bytes": down,
					"period_total_bytes": up + down, "peak_bucket_bytes": peak, "peak_bucket_ts": peakTS})
				if resource.url == dashboardURL {
					hours := analyticsRows(t, data, "peak_hours", 24)
					for i, row := range hours {
						total := 0
						if i == time.Unix(h, 0).UTC().Hour() {
							total = 190 + period.extraUp + period.extraDown
						}
						if i == time.Unix(h-3600, 0).UTC().Hour() {
							total = 60
						}
						checkFields(t, row, map[string]any{"hour": i, "total_bytes": total, "avg_bytes": float64(total) / float64(period.count*period.seconds/86400)})
					}
				}
			})
		}
		for _, query := range []string{"?range=1d", "?range=", "?range=%zz", "?range=7d&range=24h"} {
			c.call("GET", resource.url+query, "", 400)
		}
	}
}

func TestAnalyticsDashboardRankings(t *testing.T) {
	c, d, _ := analyticsFixture(t)
	data := getAnalytics(t, c, dashboardURL)
	checkFields(t, data["summary"].(map[string]any), map[string]any{"total_users": 3, "active_users": 3, "total_nodes": 3, "online_nodes": 2,
		"paused_nodes": 0, "total_endpoints": 4, "period_active_users": 2, "period_active_endpoints": 2})
	users := analyticsRows(t, data, "top_users", 3)
	checkFields(t, users[0], map[string]any{"id": 1, "uid": "alpha", "username": "Alpha", "tier": "gold", "status": "active", "used_bytes": 500, "limit_bytes": 600,
		"period_up_bytes": 60, "period_down_bytes": 140, "period_bytes": 200, "share_percent": 80, "active_endpoints_count": 2, "top_endpoint_name": "direct", "top_endpoint_region": "JP"})
	checkFields(t, users[1], map[string]any{"id": 2, "share_percent": 20, "active_endpoints_count": 1})
	checkFields(t, users[2], map[string]any{"id": 3, "period_bytes": 0, "active_endpoints_count": 0})
	endpoints := analyticsRows(t, data, "hot_endpoints", 3)
	checkFields(t, endpoints[0], map[string]any{"id": 1, "name": "direct", "region": "JP", "protocol": "vless", "physical_node_code": "jp", "physical_node_name": "Tokyo",
		"relay_node_name": nil, "is_relay": false, "online": true, "up_bytes": 45, "down_bytes": 155, "total_bytes": 200, "share_percent": 80, "active_users": 2})
	checkFields(t, endpoints[1], map[string]any{"id": 2, "is_relay": true, "relay_node_name": "Hong Kong", "online": false, "active_users": 1, "total_bytes": 50})
	checkFields(t, endpoints[2], map[string]any{"id": 3, "total_bytes": 0, "share_percent": 0, "active_users": 0})
	nodes := analyticsRows(t, data, "hot_nodes", 3)
	checkFields(t, nodes[0], map[string]any{"id": 1, "code": "jp", "name": "Tokyo", "region": "JP", "cost_label": "monthly", "status": "active",
		"online": true, "used_percent": 80, "traffic_used_bytes": 800, "traffic_quota_bytes": 1000, "period_bytes": 200, "share_percent": 80, "active_users": 2, "endpoint_count": 3})
	checkFields(t, nodes[1], map[string]any{"id": 2, "period_bytes": 50, "active_users": 1, "endpoint_count": 1})
	checkFields(t, nodes[2], map[string]any{"id": 3, "online": false, "period_bytes": 0, "active_users": 0, "endpoint_count": 0})
	regions := analyticsRows(t, data, "region_breakdown", 2)
	checkFields(t, regions[0], map[string]any{"region": "JP", "total_bytes": 200, "share_percent": 80, "active_users": 2, "endpoint_count": 2})
	checkFields(t, regions[1], map[string]any{"region": "FR", "total_bytes": 50, "share_percent": 20, "active_users": 1, "endpoint_count": 1})
	protocols := analyticsRows(t, data, "protocol_breakdown", 2)
	checkFields(t, protocols[0], map[string]any{"protocol": "vless", "total_bytes": 200, "share_percent": 80, "endpoint_count": 2})
	checkFields(t, protocols[1], map[string]any{"protocol": "hysteria2", "total_bytes": 50, "share_percent": 20, "endpoint_count": 1})
	routes := analyticsRows(t, data, "route_breakdown", 2)
	checkFields(t, routes[0], map[string]any{"kind": "direct", "total_bytes": 200, "share_percent": 80, "endpoint_count": 2})
	checkFields(t, routes[1], map[string]any{"kind": "relay", "total_bytes": 50, "share_percent": 20, "endpoint_count": 1})
	alerts := analyticsRows(t, data, "node_alerts", 2)
	checkFields(t, alerts[0], map[string]any{"code": "hk", "name": "Hong Kong", "used_percent": 95, "status": "active"})

	analyticsExec(t, d, "UPDATE endpoints SET enabled=0 WHERE id=1")
	data = getAnalytics(t, c, dashboardURL)
	analyticsRows(t, data, "hot_endpoints", 2)
	checkFields(t, analyticsRows(t, data, "region_breakdown", 2)[0], map[string]any{"total_bytes": 200, "share_percent": 80})
	checkFields(t, analyticsRows(t, data, "hot_nodes", 3)[0], map[string]any{"period_bytes": 200})
}

func TestAnalyticsDrillDowns(t *testing.T) {
	c, d, h := analyticsFixture(t)
	user := getAnalytics(t, c, userURL+"1")
	checkFields(t, user["user"].(map[string]any), map[string]any{"id": 1, "uid": "alpha", "username": "Alpha", "tier": "gold", "status": "active",
		"upload_bytes": 200, "download_bytes": 300, "traffic_limit_bytes": 600, "expire_at": 0, "remark": "member"})
	now := time.Now().UTC()
	days := time.Date(now.Year(), now.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()
	nextDays := time.Date(now.Year(), now.Month()+2, 0, 0, 0, 0, 0, time.UTC).Day()
	// The fixture resets today. If next month is shorter, its boundary is clamped.
	days -= max(0, now.Day()-nextDays)
	checkFields(t, user["summary"].(map[string]any), map[string]any{"share_of_fleet_percent": 80, "active_endpoints_count": 2, "last_active_ts": h,
		"avg_daily_bytes": 200, "projected_cycle_bytes": 500 * days, "will_exceed_quota": true})
	eps := analyticsRows(t, user, "endpoints", 2)
	checkFields(t, eps[0], map[string]any{"id": 1, "up_bytes": 40, "down_bytes": 110, "total_bytes": 150, "share_percent": 75, "last_active_ts": h, "is_relay": false})
	checkFields(t, eps[1], map[string]any{"id": 2, "physical_node_name": "Paris", "relay_node_name": "Hong Kong", "is_relay": true, "share_percent": 25})
	nodes := analyticsRows(t, user, "nodes", 2)
	checkFields(t, nodes[0], map[string]any{"id": 1, "code": "jp", "name": "Tokyo", "region": "JP", "total_bytes": 150, "share_percent": 75})
	checkFields(t, nodes[1], map[string]any{"id": 2, "total_bytes": 50, "share_percent": 25})
	checkFields(t, analyticsRows(t, user, "regions", 2)[0], map[string]any{"region": "JP", "total_bytes": 150, "share_percent": 75})
	checkFields(t, analyticsRows(t, user, "protocols", 2)[1], map[string]any{"protocol": "hysteria2", "total_bytes": 50, "share_percent": 25})
	for _, limit := range []int{500 * days, 0} {
		analyticsExec(t, d, "UPDATE users SET traffic_limit_bytes=? WHERE id=1", limit)
		checkFields(t, getAnalytics(t, c, userURL+"1")["summary"].(map[string]any), map[string]any{"will_exceed_quota": false})
	}
	ep := getAnalytics(t, c, endpointURL+"1")
	checkFields(t, ep["endpoint"].(map[string]any), map[string]any{"id": 1, "physical_node_code": "jp", "physical_node_name": "Tokyo", "relay_node_name": nil,
		"is_relay": false, "rate_multiplier": 1, "online": true})
	checkFields(t, ep["summary"].(map[string]any), map[string]any{"active_users": 2, "share_of_fleet_percent": 80})
	users := analyticsRows(t, ep, "users", 2)
	checkFields(t, users[0], map[string]any{"id": 1, "uid": "alpha", "username": "Alpha", "tier": "gold", "up_bytes": 40, "down_bytes": 110,
		"total_bytes": 150, "share_percent": 75, "last_active_ts": h})
	checkFields(t, users[1], map[string]any{"id": 2, "up_bytes": 5, "down_bytes": 45, "total_bytes": 50, "share_percent": 25, "last_active_ts": h})
	cold := getAnalytics(t, c, endpointURL+"3")
	analyticsRows(t, cold, "users", 0)
	checkFields(t, cold["summary"].(map[string]any), map[string]any{"active_users": 0, "share_of_fleet_percent": 0, "peak_bucket_ts": 0, "peak_bucket_bytes": 0})
	idle := getAnalytics(t, c, userURL+"3")
	for _, key := range []string{"nodes", "regions", "protocols", "endpoints"} {
		analyticsRows(t, idle, key, 0)
	}
	checkFields(t, idle["summary"].(map[string]any), map[string]any{"active_endpoints_count": 0, "last_active_ts": 0})
	for _, path := range []string{userURL, endpointURL} {
		c.call("GET", path+"999999", "", 404)
		c.call("GET", path+"invalid", "", 404)
		c.call("GET", path+"999999?range=bad", "", 400)
	}
}

func TestAnalyticsRequiresAdmin(t *testing.T) {
	c, _, _ := setup(t)
	for _, path := range []string{dashboardURL, userURL + "1", endpointURL + "1"} {
		c.call("GET", path, "", 401)
	}
}

func TestAnalyticsTiesAndDistinctUsers(t *testing.T) {
	c, d, h := analyticsFixture(t)
	analyticsExec(t, d, "DELETE FROM traffic_hourly")
	analyticsExec(t, d, "UPDATE endpoints SET physical_node_id=1 WHERE id=2")
	analyticsExec(t, d, `INSERT INTO traffic_hourly VALUES(?,1,1,0,50),(?,2,1,25,25),(?,3,2,0,100),(?,1,3,0,50),(?,2,3,50,0)`, h, h, h, h, h)
	data := getAnalytics(t, c, dashboardURL)
	for i, id := range []int{2, 3, 1} {
		checkFields(t, analyticsRows(t, data, "top_users", 3)[i], map[string]any{"id": id, "period_bytes": 100})
	}
	for i, id := range []int{3, 1, 2} {
		checkFields(t, analyticsRows(t, data, "hot_endpoints", 3)[i], map[string]any{"id": id, "total_bytes": 100})
	}
	for i, id := range []int{1, 3, 2} {
		checkFields(t, analyticsRows(t, data, "hot_nodes", 3)[i], map[string]any{"id": id})
	}
	checkFields(t, analyticsRows(t, data, "region_breakdown", 1)[0], map[string]any{"region": "JP", "active_users": 3, "endpoint_count": 3, "total_bytes": 300})
	checkFields(t, analyticsRows(t, data, "hot_nodes", 3)[0], map[string]any{"active_users": 3})
	checkFields(t, analyticsRows(t, getAnalytics(t, c, userURL+"1"), "nodes", 1)[0], map[string]any{"share_percent": 100, "total_bytes": 100})
}

func TestEmptyFleetAnalytics(t *testing.T) {
	c, _, token := setup(t)
	login(c, token)
	data := getAnalytics(t, c, dashboardURL)
	for _, key := range []string{"top_users", "hot_endpoints", "hot_nodes", "protocol_breakdown", "region_breakdown", "node_alerts"} {
		analyticsRows(t, data, key, 0)
	}
	for i, route := range analyticsRows(t, data, "route_breakdown", 2) {
		checkFields(t, route, map[string]any{"kind": []string{"direct", "relay"}[i], "total_bytes": 0, "share_percent": 0, "endpoint_count": 0})
	}
	checkFields(t, data["summary"].(map[string]any), map[string]any{"period_total_bytes": 0, "period_active_users": 0, "period_active_endpoints": 0, "peak_bucket_ts": 0})
}
