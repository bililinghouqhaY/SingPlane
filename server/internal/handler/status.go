package handler

import (
	"database/sql"
	"net/http"
	"time"

	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func (a *API) adminStatus(_ http.ResponseWriter, r *http.Request) (any, error) {
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	endpoints, err := db.Rows(ctx, tx, `SELECT e.id,e.name,e.protocol,p.region,e.rate_multiplier,e.enabled,
		p.code AS physical_node_code,COALESCE(relay.code,'') AS relay_node_code,
		p.id AS physical,COALESCE(relay.id,0) AS relay
		FROM endpoints e JOIN nodes p ON p.id=e.physical_node_id
		LEFT JOIN nodes relay ON relay.id=e.relay_node_id
		WHERE e.enabled=1 AND p.status='active' AND (relay.id IS NULL OR relay.status='active')
		ORDER BY e.sort_order,e.id`)
	if err != nil {
		return nil, err
	}
	nodes, err := db.Rows(ctx, tx, `SELECT id,code,name,region,status,core_alive,last_seen_at,last_error,last_tcp_conns,last_udp_conns,probe_requested_at
		FROM nodes WHERE status='active' ORDER BY sort_order,id`)
	if err != nil {
		return nil, err
	}
	probes, err := service.NodeProbesMap(ctx, tx)
	if err != nil {
		return nil, err
	}

	cache := make(map[[2]int64]service.Uptime)
	addUptime := func(row db.Record, physical, relay int64) (service.Uptime, error) {
		key := [2]int64{physical, relay}
		up, ok := cache[key]
		if !ok {
			var err error
			up, err = service.EndpointUptime(ctx, tx, physical, relay, now)
			if err != nil {
				return up, err
			}
			cache[key] = up
		}
		row["online"] = up.Online
		row["uptime_60h"], row["uptime_30d"] = up.Uptime60h, up.Uptime30d
		row["bars_60h"], row["bars_30d"] = up.Bars60h, up.Bars30d
		return up, nil
	}

	var endpointsOnline, nodesOnline int
	var hours, days float64
	for _, ep := range endpoints {
		relay := ep["relay"].(int64)
		up, err := addUptime(ep, ep["physical"].(int64), relay)
		if err != nil {
			return nil, err
		}
		delete(ep, "physical")
		delete(ep, "relay")
		ep["is_relay"] = relay != 0
		if up.Online {
			endpointsOnline++
		}
		hours += up.Uptime60h
		days += up.Uptime30d
	}
	if len(endpoints) > 0 {
		hours /= float64(len(endpoints))
		days /= float64(len(endpoints))
	}
	for _, node := range nodes {
		id := node["id"].(int64)
		if p := probes[id]; p != nil {
			node["probes"] = p
		} else {
			node["probes"] = map[string]service.ProbeResult{}
		}
		up, err := addUptime(node, id, 0)
		if err != nil {
			return nil, err
		}
		if up.Online {
			nodesOnline++
		}
	}
	state := "degraded"
	switch {
	case len(endpoints) > 0 && len(nodes) > 0 && endpointsOnline == len(endpoints) && nodesOnline == len(nodes):
		state = "operational"
	case (len(endpoints) > 0 && endpointsOnline == 0) || (len(nodes) > 0 && nodesOnline == 0):
		state = "outage"
	}
	return db.Record{
		"generated_at": now, "endpoints": endpoints, "nodes": nodes,
		"status_summary": db.Record{
			"state": state, "online_count": endpointsOnline, "total_count": len(endpoints),
			"overall_uptime_60h": hours, "overall_uptime_30d": days,
			"nodes_online": nodesOnline, "nodes_total": len(nodes),
		},
	}, tx.Commit()
}
