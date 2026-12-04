package service

import (
	"context"
	"database/sql"
	"log"
	"math"
	"time"

	"singplane/server/internal/db"
)

const healthyNode = "status='active' AND last_seen_at>0 AND ?-last_seen_at<=120 AND core_alive=1 AND last_error=''"

func RecordNodeUptimeSample(ctx context.Context, d *sql.DB, now int64) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO node_uptime_buckets(node_id,bucket_ts,ok_checks,fail_checks)
 SELECT id, ?, healthy, 1-healthy FROM (SELECT id, (`+healthyNode+`) AS healthy FROM nodes WHERE status='active') WHERE true
 ON CONFLICT(node_id,bucket_ts) DO UPDATE SET ok_checks=ok_checks+excluded.ok_checks,fail_checks=fail_checks+excluded.fail_checks`, now-now%3600, now)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM node_uptime_buckets WHERE bucket_ts<?", now-95*86400); err != nil {
		return err
	}
	return tx.Commit()
}

func CollectUptime(ctx context.Context, d *sql.DB) {
	start := time.NewTimer(15 * time.Second)
	defer start.Stop()
	select {
	case <-ctx.Done():
		return
	case <-start.C:
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if err := RecordNodeUptimeSample(ctx, d, time.Now().Unix()); err != nil && ctx.Err() == nil {
			log.Printf("uptime sample: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

type UptimeBar struct {
	TS          int64   `json:"ts"`
	OK          int64   `json:"ok"`
	Fail        int64   `json:"fail"`
	Pct         float64 `json:"pct"`
	Status      string  `json:"status"`
	estimatedOK float64 // Fractional successes used to weight joint availability.
}
type Uptime struct {
	Online    bool        `json:"online"`
	Uptime60h float64     `json:"uptime_60h"`
	Uptime30d float64     `json:"uptime_30d"`
	Bars60h   []UptimeBar `json:"bars_60h"`
	Bars30d   []UptimeBar `json:"bars_30d"`
}

func uptimeWindow(start, step int64, size int) []UptimeBar {
	bars := make([]UptimeBar, size)
	for i := range bars {
		bars[i] = UptimeBar{TS: start + int64(i)*step, Status: "none"}
	}
	return bars
}

func summarizeBars(bars []UptimeBar, online bool) float64 {
	var ok float64
	var total int64
	for i := range bars {
		b := &bars[i]
		n := b.OK + b.Fail
		if n == 0 {
			continue
		}
		b.Pct = 100 * b.estimatedOK / float64(n)
		switch {
		case b.Pct >= 99.5:
			b.Status = "up"
		case b.Pct >= 95:
			b.Status = "minor"
		case b.Pct >= 80:
			b.Status = "degraded"
		default:
			b.Status = "down"
		}
		ok += b.estimatedOK
		total += n
	}
	if total > 0 {
		return 100 * float64(ok) / float64(total)
	}
	if online {
		return 100
	}
	return 0
}

func EndpointUptime(ctx context.Context, q db.Querier, physNodeID, relayNodeID, now int64) (Uptime, error) {
	hour := now - now%3600
	startHour, startDay := hour-59*3600, now-now%86400-29*86400
	u := Uptime{Bars60h: uptimeWindow(startHour, 3600, 60), Bars30d: uptimeWindow(startDay, 86400, 30)}
	required := 1
	if relayNodeID > 0 {
		required = 2
	}
	err := q.QueryRowContext(ctx, "SELECT count(*)=? FROM nodes WHERE id IN (?,?) AND "+healthyNode, required, physNodeID, relayNodeID, now).Scan(&u.Online)
	if err != nil {
		return u, err
	}
	rows, err := q.QueryContext(ctx, `SELECT bucket_ts,node_id,ok_checks,fail_checks FROM node_uptime_buckets WHERE node_id IN (?,?) AND bucket_ts BETWEEN ? AND ? ORDER BY bucket_ts`, physNodeID, relayNodeID, startDay, hour)
	if err != nil {
		return u, err
	}
	defer rows.Close()
	type pair struct{ physical, relay UptimeBar }
	buckets := map[int64]pair{}
	for rows.Next() {
		var ts, id int64
		var b UptimeBar
		if err = rows.Scan(&ts, &id, &b.OK, &b.Fail); err != nil {
			return u, err
		}
		p := buckets[ts]
		if id == physNodeID {
			p.physical = b
		} else {
			p.relay = b
		}
		buckets[ts] = p
	}
	if err = rows.Err(); err != nil {
		return u, err
	}
	for ts, p := range buckets {
		b := p.physical
		b.estimatedOK = float64(b.OK)
		if relayNodeID > 0 {
			relay := p.relay
			pn, rn := b.OK+b.Fail, relay.OK+relay.Fail
			switch {
			case pn == 0 || rn == 0:
				// One leg can prove failure on its own. Success needs evidence from both.
				b = UptimeBar{Fail: b.Fail + relay.Fail}
			default:
				n := min(pn, rn)
				availability := float64(b.OK) / float64(pn) * (float64(relay.OK) / float64(rn))
				b.estimatedOK = availability * float64(n)
				b.OK = int64(math.Round(b.estimatedOK))
				b.Fail = n - b.OK
			}
		}
		day := &u.Bars30d[(ts-startDay)/86400]
		day.estimatedOK += b.estimatedOK
		day.OK += b.OK
		day.Fail += b.Fail
		if ts >= startHour {
			h := &u.Bars60h[(ts-startHour)/3600]
			h.estimatedOK += b.estimatedOK
			h.OK += b.OK
			h.Fail += b.Fail
		}
	}
	u.Uptime60h = summarizeBars(u.Bars60h, u.Online)
	u.Uptime30d = summarizeBars(u.Bars30d, u.Online)
	return u, nil
}
