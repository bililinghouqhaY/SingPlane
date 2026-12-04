package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"singplane/server/internal/db"
	"time"
)

type Traffic struct {
	UID       string `json:"uid"`
	TagSuffix string `json:"tag_suffix"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
}
type Report struct {
	ID             string `json:"report_id"`
	LookupReportID string `json:"lookup_report_id,omitempty"`
	Version        string `json:"agent_version"`
	Hash           string `json:"current_config_hash"`
	Error          string `json:"last_error"`
	Stats          struct {
		Memory      int64  `json:"mem_rss_kb"`
		Alive       bool   `json:"core_alive"`
		CoreVersion string `json:"core_version,omitempty"`
		Arch        string `json:"arch,omitempty"`
	} `json:"sys_stats"`
	Traffic []Traffic `json:"traffic"`
}
type Reply struct {
	ReportAcknowledged *bool       `json:"report_acknowledged,omitempty"`
	OK                 bool        `json:"ok"`
	Time               int64       `json:"server_time"`
	NeedSync           bool        `json:"need_sync"`
	Hash               string      `json:"config_hash"`
	State              *State      `json:"desired_state,omitempty"`
	CoreUpdate         *CoreUpdate `json:"core_update,omitempty"`
}
type Alert struct{ Key, Message string }

var ErrReport = errors.New("invalid traffic report")
var ErrNodeToken = errors.New("invalid node token")

type Billing struct {
	DB       *sql.DB
	Notifier *Notifier
}

func NodeID(ctx context.Context, q db.Querier, token string) (int64, error) {
	var node int64
	err := q.QueryRowContext(ctx, "SELECT id FROM nodes WHERE node_token=?", token).Scan(&node)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNodeToken
	}
	return node, err
}

func (b Billing) Sync(ctx context.Context, token string, r Report, now time.Time) (Reply, error) {
	var reply Reply
	tx, err := b.DB.BeginTx(ctx, nil)
	if err != nil {
		return reply, err
	}
	defer tx.Rollback()
	node, err := NodeID(ctx, tx, token)
	if err != nil {
		return reply, err
	}
	if r.ID == "" || len(r.ID) > 256 || len(r.LookupReportID) > 256 || r.Stats.Memory < 0 || len(r.Traffic) > 2000 {
		return reply, ErrReport
	}
	if err = maintain(ctx, tx, now); err != nil {
		return reply, err
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO agent_reports VALUES(?,?,?) ON CONFLICT(report_id) DO NOTHING", r.ID, node, now.Unix())
	if err != nil {
		return reply, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return reply, err
	}
	alerts := []Alert{}
	if n == 0 {
		var owner int64
		if err = tx.QueryRowContext(ctx, "SELECT node_id FROM agent_reports WHERE report_id=?", r.ID).Scan(&owner); err != nil {
			return reply, err
		}
		if owner != node {
			return reply, ErrReport
		}
	} else {
		// Resolve assignments before debiting any rows. A quota crossed within
		// this batch must not change which of its other rows are billable.
		charges := make([]trafficCharge, 0, len(r.Traffic))
		for _, t := range r.Traffic {
			c, ok, err := assignedCharge(ctx, tx, node, t, now.Unix())
			if err != nil {
				return reply, err
			}
			if ok {
				charges = append(charges, c)
			}
		}
		for _, c := range charges {
			if err = c.apply(ctx, tx, node, now, &alerts); err != nil {
				return reply, err
			}
		}
	}
	var arch, desiredVersion, status string
	err = tx.QueryRowContext(ctx, `UPDATE nodes SET current_config_hash=?,agent_version=?,last_seen_at=?,last_error=?,last_mem_rss_kb=?,core_alive=?,
		core_version=coalesce(nullif(?,''), core_version),
		arch=CASE WHEN ? IN ('amd64','arm64') THEN ? ELSE arch END
		WHERE id=? RETURNING arch,desired_core_version,status`,
		r.Hash, r.Version, now.Unix(), r.Error, r.Stats.Memory, r.Stats.Alive,
		r.Stats.CoreVersion, r.Stats.Arch, r.Stats.Arch, node).Scan(&arch, &desiredVersion, &status)
	if err != nil {
		return reply, err
	}
	state, hash, err := Config(ctx, tx, node, now.Unix())
	if err != nil {
		return reply, err
	}
	reply = Reply{OK: true, Time: now.Unix(), Hash: hash, NeedSync: r.Hash != hash}
	if r.LookupReportID != "" {
		var acknowledged bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM agent_reports WHERE node_id=? AND report_id=?)", node, r.LookupReportID).Scan(&acknowledged); err != nil {
			return Reply{}, err
		}
		reply.ReportAcknowledged = &acknowledged
	}
	if reply.NeedSync {
		reply.State = &state
	}
	if r.Stats.CoreVersion != "" && status != "disabled" {
		reply.CoreUpdate, err = coreUpdateFor(ctx, tx, r.Stats.CoreVersion, desiredVersion, arch)
		if err != nil {
			return Reply{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return Reply{}, err
	}
	if b.Notifier != nil {
		for _, a := range alerts {
			b.Notifier.Notify(a)
		}
	}
	return reply, nil
}

func scaled(v int64, factor float64) (int64, error) {
	f := math.Round(float64(v) * factor)
	if f < 0 || f >= float64(math.MaxInt64) {
		return 0, ErrReport
	}
	return int64(f), nil
}

type trafficCharge struct {
	Traffic
	endpoint, user int64
	rate           float64
	relay          sql.NullInt64
}

func assignedCharge(ctx context.Context, tx *sql.Tx, node int64, t Traffic, now int64) (trafficCharge, bool, error) {
	c := trafficCharge{Traffic: t}
	if t.Up == 0 && t.Down == 0 {
		return c, false, nil
	}
	if t.Up < 0 || t.Down < 0 || t.Down > math.MaxInt64-t.Up || t.UID == "" || t.TagSuffix == "" {
		return c, false, ErrReport
	}
	err := tx.QueryRowContext(ctx, `SELECT e.id,e.rate_multiplier,e.relay_node_id,u.id FROM endpoints e
	JOIN nodes p ON p.id=e.physical_node_id LEFT JOIN nodes r ON r.id=e.relay_node_id JOIN users u ON u.uid=?
	WHERE e.physical_node_id=? AND e.tag_suffix=? AND u.status='active' AND (u.expire_at=0 OR u.expire_at>?)
	AND e.enabled=1 AND p.status='active' AND (e.relay_node_id IS NULL OR r.status='active')
	AND CASE u.tier WHEN 'normal' THEN e.allow_normal WHEN 'silver' THEN e.allow_silver WHEN 'gold' THEN e.allow_gold END=1`,
		t.UID, node, t.TagSuffix, now).Scan(&c.endpoint, &c.rate, &c.relay, &c.user)
	if errors.Is(err, sql.ErrNoRows) {
		log.Printf("warning: skipping unauthorized traffic on node %d (uid=%.80q tag=%.80q)", node, t.UID, t.TagSuffix)
		return c, false, nil
	}
	return c, err == nil, err
}
func (t trafficCharge) apply(ctx context.Context, tx *sql.Tx, node int64, now time.Time, alerts *[]Alert) error {
	up, err := scaled(t.Up, t.rate)
	if err != nil {
		return err
	}
	down, err := scaled(t.Down, t.rate)
	if err != nil {
		return err
	}
	var used, limit int64
	var sent80, sent100 bool
	err = tx.QueryRowContext(ctx, `UPDATE users SET upload_bytes=upload_bytes+?,download_bytes=download_bytes+?,updated_at=? WHERE id=?
 RETURNING upload_bytes+download_bytes,traffic_limit_bytes,alert_80_sent,alert_100_sent`, up, down, now.Unix(), t.user).Scan(&used, &limit, &sent80, &sent100)
	if err != nil {
		return err
	}
	if limit > 0 {
		pct := 100 * float64(used) / float64(limit)
		if pct >= 80 && !sent80 {
			*alerts = append(*alerts, Alert{"user80/" + t.UID, fmt.Sprintf("User %s reached 80%% of their quota", t.UID)})
		}
		if pct >= 100 && !sent100 {
			*alerts = append(*alerts, Alert{"user100/" + t.UID, fmt.Sprintf("User %s reached their quota", t.UID)})
		}
		if pct >= 80 {
			_, err = tx.ExecContext(ctx, `UPDATE users SET alert_80_sent=1,alert_100_sent=max(alert_100_sent,?),status=CASE WHEN ? AND status='active' THEN 'exceeded' ELSE status END WHERE id=?`, pct >= 100, pct >= 100, t.user)
			if err != nil {
				return err
			}
		}
	}
	if err = creditNode(ctx, tx, node, t.Up+t.Down, alerts); err != nil {
		return err
	}
	if t.relay.Valid {
		if err = creditNode(ctx, tx, t.relay.Int64, t.Up+t.Down, alerts); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO traffic_hourly VALUES(?,?,?,?,?) ON CONFLICT(hour_ts,user_id,endpoint_id) DO UPDATE SET up_bytes=up_bytes+excluded.up_bytes,down_bytes=down_bytes+excluded.down_bytes`, now.Truncate(time.Hour).Unix(), t.user, t.endpoint, t.Up, t.Down)
	return err
}
func creditNode(ctx context.Context, tx *sql.Tx, node, raw int64, alerts *[]Alert) error {
	var factor, threshold float64
	var code string
	var limit, used int64
	var sent80, sentPause bool
	err := tx.QueryRowContext(ctx, `SELECT code,traffic_quota_bytes,overhead_factor,auto_pause_percent,alert_80_sent,alert_98_sent FROM nodes WHERE id=?`, node).Scan(&code, &limit, &factor, &threshold, &sent80, &sentPause)
	if err != nil {
		return err
	}
	delta, err := scaled(raw, factor)
	if err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, `UPDATE nodes SET traffic_used_bytes=traffic_used_bytes+? WHERE id=? RETURNING traffic_used_bytes`, delta, node).Scan(&used); err != nil {
		return err
	}
	if limit == 0 {
		return nil
	}
	pct := 100 * float64(used) / float64(limit)
	if pct >= 80 && !sent80 {
		*alerts = append(*alerts, Alert{"node80/" + code, fmt.Sprintf("Node %s reached 80%% of its quota", code)})
	}
	if pct >= threshold && !sentPause {
		*alerts = append(*alerts, Alert{"pause/" + code, fmt.Sprintf("Node %s reached its %.1f%% pause threshold", code, threshold)})
	}
	_, err = tx.ExecContext(ctx, `UPDATE nodes SET alert_80_sent=max(alert_80_sent,?),alert_98_sent=max(alert_98_sent,?),status=CASE WHEN ? AND status='active' THEN 'paused_quota' ELSE status END WHERE id=?`, pct >= 80, pct >= threshold, pct >= threshold, node)
	return err
}
