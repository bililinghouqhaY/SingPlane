package service

import (
	"context"
	"database/sql"
	"log"
	"time"
)

func Maintenance(ctx context.Context, d *sql.DB, now time.Time) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = maintain(ctx, tx, now); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	// A failed snapshot must not roll back quota resets or expirations.
	backupTx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer backupTx.Rollback()
	if err = scheduledBackup(ctx, backupTx, now); err != nil {
		return err
	}
	return backupTx.Commit()
}

// Compare the last completed sweep with each row's most recent UTC reset date.
// Days 29–31 clamp to the last calendar day in shorter months.
func maintain(ctx context.Context, tx *sql.Tx, now time.Time) error {
	var previous int64
	if err := tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='_last_maintenance'").Scan(&previous); err != nil {
		return err
	}
	if previous > now.Unix() {
		return nil
	}
	if !time.Unix(previous, 0).UTC().Truncate(24 * time.Hour).Equal(now.UTC().Truncate(24 * time.Hour)) {
		for _, r := range []struct{ table, day, assign string }{
			{"users", "reset_day", "upload_bytes=0, download_bytes=0, alert_80_sent=0, alert_100_sent=0, status=CASE status WHEN 'exceeded' THEN 'active' ELSE status END"},
			{"nodes", "CASE WHEN traffic_reset_day>0 THEN traffic_reset_day ELSE billing_reset_day END", "traffic_used_bytes=0, alert_80_sent=0, alert_98_sent=0, status=CASE status WHEN 'paused_quota' THEN 'active' ELSE status END"},
		} {
			for i := 0; i < 2; i++ {
				month := time.Date(now.UTC().Year(), now.UTC().Month()-time.Month(i), 1, 0, 0, 0, 0, time.UTC)
				lastDay := month.AddDate(0, 1, -1).Day()
				boundary := "(? + (min(" + r.day + ",?)-1)*86400)"
				stmt := "UPDATE " + r.table + " SET " + r.assign + " WHERE " + boundary + " > max(?,created_at) AND " + boundary + " <= ?"
				if _, err := tx.ExecContext(ctx, stmt, month.Unix(), lastDay, previous, month.Unix(), lastDay, now.Unix()); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM traffic_hourly WHERE hour_ts<?", now.Add(-90*24*time.Hour).Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM agent_reports WHERE received_at<?", now.AddDate(0, 0, -7).Unix()); err != nil {
			return err
		}
		if err := PruneSubAudit(ctx, tx, now); err != nil {
			return err
		}
		if err := PruneSecurityDefense(ctx, tx, now); err != nil {
			return err
		}
		if err := PruneActiveSessions(ctx, tx, now); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET status='expired', updated_at=? WHERE expire_at>0 AND expire_at<=? AND status IN ('active','exceeded')", now.Unix(), now.Unix()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE system_settings SET value=? WHERE key='_last_maintenance'", now.Unix())
	return err
}
func Schedule(ctx context.Context, d *sql.DB) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if err := Maintenance(ctx, d, time.Now()); err != nil && ctx.Err() == nil {
			log.Printf("billing maintenance: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
