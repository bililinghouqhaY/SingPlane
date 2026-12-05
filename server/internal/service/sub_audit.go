package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"

	"singplane/server/internal/db"
)

var uaSecretPattern = regexp.MustCompile(`(?i)(/(?:sub|mrs)/[^\s?#]+|[?&]token=[^\s&]+)`)

const SubAuditSchemaSQL = `
CREATE TABLE IF NOT EXISTS subscription_access_logs (
 id INTEGER PRIMARY KEY,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('sub','mrs','legacy')),
 format TEXT NOT NULL DEFAULT 'mihomo',
 client_ip_hash TEXT NOT NULL, ip_masked TEXT NOT NULL, ip_prefix TEXT NOT NULL,
 user_agent TEXT NOT NULL DEFAULT '', client_family TEXT NOT NULL DEFAULT 'unknown',
 status_code INTEGER NOT NULL DEFAULT 200, anomaly_reason TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS idx_sub_access_user_time ON subscription_access_logs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sub_access_time ON subscription_access_logs(created_at);
INSERT OR IGNORE INTO system_settings(key,value) VALUES
 ('sub_audit_enabled','true'),('sub_leak_window_minutes','60'),
 ('sub_leak_ip_threshold','5'),('sub_leak_req_threshold','30');
`

func EnsureSubAuditSchema(ctx context.Context, exec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}) error {
	if _, err := exec.ExecContext(ctx, SubAuditSchemaSQL); err != nil {
		return err
	}
	_, err := exec.ExecContext(ctx, "INSERT OR IGNORE INTO system_settings(key,value) VALUES('_sub_audit_key',?)", db.Token())
	return err
}

func parseAuditIP(raw string) netip.Addr {
	addr, _ := netip.ParseAddr(strings.TrimSpace(raw))
	return addr.WithZone("").Unmap()
}

func ExtractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := parseAuditIP(host)
	if !peer.IsValid() {
		return "unknown"
	}
	if peer.String() == "127.0.0.1" || peer == netip.IPv6Loopback() {
		// The loopback reverse proxy overwrites X-Real-IP after verifying its upstream.
		if addr := parseAuditIP(r.Header.Get("X-Real-IP")); addr.IsValid() {
			return addr.String()
		}
	}
	return peer.String()
}

func MaskAndPrefixIP(rawIP string) (masked string, prefix string) {
	addr := parseAuditIP(rawIP)
	switch {
	case addr.Is4():
		ip := addr.As4()
		return fmt.Sprintf("%d.%d.%d.*", ip[0], ip[1], ip[2]), netip.PrefixFrom(addr, 24).Masked().String()
	case addr.Is6():
		ip := addr.As16()
		return fmt.Sprintf("%x:%x:%x::*", ip[:2], ip[2:4], ip[4:6]), netip.PrefixFrom(addr, 48).Masked().String()
	default:
		return "unknown", "unknown"
	}
}

func HashClientIP(secret, rawIP string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(rawIP))
	return hex.EncodeToString(mac.Sum(nil))
}

func ClassifyClientUA(ua string) string {
	ua = strings.ToLower(ua)
	for _, family := range []string{"mihomo", "clash", "sing-box", "shadowrocket", "v2rayn", "hiddify", "curl"} {
		if strings.Contains(ua, family) {
			return family
		}
	}
	if strings.Contains(ua, "mozilla/") || strings.Contains(ua, "applewebkit/") {
		return "browser"
	}
	return "other"
}

type SubAccessEvent struct {
	UserID                            int64
	Kind, Format, ClientIP, UserAgent string
	StatusCode                        int
}

func cleanAuditUA(ua string) string {
	var out strings.Builder
	count := 0
	for _, r := range ua {
		if unicode.IsControl(r) {
			continue
		}
		out.WriteRune(r)
		count++
		if count == 200 {
			break
		}
	}
	return out.String()
}

func RecordSubAccess(ctx context.Context, d *sql.DB, notifier *Notifier, ev SubAccessEvent) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var enabled, key string
	var window, ipThreshold, reqThreshold int
	err = tx.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key='sub_audit_enabled'`).Scan(&enabled)
	if err != nil || enabled != "true" {
		return err
	}
	err = tx.QueryRowContext(ctx, `SELECT
		(SELECT value FROM system_settings WHERE key='_sub_audit_key'),
		(SELECT value FROM system_settings WHERE key='sub_leak_window_minutes'),
		(SELECT value FROM system_settings WHERE key='sub_leak_ip_threshold'),
		(SELECT value FROM system_settings WHERE key='sub_leak_req_threshold')`).Scan(&key, &window, &ipThreshold, &reqThreshold)
	if err != nil {
		return err
	}
	if key == "" {
		return fmt.Errorf("missing subscription audit key")
	}
	ip := "unknown"
	if addr := parseAuditIP(ev.ClientIP); addr.IsValid() {
		ip = addr.String()
	}
	masked, prefix := MaskAndPrefixIP(ip)
	rawUA := uaSecretPattern.ReplaceAllString(ev.UserAgent, "[redacted]")
	if ip != "unknown" {
		rawUA = strings.ReplaceAll(rawUA, ev.ClientIP, masked)
		if ev.ClientIP != ip {
			rawUA = strings.ReplaceAll(rawUA, ip, masked)
		}
	}
	ua := cleanAuditUA(rawUA)
	family := ClassifyClientUA(ua)
	if ev.Format == "" {
		ev.Format = "mihomo"
	}
	if ev.StatusCode == 0 {
		ev.StatusCode = http.StatusOK
	}
	// Bound per-user audit write volume under leaked-link flooding so billing/sync cannot starve.
	var recentMinute int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM subscription_access_logs WHERE user_id=? AND created_at>=unixepoch()-60`, ev.UserID).Scan(&recentMinute); err != nil {
		return err
	}
	if recentMinute >= 60 {
		return tx.Commit()
	}
	var id, timestamp int64
	err = tx.QueryRowContext(ctx, `INSERT INTO subscription_access_logs
		(user_id,kind,format,client_ip_hash,ip_masked,ip_prefix,user_agent,client_family,status_code)
		VALUES(?,?,?,?,?,?,?,?,?) RETURNING id,created_at`, ev.UserID, ev.Kind, ev.Format,
		HashClientIP(key, ip), masked, prefix, ua, family, ev.StatusCode).Scan(&id, &timestamp)
	if err != nil {
		return err
	}
	var pulls, networks int
	err = tx.QueryRowContext(ctx, `SELECT count(*),count(DISTINCT ip_prefix) FROM subscription_access_logs
		WHERE user_id=? AND created_at>=?`, ev.UserID, timestamp-int64(window)*60).Scan(&pulls, &networks)
	if err != nil {
		return err
	}
	var reason string
	switch {
	case networks >= ipThreshold:
		reason = fmt.Sprintf("distinct_ips:%d/%dm", networks, window)
	case pulls >= reqThreshold:
		reason = fmt.Sprintf("high_freq:%d/%dm", pulls, window)
	default:
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, "UPDATE subscription_access_logs SET anomaly_reason=? WHERE id=?", reason, id); err != nil {
		return err
	}
	var alert Alert
	if notifier != nil {
		alert = Alert{Key: fmt.Sprintf("sub-leak:%d", ev.UserID),
			Message: fmt.Sprintf("订阅访问异常：用户 %d，%d 分钟内 %d 个网段、%d 次拉取，客户端 %s", ev.UserID, window, networks, pulls, family)}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if notifier != nil {
		notifier.Notify(alert)
	}
	return nil
}

func PruneSubAudit(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM subscription_access_logs WHERE created_at<?", now.Add(-30*24*time.Hour).Unix())
	if err != nil && strings.Contains(err.Error(), "no such table: subscription_access_logs") {
		return nil
	}
	return err
}

type SubAuditFilter struct {
	Hours       int
	UserID      int64
	Kind        string
	AnomalyOnly bool
}

type SubAuditSummary struct {
	TotalPulls       int64 `json:"total_pulls"`
	UniqueUsers      int64 `json:"unique_users"`
	UniqueIPPrefixes int64 `json:"unique_ip_prefixes"`
	AnomalyEvents    int64 `json:"anomaly_events"`
	SuspectedUsers   int64 `json:"suspected_users"`
}

type SubAuditUserRisk struct {
	UserID            int64  `json:"user_id"`
	UID               string `json:"uid"`
	Username          string `json:"username"`
	Tier              string `json:"tier"`
	PullsWindow       int64  `json:"pulls_window"`
	DistinctIPsWindow int64  `json:"distinct_ips_window"`
	DistinctUAsWindow int64  `json:"distinct_uas_window"`
	AnomalyCount      int64  `json:"anomaly_count"`
	LastPullAt        int64  `json:"last_pull_at"`
	LastClientFamily  string `json:"last_client_family"`
	LastIPMasked      string `json:"last_ip_masked"`
	RiskLevel         string `json:"risk_level"`
}

type SubAuditLogEntry struct {
	ID            int64  `json:"id"`
	UserID        int64  `json:"user_id"`
	UID           string `json:"uid"`
	Username      string `json:"username"`
	Kind          string `json:"kind"`
	Format        string `json:"format"`
	IPMasked      string `json:"ip_masked"`
	ClientFamily  string `json:"client_family"`
	UserAgent     string `json:"user_agent"`
	StatusCode    int    `json:"status_code"`
	AnomalyReason string `json:"anomaly_reason"`
	CreatedAt     int64  `json:"created_at"`
}

type SubAuditResult struct {
	Hours   int                `json:"hours"`
	Summary SubAuditSummary    `json:"summary"`
	Users   []SubAuditUserRisk `json:"users"`
	Logs    []SubAuditLogEntry `json:"logs"`
}

func QueryUserSubAudit(ctx context.Context, d *sql.DB, userID int64, hours int) (SubAuditResult, error) {
	if userID <= 0 {
		return SubAuditResult{}, fmt.Errorf("invalid user ID")
	}
	return QuerySubAudit(ctx, d, SubAuditFilter{UserID: userID, Hours: hours})
}

func QuerySubAudit(ctx context.Context, d *sql.DB, filter SubAuditFilter) (SubAuditResult, error) {
	if filter.Hours == 0 {
		filter.Hours = 24
	}
	result := SubAuditResult{Hours: filter.Hours, Users: []SubAuditUserRisk{}, Logs: []SubAuditLogEntry{}}
	if filter.Hours < 1 || filter.Hours > 720 || filter.UserID < 0 {
		return result, fmt.Errorf("invalid subscription audit filter")
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	source := " FROM subscription_access_logs l WHERE l.created_at>=?"
	args := []any{time.Now().Add(-time.Duration(filter.Hours) * time.Hour).Unix()}
	if filter.UserID > 0 {
		source += " AND l.user_id=?"
		args = append(args, filter.UserID)
	}
	if filter.Kind != "" {
		source += " AND l.kind=?"
		args = append(args, filter.Kind)
	}
	if filter.AnomalyOnly {
		source += " AND l.anomaly_reason<>''"
	}
	s := &result.Summary
	err = tx.QueryRowContext(ctx, `SELECT count(*),count(DISTINCT user_id),count(DISTINCT ip_prefix),
		count(*) FILTER (WHERE anomaly_reason<>''),count(DISTINCT user_id) FILTER (WHERE anomaly_reason<>'')`+source, args...).
		Scan(&s.TotalPulls, &s.UniqueUsers, &s.UniqueIPPrefixes, &s.AnomalyEvents, &s.SuspectedUsers)
	if err != nil {
		return result, err
	}
	// Resolve ties within the same second by insertion order before grouping.
	rows, err := tx.QueryContext(ctx, `WITH ranked AS (SELECT l.*,row_number() OVER
		(PARTITION BY user_id ORDER BY created_at DESC,id DESC) AS recency`+source+`)
		SELECT u.id,u.uid,u.username,u.tier,count(*),count(DISTINCT ip_prefix),count(DISTINCT user_agent),
		count(*) FILTER (WHERE anomaly_reason<>'') AS anomalies,max(r.created_at),
		max(client_family) FILTER (WHERE recency=1),max(ip_masked) FILTER (WHERE recency=1)
		FROM ranked r JOIN users u ON u.id=r.user_id GROUP BY r.user_id
		ORDER BY anomalies DESC,max(r.created_at) DESC,u.id`, args...)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		u := SubAuditUserRisk{RiskLevel: "normal"}
		if err := rows.Scan(&u.UserID, &u.UID, &u.Username, &u.Tier, &u.PullsWindow, &u.DistinctIPsWindow,
			&u.DistinctUAsWindow, &u.AnomalyCount, &u.LastPullAt, &u.LastClientFamily, &u.LastIPMasked); err != nil {
			return result, err
		}
		switch {
		case u.AnomalyCount >= 2:
			u.RiskLevel = "high"
		case u.AnomalyCount == 1:
			u.RiskLevel = "watch"
		}
		result.Users = append(result.Users, u)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	logs, err := tx.QueryContext(ctx, `WITH recent AS (SELECT l.*`+source+` ORDER BY l.created_at DESC,l.id DESC LIMIT 200)
		SELECT r.id,r.user_id,u.uid,u.username,r.kind,r.format,r.ip_masked,r.client_family,r.user_agent,r.status_code,r.anomaly_reason,r.created_at
		FROM recent r JOIN users u ON u.id=r.user_id ORDER BY r.created_at DESC,r.id DESC`, args...)
	if err != nil {
		return result, err
	}
	defer logs.Close()
	for logs.Next() {
		var l SubAuditLogEntry
		if err := logs.Scan(&l.ID, &l.UserID, &l.UID, &l.Username, &l.Kind, &l.Format, &l.IPMasked, &l.ClientFamily, &l.UserAgent,
			&l.StatusCode, &l.AnomalyReason, &l.CreatedAt); err != nil {
			return result, err
		}
		result.Logs = append(result.Logs, l)
	}
	return result, logs.Err()
}
