package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const ActiveClientsSchemaSQL = `
CREATE TABLE IF NOT EXISTS user_active_sessions (
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
 tag_suffix TEXT NOT NULL DEFAULT 'direct',
 ip_prefix TEXT NOT NULL,
 ip_masked TEXT NOT NULL,
 ip_hash TEXT NOT NULL DEFAULT '',
 conn_count INTEGER NOT NULL DEFAULT 1 CHECK(conn_count>=1),
 last_seen_at INTEGER NOT NULL,
 PRIMARY KEY (user_id, node_id, tag_suffix, ip_prefix)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_active_sessions_seen ON user_active_sessions(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_active_sessions_user ON user_active_sessions(user_id, last_seen_at DESC);
`

func EnsureActiveClientsSchema(ctx context.Context, d *sql.DB) error {
	_, err := d.ExecContext(ctx, ActiveClientsSchemaSQL)
	return err
}

type ActiveClientObservation struct {
	UID       string `json:"uid"`
	TagSuffix string `json:"tag_suffix"`
	IPPrefix  string `json:"ip_prefix"`
	IPMasked  string `json:"ip_masked"`
	IPHash    string `json:"ip_hash"`
	ConnCount int64  `json:"conn_count"`
	SeenAt    int64  `json:"seen_at"`
}

const maxActiveClients = 512

type BoundedActiveClients []ActiveClientObservation

func (b *BoundedActiveClients) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		*b = nil
		return nil
	}
	if tok != json.Delim('[') {
		return errors.New("active_clients must be a JSON array")
	}
	out := make(BoundedActiveClients, 0)
	for dec.More() {
		if len(out) == maxActiveClients {
			return errors.New("active_clients exceeds 512 items")
		}
		var item ActiveClientObservation
		if err := dec.Decode(&item); err != nil {
			return err
		}
		out = append(out, item)
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	*b = out
	return nil
}

func activeClientNetwork(raw string) (prefix, masked string, valid bool) {
	if raw == "unknown" {
		return raw, raw, true
	}
	if len(raw) > 64 {
		return "", "", false
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", "", false
	}
	addr, bits := p.Addr(), p.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return "", "", false
		}
		addr, bits = addr.Unmap(), bits-96
	}
	// Rebuild the display value from the network. A node can supply a host,
	// a host-length prefix, or arbitrary text in its ip_masked field.
	minimumBits, displayBits := 16, 48
	if addr.Is4() {
		minimumBits, displayBits = 8, 24
	}
	if bits < minimumBits {
		return "", "", false
	}
	bits = min(bits, displayBits)
	p = netip.PrefixFrom(addr, bits).Masked()
	prefix = p.String()
	if bits < displayBits {
		return prefix, prefix, true
	}
	masked, _ = MaskAndPrefixIP(p.Addr().String())
	return prefix, masked, true
}

var nonPublicClientPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), // Clash / sing-box FakeIP & benchmark range
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// isPublicClientPrefix reports whether a stored ip_prefix represents a public
// end-user network rather than an internal relay/forwarding tunnel (RFC1918,
// CGNAT, FakeIP, ULA, link-local, or loopback).
func isPublicClientPrefix(raw string) bool {
	if raw == "" || raw == "unknown" {
		return false
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return false
	}
	addr := p.Addr().Unmap()
	if !addr.IsValid() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	norm := netip.PrefixFrom(addr, p.Bits()).Masked()
	for _, blocked := range nonPublicClientPrefixes {
		if norm.Overlaps(blocked) {
			return false
		}
	}
	return true
}

func activeSetting(ctx context.Context, tx *sql.Tx, key string, fallback int64) (int64, error) {
	var raw string
	err := tx.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key=?", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return fallback, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return fallback, nil
	}
	return n, nil
}

func activeLimits(ctx context.Context, tx *sql.Tx) (window, limit int64, err error) {
	window, err = activeSetting(ctx, tx, "active_ip_window_minutes", 10)
	if err != nil {
		return
	}
	limit, err = activeSetting(ctx, tx, "active_ip_limit", 4)
	return min(max(window, 1), 120), min(max(limit, 2), 50), err
}

func SaveActiveClients(ctx context.Context, tx *sql.Tx, nodeID int64, obs []ActiveClientObservation, now int64) ([]Alert, error) {
	if len(obs) > maxActiveClients {
		return nil, ErrReport
	}
	window, limit, err := activeLimits(ctx, tx)
	if err != nil {
		return nil, err
	}
	oldest := now - max(window, 60)*60
	batch := make([]ActiveClientObservation, 0, len(obs))
	for _, o := range obs {
		prefix, masked, ok := activeClientNetwork(o.IPPrefix)
		if !ok || o.SeenAt < oldest || o.TagSuffix == "" || o.UID == "" ||
			!utf8.ValidString(o.UID) || !utf8.ValidString(o.TagSuffix) || utf8.RuneCountInString(o.TagSuffix) > 64 ||
			strings.IndexFunc(o.TagSuffix, unicode.IsControl) >= 0 {
			continue
		}
		if len(o.IPHash) > 64 {
			o.IPHash = ""
		} else if _, err := hex.DecodeString(o.IPHash); err != nil {
			o.IPHash = ""
		}
		o.IPPrefix, o.IPMasked = prefix, masked
		o.IPHash = strings.ToLower(o.IPHash)
		o.SeenAt = min(o.SeenAt, now)
		o.ConnCount = min(max(o.ConnCount, 1), 100000)
		batch = append(batch, o)
	}
	encoded, err := json.Marshal(batch)
	if err != nil {
		return nil, err
	}
	// Resolve all assignments and upsert their newest samples in the sync transaction.
	rows, err := tx.QueryContext(ctx, `WITH eligible AS (
		SELECT e.physical_node_id,e.tag_suffix,e.allow_normal,e.allow_silver,e.allow_gold`+activeEndpoints+` AND p.id=?2)
		INSERT INTO user_active_sessions(user_id,node_id,tag_suffix,ip_prefix,ip_masked,ip_hash,conn_count,last_seen_at)
		SELECT u.id,e.physical_node_id,e.tag_suffix,o.value->>'ip_prefix',o.value->>'ip_masked',
			o.value->>'ip_hash',o.value->>'conn_count',o.value->>'seen_at'
		FROM json_each(?1) o JOIN eligible e ON e.tag_suffix=o.value->>'tag_suffix'
		JOIN users u ON u.uid=o.value->>'uid'
		WHERE u.status='active' AND (u.expire_at=0 OR u.expire_at>?3)
		AND CASE u.tier WHEN 'normal' THEN e.allow_normal WHEN 'silver' THEN e.allow_silver WHEN 'gold' THEN e.allow_gold END=1
		ON CONFLICT(user_id,node_id,tag_suffix,ip_prefix) DO UPDATE SET
			ip_masked=excluded.ip_masked,ip_hash=excluded.ip_hash,conn_count=excluded.conn_count,last_seen_at=excluded.last_seen_at
		WHERE excluded.last_seen_at > user_active_sessions.last_seen_at
		RETURNING user_id,ip_masked`, string(encoded), nodeID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	affected := make(map[int64]bool)
	for rows.Next() {
		var id int64
		var masked string
		if err := rows.Scan(&id, &masked); err != nil {
			return nil, err
		}
		if masked != "unknown" && masked != "" {
			affected[id] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_active_sessions WHERE rowid IN (
		SELECT rowid FROM user_active_sessions WHERE node_id=? ORDER BY last_seen_at DESC,rowid DESC LIMIT -1 OFFSET 2048)`, nodeID); err != nil {
		return nil, err
	}
	var alerts []Alert
	cutoff := now - window*60
	for id := range affected {
		srows, err := tx.QueryContext(ctx, `SELECT s.ip_prefix, s.node_id
			FROM user_active_sessions s
			WHERE s.user_id=? AND s.last_seen_at>=? AND s.ip_masked NOT IN ('','unknown')
			  AND NOT EXISTS (
			    SELECT 1 FROM endpoints e
			    WHERE e.physical_node_id=s.node_id AND e.tag_suffix=s.tag_suffix AND e.relay_node_id IS NOT NULL
			  )`, id, cutoff)
		if err != nil {
			return nil, err
		}
		pubPrefixes := make(map[string]struct{})
		pubNodes := make(map[int64]struct{})
		for srows.Next() {
			var pfx string
			var nid int64
			if err := srows.Scan(&pfx, &nid); err != nil {
				srows.Close()
				return nil, err
			}
			if isPublicClientPrefix(pfx) {
				pubPrefixes[pfx] = struct{}{}
				pubNodes[nid] = struct{}{}
			}
		}
		if err := srows.Err(); err != nil {
			srows.Close()
			return nil, err
		}
		srows.Close()
		prefixes, nodes := int64(len(pubPrefixes)), int64(len(pubNodes))
		if prefixes < limit {
			continue
		}
		message := fmt.Sprintf("疑似账号共享：用户 #%d，近 %d 分钟在 %d 个公网网段活跃（涉及 %d 个节点）", id, window, prefixes, nodes)
		inserted, err := recordActiveEvent(ctx, tx, SecCatConcurrentSharing, id, message, now, cutoff, now+1)
		if err != nil {
			return nil, err
		}
		if inserted {
			alerts = append(alerts, Alert{Key: fmt.Sprintf("active-ip-share:%d", id), Message: message})
		}
	}
	return alerts, nil
}

// Reports can arrive repeatedly within the same alert window.
// Decouple alert eligibility from the global unauthenticated flood-cap trigger
// so edge floods cannot silently suppress sharing or traffic-spike alerts.
func recordActiveEvent(ctx context.Context, tx *sql.Tx, category string, id int64, message string, now, since, until int64) (bool, error) {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM security_events WHERE category=?1 AND user_id=?2 AND created_at>=?3 AND created_at<?4)`,
		category, id, since, until).Scan(&exists); err != nil {
		return false, err
	}
	if exists != 0 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO security_events(category,severity,user_id,detail,created_at) VALUES(?1,'warn',?2,?3,?4)`,
		category, id, message, now); err != nil {
		return false, err
	}
	return true, nil
}

func CheckHourlyTrafficSpike(ctx context.Context, tx *sql.Tx, userID int64, now time.Time) (*Alert, error) {
	threshold, err := activeSetting(ctx, tx, "hourly_traffic_spike_gb", 30)
	if err != nil || threshold == 0 {
		return nil, err
	}
	if threshold < 0 {
		threshold = 30
	}
	hourTS := now.Truncate(time.Hour).Unix()
	var gib int64
	// Sum whole GiB and remainders separately so multiple valid int64 counters
	// can exceed MaxInt64 bytes without overflowing the SQLite aggregation.
	const bytesPerGiB = 1 << 30
	err = tx.QueryRowContext(ctx, `SELECT coalesce(sum(up_bytes/?1 + down_bytes/?1)
		+ sum(up_bytes%?1 + down_bytes%?1)/?1,0) FROM traffic_hourly WHERE hour_ts=?2 AND user_id=?3`,
		bytesPerGiB, hourTS, userID).Scan(&gib)
	if err != nil || gib < threshold {
		return nil, err
	}
	message := fmt.Sprintf("小时流量突增：用户 #%d，本小时已消耗 %d GiB（阈值 %d GiB）", userID, gib, threshold)
	if inserted, err := recordActiveEvent(ctx, tx, SecCatTrafficSpike, userID, message, now.Unix(), hourTS, hourTS+3600); err != nil || !inserted {
		return nil, err
	}
	return &Alert{Key: fmt.Sprintf("traffic-spike:%d:%d", userID, hourTS), Message: message}, nil
}

func PruneActiveSessions(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM user_active_sessions WHERE last_seen_at < ?", now.Add(-24*time.Hour).Unix())
	if err != nil && strings.Contains(err.Error(), "no such table: user_active_sessions") {
		return nil
	}
	return err
}

type ActiveDeviceSession struct {
	NodeCode   string `json:"node_code"`
	NodeName   string `json:"node_name"`
	TagSuffix  string `json:"tag_suffix"`
	IPMasked   string `json:"ip_masked"`
	IPPrefix   string `json:"ip_prefix"`
	ConnCount  int64  `json:"conn_count"`
	LastSeenAt int64  `json:"last_seen_at"`
}

type ActiveDeviceUser struct {
	UserID         int64                 `json:"user_id"`
	UID            string                `json:"uid"`
	Username       string                `json:"username"`
	Tier           string                `json:"tier"`
	ActivePrefixes int64                 `json:"active_prefixes"`
	ActiveNodes    int64                 `json:"active_nodes"`
	TotalConns     int64                 `json:"total_conns"`
	LastSeenAt     int64                 `json:"last_seen_at"`
	Exceeded       bool                  `json:"exceeded"`
	Sessions       []ActiveDeviceSession `json:"sessions"`
}

type ActiveDevicesResult struct {
	WindowMinutes int64 `json:"window_minutes"`
	IPLimit       int64 `json:"ip_limit"`
	GeneratedAt   int64 `json:"generated_at"`
	Summary       struct {
		ActiveUsers   int64 `json:"active_users"`
		TotalPrefixes int64 `json:"total_prefixes"`
		FlaggedUsers  int64 `json:"flagged_users"`
	} `json:"summary"`
	Users []ActiveDeviceUser `json:"users"`
}

func QueryActiveDevices(ctx context.Context, d *sql.DB, now int64) (ActiveDevicesResult, error) {
	result := ActiveDevicesResult{GeneratedAt: now, Users: []ActiveDeviceUser{}}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	result.WindowMinutes, result.IPLimit, err = activeLimits(ctx, tx)
	if err != nil {
		return result, err
	}
	rows, err := tx.QueryContext(ctx, `WITH active AS (
			SELECT s.*, EXISTS (
				SELECT 1 FROM endpoints e
				WHERE e.physical_node_id=s.node_id AND e.tag_suffix=s.tag_suffix AND e.relay_node_id IS NOT NULL
			) AS is_relay
			FROM user_active_sessions s WHERE s.last_seen_at>=?
		), totals AS (
			SELECT user_id,count(DISTINCT node_id) nodes,
			sum(conn_count) conns,max(last_seen_at) last_seen FROM active GROUP BY user_id
		)
		SELECT u.id,u.uid,u.username,u.tier,t.nodes,t.conns,t.last_seen,
			n.code,n.name,s.tag_suffix,s.ip_masked,s.ip_prefix,s.conn_count,s.last_seen_at,s.is_relay
		FROM totals t JOIN users u ON u.id=t.user_id JOIN active s ON s.user_id=u.id
		JOIN nodes n ON n.id=s.node_id
		ORDER BY t.last_seen DESC,u.id,s.last_seen_at DESC,s.node_id,s.tag_suffix,s.ip_prefix`,
		now-result.WindowMinutes*60)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	userPrefixSets := make(map[int64]map[string]struct{})
	for rows.Next() {
		var u ActiveDeviceUser
		var s ActiveDeviceSession
		var isRelay int
		if err := rows.Scan(&u.UserID, &u.UID, &u.Username, &u.Tier, &u.ActiveNodes, &u.TotalConns, &u.LastSeenAt,
			&s.NodeCode, &s.NodeName, &s.TagSuffix, &s.IPMasked, &s.IPPrefix, &s.ConnCount, &s.LastSeenAt, &isRelay); err != nil {
			return result, err
		}
		// Rows retained from older agents can still contain a more specific prefix.
		if prefix, masked, ok := activeClientNetwork(s.IPPrefix); ok && s.IPMasked != "" && s.IPMasked != "unknown" {
			s.IPPrefix, s.IPMasked = prefix, masked
		} else {
			s.IPPrefix, s.IPMasked = "unknown", "unknown"
		}
		last := len(result.Users) - 1
		if last < 0 || u.UserID != result.Users[last].UserID {
			result.Users = append(result.Users, u)
			userPrefixSets[u.UserID] = make(map[string]struct{})
			last++
		}
		if isRelay == 0 && isPublicClientPrefix(s.IPPrefix) {
			userPrefixSets[u.UserID][s.IPPrefix] = struct{}{}
		}
		result.Users[last].Sessions = append(result.Users[last].Sessions, s)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	for i := range result.Users {
		u := &result.Users[i]
		u.ActivePrefixes = int64(len(userPrefixSets[u.UserID]))
		u.Exceeded = u.ActivePrefixes >= result.IPLimit
		result.Summary.ActiveUsers++
		result.Summary.TotalPrefixes += u.ActivePrefixes
		if u.Exceeded {
			result.Summary.FlaggedUsers++
		}
	}
	slices.SortStableFunc(result.Users, func(a, b ActiveDeviceUser) int {
		if a.ActivePrefixes != b.ActivePrefixes {
			if a.ActivePrefixes > b.ActivePrefixes {
				return -1
			}
			return 1
		}
		if a.LastSeenAt != b.LastSeenAt {
			if a.LastSeenAt > b.LastSeenAt {
				return -1
			}
			return 1
		}
		if a.UserID < b.UserID {
			return -1
		}
		if a.UserID > b.UserID {
			return 1
		}
		return 0
	})
	return result, tx.Commit()
}
