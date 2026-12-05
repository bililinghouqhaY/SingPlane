package service

import (
	"container/list"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/maphash"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"singplane/server/internal/db"
)

const SecurityDefenseSchemaSQL = `
CREATE TABLE IF NOT EXISTS security_events (
 id INTEGER PRIMARY KEY,
 category TEXT NOT NULL,
 severity TEXT NOT NULL DEFAULT 'warn' CHECK(severity IN ('info','warn','high','critical')),
 ip_hash TEXT NOT NULL DEFAULT '', ip_masked TEXT NOT NULL DEFAULT '', ip_prefix TEXT NOT NULL DEFAULT '',
 user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 node_id INTEGER REFERENCES nodes(id) ON DELETE SET NULL,
 path TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', action_taken TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX IF NOT EXISTS idx_sec_events_time ON security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_ip_cat ON security_events(ip_hash, category, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_cat_time ON security_events(category, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_ip_time ON security_events(ip_hash, created_at DESC);
CREATE TRIGGER IF NOT EXISTS security_events_flood_cap BEFORE INSERT ON security_events
WHEN EXISTS(SELECT 1 FROM security_events WHERE created_at>NEW.created_at-60 LIMIT 1 OFFSET 1999)
 OR (NEW.ip_hash<>'' AND EXISTS(SELECT 1 FROM security_events WHERE ip_hash=NEW.ip_hash AND created_at>NEW.created_at-60 LIMIT 1 OFFSET 119))
BEGIN
 SELECT RAISE(IGNORE);
END;
CREATE TABLE IF NOT EXISTS ip_bans (
 id INTEGER PRIMARY KEY, ip_hash TEXT NOT NULL UNIQUE, ip_masked TEXT NOT NULL DEFAULT '',
 ip_prefix TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
 source TEXT NOT NULL DEFAULT 'auto' CHECK(source IN ('auto','manual')),
 hit_count INTEGER NOT NULL DEFAULT 1 CHECK(hit_count>=1), expires_at INTEGER NOT NULL DEFAULT 0,
 created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX IF NOT EXISTS idx_ip_bans_expires ON ip_bans(expires_at);
`

func EnsureSecurityDefenseSchema(ctx context.Context, d *sql.DB) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, SecurityDefenseSchemaSQL); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO system_settings(key,value) VALUES
	('_sub_audit_key',?),('token_bruteforce_window_minutes','10'),('token_bruteforce_threshold','25'),('auto_ban_minutes','30')`, db.Token()); err != nil {
		return err
	}
	return tx.Commit()
}

const (
	SecCatTokenBruteforce   = "token_bruteforce"
	SecCatAuthFailure       = "auth_failure"
	SecCatAgentTokenProbe   = "agent_token_probe"
	SecCatRateLimit         = "rate_limit"
	SecCatOversizedBody     = "oversized_body"
	SecCatOriginViolation   = "origin_violation"
	SecCatConcurrentSharing = "concurrent_ip_sharing"
	SecCatTrafficSpike      = "traffic_spike"
	SecCatAutoBan           = "auto_ban"
	maxBanCache             = 4096
	maxStrikeSources        = 4096
)

var ErrSecurityInput = errors.New("invalid security event or ban parameters")

func autoBanCategory(category string) bool {
	switch category {
	case SecCatTokenBruteforce, SecCatAuthFailure, SecCatAgentTokenProbe, SecCatRateLimit, SecCatOversizedBody:
		return true
	}
	return false
}

// Event text is selected by category so it cannot contain a supplied username,
// credential, or other request data.
var securityDetails = map[string]string{
	SecCatTokenBruteforce:   "unknown subscription token",
	SecCatAuthFailure:       "authentication failed",
	SecCatAgentTokenProbe:   "invalid agent bearer token",
	SecCatRateLimit:         "rate limit exceeded",
	SecCatOversizedBody:     "request body exceeds size limit",
	SecCatOriginViolation:   "untrusted origin header",
	SecCatConcurrentSharing: "multiple active networks",
	SecCatTrafficSpike:      "hourly traffic threshold exceeded",
	SecCatAutoBan:           "automatic IP ban",
}

func validSecurityCategory(category string) bool {
	_, ok := securityDetails[category]
	return ok
}

func validSeverity(s string) bool {
	return s == "info" || s == "warn" || s == "high" || s == "critical"
}

type SecurityEventInput struct {
	Category, Severity, ClientIP, Path string
	UserID, NodeID                     int64
	// Deprecated: stored details and actions are determined by the guard.
	Detail, ActionTaken string
}

var (
	securityCredential = regexp.MustCompile(`(?i)(?:/(?:sub|mrs)/[^\s]*|\b(?:bearer[\s:]+|(?:[\w-]*token|password)["']?\s*[:=]\s*["']?)[^\s&,;]+|[a-z0-9_-]{32,})`)
	ipCandidate        = regexp.MustCompile(`[a-fA-F0-9:.]+(?:%[\w.-]+)?`)
	dottedAddress      = regexp.MustCompile(`(?:[0-9]{1,3}\.){3}[0-9]{1,3}`)
)

func securityText(s string, limit int) string {
	if len(s) > 4096 {
		return "[redacted]"
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = securityCredential.ReplaceAllString(s, "[redacted]")
	s = ipCandidate.ReplaceAllStringFunc(s, func(word string) string {
		ip := strings.Trim(word, ".")
		if peer, err := netip.ParseAddrPort(ip); err == nil {
			mask, _ := MaskAndPrefixIP(peer.Addr().String())
			return mask
		}
		if addr := parseAuditIP(ip); addr.IsValid() {
			mask, _ := MaskAndPrefixIP(addr.String())
			return strings.Replace(word, ip, mask, 1)
		}
		return word
	})
	s = dottedAddress.ReplaceAllStringFunc(s, func(word string) string {
		if addr := parseAuditIP(word); addr.Is4() {
			mask, _ := MaskAndPrefixIP(word)
			return mask
		}
		return word
	})
	runes := []rune(s)
	return string(runes[:min(len(runes), limit)])
}

func securityPath(raw string) string {
	if raw == "" {
		return ""
	}
	if len(raw) > 4096 {
		return "[redacted]"
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() {
		return "[redacted]"
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "[redacted]"
	}
	for _, stem := range []string{"/sub/", "/mrs/"} {
		if strings.Contains(strings.ToLower(u.Path), stem) {
			return stem + "[redacted]"
		}
	}
	if u.Path == "/" {
		for key := range query {
			if strings.EqualFold(key, "token") {
				return "/?token=[redacted]"
			}
		}
	}
	return securityText(u.Path, 120)
}

type IPBanRecord struct {
	Version   string `json:"version"`
	ID        int64  `json:"id"`
	IPMasked  string `json:"ip_masked"`
	IPPrefix  string `json:"ip_prefix"`
	Reason    string `json:"reason"`
	Source    string `json:"source"`
	HitCount  int64  `json:"hit_count"`
	ExpiresAt int64  `json:"expires_at"`
	CreatedAt int64  `json:"created_at"`
}

type eventAdmission struct {
	at   int64
	hash string
}

type strikeKey struct{ category, hash string }
type strikeHistory struct {
	key   strikeKey
	times []int64
}

type SecurityGuard struct {
	// writeMu guards strike history and the short-lived policy snapshot.
	strikes       map[strikeKey]*list.Element
	recentStrikes list.List
	policy        FullSecurityPolicy
	policyUntil   int64
	db            *sql.DB
	notifier      *Notifier
	writeMu       sync.Mutex // Orders database mutations and publication to the cache.
	keyMu         sync.Mutex
	key           string
	cacheMu       sync.RWMutex
	cache         securityBanCache

	admissions  []eventAdmission
	counts      map[string]int
	globalUntil int64
	ipUntil     map[string]int64
	unbannedAt  map[string]int64
}

func NewSecurityGuard(d *sql.DB, notifier *Notifier) *SecurityGuard {
	return &SecurityGuard{db: d, notifier: notifier, strikes: make(map[strikeKey]*list.Element), counts: map[string]int{}, ipUntil: map[string]int64{}, unbannedAt: map[string]int64{}}
}

func (g *SecurityGuard) auditKey(ctx context.Context) (string, error) {
	g.keyMu.Lock()
	defer g.keyMu.Unlock()
	if g.key != "" {
		return g.key, nil
	}
	var key string
	if err := g.db.QueryRowContext(ctx, "SELECT value FROM system_settings WHERE key='_sub_audit_key'").Scan(&key); err != nil {
		return "", err
	}
	if key == "" {
		return "", errors.New("missing subscription audit key")
	}
	g.key = key
	return key, nil
}

// A rolling queue bounds both memory and database admissions, even with a different IP per request.
func (g *SecurityGuard) admit(hash string, sec int64) bool {
	for len(g.admissions) > 0 && g.admissions[0].at <= sec-60 {
		old := g.admissions[0]
		g.admissions = g.admissions[1:]
		g.counts[old.hash]--
		if g.counts[old.hash] == 0 {
			delete(g.counts, old.hash)
			delete(g.ipUntil, old.hash)
		}
	}
	if sec < g.globalUntil || sec < g.ipUntil[hash] || len(g.admissions) >= 2000 || g.counts[hash] >= securityEventsPerSourceMinute {
		return false
	}
	g.admissions = append(g.admissions, eventAdmission{sec, hash})
	g.counts[hash]++
	return true
}

// CIDR lengths are public. The canonical network and individual addresses are HMACed.
// A fixed bitmap flags possible overflow entries for an indexed SQLite lookup.
type securityBanCache struct {
	loadedAt   time.Time
	bans       map[string]int64
	prefixBits map[int]bool
	seed       maphash.Seed
	overflow   [4096]uint64
}

func (c *securityBanCache) put(hash string, expiry int64) {
	if bits, _, ok := strings.Cut(hash, ":"); ok {
		if n, err := strconv.Atoi(bits); err == nil && n >= 0 && n <= 128 {
			c.prefixBits[n] = true
		}
	}
	if _, ok := c.bans[hash]; !ok && len(c.bans) >= maxBanCache {
		for victim := range c.bans {
			n := maphash.String(c.seed, victim) % uint64(len(c.overflow)*64)
			c.overflow[n/64] |= 1 << (n % 64)
			delete(c.bans, victim)
			break
		}
	}
	c.bans[hash] = expiry
}

func (g *SecurityGuard) refresh(ctx context.Context, now time.Time) error {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	g.cacheMu.RLock()
	fresh := !g.cache.loadedAt.IsZero() && now.Before(g.cache.loadedAt.Add(time.Minute))
	g.cacheMu.RUnlock()
	if fresh {
		return nil
	}
	c := securityBanCache{loadedAt: now, bans: make(map[string]int64), prefixBits: make(map[int]bool), seed: maphash.MakeSeed()}
	rows, err := g.db.QueryContext(ctx, `SELECT ip_hash,expires_at FROM ip_bans WHERE expires_at=0 OR expires_at>? ORDER BY id DESC`, now.Unix())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var hash string
		var expiry int64
		if err = rows.Scan(&hash, &expiry); err != nil {
			return err
		}
		c.put(hash, expiry)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	g.cacheMu.Lock()
	g.cache = c
	g.cacheMu.Unlock()
	return nil
}

func cidrHash(key string, p netip.Prefix) string {
	return strconv.Itoa(p.Bits()) + ":" + HashClientIP(key, p.Masked().String())
}

func canonicalDefenseIP(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}

func isFloodExemptCategory(category string) bool {
	return category == SecCatConcurrentSharing || category == SecCatTrafficSpike || category == SecCatAutoBan
}

func (g *SecurityGuard) IsBanned(ctx context.Context, rawIP string, now time.Time) (bool, int64) {
	ip := parseAuditIP(rawIP)
	if !ip.IsValid() || ip.IsLoopback() {
		return false, 0
	}
	key, err := g.auditKey(ctx)
	if err != nil {
		return false, 0
	}
	g.cacheMu.RLock()
	if g.cache.loadedAt.IsZero() || !now.Before(g.cache.loadedAt.Add(time.Minute)) {
		g.cacheMu.RUnlock()
		_ = g.refresh(ctx, now) // Retain the last complete cache when a refresh fails.
		g.cacheMu.RLock()
	}
	c := &g.cache
	if c.bans == nil {
		g.cacheMu.RUnlock()
		return false, 0
	}
	var overflow []string
	var latest int64 = -1
	check := func(hash string) {
		if expires, ok := c.bans[hash]; ok {
			if expires == 0 {
				latest = 0
			} else if latest != 0 && expires > now.Unix() {
				latest = max(latest, expires)
			}
		} else {
			n := maphash.String(c.seed, hash) % uint64(len(c.overflow)*64)
			if c.overflow[n/64]&(1<<(n%64)) != 0 {
				overflow = append(overflow, hash)
			}
		}
	}
	check(HashClientIP(key, ip.String()))
	if ip.Is6() {
		check(HashClientIP(key, canonicalDefenseIP(ip)))
	}
	for bits := range c.prefixBits {
		if bits < ip.BitLen() {
			check(cidrHash(key, netip.PrefixFrom(ip, bits)))
		}
	}
	g.cacheMu.RUnlock()
	if len(overflow) > 0 && latest != 0 {
		g.writeMu.Lock()
		defer g.writeMu.Unlock()
	}
	for _, hash := range overflow {
		if latest == 0 {
			break
		}
		var expires int64
		if err := g.db.QueryRowContext(ctx, "SELECT expires_at FROM ip_bans WHERE ip_hash=?", hash).Scan(&expires); err == nil {
			g.publishBan(hash, expires)
			if expires == 0 {
				latest = 0
			} else if expires > now.Unix() {
				latest = max(latest, expires)
			}
		}
	}
	if latest <= 0 {
		return latest == 0, 0
	}
	return true, latest - now.Unix()
}

func (g *SecurityGuard) publishBan(hash string, expires int64) {
	g.cacheMu.Lock()
	defer g.cacheMu.Unlock()
	if g.cache.bans != nil {
		g.cache.put(hash, expires)
	}
}

// Keep the latest threshold timestamps for each recently active source. SQLite's
// event admission budget can suppress a log row without suppressing a strike.
func (g *SecurityGuard) strike(category, hash string, sec int64, policy FullSecurityPolicy) []int64 {
	key := strikeKey{category, hash}
	element := g.strikes[key]
	if element == nil {
		if len(g.strikes) >= maxStrikeSources {
			old := g.recentStrikes.Back()
			delete(g.strikes, old.Value.(*strikeHistory).key)
			g.recentStrikes.Remove(old)
		}
		element = g.recentStrikes.PushFront(&strikeHistory{key: key})
		g.strikes[key] = element
	}
	g.recentStrikes.MoveToFront(element)
	h := element.Value.(*strikeHistory)
	cutoff := sec - int64(policy.TokenBruteforceWindowMinutes)*60
	for len(h.times) > 0 && (h.times[0] <= cutoff || len(h.times) >= policy.TokenBruteforceThreshold) {
		h.times = h.times[1:]
	}
	h.times = append(h.times, sec)
	return h.times
}

func (g *SecurityGuard) InvalidateCache() {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	g.cacheMu.Lock()
	g.cache.loadedAt = time.Time{}
	g.cacheMu.Unlock()
	g.keyMu.Lock()
	g.key = ""
	g.keyMu.Unlock()
	g.policyUntil = 0
}

func (g *SecurityGuard) RecordEvent(ctx context.Context, ev SecurityEventInput, now time.Time) error {
	if ev.Severity == "" {
		ev.Severity = "warn"
	}
	if !validSecurityCategory(ev.Category) || !validSeverity(ev.Severity) {
		return ErrSecurityInput
	}
	key, err := g.auditKey(ctx)
	if err != nil {
		return err
	}
	ip := parseAuditIP(ev.ClientIP)
	client := "unknown"
	defenseClient := "unknown"
	if ip.IsValid() {
		client = ip.String()
		defenseClient = canonicalDefenseIP(ip)
	}
	hash := HashClientIP(key, defenseClient)
	sec := now.Unix()
	masked, prefix := MaskAndPrefixIP(client)
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	admitted := isFloodExemptCategory(ev.Category) || g.admit(hash, sec)
	var strikes []int64
	if ip.IsValid() && !ip.IsLoopback() && autoBanCategory(ev.Category) {
		if sec >= g.policyUntil || g.policy.TokenBruteforceThreshold == 0 {
			policy, err := CurrentSecurityPolicy(ctx, g.db)
			if err != nil {
				return err
			}
			g.policy, g.policyUntil = policy, sec+60
		}
		strikes = g.strike(ev.Category, hash, sec, g.policy)
	}
	if !admitted && (len(strikes) == 0 || len(strikes) < g.policy.TokenBruteforceThreshold) {
		return nil
	}

	tx, err := g.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	if admitted {
		id, err = g.insertEvent(ctx, tx, ev, hash, masked, prefix, sec)
		if err != nil {
			return err
		}
	}
	var expires int64
	if len(strikes) > 0 && (id != 0 || len(strikes) >= g.policy.TokenBruteforceThreshold) {
		expires, err = automaticBan(ctx, tx, ev.Category, hash, masked, prefix, id, sec, g.unbannedAt[hash], g.policy, strikes)
		if err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if expires > 0 {
		g.publishBan(hash, expires)
		if g.notifier != nil {
			g.notifier.Notify(Alert{Key: "sec-ban:" + prefix, Message: fmt.Sprintf("自动封禁告警：%s 连续触发「%s」事件，已自动封禁 %d 分钟", masked, securityCategoryLabelZH(ev.Category), (expires-now.Unix())/60)})
		}
	}
	return nil
}

func securityCategoryLabelZH(category string) string {
	switch category {
	case SecCatTokenBruteforce:
		return "链接暴力猜测"
	case SecCatAuthFailure:
		return "认证失败"
	case SecCatAgentTokenProbe:
		return "节点凭证探测"
	case SecCatRateLimit:
		return "高频限流"
	case SecCatOversizedBody:
		return "超大请求体"
	case SecCatOriginViolation:
		return "非法来源校验"
	default:
		return category
	}
}

func (g *SecurityGuard) insertEvent(ctx context.Context, tx *sql.Tx, ev SecurityEventInput, hash, masked, prefix string, sec int64) (int64, error) {
	// The table trigger also applies the rolling budgets to other producers and processes.
	res, err := tx.ExecContext(ctx, `INSERT INTO security_events
	(category,severity,ip_hash,ip_masked,ip_prefix,user_id,node_id,path,detail,created_at)
	VALUES(?,?,?,?,?,NULLIF(?,0),NULLIF(?,0),?,?,?)`,
		ev.Category, ev.Severity, hash, masked, prefix, ev.UserID, ev.NodeID, securityPath(ev.Path), securityDetails[ev.Category], sec)
	if err != nil {
		return 0, err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if changed == 0 {
		// A restart or another event producer can fill the persisted budget before
		// this process does. Avoid retrying SQLite until a slot can actually reopen.
		var globalUntil, ipUntil int64
		err = tx.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT created_at+60 FROM security_events WHERE created_at>?1 ORDER BY created_at DESC LIMIT 1 OFFSET 1999),0),
		COALESCE((SELECT created_at+60 FROM security_events WHERE created_at>?1 AND ip_hash=?2 ORDER BY created_at DESC LIMIT 1 OFFSET 119),0)`,
			sec-60, hash).Scan(&globalUntil, &ipUntil)
		if err != nil {
			return 0, err
		}
		g.globalUntil = max(g.globalUntil, globalUntil)
		if ipUntil > 0 && g.counts[hash] > 0 {
			g.ipUntil[hash] = ipUntil
		}
		return 0, nil
	}
	return res.LastInsertId()
}

func automaticBan(ctx context.Context, tx *sql.Tx, category, hash, masked, prefix string, eventID, sec, unbanCutoff int64, policy FullSecurityPolicy, strikes []int64) (int64, error) {
	var previousExpires, offenses int64
	var source string
	err := tx.QueryRowContext(ctx, "SELECT expires_at,hit_count,source FROM ip_bans WHERE ip_hash=?", hash).Scan(&previousExpires, &offenses, &source)
	if err == nil && (previousExpires == 0 || previousExpires > sec) {
		return 0, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if source != "auto" {
		offenses = 0
	}
	cutoff := max(previousExpires, unbanCutoff)
	if len(strikes) < policy.TokenBruteforceThreshold || strikes[0] < cutoff {
		// Persisted rows also carry admitted strikes across a process restart.
		var count int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM security_events WHERE ip_hash=? AND category=?
			AND created_at>=? AND created_at>? LIMIT ?)`, hash, category, cutoff, sec-int64(policy.TokenBruteforceWindowMinutes)*60, policy.TokenBruteforceThreshold).Scan(&count)
		if err != nil || count < policy.TokenBruteforceThreshold {
			return 0, err
		}
	}
	minutes := min(int64(1440), int64(policy.AutoBanMinutes)<<min(offenses, 11))
	expires := sec + minutes*60
	_, err = tx.ExecContext(ctx, `INSERT INTO ip_bans(ip_hash,ip_masked,ip_prefix,reason,source,hit_count,expires_at,created_at)
	VALUES(?,?,?,?,'auto',?,?,?) ON CONFLICT(ip_hash) DO UPDATE SET reason=excluded.reason,
	source='auto',hit_count=excluded.hit_count,expires_at=excluded.expires_at,created_at=excluded.created_at`, hash, masked, prefix, category, offenses+1, expires, sec)
	if err != nil {
		return 0, err
	}
	if eventID == 0 {
		return expires, nil
	}
	_, err = tx.ExecContext(ctx, "UPDATE security_events SET action_taken='auto_banned' WHERE id=?", eventID)
	return expires, err
}

const banColumns = "id,ip_masked,ip_prefix,reason,source,hit_count,expires_at,created_at,substr(ip_hash,1,12)"

func scanSecurityBan(row interface{ Scan(...any) error }) (IPBanRecord, error) {
	var b IPBanRecord
	var prefix string
	err := row.Scan(&b.ID, &b.IPMasked, &b.IPPrefix, &b.Reason, &b.Source, &b.HitCount, &b.ExpiresAt, &b.CreatedAt, &prefix)
	if err == nil {
		b.Version = fmt.Sprintf("%d:%s", b.CreatedAt, prefix)
	}
	return b, err
}

func (g *SecurityGuard) ManualBan(ctx context.Context, rawIPOrPrefix, reason string, durationMinutes int, now time.Time) (IPBanRecord, error) {
	var zero IPBanRecord
	raw := strings.TrimSpace(rawIPOrPrefix)
	ip := parseAuditIP(raw)
	var network netip.Prefix
	if !ip.IsValid() {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return zero, ErrSecurityInput
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return zero, ErrSecurityInput
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		network = p.Masked()
		ip = network.Addr()
		if ip.Is4() && network.Overlaps(netip.MustParsePrefix("127.0.0.0/8")) || network.Contains(netip.IPv6Loopback()) {
			return zero, ErrSecurityInput
		}
	}
	if ip.IsLoopback() || durationMinutes < 0 || int64(durationMinutes) > (1<<63-1-now.Unix())/60 {
		return zero, ErrSecurityInput
	}
	key, err := g.auditKey(ctx)
	if err != nil {
		return zero, err
	}
	hash := HashClientIP(key, ip.String())
	masked, prefix := MaskAndPrefixIP(ip.String())
	if network.IsValid() && network.Bits() < ip.BitLen() {
		hash = cidrHash(key, network)
		visible, _ := netip.ParsePrefix(prefix)
		if network.Bits() <= visible.Bits() {
			prefix = network.String()
		}
		masked = masked + "/" + strconv.Itoa(network.Bits())
	}
	expires := int64(0)
	if durationMinutes > 0 {
		expires = now.Unix() + int64(durationMinutes)*60
	}
	reason = securityText(reason, 200)
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	b, err := scanSecurityBan(g.db.QueryRowContext(ctx, `INSERT INTO ip_bans(ip_hash,ip_masked,ip_prefix,reason,source,expires_at,created_at)
	VALUES(?,?,?,?,'manual',?,?) ON CONFLICT(ip_hash) DO UPDATE SET reason=excluded.reason,source='manual',
	hit_count=1,expires_at=excluded.expires_at,created_at=excluded.created_at RETURNING `+banColumns, hash, masked, prefix, reason, expires, now.Unix()))
	if err == nil {
		g.publishBan(hash, expires)
	}
	return b, err
}

func (g *SecurityGuard) Unban(ctx context.Context, id int64) error {
	return g.UnbanVersion(ctx, id, nil)
}

var ErrBanVersionChanged = errors.New("ban version has changed")

func (g *SecurityGuard) UnbanVersion(ctx context.Context, id int64, expected *string) error {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	tx, err := g.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rec, err := scanSecurityBan(tx.QueryRowContext(ctx, "SELECT "+banColumns+" FROM ip_bans WHERE id=?", id))
	if err != nil {
		return err
	}
	if expected != nil && rec.Version != *expected {
		return ErrBanVersionChanged
	}
	var hash string
	if err := tx.QueryRowContext(ctx, "DELETE FROM ip_bans WHERE id=? RETURNING ip_hash", id).Scan(&hash); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, cat := range []string{SecCatTokenBruteforce, SecCatAuthFailure, SecCatRateLimit, SecCatAgentTokenProbe, SecCatOversizedBody} {
		delete(g.strikes, strikeKey{category: cat, hash: hash})
	}
	if g.unbannedAt == nil {
		g.unbannedAt = map[string]int64{}
	}
	g.unbannedAt[hash] = max(time.Now().Unix(), rec.CreatedAt) + 1
	g.cacheMu.Lock()
	delete(g.cache.bans, hash)
	g.cacheMu.Unlock()
	return nil
}

func PruneSecurityDefense(ctx context.Context, tx *sql.Tx, now time.Time) error {
	for _, p := range []struct {
		query  string
		cutoff int64
	}{
		{"DELETE FROM security_events WHERE created_at<?", now.Add(-30 * 24 * time.Hour).Unix()},
		{"DELETE FROM ip_bans WHERE expires_at>0 AND expires_at<?", now.Add(-24 * time.Hour).Unix()},
	} {
		if _, err := tx.ExecContext(ctx, p.query, p.cutoff); err != nil && !strings.Contains(err.Error(), "no such table:") {
			return err
		}
	}
	return nil
}

type SecurityEventRecord struct {
	ID          int64  `json:"id"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	IPMasked    string `json:"ip_masked"`
	IPPrefix    string `json:"ip_prefix"`
	UserID      *int64 `json:"user_id"`
	Username    string `json:"username"`
	NodeID      *int64 `json:"node_id"`
	NodeCode    string `json:"node_code"`
	Path        string `json:"path"`
	Detail      string `json:"detail"`
	ActionTaken string `json:"action_taken"`
	CreatedAt   int64  `json:"created_at"`
}

type SecuritySummary struct {
	TotalEvents           int64 `json:"total_events"`
	HighEvents            int64 `json:"high_events"`
	TokenBruteforceEvents int64 `json:"token_bruteforce_events"`
	AuthFailureEvents     int64 `json:"auth_failure_events"`
	RateLimitEvents       int64 `json:"rate_limit_events"`
	ActiveBans            int64 `json:"active_bans"`
	SharingAlerts         int64 `json:"sharing_alerts"`
}

type SecurityCategoryCount struct {
	Category string `json:"category"`
	Count    int64  `json:"count"`
}

type SecurityOverview struct {
	Hours      int                     `json:"hours"`
	Summary    SecuritySummary         `json:"summary"`
	ByCategory []SecurityCategoryCount `json:"by_category"`
	Events     []SecurityEventRecord   `json:"events"`
	Bans       []IPBanRecord           `json:"bans"`
}

type securityReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func listSecurityBans(ctx context.Context, d securityReader, sec int64) ([]IPBanRecord, error) {
	rows, err := d.QueryContext(ctx, "SELECT "+banColumns+" FROM ip_bans WHERE expires_at=0 OR expires_at>? ORDER BY created_at DESC,id DESC", sec)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IPBanRecord{}
	for rows.Next() {
		b, err := scanSecurityBan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func ListSecurityBans(ctx context.Context, d *sql.DB) ([]IPBanRecord, error) {
	return listSecurityBans(ctx, d, time.Now().Unix())
}

func QuerySecurityOverview(ctx context.Context, d *sql.DB, hours int, category, severity string) (SecurityOverview, error) {
	out := SecurityOverview{Hours: hours, ByCategory: []SecurityCategoryCount{}, Events: []SecurityEventRecord{}}
	if hours < 1 || hours > 720 || category != "" && !validSecurityCategory(category) || severity != "" && !validSeverity(severity) {
		return out, ErrSecurityInput
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	now := time.Now()
	where := " WHERE e.created_at>=?"
	args := []any{now.Add(-time.Duration(hours) * time.Hour).Unix()}
	if category != "" {
		where += " AND e.category=?"
		args = append(args, category)
	}
	if severity != "" {
		where += " AND e.severity=?"
		args = append(args, severity)
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.category,count(*),sum(e.severity IN ('high','critical')) FROM security_events e`+where+" GROUP BY e.category ORDER BY count(*) DESC,e.category", args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var c SecurityCategoryCount
		var high int64
		if err = rows.Scan(&c.Category, &c.Count, &high); err != nil {
			return out, err
		}
		out.ByCategory = append(out.ByCategory, c)
		out.Summary.TotalEvents += c.Count
		out.Summary.HighEvents += high
		switch c.Category {
		case SecCatTokenBruteforce:
			out.Summary.TokenBruteforceEvents = c.Count
		case SecCatAuthFailure:
			out.Summary.AuthFailureEvents = c.Count
		case SecCatRateLimit:
			out.Summary.RateLimitEvents = c.Count
		case SecCatConcurrentSharing:
			out.Summary.SharingAlerts = c.Count
		}
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	rows, err = tx.QueryContext(ctx, `SELECT e.id,e.category,e.severity,e.ip_masked,e.ip_prefix,e.user_id,COALESCE(u.username,''),
	e.node_id,COALESCE(n.code,''),e.path,e.detail,e.action_taken,e.created_at FROM security_events e
	LEFT JOIN users u ON u.id=e.user_id LEFT JOIN nodes n ON n.id=e.node_id`+where+" ORDER BY e.created_at DESC,e.id DESC LIMIT 200", args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var e SecurityEventRecord
		if err = rows.Scan(&e.ID, &e.Category, &e.Severity, &e.IPMasked, &e.IPPrefix, &e.UserID, &e.Username, &e.NodeID, &e.NodeCode,
			&e.Path, &e.Detail, &e.ActionTaken, &e.CreatedAt); err != nil {
			return out, err
		}
		e.Username = securityText(e.Username, 200)
		e.NodeCode = securityText(e.NodeCode, 200)
		out.Events = append(out.Events, e)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	out.Bans, err = listSecurityBans(ctx, tx, now.Unix())
	if err != nil {
		return out, err
	}
	out.Summary.ActiveBans = int64(len(out.Bans))
	return out, tx.Commit()
}
