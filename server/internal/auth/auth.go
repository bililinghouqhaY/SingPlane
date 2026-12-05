package auth

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	prng "math/rand/v2"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"singplane/server/internal/config"
	"singplane/server/internal/db"
)

const (
	SessionCookie       = "singplane_session"
	UserCookie          = "singplane_user_session"
	userChallengeCookie = "singplane_user_challenge"
	AdminScope          = "admin"
	OnboardingScope     = "user_onboarding"
	UserScope           = "user"
)
const challengeCookie = "singplane_challenge"

var ErrCredentials = errors.New("invalid credentials or expired challenge")

type Admin struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	member      bool
	keys        []wa.Credential
}

func (a *Admin) WebAuthnID() []byte {
	var prefix []byte
	if a.member {
		prefix = []byte("member:")
	}
	return binary.BigEndian.AppendUint64(prefix, uint64(a.ID))
}
func (a *Admin) WebAuthnName() string                 { return a.Username }
func (a *Admin) WebAuthnDisplayName() string          { return a.DisplayName }
func (a *Admin) WebAuthnCredentials() []wa.Credential { return a.keys }

type ticket struct {
	adminRevision           int64
	ineligible              bool
	id                      int64
	expiry, created         time.Time
	scope, proof            string
	kind, session, rateName string
	data                    *wa.SessionData
}

const (
	maxMemberPasskeys     = 10
	maxAdminDescriptorPad = 64
	maxCredentialIDLen    = 256
)

type Auth struct {
	DB            *sql.DB
	web           *wa.WebAuthn
	key           [32]byte
	descriptorKey string

	mu                                      sync.Mutex
	adminSessions, userSessions             map[string]ticket
	adminChallenges, memberChallenges       map[string]ticket
	memberRegisterChallenges                map[string]ticket
	descriptorCounts, adminDescriptorCounts map[int]int

	credentialChanges sync.Mutex
}

func New(d *sql.DB, c config.Config) (*Auth, error) {
	web, err := wa.New(&wa.Config{RPDisplayName: cmp.Or(c.RPName, config.DefaultRPName), RPID: c.RPID, RPOrigins: c.RPOrigins, AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}})
	if err != nil {
		return nil, err
	}
	a := &Auth{
		DB: d, web: web,
		adminSessions: make(map[string]ticket), userSessions: make(map[string]ticket),
		adminChallenges: make(map[string]ticket), memberChallenges: make(map[string]ticket),
		memberRegisterChallenges: make(map[string]ticket),
	}
	if err = d.QueryRow("SELECT value FROM system_settings WHERE key='_member_descriptor_key'").Scan(&a.descriptorKey); err != nil {
		return nil, err
	}
	if a.descriptorCounts, err = a.loadDescriptorCounts(memberRealm.credentials, memberRealm.owner, maxMemberPasskeys); err != nil {
		return nil, err
	}
	if a.adminDescriptorCounts, err = a.loadDescriptorCounts(adminRealm.credentials, adminRealm.owner, maxAdminDescriptorPad); err != nil {
		return nil, err
	}
	_, err = rand.Read(a.key[:])
	return a, err
}

func (a *Auth) ReloadMemberDescriptors() error {
	var key string
	if err := a.DB.QueryRow("SELECT value FROM system_settings WHERE key='_member_descriptor_key'").Scan(&key); err != nil {
		return err
	}
	memberCounts, err := a.loadDescriptorCounts(memberRealm.credentials, memberRealm.owner, maxMemberPasskeys)
	if err != nil {
		return err
	}
	adminCounts, err := a.loadDescriptorCounts(adminRealm.credentials, adminRealm.owner, maxAdminDescriptorPad)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.descriptorKey = key
	a.descriptorCounts = memberCounts
	a.adminDescriptorCounts = adminCounts
	a.mu.Unlock()
	return nil
}
func (a *Auth) sign(v string) string {
	m := hmac.New(sha256.New, a.key[:])
	m.Write([]byte(v))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
func CookieName(r *http.Request, name string) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") && (host == "localhost" || host == "127.0.0.1") {
		return name
	}
	return "__Host-" + name
}
func cookie(w http.ResponseWriter, r *http.Request, name, value string, seconds int) {
	name = CookieName(r, name)
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(name, "__Host-"), SameSite: http.SameSiteStrictMode, MaxAge: seconds})
}
func (a *Auth) pool(name string) (map[string]ticket, int) {
	switch name {
	case SessionCookie:
		return a.adminSessions, 1024
	case UserCookie:
		return a.userSessions, 1024
	case challengeCookie:
		return a.adminChallenges, 256
	case userChallengeCookie + ":register":
		return a.memberRegisterChallenges, 256
	default:
		return a.memberChallenges, 256
	}
}

func challengePoolKey(cookieName, kind string, member bool) string {
	if member && kind == "register" {
		return cookieName + ":register"
	}
	return cookieName
}

func ineligiblePrefix(member bool) string {
	return "ineligible:" + selectRealm(member).account + ":"
}

func (a *Auth) storeChallenge(w http.ResponseWriter, r *http.Request, cookieName, kind string, member bool, t ticket, ttl time.Duration) {
	if t.ineligible {
		// Stateless synthetic challenge cookie so unauthenticated invalid-username
		// floods cannot allocate or evict real entries from challenge pools.
		id := ineligiblePrefix(member) + db.Token()
		cookie(w, r, cookieName, id+"."+a.sign(id), int(ttl.Seconds()))
		return
	}
	id := db.Token()
	now := time.Now()
	t.created, t.expiry = now, now.Add(ttl)
	a.mu.Lock()
	pool, limit := a.pool(challengePoolKey(cookieName, kind, member))
	var oldest string
	for k, old := range pool {
		if !old.expiry.After(now) {
			delete(pool, k)
		} else if oldest == "" || old.created.Before(pool[oldest].created) {
			oldest = k
		}
	}
	if len(pool) >= limit {
		delete(pool, oldest)
	}
	pool[id] = t
	a.mu.Unlock()
	cookie(w, r, cookieName, id+"."+a.sign(id), int(ttl.Seconds()))
}

func (a *Auth) readChallenge(r *http.Request, cookieName, kind string, member, consume bool) (ticket, string, bool) {
	c, err := r.Cookie(CookieName(r, cookieName))
	if err != nil {
		return ticket{}, "", false
	}
	id, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(a.sign(id))) {
		return ticket{}, "", false
	}
	if strings.HasPrefix(id, ineligiblePrefix(member)) {
		return ticket{ineligible: true, kind: selectRealm(member).account + "/" + kind}, id, true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	pool, _ := a.pool(challengePoolKey(cookieName, kind, member))
	t, ok := pool[id]
	if !ok || t.kind != selectRealm(member).account+"/"+kind {
		return ticket{}, "", false
	}
	if !t.expiry.After(time.Now()) {
		delete(pool, id)
		return ticket{}, "", false
	}
	if consume {
		delete(pool, id)
	}
	return t, id, true
}

func (a *Auth) store(w http.ResponseWriter, r *http.Request, name string, t ticket, ttl time.Duration) {
	id := db.Token()
	now := time.Now()
	t.created, t.expiry = now, now.Add(ttl)
	a.mu.Lock()
	pool, limit := a.pool(name)
	var oldest string
	for k, old := range pool {
		if !old.expiry.After(now) {
			delete(pool, k)
		} else if oldest == "" || old.created.Before(pool[oldest].created) {
			oldest = k
		}
	}
	if len(pool) >= limit {
		delete(pool, oldest)
	}
	pool[id] = t
	a.mu.Unlock()
	cookie(w, r, name, id+"."+a.sign(id), int(ttl.Seconds()))
}
func (a *Auth) read(r *http.Request, name, kind string, consume bool) (ticket, string, bool) {
	c, err := r.Cookie(CookieName(r, name))
	if err != nil {
		return ticket{}, "", false
	}
	id, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(a.sign(id))) {
		return ticket{}, "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	pool, _ := a.pool(name)
	t, ok := pool[id]
	if !ok || t.kind != kind {
		return ticket{}, "", false
	}
	if !t.expiry.After(time.Now()) {
		delete(pool, id)
		return ticket{}, "", false
	}
	if consume {
		delete(pool, id)
	}
	return t, id, true
}
func (a *Auth) Session(r *http.Request) (*Admin, error) {
	t, _, ok := a.read(r, SessionCookie, "session", false)
	if !ok || t.scope != AdminScope {
		return nil, ErrCredentials
	}
	return validateAdmin(r.Context(), a.DB, t)
}
func validateAdmin(ctx context.Context, q db.Querier, t ticket) (*Admin, error) {
	u := new(Admin)
	err := q.QueryRowContext(ctx, "SELECT id,username,display_name FROM admins WHERE id=? AND auth_revision=?", t.id, t.adminRevision).Scan(&u.ID, &u.Username, &u.DisplayName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentials
	}
	return u, err
}

// SessionID returns only a signed, live ticket in the selected realm.
func (a *Auth) SessionID(r *http.Request, member bool) string {
	_, id, _ := a.read(r, selectRealm(member).sessionCookie, "session", false)
	return id
}

func UsernameRateKey(username string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
	return "name:" + hex.EncodeToString(sum[:])
}
func (a *Auth) LoginChallengeName(r *http.Request, member bool) string {
	realm := selectRealm(member)
	t, _, ok := a.readChallenge(r, realm.challengeCookie, "login", member, false)
	if !ok {
		return ""
	}
	return t.rateName
}

func (a *Auth) rotateAdminSessions(w http.ResponseWriter, r *http.Request, adminID, revision int64) {
	a.mu.Lock()
	for id, session := range a.adminSessions {
		if session.id == adminID {
			delete(a.adminSessions, id)
		}
	}
	a.mu.Unlock()
	a.login(w, r, adminID, revision)
}

// Serialize credential changes with login so an earlier proof cannot issue a ticket after revocation.
func (a *Auth) ChangeAdminCredentials(w http.ResponseWriter, r *http.Request, change func(*sql.Tx, int64) error) error {
	a.credentialChanges.Lock()
	defer a.credentialChanges.Unlock()
	t, _, ok := a.read(r, SessionCookie, "session", false)
	if !ok {
		return ErrCredentials
	}
	tx, err := a.DB.BeginTx(r.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = validateAdmin(r.Context(), tx, t); err != nil {
		return err
	}
	if err = change(tx, t.id); err != nil {
		return err
	}
	var revision int64
	if err = tx.QueryRowContext(r.Context(), "SELECT auth_revision FROM admins WHERE id=?", t.id).Scan(&revision); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	a.rotateAdminSessions(w, r, t.id, revision)
	return nil
}
func (a *Auth) login(w http.ResponseWriter, r *http.Request, id, revision int64) {
	a.read(r, SessionCookie, "session", true)
	a.store(w, r, SessionCookie, ticket{id: id, kind: "session", scope: AdminScope, adminRevision: revision}, 12*time.Hour)
}
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	a.read(r, SessionCookie, "session", true)
	cookie(w, r, SessionCookie, "", -1)
}
func (a *Auth) Recovery(w http.ResponseWriter, r *http.Request, username, token string) error {
	var id int64
	a.credentialChanges.Lock()
	defer a.credentialChanges.Unlock()
	var want string
	var revision int64
	err := a.DB.QueryRowContext(r.Context(), "SELECT id,recovery_token_hash,auth_revision FROM admins WHERE username=?", username).Scan(&id, &want, &revision)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !passwordMatches(token, want) || err != nil {
		return ErrCredentials
	}
	a.login(w, r, id, revision)
	return nil
}
func passwordMatches(password, want string) bool {
	valid := len(want) == 64
	if !valid {
		want = "0000000000000000000000000000000000000000000000000000000000000000"
	}
	digest := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(want)) == 1 && valid
}

// realm selects server-owned SQL identifiers and cookie names together.
type realm struct {
	account, credentials, owner, sessionCookie, challengeCookie string
	member                                                      bool
}

var adminRealm = realm{"admins", "passkey_credentials", "admin_id", SessionCookie, challengeCookie, false}
var memberRealm = realm{"users", "user_passkey_credentials", "user_id", UserCookie, userChallengeCookie, true}

func selectRealm(member bool) realm {
	if member {
		return memberRealm
	}
	return adminRealm
}

func (realm realm) load(ctx context.Context, q db.Querier, id int64) (*Admin, error) {
	u := &Admin{member: realm.member}
	query := "SELECT id,username,display_name FROM admins WHERE id=?"
	if realm.member {
		query = "SELECT id,username,username FROM users WHERE id=? AND status='active' AND (expire_at=0 OR expire_at>unixepoch())"
	}
	err := q.QueryRowContext(ctx, query, id).Scan(&u.ID, &u.Username, &u.DisplayName)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, "SELECT credential_json FROM "+realm.credentials+" WHERE "+realm.owner+"=? ORDER BY id", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		var key wa.Credential
		if err = rows.Scan(&s); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(s), &key); err != nil {
			return nil, err
		}
		u.keys = append(u.keys, key)
	}
	return u, rows.Err()
}
func oldestMemberPasskeyIDs(ctx context.Context, q db.Querier, userID int64, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT id FROM user_passkey_credentials
		WHERE user_id=? ORDER BY last_used_at ASC, created_at ASC, id ASC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (a *Auth) Begin(w http.ResponseWriter, r *http.Request, kind, username string, member bool) (any, error) {
	realm := selectRealm(member)
	var t ticket
	var sessionScope string
	t.rateName = UsernameRateKey(username)
	t.kind = realm.account + "/" + kind
	if kind == "register" {
		session, sid, ok := a.read(r, realm.sessionCookie, "session", false)
		if !ok {
			return nil, ErrCredentials
		}
		if member {
			if _, err := validateMember(r.Context(), a.DB, session); err != nil {
				return nil, err
			}
		} else if _, err := validateAdmin(r.Context(), a.DB, session); err != nil {
			return nil, err
		}
		t.id = session.id
		t.session = sid
		sessionScope = session.scope
	} else {
		query := "SELECT id FROM " + realm.account + " WHERE username=?"
		if member {
			query += " AND must_enroll_passkey=0"
		}
		err := a.DB.QueryRowContext(r.Context(), query, username).Scan(&t.id)
		if errors.Is(err, sql.ErrNoRows) {
			t.ineligible = true
		} else if err != nil {
			return nil, err
		}
	}
	u, err := realm.load(r.Context(), a.DB, t.id)
	if kind == "login" && (t.ineligible || errors.Is(err, sql.ErrNoRows) || (err == nil && len(u.keys) == 0)) {
		// Offer a stable synthetic descriptor and challenge for an ineligible name.
		// Its ticket has no account and can never finish successfully.
		t.id = 0
		t.ineligible = true
		u = &Admin{member: member, keys: []wa.Credential{{ID: []byte{0}}}}
	} else if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentials
	} else if err != nil {
		return nil, err
	}
	var result any
	if kind == "register" {
		if member && sessionScope != OnboardingScope && len(u.keys) >= maxMemberPasskeys {
			return nil, errors.New("passkey limit reached")
		}
		skipExclude := map[string]struct{}{}
		if member && sessionScope == OnboardingScope && len(u.keys) >= maxMemberPasskeys {
			evictIDs, err := oldestMemberPasskeyIDs(r.Context(), a.DB, t.id, len(u.keys)-maxMemberPasskeys+1)
			if err != nil {
				return nil, err
			}
			for _, id := range evictIDs {
				skipExclude[id] = struct{}{}
			}
		}
		exclude := []protocol.CredentialDescriptor{}
		for _, key := range u.keys {
			if _, skip := skipExclude[base64.RawURLEncoding.EncodeToString(key.ID)]; skip {
				continue
			}
			exclude = append(exclude, key.Descriptor())
		}
		result, t.data, err = a.web.BeginRegistration(u, wa.WithExclusions(exclude))
	} else {
		if len(u.keys) == 0 {
			return nil, ErrCredentials
		}
		var options *protocol.CredentialAssertion
		options, t.data, err = a.web.BeginLogin(u, wa.WithUserVerification(protocol.VerificationRequired))
		if err == nil {
			if t.ineligible {
				options.Response.AllowedCredentials = nil
			}
			a.maskDescriptors(member, username, options)
		}
		result = options
	}
	if err != nil {
		return nil, err
	}
	a.storeChallenge(w, r, realm.challengeCookie, kind, member, t, 5*time.Minute)
	return result, nil
}

func (a *Auth) loadDescriptorCounts(table, owner string, capLimit int) (map[int]int, error) {
	rows, err := a.DB.Query(`SELECT size,max(n) FROM (
		SELECT length(id) AS size,count(*) AS n FROM ` + table + ` GROUP BY ` + owner + `,length(id)
	) GROUP BY size`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[int]int{32: 1}
	for rows.Next() {
		var size, n int
		if err = rows.Scan(&size, &n); err != nil {
			return nil, err
		}
		size = base64.RawURLEncoding.DecodedLen(size)
		if size > 0 && size <= maxCredentialIDLen {
			if capLimit > 0 {
				n = min(capLimit, n)
			}
			counts[size] = max(n, counts[size])
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return counts, nil
}

func (a *Auth) recordDescriptorCounts(member bool, keys []wa.Credential) {
	counts := map[int]int{}
	for _, key := range keys {
		if len(key.ID) > 0 && len(key.ID) <= maxCredentialIDLen {
			counts[len(key.ID)]++
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	target := a.adminDescriptorCounts
	capLimit := maxAdminDescriptorPad
	if member {
		target = a.descriptorCounts
		capLimit = maxMemberPasskeys
	}
	if target == nil {
		target = map[int]int{32: 1}
		if member {
			a.descriptorCounts = target
		} else {
			a.adminDescriptorCounts = target
		}
	}
	for size, n := range counts {
		target[size] = min(capLimit, max(target[size], n))
	}
}

// Pad the public list to the same size distribution for all names in the realm.
// Only real IDs remain in SessionData for assertion verification.
func (a *Auth) maskDescriptors(member bool, username string, options *protocol.CredentialAssertion) {
	a.mu.Lock()
	var shape map[int]int
	capLimit := maxAdminDescriptorPad
	if member {
		shape = maps.Clone(a.descriptorCounts)
		capLimit = maxMemberPasskeys
	} else {
		shape = maps.Clone(a.adminDescriptorCounts)
	}
	dkey := a.descriptorKey
	a.mu.Unlock()
	if len(shape) == 0 {
		shape = map[int]int{32: 1}
	}
	allowed := options.Response.AllowedCredentials
	counts := map[int]int{}
	for i := range allowed {
		allowed[i].Transport = nil
		counts[len(allowed[i].CredentialID)]++
	}
	mac := hmac.New(sha256.New, []byte(dkey))
	if !member {
		mac.Write([]byte("admin\x00"))
	}
	mac.Write([]byte(username))
	seed := [32]byte(mac.Sum(nil))
	random := prng.NewChaCha8(seed)
	for _, size := range slices.Sorted(maps.Keys(shape)) {
		if size <= 0 || size > maxCredentialIDLen {
			continue
		}
		capCount := min(shape[size], capLimit)
		for i := counts[size]; i < capCount; i++ {
			id := make([]byte, size)
			random.Read(id)
			allowed = append(allowed, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: id})
		}
	}
	sort.Slice(allowed, func(i, j int) bool { return bytes.Compare(allowed[i].CredentialID, allowed[j].CredentialID) < 0 })
	options.Response.AllowedCredentials = allowed
}

func (a *Auth) Finish(w http.ResponseWriter, r *http.Request, kind, name string, member bool) (any, error) {
	realm := selectRealm(member)
	t, _, ok := a.readChallenge(r, realm.challengeCookie, kind, member, true)
	if !ok {
		return nil, ErrCredentials
	}
	cookie(w, r, realm.challengeCookie, "", -1)
	if t.ineligible {
		return nil, ErrCredentials
	}
	// Read the bounded HTTP body before taking the database's sole connection.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, ErrCredentials
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	a.credentialChanges.Lock()
	defer a.credentialChanges.Unlock()
	tx, err := a.DB.BeginTx(r.Context(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var session ticket
	if kind == "register" {
		var sid string
		session, sid, ok = a.read(r, realm.sessionCookie, "session", false)
		if !ok || session.id != t.id || sid != t.session || (!member && session.scope != AdminScope) {
			return nil, ErrCredentials
		}
	}
	if !member && kind == "register" {
		if _, err := validateAdmin(r.Context(), tx, session); err != nil {
			return nil, err
		}
	}
	if member && kind == "register" {
		if _, err := validateMember(r.Context(), tx, session); err != nil {
			return nil, err
		}
	}
	if member && kind == "login" {
		var pending bool
		err := tx.QueryRowContext(r.Context(), "SELECT must_enroll_passkey FROM users WHERE id=?", t.id).Scan(&pending)
		if errors.Is(err, sql.ErrNoRows) || pending {
			return nil, ErrCredentials
		}
		if err != nil {
			return nil, err
		}
	}
	u, err := realm.load(r.Context(), tx, t.id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentials
	}
	if err != nil {
		return nil, err
	}
	var key *wa.Credential
	if kind == "register" {
		if member && session.scope != OnboardingScope && len(u.keys) >= maxMemberPasskeys {
			return nil, errors.New("passkey limit reached")
		}
		key, err = a.web.FinishRegistration(u, *t.data, r)
	} else {
		key, err = a.web.FinishLogin(u, *t.data, r)
	}
	if err != nil || key.Authenticator.CloneWarning || (member && kind == "register" && len(key.ID) > maxCredentialIDLen) {
		return nil, ErrCredentials
	}
	id := base64.RawURLEncoding.EncodeToString(key.ID)
	b, err := json.Marshal(key)
	if err != nil {
		return nil, err
	}
	response := db.Record{"ok": true}
	var evicted map[string]struct{}
	if kind == "register" {
		if name == "" {
			name = "Passkey"
		}
		if member && session.scope == OnboardingScope && len(u.keys) >= maxMemberPasskeys {
			evictIDs, evictErr := oldestMemberPasskeyIDs(r.Context(), tx, t.id, len(u.keys)-maxMemberPasskeys+1)
			if evictErr != nil {
				return nil, evictErr
			}
			evicted = make(map[string]struct{}, len(evictIDs))
			for _, evictID := range evictIDs {
				if _, evictErr = tx.ExecContext(r.Context(), "DELETE FROM user_passkey_credentials WHERE user_id=? AND id=?", t.id, evictID); evictErr != nil {
					return nil, evictErr
				}
				evicted[evictID] = struct{}{}
			}
		}
		now := time.Now().Unix()
		_, err = tx.ExecContext(r.Context(), "INSERT INTO "+realm.credentials+"(id,"+realm.owner+",name,credential_json,created_at) VALUES(?,?,?,?,?)", id, t.id, name, string(b), now)
		if err == nil {
			burn := "UPDATE admins SET recovery_token_hash='' WHERE id=?"
			if member {
				burn = "UPDATE users SET init_password_hash='',init_password_expires_at=0,must_enroll_passkey=0 WHERE id=?"
			}
			_, err = tx.ExecContext(r.Context(), burn, t.id)
		}
		response["credential"] = db.Record{"id": id, "name": name, "created_at": now, "last_used_at": 0}
	} else {
		_, err = tx.ExecContext(r.Context(), "UPDATE "+realm.credentials+" SET credential_json=?,last_used_at=unixepoch() WHERE id=? AND "+realm.owner+"=?", string(b), id, t.id)
	}
	if err != nil {
		return nil, err
	}
	var revision int64
	if !member {
		if err = tx.QueryRowContext(r.Context(), "SELECT auth_revision FROM admins WHERE id=?", t.id).Scan(&revision); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if kind == "register" {
		remaining := make([]wa.Credential, 0, len(u.keys)+1)
		for _, existing := range u.keys {
			if _, removed := evicted[base64.RawURLEncoding.EncodeToString(existing.ID)]; !removed {
				remaining = append(remaining, existing)
			}
		}
		a.recordDescriptorCounts(member, append(remaining, *key))
	}
	if member {
		a.memberLogin(w, r, t.id, UserScope, id, 12*time.Hour)
	} else if kind == "login" {
		a.login(w, r, t.id, revision)
	} else {
		a.rotateAdminSessions(w, r, t.id, revision)
	}
	return response, nil
}
