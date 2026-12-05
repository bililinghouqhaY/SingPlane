package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"singplane/server/internal/db"
)

type Member struct {
	ID       int64  `json:"id"`
	UID      string `json:"uid"`
	Username string `json:"username"`
	Tier     string `json:"tier"`
	Status   string `json:"status"`
	Scope    string `json:"-"`
}

func (a *Auth) IssueInitPassword(ctx context.Context, id, expectedUID string) (db.Record, error) {
	var random [13]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	password := base32.StdEncoding.EncodeToString(random[:])[:20]
	digest := sha256.Sum256([]byte(password))
	expires := time.Now().Add(24 * time.Hour).Unix()
	a.credentialChanges.Lock()
	defer a.credentialChanges.Unlock()
	tx, err := a.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = db.UserUID(ctx, tx, id, expectedUID); err != nil {
		return nil, err
	}
	var username string
	var userID int64
	if err := tx.QueryRowContext(ctx, `UPDATE users SET init_password_hash=?,init_password_expires_at=?,must_enroll_passkey=1
        WHERE id=? RETURNING username,id`, hex.EncodeToString(digest[:]), expires, id).Scan(&username, &userID); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	a.revokeUserSessions(userID)
	return db.Record{"ok": true, "username": username, "init_password": password, "expires_at": expires}, nil
}

func (a *Auth) revokeUserSessions(userID int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, t := range a.userSessions {
		if t.id == userID {
			delete(a.userSessions, id)
		}
	}
	for id, t := range a.memberRegisterChallenges {
		if t.id == userID {
			delete(a.memberRegisterChallenges, id)
		}
	}
}
func (a *Auth) memberLogin(w http.ResponseWriter, r *http.Request, id int64, scope, proof string, ttl time.Duration) {
	a.read(r, UserCookie, "session", true)
	a.store(w, r, UserCookie, ticket{id: id, kind: "session", scope: scope, proof: proof}, ttl)
}
func (a *Auth) UserLogout(w http.ResponseWriter, r *http.Request) {
	a.read(r, UserCookie, "session", true)
	cookie(w, r, UserCookie, "", -1)
}
func (a *Auth) InitLogin(w http.ResponseWriter, r *http.Request, username, password string) error {
	var id int64
	a.credentialChanges.Lock()
	defer a.credentialChanges.Unlock()
	var hash string
	err := a.DB.QueryRowContext(r.Context(), `SELECT id,init_password_hash FROM users WHERE username=? AND status='active'
        AND (expire_at=0 OR expire_at>unixepoch()) AND must_enroll_passkey=1 AND init_password_expires_at>unixepoch()`, username).Scan(&id, &hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !passwordMatches(password, hash) || err != nil {
		return ErrCredentials
	}
	a.memberLogin(w, r, id, OnboardingScope, hash, 15*time.Minute)
	return nil
}

// Recheck the account and the proof that issued the session. This also handles
// password reissue, credential removal, and SQLite reusing a deleted user's ID.
func validateMember(ctx context.Context, q db.Querier, t ticket) (*Member, error) {
	u := &Member{Scope: t.scope}
	query := `SELECT id,uid,username,tier,status FROM users WHERE id=?
        AND status='active' AND (expire_at=0 OR expire_at>unixepoch()) AND `
	switch t.scope {
	case OnboardingScope:
		query += "must_enroll_passkey=1 AND init_password_expires_at>unixepoch() AND init_password_hash=?"
	case UserScope:
		query += "must_enroll_passkey=0 AND EXISTS(SELECT 1 FROM user_passkey_credentials WHERE user_id=users.id AND id=?)"
	default:
		return nil, ErrCredentials
	}
	err := q.QueryRowContext(ctx, query, t.id, t.proof).Scan(&u.ID, &u.UID, &u.Username, &u.Tier, &u.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentials
	}
	return u, err
}
func (a *Auth) UserSession(r *http.Request, q db.Querier) (*Member, error) {
	t, _, ok := a.read(r, UserCookie, "session", false)
	if !ok {
		return nil, ErrCredentials
	}
	return validateMember(r.Context(), q, t)
}
