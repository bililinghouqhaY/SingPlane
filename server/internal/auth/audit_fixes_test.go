package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"singplane/server/internal/config"
	"singplane/server/internal/db"
)

func newTestAuth(t *testing.T) *Auth {
	t.Helper()
	var out bytes.Buffer
	d, err := db.Open(filepath.Join(t.TempDir(), "auth.db"), &out)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	a, err := New(d, config.Config{RPID: "localhost", RPOrigins: []string{"http://localhost:3002"}})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAdminLoginMaskingAndRealmSeparation(t *testing.T) {
	a := newTestAuth(t)
	credJSON, err := json.Marshal(&wa.Credential{ID: []byte("admin-key-16byte"), PublicKey: []byte("pk")})
	if err != nil {
		t.Fatal(err)
	}
	credID := base64.RawURLEncoding.EncodeToString([]byte("admin-key-16byte"))
	if _, err := a.DB.Exec(`INSERT INTO passkey_credentials(id,admin_id,name,credential_json) VALUES(?,1,'Main',?)`, credID, string(credJSON)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DB.Exec(`INSERT INTO admins(username,display_name,recovery_token_hash) VALUES('emptyadmin','Empty','')`); err != nil {
		t.Fatal(err)
	}
	if err := a.ReloadMemberDescriptors(); err != nil {
		t.Fatal(err)
	}

	beginLogin := func(username string, member bool) (*protocol.CredentialAssertion, *http.Cookie) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "http://localhost:3002/begin", nil)
		res, err := a.Begin(w, r, "login", username, member)
		if err != nil {
			t.Fatalf("Begin(%q, member=%v): %v", username, member, err)
		}
		opt, ok := res.(*protocol.CredentialAssertion)
		if !ok {
			t.Fatalf("unexpected option type %T", res)
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 challenge cookie, got %d", len(cookies))
		}
		return opt, cookies[0]
	}

	var wantSizes []int
	var syntheticAdminCookie *http.Cookie
	for _, name := range []string{"admin", "emptyadmin", "ghost"} {
		opt, ck := beginLogin(name, false)
		var sizes []int
		for _, desc := range opt.Response.AllowedCredentials {
			if desc.Type != protocol.PublicKeyCredentialType || len(desc.Transport) != 0 {
				t.Fatalf("unexpected descriptor for %s: %+v", name, desc)
			}
			sizes = append(sizes, len(desc.CredentialID))
		}
		slices.Sort(sizes)
		if wantSizes == nil {
			wantSizes = sizes
		} else if !slices.Equal(wantSizes, sizes) {
			t.Fatalf("descriptor shape mismatch for %s: got %v want %v", name, sizes, wantSizes)
		}
		if name != "admin" {
			if !strings.HasPrefix(ck.Value, "ineligible:admins:") {
				t.Fatalf("expected stateless ineligible admin cookie for %s, got %q", name, ck.Value)
			}
			syntheticAdminCookie = ck
		}
	}

	// Synthetic admin challenges must not allocate in adminChallenges (only real "admin" did).
	if len(a.adminChallenges) != 1 {
		t.Fatalf("expected 1 real entry in adminChallenges, got %d", len(a.adminChallenges))
	}

	// Synthetic admin cookie must never be accepted in member realm or finish admin login.
	memberReq := httptest.NewRequest(http.MethodPost, "http://localhost:3002/finish", strings.NewReader("{}"))
	crossCookie := *syntheticAdminCookie
	crossCookie.Name = userChallengeCookie
	memberReq.AddCookie(&crossCookie)
	if _, _, ok := a.readChallenge(memberReq, userChallengeCookie, "login", true, false); ok {
		t.Fatal("accepted admin synthetic challenge cookie in member realm")
	}

	adminFinishReq := httptest.NewRequest(http.MethodPost, "http://localhost:3002/finish", strings.NewReader("{}"))
	adminFinishReq.AddCookie(syntheticAdminCookie)
	w := httptest.NewRecorder()
	if _, err := a.Finish(w, adminFinishReq, "login", "", false); err != ErrCredentials {
		t.Fatalf("expected ErrCredentials for synthetic admin finish, got %v", err)
	}

	// Same unknown username in admin vs member realm produces distinct synthetic credential IDs.
	adminGhost, _ := beginLogin("shared-unknown", false)
	memberGhost, _ := beginLogin("shared-unknown", true)
	if len(adminGhost.Response.AllowedCredentials) == 0 || len(memberGhost.Response.AllowedCredentials) == 0 {
		t.Fatal("expected non-empty synthetic descriptors")
	}
	for _, ad := range adminGhost.Response.AllowedCredentials {
		for _, md := range memberGhost.Response.AllowedCredentials {
			if bytes.Equal(ad.CredentialID, md.CredentialID) {
				t.Fatal("admin and member synthetic descriptor IDs collided")
			}
		}
	}
}

func TestOnboardingRecoveryAtMaxMemberPasskeys(t *testing.T) {
	a := newTestAuth(t)
	if _, err := a.DB.Exec(`INSERT INTO users(uid,username,sub_token,proxy_uuid,hy2_password,tier,status)
		VALUES('u1','alice','sub1','uuid1','hy1','gold','active')`); err != nil {
		t.Fatal(err)
	}
	// Seed 10 passkeys with controlled last_used_at and created_at.
	// k03 has the lowest (last_used_at=0, created_at=100) so it must be selected first.
	keys := []struct {
		id         string
		createdAt  int64
		lastUsedAt int64
	}{
		{"k01", 200, 500},
		{"k02", 150, 0},
		{"k03", 100, 0},
		{"k04", 100, 10},
		{"k05", 300, 400},
		{"k06", 301, 400},
		{"k07", 302, 400},
		{"k08", 303, 400},
		{"k09", 304, 400},
		{"k10", 305, 400},
	}
	for _, k := range keys {
		rawID := []byte(k.id)
		encID := base64.RawURLEncoding.EncodeToString(rawID)
		credJSON, _ := json.Marshal(&wa.Credential{ID: rawID, PublicKey: []byte("pk")})
		if _, err := a.DB.Exec(`INSERT INTO user_passkey_credentials(id,user_id,name,credential_json,created_at,last_used_at)
			VALUES(?,1,?,?,?,?)`, encID, k.id, string(credJSON), k.createdAt, k.lastUsedAt); err != nil {
			t.Fatal(err)
		}
	}

	oldest, err := oldestMemberPasskeyIDs(context.Background(), a.DB, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	wantFirst := base64.RawURLEncoding.EncodeToString([]byte("k03"))
	wantSecond := base64.RawURLEncoding.EncodeToString([]byte("k02"))
	if len(oldest) != 2 || oldest[0] != wantFirst || oldest[1] != wantSecond {
		t.Fatalf("unexpected eviction order: got %v want [%s %s]", oldest, wantFirst, wantSecond)
	}

	// Normal UserScope session at 10 passkeys must still be rejected by Begin(register).
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "http://localhost:3002/", nil)
	a.memberLogin(w, r, 1, UserScope, base64.RawURLEncoding.EncodeToString([]byte("k01")), time.Hour)
	userCookie := w.Result().Cookies()[0]

	regReq := httptest.NewRequest(http.MethodPost, "http://localhost:3002/", nil)
	regReq.AddCookie(userCookie)
	if _, err := a.Begin(httptest.NewRecorder(), regReq, "register", "", true); err == nil || !strings.Contains(err.Error(), "passkey limit reached") {
		t.Fatalf("expected passkey limit error in UserScope, got %v", err)
	}

	// IssueInitPassword revokes existing sessions and stale register challenges.
	a.mu.Lock()
	a.memberRegisterChallenges["stale-for-u1"] = ticket{id: 1, expiry: time.Now().Add(time.Minute)}
	a.memberRegisterChallenges["keep-for-u2"] = ticket{id: 2, expiry: time.Now().Add(time.Minute)}
	a.mu.Unlock()

	rec, err := a.IssueInitPassword(context.Background(), "1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	_, staleExists := a.memberRegisterChallenges["stale-for-u1"]
	_, otherExists := a.memberRegisterChallenges["keep-for-u2"]
	a.mu.Unlock()
	if staleExists || !otherExists {
		t.Fatalf("revokeUserSessions register challenge cleanup mismatch: stale=%v other=%v", staleExists, otherExists)
	}

	// OnboardingScope session at 10 passkeys must be allowed to Begin(register) and omit oldest key from exclusions.
	initW := httptest.NewRecorder()
	initR := httptest.NewRequest(http.MethodPost, "http://localhost:3002/", nil)
	if err := a.InitLogin(initW, initR, "alice", rec["init_password"].(string)); err != nil {
		t.Fatal(err)
	}
	onboardCookie := initW.Result().Cookies()[0]

	onboardReq := httptest.NewRequest(http.MethodPost, "http://localhost:3002/", nil)
	onboardReq.AddCookie(onboardCookie)
	res, err := a.Begin(httptest.NewRecorder(), onboardReq, "register", "", true)
	if err != nil {
		t.Fatalf("expected OnboardingScope register begin to succeed at max passkeys, got %v", err)
	}
	creation := res.(*protocol.CredentialCreation)
	if len(creation.Response.CredentialExcludeList) != 9 {
		t.Fatalf("expected 9 excluded credentials (omitting oldest), got %d", len(creation.Response.CredentialExcludeList))
	}
	for _, ex := range creation.Response.CredentialExcludeList {
		if base64.RawURLEncoding.EncodeToString(ex.CredentialID) == wantFirst {
			t.Fatal("oldest credential slated for eviction should not be in excludeCredentials")
		}
	}
}
