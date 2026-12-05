package handler_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMemberRecoveryAtZeroNineTenPasskeysAndFailedAttempt(t *testing.T) {
	admin, d, token := setup(t)
	login(admin, token)
	const root = "/api/v1/user-auth/"
	const pass = root + "passkey/"

	admin.call("POST", "/api/v1/admin/users", `{"username":"RecoveryUser","tier":"gold"}`, 200)
	member := &client{t: t, app: admin.app, cookies: map[string]*http.Cookie{}, remote: "192.0.2.50:1000"}

	issueAndInitLogin := func(ipSuffix int) {
		t.Helper()
		member.remote = fmt.Sprintf("192.0.2.%d:1000", ipSuffix)
		pw := jsonObject(t, admin.call("POST", "/api/v1/admin/users/1/init-password", "", 200))["init_password"].(string)
		member.call("POST", root+"init-login", fmt.Sprintf(`{"username":"RecoveryUser","password":%q}`, pw), 200)
	}

	// 0 passkeys -> onboard -> 1 passkey.
	issueAndInitLogin(51)
	firstKey := authenticator(t, "rec-key-00")
	member.call("POST", pass+"register/finish?name=Key00", firstKey.register(challenge(t, member, pass, "register", "")), 200)

	// Add 8 more passkeys in UserScope -> 9 passkeys total.
	for i := 1; i <= 8; i++ {
		member.remote = fmt.Sprintf("192.0.2.%d:1000", 60+i)
		k := authenticator(t, fmt.Sprintf("rec-key-%02d", i))
		member.call("POST", pass+"register/finish?name="+fmt.Sprintf("Key%02d", i), k.register(challenge(t, member, pass, "register", "")), 200)
	}

	// At 9 passkeys, admin recovery adds the 10th passkey without evicting any existing key.
	issueAndInitLogin(70)
	tenthKey := authenticator(t, "rec-key-09")
	member.call("POST", pass+"register/finish?name=Key09", tenthKey.register(challenge(t, member, pass, "register", "")), 200)

	var count int
	if err := d.QueryRow("SELECT count(*) FROM user_passkey_credentials WHERE user_id=1").Scan(&count); err != nil || count != 10 {
		t.Fatalf("expected 10 passkeys, got %d (err=%v)", count, err)
	}

	// At 10 passkeys in normal UserScope, adding an 11th passkey must still be rejected.
	member.remote = "192.0.2.71:1000"
	member.call("POST", pass+"register/begin", "", 500)

	// Mark all keys except Key04 as recently used so Key04 is deterministically the oldest.
	key04ID := base64.RawURLEncoding.EncodeToString([]byte("rec-key-04"))
	if _, err := d.Exec("UPDATE user_passkey_credentials SET last_used_at=1000, created_at=1000 WHERE user_id=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("UPDATE user_passkey_credentials SET last_used_at=0, created_at=500 WHERE user_id=1 AND id=?", key04ID); err != nil {
		t.Fatal(err)
	}

	// Admin issues recovery init password while member is at max (10) passkeys.
	issueAndInitLogin(72)

	// Failed registration attempt must NOT evict any passkey and must keep must_enroll_passkey=1.
	_ = challenge(t, member, pass, "register", "")
	member.call("POST", pass+"register/finish?name=BadAttempt", `{"invalid":"payload"}`, 401)
	var mustEnroll bool
	if err := d.QueryRow("SELECT count(*) FROM user_passkey_credentials WHERE user_id=1").Scan(&count); err != nil || count != 10 {
		t.Fatalf("failed registration changed passkey count: %d (err=%v)", count, err)
	}
	if err := d.QueryRow("SELECT must_enroll_passkey FROM users WHERE id=1").Scan(&mustEnroll); err != nil || !mustEnroll {
		t.Fatalf("failed registration cleared must_enroll_passkey: %v (err=%v)", mustEnroll, err)
	}

	// Successful recovery registration atomically evicts Key04, inserts replacement, and restores full portal access.
	replacement := authenticator(t, "rec-key-replacement")
	member.call("POST", pass+"register/finish?name=Replacement", replacement.register(challenge(t, member, pass, "register", "")), 200)

	if err := d.QueryRow("SELECT count(*) FROM user_passkey_credentials WHERE user_id=1").Scan(&count); err != nil || count != 10 {
		t.Fatalf("expected 10 passkeys after atomic replacement, got %d (err=%v)", count, err)
	}
	var evictedStillThere, newExists int
	if err := d.QueryRow("SELECT count(*) FROM user_passkey_credentials WHERE user_id=1 AND id=?", key04ID).Scan(&evictedStillThere); err != nil || evictedStillThere != 0 {
		t.Fatalf("expected oldest key Key04 to be evicted, count=%d err=%v", evictedStillThere, err)
	}
	if err := d.QueryRow("SELECT count(*) FROM user_passkey_credentials WHERE user_id=1 AND id=?", replacement.id).Scan(&newExists); err != nil || newExists != 1 {
		t.Fatalf("expected replacement key to exist, count=%d err=%v", newExists, err)
	}
	if err := d.QueryRow("SELECT must_enroll_passkey FROM users WHERE id=1").Scan(&mustEnroll); err != nil || mustEnroll {
		t.Fatalf("must_enroll_passkey was not cleared after recovery: %v (err=%v)", mustEnroll, err)
	}

	// Member now has full UserScope access and can log out and log back in with the replacement passkey.
	member.call("GET", "/api/v1/portal/me", "", 200)
	member.remote = "192.0.2.73:1000"
	member.call("POST", root+"logout", "", 200)
	member.call("POST", pass+"login/finish", replacement.assert(challenge(t, member, pass, "login", "RecoveryUser"), 1), 200)
	member.call("GET", "/api/v1/portal/me", "", 200)
}

func TestAdminPasskeyLoginMasking(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	const path = "/api/v1/auth/passkey/"

	// Register two admin passkeys with distinct ID lengths.
	first := authenticator(t, "adm-key-1")
	second := authenticator(t, "adm-key-second-longer")
	c.call("POST", path+"register/finish?name=One", first.register(challenge(t, c, path, "register", "")), 200)
	c.call("POST", path+"register/finish?name=Two", second.register(challenge(t, c, path, "register", "")), 200)
	if _, err := d.Exec(`INSERT INTO admins(username,display_name,recovery_token_hash) VALUES('nopasskey','No Key','')`); err != nil {
		t.Fatal(err)
	}
	c.call("POST", "/api/v1/auth/logout", "", 200)

	probe := &client{t: t, app: c.app, cookies: map[string]*http.Cookie{}, remote: "192.0.2.80:1000"}
	var expectedSizes []int
	for idx, username := range []string{"admin", "nopasskey", "unknown-admin"} {
		probe.remote = fmt.Sprintf("192.0.2.%d:1000", 81+idx)
		options := jsonObject(t, probe.call("POST", path+"login/begin", fmt.Sprintf(`{"username":%q}`, username), 200))["publicKey"].(map[string]any)
		var sizes []int
		for _, raw := range options["allowCredentials"].([]any) {
			desc := raw.(map[string]any)
			if len(desc) != 2 || desc["type"] != "public-key" {
				t.Fatalf("unexpected descriptor for %s: %v", username, desc)
			}
			sizes = append(sizes, len(desc["id"].(string)))
		}
		slices.Sort(sizes)
		if expectedSizes == nil {
			expectedSizes = sizes
		}
		if !slices.Equal(expectedSizes, sizes) || options["userVerification"] != "required" || options["challenge"] == "" {
			t.Fatalf("admin login begin shape mismatch for %s: got %v want %v", username, sizes, expectedSizes)
		}
		// Synthetic (or invalid) finish must fail and never grant a session.
		probe.call("POST", path+"login/finish", "{}", 401)
		probe.call("GET", "/api/v1/admin/passkeys", "", 401)
	}

	// Real admin can still finish passkey login cleanly.
	probe.remote = "192.0.2.85:1000"
	probe.call("POST", path+"login/finish", first.assert(challenge(t, probe, path, "login", "admin"), 1), 200)
	probe.call("GET", "/api/v1/admin/passkeys", "", 200)
}

type rateLimitCountingReader struct {
	r         io.Reader
	reads     atomic.Int64
	bytesRead atomic.Int64
}

func (cr *rateLimitCountingReader) Read(p []byte) (int, error) {
	cr.reads.Add(1)
	n, err := cr.r.Read(p)
	cr.bytesRead.Add(int64(n))
	return n, err
}

func TestRateLimitChecksIPBeforeReadingBodyAndCapsAuthBody(t *testing.T) {
	c, _, _ := setup(t)

	// Exhaust member IP burst (25) with 200-returning login/begin across distinct usernames
	// so neither per-username buckets nor auth-failure auto-ban fire before the IP bucket.
	ip := "198.51.100.10:4000"
	for i := 0; i < 25; i++ {
		user := fmt.Sprintf("user-%d", i%3)
		r := httptest.NewRequest(http.MethodPost, "http://localhost:3002/api/v1/user-auth/passkey/login/begin", strings.NewReader(fmt.Sprintf(`{"username":%q}`, user)))
		r.Header.Set("Origin", "http://localhost:3002")
		r.RemoteAddr = ip
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("request %d: got %d want 200: %s", i, w.Code, w.Body)
		}
	}

	// Next request from same IP must return 429 with 0 reads on r.Body.
	cr := &rateLimitCountingReader{r: strings.NewReader(`{"username":"fresh-user","password":"bad"}`)}
	r := httptest.NewRequest(http.MethodPost, "http://localhost:3002/api/v1/user-auth/init-login", cr)
	r.Header.Set("Origin", "http://localhost:3002")
	r.RemoteAddr = ip
	w := httptest.NewRecorder()
	c.app.ServeHTTP(w, r)
	if w.Code != 429 {
		t.Fatalf("expected 429 after exhausting IP bucket, got %d: %s", w.Code, w.Body)
	}
	if cr.reads.Load() != 0 || cr.bytesRead.Load() != 0 {
		t.Fatalf("rate limiter read request body before checking IP bucket: reads=%d bytes=%d", cr.reads.Load(), cr.bytesRead.Load())
	}

	// Repeat for admin IP limiter (/api/v1/auth/recovery/login).
	adminIP := "198.51.100.11:4000"
	for i := 0; i < 25; i++ {
		user := fmt.Sprintf("admin-%d", i%3)
		req := httptest.NewRequest(http.MethodPost, "http://localhost:3002/api/v1/auth/passkey/login/begin", strings.NewReader(fmt.Sprintf(`{"username":%q}`, user)))
		req.Header.Set("Origin", "http://localhost:3002")
		req.RemoteAddr = adminIP
		rec := httptest.NewRecorder()
		c.app.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("admin request %d: got %d want 200: %s", i, rec.Code, rec.Body)
		}
	}
	adminCR := &rateLimitCountingReader{r: strings.NewReader(`{"username":"fresh-admin","recovery_token":"bad"}`)}
	req := httptest.NewRequest(http.MethodPost, "http://localhost:3002/api/v1/auth/recovery/login", adminCR)
	req.Header.Set("Origin", "http://localhost:3002")
	req.RemoteAddr = adminIP
	rec := httptest.NewRecorder()
	c.app.ServeHTTP(rec, req)
	if rec.Code != 429 {
		t.Fatalf("expected 429 for exhausted admin IP bucket, got %d: %s", rec.Code, rec.Body)
	}
	if adminCR.reads.Load() != 0 || adminCR.bytesRead.Load() != 0 {
		t.Fatalf("admin rate limiter read body before IP check: reads=%d bytes=%d", adminCR.reads.Load(), adminCR.bytesRead.Load())
	}

	// Oversized auth JSON bodies (> 16 KiB) must be rejected with 413 on auth routes.
	oversizedJSON := `{"username":"` + strings.Repeat("a", 20<<10) + `","password":"x"}`
	for idx, path := range []string{
		"/api/v1/user-auth/init-login",
		"/api/v1/auth/recovery/login",
		"/api/v1/user-auth/passkey/login/begin",
		"/api/v1/auth/passkey/login/begin",
	} {
		req := httptest.NewRequest(http.MethodPost, "http://localhost:3002"+path, strings.NewReader(oversizedJSON))
		req.Header.Set("Origin", "http://localhost:3002")
		req.RemoteAddr = fmt.Sprintf("198.51.100.%d:4000", 20+idx)
		rec := httptest.NewRecorder()
		c.app.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("%s oversized auth JSON -> %d want 413: %s", path, rec.Code, rec.Body)
		}
	}

	// Oversized WebAuthn finish body (> 64 KiB) must be rejected with 413.
	member := &client{t: t, app: c.app, cookies: map[string]*http.Cookie{}, remote: "198.51.100.30:4000"}
	member.call("POST", "/api/v1/user-auth/passkey/login/begin", `{"username":"anyone"}`, 200)
	// Use a real challenge by creating & enrolling? No, even without a real challenge, check finish with real challenge:
	adminClient, d, token := setup(t)
	login(adminClient, token)
	adminClient.call("POST", "/api/v1/admin/users", `{"username":"BigBody"}`, 200)
	pw := jsonObject(t, adminClient.call("POST", "/api/v1/admin/users/1/init-password", "", 200))["init_password"].(string)
	m2 := &client{t: t, app: adminClient.app, cookies: map[string]*http.Cookie{}, remote: "198.51.100.31:4000"}
	m2.call("POST", "/api/v1/user-auth/init-login", fmt.Sprintf(`{"username":"BigBody","password":%q}`, pw), 200)
	_ = challenge(t, m2, "/api/v1/user-auth/passkey/", "register", "")
	_ = d
	oversizedWA := `{"data":"` + strings.Repeat("b", 70<<10) + `"}`
	m2.call("POST", "/api/v1/user-auth/passkey/register/finish", oversizedWA, http.StatusRequestEntityTooLarge)
}

func TestPortalHidesDisabledStandardSubscriptionLinks(t *testing.T) {
	admin, d, token := setup(t)
	login(admin, token)

	admin.call("POST", "/api/v1/admin/users", `{"username":"SubSwitch","tier":"gold"}`, 200)
	pw := jsonObject(t, admin.call("POST", "/api/v1/admin/users/1/init-password", "", 200))["init_password"].(string)
	member := &client{t: t, app: admin.app, cookies: map[string]*http.Cookie{}, remote: "192.0.2.91:1000"}
	member.call("POST", "/api/v1/user-auth/init-login", fmt.Sprintf(`{"username":"SubSwitch","password":%q}`, pw), 200)
	k := authenticator(t, "subswitch-key")
	member.call("POST", "/api/v1/user-auth/passkey/register/finish", k.register(challenge(t, member, "/api/v1/user-auth/passkey/", "register", "")), 200)

	// Disable standard subscription while keeping MRS enabled (default=1).
	if _, err := d.Exec(`INSERT INTO user_sub_configs(user_id,enabled) VALUES(1,0)`); err != nil {
		t.Fatal(err)
	}

	stdKeys := []string{
		"sub_url", "sub_singbox_url", "sub_base64_url", "sub_uri_url",
		"clash_import_url", "singbox_import_url", "shadowrocket_import_url",
	}

	checkDisabled := func(label string, res map[string]any, checkAllStd bool) {
		t.Helper()
		if res["sub_enabled"] != false {
			t.Fatalf("%s: expected sub_enabled=false, got %v", label, res["sub_enabled"])
		}
		if res["mrs_enabled"] != true || res["mrs_url"] == "" {
			t.Fatalf("%s: expected mrs_enabled=true and non-empty mrs_url, got enabled=%v url=%v", label, res["mrs_enabled"], res["mrs_url"])
		}
		if checkAllStd {
			if res["mrs_clash_import_url"] == "" {
				t.Fatalf("%s: expected non-empty mrs_clash_import_url", label)
			}
			for _, key := range stdKeys {
				if val, ok := res[key]; !ok || val != "" {
					t.Fatalf("%s: expected %s to be empty string when sub disabled, got ok=%v val=%v", label, key, ok, val)
				}
			}
		} else if res["sub_url"] != "" {
			t.Fatalf("%s: expected sub_url empty when sub disabled, got %v", label, res["sub_url"])
		}
	}

	checkDisabled("portal/me", jsonObject(t, member.call("GET", "/api/v1/portal/me", "", 200)), true)
	checkDisabled("portal/rotate-token", jsonObject(t, member.call("POST", "/api/v1/portal/rotate-token", `{"scope":"sub"}`, 200)), true)
	links := jsonObject(t, admin.call("GET", "/api/v1/admin/users/1/subscription-links", "", 200))
	checkDisabled("admin/subscription-links", links, false)

	studioLinks := func() map[string]any {
		return jsonObject(t, admin.call("GET", "/api/v1/admin/sub-config/users/1", "", 200))
	}
	mrsDetail := jsonObject(t, admin.call("GET", "/api/v1/admin/mrs/users/1", "", 200))
	if mrsDetail["sub_url"] != "" || mrsDetail["mrs_url"] != links["mrs_url"] {
		t.Fatal("MRS Studio returned a disabled standard subscription link")
	}
	for _, studioPath := range []string{"/api/v1/admin/sub-config/users/1", "/api/v1/admin/mrs/users/1"} {
		admin.call("PUT", studioPath+"?expected_uid=stale", `{"enabled":true,"mode":"inherit","override":{}}`, 409)
	}
	studio := studioLinks()
	if studio["sub_url"] != "" || studio["mrs_url"] != links["mrs_url"] {
		t.Fatal("Studio links did not respect the disabled standard subscription")
	}

	// Flip: enable standard subscription and disable MRS.
	if _, err := d.Exec(`UPDATE user_sub_configs SET enabled=1 WHERE user_id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO user_mrs_configs(user_id,enabled) VALUES(1,0)`); err != nil {
		t.Fatal(err)
	}

	me := jsonObject(t, member.call("GET", "/api/v1/portal/me", "", 200))
	if me["sub_enabled"] != true || me["mrs_enabled"] != false || me["mrs_url"] != "" || me["mrs_clash_import_url"] != "" {
		t.Fatalf("unexpected link state after flip: %v", me)
	}
	studio = studioLinks()
	if studio["sub_url"] != me["sub_url"] || studio["mrs_url"] != "" {
		t.Fatal("Studio links did not respect the disabled MRS subscription")
	}
	for _, key := range stdKeys {
		if me[key] == "" {
			t.Fatalf("expected non-empty %s when sub enabled", key)
		}
	}
}

type portalPausingReader struct {
	started  chan struct{}
	release  chan struct{}
	data     []byte
	offset   int
	signaled bool
}

func (p *portalPausingReader) Read(buf []byte) (int, error) {
	if !p.signaled {
		p.signaled = true
		close(p.started)
		<-p.release
	}
	if p.offset >= len(p.data) {
		return 0, io.EOF
	}
	n := copy(buf, p.data[p.offset:])
	p.offset += n
	return n, nil
}

func TestPortalRotateDoesNotHoldDBDuringSlowBody(t *testing.T) {
	admin, d, token := setup(t)
	login(admin, token)

	admin.call("POST", "/api/v1/admin/users", `{"username":"SlowRotate","tier":"gold"}`, 200)
	pw := jsonObject(t, admin.call("POST", "/api/v1/admin/users/1/init-password", "", 200))["init_password"].(string)
	member := &client{t: t, app: admin.app, cookies: map[string]*http.Cookie{}, remote: "192.0.2.95:1000"}
	member.call("POST", "/api/v1/user-auth/init-login", fmt.Sprintf(`{"username":"SlowRotate","password":%q}`, pw), 200)
	k := authenticator(t, "slow-rotate-key")
	member.call("POST", "/api/v1/user-auth/passkey/register/finish", k.register(challenge(t, member, "/api/v1/user-auth/passkey/", "register", "")), 200)

	var beforeSubToken string
	if err := d.QueryRow("SELECT sub_token FROM users WHERE id=1").Scan(&beforeSubToken); err != nil {
		t.Fatal(err)
	}

	pr := &portalPausingReader{
		started: make(chan struct{}),
		release: make(chan struct{}),
		data:    []byte(`{"scope":"sub"}`),
	}
	req := httptest.NewRequest(http.MethodPost, "http://localhost:3002/api/v1/portal/rotate-token", pr)
	req.Header.Set("Origin", "http://localhost:3002")
	req.RemoteAddr = member.remote
	for _, ck := range member.cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		admin.app.ServeHTTP(rec, req)
	}()

	select {
	case <-pr.started:
	case <-time.After(2 * time.Second):
		t.Fatal("rotate-token did not start reading request body")
	}

	// While rotate-token is blocked reading r.Body, SQLite's sole connection MUST remain free.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var userCount int
	if err := d.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&userCount); err != nil {
		close(pr.release)
		t.Fatalf("independent DB query blocked while portal rotate-token was reading HTTP body: %v", err)
	}
	if userCount != 1 {
		close(pr.release)
		t.Fatalf("unexpected user count %d", userCount)
	}

	// Release body and confirm rotate-token completes cleanly and rotates sub_token.
	close(pr.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("rotate-token did not finish after body release")
	}
	if rec.Code != 200 {
		t.Fatalf("expected 200 from rotate-token, got %d: %s", rec.Code, rec.Body)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var afterSubToken string
	if err := d.QueryRow("SELECT sub_token FROM users WHERE id=1").Scan(&afterSubToken); err != nil {
		t.Fatal(err)
	}
	if afterSubToken == beforeSubToken {
		t.Fatal("sub_token was not rotated")
	}

	// Oversized portal body (> 64 KiB) is rejected with 413 without hanging DB.
	oversized := `{"scope":"` + strings.Repeat("x", 70<<10) + `"}`
	member.call("POST", "/api/v1/portal/rotate-token", oversized, http.StatusRequestEntityTooLarge)
}
