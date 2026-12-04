package handler_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/fxamacker/cbor/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func encodeJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type testAuthenticator struct {
	id       string
	register func(string) string
	assert   func(string, uint32) string
}

func authenticator(t *testing.T, label string) testAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32))})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	id := []byte(label)
	rp := sha256.Sum256([]byte("localhost"))
	authData := func(flags byte, count uint32) []byte {
		return binary.BigEndian.AppendUint32(append(append([]byte{}, rp[:]...), flags), count)
	}
	data := append(authData(0x45, 0), make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(id)))
	data = append(data, id...)
	data = append(data, public...)
	object, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
	if err != nil {
		t.Fatal(err)
	}
	clientData := func(kind, challenge string) []byte {
		return encodeJSON(t, map[string]any{"type": "webauthn." + kind, "challenge": challenge, "origin": "http://localhost:3002"})
	}
	cred := func(response any) string {
		return string(encodeJSON(t, map[string]any{"id": encode(id), "rawId": encode(id), "type": "public-key", "response": response}))
	}
	registration := func(challenge string) string {
		return cred(map[string]any{"clientDataJSON": encode(clientData("create", challenge)), "attestationObject": encode(object)})
	}
	assertion := func(challenge string, count uint32) string {
		data := authData(0x05, count)
		client := clientData("get", challenge)
		digest := sha256.Sum256(client)
		signed := sha256.Sum256(append(append([]byte{}, data...), digest[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, key, signed[:])
		if err != nil {
			t.Fatal(err)
		}
		return cred(map[string]any{"clientDataJSON": encode(client), "authenticatorData": encode(data), "signature": encode(sig)})
	}
	return testAuthenticator{encode(id), registration, assertion}
}

func challenge(t *testing.T, c *client, route, kind, username string) string {
	t.Helper()
	body := ""
	if kind == "login" {
		body = fmt.Sprintf(`{"username":%q}`, username)
	}
	options := jsonObject(t, c.call("POST", route+kind+"/begin", body, 200))["publicKey"].(map[string]any)
	if kind == "register" {
		selection := options["authenticatorSelection"].(map[string]any)
		if selection["userVerification"] != "required" || selection["authenticatorAttachment"] != nil {
			t.Fatal(selection)
		}
	}
	return options["challenge"].(string)
}
func TestPasskeyRegistrationLoginAndRemoval(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	const path = "/api/v1/auth/passkey/"
	second := &client{t: t, app: c.app, cookies: map[string]*http.Cookie{}, remote: "192.0.2.90:1234"}
	login(second, token)
	second.call("GET", "/api/v1/admin/passkeys", "", 200)
	copySession := func() *client {
		return &client{t: t, app: c.app, cookies: map[string]*http.Cookie{"singplane_session": c.cookies["singplane_session"]}}
	}
	revision := func() int64 {
		t.Helper()
		var rev int64
		if err := d.QueryRow("SELECT auth_revision FROM admins").Scan(&rev); err != nil {
			t.Fatal(err)
		}
		return rev
	}
	checkRotation := func(previous *client, oldRev int64) {
		t.Helper()
		if oldRev >= revision() || previous.cookies["singplane_session"].Value == c.cookies["singplane_session"].Value {
			t.Fatal("admin credentials changed without rotating the session and revision")
		}
		previous.call("GET", "/api/v1/admin/passkeys", "", 401)
		c.call("GET", "/api/v1/admin/passkeys", "", 200)
	}
	previous, oldRev := copySession(), revision()
	key := authenticator(t, "admin-credential")
	reg := key.register(challenge(t, c, path, "register", ""))
	c.call("POST", path+"register/finish?name=Laptop", reg, 200)
	checkRotation(previous, oldRev)
	second.call("GET", "/api/v1/admin/passkeys", "", 401)
	var hash string
	if err := d.QueryRow("SELECT recovery_token_hash FROM admins").Scan(&hash); err != nil || hash != "" {
		t.Fatal("recovery token did not burn", err)
	}
	c.call("POST", path+"register/finish", reg, 401)
	c.call("POST", "/api/v1/auth/logout", "", 200)
	c.call("POST", "/api/v1/auth/recovery/login", fmt.Sprintf(`{"username":"admin","recovery_token":%q}`, token), 401)
	c.remote = "192.0.2.2:1000"
	challenge(t, c, path, "login", "admin")
	c.call("POST", path+"login/finish", key.assert("wrong-challenge", 1), 401)
	c.call("POST", path+"login/finish", key.assert(challenge(t, c, path, "login", "admin"), 1), 200)
	keys := jsonObject(t, c.call("GET", "/api/v1/admin/passkeys", "", 200))["items"].([]any)
	if len(keys) != 1 || keys[0].(map[string]any)["name"] != "Laptop" || keys[0].(map[string]any)["last_used_at"].(float64) <= 0 {
		t.Fatal(keys)
	}
	const keysPath = "/api/v1/admin/passkeys/"
	if got := jsonObject(t, c.call("DELETE", keysPath+key.id, "", 409)); got["error"] != "cannot delete the last passkey; enroll another device first" {
		t.Fatal(got)
	}
	other := authenticator(t, "admin-spare")
	previous, oldRev = copySession(), revision()
	c.call("POST", path+"register/finish", other.register(challenge(t, c, path, "register", "")), 200)
	checkRotation(previous, oldRev)
	second.call("POST", path+"login/finish", key.assert(challenge(t, second, path, "login", "admin"), 2), 200)
	previous, oldRev = copySession(), revision()
	c.call("DELETE", keysPath+key.id, "", 200)
	checkRotation(previous, oldRev)
	second.call("GET", "/api/v1/admin/passkeys", "", 401)
	c.call("GET", "/api/v1/admin/passkeys", "", 200)
}

func TestMemberOnboardingAndPasskeyIsolation(t *testing.T) {
	admin, d, token := setup(t)
	login(admin, token)
	const prefix = "/api/v1/user-auth"
	const pass = prefix + "/passkey/"
	const me = "/api/v1/portal/me"
	admin.call("POST", "/api/v1/admin/users", `{"username":"Alice","tier":"gold"}`, 200)
	bob := jsonObject(t, admin.call("POST", "/api/v1/admin/users", `{"username":"Bob"}`, 200))
	admin.call("POST", "/api/v1/admin/nodes", `{"code":"jp","name":"Japan","region":"JP","node_token":"hidden-node-token"}`, 200)
	admin.call("POST", "/api/v1/admin/endpoints", `{"name":"Gold","protocol":"vless","physical_node_id":1,"inbound_tag":"gold","listen_port":443,"client_host":"jp.example","client_port":443,"reality_private_key":"hidden-private-key"}`, 200)
	admin.call("POST", "/api/v1/admin/endpoints", `{"name":"Silver","protocol":"vless","physical_node_id":1,"inbound_tag":"silver","tag_suffix":"silver","listen_port":444,"client_host":"jp.example","client_port":444,"allow_gold":false,"allow_silver":true}`, 200)
	admin.call("GET", me, "", 401)
	alice := &client{t: t, app: admin.app, cookies: map[string]*http.Cookie{}, remote: "192.0.2.3:1000"}
	alice.call("POST", pass+"login/begin", `{"username":"Alice"}`, 200)
	issue := func() string {
		j := jsonObject(t, admin.call("POST", "/api/v1/admin/users/1/init-password", "", 200))
		pw := j["init_password"].(string)
		if len(pw) != 20 || j["username"] != "Alice" {
			t.Fatal("invalid initial password")
		}
		return fmt.Sprintf(`{"username":"Alice","password":%q}`, pw)
	}
	first := issue()
	alice.call("POST", prefix+"/init-login", first, 200)
	newPassword := issue()
	alice.call("POST", pass+"register/begin", "", 401)
	alice.call("POST", prefix+"/init-login", first, 401)
	alice.call("POST", prefix+"/init-login", newPassword, 200)
	if j := jsonObject(t, alice.call("GET", prefix+"/status", "", 200)); j["authenticated"] != true || j["must_enroll_passkey"] != true {
		t.Fatal(j)
	}
	if j := jsonObject(t, alice.call("GET", me, "", 403)); j["error"] != "passkey enrollment required" {
		t.Fatal(j)
	}
	alice.call("POST", "/api/v1/portal/rotate-token", "", 403)
	old := alice.cookies["singplane_user_session"]
	if old.MaxAge != 900 {
		t.Fatal("onboarding TTL")
	}
	key := authenticator(t, "alice-key")
	alice.call("POST", pass+"register/finish?name=SecurityKey", key.register(challenge(t, alice, pass, "register", "")), 200)
	if alice.cookies["singplane_user_session"].MaxAge != 43200 {
		t.Fatal("full session TTL")
	}
	var burned bool
	if err := d.QueryRow("SELECT init_password_hash='' AND init_password_expires_at=0 AND must_enroll_passkey=0 FROM users WHERE id=1").Scan(&burned); err != nil || !burned {
		t.Fatal("initial password not burned", err)
	}
	j := jsonObject(t, alice.call("GET", me, "", 200))
	if j["user"].(map[string]any)["username"] != "Alice" || len(j["user"].(map[string]any)) != 7 || len(j["passkeys"].([]any)) != 1 || !strings.HasPrefix(j["sub_url"].(string), "https://localhost:3002/sub/") {
		t.Fatal("unexpected portal response")
	}
	items := j["endpoints"].([]any)
	if len(items) != 1 {
		t.Fatal("tier boundary", items)
	}
	ep := items[0].(map[string]any)
	if len(ep) != 9 || ep["name"] != "Gold" || ep["region"] != "JP" || ep["online"] != false || ep["protocol"] != "vless" || ep["rate_multiplier"] != 1.0 {
		t.Fatal("portal endpoint projection", ep)
	}
	alice.call("GET", "/api/v1/admin/users", "", 401)
	copied := *alice.cookies["singplane_user_session"]
	copied.Name = "singplane_session"
	alice.cookies[copied.Name] = &copied
	alice.call("GET", "/api/v1/admin/users", "", 401)
	if _, err := d.Exec("INSERT INTO user_passkey_credentials(id,user_id,name,credential_json) VALUES('bob-device',2,'Bob key','{}')"); err != nil {
		t.Fatal(err)
	}
	alice.call("DELETE", "/api/v1/portal/passkeys/bob-device", "", 404)
	alice.call("DELETE", "/api/v1/portal/passkeys/"+key.id, "", 409)
	rot := jsonObject(t, alice.call("POST", "/api/v1/portal/rotate-token", "", 200))
	if j["sub_url"] == rot["sub_url"] {
		t.Fatal("rotation failed")
	}
	var bobToken string
	if err := d.QueryRow("SELECT sub_token FROM users WHERE username='Bob'").Scan(&bobToken); err != nil || bobToken != bob["sub_token"] {
		t.Fatal("rotation changed another user", err)
	}
	alice.remote = "192.0.2.4:1000"
	alice.call("POST", prefix+"/logout", "", 200)
	alice.cookies["singplane_user_session"] = old
	alice.call("GET", me, "", 401)
	alice.call("POST", prefix+"/init-login", newPassword, 401)
	alice.call("POST", pass+"login/finish", key.assert(challenge(t, alice, pass, "login", "Alice"), 1), 200)
	alice.call("GET", me, "", 200)
	alice.call("POST", pass+"login/finish", key.assert(challenge(t, alice, pass, "login", "Alice"), 1), 401)
	pendingReg := authenticator(t, "stale-browser").register(challenge(t, alice, pass, "register", ""))
	reissued := issue()
	alice.call("POST", pass+"register/finish", pendingReg, 401)
	alice.call("GET", me, "", 401)
	alice.call("POST", prefix+"/init-login", reissued, 200)
	if _, err := d.Exec("UPDATE users SET status='disabled' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	alice.call("GET", me, "", 401)
	alice.call("POST", pass+"login/begin", `{"username":"Alice"}`, 200)
}

func TestRecoveryRevisionInvalidatesPreviouslyIssuedSessions(t *testing.T) {
	c, d, recovery := setup(t)
	login(c, recovery)
	for _, hash := range []string{"changed", fmt.Sprintf("%x", sha256.Sum256([]byte(recovery)))} {
		if _, err := d.Exec("UPDATE admins SET recovery_token_hash=?", hash); err != nil {
			t.Fatal(err)
		}
		c.call("GET", "/api/v1/admin/passkeys", "", 401)
	}
	login(c, recovery)
	c.call("GET", "/api/v1/admin/passkeys", "", 200)
}
func TestMemberLoginOptionsForUnknownAndUnenrolledUsers(t *testing.T) {
	admin, _, secret := setup(t)
	login(admin, secret)
	for _, name := range []string{"Member", "Empty"} {
		admin.call("POST", "/api/v1/admin/users", fmt.Sprintf(`{"username":%q}`, name), 200)
	}
	pw := jsonObject(t, admin.call("POST", "/api/v1/admin/users/1/init-password", "", 200))["init_password"]
	member := &client{t: t, app: admin.app, cookies: map[string]*http.Cookie{}}
	const root = "/api/v1/user-auth/"
	const pass = root + "passkey/"
	member.call("POST", root+"init-login", fmt.Sprintf(`{"username":"Member","password":%q}`, pw), 200)
	for _, id := range []string{"first-key", "second-key-longer"} {
		auth := authenticator(t, id)
		member.call("POST", pass+"register/finish", auth.register(challenge(t, member, pass, "register", "")), 200)
	}
	member.call("POST", root+"logout", "", 200)
	var expected []int
	for _, username := range []string{"Member", "Absent", "Empty"} {
		options := jsonObject(t, member.call("POST", pass+"login/begin", fmt.Sprintf(`{"username":%q}`, username), 200))["publicKey"].(map[string]any)
		var sizes []int
		for _, raw := range options["allowCredentials"].([]any) {
			desc := raw.(map[string]any)
			if len(desc) != 2 || desc["type"] != "public-key" {
				t.Fatal(desc)
			}
			sizes = append(sizes, len(desc["id"].(string)))
		}
		slices.Sort(sizes)
		if expected == nil {
			expected = sizes
		}
		if !slices.Equal(expected, sizes) || options["userVerification"] != "required" || options["challenge"] == "" {
			t.Fatal(username, sizes)
		}
		member.call("POST", pass+"login/finish", "{}", 401)
	}
}
