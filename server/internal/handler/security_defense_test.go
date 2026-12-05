package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/service"
)

func TestSecurityDefenseAdminHandlers(t *testing.T) {
	ctx := context.Background()
	a := auditAPI(t)
	if err := service.EnsureSecurityDefenseSchema(ctx, a.db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { securityGuards.Delete(a.db) })
	r := chi.NewRouter()
	r.Route("/api/v1/admin/security", func(r chi.Router) {
		r.Get("/overview", wrap(a.securityOverview))
		r.Get("/bans", wrap(a.listSecurityBans))
		r.Post("/bans", wrap(a.createSecurityBan))
		r.Delete("/bans/{id}", wrap(a.deleteSecurityBan))
	})
	request := func(method, path, body string, status int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, "/api/v1/admin/security/"+path, strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("%s %s returned %d: %s", method, path, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "192.0.2.77") || strings.Contains(w.Body.String(), "private-token") || strings.Contains(w.Body.String(), "ip_hash") {
			t.Fatal("sensitive data in HTTP response")
		}
		return w.Body.Bytes()
	}
	request("GET", "overview?hours=0", "", 400)
	request("GET", "overview?hours=721", "", 400)
	request("GET", "overview?category=invalid", "", 400)
	request("GET", "overview?severity=invalid", "", 400)
	for _, body := range []string{`{"ip":"invalid","duration_minutes":0}`, `{"ip":"::1","duration_minutes":0}`, `{"ip":"192.0.2.77","duration_minutes":-1}`, `{"ip":"192.0.2.77"}`} {
		request("POST", "bans", body, 400)
	}
	var ban service.IPBanRecord
	if err := json.Unmarshal(request("POST", "bans", `{"ip":"192.0.2.77","reason":"probe /sub/private-token","duration_minutes":60}`, 200), &ban); err != nil {
		t.Fatal(err)
	}
	if ban.ID < 1 || ban.IPMasked != "192.0.2.*" || ban.ExpiresAt-ban.CreatedAt != 3600 {
		t.Fatal(ban)
	}
	var bans []service.IPBanRecord
	if err := json.Unmarshal(request("GET", "bans", "", 200), &bans); err != nil || len(bans) != 1 {
		t.Fatal(bans, err)
	}
	ev := service.SecurityEventInput{Category: service.SecCatRateLimit, ClientIP: "192.0.2.77", Path: "/mrs/private-token", Severity: "high"}
	if err := a.secGuard().RecordEvent(ctx, ev, time.Now()); err != nil {
		t.Fatal(err)
	}
	var result service.SecurityOverview
	if err := json.Unmarshal(request(http.MethodGet, "overview?category=rate_limit&severity=high", "", 200), &result); err != nil {
		t.Fatal(err)
	}
	if result.Hours != 24 || result.Summary.ActiveBans != 1 || result.Summary.RateLimitEvents != 1 || len(result.ByCategory) != 1 ||
		len(result.Events) != 1 || result.Events[0].Path != "/mrs/[redacted]" || result.Events[0].UserID != nil {
		t.Fatal(result)
	}
	var empty map[string]any
	if err := json.Unmarshal(request("GET", "overview?hours=720&severity=critical", "", 200), &empty); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"events", "by_category"} {
		v, ok := empty[k].([]any)
		if !ok || len(v) != 0 {
			t.Fatalf("unexpected %s: %v", k, empty[k])
		}
	}
	request("DELETE", "bans/invalid", "", 400)
	id := strconv.FormatInt(ban.ID, 10)
	if len(ban.Version) != len(strconv.FormatInt(ban.CreatedAt, 10))+13 || bans[0].Version != ban.Version {
		t.Fatal("invalid ban version", ban.Version)
	}
	request("DELETE", "bans/"+id+"?expected_version=stale", "", 409)
	request("DELETE", "bans/"+id+"?expected_version=", "", 409)
	request("DELETE", "bans/"+id+"?expected_version="+ban.Version, "", 200)
	request("DELETE", "bans/"+id, "", 404)
	if ok, _ := a.secGuard().IsBanned(ctx, ev.ClientIP, time.Now()); ok {
		t.Fatal("stale ban after DELETE")
	}
}

func TestInactiveSubscriptionTokenAttribution(t *testing.T) {
	a := auditAPI(t)
	if _, err := a.db.Exec(`INSERT INTO users(uid,username,sub_token,mrs_token,proxy_uuid,hy2_password,status)
		VALUES('a','Account','sub-a','mrs-a','uuid-a','pass-a','disabled')`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		token string
		mrs   bool
		want  int
	}{
		{"sub-a", false, 0}, {"mrs-a", true, 0}, {"sub-a", true, 0}, {"mrs-a", false, 0}, {"unknown-sub", false, 1}, {"unknown-mrs", true, 2},
	} {
		path := "/sub/"
		if tc.mrs {
			path = "/mrs/"
		}
		r := httptest.NewRequest("GET", path+tc.token, nil)
		w := httptest.NewRecorder()
		a.subscription(w, r, tc.token, tc.mrs)
		var count int
		if err := a.db.QueryRow("SELECT count(*) FROM security_events WHERE category='token_bruteforce'").Scan(&count); err != nil || count != tc.want || w.Code != 404 {
			t.Fatal(tc, w.Code, count, err)
		}
	}
}

func TestOversizedBodyEvent(t *testing.T) {
	a := auditAPI(t)
	r := chi.NewRouter()
	r.Use(a.ipBanFilter, requestBodyLimit)
	r.Post("/ordinary", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
		var body map[string]string
		return nil, decode(r, &body)
	}))
	r.Post("/api/v1/admin/backups/inspect", wrap(a.inspectBackup))
	for i, tc := range []struct{ path, body string }{
		{"/ordinary", `{"x":"` + strings.Repeat("a", 4<<20) + `"}`},
		{"/ordinary", `{}` + strings.Repeat(" ", 4<<20)},
		{"/api/v1/admin/backups/inspect", `{"data_base64":"` + strings.Repeat("A", 15<<20) + `"}`},
	} {
		req := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		req.ContentLength = -1
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var count int
		if err := a.db.QueryRow("SELECT count(*) FROM security_events WHERE category='oversized_body'").Scan(&count); err != nil || count != i+1 || w.Code != 413 {
			t.Fatal(w.Code, count, err)
		}
	}
}

func TestStrikeWindowSettingsUpdate(t *testing.T) {
	a := auditAPI(t)
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"token_bruteforce_threshold":"200","token_bruteforce_window_minutes":"2"}`, 200},
		{`{"token_bruteforce_window_minutes":"1"}`, 400},
		{`{"token_bruteforce_threshold":"25","token_bruteforce_window_minutes":"10"}`, 200},
	} {
		r := httptest.NewRequest("PUT", "/settings", strings.NewReader(tc.body))
		w := httptest.NewRecorder()
		wrap(a.updateSettings)(w, r)
		if w.Code != tc.status {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}
