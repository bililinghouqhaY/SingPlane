package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func auditAPI(t *testing.T) *API {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "audit.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := service.EnsureSubAuditSchema(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	return &API{db: d}
}

func TestSubAuditHandlers(t *testing.T) {
	a := auditAPI(t)
	if _, err := a.db.Exec(`INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password)
		VALUES(1,'a','Alice','x','ax','ah'),(2,'b','Bob','y','bx','bh')`); err != nil {
		t.Fatal(err)
	}
	for id := int64(1); id <= 2; id++ {
		err := service.RecordSubAccess(context.Background(), a.db, nil, service.SubAccessEvent{UserID: id, Kind: "sub", ClientIP: "192.0.2.29", UserAgent: "curl"})
		if err != nil {
			t.Fatal(err)
		}
	}
	router := chi.NewRouter()
	router.Get("/sub-audit", wrap(a.subAudit))
	router.Get("/users/{id}/sub-audit", wrap(a.userSubAudit))
	for _, tc := range []struct {
		path          string
		status, users int
	}{
		{"/sub-audit", 200, 2}, {"/sub-audit?user_id=1&kind=sub&hours=168", 200, 1},
		{"/users/2/sub-audit?hours=720", 200, 1}, {"/sub-audit?anomaly_only=true", 200, 0},
		{"/sub-audit?user_id=0", 400, 0}, {"/sub-audit?kind=invalid", 400, 0}, {"/sub-audit?anomaly_only=maybe", 400, 0},
		{"/sub-audit?hours=-1", 400, 0}, {"/users/1/sub-audit?hours=721", 400, 0}, {"/users/no/sub-audit", 400, 0},
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if w.Code != tc.status {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body)
		}
		if tc.status != 200 {
			continue
		}
		var res service.SubAuditResult
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || len(res.Users) != tc.users || res.Summary.TotalPulls != int64(tc.users) {
			t.Fatal(tc.path, res, err)
		}
		if strings.HasPrefix(tc.path, "/users/2/") && (res.Users[0].Username != "Bob" || res.Hours != 720) {
			t.Fatal(res)
		}
	}
}

func TestSettingsSubAudit(t *testing.T) {
	a := auditAPI(t)
	put := func(values map[string]string, status int) {
		t.Helper()
		b, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		wrap(a.putSettings)(w, httptest.NewRequest(http.MethodPut, "/settings", strings.NewReader(string(b))))
		if w.Code != status {
			t.Fatalf("%v: %d %s", values, w.Code, w.Body)
		}
	}
	for _, v := range []map[string]string{
		{"sub_audit_enabled": "true", "sub_leak_window_minutes": "5", "sub_leak_ip_threshold": "2", "sub_leak_req_threshold": "5"},
		{"sub_audit_enabled": "false", "sub_leak_window_minutes": "1440", "sub_leak_ip_threshold": "100", "sub_leak_req_threshold": "1000"},
	} {
		put(v, 200)
	}
	for k, vals := range map[string][]string{
		"sub_audit_enabled": {"True", "1"}, "sub_leak_window_minutes": {"4", "1441", "60.5"},
		"sub_leak_ip_threshold": {"1", "101", " 5"}, "sub_leak_req_threshold": {"4", "1001", "1e2"}, "_sub_audit_key": {"fake"},
	} {
		for _, v := range vals {
			put(map[string]string{k: v}, 400)
		}
	}
	for _, suffix := range []string{"", "?fields=sub_audit_enabled,sub_leak_window_minutes,sub_leak_ip_threshold,sub_leak_req_threshold,_sub_audit_key"} {
		w := httptest.NewRecorder()
		wrap(a.getSettings)(w, httptest.NewRequest(http.MethodGet, "/settings"+suffix, nil))
		var values map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &values); err != nil || w.Code != 200 {
			t.Fatal(w.Body, err)
		}
		if _, ok := values["_sub_audit_key"]; ok {
			t.Fatal("private key exposed")
		}
		if values["sub_audit_enabled"] != "false" || values["sub_leak_window_minutes"] != "1440" || values["sub_leak_ip_threshold"] != "100" || values["sub_leak_req_threshold"] != "1000" {
			t.Fatal(values)
		}
	}
}
