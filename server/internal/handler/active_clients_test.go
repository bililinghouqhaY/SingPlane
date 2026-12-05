package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func TestActiveDevicesResponseContract(t *testing.T) {
	ctx := context.Background()
	d, err := db.BackupValidationDB(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := service.EnsureActiveClientsSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	a := API{db: d}
	get := func() map[string]any {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/security/active-devices", nil)
		w := httptest.NewRecorder()
		start := time.Now().Unix()
		wrap(a.activeDevices).ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		var result map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		generated, ok := result["generated_at"].(float64)
		if !ok || int64(generated) < start || int64(generated) > time.Now().Unix() {
			t.Fatal("generated_at", result)
		}
		delete(result, "generated_at")
		return result
	}
	assertResponse := func(want string) {
		t.Helper()
		var expected map[string]any
		if err := json.Unmarshal([]byte(want), &expected); err != nil {
			t.Fatal(err)
		}
		got := get()
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("got %+v\nwant %+v", got, expected)
		}
	}
	assertResponse(`{"window_minutes":10,"ip_limit":4,"summary":{"active_users":0,"total_prefixes":0,"flagged_users":0},"users":[]}`)
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := d.Exec(stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT OR REPLACE INTO system_settings VALUES('active_ip_limit','2')`)
	exec(`INSERT INTO nodes(id,code,name,node_token) VALUES(1,'jp','Japan','private-node')`)
	exec(`INSERT INTO users(id,uid,username,sub_token,proxy_uuid,hy2_password,tier) VALUES
		(1,'a','Alice','private1','uuid1','pw1','gold'),(2,'b','Bob','private2','uuid2','pw2','silver'),
		(3,'c','Carol','private3','uuid3','pw3','normal')`)
	now := time.Now().Unix()
	exec(`INSERT INTO user_active_sessions(user_id,node_id,tag_suffix,ip_prefix,ip_masked,conn_count,last_seen_at,ip_hash)
		VALUES(1,1,'direct','192.0.2.0/24','192.0.2.*',3,?1-20,'abcdef'),
		(1,1,'relay','198.51.100.0/24','198.51.100.*',2,?1-30,'feed'),
		(2,1,'direct','192.0.2.0/24','192.0.2.*',1,?1,'abcd'),
		(3,1,'direct','203.0.113.0/24','203.0.113.*',1,?1-601,'eeee')`, now)
	assertResponse(fmt.Sprintf(`{
		"window_minutes":10,"ip_limit":2,"summary":{"active_users":2,"total_prefixes":3,"flagged_users":1},
		"users":[{"user_id":1,"uid":"a","username":"Alice","tier":"gold","active_prefixes":2,"active_nodes":1,"total_conns":5,
			"last_seen_at":%[1]d,"exceeded":true,"sessions":[
				{"node_code":"jp","node_name":"Japan","tag_suffix":"direct","ip_masked":"192.0.2.*","ip_prefix":"192.0.2.0/24","conn_count":3,"last_seen_at":%[1]d},
				{"node_code":"jp","node_name":"Japan","tag_suffix":"relay","ip_masked":"198.51.100.*","ip_prefix":"198.51.100.0/24","conn_count":2,"last_seen_at":%[2]d}]},
		{"user_id":2,"uid":"b","username":"Bob","tier":"silver","active_prefixes":1,"active_nodes":1,"total_conns":1,
			"last_seen_at":%[3]d,"exceeded":false,"sessions":[
				{"node_code":"jp","node_name":"Japan","tag_suffix":"direct","ip_masked":"192.0.2.*","ip_prefix":"192.0.2.0/24","conn_count":1,"last_seen_at":%[3]d}]}]
	}`, now-20, now-30, now))
}
